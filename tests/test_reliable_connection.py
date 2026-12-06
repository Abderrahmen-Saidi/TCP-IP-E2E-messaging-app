import unittest

from stack.connection import CLOSED, ESTABLISHED
from stack.reliable_connection import ReliableConnection, seq_leq

CLIENT_ISN = 500
SERVER_ISN = 1000
PSH_ACK = {"PSH", "ACK"}


class FakeClock:
    """Time that only moves when the test says so."""
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def seg(seq=0, ack=0, flags=(), payload=b""):
    return {"seq": seq, "ack": ack, "flags": list(flags), "payload": payload}


def established(clock, isn=SERVER_ISN):
    conn = ReliableConnection(isn=isn, clock=clock)
    conn.on_segment(seg(seq=CLIENT_ISN, flags=["SYN"]))
    conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=isn + 1, flags=["ACK"]))
    assert conn.state == ESTABLISHED
    return conn


def send_hello(conn):
    """The client sends 5 bytes; we echo them: our segment is seq 1001..1006."""
    return conn.on_segment(seg(seq=501, ack=1001, flags=["PSH", "ACK"], payload=b"hello"))


class TestSeqLeq(unittest.TestCase):
    def test_ordinary_numbers(self):
        self.assertTrue(seq_leq(5, 5))
        self.assertTrue(seq_leq(5, 6))
        self.assertFalse(seq_leq(6, 5))

    def test_wraparound(self):
        self.assertTrue(seq_leq(0xFFFFFFFE, 3))   # 3 is "after" 0xFFFFFFFE
        self.assertFalse(seq_leq(3, 0xFFFFFFFE))


class TestTracking(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.conn = established(self.clock)

    def test_nothing_to_resend_when_nothing_was_sent(self):
        self.assertEqual(self.conn.check_timer(), [])
        self.assertIsNone(self.conn.time_until_timeout())

    def test_echoed_data_is_kept_until_acknowledged(self):
        send_hello(self.conn)
        self.assertEqual(len(self.conn.unacked), 1)
        self.conn.on_segment(seg(seq=506, ack=1006, flags=["ACK"]))
        self.assertEqual(self.conn.unacked, [])
        self.assertIsNone(self.conn.time_until_timeout())

    def test_plain_acks_are_not_kept(self):
        self.conn.on_segment(seg(seq=900, ack=1001, flags=["ACK"], payload=b"late"))  # re-ACK only
        self.assertEqual(self.conn.unacked, [])

    def test_cumulative_ack_clears_several_segments(self):
        self.conn.on_segment(seg(seq=501, ack=1001, flags=["ACK"], payload=b"a" * 1200))  # 3 segments
        self.assertEqual(len(self.conn.unacked), 3)
        self.conn.on_segment(seg(seq=1701, ack=1001 + 1072, flags=["ACK"]))  # covers the first two
        self.assertEqual([e["seq"] for e in self.conn.unacked], [2073])

    def test_ack_that_covers_nothing_new_changes_nothing(self):
        send_hello(self.conn)
        self.conn.on_segment(seg(seq=506, ack=1001, flags=["ACK"]))
        self.assertEqual(len(self.conn.unacked), 1)

    def test_ack_for_data_we_never_sent_is_ignored(self):
        send_hello(self.conn)
        self.conn.on_segment(seg(seq=506, ack=9999, flags=["ACK"]))
        self.assertEqual(len(self.conn.unacked), 1)

    def test_tracking_works_across_sequence_wraparound(self):
        clock = FakeClock()
        conn = established(clock, isn=0xFFFFFFF0)   # our data will cross 2**32
        conn.on_segment(seg(seq=501, ack=0xFFFFFFF1, flags=["ACK"], payload=b"x" * 40))
        self.assertEqual(len(conn.unacked), 1)
        conn.on_segment(seg(seq=541, ack=(0xFFFFFFF1 + 40) & 0xFFFFFFFF, flags=["ACK"]))
        self.assertEqual(conn.unacked, [])


class TestRetransmission(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.conn = established(self.clock)
        send_hello(self.conn)   # the timer starts now, at t = 0, with a wait of 0.5 s

    def test_nothing_is_resent_before_the_timeout(self):
        self.clock.now = 0.49
        self.assertEqual(self.conn.check_timer(), [])

    def test_time_until_timeout_counts_down(self):
        self.clock.now = 0.2
        self.assertAlmostEqual(self.conn.time_until_timeout(), 0.3)

    def test_unacknowledged_data_is_resent_after_the_timeout(self):
        self.clock.now = 0.5
        self.assertEqual(self.conn.check_timer(), [(PSH_ACK, 1001, 506, b"hello")])

    def test_resend_carries_the_latest_ack_number(self):
        self.conn.on_segment(seg(seq=506, ack=1001, flags=["ACK"], payload=b"abc"))  # more data arrives
        self.clock.now = 0.5
        [(flags, seq, ack, payload)] = self.conn.check_timer()
        self.assertEqual((seq, payload), (1001, b"hello"))   # the OLDEST segment, unchanged
        self.assertEqual(ack, 509)                           # but acknowledging everything received so far

    def test_only_the_oldest_segment_is_resent(self):
        self.conn.on_segment(seg(seq=506, ack=1001, flags=["ACK"], payload=b"abc"))
        self.clock.now = 0.5
        self.assertEqual(len(self.conn.check_timer()), 1)

    def test_the_wait_doubles_after_every_resend(self):
        self.clock.now = 0.5
        self.assertEqual(len(self.conn.check_timer()), 1)    # next wait: 1.0 s, due at 1.5
        self.clock.now = 1.49
        self.assertEqual(self.conn.check_timer(), [])
        self.clock.now = 1.5
        self.assertEqual(len(self.conn.check_timer()), 1)    # next wait: 2.0 s, due at 3.5
        self.clock.now = 3.49
        self.assertEqual(self.conn.check_timer(), [])
        self.clock.now = 3.5
        self.assertEqual(len(self.conn.check_timer()), 1)

    def test_the_wait_stops_growing_at_the_maximum(self):
        for _ in range(7):
            self.clock.now += self.conn.time_until_timeout()
            self.assertEqual(len(self.conn.check_timer()), 1)
        self.assertEqual(self.conn.rto, ReliableConnection.MAX_RTO)

    def test_ack_progress_restarts_the_timer_with_the_short_wait(self):
        self.clock.now = 0.5
        self.conn.check_timer()                               # one resend, wait is now 1.0
        self.conn.on_segment(seg(seq=506, ack=1001, flags=["ACK"], payload=b"abc"))   # echo of "abc": seq 1006
        self.clock.now = 0.6
        self.conn.on_segment(seg(seq=509, ack=1006, flags=["ACK"]))                   # "hello" acknowledged
        self.assertEqual(self.conn.rto, ReliableConnection.INITIAL_RTO)
        self.assertAlmostEqual(self.conn.time_until_timeout(), 0.5)
        self.clock.now = 1.1
        [(flags, seq, ack, payload)] = self.conn.check_timer()
        self.assertEqual((seq, payload), (1006, b"abc"))      # now the oldest one is "abc"

    def test_gives_up_after_too_many_resends(self):
        for _ in range(ReliableConnection.MAX_RETRIES):
            self.clock.now += self.conn.time_until_timeout()
            self.assertEqual(len(self.conn.check_timer()), 1)
        self.clock.now += self.conn.time_until_timeout()
        self.assertEqual(self.conn.check_timer(), [])
        self.assertEqual(self.conn.state, CLOSED)
        self.assertIsNone(self.conn.time_until_timeout())


class TestOtherSegmentsAreProtectedToo(unittest.TestCase):
    def test_lost_syn_ack_is_resent(self):
        clock = FakeClock()
        conn = ReliableConnection(isn=SERVER_ISN, clock=clock)
        conn.on_segment(seg(seq=CLIENT_ISN, flags=["SYN"]))
        clock.now = 0.5
        self.assertEqual(conn.check_timer(), [({"SYN", "ACK"}, SERVER_ISN, CLIENT_ISN + 1, b"")])

    def test_syn_ack_stops_being_resent_once_acknowledged(self):
        clock = FakeClock()
        conn = ReliableConnection(isn=SERVER_ISN, clock=clock)
        conn.on_segment(seg(seq=CLIENT_ISN, flags=["SYN"]))
        conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=SERVER_ISN + 1, flags=["ACK"]))
        clock.now = 5
        self.assertEqual(conn.check_timer(), [])

    def test_lost_fin_is_resent_until_acknowledged(self):
        clock = FakeClock()
        conn = established(clock)
        conn.on_segment(seg(seq=501, ack=1001, flags=["FIN", "ACK"]))   # we answer FIN+ACK, seq 1001
        clock.now = 0.5
        self.assertEqual(conn.check_timer(), [({"FIN", "ACK"}, 1001, 502, b"")])
        conn.on_segment(seg(seq=502, ack=1002, flags=["ACK"]))
        self.assertEqual(conn.state, CLOSED)
        self.assertIsNone(conn.time_until_timeout())
        clock.now = 99
        self.assertEqual(conn.check_timer(), [])

    def test_repeated_syn_does_not_track_the_syn_ack_twice(self):
        clock = FakeClock()
        conn = ReliableConnection(isn=SERVER_ISN, clock=clock)
        conn.on_segment(seg(seq=CLIENT_ISN, flags=["SYN"]))
        conn.on_segment(seg(seq=CLIENT_ISN, flags=["SYN"]))
        self.assertEqual(len(conn.unacked), 1)

    def test_data_with_fin_in_one_segment(self):
        clock = FakeClock()
        conn = established(clock)
        conn.on_segment(seg(seq=501, ack=1001, flags=["FIN", "ACK"], payload=b"hello"))
        self.assertEqual([e["seq"] for e in conn.unacked], [1001, 1006])   # echo, then our FIN


if __name__ == "__main__":
    unittest.main()
