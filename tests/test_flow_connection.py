import unittest

from stack.connection import CLOSED, ESTABLISHED, LAST_ACK
from stack.flow_connection import FlowControlConnection
from tests.test_reliable_connection import FakeClock

PSH_ACK = {"PSH", "ACK"}
DATA = bytes(i % 251 for i in range(3000))   # recognisable data, so order mistakes show up


def seg(seq=0, ack=0, flags=(), payload=b"", window=65535):
    return {"seq": seq, "ack": ack, "flags": list(flags), "payload": payload, "window": window}


def established(clock, window=1000, isn=1000):
    """Handshake done. The client's window is `window`; our next sequence number is 1001."""
    conn = FlowControlConnection(isn=isn, clock=clock)
    conn.on_segment(seg(seq=500, flags=["SYN"], window=window))
    conn.on_segment(seg(seq=501, ack=isn + 1, flags=["ACK"], window=window))
    assert conn.state == ESTABLISHED
    return conn


def client_sends(conn, data=DATA, window=1000):
    """The client sends data (from its sequence number 501); we echo what the window allows."""
    return conn.on_segment(seg(seq=501, ack=1001, flags=["PSH", "ACK"], payload=data, window=window))


def payload(reply):
    """Replies that carry data have a 4th item; plain ACKs and FINs have only three."""
    return reply[3] if len(reply) > 3 else b""


def lengths(replies):
    return [len(payload(r)) for r in replies]


class TestWindow(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()

    def test_window_is_taken_from_the_syn(self):
        conn = FlowControlConnection(isn=1000, clock=self.clock)
        conn.on_segment(seg(seq=500, flags=["SYN"], window=2000))
        self.assertEqual(conn.peer_window, 2000)

    def test_nothing_is_in_flight_after_the_handshake(self):
        conn = established(self.clock)
        self.assertEqual(conn.bytes_in_flight, 0)
        self.assertEqual(conn.send_queue, b"")

    def test_only_what_the_window_allows_is_sent(self):
        conn = established(self.clock, window=1000)
        out = client_sends(conn)                       # 3000 bytes to echo, window 1000
        self.assertEqual(lengths(out), [536, 464])
        self.assertEqual([r[1] for r in out], [1001, 1537])
        self.assertEqual(conn.bytes_in_flight, 1000)
        self.assertEqual(len(conn.send_queue), 2000)   # the rest waits

    def test_small_data_is_not_held_back(self):
        conn = established(self.clock, window=1000)
        self.assertEqual(client_sends(conn, b"hello"), [(PSH_ACK, 1001, 506, b"hello")])

    def test_an_ack_makes_room_for_more(self):
        conn = established(self.clock, window=1000)
        client_sends(conn)
        out = conn.on_segment(seg(seq=3501, ack=1537, flags=["ACK"], window=1000))  # first segment acknowledged
        self.assertEqual(lengths(out), [536])          # 536 bytes of room opened up
        self.assertEqual(out[0][1], 2001)

    def test_a_bigger_window_releases_more(self):
        conn = established(self.clock, window=1000)
        client_sends(conn)
        out = conn.on_segment(seg(seq=3501, ack=1537, flags=["ACK"], window=2000))
        self.assertEqual(lengths(out), [536, 536, 464])   # 2000 - 464 in flight = 1536

    def test_nothing_new_is_sent_while_the_window_is_full(self):
        conn = established(self.clock, window=1000)
        client_sends(conn)
        out = conn.on_segment(seg(seq=3501, ack=1001, flags=["ACK"], window=1000))  # acknowledges nothing
        self.assertEqual(out, [])

    def test_everything_arrives_in_order(self):
        conn = established(self.clock, window=1000)
        sent = client_sends(conn)
        for _ in range(20):
            if not conn.send_queue:
                break
            sent += conn.on_segment(seg(seq=3501, ack=conn.snd_nxt, flags=["ACK"], window=1000))
        self.assertEqual(b"".join(payload(r) for r in sent), DATA)
        self.assertEqual(conn.send_queue, b"")

    def test_data_is_never_sent_outside_the_established_state(self):
        conn = FlowControlConnection(isn=1000, clock=self.clock)
        conn.send_queue = b"abc"
        self.assertEqual(conn.flush(), [])             # still in LISTEN


class TestZeroWindow(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.conn = established(self.clock, window=1000)
        client_sends(self.conn)                         # 1000 bytes in flight, 2000 queued
        # the client acknowledges all 1000 bytes but says its buffer is full
        self.probe = self.conn.on_segment(seg(seq=3501, ack=2001, flags=["ACK"], window=0))

    def test_a_one_byte_probe_is_sent(self):
        self.assertEqual(self.probe, [(PSH_ACK, 2001, 3501, DATA[1000:1001])])

    def test_no_second_probe_while_one_is_in_flight(self):
        out = self.conn.on_segment(seg(seq=3501, ack=2001, flags=["ACK"], window=0))
        self.assertEqual(out, [])

    def test_the_timer_sends_the_probe_again(self):
        self.clock.now = 0.5
        self.assertEqual(self.conn.check_timer(), [(PSH_ACK, 2001, 3501, DATA[1000:1001])])

    def test_we_never_give_up_on_a_peer_that_keeps_answering_window_zero(self):
        for _ in range(15):                             # more than MAX_RETRIES
            self.clock.now += self.conn.time_until_timeout()
            self.assertEqual(len(self.conn.check_timer()), 1)
            self.conn.on_segment(seg(seq=3501, ack=2001, flags=["ACK"], window=0))
        self.assertEqual(self.conn.state, ESTABLISHED)

    def test_an_opening_window_releases_the_rest(self):
        out = self.conn.on_segment(seg(seq=3501, ack=2002, flags=["ACK"], window=3000))  # probe byte accepted
        self.assertEqual(b"".join(payload(r) for r in out), DATA[1001:])
        self.assertEqual(self.conn.send_queue, b"")


class TestFinWaitsForTheEcho(unittest.TestCase):
    def test_our_fin_goes_out_after_all_the_data(self):
        clock = FakeClock()
        conn = established(clock, window=1000)
        sent = client_sends(conn)
        # the client is done and says so, but 2000 bytes of echo are still queued
        out = conn.on_segment(seg(seq=3501, ack=1001, flags=["FIN", "ACK"], window=1000))
        self.assertEqual(out, [])
        self.assertEqual(conn.state, ESTABLISHED)
        for _ in range(20):                             # the client keeps acknowledging; its seq is now 3502
            sent += conn.on_segment(seg(seq=3502, ack=conn.snd_nxt, flags=["ACK"], window=1000))
            if conn.state == LAST_ACK:
                break
        self.assertEqual(conn.state, LAST_ACK)
        self.assertEqual(b"".join(payload(r) for r in sent), DATA)
        fin = sent[-1]
        self.assertEqual(fin[0], {"FIN", "ACK"})
        self.assertEqual(fin[1], 1001 + len(DATA))     # after every data byte
        self.assertEqual(fin[2], 3502)                 # acknowledging the client's FIN
        # and the connection can then close as usual
        conn.on_segment(seg(seq=3502, ack=fin[1] + 1, flags=["ACK"], window=1000))
        self.assertEqual(conn.state, CLOSED)

    def test_a_fin_without_queued_data_is_handled_at_once(self):
        clock = FakeClock()
        conn = established(clock, window=1000)
        out = conn.on_segment(seg(seq=501, ack=1001, flags=["FIN", "ACK"], window=1000))
        self.assertEqual(out, [({"FIN", "ACK"}, 1001, 502)])
        self.assertEqual(conn.state, LAST_ACK)


class TestDataIsAlwaysAcknowledged(unittest.TestCase):
    def test_data_is_acknowledged_even_when_no_echo_can_be_sent(self):
        # The echo normally carries the ACK for the data it answers. But when the
        # client's window is full we may not send any echo, and without a plain ACK
        # the client would never learn that its data arrived and would stall.
        clock = FakeClock()
        conn = established(clock, window=1000)
        client_sends(conn)                              # window is now full: 1000 bytes in flight
        out = conn.on_segment(seg(seq=3501, ack=1001, flags=["PSH", "ACK"], payload=b"x" * 500, window=1000))
        self.assertEqual(out, [({"ACK"}, 2001, 4001)])  # 3500 + 500 bytes received, nothing echoed yet

    def test_no_extra_ack_when_the_echo_already_carries_it(self):
        clock = FakeClock()
        conn = established(clock, window=1000)
        out = client_sends(conn, b"hello")
        self.assertEqual(out, [(PSH_ACK, 1001, 506, b"hello")])   # the echo is the ACK

    def test_plain_acks_from_the_client_are_not_answered(self):
        clock = FakeClock()
        conn = established(clock, window=1000)
        self.assertEqual(conn.on_segment(seg(seq=501, ack=1001, flags=["ACK"], window=1000)), [])


    def test_a_plain_ack_never_starts_beyond_the_peers_window(self):
        # The client's window closed and our one-byte probe is in flight (snd_nxt = 2002).
        # The client still expects byte 2001, so a plain ACK must carry 2001, not 2002:
        # a segment outside the window is thrown away, ACK included.
        clock = FakeClock()
        conn = established(clock, window=1000)
        client_sends(conn)
        conn.on_segment(seg(seq=3501, ack=2001, flags=["ACK"], window=0))      # probe goes out
        self.assertEqual(conn.snd_nxt, 2002)
        out = conn.on_segment(seg(seq=3501, ack=2001, flags=["PSH", "ACK"], payload=b"x" * 500, window=0))
        self.assertEqual(out, [({"ACK"}, 2001, 4001)])

    def test_plain_acks_use_the_normal_sequence_number_when_there_is_room(self):
        clock = FakeClock()
        conn = established(clock, window=65535)
        client_sends(conn, b"hello", window=65535)                             # 5 bytes in flight
        out = conn.on_segment(seg(seq=506, ack=1001, flags=["PSH", "ACK"], payload=b"", window=65535))
        self.assertEqual(out, [])

if __name__ == "__main__":
    unittest.main()
