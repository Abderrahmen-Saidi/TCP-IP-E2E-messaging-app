import unittest

from stack.connection import (CLOSED, ESTABLISHED, LAST_ACK, LISTEN,
                              SYN_RECEIVED, Connection)

# The client uses sequence numbers starting at 500, our server starts at 1000.
CLIENT_ISN = 500
SERVER_ISN = 1000


def seg(seq=0, ack=0, flags=(), payload=b""):
    """A parsed incoming segment, shaped like the dict parse_tcp returns."""
    return {"seq": seq, "ack": ack, "flags": list(flags), "payload": payload}


def syn_received():
    conn = Connection(isn=SERVER_ISN)
    conn.on_segment(seg(seq=CLIENT_ISN, flags=["SYN"]))
    return conn


def established():
    conn = syn_received()
    conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=SERVER_ISN + 1, flags=["ACK"]))
    return conn


class TestHandshake(unittest.TestCase):
    def test_new_connection_starts_in_listen(self):
        self.assertEqual(Connection(isn=SERVER_ISN).state, LISTEN)

    def test_syn_gets_syn_ack(self):
        conn = Connection(isn=SERVER_ISN)
        out = conn.on_segment(seg(seq=CLIENT_ISN, flags=["SYN"]))
        # we answer with our own sequence number and acknowledge the client's SYN (500 + 1)
        self.assertEqual(out, [({"SYN", "ACK"}, SERVER_ISN, CLIENT_ISN + 1)])
        self.assertEqual(conn.state, SYN_RECEIVED)

    def test_final_ack_establishes_the_connection(self):
        conn = syn_received()
        out = conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=SERVER_ISN + 1, flags=["ACK"]))
        self.assertEqual(out, [])
        self.assertEqual(conn.state, ESTABLISHED)

    def test_wrong_ack_number_does_not_establish(self):
        conn = syn_received()
        conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=SERVER_ISN + 99, flags=["ACK"]))
        self.assertEqual(conn.state, SYN_RECEIVED)

    def test_repeated_syn_repeats_the_syn_ack(self):
        conn = syn_received()
        out = conn.on_segment(seg(seq=CLIENT_ISN, flags=["SYN"]))
        self.assertEqual(out, [({"SYN", "ACK"}, SERVER_ISN, CLIENT_ISN + 1)])
        self.assertEqual(conn.state, SYN_RECEIVED)

    def test_listen_ignores_segments_that_are_not_a_syn(self):
        conn = Connection(isn=SERVER_ISN)
        self.assertEqual(conn.on_segment(seg(seq=1, ack=1, flags=["ACK"])), [])
        self.assertEqual(conn.state, LISTEN)

    def test_sequence_numbers_wrap_around(self):
        conn = Connection(isn=0xFFFFFFFF)
        out = conn.on_segment(seg(seq=0xFFFFFFFF, flags=["SYN"]))
        self.assertEqual(out, [({"SYN", "ACK"}, 0xFFFFFFFF, 0)])  # 0xFFFFFFFF + 1 wraps to 0
        conn.on_segment(seg(seq=0, ack=0, flags=["ACK"]))         # our SYN used up the last number
        self.assertEqual(conn.state, ESTABLISHED)


class TestData(unittest.TestCase):
    def test_data_is_acknowledged(self):
        conn = established()
        out = conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=SERVER_ISN + 1,
                                  flags=["PSH", "ACK"], payload=b"hello"))
        self.assertEqual(out, [({"ACK"}, SERVER_ISN + 1, CLIENT_ISN + 1 + 5)])

    def test_next_data_continues_where_the_last_ended(self):
        conn = established()
        conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=SERVER_ISN + 1, flags=["ACK"], payload=b"hello"))
        out = conn.on_segment(seg(seq=CLIENT_ISN + 6, ack=SERVER_ISN + 1, flags=["ACK"], payload=b"abc"))
        self.assertEqual(out, [({"ACK"}, SERVER_ISN + 1, CLIENT_ISN + 9)])

    def test_plain_ack_gets_no_answer(self):
        conn = established()
        out = conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=SERVER_ISN + 1, flags=["ACK"]))
        self.assertEqual(out, [])

    def test_unexpected_data_repeats_the_expected_number(self):
        conn = established()
        out = conn.on_segment(seg(seq=CLIENT_ISN + 100, ack=SERVER_ISN + 1,
                                  flags=["ACK"], payload=b"late"))
        self.assertEqual(out, [({"ACK"}, SERVER_ISN + 1, CLIENT_ISN + 1)])  # nothing was accepted


class TestTeardown(unittest.TestCase):
    def test_fin_is_acknowledged_and_answered_with_our_own_fin(self):
        conn = established()
        out = conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=SERVER_ISN + 1, flags=["FIN", "ACK"]))
        # the FIN uses one sequence number, so we acknowledge 501 + 1
        self.assertEqual(out, [({"FIN", "ACK"}, SERVER_ISN + 1, CLIENT_ISN + 2)])
        self.assertEqual(conn.state, LAST_ACK)

    def test_fin_that_carries_data_counts_both(self):
        conn = established()
        out = conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=SERVER_ISN + 1,
                                  flags=["FIN", "ACK"], payload=b"bye!!"))
        self.assertEqual(out, [({"FIN", "ACK"}, SERVER_ISN + 1, CLIENT_ISN + 1 + 5 + 1)])

    def test_ack_of_our_fin_closes_the_connection(self):
        conn = established()
        conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=SERVER_ISN + 1, flags=["FIN", "ACK"]))
        out = conn.on_segment(seg(seq=CLIENT_ISN + 2, ack=SERVER_ISN + 2, flags=["ACK"]))
        self.assertEqual(out, [])
        self.assertEqual(conn.state, CLOSED)

    def test_ack_that_does_not_cover_our_fin_keeps_waiting(self):
        conn = established()
        conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=SERVER_ISN + 1, flags=["FIN", "ACK"]))
        conn.on_segment(seg(seq=CLIENT_ISN + 2, ack=SERVER_ISN + 1, flags=["ACK"]))
        self.assertEqual(conn.state, LAST_ACK)


class TestReset(unittest.TestCase):
    def test_rst_closes_from_syn_received(self):
        conn = syn_received()
        self.assertEqual(conn.on_segment(seg(seq=CLIENT_ISN + 1, flags=["RST"])), [])
        self.assertEqual(conn.state, CLOSED)

    def test_rst_closes_from_established(self):
        conn = established()
        self.assertEqual(conn.on_segment(seg(seq=CLIENT_ISN + 1, flags=["RST", "ACK"])), [])
        self.assertEqual(conn.state, CLOSED)


if __name__ == "__main__":
    unittest.main()
