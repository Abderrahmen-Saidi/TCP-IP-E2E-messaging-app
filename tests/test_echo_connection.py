import unittest

from stack.connection import CLOSED, ESTABLISHED, LAST_ACK
from stack.echo_connection import EchoConnection

CLIENT_ISN = 500
SERVER_ISN = 1000
PSH_ACK = {"PSH", "ACK"}


def seg(seq=0, ack=0, flags=(), payload=b""):
    return {"seq": seq, "ack": ack, "flags": list(flags), "payload": payload}


def established(isn=SERVER_ISN):
    conn = EchoConnection(isn=isn)
    conn.on_segment(seg(seq=CLIENT_ISN, flags=["SYN"]))
    conn.on_segment(seg(seq=CLIENT_ISN + 1, ack=isn + 1, flags=["ACK"]))
    assert conn.state == ESTABLISHED
    return conn


class TestMakeDataSegments(unittest.TestCase):
    def test_small_data_is_one_segment(self):
        conn = established()  # snd_nxt = 1001, rcv_nxt = 501
        self.assertEqual(conn.make_data_segments(b"hello"), [(PSH_ACK, 1001, 501, b"hello")])
        self.assertEqual(conn.snd_nxt, 1006)

    def test_long_data_is_cut_into_mss_sized_pieces(self):
        conn = established()
        segments = conn.make_data_segments(b"a" * 1200)
        self.assertEqual([len(s[3]) for s in segments], [536, 536, 128])
        self.assertEqual([s[1] for s in segments], [1001, 1537, 2073])  # each starts where the last ended
        self.assertEqual(conn.snd_nxt, 1001 + 1200)

    def test_pieces_put_back_together_give_the_original(self):
        conn = established()
        data = bytes(range(256)) * 10
        self.assertEqual(b"".join(s[3] for s in conn.make_data_segments(data)), data)

    def test_exact_multiple_of_mss_has_no_empty_last_segment(self):
        conn = established()
        self.assertEqual(len(conn.make_data_segments(b"x" * 1072)), 2)

    def test_no_data_means_no_segments(self):
        conn = established()
        self.assertEqual(conn.make_data_segments(b""), [])
        self.assertEqual(conn.snd_nxt, 1001)

    def test_sequence_numbers_wrap_around(self):
        conn = established()
        conn.snd_nxt = 0xFFFFFFFE
        conn.make_data_segments(b"abcd")
        self.assertEqual(conn.snd_nxt, 2)  # 0xFFFFFFFE + 4 wraps past zero


class TestEchoBehaviour(unittest.TestCase):
    def test_data_is_echoed_back(self):
        conn = established()
        out = conn.on_segment(seg(seq=501, ack=1001, flags=["PSH", "ACK"], payload=b"hello"))
        # the echo also acknowledges the data (501 + 5)
        self.assertEqual(out, [(PSH_ACK, 1001, 506, b"hello")])

    def test_long_data_is_echoed_in_order(self):
        conn = established()
        data = bytes(range(256)) * 5   # 1280 bytes
        out = conn.on_segment(seg(seq=501, ack=1001, flags=["ACK"], payload=data))
        self.assertEqual(b"".join(s[3] for s in out), data)
        self.assertTrue(all(s[2] == 501 + 1280 for s in out))

    def test_unexpected_data_is_not_echoed(self):
        conn = established()
        out = conn.on_segment(seg(seq=900, ack=1001, flags=["ACK"], payload=b"late"))
        self.assertEqual(out, [({"ACK"}, 1001, 501)])

    def test_plain_ack_gets_no_answer(self):
        conn = established()
        self.assertEqual(conn.on_segment(seg(seq=501, ack=1001, flags=["ACK"])), [])

    def test_fin_alone_still_closes_as_before(self):
        conn = established()
        out = conn.on_segment(seg(seq=501, ack=1001, flags=["FIN", "ACK"]))
        self.assertEqual(out, [({"FIN", "ACK"}, 1001, 502)])
        self.assertEqual(conn.state, LAST_ACK)

    def test_data_together_with_fin_is_echoed_before_our_fin(self):
        conn = established()
        out = conn.on_segment(seg(seq=501, ack=1001, flags=["FIN", "PSH", "ACK"], payload=b"hello"))
        self.assertEqual(out, [(PSH_ACK, 1001, 506, b"hello"),   # echo first ...
                               ({"FIN", "ACK"}, 1006, 507)])      # ... then our FIN, after the echoed bytes
        self.assertEqual(conn.state, LAST_ACK)
        # the client's final ACK covers the echoed bytes AND our FIN: 1001 + 5 + 1
        conn.on_segment(seg(seq=507, ack=1007, flags=["ACK"]))
        self.assertEqual(conn.state, CLOSED)

    def test_handshake_still_works(self):
        conn = EchoConnection(isn=SERVER_ISN)
        out = conn.on_segment(seg(seq=CLIENT_ISN, flags=["SYN"]))
        self.assertEqual(out, [({"SYN", "ACK"}, SERVER_ISN, CLIENT_ISN + 1)])


if __name__ == "__main__":
    unittest.main()
