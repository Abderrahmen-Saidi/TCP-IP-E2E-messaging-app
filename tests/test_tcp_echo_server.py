import unittest

from stack.echo_connection import EchoConnection
from stack.ipv4 import build_ipv4, parse_ipv4
from stack.tcp import FLAG_VALUES, parse_tcp
from tcp_server import TcpServer
from tests.helpers import tcp_segment

FIN, SYN, PSH, ACK = (FLAG_VALUES[n] for n in ("FIN", "SYN", "PSH", "ACK"))
CLIENT, SERVER = "10.0.0.1", "10.0.0.2"


def packet(sport, dport, seq, ack, flags, payload=b""):
    return build_ipv4(CLIENT, SERVER, 6, tcp_segment(sport, dport, seq, ack, flags, payload))


def parse_reply(raw):
    ip = parse_ipv4(raw)
    return ip, parse_tcp(ip["payload"], ip["src"], ip["dst"])


class TestTcpEchoServer(unittest.TestCase):
    def setUp(self):
        self.server = TcpServer(connection_class=EchoConnection)
        [raw] = self.server.handle(packet(40000, 7, 500, 0, SYN))
        self.server_isn = parse_reply(raw)[1]["seq"]
        self.server.handle(packet(40000, 7, 501, self.server_isn + 1, ACK))

    def test_data_comes_back_as_a_valid_segment(self):
        [raw] = self.server.handle(packet(40000, 7, 501, self.server_isn + 1, PSH | ACK, b"hello"))
        ip, echo = parse_reply(raw)
        self.assertTrue(ip["checksum_ok"] and echo["checksum_ok"])
        self.assertEqual((ip["src"], ip["dst"]), (SERVER, CLIENT))
        self.assertEqual(echo["payload"], b"hello")
        self.assertEqual(echo["flags"], ["PSH", "ACK"])
        self.assertEqual((echo["seq"], echo["ack"]), (self.server_isn + 1, 506))

    def test_large_data_comes_back_complete_and_in_order(self):
        data = bytes(range(256)) * 8   # 2048 bytes
        replies = self.server.handle(packet(40000, 7, 501, self.server_isn + 1, ACK, data))
        segments = [parse_reply(raw)[1] for raw in replies]
        self.assertEqual(len(segments), 4)  # 536 + 536 + 536 + 440
        self.assertEqual(b"".join(s["payload"] for s in segments), data)
        for before, after in zip(segments, segments[1:]):
            self.assertEqual(after["seq"], before["seq"] + len(before["payload"]))

    def test_full_conversation_ends_cleanly(self):
        isn = self.server_isn
        self.server.handle(packet(40000, 7, 501, isn + 1, PSH | ACK, b"hi"))
        [raw] = self.server.handle(packet(40000, 7, 503, isn + 3, FIN | ACK))
        self.assertEqual(parse_reply(raw)[1]["flags"], ["FIN", "ACK"])
        self.server.handle(packet(40000, 7, 504, isn + 4, ACK))
        self.assertEqual(len(self.server.connections), 0)


if __name__ == "__main__":
    unittest.main()
