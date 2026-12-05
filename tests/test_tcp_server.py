import unittest

from stack.ipv4 import build_ipv4, parse_ipv4
from stack.tcp import FLAG_VALUES, parse_tcp
from tcp_server import TcpServer
from tests.helpers import tcp_segment

FIN, SYN, RST, PSH, ACK = (FLAG_VALUES[n] for n in ("FIN", "SYN", "RST", "PSH", "ACK"))
CLIENT, SERVER = "10.0.0.1", "10.0.0.2"


def packet(sport, dport, seq, ack, flags, payload=b"", dst=SERVER):
    """What the client sends to us, as a complete IP packet."""
    return build_ipv4(CLIENT, dst, 6, tcp_segment(sport, dport, seq, ack, flags, payload))


def parse_reply(raw):
    ip = parse_ipv4(raw)
    return ip, parse_tcp(ip["payload"], ip["src"], ip["dst"])


class TestTcpServer(unittest.TestCase):
    def setUp(self):
        self.server = TcpServer()

    def test_handshake_and_teardown(self):
        # 1. SYN -> SYN-ACK
        [raw] = self.server.handle(packet(40000, 7, 500, 0, SYN))
        ip, synack = parse_reply(raw)
        self.assertEqual((ip["src"], ip["dst"]), (SERVER, CLIENT))
        self.assertTrue(ip["checksum_ok"] and synack["checksum_ok"])
        self.assertEqual(synack["flags"], ["SYN", "ACK"])
        self.assertEqual((synack["src_port"], synack["dst_port"]), (7, 40000))
        self.assertEqual(synack["ack"], 501)
        server_isn = synack["seq"]

        # 2. ACK -> connection established, nothing to send
        self.assertEqual(self.server.handle(packet(40000, 7, 501, server_isn + 1, ACK)), [])
        self.assertEqual(len(self.server.connections), 1)

        # 3. data -> ACK
        [raw] = self.server.handle(packet(40000, 7, 501, server_isn + 1, PSH | ACK, b"hello"))
        _, ack = parse_reply(raw)
        self.assertEqual((ack["flags"], ack["ack"]), (["ACK"], 506))

        # 4. FIN -> FIN-ACK
        [raw] = self.server.handle(packet(40000, 7, 506, server_isn + 1, FIN | ACK))
        _, finack = parse_reply(raw)
        self.assertEqual((finack["flags"], finack["ack"]), (["FIN", "ACK"], 507))

        # 5. last ACK -> connection forgotten
        self.assertEqual(self.server.handle(packet(40000, 7, 507, server_isn + 2, ACK)), [])
        self.assertEqual(len(self.server.connections), 0)

    def test_two_clients_are_tracked_separately(self):
        self.server.handle(packet(40000, 7, 500, 0, SYN))
        self.server.handle(packet(40001, 7, 900, 0, SYN))
        self.assertEqual(len(self.server.connections), 2)

    def test_syn_to_closed_port_gets_rst(self):
        [raw] = self.server.handle(packet(40000, 81, 500, 0, SYN))
        _, rst = parse_reply(raw)
        self.assertEqual(rst["flags"], ["RST", "ACK"])
        self.assertEqual((rst["seq"], rst["ack"]), (0, 501))  # acknowledges the SYN
        self.assertEqual((rst["src_port"], rst["dst_port"]), (81, 40000))
        self.assertEqual(len(self.server.connections), 0)

    def test_ack_for_unknown_connection_gets_rst(self):
        [raw] = self.server.handle(packet(40000, 7, 500, 12345, ACK))
        _, rst = parse_reply(raw)
        self.assertEqual(rst["flags"], ["RST"])
        self.assertEqual(rst["seq"], 12345)  # taken from the ACK number of the segment we answer

    def test_rst_is_never_answered_with_a_rst(self):
        self.assertEqual(self.server.handle(packet(40000, 81, 500, 0, RST)), [])
        self.assertEqual(self.server.handle(packet(40000, 7, 500, 0, RST)), [])

    def test_corrupted_segment_is_ignored(self):
        raw = bytearray(packet(40000, 7, 500, 0, SYN))
        raw[-1] ^= 0xFF
        self.assertEqual(self.server.handle(bytes(raw)), [])
        self.assertEqual(len(self.server.connections), 0)

    def test_other_hosts_and_garbage_are_ignored(self):
        self.assertEqual(self.server.handle(packet(40000, 7, 500, 0, SYN, dst="10.0.0.3")), [])
        self.assertEqual(self.server.handle(b"\x00\x01"), [])

    def test_state_changes_are_logged(self):
        lines = []
        server = TcpServer(log=lines.append)
        server.handle(packet(40000, 7, 500, 0, SYN))
        self.assertEqual(len(lines), 1)
        self.assertIn("LISTEN -> SYN_RECEIVED", lines[0])


if __name__ == "__main__":
    unittest.main()
