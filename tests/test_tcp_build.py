import unittest

from stack.tcp import build_tcp, parse_tcp

A, B = "10.0.0.2", "10.0.0.1"


class TestBuildTCP(unittest.TestCase):
    def test_known_answer_syn_ack_from_scapy(self):
        # produced independently with Scapy: 10.0.0.2:7 -> 10.0.0.1:40000, SYN+ACK, seq 1000, ack 501
        expected = bytes.fromhex("00079c40000003e8000001f55012fffff9ab0000")
        self.assertEqual(build_tcp(A, B, 7, 40000, 1000, 501, {"SYN", "ACK"}), expected)

    def test_known_answer_with_data_from_scapy(self):
        expected = bytes.fromhex("00079c40000003e9000001fa5018ffffb5c8000068656c6c6f")
        self.assertEqual(
            build_tcp(A, B, 7, 40000, 1001, 506, {"PSH", "ACK"}, b"hello"), expected)

    def test_roundtrip(self):
        tcp = parse_tcp(build_tcp(A, B, 7, 40000, 1000, 501, {"FIN", "ACK"}), A, B)
        self.assertEqual((tcp["src_port"], tcp["dst_port"]), (7, 40000))
        self.assertEqual((tcp["seq"], tcp["ack"]), (1000, 501))
        self.assertEqual(tcp["flags"], ["FIN", "ACK"])
        self.assertTrue(tcp["checksum_ok"])

    def test_odd_length_payload(self):
        tcp = parse_tcp(build_tcp(A, B, 7, 9, 1, 1, {"ACK"}, b"abc"), A, B)
        self.assertEqual(tcp["payload"], b"abc")
        self.assertTrue(tcp["checksum_ok"])

    def test_checksum_depends_on_the_ip_addresses(self):
        segment = build_tcp(A, B, 7, 40000, 1, 1, {"ACK"})
        self.assertFalse(parse_tcp(segment, A, "10.0.0.99")["checksum_ok"])


if __name__ == "__main__":
    unittest.main()
