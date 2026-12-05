import unittest

from stack.udp import build_udp, parse_udp

A, B = "10.0.0.2", "10.0.0.1"


class TestBuildUDP(unittest.TestCase):
    def test_known_answer_from_scapy(self):
        # produced independently with Scapy: 10.0.0.2:7 -> 10.0.0.1:40000, payload "hello"
        expected = bytes.fromhex("00079c40000d0bb868656c6c6f")
        self.assertEqual(build_udp(A, B, 7, 40000, b"hello"), expected)

    def test_roundtrip(self):
        udp = parse_udp(build_udp(A, B, 7, 40000, b"hello"), A, B)
        self.assertEqual((udp["src_port"], udp["dst_port"]), (7, 40000))
        self.assertEqual(udp["payload"], b"hello")
        self.assertTrue(udp["checksum_ok"])

    def test_length_field_counts_header_and_payload(self):
        self.assertEqual(build_udp(A, B, 1, 2, b"abc")[4:6], (8 + 3).to_bytes(2, "big"))

    def test_empty_and_odd_length_payloads(self):
        for payload in (b"", b"a", b"abc"):
            udp = parse_udp(build_udp(A, B, 7, 9, payload), A, B)
            self.assertTrue(udp["checksum_ok"])
            self.assertEqual(udp["payload"], payload)

    def test_checksum_depends_on_the_ip_addresses(self):
        datagram = build_udp(A, B, 7, 40000, b"hello")
        self.assertFalse(parse_udp(datagram, A, "10.0.0.99")["checksum_ok"])

    def test_computed_zero_checksum_is_sent_as_ffff(self):
        # with these ports, IPs and this payload the real checksum works out to 0,
        # and UDP says 0 means "no checksum", so it must be transmitted as 0xFFFF
        datagram = build_udp(A, B, 7, 40000, bytes.fromhex("4f90"))
        self.assertEqual(datagram[6:8], b"\xff\xff")
        self.assertTrue(parse_udp(datagram, A, B)["checksum_ok"])


if __name__ == "__main__":
    unittest.main()
