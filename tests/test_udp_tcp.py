import unittest

from stack.tcp import parse_tcp
from stack.udp import parse_udp
from tests.helpers import DST, SRC, tcp_segment, udp_datagram


class TestUDP(unittest.TestCase):
    def test_parse(self):
        udp = parse_udp(udp_datagram(43210, 5000, b"hello\n"), SRC, DST)
        self.assertEqual((udp["src_port"], udp["dst_port"]), (43210, 5000))
        self.assertEqual(udp["payload"], b"hello\n")
        self.assertTrue(udp["checksum_ok"])


class TestTCP(unittest.TestCase):
    def test_syn(self):
        tcp = parse_tcp(tcp_segment(51234, 80, 1000, 0, 0x02), SRC, DST)
        self.assertEqual(tcp["flags"], ["SYN"])
        self.assertEqual((tcp["seq"], tcp["ack"]), (1000, 0))
        self.assertTrue(tcp["checksum_ok"])

    def test_corrupted_payload_is_detected(self):
        segment = bytearray(tcp_segment(1, 2, 0, 0, 0x18, b"data"))
        segment[-1] ^= 0xFF
        self.assertFalse(parse_tcp(bytes(segment), SRC, DST)["checksum_ok"])

    def test_checksum_depends_on_the_ip_addresses(self):
        # the pseudo header at work: same bytes, different IPs, checksum fails
        segment = tcp_segment(1, 2, 0, 0, 0x02)
        self.assertFalse(parse_tcp(segment, SRC, "10.0.0.99")["checksum_ok"])


if __name__ == "__main__":
    unittest.main()
