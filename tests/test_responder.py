import unittest

from responder import handle
from stack.icmp import parse_icmp
from stack.ipv4 import build_ipv4, parse_ipv4
from tests.helpers import echo_request


def ping_packet(dst="10.0.0.2", icmp=None):
    return build_ipv4("10.0.0.1", dst, 1, icmp or echo_request(1, 1, b"data"))


class TestResponder(unittest.TestCase):
    def test_answers_ping_addressed_to_us(self):
        ip = parse_ipv4(handle(ping_packet()))
        self.assertEqual((ip["src"], ip["dst"]), ("10.0.0.2", "10.0.0.1"))
        self.assertTrue(ip["checksum_ok"])
        reply = parse_icmp(ip["payload"])
        self.assertEqual((reply["type"], reply["id"], reply["seq"]), (0, 1, 1))

    def test_ignores_ping_to_other_hosts(self):
        self.assertIsNone(handle(ping_packet(dst="10.0.0.3")))

    def test_ignores_corrupted_icmp(self):
        bad = bytearray(echo_request(1, 1, b"data"))
        bad[-1] ^= 0xFF
        self.assertIsNone(handle(ping_packet(icmp=bytes(bad))))

    def test_ignores_non_icmp_traffic(self):
        self.assertIsNone(handle(build_ipv4("10.0.0.1", "10.0.0.2", 17, b"\x00" * 8)))

    def test_ignores_garbage(self):
        self.assertIsNone(handle(b"\x00\x01"))


if __name__ == "__main__":
    unittest.main()
