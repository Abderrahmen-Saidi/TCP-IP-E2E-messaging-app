import unittest

from stack.icmp import parse_icmp
from stack.ipv4 import build_ipv4, parse_ipv4
from stack.udp import parse_udp
from tests.helpers import echo_request, udp_datagram
from udp_echo import handle, handle_udp


def udp_packet(dport=7, dst="10.0.0.2", payload=b"hello"):
    return build_ipv4("10.0.0.1", dst, 17, udp_datagram(40000, dport, payload))


class TestUDPEcho(unittest.TestCase):
    def test_echoes_payload_back_to_the_sender(self):
        ip = parse_ipv4(handle_udp(udp_packet(payload=b"hello")))
        self.assertEqual((ip["src"], ip["dst"], ip["proto"]), ("10.0.0.2", "10.0.0.1", 17))
        self.assertTrue(ip["checksum_ok"])
        udp = parse_udp(ip["payload"], ip["src"], ip["dst"])
        self.assertEqual((udp["src_port"], udp["dst_port"]), (7, 40000))
        self.assertEqual(udp["payload"], b"hello")
        self.assertTrue(udp["checksum_ok"])

    def test_ignores_other_ports(self):
        self.assertIsNone(handle_udp(udp_packet(dport=8080)))

    def test_ignores_other_hosts(self):
        self.assertIsNone(handle_udp(udp_packet(dst="10.0.0.3")))

    def test_ignores_corrupted_datagram(self):
        packet = bytearray(udp_packet())
        packet[-1] ^= 0xFF  # flip a payload byte, UDP checksum no longer matches
        self.assertIsNone(handle_udp(bytes(packet)))

    def test_ignores_non_udp_and_garbage(self):
        ping = build_ipv4("10.0.0.1", "10.0.0.2", 1, echo_request(1, 1, b"x"))
        self.assertIsNone(handle_udp(ping))
        self.assertIsNone(handle_udp(b"\x00\x01"))


class TestCombinedHandler(unittest.TestCase):
    def test_ping_still_works(self):
        ping = build_ipv4("10.0.0.1", "10.0.0.2", 1, echo_request(1, 1, b"data"))
        reply = parse_icmp(parse_ipv4(handle(ping))["payload"])
        self.assertEqual(reply["type"], 0)

    def test_udp_echo_works(self):
        self.assertIsNotNone(handle(udp_packet()))

    def test_other_traffic_is_ignored(self):
        self.assertIsNone(handle(udp_packet(dport=9999)))


if __name__ == "__main__":
    unittest.main()
