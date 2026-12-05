import unittest

from stack.ipv4 import build_ipv4, parse_ipv4


class TestParse(unittest.TestCase):
    # a widely published example header: 192.168.0.1 -> 192.168.0.199, checksum b861
    HEADER = bytes.fromhex("4500007300004000" "4011b861" "c0a80001" "c0a800c7")

    def test_known_header(self):
        ip = parse_ipv4(self.HEADER + bytes(95))
        self.assertTrue(ip["checksum_ok"])
        self.assertEqual((ip["src"], ip["dst"]), ("192.168.0.1", "192.168.0.199"))
        self.assertEqual((ip["ttl"], ip["proto"]), (64, 17))

    def test_corruption_is_detected(self):
        packet = bytearray(self.HEADER + bytes(95))
        packet[8] ^= 0xFF  # change the TTL without fixing the checksum
        self.assertFalse(parse_ipv4(bytes(packet))["checksum_ok"])

    def test_header_with_options_uses_ihl(self):
        # IHL = 6 means a 24-byte header; the payload must start after byte 24
        header = bytearray(24)
        header[0] = 0x46
        header[2:4] = (24 + 3).to_bytes(2, "big")
        ip = parse_ipv4(bytes(header) + b"abc")
        self.assertEqual(ip["header_len"], 24)
        self.assertEqual(ip["payload"], b"abc")

    def test_too_short_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_ipv4(b"\x45\x00")


class TestBuild(unittest.TestCase):
    def test_roundtrip(self):
        ip = parse_ipv4(build_ipv4("10.0.0.2", "10.0.0.1", 1, b"hello"))
        self.assertTrue(ip["checksum_ok"])
        self.assertEqual((ip["src"], ip["dst"], ip["proto"], ip["ttl"]),
                         ("10.0.0.2", "10.0.0.1", 1, 64))
        self.assertEqual(ip["total_len"], 25)
        self.assertEqual(ip["payload"], b"hello")


if __name__ == "__main__":
    unittest.main()
