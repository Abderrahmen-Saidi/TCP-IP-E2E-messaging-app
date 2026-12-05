import unittest

from stack.icmp import make_echo_reply, parse_icmp
from tests.helpers import echo_request


class TestICMP(unittest.TestCase):
    def test_parse_echo_request(self):
        msg = parse_icmp(echo_request(0x1234, 7, b"abcd"))
        self.assertEqual((msg["type"], msg["id"], msg["seq"]), (8, 0x1234, 7))
        self.assertTrue(msg["checksum_ok"])

    def test_reply_keeps_fields_and_changes_type(self):
        reply = parse_icmp(make_echo_reply(echo_request(0x1234, 7, b"abcdefgh")))
        self.assertEqual(reply["type"], 0)
        self.assertEqual((reply["id"], reply["seq"]), (0x1234, 7))
        self.assertEqual(reply["payload"], b"abcdefgh")
        self.assertTrue(reply["checksum_ok"])

    def test_reply_works_with_odd_payload_length(self):
        reply = parse_icmp(make_echo_reply(echo_request(1, 1, b"abc")))
        self.assertTrue(reply["checksum_ok"])

    def test_only_echo_requests_are_answered(self):
        not_a_request = bytes([0]) + echo_request(1, 1, b"x")[1:]
        with self.assertRaises(ValueError):
            make_echo_reply(not_a_request)


if __name__ == "__main__":
    unittest.main()
