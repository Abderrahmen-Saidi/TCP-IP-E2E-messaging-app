import unittest

from stack.checksum import internet_checksum


class TestChecksum(unittest.TestCase):
    def test_rfc1071_example(self):
        # known answer from RFC 1071, section 3
        self.assertEqual(internet_checksum(bytes.fromhex("0001f203f4f5f6f7")), 0x220D)

    def test_odd_length_is_padded_with_zero(self):
        self.assertEqual(internet_checksum(b"\x01"), internet_checksum(b"\x01\x00"))

    def test_data_plus_its_checksum_sums_to_zero(self):
        data = bytes.fromhex("12340f0f")
        full = data + internet_checksum(data).to_bytes(2, "big")
        self.assertEqual(internet_checksum(full), 0)


if __name__ == "__main__":
    unittest.main()
