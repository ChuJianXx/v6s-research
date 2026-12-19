"""Offline regression checks on RAM copies only."""
import unittest
from verify_v6s import local, verify


class PackageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc, cls.data, cls.result = local()
        cls.ref = doc["release"]

    def test_pair(self):
        self.assertEqual(len(self.result["ch564_differing_offsets_in_part"]), 17)
        self.assertEqual(self.result["packages"]["receiver"]["usb_id"], "395A:000C")
        self.assertEqual(self.result["packages"]["mouse"]["usb_id"], "395A:000B")

    def test_wrong_role(self):
        with self.assertRaisesRegex(ValueError, "header"):
            verify(self.data["receiver"], "mouse", self.ref["mouse"])

    def test_short(self):
        with self.assertRaisesRegex(ValueError, "length"):
            verify(self.data["mouse"][:-1], "mouse", self.ref["mouse"])

    def test_changed_payload_or_padding(self):
        for offset, case in [(0x80, "slot 0"), (0x80100, "slot 1"), (0x40000, "gap")]:
            with self.subTest(offset=offset):
                data = bytearray(self.data["receiver"])
                data[offset] ^= 1
                with self.assertRaisesRegex(ValueError, case):
                    verify(bytes(data), "receiver", self.ref["receiver"])

    def test_same_checksum_different_sha(self):
        data = bytearray(self.data["mouse"])
        data[0x80] -= 1
        data[0x82] += 1
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            verify(bytes(data), "mouse", self.ref["mouse"])


if __name__ == "__main__":
    unittest.main()
