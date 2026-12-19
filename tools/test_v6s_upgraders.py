"""Bounded parser tests. These tests fabricate bytes and never emulate or call hardware."""
import struct
import unittest

from analyze_v6s_upgraders import parse_package


def make_section(rid, next_offset=0, version=0x0507, chip=b"CX364", b0_rid=None):
    header = bytearray(720)
    struct.pack_into("<I", header, 4, 720)
    struct.pack_into("<I", header, 8, 1)
    struct.pack_into("<I", header, 12, next_offset)
    struct.pack_into("<I", header, 16, version)
    header[23:23 + len(b"ComUsbUpgradeFile")] = b"ComUsbUpgradeFile"
    header[87:87 + len(chip)] = chip
    struct.pack_into("<H", header, 407, 17)
    struct.pack_into("<H", header, 471, 49)
    struct.pack_into("<H", header, 535, 49)
    report = bytearray(17)
    report[0:2] = bytes((8, 13))
    report[3:5] = bytes((3, rid))
    report[5] = rid
    report[16] = 1
    b0 = bytearray(49)
    b0[0:2] = bytes((rid, 176))
    b1 = bytearray(49)
    b1[0:2] = bytes((rid if b0_rid is None else b0_rid, 177))
    header[409:426] = report
    header[473:522] = b0
    header[537:586] = b1
    checksum = (0x55555555 - sum(header[8:])) & 0xFFFFFFFF
    struct.pack_into("<I", header, 0, checksum)
    return bytes(header) + bytes(8192 - 720) + b"\x42"


def make_package():
    first_offset = 8192 + 1
    first = bytearray(make_section(6, first_offset, 0x0507, b"CX364"))
    second = make_section(9, 0, 0x0507, b"NRF54L15_8K")
    return bytes(first) + second


class ContainerTests(unittest.TestCase):
    def test_mouse_receiver_shape(self):
        sections = parse_package(make_package())
        self.assertEqual([s["rid"] for s in sections], [6, 9])
        self.assertEqual([s["chip"] for s in sections], ["CX364", "NRF54L15_8K"])
        self.assertEqual(sections[0]["firmware_size"], 1)
        self.assertEqual(sections[1]["file_offset"], "0x2001")
        self.assertEqual(sections[0]["b1_data_capacity"], 32)

    def test_truncated_header_and_payload_rejected(self):
        for malformed in (b"\0" * 700, make_package()[:-1]):
            with self.assertRaises(ValueError):
                parse_package(malformed)

    def test_header_checksum_rejected(self):
        data = bytearray(make_package())
        data[100] ^= 1
        with self.assertRaises(ValueError):
            parse_package(data)

    def test_overlap_and_invalid_next_address_rejected(self):
        data = bytearray(make_package())
        struct.pack_into("<I", data, 12, 8192)
        checksum = (0x55555555 - sum(data[8:720])) & 0xFFFFFFFF
        struct.pack_into("<I", data, 0, checksum)
        with self.assertRaises(ValueError):
            parse_package(data)

    def test_b0_b1_rid_mismatch_rejected(self):
        first_offset = 8193
        first = make_section(6, first_offset, b0_rid=7)
        second = make_section(9, 0)
        with self.assertRaises(ValueError):
            parse_package(first + second)


if __name__ == "__main__":
    unittest.main()
