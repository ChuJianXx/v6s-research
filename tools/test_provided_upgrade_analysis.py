"""Hardware-free regression tests for the new static analysis helpers."""
import struct
import unittest
import zlib
from analyze_provided_upgraders import carchive, old_header, packet, packet_model_checks, MAGIC


class InspectionTests(unittest.TestCase):
    @staticmethod
    def archive(name="sample", body=b"inert sample", declared=None):
        packed = zlib.compress(body)
        label = name.encode() + b"\0"
        toc = struct.pack("!IIIIBc", 18 + len(label), 0, len(packed),
                          len(body) if declared is None else declared, 1, b"b") + label
        cookie = struct.pack("!8sIIII64s", MAGIC, len(packed) + len(toc) + 88,
                             len(packed), len(toc), 308, b"python38.dll")
        return b"MZ" + packed + toc + cookie

    def test_valid_archive_and_unsafe_names(self):
        index, contents = carchive(self.archive())
        self.assertEqual(contents, {"sample": b"inert sample"})
        self.assertEqual(index["python_version"], 308)
        for name in ("../sample", "C:/sample", "/sample", ""):
            with self.assertRaises(ValueError):
                carchive(self.archive(name=name))

    def test_wrong_compressed_length_rejected(self):
        for length in (1, 20):
            with self.assertRaises(ValueError):
                carchive(self.archive(declared=length))

    def test_bad_archive_rejected(self):
        for bad in (b"", b"MZ" + MAGIC, b"MZ" + bytes(128)):
            with self.assertRaises(ValueError):
                carchive(bad)

    def test_packet_fields_and_bounds(self):
        data = bytes(range(57))
        p = packet(136, 2733, data)
        self.assertEqual(p[:5], bytes((8, 136, 173, 10, 57)))
        self.assertEqual(p[5:62], data)
        self.assertEqual(p[62], 0)
        self.assertEqual(p[63], sum(p[:63]) & 255)
        for command, index, payload in ((256, 0, b""), (136, 65536, b""), (136, 0, bytes(58))):
            with self.assertRaises(ValueError):
                packet(command, index, payload)

    def test_partition_has_no_hardware(self):
        report = packet_model_checks(bytes(range(256)) * 3)
        self.assertEqual(report["packet_cases"], 108)
        self.assertEqual(report["device_commands_sent"], 0)
        self.assertEqual(report["chunks"], 14)
        self.assertEqual(report["last_chunk_bytes"], 27)

    def test_old_header_rejects_wrong_size_and_checksum(self):
        data = bytearray(8193)
        data[23:40] = b"ComUsbUpgradeFile"
        struct.pack_into("<4I", data, 0, 0x55555555, 720, 1, 0)
        with self.assertRaises(ValueError):
            old_header(data)
        with self.assertRaises(ValueError):
            old_header(data[:-1])

    def test_valid_old_header_is_only_a_format_check(self):
        data = bytearray(8193)
        data[23:40] = b"ComUsbUpgradeFile"
        struct.pack_into("<4I", data, 0, 0, 720, 1, 0)
        struct.pack_into("<I", data, 0, 0x55555555 - sum(data[8:720]))
        result = old_header(data)
        self.assertEqual(result["payload_bytes"], 1)
        self.assertEqual(result["payload_offset"], 8192)


if __name__ == "__main__":
    unittest.main()
