"""Temporary read-only instruction experiment. Never touches hardware or images."""
from pathlib import Path
from struct import pack
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from check_integrity import Mouse, RadioSink, record, expanded, load_code, local, read_part
from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB


def thumb_b32(address, target):
    displacement = target - (address + 4)
    if displacement & 1 or not -(1 << 24) <= displacement < (1 << 24):
        raise ValueError("branch range")
    n = displacement & ((1 << 25) - 1)
    s, i1, i2 = (n >> 24) & 1, (n >> 23) & 1, (n >> 22) & 1
    a = 0xF000 | s << 10 | (n >> 12) & 0x3FF
    b = 0x9000 | (1 ^ i1 ^ s) << 13 | (1 ^ i2 ^ s) << 11 | (n >> 1) & 0x7FF
    return pack("<HH", a, b)


def patched(blob):
    result = bytearray(blob)
    for address, expected, replacement in (
        (0x20D5E, bytes.fromhex("40f35681"), thumb_b32(0x20D5E, 0x2100E)),
        (0x21022, bytes.fromhex("5bdd"), bytes.fromhex("5be0")),
    ):
        offset = address - 0x1F000
        if result[offset:offset + len(expected)] != expected:
            raise ValueError("pinned original bytes changed")
        result[offset:offset + len(expected)] = replacement
        decoded = list(Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB).disasm(replacement, address))
        print(hex(address), expected.hex(), replacement.hex(), [(i.mnemonic, i.op_str) for i in decoded])
    return bytes(result)


if __name__ == "__main__":
    _, packages, _ = local()
    mouse = patched(read_part(packages["mouse"], "mouse", 0)[0])
    receiver = read_part(packages["receiver"], "receiver", 0)[0]
    code = load_code()
    for hz in (1000, 2000, 4000, 8000):
        for triple in (False, True) if hz == 8000 else (False,):
            rows = []
            for i in range(160):
                if i % 7 == 0:
                    row = record(100, -42, wheel=(-1) ** i)
                elif i % 11 == 0:
                    row = record(10, 5, pan=(-1) ** i)
                else:
                    row = record(32767 if i % 3 else -32768, i, (i // 5) % 32,
                                 second=(5, -7) if i % 5 == 1 else None)
                rows.append(row)
            vm, sink = Mouse(mouse, code), RadioSink(receiver)
            vm.start(rows, hz, 641, seq=12, triple=triple)
            sink.setup()
            actual, groups, cursor = [], [], 0
            while cursor < len(rows):
                n, payload, why = vm.send(False)
                if n != 1:
                    raise ValueError("FIFO packer consumed more than one source record")
                actual.extend(sink.accept(payload))
                groups.append(len(payload))
                cursor += n
            if actual != expanded(rows):
                for i, (a, b) in enumerate(zip(actual, expanded(rows))):
                    if a != b:
                        print("DIFF", i, a, b)
                        break
                raise ValueError("decoded reports differ from original records")
            print("PASS", hz, triple, "source", len(rows), "decoded", len(actual), "bytes", sorted(set(groups)))
