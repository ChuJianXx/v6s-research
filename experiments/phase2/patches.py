"""Pinned changes applied to private emulator memory, never to a firmware file.

The constants identify V21.21 only. They do not establish compatibility with a
connected mouse or a bootloader. No HID, device APIs or image writer exist here.
"""
from dataclasses import dataclass, asdict
from hashlib import sha256
from struct import pack

ARM_BASE = 0x1F000
CH_BASE = 0xB000
PINS = {
    "mouse_nordic": "26f150f4f90ea438f4d10b59300926ddaa838fe9cee7cdc9d01437df00e8f26a",
    "receiver_ch564": "4b0f75eb1429d40b7cebf2694908597c44013bae67f17e7826b5abe931c21bcb",
}


def thumb_b32(address, target):
    delta = target - address - 4
    if delta & 1 or not -(1 << 24) <= delta < (1 << 24):
        raise ValueError("Thumb branch is out of range or unaligned")
    value = delta & ((1 << 25) - 1)
    sign, i1, i2 = (value >> 24) & 1, (value >> 23) & 1, (value >> 22) & 1
    hi = 0xF000 | (sign << 10) | ((value >> 12) & 1023)
    lo = 0x9000 | ((1 ^ i1 ^ sign) << 13) | ((1 ^ i2 ^ sign) << 11) | ((value >> 1) & 2047)
    return pack("<HH", hi, lo)


@dataclass(frozen=True)
class Edit:
    address: int
    original: bytes
    candidate: bytes
    reason: str

    def describe(self, base):
        return dict(address=hex(self.address), part_offset=hex(self.address - base),
                    original=self.original.hex(), candidate=self.candidate.hex(), reason=self.reason)


MOUSE_FIFO = (
    Edit(0x20D5E, bytes.fromhex("40f35681"), thumb_b32(0x20D5E, 0x2100E),
         "Use the original low-depth initialization at every source depth"),
    Edit(0x21022, bytes.fromhex("5bdd"), bytes.fromhex("5be0"),
         "Always take the original one-record path, retaining six/ten-byte encoding"),
)
MOUSE_COMPLETION_WAKE = (
    Edit(0x202B0, bytes.fromhex("52d5"), bytes.fromhex("0ad5"),
         "Successful completion with cleared pending flag reaches the existing rate-gated semaphore give"),
    Edit(0x202B8, bytes.fromhex("4ee0"), bytes.fromhex("06e0"),
         "Successful completion after pending cleanup reaches the same semaphore give"),
)
CH_FIFO = (
    Edit(0xE3D8, bytes.fromhex("9e23"), bytes.fromhex("8547"),
         "One original queue item per USB submission, preserving original residual continuation"),
)


def apply_private(blob, kind, *, completion_wake=False):
    if kind not in PINS or sha256(blob).hexdigest() != PINS[kind]:
        raise ValueError("Input is not the pinned unmodified V21.21 part")
    base, edits = (ARM_BASE, MOUSE_FIFO) if kind == "mouse_nordic" else (CH_BASE, CH_FIFO)
    if completion_wake:
        if kind != "mouse_nordic":
            raise ValueError("Completion wake is a mouse-side experiment")
        edits += MOUSE_COMPLETION_WAKE
    result = bytearray(blob)
    covered = set()
    for edit in edits:
        at, width = edit.address - base, len(edit.original)
        if not 0 <= at <= len(result) - width or len(edit.candidate) != width:
            raise ValueError("Invalid edit bounds")
        if covered.intersection(range(at, at + width)):
            raise ValueError("Overlapping edits")
        if result[at:at + width] != edit.original:
            raise ValueError("Original instruction bytes changed")
        result[at:at + width] = edit.candidate
        covered.update(range(at, at + width))
    changed = {i for i, (old, new) in enumerate(zip(blob, result)) if old != new}
    if not changed <= covered or bytes(result) == blob:
        raise ValueError("Candidate changed bytes outside selected instructions")
    return bytes(result), dict(
        kind=kind, scope="Private emulator memory only. No boot or hardware compatibility claim.",
        input_sha256=PINS[kind], candidate_sha256=sha256(result).hexdigest(),
        edits=[e.describe(base) for e in edits], changed_byte_count=len(changed))
