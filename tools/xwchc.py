"""Subset of QingKe compressed memory instructions used by this release.

Encoding reference and test vectors: LLVM 89b97e94043b3a0d6e83d3607c00c14a089470c9,
RISCVInstrInfoXwch.td and llvm/test/MC/RISCV/xwchc-valid.s. Only for the
manually selected CH564 ranges, where these encodings overlap standard FP.
"""
from typing import NamedTuple


class Access(NamedTuple):
    store: bool
    width: int
    reg: int
    base: int
    offset: int

    def assembly(self):
        names = {2: "sp", 8: "s0", 9: "s1", **{10+i: f"a{i}" for i in range(6)}}
        op = ("sb" if self.store else "lbu") if self.width == 1 else ("sh" if self.store else "lhu")
        if self.base == 2:
            op += "sp"
        return "qk.c."+op, f"{names[self.reg]}, {self.offset}({names[self.base]})"


def decode(v):
    reg = 8 + ((v >> 2) & 7)
    if v & 0xF803 == 0x8000:
        # Only the byte stack forms are used in the motion loop.
        if v & 0x20:
            return None
        return Access(bool(v & 0x40), 1, reg, 2, (v >> 7) & 15)
    if v & 0x6001 != 0x2000:
        return None
    half = bool(v & 2)
    offset = ((v >> 4) & 6) | ((v >> 7) & 24)
    if v & 0x1000:
        offset |= 32 if half else 1
    return Access(bool(v & 0x8000), 2 if half else 1, reg, 8 + ((v >> 7) & 7), offset)


def check_encoding():
    # Basis vectors plus the two lookups around the report-state comparison.
    for bits, offset in [(0,0),(0x20,2),(0x40,4),(0x400,8),(0x800,16),(0x1000,1)]:
        for store in (False,True):
            value = bits | (0xA000 if store else 0x2000)
            if (decode(value) != Access(store,1,8,8,offset) or
                decode(value | 2) != Access(store,2,8,8,32 if offset == 1 else offset)):
                raise ValueError("Xwchc memory encoding mismatch")
    if (decode(0x8098) != Access(False,1,14,2,1) or
        decode(0x301C) != Access(False,1,15,8,1) or
        decode(0x23BC) != Access(False,1,15,15,2) or
        decode(0x2396) != Access(False,2,13,15,0)):
        raise ValueError("Xwchc register encoding mismatch")
