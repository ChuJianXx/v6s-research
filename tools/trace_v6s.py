"""Print selected instruction ranges from the pinned release. Requires capstone==5.0.6.

Addresses are inferred runtime addresses, not offsets in a flashable image.
For WCH, decode the selected Xwchc loads/stores and mark other unknowns.
"""
from capstone import (Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS,
                      CS_ARCH_RISCV, CS_MODE_RISCV32, CS_MODE_RISCVC)
from struct import unpack_from
from verify_v6s import local, read_part
from xwchc import decode as decode_xwchc, check_encoding

NORDIC, CH564 = 0x1F000, 0xB000
RANGES = {
    ("mouse", 0): [
        (0x21C70, 0x21C7C, "timer argument"),
        (0x22BC4, 0x22BD8, "tick and mode check"),
        (0x2066C, 0x20688, "wireless wake"),
        (0x20838, 0x20874, "take, submit, check and clear tick"),
        (0x208DE, 0x20926, "motion collection"),
        (0x320DE, 0x320F4, "bounded semaphore give"),
        (0x320F8, 0x32132, "semaphore take"),
        (0x2026C, 0x202E2, "TX callbacks"),
        (0x229A4, 0x229C8, "mode strings"),
        (0x21CD4, 0x21D2E, "report period divider"),
    ],
    ("receiver", 0): [
        (0x1FF08, 0x1FF22, "rate and performance"),
        (0x1FC3E, 0x1FC50, "fast switching branch"),
        (0x22644, 0x2264C, "tick"),
        (0x22650, 0x2267E, "timer configuration"),
        (0x22696, 0x226B2, "timer period"),
        (0x1FFD0, 0x1FFE2, "foreground tick consumption"),
        (0x1FE5A, 0x1FE6A, "motion queue"),
        (0x227A0, 0x227BE, "queue init"),
        (0x20614, 0x2062E, "depth signal"),
        (0x2092C, 0x20976, "motion paths"),
        (0x20754, 0x207A0, "split loop"),
        (0x2D2A6, 0x2D2F0, "depth, full, push"),
        (0x22364, 0x2240E, "check, pop, SPI, response"),
        (0x2241C, 0x2242C, "gated branch"),
        (0x22140, 0x2214A, "A3 dispatch"),
        (0x225D2, 0x22600, "A3 hysteresis"),
        (0x224D8, 0x224DC, "store state"),
        (0x1FD46, 0x1FD70, "link loss counter"),
    ],
    ("receiver", 1): [
        (0xD5CE, 0xD5EA, "CH queue init"),
        (0xE512, 0xE51E, "CH queue fields"),
        (0xDBF4, 0xDC22, "SPI receive counters and enqueue"),
        (0xE5BC, 0xE5D8, "CH queue occupancy and full"),
        (0xDFC8, 0xDFF2, "status field"),
        (0xDA20, 0xDA9A, "reset, count while EP2 busy, set next limit"),
        (0xE1D8, 0xE1F2, "pending and EP2 gate"),
        (0xE352, 0xE400, "peek, state-byte check, accumulation and pop limit"),
        (0xE6BC, 0xE6CC, "submit cooldown"),
        (0xE9B0, 0xE9C6, "transfer branch"),
        (0xF1F0, 0xF204, "endpoint selection"),
        (0xF352, 0xF37E, "EP2 completion"),
        (0xF448, 0xF452, "0x20 event"),
        (0xE47C, 0xE492, "report length"),
        (0xE2C8, 0xE2E4, "endpoint submit and counter"),
    ],
}


def main():
    check_encoding()
    _, binaries, _ = local()
    arm = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    rv = Cs(CS_ARCH_RISCV, CS_MODE_RISCV32 | CS_MODE_RISCVC)
    for (role, slot), windows in RANGES.items():
        blob, info = read_part(binaries[role], role, slot)
        base, arch = (NORDIC, arm) if slot == 0 else (CH564, rv)
        print(role, info["chip"], info["sha256"])
        for lo, hi, desc in windows:
            print(f"\n[{desc}] file +{int(info['offset'],16)+lo-base:#x}")
            pc = lo
            while pc < hi:
                pos = pc-base
                item = next(arch.disasm_lite(blob[pos:pos+4], pc, 1), None)
                ext = decode_xwchc(unpack_from("<H", blob, pos)[0]) if slot else None
                if ext:
                    size = 2
                    op, args = ext.assembly()
                elif not item or (slot and item[2].startswith("c.f")):
                    size, op, args = 2, ".hword", "(undecoded / vendor extension)"
                else:
                    _, size, op, args = item
                    if not slot and op in ("ldr", "ldr.w") and "[pc, #" in args:
                        pool = ((pc + 4) & ~3) + int(args.split("#")[1].split("]")[0], 0)
                        value = unpack_from("<I", blob, pool-base)[0]
                        args += f"   [{pool:#x}] = {value:#x}"
                    if slot and op in ("jal", "j", "c.j", "c.jal", "c.beqz", "c.bnez", "bne", "beq",
                                       "beqz", "bnez", "bltu", "bgeu"):
                        args += f"   => {pc + int(args.split(',')[-1],0):#x}"
                print(f"{pc:08x}  {blob[pos:pos+size].hex():8}  {op:9} {args}")
                pc += size
    mouse, _ = read_part(binaries["mouse"], "mouse", 0)
    divs = list(mouse[0x3A34F-NORDIC:0x3A356-NORDIC])
    print("\nMouse timer dividers", divs, "Nominal Hz", [8000//d for d in divs])


if __name__ == "__main__":
    main()
