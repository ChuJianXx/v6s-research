"""Rebuild one of the isolated offline experiment functions with Zig 0.14.1."""
from pathlib import Path
import json
import subprocess
import tempfile

from verify_v6s import ROOT, check, sha

SOURCE = ROOT / "lab" / "motion_budget.c"
OBJECT = ROOT / "lab" / "motion_thumb.json"
FLAGS = ["-target", "thumb-freestanding-eabi", "-mcpu=cortex_m33", "-Os",
         "-ffreestanding", "-fno-stack-protector", "-fno-unwind-tables", "-c"]


def source_hash(source=SOURCE):
    return sha(source.read_bytes().replace(b"\r\n", b"\n"))


def compile_text(zig, source=SOURCE, symbol="split_when_busy"):
    from elftools.elf.elffile import ELFFile
    version = subprocess.check_output([zig, "version"], text=True).strip()
    check(version == "0.14.1", "expected Zig 0.14.1")
    with tempfile.TemporaryDirectory(prefix="v6s-lab-") as folder:
        out = Path(folder) / "motion.o"
        subprocess.run([zig, "cc", *FLAGS, str(source), "-o", str(out)], check=True)
        with out.open("rb") as f:
            elf = ELFFile(f)
            check(elf["e_machine"] == "EM_ARM" and elf.little_endian, "ARM ELF expected")
            symbols = elf.get_section_by_name(".symtab")
            fn, = symbols.get_symbol_by_name(symbol)
            text = elf.get_section(fn["st_shndx"])
            check(fn["st_value"] == 1 and fn["st_size"] == text.data_size, "single Thumb function")
            for s in elf.iter_sections():
                if s["sh_type"] in ("SHT_REL", "SHT_RELA"):
                    check(s["sh_info"] != fn["st_shndx"], "unexpected text relocation")
            return text.data()


def packaged_text(source=SOURCE, fixture=OBJECT):
    # These bytes are a standalone callback with simulated arguments, not a device image.
    obj = json.loads(fixture.read_text(encoding="utf8"))
    check(obj["source_sha256_lf"] == source_hash(source), "candidate C source changed")
    code = bytes.fromhex(obj["thumb_hex"])
    cap = 1024 if source.name == "paired_prefix.c" else 512
    check(0 < len(code) <= cap and len(code) % 2 == 0 and sha(code) == obj["text_sha256"],
          "candidate text mismatch")
    return code


def main():
    import argparse
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("zig", help="path to Zig 0.14.1")
    cli.add_argument("--create", action="store_true", help="create the initial offline test fixture")
    kind = cli.add_mutually_exclusive_group()
    kind.add_argument("--deadline", action="store_true", help="build the isolated deadline worker")
    kind.add_argument("--sync", action="store_true", help="build the virtual sensor phase controller")
    kind.add_argument("--slot", action="store_true", help="build the serialized slot test")
    kind.add_argument("--paired", action="store_true", help="build the optional two-subgroup planner")
    args = cli.parse_args()
    source, fixture, symbol = SOURCE, OBJECT, "split_when_busy"
    if args.deadline:
        source, fixture, symbol = SOURCE.with_name("motion_deadline.c"), OBJECT.with_name("deadline_thumb.json"), "service_motion"
    if args.sync:
        source, fixture, symbol = SOURCE.with_name("frame_sync.c"), OBJECT.with_name("sync_thumb.json"), "frame_step"
    if args.slot:
        source, fixture, symbol = SOURCE.with_name("slot_read.c"), OBJECT.with_name("slot_thumb.json"), "slot_read"
    if args.paired:
        source, fixture, symbol = SOURCE.with_name("paired_prefix.c"), OBJECT.with_name("paired_thumb.json"), "try_pair"
    code = compile_text(args.zig,source,symbol)
    if args.create:
        obj = dict(scope="Emulator-only callback. Does not contain original firmware or a loader.",
                   compiler="zig cc 0.14.1", flags=FLAGS, source_sha256_lf=source_hash(source),
                   text_sha256=sha(code), thumb_hex=code.hex())
        with fixture.open("x", encoding="utf8") as f:
            f.write(json.dumps(obj, indent=2) + "\n")
    check(code == packaged_text(source,fixture), "compiled code differs from the recorded fixture")
    print(f"Reproduced {len(code)} bytes of isolated Thumb code, SHA-256 {sha(code)}")


if __name__ == "__main__":
    main()
