"""Reproduce the four isolated arithmetic/queue callbacks. No image builder."""
import argparse
from pathlib import Path
import subprocess
import tempfile
import json
from build_motion import source_hash
from verify_v6s import ROOT, check, sha

SOURCE = ROOT / "lab/motion_integrity.c"
FIXTURE = ROOT / "lab/integrity_code.json"
TARGETS = {
    "thumb": ("thumb-freestanding-eabi","cortex_m33","EM_ARM",
              ("plan_prefix","scale_report","split_if_owned")),
    "rv32": ("riscv32-freestanding","generic_rv32+m+c","EM_RISCV",("separate_report",))
}
FLAGS=["-Os","-ffreestanding","-fno-stack-protector","-fno-unwind-tables","-ffunction-sections","-c"]


def compile_all(zig):
    from elftools.elf.elffile import ELFFile
    check(subprocess.check_output([zig,"version"],text=True).strip()=="0.14.1","use Zig 0.14.1")
    result={}
    with tempfile.TemporaryDirectory(prefix="v6s-integrity-") as temp:
        for arch,(target,cpu,machine,names) in TARGETS.items():
            output=Path(temp)/(arch+".o")
            subprocess.run([zig,"cc","-target",target,"-mcpu="+cpu,*FLAGS,
                            str(SOURCE),"-o",str(output)],check=True)
            with output.open("rb") as f:
                elf=ELFFile(f)
                check(elf["e_machine"]==machine and elf.little_endian,"wrong target")
                for name in names:
                    sym,=elf.get_section_by_name(".symtab").get_symbol_by_name(name)
                    index=sym["st_shndx"]
                    section=elf.get_section(index)
                    check(section.name==".text."+name and sym["st_value"]==int(arch=="thumb")
                          and section.data_size==sym["st_size"],"unexpected function layout")
                    for r in elf.iter_sections():
                        if r["sh_type"] in ("SHT_REL","SHT_RELA"):
                            check(r["sh_info"]!=index,"external call or unresolved relocation")
                    body=section.data()
                    result[name]=dict(arch=arch,sha256=sha(body),hex=body.hex())
    return dict(scope="Emulator-only callbacks, no device or boot code",zig="0.14.1",
                flags=FLAGS,source_sha256_lf=source_hash(SOURCE),functions=result)


def load_code():
    obj=json.loads(FIXTURE.read_bytes())
    check(obj["source_sha256_lf"]==source_hash(SOURCE),"candidate source differs")
    code={}
    for arch,(_,_,_,names) in TARGETS.items():
        for name in names:
            part=obj["functions"][name]
            data=bytes.fromhex(part["hex"])
            check(part["arch"]==arch and sha(data)==part["sha256"] and 0<len(data)<=2048
                  and len(data)%2==0,"unexpected fixture "+name)
            code[name]=data
    return code


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("zig")
    p.add_argument("--create",action="store_true",help="first creation only")
    p.add_argument("--refresh",action="store_true",help="replace emulator-only callback fixture after source review")
    args=p.parse_args()
    fresh=compile_all(args.zig)
    if args.create or args.refresh:
        if args.create and FIXTURE.exists():
            raise FileExistsError(FIXTURE)
        with FIXTURE.open("w" if args.refresh else "x",encoding="utf8",newline="\n") as f:
            f.write(json.dumps(fresh,indent=2)+"\n")
    check(json.loads(FIXTURE.read_bytes())==fresh,"compiler output differs")
    print("Reproduced isolated callbacks:",{name:len(b) for name,b in load_code().items()})
