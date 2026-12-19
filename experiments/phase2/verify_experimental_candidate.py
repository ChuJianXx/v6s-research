"""Rebuild and validate the isolated FIFO + completion-wake mouse candidate.

No HID access, device writes, boot commands, or flash operations are performed.
"""
import json
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from verify_v6s import check, local, read_part, sha
from patches import apply_private


def main():
    _, packages, _ = local()
    official = (ROOT / "v6s_ms_v21_21_merge.bin").read_bytes()
    source, _ = read_part(packages["mouse"], "mouse", 0)
    modified, patch = apply_private(source, "mouse_nordic", completion_wake=True)
    offset, size, _, version = struct.unpack_from(">4I", official, 32)
    check((offset, size, version) == (0x80, len(source), 21), "published slot layout")
    expected = bytearray(official)
    expected[offset:offset + size] = modified
    struct.pack_into(">I", expected, 40, sum(modified))
    expected = bytes(expected)

    target = Path(__file__).resolve().parent / "candidate-v21.21-mouse-fifo-wake-experimental.bin"
    report_path = target.with_suffix(".json")
    candidate = target.read_bytes()
    check(candidate == expected, "candidate differs from reproducible edits")
    check(struct.unpack_from(">I", candidate, 40)[0] == sum(candidate[offset:offset + size]),
          "candidate outer checksum")
    check(sha(candidate[0x80000:]) == sha(official[0x80000:]), "CH564 changed")
    check(sha(candidate) == "d5be3c2d984f81421583164689118040b1b462f067555a9613fd50d1a24c3438",
          "candidate SHA-256 changed")

    # Parse the exact candidate through the offline S-Center driver adapter.
    node = subprocess.run(["node", "--input-type=module", "-e", r'''
import {readFileSync} from "node:fs";
import {createV6SDriver} from "./offline/generated/driver.mjs";
const driver=createV6SDriver();
const bytes=Uint8Array.from(readFileSync(process.argv[1]));
const pkg=await driver.parse(bytes,"mouse","candidate.bin",false);
if(pkg.version!=="21.21" || pkg.official!==false || pkg.image.parts.length!==2) process.exit(2);
console.log(JSON.stringify({version:pkg.version,official:pkg.official,bytes:pkg.bytes,
  slots:pkg.image.parts.map(p=>({slot:p.slot,version:p.version,size:p.size,checksum:p.checksum}))}));
''', str(target)], cwd=ROOT, capture_output=True, text=True, check=True)
    parsed = json.loads(node.stdout)
    check(parsed["version"] == "21.21" and parsed["official"] is False, "candidate classification")
    check(report_path.exists(), "candidate report missing")
    report = json.loads(report_path.read_bytes())
    check(report["candidate_sha256"] == sha(candidate) and report["edits"] == patch["edits"],
          "candidate metadata mismatch")
    print(json.dumps({"candidate": str(target), "sha256": sha(candidate),
                      "official": parsed["official"], "driver_parse": parsed,
                      "scope": report["scope"]}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
