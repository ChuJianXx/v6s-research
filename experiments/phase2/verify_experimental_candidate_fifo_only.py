"""Rebuild and validate the FIFO-only candidate, without completion wake."""
import json
import struct
import subprocess
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"tools")); sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify_v6s import check,local,read_part,sha
from patches import apply_private

def main():
    _,manifest,_=local(); original=(ROOT/"v6s_ms_v21_21_merge.bin").read_bytes()
    source,_=read_part(manifest["mouse"],"mouse",0)
    part,meta=apply_private(source,"mouse_nordic",completion_wake=False)
    offset,size,_,version=struct.unpack_from(">4I",original,32)
    check((offset,size,version)==(0x80,len(source),21),"published slot layout")
    expected=bytearray(original); expected[offset:offset+size]=part
    struct.pack_into(">I",expected,40,sum(part)); expected=bytes(expected)
    target=Path(__file__).resolve().parent/"candidate-v21.21-mouse-fifo-only-experimental.bin"
    candidate=target.read_bytes(); check(candidate==expected,"FIFO-only candidate differs")
    check(sha(candidate)=="1c7f11e1eddd5c353b3388c3135b264a4372296cd58f230a81859b91369ef15a","candidate digest")
    check(sha(candidate[0x80000:])==sha(original[0x80000:]),"CH564 changed")
    node=subprocess.run(["node","--input-type=module","-e",r'''
import {readFileSync} from "node:fs"; import {createV6SDriver} from "./offline/generated/driver.mjs";
const d=createV6SDriver(),b=Uint8Array.from(readFileSync(process.argv[1]));const p=await d.parse(b,"mouse","candidate.bin",false);
if(p.version!=="21.21"||p.official!==false)process.exit(2);console.log(JSON.stringify({version:p.version,official:p.official,bytes:p.bytes}));
''',str(target)],cwd=ROOT,capture_output=True,text=True,check=True)
    parsed=json.loads(node.stdout); check(parsed["official"] is False,"official classification")
    report=json.loads(target.with_suffix(".json").read_bytes())
    check(report["candidate_sha256"]==sha(candidate) and report["edits"]==meta["edits"],"metadata")
    print(json.dumps({"candidate":str(target),"sha256":sha(candidate),"driver_parse":parsed,
                      "edits":meta["edits"]},ensure_ascii=False,indent=2))

if __name__=="__main__": main()
