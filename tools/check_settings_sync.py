"""Replay non-upgrade settings in the V21.21 mouse's actual Thumb dispatcher.

No device access. The browser protocol module runs in Node with an in-memory
transport. External peripheral operations are intercepted before they can run.
"""
from pathlib import Path
from struct import pack, unpack_from
import json
import subprocess

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_LR)
from verify_v6s import ROOT, check, local, read_part, sha

BASE = 0x1F000
RAM = 0x20000000
INBOX = RAM + 0xF200
OUT = RAM + 0xE106
STAGE = RAM + 0xE14D
SP = RAM + 0xF000
RETURN = BASE + 0x100
PROFILE = RAM + 0x10E0
READ = 0x29D24
MORE = 0x2B424

# Limit this harness to configuration fields and their readback serializer.
COMMANDS = {1,10,12,17,18,19,21,22,23,35,36,37,39,40,52,60}
SLICES = [(0x29D24,0x29F08),(0x29F94,0x29FA0),(0x2A0AE,0x2A188),
          (0x2A1D4,0x2A22C),(0x2A260,0x2A294),(0x2A2D8,0x2A36A),
          (0x2A3A2,0x2A438),(0x2A568,0x2A59C),(0x2A638,0x2A7CC),
          (0x2A87C,0x2A898),(0x2A914,0x2A98E),(0x2ABB0,0x2ABBC),
          (0x2AC96,0x2AC9C),(0x2ACF4,0x2B5DC),(0x35936,0x35956),
          (0x37E6A,0x37E94)]


class ConfigVM:
    def __init__(self, blob, mode):
        self.u=u=Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        u.mem_map(BASE,0x1C000,UC_PROT_READ | UC_PROT_EXEC)
        u.mem_map(RAM,0x10000,UC_PROT_READ | UC_PROT_WRITE)
        for lo,hi in SLICES:
            u.mem_write(lo,blob[lo-BASE:hi-BASE])
        for a in (0x21EF0,0x28AC4,0x2194C,0x21438,0x21A24,0x2842C,0x28488,
                  0x284B0,0x284C4,0x284EC,0x28474,0x284D8,0x28550,0x28500):
            u.hook_add(UC_HOOK_CODE,self.call,begin=a,end=a)
        u.mem_write(RAM+0x5AC,bytes([mode]))
        u.mem_write(RAM+0xE01D,bytes([6]))
        u.mem_write(RAM+0xE105,bytes([1]))
        u.mem_write(RAM+0x1734,pack("<I",0x28501))
        self.base=PROFILE + 0x160
        u.mem_write(self.base+0x34,b"\x55") # no custom sensitivity curve
        self.replies=[]
        self.stores=[]

    def call(self,u,pc,size,opaque):
        if pc==0x21EF0:
            msg=bytes(u.mem_read(OUT,64))
            check(msg[0]==8 and msg[63]==sum(msg[:63])%256,"bad firmware reply checksum")
            self.replies.append(msg)
        elif pc==0x28AC4:
            n=u.reg_read(UC_ARM_REG_R2)
            self.stores.append(bytes(u.mem_read(u.reg_read(UC_ARM_REG_R1),n)))
        u.reg_write(UC_ARM_REG_R0,0)
        u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))

    def run(self,start):
        u=self.u
        u.reg_write(UC_ARM_REG_SP,SP)
        u.reg_write(UC_ARM_REG_LR,RETURN|1)
        u.reg_write(UC_ARM_REG_R0,INBOX)
        u.reg_write(UC_ARM_REG_R1,64)
        u.emu_start(start|1,RETURN,count=30000)
        check(u.reg_read(UC_ARM_REG_PC)==RETURN and u.reg_read(UC_ARM_REG_SP)==SP,
              f"unexpected PC {u.reg_read(UC_ARM_REG_PC):#x}, input {u.mem_read(INBOX+1,1)[0]}")

    def handle(self, packet):
        tx=bytes(packet)
        check(len(tx)==64 and tx[0]==8 and tx[1] in COMMANDS and
              tx[63]==sum(tx[:63])%256,"unexpected request")
        self.replies=[]
        self.stores=[]
        self.u.mem_write(INBOX,tx)
        self.u.mem_write(OUT,bytes(64))
        self.run(READ)
        if tx[1]==1:
            for _ in range(100):
                if self.u.mem_read(STAGE,1)[0]==0:
                    break
                self.run(MORE)
            check(self.replies and self.replies[0][1]==1 and self.replies[0][3]>0 and
                  self.replies[-1][1]==1 and self.replies[-1][3]==0,"missing configuration stream")
        return [list(p) for p in self.replies]


def node(mode, data=None):
    result=subprocess.run(["node",str(ROOT/"offline/tests/settings.mjs"),mode],
                          input=json.dumps(data) if data is not None else None,
                          capture_output=True,text=True,encoding="utf-8",timeout=25)
    check(result.returncode==0,"driver test failed: "+result.stderr[-1200:])
    return json.loads(result.stdout)


def evaluate():
    _, packs, _ = local()
    files=json.loads((ROOT/"offline/sources.json").read_text(encoding="utf8"))["files"]
    names={"protocol.js","app.js","brand.json","customer-policy.js","products.js"}
    sources={}
    for f in files:
        if f["path"] not in {"2.5/"+n for n in names}:
            continue
        body=(ROOT/"offline/vendor"/f["path"]).read_bytes()
        check(sha(body)==f["sha256"],"archived client changed")
        sources[f["path"]]=f["sha256"]
    check(len(sources)==len(names),"incomplete driver snapshot")
    app=(ROOT/"offline/vendor/2.5/app.js").read_text(encoding="utf8")
    for item in ["V(12,1,[e.rate])","V(18,1,[e.performance])","V(39,0,[+e.sample])",
                 "V(60,1,[+e.ripple])","usagePage:65280"]:
        check(item in app,"unexpected app binding")
    b,_=read_part(packs["mouse"],"mouse",0)
    payload=node("requests")
    runs=[]
    interfaces={}
    for role,mode in [("mouse",0),("receiver",2)]:
        ch,_=read_part(packs[role],role,1)
        vid,pid=unpack_from("<2H",ch,0x6148)
        check(vid==0x395a and pid==(11 if role=="mouse" else 12),"USB identity")
        check(ch[0x5e0a:0x5e25]==bytes.fromhex(
            "06 00 ff 09 02 a1 01 85 08 75 08 95 3f 15 00 26 ff 00 09 02 91 00 09 02 81 00 c0"),
            "management HID descriptor")
        interfaces[role]=dict(usb_id=f"{vid:04X}:{pid:04X}",usagePage="FF00",reportId=8,
                              input_payload_bytes=63,output_payload_bytes=63)
        vm=ConfigVM(b,mode)
        for i,txs in enumerate(payload["requests"]):
            check(txs[-1][1]==1,"expected readback")
            replies=[]
            for tx in txs:
                messages=vm.handle(tx)
                if tx[1]!=1:
                    check(len(messages)==1 and messages[0][1]==tx[1] and messages[0][62]==0,
                          "unexpected settings acknowledgement")
                    check(vm.stores,"missing simulated storage request")
                replies.append(messages)
            # Deliberately test the extra field independently of the prior successful readback.
            snapshot=bytes(vm.u.mem_read(vm.base,0x160))
            extra=vm.handle(payload["ripple"])
            check(not extra and not vm.stores and snapshot==vm.u.mem_read(vm.base,0x160),
                  "unexpected ripple handling")
            runs.append(dict(productId=pid,profileIndex=i,replies=replies+[extra]))
    report=node("decode",runs)
    check(len(report["tests"])==8 and all(not t["mismatches"] for t in report["tests"]),
          "unexpected field change: "+str(report["tests"]))
    return dict(scope="Local archived S-Center settings protocol + V21.21 mouse Nordic dispatcher and serializer. "
                "Synthetic profile in RAM. No OS device enumeration, CH564, receiver forwarding, RF, storage or sensor actions executed.",
                driver="S-Center 2.5 / v1.0.61",sources=sources,nordic_sha256=sha(b),interfaces=interfaces,
                independent_ripple_test="Command 60 reached the default return path; no write request, change or reply.",
                **report)


if __name__=="__main__":
    print(json.dumps(evaluate(),indent=2,ensure_ascii=False))
