"""Offline V21.21 Nordic mouse scheduling and motion batching check.

Tests isolated instructions in synthetic memory. No radio, USB, boot or peripheral
functions are run. Queue values are deliberately imposed, never inferred from a PC log.
"""
import json
from struct import pack, unpack, unpack_from
from math import hypot
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_R6
from compare_motion import Receiver, xy_sum
from verify_v6s import local, read_part, check, sha

BASE = 0x1F000
RAM = 0x20000000
SP = RAM + 0xF000
STOP = BASE + 0x100
QUEUE = RAM + 0x0F88
STATE = RAM + 0x6B15
PHASE = RAM + 0x6ACE
PROFILE = RAM + 0x10E0
OUT = RAM + 0x04E4
RATES = [125, 250, 500, 1000, 2000, 4000, 8000]
WINDOWS = [
    (0x2079C,0x207AC), (0x209AC,0x209B4), (0x20C78,0x21130),
    (0x214A4,0x214D8), (0x21628,0x21688), (0x216E4,0x21708),
    (0x21718,0x2173C), (0x291C8,0x291EC), (0x35896,0x358DA),
    (0x37E6A,0x37E94), (0x38BF8,0x38C00), (0x3A327,0x3A337)
]


class Scheduler:
    def __init__(self, blob, *, stop_at_gate=True):
        u = self.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        u.mem_map(BASE, 0x1C000, UC_PROT_READ | UC_PROT_EXEC)
        u.mem_map(RAM, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        for a,b in WINDOWS:
            u.mem_write(a,blob[a-BASE:b-BASE])
        if stop_at_gate:
            for pc in (0x21684,0x21704):
                u.hook_add(UC_HOOK_CODE, lambda emu,*_: emu.emu_stop(), begin=pc,end=pc)
        u.reg_write(UC_ARM_REG_R6,0)
        self.run(0x2079C,0x207AC)
        self.buffer, self.capacity, self.stride = unpack("<III",u.mem_read(QUEUE,12))
        check((self.buffer,self.capacity,self.stride)==(0x20004CB2,700,11),"mouse queue")
        u.mem_write(PROFILE+16,b"\x04")
        u.mem_write(RAM+0x584,b"\1\1")
        u.mem_write(RAM+0x6B14,b"\1")  # high-depth notification already handled

    def run(self, pc, end=STOP, gate=False):
        u = self.u
        u.reg_write(UC_ARM_REG_SP, SP)
        u.reg_write(UC_ARM_REG_LR,STOP | 1)
        u.emu_start(pc | 1,end,count=5000)
        exit_pc = u.reg_read(UC_ARM_REG_PC)
        check(exit_pc in ((0x21684,0x21704) if gate else (end,)),f"unexpected stop {exit_pc:#x}")
        return exit_pc

    def state(self, depth, initial):
        self.u.mem_write(STATE,bytes([initial]))
        self.u.mem_write(QUEUE+12,pack("<II",depth,0))
        self.run(0x214A4)
        return self.u.mem_read(STATE,1)[0]

    def cadence(self, hz, flag):
        self.u.mem_write(PROFILE+16, bytes([RATES.index(hz)]))
        self.u.mem_write(STATE,bytes([flag]))
        self.u.mem_write(PHASE,b"\0")
        # Start at fresh function entry for every decision, omit all work after
        # the branch. Preserve the decimation counter across calls.
        for i in range(1,20):
            if self.run(0x21628,gate=True)==0x21684:
                check(self.u.mem_read(PHASE,1)[0]==0, "reset on sensor path")
                return i
        raise ValueError("decision not reached")

    def batch(self, depth, dx, dy):
        u = self.u
        u.mem_write(PROFILE+16,b"\x04")
        u.mem_write(QUEUE+12, pack("<II",depth,0))
        u.mem_write(self.buffer, pack("<BBhh4xB",0x20,0,dx,dy,1)*depth)
        u.mem_write(RAM+0x6B1B, b"\0")
        u.mem_write(OUT, bytes(50))
        self.run(0x20C78)
        used = int.from_bytes(u.mem_read(QUEUE+16,4),"little")
        scratch = u.mem_read(OUT,16)
        return used, scratch


def evaluate():
    _, packages, _ = local()
    mouse_blob,_ = read_part(packages["mouse"],"mouse",0)
    receiver_blob,_ = read_part(packages["receiver"],"receiver",0)
    sim = Scheduler(mouse_blob)
    changes = {d:[sim.state(d,i) for i in range(3)] for d in (0,30,31,100,101,200,201,700)}
    check(list(changes.values())==[[0]*3,[0]*3,[0,1,2],[0,1,2],[1]*3,[1]*3,[2]*3,[2]*3],
          "pressure state transitions")
    decisions = {hz:[sim.cadence(hz,i) for i in range(3)] for hz in RATES}
    check(decisions[2000]==[1,9,11],"2 kHz branch")
    check(decisions[4000]==[1,9,13] and decisions[8000]==[1,9,13],"4/8 kHz branch")
    rx = Receiver(receiver_blob,"stock",b"")
    sizes = {}
    for depth in (1,2,3,99,100,101,200,201,300):
        used, _ = sim.batch(depth,6,8)
        sizes[depth] = used
        check(used == (1 if depth<=2 else 2 if depth<100 else 8), "motion grouping")
    tests=[]
    for dx,dy in [(6,8), (-19,-1), (12,6), (0,-15)]:
        used, scratch = sim.batch(100, dx, dy)
        sx,sy = unpack_from("<hh",scratch,7)
        parts = scratch[11]+1
        check((used,sx,sy,parts)==(8,dx*8,dy*8,5),"motion total")
        # Transfer only the decoded X/Y and subdivision count to the empty
        # original receiver model, without modeling the radio or USB link.
        rx.setup()
        rx.send(sx, sy, parts)
        records=[rx.pop() for _ in range(rx.depth())]
        check(xy_sum(records)==(sx,sy) and len(records)==5,"dequeue total")
        tests.append(dict(input_xy=[dx,dy], mouse_records=used, sum_xy=[sx,sy],
                          receiver_records=len(records), receiver_xy=[r[1:3] for r in records],
                          peak_multiple=round(max(hypot(r[1],r[2]) for r in records)/hypot(dx,dy),4)))
    return dict(mouse_sha=sha(mouse_blob), receiver_sha=sha(receiver_blob),
                limits="V21.21 only. Synthetic queue depths, one motion per item, constant buttons. No real elapsed time or RF/USB I/O.",
                mouse_capacity=sim.capacity, mouse_stride=sim.stride,
                next_state_by_depth_for_initial_0_1_2=changes,
                calls_until_sensor_path_for_fixed_states_0_1_2=decisions,
                mouse_records_per_batch_2000hz=sizes, synthetic_2000hz_batches=tests)


if __name__ == "__main__":
    print(json.dumps(evaluate(),indent=2))
