"""Offline tests for isolated Thumb routines in the pinned V6s receiver image.

Requires unicorn==2.1.4. Only selected routines and literal pools are mapped.
RAM is synthetic. No hardware, files from the device or peripherals are mapped.
"""
import json
from struct import pack, unpack
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_LR)
from verify_v6s import check, local, read_part, sha

BASE = 0x1F000
SP = 0x2000F000
RETURN = 0x1FF00
QUEUE = 0x20000CD8
SAMPLE = 0x20009000
COUNTERS = (0x20000CFC, 0x200016D0)
GATE, PHASE = 0x200016FF, 0x20006201
TICK = 0x20006283

# Half-open address ranges. No firmware boot, radio, USB or flash service.
CODE = [(0x1FE5A, 0x1FE6A), (0x200A4, 0x200AC), (0x20614, 0x20634),
        (0x206AC, 0x207E8), (0x22140, 0x2214A), (0x22374, 0x2237E),
        (0x2241C, 0x2242C), (0x224D8, 0x224DC), (0x225D2, 0x2260C),
        (0x22644, 0x22650), (0x227A0, 0x227C4), (0x26A38, 0x26A48),
        (0x2D272, 0x2D2F0), (0x2E882, 0x2E89C), (0x2F6B8, 0x2F6C8)]


class Replay:
    def __init__(self, firmware):
        u = self.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        u.mem_map(BASE, 0x14000, UC_PROT_READ | UC_PROT_EXEC)
        for a, b in CODE:
            u.mem_write(a, firmware[a-BASE:b-BASE])
        u.mem_map(0x20000000, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        u.reg_write(UC_ARM_REG_R4, 0)
        self.run(0x1FE5A, end=0x1FE6A)
        self.buf, self.capacity, self.stride = unpack("<III", u.mem_read(QUEUE, 12))
        check((self.buf, self.capacity, self.stride) == (0x20005014, 600, 7), "queue layout")

    def run(self, start, a=0, b=0, c=0, end=RETURN):
        u = self.u
        for reg, arg in [(UC_ARM_REG_SP, SP), (UC_ARM_REG_LR, RETURN | 1),
                         (UC_ARM_REG_R0, a), (UC_ARM_REG_R1, b), (UC_ARM_REG_R2, c)]:
            u.reg_write(reg, arg)
        u.emu_start(start | 1, end, timeout=250_000, count=12000)
        check(u.reg_read(UC_ARM_REG_PC) == end, f"unexpected PC at {start:#x}")
        return u.reg_read(UC_ARM_REG_R0)

    def val(self, addr, size=4):
        return int.from_bytes(self.u.mem_read(addr, size), "little")

    def sample(self, depth, dx, dy, count):
        self.u.mem_write(QUEUE + 12, pack("<II", depth, 0))
        for k in COUNTERS:
            self.u.mem_write(k, b"\0" * 2 if k == COUNTERS[1] else b"\0" * 4)
        self.u.mem_write(SAMPLE, pack("<hh", dx, dy))
        self.run(0x206AC, SAMPLE, count, 1)
        size = self.run(0x2D2A6, QUEUE)
        items = [unpack("<Bhhbb", self.u.mem_read(self.buf+i*7, 7))
                 for i in range(depth, size)]
        counts = [self.val(COUNTERS[0]), self.val(COUNTERS[1], 2)]
        return dict(before=depth, after=size, request=[dx, dy, count],
                    enqueued_xy=[list(item[1:3]) for item in items], increments=counts)


def main():
    _, binaries, _ = local()
    fw, _ = read_part(binaries["receiver"], "receiver", 0)
    r = Replay(fw)
    cases = [r.sample(n, 9, -5, 4) for n in (0, 599, 600)]
    check([c["after"] for c in cases] == [4, 600, 600], "depth after split")
    check(all(c["increments"] == [4, 4] for c in cases), "counter behavior")
    check(cases[0]["enqueued_xy"] == [[3, -2], [2, -1], [2, -1], [2, -1]], "split")
    tested = 0
    for dx, dy in [(0, 0), (1, -2), (17, 5), (-7, -21), (-32767, 32767)]:
        for n in range(1, 17):
            xy = r.sample(0, dx, dy, n)["enqueued_xy"]
            check([sum(v) for v in zip(*xy)] == [dx, dy], "displacement conservation")
            check(len(xy) == max(1, min(n, max(abs(dx), abs(dy)))), "split count")
            tested += 1
    feedback = {}
    for n in (299, 300, 301):
        r.u.mem_write(QUEUE + 12, pack("<II", n, 0))
        r.run(0x20614)
        feedback[n] = r.val(0x200063E9, 1)
    check(list(feedback.values()) == [0, 128, 128], "feedback")
    states = []
    for q in (30, 31, 249, 250, 249, 31, 30):
        r.u.mem_write(SP, pack(">BH", 0xA3, q))
        r.run(0x22140, end=0x2215A)
        states.append([q, r.val(GATE, 1)])
    check([v for _, v in states] == [0, 0, 0, 1, 1, 1, 0], "hysteresis")
    # Test just the conditional gate, assuming prior readiness conditions were met.
    # A fresh instance installs both stop hooks before translation of either block.
    r = Replay(fw)
    r.u.mem_write(GATE, b"\1")
    r.u.mem_write(PHASE, b"\0")
    passed = []
    def stop_at_branch(u, address, size, user_data):
        if address in (0x2237E, 0x22140):
            passed.append(address == 0x2237E)
            u.emu_stop()
    handle = r.u.hook_add(UC_HOOK_CODE, stop_at_branch, begin=0x22140, end=0x2237E)
    for _ in range(8):
        r.u.emu_start(0x22375, RETURN, count=25)
    r.u.hook_del(handle)
    check(passed == [False]*7 + [True], "gate cadence")
    for _ in range(3):
        r.run(0x22644)
    check(r.val(TICK, 1) == 1, "tick flag")
    print(json.dumps(dict(
        source_sha256=sha(fw), simulator="Unicorn, isolated Thumb routines, synthetic RAM",
        chip="V21.21 receiver Nordic only", queue_entries=r.capacity, item_bytes=r.stride,
        split_sanity_cases=tested, split_scenarios=cases, feedback_byte=feedback,
        synthetic_a3_value_and_gate=states, gated_dequeue_branch_passes=passed,
        tick_flag_after_three_callbacks=r.val(TICK, 1),
        limitation="No device measured. Synthetic depths do not establish field frequency."
    ), indent=2))


if __name__ == "__main__":
    main()
