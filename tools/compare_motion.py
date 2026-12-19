"""A/B test an isolated V21.21 receiver motion path against two queue policies.

No HID, network, flashing, loading of full firmware or modification of disk images.
A "tick" in workload tests is a simulated opportunity to consume one item.
"""
from collections import deque
from math import ceil
from struct import pack, unpack
import json
import random

from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
                               UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R7, UC_ARM_REG_SP)
from build_motion import packaged_text, source_hash
from replay_queue import BASE, QUEUE, SP, RETURN, PHASE, COUNTERS, Replay
from verify_v6s import ROOT, check, local, read_part, sha

CALLBACK = 0x00400000   # separate emulator-only code region
CONTEXT = 0x2000A000    # synthetic RAM, not a claim of spare RAM on hardware
SPLIT_CALL = 0x2094C
SPLITTER = 0x206AC
MODES = ("stock", "capacity", "gentle")
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
BUFFER_BYTES = 600 * 7
TICK_US = 125


class Receiver(Replay):
    """Original dispatcher, enqueue, feedback and dequeue; no radio or USB emulation."""
    def __init__(self, firmware, mode, callback):
        super().__init__(firmware)
        check(mode in MODES, "unknown policy")
        self.mode = mode
        self.calls = 0
        u = self.u
        # Only the motion paths from the verified receiver image and their constants.
        for a, b in [(0x207E8, 0x20976), (0x20A30, 0x20A48), (0x20A78, 0x20AA6),
                     (0x20AE4, 0x20B0C), (0x20B52, 0x20B56), (0x20BD2, 0x20BDC),
                     (0x22380, 0x22398), (0x22600, 0x22614)]:
            u.mem_write(a, firmware[a-BASE:b-BASE])
        if mode != "stock":
            u.mem_map(CALLBACK, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            u.mem_write(CALLBACK, callback)
            u.mem_write(CONTEXT, pack("<6I", QUEUE+12, QUEUE+16, SPLITTER | 1,
                                      self.capacity, int(mode == "gentle"), 0))
            u.hook_add(UC_HOOK_CODE, self._call_lab, begin=SPLIT_CALL, end=SPLIT_CALL)

    def _call_lab(self, u, address, length, opaque):
        # Model a different call target. All original instruction bytes stay intact.
        self.calls += 1
        u.reg_write(UC_ARM_REG_R3, CONTEXT)
        u.reg_write(UC_ARM_REG_LR, (address+length) | 1)
        u.reg_write(UC_ARM_REG_PC, CALLBACK | 1)

    def setup(self, depth=0, first=0):
        check(0 <= depth <= self.capacity, "invalid test occupancy")
        self.u.mem_write(QUEUE+12, pack("<II", first+depth, first))
        self.u.mem_write(COUNTERS[0], pack("<I", depth))
        self.u.mem_write(COUNTERS[1], b"\0\0")
        self.u.mem_write(CONTEXT+20, b"\0"*4)
        self.u.mem_write(0x20001700, b"\0")
        self.calls = 0

    def depth(self):
        return self.val(QUEUE+12) - self.val(QUEUE+16)

    def counters(self):
        return self.val(COUNTERS[0]), self.val(COUNTERS[1], 2)

    def send(self, x, y, parts, buttons=0, *, direct=False, tag=0x20):
        # Local function arguments in RAM only. Nothing is sent to a device.
        check(1 <= parts <= 16 and 0 <= buttons <= 255, "fixture range")
        check(tag in (0x20, 0x30, 0x40), "only motion and wheel tests")
        args = pack("<7BhhB4x", 6 if direct else 7, 1, 0, 0, 0, tag, buttons, x, y, parts-1)
        u = self.u
        for reg, value in zip(REGS, unpack("<4I", args)):
            u.reg_write(reg, value)
        u.mem_write(SP, bytes(64))
        u.reg_write(UC_ARM_REG_SP, SP)
        u.reg_write(UC_ARM_REG_LR, RETURN | 1)
        u.emu_start(0x20A79, RETURN, count=12000)
        check(u.reg_read(UC_ARM_REG_PC) == RETURN and u.reg_read(UC_ARM_REG_SP) == SP,
              "dispatcher did not return normally")
        check(0 <= self.depth() <= self.capacity, "depth invariant")

    def pop(self):
        check(self.depth() > 0, "empty")
        # Assume readiness and permission to send. Stop before SPI/CRC handling.
        u = self.u
        u.reg_write(UC_ARM_REG_R2, PHASE)
        u.reg_write(UC_ARM_REG_R7, 0)
        u.reg_write(UC_ARM_REG_SP, SP)
        u.emu_start(0x22381, 0x22398, count=400)
        check(u.reg_read(UC_ARM_REG_PC) == 0x22398 and u.reg_read(UC_ARM_REG_SP) == SP,
              "dequeue did not return normally")
        return unpack("<Bhhbb", u.mem_read(0x200002FD, 7))

    def items(self, first, n):
        return [unpack("<Bhhbb", self.u.mem_read(self.buf+7*((first+i) % self.capacity), 7))
                for i in range(n)]


def xy_sum(items):
    return tuple(sum(v[axis] for v in items) for axis in (1, 2))


def peak_step(items):
    return max((max(abs(v[1]), abs(v[2])) for v in items), default=0)


def one_case(r, d, cursor, x, y, n, btn):
    """Initialize a ring, check guards and inspect only the newly written slots."""
    r.setup(d, cursor)
    guard = b"\xa6"*8
    # Preload the complete data area, including pre-existing records and two guards.
    pattern = guard + b"\xb7"*BUFFER_BYTES + guard
    r.u.mem_write(r.buf-8, pattern)
    r.send(x, y, n, btn)
    size = r.depth() - d
    actual = r.items(cursor+d, size)
    check(r.val(QUEUE+16) == cursor and 0 <= size <= n, "indices")
    expect = bytearray(pattern)
    for i, rec in enumerate(actual):
        pos = 8+((cursor+d+i) % r.capacity)*7
        expect[pos:pos+7] = pack("<Bhhbb", *rec)
        check(rec[0] == btn and rec[3:] == (0, 0), "button or wheel drift")
    check(r.u.mem_read(r.buf-8, len(expect)) == expect, "prior record or guard changed")
    check(r.val(0x200063E9, 1) == (128 if r.depth() >= 300 else 0), "feedback logic")
    orig_n = max(1, min(n, max(abs(x), abs(y))))
    times = orig_n if r.mode == "stock" else size
    check(r.counters() == (d + times, times), "queue counters")
    if r.mode != "stock":
        check(r.calls == 1 and r.val(CONTEXT+20) == int(d == r.capacity), "group accounting")
        target = orig_n - int(r.mode == "gentle" and d > 1 and orig_n > 1)
        check(size == min(target, r.capacity-d), "split budget")
        if d < r.capacity:
            check(xy_sum(actual) == (x, y), "displacement lost")
    else:
        check(size == min(orig_n, r.capacity-d), "baseline count")
    return actual


def cases(receivers):
    rnd = random.Random(2121)
    tests = [(d, 1198, 9, -5, 4, 17) for d in (0, 2, 596, 597, 598, 599, 600)]
    # Cross every free-slot count relevant to 1..16 requested parts with edge positions.
    for n in range(1, 17):
        for d in [0, 1, 2, 299, 300] + list(range(584, 601)):
            for x,y in [(0, 0), (1, -1), (-32767, 32767), (127, -257), (-11, 5),
                        (rnd.randint(-32767, 32767), rnd.randint(-32767, 32767))]:
                tests.append((d, rnd.randrange(600, 2400), x, y, n, rnd.randrange(32)))
    for _ in range(256):
        tests.append((rnd.randrange(601), rnd.randrange(8000), rnd.randrange(-32767,32768),
                      rnd.randrange(-32767,32768), rnd.randrange(1,17), rnd.randrange(32)))
    result = {m: dict(changed=0, incomplete_xy_with_space=0, rejected_when_full=0)
              for m in MODES}
    examples = []
    for i, test in enumerate(tests):
        d, _, x, y, n, btn = test
        ref = None
        sample = {}
        for m in MODES:
            r = receivers[m]
            v = one_case(r, *test)
            if m == "stock":
                ref = v
            if d <= 1 or (m == "capacity" and d + max(1,min(n,max(abs(x),abs(y)))) <= 600):
                check(ref == v, "unnecessary shape change")
            result[m]["changed"] += int(ref != v)
            result[m]["incomplete_xy_with_space"] += int(d < 600 and xy_sum(v) != (x,y))
            result[m]["rejected_when_full"] += int(d == 600 and not v)
            if i < 7:
                sample[m] = dict(items=len(v), sum_xy=xy_sum(v), max_axis_step=peak_step(v),
                                 counter_increments=[r.counters()[0]-d, r.counters()[1]])
        if i < 7:
            examples.append(dict(initial_depth=d, results=sample))
    check(result["stock"]["incomplete_xy_with_space"] > 0, "missing pressure cases")
    return dict(per_policy=len(tests), including_full=sum(t[0]==600 for t in tests),
                per_policy_results=result, example_input=dict(x=9, y=-5, parts=4, buttons=17),
                examples=examples)


def bypass(receivers):
    # Only ordinary single-record/wheel inputs, not the variable-count path.
    states = []
    for r in receivers.values():
        r.setup(first=597)
        observed = []
        for b in range(32):
            for tag, value, tail in [(0x20, b, (0,0)), (0x30, 3, (3,0)), (0x40, 251, (0,-5))]:
                r.send(43, -67, 1, value, tag=tag, direct=True)
                out = r.pop()
                check(out == (b, 43, -67, *tail), "unchanged path output")
                observed.append(out)
        check(r.calls == 0 and r.depth() == 0, "unexpected intervention")
        states.append(observed)
    check(states[0] == states[1] == states[2], "bypass mismatch")
    return len(states[0])


def workload(r, groups, every, parts, stall_start, skip_ticks):
    """A labeled FIFO tracks the original arrival time of each simulated item.

    Enqueue at a tick boundary, consume at most one item at its end. Count the
    service interval in the reported completion time. No USB timing simulated.
    """
    r.setup(first=592)
    fifo = deque()
    first, last, ticks, steps = [], [], [], []
    altered = total = errors = dropped = max_depth = 0
    next_group = 0
    tick = 0
    previous_buttons = None
    transitions, expected_transitions = [], []
    recovery = None
    while next_group < groups or fifo:
        if next_group < groups and tick == next_group * every:
            idx = next_group
            next_group += 1
            x, y = (48 if (idx//11) % 2 == 0 else -48), (-20 if idx % 8 else 20)
            buttons = (idx // 13) % 8
            if not expected_transitions or expected_transitions[-1] != buttons:
                expected_transitions.append(buttons)
            position = r.val(QUEUE+12)
            r.send(x, y, parts, buttons)
            num = r.val(QUEUE+12)-position
            records = r.items(position, num)
            total += num
            altered += int(0 < num < parts)
            errors += int(xy_sum(records) != (x, y))
            dropped += int(num == 0)
            for i, record in enumerate(records):
                fifo.append((record, tick, i == 0, i == num-1))
            if tick >= stall_start + skip_ticks and recovery is None and len(fifo)-num <= 1:
                recovery = (tick - (stall_start + skip_ticks)) * TICK_US
        max_depth = max(max_depth, len(fifo))
        if not (stall_start <= tick < stall_start+skip_ticks) and fifo:
            expected, t, is_first, is_last = fifo.popleft()
            got = r.pop()
            check(got == expected, "FIFO or dequeue changed")
            if previous_buttons != got[0]:
                transitions.append(got[0])
                previous_buttons = got[0]
            dt = (tick+1-t)*TICK_US
            steps.append(peak_step([got]))
            ticks.append(tick)
            if is_first:
                first.append(dt)
            if is_last:
                last.append(dt)
        check(r.depth() == len(fifo), "label tracking diverged")
        tick += 1
        check(tick < groups * every + skip_ticks + 605, "drain timeout")
    check(transitions == expected_transitions, "button transitions")
    check(len(first) == len(last) == groups and errors == dropped == 0, "loss in controlled trace")
    check(r.counters() == (0, total), "statistics after drain")
    def p99(v):
        return sorted(v)[ceil(len(v)*.99)-1]
    return dict(groups=groups, output_records=total, groups_with_fewer_parts=altered,
                incomplete_xy_groups=errors, max_depth=max_depth, peak_axis_step=max(steps),
                first_record_p99_us=p99(first), last_record_p99_us=p99(last),
                worst_last_us=max(last), max_output_gap_us=max(b-a for a,b in zip(ticks,ticks[1:]))*TICK_US,
                time_to_prearrival_depth_le_1_us=recovery if skip_ticks else None,
                button_state_runs=len(transitions))


def evaluate():
    _, binaries, _ = local()
    fw, _ = read_part(binaries["receiver"], "receiver", 0)
    code = packaged_text()
    rs = {m: Receiver(fw, m, code) for m in MODES}
    matrix = cases(rs)
    ordinary = bypass(rs)
    traces = {}
    for name, params in [
        ("regular", (256, 4, 4, 128, 0)),
        ("one_tick_phase", (256, 4, 4, 128, 1)),
        ("pause_2ms", (256, 4, 4, 128, 16)),
        ("one_record_pause_2ms", (1024, 1, 1, 128, 16)),
        ("spare_bandwidth", (128, 8, 4, 128, 16)),
        ("two_parts_pause_2ms", (512, 2, 2, 128, 16)),
    ]:
        traces[name] = dict(inputs=dict(zip(
            ["groups", "arrival_every_ticks", "requested_parts", "pause_start", "skip_ticks"], params)),
            results={m: workload(r, *params) for m, r in rs.items()})
        table = traces[name]["results"]
        check(table["stock"] == table["capacity"], "capacity policy regression on non-full trace")
        if name in ("regular", "one_tick_phase", "one_record_pause_2ms"):
            check(table["stock"] == table["gentle"], "unintended trace change")
    return dict(verified_nordic_sha256=sha(fw), candidate_source_sha256=source_hash(),
                candidate_thumb_sha256=sha(code), tick_us=TICK_US,
                scope="Isolated receiver queue in Unicorn. Synthetic service timing. No RF, SPI, USB or PC latency.",
                split_cases=matrix, unchanged_direct_or_wheel_cases_per_policy=ordinary, traces=traces)


def main():
    import argparse
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--check", action="store_true", help="compare with the saved offline result")
    args = cli.parse_args()
    result = evaluate()
    report = json.dumps(result, indent=2)
    if not args.check:
        print(report)
        return
    recorded = json.loads((ROOT / "audit" / "motion-ab.json").read_text(encoding="utf8"))
    check(json.loads(report) == recorded, "results differ from the saved experiment")
    matrix = result["split_cases"]
    print("Offline replay matches audit/motion-ab.json")
    print("Per policy:", matrix["per_policy"], "cases including", matrix["including_full"], "full queues")
    for name, row in matrix["per_policy_results"].items():
        print(f"{name:10} incomplete XY with space: {row['incomplete_xy_with_space']:3}, "
              f"changed outputs: {row['changed']:4}")
    print("Synthetic timing only. No device interaction.")


if __name__ == "__main__":
    main()
