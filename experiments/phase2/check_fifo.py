"""V21.21 FIFO and completion-wake tests, entirely in private Unicorn memory.

RF completion, USB service and foreground execution times are independent test
inputs. No measured latency or claim about the old 3554 firmware is made.
"""
import argparse
import heapq
import json
from collections import Counter
from pathlib import Path
from random import Random
from struct import pack, unpack_from
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from check_integrity import Mouse, RadioSink, Endpoint, record, expanded, signature, load_code
from replay_wireless_loop import Loop, SEM, FLAG
from check_wireless_cadence import RAM, QUEUE, PROFILE, RATES
from verify_v6s import local, read_part, sha, check
from patches import apply_private
from unicorn.arm_const import (UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_R4,
                               UC_ARM_REG_R5, UC_ARM_REG_R8, UC_ARM_REG_R9,
                               UC_ARM_REG_R11)
from check_wireless_cadence import SP, STOP


def variants(mouse, ch):
    fifo, a = apply_private(mouse, "mouse_nordic")
    wake, b = apply_private(mouse, "mouse_nordic", completion_wake=True)
    usb, c = apply_private(ch, "receiver_ch564")
    return dict(stock=mouse, fifo=fifo, wake=wake), usb, [a, b, c]


def packing_cases(blobs, receiver, code):
    random = Random(0xF1F02121)
    count = byte_equal = vectors = 0
    source_unchanged = 0
    tags = Counter()
    for rate in RATES:
        for triple in (False, True) if rate == 8000 else (False,):
            for depth in (1, 2, 3, 6, 13, 99, 100, 101, 699, 700):
                for cursor in (0, 1, 698, 699):
                    rows = []
                    for index in range(depth):
                        x = random.choice((-32768, -32767, -12000, -1, 0, 1, 4500, 32767))
                        y = random.randint(-32768, 32767)
                        kind = random.randrange(6)
                        if kind == 0:
                            row = record(x, y, wheel=random.choice((-128, -127, -1, 1, 127)))
                        elif kind == 1:
                            row = record(x, y, pan=random.choice((-128, -1, 1, 127)))
                        else:
                            pair = (random.randint(-32768, 32767), random.randint(-32768, 32767)) if kind == 2 else None
                            row = record(x, y, random.randrange(32), pair)
                        rows.append(row)
                        tags[str(row[0])] += 1
                    vm = Mouse(blobs["wake"], code)
                    vm.start(rows, max(1000, rate), cursor, seq=15, triple=triple)
                    vm.u.mem_write(PROFILE + 16, bytes([RATES.index(rate)]))
                    before = bytes(vm.u.mem_read(vm.buffer, 7700))
                    expected = expanded(rows)
                    sink = RadioSink(receiver)
                    sink.setup()
                    actual = []
                    for index, row in enumerate(rows):
                        n, payload, why = vm.send(False)
                        seq = (15 + index) & 15
                        desired = bytes([row[0] | seq]) + row[1:10 if row[10] == 2 else 6]
                        check(n == 1 and payload == desired, "one-record byte preservation")
                        check(vm.snapshot()[2] == cursor + index + 1, "source index advanced incorrectly")
                        actual.extend(sink.accept(payload))
                        byte_equal += 1
                    check(actual == expected, "FIFO changed motion/button/wheel/pan event order")
                    check(bytes(vm.u.mem_read(vm.buffer, 7700)) == before, "packer modified source storage")
                    source_unchanged += 1
                    vectors += len(expected)
                    count += 1
    return dict(queue_scenarios=count, original_records_preserved=byte_equal,
                decoded_vectors=vectors, unchanged_source_rings=source_unchanged,
                tag_counts=dict(tags), rates=RATES,
                coverage="Queue depths 1..700, physical wrap, sequence wrap, signed extremes, buttons, wheel, pan, paired source records, 8 kHz competitive flag")


def canonical_usb(rows):
    """Independent oracle for CH564's pre-existing signed residual encoding.

    CH564 never writes -32768 / -128 directly. A minimum signed value therefore
    requires a following residual report, before the next source record.
    """
    output = []
    for btn, x, y, wheel, pan in rows:
        first = True
        while first or x or y or wheel or pan:
            dx = max(-32767, min(32767, x))
            dy = max(-32767, min(32767, y))
            dw = max(-127, min(127, wheel))
            dp = max(-127, min(127, pan))
            output.append((btn, dx, dy, dw, dp))
            x, y, wheel, pan = x - dx, y - dy, wheel - dw, pan - dp
            first = False
    return output


def endpoint_cases(ch, receiver, blobs, code):
    random = Random(0x564F1F0)
    fixed = {
        "ordinary": [(0, 6, 8, 0, 0)] * 13,
        "wheel_turns": [(0, 12, -3, w, 0) for w in (1, 1, -1)],
        "pan_turns": [(0, 2, 1, 0, p) for p in (1, -1, 1)],
        "minimum_signed": [(3, -32768, 32767, -128, 127), (3, 5, -7, 127, -128)],
        "button_taps": [(btn, 0, 0, 0, 0) for btn in (0, 1, 0, 2, 0, 31, 0)],
        "reverse": [(0, 1000, -1000, 0, 0), (0, -1000, 1000, 0, 0)],
    }
    for i in range(180):
        fixed[f"random_{i}"] = [
            (random.randrange(32), random.choice((-32768, -1, 0, 1, 32767)),
             random.randint(-32768, 32767), random.choice((-128, -1, 0, 1, 127)),
             random.choice((-128, -1, 0, 1, 127)))
            for _ in range(random.randint(1, 26))]
    examples = {}
    submissions = 0
    for name, rows in fixed.items():
        ep = Endpoint(ch)
        actual, used = ep.batch(rows, 53, 53)
        check(actual == canonical_usb(rows), "USB FIFO/residual record sequence mismatch " + name)
        check(sum(used) == len(rows) and max(used) == 1, "USB consumed more than one original record")
        check(all(n in (0, 1) for n in used), "USB source consumption")
        submissions += len(actual)
        if not name.startswith("random"):
            examples[name] = dict(source=rows, reports=actual, consumed=used)
    # Deliver mixed exact radio formats through the original receiver decoder,
    # then through CH564. No synthetic merging/subdivision between these VMs.
    chain = []
    for rate in (1000, 2000, 4000, 8000):
        items = [record(6, -8, i % 32,
                        (9, -11) if i % 5 == 0 else None) if i % 7 else
                 record(-32768, 32767, wheel=(-1) ** i)
                 for i in range(128)]
        vm = Mouse(blobs["wake"], code)
        vm.start(items, rate, 699, 14, triple=rate == 8000)
        sink = RadioSink(receiver)
        sink.setup()
        stream = []
        for _ in items:
            n, data, _ = vm.send(False)
            check(n == 1, "end-to-end radio FIFO")
            stream.extend(sink.accept(data))
        check(stream == expanded(items), "end-to-end original receiver decode")
        ep = Endpoint(ch)
        # CH queue capacity is 400, and each chain here has fewer than 400 vectors.
        reports, consumed = ep.batch(stream, 655, 53)
        check(reports == canonical_usb(stream), "end-to-end USB sequence")
        chain.append(dict(hz=rate, source_records=len(items), receiver_vectors=len(stream),
                          usb_reports=len(reports), net_xy_buttons_wheel_pan_exact=True))
    return dict(scenarios=len(fixed), submissions=submissions, examples=examples, chains=chain,
                residual_note="Original CH564 limits -32767/-127 require ordered residual reports for minimum signed inputs")


class Transport(Loop):
    def __init__(self, mouse, receiver, hz):
        # The inherited sensor stub supports 1/2 kHz initialization. Set the
        # remaining profile/timer after that initialization for 4/8 kHz cases.
        super().__init__(mouse, receiver, min(hz, 2000))
        self.hz, self.timer_us = hz, 1_000_000 // hz
        self.u.mem_write(PROFILE + 16, bytes([RATES.index(hz)]))

    def dispatch(self):
        check(self.hz == 8000 or self.get(SEM + 8, 4) == 1, "foreground has no wake")
        self.boundaries = 0
        self.dispatch_count += 1
        for reg, value in ((UC_ARM_REG_SP, SP), (UC_ARM_REG_R4, PROFILE),
                           (UC_ARM_REG_R5, RAM + 0xE105), (UC_ARM_REG_R8, RAM + 0xE01D),
                           (UC_ARM_REG_R9, RAM + 0xE0FB), (UC_ARM_REG_R11, SEM)):
            self.u.reg_write(reg, value)
        self.u.emu_start(0x20839, STOP, count=16000)
        check(self.boundaries == 2 and self.u.reg_read(UC_ARM_REG_SP) == SP,
              "foreground loop escaped")
        # The real 8 kHz branch deliberately bypasses semaphore take. Its
        # foreground spins, so an artificial token must not be treated as an
        # ownership failure or as evidence of another sensor tick.
        check(self.hz == 8000 or self.get(SEM + 8, 4) == 0, "wake was not consumed")

    def enqueue(self, item):
        produced = self.get(QUEUE + 12, 4)
        check(self.depth() < 700, "Synthetic source overflow")
        self.u.mem_write(self.buffer + 11 * (produced % 700), item)
        self.u.mem_write(QUEUE + 12, pack("<I", (produced + 1) & 0xFFFFFFFF))


def recovery_trial(mouse, receiver, hz, service_us, policy):
    """Impose a single RF service interruption, then a stated completion rate.

    Motion production stays independent at the nominal rate. The VM executes
    original submit/callback/control flow. Foreground execution cost is zero
    in this experiment and is disclosed as a limitation.
    """
    vm = Transport(mouse, receiver, hz)
    period = 1_000_000 // hz
    blocked_until = 6500
    stop = blocked_until + max(40_000, 40 * period)
    produced = delivered = 0
    outstanding_old = 0
    last_delivery = None
    first_delivery = None
    min_gap = None
    max_gap = 0
    max_depth = 0
    first_empty = None
    old_done = None
    total = [0, 0]
    outputs = []
    events = []
    next_due = None
    # Produce 13 us out of phase so a completion/timer tie has a defined order.
    for now in range(13, stop + 1, period):
        heapq.heappush(events, (now, 1, "tick"))

    def submit_if_runnable(now, force=False):
        nonlocal next_due
        if force or vm.get(SEM + 8, 4):
            vm.u.mem_write(SEM + 8, pack("<I", 1))
            vm.dispatch()
        if vm.pending is not None and next_due is None:
            next_due = max(now + service_us, blocked_until)
            heapq.heappush(events, (next_due, 0, "complete"))

    while events:
        now, _, kind = heapq.heappop(events)
        if now > stop:
            break
        vm.now_us = now
        if kind == "tick":
            if now < blocked_until:
                outstanding_old += 1
            vm.enqueue(record(6, 8))
            produced += 1
            max_depth = max(max_depth, vm.depth())
            # This experiment isolates transport. Source records are already
            # timestamped and queued. No sensor read/tick flag is fabricated.
            submit_if_runnable(now, force=True)
        else:
            before = len(vm.sent)
            vm.finish(True)
            next_due = None
            decoded = vm.sent[before:]
            for _, x, y in decoded:
                outputs.append((now, x, y))
                total[0] += x
                total[1] += y
            # FIFO variants yield one decoded record here. Stock may split a
            # pre-existing aggregate. Count records only in the FIFO arms.
            if policy != "stock":
                delivered += len(decoded)
                if old_done is None and delivered >= outstanding_old:
                    old_done = now
            if last_delivery is not None:
                gap = now - last_delivery
                max_gap = max(max_gap, gap)
                min_gap = gap if min_gap is None else min(min_gap, gap)
            first_delivery = now if first_delivery is None else first_delivery
            last_delivery = now
            if hz == 8000:
                submit_if_runnable(now, force=True)
            elif vm.get(SEM + 8, 4):
                submit_if_runnable(now)
        if now >= blocked_until and vm.depth() == 0 and vm.pending is None and first_empty is None:
            first_empty = now
        max_depth = max(max_depth, vm.depth())
    remaining = vm.depth() + int(vm.pending is not None)
    # Total includes delivered only. Remaining queue and the immutable active
    # descriptor account for everything else. No input is discarded by model.
    check(total[0] % 6 == 0 and total[1] == total[0] * 4 // 3, "transport net sum")
    check(total[0] // 6 + remaining == produced, "transport retained/lost count")
    if policy != "stock":
        check(all((x, y) == (6, 8) for _, x, y in outputs), "FIFO manufactured a larger motion vector")
    return dict(hz=hz, imposed_completion_us=service_us, policy=policy,
                input_period_us=period, block_until_us=blocked_until,
                first_delivery_us=first_delivery, last_old_delivery_us=old_done,
                first_no_backlog_us=first_empty, retained_at_end=remaining,
                produced=produced, delivered=total[0] // 6, peak_source_depth=max_depth,
                observation_end_us=stop,
                min_completion_gap_us=min_gap, max_completion_gap_after_first_us=max_gap,
                max_decoded_step=max((x*x+y*y)**0.5 for _, x, y in outputs),
                pressure_state=vm.get(RAM + 0x6B15),
                scope="Synthetic RF completion budget and zero-cost foreground. Inputs are not derived from captured gaps. No RF/CPU/USB time measured.")


def recovery_cases(blobs, receiver):
    rows = []
    for rate in (1000, 2000, 4000, 8000):
        period = 1_000_000 // rate
        for service in sorted(set((80, 125, period, period + 25))):
            for name in ("fifo", "wake"):
                rows.append(recovery_trial(blobs[name], receiver, rate, service, name))
    for rate in (1000, 2000):
        equal = [x for x in rows if x["hz"] == rate and x["imposed_completion_us"] == 125]
        basic = next(x for x in equal if x["policy"] == "fifo")
        wake = next(x for x in equal if x["policy"] == "wake")
        check(wake["first_no_backlog_us"] is not None, "completion wake did not drain with spare capacity")
        check(basic["first_no_backlog_us"] is None and basic["retained_at_end"] > 0,
              "timer-only FIFO unexpectedly caught up at equal production/service opportunities")
    return rows


def evaluate():
    _, packages, _ = local()
    mouse = read_part(packages["mouse"], "mouse", 0)[0]
    receiver = read_part(packages["receiver"], "receiver", 0)[0]
    ch = read_part(packages["receiver"], "receiver", 1)[0]
    blobs, usb, changes = variants(mouse, ch)
    code = load_code()
    return dict(scope="Offline instruction slices and synthetic service timing only. Not a repaired firmware or validated 3554 migration.",
                original_mouse_sha256=sha(mouse), original_receiver_sha256=sha(receiver),
                original_ch564_sha256=sha(ch), patches=changes,
                packing=packing_cases(blobs, receiver, code),
                endpoint=endpoint_cases(usb, receiver, blobs, code),
                recovery=recovery_cases(blobs, receiver),
                limitations=["Successful completion timing is imposed, not generated by a radio model",
                             "Foreground, SPI and USB service costs are not measured",
                             "No finite queue can guarantee lossless delivery through an unbounded stall",
                             "Removing coalescing requires spare delivery capacity to eliminate accumulated age",
                             "Original pressure gates and connection-loss reset behavior remain unchanged"])


def as_json(value):
    """Compare archived JSON values with native tuples from in-process tests."""
    if isinstance(value, (tuple, list)):
        return [as_json(item) for item in value]
    if isinstance(value, dict):
        return {str(k): as_json(v) for k, v in value.items()}
    return value


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    result = evaluate()
    if args.check:
        expected = json.loads((Path(__file__).with_name("fifo.json")).read_bytes())
        check(as_json(result) == expected, "FIFO result differs from recorded evidence")
        print("FIFO instruction and synthetic recovery checks match.")
    else:
        print(json.dumps(result, indent=2))
