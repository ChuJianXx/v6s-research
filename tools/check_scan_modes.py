"""V21.21 sensor selection check. Only emulated RAM and offline code are used.
No HID interface, peripheral accesses, network requests or flash operations.
The counts are callbacks to the SPI write routine, never measured sensor FPS.
"""
import json
from struct import unpack_from

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_LR)
from verify_v6s import local, read_part, check, sha

BASE = 0x1F000
SP = 0x2000F000
PROFILE = 0x200010E0
ACTIVE = 0x2000E105
BUF = 0x2000E106
MODE = 0x200005AC
DRIVER = 0x20001690
CACHE = {0x53: 0x200005D3, 0x6E: 0x200005D4}
RATES = [125, 250, 500, 1000, 2000, 4000, 8000]
# Narrow slices only. The hardware calls are intercepted before executing them.
SLICES = [(0x206A8, 0x20734), (0x234FC, 0x23E48), (0x24580, 0x24628),
          (0x2480C, 0x24844), (0x24894, 0x27070), (0x274DC, 0x27946),
          (0x27E6C, 0x27F6C), (0x281E8, 0x28220), (0x283CE, 0x283F0),
          (0x28474, 0x28488), (0x28500, 0x28528), (0x28550, 0x285C8),
          (0x2A304, 0x2A34C), (0x2A568, 0x2A580),
          (0x29D66, 0x29E9C), (0x2A74E, 0x2A7A0), (0x2A87C, 0x2A898),
          (0x2AEB8, 0x2AF10), (0x38C70, 0x38D58)]
DRIVERS = {0x53: 0x38CE4, 0x6E: 0x38C70}
# Stop at the shared tail, before re-applying other user options (DPI, etc).
END = {0x53: 0x245A2, 0x6E: 0x27E8E}


class Sensor:
    def __init__(self, b, chip, wireless=True):
        u = self.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        u.mem_map(BASE, 0x1C000, UC_PROT_READ | UC_PROT_EXEC)
        u.mem_map(0x20000000, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        for a, z in SLICES:
            u.mem_write(a, b[a-BASE:z-BASE])
        self.chip = chip
        self.writes = []
        self.saved = []
        for fn in [0x28AC4, 0x22BE0, 0x34DC0, 0x345F6, 0x34DF6, 0x34DBC,
                   0x2194C, 0x21438, 0x21A24]:
            u.hook_add(UC_HOOK_CODE, self.mock, begin=fn, end=fn)
        # Execute the dispatch after the physical sensor ID read.
        self.run(0x283CE, 0x283DE, chip)
        check(self.get(DRIVER, 4) == DRIVERS[chip], "driver selection")
        self.set(MODE, 2 if wireless else 0)
        self.set(ACTIVE, 1)
        self.base = PROFILE + 0x160
        self.set(0x20001734, 0x28501, 4)  # callback registered at 0x207e8
        self.set(CACHE[chip], 255)
        self.set(self.base + 3, 1)   # use the second DPI slot
        self.set(self.base + 4, 5)
        self.set(self.base + 6, 800, 2)

    def get(self, addr, n=1):
        return int.from_bytes(self.u.mem_read(addr, n), "little")

    def set(self, addr, v, n=1):
        self.u.mem_write(addr, v.to_bytes(n, "little"))

    def mock(self, u, pc, size, user):
        a, b, n = [u.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
        if pc in (0x34DC0, 0x345F6):
            self.writes.append((a & 255, b & 255))
        elif pc == 0x28AC4:
            self.saved.append((b, n, self.get(b)))
        # Storage, delays, timer setup and sensor reads have no hardware side effects.
        u.reg_write(UC_ARM_REG_R0, 0)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    def run(self, start, end, a=0, b=0):
        u = self.u
        u.reg_write(UC_ARM_REG_SP, SP)
        u.reg_write(UC_ARM_REG_LR, 0x1F001)
        u.reg_write(UC_ARM_REG_R0, a)
        u.reg_write(UC_ARM_REG_R1, b)
        u.emu_start(start | 1, end, count=12000)
        check(u.reg_read(UC_ARM_REG_PC) == end, f"unexpected stop at {u.reg_read(UC_ARM_REG_PC):#x}")

    def select(self, fps_flag, competitive, rate, dpi):
        self.writes = []
        self.saved = []
        self.set(self.base + 1, competitive)
        self.set(self.base + 0x10, RATES.index(rate))
        self.set(self.base + 8, dpi, 2)
        # Trigger the original table entry with a decoded 20K settings value.
        self.set(BUF+4, fps_flag)
        self.u.reg_write(UC_ARM_REG_R2, 39)
        self.u.reg_write(UC_ARM_REG_R4, BUF)
        self.run(0x29D66, END[self.chip])
        check(self.saved == [(self.base+0x142, 1, fps_flag)], "storage request")
        check(self.get(0x2000E0D1) == 1, "pending flag")
        self.set(BUF+4, 255)
        self.run(0x2AEB8, 0x2AEE8)
        check((self.get(BUF+1), self.get(BUF+4)) == (39, fps_flag), "readback field")
        return dict(cache_id=self.get(CACHE[self.chip]), write_calls=len(self.writes),
                    write_trace_sha256=sha(bytes(w for xy in self.writes for w in xy)))

    def delayed_reapply(self):
        self.writes = []
        self.set(0x20001694, 999, 4)
        self.run(0x28568, END[self.chip])
        check(not self.get(0x2000E0D1), "pending flag not cleared")
        return len(self.writes)

    def switch_performance(self, competitive):
        """Exercise the performance handler and its deferred apply with side services stubbed."""
        self.writes = []
        self.set(BUF+4, competitive)
        self.u.reg_write(UC_ARM_REG_R2, 18)
        self.u.reg_write(UC_ARM_REG_R4, BUF)
        self.run(0x29D66, 0x29EBA)
        check(self.get(self.base+1) == competitive and self.get(0x2000E0D1) == 1, "performance")
        check(not self.writes and self.get(0x20001694, 4) == 0, "deferred reapply")
        calls = self.delayed_reapply()
        return {"performance":competitive, "sample":self.get(self.base+0x142),
                "cache_id":self.get(CACHE[self.chip]), "delayed_calls":calls}


def evaluate():
    _, binaries, _ = local()
    b, _ = read_part(binaries["mouse"], "mouse", 0)
    entry = 0x29D70 + 2*unpack_from("<H", b, 0x29D70-BASE+39*2)[0]
    check(entry == 0x2A74E, "dispatch changed")
    outputs, sequences = [], {}
    for chip in (0x6E, 0x53):
        sensor = Sensor(b, chip)
        for hz in RATES:
            for dpi in (1100, 4000, 4001, 10000, 10001):
                for perf in (0, 1):
                    row = dict(sensor_id=hex(chip), rate_hz=hz, dpi=dpi, competitive=perf)
                    for flag in (0, 1):
                        sensor.set(CACHE[chip], 255)  # force a cold mode selection
                        out = sensor.select(flag, perf, hz, dpi)
                        check(out["write_calls"] > 0, "no cold configuration writes")
                        trace = out.pop("write_trace_sha256")
                        row["on" if flag else "off"] = dict(**out, sequence=trace[:12])
                        sequences[trace[:12]] = trace
                    row["different"] = row["off"]["sequence"] != row["on"]["sequence"]
                    outputs.append(row)
    primary = Sensor(b, 0x6E)
    steps = []
    for perf, flag in [(0,0), (1,0), (1,1), (1,1), (1,0)]:
        out = primary.select(flag, perf, 2000, 1100)
        steps.append(dict(competitive=perf, sample=flag, selected=out["cache_id"],
                          calls=out["write_calls"], delayed_calls=primary.delayed_reapply()))
    check([s["selected"] for s in steps] == [4, 10, 12, 12, 10], "2K mode sequence")
    check(steps[3]["calls"] == 0 and steps[4]["calls"] > 0, "idempotence")
    preferred = [v for v in outputs if v["dpi"] == 1100 and v["sensor_id"] == "0x6e"]
    check(len(preferred)==14 and all(v["different"] for v in preferred), "1100 DPI mismatch")
    changing = Sensor(b, 0x6E)
    changing.select(0, 0, 2000, 1100)
    toggle = [changing.switch_performance(v) for v in (1,0)]
    changing.select(1, 0, 2000, 1100)
    toggle.extend(changing.switch_performance(v) for v in (1,0))
    check([s["cache_id"] for s in toggle] == [10,4,12,12], "performance selection")
    check([s["delayed_calls"] for s in toggle] == [140,136,0,0], "performance reapply")
    return dict(mouse_nordic=sha(b), mode="synthetic wireless profile, slot 1",
                scope="Calls to write routine for the selected preset, common tail excluded. No physical FPS or SPI measurements.",
                scenarios=len(outputs), distinct_on_off=sum(v["different"] for v in outputs),
                toggle_2000hz_1100dpi=steps, performance_2000hz_1100dpi=toggle,
                trace_digests=sequences, cases=outputs)


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
