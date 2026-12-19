"""V21.21 pressure-gate + batching experiment, isolated emulation only.

One synthetic sensor increment per opportunity. A mouse software service pause
and a sender drain pause are separate inputs. No hardware, RF, SPI or USB I/O.
"""
import json
from math import hypot
from struct import pack, unpack
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP,
                               UC_ARM_REG_R0, UC_ARM_REG_R1)

from check_wireless_cadence import Scheduler, BASE, RAM, QUEUE, STATE, PROFILE, OUT, SP, RATES
from compare_motion import Receiver, REGS, RETURN, xy_sum
from verify_v6s import check, local, read_part, sha


class Sender(Scheduler):
    def __init__(self, blob, hz=2000):
        check(hz in (1000, 2000), "motion test only covers 1 and 2 kHz")
        super().__init__(blob, stop_at_gate=False)
        for a,b in [(0x211B0,0x21438), (0x21628,0x2174C), (0x358DA,0x35928),
                    (0x3A317,0x3A31F)]:
            self.u.mem_write(a, blob[a-BASE:b-BASE])
        # Timing services, non-motion buttons and auxiliary traffic are not modeled.
        for a in (0x28CC4,0x374E2,0x28D64,0x20534,0x220E8,0x21538,0x28404):
            self.u.hook_add(UC_HOOK_CODE, self.stub, begin=a, end=a)
        self.u.mem_write(RAM+0x59C,b"\x02")
        self.u.mem_write(PROFILE+16,bytes([RATES.index(hz)]))
        self.tick = 0
        self.dx = self.dy = 0
        self.reads = []
        self.transitions = []

    def stub(self,u,addr,size,opaque):
        if addr == 0x28404:
            # Model a sensor accumulating relative movement until it is read.
            u.mem_write(u.reg_read(UC_ARM_REG_R0),pack(">h",self.dx))
            u.mem_write(u.reg_read(UC_ARM_REG_R1),pack(">h",self.dy))
            u.mem_write(RAM+0xE01F,b"\4")
            self.reads.append((self.tick,self.dx,self.dy))
            self.dx = self.dy = 0
        u.reg_write(UC_ARM_REG_R0,0)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    def depth(self):
        write, read = unpack("<II",self.u.mem_read(QUEUE+12,8))
        return write-read

    def move(self,x,y,*,run_task=True):
        self.tick += 1
        self.dx += x
        self.dy += y
        if run_task:
            old = self.u.mem_read(STATE,1)[0]
            self.run(0x21628)
            new = self.u.mem_read(STATE,1)[0]
            if old != new:
                self.transitions.append([self.tick,self.depth(),new])
        check(0 <= self.depth() <= self.capacity, "queue invariant")

    def consume(self):
        before = self.depth()
        check(before>0, "empty")
        self.u.mem_write(RAM+0x6B1B,b"\0")
        self.u.mem_write(OUT,bytes(50))
        self.run(0x20C78)
        n = self.u.mem_read(OUT,1)[0]
        check(n in (6,7,12), "unexpected motion shape")
        return before-self.depth(), bytes(self.u.mem_read(OUT+5,n))


class Sink(Receiver):
    def __init__(self, blob):
        super().__init__(blob,"stock",b"")
        self.u.mem_write(0x20AA6,blob[0x20AA6-BASE:0x20B56-BASE])
        self.setup()

    def accept_motion(self, data):
        # Pass only synthetic motion records to a local function in the second VM.
        check(len(data) in (6,7,12) and data[0]>>4 == 2, "motion group only")
        args = bytes([len(data),1,0,0,0])+data
        u = self.u
        for reg,value in zip(REGS,unpack("<4I",args[:16].ljust(16,b"\0"))):
            u.reg_write(reg, value)
        u.mem_write(SP,args[16:].ljust(64,b"\0"))
        u.reg_write(UC_ARM_REG_SP,SP)
        u.reg_write(UC_ARM_REG_LR,RETURN|1)
        u.emu_start(0x20A79, RETURN, count=12000)
        check(u.reg_read(UC_ARM_REG_PC)==RETURN and u.reg_read(UC_ARM_REG_SP)==SP,"receiver exit")
        check(0 < self.depth() <=16, "unexpected output")
        return [self.pop() for _ in range(self.depth())]


def drain(sender, sink):
    consumed = []
    output = []
    while sender.depth():
        n, data = sender.consume()
        check(n > 0, "no progress draining pending samples")
        consumed.append(n)
        output.extend(sink.accept_motion(data))
    return consumed,output


def profile(mouse_blob, rx_blob, ticks):
    m = Sender(mouse_blob)
    rx = Sink(rx_blob)
    rx.setup()
    for _ in range(ticks):
        m.move(6,8)
    before = m.depth()
    used, out = drain(m,rx)
    check((m.dx,m.dy)==(0,0) and xy_sum(out)==(ticks*6,ticks*8), "net motion under backlog")
    return dict(opportunities=ticks, before_drain=before, reads=len(m.reads),
                state_changes_tick_depth_state=m.transitions, first_drain=used[0],
                receiver_items=len(out), peak_multiple=round(max(hypot(v[1],v[2]) for v in out)/10,4))


def simulate(mouse_blob,rx_blob,inputs,read_each_time,hz=2000):
    m = Sender(mouse_blob,hz)
    rx = Sink(rx_blob)
    rx.setup()
    for i,(x,y) in enumerate(inputs):
        m.move(x,y,run_task=read_each_time or i==len(inputs)-1)
    before = m.depth()
    used,out = drain(m,rx)
    check((m.dx,m.dy)==(0,0) and not m.transitions, "not a low occupancy case")
    check(xy_sum(out)==tuple(map(sum,zip(*inputs))),"missing displacement")
    return dict(mouse_reads=len(m.reads), pending=before, service_sizes=used,
                receiver_count=len(out), largest_step=round(max(hypot(v[1],v[2]) for v in out),4),
                net_xy=xy_sum(out))


def estimates(raw, idx, window):
    # Estimate speed exclusively from the flanks, excluding both affected records.
    # First movement is ordinary. Assign the remaining time to the next report.
    _, _, ms, x,y = raw
    edges = list(range(idx-window,idx))+list(range(idx+2,idx+2+window))
    duration = ms[idx]+ms[idx+1]-0.5
    nearby_time = sum(ms[j] for j in edges)
    delta = [sum(axis[j] for j in edges)*duration/nearby_time for axis in (x,y)]
    count = max(1,round(duration/0.5))
    a,b = delta
    series = [(round(a*(i+1)/count)-round(a*i/count),
               round(b*(i+1)/count)-round(b*i/count)) for i in range(count)]
    return series


def evaluate():
    from analyze_capture import DEFAULT, PIN, read_capture, scan
    from statistics import median
    _, packages, _ = local()
    mouse,_ = read_part(packages["mouse"],"mouse",0)
    rx,_ = read_part(packages["receiver"],"receiver",0)
    raw = read_capture(DEFAULT)
    check(raw[0]["sha256"]==PIN, "different recording")
    # Select by time and local motion alone. The large successor is not a filter.
    indices=scan(raw)["all_long_gap_ids"]
    check(len(indices)==9,"input recording changed")
    events=[]
    for i in indices:
        observed=(raw[3][i+1],raw[4][i+1])
        step=hypot(*observed)
        tests={}
        for flank in (6,12,24):
            path=estimates(raw,i,flank)
            total=tuple(map(sum,zip(*path)))
            tests[str(flank)]=round(100*hypot(total[0]-observed[0],total[1]-observed[1])/step,3)
        motion=estimates(raw,i,12)
        late_tx=simulate(mouse,rx,motion,True)
        late_read=simulate(mouse,rx,motion,False)
        check(late_tx["receiver_count"]==len(motion) and late_read["receiver_count"]==1,"output shape")
        check(late_tx["net_xy"]==late_read["net_xy"],"totals differ")
        check(late_tx["mouse_reads"]==len(motion) and late_read["mouse_reads"]==1,"read timing")
        check(late_tx["largest_step"]<step/5 and late_read["largest_step"]>step*0.9,"shape regression")
        events.append(dict(peak_id=i+1, measured_xy=observed, measured_length=round(step,4),
                           modeled_periods=len(motion), normal_reads_delayed_drain=late_tx,
                           coalesced_input=late_read, relative_vector_error_percent_by_flank=tests))
    depths=[profile(mouse,rx,n) for n in (11,12,13,14,99,100,101,110,146,1001,1012)]
    check([d["before_drain"] for d in depths]==[11,12,13,14,99,100,101,102,106,201,202],
          "depth transitions changed")
    check(depths[-1]["state_changes_tick_depth_state"]==[[101,101,1],[1001,201,2]], "local state mismatch")
    return dict(recording=raw[0]["sha256"],mouse_nordic=sha(mouse),receiver_nordic=sha(rx),
                scope="Independent V21.21 function tests only. The accumulation model is imposed, not observed in a device. No clock, RF, USB, confirmation feedback or old image.",
                baseline_inputs="one increment per nominal 0.5 ms opportunity, single stable button state, both queues empty before each event, drain after the pause, no new input while draining",
                constant_step=[6,8], backlog_cases=depths, observations=events,
                median_vector_error_pct={str(w):median(e["relative_vector_error_percent_by_flank"][str(w)] for e in events) for w in (6,12,24)})


if __name__=="__main__":
    print(json.dumps(evaluate(),indent=2))
