"""Exercise V21.21 mouse foreground control flow and downstream accumulation.

Inputs are synthetic motion deltas and abstract task/completion timing. No radio
peripherals, external HID, physical clock, network or persistent storage.
"""
import json
from math import fsum, hypot
from build_motion import packaged_text
from compare_wireless_rates import ONE, DEFAULT, WIRED, PIN_ONE, PIN, WIRED_HASH
from analyze_capture import read_capture, active_windows
from unicorn import UC_PROT_READ, UC_PROT_EXEC
from statistics import median
from struct import pack, unpack_from
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R11, UC_ARM_REG_SP,
    UC_ARM_REG_PC, UC_ARM_REG_LR
)
from check_pause_shapes import Sender, Sink
from ch564_motion import Bridge, burst, checks as bridge_checks, recovery
from check_wireless_cadence import BASE, RAM, SP, STOP, PROFILE, STATE, RATES, OUT
from verify_v6s import ROOT, local, read_part, check, sha

SEM = RAM+0x6D4
FLAG = RAM+0xE021
EVENT = RAM+0x8400
EXTRA=[
    (0x2026C,0x202E2),(0x20358,0x2035A),(0x203EC,0x20418),
    (0x2066C,0x20694),(0x206D4,0x20734),(0x20838,0x2098C),
    (0x20994,0x20AEC),(0x20C50,0x20C78),
    (0x21130,0x21174),(0x218BC,0x218E2),(0x2192C,0x21940),
    (0x22BC4,0x22BE0),(0x32090,0x32132)]
# Omit services not needed for the pending-motion test: buttons, LEDs,
# settings, idle transitions, battery, watchdog and power management.
AUX=[0x290A0,0x29424,0x22A68,0x28BA8,0x205D0,0x28794,0x20B20,0x29564,
     0x2849C,0x29358,0x22274,0x217B0,0x219BC,0x28568,0x2C4E4,0x2F2BC]


class Loop(Sender):
    def __init__(self, mouse, receiver, hz):
        super().__init__(mouse,hz)
        self.rx=Sink(receiver)
        self.pending=None
        self.now_us=0
        self.attempts=0
        self.sent=[]
        self.trace=[]
        self.dispatch_count=0
        self.flag_reads=0
        self.max_depth=0
        self.hz=hz
        u=self.u
        for a,b in EXTRA:
            u.mem_write(a,mouse[a-BASE:b-BASE])
        # Constants used by startup to initialize the application's .data.
        word=lambda a:unpack_from("<I",mouse,a-BASE)[0]
        dest,end,src=map(word,(0x32D28,0x32D2C,0x32D30))
        check((dest,end,src)==(RAM+64,RAM+0x70C,0x3A65C),"unexpected RAM initializer")
        u.mem_write(dest,mouse[src-BASE:src-BASE+end-dest])
        check(self.get(SEM+12,4)==1 and self.get(SEM,4)==SEM,"expected a binary semaphore")
        u.mem_write(SEM+8,bytes(4))  # already past startup, no outstanding wakeup
        u.mem_write(RAM+0x5AC,b"\x02")
        u.mem_write(RAM+0xE01D,b"\x06")
        u.mem_write(RAM+0x582,b"\0\1\1\1")  # paired, first-connection notification complete
        u.mem_write(RAM+0x59C,b"\x02")
        u.mem_write(RAM+0x5E8,b"\0")
        check(u.mem_read(PROFILE+16,1)[0]==RATES.index(hz), "rate")
        table=word(0x20994)
        u.mem_write(SP+16,mouse[table-BASE:table-BASE+8])
        for address in [*AUX,0x22BE0,0x2F10C]:
            u.hook_add(UC_HOOK_CODE,self.outer_call,begin=address,end=address)
        u.hook_add(UC_HOOK_CODE,self.boundary,begin=0x2083C,end=0x2083C)
        u.hook_add(UC_HOOK_CODE,self.consumed,begin=0x20872,end=0x20872)
        self.run(0x206D4)
        check(self.timer_us==1000000//hz,"nominal timer selection")

    def get(self,addr,size=1):
        return int.from_bytes(self.u.mem_read(addr,size),"little")

    def outer_call(self,u,pc,size,user):
        if pc==0x22BE0:
            self.timer_us=u.reg_read(UC_ARM_REG_R0)
        if pc==0x2F10C:
            ptr=u.reg_read(UC_ARM_REG_R0)
            check(ptr==OUT,"unsupported queue source")
            n=self.get(ptr)
            check(self.pending is None and ptr==OUT and n in (6,7,12),"unexpected send")
            self.pending=bytes(u.mem_read(ptr+5,n))
            self.trace.append((self.tick,"submit",self.depth()))
            self.attempts+=1
        u.reg_write(UC_ARM_REG_R0,0)
        u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))

    def boundary(self,u,pc,size,user):
        self.boundaries+=1
        if self.boundaries==2:
            u.emu_stop()

    def consumed(self,u,pc,size,user):
        self.flag_reads+=1

    def stub(self,u,pc,size,user):
        if pc==0x28404:
            self.trace.append((self.tick,"read",self.depth()))
        super().stub(u,pc,size,user)

    def dispatch(self):
        check(self.get(SEM+8,4)==1,"foreground not runnable")
        self.boundaries=0
        self.dispatch_count+=1
        before=self.get(STATE)
        for key,val in [(UC_ARM_REG_SP,SP),(UC_ARM_REG_R4,PROFILE),(UC_ARM_REG_R5,RAM+0xE105),
                        (UC_ARM_REG_R8,RAM+0xE01D),(UC_ARM_REG_R9,RAM+0xE0FB),
                        (UC_ARM_REG_R11,SEM)]:
            self.u.reg_write(key,val)
        self.u.emu_start(0x20839,STOP,count=16000)
        check(self.boundaries==2 and self.u.reg_read(UC_ARM_REG_SP)==SP and self.get(SEM+8,4)==0,
              f"foreground escape {self.u.reg_read(UC_ARM_REG_PC):#x}")
        self.max_depth=max(self.max_depth,self.depth())
        if before!=self.get(STATE):
            self.transitions.append((self.tick,self.depth(),self.get(STATE)))

    def pulse(self,xy,service=True):
        self.tick+=1
        self.now_us=self.tick*self.timer_us
        self.dx+=xy[0]
        self.dy+=xy[1]
        self.run(0x22BC4)
        check(self.get(FLAG)==1 and self.get(SEM+8,4)==1,"tick was not signalled")
        if service:
            self.dispatch()

    def finish(self,success=True):
        check(self.pending is not None,"missing transmit request")
        pending,self.pending=self.pending,None
        if success:
            records=self.rx.accept_motion(pending)
            self.sent.extend((self.now_us,rec[1],rec[2]) for rec in records)
        self.u.mem_write(EVENT,bytes([0 if success else 1]))
        self.u.reg_write(UC_ARM_REG_R0,EVENT)
        self.run(0x2026C)
        if not success:
            count=len(self.reads)
            self.dispatch()
            check(self.pending==pending and len(self.reads)==count,"replay replaced motion")


WORKER = 0x00400000
CTX = RAM + 0x8500
SCENARIOS=("normal","ack_late","retry","blocked","priority","no_cpu","priority_ack_late")


def worker_code():
    return packaged_text(ROOT/"lab/motion_deadline.c",ROOT/"lab/deadline_thumb.json")


class Trial(Loop):
    def __init__(self,mouse,receiver,hz,code):
        super().__init__(mouse,receiver,hz)
        self.u.mem_map(WORKER,4096,UC_PROT_READ | UC_PROT_EXEC)
        self.u.mem_write(WORKER,code)
        self.u.mem_write(CTX,pack("<7I",FLAG,0x21131,0x21629,0xffffffff,0,0,0))

    def priority(self,delay_us):
        # Single-owner simulation. The regular handler has not started yet.
        check(self.hz in (1000,2000) and self.get(RAM+0x5AC)==2 and
              self.get(RAM+0x6ACC)==0 and self.get(RAM+0xE0FB)!=3
              and self.get(RAM+0x5E8)==0,"nonsteady state")
        self.now_us=self.tick*self.timer_us+delay_us
        for r,v in ((UC_ARM_REG_R0,CTX),(UC_ARM_REG_R1,self.tick),
                    (UC_ARM_REG_R2,delay_us),(UC_ARM_REG_R3,self.timer_us)):
            self.u.reg_write(r,v)
        self.run(WORKER)
        self.max_depth=max(self.max_depth,self.depth())
        return self.u.reg_read(UC_ARM_REG_R0)


def exercise(mouse,receiver,code,hz,path,scenario):
    # First warm up the pipeline so exactly one ordinary sample is pending.
    m=Trial(mouse,receiver,hz,code)
    for _ in range(4):
        m.pulse(path[0])
        if m.pending:
            m.finish()
    check(m.depth()==1 and len(m.sent)==3 and len(m.reads)==4,"warm-up")
    start=m.sent[-1][0]
    before_attempts=m.attempts
    start_reads=len(m.reads)
    start_flags=m.flag_reads
    advance=(0,0)
    for i,xy in enumerate(path):
        last=i==len(path)-1
        delayed=not last and scenario in ("blocked","priority","no_cpu","priority_ack_late")
        # At a delayed read include the extra quarter-period of physical motion.
        # Subtract the same integer carry at the next boundary to preserve totals.
        tick_xy=tuple(z-a for z,a in zip(xy,advance))
        advance=(0,0)
        m.pulse(tick_xy,service=not delayed)
        if delayed and scenario.startswith("priority"):
            advance=tuple(round(z/4) for z in path[i+1])
            m.dx+=advance[0]
            m.dy+=advance[1]
            check(m.priority(m.timer_us//4)==1,"priority run failed")
        if scenario=="no_cpu" and last:
            # The worker wakes too late, after the regular handler. It must not replay.
            saved=m.now_us
            check(m.get(FLAG)==0 and m.priority(m.timer_us//4)==0,"stale tick replay")
            m.now_us=saved
        if m.pending is not None:
            if scenario=="retry" and not last:
                m.finish(False)
            elif last or scenario not in ("ack_late","priority_ack_late"):
                m.finish()
    held=dict(reads=len(m.reads)-start_reads, pending_at_release=m.depth(),
              attempts=m.attempts-before_attempts, foreground_tick_clears=m.flag_reads-start_flags,
              worker_claims=m.get(CTX+16,4))
    check(m.pending is None and not m.transitions and m.get(STATE)==0,"unexpected pressure")
    # Keep moving to check for residual queue lag after progress resumes.
    for _ in range(len(path)+4):
        m.pulse(path[-1])
        if m.pending:
            m.finish()
    rest=m.depth()
    before_drain=len(m.sent)
    # Drain only, with no additional motion. This is separate from real-time scheduling.
    while m.depth():
        old=m.depth()
        m.now_us+=m.timer_us
        m.run(0x21130)
        check(m.pending is not None and m.depth()<old,"drain blocked")
        m.finish()
    check(m.dx==0 and m.dy==0,"sensor residual")
    expected=[4*v+sum(delta[j] for delta in path)+(len(path)+4)*path[-1][j]
              for j,v in enumerate(path[0])]
    actual=[sum(row[j] for row in m.sent) for j in (1,2)]
    check(actual==expected,"lost or duplicated displacement")
    check([(x,y) for _,x,y in m.sent]==[x[1:] for x in m.reads],"record order")
    out=m.sent[3:before_drain]
    first,second=out[:2]
    check(first[1:]==path[0],"ordinary record must come first")
    return dict(**held, residual_before_idle=rest, peak_depth=m.max_depth,
                first_two_xy=[list(first[1:]),list(second[1:])],
                max_step=round(max(hypot(x,y) for _,x,y in out),4),
                max_delivery_gap_ms=round(max(v[0]-u[0] for u,v in zip(m.sent[2:],out))/1000,5),
                first_gap_ms=(first[0]-start)/1000, successor_ms=(second[0]-first[0])/1000,
                pair_span_ms=round((second[0]-start)/1000,4),
                net_xy_preserved=True), [r[1:] for r in out[:len(path)+1]]


def safety(mouse,receiver,code,hz):
    m=Trial(mouse,receiver,hz,code)
    deadline=m.timer_us//4
    check(m.priority(deadline)==0,"spurious dispatch")
    m.pulse((7,-3),False)
    check(m.priority(deadline-1)==0 and m.priority(m.timer_us)==0,"out of time")
    check(m.get(FLAG)==1 and m.depth()==0,"stale service consumed pending signal")
    check(m.priority(deadline)==1 and m.depth()==1,"first owner")
    check(m.priority(deadline+1)==0,"duplicate claim")
    # A leftover wakeup may submit the queued sample but must not collect it twice.
    m.dispatch()
    check(len(m.reads)==1 and m.get(FLAG)==0 and m.get(SEM+8,4)==0,"duplicate sampling on wakeup")
    if m.pending is not None:
        m.finish()
    check(m.sent[-1][1:]==(7,-3),"unexpected handoff")
    # Vary the dispatch time and alternate owners. Test signed, zero and
    # reversing samples. Zero input still sets the mocked sensor-ready bit.
    seq=[(0,0),(-6,7),(-9,-7),(3,-11),(0,4),(5,-1),(1,0),(0,0)]*4
    m=Trial(mouse,receiver,hz,code)
    for i,xy in enumerate(seq):
        regular=i%2==0
        m.pulse(xy,regular)
        when=(deadline,deadline+1,2*deadline,m.timer_us-1)[(i//2)%4]
        check(m.priority(when)==int(not regular),"wrong owner")
        check(m.priority(when)==0,"second claim")
        if m.pending:
            m.finish()
    m.dispatch()
    m.finish()
    check([xy[1:] for xy in m.sent]==seq and m.depth()==0 and len(m.reads)==len(seq),
          "mixed owner sequence lost or repeated motion")
    for state in (1,2):
        m=Trial(mouse,receiver,hz,code)
        m.pulse((4,-5),False)
        m.u.mem_write(STATE,bytes([state]))
        check(m.priority(deadline)==1 and not m.reads and (m.dx,m.dy)==(4,-5),
              "worker bypassed stock pressure gate")
        m.pulse((3,2))
        check(m.reads==[(2,7,-3)],"deferred movement lost")
    return dict(hz=hz, guard_checks=True, mixed_owner_samples=len(seq), pressure_states_checked=[1,2])


def frame(raw,i,period):
    _,t,dt,x,y=raw
    # Infer missing periods using ONLY timestamps before and after the two records.
    # Four on either side avoids overlap of the two closest observed gaps.
    phase=lambda group:median(t[j]-(j-i)*period for j in group)
    step=(phase(range(i+2,i+6))-phase(range(i-4,i)))/period
    count=1+round(step)
    check(2<=count<=20,"outside the tested range")
    # Estimate motion from a wider neighborhood. Never fit the spike itself.
    adjacent=list(range(i-12,i))+list(range(i+2,i+14))
    span=fsum(dt[k] for k in adjacent)
    a,b=[sum(axis[k] for k in adjacent)*period/span for axis in (x,y)]
    path=[(round((k+1)*a)-round(k*a),round((k+1)*b)-round(k*b)) for k in range(count)]
    return path,round(step,4)


def downstream(bridge,streams,upstream,ref):
    # Copy receiver output X/Y into the modeled CH queue. No SPI framing or time.
    pairs=upstream["blocked"]["first_two_xy"]
    count=len(streams["normal"])-1
    conditions={}
    for name,origin,events,cap in (
        ("idle_count","normal",0,None), ("one_short","normal",count-1,None),
        ("busy","normal",count,None), ("busy_with_worker","priority",count,None),
        ("cap_two","normal",count,2)):
        out,used=burst(bridge,streams[origin],events,cap)
        first_two=[list(xy) for xy in out[:2]]
        same=first_two==pairs
        if name=="idle_count":
            check(out==streams["normal"],"no-count control mismatch")
        if name=="cap_two":
            check(used==[2]+[1]*(count-2),"unexpected capped drain")
        check(same==(name in ("busy","busy_with_worker")),"unexpected equivalence")
        conditions[name]=dict(events=events,first_batch=used[0],remaining=count-used[0],
                              final_drain_reports=len(used),first_two_xy=first_two,
                              same_as_blocked=same,peak_ratio=round(max(hypot(*p) for p in out)/ref,4))
    return conditions


def service_costs(bridge,records,hz,ref):
    period=1_000_000//hz
    result={}
    for slot in (125,period):
        for policy in ("stock","first_two","pairs"):
            cost=recovery(bridge,records,period,slot,policy)
            cost["peak_ratio"]=round(cost.pop("peak")/ref,4)
            result[f"{slot}us_{policy}"]=cost
    return result


def study(mouse,receiver,code,bridge,source,hz,pin):
    raw=read_capture(source)
    meta,t,dt,x,y=raw
    check(meta["sha256"]==pin,"recording changed")
    windows=dict(active_windows(list(map(hypot,x,y))))
    ids=[i for i in windows if dt[i]>=5]
    period=1000/hz
    trials=[]
    for i in ids:
        path,shift=frame(raw,i,period)
        observed=hypot(x[i+1],y[i+1])
        trial=dict(gap_id=i,observed_gap_ms=dt[i],observed_next_ms=dt[i+1],observed_first=[x[i],y[i]],
                   observed_peak=[x[i+1],y[i+1]],phase_shift_periods=shift,
                   modeled_periods=len(path), nearby_other_gap=any(k!=i and abs(k-i)<=13 for k in ids),
                   local_step=round(windows[i],4))
        result,streams={},{}
        for scenario in SCENARIOS:
            o,streams[scenario]=exercise(mouse,receiver,code,hz,path,scenario)
            px,py=o["first_two_xy"][1]
            o["next_xy_error_pct"]=round(100*hypot(px-x[i+1],py-y[i+1])/observed,3)
            o["max_multiple"]=round(o["max_step"]/windows[i],4)
            result[scenario]=o
        check(result["blocked"]["reads"]==result["blocked"]["foreground_tick_clears"]==1
              and result["priority"]["reads"]==len(path)
              and result["priority"]["worker_claims"]==len(path)-1
              and result["no_cpu"]["worker_claims"]==0,
              "lost sample accounting")
        check(result["ack_late"]["first_two_xy"]==result["retry"]["first_two_xy"]==
              result["normal"]["first_two_xy"],"transmission-only shape")
        check(result["no_cpu"]["first_two_xy"]==result["blocked"]["first_two_xy"],
              "cannot service while frozen")
        check(result["blocked"]["max_multiple"]>=3 and
              all(result[k]["max_multiple"] < 3 for k in ("normal","priority","ack_late","retry","priority_ack_late")),
              "unexpected shape classification")
        trial["models"]=result
        trial["downstream"]=downstream(bridge,streams,result,windows[i])
        trial["costs"]=service_costs(bridge,streams["normal"],hz,windows[i])
        trials.append(trial)
    summary,usb,time_fit,costs={},{},{},{}
    if trials:
        for scenario in SCENARIOS:
            v=[t["models"][scenario] for t in trials]
            summary[scenario]=dict(peak_over_3x=sum(e["max_multiple"]>=3 for e in v),
                                   median_next_vector_error_pct=round(median(e["next_xy_error_pct"] for e in v),3),
                                   within_5pct=sum(e["next_xy_error_pct"]<=5 for e in v),
                                   worst_step_multiple=max(e["max_multiple"] for e in v),
                                   worst_delivery_gap_ms=max(e["max_delivery_gap_ms"] for e in v),
                                   residual_depths=sorted(set(e["residual_before_idle"] for e in v)))
        for scenario in trials[0]["downstream"]:
            v=[t["downstream"][scenario] for t in trials]
            usb[scenario]=dict(same_first_two_as_blocked=sum(e["same_as_blocked"] for e in v),
                               at_least_3x=sum(e["peak_ratio"]>=3 for e in v),
                               max_ratio=max(e["peak_ratio"] for e in v),
                               remaining_depths=sorted({e["remaining"] for e in v}))
        for condition in trials[0]["costs"]:
            v=[t["costs"][condition] for t in trials]
            costs[condition]=dict(old_tail_us=sorted({e["last_old_submit_us"] for e in v}),
                                  first_empty_us=sorted({e["first_empty_us"] for e in v},
                                                        key=lambda x:-1 if x is None else x),
                                  remaining_depths=sorted({e["after_2n_periods"] for e in v}),
                                  max_ratio=max(e["peak_ratio"] for e in v))
        for metric in ("first_gap_ms","successor_ms","pair_span_ms"):
            expected=[t["models"]["blocked"][metric] for t in trials]
            actual=[dict(first_gap_ms=t["observed_gap_ms"],successor_ms=t["observed_next_ms"],
                         pair_span_ms=t["observed_gap_ms"]+t["observed_next_ms"])[metric] for t in trials]
            time_fit[metric]=dict(observed_median=round(median(actual),5),
                                  modeled_median=round(median(expected),5),
                                  median_absolute_error=round(median(abs(a-b) for a,b in zip(actual,expected)),5))
    return dict(source_sha256=meta["sha256"],hz=hz,gaps=len(ids),summary=summary,
                blocked_timing=time_fit,downstream_summary=usb,service_costs=costs,trials=trials)


def evaluate():
    _,packages,_=local()
    mouse=read_part(packages["mouse"],"mouse",0)[0]
    receiver=read_part(packages["receiver"],"receiver",0)[0]
    ch=read_part(packages["receiver"],"receiver",1)[0]
    controls=bridge_checks(ch,read_part(packages["mouse"],"mouse",1)[0])
    bridge=Bridge(ch)
    code=worker_code()
    tests=[safety(mouse,receiver,code,hz) for hz in (1000,2000)]
    rows=[study(mouse,receiver,code,bridge,f,hz,pin) for f,hz,pin in
          ((ONE,1000,PIN_ONE),(DEFAULT,2000,PIN),(WIRED,2000,WIRED_HASH))]
    check([r["gaps"] for r in rows]==[25,9,0],"capture selection")
    return dict(source_mouse=sha(mouse),source_receiver=sha(receiver),ch564=sha(ch),worker=sha(code),
                limits="Factory recordings used for timing and local velocity, no factory binary. V21.21 isolated Thumb and RV32 functions. No actual CPU time, RF, SPI, USB, power or host timing.",
                ch564_controls=controls,
                downstream="Separate shape test. One outstanding EP2 report. Feed receiver output with no button changes. Impose 0, N-1 or N busy 0x20 events for N queued deltas, with no real timebase. One experimental cap of 2 in VM RAM. No new motion or counted events during drain.",
                service_costs="Separate recovery test. N busy events before release, none afterwards. Time zero is the first eligible submission after release. Simulated 125 us or nominal slots. Input continues every nominal period for 2N periods. Stock, limit only first group to 2, or allow up to 2 per slot until caught up. Null means no clearance within that window. Times are synthetic submission delays, not USB or end-to-end latency.",
                controls="normal, delayed acknowledgement, retry, missed task, independent worker, no CPU time, worker with delayed acknowledgement",
                delta_input="Foreground uses a one-bit tick. A separate worker, if runnable, is given an opportunity at one quarter of the nominal period. Each run begins with one prior motion pending.",
                checks=tests,recordings=rows)


if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true",help="compare against the saved offline run")
    args=parser.parse_args()
    result=evaluate()
    if args.check:
        saved=json.loads((ROOT/"audit/wireless-loop.json").read_text(encoding="utf8"))
        check(result==saved,"wireless loop output differs from saved results")
        print("Offline motion, EP2 and recovery trials match audit/wireless-loop.json")
    else:
        print(json.dumps(result,indent=2))
