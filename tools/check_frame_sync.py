"""Offline sensor clock experiment. Only a simulated oscillator can be steered.

No physical sensor, register writes, external inputs, threads or firmware patches.
Use a rational timebase for non-integer frame/slot ratios. Timing in ns.
"""
import argparse
from fractions import Fraction
import json
from math import ceil
from statistics import mean
from struct import pack, unpack
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_LR
from build_motion import packaged_text
from check_scan_modes import Sensor
from verify_v6s import ROOT, check, sha, local, read_part

REF = "0df8cf37628a9485a0fc4272dd8c49d1c31a60e7"
LAB = ROOT/"lab"
FRAMES = (Fraction(13000), Fraction(40000,3), Fraction(20000))
RATES = (1000,2000)
CODE = 0x400000
END = CODE+1024
RAM = 0x20000000
OBS = RAM+64
LEAD = 48000
NS = 1_000_000_000
WARM = 120
MEASURE = 360


def timing(values):
    ordered = sorted(values)
    def percentile(p):
        return round(ordered[ceil(len(ordered)*p)-1]/1000,4)
    return dict(mean=round(mean(values)/1000,4), p50=percentile(.50),
                p99=percentile(.99), maximum=percentile(1))


def grid(fps,hz,margin):
    frame = NS/fps
    interval = NS//hz
    n = (fps/hz).denominator
    ages = [(margin+i*interval)%frame for i in range(n)]
    counts = [int((interval+ages[i]-ages[(i+1)%n])/frame) for i in range(n)]
    check(sum(counts)==fps*n/hz,"frame ratio")
    return ages,counts


class OscillatorControl:
    def __init__(self):
        self.code = packaged_text(LAB/"frame_sync.c",LAB/"sync_thumb.json")
        u = self.vm = Uc(UC_ARCH_ARM,UC_MODE_MCLASS|UC_MODE_THUMB)
        u.mem_map(CODE,4096,UC_PROT_READ|UC_PROT_EXEC)
        u.mem_map(RAM,4096,UC_PROT_READ|UC_PROT_WRITE)
        u.mem_write(CODE,self.code)

    def reset(self):
        self.vm.mem_write(RAM,bytes(28))

    def state(self):
        return unpack("<3i4I",self.vm.mem_read(RAM,28))

    def step(self,edge,age,frame,period,quantum,valid=1):
        u = self.vm
        u.mem_write(OBS,pack("<6i",edge,age,frame,period,quantum,valid))
        for r,v in ((UC_ARM_REG_SP,RAM+4096),(UC_ARM_REG_LR,END|1),
                    (UC_ARM_REG_R0,RAM),(UC_ARM_REG_R1,OBS)):
            u.reg_write(r,v)
        u.emu_start(CODE|1,END,count=500)
        check(u.reg_read(UC_ARM_REG_PC)==END and u.reg_read(UC_ARM_REG_SP)==RAM+4096,"oscillator return")
        value = u.reg_read(UC_ARM_REG_R0)
        if value>=2**31:
            value -= 2**32
        check(value in (-quantum,0,quantum),"unbounded trim")
        return value


def boundaries(c):
    c.reset()
    args = (32000,18000,50000,500000,500)
    for _ in range(10):
        check(c.step(*args)==0,"no phase error")
    check(c.state()[3]==8 and c.step(51000,*args[1:])==0 and c.state()[-2]==1,"single outlier")
    check(c.step(*args)==0,"outlier recovery")
    check(c.step(42000,*args[1:])<0,"late edge")
    check(c.step(*args,valid=0)==0 and not any(c.state()[:5]),"no edge")
    check(c.step(22000,*args[1:])>0,"early edge")
    c.reset()
    values = [c.step(39000,*args[1:]) for _ in range(6)]
    check(min(values)==-500 and max(values)==0,"fractional correction")
    for bad in ((0,18000,0,500000,500),(20000,18000,50000,0,500),(20000,18000,50000,500000,0)):
        check(c.step(*bad)==0 and not any(c.state()[:5]),"invalid input")
    c.reset()
    check(c.step(49000,1000,50000,500000,500)==0,"phase wrap")
    return True


def trial(c,fps,hz,margin,quantum,ppm,phase,noise=2000,skip=(),effective=True):
    """Physical oscillator is hypothetical. One edge observed per continuous-motion read.
    Only completed frames may be read. An adjustment cannot change an edge already scheduled.
    A positive ppm error here means a longer frame period.
    """
    c.reset()
    interval = NS//hz
    targets,counts = grid(fps,hz,margin)
    targets = [round(a) for a in targets]
    nominal = float(NS/fps)
    natural = nominal*(1+ppm/1e6)
    next_edge = natural*phase
    prev = 0
    trim = 0
    ages,errors,steps,adjustments,raw_ready = [],[],[],[],[]
    for i in range(1,WARM+MEASURE+1):
        # Same bounded late/early variation in each arm. Never derive a
        # time stamp from the eventual output of a future sample.
        jitter = ((i*31337+i*i*131+137)%2001-1000)*noise//1000
        instant = i*interval+jitter
        first = next_edge
        n = 0
        while next_edge<=instant:
            last = next_edge
            next_edge += natural + (trim if effective else 0)
            n += 1
        check(n and first>prev and last<=instant<next_edge,"causal edge order")
        raw_ready.append(last)
        age = instant-last
        captured = round(round((first-(i-1)*interval)*16/1000)*1000/16)
        trim = (c.step(captured,targets[(i-1)%len(counts)],round(nominal),
                       interval,quantum,int(i not in skip)) if quantum else 0)
        if i in skip:
            check(trim==0,"no fresh edge")
        ages.append(age)
        errors.append(int(n!=counts[(i-1)%len(counts)]))
        steps.append(n)
        adjustments.append(trim)
        prev=instant
    return dict(ages=ages, errors=errors, counts=steps, trim=adjustments,
                ready=raw_ready, rejects=c.state()[-2])


def group(c,fps,hz,margin,q,noise=2000,effective=True,drifts=(-3000,0,3000)):
    ages,errors,acquisition,adjustments,counts=[],[],[],[],[]
    worst = 0
    for ppm in drifts:
        for phase in (0.07,0.31,0.61,0.93):
            d=trial(c,fps,hz,margin,q,ppm,phase,noise,effective=effective)
            ages.extend(d["ages"][WARM:])
            errors.extend(d["errors"][WARM:])
            acquisition.extend(d["errors"][:WARM])
            counts.extend(d["counts"][WARM:])
            adjustments.extend(d["trim"][WARM:])
            worst=max(worst,sum(d["errors"][WARM:]))
    return dict(reads=len(ages),frame_age_us=timing(ages),counts=sorted(set(counts)),
                off_pattern=sum(errors), off_pattern_pct=round(sum(errors)*100/len(errors),3),
                initial_off_pattern=sum(acquisition),initial_reads=len(acquisition),
                worst_case_off_pattern=worst, nonzero_trim=sum(x!=0 for x in adjustments))


def probe_profiles(mouse):
    result=[]
    for rate in RATES:
        for competitive in (0,1):
            for flag in (0,1):
                vm=Sensor(mouse,0x6E)
                cfg=vm.select(flag,competitive,rate,1100)
                bank=None
                found={}
                for reg,val in vm.writes:
                    if reg==127:
                        bank=val
                    elif (bank,reg) in ((7,0x42),(6,0x53),(6,0x62)):
                        found[f"{bank:02X}:{reg:02X}"]=f"{val:02X}"
                check(len(found)==3,"unexpected mode script")
                result.append(dict(hz=rate,competitive=competitive,flag_20k=flag,cache=cfg["cache_id"],
                                   writes=found))
                expected=("25","01","01") if flag else (("14","03","02") if competitive else ("28","03","01"))
                check(tuple(found[k] for k in ("07:42","06:53","06:62"))==expected,"sensor trace changed")
    return result


def evaluate():
    _,packages,_=local()
    mouse=read_part(packages["mouse"],"mouse",0)[0]
    c=OscillatorControl()
    guards=boundaries(c)
    rows=[]
    for fps in FRAMES:
        for hz in RATES:
            ages,counts=grid(fps,hz,18000)
            plain=group(c,fps,hz,18000,0)
            arms={}
            for m,q in ((18000,500),(18000,1250),(12000,500),(8000,500)):
                arms[f"margin{m//1000}_step{q}"]=group(c,fps,hz,m,q)
            # With no physical clock response, the same inputs must yield
            # the same ages as free run even though the controller is active.
            base=trial(c,fps,hz,18000,0,3000,0.31)
            passive=trial(c,fps,hz,18000,500,3000,0.31,effective=False)
            check(base["ready"]==passive["ready"] and any(passive["trim"]),"passive control")
            missing=trial(c,fps,hz,18000,500,3000,0.31,skip=range(200,217))
            rows.append(dict(fps=str(fps),hz=hz,ratio=str(fps/hz),
                ages_at_18us=[round(float(v/1000),4) for v in ages],
                mean_at_18us=round(float(mean(ages)/1000),4),counts_at_18us=counts,
                free=plain,controls=arms,no_actuation_matches_free=base["ready"]==passive["ready"],
                after_missing_17_edges_us=timing(missing["ages"][216:248])))
    return dict(reference=REF,source_mouse=sha(mouse),controller=sha(c.code),controls_pass=guards,
                scope="Offline virtual oscillator only. No sensor write, hardware timing or observed V6S oscillator. No USB or RF. Nominal FPS are separate hypotheses.",
                design="18,12,8 us target margins. Average FPS unchanged by the reference grid. First MOTION edge captured on a 16 MHz clock. A correction takes effect after the already scheduled frame. A null/invalid observation resets the estimator.",
                conditions="4 starting phases x {-3000,0,+3000} ppm of period error. +/-2 us bounded read jitter, independently replayed. Per trial, 120 acquisition + 360 steady reads. Actuator quantum is hypothetical, in ns per frame. Off-pattern counts refer to an anchored rational grid, not packet loss.",
                sensor_1100dpi=probe_profiles(mouse),results=rows)


def main(build,file):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    actual=build()
    if args.check:
        text=json.loads((ROOT/"audit"/file).read_text(encoding="utf8"))
        check(actual==text,"simulation differs from "+file)
        print("Offline results match audit/"+file)
    else:
        print(json.dumps(actual,indent=2))


if __name__=="__main__":
    main(evaluate,"frame-sync.json")
