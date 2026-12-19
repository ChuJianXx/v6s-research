"""V21.21 virtual pre-read: a single owner, no new queue or intentional TX delay.

Only emulated firmware slices. Send opportunities, eligibility, motion, compute
time and independent availability are inputs, never inferred from host logs.
"""
from math import hypot
from struct import pack, unpack
from statistics import median
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,
                               UC_ARM_REG_PC,UC_ARM_REG_LR)
from check_frame_sync import main, LAB, REF
from build_motion import packaged_text
from ch564_motion import Bridge, burst
from replay_wireless_loop import (Loop, BASE, RAM, FLAG, STATE, CTX, WORKER, PROFILE,
                                  frame, read_capture, active_windows, ONE, DEFAULT, PIN_ONE, PIN)
from verify_v6s import check, local, read_part, sha

BUDGET = 32
LEAD = 48
# Test code is linked to callbacks only inside the VM. No hardware access.
SLICES = [(0x28404,0x28418),(0x27F6C,0x280C4),(0x38C70,0x38C78)]


class SlotVM(Loop):
    def __init__(self,mouse,receiver,code,hz):
        super().__init__(mouse,receiver,hz)
        u=self.u
        for a,b in SLICES:
            u.mem_write(a,mouse[a-BASE:b-BASE])
        u.mem_write(RAM+0x1690,pack("<I",0x38C70))
        check(self.get(0x38C74,4)==0x27F6D,"unexpected 0x6E driver")
        u.mem_map(WORKER,4096,UC_PROT_READ|UC_PROT_EXEC)
        u.mem_write(WORKER,code)
        u.mem_write(CTX,pack("<8I",0x21629,0x21131,0,0,0,0,0,0))
        self.skip=False
        self.spi=0
        self.read_times=[]
        self.recoveries=0
        for a in (0x21628,0x24868,0x3168C):
            u.hook_add(UC_HOOK_CODE,self.service,begin=a,end=a)

    def stub(self,u,pc,size,user):
        if pc==0x28404:
            return  # use the actual 0x6E path through the 0x16 burst
        super().stub(u,pc,size,user)

    def service(self,u,pc,size,user):
        result=0
        if pc==0x21628:
            if not self.skip:
                return
            self.skip=False
            result=self.get(CTX+16,4)
        elif pc==0x24868:
            pin=u.reg_read(UC_ARM_REG_R0)
            check((pin,self.spi) in ((0,0),(1,3)),"unexpected select")
            self.spi=1 if pin==0 else 0
        else:
            ptr=u.reg_read(UC_ARM_REG_R1)
            tx,nt,rx,nr=unpack("<4I",u.mem_read(ptr,16))
            if self.spi==1:
                check(nt==1 and self.get(tx)==0x16 and nr==0,"burst address")
                self.spi=2
            else:
                check(self.spi==2 and nt==0 and nr==6,"burst length")
                status=128 if self.dx or self.dy else 0
                u.mem_write(rx,pack("<BBhh",status,0,self.dx,self.dy))
                self.reads.append((self.tick,self.dx,self.dy))
                self.read_times.append(self.now_us)
                self.dx=self.dy=0
                self.spi=3
        u.reg_write(UC_ARM_REG_R0,result)
        u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))

    def action(self,kind,generation,left=0):
        for reg,val in zip((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3),
                           (CTX,generation,kind,left)):
            self.u.reg_write(reg,val)
        self.run(WORKER)
        check(self.spi==0,"unfinished transaction")
        return self.u.reg_read(UC_ARM_REG_R0)

    def eligible(self,*,for_recovery=False):
        # The model supplies a serialized opportunity only in steady state.
        return (self.get(RAM+0x5AC)==2 and self.get(RAM+0x6ACC)==0
                and self.get(RAM+0xE0FB)!=3 and self.get(RAM+0x5E8)==0
                and self.get(STATE)==0 and (for_recovery or self.get(FLAG)==0)
                and self.get(RAM+0xE0D1)==0 and self.get(RAM+0xE0D2)==0
                and self.get(PROFILE+16)==(3 if self.hz==1000 else 4)
                and self.depth()==0 and self.pending is None)

    def cycle(self,xy,*,early=False,reserved=False,blocked=False,lead=LEAD,hold_tx=False,
              on_ready_us=None):
        # The advance lead is a model input. Quantize the physical displacement
        # once per interval, carrying the rest to the following read.
        t=(self.tick+1)*self.timer_us
        prev=len(self.reads)
        prepared=False
        remaining=xy
        recoverable=early and not blocked and self.eligible(for_recovery=True)
        if early and not blocked and self.eligible():
            self.now_us=t-lead
            remaining=tuple(round(v*lead/self.timer_us) for v in xy)
            self.dx+=xy[0]-remaining[0]
            self.dy+=xy[1]-remaining[1]
            prepared=bool(self.action(1,self.tick+1,lead))
            check(prepared==(BUDGET<=lead<=120),"deadline acceptance")
        self.pulse(remaining,service=False)
        if blocked:
            check(len(self.reads)==prev,"read without executor")
        elif reserved and prepared:
            check(self.get(FLAG)==1 and self.action(3,self.tick)==1,"missing reserved send")
            self.u.mem_write(FLAG,b"\0")
        else:
            if prepared:
                self.skip=bool(self.action(2,self.tick))
                check(self.skip,"missing normal handoff")
            self.dispatch()
            check(not self.skip,"missed sample handoff")
        if not blocked:
            check(len(self.reads)==prev+1 and self.get(FLAG)==0,"lost or duplicate read")
        # A late regular collection, on a link that explicitly offers immediate
        # service. Only use a lone fresh item. Never displace queued/active work.
        if (on_ready_us is not None and recoverable and not prepared and self.pending is None
                and self.depth()==1 and self.get(STATE)==0 and self.get(RAM+0x585)==1
                and self.get(RAM+0x584)==1 and self.get(RAM+0x6B1B)&1==0):
            check(0<=on_ready_us<self.timer_us-LEAD,"no opportunity before next read")
            self.now_us=t+on_ready_us
            self.run(0x21130)
            check(self.pending is not None and self.depth()==0,"recovery failed")
            self.recoveries+=1
        if self.pending is not None and not hold_tx:
            self.finish()
        check(self.depth()>=0 and not self.transitions,"unexpected pressure")
        return prepared


CASES=("stock","stock_blocked","pre","pre_reserved","pre_no_cpu","pre_tx_wait",
       "pre_one_refusal","ready_one_refusal","ready_no_cpu")


def run_case(m,path,scenario,ref):
    early=not scenario.startswith("stock")
    inputs=[path[0]]*5+path+[path[-1]]*(len(path)+5)
    for i,xy in enumerate(inputs):
        k=i-5
        pause=0<=k<len(path)-1
        refused=(k==0 and scenario.endswith("_refusal")) or (k==len(path)-1 and scenario.endswith("_no_cpu"))
        m.cycle(xy,early=early,
                reserved=pause and scenario=="pre_reserved",
                blocked=pause and (scenario=="stock_blocked" or scenario.endswith("_no_cpu")),
                hold_tx=pause and scenario=="pre_tx_wait",
                lead=0 if refused else LEAD,
                on_ready_us=BUDGET if scenario.startswith("ready") else None)
    pending=m.depth()
    start=5*m.timer_us
    # Select only sustained movement. Retain one ordinary sample before the delay.
    span=[r for r in m.sent if r[0]>=start]
    gap=max(b[0]-a[0] for a,b in zip(span,span[1:]))
    ratio=max(hypot(x,y)/ref for t,x,y in span)
    first_steps=[r[1:] for r in span[:len(path)+1]]
    # The final partial input is emitted when motion stops. Include this in totals,
    # but not the steady-motion gap or age measurements.
    for _ in range(5):
        m.cycle((0,0),early=early)
    check(m.depth()==0 and m.pending is None and (m.dx,m.dy)==(0,0),"incomplete drain")
    sent=[r[1:] for r in m.sent]
    reads=[(t,r[1:]) for t,r in zip(m.read_times,m.reads) if r[1:]!=(0,0)]
    check([xy for t,xy in reads]==sent,"read/send order")
    check(tuple(map(sum,zip(*inputs)))==tuple(map(sum,zip(*sent))),"net XY")
    delays=[s[0]-r[0] for s,r in zip(m.sent,reads)]
    check(min(delays)>=0,"premature send")
    if scenario in ("pre","pre_reserved"):
        check(set(delays)=={LEAD} and gap==m.timer_us,"missed low-latency deadline")
    if scenario=="stock":
        check(set(delays)=={m.timer_us} and gap==m.timer_us,"stock timing")
    if scenario=="pre_one_refusal":
        check(max(delays)==m.timer_us and pending==1,"backlog handoff")
    if scenario.startswith("ready"):
        check(m.recoveries==1 and pending==0 and max(delays)==LEAD,"re-entry")
        if scenario=="ready_one_refusal":
            check(gap==m.timer_us+BUDGET,"recovery gap")
    if scenario=="pre_reserved":
        check(m.get(CTX+24,4)==len(path)-1,"reserved coverage")
    return dict(longest_gap_us=gap,peak_multiple=round(ratio,4),residual_depth=pending,
                max_read_to_completion_us=max(delays),net_xy_checked=True),first_steps


def safety(init):
    m=init()
    for xy in [(0,0)]*8:
        m.cycle(xy,early=True)
    check(not m.sent,"idle created motion")
    check(m.action(1,100,31)==0 and m.action(1,100,121)==0,"too early or late")
    check(m.action(1,100,32)==1 and m.action(1,100,48)==0,"duplicate claim")
    check(m.action(3,101)==0 and m.get(CTX+28,4)==1 and m.pending is None,"stale sample")
    for addr,bad in ((RAM+0xE0D1,1),(RAM+0xE0D2,1),(RAM+0x5AC,0),(STATE,2),
                     (RAM+0x6ACC,1),(RAM+0xE0FB,3),(RAM+0x5E8,1),(PROFILE+16,6)):
        old=m.get(addr)
        m.u.mem_write(addr,bytes([bad]))
        check(not m.eligible(),"invalid prefetch mode")
        m.u.mem_write(addr,bytes([old]))
    m=init()
    # Unsuccessful completion must retry the old sample, not reopen the read.
    m.cycle((50,-40),early=True,hold_tx=True)
    check(not m.eligible(),"overlapping send")
    m.finish(False)
    check(len(m.reads)==1,"retry sampled twice")
    m.finish()
    seq=[(-14,8),(0,-5),(200,-150),(-200,150),(0,1),(-3,-4),(0,0)]*6
    for i,xy in enumerate(seq):
        m.cycle(xy,early=True,reserved=i%2==0)
    m.cycle((0,0),early=True)
    check([r[1:] for r in m.sent]==[r[1:] for r in m.reads if any(r[1:])],"reversal sequence")
    check(tuple(map(sum,zip(*(r[1:] for r in m.sent))))==
          tuple(map(sum,zip(*([(50,-40)]+seq)))),"reversal total")
    return True


def event_delay_bounds(hz):
    # Every us of the period is a possible ready time (1..T). Old reads at
    # T then sends at 2T. Early reads at T-L then sends at T or at 2T.
    period=1_000_000//hz
    ready=range(1,period+1)
    stock=[2*period-r for r in ready]
    pre=[(period if r<=period-LEAD else 2*period)-r for r in ready]
    differences=[a-b for a,b in zip(stock,pre)]
    check(min(differences)==0 and max(differences)==period,"ideal wait boundary")
    # A cost overrun misses the nominal opportunity in a strict slot model.
    return dict(ready_phases=len(stock), earlier=sum(d>0 for d in differences),
                same=sum(d==0 for d in differences),later=sum(d<0 for d in differences),
                stock_wait_us=[min(stock),median(stock),max(stock)],
                early_wait_us=[min(pre),median(pre),max(pre)],
                cost_us_and_slot_miss_if_started_48us_early=[
                    [cost,cost>LEAD] for cost in (16,32,48,49,64,96)])


def evaluate():
    _,pk,_=local()
    mouse=read_part(pk["mouse"],"mouse",0)[0]
    rx=read_part(pk["receiver"],"receiver",0)[0]
    ch=read_part(pk["receiver"],"receiver",1)[0]
    bridge=Bridge(ch)
    code=packaged_text(LAB/"slot_read.c",LAB/"slot_thumb.json")
    recordings=[]
    for hz,source,pin in ((1000,ONE,PIN_ONE),(2000,DEFAULT,PIN)):
        def init():
            return SlotVM(mouse,rx,code,hz)
        guards=safety(init)
        raw=read_capture(source)
        meta,t,dt,x,y=raw
        check(meta["sha256"]==pin,"input changed")
        rows=[]
        for i,ref in active_windows(list(map(hypot,x,y))):
            if dt[i]<5:
                continue
            path,_=frame(raw,i,1000/hz)
            results={}
            for mode in CASES:
                result,series=run_case(init(),path,mode,ref)
                results[mode]=result
                if mode=="pre_reserved":
                    usb,used=burst(bridge,series,len(path))
                    check(used==[len(path)],"busy EP2 shape")
                    results["ep2_busy_peak_multiple"]=round(hypot(*usb[1])/ref,4)
            check(results["pre"]==results["pre_reserved"],"unnecessary pause penalty")
            rows.append(dict(gap_id=i,**results))
        check(len(rows)==(25 if hz==1000 else 9),"unexpected gaps")
        summary={}
        for name in CASES:
            v=[r[name] for r in rows]
            summary[name]=dict(peak_at_least_3x=sum(q["peak_multiple"]>=3 for q in v),
                               worst_ratio=max(q["peak_multiple"] for q in v),
                               gap_at_least_5ms=sum(q["longest_gap_us"]>=5000 for q in v),
                               worst_gap_us=max(q["longest_gap_us"] for q in v),
                               max_read_to_completion_us=max(q["max_read_to_completion_us"] for q in v),
                               residual_depths=sorted({q["residual_depth"] for q in v}))
        recordings.append(dict(hz=hz,source=pin,guard_tests=guards,
                               ideal_delays=event_delay_bounds(hz),summary=summary,
                               ep2_busy_at_least_3x=sum(r["ep2_busy_peak_multiple"]>=3 for r in rows),
                               windows=rows))
    return dict(reference=REF,mouse=sha(mouse),receiver=sha(rx),ch564=sha(ch),slot_code=sha(code),
                lead_us=LEAD,min_forecast_us=BUDGET,
                scope="The isolated 0x6E motion path receives synthetic six-byte SPI responses. No physical device or over-the-air timing. One serialized owner. Read availability and completion times imposed. No new oscillator behavior assumed in this experiment.",
                scenarios="An eligible early read is performed 48 us before the scheduled submit. Normal and reserved opportunities complete at that deadline unless held. A refused early read uses the existing path until the queue drains. The EP2 case is a separate no-timebase test with N queued items and N injected busy events.",
                recordings=recordings)


if __name__=="__main__":
    main(evaluate,"slot-read.json")
