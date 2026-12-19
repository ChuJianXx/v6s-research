"""Compare a short prefix to a pair of representable, real motion subgroups."""
from random import Random
from collections import Counter
from unicorn import UC_HOOK_CODE
from build_motion import packaged_text
from check_integrity import (Mouse,RadioSink,Endpoint,EdgeGuard,record,signature,expanded,
                             load_code,ARG,BUF,TEST,RATES,ROOT,sha,check,read_part,local)
from struct import unpack_from
import argparse
import json

PAIR=TEST+3072


class Paired(Mouse):
    def __init__(self,mouse,code,pair):
        super().__init__(mouse,code)
        check(len(pair)<=1024,"fixture")
        self.u.mem_write(PAIR,pair)
        self.insts=0
        self.measure=None

    def count(self,u,pc,size,ctx):
        self.insts+=1

    def profile(self):
        self.measure=self.u.hook_add(UC_HOOK_CODE,self.count,begin=TEST,end=TEST+4095)

    def plan(self):
        snap,base=super().plan()
        if base[0] in (1,4):
            status,n,data=self.c_call(PAIR,ARG,BUF,base[1])
            if status:
                check(status==6 and n>base[1] and len(data)==10,"invalid replacement")
                return snap,(status,n,data)
        return snap,base


def optimal(items):
    # Exhaustive independent oracle: check every legal cut, minimize peak
    # at the longest obtainable prefix. Only single-vector homogeneous input.
    runs={}
    cap=len(items)
    for i in range(cap):
        sx=sy=0
        for j in range(i,cap):
            x,y=items[j]
            if sx*x<0 or sy*y<0:break
            sx+=x
            sy+=y
            if not (-32768<=sx<=32767 and -32768<=sy<=32767):break
            runs[i,j+1]=(sx,sy)
    for end in range(cap,1,-1):
        choices=[(runs[0,k],runs[k,end]) for k in range(1,end) if (0,k) in runs and (k,end) in runs]
        if choices:
            return end,choices
    raise ValueError("one item per independent vector must fit")


def exhaustive(m,r):
    rng=Random(60218)
    totals=Counter()
    cycles={}
    for hz in RATES[3:]:
        cap=m.caps[RATES.index(hz)]
        for k in range(370):
            if k%5==0:
                items=[(rng.randrange(5000,20001),rng.randrange(-9000,0)) for _ in range(cap)]
            elif k%5==1:
                items=[(rng.randint(-32768,32767),rng.randint(-32768,32767)) for _ in range(cap)]
            elif k%5==2:
                items=[(1,1)]*(cap//2)+[(-2,3)]*(cap-cap//2)
            elif k%5==3:
                items=[(rng.choice((0,1,4095,4096,16384,32767)),rng.choice((0,-1,-32768))) for _ in range(cap)]
            else:
                items=[(7,-8)]*cap
            rows=[record(x,y,3) for x,y in items]+[record(0,0)]*(100-cap)
            m.start(rows,hz,rng.randrange(700),rng.randrange(16))
            best,valid=optimal(items)
            m.insts=0
            n,payload,reason=m.send()
            check(n==best,"pair length shorter than reference")
            totals[reason]+=1
            if m.measure:
                cycles[reason]=max(cycles.get(reason,0),m.insts)
            r.setup()
            output=r.accept(payload)
            check(signature(output)==signature(expanded(rows[:n])),"pair total mismatch")
            if reason=="paired":
                check(tuple(x[1:3] for x in output) in valid,"subgroups are not real sums")
    return dict(cases=sum(totals.values()),outcomes=dict(totals),
                max_executed_candidate_instructions=cycles)


def workload(m,r,ep,items,hz):
    m.start(items,hz,698,seq=15,triple=hz==8000)
    r.setup()
    n=0
    sizes=[]
    accepted=[]
    stream=[]
    payloads=[]
    while n<len(items):
        count,data,why=m.send()
        sizes.append(count)
        payloads.append(len(data))
        previous=stream[-1][0] if stream else 0
        part=r.accept(data)
        check(signature(part,previous)==signature(expanded(items[n:n+count],previous),previous),
              "radio chronology")
        stream.extend(part)
        accepted.extend([len(sizes)-1]*count)
        n+=count
    check(n==len(items) and len(stream)<=400,"unexpected output size")
    decoded,usb_sizes=ep.batch(stream,53,4)
    check(signature(decoded)==signature(expanded(items)),"USB or event chronology")
    return dict(first_group=sizes[0],first_bytes=payloads[0],submits=len(sizes),
                payload_bytes=sum(payloads),max_decoded_axis=max(max(abs(x[1]),abs(x[2])) for x in stream),
                usb_submits=len(usb_sizes)),accepted


def evaluate():
    _,pk,_=local()
    m=read_part(pk["mouse"],"mouse",0)[0]
    r=read_part(pk["receiver"],"receiver",0)[0]
    u=read_part(pk["receiver"],"receiver",1)[0]
    code=load_code()
    pair=packaged_text(ROOT/"lab/paired_prefix.c",ROOT/"lab/paired_thumb.json")
    rx=RadioSink(r)
    ep=Endpoint(u,EdgeGuard(code["separate_report"]))
    basic=Mouse(m,code)
    twin=Paired(m,code,pair)
    twin.profile()
    verify=exhaustive(twin,rx)
    twin=Paired(m,code,pair)
    results=[]
    for hz in RATES[3:]:
        for name in ("steady","extreme","full_scale","single_turn","zigzag","wheel","mixed"):
            items=[]
            for j in range(160):
                if name=="steady":v=record(6,8)
                if name=="extreme":v=record(4500,-4500)
                if name=="full_scale":v=record(32767,-32768)
                if name=="single_turn":v=record(200 if j<4 else -200,100)
                if name=="zigzag":v=record((-1)**j*12,2)
                if name=="wheel":v=record(1,-1,wheel=(-1)**j)
                if name=="mixed":
                    v=record(100,200,pan=1) if j%13==12 else record(8200,1,(j//9)%3)
                items.append(v)
            a,x=workload(basic,rx,ep,items,hz)
            b,y=workload(twin,rx,ep,items,hz)
            # Full-scale input is the purpose of this optional experiment. It
            # may legitimately change the number of radio submissions while
            # preserving the exact ordered motion stream.
            if name in ("steady","wheel"):
                check(a==b and x==y,"unnecessary pair change")
            results.append(dict(hz=hz,case=name,basic=a,twin=b,
                                later_than_basic=sum(j>i for i,j in zip(x,y)),
                                earlier_than_basic=sum(j<i for i,j in zip(x,y)),
                                worst_relative_service_slots=max(j-i for i,j in zip(x,y))))
    return dict(code=sha(pair),oracle=verify,
                limits="A/B over 160 queued records. No interleaved new production. Slots count successful submissions, not elapsed time. Payload bytes exclude on-air overhead. Model only. Additional executable instructions are VM counts, not cycles. No CPU budget assumed.",
                results=results)


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check",action="store_true")
    args=ap.parse_args()
    result=evaluate()
    if args.check:
        check(result==json.loads((ROOT/"audit/paired.json").read_bytes()),"paired result changed")
        print("Paired prefix replay matches.")
    else:
        print(json.dumps(result,indent=2))
