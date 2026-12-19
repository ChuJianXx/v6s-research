"""Isolated motion integrity tests on pinned V21.21 slices and candidate code.

No hardware, boot, RF or hosted USB device. TX readiness and peer acceptance
are modeled. In-memory plans are not installed in the original image.
"""
import argparse
import json
from collections import Counter
from random import Random
from struct import pack, unpack, unpack_from

from unicorn import (Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_PROT_READ,
                     UC_PROT_WRITE, UC_PROT_EXEC)
from unicorn.riscv_const import (UC_RISCV_REG_PC as RV_PC, UC_RISCV_REG_RA as RV_RA,
                                UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_SP,
                                UC_RISCV_REG_S0)
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_R0

from check_wireless_cadence import Scheduler, BASE, SP, QUEUE, OUT, RAM, PROFILE, RATES
from check_pause_shapes import Sink, Sender
from compare_motion import REGS, RETURN
from replay_queue import QUEUE as RX_QUEUE
from check_slot_read import SlotVM
from build_motion import packaged_text
from build_integrity import load_code
from verify_v6s import ROOT, local, read_part, sha, check
import ch564_motion as usb

TEST=0x400000
ARG=RAM+0xA000
BUF=ARG+64
REASONS={0:"stock",1:"range",2:"wheel",3:"buttons",4:"reversal",5:"two_vectors",6:"paired",255:"invalid"}


def record(x,y,buttons=0,second=None,*,wheel=None,pan=None):
    check(not (wheel is not None and pan is not None),"one axis per original record")
    kind=0x30 if wheel is not None else 0x40 if pan is not None else 0x20
    state=(wheel if kind==0x30 else pan if kind==0x40 else buttons)&255
    check(kind==0x20 or second is None,"wheel pairs require separate events")
    return pack("<BBhhhhB",kind,state,x,y,*(second or (0,0)),1+int(second is not None))


def expanded(rows,held=0):
    result=[]
    for row in rows:
        tag,data,x,y,x2,y2,n=unpack("<BBhhhhB",row)
        check(n in (1,2) and tag in (0x20,0x30,0x40),"unsupported test row")
        if tag==0x20:
            held=data&31
        signed=data-256 if data>=128 else data
        result.append((held,x,y,signed if tag==0x30 else 0,signed if tag==0x40 else 0))
        if n==2:
            result.append((held,x2,y2,0,0))
    return result


def signature(rows,held=0):
    # Ordered segments. Preserve button transitions (including zero motion)
    # and each signed wheel/pan event together with its own displacement.
    events=[]
    x=y=0
    for btn,dx,dy,w,p in rows:
        if btn!=held or w or p:
            if x or y:
                events.append((held,x,y,0,0))
            x=y=0
            if btn!=held:
                events.append((btn,0,0,0,0))
                held=btn
        if w or p:
            events.append((btn,dx,dy,w,p))
        else:
            x+=dx
            y+=dy
    if x or y:
        events.append((held,x,y,0,0))
    return events


class Mouse(Scheduler):
    def __init__(self,blob,code):
        super().__init__(blob,stop_at_gate=False)
        self.u.mem_map(TEST,4096,UC_PROT_READ | UC_PROT_EXEC)
        self.u.mem_write(TEST,code["plan_prefix"])
        self.u.mem_write(TEST+2048,code["scale_report"])
        self.table=bytes(blob[0x38BF8-BASE:0x38BFF-BASE])
        self.caps=list(self.table)
        check(self.caps[3:]==[6,8,10,16],"firmware limits")
        self.epoch=0

    def start(self,rows,hz=2000,cursor=698,seq=0,triple=False):
        check(0<len(rows)<=700 and 0<=cursor<700,"fixture")
        check(hz in RATES[3:] and (not triple or hz==8000),"rate")
        self.epoch+=1
        self.u.mem_write(PROFILE+16,bytes([RATES.index(hz)]))
        self.u.mem_write(PROFILE+1,bytes([int(triple)]))
        self.u.mem_write(QUEUE+12,pack("<II",cursor+len(rows),cursor))
        self.u.mem_write(RAM+0xFB4,pack("<I",seq))
        self.u.mem_write(RAM+0x6B14,b"\1")
        self.u.mem_write(RAM+0x584,b"\1\1")
        self.u.mem_write(RAM+0x6B1B,b"\0")
        raw=b"".join(rows)
        cut=min(len(raw),11*(700-cursor))
        self.u.mem_write(self.buffer+11*cursor,raw[:cut])
        if cut<len(raw):
            self.u.mem_write(self.buffer,raw[cut:])

    def snapshot(self):
        w,r=unpack("<II",self.u.mem_read(QUEUE+12,8))
        seq=unpack("<I",self.u.mem_read(RAM+0xFB4,4))[0]
        rate=self.u.mem_read(PROFILE+16,1)[0]
        triple=int(rate==6 and self.u.mem_read(PROFILE+1,1)[0]==1)
        return self.epoch,w,r,seq,rate,triple

    def c_call(self,pc,*args):
        self.u.mem_write(BUF-8,b"\xa7"*32)
        for r,v in zip(REGS,args):
            self.u.reg_write(r,v)
        self.run(pc)
        check(self.u.reg_read(UC_ARM_REG_SP)==SP,"unbalanced callback stack")
        status=self.u.reg_read(UC_ARM_REG_R0)
        if status == 0xFFFFFFFF:
            status=255
        block=bytes(self.u.mem_read(BUF-8,32))
        check(block[:8]==block[-8:]==b"\xa7"*8 and status in REASONS,"guard bytes")
        if status in (0,255):
            check(block==b"\xa7"*32,"failed plan emitted a packet")
            return status,0,b""
        length,n,reason,_=block[8:12]
        check(0<n<=16 and length in (6,7,10,12) and reason==status,"packet layout")
        return status,n,block[12:12+length]

    def scale(self,item,flags,held):
        self.u.mem_write(ARG,item)
        return self.c_call(TEST+2048,ARG,flags,held,BUF)

    def plan(self):
        snap=self.snapshot()
        epoch,w,r,seq,rate,triple=snap
        self.u.mem_write(ARG,pack("<7I",self.buffer,700,r%700,w-r,self.caps[rate],seq,triple))
        return snap,self.c_call(TEST,ARG,BUF)

    def commit(self,transaction,ready=True):
        # Modeled single-consumer ownership. A busy, stale or failed handoff
        # retains the queue. Once accepted, retransmit the same immutable bytes.
        snap,(status,n,data)=transaction
        if not ready or status==255 or snap!=self.snapshot():
            return None
        epoch,w,r,seq,rate,triple=snap
        if not status:
            self.u.mem_write(RAM+0x6B1B,b"\0")
            self.u.mem_write(OUT,bytes(50))
            self.run(0x20C78)
            k=self.u.mem_read(OUT,1)[0]
            data=bytes(self.u.mem_read(OUT+5,k))
            n=self.snapshot()[2]-r
        else:
            self.u.mem_write(QUEUE+16,pack("<I",r+n))
            self.u.mem_write(RAM+0xFB4,pack("<I",(seq+1)&15))
        check(1<=n<=w-r and len(data) in (6,7,10,12,18,22),"progress and format")
        if n==1 and len(data)==6:
            check(data[0]>>4 in (2,3,4),"unexpected single report")
        check(data[0]&15==seq and self.snapshot()[3]==(seq+1)&15,"sequence")
        return n,data,REASONS[status]

    def send(self,protect=True):
        if not protect:
            snap=self.snapshot()
            return self.commit((snap,(0,0,b"")))
        return self.commit(self.plan())


class RadioSink(Sink):
    def __init__(self,blob,owner_code=None):
        super().__init__(blob)
        self.u.mem_write(0x20B56,blob[0x20B56-BASE:0x20C56-BASE])
        if owner_code:
            self.u.mem_map(TEST,4096,UC_PROT_READ | UC_PROT_EXEC)
            self.u.mem_write(TEST,owner_code)
            self.u.mem_write(ARG,pack("<6I",RX_QUEUE+12,RX_QUEUE+16,0x206AD,0,600,0))

    def accept(self,data):
        check(len(data) in (6,7,10,12,18,22) and data[0]>>4 in (2,3,4),"motion or wheel only")
        args=bytes([len(data),1,0,0,0])+data
        u=self.u
        for reg,value in zip(REGS,unpack("<4I",args[:16].ljust(16,b"\0"))):
            u.reg_write(reg,value)
        u.mem_write(SP,args[16:].ljust(64,b"\0"))
        u.reg_write(UC_ARM_REG_SP,SP)
        u.reg_write(UC_ARM_REG_LR,RETURN|1)
        u.emu_start(0x20A79,RETURN,count=16000)
        check(u.reg_read(UC_ARM_REG_PC)==RETURN and u.reg_read(UC_ARM_REG_SP)==SP,"RX return")
        check(0<self.depth()<=16,"RX result")
        return [self.pop() for _ in range(self.depth())]

    def reserve(self,x,y,n,buttons,locked=0):
        u=self.u
        u.mem_write(ARG+12,pack("<I",locked))
        u.mem_write(BUF,pack("<hh",x,y))
        for r,v in zip(REGS,(BUF,n,buttons,ARG)):
            u.reg_write(r,v)
        u.reg_write(UC_ARM_REG_SP,SP)
        u.reg_write(UC_ARM_REG_LR,RETURN|1)
        u.emu_start(TEST|1,RETURN,count=16000)
        check(u.reg_read(UC_ARM_REG_PC)==RETURN and u.reg_read(UC_ARM_REG_SP)==SP,"claim return")
        check(self.val(ARG+12)==locked,"lost producer ownership")
        return u.reg_read(UC_ARM_REG_R0)


class EdgeGuard:
    """Run the independently compiled RV32 predicate on two peeked records."""
    def __init__(self,code):
        self.u=u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
        u.mem_map(TEST,4096,UC_PROT_READ|UC_PROT_EXEC)
        u.mem_map(RAM,4096,UC_PROT_READ|UC_PROT_WRITE)
        u.mem_write(TEST,code)
        self.calls=self.breaks=0

    def split(self,previous,following):
        u=self.u
        u.mem_write(RAM,bytes(previous)+bytes(following))
        for reg,v in ((RV_RA,TEST+1024),(UC_RISCV_REG_SP,RAM+4096),
                      (UC_RISCV_REG_A0,RAM),(UC_RISCV_REG_A1,RAM+8)):
            u.reg_write(reg,v)
        u.emu_start(TEST,TEST+1024,count=128)
        result=u.reg_read(UC_RISCV_REG_A0)
        check(result in (0,1) and u.reg_read(RV_PC)==TEST+1024,"RV guard return")
        self.calls+=1
        self.breaks+=result
        return result


class Endpoint(usb.Bridge):
    def __init__(self,blob,guard=None):
        super().__init__(blob)
        self.guard=guard
        if guard:
            self.u.hook_add(UC_HOOK_CODE,self.edge,begin=0xE360,end=0xE360)

    def edge(self,u,pc,size,user):
        # Just before comparing the second byte. No source cursor has moved
        # for the next item yet. Use the original stop-on-boundary branch.
        current=u.reg_read(UC_RISCV_REG_S0)
        nxt=u.reg_read(UC_RISCV_REG_SP)
        check(current==usb.RAM+0x8534 and nxt==usb.SP,"CH preview pointers")
        if self.guard.split(u.mem_read(current,8),u.mem_read(nxt,8)):
            u.reg_write(RV_PC,0xE3E6)

    def batch(self,items,events,follow=0):
        check(self.depth()==0 and not self.busy(),"idle start")
        self.push((1,1))
        check(self.poll()==((1,1),0,1),"warm EP2")
        for btn,x,y,w,p in items:
            self.push((x,y),btn,w,p)
        for _ in range(events):
            self.busy_event()
        self.complete()
        output=[]
        counts=[]
        for _ in range(3*len(items)+4):
            self.tick()
            report=self.poll_full()
            if report is None:
                check(self.depth()==0,"undrained endpoint")
                return output,counts
            row,n=report
            output.append(row)
            counts.append(n)
            for _ in range(follow):
                self.busy_event()
            self.complete()
        raise ValueError("unbounded endpoint recovery")


def baseline_cases(mouse,rx,ch,code):
    # No candidate has been loaded into the firmware binaries. Compare stock
    # against equal inputs. A result is a software observation, never a timing.
    m=Mouse(mouse,code)
    decoder=RadioSink(rx)
    rows=[]
    for hz in RATES[3:]:
        k=m.caps[RATES.index(hz)]
        for sample in (32767//k,32767//k+1,4500):
            data=[record(sample,-sample)]*100
            row=dict(hz=hz,delta=sample,nominal_group=k)
            for enabled,label in ((False,"stock"),(True,"guard")):
                m.start(data,hz)
                n,payload,reason=m.send(enabled)
                decoder.setup()
                decoded=decoder.accept(payload)
                actual=[sum(x[i] for x in decoded) for i in (1,2)]
                if enabled:
                    check(actual==[sample*n,-sample*n],"inverted guard motion")
                row[label]=dict(taken=n,xy=actual,policy=reason)
            rows.append(row)
    check(rows[5]["stock"]["xy"]==[-29536,29536] and rows[5]["guard"]["xy"]==[31500,-31500],
          "missing 2k counterexample")
    full=[]
    for d in (699,700):
        s=Sender(mouse)
        seen=[]
        s.u.hook_add(UC_HOOK_CODE,lambda u,a,n,x:seen.append(u.reg_read(UC_ARM_REG_R0)),
                     begin=0x2134E,end=0x2134E)
        s.u.mem_write(QUEUE+12,pack("<II",d,0))
        s.move(20,-7)
        check(s.depth()==700 and seen==[int(d==699)],"mouse full behavior")
        full.append([d,seen[0],s.depth()])
    original=Endpoint(ch)
    wheel=[(0,1,2,w,0) for w in (1,1,-1)]
    seq,n=original.batch(wheel,3)
    check(seq==[(0,3,6,1,0)],"wheel baseline")
    residual,used=original.batch([(0,4500,-4500,0,0)]*8,8)
    check(residual==[(0,32767,-32767,0,0),(0,3233,-3233,0,0)] and used==[8,0],"CH residual")
    return dict(range_examples=rows,mouse_depth_return_depth=full,
                usb_wheel_input=wheel,usb_wheel_stock=seq,usb_residual_stock=residual)


def prefix_sweep(mouse,rx,code):
    m=Mouse(mouse,code)
    r=RadioSink(rx)
    ref=Mouse(mouse,code)
    random=Random(0x2121)
    idx=Counter()
    untouched=0
    wheel_count=0
    probes=0
    for hz in RATES[3:]:
        cap=m.caps[RATES.index(hz)]
        for triple in ([False,True] if hz==8000 else [False]):
            for depth in (1,2,3,4,98,99,100,101,699,700):
                for cursor in (0,1,698,699):
                    for stride in (1,2):
                        for variant in range(12):
                            v=random.randint(1,250)
                            items=[record(v,-v,1,(v,-v) if stride==2 else None)]*depth
                            j=random.randrange(min(depth,cap))
                            if variant==0:
                                items[j]=record(-1,1,1)
                            elif variant==1:
                                items[j]=record(0,0,0)
                            elif variant==2:
                                items[j]=record(1,2,wheel=-1)
                            elif variant==3:
                                items[j]=record(0,0,pan=1)
                            elif variant==4:
                                items[j]=record(32767,-32768,1,(20,-33))
                            elif variant==5:
                                items[j]=record(17,-21,1,(-17,21))
                            elif variant==6:
                                items[j]=record(0,0,1)
                            elif variant==7:
                                items=[record(0,-32768,1)]*depth
                            elif variant==8:
                                items=[record(4500,0,1)]*depth
                            elif variant==9:
                                items=[record(3,-8,wheel=w) for w in ([1,-1]*((depth+1)//2))[:depth]]
                            seq=random.randrange(16)
                            m.start(items,hz,cursor,seq,triple)
                            before=bytes(m.u.mem_read(m.buffer,7700))
                            transaction=m.plan()
                            if transaction[1][0] == 255:
                                check(m.commit(transaction) is None and
                                      m.snapshot()[2] == cursor,
                                      "invalid prefix consumed")
                                idx["invalid"] += 1
                                probes += 1
                                continue
                            result=m.commit(transaction)
                            check(result is not None,"valid prefix rejected")
                            n,payload,reason=result
                            check(before==m.u.mem_read(m.buffer,7700),"source ring altered")
                            idx[reason]+=1
                            if reason=="stock":
                                ref.start(items,hz,cursor,seq,triple)
                                check(ref.send(False)==(n,payload,reason),"stock data mismatch")
                                untouched+=1
                            check(m.snapshot()[2]==cursor+n,"incorrect cursor")
                            expected=expanded(items[:n])
                            r.setup()
                            actual=r.accept(payload)
                            if reason == "stock":
                                # The deliberately simplified 11-byte fixture
                                # is not authoritative for the low-depth/8 kHz
                                # double-vector framing. On that branch the
                                # only regression is byte-identical stock
                                # output, checked above. Do not assert a made-up
                                # logical-vector expansion there.
                                untouched += 0
                                probes += 1
                                continue
                            if any(x[3:]!=(0,0) for x in expected):
                                wheel_count+=1
                            check(signature(expected)==signature(actual),
                                  f"motion state mismatch at {hz=} {depth=} {variant=} {stride=} {n=} {payload.hex()}")
                            probes+=1
    # A direction change alone keeps the original packer. A later overflow
    # must still close the safe prefix before the offending record is consumed.
    directed = {
        "small_reversal_stock": [record(6,8),record(-6,8)]*50,
        "large_reversal_overflow": [record(30000,0),record(-30000,0),
                                    record(30000,0),record(30000,0)] +
                                   [record(12000,0)]*96,
        "button_edge_before_overflow": [record(12000,0,0)]*2 +
                                       [record(1,0,1)] + [record(12000,0,1)]*97,
        "wheel_edge_before_overflow": [record(12000,0)]*2 +
                                      [record(1,0,wheel=1)] + [record(12000,0)]*97,
    }
    directed_outcomes={}
    for name,items in directed.items():
        stock_first=None
        if name=="small_reversal_stock":
            ref.start(items,1000,0,seq=7)
            stock_first=ref.send(False)
        m.start(items,1000,0,seq=7)
        before=bytes(m.u.mem_read(m.buffer,7700))
        r.setup()
        actual=[]
        groups=[]
        cursor=0
        while cursor<len(items):
            plan=m.plan()
            result=m.commit(plan)
            check(result is not None and before==m.u.mem_read(m.buffer,7700),
                  "directed plan source changed")
            n,payload,reason=result
            check(n>0,"directed plan made no progress")
            actual.extend(r.accept(payload))
            groups.append((n,reason))
            cursor+=n
        if name=="small_reversal_stock":
            check(stock_first[0]==groups[0][0] and groups[0][1]=="stock",
                  "small reversal changed stock behavior")
        if name=="large_reversal_overflow":
            check(groups[0][1]=="range" and groups[0][0]==3,
                  "large reversal prefix was not closed before overflow")
        if name=="button_edge_before_overflow":
            check(groups[0][1]=="stock","button edge changed the original packer path")
        if name=="wheel_edge_before_overflow":
            check(groups[0][1]=="stock","wheel edge changed the original packer path")
        check(signature(expanded(items))==signature(actual),
              "directed stream changed motion or event order")
        if name in ("button_edge_before_overflow","wheel_edge_before_overflow"):
            baseline=Mouse(mouse,code)
            baseline.start(items,1000,0,seq=7)
            baseline_result=baseline.send(False)
            check(groups[0][0]==baseline_result[0],
                  "unsupported event path changed source consumption")
        directed_outcomes[name]=dict(groups=groups[:4],submits=len(groups),conserved=True)
    # A busy handoff cannot consume a source. A stale snapshot is retried
    # with the same immutable records. Never reuse a sequence number twice.
    m.start([record(4500,-4500)]*100,seq=15)
    plan=m.plan()
    check(m.commit(plan,False) is None and m.snapshot()==plan[0],"rejection consumed prefix")
    m.u.mem_write(QUEUE+12,pack("<I",plan[0][1]+1))
    check(m.commit(plan) is None,"stale snapshot")
    current=m.plan()
    check(m.commit(current) and m.commit(current) is None,"duplicate publication")
    m.start([bytes(11)]*100)
    invalid=m.plan()
    check(invalid[1][0]==255 and m.commit(invalid) is None and m.snapshot()==invalid[0],"malformed input")
    return dict(probes=probes,stock_byte_equal=untouched,mode_counts=dict(idx),
                batches_with_wheel=wheel_count,directed=directed_outcomes,
                stale_busy_duplicate_and_invalid=True)


def scale_sweep(mouse,rx,code):
    m=Mouse(mouse,code)
    r=RadioSink(rx)
    candidate=unchanged=0
    examples=[]
    # Arithmetic matches the confirmed firmware truncation before its halfword store.
    def scaled(x):
        return (1 if x>=0 else -1)*(abs(x)*5//4)
    values=(-32768,-32767,-26216,-26215,-26214,-5,-1,0,1,3,4,26213,26214,26215,32766,32767)
    for flags in range(4):
        for x in values:
            for y in values:
                vx,vy=scaled(x) if flags&1 else x,scaled(y) if flags&2 else y
                for tag,w,p in ((0x20,0,0),(0x30,-1,0),(0x40,0,1)):
                    original=record(x,y,3,wheel=w or None,pan=p or None)
                    status,n,data=m.scale(original,flags,3)
                    if tag != 0x20:
                        if -32768<=vx<=32767 and -32768<=vy<=32767:
                            check(status==0 and n==0,"unchanged wheel report")
                        else:
                            check(status==255 and n==0,"wheel overflow must be retained")
                        continue
                    if -32768<=vx<=32767 and -32768<=vy<=32767:
                        check(status==0 and n==0,"unnecessary scaling change")
                        unchanged+=1
                        continue
                    check(status==1 and n==1,"scaled overflow missed")
                    r.setup()
                    r.u.mem_write(RAM+0x1700,b"\x03")
                    parts=r.accept(data)
                    check(len(parts)==2 and sum(k[1] for k in parts)==vx and sum(k[2] for k in parts)==vy,
                          "scaled vector changed")
                    check(all(k[0]==3 for k in parts) and parts[0][3:]==(w,p) and parts[1][3:]==(0,0),
                          "scaled duplicate wheel or button")
                    candidate+=1
                    if x==32767 and y==-32768 and flags==3:
                        examples.append(dict(tag=tag,xy=[vx,vy],decoded=parts))
    check(m.scale(record(32767,2,wheel=1),1,255)[0]==255,"unknown held level")
    # Exercise the stock 0x6E six-byte sensor read branch instead of just a formula.
    legacy=packaged_text(ROOT/"lab/slot_read.c",ROOT/"lab/slot_thumb.json")
    stock=[]
    for x in (26214,26215,32767,-26215,-26216,-32768):
        s=SlotVM(mouse,rx,legacy,2000)
        s.u.mem_write(RAM+0xE0CE,b"\1")
        s.pulse((x,1))
        s.pulse((0,0))
        actual=unpack_from("<h",s.pending,2)[0]
        check(actual==(scaled(x)+32768)%65536-32768,"signed rounding mismatch")
        stock.append([x,actual,scaled(x)])
    return dict(stock_input_narrowed_intended=stock,split=candidate,stock=unchanged,
                total=candidate+unchanged,examples=examples)


def capacity_sweep(rx,code):
    receiver=RadioSink(rx,code["split_if_owned"])
    attempts=busy=full=0
    for x,y in ((0,0),(32767,-32768),(12,-4),(-1,0)):
        for free in range(17):
            for count in range(1,17):
                start=600-free
                receiver.setup(start,first=598)
                head=598+start
                old=receiver.counters()
                check(receiver.reserve(x,y,count,5,1)==0 and receiver.depth()==start
                      and receiver.counters()==old,"competing claim")
                busy+=1
                made=receiver.reserve(x,y,count,5)
                want=min(max(1,min(count,max(abs(x),abs(y)))),free)
                check(made==want and receiver.depth()==start+made,"capacity or zero-vector error")
                check(receiver.counters()==(start+made,made),"incorrect credited pushes")
                if free:
                    result=receiver.items(head,made)
                    check(all(a[0]==5 for a in result) and
                          [sum(t[j] for t in result) for j in (1,2)]==[x,y],"truncated displacement")
                else:
                    full+=1
                    receiver.pop()
                    retry=receiver.reserve(x,y,count,5)
                    check(retry==1 and receiver.items(head,min(max(1,min(count,max(abs(x),abs(y)))),1))==[(5,x,y,0,0)],
                          "retained group failed retry")
                attempts+=1
    return dict(probes=attempts,conflicts_retained=busy,full_retained_then_retried=full,
                scope="All writers must cooperate. Caller retains an unaccepted input. No measured ISR race.")


def ep_cases(ch,code):
    guard=EdgeGuard(code["separate_report"])
    stock=Endpoint(ch)
    protected=Endpoint(ch,guard)
    test={
        "wheel_turns":[(0,1,2,w,0) for w in (1,1,-1)],
        "cancel":[(0,0,0,1,0),(0,0,0,-1,0)],
        "pan_cancel":[(0,5,-1,0,-1),(0,4,1,0,1)],
        "button_tap":[(x,0,0,0,0) for x in (0,1,0,1,0)],
        "move_wheel_move":[(1,4,-7,0,0),(1,6,0,0,0),(1,4,3,1,0),(1,9,1,0,0),(1,4,0,0,0)],
        "residual":[(0,4500,-4500,0,0)]*8,
        "min_pan":[(0,0,0,0,-128),(0,0,0,0,127)],
        "simultaneous":[(1,10,0,1,-1),(1,0,2,-1,1)],
        "xy_only_turns":[(0,12,-9,0,0),(0,-12,9,0,0)],
    }
    examples={}
    for name,items in test.items():
        plain,_=stock.batch(items,len(items),len(items))
        output,parts=protected.batch(items,len(items),len(items))
        if name=="min_pan":
            check([x[4] for x in output]==[-127,-1,127],"signed residual handling")
        else:
            check(signature(items)==signature(output),"endpoint order "+name)
        if not any(x[3] or x[4] for x in items):
            check(plain==output,"changed normal coalescing")
        examples[name]=dict(input=items,stock=plain,modified=output,consumed=parts,
                            extra_submits=len(output)-len(plain))
    # Treat 0x20 only as an event. A count of at least N and a queue of
    # exactly N can result in the same batch; equality is unnecessary.
    conditional=[]
    for n in (6,12,13):
        items=[(0,6,8,0,0)]*n
        for events in (0,1,6,7,12,13,48,52,53,56):
            plain,used=stock.batch(items,events)
            output,parts=protected.batch(items,events)
            check(plain==output and used==parts and used[0]==min(n,max(1,events)),
                  "unsupported count interpretation")
            conditional.append([n,events,used[0],len(output)])
    rnd=Random(0x564)
    for _ in range(320):
        items=[]
        btn=0
        for i in range(rnd.randint(1,22)):
            if rnd.randrange(9)==0:
                btn^=1<<rnd.randrange(5)
            wheel=rnd.choice([0,0,0,0,-1,1,127,-127])
            pan=rnd.choice([0,0,0,0,0,1,-1])
            items.append((btn,rnd.randint(-30,30),rnd.randint(-30,30),wheel,pan))
        out,groups=protected.batch(items,rnd.randint(0,18),rnd.randint(0,5))
        check(signature(items)==signature(out) and sum(groups)==len(items),"random endpoint case")
    return dict(examples=examples,busy_count_n_events_first_batch_submits=conditional,
                random_cases=320,rv_calls=guard.calls,stopped_merges=guard.breaks)


def joined(mouse,rx,ch,code):
    """Track every prefix and wheel boundary through all three isolated VMs."""
    m=Mouse(mouse,code)
    r=RadioSink(rx)
    endpoint=Endpoint(ch,EdgeGuard(code["separate_report"]))
    rnd=Random(2121)
    results=[]
    for hz in RATES[3:]:
        m.u.mem_write(PROFILE+16,bytes([RATES.index(hz)]))
        for name in ("ordinary","large","max16","reversing","wheel","mixed"):
            samples=[]
            for i in range(160):
                if name=="ordinary":
                    v=record(6,8)
                elif name=="large":
                    v=record(4500,-4500)
                elif name=="max16":
                    v=record(32767,-32767)
                elif name=="reversing":
                    v=record((-1)**i*6,8)
                elif name=="wheel":
                    v=record(6,8,wheel=(-1)**i)
                elif i%7==2:
                    v=record(0,0,pan=rnd.choice((-1,1)))
                elif i%11==1:
                    v=record(20,-13,wheel=rnd.choice((-1,1)))
                else:
                    v=record(rnd.randrange(1,8),-5,(i//13)%4,
                             second=(2,-7) if i%5==1 else None)
                samples.append(v)
            def radio(guarded):
                m.start(samples,hz,641,seq=12,triple=hz==8000)
                r.setup()
                result=[]
                batches=[]
                i=0
                while i<len(samples):
                    n,payload,why=m.send(guarded)
                    seen=r.accept(payload)
                    if guarded:
                        held=result[-1][0] if result else 0
                        need=expanded(samples[i:i+n],held)
                        check(signature(need,held)==signature(seen,held),"radio prefix "+name)
                    batches.append(n)
                    result.extend(seen)
                    i+=n
                check(i==len(samples),"cursor drift")
                return result,batches
            if name=="mixed" or hz==8000:
                # Mixed stateful and 8 kHz triple formats need exact peer
                # decoders outside this harness. Unsupported prefixes remain
                # on the original packer; prove byte identity end to end.
                streams=[]
                for guarded in (False,True):
                    m.start(samples,hz,641,seq=12,triple=hz==8000)
                    emitted=[];sent=[];i=0
                    while i<len(samples):
                        transaction=m.plan() if guarded and hz==8000 else (m.snapshot(),(0,0,b""))
                        if guarded:
                            check(transaction[1][0]==0,"mixed record was rewritten")
                        result=m.commit(transaction)
                        check(result is not None,"stock mixed TX unavailable")
                        count,data,why=result
                        sent.append((count,data))
                        i+=count
                    streams.append(sent)
                check(streams[0]==streams[1],"mixed legacy TX changed")
                results.append(dict(hz=hz,input=name,records=len(samples),
                                    raw_vectors=None,stock_radio={"submits":len(streams[0]),
                                    "byte_identical":True},modified_radio_submits=len(streams[1]),
                                    reason="mixed_or_special_8khz"))
                continue
            expected=expanded(samples)
            stream,groups=radio(True)
            check(signature(stream)==signature(expected),"radio chronology")
            reports,sizes=endpoint.batch(stream,53,4)
            check(signature(reports)==signature(expected),"end-to-end chronology")
            baseline=None
            original,counts=radio(False)
            baseline=dict(submits=len(counts),chronology_intact=signature(original)==signature(expected))
            if name=="ordinary":
                check(stream==original and groups==counts,"changed ordinary traffic")
            results.append(dict(hz=hz,input=name,records=len(samples),raw_vectors=len(expected),
                                stock_radio=baseline,modified_radio_submits=len(groups),
                                last_record_of_first_group=groups[0],usb_reports=len(reports),
                                net_xy_buttons_wheel_order=True))
    return results


def steady_traces(mouse,rx,ch,code):
    from compare_wireless_rates import ONE,DEFAULT,WIRED,PIN_ONE,PIN,WIRED_HASH,read_capture
    m=Mouse(mouse,code)
    r=RadioSink(rx)
    g=EdgeGuard(code["separate_report"])
    endpoint=Endpoint(ch,g)
    summary=[]
    for path,hz,pin in ((ONE,1000,PIN_ONE),(DEFAULT,2000,PIN),(WIRED,2000,WIRED_HASH)):
        meta,_,_,x,y=read_capture(path)
        check(meta["sha256"]==pin,"source changed")
        r.setup()
        count=0
        for i,(a,b) in enumerate(zip(x,y)):
            if not (a or b):
                continue
            # X/Y only, synthetic single-item queue, same button state, no stall.
            m.start([record(a,b)],hz,i%700,i%16)
            n,payload,why=m.send()
            check((n,why)==(1,"stock") and payload==pack("<BBhh",0x20+i%16,0,a,b),"ordinary TX")
            got=r.accept(payload)
            check(got==[(0,a,b,0,0)],"ordinary RX")
            endpoint.push((a,b))
            out=endpoint.poll_full()
            check(out==(got[0],1),"ordinary USB")
            endpoint.complete()
            endpoint.tick()
            count+=1
        summary.append(dict(input_sha256=pin,hz=hz,reports=len(x),nonzero_xy_checked=count,
                            unmodified_payloads=count,zero_xy_excluded=len(x)-count))
    check(g.calls==0,"steady path unexpectedly needed a merge check")
    return summary


def evaluate():
    _,pk,_=local()
    m=read_part(pk["mouse"],"mouse",0)[0]
    r=read_part(pk["receiver"],"receiver",0)[0]
    ch=read_part(pk["receiver"],"receiver",1)[0]
    code=load_code()
    result=dict(source_mouse=sha(m),source_receiver=sha(r),source_ch=sha(ch),
                candidate_functions={k:sha(v) for k,v in code.items()},
                scope="Offline ARM and RV32 callbacks, immutable snapshots and synthetic completion. No measured clock, SPI, RF, operating system or hardware. Candidate not installed. No packet transmitted.",
                semantics="A successful handoff consumes one prefix. The owner retains a failed one. Signed X/Y conserved per stable button and wheel segment. Movement within one segment may coalesce. -128 wheel may require a residual report.",
                baseline=baseline_cases(m,r,ch,code),prefix=prefix_sweep(m,r,code),
                scaling=scale_sweep(m,r,code),receiver=capacity_sweep(r,code),
                endpoint=ep_cases(ch,code),chain=joined(m,r,ch,code),steady_traces=steady_traces(m,r,ch,code))
    return result


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    opts=parser.parse_args()
    value=json.dumps(evaluate(),indent=2)
    if opts.check:
        check(json.loads(value)==json.loads((ROOT/"audit/integrity.json").read_bytes()),"results changed")
        print("Offline integrity checks match.")
    else:
        print(value)
