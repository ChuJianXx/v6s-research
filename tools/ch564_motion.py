"""Offline CH564 report tests. All addresses belong to private Unicorn memory.

No HID, SPI, real peripherals, file writes or radio. Inject queue entries and
explicit controller events. In particular, do not assume a timebase for 0x20.
"""
from struct import pack, unpack, unpack_from
from unicorn import (Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE,
                     UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
from unicorn.riscv_const import (
    UC_RISCV_REG_X0, UC_RISCV_REG_PC, UC_RISCV_REG_GP, UC_RISCV_REG_SP,
    UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_RA, UC_RISCV_REG_S0,
    UC_RISCV_REG_S1, UC_RISCV_REG_S2)
from verify_v6s import check
from xwchc import decode, check_encoding

BASE = 0xB000
RAM = 0x20000000
GP = RAM+0x8C0
SP = RAM+0xEF00
END = BASE+0x100
QUEUE = RAM+0x6C10
ITEM = RAM+0xB000
BUSY = RAM+0x9682
COUNT = GP-0x782
LIMIT = GP-0x7F2
DELAY = GP-0x76C
# These are ordinary pages of zeroed simulated memory. Set only the few
# fields used for the synthetic endpoint and capture the copied data there.
CTRL = 0x40404000
TX = RAM+0xA000
WINDOWS = [
    (0xC844,0xC874), (0xD5CE,0xD5EA), (0xDA20,0xDA9A),
    (0xE1D8,0xE316), (0xE352,0xE4E2), (0xE512,0xE5E6),
    (0xE6BC,0xE6CC), (0xE8CA,0xE97A), (0xE9B0,0xE9CE),
    (0xF1F0,0xF204), (0xF352,0xF3AE), (0xF3FE,0xF404), (0xF448,0xF452),
    (0xF834,0xF83C), (0x10B36,0x10BE8)]


class Bridge:
    def __init__(self, blob):
        u = self.u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        u.mem_map(BASE,0x7000, UC_PROT_READ | UC_PROT_EXEC)
        u.mem_map(RAM,0x10000, UC_PROT_READ | UC_PROT_WRITE)
        u.mem_map(CTRL,0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for lo,hi in WINDOWS:
            u.mem_write(lo, blob[lo-BASE:hi-BASE])
            pc=lo
            while pc < hi:
                half=unpack_from("<H",blob,pc-BASE)[0]
                access=decode(half)
                if access:
                    u.hook_add(UC_HOOK_CODE,self.access,access,begin=pc,end=pc)
                pc+=4 if half & 3 == 3 else 2
            check(pc==hi,"misaligned instruction range")
        self.run(0xF834,0xF83C)
        check(u.reg_read(UC_RISCV_REG_GP)==GP,"CH global pointer")
        self.run(0xD5CE,0xD5EA)
        check(unpack("<6I",u.mem_read(QUEUE,24))==(RAM+0x54A0,400,15,0,0,0x10B36),"queue initialization")
        self.run(0xDA20)
        u.mem_write(GP-0x7F4,b"\1")  # 8-byte mouse reports
        u.mem_write(CTRL+0x10,pack("<H",4))  # endpoint 2 enabled in the model
        u.mem_write(CTRL+0x44,pack("<I",TX-RAM))
        check(self.limit()==1 and not self.busy(),"CH initial state")

    @staticmethod
    def access(u,pc,size,op):
        # Supply narrowly scoped Xwchc semantics absent from this RV32 VM.
        check(size==2, "unexpected Xwchc size")
        address=u.reg_read(UC_RISCV_REG_X0+op.base)+op.offset
        check(RAM<=address<=RAM+0x10000-op.width or CTRL<=address<=CTRL+0x1000-op.width,
              "Xwchc access out of bounds")
        reg=UC_RISCV_REG_X0+op.reg
        if op.store:
            u.mem_write(address,pack("<I",u.reg_read(reg))[:op.width])
        else:
            u.reg_write(reg, int.from_bytes(u.mem_read(address,op.width),"little"))
        u.reg_write(UC_RISCV_REG_PC,pc+2)

    def run(self,begin,end=END):
        u=self.u
        u.reg_write(UC_RISCV_REG_SP,SP)
        u.reg_write(UC_RISCV_REG_RA,END)
        u.emu_start(begin,end,count=100000)
        pc=u.reg_read(UC_RISCV_REG_PC)
        check(pc==end and u.reg_read(UC_RISCV_REG_SP)==SP,f"unexpected CH stop at {pc:#x}")

    def value(self,loc,n=2):
        return int.from_bytes(self.u.mem_read(loc,n),"little")

    def busy(self):
        return bool(self.value(BUSY,1) & 1)

    def limit(self):
        return self.value(LIMIT)

    def depth(self):
        return self.value(QUEUE+12,4)-self.value(QUEUE+16,4)

    def push(self,xy,buttons=0,wheel=0,pan=0):
        n=self.depth()
        check(0<=n<400,"queue full")
        self.u.mem_write(ITEM,pack("<BBhhbb7x",1,buttons,*xy,wheel,pan))
        self.u.reg_write(UC_RISCV_REG_A0,QUEUE)
        self.u.reg_write(UC_RISCV_REG_A1,ITEM)
        self.run(0xE530)
        check(self.depth()==n+1,"push failed")

    def dispatch(self,flag,status,stop):
        self.u.mem_write(CTRL+8,bytes((flag,status)))
        for r,v in ((UC_RISCV_REG_S0,CTRL),(UC_RISCV_REG_S1,status),(UC_RISCV_REG_S2,flag)):
            self.u.reg_write(r,v)
        self.run(0xE9B0,stop)

    def busy_event(self):
        # Stop just after the counter helper, before unrelated work.
        self.dispatch(0x20,0,0xF452)

    def complete(self):
        check(self.busy(),"no pending report")
        count=self.value(COUNT)
        self.dispatch(0x10,0x12,0xE9CE)
        check(not self.busy() and self.limit()==max(1,count) and self.value(COUNT)==0,
              "unexpected completion state")

    def tick(self):
        self.run(0xE6BC,0xE6CC)

    def poll_full(self):
        n=self.depth()
        before=self.value(GP-0x740,4)
        self.run(0xE1D8,0xE316)
        if self.value(GP-0x740,4)==before:
            return None
        check(self.busy() and self.value(CTRL+0xA4)==8 and self.value(DELAY,4)==1,"bad EP2 submit")
        ident,buttons,x,y,wheel,pan=unpack("<BBhhbb",self.u.mem_read(TX,8))
        check(ident==1,"unexpected report layout")
        return (buttons,x,y,wheel,pan),n-self.depth()

    def poll(self):
        result=self.poll_full()
        if result is None:
            return None
        (buttons,x,y,wheel,pan),used=result
        check(wheel==pan==0,"expected a motion-only report")
        return (x,y),buttons,used


def checks(blob,other):
    check_encoding()
    check(all(blob[a-BASE:b-BASE]==other[a-BASE:b-BASE] for a,b in WINDOWS),"CH code differs by role")
    b=Bridge(blob)
    b.busy_event()
    check(b.value(COUNT)==0 and b.poll() is None,"idle")
    b.push((8,-9))
    check(b.poll()==((8,-9),0,1),"first")
    b.push((-3,5))
    b.push((7,-9))
    b.push((-4,11),1)
    for _ in range(4):
        b.busy_event()
    check(b.poll() is None and b.depth()==3 and b.value(COUNT)==4,"busy")
    b.complete()
    check(b.limit()==4 and b.poll() is None and b.depth()==1,"delay gate or button boundary")
    b.tick()
    check(b.poll()==((4,-4),0,0),"pending sum")
    b.complete()
    b.tick()
    check(b.limit()==1 and b.poll()==((-4,11),1,1),"button change")
    b.u.mem_write(COUNT,b"\xfe\xff")
    b.busy_event()
    b.busy_event()
    check(b.value(COUNT)==65535,"saturation")
    b.complete()
    b.tick()
    check(b.limit()==65535 and b.poll() is None,"saturation release")
    return dict(code_matches_wired=True, queue_capacity=400, report_bytes=8,
                idle_count=0, four_busy_events_limit=4, changed_buttons_split=True,
                count_saturates=65535)


def hold(b,records,events):
    """Hold one ordinary report outstanding while independent inputs arrive."""
    check(len(records)>1 and b.depth()==0 and not b.busy(),"invalid start")
    first,*tail=records
    b.push(first)
    check(b.poll()==(first,0,1),"initial EP2 state")
    for i,xy in enumerate(tail):
        b.push(xy)
        b.tick()
        if i<events:
            b.busy_event()
        check(b.poll() is None and b.depth()==i+1,"busy endpoint dequeued motion")
    for _ in range(len(tail),events):
        b.busy_event()
    b.complete()
    check(b.limit()==max(events,1),"unexpected limit")


def burst(b,records,events,cap=None):
    """Compare shapes without converting event counts to elapsed time.

    No new inputs during the final drain. A cap only changes the simulated
    RAM value once, after the first completion.
    """
    hold(b,records,events)
    first,*tail=records
    if cap is not None:
        check(1<=cap<=b.limit(),"invalid test cap")
        b.u.mem_write(LIMIT,pack("<H",cap))
    batches=[]
    out=[]
    while b.depth():
        count=b.depth()
        packet=b.poll()
        check(packet is not None and b.depth()<count,"no drain progress")
        xy,buttons,used=packet
        check(buttons==0 and used==count-b.depth(),"motion queue drift")
        out.append(xy)
        batches.append(used)
        b.complete()
        b.tick()
    check(tuple(map(sum,zip(*tail)))==tuple(map(sum,zip(*out))) and sum(batches)==len(tail),
          "CH net displacement changed")
    return [first]+out,batches


def recovery(b,records,period_us,slot_us,policy):
    """Keep input running after the endpoint resumes. All times are imposed.

    At t=0 the pre-existing ordinary transmission has just completed, the
    modeled queue holds N items and the next submit is eligible immediately.
    Each later slot permits exactly one completion and one new submit.
    """
    check(policy in ("stock","first_two","pairs") and period_us%slot_us==0,"test parameters")
    n=len(records)-1
    hold(b,records,n)
    fifo=list(records[1:])
    old_done=empty_at=None
    peak=0
    emitted=0
    # Keep moving for twice the original backlog duration. Subsequent
    # completions have no new 0x20 events, so their stock limit is one.
    for now in range(0,2*n*period_us+1,slot_us):
        if now and now%period_us==0:
            b.push(records[-1])
            fifo.append(records[-1])
        if b.depth():
            if policy=="pairs" or (policy=="first_two" and now==0):
                # Test a policy by varying only the dequeue budget in simulated RAM.
                b.u.mem_write(LIMIT,pack("<H",min(2,b.depth())))
            out,buttons,used=b.poll()
            check(used>0 and buttons==0 and out==tuple(map(sum,zip(*fifo[:used]))),"recovery FIFO")
            del fifo[:used]
            peak=max(peak,(out[0]**2+out[1]**2)**0.5)
            emitted+=used
            if old_done is None and emitted>=n:
                old_done=now
            if empty_at is None and not fifo:
                empty_at=now
            b.complete()
            b.tick()
        check(b.depth()==len(fifo),"recovery depth")
    remaining=len(fifo)
    # Drain outside the timed window and verify the remaining motion.
    while fifo:
        check(b.poll()==(fifo.pop(0),0,1),"recovery tail")
        b.complete()
        b.tick()
    check(b.depth()==0 and old_done is not None,"unfinished recovery")
    if policy=="first_two" and period_us==slot_us:
        check(remaining==n-2 and empty_at is None,"unexpected equal-rate result")
    else:
        check(remaining==0 and empty_at is not None,"unrecovered queue")
    return dict(last_old_submit_us=old_done,first_empty_us=empty_at,
                after_2n_periods=remaining,peak=peak)
