"""Independent in-memory TX review. No HID, network, device or image writes.

Runs original application TX, callback, ESB submit and ACK-decision instructions.
Peripheral helper calls are stubbed and register conditions are synthetic.
The proposed two-branch change exists only in the emulator's input bytearray.
"""
import json
import sys
from pathlib import Path
from struct import pack, unpack

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from verify_v6s import local, read_part, sha, check
from replay_wireless_loop import Loop, EVENT, SEM, RAM, FLAG
from check_wireless_cadence import BASE, QUEUE, OUT, PROFILE, RATES, SP, STOP
from check_integrity import record
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_LR, UC_ARM_REG_SP,
                               UC_ARM_REG_PC, UC_ARM_REG_IPSR)
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS


def bw(pc, target):
    delta = target - pc - 4
    check(delta % 2 == 0 and -(1 << 24) <= delta < 1 << 24, "branch range")
    imm = delta & ((1 << 25) - 1)
    s, i1, i2 = imm >> 24, (imm >> 23) & 1, (imm >> 22) & 1
    return pack("<HH", 0xF000 | s << 10 | (imm >> 12) & 1023,
                0x9000 | (1 ^ i1 ^ s) << 13 | (1 ^ i2 ^ s) << 11 | (imm >> 1) & 2047)


def modified(blob, wake=False):
    out = bytearray(blob)
    check(out[0x20D5E-BASE:0x20D62-BASE] == bytes.fromhex("40f35681"), "high branch pin")
    check(out[0x21022-BASE:0x21024-BASE] == bytes.fromhex("5bdd"), "single branch pin")
    out[0x20D5E-BASE:0x20D62-BASE] = bw(0x20D5E, 0x2100E)
    out[0x21022-BASE:0x21024-BASE] = bytes.fromhex("5be0")
    if wake:
        check(out[0x202B0-BASE:0x202B2-BASE] == bytes.fromhex("52d5"),"success branch 0 pin")
        check(out[0x202B8-BASE:0x202BA-BASE] == bytes.fromhex("4ee0"),"success branch 1 pin")
        out[0x202B0-BASE:0x202B2-BASE] = bytes.fromhex("0ad5")
        out[0x202B8-BASE:0x202BA-BASE] = bytes.fromhex("06e0")
    return bytes(out)


class App(Loop):
    def outer_call(self, u, pc, size, user):
        if pc == 0x22BE0:
            self.timer_us = u.reg_read(UC_ARM_REG_R0)
        if pc == 0x2F10C:
            ptr = u.reg_read(UC_ARM_REG_R0)
            n = self.get(ptr)
            check(ptr == OUT and 1 <= n <= 64 and self.pending is None, "one in flight")
            self.pending = bytes(u.mem_read(ptr + 5, n))
            self.attempts += 1
        u.reg_write(UC_ARM_REG_R0, 0)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    def load(self, rows, hz=2000, seq=15, first=698):
        self.u.mem_write(PROFILE + 16, bytes([RATES.index(hz)]))
        self.u.mem_write(RAM + 0xFB4, pack("<I", seq))
        self.u.mem_write(QUEUE + 12, pack("<II", first + len(rows), first))
        for i, row in enumerate(rows):
            self.u.mem_write(self.buffer + 11*((first+i) % 700), row)

    def callback(self, success):
        check(self.pending is not None, "missing in-flight")
        self.pending = None
        self.u.mem_write(EVENT, bytes([0 if success else 1]))
        self.u.reg_write(UC_ARM_REG_R0, EVENT)
        self.run(0x2026C)


def application(mouse, rx):
    variant = modified(mouse)
    result = []
    for hz in (1000, 2000, 4000, 8000):
        for depth in (1, 2, 3, 99, 100, 101, 699, 700):
            for row in (record(123, -456, 3), record(11, -12, 5, (13, -14)),
                        record(7, -9, wheel=-1), record(-3, 4, pan=1)):
                s = App(variant, rx, 1000)
                s.load([row]*depth, hz)
                before = s.depth()
                s.run(0x21130)
                wanted = bytes([row[0] | 15]) + row[1:10 if row[10] == 2 else 6]
                check(s.pending == wanted and s.depth() == before-1, "single raw record")
                check(s.get(RAM + 0xFB4, 4) == 0 and s.get(RAM + 0x585) == 0,
                      "sequence or in-flight ownership")
                cached = bytes(s.u.mem_read(OUT, 69))
                # A producer adds fresh samples while the descriptor is busy.
                # No second submit or cache overwrite is permitted.
                if depth < 700:
                    cursor = s.get(QUEUE+12, 4)
                    s.u.mem_write(s.buffer+11*(cursor % 700), record(999, -888))
                    s.u.mem_write(QUEUE+12, pack("<I", cursor+1))
                olddepth = s.depth()
                attempts = s.attempts
                s.run(0x21130)
                check(s.depth() == olddepth and s.attempts == attempts and
                      bytes(s.u.mem_read(OUT, 69)) == cached, "busy overwrite")
                s.callback(False)
                wake = s.get(SEM+8, 4)
                check(wake == int(hz <= 4000), "failed TX wake policy")
                s.run(0x21130)
                check(s.pending == wanted and s.depth() == olddepth and
                      bytes(s.u.mem_read(OUT, 69)) == cached and
                      s.get(RAM+0xFB4, 4) == 0, "retry changed transaction")
                s.callback(True)
                check(s.get(RAM+0x585) == 1 and s.get(RAM+0x584) == 1 and
                      s.get(RAM+0x6B1B) & 1 == 0, "successful TX ownership")
                result.append({"hz": hz, "depth": depth, "tag": row[0],
                               "vectors": row[10], "bytes": len(wanted),
                               "unchanged_during_busy_and_retry": True})
    # The control queue precedes motion selection. Compare exact original and
    # modified output, leaving their existing priority and seq policy intact.
    controls = []
    for ctrl_queue, stride, length in ((RAM+0x1080,64,64),(RAM+0xF58, 6, 6), (RAM+0xF70, 9, 9)):
        outs=[]
        for blob in (mouse, variant):
            s=App(blob,rx,1000)
            s.load([record(23,-24)]*100)
            ctrl=bytes([0x60])+bytes(range(1,stride))
            s.u.mem_write(ctrl_queue, pack("<6I",RAM+0x9000,4,stride,1,0,0x37E6B))
            s.u.mem_write(RAM+0x9000,ctrl)
            s.run(0x21130)
            check(s.depth()==100 and s.pending is not None and len(s.pending)==length,
                  "motion preempted control")
            outs.append(s.pending.hex())
        check(outs[0]==outs[1],"control packet changed")
        controls.append({"queue":hex(ctrl_queue),"payload":outs[0],"motion_remaining":100})
    return {"cases":len(result), "control_priority":controls,"details":result}


class RawVM:
    def __init__(self,blob):
        self.u=u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
        u.mem_map(BASE,0x1C000);u.mem_write(BASE,blob)
        u.mem_map(RAM,0x10000);u.mem_map(0x50080000,0x10000)
        u.mem_map(0xE000E000,0x2000);u.mem_map(0x400000,4096)
        self.stubs=set()
        u.hook_add(UC_HOOK_CODE,self.hook)
    def hook(self,u,a,s,x):
        if a in self.stubs:
            u.reg_write(UC_ARM_REG_R0,0)
            u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))
    def put(self,a,v):self.u.mem_write(a,pack('<I',v))
    def get(self,a):return unpack('<I',self.u.mem_read(a,4))[0]
    def run(self,pc,r0=0):
        u=self.u;u.reg_write(UC_ARM_REG_R0,r0);u.reg_write(UC_ARM_REG_LR,0x400001)
        u.reg_write(UC_ARM_REG_SP,RAM+0xF000);u.emu_start(pc|1,0x400000,count=10000)
        check(u.reg_read(UC_ARM_REG_PC)==0x400000,"raw VM escaped")


def raw_submit(mouse):
    v=RawVM(mouse);u=v.u
    v.stubs.update((0x2E7C8,0x2CF44,0x2F33C,0x1F498,0x1F480,0x2F474))
    v.put(RAM+0x18EC,RAM+0xF199);v.put(RAM+0x3C4,0x50088000)
    u.mem_write(RAM+0x1913,b'\1');u.mem_write(RAM+0x5E7,b'\1')
    output=[]
    for i in range(2):
        raw=bytes([6,1,0,0,0,0x20+i,0,11+i,0,22+i,0])+bytes(58)
        u.mem_write(OUT,raw);v.run(0x2F10C,OUT)
        output.append({"submit":i+1,"return":u.reg_read(UC_ARM_REG_R0),
                       "count":v.get(RAM+0x18F8),"write_index":v.get(RAM+0x18F0),
                       "slot":bytes(u.mem_read(RAM+0xF199,11)).hex(),
                       "dma":bytes(u.mem_read(RAM+0xF22B,8)).hex(),
                       "radio_state":u.mem_read(RAM+0xF26D,1)[0]})
    check(output[1]["count"]==2 and output[0]["slot"]!=output[1]["slot"] and
          output[0]["write_index"]==output[1]["write_index"]==0,"overwrite counterexample")
    return output


def ack_decision(mouse):
    v=RawVM(mouse);u=v.u
    v.stubs.update((0x2F560,0x1F4BC,0x1F48C))
    v.put(RAM+0x3C4,0x50088000)
    output=[]
    for name,end,crc,tag,prior,retry in (
        ('match',1,1,0x31,0,0),('mismatch',1,1,0x35,0,0),
        ('mismatch_retry',1,1,0x35,0,1),('crc_bad',1,0,0x31,0,1),
        ('no_end',0,1,0x31,0,1)):
        v.put(0x5008A21C,end);v.put(0x5008AE0C,crc);v.put(RAM+0x18AC,0)
        u.mem_write(RAM+0xF153,bytes([prior]));u.mem_write(RAM+0xF1EB,bytes([tag]))
        u.mem_write(RAM+0x5E8,bytes([retry]));u.mem_write(RAM+0xF26D,b'\3')
        v.run(0x2E988)
        output.append({"name":name,"events":v.get(RAM+0x18AC),
                       "new_sequence":u.mem_read(RAM+0xF153,1)[0],
                       "retry_flag":u.mem_read(RAM+0x5E8,1)[0],
                       "state":u.mem_read(RAM+0xF26D,1)[0]})
    check([x['events'] for x in output]==[1,2,1,2,2],"ACK decision")
    return output


def receiver_duplicate(rx):
    # Execute the original receiver classification and ACK-building blocks.
    # A duplicate is acknowledged again with its sequence and not redelivered.
    v=RawVM(rx);u=v.u
    from unicorn.arm_const import UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R8,UC_ARM_REG_R10
    stops={0x26834}
    v.stubs.update((0x1F4B8,0x1F494,0x2E882))
    u.hook_add(UC_HOOK_CODE,lambda emu,a,s,x: emu.emu_stop() if a in stops else None)
    out=[]
    for tag,seq,crc,oldcrc,allow in ((0x21,0,11,10,0),(0x21,1,11,11,0),
                                    (0x21,1,12,11,0),(0x25,1,13,11,0),
                                    (0x25,1,13,11,1)):
        u.mem_write(RAM+0x6357,bytes([seq]));u.mem_write(RAM+0x6365,bytes([tag]))
        u.mem_write(RAM+0x312,bytes([allow]));v.put(0x5008AE0C,1)
        u.mem_write(RAM+0xEFC,b'\1')
        u.mem_write(RAM+0x311,b'\0');u.mem_write(RAM+0x63E9,b'\0')
        v.put(0x5008AE10,0);v.put(0x5008AE14,crc)
        u.mem_write(RAM+0x16DA,pack('<H',oldcrc));u.reg_write(UC_ARM_REG_SP,RAM+0xF000)
        u.reg_write(UC_ARM_REG_LR,0x400001);u.emu_start(0x266E9,0x400000,count=1000)
        check(u.reg_read(UC_ARM_REG_PC)==0x26834,'receiver branch escape')
        row={"tag":tag,"old_sequence":seq,"crc":crc,"previous_crc":oldcrc,
             "allow":allow,"deliver_payload_r4":u.reg_read(UC_ARM_REG_R4),
             "out_of_sequence_r5":u.reg_read(UC_ARM_REG_R5),
             "ack_tag":u.mem_read(RAM+0x63A7,1)[0],
             "new_sequence":u.mem_read(RAM+0x6357,1)[0]}
        out.append(row)
    check((out[0]['deliver_payload_r4'],out[0]['out_of_sequence_r5'],out[0]['ack_tag'])==(1,0,0x31),'new payload class')
    check((out[1]['deliver_payload_r4'],out[1]['out_of_sequence_r5'],out[1]['ack_tag'])==(0,0,0x31),'duplicate class')
    return out


def completion_wake(mouse,rx):
    # Successful completion releases the immutable descriptor, but the original
    # callback does not wake the blocked <=4 kHz foreground consumer.
    s=App(modified(mouse),rx,1000)
    s.load([record(6,8)]*3,1000,0)
    s.u.mem_write(SEM+8,bytes(4))
    s.run(0x21130)
    s.callback(True)
    out={"motion_remaining":s.depth(),"app_ready":s.get(RAM+0x585),
         "semaphore_tokens_after_success":s.get(SEM+8,4),
         "tick_pending":s.get(RAM+0xE021),"submitted":s.attempts}
    check(out=={"motion_remaining":2,"app_ready":1,
                "semaphore_tokens_after_success":0,"tick_pending":0,
                "submitted":1},"success unexpectedly woke foreground")
    # A hypothetical, owner-safe wake would permit the next original record
    # without waiting for another timer signal. This is a feasibility probe.
    s.u.mem_write(SEM+8,pack('<I',1))
    s.run(0x21130)
    check(s.pending is not None and s.depth()==1 and s.attempts==2,
          "pending motion could not progress after completion")
    out['after_synthetic_completion_wake']={"motion_remaining":s.depth(),
                                            "submitted":s.attempts}
    return out


def callback_interleave(s, before_pc):
    # Run the real callback until a specified instruction, inject the real timer
    # callback with a saved CPU context, then resume the interrupted callback.
    s.pending=None
    s.u.mem_write(EVENT,b'\0')
    u=s.u;u.reg_write(UC_ARM_REG_R0,EVENT);u.reg_write(UC_ARM_REG_SP,SP)
    u.reg_write(UC_ARM_REG_LR,STOP|1)
    hit=[]
    def interrupt(emu,pc,size,user):
        if not hit:
            hit.append(pc);emu.emu_stop()
    h=u.hook_add(UC_HOOK_CODE,interrupt,begin=before_pc,end=before_pc)
    u.emu_start(0x2026D,STOP,count=10000)
    u.hook_del(h)
    check(hit==[before_pc],"callback injection point")
    context=u.context_save()
    s.run(0x22BC4)
    u.context_restore(context)
    u.emu_start(before_pc|1,STOP,count=10000)
    check(u.reg_read(UC_ARM_REG_PC)==STOP and u.reg_read(UC_ARM_REG_SP)==SP,
          "callback resume")


def success_wake_patch(mouse,rx):
    blob=modified(mouse,True)
    results=[]
    for hz in (1000,2000,4000,8000):
        for bit in (0,1):
            for depth in (1,2,100):
                s=App(blob,rx,1000);s.load([record(6,8)]*depth,hz,0)
                s.run(0x21130)
                s.u.mem_write(RAM+0x6B1B,bytes([bit]))
                s.callback(True)
                check(s.get(SEM+8,4)==int(hz<=4000),"success wake branch")
                check(s.get(RAM+0x584)==s.get(RAM+0x583)==s.get(RAM+0x585)==1,
                      "success was routed through failure flags")
                check(s.get(RAM+0x6B1B)&1==0,"success pending not cleared")
                if hz<=4000:
                    reads=len(s.reads);before=s.attempts;s.dispatch()
                    check(len(s.reads)==reads,"completion wake duplicated sensor read")
                    check(s.attempts==before+int(depth>1),"empty completion repeated TX")
                    check(s.depth()==max(0,depth-2),"completion FIFO progress")
                results.append({"hz":hz,"pending_bit_before_success":bit,
                                "depth_before_submit":depth,"passed":True})
    controls=[]
    for cq,stride in ((RAM+0x1080,64),(RAM+0xF58,6),(RAM+0xF70,9)):
        s=App(blob,rx,1000);s.load([record(6,8)]*2,1000,0)
        ctrl=bytes(range(0x60,0x60+stride))
        s.u.mem_write(cq,pack('<6I',RAM+0x9000,4,stride,1,0,0x37E6B))
        s.u.mem_write(RAM+0x9000,ctrl);s.run(0x21130)
        s.callback(True);s.dispatch()
        check(s.depth()==1 and s.pending is not None and s.pending[0]>>4==2,
              "control success could not release motion")
        controls.append(hex(cq))
    # Timer before completion, completion before timer and a timer inserted at
    # each side of the success pending-bit clear and semaphore increment.
    interleavings=[]
    for where in ('before','after',0x202AA,0x202B0,0x202B2,0x202B6,0x202B8,
                  0x202C8,0x202D4,0x202DC,0x320DE,0x320E8):
        s=App(blob,rx,1000);s.load([record(6,8)]*3,1000,0)
        s.run(0x21130);s.dx=7;s.dy=-9
        if where=='before':s.run(0x22BC4);s.callback(True)
        elif where=='after':s.callback(True);s.run(0x22BC4)
        else:callback_interleave(s,where)
        check(s.get(SEM+8,4)==1 and s.get(FLAG)==1,"wake/tick lost before dispatch")
        oldreads=len(s.reads);s.dispatch()
        check(len(s.reads)==oldreads+1 and s.reads[-1][1:]==(7,-9),"timer collected twice or lost")
        check(s.get(FLAG)==0 and s.get(SEM+8,4)==0,"pending tick not consumed")
        check(s.pending is not None and s.depth()==2,"queued TX and new sample order")
        s.callback(True);oldreads=len(s.reads);s.dispatch()
        check(len(s.reads)==oldreads,"success-only wake resampled sensor")
        interleavings.append(str(where) if isinstance(where,str) else hex(where))
    return {"success_cases":results,"control_success_cases":controls,
            "timer_interleavings":interleavings,
            "scope":"Binary semaphore empty wait-list path only. Real ISR nesting, ready-thread scheduling and CPU budget remain unmodeled."}


def zephyr_waitlist_wake(mouse,rx):
    """Use the actual semGive waiter-removal/ready-queue branch under IPSR."""
    blob=modified(mouse,True)
    cases=[]
    for hz in (1000,8000):
        for flag in (0,1):
            s=App(blob,rx,1000);s.load([record(6,8)]*4,hz,0)
            s.run(0x21130)
            # Nordic PendSV priority register is read by the real port handler.
            s.u.mem_map(0x80000000,0x1000)
            check(s.pending is not None and s.depth()==3,"waiter setup TX")
            waiter=RAM+0x9000;sched=RAM+0x1af0;current=RAM+0x9200;timeout=RAM+0x3ec
            # Real Zephyr k_sem layout in 0x32090: wait_q sentinel, count, limit.
            for off,val in ((0,waiter),(4,waiter),(8,0),(12,1)):
                s.u.mem_write(SEM+off,pack('<I',val))
            # k_thread base.qnode is the embedded wait-list node at +0x18.
            # The list sentinel links to that node in both directions.
            qnode=waiter+0x18
            s.u.mem_write(SEM,pack('<I',qnode));s.u.mem_write(SEM+4,pack('<I',qnode))
            s.u.mem_write(qnode,pack('<II',SEM,SEM))
            s.u.mem_write(waiter+8,pack('<I',0x12345678))
            s.u.mem_write(waiter+0xD,b'\2');s.u.mem_write(waiter+0xE,b'\5')
            s.u.mem_write(waiter+0x84,pack('<I',0));s.u.mem_write(waiter+0x88,pack('<I',0))
            # Empty ready-list at priority 5, with a distinct current thread.
            s.u.mem_write(sched+0x18,pack('<I',sched+0x18))
            s.u.mem_write(sched+0x1C,pack('<I',sched+0x18))
            s.u.mem_write(sched+8,pack('<I',current));s.u.mem_write(sched+0xC,pack('<I',current))
            s.u.mem_write(current+0xD,b'\0');s.u.mem_write(current+0xE,b'\x0c')
            s.u.mem_write(current+0x18,pack('<I',1))
            s.u.mem_write(timeout,pack('<II',timeout,timeout))
            s.u.mem_write(RAM+0xE021,bytes([flag]))
            # k_sem_give copies out the exact waiter thread structure before
            # unblocking it. The IRQ stack is separate from the waiter stack.
            s.u.mem_write(SP+0x40,bytes(0x100));s.u.mem_write(SP+0x140,bytes(0x100))
            pend=[];handlers=[]
            def inspect(emu,pc,size,user):
                if pc==0x3253E:
                    pend.append({"pc":hex(pc),"ipsr":emu.reg_read(UC_ARM_REG_IPSR),
                                 "basepri":emu.reg_read(UC_ARM_REG_BASEPRI),
                                 "icsr_word":emu.reg_read(UC_ARM_REG_R3)})
                if pc in (0x2E869,0x2ECB5,0xE000ED04):handlers.append(hex(pc))
            h=s.u.hook_add(UC_HOOK_CODE,inspect)
            s.u.reg_write(UC_ARM_REG_IPSR,151)  # Nordic software event IRQ from vector 0x1F25C.
            s.u.mem_write(EVENT,b'\0');s.u.reg_write(UC_ARM_REG_R0,EVENT)
            s.u.reg_write(UC_ARM_REG_SP,SP+0x140);s.u.reg_write(UC_ARM_REG_LR,STOP|1)
            s.u.emu_start(0x2026D,STOP,count=10000)
            check(s.u.reg_read(UC_ARM_REG_PC)==STOP,
                  f"success callback did not return {s.u.reg_read(UC_ARM_REG_PC):#x}")
            s.u.hook_del(h)
            check(len(pend)==1 and pend[0]['ipsr']==151 and pend[0]['basepri']==0,
                  "waiter give did not run in IRQ context")
            check((pend[0]['icsr_word'] & (1<<28))!=0,"PendSV request not set")
            check(not handlers,"emulator must stop before PendSV/exception return")
            check(s.get(SEM+8,4)==0 and s.get(SEM+12,4)==1,"waiter consumed token")
            check(s.u.mem_read(SEM,8)==pack('<II',SEM,SEM),"wait list not detached")
            check(s.get(sched+0x18,4)==waiter and s.get(sched+0x1C,4)==waiter,
                  "woken task was not placed on ready list")
            check(s.u.mem_read(waiter+0xD,1)[0]&0x80 and s.u.mem_read(waiter+0xD,1)[0]&0x02,
                  "ready bits")
            check(s.get(waiter+0x88,4)==0xFFFFFFF6,"wait return code")
            # Do not execute PendSV. Model only the selected task resuming after
            # its already-blocked semTake, immediately after the 20856 return PC.
            s.u.reg_write(UC_ARM_REG_IPSR,0)
            s.boundaries=0
            s.u.reg_write(UC_ARM_REG_SP,SP)
            for reg,val in ((UC_ARM_REG_R4,PROFILE),(UC_ARM_REG_R5,RAM+0xE105),
                            (UC_ARM_REG_R6,0x160),(UC_ARM_REG_R7,RAM+0x4841),
                            (UC_ARM_REG_R8,RAM+0xE01D),(UC_ARM_REG_R9,RAM+0xE0FB),
                            (UC_ARM_REG_R10,RAM+0x004DC),(UC_ARM_REG_R11,SEM)):
                s.u.reg_write(reg,val)
            s.u.reg_write(UC_ARM_REG_LR,STOP|1)
            s.u.emu_start(0x20857,STOP,count=20000)
            check(s.boundaries==2 and s.u.reg_read(UC_ARM_REG_PC)==STOP,
                  "woken foreground slice did not return to semaphore wait")
            check(s.get(RAM+0xE021)==0,"foreground timer flag")
            if not flag:
                check(s.pending is not None and s.depth()==2 and len(s.reads)==0,
                      "completion wake should drain one FIFO record without sampling")
            else:
                check(s.pending is not None and s.depth()==2 and len(s.reads)==1,
                      "pending timer tick should collect exactly once")
            cases.append({"hz":hz,"initial_timer_flag":flag,"ipsr_at_pendsv_write":151,
                          "pendsv_requested":True,"pendSV_executed":False,
                          "ready_waiter":True,"thread_wait_return":hex(s.get(waiter+0x88,4)),
                          "foreground_resumed_after_semTake":True,
                          "remaining_motion":s.depth(),"sensor_reads":len(s.reads),
                          "new_inflight_packet":s.pending.hex()})
    return {"cases":cases,
            "scope":"Actual 0x32090 semGive, waiter removal 0x32558, ISR check 0x32804 and real branch continuation from 0x20857. PendSV hardware context switch and real vector dispatch are not emulated."}


if __name__=='__main__':
    _,p,_=local();mouse,_=read_part(p['mouse'],'mouse',0);rx,_=read_part(p['receiver'],'receiver',0)
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
    patch=modified(mouse)
    result={"scope":"Original instruction slices with synthetic RAM and stubbed hardware helpers. No measured timing or peripheral model. No files or device image patched.",
            "mouse_sha256":sha(mouse),"receiver_sha256":sha(rx),
            "branches":[[hex(a),next(cs.disasm_lite(patch[a-BASE:a-BASE+4],a,1))[2:]]
                        for a in (0x20D5E,0x21022)],
            "success_wake_branches":[[hex(a),next(cs.disasm_lite(modified(mouse,True)[a-BASE:a-BASE+4],a,1))[2:]]
                                     for a in (0x202B0,0x202B8)],
            "application":application(mouse,rx),"single_slot_counterexample":raw_submit(mouse),
            "ack_decision":ack_decision(mouse),"receiver_duplicate":receiver_duplicate(rx),
            "completion_wake":completion_wake(mouse,rx),
            "success_wake_patch":success_wake_patch(mouse,rx),
            "zephyr_waitlist_wake":zephyr_waitlist_wake(mouse,rx)}
    print(json.dumps(result,indent=2))
