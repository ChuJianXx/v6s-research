"""Compile and execute the isolated optional controller. No physical devices.

The test owns a fictional oscillator and acknowledgements. Its calibrated inputs
are hypotheses, never inferred V6S register semantics or measured performance.
"""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
from random import Random
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_PC,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3

HERE=Path(__file__).resolve().parent
SOURCE=HERE/'optional_sync.c'
ARCHIVE=HERE/'optional-sync.json'
CODE=0x400000
END=CODE+0x3000
RAM=0x20000000
SP=RAM+0x3000
STATE=RAM
INPUT=RAM+0x400
OUTPUT=RAM+0x500
CAL=RAM+0x600
FLAGS=['-target','thumb-freestanding-eabi','-mcpu=cortex_m33','-Os','-ffreestanding',
       '-fno-stack-protector','-fno-unwind-tables','-ffunction-sections','-c']
ENABLE,DISABLE,TICK,BEGIN,COMPLETE,MODE_CHANGE,QUERY=range(1,8)
TIMEOUT=8
OFF,OBSERVE,ACQUIRE,TRACK,HOLD,PAUSED,RESTORING,FAULT=range(8)
IDLE,PROPOSAL,STARTED,DONE,REFUSED,STALE,UNSUPPORTED=range(7)
ALL=15
NORMAL=7
FRESH=8


def require(value,message):
    if not value: raise AssertionError(message)


def digest(data): return hashlib.sha256(data).hexdigest()


def structure(name,names):
    class Value(ctypes.LittleEndianStructure):
        _fields_=[(n,ctypes.c_int32 if n.endswith('_q15') or n=='last_error' else ctypes.c_uint32)
                  for n in names.split()]
        def document(self): return {key:getattr(self,key) for key,_ in self._fields_}
    Value.__name__=name
    return Value


State=structure('State','''initialized state requested effective fault epoch next_token profile_id calibration_id
read_period_ns frame_ns quantum_ns frame_count gain_ns baseline minimum maximum target_age_ns
holdover_limit unresponsive_limit actual actual_known dirty proposal proposal_epoch proposal_token
proposal_value proposal_kind inflight inflight_epoch inflight_token inflight_value inflight_kind
previous_actual previous_known observation have_observation missed good unresponsive rejects
quality_reads quality_good
rate_q15 residue_q15 last_error decisions proposals starts completions stale denied restores''')
Input=structure('Input','action now_us age_ns observation epoch token value completion flags profile_id')
Output=structure('Output','result epoch token value kind state requested effective restoring fault')
Calibration=structure('Calibration','''capabilities calibration_id profile_id read_period_ns frame_ns quantum_ns
baseline minimum maximum target_age_ns holdover_reads unresponsive_reads''')


def calibration(**overrides):
    values=dict(capabilities=15,calibration_id=1,profile_id=1,read_period_ns=250000,frame_ns=62500,
                quantum_ns=1250,baseline=50,minimum=45,maximum=55,target_age_ns=15000,
                holdover_reads=8,unresponsive_reads=96)
    values.update(overrides)
    return Calibration(**values)


def compile_module(zig):
    require(subprocess.check_output([str(zig),'version'],text=True).strip()=='0.14.1','Zig 0.14.1 required')
    with tempfile.TemporaryDirectory(prefix='v6s-optional-sync-') as folder:
        obj=Path(folder)/'sync.o'
        subprocess.run([str(zig),'cc',*FLAGS,str(SOURCE),'-o',str(obj)],check=True)
        with obj.open('rb') as stream:
            elf=ELFFile(stream)
            require(elf['e_machine']=='EM_ARM' and elf.little_endian,'wrong architecture')
            fn,=elf.get_section_by_name('.symtab').get_symbol_by_name('optional_sync')
            section=elf.get_section(fn['st_shndx'])
            require(fn['st_value']==1 and fn['st_size']==section.data_size,'single Thumb function required')
            require(all(s['sh_info']!=fn['st_shndx'] for s in elf.iter_sections()
                        if s['sh_type'] in ('SHT_REL','SHT_RELA')),'unexpected external dependency')
            return section.data()


class Controller:
    def __init__(self,code):
        self.vm=u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
        u.mem_map(CODE,0x4000,UC_PROT_READ|UC_PROT_EXEC)
        u.mem_map(RAM,0x4000,UC_PROT_READ|UC_PROT_WRITE)
        u.mem_write(CODE,code)
        self.calls=0

    @property
    def state(self): return State.from_buffer_copy(bytes(self.vm.mem_read(STATE,ctypes.sizeof(State))))

    def call(self,action,cal=None,**values):
        u=self.vm
        data=dict(action=action,flags=NORMAL,profile_id=1,epoch=self.state.epoch)
        data.update(values)
        u.mem_write(INPUT,bytes(Input(**data)))
        u.mem_write(OUTPUT-16,b'\xB5'*(ctypes.sizeof(Output)+32))
        if cal is not None: u.mem_write(CAL,bytes(cal))
        for reg,value in ((UC_ARM_REG_SP,SP),(UC_ARM_REG_LR,END|1),(UC_ARM_REG_R0,STATE),
                          (UC_ARM_REG_R1,INPUT),(UC_ARM_REG_R2,OUTPUT),(UC_ARM_REG_R3,CAL if cal else 0)):
            u.reg_write(reg,value)
        u.emu_start(CODE|1,END,count=6000)
        require(u.reg_read(UC_ARM_REG_PC)==END and u.reg_read(UC_ARM_REG_SP)==SP,'function failed return')
        require(bytes(u.mem_read(OUTPUT-16,16))==b'\xB5'*16 and
                bytes(u.mem_read(OUTPUT+ctypes.sizeof(Output),16))==b'\xB5'*16,'output overrun')
        out=Output.from_buffer_copy(bytes(u.mem_read(OUTPUT,ctypes.sizeof(Output))))
        require(out.result==u.reg_read(UC_ARM_REG_R0),'return/output disagreement')
        self.calls+=1
        return out

    def begin(self,proposal,flags=NORMAL):
        return self.call(BEGIN,epoch=proposal.epoch,token=proposal.token,value=proposal.value,flags=flags)

    def complete(self,proposal,completion=0,value=None):
        return self.call(COMPLETE,epoch=proposal.epoch,token=proposal.token,
                         value=proposal.value if value is None else value,completion=completion)

    def apply(self,proposal,completion=0):
        if not proposal.token: return False
        require(self.begin(proposal).result==STARTED,'proposal refused unexpectedly')
        self.complete(proposal,completion)
        return True

    def nonbaseline_proposal(self,age_ns=22000,limit=128):
        for observation in range(1,limit+1):
            out=self.call(TICK,flags=NORMAL|FRESH,age_ns=age_ns,observation=observation)
            if out.token and out.value!=self.state.baseline: return out
        raise AssertionError('controller produced no nonbaseline proposal')


def switch_tests(code):
    results={}
    c=Controller(code)
    for i in range(64):
        x=c.call(TICK,flags=NORMAL|FRESH,age_ns=10000,observation=i)
        require(x.state==OFF and not x.token,'default off emitted work')
    s=c.state
    require(s.starts==s.proposals==s.completions==0,'off changed actuator accounting')
    for caps in range(15):
        c=Controller(code);o=c.call(ENABLE,calibration(capabilities=caps))
        require(o.result==UNSUPPORTED and not o.effective and not o.token,'uncertified capabilities accepted')
    results['default_off']=dict(ticks=64,actuator_proposals=0,actuator_writes=0,
                               sensor_reads=0,reports=0,uncertified_capability_masks_rejected=15)
    rates=[]
    for period,frame,q in ((1000000,50000,500),(500000,50000,1250),
                           (250000,50000,1250),(125000,62500,1250)):
        c=Controller(code);o=c.call(ENABLE,calibration(read_period_ns=period,frame_ns=frame,quantum_ns=q))
        require(o.effective and o.state==OBSERVE,'supported period rejected')
        rates.append(1000000000//period)
    c=Controller(code)
    for vals in (dict(frame_ns=76923),dict(frame_ns=75000),dict(read_period_ns=0),dict(minimum=50),
                 dict(target_age_ns=62500),dict(quantum_ns=0)):
        o=c.call(ENABLE,calibration(**vals));require(not o.effective and o.result==UNSUPPORTED,'bad calibration accepted')
    o=c.call(ENABLE,calibration(read_period_ns=1000000,frame_ns=50000,quantum_ns=1250))
    require(not o.effective and o.fault==3,'coarse actuator admitted')
    results['calibration_checks']=dict(supported_rate_hz=rates,invalid_cases=6,coarse_1khz_20khz_rejected=True,
                                       nominal_13khz_and_40000over3_declined=True)

    c=Controller(code);c.call(ENABLE,calibration())
    p=c.nonbaseline_proposal()
    require(p.token and p.value!=50,'need a nonbaseline proposal')
    blocked=c.begin(p,flags=1|4)
    require(blocked.result==REFUSED and not c.state.inflight,'busy SPI blocked the CPU or started write')
    c.call(DISABLE)
    require(c.begin(p).result==STALE and not c.state.starts,'old proposal survived disable')
    require(c.state.state==OFF,'unstarted write required restore')
    results['disable_before_start']=dict(stale_proposal_rejected=True,busy_spi_nonblocking=True,physical_writes=0)

    c=Controller(code);c.call(ENABLE,calibration())
    p=c.nonbaseline_proposal()
    require(c.begin(p).result==STARTED,'initial write start')
    o=c.call(DISABLE)
    require(o.restoring and not o.effective and not o.token,'disable pretended inflight write cancelled')
    wrong=c.call(COMPLETE,epoch=p.epoch,token=p.token+1,value=p.value)
    require(wrong.result==STALE and c.state.inflight,'wrong token completed physical operation')
    o=c.complete(p)
    require(o.restoring and o.kind==2 and o.value==50,'late old write did not request baseline restore')
    restore=o
    require(c.begin(restore).result==STARTED,'restore start')
    require(c.state.state==RESTORING,'restoration declared complete before readback')
    o=c.complete(restore)
    require(o.state==OFF and not o.effective and not o.restoring and c.state.actual==50,'restore ack failed')
    require(c.complete(p).result==STALE,'duplicate old completion accepted')
    results['disable_during_write']=dict(restore_ack_required=True,old_completion_records_actual_value=True,
                                      stale_and_duplicate_completions_ignored=True,writes=c.state.starts)

    c=Controller(code);c.call(ENABLE,calibration())
    p=c.nonbaseline_proposal()
    require(c.begin(p).result==STARTED,'timeout initial write')
    o=c.call(TIMEOUT,epoch=p.epoch,token=p.token)
    require(o.restoring and o.fault==7 and not o.effective and c.state.inflight and not o.token,
            'timeout released physical bus ownership prematurely')
    late=c.complete(p)
    require(late.restoring and late.kind==2,'late timed-out completion lost restore')
    c.apply(late)
    require(c.state.state==FAULT and c.state.actual==50,'timeout restore did not finish')
    results['missing_ack_timeout']=dict(keeps_physical_owner_until_quiescent=True,
                                      effective_cleared=True,late_ack_then_restore=True)

    c=Controller(code);c.call(ENABLE,calibration())
    p=c.nonbaseline_proposal()
    c.apply(p)
    p=c.call(DISABLE)
    again=c.call(DISABLE)
    require((p.epoch,p.token)==(again.epoch,again.token),'repeated disable invalidated pending restoration')
    c.apply(again)
    require(c.state.state==OFF,'repeated disable blocked restoration')
    results['repeated_disable']=dict(same_restore_transaction=True)

    c=Controller(code);c.call(ENABLE,calibration())
    p=c.nonbaseline_proposal()
    c.apply(p)
    o=c.call(MODE_CHANGE)
    require(o.restoring and not o.effective and o.value==50,'mode change did not restore')
    c.apply(o)
    require(c.state.state==OFF and not c.state.dirty,'mode restore incomplete')
    results['mode_change']=dict(restored=True,no_automatic_reenable=True)

    c=Controller(code);c.call(ENABLE,calibration())
    p=c.call(TICK,flags=NORMAL|FRESH,age_ns=35000,observation=1);c.apply(p)
    current=c.state
    require(current.dirty,'need altered setting')
    c.call(ENABLE,calibration())
    require(c.state.dirty and c.state.actual==current.actual and c.state.effective,
            'idempotent enable invented a baseline readback')
    change=c.call(ENABLE,calibration(profile_id=2))
    require(change.restoring and change.kind==2,'calibration change bypassed restore')
    c.apply(change)
    require(c.state.state==OFF and c.state.actual==50,'changed calibration did not finish old baseline restore')
    results['reenable']=dict(idempotent_preserves_physical_state=True,changed_calibration_requires_restore=True)

    c=Controller(code);c.call(ENABLE,calibration())
    epoch=c.state.epoch
    c.call(DISABLE);c.call(ENABLE,calibration())
    current=c.state
    o=c.call(TICK,epoch=epoch,flags=NORMAL|FRESH,age_ns=35000,observation=200)
    require(o.result==STALE and not o.token and c.state.good==current.good,'old epoch observation steered new generation')
    c.call(TICK,flags=NORMAL|FRESH,age_ns=15000,observation=200)
    prev=c.state.observation
    c.call(TICK,flags=NORMAL|FRESH,age_ns=35000,observation=199)
    require(c.state.observation==prev and c.state.missed==1,'out of order observation accepted')
    results['observation_epochs']=dict(stale_epoch_rejected=True,out_of_order_sequence_rejected=True)

    c=Controller(code);c.call(ENABLE,calibration())
    p=c.nonbaseline_proposal()
    require(c.begin(p).result==STARTED,'readback test start')
    o=c.complete(p,value=17)
    require(o.restoring and o.fault==5 and not o.effective,'readback mismatch left controller effective')
    c.apply(o)
    require(c.state.state==FAULT and c.state.actual==50 and c.state.fault==5,'fault baseline recovery failed')
    results['readback_mismatch']=dict(effective_cleared=True,baseline_recovered=True,fault_retained=True)

    c=Controller(code);c.call(ENABLE,calibration())
    rejects=0
    for i in range(1,300):
        p=c.call(TICK,flags=NORMAL|FRESH,age_ns=35000,observation=i)
        if p.token:
            c.apply(p,completion=1);rejects+=1
        if not c.state.effective:break
    require(rejects==3 and c.state.fault==6 and c.state.state==FAULT,'rejected writes did not fail open')
    results['write_rejections']=dict(rejected=rejects,fault=6,no_motion_path_dependency=True)

    c=Controller(code);c.call(ENABLE,calibration())
    for i in range(1,16):
        p=c.call(TICK,flags=NORMAL|FRESH,age_ns=15000,observation=i);c.apply(p)
    require(c.state.state==TRACK,'tracking warmup')
    state_after=[]
    for i in range(1,20):
        p=c.call(TICK,flags=NORMAL,observation=15)
        c.apply(p);state_after.append(c.state.state)
    starts=c.state.starts
    for i in range(20,40):
        p=c.call(TICK,flags=NORMAL,observation=15)
        require(not p.token and p.state==PAUSED,'idle pause still emits proposals')
    require(c.state.starts==starts,'idle writes continued')
    p=c.call(TICK,flags=NORMAL|FRESH,age_ns=15000,observation=16)
    require(p.state==ACQUIRE,'fresh motion failed reacquire')
    results['holdover_stop_start']=dict(holdover_states=sorted(set(state_after[:8])),paused_after=9,
                                      further_idle_writes=0,reacquired_on_fresh_edge=True)

    c=Controller(code);c.call(ENABLE,calibration(unresponsive_reads=32))
    for k in range(1,34):
        o=c.call(TICK,flags=NORMAL|FRESH,age_ns=35000,observation=k)
        if o.token:c.apply(o)
        if not c.state.effective:break
    require(not c.state.effective and c.state.fault==4,'stuck phase escaped loss-of-control detector')
    if c.state.proposal:
        o=c.call(QUERY);require(o.kind==2,'failure left ordinary proposal live');c.apply(o)
    require(c.state.actual==50 and c.state.state==FAULT,'failed controller restoration incomplete')
    results['stuck_phase']=dict(fail_open=True,baseline_restored=True)
    return results


def transition_fuzz(code):
    rng=Random(0x54E3955)
    cases=0;max_starts=0
    for _ in range(80):
        c=Controller(code)
        seq=0
        for step in range(120):
            st=c.state
            if st.inflight:
                if rng.randrange(3)==0:
                    c.call(DISABLE)
                else:
                    p=Output(epoch=st.inflight_epoch,token=st.inflight_token,value=st.inflight_value)
                    c.complete(p,completion=rng.choice((0,0,0,1,2)))
            elif st.proposal:
                p=c.call(QUERY)
                action=rng.randrange(5)
                if action==0:c.call(DISABLE)
                elif action==1:c.call(TICK,flags=NORMAL|FRESH,age_ns=rng.randrange(62500),observation=seq)
                else:c.begin(p,flags=NORMAL if action>2 else 1)
            elif not st.effective:
                c.call(ENABLE,calibration())
            else:
                seq+=1
                c.call(TICK,flags=NORMAL|(FRESH if rng.randrange(4) else 0),
                       age_ns=rng.randrange(62500),observation=seq)
            s=c.state
            require(not(s.proposal and s.inflight),'two actuator owners')
            require(s.completions<=s.starts<=s.proposals,'actuator lifecycle count')
            require(not s.proposal or s.proposal_epoch==s.epoch,'stale proposal published')
            require(not s.effective or s.state in (OBSERVE,ACQUIRE,TRACK,HOLD,PAUSED),'invalid effective state')
            require(not s.actual_known or 49<=s.actual<=51,'unbounded acknowledged actuator')
            cases+=1
        # Finish the physical transaction then disable. Retain fault evidence.
        s=c.state
        if s.inflight:
            p=Output(epoch=s.inflight_epoch,token=s.inflight_token,value=s.inflight_value)
            c.complete(p)
        o=c.call(DISABLE)
        if o.token:c.apply(o)
        require(c.state.state==OFF and not c.state.effective and not c.state.dirty,'fuzz restore failed')
        max_starts=max(max_starts,c.state.starts)
    return dict(transitions=cases,cases=80,max_started_transactions=max_starts,
                single_owner_epoch_and_disable_invariants=True)


def oscillator_trial(code,*,controlled=True,responds=True,period=250000,frame=62500,q=1250,
                     phase=0.33,ppm=1000,drop=(),length=2400):
    c=Controller(code)
    cfg=calibration(read_period_ns=period,frame_ns=frame,quantum_ns=q,unresponsive_reads=256)
    if controlled:
        require(c.call(ENABLE,cfg).effective,'trial calibration')
    age=[];writes=0;proposal_count=0;value=50;next_edge=frame*phase
    last_edge=next_edge-frame
    applied=[];states=[]
    for k in range(1,length+1):
        now=k*period
        while next_edge<=now:
            last_edge=next_edge
            next_edge+=frame*(1+ppm/1e6)+(value-50)*q*(1 if responds else 0)
        observed=round(now-last_edge)
        flags=NORMAL|(FRESH if k not in drop else 0)
        o=c.call(TICK,flags=flags,now_us=now//1000,age_ns=observed,observation=k)
        if o.token:
            proposal_count+=1
            require(49<=o.value<=51 or o.kind==2,'unbounded actuator')
            c.apply(o);value=o.value;writes+=1
        if k>600:
            age.append(observed)
            applied.append(value)
            states.append(o.state)
    ordered=sorted(age)
    return dict(mean_ns=round(sum(age)/len(age),2),p99_ns=ordered[(len(ordered)*99-1)//100],
                maximum_ns=max(age),minimum_ns=min(age),writes=writes,proposals=proposal_count,
                effective=bool(c.state.effective),fault=c.state.fault,
                track_reads=states.count(TRACK),samples=len(age),values=sorted(set(applied))),age


def control_tests(code):
    cases=[]
    for hz,frame,q in ((1000,50000,500),(2000,50000,1000),(4000,62500,1250),(8000,62500,1250)):
        period=1000000000//hz
        for ppm in (-1500,0,1500):
            off,_=oscillator_trial(code,controlled=False,period=period,frame=frame,q=q,ppm=ppm)
            on,_=oscillator_trial(code,period=period,frame=frame,q=q,ppm=ppm)
            require(on['fault']==0 and on['effective'],'responsive virtual plant rejected')
            require(on['mean_ns']<frame/2+q*(period//frame),'controlled frame age excessive')
            cases.append(dict(hz=hz,virtual_frame_ns=frame,quantum_ns=q,ppm=ppm,off=off,on=on))
    off,plain=oscillator_trial(code,controlled=False,responds=False)
    on,passive=oscillator_trial(code,responds=False)
    require(plain==passive,'nonresponsive actuator produced fictitious age improvement')
    require(not on['effective'] and on['fault']==4,'unresponsive plant did not fail open')
    return dict(cases=cases,nonresponsive_negative_control=dict(off=off,on=on,
                frame_times_identical=True,no_inferred_physical_benefit=True))


def evaluate(code):
    return dict(source_sha256=digest(SOURCE.read_bytes().replace(b'\r\n',b'\n')),
                compiler='zig cc 0.14.1',flags=FLAGS,thumb_bytes=len(code),thumb_sha256=digest(code),
                scope='Isolated Thumb algorithm and synthetic actuator only. No V6S device capability certified. No MMIO, SPI, HID, radio, motion reads, reports, boot or firmware image.',
                hardware_defaults=dict(sensor_3955_actuator_certified=False,motion_capture_certified=False,
                                       baseline_readback_certified=False,execution_budget_certified=False),
                switches=switch_tests(code),transition_fuzz=transition_fuzz(code),virtual_control=control_tests(code))


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--zig',type=Path,required=True)
    cli.add_argument('--refresh',action='store_true')
    cli.add_argument('--check',action='store_true')
    opts=cli.parse_args()
    code=compile_module(opts.zig)
    result=evaluate(code)
    text=json.dumps(result,indent=2,ensure_ascii=False)+'\n'
    if opts.refresh: ARCHIVE.write_text(text,encoding='utf8',newline='\n')
    if opts.check:
        require(json.loads(ARCHIVE.read_bytes())==result,'optional-sync archive changed')
        print('Optional sync Thumb and offline tests match.')
    else: print(text)


if __name__=='__main__': main()
