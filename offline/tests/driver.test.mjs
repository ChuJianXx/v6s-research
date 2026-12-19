// Hardware-free tests. All inputreports are fabricated. No global WebHID access.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {createV6SDriver} from '../generated/driver.mjs';

const drv=createV6SDriver();
const load=name=>readFileSync(new URL('../../'+name,import.meta.url));
const data=Object.fromEntries(drv.roles.map(r=>[r,Uint8Array.from(load(drv.pins[r].fileName))]));
const firmware={};
for(const r of drv.roles) firmware[r]=await drv.parse(data[r],r,drv.pins[r].fileName,true);
const serial=s=>new TextEncoder().encode(s);
function event(name,props){return Object.assign(new Event(name),props)}
class Bus extends EventTarget {
  constructor(){super();this.items=[];this.requests=[];this.flashCalls=0}
  async getDevices(){return this.items.slice()}
  async requestDevice({filters}){
    this.requests.push(filters);
    return this.items.filter(d=>filters.some(f=>d.vendorId===f.vendorId && d.productId===f.productId));
  }
}
class Fake extends EventTarget {
  constructor(bus,role,legacy=false){
    super();this.role=role;this.bus=bus;bus.items.push(this);
    this.vendorId=legacy?0x3554:0x395a;
    this.productId=legacy?(role==="mouse"?0xf515:0xf517):drv.pins[role].pid;
    this.collections=[{usagePage:legacy?0xff02:0xff00, usage:2, inputReports:[{reportId:8}],outputReports:[{reportId:8}]}];
    this.opened=false;this.serial="MOUSEA1234567";this.rxSerial="DONGLE1234567";
    this.pair=[0x10,0x20,0x30,0x40];this.version=[20,20];this.commands=[];
    this.got=[[],[]];this.slot=-1;
  }
  async open(){this.opened=true}
  async close(){this.opened=false}
  respond(buf){
    this.dispatchEvent(event('inputreport',{reportId:8,data:new DataView(buf.buffer,buf.byteOffset,buf.byteLength)}));
  }
  async sendReport(reportId, payload){
    assert.equal(reportId,8);assert(this.opened);
    const cmd=payload[0];this.commands.push(cmd);
    if(this.vendorId===0x3554){
      assert.equal(cmd,this.role==="mouse"?18:29);
      assert.equal(payload.length,16);
      assert.equal((reportId+payload.reduce((a,b)=>a+b,0))&255,85);
      const resp=new Uint8Array(16);
      resp[0]=cmd;resp[5]=5;resp[6]=this.role==="mouse"?7:3;
      queueMicrotask(()=>this.respond(resp));return;
    }
    assert.equal(payload.length,63);
    const buf=new Uint8Array(64);buf[0]=8;buf[1]=cmd;
    if(cmd===15||cmd===24||cmd===33){buf[4]=this.version[cmd===33?1:0]}
    else if(cmd===46){
      buf.set([0x5a,0x39,11,0],12);buf.set(serial(this.serial),16);
    } else if(cmd===45||cmd===47){
      buf[3]=13;buf.set(this.pair,4);buf.set(serial(cmd===45?this.serial:this.rxSerial),8);
    } else {
      // Mock only the release flow exercised by the actual manufacturer engine.
      this.bus.flashCalls++;
      buf[2]=payload[1];buf[3]=payload[2];
      if(cmd===133 || cmd===134)this.slot=cmd-133;
      if(cmd===136)this.got[this.slot].push(payload.slice(4,4+payload[3]));
      if(this.reject===cmd)buf[62]=2;
      if(cmd===138 && !this.reject){
        if(!this.keepVersion)this.version[this.slot]=21;
        if(this.restorePairAfterUpdate)this.pair=[0x10,0x20,0x30,0x40];
        if(this.slot===1){
          setTimeout(()=>{
            this.bus.dispatchEvent(event("disconnect",{device:this}));
            this.bus.dispatchEvent(event("connect",{device:this}));
          },12);
        }
      }
    }
    buf[63]=buf.slice(0,63).reduce((a,b)=>a+b,0)&255;
    queueMicrotask(()=>this.respond(buf.slice(1)));
  }
}
async function fixture(legacy=false){
  const bus=new Bus(), devs={}, records={};
  for(const role of ["receiver","mouse"]){
    const d=new Fake(bus,role,legacy);devs[role]=d;
    assert.equal(await drv.choose(bus,role),d);
    records[role]=await drv.probe(d,role,bus);
    assert.equal(d.opened,false);
  }
  return {bus,devs,records};
}
test('portable includes exact release bytes and correct script integrity',()=>{
  const html=load("V6S-Offline.html").toString("utf8");
  const scripts=Array.from(html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g),m=>m[1]);
  assert.equal(scripts.length,2);
  const pkg=JSON.parse(scripts[0]);
  for(const role of drv.roles){
    assert.deepEqual(Buffer.from(pkg[role],"base64"),Buffer.from(data[role]));
    assert.equal(firmware[role].version,"21.21");
    assert.equal(firmware[role].official,true);
  }
  for(const js of scripts)assert(html.includes("sha256-"+createHash("sha256").update(js).digest("base64")));
  assert(html.includes("connect-src 'none'"));
  assert(!/<(?:link|img|script)\s+[^>]*(?:src|href)="https?:/i.test(html));
});
test('wrong role, payload damage, oversized lengths, old V6 and counterfeit PID rejected',async()=>{
  await assert.rejects(drv.parse(data.mouse,"receiver","bad.bin"),/文件头/);
  const b=data.mouse.slice();b[140]^=1;
  await assert.rejects(drv.parse(b,"mouse","bad.bin"),/Checksum/);
  const bad=data.mouse.slice();bad[36]=127;
  await assert.rejects(drv.parse(bad,"mouse","bad.bin"),/越界/);
  const c=data.mouse.slice();c[28]=68;
  await assert.rejects(drv.parse(c,"mouse","bad.bin"),/身份不匹配/);
  const old=new Uint8Array(8292);
  const put=(off,n)=>new DataView(old.buffer).setUint32(off,n,true);
  put(4,720);put(8,100);
  old.set(serial("ComUsbUpgradeFile"),23);
  old.set(serial("vid_3554&pid_f5f6"),23+64*5);
  put(0,0x55555555-old.slice(8,720).reduce((a,b)=>a+b,0));
  await assert.rejects(drv.parse(old,"mouse","V6.bin"),/3554:F5F6/);
});
test('3554 reads old versions only, cannot send any 2.5 traffic',async()=>{
  const {bus,devs,records}=await fixture(true);
  assert.equal(records.mouse.version,"v5.07");assert.equal(records.receiver.version,"v5.03");
  for (const target of ["mouse","receiver","both"]) {
    assert.throws(()=>drv.plan(records,firmware,target),/旧通道/);
    await assert.rejects(drv.run(records,firmware,{target},bus),/旧通道/);
  }
  assert.deepEqual(devs.mouse.commands,[18]);assert.deepEqual(devs.receiver.commands,[29]);
  assert.equal(bus.flashCalls,0);
});
test('legacy boot probe only lists authorized identities and never opens or writes',async()=>{
  const {bus,devs}=await fixture(true);
  const before=bus.items.slice();
  const normal=await drv.diagnoseLegacyBoot(bus,"mouse");
  assert.equal(normal.normal,"3554:F515");assert.equal(normal.boot,"3554:F403");
  assert.equal(normal.inBoot,false);assert.equal(normal.writable,false);
  assert.deepEqual(normal.observed.map(x=>x.label),["3554:F515"]);
  // A second identity of the same role must not be silently preferred.
  class Boot extends EventTarget{
    constructor(){super();this.vendorId=0x3554;this.productId=0xf403;this.opened=false;
      this.collections=[{usagePage:0xff02,usage:2,inputReports:[{reportId:8}],outputReports:[{reportId:8}]}]}
  }
  const boot=new Boot();bus.items.push(boot);
  const seen=await drv.diagnoseLegacyBoot(bus,"mouse");
  assert.equal(seen.inBoot,true);assert.equal(seen.writable,false);
  assert.deepEqual(seen.observed.map(x=>x.label).sort(),["3554:F403","3554:F515"]);
  assert(seen.reason.includes("只读"));
  for(const d of bus.items)assert.equal(d.opened,false);
  assert.deepEqual(devs.mouse.commands,[18]);assert.deepEqual(devs.receiver.commands,[29]);
  assert.equal(bus.flashCalls,0);
  assert.deepEqual(bus.items.slice(0,2),before);
  await assert.rejects(drv.diagnoseLegacyBoot(bus,"tablet"),/角色/);
  await assert.rejects(drv.diagnoseLegacyBoot({},"mouse"),/WebHID/);
});
test('legacy read-only protocol primitives build and validate version/Flash frames',async()=>{
  const m=drv.legacy;
  const mouse=m.versionFrame('mouse'),receiver=m.versionFrame('receiver');
  assert.equal(mouse.length,16);assert.equal(receiver.length,16);
  assert.equal(mouse[0],18);assert.equal(receiver[0],29);
  assert.equal((8+mouse.slice(0,15).reduce((a,b)=>a+b,0)+mouse[15])&255,85);
  assert.equal((8+receiver.slice(0,15).reduce((a,b)=>a+b,0)+receiver[15])&255,85);
  const plan=m.readPlan(0,232);assert.equal(plan.length,24);assert.equal(plan[0].address,0);assert.equal(plan.at(-1).length,2);
  assert.equal(plan[0].frame[0],8);assert.equal(plan[0].frame[1],8);assert.equal(plan[0].frame[3],0);assert.equal(plan[0].frame[4],0);assert.equal(plan[0].frame[5],10);
  const reply=new Uint8Array(17);reply[0]=8;reply[1]=8;reply[2]=1;reply[3]=0;reply[4]=0;reply[6]=3;reply.set(Uint8Array.from([10,20,30]),7);reply[16]=(0x55-reply.slice(0,16).reduce((a,b)=>a+b,0))&255;
  assert.deepEqual(Array.from(m.parseFlashReply(reply,0,3)),[10,20,30]);
  assert.throws(()=>m.parseFlashReply(reply,1,3),/地址/);
  const corrupt=reply.slice();corrupt[12]^=1;
  assert.throws(()=>m.parseFlashReply(corrupt,0,3),/校验/);
  assert.throws(()=>m.flashReadFrame(0,11),/1～10/);
});
test('3554 allowlist-only counterfactual reports the first live engine gate and sends nothing',async()=>{
  const {bus,devs,records}=await fixture(true);
  const result=drv.simulate3554AllowlistUpgrade(records,firmware,"both",{allowlist:true});
  assert.equal(result.devices.mouse.from,"3554:F515");
  assert.equal(result.devices.mouse.to,"395A:000B");
  assert.equal(result.devices.receiver.from,"3554:F517");
  assert.equal(result.devices.receiver.to,"395A:000C");
  assert.equal(result.firstBlockedAt,"mouse · 创建 2.5 固件会话");
  assert.equal(result.result,"blocked-before-write");
  assert.equal(result.commandsSent,0);
  assert.equal(result.deviceTouched,false);
  assert.equal(result.steps.filter(s=>s.status==="blocked").length,2);
  assert.equal(result.steps.find(s=>s.name==="创建 2.5 固件会话"&&s.role==="mouse").status,"blocked");
  assert.equal(result.steps.find(s=>s.name==="创建 2.5 固件会话"&&s.role==="receiver").status,"blocked");
  assert.equal(result.steps.find(s=>s.name==="管理报文传输"&&s.role==="mouse").status,"not-run");
  assert.equal(result.steps.find(s=>s.name==="管理报文传输"&&s.role==="receiver").status,"not-run");
  assert.equal(result.steps.find(s=>s.name==="映射 V21.21 目标身份"&&s.role==="mouse").status,"not-run");
  assert.equal(result.steps.find(s=>s.role==="receiver" && s.status==="not-run").status,"not-run");
  assert.equal(result.devices.mouse.simulatedTargetParts[0].chip,"Nordic");
  assert.deepEqual(devs.mouse.commands,[18]);
  assert.deepEqual(devs.receiver.commands,[29]);
  assert.equal(bus.flashCalls,0);
  assert(records.mouse.kind==="legacy" && records.receiver.kind==="legacy");
});
test('3554 conditional bridge simulation can traverse hypothetical two-device stateflow without I/O',async()=>{
  const {bus,devs,records}=await fixture(true);
  const result=drv.simulate3554AllowlistUpgrade(records,firmware,"both",
    {allowlist:true,session:true,transport:true,package:true,boot:true,transfer:true,handoff:true,verify:true});
  assert.equal(result.result,"hypothetical-bridge-stateflow-passed");
  assert.equal(result.simulatedFirmwareVersions.mouse,"21.21 / 21.21 (假设回读)");
  assert.equal(result.simulatedFirmwareVersions.receiver,"21.21 / 21.21 (假设回读)");
  assert.equal(result.terminalIdentities.mouse,"395A:000B");
  assert.equal(result.terminalIdentities.receiver,"395A:000C");
  assert.equal(result.commandsSent,0);
  assert.equal(result.deviceTouched,false);
  assert(result.steps.every(s=>["passed","assumed"].includes(s.status)));
  assert.deepEqual(devs.mouse.commands,[18]);
  assert.deepEqual(devs.receiver.commands,[29]);
  assert.equal(bus.flashCalls,0);
});
test('paused FIFO candidates cannot generate a normal or forced write plan',async()=>{
  const {bus,devs,records}=await fixture();
  const old=await fixture(true);
  const at21={...records,mouse:{...records.mouse,current:[21,21]}};
  for(const file of ["candidate-v21.21-mouse-fifo-only-experimental.bin","candidate-v21.21-mouse-fifo-wake-experimental.bin"]){
    const candidate=await drv.parse(Uint8Array.from(load("experiments/phase2/"+file)),"mouse",file);
    assert.equal(candidate.official,false);
    for(const current of [[20,20],[21,21]]){
      const observed={...records,mouse:{...records.mouse,current}};
      for(const force of [false,true]){
        assert.throws(()=>drv.plan(observed,{...firmware,mouse:candidate},'mouse',{force}),/FIFO.*暂停/);
        assert.throws(()=>drv.plan(observed,{...firmware,mouse:candidate},'both',{force}),/FIFO.*暂停/);
      }
    }
    assert.throws(()=>drv.plan(old.records,{...firmware,mouse:candidate},'mouse',{force:true}),/旧通道/);
    assert.throws(()=>drv.plan(at21,{...firmware,mouse:{...candidate,hash:"00".repeat(32)}},'mouse',{force:true}),/核准/);
  }
  assert.throws(()=>drv.plan(at21,{...firmware,mouse:{...firmware.mouse,hash:"00".repeat(32)}},'mouse',{force:true}),/只允许核准/);
  assert.throws(()=>drv.plan(at21,{...firmware,mouse:{...firmware.mouse,official:false}},'mouse',{force:true}),/核准/);
  const stockRestore=drv.plan(at21,firmware,'mouse',{force:true});
  assert.equal(stockRestore.rewriteMode,"stock-restore");
  assert.equal(stockRestore.tasks[0].pkg.hash,firmware.mouse.hash);
  assert.throws(()=>drv.plan({...at21,receiver:records.receiver},firmware,'both',{force:true}),/鼠标有线单端/);
  assert.equal(bus.flashCalls,0);
  assert.equal(devs.mouse.got.flat().length,0);
  assert.equal(devs.receiver.got.flat().length,0);
});
test('experimental rewrite can restore exact official V6S mouse image', {timeout:45000}, async()=>{
  const recoverable=await fixture();
  for(const d of recoverable.bus.items)d.version=[21,21];
  const recoverRecords={...recoverable.records,mouse:{...recoverable.records.mouse,current:[21,21]}};
  const recoverPlan=drv.plan(recoverRecords,firmware,'mouse',{force:true});
  assert.equal(recoverPlan.rewriteMode,"stock-restore");
  const restored=await drv.run(recoverRecords,firmware,recoverPlan,recoverable.bus);
  assert.deepEqual(restored.mouse,[21,21]);
  assert.deepEqual(recoverable.devs.mouse.got.map(x=>Buffer.concat(x)),firmware.mouse.image.parts.map(p=>Buffer.from(p.data)));
});
test('factory versions, omitted, mixed or changed devices do not enable writes',async()=>{
  const {bus,devs,records}=await fixture();
  assert.throws(()=>drv.plan({receiver:records.receiver},firmware,'both'),/先连接/);
  assert.throws(()=>drv.plan({...records,mouse:{...records.mouse,serial:"other"}},firmware,'both'),/配对/);
  assert.throws(()=>drv.plan({...records,mouse:{...records.mouse,current:[22,20]}},firmware,'mouse'),/降级/);
  assert.equal(drv.plan({...records,mouse:{...records.mouse,current:[21,21]}},firmware,'mouse').writes.length,0);
  const target=drv.plan(records,firmware,"both");
  await assert.rejects(drv.run(records,{...firmware,receiver:{...firmware.receiver}},target,bus),/已变化/);
  devs.mouse.version=[19,19];
  await assert.rejects(drv.run(records,firmware,target,bus),/版本变化/);
  bus.items.pop();
  await assert.rejects(drv.run(records,firmware,target,bus),/断开/);
  assert.equal(bus.flashCalls,0);
});
test('negative acknowledgement causes failure, no reported success',async()=>{
  const {bus,devs,records}=await fixture();devs.mouse.reject=135;
  const plan=drv.plan(records,firmware,"mouse");
  await assert.rejects(drv.run(records,firmware,plan,bus),/复位|失败/);
  assert.equal(devs.mouse.got[0].length,0);
  assert(!devs.mouse.opened);
});
test('stock dual USB session transmits all four parts, then re-reads both versions', {timeout:45000},async()=>{
  const {bus,devs,records}=await fixture();
  const map=drv.plan(records,firmware,"both");assert.equal(map.writes.length,2);
  let started=0,progress=0;
  const result=await drv.run(records,firmware,map,bus,{onFlashStart(){started++},onProgress(p){progress=p}});
  assert.equal(started,1);assert.equal(progress,100);
  for(const r of drv.roles){
    assert.deepEqual(result[r],[21,21]);assert(!devs[r].opened);
    for(const part of firmware[r].image.parts){
      assert.deepEqual(Buffer.concat(devs[r].got[part.slot]),Buffer.from(part.data));
    }
  }
});
test('395A older wired branch requires a confirmed serial and rechecks pair after update', {timeout:26000},async()=>{
  const {bus,devs,records}=await fixture();
  devs.mouse.pair=[0,0,0,0];
  devs.mouse.restorePairAfterUpdate=true;
  devs.receiver.version=[21,21];
  for (const role of drv.roles) records[role]=await drv.probe(devs[role],role,bus);
  const pair=drv.plan(records,firmware,'both');
  assert.equal(pair.pair.legacyWiredSnOnly,true);
  assert.equal(pair.pair.legacyWiredInitialVersion,"20.20");
  assert.throws(()=>drv.plan({...records,mouse:{...records.mouse,pairSerial:""}},firmware,"both"),/配对/);
  assert.throws(()=>drv.plan({...records,mouse:{...records.mouse,current:[21,21]}},firmware,"both"),/配对/);
  const result=await drv.run(records,firmware,pair,bus);
  assert.deepEqual(result.mouse,[21,21]);
  assert.deepEqual(result.receiver,[21,21]);
  assert.equal(devs.receiver.got.flat().length,0);
});
test('matching sum does not hide a wrong CH564 descriptor or bad vector',async()=>{
  const wrong=data.mouse.slice();
  wrong[0x8614A]++; wrong[0x86100]--;
  await assert.rejects(drv.parse(wrong,"mouse","invalid.bin"),/描述符/);
  const arm=data.mouse.slice();
  arm[132]--;arm[133]++;
  await assert.rejects(drv.parse(arm,"mouse","invalid.bin"),/向量/);
  const local=data.mouse.slice();
  local[500]--;local[501]++;
  if (local[500]===255 || local[501]===0) {local.set(data.mouse);local[500]=data.mouse[501];local[501]=data.mouse[500]}
  const pkg=await drv.parse(local,"mouse","local.bin");
  assert.equal(pkg.official,false);
  await assert.rejects(drv.parse(local,"mouse","local.bin",true),/SHA-256/);
});
test('receiver-only update performs final version verification', {timeout:25000},async()=>{
  const {bus,devs,records}=await fixture();
  const p=drv.plan(records,firmware,'receiver');
  const result=await drv.run(records,firmware,p,bus);
  assert.deepEqual(result.receiver,[21,21]);
  assert.equal(devs.mouse.got.flat().length,0);
});
test('missing version change never reports completion', {timeout:36000},async()=>{
  const {bus,devs,records}=await fixture();
  devs.mouse.keepVersion=true;
  let done=false;
  await assert.rejects(drv.run(records,firmware,drv.plan(records,firmware,'mouse'),bus,
      {onProgress(n){done=done||n===100}}),/版本确认失败|版本读取|超时/);
  assert(!done);
  assert(!devs.mouse.opened);
});
