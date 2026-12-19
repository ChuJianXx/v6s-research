// No physical HID objects, no external service. Answers are bytes returned by
// the emulated V21.21 Nordic mouse application in check_settings_sync.py.
import {HIDLink, defaults, packet, dpiPacket, xyPacket, le16, le32, validate} from "../vendor/2.5/protocol.js";
import {productFor} from "../vendor/2.5/products.js";
import {customerAllowsDevice} from "../vendor/2.5/customer-policy.js";
import {readFileSync} from "node:fs";
import assert from "node:assert/strict";

const brand=JSON.parse(readFileSync(new URL("../vendor/2.5/brand.json",import.meta.url)));
const profiles=[
  {rate:3, level:1, dpi:[400,1100,1600,3200,6400], lod:1, performance:0, debounce:2,
    sleep:60000, motion:false, angle:0, dynamic:false, sample:false, line:false, wheel:false,
    wheelForward:0, wheelBack:0, wheelDirection:0},
  {rate:4, level:1, dpi:[400,1100,1800,3600,7200], lod:3, performance:1, debounce:5,
    sleep:180000, motion:true, angle:-6, dynamic:true, sample:false, line:true, wheel:true,
    wheelForward:3, wheelBack:4, wheelDirection:1},
  {rate:5, level:2, dpi:[400,800,1600,3200,6400], lod:2, performance:1, debounce:0,
    sleep:300000, motion:false, angle:9, dynamic:false, sample:true, line:false, wheel:false,
    wheelForward:2, wheelBack:1, wheelDirection:0},
  {rate:6, level:1, dpi:[400,1100,1600,3200,6400], lod:3, performance:1, debounce:3,
    sleep:120000, motion:true, angle:0, dynamic:false, sample:false, line:false, wheel:false,
    wheelForward:0, wheelBack:0, wheelDirection:0}
].map((settings,i)=>{
  const p=Object.assign(defaults(5),settings);
  p.x=[...p.dpi];p.y=[...p.dpi];
  if(i===1){p.xy[1]=true;p.y[1]=1200}
  return p;
});

// Command layout follows the archived S-Center app.js (basic options only).
function messages(p){
  return [dpiPacket(p),xyPacket(p),packet(37,p.dpiSlots,p.xy.map(Number)),
    packet(12,1,[p.rate]),packet(17,1,[p.lod]),packet(18,1,[p.performance]),
    packet(19,2,[p.debounce,0]),packet(21,4,le32(p.sleep)),packet(22,1,[+p.motion]),
    packet(23,1,[p.angle&255]),packet(36,1,[+p.dynamic]),packet(39,0,[+p.sample]),
    packet(40,0,[+p.line]),packet(52,0,[+p.wheel,p.wheelDirection,...le16(p.wheelForward),...le16(p.wheelBack)]),
    packet(1)].map(m=>Array.from(validate(m)));
}
const props="level count dpi x y xy rate lod performance debounce sleep motion angle dynamic sample line wheel wheelForward wheelBack wheelDirection".split(" ");
const requests=profiles.map(messages);
const ripple=Array.from(packet(60,1,[1]));
class LocalTransport extends EventTarget{
  constructor(productId,expected,replies){
    super();
    Object.assign(this,{vendorId:0x395a,productId,opened:false,index:0,expected,replies});
    assert.equal(productFor(this)?.name,"V6s");
    assert(customerAllowsDevice(this,brand));
  }
  async open(){this.opened=true}
  async close(){this.opened=false}
  async sendReport(rid,payload){
    const i=this.index++;
    assert.deepEqual([rid,...payload],this.expected[i]);
    for(const raw of this.replies[i]){
      const b=validate(Uint8Array.from(raw));
      const ev=Object.assign(new Event("inputreport"),{reportId:b[0],data:new DataView(b.buffer,1,63)});
      queueMicrotask(()=>this.dispatchEvent(ev));
    }
  }
}
if(process.argv[2]==="requests"){
  console.log(JSON.stringify({requests,ripple}));
}else{
  const input=JSON.parse(readFileSync(0,"utf8"));
  let summaries=[];
  for(const sample of input){
    const expected=[...requests[sample.profileIndex],ripple];
    const mock=new LocalTransport(sample.productId,expected,sample.replies);
    const link=new HIDLink(undefined,undefined,5);
    await link.open(mock);
    try{
      for(const tx of expected.slice(0,-2))await link.send(Uint8Array.from(tx),500);
      const config=await link.sync();
      const match=props.filter(key=>JSON.stringify(config[key])===JSON.stringify(profiles[sample.profileIndex][key]));
      const mismatches=props.filter(k=>!match.includes(k));
      const rippleResult=await link.send(Uint8Array.from(ripple),40)
        .then(()=>"ack",error=>error.name==="TimeoutError"?"timeout":error.message);
      assert.equal(mock.index,expected.length);
      summaries.push({productId:sample.productId,profileIndex:sample.profileIndex,
        rateHz:[125,250,500,1000,2000,4000,8000][config.rate],dpi:config.dpi[config.level],
        fieldCount:props.length,fieldsMatched:match.length,mismatches,
        driverSyncResolved:true,readbackFrames:sample.replies.at(-2).length,
        rippleResult,rippleReported:link.reportedRipple});
    }finally{await link.close()}
  }
  console.log(JSON.stringify({fields:props,tests:summaries}));
}
