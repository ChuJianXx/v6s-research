// Adapter for the unmodified upstream parser, planners and WebHID sessions.
const {parseFirmware,planFirmware,createUpgradeSession,createDualUsbUpgradeSession}=modules.firmware;
const {formatFirmwareVersion}=modules["firmware-version"];
const {HIDLink}=modules.protocol;
const {readDevicePairing,logicalMouseIdentity}=modules["device-sessions"];
const {productFor}=modules.products;
const {trustedCandidates,hidInterfaceRank}=modules["device-access"];
const {customerAllowsDevice}=modules["customer-policy"];
const roles=["mouse","receiver"];
const names={mouse:"鼠标", receiver:"接收器"};
const oldPid={mouse:0xf515, receiver:0xf517};
const experimentHashes=new Set([
  "1c7f11e1eddd5c353b3388c3135b264a4372296cd58f230a81859b91369ef15a", // FIFO only
  "d5be3c2d984f81421583164689118040b1b462f067555a9613fd50d1a24c3438"  // FIFO + completion wake
]);
const stockMouseHash=pins.mouse.sha256;
const hex=n=>n.toString(16).toUpperCase().padStart(4,"0");
const id=d=>hex(d.vendorId)+":"+hex(d.productId);
const targetId=role=>"395A:"+hex(pins[role].pid);
const legacyId=role=>"3554:"+hex(oldPid[role]);
function need(ok,message){if(!ok)throw Error(message)}
function generation(device, role) {
  need(roles.includes(role),"设备角色无效");
  if (device.vendorId===0x3554 && device.productId===oldPid[role]) return "legacy";
  const product=productFor(device);
  need(customerAllowsDevice(device,brand) && product?.owner==="scyrox" &&
       product.name.toLowerCase()==="v6s" && device.vendorId===pins[role].vid &&
       device.productId===pins[role].pid, "设备身份不属于 V6S "+names[role]);
  return "modern";
}

async function digest(bytes){
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),
    n=>n.toString(16).padStart(2,"0")).join("");
}

async function parse(bytes,role,fileName,builtin=false){
  need(roles.includes(role) && bytes instanceof Uint8Array,"缺少固件或角色");
  need(bytes.length>=128 && bytes.length<=16*1024*1024,"请选择 128 B 至 16 MB 的 BIN");
  const legacy=modules.legacy.inspect(bytes);
  if(legacy){
    const identities=[...new Set(legacy.map(p=>p.id))];
    const label=identities.join("、");
    need(identities.length===1 && label===legacyId(role),
      "旧格式文件适用于 "+label+"，与 V6S "+names[role]+" 不符");
    throw Error("已识别 "+label+" 旧格式文件。请保留原件核对来源和板卡，2.5 引擎不能写入此格式。");
  }
  const pin=pins[role];
  const image=parseFirmware(bytes,{mouse:role==="mouse",vid:pin.vid,pid:pin.pid,fileName});
  need(image.parts.every(p=>p.version>0),"文件版本无效");
  const hash=await digest(bytes);
  const official=pin.sha256===hash;
  if(builtin) need(official && bytes.length===pin.bytes,"内置文件与已核对的官方 SHA-256 不符");
  const arm=image.parts.find(p=>p.slot===0);
  if(arm){
    need(arm.data.length>=64,"Nordic 程序段过短");
    const view=new DataView(arm.data.buffer,arm.data.byteOffset,arm.data.byteLength);
    const sp=view.getUint32(0,true), reset=view.getUint32(4,true);
    need(sp>=0x20000000 && sp<0x20100000 && sp%4===0 && (reset&1) &&
      reset>=0x1f001 && reset<0x1f000+arm.data.length,
      "Nordic 启动向量与已知 V6S 程序布局不符");
  }
  const phy=image.parts.find(p=>p.slot===1);
  if(phy) {
    // Reject a swapped USB payload even when the outer project string is valid.
    const raw=phy.data;
    let found=false;
    for(let i=0;i+18<=raw.length;i++){
      if(raw[i]!==18||raw[i+1]!==1||raw[i+2]!==0||raw[i+3]!==2||
         raw[i+4]||raw[i+5]||raw[i+6]||raw[i+7]!==64)continue;
      need((raw[i+8]|raw[i+9]<<8)===pin.vid && (raw[i+10]|raw[i+11]<<8)===pin.pid,
        "CH564 内部 USB 描述符与所选设备不符");
      found=true;
    }
    need(found,"无法核对 CH564 的 V6S 设备描述符");
  }
  return Object.freeze({role,image,fileName,hash,official,bytes:bytes.length,
    version:formatFirmwareVersion(image,{mouse:role==="mouse"})});
}

function interfaces(list,role){
  const old=list.filter(d=>d.vendorId===0x3554 && d.productId===oldPid[role] &&
    d.collections?.some(c=>c.usagePage===0xff02 && c.outputReports?.some(r=>r.reportId===8)
      && c.inputReports?.some(r=>r.reportId===8)));
  const modern=trustedCandidates(list.filter(d=>d.vendorId===pins[role].vid &&
    d.productId===pins[role].pid),null,{requireReport8:true});
  return [...modern,...old];
}

// Read-only boot-mode discovery. This only inspects already-authorized WebHID
// objects and never opens a device or sends a reset/erase command.
async function diagnoseLegacyBoot(hid,role){
  need(hid?.getDevices,"当前环境不可读取 WebHID 设备");
  need(roles.includes(role),"设备角色无效");
  const normal=legacyId(role);
  const boot=modules.legacy.bootId(role);
  const devices=await hid.getDevices();
  const observed=devices.filter(d=>id(d)===normal||id(d)===boot)
    .map(d=>({device:d,label:id(d),opened:!!d.opened}));
  return Object.freeze({role,normal,boot,observed,
    inBoot:observed.some(d=>d.label===boot),writable:false,
    reason:"旧版引导身份仅作只读发现，未确认 V6S 迁移协议或恢复镜像"});
}

// Software-only cross-channel stateflow. It never opens HID or sends a report.
function simulate3554AllowlistUpgrade(records,packages,target="both",assumptions={}){
  const selected=target==="both"?roles:[target];
  need(selected.every(r=>roles.includes(r)),"设备角色无效");
  const from={mouse:"3554:F515",receiver:"3554:F517"};
  const to={mouse:"395A:000B",receiver:"395A:000C"};
  const gates=[
    ["allowlist","页面 USB 白名单",()=>assumptions.allowlist===true,
      ()=>"假设页面筛选允许 3554 正常模式接口"],
    ["session","创建 2.5 固件会话",()=>assumptions.session===true,
      ()=>"原引擎要求 VID 395A 且 PID 3–22"],
    ["transport","管理报文传输",()=>assumptions.transport===true,
      ()=>"实测 HID report ID 8 接口总长 17 B；2.5 引擎固定发送 64 B，需桥接"],
    ["package","映射 V21.21 目标身份",()=>assumptions.package===true,
      r=>"在线 "+from[r]+"；鼠标/接收器 BIN 项目目标为 "+to[r]+""],
    ["boot","识别引导器与写入布局",()=>assumptions.boot===true,
      ()=>"旧签名 V6 工具仅对应 F5F6/F403、NRF52840、3950，不能证明 F515/F517 V6S 兼容"],
    ["transfer","接收 Nordic 与 CH564 分段数据",()=>assumptions.transfer===true,
      r=>packages[r].image.parts.map(p=>p.chip+" "+Math.ceil(p.data.length/57)+" 包").join("；")+"。假设每包 ACK 成功"],
    ["handoff","应用身份切换与重连",()=>assumptions.handoff===true,
      r=>"目标应用身份应为 "+to[r]+"，且重连时需按新身份找回设备"],
    ["verify","双芯片与配对回读",()=>assumptions.verify===true,
      ()=>"需确认 Nordic/CH564 均为 21，并保留配对关系"],
  ];
  const steps=[]; let firstBlockedAt=null; const devices={};
  for(const role of selected){
    need(records?.[role]?.device?.vendorId===0x3554 && records[role].device.productId===oldPid[role],
      "请先分别读取 3554 鼠标和接收器版本");
    need(records[role].kind==="legacy" && records[role].version,"旧版设备未成功读取版本");
    need(packages?.[role]?.role===role && packages[role].official===true,
      "迁移模拟仅接受官方 V6S 鼠标/接收器原版包");
  }
  for(const role of selected){
    const parts=packages[role].image.parts;
    devices[role]={from:from[role],to:to[role],currentVersion:records[role].version,
      targetVersion:packages[role].version,officialPackage:true,
      simulatedTargetParts:parts.map(p=>({chip:p.chip,version:p.version,bytes:p.data.length,
        packets57Byte:Math.ceil(p.data.length/57)}))};
    for(let index=0;index<gates.length;index++){
      const [key,name,check,detail]=gates[index];
      const ok=check(role);
      const status=ok?(key==="allowlist"||assumptions[key]?"assumed":"passed"):"blocked";
      steps.push({role,name,status,detail:detail(role)});
      if(!ok){
        if(!firstBlockedAt)firstBlockedAt=role+" · "+name;
        for(let next=index+1;next<gates.length;next++){
          const [,rest]=gates[next];
          steps.push({role,name:rest,status:"not-run",detail:"该设备上游检查已阻断"});
        }
        break;
      }
      if(key==="transfer" && assumptions.transfer){
        for(const part of parts){
          const count=Math.ceil(part.data.length/57);
          steps.push({role,name:part.chip+" 发送分段",status:"assumed",detail:count+" 包 × 最大 57 B，假设逐包 ACK"});
          steps.push({role,name:part.chip+" 分段校验与退出引导",status:"assumed",detail:"假设设备校验和 "+part.checksum+" 匹配并 ACK 复位"});
        }
      }
      if(key==="handoff" && assumptions.handoff)
        steps.push({role,name:"USB 重新枚举",status:"assumed",detail:from[role]+" → "+to[role]});
    }
  }
  const success=!firstBlockedAt;
  const reportCount=success?selected.reduce((n,r)=>n+devices[r].simulatedTargetParts.reduce((s,p)=>s+p.packets57Byte+4,0),0):null;
  return Object.freeze({roles:selected,devices,simulated:true,
    mode:Object.keys(assumptions).length?"conditional-adapter-stateflow":"allowlist-only-counterfactual",
    result:success?"hypothetical-bridge-stateflow-passed":"blocked-before-write",
    firstBlockedAt,commandsSent:0,deviceTouched:false,steps,
    simulatedFirmwareVersions:success?Object.fromEntries(selected.map(r=>[r,"21.21 / 21.21 (假设回读)"])):null,
    terminalIdentities:success?Object.fromEntries(selected.map(r=>[r,to[r]])):null,
    simulatedReportCount:success?reportCount:null,
    note:success?"注入所有桥接假设后的状态演练，不代表实机协议兼容或可写入。"
      :"在首个未满足的软件/协议门槛停止，未向设备发送任何命令。"});
}

async function choose(hid,role){
  need(hid?.requestDevice,"请在桌面版 Edge 或 Chrome 中打开本地工具");
  const filters=[
    {vendorId:pins[role].vid,productId:pins[role].pid,usagePage:0xff00},
    {vendorId:0x3554,productId:oldPid[role],usagePage:0xff02}];
  const devices=await hid.requestDevice({filters});
  if(!devices.length)return null;
  const matches=interfaces(devices,role);
  need(matches.length===1,matches.length?"发现多个同类接口，请只保留一套 V6S":"没有可用的 V6S 管理接口");
  return matches[0];
}

const validVersion=v=>Array.isArray(v)&&v.length===2&&v.every(n=>Number.isInteger(n)&&n>=0&&n<65535)&&v.some(Boolean);
async function probe(device,role,hid){
  const kind=generation(device,role);
  const label=id(device);
  need(!device.opened,"接口被占用，请关闭其他驱动再试");
  if(kind==="legacy"){
    let version="未读到",issue="";
    try {version=await modules.legacy.read(device,role)}
    catch(err){issue=err.message}
    return {device,role,kind,label,version,issue};
  }
  need(hidInterfaceRank(device,{requireReport8:true})>=0,"管理接口不完整");
  const s=createUpgradeSession(device,{hid});
  let read;
  try {read=await s.readVersions({target:role})}
  finally {await s.close()}
  const current=read[role];
  need(validVersion(current),"无法确认 "+names[role]+" 当前两个芯片的版本");
  if(role==="mouse")need(read.wired && read.mouseVid===device.vendorId && read.mousePid===device.productId,
    "鼠标身份不一致");
  const serial=role==="mouse"?read.mouseSerial:read.receiverSerial;
  need(serial,"原驱动未确认设备身份，请关闭其他驱动后重读");
  const link=new HIDLink();
  let binding=null,pairSerial="";
  try {
    await link.open(device);
    const a=await readDevicePairing(link,{timeout:1200});
    if(a.serial){
      pairSerial=a.serial;
      const b={version:1,vid:pins.mouse.vid,pid:pins.mouse.pid,serial:a.serial,pairingCode:a.pairingCode};
      if(logicalMouseIdentity(device,{mouseBinding:b}))binding=b;
    }
  }catch{/* A missing pairing code prevents use of the dual route. */}
  finally {await link.close()}
  if (role==="mouse"&&pairSerial)need(pairSerial===serial,"有线鼠标两次身份读取不一致");
  return {device,role,kind,label,version:"v"+current.join("."),current,serial,binding,pairSerial,
          pairingCode:read.receiverPairingCode||""};
}

function paired(devices){
  const m=devices.mouse,r=devices.receiver;
  const fail="未确认原配对关系，请先用无线鼠标连接接收器并读取，再插线读取鼠标";
  const b=r.binding;
  need(b && r.pairingCode && b.pairingCode===r.pairingCode && b.serial===m.serial, fail);
  const legacy=!m.binding && m.pairSerial===m.serial && m.current.every(n=>n<=20);
  need(legacy || (m.binding?.pairingCode===b.pairingCode && m.binding.serial===m.serial),fail);
  return {mouse:m.device,receiver:r.device,mouseBinding:legacy?{...b}:m.binding,
    verifiedMouseBinding:b,receiverIdentity:{serial:r.serial,pairingCode:r.pairingCode},
    receiverVersion:r.current.join("."),
    ...(legacy?{legacyWiredSnOnly:true,legacyWiredInitialVersion:m.current.join(".")}:{})};
}

function plan(devices,packages,target,options={}){
  const force=options.force===true;
  need(target==="both" || roles.includes(target),"请选择升级目标");
  const selected=target==="both"?roles:[target];
  const tasks=[];
  for(const role of selected){
    const item=devices[role],pkg=packages[role];
    if(item)need(generation(item.device,role)==="modern" && item.kind==="modern",
      names[role]+" "+item.label+" 属于旧通道。2.5 驱动不支持直接迁移，仅可读取版本。");
    need(pkg?.image && pkg.role===role,"请先载入有效的"+names[role]+"固件");
    need(!experimentHashes.has(pkg.hash),"FIFO 实验已按当前计划暂停，不能生成该候选的刷写计划");
    need(pkg.image.vid===pins[role].vid && pkg.image.pid===pins[role].pid &&
      pkg.image.mouse===(role==="mouse"),"固件目标不匹配");
    if(item){
      need(item.role===role && item.label===id(item.device) && item.serial && validVersion(item.current),"请重新读取设备");
      need(!pkg.image.parts.some(p=>item.current[p.slot]>p.version),names[role]+"当前版本较高，不允许降级");
      const parts=planFirmware(pkg.image,item.current,force);
      tasks.push({role,item,pkg,parts});
    }
  }
  need(tasks.length===selected.length,target==="both"?"请先连接接收器和有线鼠标":"请先连接"+names[target]);
  if(force){
    need(target==="mouse" && tasks.length===1 && tasks[0].role==="mouse",
      "实验强制重写目前仅允许鼠标有线单端测试");
    need(selected.length===1 && selected[0]==="mouse",
      "实验强制重写不允许双 USB 或接收器单端");
    need(tasks.every(t=>t.item.kind==="modern"),"实验强制重写只允许 395A 现代设备");
    const stockRestore=tasks.every(t=>t.pkg.official===true && t.pkg.hash===stockMouseHash);
    need(stockRestore,"同版本重写当前只允许核准的 V6S 官方鼠标原版恢复包");
    need(tasks.every(t=>t.pkg.image.parts.every(p=>t.item.current[p.slot]===p.version)),
      "实验重写仅允许固件版本与候选包完全相同的设备");
    tasks.forEach(t=>{t.rewriteMode="stock-restore"});
  }
  const pair=target==="both"?paired(devices):null;
  const writes=tasks.filter(x=>x.parts.length);
  if (pair) {
    function resulting({pkg,item}){
      const v=item.current.slice();
      pkg.image.parts.forEach(p=>v[p.slot]=p.version);
      return v.join(".");
    }
    need(resulting(tasks[0])===resulting(tasks[1]),"两端的目标版本不一致，请使用同一套配套固件");
  }
  return {target,selected,tasks,pair,writes,force,
    rewriteMode:force?tasks[0].rewriteMode:"normal",unverified:writes.some(w=>!w.pkg.official)};
}

// A written plan must refer to exactly the same selected interfaces and bytes
// the user confirmed. The vendor session also performs its own preflight.
async function run(devices,packages,confirmed,hid,hooks={}){
  const live=plan(devices,packages,confirmed.target,{force:confirmed.force===true});
  need(live.writes.length>0,"当前版本无需更新");
  need(live.tasks.every((t,i)=>t.item===confirmed.tasks[i]?.item && t.pkg===confirmed.tasks[i]?.pkg),
       "设备或固件已变化，请重新确认");
  need(live.force===confirmed.force,"实验模式状态已变化，请重新确认");
  need(live.rewriteMode===confirmed.rewriteMode,"实验写入类型已变化，请重新确认");
  const authorized=await hid.getDevices();
  for(const {item,role} of live.tasks){
    const same=interfaces(authorized,role).filter(d=>id(d)===item.label);
    need(same.length===1 && same[0]===item.device,"设备已断开或有多个同型号设备，请重新读取");
  }
  const opts={hid,onProgress:hooks.onProgress,onFlashStart:hooks.onFlashStart,
    onDiagnostic:hooks.onDiagnostic};
  const session=live.pair?
    createDualUsbUpgradeSession(live.pair.mouse,live.pair.receiver,{...opts,pair:live.pair}):
    createUpgradeSession(live.tasks[0].item.device,{...opts,...(live.target==="receiver"?
      {expectedReceiverIdentity:{serial:devices.receiver.serial,pairingCode:devices.receiver.pairingCode}}:{})});
  try{
    const fresh=await session.readVersions({target:live.target});
    for(const {role,item} of live.tasks){
      const serial=role==="mouse"?fresh.mouseSerial:fresh.receiverSerial;
      need(serial===item.serial && fresh[role]?.join(".")===item.current.join("."),
        names[role]+"身份或版本变化，已取消写入");
    }
    const args={target:live.target,ignoreVersion:live.force===true};
    for(const {role,pkg} of live.tasks)args[role+"Image"]=pkg.image;
    const result=await session.upgrade(args);
    for(const {role,parts} of live.writes){
      need(parts.every(p=>result[role]?.[p.slot]===p.version),names[role]+"未通过最终版本复核");
    }
    return result;
  } finally {await session.close()}
}
return Object.freeze({names,roles,pins,legacy:modules.legacy,parse,choose,probe,plan,run,targetId,legacyId,generation,
  diagnoseLegacyBoot,simulate3554AllowlistUpgrade});
