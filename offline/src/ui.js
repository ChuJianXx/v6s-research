const drv=createV6SDriver(),{pins,names,roles}=drv;
const byId=id=>document.getElementById(id);
const hid=navigator.hid;
const secure=!!(window.isSecureContext && crypto?.subtle);
const source=JSON.parse(byId("bundle").textContent);
const ui={},devices={},packages={},logLines=[];
let target="both", forceRewrite=false, busy=false, burning=false, confirmed=null, transfer=null, written=false;
const dialog=byId("modal"), body=byId("body");
const fmt=n=>n.toLocaleString("zh-CN")+" B";
const targets=()=>target==="both"?roles:[target];
function node(tag,text,style){
  const el=document.createElement(tag);
  el.textContent=text;
  if(style)el.className=style;
  return el;
}
function log(message){
  const now=new Date().toLocaleTimeString("zh-CN",{hour12:false});
  const row=node("li","");
  row.append(node("time",now),node("span",message));
  logLines.push(now+"  "+message);
  const list=byId("events");
  list.prepend(row);
  while(list.children.length>80)list.lastChild.remove();
}
function show(title,items,plan=null){
  confirmed=plan;
  byId("dialogTitle").textContent=title;
  body.replaceChildren(...items);
  byId("commit").hidden=!plan;
  byId("cancel").textContent=plan?"返回":"关闭";
  if(plan){
    const box=node("input","");
    box.type="checkbox";
    const line=node("label","");
    const consent=plan.force?
      plan.rewriteMode==="stock-restore"?
        "我确认这是可恢复的 395A V6S 测试机，并接受同版本重写官方鼠标原版。":
        "我确认本次同版本重写计划及目标设备。":
      plan.unverified?
      "我已独立确认本地包的来源、型号与恢复方法，并接受写入风险。":
      "我已确认版本和目标设备，写入期间会保持连接和供电。";
    line.append(box,node("span",consent));
    body.append(line);
    if(plan.force){
      const ok=node("input","");ok.type="checkbox";
      const second=node("label","");
      second.append(ok,node("span",plan.rewriteMode==="stock-restore"?
        "我有该鼠标的恢复路径，确认可以在实验失败后用官方原版重写。":
        "我有可恢复的测试设备，确认接受非官方候选覆盖与失败恢复风险。"));
      body.append(second);
      byId("commit").disabled=true;
      const update=()=>byId("commit").disabled=!(box.checked&&ok.checked);
      box.onchange=update;ok.onchange=update;
    }
    else{
      byId("commit").disabled=true;
      box.onchange=()=>byId("commit").disabled=!box.checked;
    }
  }
  dialog.showModal();
}

async function diagnoseBoot(role){
  if(busy)return;
  busy=true;transfer=null;render();
  try{
    const result=await drv.diagnoseLegacyBoot(hid,role);
    const seen=result.observed.length?result.observed.map(x=>x.label).join("、"):"未发现旧版引导身份";
    log(names[role]+" 引导模式只读探测 · "+seen);
    transfer=[result.inBoot?"发现旧版引导身份":"未发现旧版引导身份",
      result.reason,0,"warn"];
  }catch(e){
    transfer=["引导探测失败",e.message,0,"warn"];
    log(names[role]+" 引导探测失败 · "+e.message);
  }finally{busy=false;render()}
}
byId("close").onclick=byId("cancel").onclick=()=>dialog.close();
dialog.onclose=()=>{confirmed=null};
byId("guide").onclick=()=>show("使用说明",[
  node("h3","1　选择设备"),
  node("p","使用桌面版 Edge 或 Chrome。先用无线状态连接接收器，再插数据线连接鼠标。分别选择两条管理接口。仅在点击连接时查询版本。"),
  node("h3","2　核对固件"),
  node("p","内置包已与官方 V21.21 发布哈希核对。点击文件下方的 SHA-256 可检查分段。本地替换的文件先由原驱动解析，校验和通过不代表来源可信。"),
  node("h3","3　确认后写入"),
  node("p","默认检查原配对关系。单端模式只处理对应设备，适合另一端已经匹配时使用。版本相同不重复写入，不允许降级。升级失败请保留操作记录，检查两端版本，避免反复重试。"),
  node("p","这是离线本地化界面，固件解析和升级传输由归档的赛洛斯 2.5 V1.0.61 引擎执行。2.5 已登记 V6s 为 395A:000B/000C。出厂 3554:F515/F517 只允许读取版本，本工具未实现从旧通道首次迁移。","warn"),
  node("p","FIFO 实验已暂停，两份现存 FIFO 候选均不能生成刷写计划。默认包仅含官方 V21.21。帧同步控制器仍是独立原型，尚未写入固件。"),
  node("p","页面仅使用本地文件。日志不包含固件内容、原始 HID 数据或设备序列号。")
]);
byId("save").onclick=()=>{
  const link=node("a","");
  const url=URL.createObjectURL(new Blob(["\uFEFF",logLines.join("\r\n")],{type:"text/plain;charset=utf-8"}));
  link.href=url;link.download="V6S-"+new Date().toISOString().replace(/[:.]/g,"-")+".txt";
  document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1500);
};
const icons={
  receiver:'<path d="M7 10h10v10a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1z M9 10V3h6v7 M11 6v1M13 6v1 M10 17h4"/>',
  mouse:'<rect x="5" y="2" width="14" height="20" rx="7"/><path d="M12 2v4 M12 7v3 M5 11h14"/>'
};
function row(role,kind){
  const root=byId(kind+"Row").content.firstElementChild.cloneNode(true);
  root.dataset.role=role;
  byId(kind+"s").append(root);
  return root;
}
for(const role of ["receiver","mouse"]){
  const el=row(role,"device");
  el.querySelector(".glyph").innerHTML='<svg class="icon" aria-hidden="true" viewBox="0 0 24 24">'+icons[role]+'</svg>';
  el.querySelector("strong").textContent=role==="mouse"?"V6S 有线鼠标":"Turbo 8K 接收器";
  el.querySelector(".connect").onclick=()=>connect(role);
  const boot=el.querySelector(".boot-probe");
  boot.onclick=()=>diagnoseBoot(role);
  ui[role]={device:el};
}
byId("migrationSim").onclick=()=>{
  const host=byId("migrationSteps");host.replaceChildren();
  try{
    const profile=byId("migrationProfile").value;
    const assumptions=profile==="session"?
      {allowlist:true,session:true,transport:true}:
      profile==="all"?{allowlist:true,session:true,transport:true,package:true,boot:true,
        transfer:true,handoff:true,verify:true}:{allowlist:true};
    const legacyRecords={};
    for(const role of roles){
      const item=devices[role];
      if(!item || item.kind!=="legacy")throw Error("先分别读取 3554 鼠标和接收器版本，再运行双端模拟");
      legacyRecords[role]=item;
    }
    const result=drv.simulate3554AllowlistUpgrade(
      legacyRecords,packages,"both",assumptions);
    byId("migrationStatus").textContent=result.result==="blocked-before-write"?
      "模拟按当前引擎规则停止于第一个未满足门槛；未发送任何 HID 命令。":
      "假设性状态流演练完成，报告包数 "+result.simulatedReportCount+"。目标版本和身份均为虚拟回读，不是设备升级成功。";
    for(const role of roles){
      const d=result.devices[role];
      if(d)log(`${names[role]} 模拟分段 · `+d.simulatedTargetParts.map(p=>`${p.chip} ${p.version} / ${p.packets57Byte}×57B`).join(" · "));
    }
    for(const step of result.steps){
      const row=node("div","");row.className="migration-step "+step.status;
      const label=node("b",step.name),state=node("span",({passed:"通过",assumed:"假设通过",blocked:"阻断",not-run:"未运行"})[step.status]||step.status);
      row.append(label,state,node("small",step.detail));host.append(row);
    }
    log("3554→395A 双端迁移模拟 · "+result.result+" · commandsSent=0");
  }catch(err){
    byId("migrationStatus").textContent="模拟尚未运行 · "+err.message;
    log("3554→395A 迁移模拟未运行 · "+err.message);
  }
};
for(const role of roles){
  const el=row(role,"package");
  ui[role].file=el;
  const input=el.querySelector("input");
  const browse=el.querySelector(".browse");
  browse.setAttribute("aria-label","选择"+names[role]+"固件");
  input.setAttribute("aria-label",names[role]+" BIN");
  browse.onclick=()=>input.click();
  input.onchange=async()=>{
    const file=input.files[0];input.value="";
    if(!file || busy)return;
    busy=true;transfer=null;
    delete packages[role];
    render();
    try{
      if(file.size>16*1024*1024 || !/\.bin$/i.test(file.name))throw Error("请选择不超过 16 MB 的 .bin 文件");
      const pkg=await drv.parse(new Uint8Array(await file.arrayBuffer()),role,file.name);
      packages[role]=pkg;
      log(names[role]+"导入 "+pkg.version+" · "+(pkg.official?"官方哈希一致":"仅本地格式校验"));
    }catch(e){
      ui[role].issue=e.message;log(names[role]+"文件未载入 · "+e.message);
    }finally{busy=false;render()}
  };
  el.querySelector(".hash").onclick=()=>{
    const pkg=packages[role];
    if(!pkg)return;
    show(names[role]+" · "+pkg.version,[
      node("p",pkg.fileName),node("p",pkg.image.project+"　"+fmt(pkg.bytes)),
      ...pkg.image.parts.map(p=>node("p",p.chip+"　版本 "+p.version+"　"+fmt(p.size)+"　校验和 "+p.checksum)),
      node("h3","SHA-256"),node("div",pkg.hash,"mono"),
      node("p",pkg.official?"与已归档的官方 V21.21 清单相符。":"仅通过格式和分段校验，无法从内置清单确认来源。",pkg.official?"":"warn")
    ]);
  };
}
function pill(el,text,style=""){
  el.textContent=text;
  el.className="pill "+style;
}
function status(title,desc,progress=0,style=""){
  byId("state").textContent=title;byId("state").className=style;
  byId("percent").textContent=progress+"%";
  byId("progress").value=progress;
  byId("reason").textContent=desc;
}
function checkRow(label,value,style){
  const el=node("div","");
  el.append(node("span",label),node("b",value,style));return el;
}
function render(){
  const selected=targets();
  const legacy=selected.some(role=>devices[role]?.kind==="legacy");
  const complete=selected.every(role=>devices[role]);
  const loaded=selected.every(role=>packages[role]);
  const trusted=loaded&&selected.every(role=>packages[role].official);
  const enabled=secure && !!hid;
  for(const role of roles){
    const item=devices[role],pkg=packages[role],dev=ui[role].device,el=ui[role].file;
    const old=item?.kind==="legacy";
    pill(dev.querySelector(".pill"),item?(old?"旧版 · 只读":"已读取"):"未连接",item?(old?"warn":"ok"):"");
    dev.querySelector(".meta").textContent=item?item.label+"　"+item.version:
      "支持 "+drv.targetId(role)+"　·　只读 "+drv.legacyId(role);
    const ext=dev.querySelector(".extra");
    ext.hidden=!item?.issue;
    ext.textContent=item?.issue||"";
    const conn=dev.querySelector(".connect");
    conn.textContent=item?"重新读取":"连接并读取";
    conn.setAttribute("aria-label",conn.textContent+names[role]);
    conn.disabled=busy||!enabled;
    const boot=dev.querySelector(".boot-probe");
    boot.textContent="只读探测引导";
    boot.disabled=busy||!enabled;
    el.querySelector("strong").textContent=names[role]+(pkg?"　v"+pkg.version:"");
    pill(el.querySelector(".pill"),pkg?(pkg.official?"官方哈希一致":"本地包 · 来源待核"):(busy?"载入中":"未通过"),
      pkg?(pkg.official?"ok":"warn"):"bad");
    const fileName=el.querySelector(".filename");
    fileName.textContent=pkg?pkg.fileName+(pkg.official?"":"　"+fmt(pkg.bytes)):(busy?"正在校验…":ui[role].issue||"请选择文件");
    fileName.classList.toggle("bad",!pkg&&!busy);
    const hash=el.querySelector(".hash");
    hash.textContent=pkg?"SHA-256 "+pkg.hash.slice(0,10)+"…"+pkg.hash.slice(-6)+"　查看分段":"";
    hash.hidden=!pkg;hash.disabled=busy;
    el.querySelector(".browse").disabled=busy||!secure;
  }
  for(const btn of document.querySelectorAll("[data-mode]")){
    btn.setAttribute("aria-pressed",String(btn.dataset.mode===target));btn.disabled=busy;
  }
  byId("reset").disabled=busy||!Object.keys(devices).length;
  byId("restore").disabled=busy||!secure;
  byId("modeNote").textContent=target==="both"?"校验两端配对关系，按原驱动顺序升级。":
    "只写入"+names[target]+"，请先确认另一端的兼容性。";
  byId("modeNote").textContent+=forceRewrite?" 同版本重写仅适用于可恢复的 395A V6S 有线鼠标测试机。":"";
  const forceBox=byId("forceRewrite");
  forceBox.checked=forceRewrite;
  const modernReady=target==="mouse"&&complete&&selected.every(r=>devices[r]?.kind==="modern");
  forceBox.disabled=busy||!modernReady;
  let plan,reason="";
  try {plan=drv.plan(devices,packages,target,{force:forceRewrite})}
  catch(e){reason=e.message}
  const versions=selected.map(r=>packages[r]?.version??"—");
  const summary=plan?plan.tasks.map(x=>names[x.role]+(x.parts.length?" "+x.parts.length+" 段":" 已是目标版本")).join(" · "):"待读取";
  byId("checks").replaceChildren(
    checkRow("固件校验",!loaded?"缺少固件":trusted?"SHA-256 一致":"仅格式通过",trusted?"good":"warn"),
    checkRow("设备识别",legacy?"旧通道":complete?"已读取":selected.filter(r=>devices[r]).length+" / "+selected.length,legacy?"warn":""),
    checkRow("目标版本",Array.from(new Set(versions)).join(" / ")),
    checkRow("写入内容",summary));
  const start=byId("start");
  start.disabled=busy||!enabled||!plan?.writes.length;
  if(burning)return;
  if(transfer){status(...transfer);return}
  if(!enabled) status("当前环境不可连接","可在桌面版 Edge 或 Chrome 中使用本机启动脚本。",0,"warn");
  else if(busy)status("正在读取","请完成设备选择或等待校验。");
  else if(!plan)status(legacy?"仅支持读取":(!loaded?"缺少有效文件":complete?"检查未通过":"等待连接"),reason,0,legacy||complete||!loaded?"warn":"");
  else if(!plan.writes.length)status("无需升级","设备已经是目标版本，不会重复写入。",0,"good");
  else status(forceRewrite?"实验强制重写可核对":("可以核对计划"),forceRewrite?plan.rewriteMode==="stock-restore"?
    "将同版本重写官方 V6S 鼠标原版。本次不包含 FIFO 或帧同步候选。":
    "同版本计划等待核对。":
    plan.unverified?"本地文件未匹配官方哈希，确认来源后再继续。":"将先显示版本变更明细，确认后开始写入。",0,forceRewrite||plan.unverified?"warn":"good");
}
byId("forceRewrite").onchange=event=>{forceRewrite=event.target.checked;transfer=null;render()};

async function restore(){
  if(busy)return;
  busy=true;transfer=null;render();
  try{
    const both=await Promise.all(roles.map(async r=>{
      const data=Uint8Array.from(atob(source[r]),s=>s.charCodeAt(0));
      return drv.parse(data,r,pins[r].fileName,true);
    }));
    for(const item of both)packages[item.role]=item;
    log("内置 V21.21 配套包已通过 SHA-256 校验");
  }catch(e){
    for(const r of roles){delete packages[r];ui[r].issue=e.message}
    log("校验失败 · "+e.message);
  }finally{busy=false;render()}
}
async function connect(role){
  if(busy)return;
  busy=true;transfer=null;render();
  try{
    const device=await drv.choose(hid,role);
    if(!device){log("已取消选择");return}
    delete devices[role];
    const item=await drv.probe(device,role,hid);
    if(!(await hid.getDevices()).includes(device))throw Error("设备已断开，请重新读取");
    devices[role]=item;
    log(names[role]+" "+item.label+" · "+item.version+(item.kind==="legacy"?" · 仅可读取":""));
    if(item.issue)log(item.issue);
  }catch(e){
    delete devices[role];
    const msg=e.name==="NotAllowedError"?"没有获取 WebHID 访问权限，请在桌面版 Edge 或 Chrome 中重试。":e.message;
    log(names[role]+"读取失败 · "+msg);
    transfer=["读取失败",msg,0,"warn"];
  }finally{busy=false;render()}
}
byId("restore").onclick=restore;
byId("reset").onclick=()=>{
  if(busy)return;
  for(const r of roles)delete devices[r];
  transfer=null;log("本页已清除设备记录");render();
};
for(const btn of document.querySelectorAll("[data-mode]")){
  btn.onclick=()=>{if(!busy){target=btn.dataset.mode;if(target!=="mouse")forceRewrite=false;transfer=null;render()}};
}
byId("start").onclick=()=>{
  if(busy)return;
  let plan;
  try{plan=drv.plan(devices,packages,target,{force:forceRewrite})}catch(e){log(e.message);render();return}
  if(!plan.writes.length)return;
  const items=[];
  for(const task of plan.tasks){
    items.push(node("h3",names[task.role]+"　"+task.item.label));
    items.push(node("p",task.parts.length?task.parts.map(p=>p.chip+" "+task.item.current[p.slot]+" → "+p.version).join("　"):"无需写入"));
    if(task.parts.length){
      items.push(node("p",task.pkg.fileName),node("div","SHA-256  "+task.pkg.hash,"mono"));
    }
  }
  if(plan.unverified)items.push(node("p","包含未匹配官方哈希的本地文件。错误或修改过的固件可能使设备无法使用。","warn"));
    if(plan.force)items.push(node("p",plan.rewriteMode==="stock-restore"?
      "本次写入是官方 V6S 鼠标原版，仅重写鼠标 Nordic 与 CH564 两段。":"本次同版本计划需要重新核对。",
      "warn"),node("p","同版本重写会覆盖现有程序。操作前再次确认这是一只有线连接、已经核实身份且有恢复方案的 395A V6S 鼠标。当前 3554 设备不允许此操作。","warn"));
  if(plan.target!=="both")items.push(node("p","本次只更新一端，版本不匹配可能导致无法配对。","warn"));
  items.push(node("p","烧录不可撤销。开始后请勿拔线、休眠、关闭或刷新页面。","warn"));
  show("最后确认",items,plan);
};
byId("commit").onclick=async()=>{
  const plan=confirmed;
  if(busy||!plan||byId("commit").disabled||!dialog.open)return;
  busy=true;burning=true;written=false;confirmed=null;
  dialog.close();render();status("写入前复核","正在重新读取硬件身份和版本。");
  log("已确认本次升级计划");
  let pct=0;
  const phases={"enter-boot":"进入升级模式","prepare-region":"准备固件区","write-data":"发送固件",
    "check-image":"校验镜像","exit-boot":"设备重启","reconnect":"等待重连","verify":"核对版本"};
  try{
    const fresh=await drv.run(devices,packages,plan,hid,{
      onFlashStart(){written=true;log("原驱动已开始升级，请保持供电")},
      onProgress(n,s){
        pct=Math.min(99,Math.round(n));
        status("正在升级",s,pct);
      },
      onDiagnostic(event,data){
        if(event==="upgrade-phase"&&data.status==="start"&&phases[data.phase]){
          log([names[data.role],data.chip,phases[data.phase]].filter(Boolean).join(" · "));
        }
      }
    });
    transfer=[fresh.skipped?"无需升级":"升级完成",plan.selected.map(r=>names[r]+" v"+fresh[r].join(".")).join("　")+" · 已回读确认",100,"good"];
    log(transfer[1]);
  }catch(err){
    const msg=err.message||"升级未确认";
    transfer=[written?"未能确认升级完成":"写入前检查失败",msg+(written?" 请保留日志，重新确认两端版本。":""),pct,"warn"];
    log(transfer[0]+" · "+msg);
  }finally{
    for(const r of plan.selected)delete devices[r];
    busy=false;burning=false;render();
  }
};
hid?.addEventListener("disconnect",event=>{
  if(burning)return; // Original sessions own reconnect and identity verification while upgrading.
  for(const r of roles){
    if(devices[r]?.device===event.device){
      delete devices[r];
      if(dialog.open && confirmed)dialog.close();
      transfer=null;log(names[r]+"已断开，须重新确认");render();
    }
  }
});
window.addEventListener("beforeunload",event=>{
  if(burning){event.preventDefault();event.returnValue="";}
});
if(!secure||!hid){
  byId("unsupported").hidden=false;
  byId("unsupported").textContent="当前浏览器未提供 WebHID 或安全上下文。请使用本机启动脚本，在桌面版 Edge 或 Chrome 中打开。";
}
log("本地运行 · 未请求任何设备权限");
if(secure)restore();else render();
