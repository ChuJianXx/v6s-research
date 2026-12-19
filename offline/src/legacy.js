// The supplier's Ra/qg/e6 functions construct the two version queries. Bind
// them to a one-shot transport. Do not mount the settings UI, pair or reset.
// The boot identities below are static evidence from the legacy V6/V8 files.
// They are used for read-only discovery only. No reset command is sent here.
const LEGACY_BOOT_IDS = Object.freeze({mouse:"3554:F403",receiver:"3554:F40A"});
let report = null;
async function Ks(payload) { report = payload.slice(); }

// Read-only Compx/MOUSE HUB protocol primitives recovered from the old
// client/DLL. These construct bytes only. No HID object is opened here.
const LEGACY_REPORT_ID=8;
const LEGACY_REPORT_BYTES=16;
const LEGACY_MAX_READ=10;
function legacyChecksum15(payload){
  if(!payload||payload.length!==15)throw Error("旧协议载荷必须为 15 B");
  // The old HID report is sent with report ID 8. The supplier's Mt/Ra
  // routine makes (8 + sum(payload[0..15])) & 0xff == 0x55.
  let sum=8;for(const b of payload)sum=(sum+b)&255;
  return (0x55-sum)&255;
}
function legacyFrame(command,bytes=[]){
  if(!Number.isInteger(command)||command<0||command>255||!Array.isArray(bytes)||bytes.length>14)
    throw Error("旧协议报文字段无效");
  const out=new Uint8Array(16);out[0]=command;out.set(bytes,1);out[15]=legacyChecksum15(out.slice(0,15));return out;
}
function versionFrame(role){return legacyFrame(role==="receiver"?Je.GetDongleVersion:Je.ReadVersionID)}
function flashReadFrame(address,length){
  if(!Number.isInteger(address)||address<0||address>0xffff||!Number.isInteger(length)||length<1||length>LEGACY_MAX_READ)
    throw Error("只读 Flash 分块必须是 1～10 B 且地址为 16 位");
  // Observed old server format: 08 08 00 <addr_hi> <addr_lo> <len>.
  // The DLL's flag is a server-thread argument and is deliberately not
  // guessed as an on-wire field here.
  return legacyFrame(0x08,[0x08,0x00,(address>>>8)&255,address&255,length]);
}
function parseFlashReply(report,address,length){
  const b=report instanceof Uint8Array?report:Uint8Array.from(report||[]);
  let sum=0;for(const x of b)sum=(sum+x)&255;
  // ReadFile returns the complete 17-byte report, including report ID 8.
  if(b.length!==17||b[0]!==0x08||b[1]!==0x08||sum!==0x55||b[2]!==1)
    throw Error("旧协议 Flash 应答长度或校验不符");
  if(b[3]!==((address>>>8)&255)||b[4]!==((address??0)&255)||b[6]!==length)
    throw Error("旧协议 Flash 应答地址或长度不符");
  return b.slice(7,7+length);
}
function readPlan(start,length){
  if(!Number.isInteger(start)||start<0||start>0xffff||!Number.isInteger(length)||length<0||length>0x10000)
    throw Error("只读 Flash 范围无效");
  const frames=[];for(let offset=0;offset<length;offset+=LEGACY_MAX_READ){
    const n=Math.min(LEGACY_MAX_READ,length-offset);frames.push({address:start+offset,length:n,frame:flashReadFrame(start+offset,n)});
  }return frames;
}

async function read(device, role, timeout = 1500) {
  const receiver = role === "receiver";
  if (device.vendorId !== 0x3554 || device.productId !== (receiver ? 0xf517 : 0xf515)) {
    throw Error("设备与旧版读取接口不符");
  }
  const code = receiver ? Je.GetDongleVersion : Je.ReadVersionID;
  await (receiver ? e6() : qg());
  const query = report;
  if (!query || query.length !== 16 || query[0] !== code) throw Error("版本请求无效");
  if (device.opened) throw Error("设备已被占用，请先关闭其他驱动");
  let timer, receive;
  try {
    await device.open();
    return await new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(Error("旧驱动未收到版本应答，已停止读取")), timeout);
      receive = ev => {
        if (ev.reportId !== wn || ev.data.byteLength !== 16) return;
        const bytes = new Uint8Array(ev.data.buffer, ev.data.byteOffset, ev.data.byteLength);
        if (bytes[0] !== code) return;
        if (bytes[1] !== 0 || (bytes[5] === 0 && bytes[6] === 0) ||
            (bytes[5] === 255 && bytes[6] === 255)) {
          reject(Error("设备未提供有效的旧版版本号"));
          return;
        }
        // Same formatting as the old driver's version.device and version.dongle.
        resolve("v"+bytes[5].toString()+"."+bytes[6].toString(16).padStart(2,"0"));
      };
      device.addEventListener("inputreport",receive);
      Promise.resolve(device.sendReport(wn,query)).catch(reject);
    });
  } finally {
    clearTimeout(timer);
    if (receive) device.removeEventListener("inputreport",receive);
    if (device.opened) await device.close();
  }
}

function inspect(bytes) {
  if (bytes.length < 40 || String.fromCharCode(...bytes.slice(23,40)) !== "ComUsbUpgradeFile") return null;
  const entries = [];
  let at=0;
  for (;;) {
    const part = bytes.subarray(at);
    if (part.length < 720 || entries.length >= 2) throw Error("旧格式分段无效");
    const h = hg(part);
    if (h.headLength !== 720 || !yg(h,part) || h.string.fileId !== "ComUsbUpgradeFile") {
      throw Error("旧格式头部校验失败");
    }
    const end=h.nextFileAddress || part.length;
    if (h.fwLength <= 0 || h.fwLength+8192 !== end || end>part.length) {
      throw Error("旧格式长度或边界不符");
    }
    const id = /vid_([0-9a-f]{4})&pid_([0-9a-f]{4})/i.exec(h.string.normalOutputEndPoint);
    if (!id) throw Error("旧文件缺少正常模式设备标识");
    entries.push({id:(id[1]+":"+id[2]).toUpperCase(), chip:h.string.icName,bytes:h.fwLength});
    if (!h.nextFileAddress) break;
    at+=end;
  }
  return entries;
}

function bootId(role) {
  if (!LEGACY_BOOT_IDS[role]) throw Error("设备角色无效");
  return LEGACY_BOOT_IDS[role];
}

function upgradeModePlan(role) {
  const normal = role === "receiver" ? "3554:F517" : "3554:F515";
  return Object.freeze({
    role,
    normal,
    boot: bootId(role),
    writable: false,
    reason: "仅发现旧版引导身份，未确认 V6S 迁移协议或恢复镜像"
  });
}

return Object.freeze({read,inspect,bootId,upgradeModePlan,versionFrame,flashReadFrame,parseFlashReply,readPlan,
  legacyChecksum15,LEGACY_REPORT_ID,LEGACY_REPORT_BYTES,LEGACY_MAX_READ});
