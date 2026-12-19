"""Read-only comparison of released firmware, public web clients and installed control samples.

No device connection or device commands. No execution of downloaded code.
Pins structural tests to the V21.21 pair and web client versions inspected.
"""
import argparse
import json
from pathlib import Path
import re
from struct import unpack_from
from urllib.request import urlopen

from verify_v6s import local, read_part, sha, check

BASE = 0x1F000
SITE = "https://gaming.scyrox.net/"
URLS = {"old.js":"https://scyrox.net/assets/index-C4DCWS0A.js",
        "old-cfg.json":"https://scyrox.net/cfg.json",
        "brand.json":SITE+"brand.json",
        **{s:SITE+s+"?v=1.0.61" for s in ("device-info.js","firmware.js","products.js","upgrade-ui.js")}}
LOGS = {
    "mouse": [(0x2ABE0,b"IAP enter_bootloader"),(0x2AC34,b"exit bootloader")],
    "receiver": [(0x22162,b"exit bootloader"),(0x22FC2,b"power on app2_upgrade_success_flag"),
                 (0x23012,b"usb_enter_boot_upgrade_success"),(0x231C8,b"usb upgrade success"),
                 (0x23230,b"The flash was not completed"),(0x23262,b"cal_checksum=%x"),
                 (0x2328A,b"cal_checksum success")]}


def part_evidence(data,role):
    b, p = read_part(data,role,0)
    ch,_ = read_part(data,role,1)
    refs=[]
    for pc, tag in LOGS[role]:
        # Follow the actual Thumb LDR of a constant string address. Never call the code.
        op, = unpack_from("<H",b,pc-BASE)
        check(op & 0xF800 == 0x4800,"literal load expected")
        pool=((pc+4)&~3)+(op & 255)*4
        ptr,=unpack_from("<I",b,pool-BASE)
        check(BASE<=ptr<BASE+len(b) and b.startswith(tag,ptr-BASE),"log reference mismatch")
        refs.append(dict(code=hex(pc),log_prefix=tag.decode(),string_address=hex(ptr)))
    positions = [m.start() for m in re.finditer(b"\x12\x01\x00\x02\x00\x00\x00\x40",ch)]
    check(positions==[0x6140],"unrecognized USB descriptor")
    vid,pid=unpack_from("<HH",ch,positions[0]+8)
    return dict(nordic_sha256=p["sha256"],nordic_log_references=refs,
                usb_descriptor=f"{vid:04X}:{pid:04X}",
                legacy_marker_present=b"ComUsbUpgradeFile" in data,
                literal_legacy_usb_id_pairs={name:(word in data) for name,word in
                                             [("3554:F515",bytes.fromhex("54 35 15 f5")),
                                              ("3554:F517",bytes.fromhex("54 35 17 f5"))]},
                old_header_test=old_header(data))


def old_header(b):
    # Bounded read only. No repair, file generation or passing a foreign file to an updater.
    crc, length = unpack_from("<II",b)
    valid_span=8<=length<=len(b)
    return dict(bytes=len(b), header_length_if_legacy=length,header_fits=valid_span,
                checked_sum_matches=(sum(b[8:length])+crc==0x55555555) if valid_span else None)


def controls(path):
    result={}
    for f in sorted((path/"bin").glob("*.bin")):
        b=f.read_bytes()
        if len(b)<720 or not b.startswith(b"ComUsbUpgradeFile",23):
            continue
        header=old_header(b)
        ids=set(re.findall(rb"vid_[0-9a-f]{4}&pid_[0-9a-f]{4}",b[:720].lower()))
        normal=[s.decode() for s in ids if s in b[23+4*64:23+6*64].lower()]
        result[f.name]=dict(**header,sha256=sha(b),normal_interfaces=sorted(normal))
    dll=path/"HIDUsb.dll"
    client=dll.read_bytes() if dll.exists() else b""
    return dict(sample_headers=result,desktop_dll_markers={
        t.decode():t in client for t in [b"ComUsbUpgradeFile",b"MS-USB-UPGRADE",b"DO-USB-UPGRADE"]
    } if client else None)


def evidence_web(cache=None):
    scripts,meta={},{}
    for key,url in URLS.items():
        if cache is not None:
            raw=(cache/key).read_bytes()
        else:
            with urlopen(url,timeout=18) as f:
                check(f.geturl()==url,"unexpected redirect")
                raw=f.read(1_000_001)
        check(0<len(raw)<=1_000_000,"unexpected public asset size")
        scripts[key]=raw.decode("utf-8-sig")
        meta[key]=dict(url=url,sha256=sha(raw))
    rules={
        "old.js":["n=e[7]<<24|e[6]<<16|e[5]<<8|e[4]","headCRC:t,headLength:n,",
                  "normalOutputEndPoint","return e.headCRC==gg(e,t)","return 1431655765-n"],
        "products.js":['name:"V6s",vid:14682,mousePid:11,receiverPid:12'],
        "device-info.js":["r?.vendorId===14682&&[11,13].includes(r.productId)"],
        "upgrade-ui.js":["仅支持当前SCYROX已登记的VID 0x395A设备"],
        "firmware.js":["vendorId===14682&&Number.isInteger(c.productId)&&c.productId>=3&&c.productId<=22",
                       "if(!le(c)||!le(i)","legacyWiredSnOnly","e.vid!==14682||![11,13].includes(e.pid)||!Ce(y)",
                       "i>=0&&i<=20","n.mouseVid!==r.vid||n.mousePid!==r.pid",
                       "vendorId===e.vendorId&&d.productId===e.productId",
                       "MS-USB-UPGRADE","DO-USB-UPGRADE","t!==14682||e!==void 0&&d!==e"]}
    for key, markers in rules.items():
        positions=[scripts[key].find(flag) for flag in markers]
        check(min(positions)>=0, f"{key} has changed; inspect the public code again")
        meta[key]["character_offsets_in_rule_order"]=positions
    old=json.loads(scripts["old-cfg.json"])
    dev=json.loads(scripts["brand.json"])["deviceFilters"]
    gate={}
    for vid,pid in [(0x3554,0xF515),(0x3554,0xF517),(0x395A,11),(0x395A,12)]:
        old_mice=old["pid"]["mouse"]
        gate[f"{vid:04X}:{pid:04X}"]=dict(
            old_web_listed=vid in [int(v,0) for v in old["vid"]] and
                            pid in [int(k,0) for k in old_mice["wired"]+old_mice["wireless"]],
            new_brand_listed=any(d["vendorId"]==vid and d.get("productId",pid)==pid for d in dev),
            new_updater_id_gate=vid==14682 and 3<=pid<=22,
            new_legacy_wired_mouse_id_gate=vid==14682 and pid in (11,13))
    return dict(sources=meta,identity_checks_only=gate,
                note="The legacy mouse branch also checks versions and paired identity. Passing an ID test alone is insufficient.")


def evaluate(client, cache=None, web=False):
    _, data, record=local()
    results={r:part_evidence(b,r) for r,b in data.items()}
    check(all(not v["old_header_test"]["header_fits"] for v in results.values()),"unexpected old header")
    out=dict(release=record["release"], images=results, installed_examples=controls(client),
             scope="Read-only format, log and client identity checks only. Not a test of an installed bootloader or a migration.")
    if web or cache is not None:
        out["official_clients"]=evidence_web(cache)
    return out


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--client",type=Path,default=Path("D:/ScyRox/Sys64"))
    sources=cli.add_mutually_exclusive_group()
    sources.add_argument("--web",action="store_true",help="re-check pinned public client assets")
    sources.add_argument("--cache",type=Path,help="read the official asset snapshot instead")
    print(json.dumps(evaluate(**vars(cli.parse_args())),indent=2,ensure_ascii=False))
