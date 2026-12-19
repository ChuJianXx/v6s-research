"""Read-only verification of the published Scyrox V6s 21.21 release.

Python 3.10+.  Does not open a HID device or write firmware.  Network access
is optional and restricted to public, fixed vendor URLs.
"""
import argparse
import hashlib
import json
import struct
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
HOST = "https://gaming.scyrox.net"
RELEASE = "925d2e95-b852-458b-9aec-c2d8538ab00b"
MANIFEST_SHA = "cdf5d378a5fe06945c75bf1b6934d11bd37e5c35a8f963a6e0c4ad795a8ecdc9"
# Pinned independently against both HTTPS downloads on 2026-12-18 (UTC+8).
TARGETS = {
    "mouse": ("v6s_ms_v21_21_merge.bin", 11, b"MS-USB-UPGRADE", "Scyrox V6S",
              "82c7018b0dafaed908dc9637bccdedee5e60888f0d78026172651684502ee828"),
    "receiver": ("v6s_dongle_v21_21_merge.bin", 12, b"DO-USB-UPGRADE", "Scyrox Turbo 8K dongle",
                 "02627a236ba30d31aa1736f51321a6a432c2b817fe3c28013c1fdad339aa65cc"),
}
LEGACY = {"mouse": 0xF515, "receiver": 0xF517}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def read_part(data, role, slot):
    offset, size, checksum, version = struct.unpack_from(">4I", data, 32 + 16 * slot)
    end = offset + size
    check(offset == (0x80, 0x80000)[slot] and size > 0 and end <= len(data),
          f"{role} slot {slot} bounds")
    part = data[offset:end]
    check(sum(part) == checksum and version == 21, f"{role} slot {slot} sum/version")
    info = dict(slot=slot, chip=("Nordic", "CH564")[slot], version=version,
                size=size, checksum=checksum)
    return part, dict(info, offset=hex(offset), end_exclusive=hex(end), sha256=sha(part))


def verify(data, role, entry):
    name, pid, magic, label, digest = TARGETS[role]
    project = f"SCYROX-0x{pid:04X}"
    check(len(data) == entry["bytes"] == 549280, f"{role} length")
    check((entry["fileName"], entry["vid"], entry["pid"], entry["project"]) ==
          (name, 0x395A, pid, project), f"{role} manifest identity")
    check(data[:32] == magic.ljust(16, b"\0") + project.encode().ljust(16, b"\0"),
          f"{role} header")
    check(not any(data[64:128]), f"{role} reserved data")
    (arm, p0), (usb, p1) = [read_part(data, role, k) for k in range(2)]
    check(len(entry["parts"]) == 2, f"{role} part count")
    for part, ref in zip((p0, p1), entry["parts"]):
        check(all(part[k] == ref[k] for k in ("chip", "slot", "version", "size", "checksum")),
              f"{role} slot mismatch")
    end = 128 + len(arm)
    check(end <= 0x80000 and not any(data[end:0x80000]) and 0x80000 + len(usb) == len(data),
          f"{role} gap/overlap/trailer")
    sp, reset = struct.unpack_from("<II", arm)
    check(0x20000000 <= sp < 0x20100000 and reset & 1, f"{role} vector")
    # Validate the inferred load address against both reset prologues.
    reset_offset = (reset & ~1) - 0x1F000
    check(0 <= reset_offset < len(arm) and
          arm[reset_offset:reset_offset + 10] == bytes.fromhex("002080f31488bff36f8f"),
          f"{role} Thumb startup")
    check(usb[0x6140:0x6148] == bytes.fromhex("1201000200000040"), f"{role} USB descriptor")
    vid, usb_pid, rev = struct.unpack_from("<3H", usb, 0x6148)
    check((vid, usb_pid, rev) == (0x395A, pid, 0x15), f"{role} USB VID/PID/bcdDevice")
    check(usb[0x6100:0x6140].split(b"\0")[0].decode("ascii") == label, f"{role} label")
    check(usb[0x5F03:0x5F0A] == bytes.fromhex("07058203400001"), f"{role} HID endpoint")
    check(sha(data) == digest == entry["sha256"] and entry["url"] ==
          f"/api/firmware/files/{digest}.bin", f"{role} SHA-256/URL")
    return dict(file=name, bytes=len(data), sha256=digest, project=project,
                magic=magic.decode(), zero_gap=0x80000-end, parts=[p0, p1],
                nordic_sp=hex(sp), nordic_reset_vector=hex(reset),
                usb_id=f"{vid:04X}:{usb_pid:04X}", label=label, bcdDevice=f"{rev:04X}")


def local():
    raw = (ROOT / "manifest-pid11.json").read_bytes()
    check(sha(raw) == MANIFEST_SHA, "manifest differs from the verified snapshot")
    doc = json.loads(raw)
    rel = doc["release"]
    check((doc["customerId"], doc["vid"], doc["pid"], doc["product"], rel["id"],
           rel["product"], rel["mousePid"], rel["receiverPid"]) ==
          ("scyrox", 14682, 11, "V6s", RELEASE, "V6s", 11, 12), "release mismatch")
    data = {role: (ROOT / spec[0]).read_bytes() for role, spec in TARGETS.items()}
    packages = {role: verify(b, role, rel[role]) for role, b in data.items()}
    ch_a, ch_b = (b[0x80000:] for b in data.values())
    diff = [hex(i) for i, (a, b) in enumerate(zip(ch_a, ch_b)) if a != b]
    return doc, data, dict(manifest_sha256=sha(raw), release=RELEASE,
                           published_at=rel["publishedAt"], packages=packages,
                           ch564_differing_offsets_in_part=diff)


def fetch(url):
    try:
        response = urlopen(url, timeout=22)
    except HTTPError as e:
        if e.code != 400:
            raise
        response = e
    with response as f:
        check(f.geturl() == url, "unexpected redirect")
        content = f.read(2_000_001)
        check(len(content) <= 2_000_000, "oversize response")
        return f.status, content, dict(url=url, status=f.status, date=f.headers.get("Date"),
                                      sha256=sha(content), bytes=len(content))


def online(doc, data):
    urls = {"old_config": "https://scyrox.net/cfg.json", "filters": HOST + "/brand.json"}
    for role, (_, pid, _, _, digest) in TARGETS.items():
        urls[role] = f"{HOST}/api/firmware/files/{digest}.bin"
        urls[role+"_manifest"] = f"{HOST}/api/firmware/latest?vid=14682&pid={pid}"
        urls[role+"_legacy"] = f"{HOST}/api/firmware/latest?vid=13652&pid={LEGACY[role]}"
    with ThreadPoolExecutor(max_workers=3) as pool:
        fetched = dict(zip(urls, pool.map(fetch, urls.values())))
    records = {k: v[2] for k, v in fetched.items()}
    for k, (status, content, record) in fetched.items():
        check(status == 200 or k.endswith("_legacy"), k + " missing")
        if k in TARGETS:
            record["identical_to_local"] = content == data[k]
            check(record["identical_to_local"], k + " downloaded bytes differ")
        elif k.endswith("_manifest"):
            expected = dict(doc, pid=TARGETS[k.split("_")[0]][1])
            record["same_release_and_metadata"] = json.loads(content) == expected
            check(record["same_release_and_metadata"], k + " online release changed")
        elif k.endswith("_legacy"):
            record["response"] = json.loads(content)
    old = json.loads(fetched["old_config"][1])
    filters = json.loads(fetched["filters"][1])["deviceFilters"]
    records["old_config"].update(
        version=old["version"], vid=old["vid"], mouse_pid=old["pid"]["mouse"],
        offers=[i["upgrade"] for m in old["mouse"] for i in m["cfg"] if i.get("upgrade")])
    records["filters"]["by_model"] = {
        f"{vid:04X}:{pid:04X}": any(d["vendorId"] == vid and d.get("productId", pid) == pid
                                    for d in filters)
        for vid, pid in [(14682, 11), (14682, 12), (13652, 62741), (13652, 62743)]}
    return records


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--online", action="store_true", help="also re-check both public channels")
    cli.add_argument("--save", action="store_true", help="save JSON under audit/, without overwriting")
    args = cli.parse_args()
    doc, data, result = local()
    if args.online:
        result["official"] = online(doc, data)
    result["verified_at_utc"] = datetime.now(timezone.utc).isoformat()
    result["scope"] = "File identity only. Does not establish hardware compatibility or safe rollback."
    report = json.dumps(result, ensure_ascii=False, indent=2)
    if args.save:
        target = ROOT / "audit" / ("official.json" if args.online else "local.json")
        target.parent.mkdir(exist_ok=True)
        with target.open("x", encoding="utf-8") as f:
            f.write(report + "\n")
    print(report)


if __name__ == "__main__":
    main()
