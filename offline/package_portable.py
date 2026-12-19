"""Package only the offline runtime. Deterministic ZIP. Excludes system and device logs."""
from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
PATHS = ["启动离线烧录.cmd", "V6S-Offline.html", "offline/serve.ps1",
         "offline/generated/page.sha256", "offline/使用说明.md"]
stamp = ROOT / PATHS[3]
if stamp.read_text(encoding="ascii").strip() != sha256((ROOT / PATHS[1]).read_bytes()).hexdigest():
    raise SystemExit("Rebuild the offline document before packaging.")
target = ROOT / "V6S-Offline.zip"
with ZipFile(target, "w", compression=ZIP_DEFLATED) as archive:
    for name in PATHS:
        info = ZipInfo(name, (2026,12,18,0,0,0))
        info.compress_type = ZIP_DEFLATED
        archive.writestr(info, (ROOT/name).read_bytes())
with ZipFile(target) as archive:
    if archive.testzip() or archive.namelist()!=PATHS or any(
            archive.read(name)!=(ROOT/name).read_bytes() for name in PATHS):
        raise SystemExit("ZIP verification failed")
print(target.name,target.stat().st_size,sha256(target.read_bytes()).hexdigest())
