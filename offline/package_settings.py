"""Package the settings-only site. No downloads, device calls, or firmware BINs."""
from hashlib import sha256
import json
from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
SETTINGS = ROOT / 'offline' / 'settings-2.5'
SITE = SETTINGS / 'site'


def package():
    manifest = json.loads((SETTINGS / 'site-manifest.json').read_text(encoding='utf-8'))
    actual = {
        str(path.relative_to(SITE)).replace('\\', '/'): sha256(path.read_bytes()).hexdigest()
        for path in SITE.rglob('*') if path.is_file()
    }
    if actual != manifest:
        raise SystemExit('Settings files differ from their build manifest.')
    names = ['启动离线设置.cmd', 'offline/settings-2.5/启动本地设置.cmd',
             'offline/settings-2.5/serve-settings.ps1', 'offline/settings-2.5/使用说明.md',
             'offline/settings-2.5/site-manifest.json']
    names += ['offline/settings-2.5/site/' + name for name in sorted(manifest)]
    if any(Path(name).suffix.lower() in ('.bin', '.exe', '.dll') for name in names):
        raise SystemExit('Firmware or executable found in settings-only package.')
    destination = ROOT / 'V6S-Settings-Offline.zip'
    with ZipFile(destination, 'w', compression=ZIP_DEFLATED) as archive:
        for name in names:
            info = ZipInfo(name, (2026, 12, 19, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            archive.writestr(info, (ROOT / name).read_bytes())
    with ZipFile(destination) as archive:
        if archive.testzip() or archive.namelist() != names or any(
            archive.read(name) != (ROOT / name).read_bytes() for name in names
        ):
            raise SystemExit('Settings ZIP failed byte verification.')
    print(destination.name, len(names), destination.stat().st_size,
          sha256(destination.read_bytes()).hexdigest())


if __name__ == '__main__':
    package()
