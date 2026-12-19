"""Build an offline, V6s-only S-Center 2.5 settings workbench.

Copies hash-pinned public client files and a separately pinned static-asset
manifest. Removes online firmware update and diagnostic-upload entry points.
No device I/O is performed by this builder.
"""
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SOURCE = HERE / "vendor" / "2.5"
SITE = HERE / "settings-2.5" / "site"
ASSET_MANIFEST_SHA256 = "791b1c2e4604f935583f9c6796472211354f82a2b7b0b93788581f109c2a4505"
OFFLINE_ONLY = {"index.html", "update-client.js", "upgrade-ui.js", "firmware.js",
                "firmware-diagnostic-ui.js", "firmware-diagnostic.css", "upgrade.css",
                "firmware-notice.js"}
READBACK_STYLE = (
    ".scyrox-reference #workbench .header-actions{opacity:1}"
    ".scyrox-reference #workbench #sync.connection-button{opacity:1;white-space:nowrap}"
    ".scyrox-reference #workbench #sync:disabled{opacity:.5;cursor:wait}"
)


def expose_readback_button(page):
    original = '<button id="sync" class="connection-button" title="读取设备配置" hidden>读取设备配置</button>'
    replacement = '<button type="button" id="sync" class="connection-button" title="从当前设备重新读取配置，不写入设置">读取设备配置</button>'
    if page.count(original) != 1 or page.count("</head>") != 1:
        raise SystemExit("Settings readback control changed. Review before patching.")
    return page.replace(original, replacement).replace(
        "</head>", '<style data-local-readback>' + READBACK_STYLE + "</style></head>"
    )


def verify_file(path, size, digest):
    data = path.read_bytes()
    if len(data) != size or sha256(data).hexdigest() != digest:
        raise SystemExit(f"Source integrity mismatch: {path}")
    return data


def build():
    sources = json.loads((HERE / "sources.json").read_text(encoding="utf-8"))
    for item in sources["files"]:
        src = HERE / "vendor" / item["path"]
        if not src.resolve().is_relative_to((HERE / "vendor").resolve()):
            raise SystemExit("Invalid public asset path")
        verify_file(src, item["bytes"], item["sha256"])

    manifest_bytes = (HERE / "settings-2.5" / "assets-manifest.json").read_bytes()
    if sha256(manifest_bytes).hexdigest() != ASSET_MANIFEST_SHA256:
        raise SystemExit("Settings asset manifest changed. Review before building.")
    asset_manifest = json.loads(manifest_bytes)
    for item in asset_manifest["files"]:
        path = HERE / "settings-2.5" / item["path"]
        if not path.resolve().is_relative_to((HERE / "settings-2.5").resolve()):
            raise SystemExit("Invalid image or locale path")
        verify_file(path, item["bytes"], item["sha256"])

    if SITE.exists():
        if SITE.is_symlink() or SITE.resolve() != (HERE / "settings-2.5" / "site").absolute():
            raise SystemExit("Unexpected build directory")
        shutil.rmtree(SITE)
    SITE.mkdir(parents=True)
    for item in sources["files"]:
        if not item["path"].startswith("2.5/"):
            continue
        rel = item["path"][4:]
        if rel in OFFLINE_ONLY:
            continue
        source_file = SOURCE / rel
        target = SITE / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_file, target)
    products_path = SITE / "products.js"
    products = products_path.read_text(encoding="utf-8")
    for color in ("gray", "red", "orange", "purple"):
        products = products.replace(f'{color}:"assets/home-v12-{color}.webp"',
                                    f'{color}:"assets/scyrox/V6/mouse_white1.png"')
    if "assets/home-v12-" in products:
        raise SystemExit("V12-only homepage previews remain in the local V6s product table")
    products_path.write_text(products, encoding="utf-8", newline="\n")

    # Keep the exact export surface expected by home.js and home-notice.js,
    # while making every firmware notice permanently local and offline.
    (SITE / "firmware-notice.js").write_text(
        '''const offlineNotice=()=>Object.freeze({status:"offline",advisoryOnly:true,message:"本地设置模式 · 固件通知已关闭",targets:[]});
function createFirmwareDirectory(){return{revision:0,setActive(){},forget(){},lookup(){return{error:"offline"}},refresh:async()=>offlineNotice()};}
function createFirmwareNotice(){return{getState:offlineNotice,update(){return offlineNotice()},refresh:async()=>offlineNotice(),destroy(){}};}
function companionGuidance(){return{instruction:"本地设置模式不执行固件更新"};}
function compareCompanionFirmware(){return"unknown";}
function scyroxUpgradeTarget(){return"unknown";}
function evaluateFirmwareRelease(){return offlineNotice();}
function combineRoleNotices(){return offlineNotice();}
export{combineRoleNotices,companionGuidance,compareCompanionFirmware,createFirmwareDirectory,createFirmwareNotice,evaluateFirmwareRelease,scyroxUpgradeTarget};
''', encoding="utf-8", newline="\n")
    for item in asset_manifest["files"]:
        source_file = HERE / "settings-2.5" / item["path"]
        target = SITE / item["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_file, target)

    brand = json.loads((SOURCE / "brand.json").read_text(encoding="utf-8"))
    brand["deviceFilters"] = [
        {"vendorId": 14682, "productId": 11},
        {"vendorId": 14682, "productId": 12},
    ]
    brand["storageKey"] = "scyrox-v6s-local-settings"
    brand["windowTitle"] = "V6s · S-Center 2.5 本地设置"
    brand["rippleControlEnabled"] = False
    brand["profileDefaults"] = {"dpi": [400, 800, 1600, 3200, 6400]}
    (SITE / "brand.json").write_text(json.dumps(brand, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    home_path = SITE / "home.js"
    home = home_path.read_text(encoding="utf-8")
    init = "ne.setActive(ve());"
    if home.count(init) < 2:
        raise SystemExit("Home firmware catalogue hook changed. Review before patching.")
    home = home.replace(init, "ne.setActive(false);")
    notice_init = "i.controller=dt({directory:ne,productFor:o.productFor,onChange:d=>{Ve(i,d),N(n,i)}})"
    if home.count(notice_init) != 1:
        raise SystemExit("Firmware notice constructor changed. Review before patching.")
    home = home.replace(
        notice_init,
        'i.controller={getState:()=>({status:"offline",message:"本地设置模式 · 固件通知已关闭"}),update(){return this.getState()},refresh:async()=>({status:"offline"}),destroy(){}}',
    )
    home = home.replace('data-home-check-update="${S(e)}"','data-local-settings-info="${S(e)}"')
    home = home.replace('r("update",`${b("home.updateAvailable","有可用更新")}`','r("update",`${b("home.offlineSettings","本地设置")}`')
    home_path.write_text(home, encoding="utf-8", newline="\n")

    page = expose_readback_button((SOURCE / "index.html").read_text(encoding="utf-8"))
    page = page.replace('<title>SCYROX · S-center</title>', '<title>SCYROX V6s · 本地设置中心</title>')
    for tag in [
        '<script type="module" src="update-client.js?v=1.0.61"></script>',
        '<script type="module" src="upgrade-ui.js?v=1.0.61"></script>',
        '<link rel="stylesheet" href="firmware-diagnostic.css?v=1.0.61">',
        '<script type="module" src="firmware-diagnostic-ui.js?v=1.0.61"></script>',
        '<link rel="stylesheet" href="upgrade.css?v=1.0.61">',
    ]:
        if tag not in page:
            raise SystemExit(f"Expected online entry point is absent: {tag}")
        page=page.replace(tag,"")
    page = re.sub(r'<button class="upgrade-entry small-upgrade"[^>]*>.*?</button>', "", page)
    page = page.replace(
        '<div id="workbench" hidden>',
        '<div class="local-settings-notice">V6s 本地设置中心 · 仅识别已迁移至 395A:000B/000C 的设备 · 在线升级与诊断上传已关闭</div>\n  <div id="workbench" hidden>',
    )
    page = page.replace(
        '<meta name="theme-color" content="#080a04">',
        '<meta name="theme-color" content="#080a04"><meta http-equiv="Content-Security-Policy" content="default-src \'self\' data:; script-src \'self\' \'unsafe-inline\'; style-src \'self\' \'unsafe-inline\'; img-src \'self\' data: blob:; font-src \'self\' data:; connect-src \'self\'; object-src \'none\'; base-uri \'self\'; form-action \'none\'; frame-ancestors \'none\">',
    )
    page = page.replace('<title>SCYROX V6s · 本地设置中心</title>', '<title>SCYROX V6s · 本地设置中心</title>')
    page = page.replace(
        '</head>',
        '<style>.local-settings-notice{position:fixed;z-index:9999;top:0;left:0;right:0;padding:8px 14px;text-align:center;background:#31291b;color:#ffe4a3;font:13px/1.4 system-ui}body{padding-top:34px}[data-upgrade-entry],[data-home-upgrade],.home-upgrade-host{display:none!important}</style></head>',
    )
    page = page.replace(
        '<body class="welcome-mode scyrox-ui scyrox-reference">',
        '<body class="welcome-mode scyrox-ui scyrox-reference" data-local-v6s="true">',
    )
    fetch_guard = '''<script>(()=>{const f=window.fetch.bind(window);window.fetch=(input,init)=>{const u=new URL(typeof input==="string"?input:input.url,location.href);if(u.origin!==location.origin||u.pathname.startsWith("/api/"))return Promise.reject(new Error("本地离线模式不访问固件或诊断服务器"));return f(input,init)}})();</script>'''
    page = page.replace('<body class="welcome-mode scyrox-ui scyrox-reference" data-local-v6s="true">',
                        '<body class="welcome-mode scyrox-ui scyrox-reference" data-local-v6s="true">'+fetch_guard)
    (SITE / "index.html").write_text(page, encoding="utf-8", newline="\n")

    forbidden = ["update-client.js?v=1.0.61", "upgrade-ui.js?v=1.0.61", "firmware-diagnostic-ui.js?v=1.0.61",
                 "/api/firmware/catalogue", "/api/firmware/latest", "/api/firmware/diagnostics"]
    if any(token in page for token in forbidden):
        raise SystemExit("Online updater or diagnostic upload entry point remains enabled")
    for file in SITE.rglob("*.js"):
        for dependency in re.findall(r'(?:from|import\()\s*["\'](\./[^"\']+)["\']', file.read_text(encoding="utf-8")):
            target=file.parent/dependency.split("?",1)[0]
            if not target.is_file():
                raise SystemExit(f"Missing settings module {dependency} from {file.name}")
    manifest = {str(p.relative_to(SITE)).replace("\\", "/"): sha256(p.read_bytes()).hexdigest()
                for p in sorted(SITE.rglob("*")) if p.is_file()}
    (SITE.parent / "site-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("Built", SITE, "files", len(manifest))


if __name__ == "__main__":
    build()
