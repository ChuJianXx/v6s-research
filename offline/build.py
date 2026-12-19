"""Build one self-contained HTML document and its testable driver bundle. No downloads."""
from pathlib import Path
import base64
import hashlib
import json
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
VENDOR = HERE / "vendor"
WEB = VENDOR / "2.5"
SRC = HERE / "src"
sys.path.insert(0, str(ROOT / "tools"))
from verify_v6s import local, check, sha

# Only this dependency graph is bundled. No cloud updater, analytics or background UI.
ORDER = ["protocol", "products", "device-info", "device-sessions", "device-access",
         "customer-policy", "firmware-version", "firmware"]


def source(file):
    return file.read_text(encoding="utf8")


def encode(b):
    return base64.b64encode(b).decode("ascii")


def verify_snapshot():
    index = json.loads(source(HERE / "sources.json"))["files"]
    for entry in index:
        file = VENDOR / entry["path"]
        check(file.is_relative_to(VENDOR) and ".." not in file.parts, "bad path")
        check(file.stat().st_size == entry["bytes"] and sha(file.read_bytes()) == entry["sha256"],
              f"Source snapshot differs: {file}")
    print("Verified", len(index), "upstream files")


def properties(bindings, is_import):
    result = []
    for term in bindings.split(","):
        key, *alias = term.strip().split(" as ")
        check(re.fullmatch(r"[\w$]+", key) and len(alias) <= 1, "unexpected ES binding")
        if not alias:
            result.append(key)
        elif is_import:
            result.append(key+":"+alias[0])
        else:
            result.append(alias[0]+":"+key)
    return "{"+",".join(result)+"}"


def module_bundle(name, available):
    raw = source(WEB / (name+".js")).strip()

    def load(match):
        dep = match[2]
        check(dep in available, f"missing dependency {dep}")
        return "const "+properties(match[1],True)+"=modules["+json.dumps(dep)+"];"

    js = re.sub(r'import\{([^{}]+)\}from"\./([\w-]+)\.js\?v=1\.0\.61";',load,raw)
    exp = re.search(r'export\{([^{}]+)\};?$',js)
    check(exp is not None and "import{" not in js, "unsupported import/export structure")
    check(not re.search(r"\b(?:fetch|eval|WebSocket|XMLHttpRequest|sendBeacon|import)\s*\(",js),
          "runtime dependency changed")
    return ("// S-Center 1.0.61: "+name+".js\nmodules["+json.dumps(name)+"]=(()=>{\n"
            +js[:exp.start()]+"\nreturn Object.freeze("+properties(exp[1],False)+");\n})();\n")


def legacy_bundle():
    # Literal upstream functions, not executable text taken from imported .bin files.
    text = source(VENDOR/"legacy"/"assets"/"index-C4DCWS0A.js")
    def segment(start, end):
        a = text.index(start)
        return text[a:text.index(end,a+len(start))]
    legacy = [
        "const Rt=64,wn=8,b={type:'mouse'},Je={ReadVersionID:18,GetDongleVersion:29};",
        segment("function Mt(", "function Ng("),       # additive HID report checksum
        segment("function Ua(", "function Vd("),     # header parser, checksum
        segment("function so(", "async function Mr("),
        segment("async function Ra(", "async function Fg("),
        segment("async function qg(", "async function $2("),
        segment("async function e6(", "async function o5(")]
    check(all(key in text for key in ("Rt=64,","wn=8,","ReadVersionID:18","GetDongleVersion:29","function Mt(","t=85-t")),
          "legacy constants changed")
    selected = "\n".join(legacy)
    check(len(selected) < 4000 and not any(token in selected for token in
                                          ["sendReport", "navigator.", "eval(", "document.", "fetch("]),
          "unexpected legacy dependencies")
    return ('modules.legacy=(()=>{\n'+selected+'\n'+source(SRC/"legacy.js")+'\n})();\n')


def build():
    verify_snapshot()
    doc, images, _ = local()
    release = doc["release"]
    brand = json.loads(source(WEB/"brand.json"))
    policy = {"customerId":brand["customerId"],"deviceFilters":brand["deviceFilters"]}
    pins = {role: {k: release[role][k] for k in ("vid","pid","bytes","sha256","fileName","parts")}
            for role in images}
    driver = 'const createV6SDriver=()=>{\n"use strict";\nconst modules=Object.create(null);\n'
    for n, name in enumerate(ORDER):
        driver += module_bundle(name, ORDER[:n])
    driver += legacy_bundle()
    driver += "const brand="+json.dumps(policy)+";\nconst pins="+json.dumps(pins)+";\n"
    driver += source(SRC/"driver.js")+"\n};\n"
    check("</script" not in driver.lower(), "script needs escaping")
    # Tests import the exact bundled factory also used in the page.
    gen = HERE/"generated"
    gen.mkdir(exist_ok=True)
    (gen/"driver.mjs").write_text(driver+"export {createV6SDriver};\n",encoding="utf8",newline="\n")
    js = '"use strict";\n(()=>{\n'+driver+source(SRC/"ui.js")+"\n})();"
    check("</script" not in js.lower(), "unsafe script")
    payload = json.dumps({role:encode(data) for role,data in images.items()})
    def digest(text):
        return encode(hashlib.sha256(text.encode("utf8")).digest())
    page = source(SRC/"page.html")
    for tag, val in {
        "STYLE":source(SRC/"style.css"), "SCRIPT_HASH":digest(js), "DATA_HASH":digest(payload),
        "SCRIPT":js, "PACKAGES":payload, "MOUSE":encode((WEB/"assets/scyrox/V6/mouse_white1.png").read_bytes()),
        "BRAND":encode((WEB/"assets/logo.png").read_bytes())
    }.items():
        page = page.replace("@@"+tag+"@@",val)
    check(not re.search(r"@@[A-Z_]+@@",page),"unresolved placeholders")
    result = ROOT/"V6S-Offline.html"
    result.write_text(page,encoding="utf8",newline="\n")
    (gen/"page.sha256").write_text(sha(result.read_bytes())+"\n", encoding="ascii")
    print(result.name, result.stat().st_size,sha(result.read_bytes()))


if __name__=="__main__":
    build()
