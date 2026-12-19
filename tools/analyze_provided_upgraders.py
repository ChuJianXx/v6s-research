"""Statically inspect the two user-provided Scyrox upgrade tools.

Never imports their Python module, loads their DLLs, launches their EXEs,
enumerates hardware, or sends a device report. xdis parses Python 3.8 marshal
data as inert code objects. All source identities are pinned.
"""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path, PurePosixPath
import re
import struct
import subprocess
from zipfile import ZipFile
import zlib

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "reference/provided-upgrade-tools-20261219"
PINS = {
    "v12_zip": "bd91b3f827bfe0406c6eabbdf649c65ef50e605d4da6e45625044a5e20c9e896",
    "v12_exe": "de1719a71cec96116bd1a890eb31d3b69d6f3d34b68cc6faf0037c9e2f94fba2",
    "v6_exe": "b5a841b1057545f276de8f7588edcbe2961514786451f53a48fe2b6d5269431e",
    "v12_code": "ec1b117d98dbee2efc9c7d36314612850f72744bc8686187a94461d1fe023f8d",
    "v12_firmware": "e8be91b7472100838a95565dc790295d85d5a413c1f674ee66f59a2b74210007",
    "v6_firmware": "9edc4678a7461ada378d7e245896354485fe729aa7e95ec92451220e217b90e4",
}
MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"


def need(condition, why):
    if not condition:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def identify(data):
    return {"bytes": len(data), "sha256": digest(data)}


def pinned(data, key):
    need(digest(data) == PINS[key], "Source identity changed for " + key)
    return data


def carchive(data):
    """Read a bounded PyInstaller CArchive without executing any entry."""
    pos = data.rfind(MAGIC)
    need(pos >= 0 and pos + 88 == len(data), "Unexpected PyInstaller cookie")
    _, size, toc, toc_bytes, version, library = struct.unpack_from("!8sIIII64s", data, pos)
    start = pos + 88 - size
    need(start >= 0 and toc + toc_bytes == size - 88, "CArchive bounds")
    cursor, end = start + toc, start + toc + toc_bytes
    entries, contents = [], {}
    while cursor < end:
        need(cursor + 18 <= end, "Short CArchive entry")
        count, offset, packed, length, flag, kind = struct.unpack_from("!IIIIBc", data, cursor)
        need(count >= 19 and cursor + count <= end, "CArchive TOC entry bounds")
        name = data[cursor + 18:cursor + count].rstrip(b"\0").decode("utf-8")
        path = PurePosixPath(name.replace("\\", "/"))
        need(bool(name) and not path.is_absolute() and ".." not in path.parts
             and ":" not in name and name not in contents, "Unsafe archive name")
        need(offset + packed <= toc and length <= 64 * 1024 * 1024 and flag in (0, 1), "CArchive data bounds")
        body = data[start + offset:start + offset + packed]
        if flag:
            stream = zlib.decompressobj()
            body = stream.decompress(body, length + 1)
            need(stream.eof and not stream.unconsumed_tail and not stream.unused_data, "Invalid compressed entry")
        need(len(body) == length, "CArchive decompressed length")
        contents[name] = body
        entries.append({"name": name, "type": kind.decode("ascii"), **identify(body)})
        cursor += count
    need(cursor == end, "CArchive TOC length")
    return {"python_version": version, "library": library.rstrip(b"\0").decode(), "entries": entries}, contents


def inert_python(code):
    from xdis.unmarshal import load_code
    from xdis.bytecode import Bytecode
    from xdis.opcodes import opcode_38
    module = load_code(code, 3413, code_objects={})
    functions = {c.co_name: c for c in module.co_consts if hasattr(c, "co_code")}
    top = list(Bytecode(module, opcode_38))
    constants = {b.argval: a.argval for a, b in zip(top, top[1:])
                 if a.opname == "LOAD_CONST" and b.opname == "STORE_NAME" and type(a.argval) is int}
    expected = dict(REPORT_ID=8, PACKET_SIZE=64, DATA_START=5, DATA_END=62,
                    MAX_RETRY=3, POLL_INTERVAL_NS=125000, CMD_ENTER_MOUSE_BOOT=133,
                    CMD_ENTER_RECEIVER_BOOT=134, CMD_SEND_FW_SIZE=135, CMD_SEND_FW_DATA=136,
                    CMD_SEND_FW_CHECKSUM=137, CMD_EXIT_BOOT=138, STATUS_SUCCESS=0, STATUS_FAIL=1)
    need(constants == expected, "Pinned Python module constants changed")
    cfg = list(Bytecode(functions["load_config"], opcode_38))
    build = next(i for i, ins in enumerate(cfg) if ins.opname == "BUILD_CONST_KEY_MAP")
    preceding = cfg[build - 7:build]
    need(all(i.opname == "LOAD_CONST" for i in preceding), "Unexpected compiled config")
    keys = preceding[-1].argval
    config = dict(zip(keys, [i.argval for i in preceding[:-1]]))
    need(config["vid"] == 0x395A and config["pids"] == (7, 9), "Compiled device target changed")
    auto = functions["auto_detect_interface"]
    response = functions["validate_response"]
    need("build_packet" in auto.co_names and "send_packet" in auto.co_names
         and "boot_mode" in auto.co_varnames and "validate_response" not in auto.co_names,
         "Auto-detection analysis changed")
    response_fields = [i.argval for i in Bytecode(response, opcode_38)
                       if i.opname == "LOAD_CONST" and type(i.argval) is int]
    need(set(response_fields) == {1, -1}, "Response field analysis changed")
    summary, listing = [], []

    def walk(c, parent=""):
        name = parent + "/" + c.co_name
        summary.append({"name": name, "first_line": c.co_firstlineno,
                        "arguments": list(c.co_varnames[:c.co_argcount]), "names": list(c.co_names)})
        listing.append("# " + name + "\n" + Bytecode(c, opcode_38).dis())
        for item in c.co_consts:
            if hasattr(item, "co_code"):
                walk(item, name)
    walk(module)
    text = "\n".join(listing)
    text = re.sub(r" at 0x[0-9a-fA-F]+, file ", " at <parser-address>, file ", text)
    return {"format": "CPython 3.8 marshal", "executed": False, "constants": constants,
            "compiled_config": config, "functions": summary,
            "static_findings": {
                "auto_detect_sends_boot_command": True,
                "auto_detect_accepts_any_nonempty_reply": True,
                "response_validator_indexes": response_fields,
                "response_validator_checks_report_id_or_sequence": False,
                "short_responses_padded": "extend" in functions["receive_packet"].co_names,
                "exit_ack_failure_still_returns_success": True,
                "explicit_post_upgrade_version_readback": False,
                "main_supported_pids_override_pid_argument": True,
            }}, text


def old_header(data):
    need(len(data) >= 720 and data[23:40] == b"ComUsbUpgradeFile", "Old V6 header marker or length")
    checksum, length, fw_size, next_addr = struct.unpack_from("<4I", data)
    need(length == 720 and len(data) == fw_size + 8192 and next_addr == 0, "Old V6 container layout")
    need(checksum + sum(data[8:length]) == 0x55555555, "Old V6 header checksum")
    field = lambda offset: data[offset:offset + 64].split(b"\0", 1)[0].decode("ascii")
    return {**identify(data), "header_bytes": length, "payload_bytes": fw_size,
            "payload_offset": 8192, "payload_sha256": digest(data[8192:]),
            "file_id": field(23), "chip": field(87), "boot_input": field(151),
            "boot_output": field(215), "normal_input": field(279), "normal_output": field(343)}


def packet(command, index=0, data=b""):
    """Independent, byte-only model of the inspected script's normal packet path."""
    need(0 <= command <= 255 and 0 <= index <= 65535 and len(data) <= 57, "Packet bounds")
    result = bytearray(64)
    result[:5] = bytes((8, command, index & 255, index >> 8, len(data)))
    result[5:5 + len(data)] = data
    result[63] = sum(result[:63]) & 255
    return bytes(result)


def packet_model_checks(firmware):
    count = 0
    for command in range(133, 139):
        for index in (0, 1, 65535):
            for size in (0, 1, 4, 32, 48, 57):
                p = packet(command, index, bytes(range(size)))
                need(len(p) == 64 and p[4] == size and struct.unpack_from("<H", p, 2)[0] == index,
                     "Independent packet model failed")
                need(p[63] == sum(p[:63]) & 255, "Packet checksum model failed")
                count += 1
    chunks = [firmware[i:i + 57] for i in range(0, len(firmware), 57)]
    need(b"".join(chunks) == firmware, "Firmware partition model")
    return {"scope": "Independent byte arithmetic only. Does not run extracted code or validate any device.",
            "packet_cases": count, "firmware_bytes": len(firmware), "chunks": len(chunks),
            "index_order": [len(chunks) - 1, 0], "data_order": "forward",
            "last_chunk_bytes": len(chunks[-1]), "firmware_sum_u32": sum(firmware) & 0xFFFFFFFF,
            "device_commands_sent": 0}


def compare_web_packets():
    """Compare a pinned, pure upstream byte builder with the independent model."""
    path = ROOT / "offline/vendor/2.5/firmware.js"
    raw = path.read_bytes()
    need(digest(raw) == "1cd86a902cea5529ccf100118190a15d4003795eae4cce57a24f85e87b1863ee",
         "Archived web updater changed")
    text = raw.decode("utf-8")
    begin = text.index("function z(c,i=0,t=[])")
    end = text.index("function j(c)", begin)
    builder = text[begin:end]
    need(len(builder) < 1000 and all(t not in builder for t in
         ("navigator", "fetch", "sendReport", "eval", "import")), "Unexpected packet-builder dependency")
    cases = [{"command": command, "index": index, "data": list(range(size)),
              "expected": list(packet(command, index, bytes(range(size))))}
             for command in range(133, 139) for index in (0, 1, 65535) for size in (0, 1, 4, 32, 48, 57)]
    program = ("const _=57;const ee=c=>c>=133&&c<=138||c>=161&&c<=170;"
               "const J=t=>t.slice(0,63).reduce((a,b)=>(a+b)&255,0);" + builder +
               "\nimport {readFileSync} from 'node:fs';const cases=JSON.parse(readFileSync(0,'utf8'));"
               "for(const x of cases){const a=Array.from(z(x.command,x.index,x.data));"
               "if(JSON.stringify(a)!==JSON.stringify(x.expected))throw Error('Packet mismatch')}"
               "console.log(JSON.stringify({cases:cases.length,equal:true}));")
    run = subprocess.run(["node", "--input-type=module", "-e", program], input=json.dumps(cases),
                         text=True, capture_output=True, cwd=ROOT, timeout=30, check=True)
    result = json.loads(run.stdout)
    need(result == {"cases": 108, "equal": True}, "Web packet comparison failed")
    return {**result, "upstream_firmware_js_sha256": digest(raw),
            "scope": "Pure archived JavaScript packet builder versus independent Python byte model.",
            "embedded_python_module_executed": False, "device_commands_sent": 0}


def native_type_dispatch(raw):
    """Trace static constructors, because the on-disk vptrs are replaced at runtime."""
    import pefile
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    pe = pefile.PE(data=raw)
    base = pe.OPTIONAL_HEADER.ImageBase
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    constructors = {"NRF54H20": 0x1660, "NRF54L15_8K": 0x16A0, "NRF54L05_8K": 0x16E0,
                    "NRF54LM20": 0x1860, "NRF54LM20Dongle": 0x18E0}
    types = []
    for name, rva in constructors.items():
        off = pe.get_offset_from_rva(rva)
        instructions = list(md.disasm(raw[off:off + 64], base + rva))
        table = next(i.address + i.size + i.operands[1].mem.disp - base for i in instructions
                     if i.mnemonic == "lea" and i.op_str.startswith("rax, [rip"))
        pointers = struct.unpack_from("<13Q", raw, pe.get_offset_from_rva(table))
        need(all(base <= p < base + pe.OPTIONAL_HEADER.SizeOfImage for p in pointers), "Invalid type vtable")
        types.append({"type": name, "constructor_rva": hex(rva), "initialized_vtable_rva": hex(table),
                      "methods_rva": [hex(p - base) for p in pointers]})
    need(len({t["initialized_vtable_rva"] for t in types}) == 5, "Type-specific dispatch changed")
    return {"scope": "Static constructor and vtable parsing. The DLL was not loaded or called.",
            "file_initialized_vptrs_are_runtime_replaced": True, "types": types}


def inspect(v12_zip, v6_exe, output):
    import dnfile
    import pefile
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
    zipped = pinned(v12_zip.read_bytes(), "v12_zip")
    with ZipFile(io.BytesIO(zipped)) as archive:
        need(archive.namelist() == ["V12LM_Ultra_Mouse_V21.21.exe"], "Unexpected ZIP members")
        need(archive.testzip() is None, "ZIP CRC failed")
        v12 = pinned(archive.read(archive.namelist()[0]), "v12_exe")
    v6 = pinned(v6_exe.read_bytes(), "v6_exe")
    index, contents = carchive(v12)
    need(index["python_version"] == 308, "Unexpected Python version")
    need(contents["PYZ.pyz"][4:8] == bytes.fromhex("550d0d0a"), "Unexpected embedded Python magic")
    code = pinned(contents["firmware_upgrade_V12LM_Ultra_Mouse_V1_1"], "v12_code")
    firmware = pinned(contents["v12m_u_21.bin"], "v12_firmware")
    python, listing = inert_python(code)
    dn = dnfile.dnPE(data=v6)
    resources = {str(r.name): r.data for r in dn.net.resources if isinstance(r.data, bytes)}
    embedded = pinned(resources["USBToolLite.MakeUpgradeTool.Files.CompxUpgradeBinFile.bin"], "v6_firmware")
    config = resources["USBToolLite.MakeUpgradeTool.Files.LiteConfig.txt"].decode("gb18030")
    need("UpgradeDevice=NRF52840^3554^F5F6^3554^f403" in config, "V6 target config changed")
    comparisons = []
    for p in (ROOT / "audit/legacy-v6-upgrade-tool/embedded-upgrade.bin",
              Path("D:/ScyRox/Sys64/bin/62-02-F5F6-Mouse-2.24.bin")):
        if p.is_file():
            old = p.read_bytes()
            differences = [i for i, (a, b) in enumerate(zip(old, embedded)) if a != b]
            comparisons.append({"name": p.name, **identify(old), "differing_offsets": differences,
                                "program_payload_identical": old[8192:] == embedded[8192:]})
    native = []
    for name in ("costura64.hidusb.dll", "costura64.usbfile.dll"):
        b = resources[name]
        pe = pefile.PE(data=b)
        names = [m.group().decode("ascii") for m in re.finditer(rb"NRF54[A-Za-z0-9_]+", b)]
        native.append({"resource": name, **identify(b), "machine": hex(pe.FILE_HEADER.Machine),
                       "chip_type_strings": sorted(set(names)),
                       "new_container_markers": {s.decode(): s in b for s in (b"MS-USB-UPGRADE", b"DO-USB-UPGRADE")}})
    base = 0x0E050000
    need(firmware[0x1562:0x1568] == bytes.fromhex("0922244b1a80"), "V12 PID initialization excerpt")
    need(struct.unpack_from("<I", firmware, 0x15F8)[0] == 0x23000D04, "V12 PID variable")
    need(firmware[0xDD8E:0xDD92] == bytes.fromhex("402f03d1"), "V12 boot gate length check")
    need(struct.unpack_from("<I", firmware, 0xDE64)[0] == base + 0x23596, "V12 boot magic reference")
    marker = b"MS-USB-UPGRADE"
    need(firmware[0x23596:0x23596 + len(marker)] == marker, "V12 boot marker")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    excerpts = []
    for start, end in ((0x1560, 0x157C), (0xC644, 0xC670), (0xDD48, 0xDE64)):
        excerpts.append(f"File range {start:#x}..{end:#x}, linked base {base:#x}.")
        excerpts.extend(f"{i.address:08x} {i.bytes.hex():10s} {i.mnemonic:8s} {i.op_str}"
                        for i in md.disasm(firmware[start:end], base + start))
    source_pe = {"v12": pefile.PE(data=v12), "v6": pefile.PE(data=v6)}
    report = {
        "scope": "Static parsing and independent byte-model checks. No EXE/DLL/Python-script execution or hardware access.",
        "sources": {"v12_zip": identify(zipped), "v12_exe": identify(v12), "v6_exe": identify(v6)},
        "embedded_authenticode_bytes": {k: p.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size for k, p in source_pe.items()},
        "v12": {"archive": index, "python": python, "firmware": {
            **identify(firmware), "kind": "raw single application image", "linked_base": hex(base),
            "stack_pointer": hex(struct.unpack_from("<I", firmware)[0]),
            "reset_vector": hex(struct.unpack_from("<I", firmware, 4)[0]),
            "product_string": "V12M Ultra", "initialized_product_id": 9,
            "pid_init_instruction": "0x0E051562 movs r2,#9 followed by strh to 0x23000D04",
            "raw_descriptor_template_pid": 1,
            "template_note": "Templates are runtime-configured. Their literal PID is not the intended final product ID.",
            "boot_gate": "The supplied destination firmware validates a 64-byte report, zero index, and MS-USB-UPGRADE/project metadata. This is not evidence about the unknown source L firmware.",
            "old_3554_literal_pairs_found": {k: value in firmware for k, value in {
                "3554:F515": bytes.fromhex("543515f5"), "3554:F517": bytes.fromhex("543517f5")}.items()},
        }, "independent_packet_model": packet_model_checks(firmware)},
        "v6": {"firmware": old_header(embedded), "configuration": {
            "chip": "NRF52840", "normal_id": "3554:F5F6", "boot_id": "3554:F403",
            "displayed_firmware": "2.24", "tool_version": "0.32"},
            "known_payload_comparisons": comparisons, "native_libraries": native,
            "native_type_dispatch": native_type_dispatch(resources["costura64.usbfile.dll"])},
        "packet_comparison_tests": compare_web_packets(),
        "v6s_relevance": {
            "v12": "Useful new-channel, cross-product reference. Does not establish 3554-to-395A migration.",
            "v6": "Existing V6 program payload plus newer generic chip-format library. No V6S boot ID or target-specific image.",
            "v6s_old_firmware_or_recovery_obtained": False,
            "device_writes_authorized_or_performed_by_this_analysis": False,
        },
    }
    output.mkdir(parents=True, exist_ok=True)
    artifacts = {
        "firmware_upgrade_V12LM_Ultra_Mouse_V1_1.marshal": code,
        "v12m_u_21.bin": firmware,
        "v12-carchive-index.json": (json.dumps(index, ensure_ascii=False, indent=2) + "\n").encode(),
        "v12-upgrader-disassembly.txt": listing.encode(),
        "v12-boot-and-product-excerpts.txt": ("\n".join(excerpts) + "\n").encode(),
        "v6-v2.24-embedded.bin": embedded,
        "v6-LiteConfig.txt": config.encode(),
        "packet-comparison-tests.json": (json.dumps(report["packet_comparison_tests"], indent=2) + "\n").encode(),
        "v6-usbfile-type-runtime-vtables.json": (json.dumps(report["v6"]["native_type_dispatch"], indent=2) + "\n").encode(),
        "analysis.json": (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode(),
    }
    for name, body in artifacts.items():
        (output / name).write_bytes(body)
    print(json.dumps({"v12_config": python["compiled_config"], "v6_header": report["v6"]["firmware"],
                      "packet_model_cases": report["v12"]["independent_packet_model"]["packet_cases"],
                      "v6s_relevance": report["v6s_relevance"]}, ensure_ascii=False, indent=2))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--v12-zip", type=Path, required=True)
    parser.add_argument("--v6-exe", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=OUT)
    args = parser.parse_args()
    inspect(args.v12_zip, args.v6_exe, args.output)
