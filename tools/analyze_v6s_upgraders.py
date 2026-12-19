"""Parse the supplied V6S migration tools, firmware headers and inert .NET IL.

Does not execute the PE files, load their resource DLLs, access HID/USB, or
construct/send device reports. Extraction is a byte copy after bounded parsing.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "reference/provided-v6s-upgraders-20261219"
EXE_PINS = {
    "mouse": "74a7448a97845ac0093b50d807fa2e45d8b3040cb575bd7e91238f032ba9a615",
    "receiver": "64763fd572b742245f5598a35abfed96c3ea83ff0cbe1486ecaf562c4b8191e7",
}
PACKAGES = {
    "mouse": "67982237f9ead12dc5f46e92776430908375f00cf056fa2ce68c558225daa4a4",
    "receiver": "0189a03d98764b9f8c9b451533800f339ef9b0e65394a0c59206756938904ca2",
}


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def heap_strings(p):
    """Walk valid ECMA-335 #US entries and preserve their token offsets."""
    heap = p.net.user_strings.__data__
    strings, offset = {}, 1
    while offset < len(heap):
        first = heap[offset]
        if first < 0x80:
            length, prefix = first, 1
        elif first < 0xC0 and offset + 2 <= len(heap):
            length, prefix = ((first & 0x3F) << 8) | heap[offset + 1], 2
        elif offset + 4 <= len(heap):
            length = ((first & 0x1F) << 24) | (heap[offset + 1] << 16) | (heap[offset + 2] << 8) | heap[offset + 3]
            prefix = 4
        else:
            break
        if length < 1 or offset + prefix + length > len(heap):
            offset += 1
            continue
        raw = heap[offset + prefix:offset + prefix + length]
        try:
            value = raw[:-1].decode("utf-16le", errors="strict")
        except UnicodeDecodeError:
            offset += 1
            continue
        strings[0x70000000 | offset] = value
        offset += prefix + length
    return strings


def cil_method(p, type_name, method_name, strings):
    from dncil.cil.body.reader import CilMethodBodyReaderBytes
    from dncil.cil.body import CilMethodBody
    table_names = {1: "TypeRef", 2: "TypeDef", 4: "Field", 6: "MethodDef", 10: "MemberRef"}

    def resolve(operand):
        value = operand.value
        table, index = value >> 24, value & 0xFFFFFF
        if table == 0x70:
            return repr(strings.get(value, "<unknown user string>"))
        name = table_names.get(table)
        if not name:
            return hex(value)
        rows = getattr(p.net.mdtables, name).rows
        if not 0 < index <= len(rows):
            return hex(value)
        row = rows[index - 1]
        identifier = str(getattr(row, "Name", getattr(row, "TypeName", "?")))
        if table in (1, 2):
            namespace = str(getattr(row, "TypeNamespace", ""))
            identifier = (namespace + "." if namespace else "") + identifier
        elif table == 10:
            try:
                parent = row.Class.row
                identifier = str(getattr(parent, "TypeName", getattr(parent, "Name", "?"))) + "." + identifier
            except Exception:
                pass
        return f"{name}:{identifier}"

    t = next(t for t in p.net.mdtables.TypeDef.rows if str(t.TypeName) == type_name)
    row = next(m.row for m in t.MethodList if str(m.row.Name) == method_name)
    body = CilMethodBody(CilMethodBodyReaderBytes(p.__data__[p.get_offset_from_rva(row.Rva):]))
    lines = [f"### {type_name}.{method_name} RVA=0x{row.Rva:x}"]
    for ins in body.instructions:
        op, operand = ins.opcode.name, ins.operand
        if operand is None:
            value = ""
        elif op == "ldstr" or (hasattr(operand, "value") and operand.value >> 24 in (*table_names, 0x70)):
            value = resolve(operand)
        elif op.startswith(("ldc.i4", "ldc.i8", "ldc.r4")):
            value = str(operand)
        elif op.startswith(("br", "beq", "bne", "bgt", "blt", "bge", "ble")):
            value = str(operand)
        else:
            value = ""
        lines.append(f"{ins.offset:04x} {op:18s} {value}")
    return "\n".join(lines), row.Rva


def parse_package(data):
    sections, offset = [], 0
    while True:
        require(offset + 720 <= len(data), "short ComUsbUpgradeFile header")
        checksum, header_size, firmware_size, next_address, version = struct.unpack_from("<5I", data, offset)
        require(data[offset + 23:offset + 40] == b"ComUsbUpgradeFile", "Compx marker mismatch")
        require(header_size == 720, "unexpected header length")
        require(checksum + sum(data[offset + 8:offset + header_size]) == 0x55555555, "old header checksum")
        require(firmware_size > 0 and offset + 8192 + firmware_size <= len(data), "firmware bounds")
        payload = data[offset + 8192:offset + 8192 + firmware_size]
        field = lambda at: data[offset + at:offset + at + 64].split(b"\0", 1)[0].decode("ascii", "replace")
        templates = {"report08": data[offset + 409:offset + 426],
                     "b0": data[offset + 473:offset + 522],
                     "b1": data[offset + 537:offset + 586]}
        section = {"file_offset": hex(offset), "header_sha256": digest(data[offset:offset + 720]),
                   "header_checksum": hex(checksum), "header_bytes": header_size,
                   "firmware_size": firmware_size, "next_header_offset": hex(next_address),
                   "rid": struct.unpack_from("<H", data, offset + 407)[0],
                   "version_word": hex(version), "version_major": version >> 8, "version_minor": version & 255,
                   "container": field(23), "chip": field(87), "boot_input": field(151),
                   "boot_output": field(215), "normal_input": field(279), "normal_output": field(343),
                   "device_type_byte": hex(data[offset + 20]), "report08": templates["report08"].hex(),
                   "b0_template": templates["b0"].hex(), "b1_template": templates["b1"].hex(),
                   "report08_length": struct.unpack_from("<H", data, offset + 407)[0],
                   "b0_length": struct.unpack_from("<H", data, offset + 471)[0],
                   "b1_length": struct.unpack_from("<H", data, offset + 535)[0],
                   "payload_sha256": digest(payload), "payload_size": len(payload)}
        require(section["report08_length"] == len(templates["report08"]), "R08 template bounds")
        require(section["b0_length"] == len(templates["b0"]), "B0 template bounds")
        require(section["b1_length"] == len(templates["b1"]), "B1 template bounds")
        require(section["b0_length"] >= 2 and templates["b0"][1] == 0xB0, "B0 command template")
        require(section["b1_length"] >= 2 and templates["b1"][1] == 0xB1, "B1 command template")
        require(templates["b0"][0] == templates["b1"][0], "B0/B1 report ID mismatch")
        capacity = section["b1_length"] - 17
        require(0 < capacity <= 255, "B1 capacity")
        packet_count = (firmware_size + capacity - 1) // capacity
        require((packet_count - 1) * capacity <= 0xFFFFFFFF, "B1 offset exceeds four-byte protocol")
        section.update({"rid": templates["b0"][0], "b1_data_capacity": capacity,
                        "b1_packet_count": packet_count,
                        "firmware_checksum_sum32": sum(payload) & 0xFFFFFFFF,
                        "firmware_vector_words_le": [hex(x) for x in struct.unpack_from("<4I", payload)]
                        if len(payload) >= 16 else []})
        sections.append(section)
        if next_address == 0:
            end = offset + 8192 + firmware_size
            require(end == len(data), "unexpected trailing bytes")
            break
        require(offset < next_address < len(data), "next header outside package")
        require(next_address >= offset + 8192 + firmware_size, "overlapping sections")
        offset = next_address
    require(len(sections) == 2, "expected two sections")
    require({s["rid"] for s in sections} == {9, 6}, "package must carry one RID 0x09 and one RID 0x06 section")
    by_rid = {s["rid"]: s for s in sections}
    require(by_rid[9]["chip"] in ("NRF54L15_8K", "NRF54L05_8K"), "RID 0x09 must be the nRF54 section")
    return sections


def analyse(mouse_path, receiver_path, screenshot_path, output):
    import dnfile
    import pefile
    files = {"mouse": mouse_path.read_bytes(), "receiver": receiver_path.read_bytes()}
    screenshots = screenshot_path.read_bytes() if screenshot_path else None
    strings_by_role, parsed, packages = {}, {}, {}
    methods = [
        ("MainForm", "SetBootModel"), ("MainForm", "GetNormalDevice"), ("MainForm", "ListDevices"),
        ("MainForm", "LoadPackage"), ("MainForm", "StartUpgrade"), ("UpgradeEngine", "Run"),
        ("UpgradeEngine", "Open06Channel"), ("UpgradeEngine", "SendFirmware"),
        ("UpgradeEngine", "SendSectionData"), ("UpgradeEngine", "WaitReady"),
        ("UpgradeEngine", "WaitComplete"), ("UpgradeEngine", "RotateRecovery"),
        ("UpgradeEngine", "Record54"), ("UpgradeEngine", "TryFirmware"),
        ("UpgradeEngine", "ClearCompletionFlag"), ("HidDevice", "Find"),
    ]
    cil, method_rvas = {}, {}
    for role, data in files.items():
        require(digest(data) == EXE_PINS[role], role + " EXE hash mismatch")
        pe = pefile.PE(data=data, fast_load=False)
        require(pe.FILE_HEADER.Machine == 0x14C and pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size == 0,
                role + " PE identity or signing state changed")
        dn = dnfile.dnPE(data=data)
        resource = next((r for r in dn.net.resources if str(r.name) == "firmware"), None)
        require(resource is not None and isinstance(resource.data, bytes), role + " firmware resource absent")
        package = resource.data
        require(digest(package) == PACKAGES[role], role + " firmware resource hash mismatch")
        sections = parse_package(package)
        require([s["version_word"] for s in sections] == (["0x507", "0x507"] if role == "mouse" else ["0x503", "0x503"]), "unexpected embedded versions")
        require([s["chip"] for s in sections] == (["CX364", "NRF54L15_8K"] if role == "mouse" else ["CX364", "NRF54L05_8K"]), "unexpected embedded chip sequence")
        require({s["rid"] for s in sections} == {9, 6}, "unexpected section RID set")
        require(sections[0]["rid"] == 6 and sections[1]["rid"] == 9,
                "embedded package does not place CX364/RID06 before nRF54/RID09")
        normal = "3554:F515" if role == "mouse" else "3554:F517"
        newboot = "3554:F40E" if role == "mouse" else "3554:F410"
        require(all("vid_3554&pid_f516&mi_01&col05" in s["normal_input"].lower() for s in sections),
                "section normal input interface identity changed")
        require(all(s["normal_output"] == "vid_3554&pid_f516&mi_01&col05" for s in sections),
                "section normal output interface identity changed")
        require(sections[0]["chip"] == "CX364" and ("pid_" + newboot.split(":")[1].lower()) in sections[0]["boot_input"].lower(),
                "CX364 boot identity changed")
        require(sections[1]["chip"] in ("NRF54L15_8K", "NRF54L05_8K")
                and "vid_3554&pid_f516&mi_01&col07" in sections[1]["boot_input"].lower(),
                "nRF54 boot interface identity changed")
        strings_by_role[role] = heap_strings(dn)
        for type_name, method_name in methods:
            try:
                text, rva = cil_method(dn, type_name, method_name, strings_by_role[role])
                cil.setdefault(type_name + "." + method_name, text)
                method_rvas.setdefault(type_name + "." + method_name, hex(rva))
            except StopIteration:
                continue
        rows = []
        for t in dn.net.mdtables.TypeDef.rows:
            full = (str(t.TypeNamespace) + "." if str(t.TypeNamespace) else "") + str(t.TypeName)
            if full not in ("V8sProtocolUpgrader.UpgradeEngine", "V8sProtocolUpgrader.FirmwarePackage", "V8sProtocolUpgrader.MainForm"):
                continue
            rows.extend(str(i.row.Name) for i in t.MethodList if str(i.row.Name) in ("Run", "RotateRecovery", "SendFirmware", "Open06Channel", "ParseSection", "Load", "GetNormalDevice", "LoadPackage", "StartUpgrade", "Record54"))
        parsed[role] = {"exe": {"bytes": len(data), "sha256": digest(data), "signed_directory_size": pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size},
                        "resource": {"name": "firmware", "bytes": len(package), "sha256": digest(package)},
                        "normal_identity_selected_by_ui": normal, "boot_identity_default": newboot,
                        "embedded_sections": sections, "selected_method_names_present": sorted(set(rows))}
        packages[role] = package
    # Both tools carry distinct device-specific packages, not duplicate payloads.
    require(packages["mouse"] != packages["receiver"], "mouse/receiver packages unexpectedly identical")
    all_source_methods = strings_by_role["mouse"]
    selection = {
        "ui_modes": ["Both sections (09 then 06)", "RID 0x09 only", "RID 0x06 only"],
        "RID09_chip_role": "NRF54L15_8K mouse or NRF54L05_8K receiver, inferred from section chip field and source sequence",
        "RID06_chip_label": "CX364, vendor string not mapped to CH564 by this tool's stored section name",
        "Run_firmware09_retry_loop": "up to 10 attempts before timeout, from bounded control flow and literal strings",
        "CH564_guard": "RID 0x06 is blocked unless the tool's 54L15 completion record exists",
        "RID09_completion_record": "54L15_COMPLETE marker file derived from tool/config fields; cleared after RID06 success",
        "recovery": "three rounds over RID09 and RID06 sections, up to two attempts per section; tool labels this recovery but embeds no factory rollback image",
        "RID06_transition": "accepts an already enumerated configured boot PID or sends Report08 then waits up to 15 seconds for boot re-enumeration",
        "report08": "section-specific template; tools display a separate boot Report08 channel",
        "per_chunk_ack_and_retry": "waits for ready/completion statuses and resends B1 with bounded retry count",
        "end_state": "logs that it is waiting for post-upgrade VID/PID confirmation; not equivalent to verified persistence, pairing, or successful 2.5 settings readback",
    }
    screenshot = None
    if screenshots is not None:
        screenshot = {"sha256": digest(screenshots), "bytes": len(screenshots),
                      "evidence_class": "User-provided chat screenshot. Not independently authenticated vendor documentation.",
                      "transcription": [
                          "先连接接收器并插线，运行接收器升级器等待成功。然后拔下接收器线，连接鼠标并运行鼠标升级器等待成功。最后重新连接接收器并打开 2.5OS。",
                          "V6s 和 V8s 可以使用 2.5OS 后续固件，之后 V12 方向的新功能（例如帧率同步）不一定会更新到 V6s/V8s。",
                      ]}
    report = {
        "scope": "Bounded PE/.NET metadata parsing and CIL disassembly only. The two EXEs, DLLs and firmware are never run or loaded as code. No HID enumeration, reports, reboots, boot transition, setting write, or flashing.",
        "executables": parsed,
        "static_flow": selection,
        "user_supplied_instructions": screenshot,
        "conclusions": {
            "old_id_path_identified_in_tool": True,
            "actual_success_on_current_mouse_receiver": False,
            "current_old_flash_dump_available": False,
            "factory_rollback_image_available": False,
            "firmware_sections_equal_official_2_5_v21_21_sections": False,
            "old_protocol_adapter_ready_for_live_write": False,
            "device_write_authorized_or_performed": False,
        },
    }
    output.mkdir(parents=True, exist_ok=True)
    artifacts = {"firmware-package-analysis.json": json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                 "firmware-package-il-excerpts.txt": "\n\n".join(cil[k] for k in sorted(cil)) + "\n"}
    for name, value in artifacts.items():
        (output / name).write_text(value, encoding="utf-8", newline="\n")
    print(json.dumps({"embedded": {k: v["resource"] for k, v in parsed.items()},
                      "normal_ids": {k: v["normal_identity_selected_by_ui"] for k, v in parsed.items()},
                      "boot_ids": {k: v["boot_identity_default"] for k, v in parsed.items()},
                      "versions": {k: [s["version_word"] for s in v["embedded_sections"]] for k, v in parsed.items()},
                      "conclusions": report["conclusions"], "screenshot": screenshot}, ensure_ascii=False, indent=2))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mouse", type=Path, required=True)
    parser.add_argument("--receiver", type=Path, required=True)
    parser.add_argument("--instructions-image", type=Path)
    parser.add_argument("--output", type=Path, default=OUT)
    args = parser.parse_args()
    analyse(args.mouse, args.receiver, args.instructions_image, args.output)
