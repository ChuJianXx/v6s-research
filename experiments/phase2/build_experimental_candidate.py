"""Build an isolated mouse FIFO + completion-wake candidate from pinned V21.21.

This is a research artifact only. It does not install, transmit, or flash the
candidate, and it makes no compatibility claim for 3554:F515/F517.
"""
import json
import struct
import sys
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
from tools.verify_v6s import local, read_part, sha, check
from patches import apply_private


def build(fifo_only=False):
    _, manifest, _ = local()
    original = (ROOT / "v6s_ms_v21_21_merge.bin").read_bytes()
    mouse, _ = read_part(manifest["mouse"], "mouse", 0)
    check(len(original) == 549280 and sha(original) ==
          "82c7018b0dafaed908dc9637bccdedee5e60888f0d78026172651684502ee828",
          "official mouse package changed")
    offset, size, checksum, version = struct.unpack_from(">4I", original, 32)
    check((offset, size, version) == (0x80, len(mouse), 21), "unexpected mouse slot")

    candidate_nordic, patch = apply_private(mouse, "mouse_nordic", completion_wake=not fifo_only)
    candidate = bytearray(original)
    candidate[offset:offset + size] = candidate_nordic
    struct.pack_into(">I", candidate, 40, sum(candidate_nordic))
    result = bytes(candidate)

    # Recheck all unaffected bytes, both checksums, vectors, and the untouched
    # CH564 region before emitting a candidate outside the default flash bundle.
    check(result[:40] == original[:40] and result[44:offset] == original[44:offset],
          "outer header or descriptor changed outside the checksum field")
    check(result[offset + size:] == original[offset + size:], "non-Nordic slot changed")
    check(sum(result[offset:offset + size]) == struct.unpack_from(">I", result, 40)[0],
          "Nordic checksum mismatch")
    check(sha(result[0x80000:]) == sha(original[0x80000:]), "CH564 bytes changed")
    check((struct.unpack_from("<II", result, offset)[0] & 3) == 0, "invalid stack alignment")
    check(struct.unpack_from("<I", result, offset + 4)[0] & 1, "invalid Thumb reset vector")

    variant = "fifo-only" if fifo_only else "fifo-wake"
    filename = f"candidate-v21.21-mouse-{variant}-experimental.bin"
    report = {
        "kind": "mouse",
        "source_official": "v6s_ms_v21_21_merge.bin",
        "source_sha256": sha(original),
        "candidate_sha256": sha(result),
        "nordic_source_sha256": sha(mouse),
        "nordic_candidate_sha256": sha(candidate_nordic),
        "nordic_checksum": sum(candidate_nordic),
        "nordic_size": len(candidate_nordic),
        "edits": patch["edits"],
        "scope": "Experimental offline candidate only. Not approved for writing or use with 3554:F515/F517. CH564 slot unchanged. Requires compatibility, recovery and real-device validation.",
    }
    (ROOT / filename).write_bytes(result)
    (ROOT / f"candidate-v21.21-mouse-{variant}-experimental.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fifo-only",action="store_true",help="omit successful-completion wake edits")
    build(parser.parse_args().fifo_only)
