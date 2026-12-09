#!/usr/bin/env python3
"""ATT-B8 targeted mutation proof across governor, parsers, access_encoding, and native window hydration."""
from __future__ import annotations

import json
import py_compile
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GOV = ROOT / "src/relaybrain/governor.py"
PARSERS = ROOT / "src/relaybrain/parsers.py"
ENC = ROOT / "src/relaybrain/foundation/postgres/access_encoding.py"
NATIVE = ROOT / "src/relaybrain/foundation/postgres/native.py"
SUITE = "tests/test_att_b8_large_media.py"

MUTANTS = (
    (
        "B8-M1_doc_16mib_cap_bypassed",
        GOV,
        'if dln > self.doc_max_bytes:\n                raise Refusal("too_large")',
        'if False and dln > self.doc_max_bytes:\n                raise Refusal("too_large")',
    ),
    (
        "B8-M2_media_route_allows_non_audio_video",
        GOV,
        'if media_type not in DOC_AUDIO_VIDEO_MEDIA_TYPES:\n                raise Refusal("media_type_unsupported")',
        'if False:\n                raise Refusal("media_type_unsupported")',
    ),
    (
        "B8-M3_media_ttl_not_scaled",
        GOV,
        'proposal_ttl = MEDIA_TTL_BASE_SECONDS + MEDIA_TTL_PER_STEP_SECONDS * (',
        'proposal_ttl = 0 + 0 * (',
    ),
    (
        "B8-M4_malware_not_scanned_too_large",
        PARSERS,
        'malware_status = MALWARE_TOO_LARGE_STATUS if length > LARGE_MEDIA_SCANNER_LIMIT_BYTES else MALWARE_SCAN_STATUS',
        'malware_status = MALWARE_SCAN_STATUS',
    ),
    (
        "B8-M5_access_encoding_head_256mib_for_all_categories",
        ENC,
        'max_bytes = 268435456 if self.category == "relaybrain:large-media" else (67108864 if self.category == "kf:attachment" else 16777216)',
        'max_bytes = 268435456',
    ),
    (
        "B8-M6_window_reads_all_chunks_instead_of_overlapping",
        NATIVE,
        'if ch_end <= offset:\n                continue',
        'if False:\n                continue',
    ),
)


def _run() -> int:
    res = subprocess.run(
        [sys.executable, "-m", "unittest", SUITE],
        cwd=str(ROOT),
        env={"PYTHONPATH": f"{ROOT / 'src'}:{ROOT / 'tests'}", "PATH": "/usr/local/bin:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        timeout=120,
        stdin=subprocess.DEVNULL,
    )
    return res.returncode


def main() -> int:
    if _run() != 0:
        print("CONTROL FAILED")
        return 1
    results = []
    all_killed = True
    for mid, fpath, anchor, repl in MUTANTS:
        orig = fpath.read_bytes()
        text = orig.decode("utf-8")
        assert text.count(anchor) == 1, f"{mid}: anchor missing/non-unique in {fpath}"
        try:
            fpath.write_text(text.replace(anchor, repl, 1), encoding="utf-8", newline="\n")
            py_compile.compile(str(fpath), doraise=True)
            rc = _run()
        finally:
            fpath.write_bytes(orig)
        killed = rc != 0
        all_killed &= killed
        results.append({"id": mid, "file": fpath.name, "killed": killed, "exit": rc})
    print(json.dumps({"mutants": results, "passed": all_killed}, indent=2))
    return 0 if all_killed else 1


if __name__ == "__main__":
    sys.exit(main())
