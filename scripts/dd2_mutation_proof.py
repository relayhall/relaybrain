"""DD-2 single-guard mutation proof script.

Verifies that each core DD-2 guard (the 8 original ones plus the review-round-1 fixes) is caught by the DD-2
test suite when mutated in isolation on shipped code, and passes when restored.
"""
from __future__ import annotations

import os
import py_compile
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


MUTATIONS = [
    (
        "M1_digest_mismatch",
        ROOT / "src/relaybrain/governor.py",
        'if actual_sha != dsh:\n                        raise Refusal("digest_mismatch")',
        'if False and actual_sha != dsh:\n                        raise Refusal("digest_mismatch")',
        ["tests/test_dd2_governor_documents.py"],
    ),
    (
        "M2_pre_body_media_type",
        ROOT / "src/relaybrain/governor.py",
        'if media_type not in DOC_ALLOWED_MEDIA_TYPES:\n                raise Refusal("media_type_unsupported")',
        'if False:\n                raise Refusal("media_type_unsupported")',
        ["tests/test_dd2_governor_documents.py"],
    ),
    (
        "M3_kf_native_only_refusal",
        ROOT / "src/relaybrain/governor.py",
        'if self.native is None:\n                raise Refusal("media_type_unsupported")',
        'if False:\n                raise Refusal("media_type_unsupported")',
        ["tests/test_dd2_governor_documents.py"],
    ),
    (
        "M4_byte_read_gate_429",
        ROOT / "src/relaybrain/http.py",
        'except ByteReadGateExceeded:return JSONResponse({"error":"unavailable"},429)',
        'except ByteReadGateExceeded:return JSONResponse({"error":"unavailable"},503)',
        ["tests/test_dd2_governor_documents.py"],
    ),
    (
        "M5_review_release_rel_session",
        ROOT / "src/relaybrain/governor.py",
        'if claims.get("rel") is not True or claims.get("via") != "session":\n                raise Refusal("not_released_by_owner")',
        'if False:\n                raise Refusal("not_released_by_owner")',
        ["tests/test_dd2_governor_documents_live.py"],
    ),
    (
        "M6_status_owner_admin_only",
        ROOT / "src/relaybrain/governor.py",
        "if not is_owner_or_admin:\n                return self._status_refused()",
        "if False:\n                return self._status_refused()",
        ["tests/test_dd2_governor_documents_live.py"],
    ),
    (
        "M7_get_paused_revalidation_join",
        ROOT / "src/relaybrain/foundation/postgres/final_access.py",
        "AND NOT d_orig.tombstoned AND NOT d_orig.review_paused AND NOT d_orig.erased",
        "AND TRUE",
        ["tests/test_dd2_governor_documents_live.py"],
    ),
    (
        "M8_retire_derived_head_tombstone",
        ROOT / "src/relaybrain/governor_native.py",
        'connection.execute(\n                    "UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1"\n                    " WHERE deployment_id=%s AND ref=%s RETURNING publication_version",\n                    (dep, ref + ".text"),\n                )',
        "pass",
        ["tests/test_dd2_governor_documents_live.py"],
    ),
    # ---- review round 1 (round-2 fixes): blockers 1-3 and the reviewer's surviving mutants R1, R3, R6, R8
    (
        "M9_status_gateway_location",
        ROOT / "deployment/governor/gateway-write-locations.conf",
        "    location = /knowledge/document/status {\n      limit_except POST { deny all; }\n"
        "      proxy_pass http://source:8765/knowledge/document/status;\n",
        "    location = /knowledge/write/status {\n      limit_except POST { deny all; }\n"
        "      proxy_pass http://source:8765/knowledge/write/status;\n",
        ["tests/test_governor_deploy.py", "tests/test_dd2_governor_documents.py"],
    ),
    (
        "M10_preflight_pins_status_location",
        ROOT / "deployment/governor/preflight_governor.py",
        '"/knowledge/write/commit", "/knowledge/document/status"]',
        '"/knowledge/write/commit"]',
        ["tests/test_governor_deploy.py"],
    ),
    (
        "M11_preview_requires_knd_document",
        ROOT / "src/relaybrain/governor.py",
        'def _preview_document(self, pid, claims, ev, deadline):\n        if claims.get("knd") != "document":',
        'def _preview_document(self, pid, claims, ev, deadline):\n        if False:',
        ["tests/test_dd2_governor_documents.py"],
    ),
    (
        "M12_commit_requires_knd_document",
        ROOT / "src/relaybrain/governor.py",
        'def _commit_document(self, r, pid, claims, ev, deadline):\n        if claims.get("knd") != "document":',
        'def _commit_document(self, r, pid, claims, ev, deadline):\n        if False:',
        ["tests/test_dd2_governor_documents.py"],
    ),
    (
        "M13_pre_body_binary_needs_digester",
        ROOT / "src/relaybrain/governor.py",
        'if media_type not in DOC_TEXT_MEDIA_TYPES and self.digester is None:',
        'if False:',
        ["tests/test_dd2_governor_documents.py"],
    ),
    (
        "M14_in_process_probe_is_text_only",
        ROOT / "src/relaybrain/governor.py",
        '    if media_type not in DOC_TEXT_MEDIA_TYPES:\n        raise Refusal("media_type_unsupported")\n    data = path.read_bytes()',
        '    data = path.read_bytes()',
        ["tests/test_dd2_governor_documents.py"],
    ),
    (
        "M15_no_digester_no_binary_probe",
        ROOT / "src/relaybrain/governor.py",
        'if digester is None:\n            raise Refusal("media_type_unsupported")',
        'if False:\n            raise Refusal("media_type_unsupported")',
        ["tests/test_dd2_governor_documents.py"],
    ),
    (
        "M16_no_default_probe_verdicts",
        ROOT / "src/relaybrain/governor.py",
        '    if (not isinstance(scan, list) or',
        '    if False and (not isinstance(scan, list) or',
        ["tests/test_dd2_governor_documents.py"],
    ),
    (
        "R1_commit_same_sub_check",
        ROOT / "src/relaybrain/governor.py",
        'if p is None or p["sub"] != claims["sub"]:',
        'if p is None:',
        ["tests/test_dd2_governor_documents.py"],
        2,
    ),
    (
        "R3_native_retire_owner_check",
        ROOT / "src/relaybrain/governor_native.py",
        'if doc["owner_account"] != p["account"]:\n                    raise Refusal("not_own_note")',
        'if False:\n                    raise Refusal("not_own_note")',
        ["tests/test_dd2_governor_documents_live.py"],
    ),
    (
        "R6_janitor_expiry_predicate",
        ROOT / "src/relaybrain/governor_native.py",
        "AND state='open' AND expires_at <= clock_timestamp() FOR UPDATE",
        "AND state='open' FOR UPDATE",
        ["tests/test_dd2_governor_documents_live.py"],
    ),
    (
        "R8_status_compartment_admits",
        ROOT / "src/relaybrain/governor.py",
        'if cid is None or row is None or not admits(scope, _OwnerOnly((cid,), row[1] == "personal")):\n'
        '            return self._status_refused()',
        'if cid is None or row is None:\n            return self._status_refused()',
        ["tests/test_dd2_governor_documents.py"],
    ),
    (
        "R8_status_compartment_admits_live",
        ROOT / "src/relaybrain/governor.py",
        'if cid is None or row is None or not admits(scope, _OwnerOnly((cid,), row[1] == "personal")):\n'
        '            return self._status_refused()',
        'if cid is None or row is None:\n            return self._status_refused()',
        ["tests/test_dd2_governor_documents_live.py"],
    ),
]


def nth_replace(text: str, target: str, replacement: str, nth: int) -> str | None:
    idx = -1
    for _ in range(nth):
        idx = text.find(target, idx + 1)
        if idx < 0:
            return None
    return text[:idx] + replacement + text[idx + len(target):]


def main() -> int:
    include_live = bool(os.environ.get("RB_TEST_PG_DSN"))
    ran = 0
    for mut_id, path, target, replacement, test_files, *nth in MUTATIONS:
        if not include_live and any("live" in tf for tf in test_files):
            continue
        original = path.read_text(encoding="utf-8")
        mutated = nth_replace(original, target, replacement, nth[0] if nth else 1)
        if mutated is None:
            print(f"FAIL: target snippet not found for {mut_id}", file=sys.stderr)
            return 1
        try:
            path.write_text(mutated, encoding="utf-8")
            if path.suffix == ".py":
                py_compile.compile(str(path), doraise=True)
            proc = subprocess.run(
                [sys.executable, "-m", "unittest", *test_files],
                cwd=str(ROOT),
                env={**os.environ, "PYTHONPATH": "src:tests"},
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            if proc.returncode == 0:
                print(f"FAIL: mutation survived: {mut_id}", file=sys.stderr)
                return 1
            print(f"KILLED: {mut_id}")
            ran += 1
        finally:
            path.write_text(original, encoding="utf-8")
    print(f"ALL {ran} DD-2 MUTATIONS KILLED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
