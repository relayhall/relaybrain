#!/usr/bin/env python3
"""ATT-B7 mutation proof against tests/test_att_b7_live.py (disposable PG16 required)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import sql_mutant  # noqa: E402

SQL_31 = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0031_erasure_extension_and_quotas.sql"
QUOTAS_PY = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "quotas.py"
SUITE = "tests/test_att_b7_live.py"

SQL_MUTANTS = (
    (
        "B7-S1",
        "erasure path deletes projections for .transcript derived heads",
        "rb_erasure.run_step",
        "   AND (r.ref=q.ref OR (q.ref COLLATE \"C\" ~ '^doc/[0-9a-f]{32}$' AND r.ref IN (q.ref || '.text', q.ref || '.transcript')))\n   AND p.deployment_id=r.deployment_id",
        "   AND (r.ref=q.ref OR (q.ref COLLATE \"C\" ~ '^doc/[0-9a-f]{32}$' AND r.ref = q.ref || '.text'))\n   AND p.deployment_id=r.deployment_id",
    ),
    (
        "B7-S2",
        "digest_referenced keeps shared large_media_chunks from unlinking",
        "rb_erasure.digest_referenced",
        "  OR EXISTS(SELECT 1 FROM rb_documents.large_media_chunks m\n    WHERE m.deployment_id=p_deployment AND m.manifest_ref<>p_ref AND m.chunk_sha256=p_digest)",
        "",
    ),
    (
        "B7-S3",
        "large_media_chunks_door blocks arbitrary deletes",
        "rb_documents.large_media_chunks_door",
        "    AND rb_erasure.covers_ref(OLD.deployment_id, OLD.manifest_ref) THEN",
        "    THEN",
    ),
    (
        "B7-S4",
        "account_lifetime_used_bytes excludes erased documents so erasure reclaims quota",
        "rb_documents.account_lifetime_used_bytes",
        "WHERE deployment_id=p_deployment AND owner_account=p_account AND NOT erased",
        "WHERE deployment_id=p_deployment AND owner_account=p_account",
    ),
    (
        "B7-S5",
        "check_and_record_external_spend hard-stops when cap exceeded",
        "rb_documents.check_and_record_external_spend",
        "IF v_cap IS NOT NULL AND v_used + p_microusd > v_cap THEN",
        "IF false THEN",
    ),
    (
        "B7-S6",
        "check_and_record_transcription_seconds enforces per-account daily limit",
        "rb_documents.check_and_record_transcription_seconds",
        "IF v_used + p_seconds > v_limit THEN",
        "IF false THEN",
    ),
)


def _run_suite(extra_env: dict[str, str] | None = None) -> tuple[int, str]:
    env = dict(os.environ, PYTHONPATH=f"{ROOT / 'src'}:{ROOT / 'tests'}")
    env.pop("RB_TEST_SQL_MUTANT", None)
    if extra_env:
        env.update(extra_env)
    res = subprocess.run(
        [sys.executable, "-m", "unittest", SUITE],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=240,
        stdin=subprocess.DEVNULL,
    )
    return res.returncode, res.stdout + res.stderr


def main() -> int:
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is required")
        return 2
    code, log = _run_suite()
    if code != 0:
        print(log)
        print("CONTROL FAILED")
        return 1

    results = []
    passed = True
    for mid, desc, fn, anchor, repl in SQL_MUTANTS:
        mutated_sql = sql_mutant.mutate(sql_mutant.latest_definer(fn), fn, [(anchor, repl)])
        with tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False) as tf:
            tf.write(mutated_sql)
            tf_path = tf.name
        try:
            m_code, _ = _run_suite({"RB_TEST_SQL_MUTANT": tf_path})
        finally:
            os.unlink(tf_path)
        killed = m_code != 0
        passed &= killed
        results.append({"id": mid, "guard": desc, "fn": fn, "killed": killed, "exit": m_code})

    orig_py = QUOTAS_PY.read_text("utf-8")
    py_anchor = "if eff_proj is not None and project_used_bytes(tx, deployment_id, project_id) + add_bytes > eff_proj:"
    assert orig_py.count(py_anchor) == 1
    try:
        QUOTAS_PY.write_text(orig_py.replace(py_anchor, "if False:"), encoding="utf-8")
        m_code, _ = _run_suite()
        killed = m_code != 0
        passed &= killed
        results.append({"id": "B7-P1", "guard": "project_quota check in quotas.check_storage_quotas", "killed": killed, "exit": m_code})
    finally:
        QUOTAS_PY.write_text(orig_py, encoding="utf-8")

    print(json.dumps({"mutants": results, "passed": passed}, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
