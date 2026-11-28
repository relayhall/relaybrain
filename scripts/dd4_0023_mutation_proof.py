#!/usr/bin/env python3
"""Mutation proof of migration 0023_documents_ingest_door itself (slice DD-4, review round 2) [f5ad47bb].

    RB_TEST_PG_DSN=<disposable server> python scripts/dd4_0023_mutation_proof.py

Runs tests/test_dd4_ingest_door_live.py against the registered file first (the runner applies it; it must pass), then,
one at a time, writes one single-guard mutant of src/relaybrain/foundation/postgres/sql/0023_documents_ingest_door.sql
to a scratch file, names it in RB_TEST_0023_MUTANT (the suite applies it as plain SQL: its bytes are not the registered
ones), runs the suite on a fresh disposable database and requires a FAILURE (an assertion, not an error: a mutant whose
SQL does not apply errors in setUpClass and proves nothing, so it is reported as not killed). The registered file is
never edited (sha256 checked after every mutant).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SQL = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0023_documents_ingest_door.sql"
SUITE = "test_dd4_ingest_door_live"
MUTANT_ENV = "RB_TEST_0023_MUTANT"

MUTANTS = (
    # record_digestion
    ("S1_pause_lift_not_refused", "IF d.review_paused AND NOT p_review_paused THEN", "IF false THEN"),
    ("S2_no_candidate_precondition", " IF d.review_paused OR NOT (\n  d.digestion_state='queued'",
     " IF false AND NOT (\n  d.digestion_state='queued'"),
    ("S3_binary_release_not_bound",
     "IF d.released_sha256 IS NOT NULL AND p_derived_sha256 IS DISTINCT FROM d.released_sha256 THEN", "IF false THEN"),
    ("S4_text_release_not_bound",
     "IF d.released_sha256 IS NOT NULL AND v_original_sha256 IS DISTINCT FROM d.released_sha256 THEN", "IF false THEN"),
    ("S5_derived_head_on_any_outcome", "IF p_digestion_state<>'done' AND (p_derived_ref IS NOT NULL",
     "IF false AND (p_derived_ref IS NOT NULL"),
    ("S6_text_original_done_with_derived",
     "   IF p_derived_ref IS NOT NULL OR p_derived_sha256 IS NOT NULL THEN\n    RAISE EXCEPTION 'text originals have no derived head'",
     "   IF false THEN\n    RAISE EXCEPTION 'text originals have no derived head'"),
    # ingest_candidates
    ("S7_candidates_include_paused", "  AND NOT d.review_paused\n  AND NOT rb_documents.erasure_open", "  AND NOT rb_documents.erasure_open"),
    ("S8_candidates_include_unreleased_quarantine", "OR (d.digestion_state='quarantined' AND d.released_sha256 IS NOT NULL)\n  )\n ORDER BY",
     "OR (d.digestion_state='quarantined')\n  )\n ORDER BY"),
    # native_readable_refs (capability-mode read revalidation)
    ("S13_capability_reads_ignore_pause", "AND NOT d.tombstoned AND NOT d.review_paused AND NOT d.erased\n    AND NOT ho.tombstoned",
     "AND NOT d.tombstoned AND NOT d.erased\n    AND NOT ho.tombstoned"),
    ("S14_capability_reads_unbound", " IF NOT EXISTS(\n  SELECT 1 FROM rb_access.native_logins l", " IF false AND NOT EXISTS(\n  SELECT 1 FROM rb_access.native_logins l"),
    # document_door (the reviewer's MUT1-MUT4 of round 1)
    ("S9_door_without_marker", "current_setting('rb_documents.ingest_door', true)=(OLD.deployment_id::text || '/' || OLD.ref)\n    AND ", ""),
    ("S10_door_marker_any_value", "current_setting('rb_documents.ingest_door', true)=(OLD.deployment_id::text || '/' || OLD.ref)",
     "current_setting('rb_documents.ingest_door', true)<>''"),
    ("S11_door_owner_account_mutable", "NEW.compartment_id,NEW.owner_account,NEW.captured_by,NEW.authority,\n            NEW.project_id",
     "NEW.compartment_id,OLD.owner_account,NEW.captured_by,NEW.authority,\n            NEW.project_id"),
    ("S12_door_released_sha256_mutable", "NEW.released_sha256,NEW.tombstoned,NEW.erased,NEW.created_at)\n        IS NOT DISTINCT",
     "OLD.released_sha256,NEW.tombstoned,NEW.erased,NEW.created_at)\n        IS NOT DISTINCT"),
)


def run_suite(mutant: str | None = None) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory(prefix="dd4-0023-pyc-") as pyc:
        env = {**os.environ, "PYTHONPATH": f"{ROOT / 'src'}:{ROOT / 'tests'}", "PYTHONPYCACHEPREFIX": pyc}
        env.pop(MUTANT_ENV, None)
        if mutant is not None:
            env[MUTANT_ENV] = mutant
        return subprocess.run([sys.executable, "-m", "unittest", SUITE], cwd=str(ROOT), env=env, text=True,
                              capture_output=True)


def verdict(res: subprocess.CompletedProcess[str]) -> tuple[int, int, int]:
    """(tests run, failures, errors) from unittest's summary."""
    tail = res.stderr[-4000:]
    ran = re.search(r"Ran (\d+) test", tail)
    failures = re.search(r"failures=(\d+)", tail)
    errors = re.search(r"errors=(\d+)", tail)
    skipped = re.search(r"skipped=(\d+)", tail)
    if skipped and ran and int(skipped.group(1)) == int(ran.group(1)):
        raise SystemExit("the live suite skipped: set RB_TEST_PG_DSN to a disposable server")
    return (int(ran.group(1)) if ran else 0, int(failures.group(1)) if failures else 0, int(errors.group(1)) if errors else 0)


def main() -> int:
    if not os.environ.get("RB_TEST_PG_DSN"):
        raise SystemExit("RB_TEST_PG_DSN is required (a disposable server)")
    original = SQL.read_bytes()
    original_sha = hashlib.sha256(original).hexdigest()
    control = run_suite()
    ran, failures, errors = verdict(control)
    if control.returncode != 0 or ran == 0:
        sys.stderr.write(control.stdout + control.stderr)
        raise SystemExit("control run failed before any mutation")
    results = []
    text = original.decode("utf-8")
    for name, needle, replacement in MUTANTS:
        if text.count(needle) != 1:
            raise SystemExit(f"{name}: the guarded text occurs {text.count(needle)} times in 0023, expected once")
        with tempfile.TemporaryDirectory(prefix="dd4-0023-mutant-") as scratch:
            target = Path(scratch) / f"{name}.sql"
            target.write_text(text.replace(needle, replacement, 1), encoding="utf-8")
            res = run_suite(str(target))
        assert hashlib.sha256(SQL.read_bytes()).hexdigest() == original_sha, f"{name}: the registered 0023 changed"
        m_ran, m_failures, m_errors = verdict(res)
        killed = res.returncode != 0 and m_failures >= 1 and m_errors == 0
        results.append({"id": name, "ran": m_ran, "failures": m_failures, "errors": m_errors, "killed": killed})
        if not killed:
            print(json.dumps({"control": {"ran": ran}, "mutants": results}, indent=2))
            sys.stderr.write(res.stderr[-3000:])
            raise SystemExit(f"mutant not killed: {name}")
    print(json.dumps({"control": {"ran": ran, "sha256": original_sha}, "mutants": results}, indent=2))
    print(f"ALL {len(results)} 0023 MUTATIONS KILLED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
