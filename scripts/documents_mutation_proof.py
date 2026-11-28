#!/usr/bin/env python3
"""Mutation proof for slice DD-1 (document door): the shared CAS writer, reconcile and reclaim, and the 0022_documents guards.

Every mutant removes or weakens ONE guard of the shipped code and must turn its named tests red on its own:
- Python mutants edit one anchor (found exactly once) of a source file under src/, run the suite, and restore the file
  byte for byte (sha256 checked after every mutant).
- SQL mutants are function-level (scripts/sql_mutant.py): the registered migration 0022_documents.sql is never
  edited; the mutated definition is applied to the disposable database through RB_TEST_SQL_MUTANT.
A control run of both suites (pure and live) must be green with the exact expected test counts first. Needs
RB_TEST_PG_DSN (a disposable PostgreSQL 16 + pgvector); refuses without it, because the live suite would skip.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sql_mutant  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FOUNDATION = ROOT / "src" / "relaybrain" / "foundation"
BLOBSTORE = FOUNDATION / "blobstore.py"
CAS = FOUNDATION / "postgres" / "cas_files.py"
MIGRATION = FOUNDATION / "postgres" / "sql" / "0022_documents.sql"
SQL_MUTANT_ENV = "RB_TEST_SQL_MUTANT"
PURE_SUITE = "test_documents.py"
LIVE_SUITE = "test_documents_live.py"
L = "test_documents_live.DocumentsLive."
P = "test_documents."
CONTROL_SUITES = {PURE_SUITE: 16, LIVE_SUITE: 13}

CONCURRENT = L + "test_the_lock_is_held_across_commit_so_a_concurrent_same_digest_commit_never_loses_its_file"
ROLLBACK = L + "test_a_failed_commit_unlinks_the_file_it_created_and_never_one_it_did_not"
LAYOUT = L + "test_commit_layout_dedupe_anomaly_and_refusals"
DRILL = L + "test_crash_after_link_drill_reconcile_reports_and_governed_reclaim_removes_with_a_receipt"
NEWER = L + "test_reclaim_skips_a_file_changed_after_its_report_and_refuses_a_report_of_another_root"
DOOR = L + "test_single_door_governor_and_ingest_head_and_document_enforcement"
ERASE = L + "test_erasure_of_document_original_and_derived_head_and_dedupe_preservation"
SCOPE = L + "test_the_ingest_scrub_never_removes_a_document_door_crash_orphan_only_the_governed_reclaim_does"
SWAP = L + "test_a_link_of_a_swapped_staged_name_is_unlinked_after_the_refusal"
RECEIPT = L + "test_reclaim_commits_its_receipt_before_it_removes_the_file_and_holds_the_lock_meanwhile"

# (id, kind, guard, target file or SQL function, ((anchor, replacement), ...), suite, tests that must go red)
MUTANTS = (
    ("C1", "py", "reconcile unlinks the orphans it reports (design 6.2: report-only)", BLOBSTORE,
     (("        (skipped_in_flight if now - _changed(on_disk[digest]) < min_age_seconds else orphan_files).append(digest)\n",
       "        (skipped_in_flight if now - _changed(on_disk[digest]) < min_age_seconds else orphan_files).append(digest)\n"
       "        if digest in orphan_files:\n"
       "            [os.unlink(p) for p in cas_locations(root, digest) if p.exists()]\n"),),
     LIVE_SUITE, {DRILL}),
    ("C2", "py", "a failed commit skips the rollback unlink of the file it created", BLOBSTORE,
     (("                if created and linked is not None:\n                    self._rollback_unlink(conn, target, linked, shard_dir)\n",
       "                pass\n"),),
     LIVE_SUITE, {ROLLBACK, CONCURRENT}),
    ("C3", "py", "the writer releases the digest's lock before the COMMIT", BLOBSTORE,
     (("                    if db_work is not None:\n                        db_work(conn, ref)\n",
       "                    if db_work is not None:\n                        db_work(conn, ref)\n"
       "                    conn.execute(SESSION_UNLOCK_SQL, (key,)).fetchone()\n"),),
     LIVE_SUITE, {CONCURRENT}),
    ("C4", "py", "the writer's lock is transaction-level (gone when its own short transaction ends)", BLOBSTORE,
     (('SESSION_LOCK_SQL = "SELECT pg_catalog.pg_advisory_lock(%s)"\n',
       'SESSION_LOCK_SQL = "SELECT pg_catalog.pg_advisory_xact_lock(%s)"\n'),),
     LIVE_SUITE, {CONCURRENT}),
    ("C5", "py", "reclaim skips the in-transaction reference re-check (an adopted orphan is removed)", BLOBSTORE,
     (("                if _value(conn.execute(ORPHAN_REFERENCED_SQL, (digest,)).fetchone(), 'referenced'):\n",
       "                if False:\n"),),
     LIVE_SUITE, {DRILL}),
    ("C6", "py", "reclaim skips the check that the file is older than its report", BLOBSTORE,
     (("                if any(_changed(info) >= report['timestamp'] for _, info in present):\n", "                if False:\n"),),
     LIVE_SUITE, {NEWER}),
    ("C7", "py", "reclaim runs as any login (not only the erasure login)", BLOBSTORE,
     (("    if login != RECLAIM_LOGIN:\n", "    if False:\n"),),
     LIVE_SUITE, {DRILL}),
    ("C8", "py", "reconcile drops the 10-minute in-flight skip", BLOBSTORE,
     (("(skipped_in_flight if now - _changed(on_disk[digest]) < min_age_seconds else orphan_files)",
       "(orphan_files)"),),
     LIVE_SUITE, {DRILL}),
    ("C9", "py", "file age by mtime only (a link of an older staged upload looks old)", BLOBSTORE,
     (("    return max(info.st_mtime, info.st_ctime)\n", "    return info.st_mtime\n"),),
     LIVE_SUITE, {NEWER}),
    ("C10", "py", "dedupe trusts an existing file without re-hashing it (no anomaly)", BLOBSTORE,
     (("        if observed != digest:\n", "        if False:\n"),),
     LIVE_SUITE, {LAYOUT}),
    ("C11", "py", "commit_staged runs inside a caller's open transaction", BLOBSTORE,
     (("        if int(conn.info.transaction_status) != 0:   # psycopg.pq.TransactionStatus.IDLE\n", "        if False:\n"),),
     LIVE_SUITE, {LAYOUT}),
    ("C12", "py", "cas_path is the flat layout again (not MM-2's sharded one)", CAS,
     (("    return _cas_root(cas_root) / 'sha256' / digest[:2] / digest[2:4] / digest\n",
       "    return _cas_root(cas_root) / digest\n"),),
     LIVE_SUITE, {LAYOUT}),
    # round 2 (review of 3a0ea6c2)
    ("C13", "py", "the ingest scrub lists and unlinks both layouts again (B1: a sharded orphan without a receipt)", BLOBSTORE,
     (("        for entry in _scandir(self.root):          # the flat root only: `sha256` is a directory, never a candidate\n",
       "        for entry in _iter_cas_entries(self.root):\n"),
      ("                os.unlink(self.root / name)\n",
       "                [os.unlink(p) for p in cas_locations(self.root, name) if p.exists()] or os.unlink(self.root / name)\n")),
     LIVE_SUITE, {SCOPE}),
    ("C14", "py", "the ingest scrub unlinks a handed digest in every layout (B1, the unlink half)", BLOBSTORE,
     (("                os.unlink(self.root / name)\n",
       "                [os.unlink(p) for p in cas_locations(self.root, name) if p.exists()] or os.unlink(self.root / name)\n"),),
     LIVE_SUITE, {SCOPE}),
    ("C15", "py", "the rollback unlinks only the pre-hash inode (N1: a swapped link stays)", BLOBSTORE,
     (("                    self._rollback_unlink(conn, target, linked, shard_dir)\n",
       "                    self._rollback_unlink(conn, target, staged.st_ino, shard_dir)\n"),),
     LIVE_SUITE, {SWAP}),
    ("C16", "py", "reclaim unlinks before its receipt commits (N2)", BLOBSTORE,
     (("                byte_length = present[0][1].st_size\n",
       "                byte_length = present[0][1].st_size\n                for path, _ in present:\n                    os.unlink(path)\n"),
      ("            for path, _ in present:\n                os.unlink(path)\n                _fsync_dir(path.parent)\n",
       "            for path, _ in present:\n                _fsync_dir(path.parent)\n")),
     LIVE_SUITE, {RECEIPT}),
    ("C17", "py", "reclaim holds no lock between its receipt and the unlink (N2)", BLOBSTORE,
     (("        _session_lock(conn, key)\n", "        pass\n"),),
     LIVE_SUITE, {RECEIPT}),
    ("M1", "sql", "head_door: ingest may update a derived document head after insert", "rb_notes.head_door",
     (("   IF TG_OP='UPDATE' THEN\n"
       "    RAISE EXCEPTION 'derived document heads cannot be updated by ingest' USING ERRCODE='42501';\n"
       "   END IF;\n", ""),),
     LIVE_SUITE, {DOOR}),
    ("M2", "sql", "head_door: the governor may change a derived head beyond the tombstone", "rb_notes.head_door",
     (("   IF NOT NEW.tombstoned\n"
       "     OR ROW(NEW.compartment_id,NEW.content_sha256,NEW.byte_length,NEW.title,NEW.kind,NEW.category)\n"
       "        IS DISTINCT FROM ROW(OLD.compartment_id,OLD.content_sha256,OLD.byte_length,OLD.title,OLD.kind,OLD.category)\n"
       "     OR NEW.publication_version<>OLD.publication_version+1 THEN\n", "   IF false THEN\n"),),
     LIVE_SUITE, {DOOR}),
    ("M3a", "sql", "admit_derived_head: a retired (tombstoned) original admits a derived head", "rb_documents.admit_derived_head",
     (("   AND NOT d.tombstoned\n", ""),),
     LIVE_SUITE, {DOOR}),
    ("M3b", "sql", "admit_derived_head: a review-paused original admits a derived head", "rb_documents.admit_derived_head",
     (("   AND NOT d.review_paused\n", ""),),
     LIVE_SUITE, {DOOR}),
    ("M4", "sql", "run_step(documents): the content-derived columns are not cleared", "rb_erasure.run_step",
     (("  UPDATE rb_documents.documents\n"
       "   SET original_filename=NULL, probe_verdicts=NULL, page_count=NULL, enriched_by=NULL, erased=true\n",
       "  UPDATE rb_documents.documents\n"
       "   SET erased=true\n"),),
     LIVE_SUITE, {ERASE}),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def run_suite(suite, extra_env=None):
    env = dict(os.environ, PYTHONPATH=f"{ROOT / 'src'}{os.pathsep}{ROOT / 'tests'}")
    env.pop(SQL_MUTANT_ENV, None)
    env.update(extra_env or {})
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", suite, "-v"], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=1800, stdin=subprocess.DEVNULL)
    outcomes = {}
    for name, where, status in RESULT_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    for status, name, where in SUMMARY_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status
    return proc.returncode, outcomes, proc.stderr + proc.stdout


def apply_python(target, edits):
    text = target.read_text("utf-8")
    for anchor, replacement in edits:
        if text.count(anchor) != 1:
            raise ValueError(f"anchor not found exactly once in {target.name}: {anchor[:60]!r}")
        text = text.replace(anchor, replacement)
    target.write_bytes(text.encode("utf-8"))


def main():
    if "--check-anchors" in sys.argv[1:]:
        for mid, kind, _, target, edits, _, _ in MUTANTS:
            if kind == "py":
                text = target.read_text("utf-8")
                for anchor, _ in edits:
                    if text.count(anchor) != 1:
                        raise ValueError(f"{mid}: anchor not found exactly once in {target.name}")
            else:
                sql_mutant.mutate(MIGRATION, target, edits)
        print("ALL ANCHORS OK")
        return 0
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is not set: refusing (the live tests would skip and prove nothing)")
        return 2
    only = set(a for a in sys.argv[1:] if not a.startswith("--"))
    report = {"control": {}, "mutants": []}
    python_targets = {path: path.read_bytes() for path in (BLOBSTORE, CAS)}
    sql_digests = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in sql_mutant.registered()}

    for suite, count in CONTROL_SUITES.items():
        code, outcomes, log = run_suite(suite)
        ran = {k: v for k, v in outcomes.items() if v != "skipped"}
        report["control"][suite] = {"exit": code, "tests": len(ran), "outcomes": sorted(set(ran.values()))}
        if code != 0 or len(ran) != count or set(ran.values()) != {"ok"} or len(outcomes) != count:
            print(log[-6000:])
            print(json.dumps(report, indent=1))
            print("CONTROL NOT GREEN: refusing to run mutants")
            return 1

    passed = True
    for mid, kind, guard, target, edits, suite, expected in MUTANTS:
        if only and mid not in only:
            continue
        scratch = tempfile.TemporaryDirectory(prefix="rb-dd1-mutant-")
        try:
            extra_env = {}
            if kind == "py":
                apply_python(target, edits)
            else:
                sql_file = Path(scratch.name) / "mutant.sql"
                sql_file.write_text(sql_mutant.mutate(MIGRATION, target, edits), "utf-8")
                extra_env[SQL_MUTANT_ENV] = str(sql_file)
            code, outcomes, log = run_suite(suite, extra_env)
        finally:
            for path, data in python_targets.items():
                path.write_bytes(data)
            scratch.cleanup()
        restored = (all(path.read_bytes() == data for path, data in python_targets.items())
                    and all(hashlib.sha256(p.read_bytes()).hexdigest() == d for p, d in sql_digests.items()))
        red = sorted(k for k, v in outcomes.items() if v in ("FAIL", "ERROR"))
        missing = sorted(t for t in expected if outcomes.get(t) not in ("FAIL", "ERROR"))
        ok = code != 0 and not missing and restored
        passed &= ok
        report["mutants"].append({"id": mid, "kind": kind, "guard": guard, "exit": code,
                                  "red": [r.rsplit(".", 1)[-1] for r in red], "expected_red_missing": missing,
                                  "restored": restored, "verdict": "red" if ok else "NOT RED"})
        print(json.dumps(report["mutants"][-1]), flush=True)

    print(json.dumps(report, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed and not only else "PASSED (subset)" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
