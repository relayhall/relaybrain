#!/usr/bin/env python3
"""Mutation drill for the rollback reconciliation verifier (registered migration 0015; tests/test_rollback_verifier_live.py).

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 with pgvector >= 0.8.0 (the suite creates and drops its own
database and roles). Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/rollback_verifier_mutation_proof.py [MUTANT_ID ...]

The unmutated live suite must be green first (control), with no test skipped. Each mutant then removes ONE check of
rb_model.verify_rollback, ONE of the three guards that replaced 0011's CHECK, or ONE conjunct of a guard (G3b: the
activation guard's target, X1: the update guard's "every other column unchanged", X2: the update guard's preparation,
X5: R8's chunk branch). 0015 itself is never edited (its sha256
is registered): the mutant is that function's definition with the guard removed, written as CREATE OR REPLACE FUNCTION
into a temporary file named in RB_TEST_SQL_MUTANT (scripts/sql_mutant.py; tests/support/pg_live.py applies it to the
disposable database after the runner built and verified it). The suite runs once per mutant and the named test must be
FAIL or ERROR; a mutant listed in EXACT must be red on its expected test and on no other (it is that test alone that
holds the conjunct). 0015's bytes are checked unchanged after every mutant. Exit 0 only when the control is green and
every mutant is red as required.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import sql_mutant

ROOT = Path(__file__).resolve().parent.parent
MIGRATION = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0015_rollback_verifier.sql"
SUITE = "test_rollback_verifier_live.py"
T = "test_rollback_verifier_live.RollbackVerifierLive."
CONTROL_TESTS = 22
VERIFY = "rb_model.verify_rollback"

# (id, guard removed, function, ((anchor, replacement), ...), expected red tests)
MUTANTS = (
    ("R1", "the preparation must exist", VERIFY,
     (("  RAISE EXCEPTION 'rollback refused: unknown preparation' USING ERRCODE='23503';\n", "  NULL;\n"),),
     {T + "test_r1_an_unknown_preparation_is_refused"}),
    ("R2", "the pointer must still name the from-generation at the expected epoch", VERIFY,
     ((" IF NOT FOUND OR hd.generation_id<>p.from_generation_id OR hd.publication_epoch<>p.expected_epoch THEN",
       " IF NOT FOUND THEN"),),
     {T + "test_r2_a_preparation_whose_pointer_moved_is_refused"}),
    ("R3", "the target retired and the from-generation active", VERIFY,
     ((" IF t.status<>'retired' OR f.status<>'active' THEN", " IF false THEN"),),
     {T + "test_r3_a_target_that_is_no_longer_retired_is_refused"}),
    ("R4", "equal dimensions and metric", VERIFY,
     ((" IF t.dimensions<>f.dimensions OR t.metric<>f.metric THEN", " IF false THEN"),),
     {T + "test_r4_an_incompatible_target_is_refused"}),
    ("R5", "the target's projection index", VERIFY,
     ((" IF to_regclass(v_index) IS NULL THEN", " IF false THEN"),),
     {T + "test_r5_a_target_without_its_projection_index_is_refused"}),
    ("R6", "no erasure open in the deployment", VERIFY,
     ((" IF EXISTS(SELECT 1 FROM rb_erasure.requests r WHERE r.deployment_id=p_deployment AND r.closed_at IS NULL) THEN",
       " IF false THEN"),),
     {T + "test_r6_an_open_erasure_is_refused_and_the_closed_one_is_not"}),
    ("R7", "the claim covers every head's current version", VERIFY,
     ((" IF v_version>p.reconciled_through_publication_version THEN", " IF false THEN"),),
     {T + "test_r7_a_claim_behind_the_publication_state_is_refused"}),
    ("R8", "no row of a tombstoned reference in the target", VERIFY,
     ((" IF v_tombstoned>0 THEN", " IF false THEN"),),
     {T + "test_r8_rows_of_a_tombstoned_reference_in_the_target_are_refused_until_it_is_erased"}),
    ("X5", "R8 counts a chunk of a tombstoned reference in the target, not only a projection", VERIFY,
     (("\n     OR EXISTS(SELECT 1 FROM rb_model.chunks x WHERE x.deployment_id=r.deployment_id AND x.generation_id=t.id"
       " AND x.revision_id=r.id))", ")"),),
     {T + "test_r8_a_chunk_without_a_projection_of_a_tombstoned_reference_in_the_target_is_refused"}),
    ("R9a", "the target holds every current revision the active generation holds", VERIFY,
     ((" IF v_missing>0 THEN", " IF false THEN"),),
     {T + "test_r9_the_target_lacking_a_current_revision_the_active_generation_holds_is_refused"}),
    ("R9b", "the target holds no current revision the active generation does not", VERIFY,
     ((" IF v_extra>0 THEN", " IF false THEN"),),
     {T + "test_r9_the_target_holding_a_current_revision_the_active_generation_does_not_is_refused"}),
    ("G1", "insert guard: a preparation is inserted unverified", "rb_model.preparation_insert_guard",
     ((" IF NEW.reconciled IS DISTINCT FROM false THEN", " IF false THEN"),),
     {T + "test_a_preparation_is_always_inserted_unverified"}),
    ("G2", "update guard: reconciled=true only with a verification journalled in the same transaction",
     "rb_model.immutable_preparation",
     (("\n  AND EXISTS(SELECT 1 FROM rb_model.rollback_verifications v WHERE v.deployment_id=OLD.deployment_id\n"
       "   AND v.preparation_id=OLD.id AND v.verified_xid=pg_current_xact_id()) THEN", " THEN"),),
     {T + "test_reconciled_is_written_only_in_the_transaction_that_journalled_a_verification"}),
    ("X1", "update guard: the flag alone, every other column unchanged", "rb_model.immutable_preparation",
     (("\n  AND ROW(NEW.deployment_id,NEW.id,NEW.generation_id,NEW.from_generation_id,NEW.expected_epoch,\n"
       "          NEW.reconciled_through_publication_version,NEW.created_at)\n"
       "   IS NOT DISTINCT FROM ROW(OLD.deployment_id,OLD.id,OLD.generation_id,OLD.from_generation_id,OLD.expected_epoch,\n"
       "          OLD.reconciled_through_publication_version,OLD.created_at)", ""),),
     {T + "test_the_flag_is_admitted_only_alone"}),
    ("X2", "update guard: the journal row names the preparation it marks", "rb_model.immutable_preparation",
     (("\n   AND v.preparation_id=OLD.id AND v.verified_xid=pg_current_xact_id()) THEN",
       "\n   AND v.verified_xid=pg_current_xact_id()) THEN"),),
     {T + "test_a_verification_marks_only_the_preparation_it_verified"}),
    ("G3", "activation guard: retired -> active only in the verifying transaction", "rb_model.rollback_activation_guard",
     ((" IF OLD.status='retired' AND NEW.status='active' AND NOT EXISTS(", " IF false AND NOT EXISTS("),),
     {T + "test_a_rollback_is_activated_only_in_the_transaction_that_verified_it"}),
    ("G3b", "activation guard: the journal row names the generation it activates", "rb_model.rollback_activation_guard",
     ((" AND v.generation_id=NEW.id AND v.verified_xid=pg_current_xact_id()) THEN",
       " AND v.verified_xid=pg_current_xact_id()) THEN"),),
     {T + "test_a_verification_activates_only_the_generation_it_verified"}),
    ("G4", "the verification journal is append-only", "rb_model.immutable_verification",
     (("BEGIN RAISE EXCEPTION 'rollback verifications are append only' USING ERRCODE='23514'; END",
       "BEGIN IF TG_OP='DELETE' THEN RETURN OLD; END IF; RETURN NEW; END"),),
     {T + "test_the_verification_journal_is_append_only"}),
)

# Conjunct mutants: red on their expected test and on NO other test (the review's "red on that test alone").
EXACT = {"G3b", "X1", "X2", "X5"}

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def run_suite(extra_env=None):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    env.pop("RB_TEST_SQL_MUTANT", None)
    env.update(extra_env or {})
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", SUITE, "-v"],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=3600)
    outcomes = {}
    for name, where, status in RESULT_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    for status, name, where in SUMMARY_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status
    return proc.returncode, outcomes, proc.stderr + proc.stdout


def main():
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is not set: refusing (the live tests would skip and prove nothing)")
        return 2
    only = set(sys.argv[1:])
    digest = hashlib.sha256(MIGRATION.read_bytes()).hexdigest()
    report = {"migration_sha256": digest, "control": None, "mutants": []}
    code, outcomes, log = run_suite()
    ran = {k: v for k, v in outcomes.items() if v != "skipped"}
    report["control"] = {"exit": code, "tests": len(ran), "outcomes": sorted(set(ran.values()))}
    if code != 0 or len(ran) != CONTROL_TESTS or set(ran.values()) != {"ok"} or len(outcomes) != CONTROL_TESTS:
        print(log)
        print(json.dumps(report, indent=1))
        print("CONTROL NOT GREEN: refusing to run mutants")
        return 1
    passed = True
    for mid, guard, function, edits, expected in MUTANTS:
        if only and mid not in only:
            continue
        try:
            mutated = sql_mutant.mutate(MIGRATION, function, edits)
        except ValueError as error:
            report["mutants"].append({"id": mid, "error": str(error)})
            passed = False
            continue
        with tempfile.TemporaryDirectory(prefix="rb-verifier-mutant-") as scratch:
            path = Path(scratch) / "mutant.sql"
            path.write_text(mutated, "utf-8")
            code, outcomes, log = run_suite({"RB_TEST_SQL_MUTANT": str(path)})
        unchanged = hashlib.sha256(MIGRATION.read_bytes()).hexdigest() == digest
        red = sorted(k for k, v in outcomes.items() if v in ("FAIL", "ERROR"))
        missing = sorted(t for t in expected if outcomes.get(t) not in ("FAIL", "ERROR"))
        unexpected = sorted(set(red) - set(expected))
        ok = code != 0 and not missing and unchanged and not (mid in EXACT and unexpected)
        passed &= ok
        report["mutants"].append({"id": mid, "guard": guard, "function": function, "exit": code,
                                  "red": [r.rsplit(".", 1)[-1] for r in red], "expected_red_missing": missing,
                                  "exact": mid in EXACT, "also_red": [r.rsplit(".", 1)[-1] for r in unexpected],
                                  "migration_unchanged": unchanged, "verdict": "red" if ok else "NOT RED"})
    print(json.dumps(report, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed and not only else "PASSED (subset)" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
