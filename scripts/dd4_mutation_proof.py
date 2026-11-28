#!/usr/bin/env python3
"""Single-guard mutation proof for Slice DD-4 post-commit document digestion [f5ad47bb].

    python scripts/dd4_mutation_proof.py

Runs unmutated control tests first, then applies each single-guard mutation M1..M14 one at a time,
verifying the targeted tests fail and restoring every source file byte-for-byte (sha256 verified).
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INGEST = ROOT / "src" / "relaybrain" / "ingest.py"
LEXICAL = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "lexical.py"

TD = "test_dd4_post_commit_digestion.DD4PostCommitDigestionUnitTests."
CAP = "test_dd4_post_commit_digestion.CapabilityDocumentReadUnitTests."
FINAL_ACCESS = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "final_access.py"
VECTOR = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "vector_search.py"

MUTANTS = (
    (
        "M1_quarantine_never_stored",
        INGEST,
        "        if requarantine:\n            self._record_outcome_and_finish(\n                fence,\n                ref=doc_ref,\n                digestion_state='quarantined',\n                review_paused=True,\n                quarantine_sha256=derived_sha256,\n                quarantine_length=len(derived_bytes),\n                page_count=parsed_res.pages,\n            )\n            return 'quarantined'",
        "        if False:\n            return 'quarantined'",
        TD + "test_secret_hit_quarantines_without_storing_text_and_sets_review_paused",
    ),
    (
        "M2_secret_hit_pauses_document",
        INGEST,
        "review_paused=True,\n                quarantine_sha256=derived_sha256,",
        "review_paused=False,\n                quarantine_sha256=derived_sha256,",
        TD + "test_secret_hit_quarantines_without_storing_text_and_sets_review_paused",
    ),
    (
        "M3_release_rerun_sha256_binding",
        INGEST,
        "requarantine = derived_sha256 != released_sha256",
        "requarantine = digest_prescan.secret_rule(derived_text) is not None and derived_sha256 != released_sha256",
        TD + "test_release_rerun_publishes_when_sha256_matches_released_sha256_and_requarantines_on_mismatch",
    ),
    (
        "M4_free_space_floor_check",
        INGEST,
        "if free_after_write < self.config.min_free_bytes:",
        "if False:",
        TD + "test_free_space_floor_refuses_derived_write_and_marks_absent_store_full",
    ),
    (
        "M5_concurrent_retire_guard",
        INGEST,
        "if not admitted or not recorded:\n                raise publication.Withheld('original document retired, paused, or erasing')",
        "if False:\n                raise publication.Withheld('original document retired, paused, or erasing')",
        TD + "test_concurrent_retire_during_digest_writes_no_derived_head_or_cas_orphan",
    ),
    (
        "M6_derived_hit_revalidation_join",
        LEXICAL,
        "AND NOT d_orig.tombstoned AND NOT d_orig.review_paused AND NOT d_orig.erased",
        "AND TRUE",
        TD + "test_derived_hit_revalidation_sql_and_additive_original_field",
    ),
    (
        # round 2, B2: a lease digests the first candidate again instead of its own job's document
        "M7_job_not_bound_to_its_document",
        INGEST,
        "            doc_ref = document_digest_ref(lease.effect_kind, self.deployment_id)\n",
        "            doc_ref = document_digest_ref(lease.effect_kind, self.deployment_id)\n"
        "            _first = self._tx(lambda tx: tx.execute(self._CANDIDATE_SQL, (self.deployment_id, None)).fetchone())\n"
        "            doc_ref = str(_first['ref']) if (_first is not None and doc_ref is not None) else doc_ref\n",
        TD + "test_bound_jobs_a_poison_document_never_dead_marks_another_and_attempts_count_per_document",
    ),
    (
        # round 2, B2: no per-document lock, so a second lease digests a document another lease holds
        "M8_no_document_lock",
        INGEST,
        "            if not self._try_lock(doc_ref):",
        "            if not (self._try_lock(doc_ref) or True):",
        TD + "test_a_document_another_lease_holds_is_deferred_without_an_attempt",
    ),
    (
        # round 2, N1: the decode error class
        "M9_invalid_utf8_not_parse_error",
        INGEST,
        "            except UnicodeDecodeError:",
        "            except UnicodeEncodeError:",
        TD + "test_invalid_utf8_text_original_is_absent_parse_error_not_dead",
    ),
    (
        # round 2, B3: a write target with no embedding pipeline publishes lexical-only text again
        "M10_unembedded_publish_allowed",
        INGEST,
        "        if self.pipeline is None and len(targets):",
        "        if False:",
        TD + "test_a_write_target_without_an_embedding_pipeline_refuses_to_publish",
    ),
    (
        # round 2, B3: the production entrypoint builds no pipeline
        "M11_runtime_without_pipeline",
        ROOT / "src" / "relaybrain" / "runtime_pg_ingest.py",
        "    if cfg.embedding is not None:\n        pipeline = publication.Pipeline(",
        "    if False:\n        pipeline = publication.Pipeline(",
        TD + "test_runtime_builds_the_embedding_pipeline_from_the_ingest_configuration",
    ),
    (
        # DD-2 N1 / DD-4 pause: the capability-mode get no longer revalidates the original
        "M12_capability_head_not_revalidated",
        FINAL_ACCESS,
        "            if not readable_refs(c,repository.deployment,repository.chain,[reference]):return None\n",
        "            pass\n",
        CAP + "test_capability_head_of_an_unreadable_document_is_absent",
    ),
    (
        "M13_capability_vector_not_revalidated",
        VECTOR,
        "        return path, readable_refs(c, self.deployment, self.chain, refs)",
        "        return path, refs",
        CAP + "test_vector_capability_hits_of_unreadable_documents_are_dropped",
    ),
    (
        # live target: needs RB_TEST_PG_DSN (the slot step sets it); without it the live test skips and this survives
        "M14_capability_lexical_not_revalidated",
        LEXICAL,
        "                        refs=readable_refs(c,self.deployment,self.chain,refs)\n",
        "                        pass\n",
        "test_dd4_post_commit_digestion_live.DD4PostCommitDigestionLiveTests."
        "test_live_digestion_as_relaybrain_ingest_quarantine_release_and_revalidation_drills",
    ),
)


def _run_test(target: str) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory(prefix="dd4-pyc-") as pyc:
        env = {
            **os.environ,
            "PYTHONPATH": f"{ROOT / 'src'}:{ROOT / 'tests'}",
            "PYTHONPYCACHEPREFIX": pyc,
        }
        return subprocess.run([sys.executable, "-m", "unittest", target], cwd=str(ROOT), env=env, text=True, capture_output=True)


def main() -> int:
    ctrl = _run_test("test_dd4_post_commit_digestion")
    if ctrl.returncode != 0:
        sys.stderr.write(ctrl.stdout + ctrl.stderr)
        raise SystemExit("Control suite failed before mutation run")

    results = []
    for mid, path, needle, repl, target in MUTANTS:
        orig = path.read_bytes()
        orig_sha = hashlib.sha256(orig).hexdigest()
        text = orig.decode("utf-8")
        if needle not in text:
            raise SystemExit(f"{mid}: target snippet not found in {path}")
        try:
            path.write_text(text.replace(needle, repl, 1), encoding="utf-8")
            res = _run_test(target)
            killed = res.returncode != 0
        finally:
            path.write_bytes(orig)
        restored_sha = hashlib.sha256(path.read_bytes()).hexdigest()
        assert restored_sha == orig_sha, f"{mid}: failed to restore {path}"
        results.append({"id": mid, "unit_exit": res.returncode, "restored": True, "killed": killed})
        if not killed:
            print(json.dumps({"mutants": results}, indent=2))
            raise SystemExit(f"Mutant survived: {mid}")

    print(json.dumps({"control": "ok", "mutants": results}, indent=2))
    print(f"ALL {len(results)} DD-4 MUTATIONS KILLED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
