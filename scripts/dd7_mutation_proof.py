#!/usr/bin/env python3
"""Mutation proof for slice DD-7 document erasure kind [7caff884].

    python scripts/dd7_mutation_proof.py

Runs baseline unit suite (and live suite when RB_TEST_PG_DSN is set), then mutates each DD-7 guard (in
src/relaybrain/foundation/postgres/erasure.py, and for the review round 1 opt-in switch deployment_config.py and
runtime_pg_service.py) one at a time, verifies the named tests fail, and restores the file byte-for-byte (SHA-256
checked in a finally block). A mutant whose live target is None is killed by its unit test alone: that guard is
reachable only through a double (the CLI exit code, the resume basis, the config and service switch).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
ERASURE = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "erasure.py"
CONFIG = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "deployment_config.py"
SERVICE = ROOT / "src" / "relaybrain" / "runtime_pg_service.py"

MUTANTS = (
    (
        "M1_derived_text_target_refusal",
        ERASURE,
        "        if _is_derived_document_ref(head_ref):\n            raise ErasureRefused('erasure targets the original document, never its derived .text head')\n",
        "",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_execute_order_refuses_derived_text_head_and_live_or_mismatched_document",
        "tests.test_dd7_document_erasure_live.DD7DocumentErasureLive.test_drill2_derived_text_head_chunks_lexical_vectors_cas_and_pageinspect_compaction",
    ),
    (
        "M2_live_document_retirement_required",
        ERASURE,
        "            if not tombstoned or not doc_state[0]:\n                raise ErasureRefused('erasure needs a tombstoned head: retire the live document first')\n",
        "            if False:\n                raise ErasureRefused('erasure needs a tombstoned head: retire the live document first')\n",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_execute_order_refuses_derived_text_head_and_live_or_mismatched_document",
        "tests.test_dd7_document_erasure_live.DD7DocumentErasureLive.test_drill4_live_document_order_refused_before_any_step",
    ),
    (
        "M3_requester_receipt_non_disclosing",
        ERASURE,
        "        'statement': REQUESTER_RECEIPT_STATEMENT,\n",
        "        'statement': REQUESTER_RECEIPT_STATEMENT,\n        'retained_shared': rcpt.get('retained_shared'),\n",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_requester_receipt_view_is_non_disclosing_and_cites_backup_deadline",
        "tests.test_dd7_document_erasure_live.DD7DocumentErasureLive.test_drill1_deduped_digest_across_compartments_outside_anchor_and_receipt_views",
    ),
    (
        "M4_admin_view_referenced_elsewhere",
        ERASURE,
        "    bytes_status = 'bytes retained: referenced elsewhere' if bytes_retained else 'bytes removed'\n",
        "    bytes_status = 'bytes removed'\n",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_admin_order_view_records_referenced_elsewhere_without_naming_where",
        "tests.test_dd7_document_erasure_live.DD7DocumentErasureLive.test_drill1_deduped_digest_across_compartments_outside_anchor_and_receipt_views",
    ),
    (
        "M5_quarantine_commitments_preserved",
        ERASURE,
        "            if after['digestion_state'] == 'quarantined' and (",
        "            if after['digestion_state'] != 'quarantined' and (",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_a_failed_post_erasure_check_reports_erased_with_a_warning_never_refused",
        "tests.test_dd7_document_erasure_live.DD7DocumentErasureLive.test_drill5_changed_commitments_are_reported_after_the_erasure_never_refused",
    ),
    (
        "M6_document_proposal_residual_declared",
        ERASURE,
        "    residuals = list(DOCUMENT_ADDITIONAL_RESIDUALS if _is_document_ref(receipt.get('ref')) else ADDITIONAL_RESIDUALS)\n",
        "    residuals = list(ADDITIONAL_RESIDUALS)\n",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_execute_order_erases_retired_document_and_echoes_order_and_residuals",
        "tests.test_dd7_document_erasure_live.DD7DocumentErasureLive.test_drill2_derived_text_head_chunks_lexical_vectors_cas_and_pageinspect_compaction",
    ),
    # Review round 1 (N2, N4, B1). A live target of None: the guard is reachable only by a unit double (stated).
    (
        "M7_byte_length_compared_with_pre_erasure_value",
        ERASURE,
        "                        if after[column] != baseline[column]:",
        "                        if column != 'byte_length' and after[column] != baseline[column]:",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_preserved_commitments_are_compared_with_their_pre_erasure_values",
        "tests.test_dd7_document_erasure_live.DD7DocumentErasureLive.test_drill5_changed_commitments_are_reported_after_the_erasure_never_refused",
    ),
    (
        "M8_released_sha256_compared_with_pre_erasure_value",
        ERASURE,
        "                        if after[column] != baseline[column]:",
        "                        if column != 'released_sha256' and after[column] != baseline[column]:",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_preserved_commitments_are_compared_with_their_pre_erasure_values",
        None,  # live: the database refuses a mid-run digest change first (drill 5, second part)
    ),
    (
        "M9_derived_sha256_compared_with_pre_erasure_value",
        ERASURE,
        "                        if after[column] != baseline[column]:",
        "                        if column != 'derived_sha256' and after[column] != baseline[column]:",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_preserved_commitments_are_compared_with_their_pre_erasure_values",
        None,  # live: the database refuses a mid-run digest change first (drill 5, second part)
    ),
    (
        "M10_baseline_read_before_the_erasure",
        ERASURE,
        "            baseline = dict(zip(PRESERVED_DOCUMENT_COMMITMENTS, doc_state[1:]))\n",
        "            baseline = None\n",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_preserved_commitments_are_compared_with_their_pre_erasure_values",
        "tests.test_dd7_document_erasure_live.DD7DocumentErasureLive.test_drill3_quarantined_document_erasure_preserves_quarantine_commitments",
    ),
    (
        "M11_post_erasure_failure_reported_not_refused",
        ERASURE,
        "        return {'status': 'failed' if failures else 'verified', 'basis': basis, 'failures': failures}",
        "        if failures:\n            raise ErasureRefused('document commitment verification failed: ' + failures[0])\n"
        "        return {'status': 'verified', 'basis': basis, 'failures': failures}",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_a_failed_post_erasure_check_reports_erased_with_a_warning_never_refused",
        "tests.test_dd7_document_erasure_live.DD7DocumentErasureLive.test_drill5_changed_commitments_are_reported_after_the_erasure_never_refused",
    ),
    (
        "M12_cli_exit_code_for_a_verification_warning",
        ERASURE,
        "            return EXIT_VERIFICATION_WARNING\n",
        "            return 0\n",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_cli_exits_with_the_verification_warning_code_and_still_prints_the_receipt",
        None,
    ),
    (
        "M13_resume_basis_named",
        ERASURE,
        "                basis = 'before-resume' if 'documents' in existing.get('steps', ()) else 'before-erasure'\n",
        "                basis = 'before-erasure'\n",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_resumed_and_replayed_document_orders_are_verified_with_their_basis",
        None,
    ),
    (
        "M14_replay_verifies_without_comparing",
        ERASURE,
        "                verification = self._verify_document_commitments(deployment, existing['ref'], None, 'none') if document else None\n",
        "                verification = None\n",
        "tests.test_dd7_document_erasure.DD7DocumentErasureUnitTests.test_resumed_and_replayed_document_orders_are_verified_with_their_basis",
        "tests.test_dd7_document_erasure_live.DD7DocumentErasureLive.test_drill5_changed_commitments_are_reported_after_the_erasure_never_refused",
    ),
    (
        "M15_config_default_document_erasure_off",
        CONFIG,
        '    erasure=d.get("erasure",False)\n',
        '    erasure=d.get("erasure",True)\n',
        "tests.test_documents.DocumentsDeploymentConfigTests.test_documents_config_defaults_and_bounds",
        None,
    ),
    (
        "M16_config_switch_must_be_boolean",
        CONFIG,
        '    _require(type(erasure) is bool,"documents.erasure")\n',
        "",
        "tests.test_documents.DocumentsDeploymentConfigTests.test_documents_config_defaults_and_bounds",
        None,
    ),
    (
        "M17_service_passes_the_switch",
        SERVICE,
        "                document_erasure=c.documents.erasure)",
        "                document_erasure=False)",
        "tests.test_erasure.NativeErasureDescriptor.test_the_service_passes_the_configured_switch_to_build_native",
        None,
    ),
)


def _run_target(target: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, PYTHONPATH=f"{ROOT / 'src'}:{ROOT / 'tests'}", PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run(
        [sys.executable, "-m", "unittest", target],
        cwd=ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
    )


def main() -> int:
    use_live = bool(os.environ.get("RB_TEST_PG_DSN"))
    baselines = ["tests.test_dd7_document_erasure", "tests.test_documents.DocumentsDeploymentConfigTests",
                 "tests.test_erasure.NativeErasureDescriptor"]
    if use_live:
        baselines.append("tests.test_dd7_document_erasure_live")
    for base in baselines:
        proc = _run_target(base)
        if proc.returncode != 0:
            print(proc.stdout + proc.stderr)
            print(f"BASELINE FAILED: {base}")
            return 1

    results = []
    all_killed = True
    for mid, path, old_text, new_text, unit_target, live_target in MUTANTS:
        original = path.read_bytes()
        orig_sha = hashlib.sha256(original).hexdigest()
        src = original.decode("utf-8")
        if src.count(old_text) != 1:
            print(f"ANCHOR ERROR for {mid}: count={src.count(old_text)}")
            return 1
        mutated = src.replace(old_text, new_text, 1)
        try:
            path.write_bytes(mutated.encode("utf-8"))
            u_res = _run_target(unit_target)
            l_res = _run_target(live_target) if use_live and live_target is not None else None
        finally:
            path.write_bytes(original)
        restored = hashlib.sha256(path.read_bytes()).hexdigest() == orig_sha
        killed = (u_res.returncode != 0) and (l_res is None or l_res.returncode != 0) and restored
        all_killed &= killed
        results.append(
            {
                "id": mid,
                "unit_exit": u_res.returncode,
                "live_exit": None if l_res is None else l_res.returncode,
                "live_target": live_target is not None,
                "restored": restored,
                "killed": killed,
            }
        )

    print(json.dumps({"live_mode": use_live, "mutants": results}, indent=2))
    if not all_killed:
        print("DD-7 MUTATION PROOF FAILED")
        return 1
    print(f"ALL {len(results)} DD-7 MUTATIONS KILLED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
