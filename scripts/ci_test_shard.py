"""Run one shard of the unittest suite, as the fast CI's sharded suite step does.

    <venv>/bin/python scripts/ci_test_shard.py --shard 2 --of 3 [--start tests] [--durations N] [--list]

Why shards (fast CI run 6520, job 18235): the CI runner gives every job a fixed lifetime of 899 s, whatever the
workflow's `timeout-minutes` says. Its job container is created with the entrypoint `/bin/sleep 899` (the job
log prints it), and the runner's own deadline also ends the job's log and status reporting. A job that is still
running at that point logs nothing more, and the forge marks it failed about ten minutes later, on its stale-task
sweep. The whole suite (922 tests; about 5 min on an unloaded lane host, more than 11 min on the shared runner)
plus about 3 min of install no longer fits in 899 s. Each matrix job runs one shard, so each job carries about a
third of the suite.

The partition is total by construction. Every test the loader discovers under `--start`, including a module
that fails to import (unittest's `_FailedTest`), belongs to exactly one shard. Its shard is a pure function of
its module name, so a module's tests always run together, with their class and module fixtures, in discovery
order. WEIGHTS only balances the shards. A module missing from WEIGHTS still runs: it gets DEFAULT_WEIGHT.
tests/test_ci_shards.py proves the union and disjointness for 1..4 shards and checks that the workflow runs
every shard.

Output is one line per test. The start line is written with its newline BEFORE the test runs, then the result
line follows. The CI log is line based: an unfinished line, such as unittest's dots or a verbose description
still waiting for its "ok", only shows once the line is complete. So a test that hangs is still named in the
log. faulthandler is armed for each test: when one test runs longer than --watchdog seconds, the stacks of
every thread are written to stderr. The test is not stopped, and the dump alone fails nothing.
"""
import argparse
import faulthandler
import os
import sys
import time
import unittest

# Measured seconds per test module: the sum of unittest's per-test durations in one CI-equivalent run on the lane
# host (fresh 3.12 venv from the lock, the installed wheel, live PostgreSQL 16 + pgvector and Qdrant; 922 tests,
# 316 s). A module whose sum rounds to 0.0 s is left out and gets DEFAULT_WEIGHT. Only the balance depends on these numbers;
# re-measure with `--shard 1 --of 1 --durations 0`.
WEIGHTS = {
    "test_0027_cutover_live": 12.0,
    "test_0028_codemap_foundations_live": 12.0,
    "test_0037_codemap_erasure_registry_live": 12.0,
    "test_rm4_codemap_live": 1.0,
    "test_cm2a_codemap_foundations": 0.5,  # CM-2a, estimated
    "test_k8s_clock_provider": 0.2,
    "test_pg_lifecycle_standby": 4.0,
    "test_s3_cas_backend": 0.2,
    "test_unified_native_a3_live": 14.0,
    "test_a2_boot_live": 204.0,  # D1 amendment A2, measured on the lane host (three checkpoint expiries)
    "test_association_link": 0.1,
    "test_association_recovery_live": 17.2,
    "test_att_b6_transcription": 7.0,
    "test_att_b6_transcription_live": 6.0,
    "test_att_b7_erasure_and_quotas": 1.0,
    "test_att_b7_live": 12.0,
    "test_att_b8_large_media": 2.0,
    "test_att_b8_large_media_live": 18.0,
    "test_vault_import": 10.0,
    "test_vault_import_live": 25.0,
    "test_vault_parity": 10.0,
    "test_vault_reverse": 10.0,
    "test_vault_actb_live": 20.0,
    "test_import_alias": 0.5,
    "test_import_alias_live": 20.0,
    "test_owner_only": 2.0,
    "test_import_owner_only_live": 20.0,
    "test_audit": 10.8,
    "test_ci_shards": 5.3,
    "test_clock_collector": 0.1,
    "test_dd2_governor_documents": 1.5,
    "test_dd2_governor_documents_live": 18.0,
    "test_dd4_post_commit_digestion": 1.0,
    "test_dd4_post_commit_digestion_live": 30.0,  # DD-4 round 2: + bound jobs, lock, runtime embedding
    "test_dd4_ingest_door_live": 15.0,  # DD-4 round 2: proposal 0023 state rules, estimated
    "test_n9_recovery_live": 4.0,
    "test_connectors_relayhall": 8.7,  # N5, measured on the lane host (CI-equivalent run, 3 shards)
    "test_dev_pg_candidate": 1.2,
    "test_digest_cgroup_live": 0.1,  # DD-3: skips in CI (needs a delegated cgroup scope)
    "test_digest_escape_drill_live": 0.1,  # DD-3: skips in CI (needs Docker and the drill image)
    "test_digest_parsers": 0.5,  # DD-3, measured on the lane host
    "test_digest_prescan_copy": 0.3,  # DD-3
    "test_digester": 3.0,  # DD-3: real worker processes, measured on the lane host
    "test_embedder": 5.5,
    "test_embedder_parity": 2.0,  # N3 rest, estimated on the lane host
    "test_embedder_parity_live": 3.0,  # N3 rest, estimated
    "test_embedding_models": 0.1,  # N3 rest
    "test_dd7_document_erasure": 0.4,
    "test_dd7_document_erasure_live": 18.0,
    "test_documents": 0.3,
    "test_documents_live": 22.0,
    "test_erasure_live": 20.8,
    "test_f114_live_drills": 6.4,
    "test_foundation_cas": 0.1,
    "test_foundation_chunks": 0.1,
    "test_foundation_egress": 0.1,
    "test_foundation_generations": 0.1,
    "test_foundation_postgres_contract": 0.1,
    "test_foundation_provider": 0.1,
    "test_foundation_transaction_bridge": 0.1,
    "test_governor": 1.6,
    "test_governor_deploy": 0.8,
    "test_governor_nonproject": 0.6,
    "test_governor_native": 0.5,
    "test_governor_native_live": 14.0,
    "test_governor_split": 12.0,
    "test_proposal_byte_length_live": 3.0,
    "test_ingest_live": 10.6,  # N5, measured on the lane host (CI-equivalent run, 3 shards)
    "test_ingest_text": 0.4,  # N5
    "test_inheritance_live": 0.2,
    "test_installer": 52.7,  # N6; measured 52.7s locally (189s on shared fallback runner, 2086791)
    "test_installer_live": 39.6,  # N6, real PostgreSQL; re-measured
    "test_graph_neighbourhood_curators": 25.0,
    "test_kf_driver": 27.9,
    "test_kf_legacy_areas": 15.0,
    "test_lifecycle": 3.4,
    "test_lifecycle_lapse_live": 104.0,  # measured on the lane host (3 tests, 103.7 s), not in the 922-test run above
    "test_lifecycle_projection_live": 1.6,
    "test_lifecycle_refresh_failure_classes": 25.6,
    "test_lifecycle_refresh_health": 10.2,
    "test_lifecycle_locktimeout": 0.1,  # pure (the lifecycle deferral), estimated
    "test_lifecycle_locktimeout_live": 35.0,  # one real lock held past every retry, estimated on the lane host
    "test_lifecycle_retry_live": 25.0,  # two lock/retry exhaustions added with the deferral, estimated
    "test_migration_equality": 6.2,
    "test_migration_equality_live": 2.4,
    "test_migration_rollback_evidence": 6.4,
    "test_migration_runner_live": 12.0,
    "test_model_switch_live": 3.0,  # N3 rest, estimated
    "test_native": 15.0,
    "test_native_lock_tolerance": 0.4,
    "test_native_lock_tolerance_live": 21.5,
    "test_native_postgres": 0.1,
    "test_note_neighbourhood_live": 12.0,
    "test_notes_live": 20.9,  # re-measured
    "test_notes_reembedding_live": 2.5,
    "test_pg_service": 0.5,
    "test_reason_truth": 0.7,
    "test_reembedding": 0.1,
    "test_reembedding_live": 15.1,  # re-measured with the N3a head-lock tests (N5 run)
    "test_retrieval_reason_vocabulary": 1.3,
    "test_rollback_verifier_live": 1.6,
    "test_runtime_supervision": 1.3,
    "test_shared_writers_snapshot": 0.6,
    "test_startup_readiness_live": 37.0,  # measured on the lane host (6 tests, 37.04 s), not in the 922-test run above
    "test_store_roles_live": 0.4,
    "test_timing_harness": 3.5,  # D1-c + L-2 0440
    "test_search_ratings": 20.0,
    "test_semantic_query_live": 15.0,
    "test_stats_door_live": 10.0,
    "test_vault_backlinks": 26.0,  # G2 backlinks and graph reads, measured on the lane host (27 tests)
    "test_vault_notes": 82.5,  # re-measured (was 12.0s)
    "test_vault_notes_live": 18.0,
    "test_vector_search_live": 117.7,
    "test_e1188_codemap_onpath": 18.0,
    "test_codemap_rm6_installer": 4.0,
    "test_e1516_hardware_templates": 2.0,
    # 9b761f09 [2086791]: newly measured weights for previously unweighed modules
    "test_a2_boot_checkpoint": 32.6,  # measured on lane PG16/Qdrant
    "test_att_b10_clamav": 3.9,  # measured on lane PG16/Qdrant
    "test_att_b4_digester_classes": 2.3,  # measured on lane PG16/Qdrant
    "test_att_b5_digestion_settings": 1.8,  # measured on lane PG16/Qdrant
    "test_att_b5_digestion_settings_live": 4.3,  # measured on lane PG16/Qdrant
    "test_bootstrap": 0.1,  # measured on lane PG16/Qdrant
    "test_channel_capability": 0.2,  # measured on lane PG16/Qdrant
    "test_clean_install_drill": 2.2,  # measured on lane PG16/Qdrant
    "test_client_lock": 0.1,  # measured on lane PG16/Qdrant
    "test_clock_daemons": 0.2,  # measured on lane PG16/Qdrant
    "test_clock_transport": 0.2,  # measured on lane PG16/Qdrant
    "test_clockd": 2.8,  # measured on lane PG16/Qdrant
    "test_clockd_client": 6.8,  # measured on lane PG16/Qdrant
    "test_clockd_profile": 6.1,  # measured on lane PG16/Qdrant
    "test_clockd_rootful_live": 0.1,  # measured on lane PG16/Qdrant
    "test_container_entrypoint": 12.2,  # measured on lane PG16/Qdrant
    "test_container_images_live": 0.1,  # measured on lane PG16/Qdrant
    "test_dd8_solo_compose_live": 0.2,  # measured on lane PG16/Qdrant
    "test_digest_polish_ocr_live": 0.1,  # measured on lane PG16/Qdrant
    "test_driver_deadline": 0.1,  # measured on lane PG16/Qdrant
    "test_driver_protocol": 0.1,  # measured on lane PG16/Qdrant
    "test_e1516_phase2_0038": 2.4,  # measured on lane PG16/Qdrant
    "test_e1516_universal_ocr_vision": 4.7,  # measured on lane PG16/Qdrant
    "test_e1545_step5_and_v11_descriptor": 1.9,  # measured on lane PG16/Qdrant
    "test_e1545_step5_codemap_sync_live": 4.8,  # measured on lane PG16/Qdrant
    "test_erasure": 20.6,  # measured on lane PG16/Qdrant
    "test_foundation_access": 0.3,  # measured on lane PG16/Qdrant
    "test_foundation_jobs": 0.1,  # measured on lane PG16/Qdrant
    "test_foundation_lifecycle": 0.2,  # measured on lane PG16/Qdrant
    "test_foundation_provider_registry": 0.2,  # measured on lane PG16/Qdrant
    "test_foundation_revisions": 0.2,  # measured on lane PG16/Qdrant
    "test_foundation_vector_reuse": 0.1,  # measured on lane PG16/Qdrant
    "test_governor_basis_kind_live": 4.4,  # measured on lane PG16/Qdrant
    "test_governor_fillrule": 2.1,  # measured on lane PG16/Qdrant
    "test_governor_kf_relay_live": 1.7,  # measured on lane PG16/Qdrant
    "test_governor_named_targets": 3.6,  # measured on lane PG16/Qdrant
    "test_governor_project_write": 5.1,  # measured on lane PG16/Qdrant
    "test_installer_adopt": 1.4,  # measured on lane PG16/Qdrant
    "test_k8s_manifests": 1.1,  # measured on lane PG16/Qdrant
    "test_kf_attachment_hits": 9.2,  # measured on lane PG16/Qdrant
    "test_kf_live": 0.2,  # measured on lane PG16/Qdrant
    "test_license_gate": 0.1,  # measured on lane PG16/Qdrant
    "test_lifecycle_capabilities": 0.2,  # measured on lane PG16/Qdrant
    "test_lifecycle_connection_exit": 0.2,  # measured on lane PG16/Qdrant
    "test_lifecycle_retry": 0.2,  # measured on lane PG16/Qdrant
    "test_migration_import_content": 0.3,  # measured on lane PG16/Qdrant
    "test_migration_runner": 0.3,  # measured on lane PG16/Qdrant
    "test_n8_publication_pack": 16.0,  # measured on lane PG16/Qdrant
    "test_native_pg_notes_live": 8.5,  # measured on lane PG16/Qdrant
    "test_native_repository": 0.2,  # measured on lane PG16/Qdrant
    "test_note_neighbourhood": 1.8,  # measured on lane PG16/Qdrant
    "test_notes": 1.1,  # measured on lane PG16/Qdrant
    "test_notes_connectivity": 4.1,  # measured on lane PG16/Qdrant
    "test_notes_connectivity_live": 9.1,  # measured on lane PG16/Qdrant
    "test_notes_index": 0.5,  # measured on lane PG16/Qdrant
    "test_notes_index_live": 16.1,  # measured on lane PG16/Qdrant
    "test_pg_deployment_config": 0.3,  # measured on lane PG16/Qdrant
    "test_pg_lifecycle_singleton": 0.2,  # measured on lane PG16/Qdrant
    "test_pg_live_guard": 0.2,  # measured on lane PG16/Qdrant
    "test_pg_resilience_soak": 2.0,  # measured on lane PG16/Qdrant
    "test_postgres_lexical": 0.3,  # measured on lane PG16/Qdrant
    "test_postgres_readiness": 1.1,  # measured on lane PG16/Qdrant
    "test_postgres_runtime": 1.7,  # measured on lane PG16/Qdrant
    "test_preflight_content_dir": 0.2,  # measured on lane PG16/Qdrant
    "test_processing_status": 0.5,  # measured on lane PG16/Qdrant
    "test_ratified_0014": 0.1,  # measured on lane PG16/Qdrant
    "test_rb_pg_perf": 4.6,  # measured on lane PG16/Qdrant
    "test_readiness_reasons": 1.6,  # measured on lane PG16/Qdrant
    "test_readiness_reasons_live": 6.3,  # measured on lane PG16/Qdrant
    "test_reboot_drill": 0.4,  # measured on lane PG16/Qdrant
    "test_relayhall_board_ingest": 1.7,  # measured on lane PG16/Qdrant
    "test_rollback_verifier": 0.1,  # measured on lane PG16/Qdrant
    "test_s0b_compartment_fields": 2.8,  # measured on lane PG16/Qdrant
    "test_search_quality_gate": 12.6,  # measured on lane PG16/Qdrant
    "test_sql_mutant": 0.6,  # measured on lane PG16/Qdrant
    "test_stats_door": 21.6,  # measured on lane PG16/Qdrant
    "test_target_roles": 0.1,  # measured on lane PG16/Qdrant
    "test_vector_search": 0.7,  # measured on lane PG16/Qdrant
    "test_write_assertion": 0.4,  # measured on lane PG16/Qdrant
}
DEFAULT_WEIGHT = 0.05
WATCHDOG_SECONDS = 300


def module_of(test):
    """The module a leaf test belongs to; for an import failure, the module that failed to import."""
    test_id = test.id()
    if test_id.startswith("unittest.loader._FailedTest."):
        return test_id.rsplit(".", 1)[1]
    return type(test).__module__


def leaves(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from leaves(item)
        else:
            yield item


def assignment(modules, shards):
    """Longest-processing-time order over the weights; ties broken by name. Deterministic for a set of names."""
    if shards < 1:
        raise ValueError("--of must be at least 1")
    load = [0.0] * shards
    out = {}
    for name in sorted(set(modules), key=lambda m: (-WEIGHTS.get(m, DEFAULT_WEIGHT), m)):
        index = min(range(shards), key=lambda i: (load[i], i))
        out[name] = index + 1
        load[index] += WEIGHTS.get(name, DEFAULT_WEIGHT)
    return out


def discover(start):
    loader = unittest.TestLoader()
    return list(leaves(loader.discover(start)))


def shard_tests(tests, shard, shards):
    owner = assignment([module_of(t) for t in tests], shards)
    return [t for t in tests if owner[module_of(t)] == shard]


class LineResult(unittest.TextTestResult):
    """Verbose result whose start line ends with a newline before the test runs."""

    total = 0
    watchdog = WATCHDOG_SECONDS

    def startTest(self, test):
        unittest.TestResult.startTest(self, test)
        self.stream.writeln("[%d/%d] start %s" % (self.testsRun, self.total, test.id()))
        self.stream.flush()
        self._newline = True
        if self.watchdog:
            faulthandler.dump_traceback_later(self.watchdog, repeat=False, file=sys.stderr, exit=False)

    def stopTest(self, test):
        if self.watchdog:
            faulthandler.cancel_dump_traceback_later()
        super().stopTest(test)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--shard", type=int, required=True)
    parser.add_argument("--of", type=int, required=True, dest="shards")
    parser.add_argument("--start", default="tests")
    parser.add_argument("--durations", type=int, default=25)
    parser.add_argument("--watchdog", type=int, default=WATCHDOG_SECONDS)
    parser.add_argument("--list", action="store_true", help="print this shard's modules and test count, run nothing")
    args = parser.parse_args(argv)
    if not 1 <= args.shard <= args.shards:
        parser.error("--shard must be between 1 and --of")
    # Same import roots as `python -m unittest discover -s tests` from the checkout: the working directory first
    # (not this script's directory), then the start directory that discover adds itself.
    sys.path[0] = os.getcwd()
    tests = discover(args.start)
    mine = shard_tests(tests, args.shard, args.shards)
    modules = sorted({module_of(t) for t in mine})
    print("shard %d of %d: %d of %d tests, %d modules: %s" % (
        args.shard, args.shards, len(mine), len(tests), len(modules), " ".join(modules)), flush=True)
    if args.list:
        return 0
    LineResult.total = len(mine)
    LineResult.watchdog = args.watchdog
    kwargs = {"verbosity": 2, "resultclass": LineResult, "stream": sys.stderr}
    if sys.version_info >= (3, 12):
        kwargs["durations"] = args.durations
    started = time.monotonic()
    result = unittest.TextTestRunner(**kwargs).run(unittest.TestSuite(mine))
    print("shard %d of %d: ran %d in %.1f s, %s" % (args.shard, args.shards, result.testsRun,
          time.monotonic() - started, "OK" if result.wasSuccessful() else "FAILED"), flush=True)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
