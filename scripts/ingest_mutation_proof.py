#!/usr/bin/env python3
"""Mutation proof for the ingest pipeline (default store N5): parser, chunker, CAS writer, S2 publication path, the
RelayHall connectors, the ingest worker, the chunk keyword rows of migration 0018 and the reserved version 17 of the
migration runner.

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 + pgvector (the live tests create and drop their own database
and roles there; the server must hold no relaybrain_* role). Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/ingest_mutation_proof.py [--only ID,ID] [--list]

First the unmutated modules (tests/test_ingest_text.py, tests/test_connectors_relayhall.py, tests/test_ingest_live.py)
must be green with no test skipped (control). Then each mutant removes ONE guard and the modules run once; the mutant
must be red on every test named for it. A Python mutant edits one source file and restores it byte-for-byte (sha256
checked) in a finally block. A SQL mutant never edits the registered migration (its sha256 is pinned): it is one
function of 0018 with one guard removed, written as CREATE OR REPLACE FUNCTION to a temporary file that the live suite
applies to its disposable database after the build (RB_TEST_SQL_MUTANT, scripts/sql_mutant.py); the migration file is
hashed before and after. Exit 0 only when the control is green, every mutant is red on its named tests, every anchor was
found exactly once, every mutant compiled and every file is back to its original bytes. Tests that went red besides the
named ones are reported ("also_red"), not hidden.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "src" / "relaybrain"
MIGRATION = PKG / "foundation" / "postgres" / "sql" / "0018_lexical_chunks.sql"
# 0022_documents replaces rb_erasure.affected_tables (it appends rb_documents.documents): S8 and S9 mutate that latest
# definition, the one the built database runs (sql_mutant refuses a replaced one).
DOCUMENTS = PKG / "foundation" / "postgres" / "sql" / "0022_documents.sql"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sql_mutant  # noqa: E402

MODULES = ("tests.test_ingest_text", "tests.test_connectors_relayhall", "tests.test_ingest_live", "tests.test_migration_runner")
T, C, L, M = "test_ingest_text.", "test_connectors_relayhall.", "test_ingest_live.IngestLive.", "test_migration_runner."


def mutants():
    par, chk, pub, cas = "foundation/parser.py", "foundation/chunker.py", "foundation/postgres/publication.py", "foundation/blobstore.py"
    con, ing, job, lex = "connectors/relayhall.py", "ingest.py", "foundation/postgres/jobs.py", "foundation/postgres/lexical.py"
    py = [
        # the parser: only UTF-8 text within the head cap
        ("P1", par, [("    if base not in MEDIA_TYPES:\n        raise ParseRefused('media_type')\n", "")],
         "parser: only text media types", [T + "Parser.test_refusals_name_their_predicate",
                                           L + "test_a_payload_the_parser_refuses_writes_nothing"]),
        ("P2", par, [("    if len(data) > MAX_BYTES:\n        raise ParseRefused('size')\n", "")],
         "parser: the head cap", [T + "Parser.test_refusals_name_their_predicate"]),
        ("P3", par, [("text = data.decode('utf-8', 'strict')", "text = data.decode('utf-8', 'replace')")],
         "parser: strict UTF-8", [T + "Parser.test_refusals_name_their_predicate"]),
        ("P4", par, [("    if '\\x00' in text:\n        raise ParseRefused('nul')\n", "")],
         "parser: no NUL", [T + "Parser.test_refusals_name_their_predicate"]),
        # the chunker: the shape chunks.stage validates, and the identity of a chunk
        ("C1", chk, [("    while end - start > MAX:\n", "    while False:\n")],
         "chunker: no chunk above MAX", [T + "Chunker.test_an_oversize_block_splits_at_a_line_a_blank_or_a_character_boundary",
                                          T + "Chunker.test_generated_documents_keep_every_invariant_and_are_deterministic"]),
        ("C2", chk, [("            if current is not None:\n                ranges.append(current)\n            level, title = heading\n",
                      "            level, title = heading\n")],
         "chunker: a heading starts a chunk", [T + "Chunker.test_a_heading_starts_a_chunk_and_names_its_context"]),
        ("C3", chk, [("        if not piece.strip():\n            continue\n", "")],
         "chunker: no whitespace-only chunk", [T + "Chunker.test_empty_and_blank_documents_have_no_chunk"]),
        ("C4", chk, [("context_hash(parsed.spec, where)", "context_hash(parsed.spec, ())")],
         "chunker: the context binds the heading path", [T + "Chunker.test_a_heading_starts_a_chunk_and_names_its_context",
                                                          T + "Chunker.test_nested_headings_build_a_path"]),
        ("C5", chk, [("            fence = None if fence == opened.group(1) else (fence or opened.group(1))\n", "            fence = None\n")],
         "chunker: a fence keeps its blank lines", [T + "Chunker.test_a_blank_line_inside_a_fence_does_not_split"]),
        ("C6", chk, [("            cut = _boundary(data, limit)\n", "            cut = limit\n")],
         "chunker: a hard cut is a character boundary", [T + "Chunker.test_an_oversize_block_splits_at_a_line_a_blank_or_a_character_boundary"]),
        # the S2 publication path
        ("U1", pub, [("    if fence is not None:\n        jobs.commit_stage(tx, *fence)\n    targets = reembedding.write_targets(tx, deployment_id)\n    compartment_id",
                      "    targets = reembedding.write_targets(tx, deployment_id)\n    compartment_id")],
         "publication: the job's fence first", [L + "test_a_worker_whose_lease_was_taken_over_writes_nothing"]),
        ("U2", pub, [("    if row is None or row['id'] is None:\n        raise Withheld", "    if row is None:\n        raise Withheld")],
         "publication: only an active project Compartment", [L + "test_a_document_without_an_active_project_compartment_writes_nothing"]),
        ("U3", pub, [("        if head['tombstoned'] and head['title'] == '':\n            raise ErasedReference(document.ref)\n", "")],
         "publication: an erasure is never undone", [L + "test_an_erased_document_leaves_no_keyword_row_no_cas_file_and_no_raw_page"]),
        ("U4", pub, [("            return Outcome(document.ref, 'unchanged', int(head['publication_version']))\n", "            pass\n")],
         "publication: an identical head is a no-op", [L + "test_a_repeat_is_a_no_op_and_a_new_version_is_the_only_one_searched",
                                                       L + "test_100_concurrent_publications_of_one_document_are_one_publication"]),
        ("U5", pub, [("        if missing:\n            raise TargetsChanged", "        if False:\n            raise TargetsChanged")],
         "publication: the plan's vectors must cover this transaction's targets",
         [L + "test_vectors_planned_before_a_generation_was_created_are_refused_and_the_pipeline_plans_again",
          L + "test_vectors_planned_before_a_flip_never_land_in_the_retired_generation"]),
        ("U6", pub, [("        _check_specs(tx, deployment_id, targets, parsed.spec)\n", "")],
         "publication: a target with another chunker is refused", [L + "test_a_target_generation_with_another_chunker_is_refused"]),
        ("U7", pub, [("            head = _head(tx, deployment_id, document.ref)      # a concurrent first publication committed it\n",
                      "            pass\n")],
         "publication: a concurrent first publication is compared, not repeated",
         [L + "test_100_concurrent_publications_of_one_document_are_one_publication"]),
        ("U8", pub, [("                        self._tx(lambda tx: self.cas_writer.discard(tx, created))\n", "                        pass\n")],
         "publication: a failed write discards the CAS file and the vector blobs it created",
         [L + "test_a_crash_inside_the_write_leaves_nothing_and_the_retry_publishes_once",
          L + "test_a_failed_write_discards_the_vector_blobs_it_created"]),
        ("U9", pub, [("    reembedding.write_targets(tx, deployment_id)         # the same lock order as publish (pointer, then head)\n", ""),
                     ("    if head['tombstoned']:\n        return Outcome(item.ref, 'unchanged'", "    if False:\n        return Outcome(item.ref, 'unchanged'")],
         "publication: a tombstone is applied once", [L + "test_a_tombstone_hides_and_a_restore_publishes_again"]),
        # the CAS writer
        ("B1", cas, [("        if not self._intact(path, digest):\n", "        if not path.exists():\n")],
         "blobstore: a torn or foreign file is replaced", [L + "test_the_cas_writer_replaces_a_torn_file_under_the_erasure_lock"]),
        ("B2", cas, [("        tx.execute(LOCK_SQL, (cas_lock_key(digest),)).fetchone()\n        created = False\n", "        created = False\n")],
         "blobstore: the erasure path's per-digest lock", [L + "test_the_cas_writer_replaces_a_torn_file_under_the_erasure_lock"]),
        ("B3", cas, [("                os.unlink(self.root / name)\n", "                pass\n")],
         "scrub: an old legacy flat orphan is removed (review B2)",
         [L + "test_each_cycle_scrubs_an_old_legacy_flat_orphan_and_never_a_sharded_one",
          L + "test_the_scrub_keeps_committed_files_and_skips_a_digest_whose_lock_is_held"]),
        ("B9", cas, [("        for entry in _scandir(self.root):          # the flat root only: `sha256` is a directory, never a candidate\n",
                      "        for entry in _iter_cas_entries(self.root):\n"),
                     ("                os.unlink(self.root / name)\n",
                      "                [os.unlink(p) for p in cas_locations(self.root, name) if p.exists()] or os.unlink(self.root / name)\n")],
         "scrub: never the sharded tree (DD-1 round 2, B1: an orphan there goes only through the governed reclaim)",
         [L + "test_each_cycle_scrubs_an_old_legacy_flat_orphan_and_never_a_sharded_one",
          L + "test_the_scrub_keeps_committed_files_and_skips_a_digest_whose_lock_is_held"]),
        ("B7", cas, [("        candidates.sort()\n", "        candidates.sort()\n        candidates = candidates[:limit]\n")],
         "scrub: committed files never use up the bound (E558 review 1, blocker 1)",
         [L + "test_the_scrub_reaches_an_orphan_behind_more_committed_files_than_its_bound"]),
        ("B8", cas, [("                if age >= temporary_age:\n", "                if age >= min_age:\n")],
         "scrub: a temporary file is removed only after a day",
         [L + "test_the_scrub_keeps_committed_files_and_skips_a_digest_whose_lock_is_held"]),
        ("V4", "foundation/postgres/reembedding.py",
         [("        require_cas_blobs(blobs, cas_writer)  # the same CAS root as the pipeline's: where erasure and the scrub act\n", "")],
         "vector blobs: the catch-up accepts only the CAS-rooted store (E558 review 2)",
         [L + "test_the_catch_up_refuses_a_blob_store_outside_the_cas_root"]),
        ("MA", cas, [("            if tx.execute(COMMITTED_SQL, (name,)).fetchone() is not None:     # committed since the batch read\n",
                      "            if False:\n")],
         "scrub: a row committed after the batch read keeps its file (checked again under the lock)",
         [L + "test_a_row_committed_between_the_batch_read_and_the_lock_keeps_its_file"]),
        ("MD", cas, [("            except FileNotFoundError:\n                continue                               # removed between the listing and the stat (a discard, an erasure)\n",
                      "            except OSError as error:\n                raise error\n")],
         "scrub: a file that vanishes while it is listed is skipped", [T + "ScrubScan.test_a_file_that_vanishes_before_its_stat_is_skipped"]),
        ("V5", "foundation/postgres/reembedding.py",
         [("    if type(blobs) is not CasBlobs or blobs.__dict__.get('_root') != root or Path(blobs.directory).resolve() != root:\n",
           "    if type(blobs) is not CasBlobs:\n")],
         "vector blobs: the store's root is the CasWriter's resolved root, not only its type (E573)",
         [L + "test_the_catch_up_refuses_a_blob_store_outside_the_cas_root", L + "test_vector_blobs_must_live_in_the_cas_root"]),
        ("VR", "foundation/postgres/reembedding.py",
         [("blobs.__dict__.get('_root') != root or ", "")],
         "vector blobs: the bound root clause alone (the E573 review's mutant MA)",
         [L + "test_the_catch_up_refuses_a_blob_store_outside_the_cas_root"]),
        ("V6", "foundation/postgres/reembedding.py", [("        return cas_files.cas_path(self._root, digest)\n", "        return cas_files.cas_path(self.directory, digest)\n")],
         "vector blobs: writes go to the bound root whatever `directory` says later (E573, N3)",
         [L + "test_a_blob_store_moved_after_construction_still_writes_into_the_cas_root"]),
        ("OM3", cas, [("        candidates = sorted(c for c in candidates if isinstance(c, str) and DIGEST_PATTERN.fullmatch(c) is not None)\n",
                       "        candidates = sorted(candidates)\n")],
         "scrub: caller-supplied candidates are digests only",
         [L + "test_the_scrub_ignores_caller_candidates_that_are_not_digests"]),
        ("V1", pub, [("        reembedding.require_cas_blobs(blobs, cas_writer)\n", "")],
         "vector blobs: stored in the CAS root, where the erasure executor and the scrub act",
         [L + "test_vector_blobs_must_live_in_the_cas_root"]),
        ("V2", pub, [(" + tuple(getattr(error, 'relaybrain_created_blobs', ())):\n", ":\n")],
         "vector blobs: a failed write discards the blobs it created",
         [L + "test_a_failed_write_discards_the_vector_blobs_it_created"]),
        ("V3", "foundation/postgres/reembedding.py",
         [("                tx.execute(BLOB_LOCK_SQL, (cas_lock_key(digest),)).fetchone()\n", "")],
         "vector blobs: the blob write holds the per-digest lock to its COMMIT",
         [L + "test_a_scrub_between_the_blob_write_and_the_commit_removes_nothing_the_commit_needs"]),
        ("B4", cas, [("            if tx.execute(TRY_LOCK_SQL, (cas_lock_key(name),)).fetchone()['locked'] is not True:\n", "            if False:\n")],
         "scrub: a digest whose lock is held (a write in flight) is skipped",
         [L + "test_the_scrub_keeps_committed_files_and_skips_a_digest_whose_lock_is_held"]),
        ("B5", cas, [("            if age >= min_age:\n                candidates.append(name)\n", "            candidates.append(name)\n")],
         "scrub: only files older than any write transaction",
         [L + "test_each_cycle_scrubs_an_old_legacy_flat_orphan_and_never_a_sharded_one"]),
        ("B6", ing, [("        self.scrub()\n        seen, enqueued = self.poll()", "        seen, enqueued = self.poll()")],
         "worker: every cycle scrubs", [L + "test_each_cycle_scrubs_an_old_legacy_flat_orphan_and_never_a_sharded_one"]),
        # the connectors
        ("K1", con, [("    if parts.scheme == 'http' and not _loopback(parts.hostname):\n        raise ConnectorError('plain http only to a loopback host')\n", "")],
         "connector: plain http only to a loopback host", [C + "Transport.test_plain_http_only_to_a_loopback_host"]),
        ("K2", con, [("urllib.request.build_opener(_NoRedirect(), ", "urllib.request.build_opener(")],
         "connector: no redirect followed", [C + "Transport.test_a_redirect_is_refused_and_never_followed"]),
        ("K3", con, [("    if row.get('visibility', 'default') not in policy.shared_visibilities or project is None or \\\n",
                      "    if project is None or \\\n")],
         "connector: only shared visibilities", [C + "Mapping.test_reports_that_are_not_shared_are_withdrawn"]),
        ("K4", con, [("    if project is None or _carries_marker(row, policy.private_markers, credential):\n        return Tombstone(ref, 'withdrawn')\n    title = str(row.get('title') or '').strip()[:1024] or ref\n    return Document(ref, project.compartment, title, CATEGORIES[TASK_KIND]",
                      "    if project is None:\n        return Tombstone(ref, 'withdrawn')\n    title = str(row.get('title') or '').strip()[:1024] or ref\n    return Document(ref, project.compartment, title, CATEGORIES[TASK_KIND]")],
         "connector: a private marker withdraws a task", [C + "Mapping.test_a_task_maps_by_project_name_and_renders_its_subtasks"]),
        ("K5", con, [("+ ([credential] if credential else [])", "")],
         "connector: the connector's own credential withdraws an item", [C + "Mapping.test_reports_that_are_not_shared_are_withdrawn"]),
        ("K6", con, [("    if row.get('deleted_at'):\n        return Tombstone(ref, 'deleted')\n", "")],
         "connector: a soft-deleted report is a tombstone", [C + "Mapping.test_archived_and_deleted_reports_are_tombstones"]),
        ("K7", con, [("            offset = (offset + same) if instant == last else same\n", "            offset = same\n")],
         "connector: the keyset offset accumulates within one instant",
         [C + "Polling.test_every_report_is_listed_once_across_pages_with_many_equal_instants"]),
        ("K8", con, [("        since = None if watermark is None else _instant(watermark) - self.overlap\n        changes, newest = [], None\n",
                      "        since = None if watermark is None else _instant(watermark)\n        changes, newest = [], None\n")],
         "connector: the overlap window", [C + "Polling.test_a_second_poll_lists_only_the_overlap_window"]),
        ("K9", con, [("        except Exception:\n            token = None            # nothing of the resolver's failure is kept: it may quote the secret\n",
                      "        except Exception as error:\n            raise ConnectorError('credential unavailable') from error\n")],
         "connector: no resolver text survives", [C + "Transport.test_a_resolver_failure_keeps_nothing_of_its_text"]),
        ("K10", con, [("            if not isinstance(row, dict) or _id(row.get('id')) != item:\n                raise ConnectorError('response shape')\n            return report_item",
                       "            if not isinstance(row, dict):\n                raise ConnectorError('response shape')\n            return report_item")],
         "connector: a single read is the item asked for", [C + "Polling.test_a_row_that_is_not_the_one_asked_for_is_refused"]),
        ("K11", con, [("        if self._last is not None and self.pause:\n", "        if False:\n")],
         "connector: requests are paced", [C + "Transport.test_requests_are_paced"]),
        # the worker and the queue
        ("I1", ing, [("self.lease_seconds, limit, kind_prefix=prefix)", "self.lease_seconds, limit, kind_prefix=None)")],
         "worker: a worker claims only its own deployment's jobs", [L + "test_a_worker_claims_only_its_own_deployments_jobs"]),
        # the reserved version 17 (the registry and the ledger may skip exactly a reserved version)
        ("M1", "foundation/postgres/migration_runner.py",
         [('    if set(versions) & set(reserved):\n        raise MigrationRefused("a reserved version is registered: release its reservation in the same change")\n', "")],
         "runner: a reserved version cannot also be registered", [M + "LedgerChecks.test_a_gap_is_allowed_only_at_a_reserved_version"]),
        ("M2", "foundation/postgres/migration_runner.py",
         [("    if sorted(versions) != [v for v in sorted(registry) if v <= max(versions, default=0)]:\n",
           "    if sorted(versions) != sorted(versions):\n")],
         "runner: a ledger gap below the applied head is refused", [M + "LedgerChecks.test_a_gap_is_allowed_only_at_a_reserved_version",
                                                                   M + "LedgerChecks.test_a_ledger_gap_is_refused"]),
        ("M3", "foundation/postgres/migration_runner.py", [("    return [v for v in range(1, top + 1) if v not in reserved]\n",
                                                            "    return [v for v in range(1, top + 1)]\n")],
         "runner: the registry may skip exactly the reserved versions", [M + "LedgerChecks.test_a_gap_is_allowed_only_at_a_reserved_version"]),
        ("I2", job, [('OUTBOX_ONCE_SQL = "INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,%s) ON CONFLICT (id) DO NOTHING RETURNING id"',
                      'OUTBOX_ONCE_SQL = "INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,%s) RETURNING id"')],
         "queue: one change is one outbox row", [L + "test_one_change_enqueued_100_times_is_one_job"]),
        ("I3", ing, [("    base = '\\x00'.join((ID_NAMESPACE, deployment_id, change.kind, change.id, change.marker))",
                      "    base = '\\x00'.join((ID_NAMESPACE, change.kind, change.id, change.marker))")],
         "queue: the ids bind the deployment", [C + "Polling.test_one_change_names_one_outbox_row"]),
        # the keyword driver reads the chunk rows
        ("D1", lex, [("refs=merge([enc.ref(row[0]) for row in rows],[enc.ref(row[0]) for row in chunk_rows],limit)",
                      "refs=merge([enc.ref(row[0]) for row in rows],[],limit)")],
         "driver: the chunk keyword rows are searched", [L + "test_the_lexical_driver_finds_chunk_rows_in_capability_mode"]),
    ]
    sql = [
        ("S1", [("WHERE l.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'",
                 "WHERE l.deployment_id=p_deployment AND c.state='active'")],
         "chunk search: the tombstone predicate", [L + "test_a_tombstone_hides_and_a_restore_publishes_again"]),
        ("S2", [("WHERE l.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'",
                 "WHERE l.deployment_id=p_deployment AND NOT h.tombstoned")],
         "chunk search: the Compartment state", [L + "test_a_disabled_compartment_hides_what_it_published"]),
        ("S3", [("  AND h.compartment_id=ANY(p_compartments::uuid[]) AND h.kind=ANY(p_kinds::text[])",
                 "  AND h.kind=ANY(p_kinds::text[])")],
         "chunk search: the scope", [L + "test_a_document_is_published_with_every_stage_in_one_transaction"]),
        ("S4", [("  AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256\n JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id\n CROSS JOIN websearch_to_tsquery('simple'::regconfig,p_query) query\n WHERE l.deployment_id",
                 "\n JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id\n CROSS JOIN websearch_to_tsquery('simple'::regconfig,p_query) query\n WHERE l.deployment_id")],
         "chunk search: the current revision only", [L + "test_a_repeat_is_a_no_op_and_a_new_version_is_the_only_one_searched"]),
        ("S5", [(" RAISE EXCEPTION 'lexical chunks are immutable' USING ERRCODE='23514';", " RETURN COALESCE(NEW, OLD);")],
         "keyword rows: immutable", [L + "test_the_ingest_login_cannot_delete_keyword_rows_or_change_a_heads_identity"]),
        ("S6", [("  AND c.stable_id=p_stable_id AND c.state='active' $f$;", "  AND c.stable_id=p_stable_id $f$;")],
         "ingest compartment: only an active one", [L + "test_a_document_without_an_active_project_compartment_writes_nothing"]),
        ("S7", [("  RAISE EXCEPTION 'an erased reference is never published again' USING ERRCODE='23514';", "  NULL;")],
         "erased head: never updated again by any role", [L + "test_an_erased_document_leaves_no_keyword_row_no_cas_file_and_no_raw_page"]),
        # the list of affected tables (E584): 0017's note tables kept, the chunk keyword rows after them
        ("S8", [("\n  'rb_notes.links','rb_notes.notes','rb_content.revisions',", "\n  'rb_content.revisions',")],
         "affected tables: 0017's note tables stay in the list (as 0022 defines it)", [L + "test_the_erasure_path_at_0018_is_0017s_with_the_chunk_keyword_rows_after_it"]),
        ("S9", [("'rb_publication.heads',\n  'rb_lexical.lexical_chunks','rb_documents.documents']::regclass[]",
                 "'rb_publication.heads',\n  'rb_documents.documents']::regclass[]")],
         "affected tables: the chunk keyword rows are compacted", [L + "test_the_erasure_path_at_0018_is_0017s_with_the_chunk_keyword_rows_after_it",
                                                                    L + "test_an_erased_document_leaves_no_keyword_row_no_cas_file_and_no_raw_page"]),
    ]
    return py, sql


RESULT = re.compile(r"^(?:FAIL|ERROR): (\w+) \(([\w.]+)\)", re.M)


def run_modules(extra_env=None):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join((str(ROOT / "src"), str(ROOT / "tests"))))
    env.pop("RB_TEST_SQL_MUTANT", None)
    env.update(extra_env or {})
    proc = subprocess.run([sys.executable, "-m", "unittest", "-v", *MODULES], cwd=ROOT, env=env, capture_output=True, text=True,
                          timeout=2400, stdin=subprocess.DEVNULL)
    red = set()
    for name, where in RESULT.findall(proc.stderr):
        dotted = where if where.endswith("." + name) else where + "." + name
        red.add(dotted[len("tests."):] if dotted.startswith("tests.") else dotted)
    skipped = len(re.findall(r"\.\.\. skipped", proc.stderr))
    return proc.returncode, red, skipped, proc.stderr


def verdict(entry, code, red, expected, restored, compiled=True):
    missing = [t for t in expected if t not in red]
    ok = compiled and code != 0 and not missing and restored
    entry.update({"compiles": compiled, "exit": code, "red": len(red), "expected_red_missing": missing,
                  "also_red": sorted(red - set(expected)), "verdict": "red" if ok else "NOT RED"})
    return ok


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--only")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    py, sql = mutants()
    if args.list:
        for m in py:
            print(m[0], m[1], m[3])
        for m in sql:
            print(m[0], "0018_lexical_chunks.sql", m[2])
        return 0
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is not set: refusing (the live tests would skip and prove nothing)")
        return 2
    only = set(args.only.split(",")) if args.only else None
    report = {"control": None, "mutants": []}
    code, red, skipped, log = run_modules()
    report["control"] = {"exit": code, "red": sorted(red), "skipped": skipped}
    if code != 0 or red or skipped:
        print(log[-4000:])
        print(json.dumps(report, indent=1))
        print("CONTROL NOT GREEN (or a test skipped): refusing to run mutants")
        return 1
    passed = True
    for mid, fname, edits, guard, expected in py:
        if only and mid not in only:
            continue
        path = PKG / fname
        original = path.read_bytes()
        before = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        entry = {"id": mid, "file": fname, "guard": guard, "edits": len(edits)}
        if any(text.count(old) != 1 for old, _ in edits):
            entry.update({"error": "anchor not found exactly once", "verdict": "NOT RED"})
            report["mutants"].append(entry)
            print(json.dumps(entry), flush=True)
            passed = False
            continue
        mutated = text
        for old, new in edits:
            mutated = mutated.replace(old, new)
        try:
            path.write_bytes(mutated.encode("utf-8"))
            compiled = subprocess.run([sys.executable, "-c", "import ast,sys; ast.parse(open(sys.argv[1], encoding='utf-8').read())",
                                       str(path)], capture_output=True).returncode == 0
            code, red, skipped, log = run_modules()
        finally:
            path.write_bytes(original)
        restored = hashlib.sha256(path.read_bytes()).hexdigest() == before
        entry["restored_sha256"] = before if restored else "MISMATCH"
        passed &= verdict(entry, code, red, expected, restored, compiled)
        report["mutants"].append(entry)
        print(json.dumps(entry), flush=True)
    migration_before = hashlib.sha256(MIGRATION.read_bytes()).hexdigest()
    for mid, edits, guard, expected in sql:
        if only and mid not in only:
            continue
        source = DOCUMENTS if mid in ("S8", "S9") else MIGRATION
        entry = {"id": mid, "file": source.name, "guard": guard, "edits": len(edits)}
        try:
            statement = sql_mutant.mutate_anchors(source, edits)
        except ValueError as error:
            entry.update({"error": str(error), "verdict": "NOT RED"})
            report["mutants"].append(entry)
            print(json.dumps(entry), flush=True)
            passed = False
            continue
        with tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False, encoding="utf-8") as handle:
            handle.write(statement)
            mutant_path = handle.name
        try:
            code, red, skipped, log = run_modules({"RB_TEST_SQL_MUTANT": mutant_path})
        finally:
            os.unlink(mutant_path)
        restored = hashlib.sha256(MIGRATION.read_bytes()).hexdigest() == migration_before
        entry["restored_sha256"] = migration_before if restored else "MISMATCH"
        passed &= verdict(entry, code, red, expected, restored)
        report["mutants"].append(entry)
        print(json.dumps(entry), flush=True)
    print(json.dumps({"control": report["control"], "mutants": len(report["mutants"]),
                      "red": sum(1 for m in report["mutants"] if m.get("verdict") == "red")}, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
