#!/usr/bin/env python3
"""Mutation drill for slice N2b: tombstone/ACL inheritance per reader path, and the erasure path of migration 0014.

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 with pgvector >= 0.8.0 (the tests create and drop their
own databases and roles). Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/erasure_mutation_proof.py [MUTANT_ID ...]

The unmutated live suites (tests/test_inheritance_live.py, tests/test_erasure_live.py) must be green first
(control), with no test skipped. Each mutant then removes one guard (from a reader path, the executor or the
REGISTERED erasure path), the suite that proves that guard runs once, every expected test must be FAIL or ERROR, and
every mutated file is restored byte-for-byte (sha256 checked, in a finally block) before the next mutant. Exit 0 only
when the control is green, every mutant is red on its expected tests and every file is back to its original bytes.
The parser reads the per-test lines and the failure summary, so a failing subTest is seen (the N1 lesson,
docs/migration-runner.md).

Registered migrations are never edited (their sha256 is pinned; the runner refuses changed bytes). A mutant of the
erasure path (the X mutants) or of the bound vector search of 0016 (the V mutants: the vector driver's capability mode,
the production path) is the mutated function's definition, written as CREATE OR REPLACE FUNCTION into a temporary file
named in RB_TEST_SQL_MUTANT (scripts/sql_mutant.py); tests/support/pg_live.OperatorDatabase applies it to the suite's
disposable database after the runner built and verified it. Every registered migration is hashed before and after
every mutant.

The erasure path is 0014's functions as later registered migrations left them: 0017_notes replaces rb_erasure.run_step,
close and deletes_xid (the step 'notes'). An X mutant therefore names no file: each anchor is found among the LATEST
registered definition of every function (sql_mutant.mutate_latest), so it is built from the function the database
runs, and an anchor that is left only in a replaced definition stops the proof. Every SQL source, including the V
and S mutants', is checked again with sql_mutant.require_latest (the proof fails if a mutant's function is not the one
the last registered migration that defines it installs), and the report names each mutant's function and source
file and the first line of the failure of every expected red test, so the reason it went red can be read.

The S mutants remove a predicate from rb_lexical.search_refs, the capability-mode lexical reader of the REGISTERED
migration 0008, which is never edited: the proof writes the 0008 definition, mutated, as CREATE OR REPLACE FUNCTION
into a temporary file and names it in RB_TEST_SEARCH_REFS_MUTANT for that one suite run; the suite applies it to its
disposable database only. 0008's bytes are checked unchanged after every mutant.

The erasure suite's prepared-transaction and replication-slot tests skip on a server without
max_prepared_transactions > 0 and wal_level=logical; the control refuses a run where any test skipped.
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
PG = ROOT / "src" / "relaybrain" / "foundation" / "postgres"
LEXICAL, VECTOR, FINAL, NATIVE, ERASURE = (PG / "lexical.py", PG / "vector_search.py", PG / "final_access.py", PG / "native.py",
                                           PG / "erasure.py")
# The erasure path: an edits key, not a file. Its anchors are located among the latest registered definitions (0014's
# functions, and those of them a later migration replaced, from that migration); mutated only in the disposable database.
ERASURE_SQL = "erasure path"
VECTOR_0016 = PG / "sql" / "0040_vector_search_hnsw_stability.sql"   # the bound vector search (rb_model.search_projections), likewise
VECTOR_FUNCTION = "rb_model.search_projections"
SQL_MUTANT_ENV = "RB_TEST_SQL_MUTANT"
SQL_KEYS = (ERASURE_SQL, VECTOR_0016)
SQL_FILES = tuple(sql_mutant.registered())             # hashed before and after every mutant
LEXICAL_0008 = PG / "sql" / "0008_lexical_capability.sql"
SEARCH_REFS = "search_refs"     # edits key: rb_lexical.search_refs replaced in the disposable database, 0008 untouched
SEARCH_REFS_ENV = "RB_TEST_SEARCH_REFS_MUTANT"
INHERIT, ERASE = "test_inheritance_live.py", "test_erasure_live.py"
I = "test_inheritance_live.InheritanceLive."
E = "test_erasure_live.ErasureLive."
CONTROL_TESTS = {INHERIT: 18, ERASE: 18}

LEX_WHERE = "WHERE e.deployment_id=%s AND NOT h.tombstoned AND c.state='active'"
VEC_TOMBSTONE = "AND NOT h.tombstoned AND h.compartment_id IN (SELECT id FROM scope)"   # count and exact statements
VEC_LIVE = "coalesce(NOT h.tombstoned, false) AS live"                                  # index statement
VEC_IN_SCOPE = "coalesce(h.compartment_id IN (SELECT id FROM scope), false) AS in_scope"
VEC_STATE = " AND c.state='active'"                                                     # the scope CTE of all three
VEC_VERSION_AUTH = " AND r.publication_version=h.publication_version AND r.content_sha256=h.content_sha256"
VEC_VERSION_INDEX = " AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256),"
GET_HEAD = 'if row is None or row["tombstoned"] or row["state"]!="active": return None'
GET_SCOPE = 'if (head is None or head.compartment not in scope.compartment_ids or head.kind not in f["kinds"]'
REVISION_GUARD = (" IF TG_OP='DELETE' AND rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) THEN RETURN OLD; END IF;\n"
                  " RAISE EXCEPTION 'revisions are append only'")
INSERT_GUARD = ("   WHERE q.deployment_id=NEW.deployment_id AND q.ref=v_ref AND q.closed_at IS NULL) THEN\n"
                "  RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';\n")
STEP_IDEMPOTENT = (" SELECT affected INTO done FROM rb_erasure.steps WHERE deployment_id=p_deployment AND request_id=p_request AND step=p_step;\n"
                   " IF FOUND THEN RETURN done; END IF;\n")
STEP_ORDER = " PERFORM rb_erasure.require_previous(p_deployment, p_request, p_step);\n"
COMPACTION_CHECK = "  IF NOT (m.filenodes ? k) OR pg_relation_filenode(k::oid)::text = m.filenodes->>k THEN"
MARK_CHECK = (" IF jsonb_array_length(b)>0 THEN\n  RAISE EXCEPTION 'compaction refused: % snapshot(s) or transaction(s) older than the"
              " erasure deletes (xid %) are open: %',")
MARK_REQUIRED = " IF NOT FOUND THEN\n  RAISE EXCEPTION 'compaction refused: no horizon check passed before the rewrite'"
DELETES_XID = "THEN max((s.detail->>'xid')::xid8) END"
BLOCK_XID = "\n     OR (t.running AND s.backend_xid IS NOT NULL AND age(s.backend_xid)>=t.a)"
BLOCK_PREPARED = "WHERE t.running AND age(p.transaction)>=t.a)"
RUNNING_GATE = "pg_snapshot_xmin(pg_current_snapshot())<=p_xid AS running"
RECHECK = (" IF jsonb_array_length(b)>0 THEN\n  RAISE EXCEPTION 'compaction refused: % snapshot(s) or transaction(s) older than the"
           " erasure deletes are open after the rewrite: %',")
STATISTICS_FILES = "  IF pg_relation_filenode(k::oid)::text = v THEN\n   RAISE EXCEPTION 'statistics catalog file"
BLOCK_SLOTS = "WHERE (r.xmin IS NOT NULL AND age(r.xmin)>=t.a) OR (r.catalog_xmin IS NOT NULL AND age(r.catalog_xmin)>=t.a)),"
STATISTICS_PHASE = " IF v_xid IS NULL THEN RAISE EXCEPTION 'erasure horizon before the deletes'"
HEAD_LOCK = " PERFORM 1 FROM rb_publication.heads h WHERE h.deployment_id=NEW.deployment_id AND h.ref=v_ref FOR KEY SHARE;\n"
PLAN_COMPLETE = (" PERFORM rb_erasure.require_previous(p_deployment, p_request, p_step);\n"
                 " PERFORM rb_erasure.require_plan_complete(p_deployment, q.ref, q.plan);\n")
WAIT_DEADLINE = "            if self._clock() >= deadline:\n                raise ErasureRefused(_horizon_refusal("
REWRITE = 'cursor.execute("VACUUM (FULL, ANALYZE) " + table)'
SR_WHERE = "WHERE e.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'"
CLOSE_CHECK = " IF left_over IS NOT NULL THEN RAISE"
CAS_SERVER_CHECK = " SELECT d INTO bad FROM unnest(p_erased) d WHERE rb_erasure.digest_referenced(p_deployment, q.ref, d) LIMIT 1;\n"
CAS_CLIENT = "erased = sorted(_digest(d) for d, referenced in candidates if not referenced)"
# The head step of run_step as 0017 extends it: a title is redacted where it is not empty (or a note head's category).
HEAD_REDACTION = "WHERE deployment_id=p_deployment AND ref=q.ref AND tombstoned\n   AND (title<>'' OR ("

# (id, guard removed, {file: ((anchor, replacement), ...)}, suite, expected red tests)
MUTANTS = (
    ("L1", "lexical driver: the tombstone predicate", {LEXICAL: ((LEX_WHERE, "WHERE e.deployment_id=%s AND c.state='active'"),)},
     INHERIT, {I + "test_lexical_tombstoned_head_hides_every_revision"}),
    ("L2", "lexical driver: the Compartment state check", {LEXICAL: ((LEX_WHERE, "WHERE e.deployment_id=%s AND NOT h.tombstoned"),)},
     INHERIT, {I + "test_lexical_disabled_compartment_hides_its_rows"}),
    ("L3", "lexical driver: the scope", {LEXICAL: (("AND h.compartment_id=ANY(%s::uuid[]) AND", "AND (h.compartment_id=ANY(%s::uuid[]) OR true) AND"),)},
     INHERIT, {I + "test_lexical_moved_head_hides_rows_outside_the_scope"}),
    ("L4", "lexical driver: the current version and hash match",
     {LEXICAL: (("\n  AND h.publication_version=e.publication_version AND h.content_sha256=e.content_sha256", ""),)},
     INHERIT, {I + "test_lexical_stale_revision_is_unreadable"}),
    ("S1", "lexical capability (rb_lexical.search_refs): the tombstone predicate",
     {SEARCH_REFS: ((SR_WHERE, "WHERE e.deployment_id=p_deployment AND c.state='active'"),)},
     INHERIT, {I + "test_capability_lexical_tombstoned_head_hides_every_revision"}),
    ("S2", "lexical capability (rb_lexical.search_refs): the Compartment state check",
     {SEARCH_REFS: ((SR_WHERE, "WHERE e.deployment_id=p_deployment AND NOT h.tombstoned"),)},
     INHERIT, {I + "test_capability_lexical_disabled_compartment_hides_its_rows"}),
    ("S3", "lexical capability (rb_lexical.search_refs): the scope",
     {SEARCH_REFS: (("AND h.compartment_id=ANY(p_compartments::uuid[]) AND", "AND (h.compartment_id=ANY(p_compartments::uuid[]) OR true) AND"),)},
     INHERIT, {I + "test_capability_lexical_moved_head_hides_rows_outside_the_scope"}),
    ("S4", "lexical capability (rb_lexical.search_refs): the current version and hash match",
     {SEARCH_REFS: (("\n  AND h.publication_version=e.publication_version AND h.content_sha256=e.content_sha256", ""),)},
     INHERIT, {I + "test_capability_lexical_stale_revision_is_unreadable"}),
    ("V1", "vector search (rb_model.search_projections): the tombstone predicate, both paths",
     {VECTOR_0016: ((VEC_TOMBSTONE, VEC_TOMBSTONE.replace("NOT h.tombstoned AND ", ""), 2), (VEC_LIVE, "true AS live", 1))},
     INHERIT, {I + "test_vector_tombstoned_head_hides_every_revision"}),
    ("V2", "vector search (rb_model.search_projections): the Compartment state check", {VECTOR_0016: ((VEC_STATE, "", 3),)},
     INHERIT, {I + "test_vector_disabled_compartment_hides_its_rows"}),
    ("V3", "vector search (rb_model.search_projections): the current version and hash match, both paths",
     {VECTOR_0016: ((VEC_VERSION_AUTH, " AND true", 2), (VEC_VERSION_INDEX, " AND true),", 1))},
     INHERIT, {I + "test_vector_stale_revision_is_unreadable"}),
    ("V4", "vector search (rb_model.search_projections): the scope, both paths",
     {VECTOR_0016: ((VEC_TOMBSTONE, VEC_TOMBSTONE.replace("h.compartment_id IN (SELECT id FROM scope)", "true"), 2),
                    (VEC_IN_SCOPE, "true AS in_scope", 1))},
     INHERIT, {I + "test_vector_moved_head_hides_rows_outside_the_scope"}),
    ("G1", "get: the tombstone check", {FINAL: ((GET_HEAD, GET_HEAD.replace(' or row["tombstoned"]', "")),)},
     INHERIT, {I + "test_get_tombstoned_head_is_refused"}),
    ("G2", "get: the Compartment state check", {FINAL: ((GET_HEAD, GET_HEAD.replace(' or row["state"]!="active"', "")),)},
     INHERIT, {I + "test_get_disabled_compartment_is_refused"}),
    ("G3", "get: the scope", {NATIVE: ((GET_SCOPE, GET_SCOPE.replace(" or head.compartment not in scope.compartment_ids", "")),)},
     INHERIT, {I + "test_get_moved_head_is_refused"}),
    ("X1", "executor: compaction rewrites (plain VACUUM instead of VACUUM FULL)",
     {ERASURE: ((REWRITE, 'cursor.execute("VACUUM (ANALYZE) " + table)'),)},
     ERASE, {E + "test_erasure_drill_absence_on_every_reader_and_anchor", E + "test_a_crash_at_every_step_resumes_to_the_same_receipt"}),
    ("X2", "erasure path: record_compaction verifies the rewrite", {ERASURE_SQL: ((COMPACTION_CHECK, "  IF false THEN"),)},
     ERASE, {E + "test_vacuum_alone_leaves_page_residue_and_compaction_is_verified"}),
    ("X3", "erasure path: the revision delete guard (any DELETE allowed)",
     {ERASURE_SQL: ((REVISION_GUARD, REVISION_GUARD.replace(" AND rb_erasure.covers_ref(OLD.deployment_id, OLD.ref)", "")),)},
     ERASE, {E + "test_delete_refusing_triggers_stay_for_every_other_path"}),
    ("X4", "erasure path: no new rows while a request is open", {ERASURE_SQL: ((INSERT_GUARD, INSERT_GUARD.replace(
        "  RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';\n", "  NULL;\n")),)},
     ERASE, {E + "test_delete_refusing_triggers_stay_for_every_other_path"}),
    ("X5", "erasure path: close verifies absence", {ERASURE_SQL: ((CLOSE_CHECK, " IF false THEN RAISE"),)},
     ERASE, {E + "test_close_refuses_while_rows_remain"}),
    ("X6", "executor: shared CAS bytes are kept (server check left in place)",
     {ERASURE: ((CAS_CLIENT, CAS_CLIENT.replace("if not referenced", "if True")),)},
     ERASE, {E + "test_erasing_a_document_that_shares_its_bytes_keeps_the_other_documents_bytes"}),
    ("X7", "executor and erasure path: shared CAS bytes are kept (both checks removed)",
     {ERASURE: ((CAS_CLIENT, CAS_CLIENT.replace("if not referenced", "if True")),),
      ERASURE_SQL: ((CAS_SERVER_CHECK, " bad := NULL;\n"),)},
     ERASE, {E + "test_erasing_a_document_that_shares_its_bytes_keeps_the_other_documents_bytes"}),
    ("X8", "erasure path: a recorded step is not run twice", {ERASURE_SQL: ((STEP_IDEMPOTENT, STEP_IDEMPOTENT.split("\n")[0] + "\n"),)},
     ERASE, {E + "test_delete_refusing_triggers_stay_for_every_other_path"}),
    ("X9", "erasure path: steps run in order", {ERASURE_SQL: ((STEP_ORDER, ""),)},
     ERASE, {E + "test_delete_refusing_triggers_stay_for_every_other_path"}),
    ("X10", "erasure path: the head's title is redacted", {ERASURE_SQL: ((HEAD_REDACTION, HEAD_REDACTION.replace("title<>''", "false")),)},
     ERASE, {E + "test_erasure_drill_absence_on_every_reader_and_anchor"}),
    ("X11", "erasure path: mark_horizon refuses while an older snapshot is open", {ERASURE_SQL: ((MARK_CHECK, MARK_CHECK.replace(
        "IF jsonb_array_length(b)>0 THEN", "IF false THEN")),)},
     ERASE, {E + "test_an_older_snapshot_refuses_compaction_until_it_ends"}),
    ("X12", "erasure path: record_compaction requires a rewrite AFTER the horizon mark (not just after the deletes)",
     {ERASURE_SQL: ((COMPACTION_CHECK, "  IF NOT (m.filenodes ? k) OR pg_relation_filenode(k::oid)::text = v THEN"),)},
     ERASE, {E + "test_an_older_snapshot_refuses_compaction_until_it_ends"}),
    ("X13", "erasure path: the horizon is the NEWEST delete's xid", {ERASURE_SQL: ((DELETES_XID, DELETES_XID.replace("max(", "min(")),)},
     ERASE, {E + "test_a_snapshot_taken_between_the_deletes_also_refuses_compaction"}),
    ("X14", "executor: the horizon wait is a wait (not one look)", {ERASURE: ((WAIT_DEADLINE, WAIT_DEADLINE.replace(
        "if self._clock() >= deadline:", "if True:")),)},
     ERASE, {E + "test_the_horizon_wait_passes_when_the_older_snapshot_ends_inside_it"}),
    ("X15", "erasure path: the session holding an older xid is named", {ERASURE_SQL: ((BLOCK_XID, ""),)},
     ERASE, {E + "test_an_older_transaction_id_refuses_compaction"}),
    ("X16", "erasure path: the prepared transaction holding the horizon is named", {ERASURE_SQL: ((BLOCK_PREPARED, "WHERE false)"),)},
     ERASE, {E + "test_a_prepared_transaction_refuses_compaction"}),
    ("X17", "erasure path: a replication slot holds the horizon", {ERASURE_SQL: ((BLOCK_SLOTS, "WHERE false),"),)},
     ERASE, {E + "test_a_replication_slot_refuses_compaction"}),
    ("X18", "executor: the compaction regenerates the planner statistics (ANALYZE)",
     {ERASURE: ((REWRITE, 'cursor.execute("VACUUM (FULL) " + table)'),)},
     ERASE, {E + "test_erasure_drill_absence_on_every_reader_and_anchor"}),
    ("X19", "erasure path: after compaction the horizon is the compaction's statistics xid", {ERASURE_SQL: ((STATISTICS_PHASE,
        " v_xid := rb_erasure.deletes_xid(p_deployment, p_request);\n" + STATISTICS_PHASE),)},
     ERASE, {E + "test_the_statistics_rewrite_waits_for_snapshots_older_than_the_compaction"}),
    ("X20", "erasure path: the insert guard takes the head lock before it looks for an open request", {ERASURE_SQL: ((HEAD_LOCK, ""),)},
     ERASE, {E + "test_a_revision_racing_open_is_in_the_plan_or_refused"}),
    ("X21", "erasure path: every database step re-derives the plan and refuses keys outside it",
     {ERASURE_SQL: ((PLAN_COMPLETE, PLAN_COMPLETE.split("\n")[0] + "\n"),)},
     ERASE, {E + "test_a_revision_racing_open_is_in_the_plan_or_refused"}),
    ("X22", "erasure path: record_compaction requires a horizon mark", {ERASURE_SQL: ((MARK_REQUIRED, MARK_REQUIRED.replace(
        "IF NOT FOUND THEN", "IF false THEN")),)},
     ERASE, {E + "test_an_older_snapshot_refuses_compaction_until_it_ends"}),
    ("X23", "erasure path: a running xid of ANY database holds the horizon (this transaction's snapshot xmin)",
     {ERASURE_SQL: ((RUNNING_GATE, "false AS running"),)},
     ERASE, {E + "test_an_older_transaction_id_in_another_database_refuses_compaction",
             E + "test_a_prepared_transaction_in_another_database_refuses_compaction"}),
    ("X24", "erasure path: sessions of EVERY database holding an older xid are named (not only this database's)",
     {ERASURE_SQL: ((BLOCK_XID, BLOCK_XID.replace("(t.running AND ", "(t.running AND s.datid=t.db AND ")),)},
     ERASE, {E + "test_an_older_transaction_id_in_another_database_refuses_compaction"}),
    ("X25", "erasure path: prepared transactions of EVERY database are named (not only this database's)",
     {ERASURE_SQL: ((BLOCK_PREPARED, BLOCK_PREPARED.replace("t.running AND ", "t.running AND p.database=current_database() AND ")),)},
     ERASE, {E + "test_a_prepared_transaction_in_another_database_refuses_compaction"}),
    ("X26", "erasure path: record_compaction checks the horizon again after the rewrite", {ERASURE_SQL: ((RECHECK, RECHECK.replace(
        "IF jsonb_array_length(b)>0 THEN", "IF false THEN")),)},
     ERASE, {E + "test_an_older_transaction_id_in_another_database_refuses_compaction"}),
    ("X27", "erasure path: record_statistics journals only a rewrite AFTER its horizon check", {ERASURE_SQL: ((STATISTICS_FILES,
        STATISTICS_FILES.replace("IF pg_relation_filenode(k::oid)::text = v THEN", "IF false THEN")),)},
     ERASE, {E + "test_the_statistics_rewrite_waits_for_snapshots_older_than_the_compaction"}),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def search_refs_definition():
    """rb_lexical.search_refs as 0008 defines it, as one CREATE OR REPLACE statement (0008 itself is only read)."""
    sql_mutant.require_latest(LEXICAL_0008, "rb_lexical.search_refs")
    text = LEXICAL_0008.read_text("utf-8")
    start = text.index("CREATE FUNCTION rb_lexical.search_refs(")
    end = text.index("END $$;", start) + len("END $$;")
    return "CREATE OR REPLACE FUNCTION" + text[start + len("CREATE FUNCTION"):end] + "\n"


def run_suite(suite, extra_env=None):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    env.pop(SEARCH_REFS_ENV, None)
    env.pop(SQL_MUTANT_ENV, None)
    env.update(extra_env or {})
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", suite, "-v"],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=3600)
    outcomes = {}
    for name, where, status in RESULT_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    for status, name, where in SUMMARY_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status
    return proc.returncode, outcomes, proc.stderr + proc.stdout


def failure_reasons(log):
    """{test key: the exception line of its last traceback} for every FAIL/ERROR block of a unittest log."""
    reasons = {}
    for block in re.split(r"^=+$", log, flags=re.M):
        match = SUMMARY_LINE.search(block)
        if match is None or not block.lstrip().startswith(("FAIL:", "ERROR:")):
            continue
        status, name, where = match.groups()
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        lines = block.split("\n")
        starts = [i for i, line in enumerate(lines) if line.startswith("Traceback (most recent call last):")]
        line = next((l for l in lines[starts[-1] + 1:] if l and not l.startswith(" ")), "") if starts else ""
        reasons.setdefault(key, line[:300])
    return reasons


def build(edits):
    """The mutant's text per edits key, and {function: source migration name} of its SQL. Reads only; raises ValueError
    when an anchor is not found exactly once or a SQL source is not the latest registered definition."""
    mutated, sources = {}, {}
    for path, transform in edits.items():
        if path == ERASURE_SQL:
            mutated[path], found = sql_mutant.mutate_latest(transform)
            sources.update({name: source.name for name, source in found.items()})
            continue
        if path == VECTOR_0016:
            sql_mutant.require_latest(path, VECTOR_FUNCTION)
            definition = sql_mutant.definition(path.read_text("utf-8"), VECTOR_FUNCTION)
            out = definition
            for anchor, replacement, count in transform:
                if out.count(anchor) != count:
                    raise ValueError("anchor found %d times, not %d, in %s: %s"
                                     % (out.count(anchor), count, VECTOR_FUNCTION, anchor[:60]))
                out = out.replace(anchor, replacement)
            mutated[path] = out
            sources[VECTOR_FUNCTION] = path.name
            continue
        text = search_refs_definition() if path == SEARCH_REFS else path.read_text("utf-8")
        if path == SEARCH_REFS:
            sources["rb_lexical.search_refs"] = LEXICAL_0008.name
        if any(text.count(a) != 1 for a, _ in transform):
            raise ValueError("anchor not found exactly once in " + getattr(path, "name", path))
        out = text
        for a, b in transform:
            out = out.replace(a, b)
        if out == text:
            raise ValueError("mutant changed nothing in " + getattr(path, "name", path))
        mutated[path] = out
    return mutated, sources


def main():
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is not set: refusing (the live tests would skip and prove nothing)")
        return 2
    only = set(sys.argv[1:])
    report = {"control": {}, "mutants": []}
    lexical_digest = hashlib.sha256(LEXICAL_0008.read_bytes()).hexdigest()
    for suite, count in CONTROL_TESTS.items():
        code, outcomes, log = run_suite(suite)
        ran = {k: v for k, v in outcomes.items() if v != "skipped"}
        report["control"][suite] = {"exit": code, "tests": len(ran), "outcomes": sorted(set(ran.values())),
                                    "skipped": sorted(k for k, v in outcomes.items() if v == "skipped")}
        if code != 0 or len(ran) != count or set(ran.values()) != {"ok"} or len(outcomes) != count:
            print(log)
            print(json.dumps(report, indent=1))
            print("CONTROL NOT GREEN: refusing to run mutants")
            return 1
    passed = True
    sql_digests = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in SQL_FILES}
    for mid, guard, edits, suite, expected in MUTANTS:
        if only and mid not in only:
            continue
        originals = {path: path.read_bytes() for path in edits if path != SEARCH_REFS and path not in SQL_KEYS}
        digests = {path: hashlib.sha256(data).hexdigest() for path, data in originals.items()}
        try:
            mutated, sources = build(edits)
        except ValueError as failure:
            report["mutants"].append({"id": mid, "error": str(failure)})
            passed = False
            continue
        scratch = tempfile.TemporaryDirectory(prefix="rb-n2b-mutant-")
        try:
            extra_env = {}
            functions = "".join(out for path, out in mutated.items() if path in SQL_KEYS)
            if functions:
                target = Path(scratch.name) / "functions.sql"
                target.write_text(functions, "utf-8")
                extra_env[SQL_MUTANT_ENV] = str(target)
            for path, out in mutated.items():
                if path == SEARCH_REFS:
                    target = Path(scratch.name) / "search_refs.sql"
                    target.write_text(out, "utf-8")
                    extra_env[SEARCH_REFS_ENV] = str(target)
                elif path not in SQL_KEYS:
                    path.write_bytes(out.encode("utf-8"))
            compiled = all(subprocess.run([sys.executable, "-c", f"import ast; ast.parse(open({str(p)!r}).read())"],
                                          capture_output=True).returncode == 0
                           for p in mutated if p != SEARCH_REFS and p not in SQL_KEYS and p.suffix == ".py")
            code, outcomes, log = run_suite(suite, extra_env)
        finally:
            for path, data in originals.items():
                path.write_bytes(data)
            scratch.cleanup()
        restored = all(hashlib.sha256(path.read_bytes()).hexdigest() == digests[path] for path in originals) \
            and hashlib.sha256(LEXICAL_0008.read_bytes()).hexdigest() == lexical_digest \
            and all(hashlib.sha256(path.read_bytes()).hexdigest() == d for path, d in sql_digests.items())
        red = sorted(k for k, v in outcomes.items() if v in ("FAIL", "ERROR"))
        missing = sorted(t for t in expected if outcomes.get(t) not in ("FAIL", "ERROR"))
        reasons = failure_reasons(log)
        ok = compiled and code != 0 and not missing and restored
        passed &= ok
        report["mutants"].append({"id": mid, "guard": guard, "files": sorted(getattr(p, "name", p) for p in mutated),
                                  "sources": sources, "compiles": compiled, "exit": code,
                                  "red": [r.rsplit(".", 1)[-1] for r in red], "expected_red_missing": missing,
                                  "reasons": {t.rsplit(".", 1)[-1]: reasons.get(t, "") for t in sorted(expected)},
                                  "restored": restored, "verdict": "red" if ok else "NOT RED"})
    print(json.dumps(report, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed and not only else "PASSED (subset)" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
