#!/usr/bin/env python3
"""Mutation drill for the vector search's live tests (tests/test_vector_search_live.py; default store N2; the deployment binding of 0016).

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 with pgvector >= 0.8.0 (the tests create and drop
their own database and roles). Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/vector_mutation_proof.py [MUTANT_ID ...]

The live tests drive the production path: the vector driver in capability mode, calling the deployment-bound definer
rb_model.search_projections of REGISTERED migration 0016, which runs the driver's own statements (a pure test binds
them byte for byte to vector_search.COUNT_SQL, EXACT_SQL and INDEX_SQL). 0016 is never edited (its sha256 is
registered): each mutant is that function's definition with one guard removed, written as CREATE OR REPLACE FUNCTION
into a temporary file named in RB_TEST_SQL_MUTANT (scripts/sql_mutant.py; tests/support/pg_live.py applies it to the
disposable database after the runner built and verified it). An edit names the part of the function it applies to:
the count, exact or index statement, or the body around them (the binding check, the path choice), and its anchor must
occur exactly once there. The unmutated live tests must be green first (control); every expected test must then be
FAIL or ERROR, and 0016's bytes are checked unchanged after every mutant. The parser reads both the per-test lines
and the failure summary, so a failing subTest is seen (the N1 lesson, docs/migration-runner.md).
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
sys.path.insert(0, str(ROOT / "src"))
from relaybrain.foundation.postgres import vector_search as vs  # noqa: E402

MIGRATION = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0040_vector_search_hnsw_stability.sql"
FUNCTION = "rb_model.search_projections"
SUITE = "test_vector_search_live.py"
T = "test_vector_search_live.VectorSearchLive."
LEAK = T + "test_no_reference_from_an_unreadable_row_on_either_path"
RECALL = T + "test_recall_at_k_against_brute_force_by_selectivity"
TIMING = T + "test_index_path_latency_does_not_separate_readable_from_unreadable_neighbours"
CENSUS = T + "test_work_census_the_executed_plans_do_not_depend_on_what_the_caller_may_read"
ONE_DEPLOYMENT = T + "test_a_native_login_bound_to_one_deployment_never_reads_another_deployments_projections"
CONTROL_TESTS = 18

LIVE = "coalesce(NOT h.tombstoned, false) AS live"
IN_SCOPE = "coalesce(h.compartment_id IN (SELECT id FROM scope), false) AS in_scope"
KIND_OK = "coalesce(h.kind=ANY($4::text[]), false) AS kind_ok"
CATEGORY_OK = "coalesce($5::text[] IS NULL OR h.category=ANY($5::text[]), false) AS category_ok"
SCOPE_CLAUSE = " AND h.compartment_id IN (SELECT id FROM scope)"
KIND_CLAUSE = " AND h.kind=ANY($4::text[])"
CATEGORY_CLAUSE = " AND ($5::text[] IS NULL OR h.category=ANY($5::text[]))"
VERSION_AUTH = " AND r.publication_version=h.publication_version AND r.content_sha256=h.content_sha256"
VERSION_INDEX = " AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256),"
STATE = " AND c.state='active'"
GENERATION = " JOIN rb_model.projections p ON p.deployment_id=r.deployment_id AND p.generation_id=$2"
# The admission-independent tail of INDEX_SQL (every candidate grouped, every group ranked, `limit` rows returned) and
# round 1's tail, which groups and sorts only the admitted candidates (that work shrinks with unreadable neighbours).
INDEX_TAIL = vs.function_statement(vs.INDEX_SQL[vs.INDEX_SQL.index(" AND h.publication_version=r.publication_version"):])
ADMITTED_ONLY_TAIL = vs.function_statement(
    " AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256)"
    " SELECT ref FROM judged WHERE live AND in_scope AND kind_ok AND category_ok GROUP BY ref"
    " ORDER BY min(distance), ref COLLATE \"C\" LIMIT %(limit)s")
FINAL = " SELECT CASE WHEN admitted THEN ref END AS ref FROM ranked WHERE rank <= $7 ORDER BY rank"
# The README's filtered iterative scan: the authorization inside the scan, stopping at `limit` admitted rows.
NAIVE_INDEX = vs.function_statement(
    "WITH " + vs._SCOPE + ", candidates AS MATERIALIZED (SELECT h.ref,"
    " p.embedding::public.vector({dims}) OPERATOR(public.{op}) %(vector)s::public.vector({dims}) AS distance"
    " FROM rb_model.projections p JOIN rb_content.revisions r ON r.deployment_id=p.deployment_id AND r.id=p.revision_id"
    " JOIN rb_publication.heads h ON h.deployment_id=r.deployment_id AND h.ref=r.ref"
    " AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256"
    " WHERE p.deployment_id=%(deployment)s AND p.generation_id=%(generation)s AND NOT h.tombstoned"
    " AND h.compartment_id IN (SELECT id FROM scope) AND h.kind=ANY(%(kinds)s::text[])"
    " AND (%(categories)s::text[] IS NULL OR h.category=ANY(%(categories)s::text[]))"
    " ORDER BY p.embedding::public.{index_type}({dims}) OPERATOR(public.{op}) %(vector)s::public.{index_type}({dims})"
    " LIMIT %(limit)s) SELECT ref FROM candidates GROUP BY ref ORDER BY min(distance), ref COLLATE \"C\" LIMIT %(limit)s")
BINDING = ("  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user\n"
           "  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)")
INDEX = vs.function_statement(vs.INDEX_SQL)

# (id, guard removed, ((part, anchor, replacement), ...), tests that must go red); part: count, exact, index or body.
MUTANTS = (
    ("J1", "index path: the authorization judgement of the candidates (every candidate admitted)",
     (("index", LIVE, "true AS live"), ("index", IN_SCOPE, "true AS in_scope"), ("index", KIND_OK, "true AS kind_ok"),
      ("index", CATEGORY_OK, "true AS category_ok")), {LEAK}),
    ("J2", "exact path: the Compartment join of the authorized rows", (("exact", SCOPE_CLAUSE, ""),), {LEAK}),
    ("J3", "the tombstone predicate, every statement",
     (("count", "NOT h.tombstoned AND ", ""), ("exact", "NOT h.tombstoned AND ", ""), ("index", LIVE, "(h.ref IS NOT NULL) AS live")),
     {LEAK}),
    ("J4", "the current publication version and hash match, every statement",
     (("count", VERSION_AUTH, ""), ("exact", VERSION_AUTH, ""), ("index", VERSION_INDEX, "),")), {LEAK}),
    ("KX", "exact path: the kind filter (the count keeps it)", (("exact", KIND_CLAUSE, ""),), {LEAK}),
    ("CX", "exact path: the category filter (the count keeps it)", (("exact", CATEGORY_CLAUSE, ""),), {LEAK}),
    ("KI", "index path: the kind filter", (("index", KIND_OK, "true AS kind_ok"),), {LEAK}),
    ("CI", "index path: the category filter", (("index", CATEGORY_OK, "true AS category_ok"),), {LEAK}),
    ("J5", "the Compartment state check, every statement",
     (("count", STATE, ""), ("exact", STATE, ""), ("index", STATE, "")), {LEAK}),
    ("G1", "the generation predicate of the authorized rows",
     (("count", GENERATION, GENERATION.replace("=$2", " IS NOT NULL")), ("exact", GENERATION, GENERATION.replace("=$2", " IS NOT NULL"))),
     {LEAK}),
    ("F1", "the exact-scan fallback (every non-empty query takes the index path)",
     (("body", " IF v_authorized<=p_exact_threshold THEN", " IF false THEN"),), {RECALL, LEAK}),
    ("T1", "the fixed candidate budget (the README's early-terminating filtered scan instead)",
     (("index", INDEX, NAIVE_INDEX),), {TIMING, CENSUS}),
    ("A1", "admission-independent grouping and sorting (round 1's admitted-only tail restored)",
     (("index", INDEX_TAIL, ADMITTED_ONLY_TAIL),), {CENSUS}),
    ("W1", "the fixed row count on the wire (unadmitted ranks dropped in SQL instead of sent as NULL)",
     (("index", FINAL, FINAL.replace("WHERE rank <= $7", "WHERE rank <= $7 AND admitted")),), {CENSUS}),
    ("B1", "binding: the login's deployment", (("body", BINDING, BINDING.replace("\n  AND n.deployment_id=p_deployment", "\n  AND true")),),
     {ONE_DEPLOYMENT}),
    ("B2", "binding: the login itself (session_user)", (("body", BINDING, BINDING.replace("n.login_name=session_user", "true")),),
     {ONE_DEPLOYMENT}),
    ("B3", "binding: the chain", (("body", BINDING, BINDING.replace(" AND n.chain_id=p_chain)", ")")),), {ONE_DEPLOYMENT}),
    ("B4", "binding: the whole check",
     (("body", " IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(", " IF false AND NOT EXISTS("),), {ONE_DEPLOYMENT}),
)


def parts(definition):
    """{count, exact, index}: (start, end) of each $q$-quoted statement in the function, in that order; body is the rest."""
    spans = [(m.start(1), m.end(1)) for m in re.finditer(r"\$q\$(.*?)\$q\$", definition, re.S)]
    if len(spans) != 3:
        raise ValueError("expected three statements in " + FUNCTION)
    return dict(zip(("count", "exact", "index"), spans))


def mutated_definition(edits):
    sql_mutant.require_latest(MIGRATION, FUNCTION)   # never a definition a later registered migration replaced
    definition = sql_mutant.definition(MIGRATION.read_text("utf-8"), FUNCTION)
    out = definition
    for part, anchor, replacement in edits:
        spans = parts(out)
        if part == "body":
            body = "".join(ch if not any(s <= i < e for s, e in spans.values()) else "\0" for i, ch in enumerate(out))
            if body.count(anchor) != 1:
                raise ValueError("anchor not found exactly once in the body: " + anchor[:60])
            at = body.index(anchor)
        else:
            start, end = spans[part]
            if out[start:end].count(anchor) != 1:
                raise ValueError("anchor not found exactly once in the " + part + " statement: " + anchor[:60])
            at = start + out[start:end].index(anchor)
        out = out[:at] + replacement + out[at + len(anchor):]
    if out == definition:
        raise ValueError("mutant changed nothing")
    return out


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
    report["control"] = {"exit": code, "outcomes": outcomes}
    if code != 0 or len(ran) != CONTROL_TESTS or set(ran.values()) != {"ok"}:
        print(log)
        print(json.dumps(report, indent=1))
        print("CONTROL NOT GREEN: refusing to run mutants")
        return 1
    passed = True
    for mid, guard, edits, expected in MUTANTS:
        if only and mid not in only:
            continue
        try:
            mutated = mutated_definition(edits)
        except ValueError as error:
            report["mutants"].append({"id": mid, "error": str(error)})
            passed = False
            continue
        with tempfile.TemporaryDirectory(prefix="rb-vector-mutant-") as scratch:
            path = Path(scratch) / "mutant.sql"
            path.write_text(mutated, "utf-8")
            code, outcomes, log = run_suite({"RB_TEST_SQL_MUTANT": str(path)})
        unchanged = hashlib.sha256(MIGRATION.read_bytes()).hexdigest() == digest
        red = sorted(k for k, v in outcomes.items() if v in ("FAIL", "ERROR"))
        missing = sorted(t for t in expected if outcomes.get(t) not in ("FAIL", "ERROR"))
        ok = code != 0 and not missing and unchanged
        passed &= ok
        report["mutants"].append({"id": mid, "guard": guard, "exit": code, "red": [r.rsplit(".", 1)[-1] for r in red],
                                  "expected_red_missing": missing, "migration_unchanged": unchanged,
                                  "verdict": "red" if ok else "NOT RED"})
    print(json.dumps(report, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed and not only else "PASSED (subset)" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
