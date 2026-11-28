#!/usr/bin/env python3
"""Mutation drill for slice D-3: the note neighbourhood read (notes design v1.2 section 6) and proposal 0020.

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 with pgvector >= 0.8.0 (the live suite creates and drops its
own databases and roles). Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/neighbourhood_mutation_proof.py [MUTANT_ID ...]

The unmutated suites must be green first (control), with no test skipped: tests/test_note_neighbourhood_live.py and
tests/test_note_neighbourhood.py. Each mutant then removes one guard and runs the suite that proves it once; every
expected test must be FAIL or ERROR.

A P mutant edits a Python source file, restored byte-for-byte (sha256 checked, in a finally block) before the next
mutant. The registered migration sql/0020_note_neighbourhood.sql is never edited: an M mutant
writes a mutated COPY into a temporary directory and names it in RB_TEST_NEIGHBOURHOOD_PROPOSAL for that one suite run
(the live suite applies the file it names). Every anchor must be found exactly once. Exit 0 only when the control is
green, every mutant is red on its expected tests and every file is back to its original bytes.

Two mutants are the ones section 6 names: removing the scope join (P1, M1) and moving the cap before the filter (P2).
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PG = ROOT / "src" / "relaybrain" / "foundation" / "postgres"
NB, NATIVE = PG / "neighbourhood.py", PG / "native.py"
PROPOSAL = PG / "sql" / "0020_note_neighbourhood.sql"
PROPOSAL_ENV = "RB_TEST_NEIGHBOURHOOD_PROPOSAL"
LIVE, PURE = "test_note_neighbourhood_live.py", "test_note_neighbourhood.py"
L = "test_note_neighbourhood_live.NeighbourhoodLive."
U = "test_note_neighbourhood."
# Since 0020 is registered (E613): the live suite adds the runner/verify test (12), the pure suite the three
# registration pins in place of the not-registered check (15).
CONTROL_TESTS = {LIVE: 12, PURE: 15}

HIDDEN = L + "test_a_hidden_neighbourhood_changes_no_byte_of_the_answer"
CAP = L + "test_the_page_cap_and_truncated_apply_after_the_scope_filter"
CATEGORY = L + "test_the_category_filter_narrows_the_neighbours"
DEPTH = L + "test_the_depth_bound_holds"
START = L + "test_the_start_note_is_refused_as_a_get_is"
REFS = L + "test_the_references_are_the_current_versions_each_once"
CURRENT = L + "test_only_the_current_version_of_a_note_links"
CAPABILITY = L + "test_capability_mode_is_the_production_path_with_least_privilege"
BOUNDS = L + "test_the_functions_refuse_out_of_bound_arguments"
DECLARED = L + "test_a_note_of_an_undeclared_category_is_answered_as_one_the_caller_cannot_read"
REQUEST = U + "RequestTests.test_depth_and_cursor"
FINGERPRINT = U + "RequestTests.test_the_result_fingerprint_bounds_a_page"

SCOPE = "h.compartment_id=ANY(%(compartments)s::uuid[])"
STEP = 'WHERE w.depth<%(depth)s AND """ + READABLE + """'
FINAL_ORDER = ' ORDER BY n.depth ASC,n.ref COLLATE "C" ASC LIMIT %(limit)s"""'
P_SCOPE = "  AND h.compartment_id=ANY(p_compartments::uuid[]) AND h.kind=ANY(p_kinds::text[])\n  AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))\n),"
BINDING = """ IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'neighbourhood binding' USING ERRCODE='42501'; END IF;
 IF p_start IS NULL OR p_start COLLATE "C" !~ '^note/[0-9a-f]{32}$'
 OR p_compartments IS NULL OR cardinality(p_compartments)>1024
 OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
 OR EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)
   OR EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)))
 THEN RAISE EXCEPTION 'neighbourhood bounds' USING ERRCODE='23514'; END IF;
 IF p_depth IS NULL"""

# (id, guard removed, {file: ((anchor, replacement), ...)}, suite, expected red tests)
MUTANTS = (
    ("P1", "the walk's scope join (section 6: a hidden note is never traversed or returned)",
     {NB: ((STEP, 'WHERE w.depth<%(depth)s AND """ + READABLE.replace("' + SCOPE + '", "true") + """'),)}, LIVE, {HIDDEN, CAP}),
    ("P2", "the page cap after the scope filter (section 6: the cap moved before the filter)",
     {NB: ((STEP, 'WHERE w.depth<%(depth)s AND """ + READABLE.replace("' + SCOPE + '", "true") + """'),
           ("SELECT n.ref,n.depth,bool_or(w.linked) AS linked,bool_or(w.backlinked) AS backlinked\n",
            "SELECT x.* FROM (SELECT n.ref,n.depth,bool_or(w.linked) AS linked,bool_or(w.backlinked) AS backlinked\n"),
           (FINAL_ORDER, ' ORDER BY n.depth ASC,n.ref COLLATE "C" ASC LIMIT %(limit)s) x WHERE EXISTS(SELECT 1 FROM rb_publication.heads h'
            ' JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id'
            ' WHERE h.deployment_id=%(deployment)s AND h.ref=x.ref AND """ + READABLE + """) ORDER BY x.depth ASC,x.ref COLLATE "C" ASC"""'),)},
     LIVE, {CAP}),
    ("P3", "a tombstoned (retired or erased) note is not a neighbour",
     {NB: (('READABLE = """NOT h.tombstoned AND c.state=', 'READABLE = """true AND c.state='),)}, LIVE, {HIDDEN}),
    ("P4", "a backlink counts only from the current version of its note",
     {NB: (("JOIN rb_publication.heads f ON f.deployment_id=l.deployment_id AND f.ref=l.from_ref AND f.publication_version=l.from_version",
            "JOIN rb_publication.heads f ON f.deployment_id=l.deployment_id AND f.ref=l.from_ref"),)}, LIVE, {HIDDEN}),
    ("P5", "a link counts only from the current version of its note",
     {NB: (("JOIN rb_notes.links l ON l.deployment_id=f.deployment_id AND l.from_ref=f.ref AND l.from_version=f.publication_version\n"
            "  WHERE f.deployment_id=%(deployment)s AND f.ref=w.ref",
            "JOIN rb_notes.links l ON l.deployment_id=f.deployment_id AND l.from_ref=f.ref\n"
            "  WHERE f.deployment_id=%(deployment)s AND f.ref=w.ref"),)}, LIVE, {CURRENT}),
    ("P6", "a note in a disabled Compartment is not a neighbour",
     {NB: (("""NOT h.tombstoned AND c.state='active'\n""", "NOT h.tombstoned\n"),)}, LIVE, {HIDDEN}),
    ("P7", "the caller's kinds filter", {NB: ((" AND h.kind=ANY(%(kinds)s::text[])\n", "\n"),)}, LIVE, {HIDDEN}),
    ("P8", "the caller's categories filter",
     {NB: (("  AND (%(categories)s::text[] IS NULL OR h.category=ANY(%(categories)s::text[]))\"\"\"", '  """'),)}, LIVE, {CATEGORY}),
    ("P9", "the depth bound", {NB: (("WHERE w.depth<%(depth)s AND", "WHERE w.depth<2 AND"),)}, LIVE, {DEPTH}),
    ("P10", "the cursor continues strictly after the last released node",
     {NB: (('n.ref COLLATE "C">%(after_ref)s', 'n.ref COLLATE "C">=%(after_ref)s'),)}, LIVE, {CAP}),
    ("P11", "truncated only when another readable node exists",
     {NATIVE: (("truncated=len(rows)>nb.PAGE_NODES", "truncated=len(rows)>=nb.PAGE_NODES"),)}, LIVE, {CAP}),
    ("P12", "the start note sits in the Compartment the request names",
     {NATIVE: (('if start.compartment!=r["compartment_id"] or not nb.is_note_head(start):raise ContentRefused()',
                'if not nb.is_note_head(start):raise ContentRefused()'),)}, LIVE, {START}),
    ("P13", "a neighbourhood starts only at a note",
     {NATIVE: (('if start.compartment!=r["compartment_id"] or not nb.is_note_head(start):raise ContentRefused()',
                'if start.compartment!=r["compartment_id"]:raise ContentRefused()'),)}, LIVE, {START}),
    ("P14", "the references are the start note's current version's",
     {NB: ((" JOIN rb_notes.links l ON l.deployment_id=h.deployment_id AND l.from_ref=h.ref AND l.from_version=h.publication_version\n",
            " JOIN rb_notes.links l ON l.deployment_id=h.deployment_id AND l.from_ref=h.ref\n"),)}, LIVE, {REFS}),
    ("P15", "the request's depth bound", {NB: (("1 <= depth <= MAX_DEPTH, \"depth\"", "1 <= depth, \"depth\""),)}, PURE, {REQUEST}),
    ("P16", "the cursor is no deeper than the request", {NB: (("int(match.group(1)) <= depth, \"cursor\"", "True, \"cursor\""),)},
     PURE, {REQUEST}),
    ("P18", "a filter that names no category is narrowed to the declared categories",
     {NATIVE: (('        if "categories" not in f:f={**f,"categories":sorted(self.categories)}\n', ""),)}, LIVE, {DECLARED}),
    ("P17", "a page releases 1..25 heads",
     {PG / "access_encoding.py": (('(len(heads)>=1 and status=="complete" and not reasons), "neighbourhood")',
                                   '(status=="complete" and not reasons), "neighbourhood")'),)}, PURE, {FINGERPRINT}),
    ("M1", "the function's scope join", {PROPOSAL: ((P_SCOPE, "  AND h.kind=ANY(p_kinds::text[])\n  AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))\n),"),)},
     LIVE, {HIDDEN}),
    ("M2", "the functions run only for the native login bound to the deployment and chain",
     {PROPOSAL: ((BINDING, BINDING.replace("NOT EXISTS(\n  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user\n  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)",
                                           "false"), ), )}, LIVE, {CAPABILITY}),
    ("M3", "the page limit bound", {PROPOSAL: (("OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 25", "OR p_limit IS NULL"),)}, LIVE, {BOUNDS}),
    ("M4", "the depth bound of the function", {PROPOSAL: ((" IF p_depth IS NULL OR p_depth NOT BETWEEN 1 AND 2 OR", " IF p_depth IS NULL OR"),)},
     LIVE, {BOUNDS}),
    ("M5", "the cursor pair and its bounds",
     {PROPOSAL: ((" OR (p_after_depth IS NULL)<>(p_after_ref IS NULL)\n OR (p_after_depth IS NOT NULL AND (p_after_depth NOT BETWEEN 1 AND p_depth OR p_after_ref COLLATE \"C\" !~ '^note/[0-9a-f]{32}$'))\n",
                  "\n"),)}, LIVE, {BOUNDS}),
    ("M6", "the references bound", {PROPOSAL: ((" IF p_references IS NULL OR p_references NOT BETWEEN 1 AND 200", " IF p_references IS NULL"),)},
     LIVE, {BOUNDS}),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def run_suite(suite, extra_env=None):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    env.pop(PROPOSAL_ENV, None)
    env.update(extra_env or {})
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", suite, "-v"],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=3600, stdin=subprocess.DEVNULL)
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
    report = {"control": {}, "mutants": []}
    for suite, count in CONTROL_TESTS.items():
        code, outcomes, log = run_suite(suite)
        ran = {k: v for k, v in outcomes.items() if v != "skipped"}
        report["control"][suite] = {"exit": code, "tests": len(ran), "outcomes": sorted(set(ran.values())),
                                    "skipped": sorted(k for k, v in outcomes.items() if v == "skipped")}
        if code != 0 or len(ran) != count or set(ran.values()) != {"ok"} or len(outcomes) != len(ran):
            print(log)
            print(json.dumps(report, indent=1))
            print("CONTROL NOT GREEN: refusing to run mutants")
            return 1
    passed = True
    proposal_digest = hashlib.sha256(PROPOSAL.read_bytes()).hexdigest()
    for mid, guard, edits, suite, expected in MUTANTS:
        if only and mid not in only:
            continue
        originals = {path: path.read_bytes() for path in edits if path != PROPOSAL}
        digests = {path: hashlib.sha256(data).hexdigest() for path, data in originals.items()}
        mutated, error = {}, None
        for path, transform in edits.items():
            text = path.read_text("utf-8")
            out = text
            for anchor, replacement in transform:
                if out.count(anchor) != 1:
                    error = "anchor not found exactly once in %s: %s" % (path.name, anchor[:60])
                    break
                out = out.replace(anchor, replacement)
            if error:
                break
            if out == text:
                error = "mutant changed nothing in " + path.name
                break
            mutated[path] = out
        if error:
            report["mutants"].append({"id": mid, "error": error})
            passed = False
            continue
        scratch = tempfile.TemporaryDirectory(prefix="rb-d3-mutant-")
        try:
            extra_env = {}
            for path, out in mutated.items():
                if path == PROPOSAL:
                    target = Path(scratch.name) / PROPOSAL.name
                    target.write_text(out, "utf-8")
                    extra_env[PROPOSAL_ENV] = str(target)
                else:
                    path.write_bytes(out.encode("utf-8"))
            compiled = all(subprocess.run([sys.executable, "-c", f"import ast; ast.parse(open({str(p)!r}).read())"],
                                          capture_output=True).returncode == 0 for p in mutated if p.suffix == ".py")
            code, outcomes, log = run_suite(suite, extra_env)
        finally:
            for path, data in originals.items():
                path.write_bytes(data)
            scratch.cleanup()
        restored = all(hashlib.sha256(path.read_bytes()).hexdigest() == digests[path] for path in originals) \
            and hashlib.sha256(PROPOSAL.read_bytes()).hexdigest() == proposal_digest
        red = sorted(k for k, v in outcomes.items() if v in ("FAIL", "ERROR"))
        missing = sorted(t for t in expected if outcomes.get(t) not in ("FAIL", "ERROR"))
        ok = compiled and code != 0 and not missing and restored
        passed &= ok
        report["mutants"].append({"id": mid, "guard": guard, "files": sorted(p.name for p in mutated), "compiles": compiled, "exit": code,
                                  "red": [r.rsplit(".", 1)[-1] for r in red], "expected_red_missing": missing, "restored": restored,
                                  "verdict": "red" if ok else "NOT RED"})
    print(json.dumps(report, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed and not only else "PASSED (subset)" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
