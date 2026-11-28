"""Single-guard mutation proof for the RB batch 2 merge-review leftovers L1-L3 (card 35c67cdf).

    PYTHONPATH=src python scripts/rb_b2_leftovers_mutation_proof.py [--require-live] [--json out.json]

A control run first: every named test must pass on the unmutated tree (and, with --require-live, the live tests
must run, not skip: RB_TEST_PG_DSN names a disposable PostgreSQL 16 with pgvector). Then each mutant alone: the
exact anchor must occur once, the mutated file must compile, the named tests run, and every test the mutant lists
as expected-red must fail or error. The file is restored and its SHA-256 compared after every mutant. Exit 0 only
when the control is green and every mutant is killed by the tests it names.

L1  PgState.daily_commits reads a missing documents table (42P01) as zero documents and fails closed otherwise.
L2  the merge-review mutants O2 (_propose dispatch on the knd claim) and O10 (no body-size override on the read pair).
L3  the capability-mode document read gate applies wherever the direct-mode gate does.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import py_compile
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GN = "src/relaybrain/governor_native.py"
FA = "src/relaybrain/foundation/postgres/final_access.py"
LEX = "src/relaybrain/foundation/postgres/lexical.py"
VEC = "src/relaybrain/foundation/postgres/vector_search.py"
GOV = "src/relaybrain/governor.py"
PF = "deployment/governor/preflight_governor.py"

U_L1 = "test_governor_native.DailyCommitsWithoutTheDocumentsTable."
LIVE_L1 = "test_governor_native_live.NativeTargetLive."
U_L3 = "test_dd4_post_commit_digestion.CapabilityDocumentReadUnitTests."
LIVE_L3 = "test_dd4_ingest_door_live.IngestDoorLive."
U_DD2 = "test_dd2_governor_documents."

PRE_0022 = "test_governor_native_live.Before0022Live."
L1_MISSING = [U_L1 + "test_a_missing_documents_table_counts_notes_only",
              PRE_0022 + "test_l1_a_note_commit_succeeds_while_the_documents_table_does_not_exist"]
L1_CLOSED = [U_L1 + "test_every_other_failure_of_the_documents_count_fails_closed",
             LIVE_L1 + "test_l1_a_documents_table_the_governor_cannot_read_fails_the_commit_closed"]
L1_TESTS = L1_MISSING + L1_CLOSED + [U_L1 + "test_notes_and_documents_are_both_counted",
                                     PRE_0022 + "test_l1_the_base_is_before_0022"]
L3_TESTS = [U_L3 + n for n in ("test_capability_head_of_an_unreadable_document_is_absent",
                               "test_vector_capability_hits_of_unreadable_documents_are_dropped",
                               "test_l3_a_governed_document_reference_is_revalidated_whatever_its_category",
                               "test_l3_a_document_category_outside_a_governed_reference_is_never_served",
                               "test_l3_a_note_head_runs_no_document_statement",
                               "test_l3_lexical_capability_hits_of_unreadable_documents_are_dropped")] + \
           [LIVE_L3 + n for n in ("test_i_the_production_get_of_a_paused_original_is_absent",
                                  "test_j_a_governed_document_head_is_gated_whatever_its_category_in_both_modes",
                                  "test_k_a_document_category_outside_a_governed_reference_is_absent_in_both_modes")]
O2_TEST = U_DD2 + "GovernorDocumentDoorUnitTests.test_a_document_assertion_never_proposes_a_note"
O10_TEST = U_DD2 + "GatewayConfigDocumentLocationTests.test_gateway_template_and_preflight_include_streaming_document_propose"
# (id, what, file, anchor, replacement, tests to run, tests that must go red)
MUTANTS = [
    ("L1-M1", "daily_commits: every failure of the documents count read as zero (fail open)", GN,
     "                if sqlstate(error) != UNDEFINED_TABLE:\n                    raise\n", "",
     L1_TESTS, L1_CLOSED),
    ("L1-M2", "daily_commits: a missing grant (42501) read as zero too", GN,
     "                if sqlstate(error) != UNDEFINED_TABLE:\n",
     "                if sqlstate(error) not in (UNDEFINED_TABLE, \"42501\"):\n",
     L1_TESTS, L1_CLOSED),
    ("L1-M3", "daily_commits: the missing table not tolerated (the batch-2 behaviour)", GN,
     "                if sqlstate(error) != UNDEFINED_TABLE:\n", "                if True:\n",
     L1_TESTS, L1_MISSING),
    ("L1-M4", "daily_commits: the documents count without its own savepoint", GN,
     "            try:\n                with c.transaction():\n                    doc_n",
     "            try:\n                if True:\n                    doc_n",
     L1_TESTS, [U_L1 + "test_a_missing_documents_table_counts_notes_only",
                U_L1 + "test_notes_and_documents_are_both_counted"]),
    ("O2", "_propose: dispatch on the body kind only (a knd=document assertion with a note body goes down the note path)",
     GOV, '        if r.get("kind") == "document" or claims.get("knd") == "document":\n',
     '        if r.get("kind") == "document":\n', [O2_TEST], [O2_TEST]),
    ("O10", "preflight: the read pair exempt from the no-override rule", PF,
     '                   and caps == (["client_max_body_size 1m;"] if path in WRITE_1M_LOCATIONS else [])\n',
     '                   and (path in ("/knowledge/search", "/knowledge/get")\n'
     '                        or caps == (["client_max_body_size 1m;"] if path in WRITE_1M_LOCATIONS else []))\n',
     [O10_TEST], [O10_TEST]),
    ("L3-M1", "capability _head: the gate keyed on the head's category only (the pre-L3 rule)", FA,
     "            if governed:\n", "            if row[\"category\"] in _DOC_CATEGORIES:\n",
     L3_TESTS, [U_L3 + "test_l3_a_governed_document_reference_is_revalidated_whatever_its_category",
                LIVE_L3 + "test_j_a_governed_document_head_is_gated_whatever_its_category_in_both_modes"]),
    ("L3-M2", "capability _head: a document category under a non-document reference served", FA,
     "            if row[\"category\"] in _DOC_CATEGORIES and not governed:return None\n", "",
     L3_TESTS, [U_L3 + "test_l3_a_document_category_outside_a_governed_reference_is_never_served",
                LIVE_L3 + "test_k_a_document_category_outside_a_governed_reference_is_absent_in_both_modes"]),
    ("L3-M3", "capability _head: native_readable_refs dropped (no gate on the production get)", FA,
     "                if not readable_refs(c,repository.deployment,repository.chain,[reference]):return None\n",
     "                pass\n",
     L3_TESTS, [U_L3 + "test_capability_head_of_an_unreadable_document_is_absent",
                LIVE_L3 + "test_i_the_production_get_of_a_paused_original_is_absent",
                LIVE_L3 + "test_j_a_governed_document_head_is_gated_whatever_its_category_in_both_modes"]),
    ("L3-M4", "lexical capability search: native_readable_refs dropped", LEX,
     "                    if self.chain is not None:\n                        # capability mode: drop hits",
     "                    if False:\n                        # capability mode: drop hits",
     L3_TESTS, [U_L3 + "test_l3_lexical_capability_hits_of_unreadable_documents_are_dropped"]),
    ("L3-M5", "vector capability search: native_readable_refs dropped", VEC,
     "        return path, readable_refs(c, self.deployment, self.chain, refs)\n",
     "        return path, refs\n",
     L3_TESTS, [U_L3 + "test_vector_capability_hits_of_unreadable_documents_are_dropped"]),
]

# Runs in a child interpreter: the named tests, one outcome per test id (a subTest failure fails its test), as JSON
# on the last line of stdout.
HARNESS = r"""
import json, sys, unittest
class R(unittest.TestResult):
    def __init__(self):
        super().__init__(); self.out = {}
    def _set(self, test, verdict):
        key = test.id() if isinstance(test, unittest.TestCase) else str(test)
        if self.out.get(key) not in ("FAIL", "ERROR"): self.out[key] = verdict
    def addSuccess(self, test): self._set(test, "ok")
    def addFailure(self, test, err): super().addFailure(test, err); self._set(test, "FAIL")
    def addError(self, test, err): super().addError(test, err); self._set(test, "ERROR")
    def addSkip(self, test, reason): self._set(test, "skipped")
    def addSubTest(self, test, sub, err):
        if err is not None: self._set(test, "FAIL" if issubclass(err[0], test.failureException) else "ERROR")
suite = unittest.defaultTestLoader.loadTestsFromNames(sys.argv[1:])
result = R(); suite.run(result)
for test, text in result.failures + result.errors:
    sys.stderr.write("== %s\n%s\n" % (test.id() if isinstance(test, unittest.TestCase) else test, text[-1500:]))
print(json.dumps(result.out))
"""


def run(python, tests):
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), str(ROOT / "tests")])}
    p = subprocess.run([python, "-c", HARNESS, *tests], cwd=ROOT / "tests", env=env, stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=3600)
    try:
        outcomes = json.loads(p.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError):
        outcomes = {}
    bad = sorted(t for t, v in outcomes.items() if v in ("FAIL", "ERROR"))
    return p.returncode, outcomes, {"bad": bad, "stderr_tail": p.stderr[-3000:] if bad or not outcomes else ""}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--require-live", action="store_true")
    ap.add_argument("--json")
    ap.add_argument("--python", default=sys.executable)
    a = ap.parse_args(argv)
    report = {"control": {}, "mutants": []}
    ok = True
    union = sorted({t for m in MUTANTS for t in m[5]})
    rc, outcomes, tail = run(a.python, union)
    missing = [t for t in union if outcomes.get(t) is None]
    skipped = [t for t in union if outcomes.get(t) == "skipped"]
    report["control"] = {"rc": rc, "tail": tail, "tests": len(union), "missing": missing, "skipped": skipped,
                         "outcomes": outcomes}
    if tail["bad"] or missing or (a.require_live and skipped):
        ok = False
    for mid, what, rel, old, new, tests, red in MUTANTS:
        path = ROOT / rel
        original = path.read_bytes()
        sha = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        entry = {"id": mid, "what": what, "file": rel, "anchor_count": text.count(old), "expected_red": red}
        if text.count(old) != 1:
            entry["verdict"] = "ANCHOR ERROR"
            ok = False
            report["mutants"].append(entry)
            continue
        try:
            path.write_bytes(text.replace(old, new).encode("utf-8"))
            with tempfile.TemporaryDirectory() as tmp:
                try:
                    py_compile.compile(str(path), cfile=str(Path(tmp) / "m.pyc"), doraise=True)
                    entry["compiles"] = True
                except py_compile.PyCompileError:
                    entry["compiles"] = False
            if entry["compiles"]:
                entry["rc"], got, entry["tail"] = run(a.python, tests)
                entry["red"] = sorted(t for t, v in got.items() if v in ("FAIL", "ERROR"))
                entry["skipped"] = sorted(t for t, v in got.items() if v == "skipped")
        finally:
            path.write_bytes(original)
        entry["restored"] = hashlib.sha256(path.read_bytes()).hexdigest() == sha
        killed = entry.get("compiles") and set(red) <= set(entry.get("red", ()))
        entry["verdict"] = "killed" if killed and entry["restored"] else "SURVIVED"
        ok = ok and entry["verdict"] == "killed"
        report["mutants"].append(entry)
    report["passed"] = ok
    text = json.dumps(report, indent=1)
    if a.json:
        Path(a.json).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
