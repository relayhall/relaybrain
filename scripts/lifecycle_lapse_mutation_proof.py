#!/usr/bin/env python3
"""Mutation proof for the lifecycle lapse (K1 DEV finding F-LC-1) and the soak driver's snapshot-gap event.

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 with pgvector (the live tests build their own database
and roles and drop them). Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/lifecycle_lapse_mutation_proof.py [--only L1,G2]

The unmutated suites must be green first (control): tests/test_pg_lifecycle_singleton.py,
tests/test_lifecycle_lapse_live.py (all three live cases must RUN, none skipped) and tests/test_pg_resilience_soak.py.
Each mutant then breaks one guard of src/relaybrain/runtime_pg_lifecycle.py (L*) or scripts/pg_resilience_soak.py
(G*), the suites that cover that file run once, every expected test must be FAIL or ERROR, and the file is restored
byte-for-byte (sha256 checked, in a finally block) before the next mutant. Exit 0 only when the control is green,
every mutant compiles and is red on its expected tests, and both files are back to their original bytes.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIFECYCLE = ROOT / "src" / "relaybrain" / "runtime_pg_lifecycle.py"
DRIVER = ROOT / "scripts" / "pg_resilience_soak.py"
UNIT = "test_pg_lifecycle_singleton.py"
LIVE = "test_lifecycle_lapse_live.py"
SOAK = "test_pg_resilience_soak.py"
U = "test_pg_lifecycle_singleton.SingletonTests."
V = "test_lifecycle_lapse_live.LifecycleLapseLive."
S = "test_pg_resilience_soak.Tests."
U_UNCHANGED = U + "test_unchanged_snapshot_is_never_delivered_inside_the_margin"
U_RESUME = U + "test_an_unchanged_snapshot_at_the_margin_lapses_holds_the_lease_and_a_fresher_one_resumes"
U_TAMPER = U + "test_a_tampered_or_invalid_snapshot_after_the_lapse_is_delivered_and_the_denial_stops_the_loop"
U_LATE = U + "test_a_changed_snapshot_past_its_own_margin_is_not_delivered_while_lapsed"
U_AT_MARGIN = U + "test_a_changed_snapshot_already_past_its_own_margin_at_the_margin_is_not_delivered_and_lapses"
U_STARTUP = U + "test_at_startup_a_snapshot_past_its_margin_is_not_delivered_and_the_singleton_starts_lapsed"
U_LONG = U + "test_a_long_lapse_says_so_again_and_never_stops_by_itself"
V_GAP = V + "test_a_a_70_s_snapshot_gap_lapses_nothing_is_served_as_fresh_and_the_same_lifecycle_resumes"
V_TAMPER = V + "test_b_a_tampered_snapshot_after_the_lapse_is_delivered_denied_and_exits_3"
V_STARTUP = V + "test_c_a_lifecycle_started_during_an_outage_starts_lapsed_and_resumes_on_the_first_fresh_snapshot"
S_GAP = S + "test_the_snapshot_gap_lands_on_the_stale_row_and_needs_the_same_lifecycle_and_no_200_after_the_expiry"
S_FAIL = S + "test_a_200_after_the_expiry_or_a_lifecycle_that_stopped_is_not_recovered"
S_MISS = S + "test_a_gap_in_which_the_row_never_went_stale_did_not_land_and_delivery_always_resumes"
S_SCHEDULE = S + "test_the_documented_schedule_has_the_gap_and_needs_its_unit"
CONTROL_COUNTS = {UNIT: 17, LIVE: 3, SOAK: 15}

LAPSE_CALL = '                        self._lapse(raw,"no newer snapshot reached the file by the margin of the last one");continue\n'
# (id, target, suites, ((exact old text (must occur once), new text), ...), guard broken, tests that must go red)
MUTANTS = (
    ("L1", LIFECYCLE, (UNIT, LIVE), ((LAPSE_CALL, '                        self.reason="expired";break\n'),),
     "the permanent stop restored: an unchanged snapshot at the margin stops the loop (exit 3), F-LC-1 itself",
     {U_UNCHANGED, U_RESUME, U_TAMPER, U_LATE, U_AT_MARGIN, U_LONG, V_GAP, V_TAMPER}),
    ("L2", LIFECYCLE, (UNIT, LIVE),
     (("                    if now>=self._margin_at() and (_digest(raw)==self.last_digest or self._past_margin(raw)):\n",
       "                    if False:\n"),),
     "no lapse at the margin: the unchanged (or late) snapshot is delivered into its own expiry",
     {U_UNCHANGED, U_RESUME, U_AT_MARGIN, V_GAP}),
    ("L3", LIFECYCLE, (UNIT,), (("        if self._past_margin(raw):\n            _LOG.warning(", "        if False:\n            _LOG.warning("),),
     "a changed snapshot already past its own margin is delivered while lapsed (a denial on a timing edge)", {U_LATE}),
    ("L4", LIFECYCLE, (UNIT, LIVE), (("        return isinstance(error,jwt.ExpiredSignatureError)\n", "        return True\n"),),
     "any refused snapshot is taken as merely late: a tampered one is never delivered, never denied",
     {U_TAMPER, V_TAMPER}),
    ("L5", LIFECYCLE, (UNIT, LIVE),
     (('                if self._past_margin(raw):self._lapse(raw,"the snapshot on disk at startup is already past its margin")\n',
       '                if False:pass\n'),),
     "startup delivers whatever is on disk: a restart during an outage records a denial and exits 3",
     {U_STARTUP, V_STARTUP}),
    ("L6", LIFECYCLE, (UNIT,), (("        return min(LAPSE_POLL_SECONDS,self.config.renewal_seconds)\n",
                                 "        return self.config.renewal_seconds\n"),),
     "the lapse polls at renewal_seconds, not LAPSE_POLL_SECONDS", {U_UNCHANGED, U_RESUME}),
    ("L7", LIFECYCLE, (UNIT, LIVE), (('"relaybrain-pg-lifecycle: authority lapsed (expired): %s; the deployment', '"%s; the deployment'),),
     "the lapse is not named in the journal", {U_RESUME, U_AT_MARGIN, U_STARTUP, V_GAP, V_TAMPER, V_STARTUP}),
    ("L8", LIFECYCLE, (UNIT,), (("            self.lapsed_since=self._seen=None;self.resumes+=1\n", "            self.resumes+=1\n"),),
     "the resume does not end the lapse (the loop keeps polling instead of waking at the new margin)", {U_RESUME}),
    ("L9", LIFECYCLE, (UNIT, LIVE),
     ((LAPSE_CALL, LAPSE_CALL.replace(";continue\n", ";intake.__exit__(None,None,None);intake.__enter__();continue\n")),),
     "the lapse gives up the consumer and its database lease and takes them again (two appliers possible)",
     {U_RESUME, V_GAP}),
    ("L10", LIFECYCLE, (UNIT,), (("        if now-self._reminded>=LAPSE_REMINDER_SECONDS:\n", "        if False:\n"),),
     "a long lapse is silent after its first line", {U_LONG}),
    ("G1", DRIVER, (SOAK,), (("        if served:\n", "        if False:\n"),),
     "the gap does not check that nothing answered 200 after the expiry", {S_FAIL}),
    ("G2", DRIVER, (SOAK,), (('        if state != "active" or pid != lifecycle:\n', "        if False:\n"),),
     "the gap does not check that the lifecycle is the same active process (the F-LC-1 stop passes)", {S_FAIL}),
    ("G3", DRIVER, (SOAK,),
     (('            raise NotLanded("the deployment did not go stale in the %.0f s gap (does stopping %s stop the snapshot?)"\n'
       '                            % (GAP_S, unit))\n', "            expired = resumed\n"),),
     "a gap in which the row never went stale is scored as landed", {S_MISS}),
    ("G4", DRIVER, (SOAK,),
     (('        finally:\n            start = self.unit("start", unit)  # snapshot delivery always resumes, also on an error\n',
       '        except BaseException:\n            raise\n        start = self.unit("start", unit)\n'),),
     "snapshot delivery is not started again when the act fails", {S_MISS}),
    ("G5", DRIVER, (SOAK,), (('          (13, "snapshot-gap"), (15, "terminate")', '          (15, "terminate")'),),
     "the documented schedule has no snapshot gap", {S_SCHEDULE}),
    ("G6", DRIVER, (SOAK,), (("GAP_S = 75.0 ", "GAP_S = 55.0 "),), "a gap shorter than the snapshot's lifetime", {S_SCHEDULE}),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def run_suites(suites):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    outcomes, codes, logs = {}, [], []
    for suite in suites:
        # -W: a ResourceWarning printed inside a verbose result line would hide that line's outcome from the parser
        proc = subprocess.run([sys.executable, "-W", "ignore::ResourceWarning", "-m", "unittest", "discover", "-s", "tests",
                               "-p", suite, "-v"],
                              cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=1800)
        codes.append(proc.returncode)
        logs.append(proc.stderr)
        for name, where, status in RESULT_LINE.findall(proc.stderr):
            key = where if where.split(".")[-1] == name else f"{where}.{name}"
            outcomes[key] = status.split()[0]
        for status, name, where in SUMMARY_LINE.findall(proc.stderr):
            key = where if where.split(".")[-1] == name else f"{where}.{name}"
            outcomes[key] = status
    return max(codes) if codes else 0, outcomes, "\n".join(logs)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", help="comma-separated mutant ids (the control always runs)")
    args = parser.parse_args(argv)
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is not set: refusing (the live tests would skip and prove nothing)")
        return 2
    only = set(args.only.split(",")) if args.only else None
    report = {"control": None, "mutants": []}
    code, outcomes, log = run_suites((UNIT, LIVE, SOAK))
    ran = {k: v for k, v in outcomes.items() if v != "skipped"}
    counts = {suite: len([k for k in ran if k.startswith(suite[:-3] + ".")]) for suite in CONTROL_COUNTS}
    report["control"] = {"exit": code, "counts": counts, "not_ok": sorted(k for k, v in ran.items() if v != "ok")}
    if code != 0 or counts != CONTROL_COUNTS or set(ran.values()) != {"ok"}:
        print(log[-20000:])
        print(json.dumps(report, indent=1))
        print("CONTROL NOT GREEN: refusing to run mutants")
        return 1
    passed = True
    originals = {path: path.read_bytes() for path in (LIFECYCLE, DRIVER)}
    sums = {path: hashlib.sha256(data).hexdigest() for path, data in originals.items()}
    for mid, target, suites, pairs, guard, expected in MUTANTS:
        if only is not None and mid not in only:
            continue
        text = originals[target].decode("utf-8")
        if any(text.count(a) != 1 for a, _ in pairs):
            report["mutants"].append({"id": mid, "error": "anchor not found exactly once", "verdict": "NOT RED"})
            passed = False
            continue
        for a, b in pairs:
            text = text.replace(a, b)
        try:
            target.write_bytes(text.encode("utf-8"))
            compiled = subprocess.run([sys.executable, "-c", f"import ast; ast.parse(open({str(target)!r}).read())"],
                                      capture_output=True)
            code, outcomes, log = run_suites(suites)
        finally:
            target.write_bytes(originals[target])
        restored = all(hashlib.sha256(path.read_bytes()).hexdigest() == sums[path] for path in sums)
        red = sorted(k for k, v in outcomes.items() if v in ("FAIL", "ERROR"))
        missing = sorted(t for t in expected if outcomes.get(t) not in ("FAIL", "ERROR"))
        ok = compiled.returncode == 0 and code != 0 and not missing and restored
        passed &= ok
        report["mutants"].append({"id": mid, "file": target.name, "guard": guard, "compiles": compiled.returncode == 0,
                                  "exit": code, "red": [r.rsplit(".", 1)[-1] for r in red],
                                  "expected_red_missing": [m.rsplit(".", 1)[-1] for m in missing],
                                  "restored": restored, "verdict": "red" if ok else "NOT RED"})
        print("%s %s: %s" % (mid, report["mutants"][-1]["verdict"], guard), flush=True)
    print(json.dumps(report, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
