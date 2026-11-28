#!/usr/bin/env python3
"""Mutation proof for the PG lifecycle consumer's bounded transient retry (DEV stage 2 finding F-2) and for the
deferral that keeps a transient refusal from ever becoming a durable denial (a lock-timeout burst on DEV).

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 with pgvector (the tests build their own databases
and roles and drop them). Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/lifecycle_retry_mutation_proof.py [--only R5,D1]

The unmutated suites must be green first (control, every test RUN, none skipped): tests/test_lifecycle_retry.py,
tests/test_lifecycle_retry_live.py, tests/test_lifecycle_locktimeout.py and tests/test_lifecycle_locktimeout_live.py.
Each mutant then breaks one property of src/relaybrain/foundation/postgres/lifecycle.py (R*: the consumer) or
src/relaybrain/runtime_pg_lifecycle.py (D*: the singleton's deferral), the suites named for it run once, every
expected test must be FAIL or ERROR, and the file is restored byte-for-byte (sha256 checked, in a finally block)
before the next mutant. Exit 0 only when the control is green, every mutant compiles and is red on its expected
tests and both files are back to their original bytes.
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
TARGET = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "lifecycle.py"
SINGLETON = ROOT / "src" / "relaybrain" / "runtime_pg_lifecycle.py"
SUITE = "test_lifecycle_retry_live.py"
UNIT = "test_lifecycle_retry.py"
DUNIT = "test_lifecycle_locktimeout.py"
DLIVE = "test_lifecycle_locktimeout_live.py"
T = "test_lifecycle_retry_live.LifecycleRetryLive."
LOCK = T + "test_a_real_lock_timeout_once_is_retried_and_applies"
TIMEOUT = T + "test_a_real_statement_timeout_once_is_retried_and_applies"
SERIAL = T + "test_a_serialization_failure_after_the_whole_apply_once_is_rolled_back_retried_and_applies"
DEADLOCK = T + "test_a_deadlock_after_the_whole_apply_once_is_rolled_back_retried_and_applies"
PERSISTENT = T + "test_a_persistent_transient_error_is_deferred_after_the_bounded_retries_never_denied"
HELD = T + "test_a_real_lock_held_past_every_retry_is_deferred_and_the_next_delivery_applies_once_released"
NON_TRANSIENT = T + "test_a_non_transient_error_denies_at_once"
MARGIN = T + "test_no_retry_runs_into_the_snapshots_margin"
U = "test_lifecycle_retry.TransientRetryTests."
U_BURST = U + "test_a_burst_of_lock_timeouts_that_outlasts_the_retries_is_deferred_never_denied"
U_EACH = U + "test_each_transient_sqlstate_that_outlasts_the_retries_is_deferred"
U_MARGIN = U + "test_a_retry_starts_only_if_it_ends_before_the_snapshots_margin"
D = "test_lifecycle_locktimeout.DeferredApplyTests."
D_BURST = D + "test_a_lock_timeout_burst_is_deferred_the_lease_is_kept_and_the_next_delivery_applies"
D_BOUND = D + "test_the_backoff_grows_and_is_bounded_and_never_ends_the_loop"
D_LAPSE = D + "test_a_snapshot_deferred_past_its_margin_lapses_and_a_fresher_one_resumes"
D_LAPSED = D + "test_a_deferral_while_lapsed_stays_lapsed_and_delivers_the_same_snapshot_again_after_the_backoff"
D_EXIT = D + "test_a_genuine_denial_still_stops_with_exit_3_and_deferrals_alone_never_exit"
D_LIVE = ("test_lifecycle_locktimeout_live.LifecycleLockTimeoutLive."
          "test_a_lock_on_the_grants_held_past_every_retry_defers_never_denies_and_the_same_process_recovers")
CONTROL_COUNTS = {UNIT: 11, SUITE: 8, DUNIT: 5, DLIVE: 1}

# (id, target, suites, ((exact old text (must occur once), new text), ...), property broken, tests that must go red)
MUTANTS = (
    ("R1", TARGET, (SUITE,), (("                if state is None:\n                    raise\n",
                               "                if state is None:\n                    state = 'any'\n"),),
     "retry everything: a non-transient error is retried too", {NON_TRANSIENT}),
    ("R2", TARGET, (SUITE,), (("                if attempt >= len(TRANSIENT_RETRY_DELAYS):\n", "                if False:\n"),
                              ("                delay = TRANSIENT_RETRY_DELAYS[attempt]\n",
                               "                delay = TRANSIENT_RETRY_DELAYS[min(attempt, len(TRANSIENT_RETRY_DELAYS) - 1)]\n")),
     "retry forever: no bound on the number of retries", {PERSISTENT}),
    ("R3", TARGET, (SUITE,), (("                if self._clock() + delay >= deadline:\n", "                if False:\n"),),
     "retry past the snapshot's margin (towards and past exp)", {MARGIN}),
    ("R4", TARGET, (SUITE,), (("        attempt = 0\n",
                               "        attempt = 0\n        held = _transaction(self.connection); shared = held.__enter__()\n"),
                              ("                with _transaction(self.connection) as c:\n"
                               "                    return self._apply_verified(c, payload, digest)\n",
                               "                return self._apply_verified(shared, payload, digest)\n"),
                              ("                _require_idle(self.connection)  # the failed attempt is rolled back, or there is no retry\n", "")),
     "no rollback between attempts: every attempt runs in the first attempt's transaction",
     {LOCK, TIMEOUT, SERIAL, DEADLOCK}),
    ("R5", TARGET, (UNIT, SUITE, DLIVE), (("                if state is not None:\n                    # Lock contention",
                                           "                if False:\n                    # Lock contention"),),
     "a transient refusal that outlasts the retries is recorded as a durable denial again (the DEV exit 3)",
     {U_BURST, U_EACH, U_MARGIN, PERSISTENT, HELD, MARGIN, D_LIVE}),
    ("D1", SINGLETON, (DUNIT, DLIVE), (("            self._defer(state)\n            return None\n",
                                        "            return \"denied\"\n"),),
     "a deferred apply stops the singleton as a denial (exit 3)", {D_BURST, D_BOUND, D_LAPSE, D_LAPSED, D_EXIT, D_LIVE}),
    ("D2", SINGLETON, (DUNIT,), (("        if type(state) is str:\n", "        if False:\n"),),
     "a deferred snapshot is taken as applied (its exp becomes the authority; it is not delivered again)",
     {D_BURST, D_BOUND, D_LAPSE, D_LAPSED}),
    ("D3", SINGLETON, (DUNIT,), (("        return min(DEFERRED_BACKOFF_SECONDS[n-1],self.config.renewal_seconds)\n",
                                  "        return DEFERRED_BACKOFF_SECONDS[n-1]\n"),),
     "the backoff is not bounded by renewal_seconds", {D_BOUND}),
    ("D4", SINGLETON, (DUNIT,), (("self.retry_at=self.clock()+delay\n", "self.retry_at=self.clock()\n"),),
     "no backoff: a deferred snapshot is delivered again at once (a busy loop against the held lock)",
     {D_BURST, D_BOUND}),
    ("D5", SINGLETON, (DUNIT,), (("        if self._past_margin(raw):\n            self._lapse(raw,\"the snapshot was deferred",
                                  "        if False:\n            self._lapse(raw,\"the snapshot was deferred"),),
     "a snapshot deferred past its own margin is delivered again instead of lapsing", {D_LAPSE}),
    ("D6", SINGLETON, (DUNIT,), (("        if self.reason is None and self.retry_at is not None:\n", "        if False:\n"),),
     "a deferral while lapsed is taken as a resume", {D_LAPSED}),
    ("D7", SINGLETON, (DUNIT,), (("        if self.retry_at is not None and now<self.retry_at:return", "        if False:return"),),
     "while lapsed a deferred snapshot is delivered again on every poll, not after the backoff", {D_LAPSED}),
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
    code, outcomes, log = run_suites(tuple(CONTROL_COUNTS))
    ran = {k: v for k, v in outcomes.items() if v != "skipped"}
    counts = {suite: len([k for k in ran if k.startswith(suite[:-3] + ".")]) for suite in CONTROL_COUNTS}
    report["control"] = {"exit": code, "counts": counts, "not_ok": sorted(k for k, v in ran.items() if v != "ok")}
    if code != 0 or counts != CONTROL_COUNTS or set(ran.values()) != {"ok"}:
        print(log[-20000:])
        print(json.dumps(report, indent=1))
        print("CONTROL NOT GREEN: refusing to run mutants")
        return 1
    passed = True
    originals = {path: path.read_bytes() for path in (TARGET, SINGLETON)}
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
