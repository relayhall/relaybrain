#!/usr/bin/env python3
"""Mutation proof for the startup and /healthz readiness under a lifecycle apply (K1 DEV finding F-DEV46-1), for
a clock sample that fails at startup (K1 review of 461edf7a, B1 and N3) and for the soak driver as a reproducible
gate (B2: scripts/pg_resilience_soak.py, tests/test_pg_resilience_soak.py).

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 with pgvector, as the live drill does
(tests/test_startup_readiness_live.py). Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/startup_readiness_mutation_proof.py

The control runs the unit suites (tests/test_postgres_readiness.py, tests/test_pg_service.py,
tests/test_native_postgres.py, tests/test_pg_resilience_soak.py) and the live drill unmutated; every test must pass and all six live scenarios
must run. Each mutant then removes ONE guard, the same suites run once, every expected test must be FAIL or ERROR,
a mutant with an `alone` test must also be red when ONLY that test runs, and the file is restored byte for byte
(sha256 checked, in a finally block) before the next mutant. Exit 0 only when the control is green, every mutant is
red on its expected tests (and alone where named) and every file is back to its original bytes.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PG = ROOT / "src" / "relaybrain" / "foundation" / "postgres"
READINESS = PG / "readiness.py"
NATIVE = PG / "native.py"
SERVICE = ROOT / "src" / "relaybrain" / "runtime_pg_service.py"
SOAK = ROOT / "scripts" / "pg_resilience_soak.py"
SUITES = ("test_postgres_readiness.py", "test_pg_service.py", "test_native_postgres.py", "test_pg_resilience_soak.py",
          "test_startup_readiness_live.py")
R = "test_postgres_readiness.Tests."
V = "test_pg_service.ServiceTests."
N = "test_native_postgres.Tests."
L = "test_startup_readiness_live.StartupReadinessLive."
D = "test_pg_resilience_soak.Tests."
LIVE_TESTS = 6

# (id, file, ((exact old text (must occur once), new text), ...), guard removed, tests that must go red,
#  test that must go red when it runs alone or None)
MUTANTS = (
    ("S1", SERVICE, (("            asyncio.run(self._startup_readiness(ready,c.ready_wait))\n",
                      '            if asyncio.run(ready()) is not True:raise StartupRefused("lifecycle/readiness prerequisite")\n'),),
     "the one-shot startup check of 46978556 restored: one readiness answer decides, a lock timeout exits 3",
     {V + "test_startup_rides_out_a_held_deployment_row_within_ready_wait",
      V + "test_a_row_held_for_the_whole_ready_wait_refuses_with_the_transient_reason",
      L + "test_a_the_source_starts_while_a_lifecycle_apply_holds_the_deployment_row",
      L + "test_b_the_restart_after_exit_4_survives_a_held_deployment_row"},
     L + "test_a_the_source_starts_while_a_lifecycle_apply_holds_the_deployment_row"),
    ("S2", SERVICE, (("            if not verdict.transient:raise StartupRefused",
                      '            if verdict.reason=="lock_timeout" or not verdict.transient:raise StartupRefused'),),
     "a lock timeout at startup is taken as a verdict (refused at once)",
     {V + "test_startup_rides_out_a_held_deployment_row_within_ready_wait",
      V + "test_a_row_held_for_the_whole_ready_wait_refuses_with_the_transient_reason",
      L + "test_a_the_source_starts_while_a_lifecycle_apply_holds_the_deployment_row",
      L + "test_b_the_restart_after_exit_4_survives_a_held_deployment_row"},
     L + "test_b_the_restart_after_exit_4_survives_a_held_deployment_row"),
    ("S3", SERVICE, (("            if time.monotonic()-started>=wait:\n                raise StartupNotReady(\"lifecycle",
                      "            if False:\n                raise StartupNotReady(\"lifecycle"),),
     "no ready_wait bound: a transient answer is re-checked for ever",
     {V + "test_a_row_held_for_the_whole_ready_wait_refuses_with_the_transient_reason"}, None),
    ("S4", SERVICE, (('            if not verdict.transient:raise StartupRefused("lifecycle/readiness prerequisite (%s)"%verdict.reason)\n', ""),),
     "a verdict (denied, not initialized, expired: the N3 exit 3) is re-checked instead of refused at once",
     {V + "test_a_verdict_refuses_at_once_with_its_reason"}, None),
    ("C1", READINESS, (('                    if (reason!="lock_timeout" or self.closed', "                    if (True or self.closed"),),
     "the 25 ms abort inside a check restored: one lock timeout ends the check (no re-read)",
     {R + "test_a_lock_held_briefly_is_ridden_out_inside_one_check",
      R + "test_a_lock_held_past_the_budget_is_a_named_transient_not_ready_never_an_exception",
      L + "test_d_a_probe_during_an_apply_length_hold_answers_ready"},
     L + "test_d_a_probe_during_an_apply_length_hold_answers_ready"),
    ("C2", READINESS, ((" or self.pools.closed\n                            or time.monotonic()-started>CHECK_BUDGET-LOCK_RETRY_MARGIN):",
                        " or self.pools.closed):"),),
     "an unbounded re-read: a check waits on a held row past its 250 ms budget",
     {R + "test_a_lock_held_past_the_budget_is_a_named_transient_not_ready_never_an_exception",
      L + "test_c_healthz_under_a_held_deployment_row_answers_not_ready_with_its_reason_and_recovers"}, None),
    ("C3", READINESS, (('    if state=="55P03":return "lock_timeout"', '    if False:return "lock_timeout"'),),
     "a lock timeout (SQLSTATE 55P03) is not recognised: it becomes the verdict `error`",
     {R + "test_a_lock_held_briefly_is_ridden_out_inside_one_check",
      R + "test_a_lock_held_past_the_budget_is_a_named_transient_not_ready_never_an_exception",
      V + "test_startup_rides_out_a_held_deployment_row_within_ready_wait",
      L + "test_a_the_source_starts_while_a_lifecycle_apply_holds_the_deployment_row"}, None),
    ("C4", READINESS, (('state.startswith("08") or state in ("57P01","57P02","57P03")', "False"),
                       ('    if state is None and _kind(error,"OperationalError"):return "connection"', "    pass")),
     "a lost connection is not a transient: it becomes the verdict `error`",
     {R + "test_other_errors_are_classified_and_never_repeated_inside_a_check"}, None),
    ("C5", READINESS, (('            if time.monotonic()-started>CHECK_BUDGET:return Verdict(False,"slow")\n', ""),),
     "a check that outran its 250 ms budget still answers ready",
     {R + "test_clock_evidence_and_closed_and_slow"}, None),
    # K1 review of 461edf7a: B1 (a ClockUnavailable at startup exited 3) and N3 (OperationalError subclasses)
    ("S5", SERVICE, (("            self._warm_up(c.ready_wait)  # warm-up sample; never synchronized alone\n",
                      "            self.collector.collect()  # warm-up sample; never synchronized alone\n"),),
     "the one-shot warm-up sample of 461edf7a restored: a ClockUnavailable at startup refuses (exit 3)",
     {V + "test_a_transient_clock_failure_at_the_warm_up_is_sampled_again_within_ready_wait",
      V + "test_a_clock_unavailable_for_the_whole_ready_wait_is_not_ready_never_a_verdict",
      L + "test_e_a_clock_sample_failing_at_startup_and_at_the_restart_after_exit_4_is_sampled_again",
      L + "test_f_a_clock_unavailable_for_the_whole_ready_wait_exits_5_for_a_restart_never_3"},
     L + "test_e_a_clock_sample_failing_at_startup_and_at_the_restart_after_exit_4_is_sampled_again"),
    ("S6", SERVICE, (("    except StartupNotReady as error:\n        code=EXIT_NOT_READY\n",
                      "    except StartupNotReady as error:\n        code=3\n"),),
     "a start that met only transients exits 3 (never restarted) instead of 5",
     {V + "test_main_exit_codes_are_explicit",
      L + "test_f_a_clock_unavailable_for_the_whole_ready_wait_exits_5_for_a_restart_never_3"},
     L + "test_f_a_clock_unavailable_for_the_whole_ready_wait_exits_5_for_a_restart_never_3"),
    ("S7", SERVICE, (("            except ClockUnavailable:\n                if time.monotonic()-started>=wait:",
                      "            except Exception:\n                if time.monotonic()-started>=wait:"),),
     "every warm-up error is sampled again (a helper that cannot be opened is no longer a verdict)",
     {V + "test_clock_evidence_unavailable_refuses_within_bound"}, None),
    ("S8", SERVICE, (('                if time.monotonic()-started>=wait:\n                    raise StartupNotReady("clock warm-up',
                      '                if time.monotonic()-started>=wait*20:\n                    raise StartupNotReady("clock warm-up'),),
     "the warm-up's ready_wait bound is not kept",
     {V + "test_a_clock_unavailable_for_the_whole_ready_wait_is_not_ready_never_a_verdict"}, None),
    ("S9", SERVICE, (('                raise StartupNotReady("clock evidence unavailable (for %s s)"',
                      '                raise StartupRefused("clock evidence unavailable (for %s s)"'),),
     "no clock evidence within ready_wait is a verdict (exit 3)",
     {V + "test_clock_never_ready_refuses_after_bounded_wait"}, None),
    ("S10", SERVICE, (('                if self.supervisor.fatal is not None:raise StartupRefused("clock evidence producer lost")\n', ""),),
     "a producer lost on an identity verdict before serving is taken as a transient (exit 5)",
     {V + "test_a_producer_lost_before_serving_is_a_verdict"}, None),
    ("S11", SERVICE, (('                raise StartupNotReady("lifecycle/readiness prerequisite (%s for %s s)"',
                       '                raise StartupRefused("lifecycle/readiness prerequisite (%s for %s s)"'),),
     "a readiness transient that lasts the whole ready_wait exits 3",
     {V + "test_a_row_held_for_the_whole_ready_wait_refuses_with_the_transient_reason"}, None),
    ("S12", SERVICE, (('            if not verdict.transient:raise StartupRefused("lifecycle/readiness prerequisite (%s)"',
                       '            if not verdict.transient:raise StartupNotReady("lifecycle/readiness prerequisite (%s)"'),),
     "a readiness verdict (the N3 expired checkpoint) exits 5 and loops",
     {V + "test_a_verdict_refuses_at_once_with_its_reason"}, None),
    ("C6", READINESS, (('    if state is None and _kind(error,"OperationalError"):return "connection"',
                        '    if state is None and type(error).__name__=="OperationalError":return "connection"'),),
     "only the exact type OperationalError is a lost connection (N3: its subclasses become the verdict `error`)",
     {R + "test_operational_error_subclasses_without_a_sqlstate_are_a_lost_connection"}, None),
    ("C7", READINESS, (('    if _kind(error,"PoolClosed"):return "closed"\n', ""),),
     "a closed pool is taken as a lost connection (a transient) instead of the verdict `closed`",
     {R + "test_operational_error_subclasses_without_a_sqlstate_are_a_lost_connection"}, None),
    # the soak driver (B2)
    ("D1", SOAK, (("        if not isinstance(pairs, list) or len(pairs) != width:\n", "        if not isinstance(pairs, list):\n"),),
     "no column-count check on an answer row",
     {D + "test_a_row_of_another_width_an_error_and_a_foreign_line_are_driver_errors"}, None),
    ("D2", SOAK, (('        if outcome is None:\n            outcome = "inconclusive"\n',
                   '        if outcome is None:\n            outcome = "NOT RECOVERED"\n'),),
     "an event none of whose faults landed is scored NOT RECOVERED (the review's runs 1 and 3, the 46978556 control)",
     {D + "test_an_event_none_of_whose_tries_landed_is_inconclusive_never_not_recovered",
      D + "test_a_driver_error_is_recorded_with_its_traceback_and_is_not_a_verdict"}, None),
    ("D3", SOAK, (("ATTEMPTS = 3        #", "ATTEMPTS = 1        #"),),
     "a try that did not land is not tried again",
     {D + "test_a_try_that_did_not_land_is_tried_again_and_a_later_landing_is_scored"}, None),
    ("D4", SOAK, (("            first = row[0][1]\n            if time.monotonic() >= end:\n                return True\n",
                   "            first = row[0][1]\n            return True\n"),),
     "the idle-in-transaction state is read once, not confirmed over the window",
     {D + "test_the_idle_transaction_is_confirmed_over_a_window"}, None),
    ("D5", SOAK, (("            yield\n        finally:\n            self.signal(pid, signal.SIGCONT)\n",
                   "            yield\n        finally:\n            pass\n"),),
     "a stopped process is not continued when the act raises",
     {D + "test_a_stopped_process_is_always_continued"}, None),
    ("D6", SOAK, (('                tried["traceback"] = traceback.format_exc()[-3000:]\n', ""),),
     "a driver error is recorded without its traceback",
     {D + "test_a_driver_error_is_recorded_with_its_traceback_and_is_not_a_verdict"}, None),
    ("D7", SOAK, (('        return json_rows(self.query("SELECT row_to_json(q) FROM (%s) AS q" % sql.strip().rstrip(";"), timeout), width)\n',
                   "        return json_rows(self.query(sql, timeout), width)\n"),),
     "the query is not sent in the JSON row form",
     {D + "test_every_select_is_sent_in_the_json_row_form"}, None),
    ("D8", SOAK, (("            if again is None:\n", "            if False:\n"),),
     "a try that did not land passes over a source that is not ready again",
     {D + "test_a_landed_fault_without_recovery_and_a_miss_without_readiness_are_not_recovered"}, None),
    ("D9", SOAK, (('                if ready is None:\n                    raise NotRecovered("not 200 ready within %.0f s after a cancel',
                   '                if False:\n                    raise NotRecovered("not 200 ready within %.0f s after a cancel'),),
     "a cancel that landed on another statement is not followed by a readiness check",
     {D + "test_a_cancel_that_landed_on_another_statement_must_be_recovered_from"}, None),
    ("H1", NATIVE, (('        return JSONResponse({"ready":False,"reason":verdict.reason},status_code=503)\n',
                     '        return JSONResponse({"ready":False},status_code=503)\n'),),
     "a 503 without its reason",
     {N + "test_healthz_names_the_reason_of_not_ready_and_never_fails",
      L + "test_c_healthz_under_a_held_deployment_row_answers_not_ready_with_its_reason_and_recovers"}, None),
    ("H2", NATIVE, (('        try:verdict=await readiness.check()\n'
                     '        except Exception:return JSONResponse({"ready":False,"reason":"error"},status_code=503)\n',
                     '        verdict=await readiness.check()\n'),),
     "a readiness check that raises answers 500",
     {N + "test_healthz_names_the_reason_of_not_ready_and_never_fails"}, None),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def environment():
    return dict(os.environ, PYTHONPATH=str(ROOT / "src"))


def parse(stderr, outcomes):
    for name, where, status in RESULT_LINE.findall(stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    for status, name, where in SUMMARY_LINE.findall(stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status


def run_suites():
    outcomes, logs, codes = {}, [], []
    for suite in SUITES:
        proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", suite, "-v"],
                              cwd=ROOT, env=environment(), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=3000)
        codes.append(proc.returncode)
        logs.append(proc.stderr)
        parse(proc.stderr, outcomes)
    return max(codes), outcomes, "\n".join(logs)


def run_alone(test):
    proc = subprocess.run([sys.executable, "-m", "unittest", "-v", test], cwd=ROOT / "tests", env=environment(),
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3000)
    outcomes = {}
    parse(proc.stderr, outcomes)
    return proc.returncode, outcomes.get(test)


def main():
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is not set: refusing (the live drill would skip and prove nothing)")
        return 2
    report = {"control": None, "mutants": []}
    code, outcomes, log = run_suites()
    ran = {k: v for k, v in outcomes.items() if v != "skipped"}
    live = [k for k in ran if k.startswith(L)]
    report["control"] = {"exit": code, "tests": len(ran), "live": len(live), "live_expected": LIVE_TESTS,
                         "not_ok": sorted(k for k, v in ran.items() if v != "ok")}
    if code != 0 or len(live) != LIVE_TESTS or set(ran.values()) != {"ok"}:
        print(log[-20000:])
        print(json.dumps(report, indent=1))
        print("CONTROL NOT GREEN: refusing to run mutants")
        return 1
    passed = True
    originals = {path: path.read_bytes() for path in (READINESS, NATIVE, SERVICE, SOAK)}
    sums = {path: hashlib.sha256(data).hexdigest() for path, data in originals.items()}
    for mid, target, pairs, guard, expected, alone in MUTANTS:
        text = originals[target].decode("utf-8")
        if any(text.count(a) != 1 for a, _ in pairs):
            report["mutants"].append({"id": mid, "error": "anchor not found exactly once"})
            passed = False
            continue
        for a, b in pairs:
            text = text.replace(a, b)
        alone_result = None
        try:
            target.write_bytes(text.encode("utf-8"))
            compiled = subprocess.run([sys.executable, "-c", "import ast,sys; ast.parse(open(sys.argv[1]).read())", str(target)],
                                      stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
            code, outcomes, log = run_suites()
            if alone:
                alone_result = run_alone(alone)
        finally:
            target.write_bytes(originals[target])
        restored = all(hashlib.sha256(path.read_bytes()).hexdigest() == sums[path] for path in sums)
        red = sorted(k for k, v in outcomes.items() if v in ("FAIL", "ERROR"))
        missing = sorted(t for t in expected if outcomes.get(t) not in ("FAIL", "ERROR"))
        alone_red = alone is None or (alone_result[0] != 0 and alone_result[1] in ("FAIL", "ERROR"))
        ok = compiled.returncode == 0 and code != 0 and not missing and restored and alone_red
        passed &= ok
        entry = {"id": mid, "file": target.name, "guard": guard, "compiles": compiled.returncode == 0,
                 "exit": code, "red": [r.split(".", 1)[-1] for r in red], "expected_red_missing": missing,
                 "restored": "sha256 equal" if restored else "MISMATCH", "verdict": "red" if ok else "NOT RED"}
        if alone:
            entry["alone"] = {"test": alone.split(".", 1)[-1], "exit": alone_result[0], "outcome": alone_result[1]}
        report["mutants"].append(entry)
    print(json.dumps(report, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
