#!/usr/bin/env python3
"""Mutation proof for the clock-association recovery (K1 production finding F-PROD-5).

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 with pgvector, as the live drill does; for the
production-equivalent drill also RB_TEST_ASSOC_PROD=1 (the production postgresql.conf and pg_hba.conf, TLS) and
optionally RB_TEST_ASSOC_CONTAINER and RB_TEST_ASSOC_LOAD (tests/test_association_recovery_live.py). Run from the
repository root:

    RB_TEST_PG_DSN=... python scripts/association_recovery_mutation_proof.py

The control runs the unit suites (tests/test_association_link.py, tests/test_runtime_supervision.py,
tests/test_pg_service.py) and the live drill unmutated (the storm is left out: RB_TEST_ASSOC_STORM is unset for
every run); every test must pass. Each mutant then removes ONE guard, the same suites run once, every expected
test must be FAIL or ERROR, a mutant with an `alone` test must also be red when ONLY that test runs, and the file
is restored byte for byte (sha256 checked, in a finally block) before the next mutant. Exit 0 only when the
control is green, every mutant is red on its expected tests (and alone where named) and every file is back to its
original bytes.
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
LINK = PG / "association.py"
SUPERVISION = PG / "supervision.py"
CONFIG = PG / "deployment_config.py"
SERVICE = ROOT / "src" / "relaybrain" / "runtime_pg_service.py"
SUITES = ("test_association_link.py", "test_runtime_supervision.py", "test_pg_service.py",
          "test_association_recovery_live.py")
U = "test_association_link.AssociationLinkTests."
P = "test_association_link.ProbeTests."
R = "test_association_link.ReadPinsTests."
S = "test_runtime_supervision.SupervisorRecoveryTests."
V = "test_pg_service.ServiceTests."
L = "test_association_recovery_live.AssociationRecoveryLive."
# Live scenarios a..k; j (docker pause) runs only in the production drill with the server's container.
LIVE_TESTS = 10 + (1 if os.environ.get("RB_TEST_ASSOC_PROD") == "1" and os.environ.get("RB_TEST_ASSOC_CONTAINER") else 0)


def settle_method(text):
    return text[text.index("    def settle(self, error):\n"):text.index("    def _drop(self, state, cause):\n")]


# The round-1 settle (5b35e4a9): trust libpq's IDLE, roll back INTRANS/INERROR in place, drop otherwise.
ROUND_1_SETTLE = '''    def settle(self, error):
        """After every sample: leave the connection IDLE, or drop it so that current() re-opens it."""
        connection = self.connection
        if connection is None:
            return
        state = session_state(connection)
        if state == "IDLE":
            return
        cause = type(error).__name__ if error is not None else "no error"
        if state in ("INTRANS", "INERROR"):
            try:
                connection.rollback()
            except Exception:
                pass
            after = session_state(connection)
            if after == "IDLE":
                self.counts["probed"] += 1
                self._say("rolled back a transaction left %s after %s (backend %s)" % (state, cause, self.backend))
                return
            state = state + "->" + after
        self._drop(state, cause)

'''

# (id, file, ((exact old text or a function of the text (must occur once), new text), ...), guard removed,
#  tests that must go red, test that must go red when it runs alone or None)
MUTANTS = (
    ("R1", LINK, ((settle_method, ROUND_1_SETTLE),
                  ('    if state == "IDLE" and depth == 0:\n        return "IDLE"\n',
                   '    if state == "IDLE":\n        return "IDLE"\n')),
     "the round-1 settle: libpq's IDLE is trusted (no nesting counter, no probe), INERROR is rolled back in place",
     {U + "test_a_cancelled_begin_is_dropped_without_touching_the_socket_and_re_opened",
      U + "test_a_cancelled_commit_leaves_the_session_aborted_and_it_is_dropped",
      S + "test_a_cancelled_begin_is_dropped_re_opened_and_evidence_returns",
      L + "test_h_a_cancel_that_lands_on_begin_is_dropped_re_opened_and_ready_without_exit",
      L + "test_i_a_cancel_that_lands_on_commit_is_dropped_re_opened_and_ready_without_exit",
      L + "test_d_an_aborted_transaction_left_open_is_dropped_and_re_opened"},
     L + "test_h_a_cancel_that_lands_on_begin_is_dropped_re_opened_and_ready_without_exit"),
    ("G1", LINK, (('    if state == "IDLE" and depth == 0:\n        return "IDLE"\n',
                   '    if state == "IDLE":\n        return "IDLE"\n'),),
     "no nesting check: a session libpq reads as IDLE is usable whatever the driver's transaction-block counter",
     {U + "test_a_cancelled_begin_is_dropped_without_touching_the_socket_and_re_opened",
      U + "test_a_non_zero_or_unreadable_nesting_counter_drops_without_any_statement",
      U + "test_current_never_hands_out_an_unusable_session",
      P + "test_usability_needs_idle_and_no_driver_block",
      R + "test_an_unusable_or_autocommit_connection_is_refused_before_any_statement",
      S + "test_a_cancelled_begin_is_dropped_re_opened_and_evidence_returns",
      L + "test_h_a_cancel_that_lands_on_begin_is_dropped_re_opened_and_ready_without_exit"}, None),
    ("G2", LINK, (("        try:\n            self.check(connection)\n", "        try:\n            pass\n"),),
     "no probe: a failed sample's connection is kept whenever it reads as usable",
     {U + "test_a_statement_cancelled_in_its_block_keeps_the_session_after_one_probe",
      U + "test_a_failure_that_left_the_connection_usable_keeps_it_after_one_probe",
      U + "test_a_probe_that_fails_drops_the_connection",
      U + "test_a_probe_must_answer_exactly_one_row_of_1"}, None),
    ("G3", LINK, (('            self._drop("IDLE, probe failed (%s)" % type(failure).__name__, cause)\n            return\n',
                   '            return\n'),),
     "a failed probe keeps the connection",
     {U + "test_a_probe_that_fails_drops_the_connection",
      U + "test_a_probe_must_answer_exactly_one_row_of_1"}, None),
    ("G4", LINK, (('        if found != "IDLE":\n            self._drop(found, cause)\n            return\n',
                   '        if found != "IDLE":\n            return\n'),),
     "after a failed sample a closed, aborted or open session is kept (until the next sample finds it)",
     {U + "test_a_cancelled_commit_leaves_the_session_aborted_and_it_is_dropped",
      U + "test_a_terminated_backend_is_dropped_and_re_opened",
      S + "test_a_cancelled_commit_is_dropped_re_opened_and_evidence_returns",
      L + "test_d_an_aborted_transaction_left_open_is_dropped_and_re_opened",
      L + "test_i_a_cancel_that_lands_on_commit_is_dropped_re_opened_and_ready_without_exit"}, None),
    ("G5", LINK, (("        delay = self.drop_backoff[min(self.drops_in_run - 1, len(self.drop_backoff) - 1)]\n",
                   "        delay = self.drop_backoff[0]\n"),),
     "no backoff between drops: a server that keeps failing fresh sessions is re-opened in a tight loop",
     {U + "test_drops_in_a_run_back_off_and_a_completed_sample_resets_the_run"}, None),
    ("G6", CONFIG, (('    return base+" "+" ".join(key+"="+_quote(value) for key,value in ASSOCIATION_TCP)\n',
                     '    return base\n'),),
     "no TCP liveness on the association socket (keepalives, tcp_user_timeout)",
     {V + "test_the_association_conninfo_adds_tcp_liveness_and_the_pools_keep_theirs",
      L + "test_b_a_terminated_backend_is_re_opened_under_the_same_pins",
      L + "test_h_a_cancel_that_lands_on_begin_is_dropped_re_opened_and_ready_without_exit"}, None),
    ("G7", SUPERVISION, (("        elif new_kind:\n", "        elif False:\n"),),
     "no line when a run's failures turn to a new error type",
     {S + "test_a_run_logs_each_new_failure_type_once_and_the_fatal_reason_names_the_last",
      S + "test_re_open_impossible_ends_the_supervisor_after_the_deadline_and_not_before"}, None),
    ("G8", SUPERVISION, (('            return ("last failure "+failing[3]) if failing is not None else "no sample failed: one is still running"\n',
                          '            return ""\n'),),
     "the fatal reason does not name the last failure",
     {S + "test_a_run_logs_each_new_failure_type_once_and_the_fatal_reason_names_the_last",
      S + "test_re_open_impossible_ends_the_supervisor_after_the_deadline_and_not_before",
      S + "test_a_stalled_association_ends_the_supervisor_after_the_deadline"}, None),
    ("A2", LINK, (('        if self.next_attempt is not None and self.clock() < self.next_attempt:\n'
                   '            raise AssociationUnavailable("re-open backoff")\n',
                   '        raise AssociationUnavailable("re-open backoff")\n'),),
     "no re-open: a dropped association connection is never opened again",
     {U + "test_a_cancelled_begin_is_dropped_without_touching_the_socket_and_re_opened",
      U + "test_a_terminated_backend_is_dropped_and_re_opened",
      U + "test_re_open_failures_back_off_by_the_schedule_then_recover",
      S + "test_a_terminated_session_is_dropped_re_opened_and_evidence_returns",
      V + "test_a_terminated_association_is_re_opened_while_serving",
      L + "test_b_a_terminated_backend_is_re_opened_under_the_same_pins",
      L + "test_e_a_session_held_in_a_transaction_until_the_server_ends_it_is_re_opened",
      L + "test_g_a_re_opened_session_with_changed_pins_fails_closed_and_exits_4",
      L + "test_h_a_cancel_that_lands_on_begin_is_dropped_re_opened_and_ready_without_exit"}, None),
    ("A3", LINK, (("        if changed:\n            _quiet_close(connection)\n",
                   "        if False:\n            _quiet_close(connection)\n"),),
     "re-open without pins: a re-opened session is used whatever its identity",
     {U + "test_a_re_opened_session_with_any_changed_pin_is_closed_unused_and_refused",
      U + "test_a_re_opened_session_with_an_extra_or_missing_pin_is_refused",
      S + "test_a_re_opened_session_with_changed_pins_ends_the_supervisor_at_once",
      L + "test_g_a_re_opened_session_with_changed_pins_fails_closed_and_exits_4"}, None),
    ("A4", SUPERVISION, (('        """End the producers for good; evidence stays invalid; the owner exits the process (on_fatal)."""\n',
                          '        """End the producers for good; evidence stays invalid; the owner exits the process (on_fatal)."""\n'
                          '        return\n'),),
     "no exit: the supervisor never ends, so the process keeps serving 503",
     {S + "test_re_open_impossible_ends_the_supervisor_after_the_deadline_and_not_before",
      S + "test_a_stalled_association_ends_the_supervisor_after_the_deadline",
      S + "test_a_re_opened_session_with_changed_pins_ends_the_supervisor_at_once",
      V + "test_lost_evidence_stops_the_server_exits_4_and_bounds_the_shutdown",
      L + "test_f_re_open_impossible_exits_4_after_the_deadline_and_a_restart_recovers",
      L + "test_g_a_re_opened_session_with_changed_pins_fails_closed_and_exits_4"}, None),
    # The guards around those: the first session's identity, the receipt's incarnation, the bounded exit, and no
    # false exit while there is nothing to associate.
    ("A5", LINK, (('            if pins["session_user"] != self.user or pins["current_user"] != self.user:\n',
                   '            if False:\n'),),
     "first session of any login: the pinned identity is never checked against the configured login",
     {U + "test_open_refuses_a_session_of_another_login_or_application",
      V + "test_an_association_session_of_another_identity_refuses_and_releases"}, None),
    ("A6", SERVICE, (('            if self.link.pinned["postmaster"]!=stamp:raise StartupRefused("primary incarnation changed")\n', ''),),
     "pinned and receipt incarnations may differ at startup",
     {V + "test_pinned_and_receipt_incarnations_must_agree"}, None),
    ("A7", SERVICE, (("timer.daemon=True;timer.start()", "timer.daemon=True"),),
     "no bounded exit: a shutdown that never returns keeps the process alive",
     {V + "test_lost_evidence_stops_the_server_exits_4_and_bounds_the_shutdown"}, None),
    ("A8", SUPERVISION, (('                if state["paused"] or state["host_ns"] is None or now-state["host_ns"]>HOST_PRESENT_NS:\n',
                          '                if state["paused"]:\n'),),
     "false exit: time without host evidence counts as a lost association producer",
     {S + "test_missing_host_evidence_or_a_pause_never_ends_the_supervisor"}, None),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def environment():
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    env.pop("RB_TEST_ASSOC_STORM", None)
    return env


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
    report = {"production_drill": os.environ.get("RB_TEST_ASSOC_PROD") == "1", "control": None, "mutants": []}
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
    originals = {path: path.read_bytes() for path in (LINK, SUPERVISION, SERVICE, CONFIG)}
    sums = {path: hashlib.sha256(data).hexdigest() for path, data in originals.items()}
    for mid, target, pairs, guard, expected, alone in MUTANTS:
        text = originals[target].decode("utf-8")
        anchors = [(a(text) if callable(a) else a, b) for a, b in pairs]
        if any(not a or text.count(a) != 1 for a, _ in anchors):
            report["mutants"].append({"id": mid, "error": "anchor not found exactly once"})
            passed = False
            continue
        for a, b in anchors:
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
