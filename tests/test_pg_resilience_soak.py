"""scripts/pg_resilience_soak.py as a gate (K1 review of 461edf7a, B2): its answers, its outcomes and its signals.

In 3 of the reviewer's 5 soak runs the driver stopped on its own errors, not on the product: a row split on the field
separator inside a backend's query text (IndexError, the source left stopped until the end), and two faults that never
landed scored as "not recovered". These tests pin what the gate now does instead: every answer is one JSON row with
its exact column count; a try whose fault did not land is recorded and tried again, and an event none of whose tries
landed is INCONCLUSIVE, never NOT RECOVERED; a driver error keeps its traceback; the idle-in-transaction state is
confirmed over a window; and a stopped process is always continued. scripts/startup_readiness_mutation_proof.py runs
this module against one mutant per guard.
"""
import importlib.util
import json
import os
import shutil
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("pg_resilience_soak", ROOT / "scripts" / "pg_resilience_soak.py")
soak = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(soak)

# Recorded from a real `psql -X -q -At` session (PostgreSQL 16.15, the CI service image) answering the driver's form
# `SELECT row_to_json(q) FROM (<query>) AS q`, stderr joined to stdout as the driver runs it: a row whose query text
# holds the old field separator and a newline; pg_cancel_backend of a gone backend (a server WARNING line first); a
# boolean, an unnamed column, a NULL and a count; an ERROR (with its LINE and caret lines).
RECORDED_ROW = ('{"pid":4242,"usename":"relaybrain_native","application_name":"relaybrain-pg-source",'
                '"state":"idle in transaction","query":"SELECT a|b\\n  FROM t -- two lines"}')
RECORDED_WARNING = ["WARNING:  PID 0 is not a PostgreSQL backend process", '{"pg_cancel_backend":false}']
RECORDED_TYPES = '{"state":"active","?column?":true,"n":null,"count":3}'
# A pgbench run's summary as the server image's pgbench printed it in the driver's trial (counts as recorded).
RECORDED_PGBENCH = """scaling factor: 5
query mode: simple
number of clients: 4
number of threads: 2
maximum number of tries: 1
duration: 420 s
number of transactions actually processed: 716392
number of failed transactions: 0 (0.000%)
latency average = 2.342 ms
latency stddev = 11.224 ms
initial connection time = 12.885 ms
tps = 1705.741805 (without initial connection time)
"""


def server_line(pid, text, at="2026-10-26 01:10:09.725"):
    """One line of the store's log in its log_line_prefix shape (as the driver's trial recorded it)."""
    return "%s UTC [%d] relaybrain_native@relaybrain %s" % (at, pid, text)


RECORDED_ERROR = ['ERROR:  column "no_such_column" does not exist',
                  "LINE 1: SELECT row_to_json(q) FROM (SELECT no_such_column FROM pg_da...",
                  "                                           ^"]


class FakeSql:
    """Psql's interface: rows() answers from a list of row lists in order (the driver's parsed form)."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.sent = []

    def rows(self, sql, width, timeout=30.0):
        self.sent.append(sql)
        return self.answers.pop(0) if self.answers else []


def make(test, **extra):
    out = tempfile.mkdtemp(prefix="rb-soak-test-")
    test.addCleanup(shutil.rmtree, out, True)
    args = SimpleNamespace(out=out, minutes=21, bound=1.0, pgbench_clients=1, pgbench_jobs=1, pgbench_scale=1,
                           schedule=None, systemctl="systemctl", journalctl="journalctl", user_units=False,
                           source_unit="source", lifecycle_unit="lifecycle", interval=.25)
    for key, value in extra.items():
        setattr(args, key, value)
    s = soak.Soak(args)
    test.addCleanup(s.log_handle.close)
    s.t0 = time.time()
    s.main_pid = lambda unit: 100
    s.state = lambda unit: "active"
    s.journal = lambda unit, since: ""
    s.answers = lambda start, end: {}
    s.say = lambda message: None
    return s


class Tests(unittest.TestCase):
    # ---- answers
    def test_a_row_with_the_separator_and_a_newline_in_a_value_is_one_row_of_its_columns(self):
        rows = soak.json_rows(["", RECORDED_ROW], 5)
        self.assertEqual(rows, [["4242", "relaybrain_native", "relaybrain-pg-source", "idle in transaction",
                                 "SELECT a|b\n  FROM t -- two lines"]])
        self.assertEqual(soak.json_rows(RECORDED_WARNING, 1), [["f"]], "a server WARNING next to a row is skipped")
        self.assertEqual(soak.json_rows([RECORDED_TYPES], 4), [["active", "t", "", "3"]], "psql -At's text form")

    def test_a_row_of_another_width_an_error_and_a_foreign_line_are_driver_errors(self):
        with self.assertRaises(soak.DriverError) as short:
            soak.json_rows([RECORDED_ROW], 4)
        self.assertIn("a row of 5 column(s), expected 4", str(short.exception))
        with self.assertRaises(soak.DriverError) as error:
            soak.json_rows(RECORDED_ERROR, 1)
        self.assertIn('column "no_such_column" does not exist', str(error.exception))
        for line in ("4242|relaybrain_native|relaybrain-pg-source|idle|SELECT 1", "[1, 2]", "7"):
            with self.subTest(line=line), self.assertRaises(soak.DriverError):
                soak.json_rows([line], 1)

    def test_every_select_is_sent_in_the_json_row_form(self):
        sent = []
        psql = soak.Psql.__new__(soak.Psql)
        psql.query = lambda sql, timeout=30.0: sent.append(sql) or [RECORDED_ROW]
        self.assertEqual(len(psql.rows("SELECT pid, usename, application_name, state, coalesce(query,'') FROM x;", 5)), 1)
        self.assertEqual(sent, ["SELECT row_to_json(q) FROM (SELECT pid, usename, application_name, state,"
                                " coalesce(query,'') FROM x) AS q"])

    # ---- outcomes
    def run_event(self, s, handler, name="cancel"):
        with patch.object(soak.Soak, "handlers", lambda self: {name: handler}), patch.object(soak, "AFTER_S", 0):
            outcome = s.event(0, name)
        return outcome, s.record["events"][-1]

    def test_a_try_that_did_not_land_is_tried_again_and_a_later_landing_is_scored(self):
        s = make(self)
        s.wait_ready = lambda after, bound: after + .1
        calls = []

        def handler(event):
            calls.append(1)
            if len(calls) == 1:
                raise soak.NotLanded("no cancel landed on COMMIT in 12 attempts")
            return time.time()
        outcome, event = self.run_event(s, handler)
        self.assertEqual(outcome, "recovered")
        self.assertEqual([t.get("not_landed") for t in event["tries"]], ["no cancel landed on COMMIT in 12 attempts", None])
        self.assertTrue(event["tries"][0]["ready_after_try"])
        self.assertEqual(event["recovery_s"], .1)
        self.assertTrue(event["ok"])

    def test_an_event_none_of_whose_tries_landed_is_inconclusive_never_not_recovered(self):
        s = make(self)
        s.wait_ready = lambda after, bound: after
        outcome, event = self.run_event(s, lambda event: (_ for _ in ()).throw(soak.NotLanded("the server did not end it")))
        self.assertEqual(outcome, "inconclusive")
        self.assertEqual(len(event["tries"]), soak.ATTEMPTS)
        self.assertGreater(soak.ATTEMPTS, 1)
        self.assertFalse(event["ok"])
        self.assertEqual(soak.verdict_of(["recovered", "inconclusive"], {"status": 200, "ready": True}), "INCONCLUSIVE")
        self.assertEqual(soak.verdict_of(["recovered", "NOT RECOVERED", "inconclusive"], {"status": 200, "ready": True}), "FAIL")
        self.assertEqual(soak.verdict_of(["recovered"], {"status": 503, "ready": False}), "FAIL")
        self.assertEqual(soak.verdict_of(["recovered", "recovered"], {"status": 200, "ready": True}), "PASS")

    def test_a_landed_fault_without_recovery_and_a_miss_without_readiness_are_not_recovered(self):
        s = make(self)
        s.wait_ready = lambda after, bound: None
        outcome, event = self.run_event(s, lambda event: time.time())
        self.assertEqual((outcome, event["recovery_s"]), ("NOT RECOVERED", None))
        outcome, event = self.run_event(s, lambda event: (_ for _ in ()).throw(soak.NotLanded("missed")))
        self.assertEqual(outcome, "NOT RECOVERED")
        self.assertEqual(len(event["tries"]), 1)
        self.assertIn("after a try whose fault did not land", event["tries"][0]["error"])
        outcome, event = self.run_event(s, lambda event: (_ for _ in ()).throw(soak.NotRecovered("the lifecycle unit is failed")))
        self.assertEqual(outcome, "NOT RECOVERED")

    def test_a_driver_error_is_recorded_with_its_traceback_and_is_not_a_verdict(self):
        s = make(self)
        s.wait_ready = lambda after, bound: after

        def handler(event):
            return [][0]  # the reviewer's IndexError, inside an act
        outcome, event = self.run_event(s, handler)
        self.assertEqual(outcome, "inconclusive")
        first = event["tries"][0]
        self.assertEqual(first["driver_error"], "IndexError: list index out of range")
        self.assertIn("Traceback (most recent call last)", first["traceback"])
        self.assertIn("in handler", first["traceback"])
        saved = json.load(open(os.path.join(s.out, "events.json")))
        self.assertIn("traceback", saved["events"][-1]["tries"][0])

    def test_a_pgbench_summary_is_read_from_a_recorded_run(self):
        self.assertEqual(soak.pgbench_summary(RECORDED_PGBENCH), (716392, 0, 1705.741805))
        self.assertEqual(soak.pgbench_summary("pgbench: error: connection to server failed"), (None, None, None))

    def test_a_cancel_that_landed_on_another_statement_must_be_recovered_from(self):
        s = make(self)
        s.association = lambda: 4242
        s.sql = SimpleNamespace(query=lambda sql, timeout=30.0: ["NOTICE:  soak: 3 cancels sent"])
        other = [server_line(4242, "ERROR:  canceling statement due to user request"),
                 server_line(4242, "STATEMENT:  SET LOCAL statement_timeout='100ms'")]
        on_commit = [server_line(4242, "ERROR:  canceling statement due to user request", "2026-10-26 01:10:19.725"),
                     server_line(4242, "STATEMENT:  COMMIT", "2026-10-26 01:10:19.725")]
        logs = [other, on_commit]
        s.server_log = lambda since: logs.pop(0) if logs else []
        s.wait_ready = lambda after, bound: None
        with patch.object(soak.time, "sleep", lambda seconds: None), self.assertRaises(soak.NotRecovered) as failed:
            s.ev_cancel_commit({})
        self.assertIn("after a cancel that landed on SET LOCAL", str(failed.exception))
        logs[:] = [other, on_commit]
        s.wait_ready = lambda after, bound: after + .2
        event = {}
        with patch.object(soak.time, "sleep", lambda seconds: None):
            landed = s.ev_cancel_commit(event)
        self.assertEqual(landed, soak.log_time(on_commit[0]))
        self.assertEqual((event["statement"], event["attempts"]), ("COMMIT", 2))
        self.assertEqual(event["misses"], [{"backend": 4242, "sent": "soak: 3 cancels sent",
                                            "landed_on": "SET LOCAL statement_timeout='100ms'", "recovery_s": .2}])

    # ---- the idle-in-transaction confirmation
    def test_the_idle_transaction_is_confirmed_over_a_window(self):
        s = make(self)
        idle = [["idle in transaction", "2026-10-26 00:00:00.1+00"]]
        s.sql = FakeSql([idle] * 40)
        started = time.monotonic()
        self.assertTrue(s.idle_confirmed(4242, window=.2))
        self.assertGreaterEqual(time.monotonic() - started, .2)
        self.assertGreater(len(s.sql.sent), 2)
        for later in ([["idle", "2026-10-26 00:00:00.2+00"]], [["idle in transaction", "2026-10-26 00:00:00.3+00"]], []):
            with self.subTest(later=later):
                s.sql = FakeSql([idle, later] + [idle] * 40)
                self.assertFalse(s.idle_confirmed(4242, window=.2), "a COMMIT on its way ended or renewed it")
        s.sql = FakeSql([[["active", "x"]]])
        self.assertFalse(s.idle_confirmed(4242, window=.2))
        self.assertGreaterEqual(soak.IDLE_WINDOW, .5)

    # ---- the snapshot gap (K1 DEV finding F-LC-1)
    def gap(self, rows, probes, lifecycle_after=("active", 100), raises=None):
        """One snapshot-gap act on fakes: `rows` are the deployment row reads in order (stale flag, expiry epoch),
        `probes` the probe rows; GAP_S and the poll shortened."""
        s = make(self, gap_unit="bridge", deployment="00000000-0000-4000-8000-000000000001")
        calls, state = [], {"lifecycle": ("active", 100)}
        s.state = lambda unit: state["lifecycle"][0] if unit == "lifecycle" else "active"
        s.main_pid = lambda unit: state["lifecycle"][1] if unit == "lifecycle" else 200

        def after_stop(verb, unit, *extra):
            calls.append((verb, unit))
            if verb == "start":
                state["lifecycle"] = lifecycle_after
            return SimpleNamespace(returncode=0)
        s.unit = after_stop
        s.sql = FakeSql(rows)
        if raises is not None:
            s.sql.rows = lambda sql, width, timeout=30.0: (_ for _ in ()).throw(raises)
        s.probe_rows = probes
        event = {}
        with patch.object(soak, "GAP_S", .3), patch.object(soak, "GAP_POLL_S", .01):
            try:
                return s.ev_snapshot_gap(event), event, calls
            except Exception as error:
                error.calls, error.event = calls, event
                raise

    def test_the_snapshot_gap_lands_on_the_stale_row_and_needs_the_same_lifecycle_and_no_200_after_the_expiry(self):
        expiry = time.time()
        rows = [[["f", str(expiry)]], [["t", str(expiry)]]]
        probes = [{"t": expiry - 1, "status": 200, "ready": True, "reason": None},     # before the expiry: fresh
                  {"t": expiry + .02, "status": 200, "ready": True, "reason": None},   # inside the 50 ms tolerance
                  {"t": expiry + .5, "status": 503, "ready": False, "reason": "expired"}]
        resumed, event, calls = self.gap(rows, probes)
        self.assertEqual(calls, [("stop", "bridge"), ("start", "bridge")])
        self.assertGreaterEqual(resumed, expiry)
        self.assertEqual((event["lifecycle_pid"], event["lifecycle_pid_after"], event["lifecycle_after"]), (100, 100, "active"))
        self.assertIn("stale_after_s", event)

    def test_a_200_after_the_expiry_or_a_lifecycle_that_stopped_is_not_recovered(self):
        expiry = time.time()
        rows = [[["t", str(expiry)]]]
        served = [{"t": expiry + .2, "status": 200, "ready": True, "reason": None}]
        with self.assertRaises(soak.NotRecovered) as failed:
            self.gap(rows, served)
        self.assertIn("1 probe(s) answered 200 after the deployment's authority expired", str(failed.exception))
        self.assertEqual(failed.exception.calls, [("stop", "bridge"), ("start", "bridge")])
        for after, label in ((("failed", None), "the F-LC-1 stop: exit 3, never restarted"),
                             (("active", 101), "a restarted lifecycle: another process")):
            with self.subTest(label), self.assertRaises(soak.NotRecovered) as failed:
                self.gap([[["t", str(expiry)]]], [], lifecycle_after=after)
            self.assertIn("after the gap: it stopped instead of lapsing and resuming", str(failed.exception))

    def test_a_gap_in_which_the_row_never_went_stale_did_not_land_and_delivery_always_resumes(self):
        with self.assertRaises(soak.NotLanded):
            self.gap([[["f", str(time.time() + 60)]]] * 100, [])
        with self.assertRaises(soak.DriverError) as failed:
            self.gap([], [], raises=soak.DriverError("psql session ended"))
        self.assertEqual(failed.exception.calls, [("stop", "bridge"), ("start", "bridge")], "started again on an error")

    def test_the_documented_schedule_has_the_gap_and_needs_its_unit(self):
        self.assertIn((13, "snapshot-gap"), soak.EVENTS)
        self.assertGreater(soak.GAP_S, 60, "longer than a snapshot's 60 s lifetime")
        base = ["run", "--container", "c", "--source-unit", "s", "--lifecycle-unit", "l", "--api-config", "a.json",
                "--out", os.path.join(tempfile.mkdtemp(prefix="rb-soak-test-"), "out")]
        with patch("sys.stderr"), self.assertRaises(SystemExit) as refused:
            soak.main(base)
        self.assertEqual(refused.exception.code, 2)
        with patch("sys.stderr"), self.assertRaises(SystemExit):
            soak.main(base + ["--schedule", "1:snapshot-gap"])
        self.assertEqual(soak.parse_schedule("1:snapshot-gap,2:cancel"), ((1.0, "snapshot-gap"), (2.0, "cancel")))

    # ---- signals
    def test_a_stopped_process_is_always_continued(self):
        s = make(self)
        # a child that sleeps, bounded by its own 60 s, stdin /dev/null (posix_spawn: no fork of this process)
        child = os.posix_spawn(sys.executable, [sys.executable, "-I", "-c", "import time; time.sleep(60)"], dict(os.environ),
                               file_actions=[(os.POSIX_SPAWN_OPEN, 0, os.devnull, os.O_RDONLY, 0)])
        self.addCleanup(lambda: (os.kill(child, signal.SIGKILL), os.waitpid(child, 0)))
        with self.assertRaises(IndexError):
            with s.frozen(child):
                self.assertIn(s.proc_state(child), ("T", "t"))
                [][0]
        deadline = time.monotonic() + 5
        while s.proc_state(child) in ("T", "t") and time.monotonic() < deadline:
            time.sleep(.01)
        self.assertNotIn(s.proc_state(child), ("T", "t"), "continued although the block raised")
        self.assertEqual(s.stopped, [])
        with patch.object(soak.Soak, "stop_process", lambda self, pid, bound=5.0: False):
            with self.assertRaises(soak.NotLanded):
                with s.frozen(child):
                    pass
        self.assertNotIn(s.proc_state(child), ("T", "t"))


if __name__ == "__main__":
    unittest.main()
