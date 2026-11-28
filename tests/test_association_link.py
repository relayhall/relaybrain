"""The association connection's recovery state machine (K1 production finding F-PROD-5), without a server.

The connections are tests/support/psycopg_fake.py: a stand-in for psycopg 3.3.6's Connection that models its
transaction-block nesting counter, its refusals and the server's answers to a cancel or a terminate. The fake's
traces for five fault scenarios are pinned below to the traces REAL psycopg produced on a real PostgreSQL 16.15
(RECORDED), and tests/test_association_recovery_live.py re-derives them on the drill server every run. The pin
reads go through the real `read_pins`. The real-server behaviour of the whole entrypoint is the live drill.
"""
import unittest

from relaybrain.foundation.postgres import association as a
from support import psycopg_fake as pf

PINS = {"session_user": "relaybrain_native", "current_user": "relaybrain_native",
        "application_name": "relaybrain-pg-source", "server_address": "10.0.0.2", "server_port": 5432,
        "postmaster": "2026-10-24 21:49:00.1+00", "ssl": True, "ssl_version": "TLSv1.3", "search_path": '"$user", public',
        "statement_timeout": "0", "lock_timeout": "0", "idle_in_transaction_session_timeout": "60000",
        "idle_session_timeout": "0", "default_transaction_read_only": "off",
        "default_transaction_isolation": "read committed", "default_transaction_deferrable": "off"}
NAMES = list(a.PIN_FIELDS) + ["backend_pid"]
PIN_READ = ["BEGIN", "SET TRANSACTION READ ONLY", "SET LOCAL statement_timeout='2s'", "SET LOCAL lock_timeout='1s'",
            a.PIN_SQL, "COMMIT"]
PROBE = ["BEGIN", "SET LOCAL statement_timeout='1s'", "SELECT 1", "COMMIT"]  # the probe block on the wire

# drive() on REAL psycopg 3.3.6 (binary) against a real PostgreSQL 16.15 (the pinned pgvector image), recorded on
# the lane on 25 Oct 2026 with psycopg_fake.RealInject: [step, outcome, returned row, [status, nesting, closed,
# broken]]. test_association_recovery_live.test_k_* compares the fake with real psycopg again on every live run.
RECORDED = {
    'begin_cancelled': [
        ["opened", "ok", None, ["IDLE", 0, False, False]],
        ["block", "QueryCanceled", None, ["IDLE", 1, False, False]],
        ["block again", "AssertionError", None, ["IDLE", 1, False, False]],
        ["block a third time", "AssertionError", None, ["IDLE", 1, False, False]],
        ["rollback", "ProgrammingError", None, ["IDLE", 1, False, False]],
        ["block after rollback", "AssertionError", None, ["IDLE", 1, False, False]],
        ["close", "ok", "None", ["UNKNOWN", 1, True, False]],
    ],
    'commit_cancelled': [
        ["opened", "ok", None, ["IDLE", 0, False, False]],
        ["block", "QueryCanceled", None, ["INERROR", 0, False, False]],
        ["block again", "InFailedSqlTransaction", None, ["INERROR", 1, False, False]],
        ["block a third time", "InFailedSqlTransaction", None, ["INERROR", 2, False, False]],
        ["rollback", "ProgrammingError", None, ["INERROR", 2, False, False]],
        ["block after rollback", "InFailedSqlTransaction", None, ["INERROR", 3, False, False]],
        ["close", "ok", "None", ["UNKNOWN", 3, True, False]],
    ],
    'statement_cancelled_in_block': [
        ["opened", "ok", None, ["IDLE", 0, False, False]],
        ["block", "QueryCanceled", None, ["IDLE", 0, False, False]],
        ["block again", "ok", "(1,)", ["IDLE", 0, False, False]],
        ["block a third time", "ok", "(1,)", ["IDLE", 0, False, False]],
        ["rollback", "ok", "None", ["IDLE", 0, False, False]],
        ["block after rollback", "ok", "(1,)", ["IDLE", 0, False, False]],
        ["close", "ok", "None", ["UNKNOWN", 0, True, False]],
    ],
    'terminated_while_idle': [
        ["opened", "ok", None, ["IDLE", 0, False, False]],
        ["terminated", "ok", None, ["IDLE", 0, False, False]],
        ["block", "AdminShutdown", None, ["UNKNOWN", 1, True, True]],
        ["block again", "OperationalError", None, ["UNKNOWN", 1, True, True]],
        ["block a third time", "OperationalError", None, ["UNKNOWN", 1, True, True]],
        ["rollback", "OperationalError", None, ["UNKNOWN", 1, True, True]],
        ["block after rollback", "OperationalError", None, ["UNKNOWN", 1, True, True]],
        ["close", "ok", "None", ["UNKNOWN", 1, True, True]],
    ],
    'terminated_during_a_statement': [
        ["opened", "ok", None, ["IDLE", 0, False, False]],
        ["block", "AdminShutdown", None, ["UNKNOWN", 1, True, True]],
        ["block again", "OperationalError", None, ["UNKNOWN", 1, True, True]],
        ["block a third time", "OperationalError", None, ["UNKNOWN", 1, True, True]],
        ["rollback", "OperationalError", None, ["UNKNOWN", 1, True, True]],
        ["block after rollback", "OperationalError", None, ["UNKNOWN", 1, True, True]],
        ["close", "ok", "None", ["UNKNOWN", 1, True, True]],
    ],
}


class Reopen:
    """A queued connect() outcome: the connection is made, then `fault` is scheduled on it before the pin read."""

    def __init__(self, word, kind):
        self.word, self.kind = word, kind


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Harness:
    """A link over fake psycopg connections; each connect() hands out the next queued outcome: a pins dict (the row
    the pin read answers), an exception (connect fails) or a Reopen (connected, then that fault in the pin read)."""

    def __init__(self, test, backoff=a.BACKOFF, reader=a.read_pins, answers=None):
        self.test = test
        self.clock = Clock()
        self.lines = []
        self.made = []
        self.outcomes = []
        self.pid = 100
        self.answers = dict(answers or {})
        self.link = a.AssociationLink(self.connect, "conninfo-fixture", user="relaybrain_native",
                                      application_name="relaybrain-pg-source", pins=reader, clock=self.clock,
                                      backoff=backoff, log=self.lines.append)

    def connect(self, conninfo):
        self.test.assertEqual(conninfo, "conninfo-fixture", "every re-open uses the original conninfo")
        outcome = self.outcomes.pop(0) if self.outcomes else dict(PINS)
        if isinstance(outcome, Exception):
            raise outcome
        self.pid += 1
        pins = dict(PINS) if isinstance(outcome, Reopen) else outcome
        answers = dict(self.answers)
        answers[a.PIN_SQL] = (list(pins) + ["backend_pid"], [tuple(pins.values()) + (self.pid,)])
        connection = pf.FakePsycopgConnection(answers, backend_pid=self.pid)
        connection.pins = pins  # the stand-in reader of the extra/missing-pin test reads this
        if isinstance(outcome, Reopen):
            connection.fault(outcome.word, outcome.kind)
        self.made.append(connection)
        return connection


def sample(connection):
    """What one primary sample does on its connection (clock_collector.primary_sql_receipt's shape)."""
    with connection.transaction():
        with connection.cursor() as cursor:
            cursor.execute("SET TRANSACTION READ ONLY")
            cursor.execute("SELECT 1")
            return cursor.fetchone()


def run(link, connection):
    """One sample and its settle, as the supervisor's primary loop runs them; the sample's error or None."""
    try:
        sample(connection)
        error = None
    except Exception as failure:  # noqa: B902 - AssertionError included, as psycopg raises it
        error = failure
    link.settle(error)
    return error


class FakeDriverTests(unittest.TestCase):
    def test_the_fake_answers_the_traces_real_psycopg_produced(self):
        for scenario in pf.SCENARIOS:
            with self.subTest(scenario=scenario):
                connection = pf.FakePsycopgConnection()
                self.assertEqual(pf.drive(connection, pf.FakeInject(connection), scenario, pf.LONG_STATEMENT),
                                 RECORDED[scenario])

    def test_the_fake_status_enum_is_psycopgs(self):
        try:
            from psycopg.pq import TransactionStatus
        except ImportError:
            self.skipTest("psycopg not installed")
        self.assertEqual({s.name: s.value for s in TransactionStatus},
                         {s.name: s.value for s in pf.TransactionStatus})

    def test_the_fake_exception_names_and_bases_are_psycopgs(self):
        try:
            from psycopg import errors
        except ImportError:
            self.skipTest("psycopg not installed")
        for name in ("QueryCanceled", "AdminShutdown", "InFailedSqlTransaction", "OperationalError",
                     "ProgrammingError", "InternalError"):
            with self.subTest(name=name):
                self.assertEqual([k.__name__ for k in getattr(errors, name).__mro__],
                                 [k.__name__ for k in getattr(pf, name).__mro__])

    def test_the_nesting_counter_is_where_psycopg_keeps_it(self):
        try:
            import psycopg
        except ImportError:
            self.skipTest("psycopg not installed")
        self.assertEqual(psycopg.__version__, "3.3.6", "the fake models psycopg 3.3.6; re-record on an upgrade")
        from psycopg import _connection_base, transaction  # noqa: PLC0415 - where 3.3.6 keeps and moves it
        self.assertIn("_num_transactions", _connection_base.BaseConnection.__init__.__code__.co_names)
        for function in (transaction.BaseTransaction._push_savepoint, transaction.BaseTransaction._pop_savepoint):
            self.assertIn("_num_transactions", function.__code__.co_names)


class AssociationLinkTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.link = self.h.link
        self.first = self.link.open()

    def test_open_pins_the_first_identity_through_the_real_pin_read(self):
        self.assertIs(self.first, self.h.made[0])
        self.assertEqual(self.link.pinned, PINS)
        self.assertEqual(self.link.backend, 101)
        self.assertEqual(self.first.sent, PIN_READ)
        self.assertIs(self.link.current(), self.first)
        self.assertEqual(self.h.lines, [])

    def test_a_statement_cancelled_in_its_block_keeps_the_session_after_one_probe(self):
        self.first.fault("STATEMENT", "cancel")
        before = len(self.first.sent)
        self.assertEqual(type(run(self.link, self.first)).__name__, "QueryCanceled")
        self.assertIs(self.link.connection, self.first, "rolled back by psycopg's block, then proven by the probe")
        self.assertEqual(self.first.sent[before:], ["BEGIN", "SET TRANSACTION READ ONLY", "ROLLBACK"] + PROBE)
        self.assertEqual(self.link.counts, {"probed": 1, "dropped": 0, "reopened": 0, "reopen_failed": 0})
        self.assertEqual(self.h.lines, [], "a kept connection writes no line")
        self.assertIsNone(run(self.link, self.link.current()))

    def test_a_cancelled_begin_is_dropped_without_touching_the_socket_and_re_opened(self):
        # Review round 1, B1: psycopg pushed the block before BEGIN; the cancel left the session IDLE, nesting 1.
        self.first.fault("BEGIN", "cancel")
        error = run(self.link, self.first)
        self.assertEqual(type(error).__name__, "QueryCanceled")
        self.assertEqual(pf.snapshot(self.first), ["UNKNOWN", 1, True, False], "closed by the link")
        self.assertEqual(self.first.sent[-1], "BEGIN", "nothing was sent after the failed BEGIN: no probe, no rollback")
        self.assertEqual(self.first.rollback_calls, 0)
        self.assertIsNone(self.link.connection)
        self.assertEqual(self.h.lines, ["relaybrain-pg-source: association connection dropped (state IDLE, nesting 1 after"
                                        " QueryCanceled, backend 101); re-opening under the pinned identity in 0.00 s"])
        second = self.link.current()
        self.assertIs(second, self.h.made[1])
        self.assertIn("re-opened on attempt 1 (backend 102); identity pins equal", self.h.lines[-1])
        for _ in range(5):
            self.assertIsNone(run(self.link, self.link.current()), "evidence returns at once on the new session")

    def test_the_round_1_state_after_a_cancelled_begin_would_fail_every_later_sample(self):
        # The defect itself, on the fake: kept as it is, the connection answers AssertionError without sending.
        self.first.fault("BEGIN", "cancel")
        try:
            sample(self.first)
        except Exception as error:  # noqa: B902
            self.assertEqual(type(error).__name__, "QueryCanceled")
        sent = list(self.first.sent)
        for _ in range(3):
            with self.assertRaises(AssertionError):
                sample(self.first)
        self.first.terminate()
        with self.assertRaises(AssertionError):
            sample(self.first)
        self.assertEqual(self.first.sent, sent, "not one byte reached the server: a terminate goes unnoticed")
        self.assertEqual(a.session_state(self.first), "IDLE", "libpq alone reads it as usable")
        self.assertEqual(a.usability(self.first), "IDLE, nesting 1")

    def test_a_cancelled_commit_leaves_the_session_aborted_and_it_is_dropped(self):
        # The PROD signature (24 Oct): COMMIT cancelled, the session INERROR with psycopg's counter back at 0.
        self.first.fault("COMMIT", "cancel")
        self.assertEqual(type(run(self.link, self.first)).__name__, "QueryCanceled")
        self.assertIsNone(self.link.connection)
        self.assertEqual(self.first.sent[-1], "COMMIT", "dropped without a rollback or a probe on the aborted session")
        self.assertIn("connection dropped (state INERROR after QueryCanceled, backend 101)", self.h.lines[0])
        self.assertIsNone(run(self.link, self.link.current()))
        self.assertEqual(self.link.counts, {"probed": 0, "dropped": 1, "reopened": 1, "reopen_failed": 0})

    def test_a_terminated_backend_is_dropped_and_re_opened(self):
        self.first.terminate()
        self.assertEqual(type(run(self.link, self.first)).__name__, "AdminShutdown")
        self.assertIsNone(self.link.connection)
        self.assertIn("connection dropped (state CLOSED after AdminShutdown, backend 101)", self.h.lines[0])
        self.assertIs(self.link.current(), self.h.made[1])

    def test_a_failure_that_left_the_connection_usable_keeps_it_after_one_probe(self):
        # e.g. local_primary's own checks refused after the SQL receipt completed.
        before = len(self.first.sent)
        self.link.settle(RuntimeError("clock evidence unavailable"))
        self.assertIs(self.link.connection, self.first)
        self.assertEqual(self.first.sent[before:], PROBE)
        self.assertEqual(pf.snapshot(self.first), ["IDLE", 0, False, False])
        self.assertEqual(self.link.counts["probed"], 1)

    def test_a_probe_that_fails_drops_the_connection(self):
        for label, arrange, kind in (("server gone", lambda c: c.terminate(), "AdminShutdown"),
                                     ("probe cancelled", lambda c: c.fault("STATEMENT", "cancel"), "QueryCanceled"),
                                     ("probe begin cancelled", lambda c: c.fault("BEGIN", "cancel"), "QueryCanceled")):
            with self.subTest(case=label):
                h = Harness(self)
                connection = h.link.open()
                arrange(connection)
                h.link.settle(RuntimeError("clock evidence unavailable"))
                self.assertIsNone(h.link.connection)
                self.assertTrue(connection.closed)
                self.assertIn("connection dropped (state IDLE, probe failed (%s) after RuntimeError" % kind, h.lines[-1])
                self.assertIs(h.link.current(), h.made[1])

    def test_a_probe_must_answer_exactly_one_row_of_1(self):
        for answer in ([(2,)], [], [[1]], [(1, 1)]):
            with self.subTest(answer=answer):
                h = Harness(self, answers={"SELECT 1": (["?column?"], answer)})
                connection = h.link.open()
                h.link.settle(RuntimeError("fixture"))
                self.assertIsNone(h.link.connection)
                self.assertIn("probe failed (AssociationUnavailable)", h.lines[-1])
                self.assertTrue(connection.closed)

    def test_a_non_zero_or_unreadable_nesting_counter_drops_without_any_statement(self):
        for label, value, shown in (("1", 1, "1"), ("2", 2, "2"), ("None", None, "unreadable"), ("text", "0", "unreadable"),
                                    ("negative", -1, "unreadable")):
            for error in (RuntimeError("fixture"), None):
                with self.subTest(nesting=label, failed=error is not None):
                    h = Harness(self)
                    connection = h.link.open()
                    sent = list(connection.sent)
                    connection._num_transactions = value
                    h.link.settle(error)
                    self.assertIsNone(h.link.connection)
                    self.assertEqual(connection.sent, sent, "no probe, no rollback: nothing is sent")
                    self.assertIn("connection dropped (state IDLE, nesting %s after %s, backend 101)"
                                  % (shown, "RuntimeError" if error else "no error"), h.lines[-1])

    def test_a_successful_sample_that_left_a_transaction_open_drops_the_session(self):
        for status in ("INTRANS", "INERROR", "ACTIVE", "UNKNOWN"):
            with self.subTest(status=status):
                h = Harness(self)
                connection = h.link.open()
                connection._status = pf.TransactionStatus[status]
                h.link.settle(None)
                self.assertIsNone(h.link.connection)
                self.assertEqual(connection.rollback_calls, 0)
                self.assertIn("connection dropped (state %s after no error" % status, h.lines[-1])

    def test_current_never_hands_out_an_unusable_session(self):
        for arrange, shown in ((lambda c: setattr(c, "_status", pf.TransactionStatus.INTRANS), "INTRANS"),
                               (lambda c: setattr(c, "_num_transactions", 1), "IDLE, nesting 1"),
                               (lambda c: c.close(), "CLOSED"),
                               (lambda c: setattr(c, "broken", True), "CLOSED")):
            with self.subTest(state=shown):
                h = Harness(self)
                connection = h.link.open()
                arrange(connection)
                replacement = h.link.current()
                self.assertIsNot(replacement, connection)
                self.assertEqual(a.usability(replacement), "IDLE")
                self.assertIn("connection dropped (state %s after no error" % shown, h.lines[0])

    def test_drops_in_a_run_back_off_and_a_completed_sample_resets_the_run(self):
        waits = []
        connection = self.link.current()
        for _ in range(5):
            connection.fault("BEGIN", "cancel")
            run(self.link, connection)
            waits.append(round(self.link.next_attempt - self.h.clock.now, 6))
            if waits[-1] > 0:
                with self.assertRaises(a.AssociationUnavailable):
                    self.link.current()  # inside this drop's backoff: no connect
                self.h.clock.now = self.link.next_attempt
            connection = self.link.current()
        self.assertEqual(len(self.h.made), 6)
        self.assertEqual(a.DROP_BACKOFF, (0.0, 0.0, 0.1, 0.25, 0.5))
        self.assertEqual(waits, [0.0, 0.0, 0.1, 0.25, 0.5])
        self.assertIsNone(run(self.link, self.link.current()))
        connection = self.link.connection
        connection.fault("BEGIN", "cancel")
        run(self.link, connection)
        self.assertEqual(self.link.next_attempt - self.h.clock.now, 0.0, "a completed sample ended the run")
        for _ in range(8):
            self.h.clock.now = self.link.next_attempt
            connection = self.link.current()
            connection.fault("BEGIN", "cancel")
            run(self.link, connection)
        self.assertEqual(self.link.next_attempt - self.h.clock.now, 0.5, "bounded by the last value")

    def test_re_open_failures_back_off_by_the_schedule_then_recover(self):
        self.first.terminate()
        run(self.link, self.first)
        self.h.outcomes = [OSError("refused"), OSError("refused"), OSError("refused")]
        waits = []
        for attempt in range(1, 4):
            with self.assertRaises(a.AssociationUnavailable):
                self.link.current()
            waits.append(self.link.next_attempt - self.h.clock.now)
            with self.assertRaises(a.AssociationUnavailable):
                self.link.current()  # inside the backoff: no connect at all
            self.h.clock.now = self.link.next_attempt
        for wait, expected in zip(waits, a.BACKOFF[1:4]):
            self.assertAlmostEqual(wait, expected, places=6)
        self.assertEqual(len(self.h.made), 1, "failed connects made no connection")
        second = self.link.current()
        self.assertIs(second, self.h.made[1])
        self.assertEqual(self.link.failed_attempts, 0)
        self.assertEqual(self.link.counts["reopen_failed"], 3)
        self.assertIn("re-open attempt 3 failed (OSError); next attempt in 0.50 s", self.h.lines[-2])
        self.assertIn("re-opened on attempt 4", self.h.lines[-1])

    def test_the_backoff_is_bounded_by_its_last_value(self):
        self.first.terminate()
        run(self.link, self.first)
        self.h.outcomes = [OSError("refused")] * 20
        for _ in range(20):
            with self.assertRaises(a.AssociationUnavailable):
                self.link.current()
            delay = self.link.next_attempt - self.h.clock.now
            self.assertLessEqual(delay, a.BACKOFF[-1])
            self.h.clock.now = self.link.next_attempt
        self.assertEqual(delay, a.BACKOFF[-1])

    def test_a_pin_read_failure_closes_that_connection_and_counts_as_a_failed_re_open(self):
        self.first.terminate()
        run(self.link, self.first)
        self.h.outcomes = [Reopen("STATEMENT", "cancel")]
        with self.assertRaises(a.AssociationUnavailable):
            self.link.current()
        self.assertEqual(len(self.h.made), 2)
        self.assertTrue(self.h.made[-1].closed, "the half-opened connection is closed")
        self.assertIsNone(self.link.connection)
        self.assertEqual(self.link.counts["reopen_failed"], 1)
        self.assertIn("re-open attempt 1 failed (QueryCanceled)", self.h.lines[-1])

    def test_a_re_opened_session_with_any_changed_pin_is_closed_unused_and_refused(self):
        for name in a.PIN_FIELDS:
            with self.subTest(pin=name):
                h = Harness(self)
                first = h.link.open()
                first.terminate()
                run(h.link, first)
                changed = dict(PINS)
                changed[name] = (changed[name] + 1) if type(changed[name]) is int else \
                    (not changed[name]) if type(changed[name]) is bool else changed[name] + "x"
                h.outcomes = [changed]
                with self.assertRaises(a.AssociationPinsRefused) as refused:
                    h.link.current()
                self.assertEqual(str(refused.exception), name)
                self.assertTrue(h.made[1].closed)
                self.assertEqual(h.made[1].sent, PIN_READ, "closed unused: only the pin read ran on it")
                self.assertIsNone(h.link.connection)
                self.assertEqual(h.lines[-1], "relaybrain-pg-source: association re-open refused: identity pins changed ("
                                 + name + "); that connection was closed unused", "the pin's name, never its value")

    def test_a_re_opened_session_with_an_extra_or_missing_pin_is_refused(self):
        def reader(connection):  # a pin reader that answers whatever names the session has
            return dict(connection.pins), connection.info.backend_pid
        for variant in ("extra", "missing"):
            with self.subTest(variant=variant):
                h = Harness(self, reader=reader)
                first = h.link.open()
                first.terminate()
                run(h.link, first)
                changed = dict(PINS)
                if variant == "extra":
                    changed["role_setting"] = "x"
                else:
                    del changed["search_path"]
                h.outcomes = [changed]
                with self.assertRaises(a.AssociationPinsRefused):
                    h.link.current()
                self.assertTrue(h.made[1].closed)

    def test_open_refuses_a_session_of_another_login_or_application(self):
        for name, value in (("session_user", "relaybrain_channel"), ("current_user", "relaybrain_owner"),
                            ("application_name", "psql")):
            with self.subTest(pin=name):
                h = Harness(self)
                h.outcomes = [dict(PINS, **{name: value})]
                with self.assertRaises(a.AssociationPinsRefused):
                    h.link.open()
                self.assertTrue(h.made[0].closed)
                self.assertIsNone(h.link.pinned)

    def test_close_is_final(self):
        self.link.close()
        self.assertTrue(self.first.closed)
        with self.assertRaises(a.AssociationUnavailable):
            self.link.current()
        self.link.close()
        self.assertEqual(len(self.h.made), 1)

    def test_lines_carry_no_message_conninfo_or_pin_value(self):
        self.first.fault("COMMIT", "cancel")
        run(self.link, self.first)
        self.link.settle(RuntimeError("password=fixture-value in a message"))
        self.h.outcomes = [OSError("password=fixture-value")]
        with self.assertRaises(a.AssociationUnavailable):
            self.link.current()
        self.h.clock.now = self.link.next_attempt
        second = self.link.current()
        second.fault("BEGIN", "cancel")
        run(self.link, second)
        text = "\n".join(self.h.lines)
        self.assertGreaterEqual(len(self.h.lines), 4)
        for secret in ("fixture-value", "db.invalid", "conninfo-fixture", "relaybrain_native", "TLSv1.3", "10.0.0.2",
                       "canceling", "user request"):
            self.assertNotIn(secret, text)
        self.assertTrue(all(line.startswith("relaybrain-pg-source: association ") for line in self.h.lines))

    def test_construction_refusals(self):
        for kwargs in ({"user": ""}, {"application_name": ""}, {"backoff": ()}, {"backoff": (0, -1)},
                       {"backoff": [0.0]}, {"pins": None}, {"check": None}, {"drop_backoff": ()},
                       {"drop_backoff": (0, 61)}):
            with self.subTest(kwargs=kwargs):
                options = dict(user="u", application_name="app", pins=a.read_pins)
                options.update(kwargs)
                with self.assertRaises(ValueError):
                    a.AssociationLink(lambda c: None, "c", **options)


class ProbeTests(unittest.TestCase):
    def test_the_probe_is_its_own_bounded_block_answering_one(self):
        connection = pf.FakePsycopgConnection()
        a.probe(connection)
        self.assertEqual(connection.sent, PROBE)
        self.assertEqual(a.PROBE_STATEMENTS, ("SET LOCAL statement_timeout='1s'", "SELECT 1"))
        self.assertEqual(pf.snapshot(connection), ["IDLE", 0, False, False])

    def test_usability_needs_idle_and_no_driver_block(self):
        connection = pf.FakePsycopgConnection()
        self.assertEqual(a.usability(connection), "IDLE")
        connection._num_transactions = 1
        self.assertEqual(a.usability(connection), "IDLE, nesting 1")
        del connection._num_transactions
        self.assertEqual(a.usability(connection), "IDLE, nesting unreadable")
        connection._num_transactions = 0
        connection._status = pf.TransactionStatus.INERROR
        self.assertEqual(a.usability(connection), "INERROR")
        connection.close()
        self.assertEqual(a.usability(connection), "CLOSED")


class ReadPinsTests(unittest.TestCase):
    def connection(self, names=NAMES, row=tuple(PINS.values()) + (4242,)):
        return pf.FakePsycopgConnection({a.PIN_SQL: (names, [row] if row is not None else [])})

    def test_one_read_only_bounded_transaction_returns_pins_and_pid(self):
        connection = self.connection()
        pins, pid = a.read_pins(connection)
        self.assertEqual((pins, pid), (PINS, 4242))
        self.assertEqual(connection.sent, PIN_READ)
        self.assertEqual(pf.snapshot(connection), ["IDLE", 0, False, False])

    def test_the_settings_are_session_values_not_this_transactions(self):
        for name in a.SETTING_PINS:
            self.assertIn("(SELECT reset_val FROM pg_catalog.pg_settings WHERE name='%s') AS %s" % (name, name), a.PIN_SQL)

    def test_a_wrong_shape_or_type_refuses(self):
        row = tuple(PINS.values()) + (4242,)
        cases = {"missing column": (NAMES[:-2] + NAMES[-1:], row[:-2] + row[-1:]),
                 "renamed column": (["user"] + NAMES[1:], row),
                 "port as text": (NAMES, row[:4] + ("5432",) + row[5:]),
                 "pid zero": (NAMES, row[:-1] + (0,)),
                 "ssl as text": (NAMES, row[:6] + ("t",) + row[7:]),
                 "null role": (NAMES, (None,) + row[1:]),
                 "no row": (NAMES, None)}
        for label, (names, value) in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(a.AssociationUnavailable):
                    a.read_pins(self.connection(names, value))

    def test_an_unusable_or_autocommit_connection_is_refused_before_any_statement(self):
        for label, mutate in (("INTRANS", lambda c: setattr(c, "_status", pf.TransactionStatus.INTRANS)),
                              ("autocommit", lambda c: setattr(c, "autocommit", True)),
                              ("closed", lambda c: c.close()),
                              ("nesting 1", lambda c: setattr(c, "_num_transactions", 1)),
                              ("nesting unreadable", lambda c: delattr(c, "_num_transactions"))):
            with self.subTest(case=label):
                connection = self.connection()
                mutate(connection)
                with self.assertRaises(a.AssociationUnavailable):
                    a.read_pins(connection)
                self.assertEqual(connection.sent, [])

    def test_no_ssl_row_reads_as_none_and_is_still_a_pin(self):
        row = tuple(PINS.values())[:6] + (None, None) + tuple(PINS.values())[8:] + (4242,)
        pins, _ = a.read_pins(self.connection(NAMES, row))
        self.assertEqual((pins["ssl"], pins["ssl_version"]), (None, None))


if __name__ == "__main__":
    unittest.main()
