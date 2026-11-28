"""A stand-in for one psycopg 3.3.6 Connection (non-autocommit), as the association code and its tests use it.

It models what the K1 F-PROD-5 repair depends on, the way the pinned psycopg (requirements-ci.txt: psycopg 3.3.6,
psycopg-binary 3.3.6) does it on a real server:

* `transaction()` pushes the block on the connection's nesting counter `_num_transactions` BEFORE it sends BEGIN
  (psycopg transaction.py `_push_savepoint`), and pops it BEFORE it sends COMMIT or ROLLBACK (`_pop_savepoint`).
  So a BEGIN that fails (a cancel that lands on it) leaves the counter at 1 while the session is IDLE, and every
  later `transaction()` on that connection fails client-side with AssertionError without touching the socket; a
  COMMIT that fails leaves the counter at 0 and the session INERROR. A block entered while the session is not IDLE
  is a SAVEPOINT. A block whose connection broke is left without a pop.
* `rollback()` on a closed connection fails with OperationalError; on an open one it refuses with ProgrammingError
  while the counter is non-zero, and sends ROLLBACK only when the session is not IDLE.
* a terminated backend answers the next command with AdminShutdown (an OperationalError) and the connection is
  closed and broken from then on; every later command fails with OperationalError before anything is sent.
* `close()` leaves the status UNKNOWN; `closed` stays True.

Faults are scheduled per command word (`fault("BEGIN" | "COMMIT" | "SAVEPOINT" | "STATEMENT", "cancel" |
"terminate")`) or for the session (`terminate()`: the backend is gone while the client is idle). A cancel answers
QueryCanceled for that command; a cancelled statement in a block leaves the block INERROR, a cancelled COMMIT
leaves the session INERROR, a cancelled BEGIN leaves it IDLE.

tests/test_association_recovery_live.py (`test_k_the_driver_fake_answers_what_real_psycopg_answers`) runs
`drive()` below against real psycopg on a real server and against this fake, and requires the two traces to be
equal: every exception type name, transaction status, nesting counter, closed and broken flag, and every returned
row. That comparison, not this docstring, is the authority for the fake's behaviour.
"""
import enum


class TransactionStatus(enum.Enum):
    # psycopg.pq.TransactionStatus (names and values; tests/test_association_link.py checks them against psycopg)
    IDLE = 0
    ACTIVE = 1
    INTRANS = 2
    INERROR = 3
    UNKNOWN = 4


# The exception classes by the names and bases psycopg raises (psycopg.errors).
class Error(Exception):
    pass


class DatabaseError(Error):
    pass


class OperationalError(DatabaseError):
    pass


class ProgrammingError(DatabaseError):
    pass


class InternalError(DatabaseError):
    pass


class QueryCanceled(OperationalError):
    pass


class AdminShutdown(OperationalError):
    pass


class InFailedSqlTransaction(InternalError):
    pass


class Info:
    def __init__(self, connection, backend_pid):
        self._connection = connection
        self.backend_pid = backend_pid

    @property
    def transaction_status(self):
        return self._connection._status


class Cursor:
    def __init__(self, connection):
        self.connection = connection
        self.description = None
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, args=None):
        self.connection._statement(sql)
        names, rows = self.connection.answer(sql)
        self.description = [type("Column", (), {"name": name})() for name in names] if names is not None else None
        self.rows = list(rows)
        return self

    def fetchone(self):
        return self.rows.pop(0) if self.rows else None

    def close(self):
        pass


class Transaction:
    def __init__(self, connection):
        self.connection = connection
        self.outer = None
        self.savepoint = None
        self.index = None

    def __enter__(self):
        c = self.connection
        self.outer = c._status is TransactionStatus.IDLE
        if self.outer:
            assert not c._num_transactions
        else:
            self.savepoint = "_pg3_%d" % (c._num_transactions + 1)
        self.index = c._num_transactions
        c._num_transactions += 1
        if self.outer:
            c._command("BEGIN")
        if self.savepoint:
            c._command('SAVEPOINT "%s"' % self.savepoint)
        return self

    def __exit__(self, exc_type, exc, tb):
        c = self.connection
        if c.closed:  # psycopg: pgconn.status != OK -> FAILED, no pop
            return False
        c._num_transactions -= 1
        if c._num_transactions != self.index:
            raise RuntimeError("out of order transaction nesting")  # psycopg OutOfOrderTransactionNesting
        if exc is None:
            if self.savepoint and not self.outer:
                c._command('RELEASE "%s"' % self.savepoint)
            if self.outer:
                assert not c._num_transactions
                c._command("COMMIT")
            return False
        try:
            if self.savepoint and not self.outer:
                c._command('ROLLBACK TO "%s"' % self.savepoint)
                c._command('RELEASE "%s"' % self.savepoint)
            if self.outer:
                assert not c._num_transactions
                c._command("ROLLBACK")
        except Exception:
            pass  # psycopg logs "error ignored in rollback" and lets the block's exception propagate
        return False


class FakePsycopgConnection:
    """One psycopg Connection over a scripted server. `answers` maps an exact SQL text to (column names, rows)."""

    serial = 0

    def __init__(self, answers=None, backend_pid=None):
        FakePsycopgConnection.serial += 1
        self.id = FakePsycopgConnection.serial
        self.autocommit = False
        self._closed = False
        self.broken = False
        self._status = TransactionStatus.IDLE
        self._num_transactions = 0
        self.info = Info(self, backend_pid if backend_pid is not None else 1000 + self.id)
        self.answers = dict(answers or {})
        self.faults = []
        self.gone = False
        self.sent = []
        self.close_calls = 0
        self.rollback_calls = 0

    def __repr__(self):
        return "FakePsycopgConnection(%d)" % self.id

    @property
    def closed(self):
        return self._closed

    # ---- scheduling ----------------------------------------------------------------------------------------
    def fault(self, word, kind):
        if word not in ("BEGIN", "COMMIT", "SAVEPOINT", "STATEMENT") or kind not in ("cancel", "terminate"):
            raise ValueError("fault")
        self.faults.append((word, kind))

    def terminate(self):
        """pg_terminate_backend while the client is idle: the client learns it at its next command."""
        self.gone = True

    # ---- the wire ------------------------------------------------------------------------------------------
    def _check(self):
        if self._closed:
            raise OperationalError("the connection is closed")

    def _server_ended(self):
        self._closed = True
        self.broken = True
        self._status = TransactionStatus.UNKNOWN
        raise AdminShutdown("terminating connection due to administrator command")

    def _send(self, text, word):
        self._check()
        if self.gone:
            self._server_ended()
        if self.faults and self.faults[0][0] == word:
            _, kind = self.faults.pop(0)
            if kind == "terminate":
                self._server_ended()
            self.sent.append(text)
            if self._status is TransactionStatus.INTRANS:
                self._status = TransactionStatus.INERROR
            raise QueryCanceled("canceling statement due to user request")
        self.sent.append(text)
        if self._status is TransactionStatus.INERROR and not text.startswith("ROLLBACK"):
            raise InFailedSqlTransaction("current transaction is aborted, commands ignored until end of transaction block")

    def _command(self, text):
        word = text.split()[0]
        if word == "ROLLBACK" and text.startswith("ROLLBACK TO"):
            word = "ROLLBACK TO"
        self._send(text, word)
        if word == "BEGIN":
            self._status = TransactionStatus.INTRANS
        elif word in ("COMMIT", "ROLLBACK"):
            self._status = TransactionStatus.IDLE
        elif word == "ROLLBACK TO":
            self._status = TransactionStatus.INTRANS

    def _statement(self, sql):
        self._check()
        if self._status is TransactionStatus.IDLE and not self.autocommit:
            self._command("BEGIN")  # psycopg _start_query
        self._send(sql, "STATEMENT")

    def answer(self, sql):
        if sql in self.answers:
            return self.answers[sql]
        if sql == "SELECT 1":
            return (["?column?"], [(1,)])
        return (None, [])

    # ---- the API -------------------------------------------------------------------------------------------
    def cursor(self):
        self._check()
        return Cursor(self)

    def execute(self, sql, args=None):
        return self.cursor().execute(sql, args)

    def transaction(self):
        self._check()
        return Transaction(self)

    def rollback(self):
        self.rollback_calls += 1
        self._check()  # a closed connection refuses first (recorded: OperationalError, whatever the counter)
        if self._num_transactions:
            raise ProgrammingError("Explicit rollback() forbidden within a Transaction context.")
        if self._status is TransactionStatus.IDLE:
            return
        self._command("ROLLBACK")

    def close(self):
        self.close_calls += 1
        if self._closed:
            return
        self._closed = True
        self._status = TransactionStatus.UNKNOWN


# ---- one script, run against real psycopg and against this fake (the live comparison) --------------------------
SCENARIOS = ("begin_cancelled", "commit_cancelled", "statement_cancelled_in_block", "terminated_while_idle",
             "terminated_during_a_statement")


def snapshot(connection):
    return [connection.info.transaction_status.name, connection._num_transactions, bool(connection.closed),
            bool(connection.broken)]


def block(connection, sql="SELECT 1"):
    with connection.transaction():
        with connection.cursor() as cursor:
            cursor.execute(sql)
            return cursor.fetchone()


def drive(connection, inject, scenario, statement="SELECT 1"):
    """The trace of one scenario: [label, outcome type name or "ok", returned row, snapshot] per step.

    `inject` has cancel(word), terminate_idle() and terminate_during(word); `statement` is the block's statement
    for the scenarios whose fault lands on it (the real run passes one long enough to be cancelled or terminated).
    """
    trace = [["opened", "ok", None, snapshot(connection)]]

    def step(label, function):
        try:
            out = function()
            trace.append([label, "ok", repr(out), snapshot(connection)])
        except BaseException as error:  # noqa: B902 - the trace records the type, AssertionError included
            trace.append([label, type(error).__name__, None, snapshot(connection)])

    if scenario == "begin_cancelled":
        inject.cancel("BEGIN")
        step("block", lambda: block(connection))
    elif scenario == "commit_cancelled":
        inject.cancel("COMMIT")
        step("block", lambda: block(connection))
    elif scenario == "statement_cancelled_in_block":
        inject.cancel("STATEMENT")
        step("block", lambda: block(connection, statement))
    elif scenario == "terminated_while_idle":
        inject.terminate_idle()
        trace.append(["terminated", "ok", None, snapshot(connection)])
        step("block", lambda: block(connection))
    elif scenario == "terminated_during_a_statement":
        inject.terminate_during("STATEMENT")
        step("block", lambda: block(connection, statement))
    else:
        raise ValueError("scenario")
    step("block again", lambda: block(connection))
    step("block a third time", lambda: block(connection))
    step("rollback", connection.rollback)
    step("block after rollback", lambda: block(connection))
    step("close", connection.close)
    return trace


class FakeInject:
    def __init__(self, connection):
        self.connection = connection

    def cancel(self, word):
        self.connection.fault(word, "cancel")

    def terminate_idle(self):
        self.connection.terminate()

    def terminate_during(self, word):
        self.connection.fault(word, "terminate")


# The statement a real run cancels or terminates while it runs (the fake ignores the text).
LONG_STATEMENT = "SELECT pg_sleep(5)"


def replace_next_command(connection, word, text=b"SELECT pg_cancel_backend(pg_backend_pid())"):
    """On a REAL psycopg connection: the next internal command `word` (BEGIN, COMMIT: what transaction() sends
    through Connection._exec_command) is sent as `text` instead, once. The default makes the server cancel that
    very command: a real server QueryCanceled answers the command psycopg believes is `word`, and the session ends
    in the state such a cancel leaves (BEGIN: IDLE, no block; COMMIT: the block aborted, INERROR)."""
    real = connection._exec_command
    expected = word.encode("ascii")

    def replaced(command, *args, **kwargs):
        if bytes(command).strip().upper() == expected:
            connection.__dict__.pop("_exec_command", None)
            return (yield from real(text))
        return (yield from real(command, *args, **kwargs))
    connection._exec_command = replaced


class RealInject:
    """The same faults on a real psycopg connection; `admin(sql, args)` runs one statement on another session."""

    def __init__(self, connection, admin, bound=10.0):
        import threading  # noqa: PLC0415
        import time  # noqa: PLC0415
        self.connection, self.admin, self.bound = connection, admin, bound
        self.threading, self.time = threading, time
        self.pid = connection.info.backend_pid
        self.threads = []

    def _when_running(self, function):
        def run():
            end = self.time.monotonic() + self.bound
            while self.time.monotonic() < end:
                rows = self.admin("SELECT state, query FROM pg_catalog.pg_stat_activity WHERE pid=%s", (self.pid,))
                if rows and rows[0][0] == "active" and rows[0][1] == LONG_STATEMENT:
                    function()
                    return
                self.time.sleep(.02)
        thread = self.threading.Thread(target=run, daemon=True)
        thread.start()
        self.threads.append(thread)

    def cancel(self, word):
        if word == "STATEMENT":
            self._when_running(lambda: self.admin("SELECT pg_cancel_backend(%s)", (self.pid,)))
        else:
            replace_next_command(self.connection, word)

    def terminate_idle(self):
        self.admin("SELECT pg_terminate_backend(%s)", (self.pid,))
        end = self.time.monotonic() + self.bound
        while self.time.monotonic() < end and self.admin(
                "SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid=%s", (self.pid,)):
            self.time.sleep(.02)

    def terminate_during(self, word):
        if word != "STATEMENT":
            raise ValueError("terminate_during")
        self._when_running(lambda: self.admin("SELECT pg_terminate_backend(%s)", (self.pid,)))

    def join(self):
        for thread in self.threads:
            thread.join(self.bound)
