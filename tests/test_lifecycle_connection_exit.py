"""The lifecycle singleton's stop on a lost or refused server connection exits 4, restarted by the service manager
(D1 §3.6 and gap 5, N12: the reclassification left to slice D1-b). Every other stop stays a verdict (exit 3).

Under compose (`restart: on-failure` behind relaybrain-container) and under the host units (`Restart=on-failure`,
`RestartPreventExitStatus=3`) a restart of the PostgreSQL server, or a singleton that starts before the server
accepts connections, then no longer leaves the singleton stopped until an operator acts. The real server's answers
(a terminated backend, a refused connection) are in tests/test_readiness_reasons_live.py."""
import io
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from relaybrain import runtime_pg_lifecycle as rl
from relaybrain.foundation.postgres.protocols import AuthorityUnavailable
import test_pg_lifecycle_singleton as ls


class OperationalError(Exception):
    """libpq's lost or refused connection: psycopg.OperationalError with no SQLSTATE."""
    sqlstate = None


class AdminShutdown(Exception):
    """psycopg.errors.AdminShutdown: the server ended the session (a restart, pg_terminate_backend)."""
    sqlstate = "57P01"


class CannotConnectNow(Exception):
    """psycopg.errors.CannotConnectNow: the server is starting up."""
    sqlstate = "57P03"


class Other(Exception):
    sqlstate = "XX000"


def chained(outer, inner, how="cause"):
    try:
        try:
            raise inner
        except Exception as error:
            if how == "cause":
                raise outer from error
            raise outer
    except Exception as error:
        return error


class Classification(unittest.TestCase):
    def test_connection_failures_anywhere_in_the_chain(self):
        for error in (OperationalError("x"), AdminShutdown("x"), CannotConnectNow("x"),
                      chained(AuthorityUnavailable("lifecycle primary unavailable"), OperationalError("x")),
                      chained(AuthorityUnavailable("lifecycle primary unavailable"), AdminShutdown("x"), how="context"),
                      chained(RuntimeError("a"), chained(AuthorityUnavailable("b"), CannotConnectNow("c")))):
            with self.subTest(error=type(error).__name__):
                self.assertTrue(rl.connection_lost(error))

    def test_everything_else_stays_a_verdict(self):
        for error in (AuthorityUnavailable("connection already owns lifecycle lease"),
                      AuthorityUnavailable("lifecycle deployment binding mismatch"), OSError("fixture"), Other("x"),
                      ValueError("x"), chained(AuthorityUnavailable("x"), Other("y")), TimeoutError("x")):
            with self.subTest(error=type(error).__name__):
                self.assertFalse(rl.connection_lost(error))

    def test_the_chain_is_followed_a_bounded_depth(self):
        # Eight errors are read (the outermost and seven causes); the bound is a literal here, not the module's value.
        self.assertEqual(rl.CAUSE_DEPTH, 8)
        error = OperationalError("root")
        for _ in range(8):
            error = chained(AuthorityUnavailable("wrap"), error)
        self.assertFalse(rl.connection_lost(error))
        error = OperationalError("root")
        for _ in range(7):
            error = chained(AuthorityUnavailable("wrap"), error)
        self.assertTrue(rl.connection_lost(error))


class Run(unittest.TestCase):
    def setUp(self):
        ls.FakeIntake.instances = []
        self.config = SimpleNamespace(deployment=ls.D, public_keys={"control": ls.KEY.public_key()},
                                      config_version="v1", admission=ls.ADMISSION, snapshot_file="/fixture/s.jwt",
                                      renewal_seconds=10, conninfo="fixture")

    def single(self, connect=None, consumer=ls.FakeIntake):
        return rl.Singleton(self.config, connect=connect or (lambda conninfo: ls.FakeConnection()),
                            consumer_factory=consumer, stop_event=ls.FakeStop(0), read=lambda path: b"")

    def test_a_refused_connection_at_start_is_marked_lost(self):
        def connect(conninfo):
            raise OperationalError("connection refused")
        with self.assertRaises(rl.SingletonStopped) as stopped:
            self.single(connect).run()
        self.assertTrue(stopped.exception.connection_lost)
        self.assertEqual(str(stopped.exception), "unavailable: OperationalError")

    def test_a_session_ended_by_the_server_is_marked_lost(self):
        class Ended(ls.FakeIntake):
            def receive(self, raw):
                raise AuthorityUnavailable("lifecycle primary unavailable") from AdminShutdown("terminating connection")
        with self.assertRaises(rl.SingletonStopped) as stopped:
            self.single(consumer=Ended).run()
        self.assertTrue(stopped.exception.connection_lost)

    def test_a_refused_lease_is_not(self):
        class Refused(ls.FakeIntake):
            def __enter__(self):
                raise AuthorityUnavailable("connection already owns lifecycle lease")
        with self.assertRaises(rl.SingletonStopped) as stopped:
            self.single(consumer=Refused).run()
        self.assertFalse(stopped.exception.connection_lost)


class Main(unittest.TestCase):
    def exit_of(self, raised):
        def run(single):
            raise raised
        err = io.StringIO()
        with patch.object(rl, "load_lifecycle_config", return_value=SimpleNamespace()), \
                patch.object(rl, "Singleton", lambda config, stop_event: SimpleNamespace(run=lambda: run(None))), \
                patch.object(rl.signal, "signal"), patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as stopped:
                rl.main(["--config", "/fixture/lifecycle.json"])
        return stopped.exception.code, err.getvalue()

    def test_exit_4_for_a_lost_connection_and_3_otherwise(self):
        code, err = self.exit_of(rl.SingletonStopped("unavailable: OperationalError", connection_lost=True))
        self.assertEqual(code, rl.EXIT_CONNECTION_LOST)
        self.assertEqual(code, 4)
        self.assertIn("exiting with code 4 so that the service manager restarts it", err)
        self.assertNotIn("Traceback", err)
        for raised in (rl.SingletonStopped("unavailable: AuthorityUnavailable"),
                       rl.SingletonStopped("consumer already active in this process"),
                       rl.SingletonStopped("x", connection_lost="yes")):
            with self.subTest(raised=str(raised)):
                code, err = self.exit_of(raised)
                self.assertEqual(code, 3)


if __name__ == "__main__":
    unittest.main()
