"""D1 amendment A2 (E611): at start-up only, an expired lifecycle checkpoint is not a verdict.

The real Service and the real Readiness run against the scripted primary of tests/test_pg_service.py, whose
deployment observation is driven per test (checked_at, authority_expires_at, authority_generation as real
timestamps). The API stays not ready with the reason `awaiting-checkpoint` and serves nothing until a checkpoint
issued after this start arrives (a newer generation, unexpired, whose expiry minus the contract's 60 s lifetime is
after the first expired observation); with none within the window it parks with exit 3 exactly as before; once it
has served, an expiry answers `expired` as N3 says. The real-PostgreSQL and real-process legs are
tests/test_a2_boot_live.py."""
import asyncio
import datetime
import re
import threading
import time
import unittest
from pathlib import Path

from relaybrain import runtime_pg_service as svc
from relaybrain.foundation.postgres import readiness as r
import test_pg_service as ps

UTC = datetime.timezone.utc
SECOND = datetime.timedelta(seconds=1)
WINDOW = 0.6
PAUSE = 0.05  # the tests' awaiting re-check pause (production: runtime_pg_service.AWAITING_RECHECK_PAUSE, 1 s)
BOUND = 20.0


def now():
    return datetime.datetime.now(UTC)


class Script:
    """The deployment observation: expired for the first `expired` reads, then what `then(now)` answers."""
    def __init__(self, expired, then=None, generation=5):
        self.start = now()
        self.expired = expired
        self.then = then
        self.generation = generation
        self.reads = 0

    def __call__(self):
        self.reads += 1
        t = now()
        if self.then is None or self.reads <= self.expired:
            return t, self.start - SECOND, self.generation
        return self.then(t)


class A2Startup(unittest.TestCase):
    def setUp(self):
        ps.ServiceTests.setUp(self)
        self.lines = []

    def service(self, script, **kwargs):
        ps.FakeConnection.state = {"initialized": True, "denied": False, "observe": script}
        kwargs.setdefault("checkpoint_window", WINDOW)
        kwargs.setdefault("awaiting_pause", PAUSE)
        return ps.ServiceTests.service(self, log=self.lines.append, **kwargs)

    connect = ps.ServiceTests.connect
    receipt = ps.ServiceTests.receipt

    def build(self, s):
        """build() bounded: a start that never ends fails the test instead of hanging it."""
        outcome = {}

        def run():
            try:
                outcome["app"] = s.build()
            except BaseException as error:  # the test reads it
                outcome["error"] = error
        thread = threading.Thread(target=run, daemon=True)
        started = time.monotonic()
        thread.start()
        thread.join(BOUND)
        self.assertFalse(thread.is_alive(), "the start did not end within %s s" % BOUND)
        return outcome, time.monotonic() - started

    def logged(self, text):
        return any(text in line for line in self.lines)

    def test_a_a_fresh_checkpoint_issued_after_the_start_is_served_at_once(self):
        script = Script(3, lambda t: (t, t + 60 * SECOND, 6))
        s = self.service(script)
        outcome, _ = self.build(s)
        self.assertIn("app", outcome, outcome)
        self.assertGreater(script.reads, 3, "it read the expired checkpoint and waited")
        self.assertTrue(self.logged("startup readiness awaiting-checkpoint"))
        self.assertTrue(self.logged("a checkpoint issued after this start arrived after"))
        self.assertFalse(s.built.source.ready.starting, "start-up mode ends when it serves")

    def refused(self, outcome, elapsed):
        error = outcome.get("error")
        self.assertIsInstance(error, svc.StartupRefused, outcome)
        self.assertNotIsInstance(error, svc.StartupNotReady, "a park (exit 3), never a restart (exit 5)")
        # the N3 line operators and readback key on ends in "(expired)"; the window detail is its own line before it
        self.assertEqual(str(error), "lifecycle/readiness prerequisite (expired)")
        self.assertTrue(self.logged("startup readiness: no checkpoint issued after this start within 0.6 s"))
        self.assertGreaterEqual(elapsed, WINDOW)

    def test_b_a_pre_start_checkpoint_is_never_served_and_parks_at_the_end_of_the_window(self):
        # unexpired and newer, but its expiry minus 60 s lies before the start: issued before this start began
        script = Script(2, lambda t: (t, script.start + 30 * SECOND, 6))
        outcome, elapsed = self.build(self.service(script))
        self.refused(outcome, elapsed)
        self.assertGreater(script.reads, 4, "it kept reading the unexpired pre-start checkpoint")

    def test_b_an_unexpired_checkpoint_of_the_same_generation_is_never_served(self):
        script = Script(2, lambda t: (t, t + 60 * SECOND, 5))
        outcome, elapsed = self.build(self.service(script))
        self.refused(outcome, elapsed)

    def test_c_no_checkpoint_in_the_window_parks_with_exit_3(self):
        script = Script(10 ** 9)
        outcome, elapsed = self.build(self.service(script))
        self.refused(outcome, elapsed)
        self.assertLess(elapsed, WINDOW + 5)

    def test_d_once_served_an_expiry_answers_expired_as_n3_says(self):
        for label, script in (("fresh at start", Script(0, lambda t: (t, t + 60 * SECOND, 6))),
                              ("after awaiting", Script(2, lambda t: (t, t + 60 * SECOND, 6)))):
            with self.subTest(start=label):
                s = self.service(script)
                outcome, _ = self.build(s)
                self.assertIn("app", outcome, outcome)
                script.then = lambda t: (t, t - SECOND, 6)
                ready = s.built.source.ready
                self.assertEqual(asyncio.run(ready.check()), r.Verdict(False, "expired"))
                script.then = lambda t: (t, t + 60 * SECOND, 7)
                self.assertEqual(asyncio.run(ready.check()), r.READY)
                s.close()

    def test_c_a_flapping_transient_neither_resets_the_window_nor_turns_the_park_into_exit_5(self):
        # awaiting-checkpoint, then a lock timeout for longer than ready_wait (0.5 s here), then awaiting again, ...:
        # the window counts from the FIRST awaiting answer and the start still parks with exit 3 at its end.
        script = Script(10 ** 9)
        real = ps.FakeCursor.execute
        t0 = []

        def flapping(cursor, sql, args=()):
            # the deployment row is held in alternating 0.3 s periods (longer than one check's 250 ms budget, so a
            # check in a held period answers lock_timeout), from the first read on
            if "native_parent" in sql:
                if not t0:
                    t0.append(time.monotonic())
                elif int((time.monotonic() - t0[0]) / 0.3) % 2 == 1:
                    raise ps.LockNotAvailable("canceling statement due to lock timeout")
            return real(cursor, sql, args)
        from unittest.mock import patch
        with patch.object(ps.FakeCursor, "execute", flapping):
            outcome, elapsed = self.build(self.service(script, checkpoint_window=1.5, awaiting_pause=.05))
        error = outcome.get("error")
        self.assertIsInstance(error, svc.StartupRefused, outcome)
        self.assertNotIsInstance(error, svc.StartupNotReady, "a park (exit 3), never a restart loop (exit 5)")
        self.assertEqual(str(error), "lifecycle/readiness prerequisite (expired)")
        self.assertGreaterEqual(elapsed, 1.5)
        self.assertLess(elapsed, 1.5 + 2.0, "the window was not restarted by the transients")

    def test_c_a_transient_that_outlasts_ready_wait_while_awaiting_still_parks_at_window_end(self):
        script = Script(1)
        calls = [0]
        real = ps.FakeCursor.execute

        def held(cursor, sql, args=()):
            if "native_parent" in sql:
                calls[0] += 1
                if calls[0] > 1:
                    raise ps.LockNotAvailable("canceling statement due to lock timeout")
            return real(cursor, sql, args)
        from unittest.mock import patch
        with patch.object(ps.FakeCursor, "execute", held):
            outcome, elapsed = self.build(self.service(script, checkpoint_window=1.2, awaiting_pause=.05))
        self.assertEqual(str(outcome.get("error")), "lifecycle/readiness prerequisite (expired)", outcome)
        self.assertNotIsInstance(outcome.get("error"), svc.StartupNotReady)
        self.assertGreaterEqual(elapsed, 1.2)

    def test_the_awaiting_re_check_backs_off_to_about_a_second(self):
        self.assertEqual(svc.AWAITING_RECHECK_PAUSE, 1.0)
        script = Script(10 ** 9)
        s = ps.ServiceTests.service(self, log=self.lines.append, checkpoint_window=3.2)  # the default pause
        ps.FakeConnection.state = {"initialized": True, "denied": False, "observe": script}
        self.assertEqual(s.awaiting_pause, 1.0)
        outcome, elapsed = self.build(s)
        self.assertEqual(str(outcome.get("error")), "lifecycle/readiness prerequisite (expired)", outcome)
        # one read at the first look, then one a second: 4 or 5 in 3.2 s (at 50 ms it would be about 65)
        self.assertGreaterEqual(script.reads, 3)
        self.assertLessEqual(script.reads, 6, script.reads)

    def test_main_ends_with_the_n3_line(self):
        import io
        from unittest.mock import patch
        err = io.StringIO()

        def build(service):
            raise svc.StartupRefused("lifecycle/readiness prerequisite (expired)")
        with patch.object(svc, "load_api_config", return_value=self.config), patch.object(svc.Service, "build", build), \
                patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as stopped:
                svc.main(["--config", "/fixture/api.json"])
        self.assertEqual(stopped.exception.code, 3)
        last = err.getvalue().strip().splitlines()[-1]
        self.assertTrue(last.endswith("(expired)"), last)
        self.assertEqual(last, "relaybrain-pg-source refused to start: lifecycle/readiness prerequisite (expired)")

    def test_an_unexpired_checkpoint_at_the_first_look_is_served_as_before(self):
        script = Script(0, lambda t: (t, t + 5 * SECOND, 5))  # a checkpoint from before the start, still valid
        outcome, _ = self.build(self.service(script))
        self.assertIn("app", outcome, outcome)
        self.assertFalse(self.logged("awaiting-checkpoint"))

    def test_the_other_verdicts_still_refuse_at_once(self):
        reads = []
        ps.FakeConnection.state = {
            "initialized": True,
            "denied": True,
            "observe": lambda: (reads.append(1), (now(), now() + 60 * SECOND, 5))[1],
        }
        s = ps.ServiceTests.service(self, log=self.lines.append, checkpoint_window=10.0)
        outcome, elapsed = self.build(s)
        self.assertEqual(str(outcome.get("error")), "lifecycle/readiness prerequisite (denied)")
        self.assertEqual(len(reads), 1, "denied must refuse on the first check without waiting")
        self.assertFalse(self.logged("awaiting-checkpoint"))
        self.assertLess(elapsed, 10.0)


class Window(unittest.TestCase):
    def test_three_times_the_lifetime_clamped_to_one_and_five_minutes(self):
        for lifetime, window in ((1, 60.0), (10, 60.0), (20, 60.0), (30, 90.0), (60, 180.0), (100, 300.0),
                                 (120, 300.0), (1000, 300.0)):
            with self.subTest(lifetime=lifetime):
                self.assertEqual(svc.startup_window(lifetime), window)

    def test_the_service_window_comes_from_the_contract_lifetime(self):
        self.assertEqual(svc.Service(None).checkpoint_window, 180.0)
        self.assertEqual(svc.Service(None, checkpoint_window=7).checkpoint_window, 7.0)
        self.assertEqual(r.CHECKPOINT_LIFETIME, datetime.timedelta(seconds=60))

    def test_the_lifetime_is_the_verifier_s_bound(self):
        # The constant must be the lifecycle contract's own bound on exp - iat (foundation/postgres/lifecycle.admit).
        source = (Path(r.__file__).parent / "lifecycle.py").read_text("utf-8")
        bound = re.search(r'payload\["exp"\] - payload\["iat"\] <= ([0-9]+)', source)
        self.assertIsNotNone(bound)
        self.assertEqual(int(bound.group(1)), int(r.CHECKPOINT_LIFETIME.total_seconds()))


class ReadinessUnit(unittest.TestCase):
    def ready(self):
        ready = r.Readiness(None, None, None)
        self.addCleanup(ready.close)
        return ready

    def test_start_up_mode_marks_the_first_expired_observation(self):
        ready = self.ready()
        t0 = now()
        expired = {"checked_at": t0, "authority_expires_at": t0 - SECOND, "authority_generation": 5}
        self.assertEqual(ready._checkpoint(expired), "expired", "outside start-up mode: N3")
        ready.begin_startup()
        self.assertEqual(ready._checkpoint(expired), "awaiting-checkpoint")
        self.assertEqual(ready.mark, (t0, 5))
        later = dict(expired, checked_at=t0 + 5 * SECOND)
        self.assertEqual(ready._checkpoint(later), "awaiting-checkpoint")
        self.assertEqual(ready.mark, (t0, 5), "the mark is the first expired observation")
        fresh = {"checked_at": t0 + 6 * SECOND, "authority_expires_at": t0 + 66 * SECOND, "authority_generation": 6}
        self.assertIsNone(ready._checkpoint(fresh))
        edge = dict(fresh, authority_expires_at=t0 + 60 * SECOND)  # expiry - 60 s == the mark: not after it
        self.assertEqual(ready._checkpoint(edge), "awaiting-checkpoint")
        ready.end_startup()
        self.assertEqual(ready._checkpoint(expired), "expired")
        self.assertIsNone(ready.mark)

    def test_the_reason_is_in_the_closed_set_and_not_a_transient(self):
        self.assertIn("awaiting-checkpoint", r.REASONS)
        self.assertIn("awaiting-checkpoint", r.STARTUP)
        self.assertFalse(r.Verdict(False, "awaiting-checkpoint").transient)
        self.assertFalse(r.STARTUP & (r.TRANSIENT | r.VERDICTS))


if __name__ == "__main__":
    unittest.main()
