"""K1 DEV finding F-DEV46-1 on a real, disposable PostgreSQL 16 + pgvector: readiness against a held deployment row.

On DEV (25 Oct 2026) relaybrain-pg-source refused to start (exit 3, `lifecycle/readiness prerequisite`) because its
one readiness check read the deployment row (rb_access.native_parent, FOR SHARE) under lock_timeout 25 ms while the
lifecycle singleton's apply held that row (FOR UPDATE) for longer: the server answered "canceling statement due to
lock timeout" and systemd does not restart exit 3. The same check serves every /healthz probe.

Here the REAL entrypoint runs as its own process (tests/support/assoc_source_harness.py: the real Service, pools,
Readiness, uvicorn server and exit code) against a store built the operator's way, kept fresh by the real lifecycle
consumer (the class fixture of tests/test_association_recovery_live.py), while a superuser session of this test takes
the very row lock a lifecycle apply takes (SELECT ... FROM rb_authority.deployments ... FOR UPDATE) and holds it:

- a: for HOLD_SECONDS from the moment the source has clock evidence (its readiness check comes right after) while the
  source STARTS: the source is ready within READY_BOUND, its journal says it waited ("startup readiness not yet
  (lock_timeout)"), and it never exits;
- b: the same hold while the source RESTARTS after an exit 4 (the evidence-loss exit that systemd restarts: the login
  refused for every re-open until the deadline passed): the restart is ready, no exit 3;
- c: for HOLD_SECONDS while /healthz is probed: every probe answers 503 with reason lock_timeout (or busy), never a
  500, an unreadable body or no answer, and /healthz is 200 again within RECOVERY_BOUND of the release;
- d: for SHORT_HOLD seconds (an apply's measured hold on DEV was 27-182 ms) per round: a probe sent while the row is
  held answers 200, because one check reads again within its own 250 ms budget.
The round-1 review of 461edf7a (B1) saw the restart overlap of its soak end in exit 3 on another transient: ONE warm-up
clock sample decided, and a ClockUnavailable there (a sample past its 250 ms TTL under load) refused. Here the clock
helper fails the real way (tests/support/assoc_source_harness.py "clock_failures": the real bounded() caller outrun by
its deadline, the real ClockUnavailable):
- e: its first CLOCK_FAILURES samples fail while the source STARTS and again while it RESTARTS after an exit 4: both
  are ready, the journal says it sampled again, no exit;
- f: it fails for the whole ready_wait: the source exits 5 (restarted by systemd: only 3 is in RestartPreventExitStatus),
  never 3, with one journal line that says so; the restart, with the clock back, is ready.
scripts/startup_readiness_mutation_proof.py runs this module and the unit suites against one mutant per guard: the
one-shot startup check restored (red on a and b), a lock timeout taken as a verdict (a and b), no re-read inside a
check (d), the one-shot warm-up sample (e), a not-ready start that exits 3 (f), and the guards around them.

Environment: as tests/test_association_recovery_live.py (RB_TEST_PG_DSN required; RB_TEST_ASSOC_PROD,
RB_TEST_ASSOC_CONTAINER, RB_TEST_ASSOC_LOAD, RB_TEST_ASSOC_RECORD optional). RB_TEST_READY_RECORD=<file> appends one
JSON line per scenario with its measured seconds.
"""
import http.client
import json
import os
import threading
import time
import unittest

import test_association_recovery_live as arl

HOLD_SECONDS = 2.0       # the brief's hold: longer than any measured apply, shorter than ready_wait (3 s)
SHORT_HOLD = 0.12        # longer than the 25 ms lock budget, well inside one check's 250 ms budget
SHORT_ROUNDS = 10
CLOCK_FAILURES = 3       # failed samples at each start: about 0.75 s of the 3 s ready_wait
NOT_READY_EXIT = 5       # runtime_pg_service.EXIT_NOT_READY (a literal here: the red run's base has no such name)
READY_BOUND = arl.READY_BOUND
RECOVERY_BOUND = arl.RECOVERY_BOUND
RECORD = os.environ.get("RB_TEST_READY_RECORD") or None


class RowHold(threading.Thread):
    """One superuser transaction holding the deployment row FOR UPDATE (the lock a lifecycle apply takes) until
    release() or the safety bound; acquired is set once the server granted the lock."""

    def __init__(self, test, bound=30.0):
        super().__init__(daemon=True)
        self.test, self.bound = test, bound
        self.acquired, self.released = threading.Event(), threading.Event()
        self.held_from = self.held_until = None
        self.error = None

    def run(self):
        try:
            with self.test.db.connect() as connection:
                with connection.transaction():
                    row = connection.execute("SELECT id FROM rb_authority.deployments WHERE id=%s FOR UPDATE",
                                             (self.test.deployment,)).fetchone()
                    assert row is not None, "the deployment row"
                    self.held_from = time.monotonic()
                    self.acquired.set()
                    self.released.wait(self.bound)
                    self.held_until = time.monotonic()
        except Exception as error:  # the test reads it
            self.error = type(error).__name__
            self.acquired.set()

    def release(self):
        self.released.set()
        self.join(30)


def healthz(source):
    """(status, body) of one authenticated probe; (None, reason) when nothing answered."""
    connection = http.client.HTTPConnection("127.0.0.1", source.port, timeout=5)
    try:
        connection.request("GET", "/healthz", headers={"Authorization": "Bearer " + source.secret})
        response = connection.getresponse()
        raw = response.read()
        try:
            body = json.loads(raw)
        except ValueError:
            body = {"unreadable": len(raw)}
        return response.status, body
    except OSError as error:
        return None, {"error": type(error).__name__}
    finally:
        connection.close()


def record(**fields):
    if RECORD:
        with open(RECORD, "a") as handle:
            handle.write(json.dumps(fields, sort_keys=True) + "\n")


@unittest.skipUnless(arl.DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class StartupReadinessLive(unittest.TestCase):
    def start_under_hold(self, label):
        """Hold the row, start the source, release HOLD_SECONDS after the source has clock evidence."""
        hold = RowHold(self)
        hold.start()
        self.assertTrue(hold.acquired.wait(30) and hold.error is None, "the row lock: %s" % hold.error)
        source = arl.Source(self, dict(self.drill(), ready_wait=12))
        try:
            evidence = arl.until(lambda: (source.status() or {}).get("monitor") or source.exited(), READY_BOUND, .02)
            self.assertTrue(evidence and not source.exited(),
                            label + ": the source has clock evidence under the hold: " + source.stderr()[-3000:])
            t_evidence = time.monotonic()
            # Under high load, pool setup can take >2s before the first readiness check hits the held row; wait until
            # the check actually observes lock_timeout (within ready_wait margin) before releasing RowHold.
            met = arl.until(lambda: "relaybrain-pg-source: startup readiness not yet (lock_timeout)" in source.stderr()
                            or source.exited(), READY_BOUND, .02)
            self.assertTrue(met, label + ": startup check did not meet held row: " + source.stderr()[-3000:])
            remaining = HOLD_SECONDS - (time.monotonic() - hold.held_from)
            if remaining > 0 and not source.exited():
                arl.until(lambda: source.exited(), remaining, .02)
        finally:
            hold.release()
        released = time.monotonic()
        self.assertFalse(source.exited(), label + ": exited under the hold (code %s): %s"
                         % (source.result.get("code"), source.stderr()[-3000:]))
        self.assertTrue(source.wait_ready(READY_BOUND), label + ": ready after the release: " + source.stderr()[-3000:])
        ready = time.monotonic()
        err = source.stderr()
        self.assertIn("relaybrain-pg-source: startup readiness not yet (lock_timeout); re-checking for up to", err,
                      label + ": the startup check met the held row")
        self.assertRegex(err, r"startup readiness passed after [0-9]+ checks in [0-9.]+ s")
        self.assertNotIn("refused to start", err)
        self.assertIsNone(source.status()["fatal"])
        self.assertGreaterEqual(hold.held_until - hold.held_from, HOLD_SECONDS)
        record(scenario=label, held_s=round(hold.held_until - hold.held_from, 3),
               held_after_evidence_s=round(released - t_evidence, 3), ready_after_release_s=round(ready - released, 3))
        self.assert_no_secret(source)
        return source

    def test_a_the_source_starts_while_a_lifecycle_apply_holds_the_deployment_row(self):
        self.start_under_hold("start")

    def test_b_the_restart_after_exit_4_survives_a_held_deployment_row(self):
        source = arl.Source(self, dict(self.drill(), ready_wait=12))
        self.assertTrue(source.wait_ready(READY_BOUND), "ready at start: " + source.stderr()[-2000:])
        self.assertTrue(arl.until(source.backend, 15))
        old = source.backend()
        try:
            self.admin("ALTER ROLE relaybrain_native NOLOGIN")
            self.assertTrue(self.admin("SELECT pg_terminate_backend(%s)", (old,))[0][0])
            self.assertTrue(arl.until(source.exited, self.deadline() + 40, .2), "exit 4: " + source.stderr()[-3000:])
            self.assertEqual(source.result["code"], 4, source.stderr()[-3000:])
        finally:
            self.admin("ALTER ROLE relaybrain_native LOGIN")
        # systemd: Restart=on-failure (4 is not in RestartPreventExitStatus); the restart meets a held row
        restarted = self.start_under_hold("restart after exit 4")
        self.assertEqual(restarted.healthz(), 200)

    def test_c_healthz_under_a_held_deployment_row_answers_not_ready_with_its_reason_and_recovers(self):
        source = arl.Source(self, dict(self.drill(), ready_wait=12))
        self.assertTrue(source.wait_ready(READY_BOUND), "ready at start: " + source.stderr()[-2000:])
        hold = RowHold(self)
        hold.start()
        self.assertTrue(hold.acquired.wait(30) and hold.error is None, "the row lock: %s" % hold.error)
        answers = []
        try:
            end = time.monotonic() + HOLD_SECONDS
            while time.monotonic() < end:
                answers.append(healthz(source))
                time.sleep(.05)
        finally:
            hold.release()
        released = time.monotonic()
        self.assertTrue(source.wait_ready(RECOVERY_BOUND), "200 again after the release: " + source.stderr()[-3000:])
        recovered = time.monotonic() - released
        self.assertGreater(len(answers), 5)
        unexpected = [a for a in answers if a[0] != 503 or a[1].get("ready") is not False
                      or a[1].get("reason") not in ("lock_timeout", "busy")]
        self.assertEqual(unexpected, [], "every probe under the hold: 503, ready false, reason lock_timeout or busy")
        self.assertIn((503, {"ready": False, "reason": "lock_timeout"}), answers)
        self.assertEqual(healthz(source), (200, {"ready": True}))
        self.assertFalse(source.exited())
        record(scenario="healthz", probes=len(answers), lock_timeout=answers.count((503, {"ready": False, "reason": "lock_timeout"})),
               ready_after_release_s=round(recovered, 3))
        self.assert_no_secret(source)

    def start_with_failing_clock(self, label):
        """Start a source whose first CLOCK_FAILURES clock samples fail; it must be ready and say it sampled again."""
        started = time.monotonic()
        source = arl.Source(self, dict(self.drill(), clock_failures=CLOCK_FAILURES))
        self.assertTrue(source.wait_ready(READY_BOUND), label + ": ready although the first samples failed: "
                        + source.stderr()[-3000:])
        ready = time.monotonic()
        failed = [row for row in source.lines() if "clock_sample_failed" in row]
        self.assertEqual(len(failed), CLOCK_FAILURES, label + ": the clock fault landed (one status line per failure)")
        err = source.stderr()
        self.assertIn("relaybrain-pg-source: startup clock sample not yet (ClockUnavailable); sampling again for up to 3 s",
                      err, label)
        self.assertRegex(err, r"startup clock sample passed after %d samples in [0-9.]+ s" % (CLOCK_FAILURES + 1))
        self.assertNotIn("refused to start", err)
        self.assertFalse(source.exited())
        self.assertIsNone(source.status()["fatal"])
        record(scenario="clock " + label, failed_samples=len(failed), ready_after_start_s=round(ready - started, 3))
        self.assert_no_secret(source)
        return source

    def test_e_a_clock_sample_failing_at_startup_and_at_the_restart_after_exit_4_is_sampled_again(self):
        source = self.start_with_failing_clock("start")
        self.assertTrue(arl.until(source.backend, 15))
        old = source.backend()
        try:
            self.admin("ALTER ROLE relaybrain_native NOLOGIN")
            self.assertTrue(self.admin("SELECT pg_terminate_backend(%s)", (old,))[0][0])
            self.assertTrue(arl.until(source.exited, self.deadline() + 40, .2), "exit 4: " + source.stderr()[-3000:])
            self.assertEqual(source.result["code"], 4, source.stderr()[-3000:])
        finally:
            self.admin("ALTER ROLE relaybrain_native LOGIN")
        # systemd: Restart=on-failure (4 is not in RestartPreventExitStatus); the restart's clock fails again at first
        restarted = self.start_with_failing_clock("restart after exit 4")
        self.assertEqual(restarted.healthz(), 200)

    def test_f_a_clock_unavailable_for_the_whole_ready_wait_exits_5_for_a_restart_never_3(self):
        started = time.monotonic()
        source = arl.Source(self, dict(self.drill(), clock_failures=10 ** 9))
        self.assertTrue(arl.until(source.exited, READY_BOUND, .1), "exits: " + source.stderr()[-3000:])
        exited = time.monotonic()
        err = source.stderr()
        self.assertEqual(source.result["code"], NOT_READY_EXIT, err[-3000:])
        self.assertIn("relaybrain-pg-source refused to start: not ready within ready_wait: clock warm-up sample "
                      "(ClockUnavailable for 3 s); exiting with code 5 so that the service manager restarts it", err)
        self.assertNotIn("Traceback", err)
        self.assertGreaterEqual(exited - started, 3.0, "it sampled for the whole ready_wait")
        self.assertGreater(len([row for row in source.lines() if "clock_sample_failed" in row]), 2)
        # systemd restarts exit 5 (only 3 is in RestartPreventExitStatus): with the clock back the restart is ready
        restarted = arl.Source(self, self.drill())
        self.assertTrue(restarted.wait_ready(READY_BOUND), "the restart is ready: " + restarted.stderr()[-3000:])
        record(scenario="clock unavailable for ready_wait", exit_code=source.result["code"],
               exited_after_s=round(exited - started, 3))
        self.assert_no_secret(source)

    def test_d_a_probe_during_an_apply_length_hold_answers_ready(self):
        source = arl.Source(self, dict(self.drill(), ready_wait=12))
        self.assertTrue(source.wait_ready(READY_BOUND), "ready at start: " + source.stderr()[-2000:])
        rounds = []
        for _ in range(SHORT_ROUNDS):
            hold = RowHold(self, bound=SHORT_HOLD)
            hold.start()
            self.assertTrue(hold.acquired.wait(30) and hold.error is None, "the row lock: %s" % hold.error)
            answer = healthz(source)
            hold.join(30)
            rounds.append(answer)
            time.sleep(.2)
        ready = sum(1 for a in rounds if a == (200, {"ready": True}))
        locked = sum(1 for a in rounds if a == (503, {"ready": False, "reason": "lock_timeout"}))
        record(scenario="short holds", rounds=SHORT_ROUNDS, ready=ready, lock_timeout=locked, answers=rounds)
        self.assertGreaterEqual(ready, SHORT_ROUNDS - 2, "a probe rides out an apply-length hold: %s" % rounds)
        self.assertLessEqual(locked, 2, rounds)


# The class fixture of the association drill, shared as is: the operator-built store, the lifecycle-applied
# deployment kept fresh by the real consumer (a renewal every 10 s), the source logins and the drill config.
for _name in ("setUpClass", "tearDownClass", "_build", "_inspect", "_snapshot", "_apply", "_renew", "_teardown",
              "drill", "deadline", "admin", "activity", "assert_no_secret"):
    setattr(StartupReadinessLive, _name, arl.AssociationRecoveryLive.__dict__[_name])
del _name


if __name__ == "__main__":
    unittest.main()
