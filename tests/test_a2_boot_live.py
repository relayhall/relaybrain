"""D1 amendment A2 (E611) on a real, disposable PostgreSQL 16 + pgvector: the real relaybrain-pg-source process
(tests/support/assoc_source_harness.py: the real Service, Readiness, uvicorn server and exit code) against a store
built the operator's way and a deployment applied by the real lifecycle consumer, as in
tests/test_startup_readiness_live.py. Here the renewal (what the lifecycle singleton does) can be paused, so the
checkpoint expires before the source starts, as after a reboot:

- g: the source starts on an expired checkpoint, answers no request while it waits (`awaiting-checkpoint` in its
  journal, nothing listening), and serves as soon as a checkpoint issued after its start is applied (renewal resumed):
  no exit; a later expiry while serving answers 503 `expired` (N3) and a fresh one 200 again;
- h: the renewal stays paused: the source exits 3 at the end of its start-up window with the A2 refusal line;
- i: the real Readiness in start-up mode: a checkpoint applied after the expired observation but issued before it
  (a pre-start snapshot) is not served; one issued after it is.
The window is shortened through the harness (drill "checkpoint_window"); the window rule itself is unit-tested
(tests/test_a2_boot_checkpoint.py). Environment as tests/test_startup_readiness_live.py (RB_TEST_PG_DSN).
"""
import asyncio
import threading
import time
import unittest

import test_association_recovery_live as arl
from test_startup_readiness_live import healthz

WINDOW = 15.0          # the drill's start-up window (production: 180 s)
EXPIRY_BOUND = 90.0    # the deployment's 60 s checkpoint goes stale once the renewal is paused
READY_BOUND = arl.READY_BOUND
AWAITING = "relaybrain-pg-source: startup readiness awaiting-checkpoint"


@unittest.skipUnless(arl.DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class A2BootLive(unittest.TestCase):
    @classmethod
    def _renew(cls):
        # The singleton's renewal, which this module can pause (cls.paused) to let the checkpoint expire.
        while not cls.renew_stop.wait(2):
            with cls.renew_lock:
                if cls.paused.is_set():
                    continue
                if time.time() < cls.next_renewal:
                    continue
                try:
                    cls._apply()
                    cls.next_renewal = time.time() + 10
                except Exception as error:
                    cls.renew_errors.append(type(error).__name__)

    def setUp(self):
        self.resume()

    def pause_renewal(self):
        type(self).paused.set()
        with type(self).renew_lock:
            pass  # wait for any in-flight _apply() in _renew to complete before proceeding

    def pause_until_expired(self):
        self.pause_renewal()
        end = time.monotonic() + EXPIRY_BOUND
        while time.monotonic() < end:
            if self.admin("SELECT authority_expires_at<clock_timestamp() FROM rb_authority.deployments WHERE id=%s",
                          (self.deployment,))[0][0]:
                return
            time.sleep(1)
        self.fail("the checkpoint did not expire with the renewal paused")

    def resume(self):
        type(self).next_renewal = 0
        type(self).paused.clear()

    def test_g_a_start_on_an_expired_checkpoint_waits_and_serves_a_fresh_one(self):
        self.pause_until_expired()
        source = arl.Source(self, dict(self.drill(), checkpoint_window=WINDOW))
        self.assertTrue(arl.until(lambda: AWAITING in source.stderr() or source.exited(), READY_BOUND, .2),
                        source.stderr()[-3000:])
        self.assertFalse(source.exited(), source.stderr()[-3000:])
        self.assertEqual(healthz(source)[0], None, "nothing is served while it waits")
        time.sleep(2)
        self.resume()
        self.assertTrue(source.wait_ready(WINDOW + 35), "served after a fresh checkpoint: " + source.stderr()[-3000:])
        err = source.stderr()
        self.assertIn("a checkpoint issued after this start arrived after", err)
        self.assertNotIn("refused to start", err)
        self.assertFalse(source.exited())
        # N3 once serving: a lapse answers 503 expired, a fresh checkpoint 200 again, and the process never exits
        self.pause_until_expired()
        self.assertEqual(healthz(source), (503, {"ready": False, "reason": "expired"}))
        self.resume()
        self.assertTrue(source.wait_ready(45), source.stderr()[-3000:])
        self.assertFalse(source.exited())
        self.assert_no_secret(source)

    def test_h_with_no_fresh_checkpoint_the_start_parks_with_exit_3_after_the_window(self):
        self.pause_until_expired()
        started = time.monotonic()
        source = arl.Source(self, dict(self.drill(), checkpoint_window=WINDOW))
        self.assertTrue(arl.until(source.exited, WINDOW + READY_BOUND, .2), source.stderr()[-3000:])
        elapsed = time.monotonic() - started
        err = source.stderr()
        self.assertEqual(source.result["code"], 3, err[-3000:])
        self.assertIn(AWAITING, err)
        self.assertIn("relaybrain-pg-source: startup readiness: no checkpoint issued after this start within 15 s", err)
        last = err.strip().splitlines()[-1]
        self.assertEqual(last, "relaybrain-pg-source refused to start: lifecycle/readiness prerequisite (expired)")
        self.assertLess(err.index("no checkpoint issued after this start"), err.index("refused to start"))
        self.assertGreaterEqual(elapsed, WINDOW)
        self.assertNotIn("Traceback", err)
        self.assert_no_secret(source)

    def test_i_a_pre_start_checkpoint_is_not_served_and_a_later_one_is(self):
        from psycopg_pool import ConnectionPool  # noqa: PLC0415
        from relaybrain.foundation.postgres.native_repository import NativeRepository  # noqa: PLC0415
        from relaybrain.foundation.postgres.readiness import Readiness  # noqa: PLC0415
        from types import SimpleNamespace  # noqa: PLC0415
        # A snapshot signed shortly before the checkpoint expires, applied only after the expired observation below:
        # still unexpired then, but issued before that start.
        self.pause_renewal()
        end = time.monotonic() + EXPIRY_BOUND
        while time.monotonic() < end and self.admin(
                "SELECT authority_expires_at-clock_timestamp()>interval '8 seconds' FROM rb_authority.deployments"
                " WHERE id=%s", (self.deployment,))[0][0]:
            time.sleep(.5)
        held_iat = int(time.time())
        held = self._snapshot_at(held_iat, generation=self.generation + 50)
        self.pause_until_expired()
        # Ensure database checked_at at ready.mark will strictly exceed held's integer iat even across minor clock skew.
        end = time.monotonic() + 10.0
        while time.monotonic() < end and self.admin("SELECT clock_timestamp() <= to_timestamp(%s)", (held_iat,))[0][0]:
            time.sleep(.05)
        pool = ConnectionPool(self.drill()["ci_native_conninfo"], min_size=1, max_size=1, open=True,
                              kwargs={"autocommit": False})
        ready = Readiness(SimpleNamespace(closed=False, content=pool), NativeRepository(self.deployment, self.chain),
                          lambda: True)
        try:
            ready.begin_startup()
            self.assertEqual(asyncio.run(ready.check()), (False, "awaiting-checkpoint"))
            self._deliver(held)  # newer generation, unexpired, but issued before the mark
            type(self).generation += 50
            self.assertEqual(asyncio.run(ready.check()), (False, "awaiting-checkpoint"))
            # AssociationRecoveryLive._snapshot truncates iat to int(time.time()); wait until that integer clock
            # strictly exceeds the database start mark before applying the post-mark checkpoint.
            mark_ts = ready.mark[0].timestamp()
            end = time.monotonic() + 10.0
            while time.monotonic() < end and int(time.time()) <= mark_ts:
                time.sleep(.05)
            self._apply()        # issued now: after the mark
            self.assertEqual(asyncio.run(ready.check()), (True, None))
            ready.end_startup()
        finally:
            ready.close()
            pool.close()
            self.resume()

    # ---- snapshots at a chosen issue time ----------------------------------------------------------------
    @classmethod
    def _snapshot_at(cls, iat, generation):
        payload = {"schema_version": 1, "iss": arl.ISS, "aud": arl.AUD, "iat": int(iat), "exp": int(iat) + 60,
                   "generation": generation, "complete": True, "source_config_version": arl.CONFIG,
                   "actor_ref": "synthetic-core",
                   "accounts": [{"id": arl.ACCOUNT, "assertion_sub": "pair-c2", "label": "Account C2", "active": True}],
                   "groups": [],
                   "projects": [{"id": arl.PROJECT, "label": "Project C3", "active": True, "grants": [
                       {"subject_type": "user", "subject_id": arl.ACCOUNT, "operation": "read",
                        "consent_ref": "consent-c2"}]}],
                   "personal_consents": []}
        return cls.jwt.encode(payload, cls.key, algorithm="EdDSA",
                              headers={"kid": "control", "typ": "rb-lifecycle-snapshot+jwt"}).encode()

    @classmethod
    def _deliver(cls, raw):
        from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer  # noqa: PLC0415
        admission = cls.lifecycle.Admission(minimum_lifetime=30, measured_renewal_seconds=1.0,
                                            measured_apply_seconds=1.0, skew_bound_seconds=1.0,
                                            safety_margin_seconds=1.0, sample_duration_seconds=180.0)
        with cls.db.login(arl.LIFECYCLE) as connection:
            consumer = CapabilityLifecycleConsumer(connection, cls.deployment, {"control": cls.key.public_key()},
                                                   arl.ISS, arl.AUD, arl.CONFIG, admission)
            with consumer as intake:
                result = intake.receive(raw)
        assert result.get("replayed") is False, ("delivery", result)


# The class fixture of the association drill, shared as is (the operator-built store, the lifecycle-applied
# deployment, the source logins and the drill config), with this module's pausable renewal.
for _name in ("setUpClass", "tearDownClass", "_build", "_inspect", "_snapshot", "_apply", "_teardown",
              "drill", "deadline", "admin", "activity", "assert_no_secret"):
    setattr(A2BootLive, _name, arl.AssociationRecoveryLive.__dict__[_name])
del _name
A2BootLive.paused = threading.Event()
A2BootLive.renew_lock = threading.Lock()
A2BootLive.next_renewal = 0


if __name__ == "__main__":
    unittest.main()
