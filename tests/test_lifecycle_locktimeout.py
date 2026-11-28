"""A transient database refusal is never a lasting denial of the lifecycle singleton (pure, no database).

On DEV a burst of five SQLSTATE 55P03 (lock_not_available: a lock on rb_authority.compartment_grants held past the
apply transaction's lock_timeout) outlasted the consumer's bounded retries; the consumer recorded the durable denial,
the singleton stopped with "stopped: denied" and exit 3, which the host unit never restarts, and the source answered
503 "denied" until a person restarted it. Lock contention says nothing about the snapshot. Now the consumer answers
{"deferred": <SQLSTATE>} for it (tests/test_lifecycle_retry.py), and the singleton (src/relaybrain/runtime_pg_lifecycle.py):
- keeps its consumer, lease and connection and delivers again after DEFERRED_BACKOFF_SECONDS (growing, bounded by
  its last entry and by renewal_seconds), and applies once the refusal clears: no stop, no exit 3;
- lapses (never denies) when the deferred snapshot is past its own margin by then, and resumes on a fresher one;
- while lapsed, delivers a deferred snapshot again after the backoff and stays lapsed until it applies;
- still stops with "denied" and exit 3 on a genuine denial.
The live proof (a real lock held past every retry, the real entrypoint as its own process) is
tests/test_lifecycle_locktimeout_live.py; the mutants are in scripts/lifecycle_retry_mutation_proof.py.
"""
import io
import time
import unittest
from unittest.mock import patch

import test_pg_lifecycle_singleton as ts
from relaybrain import runtime_pg_lifecycle as rl

DEFER = "relaybrain-pg-lifecycle: apply deferred by transient SQLSTATE 55P03 ("


class DeferringIntake(ts.FakeIntake):
    """The consumer's answers: {"deferred": "55P03"} while `defer(raw, n)` says so (n = deliveries of raw so far),
    {"denied": True} for raw in `deny`, else applied."""
    defer = staticmethod(lambda raw, n: False)
    deny = ()

    def receive(self, raw):
        self.received.append(raw)
        if raw in type(self).deny:
            return {"denied": True}
        if type(self).defer(raw, self.received.count(raw)):
            return {"deferred": "55P03"}
        return {"generation": len(self.received), "replayed": False}


class DeferredApplyTests(unittest.TestCase):
    def setUp(self):
        ts.FakeIntake.instances = []
        DeferringIntake.defer = staticmethod(lambda raw, n: False)
        DeferringIntake.deny = ()
        self.now = int(time.time())
        self.raw = ts.snapshot(1, self.now)
        self.config = ts.SimpleNamespace(deployment=ts.D, public_keys={"control": ts.KEY.public_key()}, config_version="v1",
                                         admission=ts.ADMISSION, snapshot_file="/fixture/snapshot.jwt", renewal_seconds=10,
                                         conninfo="fixture")
        self.connections = []

    def connect(self, conninfo):
        connection = ts.FakeConnection()
        self.connections.append(connection)
        return connection

    def make(self, sim):
        return rl.Singleton(self.config, connect=self.connect, consumer_factory=DeferringIntake, clock=sim.clock,
                            read=lambda path: self.raw, stop_event=sim)

    def run_logged(self, single):
        with self.assertLogs("relaybrain.pg_lifecycle", "WARNING") as logs:
            reason = single.run()
        return reason, "\n".join(logs.output)

    def test_a_lock_timeout_burst_is_deferred_the_lease_is_kept_and_the_next_delivery_applies(self):
        DeferringIntake.defer = staticmethod(lambda raw, n: n <= 3)
        sim = ts.SimTime(self.now, self.now + 25)
        single = self.make(sim)
        reason, log = self.run_logged(single)
        self.assertEqual(reason, "stopped", "a lock timeout never stops the loop")
        intake, = ts.FakeIntake.instances
        self.assertEqual((intake.entered, intake.exited, len(self.connections)), (1, 1, 1), "one consumer and lease throughout")
        self.assertEqual(intake.received, [self.raw] * 5, "three deferred deliveries, then applied, then the renewal")
        self.assertEqual(sim.waits, [1.0, 2.0, 4.0, 10, 10], "backoff 1, 2, 4 s, then the normal renewal cadence")
        self.assertEqual(single.authority_until, self.now + 60)
        self.assertEqual((single.deferrals, single.deferred, single.retry_at), (0, 3, None), "the streak ends on the apply")
        self.assertEqual(single.lapses, 0)
        for n, delay in ((1, 1.0), (2, 2.0), (3, 4.0)):
            self.assertIn(DEFER + "%d in a row); not a denial: the deployment keeps its last applied authority until it "
                          "expires; delivering again in %.1f s" % (n, delay), log)
        self.assertNotIn("denied", log)

    def test_the_backoff_grows_and_is_bounded_and_never_ends_the_loop(self):
        DeferringIntake.defer = staticmethod(lambda raw, n: True)
        for renewal, end, expected in ((10, 60, [1.0, 2.0, 4.0, 8.0, 10, 10, 10, 10, 10]),
                                       (30, 60, [1.0, 2.0, 4.0, 8.0, 15.0, 15.0, 15.0])):
            with self.subTest(renewal_seconds=renewal):
                ts.FakeIntake.instances = []
                self.config.renewal_seconds = renewal
                sim = ts.SimTime(self.now, self.now + end)
                single = self.make(sim)
                reason, _ = self.run_logged(single)
                self.assertEqual(reason, "stopped")
                self.assertEqual(sim.waits, expected)
                self.assertLessEqual(max(sim.waits), min(rl.DEFERRED_BACKOFF_SECONDS[-1], renewal))
                intake, = ts.FakeIntake.instances
                self.assertEqual(len(intake.received), len(expected), "one delivery per backoff, never a busy loop")
                self.assertEqual(single.deferrals, len(expected))
        self.assertEqual(rl.DEFERRED_BACKOFF_SECONDS, (1.0, 2.0, 4.0, 8.0, 15.0))

    def test_a_snapshot_deferred_past_its_margin_lapses_and_a_fresher_one_resumes(self):
        first = ts.snapshot(1, self.now, lifetime=8)      # margin now+5
        second = ts.snapshot(2, self.now + 4, lifetime=8)  # margin now+9; refused by the lock until then
        fresh = ts.snapshot(3, self.now + 9, lifetime=12)  # margin now+18 (iat within the verifier's 10 s leeway)
        self.raw = first
        DeferringIntake.defer = staticmethod(lambda raw, n: raw == second)
        sim = ts.SimTime(self.now, self.now + 16, [(self.now + 4.5, lambda: setattr(self, "raw", second)),
                                                   (self.now + 13.5, lambda: setattr(self, "raw", fresh))])
        single = self.make(sim)
        reason, log = self.run_logged(single)
        self.assertEqual(reason, "stopped")
        intake, = ts.FakeIntake.instances
        self.assertEqual(intake.received, [first, second, second, second, fresh])
        self.assertEqual(sim.waits, [5, 1.0, 2.0, 4.0, 1.0, 1.0, 4])
        self.assertEqual((single.lapses, single.resumes, single.authority_until), (1, 1, self.now + 21))
        self.assertIn("authority lapsed (expired): the snapshot was deferred by a transient database refusal until past "
                      "its margin", log)
        self.assertIn("resumed: a fresher signed snapshot was applied", log)

    def test_a_deferral_while_lapsed_stays_lapsed_and_delivers_the_same_snapshot_again_after_the_backoff(self):
        first = ts.snapshot(1, self.now, lifetime=8)       # margin now+5: lapses there (no newer snapshot)
        fresh = ts.snapshot(2, self.now + 6, lifetime=8)   # reaches the file at now+6.5, refused twice by the lock
        self.raw = first
        DeferringIntake.defer = staticmethod(lambda raw, n: raw == fresh and n <= 2)
        sim = ts.SimTime(self.now, self.now + 10.5, [(self.now + 6.5, lambda: setattr(self, "raw", fresh))])
        single = self.make(sim)
        reason, log = self.run_logged(single)
        self.assertEqual(reason, "stopped")
        intake, = ts.FakeIntake.instances
        self.assertEqual(intake.received, [first, fresh, fresh, fresh], "delivered at +7 and +8 (deferred), +10 (applied)")
        self.assertEqual(sim.waits, [5, 1.0, 1.0, 1.0, 1.0, 1.0, 1])
        self.assertEqual((single.lapses, single.resumes, single.lapsed_since), (1, 1, None))
        self.assertEqual(single.authority_until, self.now + 14)
        self.assertEqual(log.count("resumed: "), 1, "a deferral is not a resume")
        self.assertEqual(log.count(DEFER), 2)

    def test_a_genuine_denial_still_stops_with_exit_3_and_deferrals_alone_never_exit(self):
        bad = b"tampered"
        for label, deny, expected_code in (("deferred five times, then a genuine denial", (bad,), 3),
                                           ("deferred until the signal stop", (), 0)):
            with self.subTest(label):
                ts.FakeIntake.instances = []
                served = [0]

                def read(path):
                    served[0] += 1
                    return bad if deny and served[0] > 5 else self.raw
                DeferringIntake.defer = staticmethod(lambda raw, n: raw == self.raw)
                DeferringIntake.deny = deny
                sim = ts.SimTime(self.now, self.now + 120)
                real = rl.Singleton

                def build(config, stop_event):
                    return real(config, connect=self.connect, consumer_factory=DeferringIntake, clock=sim.clock, read=read,
                                stop_event=sim)
                err = io.StringIO()
                with patch.object(rl, "load_lifecycle_config", return_value=self.config), patch.object(rl, "Singleton", build), \
                        patch.object(rl.signal, "signal"), patch("sys.stderr", err), \
                        self.assertLogs("relaybrain.pg_lifecycle", "WARNING"):
                    with self.assertRaises(SystemExit) as stopped:
                        rl.main(["--config", "/fixture/lifecycle.json"])
                self.assertEqual(stopped.exception.code, expected_code, err.getvalue())
                self.assertNotIn("Traceback", err.getvalue())
                if expected_code == 3:
                    self.assertIn("relaybrain-pg-lifecycle stopped: denied", err.getvalue())
                    intake, = ts.FakeIntake.instances
                    self.assertEqual(intake.received, [self.raw] * 5 + [bad])
                else:
                    self.assertEqual(err.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
