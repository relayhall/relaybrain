"""DEV stage 2 finding F-2: a TRANSIENT database refusal of one lifecycle apply must not become a durable denial.

Pure tests of `SerialLifecycleConsumer._apply_bounded` (no database): the dispatch path of receive() runs for real
(verify_snapshot over a real signed snapshot), with the transaction, the reconcile step and the durable denial
replaced by recorders, an injectable clock and a recording sleep. A bounded retry happens only for SQLSTATE 55P03,
57014, 40001 and 40P01, only while the pause plus the measured apply time ends before the snapshot's margin, and
never more than len(TRANSIENT_RETRY_DELAYS) times; everything else denies at once, as before. A transient refusal
that outlasts the retries (or meets the margin) is DEFERRED: nothing applied, no durable denial, receive() answers
{"deferred": <SQLSTATE>} (DEV: a burst of five 55P03 on the grants DELETE used to deny and stop the singleton with
exit 3). The live proof on a real PostgreSQL is tests/test_lifecycle_retry_live.py (and
scripts/lifecycle_retry_mutation_proof.py).
"""
from contextlib import contextmanager
import time
import unittest
from unittest.mock import patch
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from relaybrain.foundation.postgres import lifecycle as pg

LABEL = "Account-label-that-must-never-be-logged"


class Refusal(Exception):
    """Stands in for a psycopg error: the attribute psycopg.Error carries is `sqlstate`."""
    def __init__(self, sqlstate):
        super().__init__("server refused (" + sqlstate + ")")
        self.sqlstate = sqlstate


class Harness:
    def __init__(self, case, faults):
        self.case = case
        self.key = Ed25519PrivateKey.generate()
        self.now = time.time()
        iat = int(self.now)
        self.data = {"schema_version": 1, "iss": "synthetic-core", "aud": "synthetic-brain", "iat": iat, "exp": iat + 60, "generation": 1, "complete": True, "source_config_version": "v1",
                     "actor_ref": "synthetic", "accounts": [{"id": "A", "assertion_sub": "pair-A", "label": LABEL, "active": True}],
                     "groups": [], "projects": [], "personal_consents": []}
        # minimum lifetime 60, renewal 15, apply 1, skew 2, margin 1, sample 150: the margin is exp - 4 s
        self.admission = pg.Admission(60, 15, 1, 2, 1, 150)
        self.faults = list(faults)
        self.events = []
        self.sleeps = []
        self.idle = True

    def token(self):
        return jwt.encode(self.data, self.key, algorithm="EdDSA", headers={"kid": "control", "typ": "rb-lifecycle-snapshot+jwt"}).encode()

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def receive(self):
        consumer = pg.SerialLifecycleConsumer(object(), str(uuid.uuid4()), {"control": self.key.public_key()}, "synthetic-core",
                                              "synthetic-brain", "v1", self.admission, clock=self.clock, sleep=self.sleep)
        consumer._active = True  # dispatch only: the database lease is the live test's business

        @contextmanager
        def transaction(_connection):
            self.events.append("begin")
            try:
                yield object()
            except BaseException:
                self.events.append("rollback")
                raise
            self.events.append("commit")

        def reconcile(*args):
            self.events.append("apply")
            fault = self.faults.pop(0) if self.faults else None
            if fault is not None:
                raise fault
            return {"generation": 1, "replayed": False}

        def require_idle(_connection):
            if not self.idle:
                raise pg.AuthorityUnavailable("connection not idle")

        with patch.object(pg, "_transaction", transaction), patch.object(pg, "_reconcile", side_effect=reconcile), \
                patch.object(pg, "_require_idle", side_effect=require_idle), \
                patch.object(pg, "_deny", side_effect=lambda *a: self.events.append("deny")), \
                self.case.assertLogs("relaybrain.pg_lifecycle", "WARNING") as logs:
            pg._LOG.warning("probe")  # assertLogs needs one record even when nothing is retried
            result = consumer.receive(self.token())
        self.log = "\n".join(logs.output[1:])
        return result


class TransientRetryTests(unittest.TestCase):
    def test_the_retried_set_is_exactly_the_four_transient_sqlstates(self):
        self.assertEqual(pg.TRANSIENT_SQLSTATES, frozenset(("55P03", "57014", "40001", "40P01")))
        for state in ("55P03", "57014", "40001", "40P01"):
            self.assertEqual(pg.transient_sqlstate(Refusal(state)), state)
        for other in (Refusal("23514"), Refusal("42501"), Refusal("25P02"), Refusal("57P01"), Refusal("08006"),
                      pg.AuthorityUnavailable("x"), pg.SnapshotRefused("x"), RuntimeError("40001"), ValueError()):
            self.assertIsNone(pg.transient_sqlstate(other), repr(other))
        self.assertEqual(pg.TRANSIENT_RETRY_DELAYS, (0.2, 0.5, 1.0, 2.0), "the policy tests/test_lifecycle_retry_live.py proves")

    def test_each_transient_sqlstate_once_is_rolled_back_retried_and_applied(self):
        for state in sorted(pg.TRANSIENT_SQLSTATES):
            with self.subTest(state=state):
                h = Harness(self, [Refusal(state)])
                self.assertEqual(h.receive(), {"generation": 1, "replayed": False})
                self.assertEqual(h.events, ["begin", "apply", "rollback", "begin", "apply", "commit"])
                self.assertEqual(h.sleeps, [0.2])
                self.assertIn("SQLSTATE " + state + " on attempt 1", h.log)
                self.assertIn("retry 1 of 4", h.log)
                self.assertNotIn(LABEL, h.log, "the log names the SQLSTATE, never the payload")
                self.assertNotIn("deny", h.events)

    def test_a_burst_of_lock_timeouts_that_outlasts_the_retries_is_deferred_never_denied(self):
        # the DEV burst: five 55P03 in a row on the grants DELETE (one attempt plus four retries)
        burst = 1 + len(pg.TRANSIENT_RETRY_DELAYS)
        for faults in ([Refusal("55P03")] * burst, [Refusal("55P03")] * 10):
            with self.subTest(faults=len(faults)):
                h = Harness(self, faults)
                self.assertEqual(h.receive(), {"deferred": "55P03"})
                self.assertEqual(h.events.count("apply"), burst)
                self.assertEqual(h.events.count("rollback"), burst, "every attempt rolled back")
                self.assertNotIn("deny", h.events, "a lock timeout is never recorded as a durable denial")
                self.assertNotIn("commit", h.events)
                self.assertEqual(h.sleeps, list(pg.TRANSIENT_RETRY_DELAYS))
                self.assertIn("SQLSTATE 55P03 on attempt 5; retries exhausted; not applied and not denied (deferred)", h.log)
                self.assertNotIn("denying", h.log)
                self.assertNotIn(LABEL, h.log)

    def test_each_transient_sqlstate_that_outlasts_the_retries_is_deferred(self):
        for state in sorted(pg.TRANSIENT_SQLSTATES):
            with self.subTest(state=state):
                h = Harness(self, [Refusal(state)] * 10)
                self.assertEqual(h.receive(), {"deferred": state})
                self.assertNotIn("deny", h.events)

    def test_a_non_transient_error_denies_at_once(self):
        for fault in (Refusal("23514"), Refusal("42501"), RuntimeError("40001 in a message is not a SQLSTATE")):
            with self.subTest(fault=repr(fault)):
                h = Harness(self, [fault])
                self.assertEqual(h.receive(), {"denied": True})
                self.assertEqual(h.events, ["begin", "apply", "rollback", "deny"])
                self.assertEqual(h.sleeps, [])
                self.assertEqual(h.log, "")

    def test_a_retry_starts_only_if_it_ends_before_the_snapshots_margin(self):
        # margin = exp - (skew 2 + safety 1 + measured apply 1) = exp - 4; the first pause is 0.2 s
        h = Harness(self, [Refusal("40001")])
        h.now = h.data["exp"] - 4.19  # the pause would end 0.01 s past the margin
        self.assertEqual(h.receive(), {"deferred": "40001"}, "not retried towards the margin, and not denied")
        self.assertEqual((h.events.count("apply"), h.sleeps), (1, []))
        self.assertNotIn("deny", h.events)
        self.assertIn("no time left before the snapshot's margin; not applied and not denied (deferred)", h.log)
        h = Harness(self, [Refusal("40001")])
        h.now = h.data["exp"] - 4.25  # control: 0.05 s to spare
        self.assertEqual(h.receive(), {"generation": 1, "replayed": False})
        self.assertEqual(h.sleeps, [0.2])

    def test_retries_stop_at_the_margin_even_with_retries_left(self):
        h = Harness(self, [Refusal("57014")] * 10)
        h.now = h.data["exp"] - 4.5  # room for the 0.2 s pause, not for the 0.5 s one after it
        self.assertEqual(h.receive(), {"deferred": "57014"})
        self.assertNotIn("deny", h.events)
        self.assertEqual(h.sleeps, [0.2])
        self.assertEqual(h.events.count("apply"), 2)

    def test_an_expired_snapshot_is_never_retried(self):
        # never retried; deferred, not denied: the singleton finds it past its margin and lapses (and lifecycle_apply
        # refuses an expired snapshot on its own clock with a non-transient error, which denies)
        h = Harness(self, [Refusal("55P03")])
        h.now = h.data["exp"] + 1
        self.assertEqual(h.receive(), {"deferred": "55P03"})
        self.assertEqual((h.events.count("apply"), h.sleeps), (1, []))
        self.assertNotIn("deny", h.events)

    def test_a_connection_that_is_not_idle_after_the_failure_is_not_retried(self):
        h = Harness(self, [Refusal("40P01")])
        h.idle = False
        self.assertEqual(h.receive(), {"denied": True})
        self.assertEqual(h.events, ["begin", "apply", "rollback", "deny"])
        self.assertEqual(h.sleeps, [])

    def test_receive_hands_only_the_verified_payload_to_the_bounded_apply(self):
        import inspect
        receive = inspect.getsource(pg.SerialLifecycleConsumer.receive)
        self.assertLess(receive.index("verify_snapshot(raw,"), receive.index("self._apply_bounded(payload,digest)"))
        self.assertNotIn("_transaction(", receive.split("verify_snapshot(raw,")[1].split("_durable_deny")[0])

    def test_only_a_transient_sqlstate_escapes_the_durable_denial(self):
        # the classifier is the same transient_sqlstate the retry uses: a refusal of ours, or an error that merely
        # mentions a SQLSTATE in its text, still denies
        for fault in (pg.SnapshotRefused("generation rollback"), pg.AuthorityUnavailable("x"), RuntimeError("55P03"),
                      Refusal("55000"), Refusal("57P01")):
            with self.subTest(fault=repr(fault)):
                h = Harness(self, [fault])
                self.assertEqual(h.receive(), {"denied": True})
                self.assertEqual(h.events[-1], "deny")


if __name__ == "__main__":
    unittest.main()
