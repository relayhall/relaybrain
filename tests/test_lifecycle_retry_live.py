"""DEV stage 2 finding F-2 on a real, disposable PostgreSQL 16 + pgvector: transient refusals of a lifecycle apply.

On DEV one apply's `DELETE FROM rb_authority.compartment_grants` (0005) was cancelled by the transaction's 1 s
lock_timeout under host I/O pressure; the consumer turned that into a durable denial and the singleton stopped.
Here the real `CapabilityLifecycleConsumer.receive`, as the real `relaybrain_lifecycle` login, meets each transient
SQLSTATE in its own attempt transaction:
- 55P03: a REAL lock: another session holds ACCESS EXCLUSIVE on rb_authority.compartment_grants until the second
  attempt starts, so attempt 1 waits out lock_timeout inside lifecycle_apply;
- 57014: a REAL statement timeout on the attempt's first statement;
- 40001 and 40P01: raised by the server inside the attempt AFTER lifecycle_apply wrote the whole snapshot, so the
  retry is only correct when that attempt was rolled back (a kept write would make the retry a replay).
Once: applied, `denied` stays false. Persistently (longer than the retry budget): DEFERRED after exactly
1 + len(TRANSIENT_RETRY_DELAYS) attempts, nothing applied and NO durable denial: an applied deployment keeps its
generation and stays not denied, and once a real lock held across all the attempts is released the next delivery
applies. A non-transient SQLSTATE: denied after one attempt. A snapshot whose margin leaves no time for a pause:
deferred after one attempt, never retried towards its expiry, not denied.

The database is built the operator's way (pg_live.OperatorDatabase); synthetic identities only. Skipped unless
RB_TEST_PG_DSN names a disposable server. scripts/lifecycle_retry_mutation_proof.py runs this module against the
mutants of the retry (retry everything, retry forever, retry past the margin, no rollback between attempts, a
transient refusal denied again) and requires each red.
"""
import logging
import secrets
import time
import unittest
import uuid

from support import pg_live
from relaybrain.foundation.postgres import lifecycle
from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer

DSN = pg_live.dsn()
ISS = "https://core.example.invalid/api"
AUD = "00000000-0000-4000-8000-000000000001"
CONFIG = "v1"
MINIMUM_LIFETIME = 30
ACCOUNT = "00000000-0000-4000-8000-0000000000a1"
PROJECT = "00000000-0000-4000-8000-0000000000b1"
# Server-side errors with exactly these SQLSTATEs, raised inside the attempt's own transaction.
RAISE = {code: "DO $$BEGIN RAISE EXCEPTION 'injected test fault' USING ERRCODE = '" + code + "'; END$$"
         for code in ("40001", "40P01", "22023", "23514")}
# The retry policy this module proves (lifecycle.TRANSIENT_RETRY_DELAYS; tests/test_lifecycle_retry.py pins equality).
DELAYS = (0.2, 0.5, 1.0, 2.0)


def admission():
    # margin = exp - (skew 1 + safety 1 + measured apply 1) = exp - 3 s
    return lifecycle.Admission(minimum_lifetime=MINIMUM_LIFETIME, measured_renewal_seconds=1.0, measured_apply_seconds=1.0,
                               skew_bound_seconds=1.0, safety_margin_seconds=1.0, sample_duration_seconds=180.0)


class Faulty(CapabilityLifecycleConsumer):
    """The real consumer; attempt n meets faults[n-1] (None = no fault) in its own transaction."""

    def __init__(self, *args, faults=(), on_attempt=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.faults = list(faults)
        self.on_attempt = on_attempt
        self.attempts = 0

    def _apply_verified(self, cursor, payload, digest):
        self.attempts += 1
        if self.on_attempt is not None:
            self.on_attempt(self.attempts)
        fault = self.faults[self.attempts - 1] if self.attempts <= len(self.faults) else None
        if fault == "57014":  # the statement timeout itself, before anything is written
            cursor.execute("SET LOCAL statement_timeout = '50ms'")
            cursor.execute("SELECT pg_sleep(2)")
        row = super()._apply_verified(cursor, payload, digest)
        if fault in RAISE:  # after lifecycle_apply wrote the whole snapshot in this transaction
            cursor.execute(RAISE[fault])
        return row


@unittest.skipUnless(DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class LifecycleRetryLive(unittest.TestCase):
    def setUp(self):
        import jwt  # noqa: PLC0415 - live tests only
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415
        self.jwt = jwt
        self.key = Ed25519PrivateKey.generate()
        self.deployment = str(uuid.uuid4())
        self.db = pg_live.OperatorDatabase("rb_lcretry_")
        self.addCleanup(self.db.drop)
        sql = self.db.psycopg.sql
        self.db.passwords["relaybrain_lifecycle"] = secrets.token_hex(16)
        self.db._password(sql, "relaybrain_lifecycle")
        with pg_live.login_retry(lambda: self.db.login("relaybrain_migration_owner")) as connection:
            lifecycle.bootstrap(connection, self.deployment, ISS, AUD)
        with self.db.connect(autocommit=True) as connection:
            connection.execute("INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,minimum_lifetime)"
                               " VALUES('relaybrain_lifecycle',%s,%s,%s)", (self.deployment, CONFIG, MINIMUM_LIFETIME))

    def snapshot(self, generation, exp_in=60):
        now = int(time.time())
        exp = now + exp_in
        payload = {"schema_version": 1, "iss": ISS, "aud": AUD, "iat": exp - 60 if exp_in >= 60 else exp - MINIMUM_LIFETIME,
                   "exp": exp, "generation": generation, "complete": True, "source_config_version": CONFIG,
                   "actor_ref": "synthetic-core",
                   "accounts": [{"id": ACCOUNT, "assertion_sub": "pair-a1", "label": "Account A1", "active": True}],
                   "groups": [],
                   "projects": [{"id": PROJECT, "label": "Project B1", "active": True, "grants": [
                       {"subject_type": "user", "subject_id": ACCOUNT, "operation": "read", "consent_ref": "consent-a1"}]}],
                   "personal_consents": []}
        return self.jwt.encode(payload, self.key, algorithm="EdDSA",
                               headers={"kid": "control", "typ": "rb-lifecycle-snapshot+jwt"}).encode()

    def state(self):
        with self.db.connect() as connection, connection.transaction():
            return connection.execute("SELECT denied, authority_generation FROM rb_authority.deployments WHERE id=%s",
                                      (self.deployment,)).fetchone()

    def grants(self):
        with self.db.connect() as connection, connection.transaction():
            return connection.execute("SELECT count(*) FROM rb_authority.compartment_grants WHERE deployment_id=%s",
                                      (self.deployment,)).fetchone()[0]

    def receive(self, raw, **kwargs):
        with self.db.login("relaybrain_lifecycle") as connection:
            consumer = Faulty(connection, self.deployment, {"control": self.key.public_key()}, ISS, AUD, CONFIG, admission(),
                              **kwargs)
            with self.assertLogs("relaybrain.pg_lifecycle", "WARNING") as logs, consumer as intake:
                logging.getLogger("relaybrain.pg_lifecycle").warning("probe")  # one record even if nothing retries
                result = intake.receive(raw)
        return result, consumer.attempts, "\n".join(logs.output[1:])

    def assert_applied_after_one_retry(self, state, **kwargs):
        self.assertEqual(self.state(), (True, 0), "a bootstrapped deployment starts denied")
        result, attempts, log = self.receive(self.snapshot(1), **kwargs)
        self.assertEqual(result, {"generation": 1, "replayed": False},
                         "applied on the retry, and not as a replay: the failed attempt was rolled back")
        self.assertEqual(attempts, 2)
        self.assertEqual(self.state(), (False, 1), "the transient refusal did not become a durable denial")
        self.assertIn("SQLSTATE " + state + " on attempt 1; rolled back, retry 1 of 4", log)
        self.assertNotIn("Account A1", log)
        self.assertNotIn("pair-a1", log)

    def test_a_real_lock_timeout_once_is_retried_and_applies(self):
        holder = self.db.connect()
        self.addCleanup(holder.close)
        holder.execute("LOCK TABLE rb_authority.compartment_grants IN ACCESS EXCLUSIVE MODE")  # held until rollback

        def release(attempt):
            if attempt == 2:
                holder.rollback()
        self.assert_applied_after_one_retry("55P03", on_attempt=release)
        self.assertEqual(self.grants(), 3, "two owner grants and one project grant, written once")

    def test_a_real_statement_timeout_once_is_retried_and_applies(self):
        self.assert_applied_after_one_retry("57014", faults=["57014"])

    def test_a_serialization_failure_after_the_whole_apply_once_is_rolled_back_retried_and_applies(self):
        self.assert_applied_after_one_retry("40001", faults=["40001"])
        self.assertEqual(self.grants(), 3)

    def test_a_deadlock_after_the_whole_apply_once_is_rolled_back_retried_and_applies(self):
        self.assert_applied_after_one_retry("40P01", faults=["40P01"])

    def applied(self):
        """Generation 1 applied first, so a later denial would be visible (denied false -> true, acl_epoch + 1)."""
        result, attempts, _ = self.receive(self.snapshot(1))
        self.assertEqual((result, attempts), ({"generation": 1, "replayed": False}, 1))
        self.assertEqual(self.state(), (False, 1))
        return self.acl_epoch()

    def acl_epoch(self):
        with self.db.connect() as connection, connection.transaction():
            return connection.execute("SELECT acl_epoch FROM rb_authority.deployments WHERE id=%s",
                                      (self.deployment,)).fetchone()[0]

    def test_a_persistent_transient_error_is_deferred_after_the_bounded_retries_never_denied(self):
        epoch = self.applied()
        budget = 1 + len(DELAYS)
        started = time.monotonic()
        result, attempts, log = self.receive(self.snapshot(2), faults=["40001"] * (budget + 2))
        self.assertEqual(result, {"deferred": "40001"})
        self.assertEqual(attempts, budget, "bounded: one attempt plus len(TRANSIENT_RETRY_DELAYS) retries")
        self.assertGreaterEqual(time.monotonic() - started, sum(DELAYS))
        self.assertEqual(self.state(), (False, 1), "nothing applied and no durable denial: the last good state stays")
        self.assertEqual(self.acl_epoch(), epoch)
        self.assertIn("retries exhausted; not applied and not denied (deferred)", log)

    def test_a_real_lock_held_past_every_retry_is_deferred_and_the_next_delivery_applies_once_released(self):
        # the DEV failure: another session holds a lock on rb_authority.compartment_grants longer than all five
        # attempts (each waits lock_timeout inside lifecycle_apply's DELETE); then it is released
        epoch = self.applied()
        holder = self.db.connect()
        self.addCleanup(holder.close)
        holder.execute("LOCK TABLE rb_authority.compartment_grants IN ACCESS EXCLUSIVE MODE")  # held until rollback
        result, attempts, log = self.receive(self.snapshot(2))
        self.assertEqual(result, {"deferred": "55P03"})
        self.assertEqual(attempts, 1 + len(DELAYS))
        self.assertEqual(log.count("SQLSTATE 55P03"), 1 + len(DELAYS), "every attempt met the real lock")
        self.assertNotIn("denying", log)
        holder.rollback()
        self.assertEqual(self.state(), (False, 1), "the lock timeouts left the last applied generation, not a denial")
        self.assertEqual(self.acl_epoch(), epoch)
        result, attempts, log = self.receive(self.snapshot(2))
        self.assertEqual((result, attempts), ({"generation": 2, "replayed": False}, 1), "released: the next delivery applies")
        self.assertEqual(self.state(), (False, 2))
        self.assertEqual(self.grants(), 3)

    def test_a_non_transient_error_denies_at_once(self):
        for code in ("22023", "23514"):
            with self.subTest(sqlstate=code):
                result, attempts, log = self.receive(self.snapshot(1), faults=[code])
                self.assertEqual(result, {"denied": True})
                self.assertEqual(attempts, 1)
                self.assertEqual(self.state(), (True, 0))
                self.assertEqual(log, "", "nothing retried")

    def test_no_retry_runs_into_the_snapshots_margin(self):
        epoch = self.applied()
        # exp in 3 s; the margin (exp - 3 s) is now, so even the first 0.2 s pause would end past it.
        raw = self.snapshot(2, exp_in=3)
        # 57014 before anything is written: this short-lived snapshot's iat lies before generation 1's, which
        # lifecycle_apply itself would refuse (a denial) had the attempt reached it
        result, attempts, log = self.receive(raw, faults=["57014"])
        self.assertEqual(result, {"deferred": "57014"})
        self.assertEqual(attempts, 1, "a snapshot near its margin is not retried towards its expiry")
        self.assertEqual(self.state(), (False, 1), "and not denied")
        self.assertEqual(self.acl_epoch(), epoch)
        self.assertIn("no time left before the snapshot's margin; not applied and not denied (deferred)", log)


if __name__ == "__main__":
    unittest.main()
