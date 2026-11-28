"""Lock contention on a real, disposable PostgreSQL 16 + pgvector never stops the lifecycle singleton with a denial.

On DEV the lifecycle singleton met five SQLSTATE 55P03 (lock_not_available) in a row on lifecycle_apply's
`DELETE FROM rb_authority.compartment_grants`: another session held a lock on that table past the apply
transaction's 1 s lock_timeout for longer than the consumer's bounded retries. The consumer recorded the durable
denial, the process wrote "stopped: denied" and exited 3, which the host unit never restarts (RestartPreventExitStatus=3),
and the source answered 503 "denied" until a person restarted the unit.

Here the REAL entrypoint runs as its own process (tests/support/lifecycle_harness.py: the real Singleton,
CapabilityLifecycleConsumer, lease, snapshot reader, verifier and exit code) under the real lifecycle login, and a
writer replaces the signed snapshot every few seconds (as the core's relay does). After the first apply another
session takes ACCESS EXCLUSIVE on rb_authority.compartment_grants and holds it until the singleton has deferred at
least one whole delivery (every one of its 1 + len(TRANSIENT_RETRY_DELAYS) attempts waited out lock_timeout). While
the lock is held: the process runs on, no denial is written (denied stays false, acl_epoch unchanged) and the
deployment keeps the generation it last applied. Once the lock is released the SAME process applies a newer
generation within RECOVER_BOUND, and a SIGTERM still ends it with exit 0.

Skipped unless RB_TEST_PG_DSN names a disposable server (pg_live). scripts/lifecycle_retry_mutation_proof.py runs this
module against the mutants of the deferral (a transient refusal denied again; a deferral that stops the loop).
"""
import os
import secrets
import shutil
import signal
import tempfile
import time
import unittest
import uuid
from pathlib import Path

import test_association_recovery_live as arl
import test_lifecycle_lapse_live as lapse
from support import pg_live

RENEWAL = 10             # renewal_seconds, as on DEV
ADMISSION = (30, 10.0, 1.0, 2.0, 1.0, 180.0)  # as tests/test_lifecycle_lapse_live.py (the margin is exp - 3 s)
START_BOUND = 30.0       # lifecycle start -> the deployment fresh (first apply)
DEFER_BOUND = 45.0       # lock taken -> the first deferral line (next delivery <= renewal, then five lock waits)
RECOVER_BOUND = 25.0     # lock released -> a newer generation applied (one backoff of <= 4 s, one apply)
EXIT_BOUND = 15.0
DEFERRED = "relaybrain-pg-lifecycle: apply deferred by transient SQLSTATE 55P03 ("
EXHAUSTED = "SQLSTATE 55P03 on attempt 5; retries exhausted; not applied and not denied (deferred)"


@unittest.skipUnless(arl.DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class LifecycleLockTimeoutLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import jwt  # noqa: PLC0415 - live tests only
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415
        from relaybrain.foundation.postgres import lifecycle  # noqa: PLC0415
        cls.jwt, cls.lifecycle = jwt, lifecycle
        cls.key = Ed25519PrivateKey.generate()
        cls.db = pg_live.OperatorDatabase("rb_lclock_")
        try:
            sql = cls.db.psycopg.sql
            cls.db.passwords[arl.LIFECYCLE] = secrets.token_hex(16)
            cls.db._password(sql, arl.LIFECYCLE)
            cls.deployment = str(uuid.uuid4())
            with pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner")) as connection:
                lifecycle.bootstrap(connection, cls.deployment, arl.ISS, arl.AUD)
            with cls.db.connect(autocommit=True) as connection:
                connection.execute("INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,"
                                   "minimum_lifetime) VALUES(%s,%s,%s,%s)",
                                   (arl.LIFECYCLE, cls.deployment, arl.CONFIG, ADMISSION[0]))
            cls.generation = 0
            cls.dir = Path(tempfile.mkdtemp(prefix="rb-lclock-"))
            os.chmod(cls.dir, 0o700)
            cls.snapshot_file = cls.dir / "snapshot.jwt"
        except BaseException:
            cls._teardown()
            raise

    @classmethod
    def tearDownClass(cls):
        cls._teardown()

    @classmethod
    def _teardown(cls):
        if getattr(cls, "dir", None):
            shutil.rmtree(cls.dir, ignore_errors=True)
        cls.db.drop()

    def drill(self):
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: PLC0415
        params = self.db.psycopg.conninfo.conninfo_to_dict(self.db.dsn)
        return {"mode": "ci",
                "database": {"host": params.get("host") or "localhost", "hostaddr": params.get("hostaddr") or "127.0.0.1",
                             "port": int(params.get("port") or 5432), "dbname": self.db.name,
                             "sslrootcert_file": params.get("sslrootcert")},
                "user": arl.LIFECYCLE, "password": self.db.passwords[arl.LIFECYCLE],
                "deployment": {"id": self.deployment, "issuer": arl.ISS, "audience": arl.AUD},
                "public_key": self.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
                "config_version": arl.CONFIG, "admission": list(ADMISSION), "snapshot_file": str(self.snapshot_file),
                "renewal_seconds": RENEWAL,
                "ci_conninfo": self.db.psycopg.conninfo.make_conninfo(
                    self.db.dsn, user=arl.LIFECYCLE, password=self.db.passwords[arl.LIFECYCLE],
                    application_name="relaybrain-pg-lifecycle")}

    def row(self):
        """(denied, generation, fresh, acl_epoch) of the deployment, read by the superuser."""
        with self.db.connect(autocommit=True) as connection:
            return connection.execute("SELECT denied, authority_generation, authority_expires_at > clock_timestamp(), acl_epoch"
                                      " FROM rb_authority.deployments WHERE id=%s", (self.deployment,)).fetchone()

    def test_a_lock_on_the_grants_held_past_every_retry_defers_never_denies_and_the_same_process_recovers(self):
        writer = lapse.Writer(self, 60)
        writer.start()
        self.addCleanup(writer.stop)
        self.assertTrue(arl.until(lambda: writer.written > 0, 10), "the writer wrote its first snapshot")
        lifecycle = lapse.Lifecycle(self, self.drill())
        self.assertTrue(arl.until(lambda: (self.row()[2] and not self.row()[0]) or lifecycle.exited(), START_BOUND, .2)
                        and not lifecycle.exited(), "the first apply: " + lifecycle.stderr()[-2000:])
        self.assertTrue(arl.until(lifecycle.pid, 5))
        pid = lifecycle.pid()
        denied, generation_before, _, epoch_before = self.row()
        self.assertFalse(denied)

        holder = self.db.connect()
        self.addCleanup(holder.close)
        holder.execute("LOCK TABLE rb_authority.compartment_grants IN ACCESS EXCLUSIVE MODE")  # held until rollback
        samples = []

        def deferred():
            samples.append(self.row())
            return DEFERRED in lifecycle.stderr() or lifecycle.exited()
        self.assertTrue(arl.until(deferred, DEFER_BOUND, .5), "a deferral while the lock is held: " + lifecycle.stderr()[-3000:])
        time.sleep(3)  # held on past the first deferral: the backoff's next delivery meets the lock too
        samples.append(self.row())
        err = lifecycle.stderr()
        self.assertFalse(lifecycle.exited(), "the lifecycle stopped on lock contention (code %s): %s"
                         % (lifecycle.result.get("code"), err[-3000:]))
        self.assertIn(EXHAUSTED, err, "every attempt of a delivery met the real lock (one attempt plus four retries)")
        self.assertIn(DEFERRED + "1 in a row); not a denial", err)
        self.assertNotIn("denying", err)
        self.assertNotIn("stopped", err)
        self.assertEqual({(s[0], s[1], s[3]) for s in samples}, {(False, generation_before, epoch_before)},
                         "while the lock is held: no denial written, the last applied generation kept")
        holder.rollback()
        released = time.time()

        self.assertTrue(arl.until(lambda: self.row()[1] > generation_before or lifecycle.exited(), RECOVER_BOUND, .2)
                        and not lifecycle.exited(), "applied again after the release: " + lifecycle.stderr()[-3000:])
        recovered_after = time.time() - released
        denied, generation, fresh, epoch = self.row()
        self.assertEqual((denied, fresh), (False, True))
        self.assertGreater(generation, generation_before)
        self.assertGreater(epoch, epoch_before)
        self.assertEqual(lifecycle.pid(), pid, "the same process: never stopped, never restarted")
        self.assertLess(recovered_after, RECOVER_BOUND)

        os.kill(pid, signal.SIGTERM)
        self.assertTrue(arl.until(lifecycle.exited, EXIT_BOUND, .2), "SIGTERM ends it: " + lifecycle.stderr()[-2000:])
        self.assertEqual(lifecycle.result["code"], 0, lifecycle.stderr()[-2000:])
        text = lifecycle.stderr()
        self.assertNotIn("Traceback", text)
        self.assertNotIn(self.db.passwords[arl.LIFECYCLE], text)


if __name__ == "__main__":
    unittest.main()
