"""Readiness reason codes and the lifecycle singleton's connection exit on a real, disposable PostgreSQL 16 +
pgvector (D1 §3.6, slice D1-b), against a store built the operator's way (pg_live.OperatorDatabase) with a
lifecycle-applied deployment:

- the real Readiness over a real pool as relaybrain_native answers ready (pgvector 0.8.x, the configured login);
- configured for another login it answers `role`; with USAGE on rb_access revoked from the login (the server's
  SQLSTATE 42501) it answers `role`; on a database without the registered schemas (3F000) it answers `schema`;
  a CAS directory that is gone answers `cas`;
- the lifecycle singleton: a refused connection, and its session ended by the server (pg_terminate_backend) while it
  runs, stop it with connection_lost (exit 4), and so does the login's CONNECTION LIMIT refusing a second session at
  connect; a second session refused by the advisory lease does not (exit 3).

Environment: RB_TEST_PG_DSN (pg_live's guard), as the other live suites; skipped without it."""
import os
import secrets
import shutil
import tempfile
import threading
import time
import unittest
import uuid
from types import SimpleNamespace

from support import pg_live
from support import vector_fixture as vf

DSN = pg_live.dsn()
ISS = "https://core.example.invalid/api"
AUD = "00000000-0000-4000-8000-0000000000d1"
CONFIG = "v1"
ACCOUNT = "00000000-0000-4000-8000-0000000000d2"
NATIVE, CHANNEL, LIFECYCLE = "relaybrain_native", "relaybrain_channel", "relaybrain_lifecycle"


@unittest.skipUnless(DSN, "RB_TEST_PG_DSN not set")
class ReadinessReasonsLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import jwt  # noqa: PLC0415 - live tests only
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415
        from relaybrain.foundation.postgres import lifecycle  # noqa: PLC0415
        cls.jwt, cls.lifecycle = jwt, lifecycle
        cls.key = Ed25519PrivateKey.generate()
        cls.db = pg_live.OperatorDatabase("rb_ready_")
        try:
            cls._build()
        except BaseException:
            cls.db.drop()
            raise

    @classmethod
    def _build(cls):
        db = cls.db
        sql = db.psycopg.sql
        for role in (NATIVE, CHANNEL, LIFECYCLE):
            db.passwords[role] = secrets.token_hex(16)
            db._password(sql, role)
        cls.deployment = str(uuid.uuid4())
        with pg_live.login_retry(lambda: db.login("relaybrain_migration_owner")) as connection:
            cls.lifecycle.bootstrap(connection, cls.deployment, ISS, AUD)
        with db.connect(autocommit=True) as connection:
            connection.execute("INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,minimum_lifetime)"
                               " VALUES(%s,%s,%s,30)", (LIFECYCLE, cls.deployment, CONFIG))
        with db.connect() as connection:
            cls.chain = vf.bind_native(connection, cls.deployment, NATIVE)
        cls.generation = 0
        cls.admission = cls.lifecycle.Admission(minimum_lifetime=30, measured_renewal_seconds=1.0,
                                                measured_apply_seconds=1.0, skew_bound_seconds=1.0,
                                                safety_margin_seconds=1.0, sample_duration_seconds=180.0)
        cls._apply()

    @classmethod
    def tearDownClass(cls):
        cls.db.drop()

    @classmethod
    def _snapshot(cls, generation, lifetime=60):
        exp = int(time.time()) + lifetime
        payload = {"schema_version": 1, "iss": ISS, "aud": AUD, "iat": exp - lifetime, "exp": exp,
                   "generation": generation, "complete": True, "source_config_version": CONFIG,
                   "actor_ref": "synthetic-core",
                   "accounts": [{"id": ACCOUNT, "assertion_sub": "pair-d2", "label": "Account D2", "active": True}],
                   "groups": [], "projects": [], "personal_consents": []}
        return cls.jwt.encode(payload, cls.key, algorithm="EdDSA",
                              headers={"kid": "control", "typ": "rb-lifecycle-snapshot+jwt"}).encode()

    @classmethod
    def _consumer(cls, connection):
        from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer  # noqa: PLC0415
        return CapabilityLifecycleConsumer(connection, cls.deployment, {"control": cls.key.public_key()}, ISS, AUD,
                                           CONFIG, cls.admission)

    @classmethod
    def _apply(cls):
        cls.generation += 1
        with cls.db.login(LIFECYCLE) as connection:
            with cls._consumer(connection) as intake:
                result = intake.receive(cls._snapshot(cls.generation))
        assert result == {"generation": cls.generation, "replayed": False}, ("lifecycle apply", result)

    # ---- readiness --------------------------------------------------------------------------------------
    def readiness(self, *, login=NATIVE, conninfo=None, cas=None):
        import asyncio  # noqa: PLC0415
        from psycopg_pool import ConnectionPool  # noqa: PLC0415
        from relaybrain.foundation.postgres.native_repository import NativeRepository  # noqa: PLC0415
        from relaybrain.foundation.postgres.readiness import Readiness  # noqa: PLC0415
        pool = ConnectionPool(conninfo or self.db.login_conninfo(NATIVE), min_size=1, max_size=1, open=True,
                              kwargs={"autocommit": False})
        directory = tempfile.mkdtemp(prefix="rb-ready-cas-")
        self.addCleanup(shutil.rmtree, directory, True)
        ready = Readiness(SimpleNamespace(closed=False, content=pool), NativeRepository(self.deployment, self.chain),
                          lambda: True, login=login, cas=directory if cas is None else cas)
        try:
            return asyncio.run(ready.check())
        finally:
            ready.close()
            pool.close()

    def test_a_ready_as_the_configured_login(self):
        self.assertEqual(self.readiness(), (True, None))
        with self.db.connect() as connection:
            version = connection.execute("SELECT extversion FROM pg_extension WHERE extname='vector'").fetchone()[0]
        self.assertTrue(version.startswith("0.8."), version)

    def test_b_another_configured_login_is_role(self):
        self.assertEqual(self.readiness(login=CHANNEL), (False, "role"))

    def test_c_a_missing_grant_is_role(self):
        with self.db.connect(autocommit=True) as connection:
            connection.execute("REVOKE USAGE ON SCHEMA rb_access FROM relaybrain_native")
        try:
            self.assertEqual(self.readiness(), (False, "role"))
        finally:
            with self.db.connect(autocommit=True) as connection:
                connection.execute("GRANT USAGE ON SCHEMA rb_access TO relaybrain_native")
        self.assertEqual(self.readiness(), (True, None))

    def test_d_a_database_without_the_registered_schemas_is_schema(self):
        empty = pg_live.DisposableDatabase("rb_ready_empty_")
        try:
            conninfo = self.db.psycopg.conninfo.make_conninfo(empty.dsn, user=NATIVE, password=self.db.passwords[NATIVE])
            self.assertEqual(self.readiness(conninfo=conninfo), (False, "schema"))
        finally:
            empty.drop()

    def test_e_a_cas_directory_that_is_gone_is_cas(self):
        self.assertEqual(self.readiness(cas=os.path.join(tempfile.gettempdir(), "rb-ready-gone-" + secrets.token_hex(4))),
                         (False, "cas"))

    # ---- the lifecycle singleton's connection exit ---------------------------------------------------------
    def singleton(self, conninfo, stop):
        from relaybrain import runtime_pg_lifecycle as rl  # noqa: PLC0415
        config = SimpleNamespace(deployment=SimpleNamespace(id=self.deployment, issuer=ISS, audience=AUD),
                                 public_keys={"control": self.key.public_key()}, config_version=CONFIG,
                                 admission=self.admission, snapshot_file="/unused", renewal_seconds=0.5,
                                 conninfo=conninfo)
        generation = [self.generation + 100]

        def read(path):
            generation[0] += 1
            return self._snapshot(generation[0])
        self.delivered = generation
        return rl, rl.Singleton(config, read=read, stop_event=stop)

    def test_f_a_refused_connection_stops_the_singleton_as_connection_lost(self):
        params = self.db.psycopg.conninfo.conninfo_to_dict(self.db.login_conninfo(LIFECYCLE))
        params.update(port="1", connect_timeout="2")
        rl, single = self.singleton(self.db.psycopg.conninfo.make_conninfo(**params), threading.Event())
        with self.assertRaises(rl.SingletonStopped) as stopped:
            single.run()
        self.assertTrue(stopped.exception.connection_lost, str(stopped.exception))

    def test_g_a_session_ended_by_the_server_stops_the_singleton_as_connection_lost(self):
        stop = threading.Event()
        rl, single = self.singleton(self.db.login_conninfo(LIFECYCLE), stop)
        outcome = {}

        def run():
            try:
                outcome["reason"] = single.run()
            except rl.SingletonStopped as error:
                outcome["error"] = error
        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 30
            while single.deliveries < 2 and time.monotonic() < deadline:
                time.sleep(.05)
            self.assertGreaterEqual(single.deliveries, 2, outcome)
            with self.db.connect(autocommit=True) as connection:
                ended = connection.execute("SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                                           " WHERE usename=%s AND datname=%s) t", (LIFECYCLE, self.db.name)).fetchone()[0]
            self.assertGreaterEqual(ended, 1)
            worker.join(30)
        finally:
            stop.set()
            worker.join(30)
        self.assertIn("error", outcome, outcome)
        self.assertTrue(outcome["error"].connection_lost, str(outcome["error"]))
        type(self).generation = self.delivered[0]
        self._apply()  # the deployment stays fresh for the other tests

    def test_h_a_second_consumer_refused_by_the_lease_is_not_connection_lost(self):
        # The login's CONNECTION LIMIT 1 refuses a second session at connect (libpq OperationalError): a refused
        # connection, so connection_lost (exit 4, retried with the service manager's backoff; the limit and the lease
        # still keep one consumer). With the limit raised for this test, the second session connects and the advisory
        # lease refuses it: a verdict (exit 3).
        stop = threading.Event()
        holder = self.db.login(LIFECYCLE)
        try:
            with self._consumer(holder):
                rl, single = self.singleton(self.db.login_conninfo(LIFECYCLE), stop)
                with self.assertRaises(rl.SingletonStopped) as limited:
                    single.run()
                self.assertTrue(limited.exception.connection_lost, str(limited.exception))
                with self.db.connect(autocommit=True) as connection:
                    limit = connection.execute("SELECT rolconnlimit FROM pg_roles WHERE rolname=%s", (LIFECYCLE,)).fetchone()[0]
                    connection.execute("ALTER ROLE relaybrain_lifecycle CONNECTION LIMIT 2")
                try:
                    rl, single = self.singleton(self.db.login_conninfo(LIFECYCLE), stop)
                    with self.assertRaises(rl.SingletonStopped) as leased:
                        single.run()
                    self.assertFalse(leased.exception.connection_lost, str(leased.exception))
                    self.assertEqual(str(leased.exception), "unavailable: AuthorityUnavailable")
                finally:
                    with self.db.connect(autocommit=True) as connection:
                        connection.execute("ALTER ROLE relaybrain_lifecycle CONNECTION LIMIT %d" % int(limit))
        finally:
            holder.close()

if __name__ == "__main__":
    unittest.main()
