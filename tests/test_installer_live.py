"""The installer's database steps against a real disposable PostgreSQL 16 + pgvector (RB_TEST_PG_DSN).

Operations.provision, owner_bootstrap, bind_logins and checkpoint_state issue their commands through the runner. Here
the runner hands each command's payload to the disposable server instead of to `docker compose exec` / `compose run`:
the SQL the installer sends to psql is executed as the superuser (psql's `\\set` variables expanded the way psql
expands them), the migration runner runs as relaybrain_migration_owner with the installer's password file, and the
owner bootstrap runs the installer's own entry point. So the SQL text, its order, the passwords and the binding are
the installer's; only the transport differs from an install.
"""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

from relaybrain import installer
from support import pg_live

ROLES = pg_live.PROVISION_ROLES + pg_live.STORE_LOGINS + pg_live.CAPABILITY_ROLES


def expand_psql(text):
    """psql's `\\set name 'value'` and `:'name'` (a quoted literal), the only meta-commands the installer sends."""
    variables = {}
    lines = []
    for line in text.splitlines():
        match = re.fullmatch(r"\\set (\w+) '([^']*)'", line)
        if match:
            variables[match.group(1)] = match.group(2)
        else:
            lines.append(line)
    body = "\n".join(lines)
    return re.sub(r":'(\w+)'", lambda m: "'" + variables[m.group(1)].replace("'", "''") + "'", body)


class Transport:
    def __init__(self, database, estate):
        self.db = database
        self.estate = estate
        self.calls = []

    def owner_conninfo(self):
        # The migration runner refuses a conninfo that carries a password (it reads --password-file): the server's
        # superuser password, when the disposable server uses password authentication, is dropped here.
        params = self.db.psycopg.conninfo.conninfo_to_dict(self.db.dsn)
        params.pop("password", None)
        params["user"] = "relaybrain_migration_owner"
        return self.db.psycopg.conninfo.make_conninfo(**params)

    def __call__(self, argv, *, input_bytes=None, timeout=None, user=None, secret=False, interactive=False):
        self.calls.append(argv)
        joined = " ".join(argv)
        if "psql" in joined:
            text = expand_psql(input_bytes.decode("utf-8"))
            with self.db.connect(autocommit=True) as connection:
                if "-A" in joined:
                    rows = connection.execute(text).fetchall()
                    return "\n".join("|".join("t" if v is True else "f" if v is False else str(v) for v in row)
                                     for row in rows).encode()
                connection.execute(text)
            return b""
        if "relaybrain-pg-migrate" in argv:
            args = argv[argv.index("relaybrain-pg-migrate") + 2:]
            command = args[0]
            extra = args[args.index("--target"):] if "--target" in args else []
            password_file = args[args.index("--password-file") + 1]
            done = pg_live.login_retry(lambda: subprocess.run(
                [sys.executable, "-m", "relaybrain.foundation.postgres.migration_runner", command, "--conninfo",
                 self.owner_conninfo(), "--password-file", password_file, *extra],
                capture_output=True, stdin=subprocess.DEVNULL, timeout=600, check=False))
            return done.stdout
        if "owner-bootstrap" in argv:
            args = argv[argv.index("owner-bootstrap") + 1:]
            args[args.index("--conninfo") + 1] = self.owner_conninfo()
            done = subprocess.run([sys.executable, "-m", "relaybrain.installer", "owner-bootstrap", *args],
                                  capture_output=True, stdin=subprocess.DEVNULL, timeout=600, check=False)
            if done.returncode != 0:
                raise installer.InstallerRefused("owner-bootstrap exited %d: %s" % (done.returncode, done.stderr[-400:]))
            return done.stdout
        raise AssertionError("unexpected command: %s" % joined)


@unittest.skipUnless(pg_live.dsn(), "needs RB_TEST_PG_DSN (a disposable PostgreSQL 16 + pgvector)")
class InstallerDatabaseStepsLive(unittest.TestCase):
    def setUp(self):
        admin = pg_live.admin_connection()
        try:
            pg_live.no_relaybrain_roles(admin)
        finally:
            admin.close()
        self.db = pg_live.DisposableDatabase("rbinstall", vector=False)
        self.addCleanup(self.cleanup)
        self.base = os.path.realpath(tempfile.mkdtemp())
        self.estate = installer.Estate(self.base, chown=lambda *a: None)
        self.estate.ensure_dir("secrets", 0o700)
        for _role, filename in installer.LOGIN_PASSWORD_FILES:
            self.estate.write("secrets/" + filename, (installer.new_token() + "\n").encode(), 0o600)
        self.state = {"profile": "solo-compose", "core_project": "relayhall", "pg_address": "172.28.0.10",
                      "source_dir": str(Path(__file__).resolve().parents[1]),
                      "database": self.db.name, "puid": os.geteuid(), "pgid": os.getegid()}
        self.transport = Transport(self.db, self.estate)
        self.ops = installer.Operations(self.estate, self.state, self.transport)

    def cleanup(self):
        try:
            self.db.drop()
        finally:
            admin = pg_live.admin_connection()
            try:
                pg_live.drop_roles(admin, ROLES)
            finally:
                admin.close()
            shutil.rmtree(self.base, ignore_errors=True)

    def password(self, filename):
        return self.estate.read("secrets/" + filename).decode().strip()

    def test_codemap_login_is_absent_by_default_and_provisioned_when_enabled(self):
        # CodeMap OFF (the default): a base provision creates no CodeMap login, writes no CodeMap password file and
        # syncs no CodeMap password (CI 9298: the sync of a role the base install never creates failed the install).
        self.assertIs(self.ops.provision()["ok"], True)
        with self.db.connect() as connection:
            self.assertIsNone(connection.execute(
                "SELECT 1 FROM pg_roles WHERE rolname='relaybrain_codemap'").fetchone())
        self.assertFalse(os.path.lexists(self.estate.path("secrets/codemap.pw")))
        self.assertNotIn(("relaybrain_codemap", "codemap.pw"), installer.login_password_files(self.state))
        # CodeMap ON: the CodeMap login is created with no wide attribute, its password file is written once, and
        # it authenticates with that password; a re-run keeps the file and the password.
        self.state["codemap"] = {"enabled": True}
        self.ops.provision_codemap_login()
        first = self.password("codemap.pw")
        self.ops.provision_codemap_login()
        self.assertEqual(self.password("codemap.pw"), first)
        with self.db.connect() as connection:
            row = connection.execute(
                "SELECT rolcanlogin, rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls OR rolreplication "
                "FROM pg_roles WHERE rolname='relaybrain_codemap'").fetchone()
        self.assertEqual(tuple(row), (True, False))
        with pg_live.login_retry(lambda: self.db.connect_as("relaybrain_codemap", first)) as connection:
            self.assertEqual(connection.execute("SELECT session_user").fetchone()[0], "relaybrain_codemap")
        self.assertIn(("relaybrain_codemap", "codemap.pw"), installer.login_password_files(self.state))

    def test_provision_bootstrap_bind_and_checkpoint(self):
        verified = self.ops.provision()
        self.assertIs(verified["ok"], True)
        # Each login authenticates with the password the installer set from its file, and holds no attribute.
        for role, filename in installer.LOGIN_PASSWORD_FILES:
            if role == "relaybrain_lifecycle":
                continue
            with self.subTest(role=role):
                with pg_live.login_retry(lambda: self.db.connect_as(role, self.password(filename))) as connection:
                    self.assertEqual(connection.execute("SELECT session_user").fetchone()[0], role)
        with self.db.connect() as connection:
            rows = connection.execute(
                "SELECT rolname, rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls FROM pg_roles "
                "WHERE rolname LIKE 'relaybrain\\_%'").fetchall()
        self.assertTrue(rows)
        self.assertEqual([name for name, wide in rows if wide], [])
        # The store answers exactly what the live operator build of the suites verifies.
        deployment, chain = str(uuid.uuid4()), str(uuid.uuid4())
        self.ops.owner_bootstrap(deployment, chain, "relayhall", "svc-audience", "ab" * 32)
        self.ops.owner_bootstrap(deployment, chain, "relayhall", "svc-audience", "ab" * 32)  # idempotent
        self.ops.bind_logins(deployment, chain, "rev-7", 60)
        with self.db.connect() as connection:
            lifecycle = connection.execute("SELECT deployment_id::text, expected_config, minimum_lifetime FROM "
                                           "rb_authority.lifecycle_logins WHERE login_name='relaybrain_lifecycle'"
                                           ).fetchone()
            native = connection.execute("SELECT deployment_id::text, chain_id::text FROM rb_access.native_logins "
                                        "WHERE login_name='relaybrain_native'").fetchone()
            row = connection.execute("SELECT issuer, audience, denied FROM rb_authority.deployments WHERE id=%s",
                                     (deployment,)).fetchone()
            heads = connection.execute("SELECT count(*) FROM rb_access.chain_heads WHERE deployment_id=%s",
                                       (deployment,)).fetchone()[0]
        self.assertEqual(lifecycle, (deployment, "rev-7", 60))
        self.assertEqual(native, (deployment, chain))
        self.assertEqual(row, ("relayhall", "svc-audience", True))
        self.assertEqual(heads, 1)
        # The clock soak's load runs as the API's native login, as provisioned here: no TEMPORARY, no table
        # privilege for it. The drill found a TEMP-table load refused ("permission denied to create temporary
        # tables"); the load must commit transactions with exactly these privileges, and stop without an error.
        from relaybrain import timing_harness as th
        native_password = self.password("native.pw")
        with th.HarnessLoad(connect=lambda: pg_live.login_retry(
                lambda: self.db.connect_as("relaybrain_native", native_password)), pause_seconds=0.001) as load:
            for _tick in range(400):
                if load.transactions >= 6 or load.error is not None:
                    break
                load.step_wait(0.05)
            transactions, _cpu = load.snapshot()
        self.assertGreaterEqual(transactions, 6)
        # A fresh bootstrap: not initialized, denied, expired; the wait does not end on it.
        self.assertEqual(self.ops.checkpoint_state(deployment), (False, True, False))
        with self.assertRaisesRegex(installer.InstallerRefused, "no initialized, unexpired lifecycle checkpoint"):
            ticks = iter([0, 1, 1000])
            self.ops.wait_checkpoint(deployment, timeout=5, sleep=lambda s: None, clock=lambda: next(ticks))
        # Running the provisioning again changes nothing and still verifies (init itself refuses a second run over an
        # existing install: StoreRefusesASecondGenesisLive).
        self.assertIs(self.ops.provision()["ok"], True)



@unittest.skipUnless(pg_live.dsn(), "needs RB_TEST_PG_DSN (a disposable PostgreSQL 16 + pgvector)")
class StoreRefusesASecondGenesisLive(unittest.TestCase):
    """Owner ruling E823 Q6 d on the real store: the genesis custody record is accepted only because the installer
    refuses when a chain already exists. Through the installer's own SQL and entry points (the Transport above)."""

    setUp = InstallerDatabaseStepsLive.setUp
    cleanup = InstallerDatabaseStepsLive.cleanup

    def store(self):
        queries = {
            "deployments": "SELECT id::text, issuer, audience, denied FROM rb_authority.deployments ORDER BY 1",
            "heads": "SELECT deployment_id::text, chain_id::text, sequence, encode(digest, 'hex'), "
                     "encode(segment_manifest_sha256, 'hex') FROM rb_access.chain_heads ORDER BY 1, 2",
            "lifecycle": "SELECT login_name, deployment_id::text, expected_config, minimum_lifetime "
                         "FROM rb_authority.lifecycle_logins ORDER BY 1",
            "native": "SELECT login_name, deployment_id::text, chain_id::text FROM rb_access.native_logins ORDER BY 1",
            "channel": "SELECT login_name, deployment_id::text, chain_id::text FROM rb_access.channel_logins ORDER BY 1"}
        with self.db.connect() as connection:
            return {name: [tuple(row) for row in connection.execute(sql).fetchall()] for name, sql in queries.items()}

    def test_a_reinit_or_a_changed_genesis_is_refused_and_the_store_is_unchanged(self):
        self.ops.require_fresh_store()  # a fresh database: init may provision it
        self.assertIs(self.ops.provision()["ok"], True)
        with self.assertRaisesRegex(installer.InstallerRefused, "already holds RelayBrain schemas"):
            self.ops.require_fresh_store()  # init over this store refuses before provisioning anything
        d1, c1, m1 = str(uuid.uuid4()), str(uuid.uuid4()), "ab" * 32
        self.ops.require_store_admits(d1, c1, m1, "rev-7", 60)  # clean first install
        self.ops.owner_bootstrap(d1, c1, "relayhall", "svc-audience", m1)
        self.ops.bind_logins(d1, c1, "rev-7", 60)
        first = self.store()
        self.assertEqual([len(first["deployments"]), len(first["heads"])], [1, 1])
        self.assertEqual(first["heads"][0][4], m1)
        # A resumed apply-return (same values) is admitted and writes nothing again.
        self.ops.require_store_admits(d1, c1, m1, "rev-7", 60)
        self.ops.owner_bootstrap(d1, c1, "relayhall", "svc-audience", m1)
        self.ops.bind_logins(d1, c1, "rev-7", 60)
        self.assertEqual(self.store(), first)
        d2, c2 = str(uuid.uuid4()), str(uuid.uuid4())
        refusals = (
            ("re-init: fresh deployment and chain", (d2, c2, "cd" * 32), ("relayhall", "svc-audience")),
            ("same ids, another genesis manifest", (d1, c1, "ef" * 32), ("relayhall", "svc-audience")),
            ("same deployment, another chain", (d1, c2, m1), ("relayhall", "svc-audience")),
            ("same ids, another issuer", (d1, c1, m1), ("other-core", "svc-audience")),
        )
        for name, (deployment, chain, manifest), (issuer, audience) in refusals:
            with self.subTest(case=name):
                if issuer == "relayhall":  # the read-only check refuses first (it does not read issuer/audience)
                    with self.assertRaisesRegex(installer.InstallerRefused, "already holds another deployment"):
                        self.ops.require_store_admits(deployment, chain, manifest, "rev-7", 60)
                # The owner bootstrap refuses on its own, never skips: the second line of the same rule.
                with self.assertRaisesRegex(installer.InstallerRefused, "(?s)owner-bootstrap exited 3.*refused"):
                    self.ops.owner_bootstrap(deployment, chain, issuer, audience, manifest)
                self.assertEqual(self.store(), first)
        with self.assertRaisesRegex(installer.InstallerRefused, "already holds another deployment"):
            self.ops.require_store_admits(d1, c1, m1, "rev-8", 60)  # a login bound to another config
        self.assertEqual(self.store(), first)

    def registered_estate(self, name, deployment, chain):
        """An estate at step `registered` (host-units, so the snapshot is a file) on this disposable store, with the
        core's return bundle and signed snapshot for it."""
        from test_installer import return_files
        cert = installer.make_gateway_certificate(["relaybrain-gateway"])
        bundle, volume, sid = return_files(self, cert["sha256"])
        base = os.path.join(self.base, name)
        os.mkdir(base)
        estate = installer.Estate(base, chown=lambda *a: None)
        estate.ensure_dir("secrets", 0o700)
        for _role, filename in installer.LOGIN_PASSWORD_FILES:
            estate.write("secrets/" + filename, self.estate.read("secrets/" + filename), 0o600)
        estate.ensure_dir("config", 0o700)
        estate.ensure_dir("public", 0o755)
        estate.write_json("config/api.json", {"deployment": {"id": deployment, "issuer": None, "audience": None}}, 0o600)
        estate.write_json("config/lifecycle.json", {"deployment": {"id": deployment, "issuer": None, "audience": None}},
                          0o600)
        # DD-8: init writes the ingest worker's configuration too, and apply-return stamps its issuer and audience.
        estate.write_json("config/ingest.json", {"deployment": {"id": deployment, "issuer": None, "audience": None}},
                          0o600)
        state = dict(self.state, schema_version=1, step="registered", profile="host-units", core_project="relaybrain",
                     deployment_id=deployment, chain_id=chain, venv="/nonexistent/venv",
                     certificate_sha256=cert["sha256"], snapshot_file=os.path.join(volume, installer.SNAPSHOT_NAME))
        installer.save_state(estate, state)
        return estate, argparse.Namespace(bundle=bundle, lifecycle_volume=None), sid

    def files(self, estate):
        out = {}
        for directory, _dirs, names in os.walk(estate.root):
            for filename in names:
                path = os.path.join(directory, filename)
                out[os.path.relpath(path, estate.root)] = Path(path).read_bytes()
        return out

    def test_apply_return_of_a_reinit_with_fresh_ids_writes_nothing(self):
        self.assertIs(self.ops.provision()["ok"], True)
        first_estate, args, _sid = self.registered_estate("first", str(uuid.uuid4()), str(uuid.uuid4()))
        self.transport.estate = first_estate
        state = installer.run_apply_return(args, estate=first_estate, runner=self.transport, output=io.StringIO())
        self.assertEqual(state["step"], "returned")
        first = self.store()
        self.assertEqual([len(first["deployments"]), len(first["heads"])], [1, 1])
        manifest = first_estate.read("genesis-manifest.json")
        self.assertEqual(first["heads"][0][4], hashlib.sha256(manifest).hexdigest())
        # init again (a new estate, fresh ids drawn) against the same store: apply-return refuses, saves nothing.
        again, args2, _sid = self.registered_estate("again", str(uuid.uuid4()), str(uuid.uuid4()))
        self.transport.estate = again
        before = self.files(again)
        calls = len(self.transport.calls)
        with self.assertRaisesRegex(installer.InstallerRefused, "already holds another deployment"):
            installer.run_apply_return(args2, estate=again, runner=self.transport, output=io.StringIO())
        self.assertFalse([a for a in self.transport.calls[calls:] if "owner-bootstrap" in a])
        self.assertEqual(self.store(), first)
        self.assertEqual(self.files(again), before)
        self.assertEqual(installer.load_state(again)["step"], "registered")


@unittest.skipUnless(pg_live.dsn(), "needs RB_TEST_PG_DSN (a disposable PostgreSQL 16 + pgvector)")
class LifecycleSoakOneSessionLive(unittest.TestCase):
    """Step 6a on the real provisioned lifecycle login (CONNECTION LIMIT 1, provision.sql): timing_harness.
    live_lifecycle_soak completes, holding exactly one session as that login (the consumer's) while its load runs as
    the native login. The soak's 1200 s are walked by an injected clock (the snapshots, the consumer, the database
    and the load are real); a second lifecycle session would be refused by the server ("too many connections")."""

    setUp = InstallerDatabaseStepsLive.setUp
    cleanup = InstallerDatabaseStepsLive.cleanup

    def sessions(self):
        with self.db.connect() as connection:
            rows = connection.execute(
                "SELECT usename::text, application_name, count(*) FROM pg_catalog.pg_stat_activity "
                "WHERE datname = current_database() AND usename IN ('relaybrain_lifecycle', 'relaybrain_native') "
                "GROUP BY 1, 2").fetchall()
        return {(user, app): count for user, app, count in rows}

    def test_the_lifecycle_soak_completes_on_the_one_connection_login(self):
        import jwt
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from relaybrain import timing_harness as th
        self.assertIs(self.ops.provision()["ok"], True)
        with self.db.connect() as connection:
            limit = connection.execute("SELECT rolconnlimit FROM pg_roles WHERE rolname = 'relaybrain_lifecycle'"
                                       ).fetchone()[0]
        self.assertEqual(limit, 1)  # the design's limit, unchanged
        deployment, chain, sid = str(uuid.uuid4()), str(uuid.uuid4()), "44444444-5555-4666-8777-888888888888"
        self.ops.owner_bootstrap(deployment, chain, "relayhall", sid, "ab" * 32)
        self.ops.bind_logins(deployment, chain, "rev-7", 60)
        key = Ed25519PrivateKey.generate()
        base = self.base

        def write(name, data, mode):
            path = os.path.join(base, name)
            temporary = path + ".tmp"
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.chmod(temporary, mode)
            os.replace(temporary, path)
            return path

        generation = [0]

        def snapshot():
            generation[0] += 1
            now = int(time.time())
            claims = {"schema_version": 1, "iss": "relayhall", "aud": sid, "iat": now, "exp": now + 60,
                      "generation": generation[0], "complete": True, "source_config_version": "rev-7",
                      "actor_ref": "core", "accounts": [], "groups": [], "projects": [], "personal_consents": []}
            write("snapshot.jwt", jwt.encode(claims, key, algorithm="EdDSA",
                                             headers={"kid": "l1", "typ": "rb-lifecycle-snapshot+jwt"}).encode(), 0o600)

        database = {"host": "relaybrain-pg", "hostaddr": "172.28.0.10", "port": 5432, "dbname": self.db.name,
                    "sslrootcert_file": write("ca.pem", b"unused: th.conninfo is replaced below\n", 0o644),
                    "connect_timeout": 3}
        api = {"database": database,
               "logins": {"native": {"user": "relaybrain_native",
                                     "password_file": str(self.estate.path("secrets/native.pw"))}},
               "clock": {"bounds": {"primary_uncertainty_ns": 2_000_000, "verifier_uncertainty_ns": 2_000_000,
                                    "rate_ppm": 50, "margin_ns": 1_000_000, "guard_age_ns": 4_000_000}}}
        lifecycle = {"database": database, "deployment": {"id": deployment, "issuer": "relayhall", "audience": sid},
                     "login": {"user": "relaybrain_lifecycle",
                               "password_file": str(self.estate.path("secrets/lifecycle.pw"))},
                     "public_key_files": {"l1": write("l1.pem", key.public_key().public_bytes(
                         serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo), 0o644)},
                     "config_version": "rev-7", "snapshot_file": os.path.join(base, "snapshot.jwt")}
        api_path = write("api.json", json.dumps(api).encode(), 0o600)
        lifecycle_path = write("lifecycle.json", json.dumps(lifecycle).encode(), 0o600)
        snapshot()

        # The disposable server has no TLS: only the transport part of the DSN differs; the user, the password and
        # the sessions are the harness's own.
        def dsn(_database, user, password, application_name):
            return self.db.psycopg.conninfo.make_conninfo(self.db.dsn, user=user, password=password,
                                                          application_name=application_name)

        now, seen = [0.0], []  # the walked clock: real monotonic time (an apply takes real time) plus 400 s a poll

        def sleep(_seconds):
            time.sleep(1.1)  # the load commits for real; the next snapshot gets a later iat
            seen.append(self.sessions())
            now[0] += 400.0
            snapshot()

        soak = th.run_lifecycle_soak

        def walked(**kwargs):
            return soak(**dict(kwargs, clock=lambda: now[0] + time.monotonic(), sleep=sleep))

        with mock.patch.object(th, "conninfo", dsn), mock.patch.object(th, "run_lifecycle_soak", walked):
            measurement = th.live_lifecycle_soak(api_path, lifecycle_path)
        self.assertGreaterEqual(measurement.renewal_count, 2)
        self.assertGreater(measurement.load_transactions, 0)
        self.assertTrue(seen)
        for sample in seen:
            self.assertEqual(sum(n for (user, _app), n in sample.items() if user == "relaybrain_lifecycle"), 1, sample)
            self.assertGreaterEqual(sample.get(("relaybrain_native", "relaybrain-timing-harness-lifecycle-load"), 0),
                                    1, sample)
        self.assertEqual(self.ops.checkpoint_state(deployment)[0], True)  # the consumer applied the snapshots


if __name__ == "__main__":
    unittest.main()
