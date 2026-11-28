"""K1 production finding F-PROD-5 on a real, disposable PostgreSQL 16 + pgvector: the clock-association connection.

On PROD (attempt 5, 24 Oct 2026), under host load, statement timeouts hit the association query, a COMMIT on the
association connection was cancelled, the aborted transaction stayed open, and 60 s later the server ended the
session ("terminating connection due to idle-in-transaction timeout"). Nothing re-opened it: every later primary
sample failed, /healthz answered 503 for good, and the process stayed active with no restart and no log line.

Here the REAL relaybrain-pg-source entrypoint runs as its own process (tests/support/assoc_source_harness.py: the
real Service, pools, AssociationLink, ClockSupervisor, Readiness, uvicorn server and exit code) against a store
built the operator's way (pg_live.OperatorDatabase), with a lifecycle-applied deployment kept fresh by the real
lifecycle consumer, while this test acts on the server:

- the association backend is terminated (pg_terminate_backend): dropped, re-opened under the same pins, ready;
- its statement is cancelled inside the sample's transaction block (pg_cancel_backend): psycopg's block rolls back,
  the link's probe block answers, ready on the SAME session;
- its statement is cancelled OUTSIDE a transaction block, leaving the session in an aborted transaction (the state
  the cancelled COMMIT left on PROD): dropped at once (never used or rolled back in place), re-opened, ready;
- its sample holds a transaction open and stalls until the server ends the session after
  idle_in_transaction_session_timeout: dropped, re-opened, ready;
- the BEGIN of a sample's block is answered by a real server QueryCanceled (review round 1, B1: psycopg's nesting
  counter stays 1 while the session reads IDLE): dropped, re-opened, ready, no exit;
- the COMMIT of a sample's block is answered by a real server QueryCanceled (the PROD signature): dropped,
  re-opened, ready, no exit;
- the server container is frozen (docker pause) for less than the evidence deadline: ready again after it thaws,
  no exit (needs RB_TEST_ASSOC_CONTAINER);
- the psycopg stand-in of the unit suites (tests/support/psycopg_fake.py) answers five fault scenarios exactly as
  real psycopg does on this server;
- with RB_TEST_ASSOC_STORM=<seconds>: a storm of cancels and terminates at random moments (so at random statement
  boundaries), with BEGIN and COMMIT cancels mixed in, for that long under the same load: no exit, ready after it,
  no transaction left idle on the association session;
- the login is refused for every re-open (NOLOGIN): the process exits 4 after the evidence deadline, not before;
  a restart (what systemd's Restart=on-failure does) is ready again;
- the role's search_path changes before a re-open: the re-opened session fails its identity pins, is closed unused,
  and the process exits 4 at once, never ready on that session.
In each recovery case /healthz answers 200 within RECOVERY_BOUND seconds of the fault's end and the clock evidence
advances again (the published-observation count grows).

Environment (all optional except the DSN):
- RB_TEST_PG_DSN: a disposable server (pg_live's guard); the CI shard's server is enough for the CI timing.
- RB_TEST_ASSOC_PROD=1: the production-equivalent drill: the server runs the production postgresql.conf and
  pg_hba.conf (idle_in_transaction_session_timeout 60 s, hostssl + scram only, the database `relaybrain`), the
  DSN names the drill CA (sslmode=verify-full), the service logins use the production conninfo builder, and the
  production evidence deadline (supervision.EVIDENCE_DEADLINE) and backoff apply unchanged.
- RB_TEST_ASSOC_CONTAINER: the drill server's container name; its real `docker inspect` document feeds
  local_primary, and the server log is read for the idle-timeout end.
- RB_TEST_ASSOC_LOAD=N: N CPU-bound processes run during every scenario.
Without RB_TEST_ASSOC_PROD the CI timing applies: a role-level idle_in_transaction_session_timeout of 3 s when the
server has none, and an evidence deadline of CI_DEADLINE s. scripts/association_recovery_mutation_proof.py runs
this module and the unit suites against one mutant per guard, the round-1 IDLE-trusting settle among them.
"""
import http.client
import json
import os
import random
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

from support import pg_live
from support import psycopg_fake as pf
from support import vector_fixture as vf

DSN = pg_live.dsn()
PROD = os.environ.get("RB_TEST_ASSOC_PROD") == "1"
CONTAINER = os.environ.get("RB_TEST_ASSOC_CONTAINER") or None
LOAD = int(os.environ.get("RB_TEST_ASSOC_LOAD") or "0")
RECORD = os.environ.get("RB_TEST_ASSOC_RECORD") or None  # a directory: each process's stderr and status lines are kept
STORM = int(os.environ.get("RB_TEST_ASSOC_STORM") or "0")  # seconds of the cancel/terminate storm (0: skipped)
STORM_GAP = float(os.environ.get("RB_TEST_ASSOC_STORM_GAP") or "0.1")  # the longest pause between two storm acts (s)
HARNESS = Path(__file__).resolve().parent / "support" / "assoc_source_harness.py"
ISS = "https://core.example.invalid/api"
AUD = "00000000-0000-4000-8000-0000000000c1"
CONFIG = "v1"
ACCOUNT = "00000000-0000-4000-8000-0000000000c2"
PROJECT = "00000000-0000-4000-8000-0000000000c3"
NATIVE, CHANNEL, LIFECYCLE = "relaybrain_native", "relaybrain_channel", "relaybrain_lifecycle"
CI_DEADLINE = 8.0
CI_IDLE_SECONDS = 3
PROD_IDLE_MS = "60000"   # deployment/dev-pg/postgresql.dev-pg.conf = the K1 PROD postgresql.conf parameters
RECOVERY_BOUND = 15.0    # fault ended -> /healthz 200 again
READY_BOUND = 60.0       # process start -> /healthz 200
PIN_EXIT_BOUND = 20.0    # re-open with changed pins -> exit 4
PAUSE_SECONDS = 25.0     # docker pause of the server: well under the production evidence deadline (90 s)
# The kernel's TCP options on every association socket (deployment_config.ASSOCIATION_TCP, as libpq applies them).
LIVENESS = {"keepalive": True, "idle": 10, "interval": 5, "count": 3, "user_timeout_ms": 30000}
HARNESS_TIMEOUT = 900


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def until(predicate, timeout, interval=.1):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


class Burners:
    """N CPU-bound children until stop(); each is bounded by its own timeout as well."""

    def __init__(self, count):
        self.dir = tempfile.mkdtemp(prefix="rb-assoc-load-")
        self.stop_file = os.path.join(self.dir, "stop")
        self.threads = []
        code = ("import os,sys\nstop=sys.argv[1]\nwhile not os.path.exists(stop):\n"
                "    for _ in range(200000):pass\n")
        for _ in range(count):
            thread = threading.Thread(target=self._run, args=(code,), daemon=True)
            thread.start()
            self.threads.append(thread)

    def _run(self, code):
        try:
            subprocess.run([sys.executable, "-c", code, self.stop_file], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=HARNESS_TIMEOUT * 2)
        except subprocess.TimeoutExpired:
            pass

    def stop(self):
        Path(self.stop_file).write_text("stop")
        for thread in self.threads:
            thread.join(10)
        shutil.rmtree(self.dir, ignore_errors=True)


class Source:
    """One relaybrain-pg-source process (the harness), its status lines, its stderr and its /healthz."""

    def __init__(self, test, drill):
        self.test_id = test.id().rsplit(".", 1)[-1]
        self.dir = Path(tempfile.mkdtemp(prefix="rb-assoc-"))
        os.chmod(self.dir, 0o700)
        self.commands = self.dir / "commands"
        self.commands.mkdir(mode=0o700)
        self.port = free_port()
        self.secret = drill["channel_secret"]
        drill = dict(drill, server_port=self.port)
        path = self.dir / "drill.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # synthetic disposable-server passwords
        with os.fdopen(fd, "w") as handle:
            json.dump(drill, handle)
        self.out_path, self.err_path = self.dir / "out.jsonl", self.dir / "err.log"
        self.result = {}
        self.serial = 0
        self.thread = threading.Thread(target=self._run, args=(str(path),), daemon=True)
        self.started = time.monotonic()
        self.thread.start()
        test.addCleanup(self.close)

    def _run(self, path):
        with open(self.out_path, "w") as out, open(self.err_path, "w") as err:
            try:
                self.result["code"] = subprocess.run(
                    [sys.executable, str(HARNESS), path, str(self.commands)], stdin=subprocess.DEVNULL, stdout=out,
                    stderr=err, timeout=HARNESS_TIMEOUT).returncode
            except subprocess.TimeoutExpired:
                self.result["code"] = "timeout"

    def lines(self):
        try:
            text = self.out_path.read_text("utf-8")
        except OSError:
            return []
        rows = []
        for line in text.splitlines():
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
        return rows

    def stderr(self):
        try:
            return self.err_path.read_text("utf-8")
        except OSError:
            return ""

    def status(self):
        rows = [row for row in self.lines() if "publications" in row]
        return rows[-1] if rows else None

    def pid(self):
        rows = [row for row in self.lines() if "pid" in row]
        return rows[0]["pid"] if rows else None

    def faults(self, name):
        return [row for row in self.lines() if row.get("fault") == name]

    def healthz(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
        try:
            connection.request("GET", "/healthz", headers={"Authorization": "Bearer " + self.secret})
            return connection.getresponse().status
        except OSError:
            return None
        finally:
            connection.close()

    def wait_ready(self, bound):
        return until(lambda: self.healthz() == 200, bound, .2)

    def backend(self):
        row = self.status()
        return row["backend"] if row else None

    def publications(self):
        row = self.status()
        return row["publications"] if row else 0

    def command(self, name):
        self.serial += 1
        temporary = self.commands / ("%04d.tmp" % self.serial)
        temporary.write_text(name)
        temporary.rename(self.commands / ("%04d.cmd" % self.serial))

    def exited(self):
        return "code" in self.result

    def close(self):
        if not self.exited():
            pid = self.pid()
            if pid:
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
            self.thread.join(40)
            if not self.exited() and pid:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
                self.thread.join(10)
        if RECORD:
            # No secret is in either file (assert_no_secret); the drill config with the passwords is not copied.
            stem = os.path.join(RECORD, "%s-%d" % (self.test_id, int(self.started * 1000) % 100000))
            for path, suffix in ((self.err_path, "-stderr.log"), (self.out_path, "-status.jsonl")):
                if path.exists():
                    shutil.copyfile(path, stem + suffix)
        shutil.rmtree(self.dir, ignore_errors=True)


@unittest.skipUnless(DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class AssociationRecoveryLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import jwt  # noqa: PLC0415 - live tests only
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415
        from relaybrain.foundation.postgres import lifecycle  # noqa: PLC0415
        cls.jwt, cls.lifecycle = jwt, lifecycle
        cls.key = Ed25519PrivateKey.generate()
        with pg_live.admin_connection() as admin:
            superuser = admin.execute("SELECT session_user").fetchone()[0]
        allow = ("relaybrain_superuser",) if superuser == "relaybrain_superuser" else ()
        cls.db = pg_live.OperatorDatabase("rb_assoc_", name="relaybrain" if PROD else None, allow_roles=allow)
        try:
            cls._build()
        except BaseException:
            cls._teardown()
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
            cls.address = connection.execute("SELECT host(inet_server_addr())").fetchone()[0]
            server_idle = connection.execute(
                "SELECT setting FROM pg_catalog.pg_settings WHERE name='idle_in_transaction_session_timeout'").fetchone()[0]
        with db.connect() as connection:
            cls.chain = vf.bind_native(connection, cls.deployment, NATIVE)
        if PROD:
            assert server_idle == PROD_IDLE_MS, "the production drill needs the production postgresql.conf"
            cls.idle_seconds = int(PROD_IDLE_MS) // 1000
        elif server_idle == "0":
            with db.connect(autocommit=True) as connection:
                connection.execute("ALTER ROLE relaybrain_native SET idle_in_transaction_session_timeout = '%ds'" % CI_IDLE_SECONDS)
            cls.idle_seconds = CI_IDLE_SECONDS
        else:
            cls.idle_seconds = int(server_idle) // 1000
        cls.generation = 0
        cls.renew_stop = threading.Event()
        cls.renew_errors = []
        cls._apply()
        cls.renewer = threading.Thread(target=cls._renew, daemon=True)
        cls.renewer.start()
        cls.cas = tempfile.mkdtemp(prefix="rb-assoc-cas-")
        cls.inspect, cls.container_id, cls.network_id = cls._inspect()
        cls.burners = Burners(LOAD) if LOAD else None

    @classmethod
    def _inspect(cls):
        if CONTAINER:
            done = subprocess.run(["docker", "inspect", CONTAINER], stdin=subprocess.DEVNULL, capture_output=True,
                                  text=True, timeout=60)
            assert done.returncode == 0, "docker inspect of the drill server"
            document = json.loads(done.stdout)[0]
            networks = [n for n in document["NetworkSettings"]["Networks"].values() if n["IPAddress"] == cls.address]
            assert len(networks) == 1, "the drill server's network for its own address"
            return document, document["Id"], networks[0]["NetworkID"]
        container, network = secrets.token_hex(32), secrets.token_hex(32)
        # The key paths local_primary reads from a docker inspect document (clock_collector.local_primary).
        document = {"Id": container, "State": {"Running": True, "Pid": 0, "StartedAt": "2026-10-25T00:00:00.000000000Z"},
                    "NetworkSettings": {"Networks": {"drill": {"NetworkID": network, "IPAddress": cls.address}}}}
        return document, container, network

    @classmethod
    def _snapshot(cls, generation):
        exp = int(time.time()) + 60
        payload = {"schema_version": 1, "iss": ISS, "aud": AUD, "iat": exp - 60, "exp": exp, "generation": generation,
                   "complete": True, "source_config_version": CONFIG, "actor_ref": "synthetic-core",
                   "accounts": [{"id": ACCOUNT, "assertion_sub": "pair-c2", "label": "Account C2", "active": True}],
                   "groups": [],
                   "projects": [{"id": PROJECT, "label": "Project C3", "active": True, "grants": [
                       {"subject_type": "user", "subject_id": ACCOUNT, "operation": "read", "consent_ref": "consent-c2"}]}],
                   "personal_consents": []}
        return cls.jwt.encode(payload, cls.key, algorithm="EdDSA",
                              headers={"kid": "control", "typ": "rb-lifecycle-snapshot+jwt"}).encode()

    @classmethod
    def _apply(cls):
        from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer  # noqa: PLC0415
        admission = cls.lifecycle.Admission(minimum_lifetime=30, measured_renewal_seconds=1.0, measured_apply_seconds=1.0,
                                            skew_bound_seconds=1.0, safety_margin_seconds=1.0, sample_duration_seconds=180.0)
        cls.generation += 1
        with cls.db.login(LIFECYCLE) as connection:
            consumer = CapabilityLifecycleConsumer(connection, cls.deployment, {"control": cls.key.public_key()}, ISS, AUD,
                                                   CONFIG, admission)
            with consumer as intake:
                result = intake.receive(cls._snapshot(cls.generation))
        assert result == {"generation": cls.generation, "replayed": False}, "lifecycle apply"

    @classmethod
    def _renew(cls):
        # What the lifecycle singleton does: a fresh 60 s snapshot well before the last one's margin.
        while not cls.renew_stop.wait(10):
            try:
                cls._apply()
            except Exception as error:  # a later tick retries; the record shows it
                cls.renew_errors.append(type(error).__name__)

    @classmethod
    def tearDownClass(cls):
        cls._teardown()

    @classmethod
    def _teardown(cls):
        if getattr(cls, "renew_stop", None) is not None:
            cls.renew_stop.set()
            cls.renewer.join(30)
        if getattr(cls, "burners", None) is not None:
            cls.burners.stop()
        if getattr(cls, "cas", None):
            shutil.rmtree(cls.cas, ignore_errors=True)
        cls.db.drop()

    # ---- helpers -------------------------------------------------------------------------------------------
    def drill(self):
        params = self.db.psycopg.conninfo.conninfo_to_dict(self.db.dsn)
        drill = {"mode": "prod" if PROD else "ci",
                 "database": {"host": params.get("host") or "localhost", "hostaddr": params.get("hostaddr") or "127.0.0.1",
                              "port": int(params.get("port") or 5432), "dbname": self.db.name,
                              "sslrootcert_file": params.get("sslrootcert")},
                 "native_user": NATIVE, "native_password": self.db.passwords[NATIVE],
                 "channel_user": CHANNEL, "channel_password": self.db.passwords[CHANNEL],
                 "deployment": {"id": self.deployment, "issuer": ISS, "audience": AUD, "chain": self.chain},
                 "channel_secret": secrets.token_hex(32), "cas": self.cas, "address": self.address,
                 "container_id": self.container_id, "network_id": self.network_id, "inspect": self.inspect,
                 "timing": None if PROD else {"evidence_deadline": CI_DEADLINE}}
        if not PROD:
            make = self.db.psycopg.conninfo.make_conninfo
            drill["ci_native_conninfo"] = make(self.db.dsn, user=NATIVE, password=self.db.passwords[NATIVE],
                                               application_name="relaybrain-pg-source")
            drill["ci_channel_conninfo"] = make(self.db.dsn, user=CHANNEL, password=self.db.passwords[CHANNEL],
                                                application_name="relaybrain-pg-channel")
        return drill

    def deadline(self):
        if PROD:
            from relaybrain.foundation.postgres import supervision  # noqa: PLC0415
            # 90.0 only on a base without the repair (the red run), where nothing exits at all.
            return getattr(supervision, "EVIDENCE_DEADLINE", 90.0)
        return CI_DEADLINE

    def source(self):
        source = Source(self, self.drill())
        self.assertTrue(source.wait_ready(READY_BOUND), "ready at start: " + source.stderr()[-2000:])
        self.assertTrue(until(source.backend, 5), "the status line names the association backend")
        return source

    def admin(self, sql, args=()):
        with self.db.connect(autocommit=True) as connection:
            cursor = connection.execute(sql, args)
            return cursor.fetchall() if cursor.description else []

    def activity(self, pid):
        rows = self.admin("SELECT a.state, a.query, a.usename::text, a.application_name, s.ssl FROM pg_catalog.pg_stat_activity a"
                          " LEFT JOIN pg_catalog.pg_stat_ssl s ON s.pid=a.pid WHERE a.pid=%s", (pid,))
        return rows[0] if rows else None

    def assert_recovered(self, source, label):
        started = time.monotonic()
        self.assertTrue(source.wait_ready(RECOVERY_BOUND), label + ": /healthz 200 within %.0f s; stderr: %s"
                        % (RECOVERY_BOUND, source.stderr()[-3000:]))
        elapsed = time.monotonic() - started
        before = source.publications()
        self.assertTrue(until(lambda: source.publications() >= before + 20, 10),
                        label + ": the clock evidence advances again")
        self.assertEqual(source.healthz(), 200)
        backend = source.backend()
        row = self.activity(backend)
        self.assertIsNotNone(row, label + ": the association backend is a live session")
        self.assertEqual((row[2], row[3]), (NATIVE, "relaybrain-pg-source"))
        if PROD:
            self.assertIs(row[4], True, "TLS on the re-opened association session")
        self.assertIsNone(source.status()["fatal"])
        self.assertFalse(source.exited(), label + ": recovered in process, no exit")
        self.assert_liveness(source)
        return elapsed, backend

    def assert_liveness(self, source):
        if not until(lambda: (source.status() or {}).get("liveness"), 5):
            self.fail("the harness read no TCP options for backend %s" % source.backend())
        self.assertEqual(source.status()["liveness"], LIVENESS, "keepalives and tcp_user_timeout on the real socket")

    def assert_no_secret(self, source):
        text = source.stderr() + json.dumps(source.lines())
        for name in (NATIVE, CHANNEL, LIFECYCLE, "relaybrain_migration_owner"):
            self.assertNotIn(self.db.passwords[name], text)
        self.assertNotIn(source.secret, text)

    # ---- scenarios -----------------------------------------------------------------------------------------
    def test_a_pins_of_a_real_session_have_the_reviewed_shape(self):
        from relaybrain.foundation.postgres.association import PIN_FIELDS, read_pins  # noqa: PLC0415
        from test_pg_service import PIN_ROW  # noqa: PLC0415 - the unit fixture must answer this real shape
        drill = self.drill()
        if PROD:
            from relaybrain.foundation.postgres.deployment_config import Database, conninfo  # noqa: PLC0415
            d = drill["database"]
            info = conninfo(Database(d["host"], d["hostaddr"], d["port"], d["dbname"], d["sslrootcert_file"], 3),
                            NATIVE, self.db.passwords[NATIVE], "relaybrain-pg-source")
        else:
            info = drill["ci_native_conninfo"]
        with self.db.psycopg.connect(info, autocommit=False) as connection:
            pins, pid = read_pins(connection)
            self.assertEqual(connection.info.transaction_status.name, "IDLE")
        self.assertEqual(tuple(pins), PIN_FIELDS)
        fixture = dict(PIN_ROW)
        for name in PIN_FIELDS:
            if not (name in ("ssl", "ssl_version") and pins[name] is None):
                self.assertIs(type(pins[name]), type(fixture[name]), name)
        self.assertIs(type(pid), type(fixture["backend_pid"]))
        self.assertEqual((pins["session_user"], pins["current_user"], pins["application_name"]),
                         (NATIVE, NATIVE, "relaybrain-pg-source"))
        self.assertEqual((pins["server_address"], pins["server_port"]), (self.address, 5432))
        self.assertEqual(pins["idle_in_transaction_session_timeout"], str(self.idle_seconds * 1000))
        if PROD:
            self.assertEqual((pins["ssl"], pins["ssl_version"]), (True, "TLSv1.3"))

    def test_b_a_terminated_backend_is_re_opened_under_the_same_pins(self):
        source = self.source()
        old = source.backend()
        self.assertTrue(self.admin("SELECT pg_terminate_backend(%s)", (old,))[0][0])
        self.assertTrue(until(lambda: source.backend() not in (None, old), RECOVERY_BOUND),
                        "re-opened: " + source.stderr()[-3000:])
        elapsed, new = self.assert_recovered(source, "terminated")
        self.assertNotEqual(new, old)
        err = source.stderr()
        self.assertIn("connection dropped (state CLOSED after", err)
        self.assertIn("re-opened on attempt 1 (backend %d); identity pins equal" % new, err)
        self.assertIn("clock association recovered after", err)
        self.assert_no_secret(source)

    def wait_statement(self, backend, text, bound=15):
        return until(lambda: (lambda row: row is not None and row[0] == "active" and row[1].startswith(text))(
            self.activity(backend)), bound, .05)

    def test_c_a_statement_cancelled_inside_its_transaction_block_recovers_on_the_same_session(self):
        source = self.source()
        old = source.backend()
        source.command("stall-statement")
        self.assertTrue(until(lambda: source.faults("stall-statement"), 10))
        self.assertTrue(self.wait_statement(old, "SELECT pg_sleep(30)"), "the sample's statement is running")
        self.assertTrue(self.admin("SELECT pg_cancel_backend(%s)", (old,))[0][0])
        elapsed, new = self.assert_recovered(source, "cancelled in a transaction block")
        self.assertEqual(new, old, "psycopg's block rolled back and the probe answered: the same session serves again")
        self.assertNotIn("connection dropped", source.stderr())
        self.assert_no_secret(source)

    def test_d_an_aborted_transaction_left_open_is_dropped_and_re_opened(self):
        # The PROD state: a cancelled statement outside a transaction block leaves the session INERROR, open.
        source = self.source()
        old = source.backend()
        source.command("abort-open")
        self.assertTrue(until(lambda: source.faults("abort-open"), 10))
        self.assertTrue(self.wait_statement(old, "SELECT pg_sleep(30)"))
        self.assertTrue(self.admin("SELECT pg_cancel_backend(%s)", (old,))[0][0])
        elapsed, new = self.assert_recovered(source, "aborted transaction left open")
        self.assertNotEqual(new, old, "dropped at once, not used again")
        self.assertLess(elapsed, self.idle_seconds, "not ended by the server's idle timeout")
        self.assertIn("connection dropped (state INERROR after QueryCanceled, backend %d)" % old, source.stderr())
        self.assertIsNone(self.activity(old), "the aborted session is closed")
        self.assert_no_secret(source)

    def test_e_a_session_held_in_a_transaction_until_the_server_ends_it_is_re_opened(self):
        source = self.source()
        old = source.backend()
        source.command("hold")
        self.assertTrue(until(lambda: source.faults("hold-open"), 10))
        self.assertTrue(until(lambda: (self.activity(old) or ("",))[0] == "idle in transaction", 10, .05),
                        "the server sees the association session idle in a transaction")
        ended = until(lambda: self.activity(old) is None, self.idle_seconds + 30, .2)
        self.assertTrue(ended, "the server ended the session after idle_in_transaction_session_timeout")
        if CONTAINER:
            logs = subprocess.run(["docker", "logs", "--since", "5m", CONTAINER], stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, timeout=60)
            self.assertIn("[%d] relaybrain_native@%s FATAL:  terminating connection due to idle-in-transaction timeout"
                          % (old, self.db.name), logs.stdout + logs.stderr)
        source.command("release")
        elapsed, new = self.assert_recovered(source, "ended by the server")
        self.assertNotEqual(new, old)
        self.assertIn("connection dropped (state INTRANS after", source.stderr())
        self.assert_no_secret(source)

    def test_f_re_open_impossible_exits_4_after_the_deadline_and_a_restart_recovers(self):
        source = self.source()
        old = source.backend()
        try:
            self.admin("ALTER ROLE relaybrain_native NOLOGIN")
            terminated = time.monotonic()
            self.assertTrue(self.admin("SELECT pg_terminate_backend(%s)", (old,))[0][0])
            deadline = self.deadline()
            self.assertTrue(until(source.exited, deadline + 40, .2), "the process exits: " + source.stderr()[-3000:])
            elapsed = time.monotonic() - terminated
            self.assertEqual(source.result["code"], 4, source.stderr()[-3000:])
            self.assertGreaterEqual(elapsed, deadline, "not before the evidence deadline")
            err = source.stderr()
            self.assertIn("re-open attempt 1 failed (OperationalError)", err)
            self.assertIn("clock evidence producer lost: no primary association completed for", err)
            self.assertIn("relaybrain-pg-source: exiting with code 4 so that the service manager restarts it", err)
            self.assert_no_secret(source)
        finally:
            self.admin("ALTER ROLE relaybrain_native LOGIN")
        restarted = self.source()  # systemd: Restart=on-failure (4 is not in RestartPreventExitStatus)
        self.assertEqual(restarted.healthz(), 200)

    def test_g_a_re_opened_session_with_changed_pins_fails_closed_and_exits_4(self):
        source = self.source()
        old = source.backend()
        try:
            self.admin("ALTER ROLE relaybrain_native SET search_path = pg_catalog, public")
            terminated = time.monotonic()
            self.assertTrue(self.admin("SELECT pg_terminate_backend(%s)", (old,))[0][0])
            served = []

            def watch():
                status = source.healthz()
                if status == 200 and time.monotonic() - terminated > 1:
                    served.append(time.monotonic() - terminated)
                return source.exited()
            self.assertTrue(until(watch, PIN_EXIT_BOUND, .1), "exit 4 at once: " + source.stderr()[-3000:])
            self.assertEqual(source.result["code"], 4, source.stderr()[-3000:])
            self.assertEqual(served, [], "never ready on the session with changed pins")
            err = source.stderr()
            self.assertIn("re-open refused: identity pins changed (search_path); that connection was closed unused", err)
            self.assertIn("clock evidence producer lost: a re-opened association session failed its identity pins (search_path)", err)
            self.assert_no_secret(source)
        finally:
            self.admin("ALTER ROLE relaybrain_native RESET search_path")


    def server_log(self, since):
        done = subprocess.run(["docker", "logs", "--since", since, CONTAINER], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60)
        return done.stdout + done.stderr

    def cancel_command(self, command, state):
        source = self.source()
        old = source.backend()
        started = time.time()
        source.command(command)
        self.assertTrue(until(lambda: source.faults(command), 10), command + " reached a sample")
        elapsed, new = self.assert_recovered(source, command)
        self.assertNotEqual(new, old, command + ": dropped, re-opened")
        err = source.stderr()
        self.assertIn("connection dropped (state %s after QueryCanceled, backend %d)" % (state, old), err)
        self.assertIn("re-opened on attempt 1 (backend %d); identity pins equal" % new, err)
        self.assertIn("clock association recovered after", err)
        self.assertIsNone(self.activity(old), command + ": the old session is closed")
        if CONTAINER:
            self.assertIn("[%d] %s@%s ERROR:  canceling statement due to user request" % (old, NATIVE, self.db.name),
                          self.server_log("%ds" % (int(time.time() - started) + 5)), "a real server QueryCanceled")
        time.sleep(1)
        self.assertFalse(source.exited())
        self.assertEqual(source.healthz(), 200)
        self.assert_no_secret(source)
        return source, old, new

    def test_h_a_cancel_that_lands_on_begin_is_dropped_re_opened_and_ready_without_exit(self):
        # Review round 1, B1: psycopg's nesting counter stays 1 while libpq reads IDLE; kept, every later sample fails
        # client-side with AssertionError until the evidence deadline exits the process.
        source, old, new = self.cancel_command("cancel-begin", "IDLE, nesting 1")
        self.assertNotIn("AssertionError", source.stderr())

    def test_i_a_cancel_that_lands_on_commit_is_dropped_re_opened_and_ready_without_exit(self):
        # The PROD signature (24 Oct): COMMIT cancelled, the session left INERROR.
        self.cancel_command("cancel-commit", "INERROR")

    @unittest.skipUnless(CONTAINER and PROD, "needs the production drill and its server's container (RB_TEST_ASSOC_CONTAINER)")
    def test_j_a_server_frozen_for_less_than_the_deadline_recovers_without_exit(self):
        source = self.source()
        self.assertLess(PAUSE_SECONDS, self.deadline())
        paused = subprocess.run(["docker", "pause", CONTAINER], stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        self.assertEqual(paused.returncode, 0, "docker pause")
        try:
            self.assertFalse(until(source.exited, PAUSE_SECONDS, .5), "no exit while the server is frozen")
        finally:
            thawed = subprocess.run(["docker", "unpause", CONTAINER], stdin=subprocess.DEVNULL, capture_output=True,
                                    timeout=60)
        self.assertEqual(thawed.returncode, 0, "docker unpause")
        elapsed, backend = self.assert_recovered(source, "frozen server")
        self.assertFalse(source.exited())
        self.assertNotIn("clock evidence producer lost", source.stderr())
        self.assert_no_secret(source)

    def test_k_the_driver_fake_answers_what_real_psycopg_answers(self):
        drill = self.drill()
        if PROD:
            from relaybrain.foundation.postgres.deployment_config import Database, conninfo  # noqa: PLC0415
            d = drill["database"]
            info = conninfo(Database(d["host"], d["hostaddr"], d["port"], d["dbname"], d["sslrootcert_file"], 3),
                            NATIVE, self.db.passwords[NATIVE], "relaybrain-pg-source")
        else:
            info = drill["ci_native_conninfo"]
        import psycopg  # noqa: PLC0415 - live tests only
        self.assertEqual(psycopg.__version__, "3.3.6")
        for scenario in pf.SCENARIOS:
            with self.subTest(scenario=scenario):
                connection = psycopg.connect(info, autocommit=False)
                try:
                    inject = pf.RealInject(connection, self.admin)
                    real = pf.drive(connection, inject, scenario, pf.LONG_STATEMENT)
                    inject.join()
                finally:
                    connection.close()
                fake = pf.FakePsycopgConnection()
                self.assertEqual(pf.drive(fake, pf.FakeInject(fake), scenario, pf.LONG_STATEMENT), real)

    @unittest.skipUnless(STORM, "set RB_TEST_ASSOC_STORM=<seconds> for the cancel/terminate storm")
    def test_z_a_storm_of_cancels_and_terminates_ends_ready_without_exit(self):
        source = self.source()
        seed = int(os.environ.get("RB_TEST_ASSOC_STORM_SEED") or secrets.randbelow(2 ** 31))
        rng = random.Random(seed)
        started_wall = time.time()
        counts = {"cancel": 0, "terminate": 0, "cancel-begin": 0, "cancel-commit": 0, "observed": 0}
        backends = set()
        longest_idle = 0.0
        admin = self.db.connect(autocommit=True)
        try:
            end = time.monotonic() + STORM
            step = 0
            while time.monotonic() < end:
                self.assertFalse(source.exited(), "exit during the storm (seed %d): %s" % (seed, source.stderr()[-3000:]))
                backend = source.backend()
                if backend is not None:
                    backends.add(backend)
                    draw = rng.random()
                    if draw < .90:
                        admin.execute("SELECT pg_cancel_backend(%s)", (backend,))
                        counts["cancel"] += 1
                    elif draw < .93:
                        admin.execute("SELECT pg_terminate_backend(%s)", (backend,))
                        counts["terminate"] += 1
                    elif draw < .965:
                        source.command("cancel-begin")
                        counts["cancel-begin"] += 1
                    else:
                        source.command("cancel-commit")
                        counts["cancel-commit"] += 1
                step += 1
                if step % 10 == 0 and backend is not None:
                    row = admin.execute("SELECT extract(epoch FROM now()-state_change)::float8 FROM pg_catalog.pg_stat_activity"
                                        " WHERE pid=%s AND state LIKE 'idle in transaction%%'", (backend,)).fetchone()
                    counts["observed"] += 1
                    if row is not None:
                        longest_idle = max(longest_idle, row[0])
                time.sleep(rng.uniform(0, STORM_GAP))
        finally:
            admin.close()
        self.assertFalse(source.exited(), "exit at the end of the storm: " + source.stderr()[-3000:])
        elapsed, backend = self.assert_recovered(source, "after the storm (seed %d)" % seed)
        err = source.stderr()
        summary = {"seed": seed, "seconds": STORM, "gap": STORM_GAP, "load": LOAD, "counts": counts,
                   "acts_per_second": round(sum(counts[k] for k in ("cancel", "terminate", "cancel-begin", "cancel-commit"))
                                            / STORM, 1), "association_backends": len(backends),
                   "longest_idle_in_transaction_s": round(longest_idle, 3), "recovered_s": round(elapsed, 2),
                   "dropped_lines": err.count("association connection dropped"),
                   "assertion_errors": err.count("AssertionError"), "exit": source.result.get("code")}
        if CONTAINER:
            log = self.server_log("%ds" % (int(time.time() - started_wall) + 10))
            cancelled = re.findall(r"ERROR:  canceling statement due to user request\n.*?STATEMENT:  ([A-Z]+)", log)
            summary["server_cancelled_statements"] = {word: cancelled.count(word) for word in sorted(set(cancelled))}
            summary["idle_in_transaction_fatals"] = log.count("terminating connection due to idle-in-transaction timeout")
            self.assertEqual(summary["idle_in_transaction_fatals"], 0, "no transaction left idle until the server ended it")
        if RECORD:
            Path(RECORD, "storm-summary-%d.json" % seed).write_text(json.dumps(summary, indent=1, sort_keys=True))
        sys.stderr.write("storm summary: " + json.dumps(summary, sort_keys=True) + "\n")
        self.assertLess(longest_idle, 5.0, "no transaction held between samples")
        self.assertGreater(counts["cancel"], 100)
        self.assertGreater(len(backends), 1, "terminates made the link re-open")
        self.assertEqual(summary["assertion_errors"], 0, "no stuck driver state (B1) during the storm")
        self.assertIsNone(source.status()["fatal"])
        self.assert_no_secret(source)


if __name__ == "__main__":
    unittest.main()
