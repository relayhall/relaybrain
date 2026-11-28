"""K1 DEV finding F-LC-1 on a real, disposable PostgreSQL 16 + pgvector: the lifecycle singleton across a snapshot gap.

On DEV (25-26 Oct 2026) relaybrain-pg-lifecycle stopped twice in about 31 h with "stopped: expired" and exit 3, which
systemd does not restart (RestartPreventExitStatus=3): a whole-host stall delayed the core's snapshot writer for more
than the snapshot's 60 s lifetime, the singleton found the file unchanged at exp - skew - margin and stopped by design,
and the deployment stayed not fresh until a person restarted the unit (the source answered 503 "expired" meanwhile).

Here the REAL lifecycle entrypoint runs as its own process (tests/support/lifecycle_harness.py: the real Singleton,
CapabilityLifecycleConsumer, lease, snapshot reader, verifier, exit code), and for the first case the REAL source
entrypoint too (tests/support/assoc_source_harness.py), against a store built the operator's way. This test is the
snapshot writer (the core's exporter and the relay chain in production): a new signed snapshot every WRITE_EVERY s,
replaced atomically, owner-only, as the reader requires.

- a: the writer stops for GAP_SECONDS (70 s, longer than the 60 s lifetime). The lifecycle lapses (one line) and
  keeps running; a second lifecycle process started during the lapse is refused (exit 4 since D1-b: its connection is
  refused by the login's CONNECTION LIMIT) while the first one runs;
  the deployment row goes stale on its own expiry with no denial written; from that expiry until the writer resumes
  every /healthz answer is 503 and never 200 (at least one 503 "expired"): nothing is served as fresh. When the writer
  resumes, the SAME lifecycle process applies the fresher snapshot ("resumed"), the deployment is fresh again with a
  higher generation and /healthz is 200 again within RECOVERY_BOUND, the source never having exited;
- b: after a lapse, a tampered snapshot (fresh claims, signed by another key) reaches the file: the lifecycle delivers
  it, the consumer records the durable denial, and the process exits 3 with "stopped: denied" (a verdict stays a
  verdict);
- c: the lifecycle is (re)started while the file holds an expired snapshot (a restart during an outage): it starts
  lapsed, writes no denial (acl_epoch unchanged), and resumes on the first fresh snapshot.
scripts/lifecycle_lapse_mutation_proof.py runs this module and the unit suite against one mutant per guard (the
permanent stop at the margin restored among them).

Environment: as tests/test_association_recovery_live.py (RB_TEST_PG_DSN required; RB_TEST_ASSOC_PROD=1 for the
production postgresql.conf/pg_hba.conf over TLS; RB_TEST_ASSOC_CONTAINER, RB_TEST_ASSOC_LOAD optional).
RB_TEST_LAPSE_RECORD=<file> appends one JSON line per case with its measured seconds and answer counts.
"""
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

import test_association_recovery_live as arl
from support import pg_live
from support import vector_fixture as vf
from test_startup_readiness_live import healthz

HARNESS = Path(__file__).resolve().parent / "support" / "lifecycle_harness.py"
GAP_SECONDS = 70.0      # the brief: no new snapshot for 70 s, longer than the snapshot's 60 s lifetime
WRITE_EVERY = 3.0       # the writer's cadence (the core's exporter: 15 s; shorter here, the lapse comes sooner)
RENEWAL = 10            # renewal_seconds, as on DEV
# Admission(minimum_lifetime, measured_renewal, measured_apply, skew_bound, safety_margin, sample_duration): skew 2 +
# margin 1 as on DEV (the margin is exp - 3); minimum_lifetime 30 = the drill login's lifecycle_logins row.
ADMISSION = (30, 10.0, 1.0, 2.0, 1.0, 180.0)
RESUME_BOUND = 10.0     # writer resumed -> the deployment fresh again (one read every LAPSE_POLL_SECONDS + one apply)
START_BOUND = 30.0      # lifecycle start -> the deployment fresh (first apply)
LAPSE_BOUND = 45.0      # writer paused (30 s snapshots) -> the lapse line
EXIT_BOUND = 15.0
RECOVERY_BOUND = arl.RECOVERY_BOUND
READY_BOUND = arl.READY_BOUND
LAPSED = "relaybrain-pg-lifecycle: authority lapsed (expired): "
RESUMED = "relaybrain-pg-lifecycle: resumed: a fresher signed snapshot was applied after "
RECORD = os.environ.get("RB_TEST_LAPSE_RECORD") or None


def record(**fields):
    if RECORD:
        with open(RECORD, "a") as handle:
            handle.write(json.dumps(fields, sort_keys=True) + "\n")


class Writer(threading.Thread):
    """The snapshot writer: a new signed snapshot every WRITE_EVERY s (generation + 1, iat now, exp now + lifetime),
    written to a temporary file in the same directory (0600) and renamed over the snapshot file. pause() returns once
    no write is running; nothing is written until resume(), which writes one at once."""

    def __init__(self, test, lifetime):
        super().__init__(daemon=True)
        self.test, self.lifetime = test, lifetime
        self.lock = threading.Lock()
        self.paused, self.done = threading.Event(), threading.Event()
        self.written = 0
        self.last_iat = None

    def snapshot(self, iat=None, lifetime=None, key=None):
        cls = type(self.test)
        cls.generation += 1
        iat = int(time.time()) if iat is None else iat
        payload = {"schema_version": 1, "iss": arl.ISS, "aud": arl.AUD, "iat": iat, "exp": iat + (lifetime or self.lifetime),
                   "generation": cls.generation, "complete": True, "source_config_version": arl.CONFIG,
                   "actor_ref": "synthetic-core",
                   "accounts": [{"id": arl.ACCOUNT, "assertion_sub": "pair-c2", "label": "Account C2", "active": True}],
                   "groups": [],
                   "projects": [{"id": arl.PROJECT, "label": "Project C3", "active": True, "grants": [
                       {"subject_type": "user", "subject_id": arl.ACCOUNT, "operation": "read", "consent_ref": "consent-c2"}]}],
                   "personal_consents": []}
        return cls.jwt.encode(payload, key or cls.key, algorithm="EdDSA",
                              headers={"kid": "control", "typ": "rb-lifecycle-snapshot+jwt"}).encode()

    def put(self, raw):
        path = type(self.test).snapshot_file
        temporary = path.with_name(path.name + ".tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
        os.replace(temporary, path)

    def write(self):
        with self.lock:
            iat = int(time.time())
            self.put(self.snapshot(iat))
            self.last_iat, self.written = iat, self.written + 1

    def run(self):
        while not self.done.is_set():
            if not self.paused.is_set():
                self.write()
            self.done.wait(WRITE_EVERY)

    def pause(self):
        self.paused.set()
        with self.lock:  # a write in progress has ended
            return time.time()

    def resume(self):
        self.write()
        self.paused.clear()
        return time.time()

    def stop(self):
        self.done.set()
        self.join(10)


class Lifecycle:
    """One relaybrain-pg-lifecycle process (the harness), its stdout pid line, its stderr and its exit code."""

    def __init__(self, test, drill):
        self.dir = Path(tempfile.mkdtemp(prefix="rb-lapse-lc-"))
        os.chmod(self.dir, 0o700)
        path = self.dir / "drill.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # synthetic disposable-server password
        with os.fdopen(fd, "w") as handle:
            json.dump(drill, handle)
        self.out_path, self.err_path = self.dir / "out.jsonl", self.dir / "err.log"
        self.result = {}
        self.thread = threading.Thread(target=self._run, args=(str(path),), daemon=True)
        self.thread.start()
        test.addCleanup(self.close)

    def _run(self, path):
        with open(self.out_path, "w") as out, open(self.err_path, "w") as err:
            try:
                self.result["code"] = subprocess.run([sys.executable, str(HARNESS), path], stdin=subprocess.DEVNULL,
                                                     stdout=out, stderr=err, timeout=arl.HARNESS_TIMEOUT).returncode
            except subprocess.TimeoutExpired:
                self.result["code"] = "timeout"

    def pid(self):
        try:
            for line in self.out_path.read_text("utf-8").splitlines():
                return json.loads(line)["pid"]
        except (OSError, ValueError, KeyError):
            return None
        return None

    def stderr(self):
        try:
            return self.err_path.read_text("utf-8")
        except OSError:
            return ""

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
            self.thread.join(30)
            if not self.exited() and pid:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
                self.thread.join(10)
        shutil.rmtree(self.dir, ignore_errors=True)


@unittest.skipUnless(arl.DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class LifecycleLapseLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import jwt  # noqa: PLC0415 - live tests only
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415
        from relaybrain.foundation.postgres import lifecycle  # noqa: PLC0415
        cls.jwt, cls.lifecycle, cls.Ed25519PrivateKey = jwt, lifecycle, Ed25519PrivateKey
        cls.key = Ed25519PrivateKey.generate()
        with pg_live.admin_connection() as admin:
            superuser = admin.execute("SELECT session_user").fetchone()[0]
        allow = ("relaybrain_superuser",) if superuser == "relaybrain_superuser" else ()
        cls.db = pg_live.OperatorDatabase("rb_lapse_", name="relaybrain" if arl.PROD else None, allow_roles=allow)
        try:
            cls._build()
        except BaseException:
            cls._teardown()
            raise

    @classmethod
    def _build(cls):
        db = cls.db
        sql = db.psycopg.sql
        for role in (arl.NATIVE, arl.CHANNEL, arl.LIFECYCLE):
            db.passwords[role] = secrets.token_hex(16)
            db._password(sql, role)
        cls.deployment = str(uuid.uuid4())
        with pg_live.login_retry(lambda: db.login("relaybrain_migration_owner")) as connection:
            cls.lifecycle.bootstrap(connection, cls.deployment, arl.ISS, arl.AUD)
        with db.connect(autocommit=True) as connection:
            connection.execute("INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,minimum_lifetime)"
                               " VALUES(%s,%s,%s,%s)", (arl.LIFECYCLE, cls.deployment, arl.CONFIG, ADMISSION[0]))
            cls.address = connection.execute("SELECT host(inet_server_addr())").fetchone()[0]
        with db.connect() as connection:
            cls.chain = vf.bind_native(connection, cls.deployment, arl.NATIVE)
        cls.generation = 0
        cls.dir = Path(tempfile.mkdtemp(prefix="rb-lapse-"))
        os.chmod(cls.dir, 0o700)
        cls.snapshot_file = cls.dir / "snapshot.jwt"
        cls.cas = tempfile.mkdtemp(prefix="rb-lapse-cas-")
        cls.inspect, cls.container_id, cls.network_id = cls._inspect()
        cls.burners = arl.Burners(arl.LOAD) if arl.LOAD else None

    @classmethod
    def tearDownClass(cls):
        cls._teardown()

    @classmethod
    def _teardown(cls):
        if getattr(cls, "burners", None) is not None:
            cls.burners.stop()
        for name in ("cas", "dir"):
            if getattr(cls, name, None):
                shutil.rmtree(getattr(cls, name), ignore_errors=True)
        cls.db.drop()

    # ---- helpers -------------------------------------------------------------------------------------------
    def lifecycle_drill(self):
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: PLC0415
        params = self.db.psycopg.conninfo.conninfo_to_dict(self.db.dsn)
        drill = {"mode": "prod" if arl.PROD else "ci",
                 "database": {"host": params.get("host") or "localhost", "hostaddr": params.get("hostaddr") or "127.0.0.1",
                              "port": int(params.get("port") or 5432), "dbname": self.db.name,
                              "sslrootcert_file": params.get("sslrootcert")},
                 "user": arl.LIFECYCLE, "password": self.db.passwords[arl.LIFECYCLE],
                 "deployment": {"id": self.deployment, "issuer": arl.ISS, "audience": arl.AUD},
                 "public_key": self.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
                 "config_version": arl.CONFIG, "admission": list(ADMISSION), "snapshot_file": str(self.snapshot_file),
                 "renewal_seconds": RENEWAL}
        if not arl.PROD:
            drill["ci_conninfo"] = self.db.psycopg.conninfo.make_conninfo(
                self.db.dsn, user=arl.LIFECYCLE, password=self.db.passwords[arl.LIFECYCLE],
                application_name="relaybrain-pg-lifecycle")
        return drill

    def writer(self, lifetime, start=True):
        writer = Writer(self, lifetime)
        if start:
            writer.start()
            self.assertTrue(arl.until(lambda: writer.written > 0, 10), "the writer wrote its first snapshot")
        else:
            writer.paused.set()
            writer.start()
        self.addCleanup(writer.stop)
        return writer

    def row(self):
        """(denied, generation, fresh, expires epoch, acl_epoch) of the deployment, read by the superuser."""
        rows = self.admin("SELECT denied, authority_generation, authority_expires_at > clock_timestamp(),"
                          " extract(epoch FROM authority_expires_at)::float8, acl_epoch"
                          " FROM rb_authority.deployments WHERE id=%s", (self.deployment,))
        return rows[0]

    def fresh(self):
        denied, _, fresh, _, _ = self.row()
        return fresh and not denied

    def start_lifecycle(self):
        lifecycle = Lifecycle(self, self.lifecycle_drill())
        self.assertTrue(arl.until(lambda: self.fresh() or lifecycle.exited(), START_BOUND, .2) and not lifecycle.exited(),
                        "the first apply: " + lifecycle.stderr()[-2000:])
        self.assertTrue(arl.until(lifecycle.pid, 5))
        return lifecycle

    def assert_no_secret_in(self, text):
        for name in (arl.NATIVE, arl.CHANNEL, arl.LIFECYCLE, "relaybrain_migration_owner"):
            self.assertNotIn(self.db.passwords[name], text)

    # ---- cases ---------------------------------------------------------------------------------------------
    def test_a_a_70_s_snapshot_gap_lapses_nothing_is_served_as_fresh_and_the_same_lifecycle_resumes(self):
        writer = self.writer(60)
        lifecycle = self.start_lifecycle()
        pid = lifecycle.pid()
        source = arl.Source(self, self.drill())
        self.assertTrue(source.wait_ready(READY_BOUND), "ready at start: " + source.stderr()[-2000:])
        generation_before = self.row()[1]
        paused = writer.pause()
        answers, second, second_started = [], None, None
        while time.time() < paused + GAP_SECONDS:
            t = time.time()
            status, body = healthz(source)
            answers.append((t, status, body.get("reason")))
            if second is None and LAPSED in lifecycle.stderr():
                second, second_started = Lifecycle(self, self.lifecycle_drill()), time.time()  # a second applier
            time.sleep(.5)
        denied, _, fresh, expires, acl_gap = self.row()
        err = lifecycle.stderr()
        self.assertFalse(lifecycle.exited(), "the lifecycle stopped in the gap (code %s): %s"
                         % (lifecycle.result.get("code"), err[-2000:]))
        self.assertIn(LAPSED + "no newer snapshot reached the file by the margin of the last one", err)
        self.assertEqual((denied, fresh), (False, False), "stale on its own expiry, no denial written")
        # a second lifecycle process during the lapse is refused (the login's CONNECTION LIMIT 1 at connect), the first
        # runs on. Since D1-b a refused connection exits 4 (restarted with the service manager's backoff; the limit and
        # the lease still keep one consumer, docs/solo-compose-images.md), before it 3.
        self.assertIsNotNone(second, "a second lifecycle was started during the lapse")
        self.assertTrue(arl.until(second.exited, EXIT_BOUND, .2), "the second lifecycle exits: " + second.stderr()[-2000:])
        self.assertEqual(second.result["code"], 4, second.stderr()[-2000:])
        self.assertIn("the server connection was lost or refused", second.stderr())
        self.assertIn("relaybrain-pg-lifecycle stopped: ", second.stderr())
        self.assertNotIn("Traceback", second.stderr())
        # nothing is served as fresh: from the expiry to the resume every answer is a 503, at least one "expired"
        after = [a for a in answers if a[0] >= expires + .05]
        served = [a for a in after if a[1] == 200]
        self.assertEqual(served, [], "200 after the deployment's authority expired")
        self.assertGreater(len(after), 3, "answers after the expiry: %s" % answers[-10:])
        self.assertTrue(all(a[1] == 503 for a in after), after)
        self.assertIn("expired", [a[2] for a in after])
        resumed_at = writer.resume()
        self.assertTrue(arl.until(lambda: self.fresh() or lifecycle.exited(), RESUME_BOUND, .1) and not lifecycle.exited(),
                        "fresh again after the resume: " + lifecycle.stderr()[-2000:])
        fresh_after = time.time() - resumed_at
        self.assertEqual(lifecycle.pid(), pid)
        self.assertIn(RESUMED, lifecycle.stderr())
        denied, generation, fresh, _, _ = self.row()
        self.assertEqual((denied, fresh), (False, True))
        self.assertGreater(generation, generation_before)
        self.assertTrue(source.wait_ready(RECOVERY_BOUND), "200 again after the resume: " + source.stderr()[-3000:])
        ready_after = time.time() - resumed_at
        self.assertFalse(source.exited(), "the source never exited")
        self.assertFalse(lifecycle.exited())
        self.assert_no_secret_in(lifecycle.stderr() + second.stderr())
        self.assert_no_secret(source)
        counts = {}
        for a in answers:
            key = "%s %s" % (a[1], a[2] or "ready")
            counts[key] = counts.get(key, 0) + 1
        record(case="gap", gap_s=GAP_SECONDS, lapsed_line=True, stale_answers=len(after), answers=counts,
               fresh_after_resume_s=round(fresh_after, 2), ready_after_resume_s=round(ready_after, 2),
               second_exit=second.result["code"], second_started_after_pause_s=round(second_started - paused, 1))

    def test_b_a_tampered_snapshot_after_the_lapse_is_delivered_denied_and_exits_3(self):
        writer = self.writer(30)
        lifecycle = self.start_lifecycle()
        writer.pause()
        self.assertTrue(arl.until(lambda: LAPSED in lifecycle.stderr() or lifecycle.exited(), LAPSE_BOUND, .2))
        self.assertFalse(lifecycle.exited(), "stopped before the tampered snapshot: " + lifecycle.stderr()[-2000:])
        acl_before = self.row()[4]
        other = self.Ed25519PrivateKey.generate()
        writer.put(writer.snapshot(key=other))  # fresh claims, the configured kid, another key's signature
        self.assertTrue(arl.until(lifecycle.exited, EXIT_BOUND, .2), "the denial ends the process: " + lifecycle.stderr()[-2000:])
        err = lifecycle.stderr()
        self.assertEqual(lifecycle.result["code"], 3, err[-2000:])
        self.assertIn("relaybrain-pg-lifecycle stopped: denied", err)
        self.assertNotIn("Traceback", err)
        denied, _, _, _, acl_after = self.row()
        # the denial wins whatever the expiry column says (the tampered snapshot can arrive inside the last margin)
        self.assertIs(denied, True, "the durable denial")
        self.assertFalse(self.fresh())
        self.assertGreater(acl_after, acl_before)
        self.assert_no_secret_in(err)
        record(case="tampered after the lapse", exit_code=lifecycle.result["code"])

    def test_c_a_lifecycle_started_during_an_outage_starts_lapsed_and_resumes_on_the_first_fresh_snapshot(self):
        writer = self.writer(60, start=False)
        writer.put(writer.snapshot(iat=int(time.time()) - 100))  # signed, expired 40 s ago
        before = self.row()
        lifecycle = Lifecycle(self, self.lifecycle_drill())
        self.assertTrue(arl.until(lambda: LAPSED in lifecycle.stderr() or lifecycle.exited(), START_BOUND, .2))
        self.assertFalse(lifecycle.exited(), "stopped at startup (code %s): %s"
                         % (lifecycle.result.get("code"), lifecycle.stderr()[-2000:]))
        self.assertIn(LAPSED + "the snapshot on disk at startup is already past its margin", lifecycle.stderr())
        time.sleep(2)
        during = self.row()
        self.assertFalse(during[2] and not during[0], "not fresh while lapsed")
        self.assertEqual((during[0], during[1], during[4]), (before[0], before[1], before[4]),
                         "nothing delivered: no denial written, no generation applied")
        pid = lifecycle.pid()
        resumed_at = writer.resume()
        self.assertTrue(arl.until(lambda: self.fresh() or lifecycle.exited(), RESUME_BOUND, .1) and not lifecycle.exited(),
                        "fresh after the first fresh snapshot: " + lifecycle.stderr()[-2000:])
        self.assertEqual(lifecycle.pid(), pid)
        self.assertIn(RESUMED, lifecycle.stderr())
        self.assert_no_secret_in(lifecycle.stderr())
        record(case="started during an outage", fresh_after_resume_s=round(time.time() - resumed_at, 2))


# The association drill's helpers, shared as is: the source drill config, the inspect document, admin SQL and the
# no-secret check of a source process.
for _name in ("_inspect", "drill", "deadline", "admin", "assert_no_secret"):
    setattr(LifecycleLapseLive, _name, arl.AssociationRecoveryLive.__dict__[_name])
del _name


if __name__ == "__main__":
    unittest.main()
