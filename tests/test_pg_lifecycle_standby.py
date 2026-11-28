"""[C11] HA standby relaybrain-pg-lifecycle & HttpSnapshotSource unit + live PG16 suite."""
import io
import json
from pathlib import Path
import secrets
import tempfile
import threading
import time
import unittest
import urllib.request
import uuid
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import jwt

from support import pg_live
from relaybrain import runtime_pg_lifecycle as rl
from relaybrain.foundation.postgres.lifecycle import Admission
from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer
from relaybrain.foundation.postgres.protocols import AuthorityUnavailable, Deployment
from relaybrain.foundation.postgres.runtime_config import Resources
from relaybrain.foundation.postgres.access_release import ClockBounds

DSN = pg_live.dsn()


def _signed_snapshot(key, dep: str, iss: str, aud: str, cfg: str, gen: int, lifetime: int = 60) -> bytes:
    now = int(time.time())
    payload = {
        "schema_version": 2,
        "iss": iss,
        "aud": aud,
        "iat": now,
        "exp": now + lifetime,
        "generation": gen,
        "complete": True,
        "source_config_version": cfg,
        "actor_ref": "ha-test",
        "accounts": [{"id": str(uuid.uuid5(uuid.NAMESPACE_DNS, "ha-a")), "assertion_sub": "sub-ha", "label": "HA", "active": True}],
        "groups": [],
        "projects": [],
        "group_spaces": [],
        "personal_consents": [],
    }
    return jwt.encode(payload, key, algorithm="EdDSA", headers={"kid": "k1", "typ": "rb-lifecycle-snapshot+jwt"}).encode("utf-8")


class HaStandbyUnitTests(unittest.TestCase):
    def test_resources_widened_to_1_to_4_singletons(self):
        self.assertEqual(Resources(singleton=2, database_budget=32).validate().required, 22)
        self.assertEqual(Resources(singleton=4, database_budget=32).validate().required, 24)
        with self.assertRaises(ValueError):
            Resources(singleton=5, database_budget=64).validate()

    def test_http_snapshot_source_handles_auth_success_and_failures(self):
        seen_headers = []

        class FakeHTTP:
            def __init__(self, status, data):
                self.status = status
                self._buf = io.BytesIO(data)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def read(self, n=-1):
                return self._buf.read(n)

        def opener_ok(req, timeout=10, context=None):
            seen_headers.append(dict(req.header_items()))
            return FakeHTTP(200, b"jwt-body-bytes")

        src = rl.HttpSnapshotSource("http://198.51.100.10:3002/snapshot.jwt", "pull-cred", opener=opener_ok)
        self.assertEqual(src(), b"jwt-body-bytes")
        self.assertEqual(seen_headers[0].get("Authorization"), "Bearer pull-cred")

        src_500 = rl.HttpSnapshotSource("http://198.51.100.10:3002/snapshot.jwt", opener=lambda r, **k: FakeHTTP(500, b"err"))
        self.assertEqual(src_500(), b"")

        src_big = rl.HttpSnapshotSource("http://198.51.100.10:3002/snapshot.jwt", opener=lambda r, **k: FakeHTTP(200, b"x" * (rl.MAX_HTTP_SNAPSHOT_BYTES + 10)))
        self.assertEqual(src_big(), b"")

    def test_standby_promotes_and_exposes_livez_and_readyz(self):
        dep = str(uuid.uuid4())
        key = Ed25519PrivateKey.generate()
        iss, aud, cfg = "https://core.invalid", "relaybrain-source", "v1"
        raw = _signed_snapshot(key, dep, iss, aud, cfg, 1)
        adm = Admission(60, 10, 1, 1, 1, 121)

        lock_held = threading.Event()
        lock_held.set()
        lock_guard = threading.Lock()

        class MockConsumer:
            def __init__(self, *args):
                self._entered = False

            def __enter__(self):
                with lock_guard:
                    if lock_held.is_set():
                        raise AuthorityUnavailable("lifecycle consumer already active")
                    lock_held.set()
                self._entered = True
                return self

            def __exit__(self, *args):
                if self._entered:
                    lock_held.clear()

            def receive(self, payload):
                return {"generation": 1, "replayed": False}

        # Pick an ephemeral free port for status server
        import socket
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

        config = SimpleNamespace(
            deployment=Deployment(dep, iss, aud),
            public_keys={"k1": key.public_key()},
            config_version=cfg,
            admission=adm,
            snapshot_file="/fixture/s.jwt",
            renewal_seconds=1,
            conninfo="fixture",
            standby=True,
            standby_poll_seconds=0.05,
            status_host="127.0.0.1",
            status_port=port,
        )
        stop = threading.Event()
        single = rl.Singleton(
            config,
            connect=lambda _ci: SimpleNamespace(close=lambda: None),
            consumer_factory=MockConsumer,
            read=lambda _p: raw,
            stop_event=stop,
            process_lease=False,
        )
        t = threading.Thread(target=single.run, daemon=True)
        t.start()
        try:
            # Wait until entering warm standby
            for _ in range(100):
                if single.role == "standby" and single.standby_polls >= 1:
                    break
                time.sleep(0.02)
            self.assertEqual(single.role, "standby")
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz", timeout=2) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read()), {"ready": True, "role": "standby"})

            # Simulate leader stopping / releasing lease -> standby promotes!
            lock_held.clear()
            for _ in range(100):
                if single.role == "leader" and single.deliveries >= 1:
                    break
                time.sleep(0.02)
            self.assertEqual(single.role, "leader")
            self.assertEqual(single.promotions, 1)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz", timeout=2) as resp:
                self.assertEqual(json.loads(resp.read()), {"ready": True, "role": "leader"})
        finally:
            stop.set()
            t.join(5.0)

    def test_standby_fails_closed_on_non_lease_error(self):
        dep = str(uuid.uuid4())
        key = Ed25519PrivateKey.generate()
        iss, aud, cfg = "https://core.invalid", "relaybrain-source", "v1"
        raw = _signed_snapshot(key, dep, iss, aud, cfg, 1)
        adm = Admission(60, 10, 1, 1, 1, 121)

        class FailingConsumer:
            def __init__(self, *args):
                pass

            def __enter__(self):
                raise AuthorityUnavailable("fatal schema mismatch")

            def __exit__(self, *args):
                pass

        config = SimpleNamespace(
            deployment=Deployment(dep, iss, aud),
            public_keys={"k1": key.public_key()},
            config_version=cfg,
            admission=adm,
            snapshot_file="/fixture/s.jwt",
            renewal_seconds=1,
            conninfo="fixture",
            standby=True,
            standby_poll_seconds=0.05,
            status_host=None,
            status_port=None,
        )
        stop = threading.Event()
        caught = []
        single = rl.Singleton(
            config,
            connect=lambda _ci: SimpleNamespace(close=lambda: None),
            consumer_factory=FailingConsumer,
            read=lambda _p: raw,
            stop_event=stop,
            process_lease=False,
        )

        def _worker():
            try:
                single.run()
            except BaseException as exc:
                caught.append(exc)

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        t.join(1.0)
        stop.set()
        t.join(1.0)
        self.assertEqual(len(caught), 1)
        self.assertIsInstance(caught[0], rl.SingletonStopped)
        self.assertEqual(single.standby_polls, 0)


@unittest.skipUnless(DSN, "RB_TEST_PG_DSN not set")
class HaStandbyLivePg16Tests(unittest.TestCase):
    def test_dual_singleton_single_arg_key_failover_on_live_pg16(self):
        db = pg_live.OperatorDatabase("rb_ha_lc_")
        try:
            pw = secrets.token_hex(16)
            db.passwords["relaybrain_lifecycle"] = pw
            db.admin.execute(f"ALTER ROLE relaybrain_lifecycle LOGIN PASSWORD '{pw}'")
            old_limit = db.admin.execute("SELECT rolconnlimit FROM pg_roles WHERE rolname='relaybrain_lifecycle'").fetchone()[0]
            db.admin.execute("ALTER ROLE relaybrain_lifecycle CONNECTION LIMIT 4")
            try:
                dep = str(uuid.uuid4())
                iss, aud, cfg = "https://core.invalid", "relaybrain-source", "cfg-ha-1"
                key = Ed25519PrivateKey.generate()
                from relaybrain.foundation.postgres import lifecycle
                with pg_live.login_retry(lambda: db.login("relaybrain_migration_owner")) as owner_conn:
                    lifecycle.bootstrap(owner_conn, dep, iss, aud)
                with db.connect(autocommit=True) as su:
                    su.execute(
                        "INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,minimum_lifetime)"
                        " VALUES('relaybrain_lifecycle',%s,%s,60)", (dep, cfg),
                    )

                adm = Admission(60, 10, 1, 1, 1, 121)
                gen = {"n": 0}
                def snap_gen(_ignored=None):
                    gen["n"] += 1
                    return _signed_snapshot(key, dep, iss, aud, cfg, gen["n"])

                cfg_obj = SimpleNamespace(
                    deployment=Deployment(dep, iss, aud),
                    public_keys={"k1": key.public_key()},
                    config_version=cfg,
                    admission=adm,
                    snapshot_file=None,
                    renewal_seconds=2,
                    conninfo=db.login_conninfo("relaybrain_lifecycle"),
                    standby=True,
                    standby_poll_seconds=0.1,
                )

                stop_a, stop_b = threading.Event(), threading.Event()
                pod_a = rl.Singleton(cfg_obj, read=snap_gen, stop_event=stop_a, process_lease=False)
                pod_b = rl.Singleton(cfg_obj, read=snap_gen, stop_event=stop_b, process_lease=False)

                th_a = threading.Thread(target=pod_a.run, daemon=True)
                th_a.start()
                for _ in range(150):
                    if pod_a.role == "leader" and pod_a.deliveries >= 1:
                        break
                    time.sleep(0.02)
                self.assertEqual(pod_a.role, "leader")

                th_b = threading.Thread(target=pod_b.run, daemon=True)
                th_b.start()
                for _ in range(150):
                    if pod_b.role == "standby" and pod_b.standby_polls >= 2:
                        break
                    time.sleep(0.02)
                self.assertEqual(pod_b.role, "standby")
                self.assertIsNone(pod_b.reason)

                # Confirm single-arg int8 advisory lock (objsubid=1) held by exactly one lifecycle session
                with db.connect(autocommit=True) as su:
                    cnt = su.execute(
                        "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid"
                        " WHERE l.locktype='advisory' AND l.objsubid=1 AND l.granted AND a.usename='relaybrain_lifecycle'"
                        "   AND a.datname = current_database()"
                    ).fetchone()[0]
                    self.assertEqual(cnt, 1)

                # Terminate Pod A cleanly -> Pod B promotes within < 2 s!
                stop_a.set()
                th_a.join(5.0)
                for _ in range(150):
                    if pod_b.role == "leader" and pod_b.deliveries >= 1:
                        break
                    time.sleep(0.02)
                self.assertEqual(pod_b.role, "leader")
                self.assertGreaterEqual(pod_b.promotions, 1)
                self.assertGreaterEqual(pod_b.deliveries, 1)

                stop_b.set()
                th_b.join(5.0)
            finally:
                db.admin.execute(f"ALTER ROLE relaybrain_lifecycle CONNECTION LIMIT {int(old_limit)}")
        finally:
            db.drop()


if __name__ == "__main__":
    unittest.main()
