"""33ea1101: the two ways a periodic lifecycle refresh can fail, told apart on the new base.

A refresh whose WRITE fails (control.db unwritable mid-run) commits nothing: no generation, no acl_version change and
no denial event, and /healthz turns 503 with the named reason until a refresh succeeds again. A snapshot the source
REFUSES on a writable control.db is a policy denial: it is still recorded as its own versioned security event
(`snapshot-deny`, acl_version advances), and /healthz reports the same named reason. Synthetic identities only.
"""
import contextlib
import json
import os
import pathlib
import sqlite3
import stat
import tempfile
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from starlette.testclient import TestClient

from relaybrain import runtime

FAILED = {"ready": False, "reason": "lifecycle_refresh_failed"}


class _World:
    def __init__(self, root):
        self.root = root
        self.key = Ed25519PrivateKey.generate()
        (root / "public.pem").write_bytes(self.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        (root / "channel").write_text("synthetic-channel")
        self.snapshot = root / "snapshot.jwt"
        self.db = root / "control.db"
        self.snapshot.write_text(self.token(1))
        config = {"control_db": str(self.db), "cas": str(root / "cas"),
                  "channel_secret_file": str(root / "channel"),
                  "public_key_files": {"control": str(root / "public.pem")},
                  "issuer": "synthetic-core", "audience": "synthetic-source",
                  "categories": ["relaybrain:note"], "drivers": [{"type": "fts"}],
                  "lifecycle": {"snapshot_file": str(self.snapshot),
                                "public_key_files": {"control": str(root / "public.pem")},
                                "config_version": "v1"}}
        (root / "config.json").write_text(json.dumps(config))
        self.app = runtime.build(root / "config.json")
        self.headers = {"Authorization": "Bearer synthetic-channel"}

    def token(self, generation, key=None):
        now = int(time.time())
        claims = {"schema_version": 1, "iss": "synthetic-core", "aud": "synthetic-source",
                  "iat": now, "exp": now + 60, "generation": generation, "complete": True,
                  "source_config_version": "v1", "actor_ref": "fixture", "accounts": [],
                  "groups": [], "projects": [], "personal_consents": []}
        return jwt.encode(claims, key or self.key, algorithm="EdDSA",
                          headers={"kid": "control", "typ": "rb-lifecycle-snapshot+jwt"})

    def state(self):
        """(generation, acl_version, snapshot-deny events), read without writing."""
        with contextlib.closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as c:
            generation = c.execute("SELECT generation FROM lifecycle").fetchone()[0]
            acl_version = c.execute("SELECT value FROM state WHERE key='acl_version'").fetchone()[0]
            denials = sum(1 for (body,) in c.execute("SELECT body FROM events")
                          if json.loads(body).get("action") == "snapshot-deny")
            return generation, acl_version, denials

    def await_health(self, test, client, ready):
        deadline = time.monotonic() + 7          # one 5 s refresh interval plus slack
        while time.monotonic() < deadline:
            response = client.get("/healthz", headers=self.headers)
            if response.json().get("ready") is ready:
                return response
            time.sleep(0.05)
        test.fail(f"lifecycle readiness did not become {ready} within one refresh interval")


class LifecycleRefreshFailureClasses(unittest.TestCase):
    def test_control_db_file_made_unwritable_on_disk_midrun(self):
        # The literal fault: the file itself loses its write bit while the service runs (no patched connect).
        if os.geteuid() == 0:
            self.skipTest("root ignores file modes; the patched read-only connect case covers this host")
        with tempfile.TemporaryDirectory() as directory:
            w = _World(pathlib.Path(directory))
            mode = w.db.stat().st_mode
            with TestClient(w.app) as client:
                self.assertEqual(w.await_health(self, client, True).status_code, 200)
                before = w.state()
                self.assertEqual(before[0], 1)
                w.snapshot.write_text(w.token(2))
                os.chmod(w.db, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
                try:
                    failed = w.await_health(self, client, False)
                    self.assertEqual((failed.status_code, failed.json()), (503, FAILED))
                    time.sleep(5.5)                      # a second failed interval: still failed, still nothing
                    again = client.get("/healthz", headers=w.headers)
                    self.assertEqual((again.status_code, again.json()), (503, FAILED))
                    self.assertEqual(w.state(), before)  # no generation, no acl_version, no denial event
                finally:
                    # The operator's repair: a connection opened while the file was read-only leaves a
                    # control.db-shm with the same read-only mode, and SQLite keeps refusing writes until the
                    # write bit is back on every control.db* file. Until then /healthz stays 503 (truthful).
                    for path in w.root.glob("control.db*"):
                        os.chmod(path, mode)
                self.assertEqual(w.await_health(self, client, True).status_code, 200)
                self.assertEqual(w.state()[0], 2)

    def test_a_recorded_policy_denial_stays_a_separate_versioned_event(self):
        with tempfile.TemporaryDirectory() as directory:
            w = _World(pathlib.Path(directory))
            with TestClient(w.app) as client:
                self.assertEqual(w.await_health(self, client, True).status_code, 200)
                generation, acl_version, denials = w.state()
                self.assertEqual(generation, 1)
                # A snapshot signed by a key the source does not hold: refused on a WRITABLE control.db.
                w.snapshot.write_text(w.token(2, key=Ed25519PrivateKey.generate()))
                failed = w.await_health(self, client, False)
                self.assertEqual((failed.status_code, failed.json()), (503, FAILED))
                after = w.state()
                self.assertEqual(after[0], 1)                    # the refused generation never applies
                self.assertGreater(after[2], denials)            # the denial is recorded as its own event ...
                self.assertGreater(after[1], acl_version)        # ... and versioned (acl_version advances)
                w.snapshot.write_text(w.token(2))
                self.assertEqual(w.await_health(self, client, True).status_code, 200)
                self.assertEqual(w.state()[0], 2)


if __name__ == "__main__":
    unittest.main()
