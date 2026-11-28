"""A failed periodic snapshot must make authenticated readiness truthful."""
import contextlib
import json
import pathlib
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from starlette.testclient import TestClient

from relaybrain import runtime


class LifecycleRefreshHealthTests(unittest.TestCase):
    def test_readonly_control_midrun_degrades_and_recovers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            key = Ed25519PrivateKey.generate()
            (root / "public.pem").write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
            (root / "channel").write_text("synthetic-channel")
            snapshot = root / "snapshot.jwt"

            def token(generation):
                now = int(time.time())
                claims = {"schema_version": 1, "iss": "synthetic-core", "aud": "synthetic-source",
                          "iat": now, "exp": now + 60, "generation": generation, "complete": True,
                          "source_config_version": "v1", "actor_ref": "fixture", "accounts": [],
                          "groups": [], "projects": [], "personal_consents": []}
                return jwt.encode(claims, key, algorithm="EdDSA",
                                  headers={"kid": "control", "typ": "rb-lifecycle-snapshot+jwt"})

            snapshot.write_text(token(1))
            db = root / "control.db"
            config = {"control_db": str(db), "cas": str(root / "cas"),
                      "channel_secret_file": str(root / "channel"),
                      "public_key_files": {"control": str(root / "public.pem")},
                      "issuer": "synthetic-core", "audience": "synthetic-source",
                      "categories": ["relaybrain:note"], "drivers": [{"type": "fts"}],
                      "lifecycle": {"snapshot_file": str(snapshot),
                                    "public_key_files": {"control": str(root / "public.pem")},
                                    "config_version": "v1"}}
            (root / "config.json").write_text(json.dumps(config))
            app = runtime.build(root / "config.json")
            headers = {"Authorization": "Bearer synthetic-channel"}

            def state():
                with contextlib.closing(sqlite3.connect(db)) as connection:
                    generation = connection.execute("SELECT generation FROM lifecycle").fetchone()[0]
                    acl_version = connection.execute("SELECT value FROM state WHERE key='acl_version'").fetchone()[0]
                    return generation, acl_version

            @contextlib.contextmanager
            def readonly_connect(*, busy_ms=5000):
                # SQLite's mode=ro makes each control connection genuinely read-only on all hosts.
                with contextlib.closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True,
                                                        timeout=busy_ms / 1000)) as connection:
                    with connection:
                        yield connection

            def await_health(client, ready):
                deadline = time.monotonic() + 7
                while time.monotonic() < deadline:
                    response = client.get("/healthz", headers=headers)
                    if response.json().get("ready") is ready:
                        return response
                    time.sleep(0.05)
                self.fail("lifecycle readiness did not transition within one refresh interval")

            with TestClient(app) as client:
                self.assertEqual(client.get("/healthz").status_code, 401)
                self.assertEqual(await_health(client, True).status_code, 200)
                before = state()
                self.assertEqual(before[0], 1)
                snapshot.write_text(token(2))
                with patch.object(app.guardian.control, "connect", side_effect=readonly_connect):
                    failed = await_health(client, False)
                    self.assertEqual(failed.status_code, 503)
                    self.assertEqual(failed.json(), {"ready": False, "reason": "lifecycle_refresh_failed"})
                    self.assertEqual(state(), before)  # no failed generation or ACL advance
                self.assertEqual(await_health(client, True).status_code, 200)
                self.assertEqual(state()[0], 2)


if __name__ == "__main__":
    unittest.main()
