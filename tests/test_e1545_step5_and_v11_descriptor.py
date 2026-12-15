"""E1545 Step 5 lifecycle sync, v11 descriptor categories, and 0038 defaults unit tests."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import stat
import tempfile
import time
from types import SimpleNamespace
import unittest
import uuid
from unittest.mock import MagicMock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import jwt

from relaybrain import installer, lifecycle as rb_lifecycle, runtime_pg_lifecycle as rpl
from relaybrain.foundation import provider_config
from relaybrain.foundation.postgres import (
    codemap_client,
    codemap_sync,
    deployment_config as dc,
    digestion_settings,
    native,
)
from relaybrain.foundation.postgres.notes import declared_categories


DEP_ID = "11111111-1111-4111-8111-111111111111"
OWNER_ID = "22222222-2222-4222-8222-222222222222"
GROUP_ID = "33333333-3333-4333-8333-333333333333"
PROJ_ID = "44444444-4444-4444-8444-444444444444"
REPO_ID = "55555555-5555-4555-8555-555555555555"
COMP_ID = "66666666-6666-4666-8666-666666666666"
ISS = "https://core.example.invalid"
AUD = "relaybrain-source"
CFG = "cfg-v11"


def _sample_forge_host(**over):
    doc = {
        "host": "forge.example.invalid",
        "port": 222,
        "schemes": ["ssh"],
        "ssh_host_key": "SHA256:" + "A" * 43,
        "allow_private_address": False,
        "require_credential": True,
        "provider_type": "forgejo",
        "api_base_url": None,
    }
    doc.update(over)
    return doc


def _sample_forge_cred(**over):
    doc = {
        "name": "forge/deploy-ro",
        "host": "forge.example.invalid",
        "port": 222,
        "allowed_url_prefixes": ["ssh://git@forge.example.invalid:222/Org"],
        "credential_scope": "repo",
        "provider_type": "forgejo",
        "org_name": None,
        "usable_by": [OWNER_ID],
        "audience_ceiling_groups": [GROUP_ID],
        "audience_ceiling_projects": [PROJ_ID],
    }
    doc.update(over)
    return doc


def _sample_repo(**over):
    doc = {
        "id": REPO_ID,
        "label": "Example Repo",
        "active": True,
        "enabled": True,
        "url": "ssh://git@forge.example.invalid:222/Org/Repo.git",
        "branch": "main",
        "interval_hours": 24,
        "quiet_window": None,
        "credential_ref": "forge/deploy-ro",
        "grants": [
            {
                "subject_type": "group",
                "subject_id": GROUP_ID,
                "operation": "read",
                "consent_ref": "attachment:" + OWNER_ID,
            }
        ],
        "owner_principal_id": OWNER_ID,
        "project_id": PROJ_ID,
        "registrant": OWNER_ID,
        "branch_mode": "auto",
        "extra_branches": [],
        "release_globs": [],
        "max_tracked_branches": 3,
    }
    doc.update(over)
    return doc


def _sign_snapshot(key, **extra):
    now = int(time.time())
    payload = {
        "schema_version": 2,
        "iss": ISS,
        "aud": AUD,
        "iat": now,
        "exp": now + 45,
        "generation": 7,
        "complete": True,
        "source_config_version": CFG,
        "actor_ref": "core-exporter",
        "accounts": [{"id": OWNER_ID, "assertion_sub": "sub-owner", "label": "Owner", "active": True}],
        "groups": [{"id": GROUP_ID, "assertion_grp": "grp-eng", "active": True}],
        "projects": [],
        "group_spaces": [],
        "personal_consents": [],
    }
    payload.update(extra)
    return jwt.encode(payload, key, algorithm="EdDSA", headers={"kid": "k1", "typ": "rb-lifecycle-snapshot+jwt"}).encode("utf-8")


class E1545Step5SnapshotAndSyncTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.keys = {"k1": self.key.public_key()}

    def test_verify_snapshot_validates_forge_hosts_and_credentials_strictly(self):
        raw = _sign_snapshot(
            self.key,
            forge_hosts=[_sample_forge_host()],
            forge_credentials=[_sample_forge_cred()],
            repositories=[_sample_repo()],
        )
        payload, _digest = rb_lifecycle.verify_snapshot(raw, self.keys, ISS, AUD, CFG)
        self.assertEqual(len(payload["forge_hosts"]), 1)
        self.assertEqual(len(payload["forge_credentials"]), 1)

        bad_hosts = [
            [_sample_forge_host(host="*.example.invalid")],
            [_sample_forge_host(schemes=[])],
            [_sample_forge_host(schemes=["ftp"])],
            [_sample_forge_host(port=0)],
            [_sample_forge_host(port=True)],
            [_sample_forge_host(provider_type="bitbucket")],
            [_sample_forge_host(api_base_url="ftp://forge.example.invalid/api")],
            [_sample_forge_host(), _sample_forge_host()],
            [{**_sample_forge_host(), "unexpected": 1}],
        ]
        for bad in bad_hosts:
            with self.subTest(bad_forge_hosts=bad):
                bad_raw = _sign_snapshot(self.key, forge_hosts=bad)
                # Core lifecycle verify_snapshot passes non-authority forge_hosts through (CM-2a);
                # CodeMap slice validation refuses malformed forge_hosts fail-closed.
                bad_payload, _ = rb_lifecycle.verify_snapshot(bad_raw, self.keys, ISS, AUD, CFG)
                with self.assertRaisesRegex(ValueError, "forge_hosts_malformed"):
                    rb_lifecycle.build_codemap_snapshot_slice(bad_payload, DEP_ID, {})

        bad_creds = [
            [_sample_forge_cred(name="bad/name")],
            [_sample_forge_cred(credential_scope="admin")],
            [_sample_forge_cred(audience_ceiling_groups=["not-a-uuid"])],
            [_sample_forge_cred(allowed_url_prefixes=["ftp://forge.example.invalid/x"])],
            [_sample_forge_cred(), _sample_forge_cred()],
            [{**_sample_forge_cred(), "extra": True}],
        ]
        for bad in bad_creds:
            with self.subTest(bad_forge_creds=bad):
                bad_raw = _sign_snapshot(self.key, forge_credentials=bad)
                bad_payload, _ = rb_lifecycle.verify_snapshot(bad_raw, self.keys, ISS, AUD, CFG)
                with self.assertRaisesRegex(ValueError, "forge_credentials_malformed"):
                    rb_lifecycle.build_codemap_snapshot_slice(bad_payload, DEP_ID, {})

    def test_build_codemap_snapshot_slice_normalizes_core_fields_and_scp_urls(self):
        payload = {
            "generation": 12,
            "forge_hosts": [
                _sample_forge_host(host="git.example.invalid", port=None, schemes=["ssh"], provider_type="gitea"),
            ],
            "forge_credentials": [_sample_forge_cred(host="git.example.invalid", port=None)],
            "repositories": [
                _sample_repo(url="git@git.example.invalid:Org/Repo.git"),
            ],
        }
        sliced = rb_lifecycle.build_codemap_snapshot_slice(payload, DEP_ID, {REPO_ID: COMP_ID})
        self.assertEqual(sliced["deployment_id"], DEP_ID)
        self.assertEqual(sliced["generation"], 12)
        self.assertEqual(sliced["forge_hosts"][0]["id"], "git.example.invalid")
        repo_out = sliced["repositories"][0]
        self.assertEqual(repo_out["compartment_id"], COMP_ID)
        self.assertEqual(repo_out["display_name"], "Example Repo")
        self.assertEqual(repo_out["provider_type"], "gitea")
        self.assertEqual(repo_out["group_ids"], [GROUP_ID])
        self.assertEqual(repo_out["state"], "active")

        with self.assertRaisesRegex(ValueError, "missing repository compartment_id"):
            rb_lifecycle.build_codemap_snapshot_slice(payload, DEP_ID, {})

    def test_singleton_deliver_syncs_codemap_via_file_and_uds_without_failing_on_codemap_outage(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap_file = Path(tmp) / "verified-snapshot.json"
            secret_path = Path(tmp) / "codemap_hmac.secret"
            secret_bytes = bytes(range(32))
            secret_path.write_text(
                codemap_client._b64u_encode(secret_bytes) + "\n",
                encoding="utf-8",
            )
            os.chmod(secret_path, 0o400)

            received_calls = []
            uds_fail = [True]

            def fake_transport(path, headers, body):
                received_calls.append((path, headers, copy.deepcopy(body)))
                if uds_fail[0]:
                    return 503, {"error": "CODEMAP_UNAVAILABLE", "message": "booting"}
                return 200, {"reconciled": True, "upserted": 1, "enqueued": 1, "disabled": 0}

            client = codemap_client.CodemapUdsClient(
                socket_path=str(Path(tmp) / "unused.sock"),
                deployment_id=DEP_ID,
                hmac_secret=secret_bytes,
                transport_fn=fake_transport,
            )

            class _FakeCur:
                def execute(self, *_args):
                    return None

                def fetchall(self):
                    return [(f"repo:{REPO_ID}", COMP_ID)]

                def close(self):
                    return None

            class _FakeConn:
                def transaction(self):
                    from contextlib import nullcontext
                    return nullcontext()

                def cursor(self):
                    return _FakeCur()

            syncer = codemap_sync.CodemapLifecycleSyncer(
                deployment_id=DEP_ID,
                uds_client=client,
                snapshot_file=str(snap_file),
            )
            cfg = SimpleNamespace(
                deployment=SimpleNamespace(id=DEP_ID, issuer=ISS, audience=AUD),
                public_keys=self.keys,
                config_version=CFG,
                admission=SimpleNamespace(
                    minimum_lifetime=30,
                    measured_renewal_seconds=15,
                    measured_apply_seconds=1,
                    skew_bound_seconds=1,
                    safety_margin_seconds=5,
                    sample_duration_seconds=150,
                ),
                renewal_seconds=10,
                standby=False,
                standby_poll_seconds=2.0,
                snapshot_file=str(Path(tmp) / "snapshot.jwt"),
                codemap=None,
            )
            singleton = rpl.Singleton(cfg, process_lease=False, codemap_syncer=syncer)
            raw = _sign_snapshot(
                self.key,
                forge_hosts=[_sample_forge_host()],
                forge_credentials=[_sample_forge_cred()],
                repositories=[_sample_repo()],
            )

            intake = SimpleNamespace(
                connection=_FakeConn(),
                receive=lambda _raw: {"generation": 7, "replayed": False},
            )
            # First delivery: UDS fails with 503, yet lifecycle delivery succeeds and writes snapshot_file!
            verdict1 = singleton._deliver(intake, raw)
            self.assertIsNone(verdict1)
            self.assertTrue(snap_file.exists())
            self.assertEqual(stat.S_IMODE(snap_file.stat().st_mode), 0o600)
            written = json.loads(snap_file.read_text(encoding="utf-8"))
            self.assertEqual(written["deployment_id"], DEP_ID)
            self.assertEqual(written["repositories"][0]["compartment_id"], COMP_ID)
            self.assertEqual(len(received_calls), 1)
            self.assertEqual(received_calls[0][0], "/internal/codemap/lifecycle-sync")

            # Second delivery while UDS is healthy: retries & caches digest once synced
            uds_fail[0] = False
            verdict2 = singleton._deliver(intake, raw)
            self.assertIsNone(verdict2)
            self.assertEqual(len(received_calls), 2)
            # Third delivery with identical digest skips duplicate UDS call
            verdict3 = singleton._deliver(intake, raw)
            self.assertIsNone(verdict3)
            self.assertEqual(len(received_calls), 2)

            # Removal generation omitting repositories triggers empty-repo sync to mark unregistered
            raw_empty = _sign_snapshot(self.key, generation=8)
            intake_gen8 = SimpleNamespace(
                connection=_FakeConn(),
                receive=lambda _raw: {"generation": 8, "replayed": False},
            )
            self.assertIsNone(singleton._deliver(intake_gen8, raw_empty))
            self.assertEqual(len(received_calls), 3)
            self.assertEqual(received_calls[2][2]["repositories"], [])


class V11DescriptorAndDefaultsTests(unittest.TestCase):
    def test_v11_descriptor_builder_has_33_categories_large_media_codemap_and_safe_0038_defaults(self):
        base_31 = list(declared_categories(["relaybrain:note"])) + [
            "kf:private", "kf:project", "kf:shared", "kf:source", "kf:public", "kf:group",
            "topic:general", "relayhall:task", "relayhall:report",
        ]
        while len(base_31) < 31:
            base_31.append(f"topic:extra-{len(base_31)}")
        self.assertEqual(len(base_31), 31)

        state = {"read_only": False, "digester": {"mode": "pinned"}, "codemap": {"enabled": True}}
        write_ep, ks = installer._build_knowledge_descriptor(
            state,
            base_endpoint="https://rb.example.invalid",
            api_cfg={"categories": base_31, "documents": {"ocr": True}},
        )
        self.assertEqual(write_ep, "https://rb.example.invalid/knowledge/write")
        self.assertEqual(len(ks["categories"]), 33)
        self.assertIn("relaybrain:large-media", ks["categories"])
        self.assertIn("relaybrain:codemap", ks["categories"])
        self.assertIn({"key": "codemap", "content": "code"}, ks["classes"])

        defaults = digestion_settings.default_settings()
        self.assertEqual(defaults["ocr"]["provider"], "tesseract")
        self.assertFalse(defaults["vision"]["enabled"])
        dig = ks["write"]["document"]["digestion"]
        self.assertFalse(dig["captions"])
        self.assertNotIn("ocrProvider", dig)
        self.assertNotIn("visionProvider", dig)

    def test_native_source_descriptor_includes_large_media_and_codemap(self):
        gov = SimpleNamespace(descriptor_write=lambda: {"protocol_version": 1, "kinds": ["note", "document"], "door_revision": 2})
        src = object.__new__(native.Source)
        src.categories = frozenset(declared_categories(["relaybrain:note"]))
        src.with_codemap = True
        src.repository = None
        src.drivers = ()
        src.notes_driver = None
        src.governor = gov
        src.document_erasure = False
        desc = src.descriptor()
        self.assertIn("relaybrain:large-media", desc["categories"])
        self.assertIn("relaybrain:codemap", desc["categories"])
        self.assertIn({"key": "codemap", "content": "code"}, desc["classes"])

    def test_e1544_condition_4b_negative_http_under_local_provider(self):
        for bad_url in (
            "http://public.example.com/v1",
            "http://198.51.100.10:8080/v1",
            "http://169.254.169.254/v1",
        ):
            for payload in (
                {"ocr": {"enabled": True, "provider": "local", "model": "m", "endpoint": bad_url}},
                {"vision": {"enabled": True, "provider": "local", "model": "m", "endpoint": bad_url}},
                {"transcription": {"enabled": True, "endpoint": bad_url}},
            ):
                with self.subTest(bad_url=bad_url, payload=payload):
                    with self.assertRaisesRegex(provider_config.Invalid, "loopback or private"):
                        digestion_settings.validate_settings(payload)

    def test_load_lifecycle_config_accepts_optional_codemap_block_and_render_lifecycle_unit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for fn, content in (
                ("ca.pem", "dummy-ca\n"),
                ("lc.pw", "secretpw\n"),
                ("pub.pem", Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("ascii")),
                ("hmac.sec", codemap_client._b64u_encode(bytes(range(32))) + "\n"),
            ):
                p = root / fn
                p.write_text(content, encoding="utf-8")
                os.chmod(p, 0o600)
            cfg_file = root / "lifecycle.json"
            cfg_file.write_text(
                json.dumps({
                    "schema_version": 1,
                    "deployment": {"id": DEP_ID, "issuer": ISS, "audience": AUD},
                    "database": {"host": "db.example.invalid", "hostaddr": "127.0.0.1", "dbname": "relaybrain", "sslrootcert_file": str(root / "ca.pem")},
                    "login": {"user": "relaybrain_lifecycle", "password_file": str(root / "lc.pw")},
                    "public_key_files": {"k1": str(root / "pub.pem")},
                    "config_version": CFG,
                    "admission": {
                        "minimum_lifetime": 45,
                        "measured_renewal_seconds": 15,
                        "measured_apply_seconds": 1,
                        "skew_bound_seconds": 2,
                        "safety_margin_seconds": 1,
                        "sample_duration_seconds": 150,
                    },
                    "snapshot_file": str(root / "snapshot.jwt"),
                    "renewal_seconds": 10,
                    "codemap": {
                        "enabled": True,
                        "guardian_socket": "/run/relaybrain-codemap/codemap-guardian.sock",
                        "expected_supervisor_uid": 1001,
                        "hmac_secret_file": str(root / "hmac.sec"),
                        "snapshot_file": "/run/relaybrain-codemap/verified-snapshot.json",
                    },
                }),
                encoding="utf-8",
            )
            os.chmod(cfg_file, 0o600)
            loaded = dc.load_lifecycle_config(str(cfg_file))
            self.assertIsNotNone(loaded.codemap)
            self.assertTrue(loaded.codemap["enabled"])
            self.assertEqual(loaded.codemap["snapshot_file"], "/run/relaybrain-codemap/verified-snapshot.json")

        repo_root = Path(__file__).resolve().parents[1]
        unit_on = installer.render_lifecycle_unit(
            str(repo_root),
            {"puid": 1001, "pgid": 1001, "venv": "/opt/rb-venv", "estate_root": "/var/lib/relaybrain", "codemap": {"enabled": True}},
            "/run/lifecycle/snapshot.jwt",
        ).decode("utf-8")
        self.assertIn("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", unit_on)
        self.assertIn("ReadWritePaths=/run/relaybrain-codemap", unit_on)


if __name__ == "__main__":
    unittest.main()
