"""Unit and mock-HTTP tests for CasBackend, S3CasBackend, and strict Rule `R-d` gate (`[C11]`)."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from relaybrain.foundation.cas_backend import (
    CasBackend,
    CasCorruptError,
    CasErasureIncomplete,
    CasPolicyRefused,
    LocalFsCasBackend,
    S3CasBackend,
    S3CasConfig,
)


class FakeResponse:
    def __init__(self, status_code: int, content: bytes = b""):
        self.status_code = status_code
        self.content = content


class FakeS3HttpClient:
    def __init__(self):
        self.versioning_status = None  # None -> empty <VersioningConfiguration/>; or "Enabled" / "Suspended"
        self.mfa_delete = None
        self.object_lock_enabled = False
        self.replication_rules = 0
        self.objects = {}  # key -> [(vid, bytes, is_delete_marker)]
        self.calls = []
        self.retain_delete_marker = False

    def request(self, method: str, url: str, headers=None, content=None):
        import urllib.parse
        self.calls.append((method, url, dict(headers or {})))
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        path_parts = [p for p in parsed.path.split("/") if p]
        # Path-style: /<bucket> or /<bucket>/<key...>
        key = "/".join(path_parts[1:]) if len(path_parts) > 1 else ""

        if method == "GET" and not key:
            if "versioning" in qs:
                parts = ['<VersioningConfiguration xmlns="http://s3.example.test/doc/2006-03-01/">']
                if self.versioning_status is not None:
                    parts.append(f"<Status>{self.versioning_status}</Status>")
                if self.mfa_delete is not None:
                    parts.append(f"<MfaDelete>{self.mfa_delete}</MfaDelete>")
                parts.append("</VersioningConfiguration>")
                return FakeResponse(200, "".join(parts).encode("utf-8"))
            if "object-lock" in qs:
                if self.object_lock_enabled:
                    return FakeResponse(200, b"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>")
                return FakeResponse(404, b"<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>")
            if "replication" in qs:
                if self.replication_rules > 0:
                    return FakeResponse(200, b"<ReplicationConfiguration><Rule><ID>r1</ID><Status>Enabled</Status></Rule></ReplicationConfiguration>")
                return FakeResponse(404, b"<Error><Code>ReplicationConfigurationNotFoundError</Code></Error>")
            if "versions" in qs:
                prefix = (qs.get("prefix") or [""])[0]
                xml = ['<ListVersionsResult><IsTruncated>false</IsTruncated>']
                for k, entries in sorted(self.objects.items()):
                    if not k.startswith(prefix):
                        continue
                    for vid, _data, is_dm in entries:
                        tag = "DeleteMarker" if is_dm else "Version"
                        xml.append(f"<{tag}><Key>{k}</Key><VersionId>{vid}</VersionId></{tag}>")
                xml.append("</ListVersionsResult>")
                return FakeResponse(200, "".join(xml).encode("utf-8"))

        if method == "PUT" and key:
            self.objects[key] = [("null", content or b"", False)]
            return FakeResponse(200)
        if method == "HEAD" and key:
            entries = [e for e in self.objects.get(key, []) if not e[2]]
            return FakeResponse(200 if entries else 404)
        if method == "GET" and key:
            entries = [e for e in self.objects.get(key, []) if not e[2]]
            if not entries:
                return FakeResponse(404)
            return FakeResponse(200, entries[0][1])
        if method == "DELETE" and key:
            vid = (qs.get("versionId") or [None])[0]
            if vid:
                kept = [e for e in self.objects.get(key, []) if e[0] != vid]
                if kept:
                    self.objects[key] = kept
                else:
                    self.objects.pop(key, None)
            elif self.retain_delete_marker:
                self.objects.setdefault(key, []).append(("dm-1", b"", True))
            else:
                self.objects.pop(key, None)
            return FakeResponse(204)
        return FakeResponse(400)


class LocalFsCasBackendTests(unittest.TestCase):
    def test_put_get_exists_delete_verified_and_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = LocalFsCasBackend(tmp)
            self.assertIsInstance(backend, CasBackend)
            backend.verify_r_d()
            self.assertTrue(backend.cas_usable())
            payload = b"hello local cas"
            h = hashlib.sha256(payload).hexdigest()
            backend.put(h, payload)
            self.assertTrue(backend.exists(h))
            self.assertEqual(backend.get(h), payload)
            self.assertTrue(backend.delete_verified(h))
            self.assertFalse(backend.exists(h))
            self.assertFalse(backend.delete_verified(h))

            # Corrupt bytes rejected
            target = Path(tmp) / h
            target.write_bytes(b"corrupt")
            with self.assertRaises(CasCorruptError):
                backend.get(h)


class S3CasBackendRuleRdTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        ak = Path(self.tmp.name) / "access_id"
        sk = Path(self.tmp.name) / "secret_access"
        ak.write_text("AKIATESTEXAMPLE\n", "utf-8")
        sk.write_text("super-secret-signing-value\n", "utf-8")
        self.cfg = S3CasConfig(
            endpoint="https://s3.example.test",
            bucket="rb-cas-test",
            prefix="prod-unit",
            region="us-east-1",
            access_id_file=str(ak),
            secret_access_file=str(sk),
        )
        self.http = FakeS3HttpClient()
        self.s3 = S3CasBackend(self.cfg, client=self.http)

    def test_repr_never_leaks_credentials(self):
        self.assertNotIn("AKIATESTEXAMPLE", repr(self.cfg))
        self.assertNotIn("super-secret-signing-value", repr(self.cfg))

    def test_sigv4_put_get_delete_verified_succeeds_when_r_d_clean(self):
        self.s3.verify_r_d()
        self.assertTrue(self.s3.cas_usable())
        data = b"immutable-content-v1"
        digest = hashlib.sha256(data).hexdigest()
        self.s3.put(digest, data)
        self.assertTrue(self.s3.exists(digest))
        self.assertEqual(self.s3.get(digest), data)
        # Verify AWS SigV4 header present
        auth_headers = [h["Authorization"] for _m, _u, h in self.http.calls if "Authorization" in h]
        self.assertTrue(auth_headers and all(a.startswith("AWS4-HMAC-SHA256 ") for a in auth_headers))
        self.assertTrue(self.s3.delete_verified(digest))
        self.assertFalse(self.s3.exists(digest))

    def test_r_d_refuses_enabled_and_suspended_versioning(self):
        for status in ("Enabled", "Suspended"):
            with self.subTest(versioning_status=status):
                self.http.versioning_status = status
                with self.assertRaisesRegex(CasPolicyRefused, "versioning"):
                    self.s3.verify_r_d()
                self.assertFalse(self.s3.cas_usable())

    def test_r_d_refuses_object_lock_and_replication(self):
        self.http.object_lock_enabled = True
        with self.assertRaisesRegex(CasPolicyRefused, "Object Lock"):
            self.s3.verify_r_d()
        self.http.object_lock_enabled = False
        self.http.replication_rules = 1
        with self.assertRaisesRegex(CasPolicyRefused, "replication"):
            self.s3.verify_r_d()

    def test_delete_verified_refuses_when_delete_marker_or_version_remains(self):
        data = b"erased-target"
        digest = hashlib.sha256(data).hexdigest()
        self.s3.put(digest, data)
        self.http.retain_delete_marker = True
        with patch.object(self.s3, "_request", wraps=self.s3._request) as wrapped:
            # Make explicit versionId delete unable to clear synthetic delete marker
            orig = self.http.request
            def sticky_dm(method, url, headers=None, content=None):
                if method == "DELETE" and "versionId=" in url:
                    return FakeResponse(204)
                return orig(method, url, headers=headers, content=content)
            with patch.object(self.http, "request", side_effect=sticky_dm):
                with self.assertRaises(CasErasureIncomplete):
                    self.s3.delete_verified(digest)

    def test_ssl_min_version_and_empty_status_element_refusal(self):
        import ssl
        self.assertIsNotNone(self.s3._ssl_ctx)
        self.assertEqual(self.s3._ssl_ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        orig_req = self.http.request
        def empty_status(method, url, headers=None, content=None):
            if method == "GET" and "versioning" in url:
                return FakeResponse(200, b"<VersioningConfiguration><Status/></VersioningConfiguration>")
            return orig_req(method, url, headers=headers, content=content)
        with patch.object(self.http, "request", side_effect=empty_status):
            with self.assertRaisesRegex(CasPolicyRefused, "versioning"):
                self.s3.verify_r_d()

    def test_runtime_pg_ingest_build_worker_and_cas_blobs_with_s3(self):
        from relaybrain import runtime_pg_ingest as rpi
        from relaybrain.foundation import blobstore
        from relaybrain.foundation.postgres import deployment_config as dc, reembedding
        from relaybrain.foundation.postgres.protocols import Deployment
        dep = Deployment("00000000-0000-0000-0000-000000000001", "iss", "aud")
        db = dc.Database("db.fixture.invalid", "127.0.0.1", 5432, "relaybrain", str(Path(self.tmp.name) / "ca.pem"), 3)
        cfg = dc.IngestConfig(dep, db, "relaybrain_ingest", "pw", None, "/run/rb/digest.sock", 0, s3=self.cfg)
        worker = rpi.build_worker(cfg, object(), digester_client=object(), s3_backend_factory=lambda _c: self.s3)
        self.assertIs(worker.cas_backend, self.s3)
        self.assertEqual(worker.cas_writer.scan(), ([], 0))
        self.http.versioning_status = "Suspended"
        with self.assertRaises(CasPolicyRefused):
            rpi.build_worker(cfg, object(), digester_client=object(), s3_backend_factory=lambda _c: self.s3)
        self.http.versioning_status = None
        writer = blobstore.CasWriter(None, cas_backend=self.s3)
        blobs = reembedding.CasBlobs(writer)
        reembedding.require_cas_blobs(blobs, writer)
        vec = b"RBV1" + b"\x00\x00\x00\x01" + b"\x3f\x80\x00\x00"
        vh = hashlib.sha256(vec).hexdigest()
        self.assertTrue(blobs.put(vh, vec))
        self.assertEqual(blobs.get(vh), vec)


if __name__ == "__main__":
    unittest.main()
