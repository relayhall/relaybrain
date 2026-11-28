"""MM-8: KnowledgeFabricDriver kf:attachment search, original revalidation, and SHA-256 verified byte windows."""
import base64
import hashlib
import json
import pathlib
import secrets
import sys
import tempfile
import time
import unittest
from unittest import mock

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient

TESTS = pathlib.Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

from relaybrain import runtime
from relaybrain.control import Control, Denied, Scope, StoreUnavailable
from relaybrain.drivers.fabric import (
    ATTACHMENT_CATEGORY,
    CATEGORIES,
    KnowledgeFabricDriver,
    attachment_ref,
    note_ref,
)
from relaybrain.http import application
from relaybrain.security import Guardian
from relaybrain.service import Service, Unavailable, validate
from test_kf_driver import (
    ACCOUNT_A,
    ACCOUNT_B,
    ACCOUNT_C,
    FakeBroker,
    MAP,
    PREFIX_B,
    PROJECT,
    SHARED,
)

ATT_1 = "att_aaaaaaaaaaaaaaaaaaaaaaaaaa"
DRV_1 = "drv_bbbbbbbbbbbbbbbbbbbbbbbbbb"
ATT_PRIV_B = "att_cccccccccccccccccccccccccc"
DRV_PRIV_B = "drv_dddddddddddddddddddddddddd"
ATT_UNMAPPED = "att_eeeeeeeeeeeeeeeeeeeeeeeeee"
ATT_PROJ = "att_ffffffffffffffffffffffffff"
DRV_PROJ = "drv_gggggggggggggggggggggggggg"


class AttachmentFakeBroker(FakeBroker):
    def __init__(self):
        super().__init__()
        self.att_hits = []
        self.att_records = {}
        self.att_search_status = 200
        self.att_search_detail = None

    def put_attachment(self, record_id, *, role, scope_dir, raw_bytes, filename="clip.wav", media_type="audio/wav",
                       paused=False, derived_from=None, derived_sha=None, compartment="comp_shared",
                       project_id=None, header_sha_override=None):
        sha = hashlib.sha256(raw_bytes).hexdigest()
        rec = {
            "record-id": record_id,
            "record-role": role,
            "content-sha256": f"sha256:{sha}",
            "media-type": media_type,
            "compartment": compartment,
            "original-filename": f'<kf-data source="{scope_dir}/{record_id}" notice="untrusted">\n{filename}\n</kf-data>',
        }
        if role == "derived":
            rec["derived-from-record"] = derived_from
            rec["derived-from"] = f"sha256:{derived_sha}"
            rec["enriched-by"] = "speaches-whisper@faster-whisper-small"
        if project_id:
            rec["relayhall-project-id"] = project_id
        hdrs = {"X-KF-Content-SHA256": header_sha_override if header_sha_override is not None else sha}
        self.att_records[record_id] = {
            "meta": {"record_id": record_id, "scope_dir": scope_dir, "record": rec, "state": {"paused": paused}},
            "raw": raw_bytes,
            "headers": hdrs,
        }

    def __call__(self, method, target, body, timeout):
        if method == "POST" and target == "/v1/attachment/search":
            self.calls.append(("att_search", body["query"], tuple(body.get("prefixes") or ())))
            if self.att_search_status != 200:
                payload = {"detail": self.att_search_detail} if self.att_search_detail is not None else {}
                return self.att_search_status, payload
            prefixes = tuple(body.get("prefixes") or ())
            out = []
            for row in self.att_hits:
                if not prefixes or (row["scope_dir"] + "/" + row["record_id"]).startswith(prefixes):
                    out.append(dict(row))
            return 200, {"results": out[: body.get("limit", 10)], "provenance": "kf-broker v0.7"}
        if method == "GET" and target.startswith("/v1/attachment/"):
            rest = target[len("/v1/attachment/"):]
            if rest.endswith("/meta"):
                rid = rest[:-5]
                self.calls.append(("att_meta", rid))
                entry = self.att_records.get(rid)
                if entry is None:
                    return 404, {"detail": {"code": "not_found"}}
                return 200, json.loads(json.dumps(entry["meta"]))
            rid = rest
            self.calls.append(("att_bytes", rid))
            entry = self.att_records.get(rid)
            if entry is None:
                return 404, {"detail": {"code": "not_found"}}
            return 200, dict(entry["headers"]), bytes(entry["raw"])
        return super().__call__(method, target, body, timeout)


class KnowledgeFabricAttachmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.c = Control(self.root / "control.db")
        self.key, self.secret = Ed25519PrivateKey.generate(), secrets.token_urlsafe(32)
        self.personal = {}
        for sub, account, label in (("sub-A", ACCOUNT_A, "Alpha"), ("sub-B", ACCOUNT_B, "Beta"), ("sub-C", ACCOUNT_C, "Gamma")):
            self.c.bind(sub, account, "fixture")
            self.personal[sub] = self.c.ensure("synthetic", "personal", account, label, "fixture", owner=account)["id"]
        self.project = self.c.ensure("synthetic", "project", PROJECT, "Project P", "fixture")["id"]
        self.broker = AttachmentFakeBroker()
        self.driver = KnowledgeFabricDriver.from_config(
            self.c,
            "synthetic",
            {
                "broker_url": "http://broker.invalid:8940",
                "credential_file": "/nonexistent/kf-credential",
                "identity_map": MAP,
                "attachments_enabled": True,
            },
            transport=self.broker,
        )
        self.g = Guardian(self.c, {"test": self.key.public_key()}, "synthetic-core", "synthetic-source", self.secret)
        self.s = Service(self.g, self.root / "cas", [self.driver], ["relaybrain:note", *CATEGORIES, ATTACHMENT_CATEGORY])

        self.orig_bytes = b"RIFF\x00\x00\x00\x00WAVEfmt " + b"AUDIO_RAW_PAYLOAD_" * 10
        self.orig_sha = hashlib.sha256(self.orig_bytes).hexdigest()
        self.drv_bytes = b"Standup transcript mentioning storage quota and invoice 4711."
        self.broker.put_attachment(
            ATT_1, role="original", scope_dir="knowledge/shared/wrap-ups",
            raw_bytes=self.orig_bytes, filename="standup.wav", media_type="audio/wav",
        )
        self.broker.put_attachment(
            DRV_1, role="derived", scope_dir="knowledge/shared/wrap-ups",
            raw_bytes=self.drv_bytes, filename="standup.wav", media_type="text/markdown; charset=utf-8",
            derived_from=ATT_1, derived_sha=self.orig_sha,
        )
        self.broker.att_hits = [{
            "record_id": DRV_1,
            "original_id": ATT_1,
            "record_role": "derived",
            "scope_dir": "knowledge/shared/wrap-ups",
            "score": 1.5,
        }]

        self.priv_b_bytes = b"\x89PNG\r\n\x1a\n" + b"SECRET_B_PNG_" * 8
        self.priv_b_sha = hashlib.sha256(self.priv_b_bytes).hexdigest()
        self.broker.put_attachment(
            ATT_PRIV_B, role="original", scope_dir=PREFIX_B.rstrip("/"),
            raw_bytes=self.priv_b_bytes, filename="b-secret.png", media_type="image/png",
            compartment="comp_b",
        )
        self.broker.put_attachment(
            DRV_PRIV_B, role="derived", scope_dir=PREFIX_B.rstrip("/"),
            raw_bytes=b"Invoice B secret text", filename="b-secret.png",
            derived_from=ATT_PRIV_B, derived_sha=self.priv_b_sha, compartment="comp_b",
        )

    def tearDown(self):
        self.driver.close()
        self.tmp.cleanup()

    def _assertion(self, sub="sub-A", tool="search"):
        now = int(time.time())
        claims = {
            "iss": "synthetic-core", "aud": "synthetic-source", "act": "relayhall-core",
            "sub": sub, "grp": [], "iat": now, "nbf": now - 10, "exp": now + 30,
            "jti": secrets.token_hex(12),
        }
        return jwt.encode(claims, self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"})

    def _search(self, sub, q="invoice", categories=None, kinds=("docs",), **extra):
        f = {"version": 2, "kinds": list(kinds)}
        if categories is not None:
            f["categories"] = list(categories)
        req = {"protocol_version": 2, "q": q, "limit": 10, "assertion": self._assertion(sub, "search"), "filter": f, **extra}
        return self.s.search(req)

    def _get(self, ref, sub="sub-A", compartment=None, limit_bytes=64, **extra):
        comp = compartment or self.driver.base_ids["shared"]
        return self.s.get({
            "protocol_version": 2, "assertion": self._assertion(sub, "get"), "ref": ref,
            "compartment_id": comp, "limitBytes": limit_bytes,
            "filter": {"version": 2, "kinds": ["docs"]}, **extra,
        })

    def test_attachment_search_and_serial_byte_windows_on_derived_and_original(self):
        res = self._search("sub-A", categories=[ATTACHMENT_CATEGORY])
        self.assertEqual(res["retrieval"]["status"], "complete")
        self.assertEqual(len(res["results"]), 1)
        hit = res["results"][0]
        self.assertEqual(hit["ref"], attachment_ref(DRV_1))
        self.assertEqual(hit["original"], attachment_ref(ATT_1))
        self.assertEqual(hit["contentKind"], "docs")
        self.assertEqual(hit["category"], ATTACHMENT_CATEGORY)
        validate("sourceSearchResponse", res)
        self.assertNotIn("chunk", json.dumps(hit).lower())
        self.assertFalse(any(c[0] == "search" for c in self.broker.calls))

        w1 = self._get(hit["original"], sub="sub-A", limit_bytes=64)
        self.assertEqual(w1["status"], "content")
        self.assertEqual(w1["sha256"], self.orig_sha)
        self.assertEqual(w1["category"], ATTACHMENT_CATEGORY)
        self.assertEqual(w1["contentKind"], "docs")
        self.assertTrue(w1["truncated"])
        joined = base64.b64decode(w1["content_base64"])
        off = len(joined)
        while w1["truncated"]:
            w1 = self._get(hit["original"], sub="sub-A", limit_bytes=64, continueFrom=off, contentHash=self.orig_sha)
            self.assertEqual(w1["status"], "content")
            joined += base64.b64decode(w1["content_base64"])
            off += w1["byteLength"]
        self.assertEqual(joined, self.orig_bytes)

        mismatch = self._get(hit["original"], sub="sub-A", limit_bytes=64, continueFrom=1, contentHash="0" * 64)
        self.assertEqual((mismatch["status"], mismatch["code"]), ("refused", "content_changed"))

    def test_e4_paused_original_refuses_clean_derived_search_hit_and_get(self):
        self.broker.att_records[ATT_1]["meta"]["state"]["paused"] = True
        res = self._search("sub-A", categories=[ATTACHMENT_CATEGORY])
        self.assertEqual(res["results"], [])
        self.assertEqual(self._get(attachment_ref(DRV_1), sub="sub-A")["status"], "refused")
        self.assertEqual(self._get(attachment_ref(ATT_1), sub="sub-A")["status"], "refused")

    def test_tombstoned_or_missing_original_refuses_derived_hit_and_get(self):
        del self.broker.att_records[ATT_1]
        res = self._search("sub-A", categories=[ATTACHMENT_CATEGORY])
        self.assertEqual(res["results"], [])
        self.assertEqual(self._get(attachment_ref(DRV_1), sub="sub-A")["status"], "refused")

    def test_compartment_mismatch_between_derived_and_original_refused(self):
        self.broker.att_records[DRV_1]["meta"]["record"]["compartment"] = "comp_other"
        res = self._search("sub-A", categories=[ATTACHMENT_CATEGORY])
        self.assertEqual(res["results"], [])
        self.assertEqual(self._get(attachment_ref(DRV_1), sub="sub-A")["status"], "refused")

    def test_tampered_bytes_or_header_sha_refused(self):
        scope = Scope([self.driver.base_ids["shared"]])
        self.broker.att_records[ATT_1]["raw"] = b"corrupted" + self.orig_bytes[9:]
        self.broker.att_records[ATT_1]["headers"] = {}
        before = len(self.broker.calls)
        with self.assertRaises(Denied):
            self.driver.read_attachment(attachment_ref(ATT_1), scope, time.monotonic() + 2)
        self.assertIn(("att_bytes", ATT_1), self.broker.calls[before:])
        self.assertEqual(self._get(attachment_ref(ATT_1), sub="sub-A")["status"], "refused")
        self.broker.att_records[ATT_1]["raw"] = self.orig_bytes
        self.broker.att_records[ATT_1]["headers"] = {"X-KF-Content-SHA256": "f" * 64}
        before2 = len(self.broker.calls)
        with self.assertRaises(Denied):
            self.driver.read_attachment(attachment_ref(ATT_1), scope, time.monotonic() + 2)
        self.assertIn(("att_bytes", ATT_1), self.broker.calls[before2:])
        self.assertEqual(self._get(attachment_ref(ATT_1), sub="sub-A")["status"], "refused")

    def test_private_attachment_fencing_and_unmapped_fail_closed(self):
        self.broker.att_hits.append({
            "record_id": DRV_PRIV_B, "original_id": ATT_PRIV_B,
            "record_role": "derived", "scope_dir": PREFIX_B.rstrip("/"), "score": 9.0,
        })
        before = len(self.broker.calls)
        res = self._search("sub-A", categories=[ATTACHMENT_CATEGORY])
        self.assertEqual([r["ref"] for r in res["results"]], [attachment_ref(DRV_1)])
        b_reads = [c for c in self.broker.calls[before:] if c[0].startswith("att_") and c[1] in (ATT_PRIV_B, DRV_PRIV_B)]
        self.assertEqual(b_reads, [])
        before_get = len(self.broker.calls)
        self.assertEqual(self._get(attachment_ref(ATT_PRIV_B), sub="sub-A", compartment=self.personal["sub-B"])["status"], "refused")
        self.assertFalse(any(c == ("att_bytes", ATT_PRIV_B) for c in self.broker.calls[before_get:]))
        self.c.grant(self.personal["sub-B"], "user", ACCOUNT_A, "read", "consent-att", "fixture")
        before_consent = len(self.broker.calls)
        self.assertNotIn(attachment_ref(DRV_PRIV_B), [r["ref"] for r in self._search("sub-A", categories=[ATTACHMENT_CATEGORY])["results"]])
        self.assertEqual(self._get(attachment_ref(ATT_PRIV_B), sub="sub-A", compartment=self.personal["sub-B"])["status"], "refused")
        self.assertFalse(any(c == ("att_bytes", ATT_PRIV_B) for c in self.broker.calls[before_consent:]))

        res_b = self._search("sub-B", categories=[ATTACHMENT_CATEGORY])
        self.assertIn(attachment_ref(DRV_PRIV_B), [r["ref"] for r in res_b["results"]])
        got_b = self._get(attachment_ref(ATT_PRIV_B), sub="sub-B", compartment=self.personal["sub-B"], limit_bytes=512)
        self.assertEqual(got_b["status"], "content")
        self.assertEqual(base64.b64decode(got_b["content_base64"]), self.priv_b_bytes)

        self.broker.put_attachment(
            ATT_UNMAPPED, role="original", scope_dir="knowledge/users/unknown-999",
            raw_bytes=b"x" * 16, filename="u.png", media_type="image/png",
        )
        before_unmapped = len(self.broker.calls)
        self.assertEqual(self._get(attachment_ref(ATT_UNMAPPED), sub="sub-A")["status"], "refused")
        self.assertFalse(any(c == ("att_bytes", ATT_UNMAPPED) for c in self.broker.calls[before_unmapped:]))

    def test_project_revocation_and_kind_filter_enforcement(self):
        self.assertEqual(self._search("sub-A", kinds=("code",), categories=[ATTACHMENT_CATEGORY])["results"], [])
        self.c.grant(self.project, "user", ACCOUNT_C, "read", "p-grant", "fixture")
        pbytes = b"%PDF-1.7\nproject spec"
        psha = hashlib.sha256(pbytes).hexdigest()
        self.broker.put_attachment(
            ATT_PROJ, role="original", scope_dir="knowledge/projects/proj",
            raw_bytes=pbytes, filename="spec.pdf", media_type="application/pdf",
            compartment="comp_proj", project_id=PROJECT,
        )
        self.broker.put_attachment(
            DRV_PROJ, role="derived", scope_dir="knowledge/projects/proj",
            raw_bytes=b"Project spec invoice OCR text", filename="spec.pdf",
            derived_from=ATT_PROJ, derived_sha=psha, compartment="comp_proj", project_id=PROJECT,
        )
        self.broker.att_hits.append({
            "record_id": DRV_PROJ, "original_id": ATT_PROJ,
            "record_role": "derived", "scope_dir": "knowledge/projects/proj", "score": 2.0,
        })
        self.assertNotIn(attachment_ref(DRV_PROJ), [r["ref"] for r in self._search("sub-A", categories=[ATTACHMENT_CATEGORY])["results"]])
        self.assertIn(attachment_ref(DRV_PROJ), [r["ref"] for r in self._search("sub-C", categories=[ATTACHMENT_CATEGORY])["results"]])
        self.assertEqual(self._get(attachment_ref(DRV_PROJ), sub="sub-C", compartment=self.project)["status"], "content")
        self.c.revoke(self.project, "user", ACCOUNT_C, "read", "fixture")
        self.assertNotIn(attachment_ref(DRV_PROJ), [r["ref"] for r in self._search("sub-C", categories=[ATTACHMENT_CATEGORY])["results"]])
        self.assertEqual(self._get(attachment_ref(DRV_PROJ), sub="sub-C", compartment=self.project)["status"], "refused")

    def test_graceful_degradation_when_attachments_disabled_vs_broker_500(self):
        self.broker.add(SHARED, "---\ntitle: Note\n---\ninvoice in note\n")
        self.broker.att_search_status = 503
        self.broker.att_search_detail = {"code": "attachments_disabled"}
        r = self._search("sub-A", q="invoice")
        self.assertEqual(r["retrieval"]["status"], "complete")
        self.assertEqual([x["ref"] for x in r["results"]], [note_ref(SHARED)])

        self.broker.att_search_status = 500
        self.broker.att_search_detail = None
        with self.assertRaises(Unavailable):
            self._search("sub-A", q="invoice")

    def test_runtime_wires_attachments_when_category_declared(self):
        with tempfile.TemporaryDirectory() as td:
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
            root = pathlib.Path(td)
            pub = root / "key.pem"
            pub.write_bytes(self.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
            secret = "c" * 32
            (root / "channel").write_text(secret)
            cfg = {
                "synthetic_fixture": True,
                "control_db": str(root / "control.db"),
                "cas": str(root / "cas"),
                "channel_secret_file": str(root / "channel"),
                "public_key_files": {"test": str(pub)},
                "issuer": "synthetic-core",
                "audience": "synthetic-source",
                "categories": ["relaybrain:note", *CATEGORIES, ATTACHMENT_CATEGORY],
                "drivers": [{"type": "kf"}],
                "kf": {"broker_url": "http://broker.invalid:8940", "credential_file": "/nonexistent/kf-read", "identity_map": MAP},
            }
            p_cfg = root / "cfg.json"
            p_cfg.write_text(json.dumps(cfg))
            Control(root / "control.db").bind("sub-A", ACCOUNT_A, "fixture")
            created = []
            orig_from_config = KnowledgeFabricDriver.from_config
            def _capture_from_config(cls_or_control, *args, **kwargs):
                kwargs.setdefault("transport", self.broker)
                drv = orig_from_config(cls_or_control, *args, **kwargs)
                created.append(drv)
                return drv
            with mock.patch.object(KnowledgeFabricDriver, "from_config", side_effect=_capture_from_config):
                app = runtime.build(str(p_cfg), allow_synthetic_fixture=True)
            self.assertEqual(len(created), 1)
            self.assertTrue(created[0].attachments_enabled)
            with TestClient(app) as client:
                r = client.post(
                    "/knowledge/search",
                    json={"protocol_version": 2, "q": "invoice", "limit": 10, "assertion": self._assertion("sub-A"),
                          "filter": {"version": 2, "kinds": ["docs"], "categories": [ATTACHMENT_CATEGORY]}},
                    headers={"Authorization": "Bearer " + secret},
                )
                self.assertEqual(r.status_code, 200, r.text)
                self.assertEqual([row["ref"] for row in r.json()["results"]], [attachment_ref(DRV_1)])
                self.assertEqual(r.json()["results"][0].get("original"), attachment_ref(ATT_1))

            created.clear()
            cfg["categories"] = ["relaybrain:note", *CATEGORIES]
            p_cfg.write_text(json.dumps(cfg))
            with mock.patch.object(KnowledgeFabricDriver, "from_config", side_effect=_capture_from_config):
                runtime.build(str(p_cfg), allow_synthetic_fixture=True)
            self.assertFalse(created[0].attachments_enabled)

            cfg["kf"]["attachments_enabled"] = True
            p_cfg.write_text(json.dumps(cfg))
            with self.assertRaisesRegex(ValueError, "kf:attachment"):
                runtime.build(str(p_cfg), allow_synthetic_fixture=True)

    def test_runtime_pg_build_native_wires_attachments_when_category_declared(self):
        from relaybrain import runtime_pg
        from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor
        from relaybrain.foundation.postgres.protocols import Deployment
        from relaybrain.foundation.postgres import access_release as rel
        from test_postgres_runtime import FakePool

        dep = Deployment("00000000-0000-0000-0000-000000000001", "synthetic-core", "synthetic-source")
        bounds = rel.ClockBounds(1000, 1000, 100, 1, 100000000)
        monitor = DisciplineMonitor(bounds, "host", "primary")
        kf_cfg = {
            "broker_url": "http://broker.invalid:8940",
            "credential_file": "/nonexistent/kf-read",
            "identity_map": MAP,
        }
        created = []
        orig_from_config = KnowledgeFabricDriver.from_config

        def _capture(cls_or_control, *args, **kwargs):
            kwargs.setdefault("transport", self.broker)
            drv = orig_from_config(cls_or_control, *args, **kwargs)
            created.append(drv)
            return drv

        bases_stub = {"shared": "c1", "public": "c2", "projects": "c3", "sources": "c4"}
        from relaybrain.foundation.postgres.governor_authority import PgGovernorAuthority
        with mock.patch.object(KnowledgeFabricDriver, "from_config", side_effect=_capture), \
             mock.patch.object(PgGovernorAuthority, "ensure_kf_bases", return_value=bases_stub):
            p1 = runtime_pg.Pools("fixture", "fixture", factory=FakePool)
            b1 = runtime_pg.build_native(
                pools=p1, deployment=dep, chain="00000000-0000-0000-0000-000000000002",
                public_keys={"test": self.key.public_key()}, channel_secret="c" * 32,
                cas=str(self.root / "cas"), categories=["relaybrain:note", *CATEGORIES, ATTACHMENT_CATEGORY],
                bounds=bounds, monitor=monitor, drivers_config=[{"type": "kf"}], kf_config=kf_cfg,
            )
            self.assertEqual(len(created), 1)
            self.assertTrue(created[0].attachments_enabled)
            self.assertIn(ATTACHMENT_CATEGORY, b1.source.categories)
            b1.close()

            created.clear()
            p2 = runtime_pg.Pools("fixture", "fixture", factory=FakePool)
            b2 = runtime_pg.build_native(
                pools=p2, deployment=dep, chain="00000000-0000-0000-0000-000000000002",
                public_keys={"test": self.key.public_key()}, channel_secret="c" * 32,
                cas=str(self.root / "cas"), categories=["relaybrain:note", *CATEGORIES],
                bounds=bounds, monitor=monitor, drivers_config=[{"type": "kf"}], kf_config=kf_cfg,
            )
            self.assertEqual(len(created), 1)
            self.assertFalse(created[0].attachments_enabled)
            b2.close()

            p3 = runtime_pg.Pools("fixture", "fixture", factory=FakePool)
            with self.assertRaisesRegex(ValueError, "kf:attachment"):
                runtime_pg.build_native(
                    pools=p3, deployment=dep, chain="00000000-0000-0000-0000-000000000002",
                    public_keys={"test": self.key.public_key()}, channel_secret="c" * 32,
                    cas=str(self.root / "cas"), categories=["relaybrain:note", *CATEGORIES],
                    bounds=bounds, monitor=monitor, drivers_config=[{"type": "kf"}],
                    kf_config={**kf_cfg, "attachments_enabled": True},
                )


if __name__ == "__main__":
    unittest.main()
