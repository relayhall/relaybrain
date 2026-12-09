"""Slice DD-2 unit, HTTP adapter, Guardian, Governor, and read-plane tests [35c67cdf]."""
import base64
import concurrent.futures
import datetime
import hashlib
import io
import json
import os
import pathlib
import re
import secrets
import shutil
import struct
import tempfile
import threading
import time
import unittest
import uuid
import zipfile
from contextlib import contextmanager
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient

from relaybrain import control, governor, governor_native, http, security, service
from relaybrain.foundation import blobstore
from relaybrain.foundation.postgres import access_encoding as enc
from relaybrain.foundation.postgres import access_release as rel
from relaybrain.foundation.postgres import final_access as fa
from relaybrain.foundation.postgres import native as pg_native
from relaybrain.foundation.postgres.channel_samples import ChannelSamples
from relaybrain.foundation.postgres.protocols import Deployment, PrefilterScope, VerifiedClaims
from support import governor_fixture as gf

ROOT = pathlib.Path(__file__).resolve().parents[1]
GOV_DEPLOY = ROOT / "deployment" / "governor"


def _b64json(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _make_png(width: int = 16, height: int = 16) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + ihdr + b"\x00\x00\x00\x00"


def _make_docx(text: str = "Hello governed document world.", extra_files: dict | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        )
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            f"<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>",
        )
        for name, data in (extra_files or {}).items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_pdf(text: str = "Sample PDF page text", pages: int = 2, extra_body: bytes = b"") -> bytes:
    page_objs = b"\n".join(f"{i + 3} 0 obj << /Type /Page /Parent 2 0 R >> endobj".encode() for i in range(pages))
    stream = f"BT ({text}) Tj ET".encode("utf-8") if text else b""
    return (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        + f"2 0 obj << /Type /Pages /Count {pages} >> endobj\n".encode()
        + page_objs
        + b"\n"
        + f"{pages + 3} 0 obj << /Length {len(stream)} >> stream\n".encode()
        + stream
        + b"\nendstream endobj\n"
        + extra_body
        + b"\n%%EOF\n"
    )


def fixture_digester(path, media_type):
    """TEST-ONLY stand-in for the DD-3 digester seam (`Governor.digester`): it parses nothing hostile and claims
    nothing about active content; every result says it is a fixture. Production has no digester until DD-3, so
    every binary type is refused there (review round 1, blocker 3)."""
    data = pathlib.Path(path).read_bytes()
    pages = dimensions = None
    sample = ""
    if media_type == "application/pdf":
        pages = len(re.findall(rb"/Type\s*/Page\b", data)) or 1
        sample = " ".join(m.group(1).decode("utf-8", "replace") for m in re.finditer(rb"\(([^()]{1,4096})\)", data))
    elif media_type == "image/png":
        w, h = struct.unpack(">II", data[16:24])
        dimensions = {"width": w, "height": h}
    result = "fixture digester (test only)"
    return {
        "pages": pages,
        "dimensions": dimensions,
        "sample_unfenced": sample,
        "scan": [{"check": check, "result": result} for check in governor.DOC_PROBE_CHECKS],
    }


# Reviewer round-1 hostile samples (blocker 3): each was accepted with "clean"/"ok" by the removed in-process probe.
HOSTILE_PDF_HEX_ESCAPED_JS = (
    b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >> endobj\n"
    b"2 0 obj << /Type /Pages /Kids [] /Count 1 >> endobj\n"
    b"3 0 obj << /S /Java#53cript /J#53 (app.alert\\(1\\)) >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n")


def hostile_pdf_js_in_object_stream() -> bytes:
    import zlib
    comp = zlib.compress(b"3 0 obj << /S /JavaScript /JS (app.alert\\(1\\)) >> endobj")
    return (b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >> endobj\n"
            + b"2 0 obj << /Type /Pages /Kids [] /Count 1 >> endobj\n"
            + b"4 0 obj << /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length " + str(len(comp)).encode()
            + b" >>\nstream\n"
            + comp + b"\nendstream\nendobj\ntrailer << /Root 1 0 R >>\n%%EOF\n")


def hostile_webp_268_megapixels() -> bytes:
    w = h = 16384
    vp8x = b"VP8X" + struct.pack("<I", 10) + b"\x00\x00\x00\x00" + (w - 1).to_bytes(3, "little") + (h - 1).to_bytes(3, "little")
    return b"RIFF" + struct.pack("<I", 4 + len(vp8x)) + b"WEBP" + vp8x


class FakePgDocumentStore:
    """In-memory PostgreSQL store double that mirrors NativeStore's document & note operations for unit tests."""

    def __init__(self, control_obj, deployment, cas_root, store_cids):
        self.control = control_obj
        self.deployment = deployment
        self.store_deployment = str(uuid.uuid4())
        self.cas_root = pathlib.Path(cas_root)
        self.cas = blobstore.CasWriter(self.cas_root)
        self.staging_dir = self.cas_root.parent / "staging"
        self.staging_dir.mkdir(mode=0o700, exist_ok=True)
        self.markers = ("zz-private-marker-zz",)
        self.daily_total = 400
        self.store_cids = dict(store_cids)
        self.base_ids = {
            "shared": control_obj.ensure_base(
                deployment, governor_native.SHARED_STABLE_ID, "shared", "deployment-config"
            ),
            "public": control_obj.ensure_base(
                deployment, governor_native.PUBLIC_STABLE_ID, "public", "deployment-config"
            ),
        }
        self.store_cids[("base", governor_native.SHARED_STABLE_ID)] = str(uuid.uuid4())
        self.store_cids[("base", governor_native.PUBLIC_STABLE_ID)] = str(uuid.uuid4())
        self.free_bytes = 10 * 1024 * 1024 * 1024  # 10 GiB default
        self.digester_down = False
        self.lock = threading.Lock()
        self.jti = {}
        self.proposals = {}
        self.document_proposals = {}
        self.heads = {}
        self.revisions = []
        self.documents = {}
        self.notes = {}
        self.outbox = []
        self.ledger = []

    def store_compartment(self, kind, stable_id):
        return self.store_cids.get((kind, stable_id))

    def note_head(self, ref):
        return self.heads.get(ref)

    def blob(self, digest):
        try:
            data = self.cas.cas_path(digest).read_bytes()
        except (OSError, blobstore.BlobRefused):
            return None
        return data if hashlib.sha256(data).hexdigest() == digest else None

    def startup_expire_documents(self, staging_dir=None):
        st_dir = pathlib.Path(staging_dir) if staging_dir is not None else self.staging_dir
        with self.lock:
            for p in self.document_proposals.values():
                if p["state"] == "open":
                    p["state"] = "expired"
                    p["sample"] = None
                    p["original_filename"] = None
                    if p.get("staging_name"):
                        (st_dir / p["staging_name"]).unlink(missing_ok=True)
        if st_dir.is_dir():
            for child in st_dir.glob("rb-tmp-*"):
                child.unlink(missing_ok=True)

    def run_document_janitor(self, staging_dir=None, *, orphan_age_seconds: float = 600.0):
        st_dir = pathlib.Path(staging_dir) if staging_dir is not None else self.staging_dir
        now = int(time.time())
        active = set()
        with self.lock:
            for p in self.document_proposals.values():
                if p["state"] == "open" and p["expires_epoch"] <= now:
                    p["state"] = "expired"
                    p["sample"] = None
                    p["original_filename"] = None
                    if p.get("staging_name"):
                        (st_dir / p["staging_name"]).unlink(missing_ok=True)
                elif p["state"] in ("open", "committing") and p.get("staging_name"):
                    active.add(p["staging_name"])
        now_f = time.time()
        if st_dir.is_dir():
            for child in st_dir.glob("rb-tmp-*"):
                if child.name not in active and now_f - child.stat().st_mtime >= orphan_age_seconds:
                    child.unlink(missing_ok=True)

    def open_document_counts(self, account):
        now = int(time.time())
        with self.lock:
            live = [p for p in self.document_proposals.values() if p["state"] in ("open", "committing") and p["expires_epoch"] > now]
            mine = [p for p in live if p["account"] == account]
            return len(mine), sum(int(p["byte_length"]) for p in mine), sum(int(p["byte_length"]) for p in live)

    def daily_document_bytes(self, account, day):
        with self.lock:
            return sum(int(d["byte_length"]) for d in self.documents.values() if d["owner_account"] == account and d["created_at"] >= day)

    def insert_document_proposal(
        self,
        v,
        event,
        state_ledger,
        *,
        max_open_proposals_per_account: int = 8,
        max_staged_bytes_per_account: int = 128 * 1024 * 1024,
        max_staged_bytes_global: int = 512 * 1024 * 1024,
    ):
        now = int(time.time())
        with self.lock:
            if v.get("staging_name") is not None:
                live = [p for p in self.document_proposals.values() if p["state"] in ("open", "committing") and p["expires_epoch"] > now]
                mine = [p for p in live if p["account"] == v["account"]]
                byte_len = int(v["byte_length"])
                if (
                    len(mine) >= max_open_proposals_per_account
                    or sum(int(p["byte_length"]) for p in mine) + byte_len > max_staged_bytes_per_account
                    or sum(int(p["byte_length"]) for p in live) + byte_len > max_staged_bytes_global
                ):
                    raise governor.Refusal("staging_full")
            self.document_proposals[v["proposal_id"]] = dict(v, expires_epoch=int(v["expires"]), state="open")
            state_ledger.write_event(event)

    def load_document_proposal(self, pid):
        with self.lock:
            row = self.document_proposals.get(pid)
            if row is None:
                return None
            return dict(row, is_expired=row["expires_epoch"] <= int(time.time()))

    def set_document_digest(self, pid, digest, event, state_ledger):
        with self.lock:
            if pid in self.document_proposals and self.document_proposals[pid]["state"] == "open":
                self.document_proposals[pid]["preview_digest"] = digest
            state_ledger.write_event(event)

    def expire_document_proposal(self, pid, staging_dir=None):
        st_dir = pathlib.Path(staging_dir) if staging_dir is not None else self.staging_dir
        with self.lock:
            row = self.document_proposals.get(pid)
            if row and row["state"] == "open":
                row["state"] = "expired"
                name = row.get("staging_name")
                row["sample"] = None
                row["original_filename"] = None
                if name:
                    (st_dir / name).unlink(missing_ok=True)

    def document_row(self, ref):
        with self.lock:
            d = self.documents.get(ref)
            return dict(d) if d is not None else None

    def documents_by_sha256(self, content_sha256):
        with self.lock:
            rows = [
                dict(d)
                for d in self.documents.values()
                if d.get("content_sha256") == content_sha256
                and not d.get("tombstoned")
                and not d.get("erased")
                and not d.get("erasure_open")
            ]
            rows.sort(key=lambda r: (-(r.get("created_at") or 0), str(r.get("ref") or "")))
            return rows

    def commit_document_create(
        self,
        p,
        staging_path,
        ref,
        target_key,
        store_cid,
        title,
        authority,
        project_id,
        task_id,
        probe_verdicts,
        page_count,
        digestion_state,
        account_limit,
        daily_bytes_limit,
        event,
        state_ledger,
        deadline,
        *,
        max_bytes: int = blobstore.MAX_OBJECT_BYTES,
    ):
        now = int(time.time())
        day = now // 86400 * 86400
        with self.lock:
            prow = self.document_proposals.get(p["proposal_id"])
            if prow is None or prow["state"] != "open" or prow["expires_epoch"] <= now:
                raise governor.Refusal("proposal_expired")
            if self.store_compartment(*target_key) != str(store_cid):
                raise governor.Refusal("target_not_writable")
            if sum(int(d["byte_length"]) for d in self.documents.values() if d["owner_account"] == p["account"] and d["created_at"] >= day) + int(p["byte_length"]) > daily_bytes_limit:
                raise governor.Refusal("daily_bytes")
            dest = self.cas.cas_path(p["sha256"])
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not dest.exists():
                os.link(staging_path, dest)
                os.chmod(dest, 0o400)
            pathlib.Path(staging_path).unlink(missing_ok=True)
            self.heads[ref] = {"ref": ref, "compartment_id": str(store_cid), "content_sha256": p["sha256"], "tombstoned": False}
            self.documents[ref] = {
                "ref": ref,
                "compartment_id": str(store_cid),
                "content_sha256": p["sha256"],
                "publication_version": 1,
                "owner_account": p["account"],
                "media_type": p["media_type"],
                "byte_length": int(p["byte_length"]),
                "page_count": page_count,
                "original_filename": p.get("original_filename"),
                "probe_verdicts": probe_verdicts,
                "digestion_state": digestion_state,
                "review_paused": False,
                "quarantine_sha256": None,
                "released_sha256": None,
                "derived_ref": None,
                "enriched_by": None,
                "tombstoned": False,
                "erased": False,
                "erasure_open": False,
                "created_at": now,
            }
            self.outbox.append(("document-digest", ref))
            prow["state"] = "committed"
            prow["sample"] = None
            prow["original_filename"] = None
            state_ledger.write_event(event)

    def commit_document_retire(self, p, ref, event, state_ledger, deadline):
        now = int(time.time())
        with self.lock:
            prow = self.document_proposals.get(p["proposal_id"])
            if prow is None or prow["state"] != "open" or prow["expires_epoch"] <= now:
                raise governor.Refusal("proposal_expired")
            doc = self.documents.get(ref)
            if doc is None or doc["tombstoned"] or doc["erased"]:
                raise governor.Refusal("revision_conflict")
            if doc["owner_account"] != p["account"]:
                raise governor.Refusal("not_own_note")
            doc["tombstoned"] = True
            if ref in self.heads:
                self.heads[ref]["tombstoned"] = True
            if (ref + ".text") in self.heads:
                self.heads[ref + ".text"]["tombstoned"] = True
            prow["state"] = "committed"
            state_ledger.write_event(event)

    def commit_document_review_release(self, p, ref, event, state_ledger, deadline):
        now = int(time.time())
        with self.lock:
            prow = self.document_proposals.get(p["proposal_id"])
            if prow is None or prow["state"] != "open" or prow["expires_epoch"] <= now:
                raise governor.Refusal("proposal_expired")
            doc = self.documents.get(ref)
            if doc is None or doc["tombstoned"] or doc["erased"] or not doc.get("quarantine_sha256"):
                raise governor.Refusal("revision_conflict")
            if doc["owner_account"] != p["account"]:
                raise governor.Refusal("not_released_by_owner")
            doc["review_paused"] = False
            doc["released_sha256"] = doc["quarantine_sha256"]
            doc["digestion_state"] = "queued"
            self.outbox.append(("document-digest", ref))
            prow["state"] = "committed"
            state_ledger.write_event(event)
            return doc["released_sha256"]


class WriteAssertionDocumentClaimsTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.keys = {"k1": self.key.public_key()}
        self.iss = "synthetic-core"
        self.aud = "synthetic-source"
        self.guardian = security.Guardian(object(), self.keys, self.iss, self.aud, "secret-channel")

    def _mint(self, op="propose", **extra):
        now = int(time.time())
        claims = {
            "iss": self.iss,
            "aud": self.aud,
            "sub": "principal-a",
            "jti": str(uuid.uuid4()),
            "act": "relayhall-core",
            "grp": [],
            "iat": now,
            "nbf": now - 10,
            "exp": now + 30,
            "op": op,
            **extra,
        }
        return jwt.encode(
            claims,
            self.key,
            algorithm="EdDSA",
            headers={"kid": "k1", "typ": security.WRITE_TYP},
        )

    def test_knd_claim_defaults_to_note_and_accepts_note_or_document(self):
        c_default = self.guardian.verify_write(self._mint("propose"), "propose")
        self.assertEqual(c_default["knd"], "note")

        c_note = self.guardian.verify_write(self._mint("propose", knd="note"), "propose")
        self.assertEqual(c_note["knd"], "note")

        dsh = "a" * 64
        c_doc = self.guardian.verify_write(
            self._mint("propose", knd="document", dsh=dsh, dln=1024), "propose"
        )
        self.assertEqual(c_doc["knd"], "document")
        self.assertEqual(c_doc["dsh"], dsh)
        self.assertEqual(c_doc["dln"], 1024)

        for bad_knd in ("attachment", "docs", "", 123, None, ["document"]):
            with self.subTest(bad_knd=bad_knd), self.assertRaises(security.AssertionRefused):
                self.guardian.verify_write(self._mint("propose", knd=bad_knd), "propose")

    def test_dsh_and_dln_claims_validation(self):
        good_dsh = "0123456789abcdef" * 4
        with self.assertRaises(security.AssertionRefused):
            self.guardian.verify_write(self._mint("propose", knd="document", dsh=good_dsh), "propose")
        with self.assertRaises(security.AssertionRefused):
            self.guardian.verify_write(self._mint("propose", knd="document", dln=100), "propose")

        for bad_dsh in ("short", "A" * 64, "g" * 64, 123):
            with self.subTest(bad_dsh=bad_dsh), self.assertRaises(security.AssertionRefused):
                self.guardian.verify_write(
                    self._mint("propose", knd="document", dsh=bad_dsh, dln=100), "propose"
                )
        for bad_dln in (0, -5, True, False, "100", None):
            with self.subTest(bad_dln=bad_dln), self.assertRaises(security.AssertionRefused):
                self.guardian.verify_write(
                    self._mint("propose", knd="document", dsh=good_dsh, dln=bad_dln), "propose"
                )

        with self.assertRaises(security.AssertionRefused):
            self.guardian.verify_write(self._mint("propose", knd="note", dsh=good_dsh, dln=100), "propose")
        with self.assertRaises(security.AssertionRefused):
            self.guardian.verify_write(self._mint("preview", knd="document", dsh=good_dsh, dln=100), "preview")

    def test_rel_claim_validation(self):
        c_rel = self.guardian.verify_write(
            self._mint("propose", knd="document", rel=True, via="session"), "propose"
        )
        self.assertIs(c_rel["rel"], True)
        self.assertEqual(c_rel["via"], "session")

        for bad_rel in (1, "true", "yes", None, []):
            with self.subTest(bad_rel=bad_rel), self.assertRaises(security.AssertionRefused):
                self.guardian.verify_write(self._mint("propose", knd="document", rel=bad_rel), "propose")
        with self.assertRaises(security.AssertionRefused):
            self.guardian.verify_write(self._mint("propose", knd="note", rel=True), "propose")


class GatewayConfigDocumentLocationTests(unittest.TestCase):
    def test_gateway_template_and_preflight_include_streaming_document_propose(self):
        import importlib.util

        template = (GOV_DEPLOY / "gateway-write-locations.conf").read_text("utf-8")
        blocks = dict(re.findall(r"location = (\S+) \{(.*?)\n    \}", template, re.S))
        self.assertIn("/knowledge/write/document/propose", blocks)
        doc_block = blocks["/knowledge/write/document/propose"]
        self.assertIn("limit_except PUT { deny all; }", doc_block)
        self.assertIn("client_max_body_size 16m;", doc_block)
        self.assertIn("proxy_request_buffering off;", doc_block)
        self.assertIn("proxy_pass http://source:8765/knowledge/write/document/propose;", doc_block)

        for post_path in ("/knowledge/write/propose", "/knowledge/write/preview", "/knowledge/write/commit",
                          "/knowledge/document/status", "/knowledge/documents/resolve"):
            self.assertIn(post_path, blocks)
            self.assertIn("limit_except POST { deny all; }", blocks[post_path])
            # NM D-2 (batch 1): the three write locations carry 1m for 256 KiB note bodies; the status/resolve reads none
            self.assertEqual(re.findall(r"client_max_body_size [^;]*;", blocks[post_path]),
                             [] if post_path in ("/knowledge/document/status", "/knowledge/documents/resolve") else ["client_max_body_size 1m;"])

        spec = importlib.util.spec_from_file_location("preflight_governor", GOV_DEPLOY / "preflight_governor.py")
        pf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pf)

        read_locs = (
            "    location = /knowledge/search {\n"
            "      limit_except POST { deny all; }\n"
            "      proxy_pass http://source:8765/knowledge/search;\n"
            "    }\n"
            "    location = /knowledge/get {\n"
            "      limit_except POST { deny all; }\n"
            "      proxy_pass http://source:8765/knowledge/get;\n"
            "    }\n"
        )
        full_nginx = (
            "  server {\n    client_max_body_size 64k;\n    allow 10.0.0.9;\n    deny all;\n"
            + read_locs
            + template
            + "    location / { return 404; }\n  }\n"
        )
        rep = pf.Report(strict=False)
        pf.check_nginx(rep, full_nginx, "10.0.0.9")
        self.assertFalse(rep.failed, rep.lines)

        for defect in (
            full_nginx.replace("proxy_request_buffering off;", ""),
            full_nginx.replace("client_max_body_size 16m;", ""),
            full_nginx.replace("limit_except PUT { deny all; }", "limit_except POST { deny all; }"),
            re.sub(r"    location = /knowledge/document/status \{.*?\n    \}\n", "", full_nginx, flags=re.S),
            full_nginx.replace("client_max_body_size 1m;\n      proxy_pass http://source:8765/knowledge/write/propose;",
                               "proxy_pass http://source:8765/knowledge/write/propose;"),
            full_nginx.replace("proxy_pass http://source:8765/knowledge/document/status;",
                               "client_max_body_size 1m;\n      proxy_pass http://source:8765/knowledge/document/status;"),
        ):
            self.assertNotEqual(defect, full_nginx)
            bad_rep = pf.Report(strict=False)
            pf.check_nginx(bad_rep, defect, "10.0.0.9")
            self.assertTrue(bad_rep.failed)

        # RB batch 2 leftover L2 (merge-review mutant O10): the read pair never carries a body-size override, whatever
        # the size; the server's 64k cap is the read pair's cap.
        for read_path in ("/knowledge/search", "/knowledge/get"):
            for cap in ("1m", "16m", "64k", "0"):
                with self.subTest(read_path=read_path, cap=cap):
                    opening = "    location = %s {\n      limit_except POST { deny all; }\n" % read_path
                    self.assertEqual(full_nginx.count(opening), 1)
                    defect = full_nginx.replace(opening, opening + "      client_max_body_size %s;\n" % cap)
                    bad_rep = pf.Report(strict=False)
                    pf.check_nginx(bad_rep, defect, "10.0.0.9")
                    self.assertTrue(bad_rep.failed, (read_path, cap))
                    # the refusal names the read location itself (not some other check that happens to fail)
                    self.assertTrue(any(verdict == "FAIL" and read_path in name for verdict, name, _d in bad_rep.lines),
                                    bad_rep.lines)


class GovernorDocumentDoorUnitTests(gf.GovernorWorld, unittest.TestCase):
    """Tests streaming propose, pre-body refusals, probe seam, ceilings, preview, commit, retire,
    review-release, and document status."""

    def setUp(self):
        super().setUp()
        self.doc_dir = pathlib.Path(tempfile.mkdtemp(prefix="rb-dd2-unit-"))
        self.cas_root = self.doc_dir / "cas"
        self.cas_root.mkdir(mode=0o700)
        self.staging_dir = self.doc_dir / "staging"
        self.staging_dir.mkdir(mode=0o700)
        store_cids = {
            ("personal", acct): str(uuid.uuid4()) for acct in (gf.A, gf.B, gf.C)
        }
        for proj in (gf.P, gf.Q, gf.R, gf.S, gf.G):
            store_cids[("project", proj)] = str(uuid.uuid4())
        self.fake_native = FakePgDocumentStore(self.c, self.gov.deployment, self.cas_root, store_cids)
        self.gov.native = self.fake_native
        self.gov.doc_store = self.fake_native
        self.gov.doc_state = self.gov.state
        self.gov.shared_cid = self.fake_native.base_ids["shared"]
        self.gov.public_cid = self.fake_native.base_ids["public"]
        self.gov.configure_documents(
            cas_root=self.cas_root,
            staging_dir=self.staging_dir,
            max_bytes=10 * 1024 * 1024,
            max_open_proposals_per_account=8,
            max_staged_bytes_per_account=128 * 1024 * 1024,
            max_staged_bytes_global=512 * 1024 * 1024,
            daily_bytes=1024 * 1024 * 1024,
            min_free_bytes=2 * 1024 * 1024 * 1024,
        )
        self.assertIsNone(self.gov.digester)        # production default until DD-3
        self.gov.digester = fixture_digester

    def tearDown(self):
        shutil.rmtree(self.doc_dir, ignore_errors=True)
        super().tearDown()

    def doc_wa(self, op="propose", sub="sub-A", payload=None, dsh=None, dln=None, task=None, **extra):
        changes = {"knd": "document", **extra}
        if op == "propose" and (payload is not None or dsh is not None or dln is not None):
            if payload is not None and dsh is None:
                dsh = hashlib.sha256(payload).hexdigest()
            if payload is not None and dln is None:
                dln = len(payload)
            if dsh is not None:
                changes["dsh"] = dsh
            if dln is not None:
                changes["dln"] = dln
        return self.wa(op, sub=sub, task=task, **changes)

    def put_doc_propose(self, payload: bytes, meta: dict, *, assertion: str | None = None, sub: str = "sub-A",
                        task: str | None = None, content_type: str = "application/octet-stream",
                        auth: bool = True, raw_meta: str | None = None):
        token = assertion if assertion is not None else self.doc_wa("propose", sub=sub, payload=payload, task=task)
        meta_hdr = raw_meta if raw_meta is not None else _b64json(meta)
        headers = {
            "Content-Type": content_type,
            "X-RH-Write-Assertion": token,
            "X-RH-Document-Meta": meta_hdr,
        }
        if auth:
            headers["Authorization"] = "Bearer " + self.secret
        return self.client.put("/knowledge/write/document/propose", content=payload, headers=headers)

    def test_pre_body_refusals_do_not_read_request_body(self):
        payload = _make_pdf("Valid PDF text", pages=1)
        dsh = hashlib.sha256(payload).hexdigest()
        dln = len(payload)
        p_cid = self.cid("project", gf.P)
        q_cid = self.cid("project", gf.Q)
        s_cid = self.cid("project", gf.S)  # read-only for A

        body_read_calls = 0

        def bomb_stream():
            nonlocal body_read_calls
            body_read_calls += 1
            raise AssertionError("request body must NOT be read on pre-body refusal")
            yield b""

        cases = [
            # 1. Invalid assertion
            (
                "invalid_assertion",
                "not-a-jwt",
                _b64json({"media_type": "application/pdf"}),
                403,
                "assertion_invalid",
                None,
            ),
            # 2. Metadata header > 4 KiB
            (
                "oversize_meta",
                self.doc_wa("propose", dsh=dsh, dln=dln),
                "A" * 4097,
                400,
                "content_invalid",
                None,
            ),
            # 3. Filename > 255 UTF-8 bytes
            (
                "oversize_filename",
                self.doc_wa("propose", dsh=dsh, dln=dln),
                _b64json({"media_type": "application/pdf", "original_filename": "x" * 256}),
                400,
                "content_invalid",
                None,
            ),
            # 4. Target not writable (project S is read-only for A)
            (
                "target_not_writable",
                self.doc_wa("propose", dsh=dsh, dln=dln),
                _b64json({"media_type": "application/pdf", "target": {"kind": "compartment", "id": s_cid}}),
                403,
                "target_not_writable",
                None,
            ),
            # 5. attached_to compartment mismatch (target P != parent Q)
            (
                "target_mismatch",
                self.doc_wa("propose", dsh=dsh, dln=dln),
                _b64json({
                    # a text type: a binary one to a project target meets the personal-only rule first (S2, G1)
                    "media_type": "text/plain",
                    "target": {"kind": "compartment", "id": p_cid},
                    "attached_to": {"ref": "note/" + "1" * 32, "compartment": q_cid},
                }),
                400,
                "target_mismatch",
                None,
            ),
            # 6. Unsupported media_type (image/svg+xml)
            (
                "media_type_unsupported",
                self.doc_wa("propose", dsh=dsh, dln=dln),
                _b64json({"media_type": "image/svg+xml"}),
                415,
                "media_type_unsupported",
                None,
            ),
            # 6b. Missing media_type
            (
                "media_type_missing",
                self.doc_wa("propose", dsh=dsh, dln=dln),
                _b64json({}),
                400,
                "content_invalid",
                None,
            ),
            # 7. Declared length dln > documents.max_bytes
            (
                "too_large",
                self.doc_wa("propose", dsh=dsh, dln=10 * 1024 * 1024 + 1),
                _b64json({"media_type": "application/pdf"}),
                413,
                "too_large",
                None,
            ),
            # 8. Open proposal ceiling (8 open proposals for account)
            (
                "staging_full_open_count",
                self.doc_wa("propose", dsh=dsh, dln=dln),
                _b64json({"media_type": "application/pdf"}),
                429,
                "staging_full",
                lambda: patch.object(self.fake_native, "open_document_counts", return_value=(8, 0, 0)),
            ),
            # 9. Staged byte ceiling per account (128 MiB)
            (
                "staging_full_account_bytes",
                self.doc_wa("propose", dsh=dsh, dln=1024),
                _b64json({"media_type": "application/pdf"}),
                429,
                "staging_full",
                lambda: patch.object(self.fake_native, "open_document_counts", return_value=(1, 128 * 1024 * 1024, 128 * 1024 * 1024)),
            ),
            # 10. Daily commit cap (100 commits)
            (
                "daily_cap",
                self.doc_wa("propose", dsh=dsh, dln=dln),
                _b64json({"media_type": "application/pdf"}),
                429,
                "daily_cap",
                lambda: patch.object(self.gov.state, "daily_commits", return_value=100),
            ),
            # 11. Daily committed document bytes cap (1 GiB)
            (
                "daily_bytes",
                self.doc_wa("propose", dsh=dsh, dln=1024),
                _b64json({"media_type": "application/pdf"}),
                429,
                "daily_bytes",
                lambda: patch.object(self.fake_native, "daily_document_bytes", return_value=1024 * 1024 * 1024),
            ),
            # 12. Free-space floor (free space < min_free_bytes + dln)
            (
                "store_full",
                self.doc_wa("propose", dsh=dsh, dln=1024),
                _b64json({"media_type": "application/pdf"}),
                507,
                "store_full",
                lambda: patch.object(self.gov, "_free_bytes_fn", lambda _p: 1024 * 1024 * 1024, create=False),
            ),
        ]

        for name, token, meta_hdr, expected_status, expected_code, ctx_factory in cases:
            with self.subTest(case=name):
                ctx = ctx_factory() if ctx_factory is not None else contextmanager(lambda: (yield))()
                with ctx:
                    status, ans = self.gov.propose_document_stream(
                        assertion=token,
                        meta_header=meta_hdr,
                        content_type="application/octet-stream",
                        stream=bomb_stream(),
                    )
                self.assertEqual(status, expected_status, f"{name}: {ans}")
                self.assertEqual(ans["code"], expected_code, f"{name}: {ans}")
                self.assertEqual(body_read_calls, 0, f"{name} read from stream!")

    def test_streaming_length_mismatch_and_digest_mismatch_clean_up_staging(self):
        payload = _make_pdf("Hello length test", pages=1)
        dsh = hashlib.sha256(payload).hexdigest()
        dln = len(payload)

        # 1. Body longer than dln -> aborts at dln + 1 and returns 422 length_mismatch
        chunks_read = 0

        def overlong_stream():
            nonlocal chunks_read
            for i in range(0, len(payload), 16):
                chunks_read += 1
                yield payload[i : i + 16]
            chunks_read += 1
            yield b"X" * 16  # triggers abort at dln + 1
            chunks_read += 1
            yield b"NEVER_REACHED"

        status, ans = self.gov.propose_document_stream(
            assertion=self.doc_wa("propose", dsh=dsh, dln=dln),
            meta_header=_b64json({"media_type": "application/pdf"}),
            content_type="application/octet-stream",
            stream=overlong_stream(),
        )
        self.assertEqual((status, ans["code"]), (422, "length_mismatch"))
        self.assertEqual(list(self.staging_dir.glob("rb-tmp-*")), [])

        # 2. Body shorter than dln -> 422 length_mismatch
        r_short = self.put_doc_propose(
            payload[:-5],
            {"media_type": "application/pdf"},
            assertion=self.doc_wa("propose", dsh=dsh, dln=dln),
        )
        self.assertEqual((r_short.status_code, r_short.json()["code"]), (422, "length_mismatch"))
        self.assertEqual(list(self.staging_dir.glob("rb-tmp-*")), [])

        # 3. Wrong sha256 -> 422 digest_mismatch
        bad_payload = payload[:-6] + b"XXXXXX"
        r_bad_sha = self.put_doc_propose(
            bad_payload,
            {"media_type": "application/pdf"},
            assertion=self.doc_wa("propose", dsh=dsh, dln=dln),
        )
        self.assertEqual((r_bad_sha.status_code, r_bad_sha.json()["code"]), (422, "digest_mismatch"))
        self.assertEqual(list(self.staging_dir.glob("rb-tmp-*")), [])

    def test_document_preview_and_commit_require_a_document_assertion(self):
        """Blocker 2 (design §3.3, C19): an assertion without knd is a NOTE assertion (RB-11:181), and an explicit
        knd=note is too; neither may preview or commit a document proposal. Nothing is written by the refusals."""
        md = b"# Notes\n\nA governed markdown original.\n"
        prop = self.put_doc_propose(md, {"media_type": "text/markdown"}).json()
        self.assertEqual(prop["status"], "proposed", prop)
        for label, changes in (("knd absent", {}), ("knd note", {"knd": "note"})):
            with self.subTest(label):
                r = self.call("preview", {"protocol_version": 1, "assertion": self.wa("preview", sub="sub-A", **changes),
                                          "proposal_id": prop["proposal_id"]}, status=403)
                self.assertEqual(r["code"], "assertion_invalid")
                r = self.call("commit", {"protocol_version": 1, "assertion": self.wa("commit", sub="sub-A", **changes),
                                         "proposal_id": prop["proposal_id"], "preview_digest": prop["preview_digest"]},
                              status=403)
                self.assertEqual(r["code"], "assertion_invalid")
        self.assertEqual(self.fake_native.documents, {})
        self.assertEqual(self.fake_native.document_proposals[prop["proposal_id"]]["state"], "open")
        comm = self.call("commit", {"protocol_version": 1, "assertion": self.doc_wa("commit", sub="sub-A"),
                                    "proposal_id": prop["proposal_id"], "preview_digest": prop["preview_digest"]},
                         status=200)
        self.assertEqual(comm["status"], "committed")

    def test_a_document_assertion_never_proposes_a_note(self):
        """RB batch 2 leftover L2 (merge-review mutant O2): `_propose` dispatches on the assertion's knd claim as well
        as on the body's kind. A knd=document assertion with a note-shaped body goes to the document door, which
        refuses it (no retire/review-release action), and no proposal of either kind is kept. (This world's fake
        native store has no note door, so the note path itself is not exercised here; a body that reached it would
        not answer content_invalid.)"""
        def note_proposals():
            with self.c.connect() as c:
                return c.execute("SELECT count(*) FROM write_proposals").fetchone()[0]

        before = note_proposals()
        for label, body_kind in (("no kind", ...), ("kind note", "note")):
            with self.subTest(label):
                r = self.propose(status=400, task=gf.P, assertion=self.doc_wa("propose", sub="sub-A", task=gf.P),
                                 kind=body_kind)
                self.assertEqual(r, {"protocol_version": 1, "status": "refused", "code": "content_invalid"})
                self.assertEqual(note_proposals(), before)
        self.assertEqual(self.fake_native.document_proposals, {})
        self.assertEqual(note_proposals(), before)

    def test_preview_and_commit_refuse_a_different_acting_principal_of_the_same_account(self):
        """Same `sub` across the verbs (§3.3, RB-11 C.8 step 1): the proposal row records sub-A; a stored row whose
        principal differs (same account A) is refused on preview and commit and nothing is written (kills R1)."""
        md = b"plain text original\n"
        prop = self.put_doc_propose(md, {"media_type": "text/plain"}).json()
        row = self.fake_native.document_proposals[prop["proposal_id"]]
        self.assertEqual((row["sub"], row["account"]), ("sub-A", gf.A))
        row["sub"] = "sub-A-other-principal"
        r = self.call("preview", {"protocol_version": 1, "assertion": self.doc_wa("preview", sub="sub-A"),
                                  "proposal_id": prop["proposal_id"]}, status=410)
        self.assertEqual(r["code"], "proposal_expired")
        r = self.call("commit", {"protocol_version": 1, "assertion": self.doc_wa("commit", sub="sub-A"),
                                 "proposal_id": prop["proposal_id"], "preview_digest": prop["preview_digest"]},
                      status=410)
        self.assertEqual(r["code"], "proposal_expired")
        self.assertEqual(self.fake_native.documents, {})
        row["sub"] = "sub-A"
        self.call("commit", {"protocol_version": 1, "assertion": self.doc_wa("commit", sub="sub-A"),
                             "proposal_id": prop["proposal_id"], "preview_digest": prop["preview_digest"]}, status=200)

    def test_magic_bytes_and_probe_refusals(self):
        # 1. PNG bytes declared as application/pdf -> 415 media_mismatch
        png_bytes = _make_png(32, 32)
        r_mismatch = self.put_doc_propose(png_bytes, {"media_type": "application/pdf"})
        self.assertEqual((r_mismatch.status_code, r_mismatch.json()["code"]), (415, "media_mismatch"))

        # 2. PDF bytes declared as text/markdown -> 415 media_mismatch
        pdf_bytes = _make_pdf("Text", pages=1)
        r_text_mismatch = self.put_doc_propose(pdf_bytes, {"media_type": "text/markdown"})
        self.assertEqual((r_text_mismatch.status_code, r_text_mismatch.json()["code"]), (415, "media_mismatch"))

        # 3. The digester's refusals pass through unchanged and the staged file is removed (§7.4 codes)
        for code in ("active_content", "encrypted", "structure_limit", "inspection_failed"):
            with self.subTest(digester_refuses=code):
                def refusing(_path, _mt, code=code):
                    raise governor.Refusal(code)
                self.gov.digester = refusing
                r = self.put_doc_propose(pdf_bytes, {"media_type": "application/pdf"})
                self.assertEqual((r.status_code, r.json()["code"]), (governor.STATUS[code], code))
                self.assertEqual(list(self.staging_dir.glob("rb-tmp-*")), [])
        # a digester crash is inspection_failed, never a silent pass
        self.gov.digester = lambda _p, _m: 1 / 0
        r = self.put_doc_propose(pdf_bytes, {"media_type": "application/pdf"})
        self.assertEqual((r.status_code, r.json()["code"]), (422, "inspection_failed"))
        self.gov.digester = fixture_digester

        # 4. There is no default verdict list: an answer without the six declared checks is inspection_failed, so a
        #    check nobody ran is never reported "clean" or "ok" (review round 1, blocker 3)
        bad_answers = (
            {"pages": 1, "dimensions": None, "sample_unfenced": ""},
            {"pages": 1, "dimensions": None, "sample_unfenced": "", "scan": []},
            {"pages": 1, "dimensions": None, "sample_unfenced": "",
             "scan": [{"check": c, "result": "clean"} for c in governor.DOC_PROBE_CHECKS[:-1]]},
            {"pages": 1, "dimensions": None, "sample_unfenced": "",
             "scan": [{"check": c, "result": ""} for c in governor.DOC_PROBE_CHECKS]},
            {"pages": "1", "dimensions": None, "sample_unfenced": "",
             "scan": [{"check": c, "result": "x"} for c in governor.DOC_PROBE_CHECKS]},
            {"pages": 1, "dimensions": {"width": 0, "height": 5}, "sample_unfenced": "",
             "scan": [{"check": c, "result": "x"} for c in governor.DOC_PROBE_CHECKS]},
            None,
        )
        for answer in bad_answers:
            with self.subTest(answer=answer):
                self.gov.digester = lambda _p, _m, answer=answer: answer
                r = self.put_doc_propose(pdf_bytes, {"media_type": "application/pdf"})
                self.assertEqual((r.status_code, r.json()["code"]), (422, "inspection_failed"))
        self.gov.digester = fixture_digester
        self.assertEqual(self.fake_native.document_proposals, {})

        # 8. Secret in original_filename or sample or full text -> 403 content_secret_suspect
        secret_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        r_fn_secret = self.put_doc_propose(
            pdf_bytes,
            {"media_type": "application/pdf", "original_filename": f"leak-{secret_tok}.pdf"},
        )
        self.assertEqual((r_fn_secret.status_code, r_fn_secret.json()["code"]), (403, "content_secret_suspect"))

        md_secret = ("# Heading\n\n" + ("clean line\n" * 300) + f"token = {secret_tok}\n").encode("utf-8")
        r_md_secret = self.put_doc_propose(md_secret, {"media_type": "text/markdown"})
        self.assertEqual((r_md_secret.status_code, r_md_secret.json()["code"]), (403, "content_secret_suspect"))

        # All staging files cleaned up after refusals
        self.assertEqual(list(self.staging_dir.glob("rb-tmp-*")), [])

    def test_sample_truncation_at_utf8_boundary_and_preview_commit_flow(self):
        # Create a markdown document with multibyte UTF-8 characters crossing byte 2048
        prefix = "A" * 2046
        multibyte = "€" * 50  # each '€' is 3 bytes in UTF-8
        md_bytes = (prefix + multibyte).encode("utf-8")
        r_prop = self.put_doc_propose(
            md_bytes,
            {"media_type": "text/markdown", "original_filename": "report.md"},
        )
        self.assertEqual(r_prop.status_code, 200, r_prop.text)
        prop = r_prop.json()
        self.assertEqual(prop["status"], "proposed")
        self.assertEqual(prop["kind"], "document")
        self.assertIn("BEGIN_UNTRUSTED_DATA_", prop["preview"]["sample"])
        # Verify inner unfenced sample is <= 2048 UTF-8 bytes and valid UTF-8
        sample_lines = prop["preview"]["sample"].splitlines()
        unfenced = "\n".join(sample_lines[1:-1])
        self.assertLessEqual(len(unfenced.encode("utf-8")), 2048)
        self.assertEqual(len(unfenced.encode("utf-8")), 2046)  # 2046 + 3 > 2048, so cut cleanly before '€'

        # Verify scan list includes malware: not scanned (no engine in this release)
        scans = {item["check"]: item["result"] for item in prop["preview"]["scan"]}
        self.assertEqual(scans["malware"], "not scanned (no engine in this release)")
        self.assertIn("secret-scan", scans)

        # Preview re-resolves audience and returns matching preview_digest
        prev = self.preview(prop["proposal_id"], status=200, assertion=self.doc_wa("preview", sub="sub-A"))
        self.assertEqual(prev["preview_digest"], prop["preview_digest"])

        # Commit creates CAS object and returns status="committed", digestion="queued"
        comm = self.call(
            "commit",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("commit", sub="sub-A"),
                "proposal_id": prop["proposal_id"],
                "preview_digest": prop["preview_digest"],
            },
            status=200,
        )
        self.assertEqual(comm["status"], "committed")
        self.assertRegex(comm["ref"], r"^doc/[0-9a-f]{32}$")
        self.assertEqual(comm["sha256"], hashlib.sha256(md_bytes).hexdigest())
        self.assertEqual(comm["byte_length"], len(md_bytes))
        self.assertEqual(comm["digestion"], "queued")
        self.assertTrue(self.gov.doc_cas.cas_path(comm["sha256"]).is_file())



    def test_without_a_digester_every_binary_type_is_refused_before_the_body_is_read(self):
        """Blocker 3 (design §5 'Digester down', §7.3, §7.4): until DD-3 wires the sandboxed digester, binary types
        are refused media_type_unsupported before a byte of the body is read, including the reviewer's hostile
        samples that the removed in-process probe passed as clean/ok; text types still work."""
        self.gov.digester = None
        samples = {
            "application/pdf": [_make_pdf("plain", pages=1), HOSTILE_PDF_HEX_ESCAPED_JS, hostile_pdf_js_in_object_stream()],
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document": [_make_docx("plain")],
            "image/png": [_make_png(16, 16)],
            "image/jpeg": [b"\xff\xd8\xff\xe0" + b"\x00" * 32],
            "image/gif": [b"GIF89a" + struct.pack("<HH", 4, 4) + b"\x00" * 8],
            "image/webp": [hostile_webp_268_megapixels()],
        }
        for media_type, payloads in samples.items():
            for payload in payloads:
                with self.subTest(media_type=media_type, size=len(payload)):
                    read = []

                    def stream(payload=payload):
                        read.append(True)
                        yield payload
                    status, ans = self.gov.propose_document_stream(
                        assertion=self.doc_wa("propose", payload=payload),
                        meta_header=_b64json({"media_type": media_type}), content_type="application/octet-stream",
                        stream=stream())
                    self.assertEqual((status, ans["code"]), (415, "media_type_unsupported"))
                    self.assertEqual(read, [])
                    # the in-process probe itself never parses binary bytes, whatever reaches it
                    path = self.staging_dir / "probe-direct"
                    path.write_bytes(payload)
                    with self.assertRaises(governor.Refusal) as caught:
                        governor.probe_document_file(path, media_type)
                    self.assertEqual(caught.exception.code, "media_type_unsupported")
                    with self.assertRaises(governor.Refusal) as caught:
                        self.gov._probe_document(path, media_type)
                    self.assertEqual(caught.exception.code, "media_type_unsupported")
                    path.unlink()
        self.assertEqual(self.fake_native.document_proposals, {})
        self.assertEqual(list(self.staging_dir.glob("rb-tmp-*")), [])
        r = self.put_doc_propose(b"# still fine\n", {"media_type": "text/markdown"})
        self.assertEqual(r.status_code, 200, r.text)
        scans = {item["check"]: item["result"] for item in r.json()["preview"]["scan"]}
        self.assertEqual(scans["active-content"], "not applicable (text)")
        self.assertNotIn("clean", scans["structure"] + scans["active-content"] + scans["encryption"])

    def test_concurrent_streaming_and_insert_time_staging_ceiling_enforcement(self):
        # Configure small staging ceilings to test concurrent streaming and insert-time enforcement
        self.gov.configure_documents(
            cas_root=self.cas_root,
            staging_dir=self.staging_dir,
            max_bytes=10 * 1024 * 1024,
            max_open_proposals_per_account=2,
            max_staged_bytes_per_account=2048,
            max_staged_bytes_global=3072,
            daily_bytes=1024 * 1024 * 1024,
            min_free_bytes=2 * 1024 * 1024 * 1024,
        )
        pdf = _make_pdf("Concurrent stream test", pages=1)
        dsh = hashlib.sha256(pdf).hexdigest()
        dln = len(pdf)

        barrier = threading.Event()
        release = threading.Event()

        def blocking_stream():
            barrier.set()
            release.wait(timeout=5.0)
            yield pdf

        # Launch 2 in-flight streams for sub-A (fills max_open_proposals_per_account=2 while streaming)
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            f1 = ex.submit(
                self.gov.propose_document_stream,
                assertion=self.doc_wa("propose", sub="sub-A", dsh=dsh, dln=dln),
                meta_header=_b64json({"media_type": "application/pdf"}),
                content_type="application/octet-stream",
                stream=blocking_stream(),
            )
            f2 = ex.submit(
                self.gov.propose_document_stream,
                assertion=self.doc_wa("propose", sub="sub-A", dsh=dsh, dln=dln),
                meta_header=_b64json({"media_type": "application/pdf"}),
                content_type="application/octet-stream",
                stream=blocking_stream(),
            )
            self.assertTrue(barrier.wait(timeout=2.0))
            time.sleep(0.05)

            # A 3rd stream for sub-A while the first two are still streaming is rejected BEFORE reading its stream!
            third_read = False

            def third_stream():
                nonlocal third_read
                third_read = True
                yield pdf

            st3, body3 = self.gov.propose_document_stream(
                assertion=self.doc_wa("propose", sub="sub-A", dsh=dsh, dln=dln),
                meta_header=_b64json({"media_type": "application/pdf"}),
                content_type="application/octet-stream",
                stream=third_stream(),
            )
            self.assertEqual((st3, body3["code"]), (429, "staging_full"))
            self.assertFalse(third_read)

            release.set()
            st1, _ = f1.result(timeout=5.0)
            st2, _ = f2.result(timeout=5.0)
            self.assertEqual((st1, st2), (200, 200))

        # Also prove insert-time refusal cleans up its staging file if open proposals fill during probe
        self.gov.startup_expire_documents()
        orig_probe = self.gov._probe_fn

        def race_probe(path, mt):
            res = orig_probe(path, mt)
            # Simulate another worker inserting 2 open proposals while this request was streaming/probing
            now_ep = int(time.time()) + 500
            for idx in range(2):
                self.fake_native.document_proposals[f"race-{idx}"] = {
                    "proposal_id": f"race-{idx}",
                    "account": gf.A,
                    "byte_length": dln,
                    "state": "open",
                    "expires_epoch": now_ep,
                }
            return res

        self.gov._probe_fn = race_probe
        try:
            r_race = self.put_doc_propose(pdf, {"media_type": "application/pdf"})
            self.assertEqual((r_race.status_code, r_race.json()["code"]), (429, "staging_full"))
            # Verify staging file was unlinked on insert-time refusal
            self.assertEqual(list(self.staging_dir.glob("rb-tmp-*")), [])
        finally:
            self.gov._probe_fn = orig_probe


    def test_kf_governor_without_native_store_refuses_document_propose_and_status(self):
        self.gov.native = None
        self.gov.doc_store = None
        pdf = _make_pdf("KF refusal test", pages=1)
        r_put = self.put_doc_propose(pdf, {"media_type": "application/pdf"})
        self.assertEqual((r_put.status_code, r_put.json()["code"]), (415, "media_type_unsupported"))

        r_json = self.call(
            "propose",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("propose", sub="sub-A"),
                "kind": "document",
                "action": "retire",
                "ref": "doc/" + "a" * 32,
            },
            status=415,
        )
        self.assertEqual(r_json["code"], "media_type_unsupported")

        read_token = jwt.encode(
            {
                "iss": self.g.issuer,
                "aud": self.g.audience,
                "sub": "sub-A",
                "jti": str(uuid.uuid4()),
                "act": "relayhall-core",
                "grp": [],
                "iat": int(time.time()),
                "nbf": int(time.time()) - 10,
                "exp": int(time.time()) + 30,
            },
            self.key,
            algorithm="EdDSA",
            headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"},
        )
        r_st = self.client.post(
            "/knowledge/document/status",
            json={"protocol_version": 2, "assertion": read_token, "ref": "doc/" + "a" * 32},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual((r_st.status_code, r_st.json()["code"]), (403, "not_found"))

    def test_document_status_omits_pause_and_quarantine_for_non_owner_and_lifespan_janitor_runs(self):
        # Enter TestClient context on a fresh app to verify lifespan starts and stops background janitor
        self.gov.stop_janitor()
        fresh_app = http.application(self.s, self.gov)
        with TestClient(fresh_app) as live_client:
            self.assertTrue(self.gov.janitor_running())
            pdf = _make_pdf("Shared project doc", pages=1)
            q_cid = self.cid("project", gf.Q)
            # The subject here is the status of a STORED non-personal binary document (one written before S2, or
            # released after L8). Since S2 (stand-alone design v0.2 G1) the door refuses to write one, so the write-side
            # rule is lifted for staging only; it has its own tests (test_governor_split test_s2_*, test_t12*).
            lift = patch.object(self.gov, "_doc_binary_admitted", lambda target, media_type: None)
            lift.start()
            r_prop = live_client.put(
                "/knowledge/write/document/propose",
                content=pdf,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-A", payload=pdf, task=gf.Q),
                    "X-RH-Document-Meta": _b64json({"media_type": "application/pdf", "target": {"kind": "compartment", "id": q_cid}}),
                },
            )
            self.assertEqual(r_prop.status_code, 200, r_prop.text)
            prop = r_prop.json()
            r_comm = live_client.post(
                "/knowledge/write/commit",
                json={
                    "protocol_version": 1,
                    "assertion": self.doc_wa("commit", sub="sub-A", task=gf.Q),
                    "proposal_id": prop["proposal_id"],
                    "preview_digest": prop["preview_digest"],
                },
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_comm.status_code, 200)
            lift.stop()
            ref = r_comm.json()["ref"]

            def mint_read(sub, **extra):
                now = int(time.time())
                return jwt.encode(
                    {
                        "iss": self.g.issuer,
                        "aud": self.g.audience,
                        "sub": sub,
                        "jti": str(uuid.uuid4()),
                        "act": "relayhall-core",
                        "grp": [],
                        "iat": now,
                        "nbf": now - 10,
                        "exp": now + 30,
                        **extra,
                    },
                    self.key,
                    algorithm="EdDSA",
                    headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"},
                )

            # Non-boolean adm claim in read assertion is rejected
            r_bad_adm = live_client.post(
                "/knowledge/document/status",
                json={"protocol_version": 2, "assertion": mint_read("sub-B", adm="true"), "ref": ref},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_bad_adm.status_code, 403)

            # Non-owner reader (sub-B has read on project Q) gets status without review_paused / quarantined keys (§9.3)
            r_reader = live_client.post(
                "/knowledge/document/status",
                json={"protocol_version": 2, "assertion": mint_read("sub-B"), "ref": ref},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_reader.status_code, 200)
            reader_body = r_reader.json()
            self.assertEqual(reader_body["digestion_state"], "queued")
            self.assertNotIn("review_paused", reader_body)
            self.assertNotIn("quarantined", reader_body)

            # Owner (sub-A) and Admin (sub-B with adm=True) receive review_paused and quarantined booleans
            owner_body = live_client.post(
                "/knowledge/document/status",
                json={"protocol_version": 2, "assertion": mint_read("sub-A"), "ref": ref},
                headers={"Authorization": "Bearer " + self.secret},
            ).json()
            self.assertIs(owner_body["review_paused"], False)
            self.assertIs(owner_body["quarantined"], False)

            admin_body = live_client.post(
                "/knowledge/document/status",
                json={"protocol_version": 2, "assertion": mint_read("sub-B", adm=True), "ref": ref},
                headers={"Authorization": "Bearer " + self.secret},
            ).json()
            self.assertIs(admin_body["review_paused"], False)
            self.assertIs(admin_body["quarantined"], False)

            # sub-C has no read on project Q: refused exactly like an absent ref, admin claim or not (kills R8)
            absent = live_client.post(
                "/knowledge/document/status",
                json={"protocol_version": 2, "assertion": mint_read("sub-C"), "ref": "doc/" + "f" * 32},
                headers={"Authorization": "Bearer " + self.secret},
            )
            for extra in ({}, {"adm": True}):
                outsider = live_client.post(
                    "/knowledge/document/status",
                    json={"protocol_version": 2, "assertion": mint_read("sub-C", **extra), "ref": ref},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual((outsider.status_code, outsider.content), (absent.status_code, absent.content))
                self.assertEqual(outsider.status_code, 403)
        self.assertFalse(self.gov.janitor_running())


    def test_document_status_metadata_and_documents_resolve_no_oracle(self):
        pdf = _make_pdf("Resolve contract doc", pages=1)
        sha = hashlib.sha256(pdf).hexdigest()
        p_cid = self.cid("personal", gf.A)
        q_cid = self.cid("project", gf.Q)
        pr_p = self.put_doc_propose(
            pdf,
            {"media_type": "application/pdf", "target": {"kind": "compartment", "id": p_cid}, "original_filename": "secret-plan.pdf"},
            sub="sub-A",
        )
        self.assertEqual(pr_p.status_code, 200, pr_p.text)
        prop_p = pr_p.json()
        cm_p = self.client.post(
            "/knowledge/write/commit",
            json={
                "protocol_version": 1,
                "assertion": self.doc_wa("commit", sub="sub-A"),
                "proposal_id": prop_p["proposal_id"],
                "preview_digest": prop_p["preview_digest"],
            },
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(cm_p.status_code, 200, cm_p.text)
        ref_personal = cm_p.json()["ref"]

        def mint_read(sub, **extra):
            now = int(time.time())
            return jwt.encode(
                {
                    "iss": self.g.issuer,
                    "aud": self.g.audience,
                    "sub": sub,
                    "jti": str(uuid.uuid4()),
                    "act": "relayhall-core",
                    "grp": [],
                    "iat": now,
                    "nbf": now - 10,
                    "exp": now + 30,
                    **extra,
                },
                self.key,
                algorithm="EdDSA",
                headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"},
            )

        # status returns original_filename, media_type, byte_length, sha256 to reader
        st = self.client.post(
            "/knowledge/document/status",
            json={"protocol_version": 2, "assertion": mint_read("sub-A"), "ref": ref_personal},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(st.status_code, 200, st.text)
        st_body = st.json()
        self.assertEqual(st_body["original_filename"], "secret-plan.pdf")
        self.assertEqual(st_body["media_type"], "application/pdf")
        self.assertEqual(st_body["byte_length"], len(pdf))
        self.assertEqual(st_body["sha256"], sha)

        # resolve for sub-A finds personal live copy
        res_a = self.client.post(
            "/knowledge/documents/resolve",
            json={"protocol_version": 2, "assertion": mint_read("sub-A"), "sha256": sha},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(res_a.status_code, 200, res_a.text)
        self.assertEqual(res_a.json()["ref"], ref_personal)
        self.assertEqual(res_a.json()["compartment_id"], p_cid)
        self.assertEqual(res_a.json()["original_filename"], "secret-plan.pdf")

        # sub-B cannot read personal copy -> identical 404 not_found as absent sha256 (no oracle)
        res_absent = self.client.post(
            "/knowledge/documents/resolve",
            json={"protocol_version": 2, "assertion": mint_read("sub-B"), "sha256": "0" * 64},
            headers={"Authorization": "Bearer " + self.secret},
        )
        res_b = self.client.post(
            "/knowledge/documents/resolve",
            json={"protocol_version": 2, "assertion": mint_read("sub-B"), "sha256": sha},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual((res_b.status_code, res_b.content), (res_absent.status_code, res_absent.content))
        self.assertEqual(res_b.status_code, 404)

        # Same hash also uploaded into shared project Q -> sub-B resolves ONLY project Q copy. A stored non-personal
        # binary document is the subject; S2 refuses to write one, so the write-side rule is lifted for staging only.
        lift = patch.object(self.gov, "_doc_binary_admitted", lambda target, media_type: None)
        lift.start()
        self.addCleanup(lift.stop)
        pr_q = self.put_doc_propose(
            pdf,
            {"media_type": "application/pdf", "target": {"kind": "compartment", "id": q_cid}, "original_filename": "project-plan.pdf"},
            sub="sub-A",
            task=gf.Q,
        )
        self.assertEqual(pr_q.status_code, 200, pr_q.text)
        prop_q = pr_q.json()
        cm_q = self.client.post(
            "/knowledge/write/commit",
            json={
                "protocol_version": 1,
                "assertion": self.doc_wa("commit", sub="sub-A", task=gf.Q),
                "proposal_id": prop_q["proposal_id"],
                "preview_digest": prop_q["preview_digest"],
            },
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(cm_q.status_code, 200, cm_q.text)
        ref_q = cm_q.json()["ref"]
        res_b2 = self.client.post(
            "/knowledge/documents/resolve",
            json={"protocol_version": 2, "assertion": mint_read("sub-B"), "sha256": sha},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(res_b2.status_code, 200, res_b2.text)
        self.assertEqual(res_b2.json()["ref"], ref_q)
        self.assertEqual(res_b2.json()["compartment_id"], q_cid)

        # Tombstone / erase ref_q -> sub-B returns identical 404 as absent sha256
        with self.fake_native.lock:
            self.fake_native.documents[ref_q]["erased"] = True
            self.fake_native.documents[ref_q]["tombstoned"] = True
            self.fake_native.documents[ref_q]["original_filename"] = None
        res_b_erased = self.client.post(
            "/knowledge/documents/resolve",
            json={"protocol_version": 2, "assertion": mint_read("sub-B"), "sha256": sha},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual((res_b_erased.status_code, res_b_erased.content), (res_absent.status_code, res_absent.content))

    def test_http_service_get_returns_429_when_byte_read_gate_exceeded(self):
        now = int(time.time())
        read_tok = jwt.encode(
            {
                "iss": self.g.issuer,
                "aud": self.g.audience,
                "sub": "sub-A",
                "jti": str(uuid.uuid4()),
                "act": "relayhall-core",
                "grp": [],
                "iat": now,
                "nbf": now - 10,
                "exp": now + 30,
            },
            self.key,
            algorithm="EdDSA",
            headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"},
        )
        p_cid = self.cid("project", gf.P)
        with self.s.byte_read_gate.acquire("sub-A"), self.s.byte_read_gate.acquire("sub-A"):
            r_429 = self.client.post(
                "/knowledge/get",
                json={
                    "protocol_version": 2,
                    "assertion": read_tok,
                    "ref": "doc/" + "0" * 32,
                    "compartment_id": p_cid,
                    "limitBytes": 1024,
                    "filter": {"version": 2, "kinds": ["docs"]},
                },
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_429.status_code, 429)

    def test_rb_authorization_statement_join_in_lexical_and_vector_search(self):
        from relaybrain.foundation.postgres import lexical as pg_lexical
        from relaybrain.foundation.postgres import vector_search as pg_vs

        for name, sql in (
            ("lexical.QUERY", pg_lexical.QUERY),
            ("lexical.QUERY_CHUNKS", pg_lexical.QUERY_CHUNKS),
            ("vector_search.COUNT_SQL", pg_vs.COUNT_SQL),
            ("vector_search.EXACT_SQL", pg_vs.EXACT_SQL),
            ("vector_search.INDEX_SQL", pg_vs.INDEX_SQL),
        ):
            with self.subTest(statement=name):
                self.assertIn("LEFT JOIN rb_documents.documents d_orig", sql)
                self.assertIn("LEFT JOIN rb_publication.heads h_orig", sql)
                self.assertIn("NOT d_orig.tombstoned AND NOT d_orig.review_paused AND NOT d_orig.erased", sql)
                self.assertIn("d_orig.compartment_id=h.compartment_id", sql)
                self.assertIn("NOT h_orig.tombstoned AND h_orig.compartment_id=h.compartment_id", sql)

    def test_group_and_public_document_propose_commit_and_task_context_refusal(self):
        grp_id = "00000000-0000-4000-8000-000000000201"
        self.snapshot(
            shared_writers=[{"scope": "organisation", "accounts": [gf.A]}],
            group_spaces=[{
                "id": grp_id,
                "label": "Group Docs",
                "active": True,
                "grants": [
                    {"subject_type": "user", "subject_id": gf.A, "operation": "read", "consent_ref": "group-read"},
                    {"subject_type": "user", "subject_id": gf.A, "operation": "write", "consent_ref": "group-write"},
                ],
            }],
        )
        self.fake_native.store_cids[("group", grp_id)] = str(uuid.uuid4())
        # S2 (stand-alone design v0.2 G1): a binary document to the public area or a group is refused at the door
        pdf = _make_pdf("Group & Public PDF content", pages=1)
        for target in ({"kind": "public"}, {"kind": "group", "id": grp_id}):
            r_bin = self.put_doc_propose(pdf, {"media_type": "application/pdf", "original_filename": "x.pdf",
                                               "target": target})
            self.assertEqual((r_bin.status_code, r_bin.json()["code"]), (403, "target_not_writable"), target)
        # the public and group flows below carry a text document, which the door admits there (scanned at commit)
        payload = b"Group & Public text content\n"

        # 1. Public streaming document propose -> preview -> commit (and unlisted writer refusal)
        for sub in ("sub-B", "sub-C"):
            for bad_target in ({"kind": "public"}, {"kind": "compartment", "id": self.gov.public_cid}):
                r_unlisted = self.put_doc_propose(
                    payload,
                    {"media_type": "text/plain", "original_filename": "public-guide.txt", "target": bad_target},
                    sub=sub,
                )
                self.assertEqual(r_unlisted.status_code, 403)
                self.assertEqual(r_unlisted.json()["code"], "target_not_writable")

        r_pub = self.put_doc_propose(
            payload,
            {"media_type": "text/plain", "original_filename": "public-guide.txt", "target": {"kind": "public"}},
        )
        self.assertEqual(r_pub.status_code, 200, r_pub.text)
        pub_prop = r_pub.json()
        self.assertEqual(pub_prop["resolved_target"], {"kind": "public", "stable_id": None})
        self.assertEqual(pub_prop["target"]["compartment"]["id"], self.gov.public_cid)
        self.assertEqual(pub_prop["target"]["compartment"]["kind"], "base")
        self.assertIsNone(pub_prop["target"]["compartment"]["stable_id"])
        self.assertEqual(pub_prop["audience"]["basis"]["kind"], "public_write")
        self.assertIn("Public area: everyone can read this note", pub_prop["audience"]["statement"])

        # Task-context refusal on streaming propose to public
        r_pub_tsk = self.put_doc_propose(
            payload,
            {"media_type": "text/plain", "original_filename": "public-guide.txt", "target": {"kind": "public"}},
            task=gf.P,
        )
        self.assertEqual(r_pub_tsk.status_code, 403)
        self.assertEqual(r_pub_tsk.json()["code"], "task_context_shared_target_forbidden")

        # Task-context refusal on preview/commit (_reresolve_document) of open public document proposal
        prev_tsk = self.call(
            "preview",
            {"protocol_version": 1, "assertion": self.doc_wa("preview", task=gf.P), "proposal_id": pub_prop["proposal_id"]},
            status=403,
        )
        self.assertEqual(prev_tsk["code"], "task_context_shared_target_forbidden")

        # Commit public document proposal without task context
        pub_done = self.call(
            "commit",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("commit"),
                "proposal_id": pub_prop["proposal_id"],
                "preview_digest": pub_prop["preview_digest"],
                "expected_revision": "absent",
            },
            status=200,
        )
        self.assertEqual(pub_done["status"], "committed")
        self.assertEqual(
            self.fake_native.documents[pub_done["ref"]]["compartment_id"],
            self.fake_native.store_cids[("base", governor_native.PUBLIC_STABLE_ID)],
        )

        # JSON document action (retire) on public document in task context -> 403 task_context_shared_target_forbidden
        retire_tsk = self.call(
            "propose",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("propose", task=gf.P),
                "kind": "document",
                "action": "retire",
                "ref": pub_done["ref"],
                "compartment": self.gov.public_cid,
                "expected_revision": pub_done["sha256"],
            },
            status=403,
        )
        self.assertEqual(retire_tsk["code"], "task_context_shared_target_forbidden")

        # 2. Group streaming document propose -> preview -> commit
        r_grp = self.put_doc_propose(
            payload,
            {"media_type": "text/plain", "original_filename": "group-spec.txt", "target": {"kind": "group", "id": grp_id}},
        )
        self.assertEqual(r_grp.status_code, 200, r_grp.text)
        grp_prop = r_grp.json()
        grp_cid = self.cid("group", grp_id)
        self.assertEqual(grp_prop["resolved_target"], {"kind": "group", "stable_id": grp_id})
        self.assertEqual(
            grp_prop["target"]["compartment"],
            {"id": grp_cid, "label": "Group Docs", "kind": "group", "stable_id": grp_id},
        )
        self.assertEqual(grp_prop["audience"]["basis"]["kind"], "group_write")
        grp_done = self.call(
            "commit",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("commit"),
                "proposal_id": grp_prop["proposal_id"],
                "preview_digest": grp_prop["preview_digest"],
                "expected_revision": "absent",
            },
            status=200,
        )
        self.assertEqual(grp_done["status"], "committed")
        self.assertEqual(
            self.fake_native.documents[grp_done["ref"]]["compartment_id"],
            self.fake_native.store_cids[("group", grp_id)],
        )


    # ---- S0b (design v0.2 section 3 G2/C1, V-169): document status states its compartment placement ----------
    def _s0b_status(self, ref, sub="sub-A"):
        now = int(time.time())
        token = jwt.encode({"iss": self.g.issuer, "aud": self.g.audience, "sub": sub, "jti": str(uuid.uuid4()),
                            "act": "relayhall-core", "grp": [], "iat": now, "nbf": now - 10, "exp": now + 30},
                           self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"})
        r = self.client.post("/knowledge/document/status", json={"protocol_version": 2, "assertion": token, "ref": ref},
                             headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def _s0b_commit(self, pdf, cid, task=None):
        meta = {"media_type": "application/pdf", "target": {"kind": "compartment", "id": cid}}
        extra = {"assertion": self.doc_wa("propose", sub="sub-A", payload=pdf, task=task)} if task else {}
        pr = self.put_doc_propose(pdf, meta, sub="sub-A", **extra)
        self.assertEqual(pr.status_code, 200, pr.text)
        prop = pr.json()
        cm = self.client.post("/knowledge/write/commit", json={
            "protocol_version": 1, "assertion": self.doc_wa("commit", sub="sub-A", **({"task": task} if task else {})),
            "proposal_id": prop["proposal_id"], "preview_digest": prop["preview_digest"]},
            headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(cm.status_code, 200, cm.text)
        return cm.json()["ref"]

    def test_s0b_document_status_carries_the_catalog_placement(self):
        p_cid, q_cid = self.cid("personal", gf.A), self.cid("project", gf.Q)
        ref_p = self._s0b_commit(_make_pdf("S0b personal", pages=1), p_cid)
        # Subject is the status of a STORED non-personal document; lift S2 binary write-side rule for staging only.
        with patch.object(self.gov, "_doc_binary_admitted", lambda target, media_type: None):
            ref_q = self._s0b_commit(_make_pdf("S0b project", pages=1), q_cid, task=gf.Q)
        for ref, cid, kind in ((ref_p, p_cid, "personal"), (ref_q, q_cid, "project")):
            body = self._s0b_status(ref)
            with self.c.connect() as db:   # the control's own table, read independently of the code under test
                t_kind, t_sid, t_label = db.execute("SELECT kind, stable_id, label FROM compartments WHERE id=?",
                                                    (cid,)).fetchone()
            self.assertEqual(t_kind, kind)
            want = {"id": cid, "label": (t_label or "")[:128], "kind": kind}
            if kind == "project":
                want["project"] = t_sid.lower()
            self.assertEqual(body["compartment"], want, ref)
        self.assertEqual(self._s0b_status(ref_q)["compartment"]["project"], gf.Q.lower())


class ByteReadGateAndHydrateCostTests(unittest.TestCase):
    def test_byte_read_gate_enforces_2_per_account_and_4_global_non_queueing(self):
        gate = pg_native.ByteReadGate(per_account=2, global_limit=4)
        with gate.acquire("acct-1"), gate.acquire("acct-1"):
            # 3rd concurrent read for acct-1 is refused immediately
            with self.assertRaises(pg_native.ByteReadGateExceeded):
                with gate.acquire("acct-1"):
                    pass
            # acct-2 can still acquire 2 slots (reaching 4 global)
            with gate.acquire("acct-2"), gate.acquire("acct-2"):
                # 5th global read (acct-3) is refused immediately
                with self.assertRaises(pg_native.ByteReadGateExceeded):
                    with gate.acquire("acct-3"):
                        pass
        # After release, slots are available again
        with gate.acquire("acct-1"), gate.acquire("acct-3"):
            pass

    def test_hydrate_cost_measurement_up_to_16_mib_64_windows(self):
        with tempfile.TemporaryDirectory(prefix="rb-hydrate-bench-") as tmp:
            cas_root = pathlib.Path(tmp) / "cas"
            cas_root.mkdir(mode=0o700)
            payload_16m = b"D" * (16 * 1024 * 1024)
            digest = hashlib.sha256(payload_16m).hexdigest()
            target = blobstore.cas_path(cas_root, digest)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload_16m)
            os.chmod(target, 0o400)

            metrics = pg_native.measure_hydrate_cost(cas_root, digest=digest, windows=64)
            self.assertEqual(metrics["byte_length"], 16777216)
            self.assertEqual(metrics["windows"], 64)
            self.assertEqual(metrics["window_bytes"], 262144)
            self.assertGreater(metrics["single_hydrate_ms"], 0.0)
            self.assertGreater(metrics["full_64_windows_ms"], 0.0)



    def test_non_governed_doc_prefix_refs_are_not_treated_as_document_door_heads(self) -> None:
        from relaybrain.foundation.postgres import final_access, lexical, vector_search

        for synthetic in ("doc/live", "doc/stale", "doc/tombstoned", "doc/moved", "doc/disabled", "doc/UPPER" + "0" * 27):
            self.assertIsNone(final_access._DOC_HEAD_REF.match(synthetic), synthetic)
        valid_orig = "doc/" + "a" * 32
        valid_text = valid_orig + ".text"
        self.assertIsNotNone(final_access._DOC_HEAD_REF.match(valid_orig))
        self.assertIsNotNone(final_access._DOC_HEAD_REF.match(valid_text))
        for sql in (lexical.QUERY, lexical.QUERY_CHUNKS, vector_search._DOC_ORIG_PRED):
            self.assertIn("char_length(regexp_replace(h.ref", sql)
            self.assertNotIn("NOT LIKE 'doc/", sql)


class _UnixSocketDigesterServer:
    """Real AF_UNIX + SO_PEERCRED + SCM_RIGHTS digester wire server exercising parsers._scan_pdf_streams_and_names
    and ProbeResult normalization without requiring CAP_SETUID or container-only PDF wheel dependencies."""

    def __init__(self, *, force_busy: bool = False, force_ocr_placeholder: bool = False):
        import socket as _socket
        from relaybrain import digester as _digester, parsers as _parsers

        self._digester = _digester
        self._parsers = _parsers
        self.force_busy = force_busy
        self.force_ocr_placeholder = force_ocr_placeholder
        self.dir = tempfile.TemporaryDirectory(prefix="rb-gov-sock-")
        self.path = os.path.join(self.dir.name, "digest.sock")
        self.srv = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        self.srv.bind(self.path)
        self.srv.listen(8)
        self.received_readonly_fds: list[bool] = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        import fcntl as _fcntl

        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            fd = None
            try:
                fd, req = self._digester.recv_fd_and_json(conn)
                if fd is None:
                    continue
                flags = _fcntl.fcntl(fd, _fcntl.F_GETFL)
                self.received_readonly_fds.append((flags & os.O_ACCMODE) == os.O_RDONLY)
                with os.fdopen(os.dup(fd), "rb") as fh:
                    data = fh.read()
                if self.force_busy:
                    resp = {"protocol_version": 1, "request_id": req["request_id"], "status": "busy", "code": "busy"}
                else:
                    resp = self._probe_bytes(req, data)
                conn.sendall(json.dumps(resp).encode("utf-8") + b"\n")
            except Exception:
                pass
            finally:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                conn.close()

    def _probe_bytes(self, req: dict, data: bytes) -> dict:
        mt = req.get("media_type", "")
        sha = hashlib.sha256(data).hexdigest()
        ok_magic, err_code = self._parsers.verify_magic_bytes(data, mt)
        if not ok_magic:
            return {"protocol_version": 1, "request_id": req["request_id"], "status": "refused",
                    "code": err_code or "media_mismatch", "detail": "magic mismatch"}
        if mt == "application/pdf":
            has_enc, has_act = self._parsers._scan_pdf_streams_and_names(data)
            if has_enc:
                return {"protocol_version": 1, "request_id": req["request_id"], "status": "refused",
                        "code": "encrypted", "detail": "encrypted pdf"}
            if has_act:
                return {"protocol_version": 1, "request_id": req["request_id"], "status": "refused",
                        "code": "active_content", "detail": "active content in pdf"}
            pages = len(re.findall(rb"/Type\s*/Page\b", data)) or 1
            digestion = "ocr" if self.force_ocr_placeholder else "extract"
            sample = (
                self._parsers.SCANNED_PDF_SAMPLE_PLACEHOLDER
                if self.force_ocr_placeholder
                else " ".join(m.group(1).decode("utf-8", "replace") for m in re.finditer(rb"\(([^()]{1,4096})\)", data))
            )
            return {
                "protocol_version": 1,
                "request_id": req["request_id"],
                "status": "ok",
                "code": None,
                "media_type": mt,
                "byte_length": len(data),
                "sha256": sha,
                "pages": pages,
                "dimensions": None,
                "word_count": len(sample.split()) if sample else 0,
                "sample": sample,
                "digestion": digestion,
                "scan": [
                    {"check": "type", "result": "ok (application/pdf)"},
                    {"check": "structure", "result": f"ok ({pages} pages)"},
                    {"check": "active-content", "result": "clean"},
                    {"check": "encryption", "result": "clean"},
                    {"check": "secret-scan (sample)", "result": "clean"},
                    {"check": "malware", "result": "not-scanned"},
                ],
                "secret_findings": [],
                "detail": None,
            }
        w, h = self._parsers._parse_image_dimensions_from_header(data, mt)
        return {
            "protocol_version": 1,
            "request_id": req["request_id"],
            "status": "ok",
            "code": None,
            "media_type": mt,
            "byte_length": len(data),
            "sha256": sha,
            "pages": None,
            "dimensions": {"width": w, "height": h},
            "word_count": 0,
            "sample": "",
            "digestion": "ocr",
            "scan": [
                {"check": "type", "result": f"ok ({mt})"},
                {"check": "structure", "result": f"ok ({w}x{h})"},
                {"check": "active-content", "result": "clean"},
                {"check": "encryption", "result": "not-applicable"},
                {"check": "secret-scan (sample)", "result": "not-applicable (image)"},
                {"check": "malware", "result": "not-scanned"},
            ],
            "secret_findings": [],
            "detail": None,
        }

    def close(self):
        self.srv.close()
        self.dir.cleanup()


class GovernorRealDigesterWiringTests(gf.GovernorWorld, unittest.TestCase):
    """DD-8: Governor auto-wires DigesterClient when digester socket configuration is provided (never leaving
    Governor.digester == None on binary documents)."""

    def setUp(self):
        super().setUp()
        self.doc_dir = pathlib.Path(tempfile.mkdtemp(prefix="rb-dd8-gov-"))
        self.cas_root = self.doc_dir / "cas"
        self.cas_root.mkdir(mode=0o700)
        self.staging_dir = self.doc_dir / "staging"
        self.staging_dir.mkdir(mode=0o700)
        store_cids = {("personal", acct): str(uuid.uuid4()) for acct in (gf.A, gf.B, gf.C)}
        for proj in (gf.P, gf.Q, gf.R, gf.S, gf.G):
            store_cids[("project", proj)] = str(uuid.uuid4())
        self.fake_native = FakePgDocumentStore(self.c, self.gov.deployment, self.cas_root, store_cids)

    def tearDown(self):
        shutil.rmtree(self.doc_dir, ignore_errors=True)
        super().tearDown()

    def doc_wa(self, op="propose", sub="sub-A", payload=None, **extra):
        changes = {"knd": "document", **extra}
        if op == "propose" and payload is not None:
            changes["dsh"] = hashlib.sha256(payload).hexdigest()
            changes["dln"] = len(payload)
        return self.wa(op, sub=sub, **changes)

    def test_governor_auto_wires_digester_client_from_config_and_scans_via_real_digester_supervisor(self):
        sup = _UnixSocketDigesterServer()
        self.addCleanup(sup.close)
        def make_gov(extra_settings: dict):
            g = governor.Governor(
                self.c,
                self.gov.guardian,
                self.gov.service,
                self.gov.driver,
                {
                    "credential_file": self.gov.credential_file,
                    **extra_settings,
                },
            )
            g.native = self.fake_native
            g.doc_store = self.fake_native
            g.doc_state = g.state
            g.shared_cid = self.fake_native.base_ids["shared"]
            g.public_cid = self.fake_native.base_ids["public"]
            return g

        gov = make_gov(
            {
                "documents": {"cas_root": str(self.cas_root), "staging_dir": str(self.staging_dir)},
                "digester": {"socket": sup.path, "uid": os.geteuid()},
            }
        )
        self.assertIsNotNone(gov.digester)
        client = TestClient(http.application(self.gov.service, gov))

        def put_propose(target_client: TestClient, body_bytes: bytes, meta: dict):
            return target_client.put(
                "/knowledge/write/document/propose",
                content=body_bytes,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", payload=body_bytes),
                    "X-RH-Document-Meta": _b64json(meta),
                },
            )

        # 1. Valid PDF succeeds through real AF_UNIX SCM_RIGHTS socket and normalizes `secret-scan (sample)`
        r_pdf = put_propose(
            client,
            _make_pdf("Governed PDF over AF_UNIX", pages=2),
            {"media_type": "application/pdf", "original_filename": "wired.pdf"},
        )
        self.assertEqual(r_pdf.status_code, 200, r_pdf.text)
        prop = r_pdf.json()
        self.assertEqual([c["check"] for c in prop["preview"]["scan"]], list(governor.DOC_PROBE_CHECKS))
        self.assertEqual(prop["preview"]["scan"][4], {"check": "secret-scan", "result": "clean (sample)"})
        self.assertTrue(all(sup.received_readonly_fds))

        # 2. Valid PNG succeeds and reports dimensions
        r_png = put_propose(
            client,
            _make_png(32, 24),
            {"media_type": "image/png", "original_filename": "wired.png"},
        )
        self.assertEqual(r_png.status_code, 200, r_png.text)
        self.assertEqual(r_png.json()["preview"]["dimensions"], {"width": 32, "height": 24})

        # 3. Hostile hex-escaped JavaScript PDF is refused 422 active_content
        r_js = put_propose(
            client,
            HOSTILE_PDF_HEX_ESCAPED_JS,
            {"media_type": "application/pdf", "original_filename": "evil.pdf"},
        )
        self.assertEqual(r_js.status_code, 422, r_js.text)
        self.assertEqual(r_js.json()["code"], "active_content")

        # 4. Encrypted PDF is refused 422 encrypted
        r_enc = put_propose(
            client,
            _make_pdf("secret", extra_body=b"9 0 obj << /Encrypt << /V 4 >> >> endobj"),
            {"media_type": "application/pdf", "original_filename": "enc.pdf"},
        )
        self.assertEqual(r_enc.status_code, 422, r_enc.text)
        self.assertEqual(r_enc.json()["code"], "encrypted")

        # 5. Scanned OCR placeholder sample is normalized to empty sample (not fenced as untrusted document text)
        sup_ocr = _UnixSocketDigesterServer(force_ocr_placeholder=True)
        self.addCleanup(sup_ocr.close)
        gov_ocr = make_gov(
            {
                "documents": {
                    "cas_root": str(self.cas_root),
                    "staging_dir": str(self.staging_dir),
                    "digester_socket": sup_ocr.path,
                    "digester_uid": os.geteuid(),
                },
            }
        )
        r_ocr = put_propose(
            TestClient(http.application(self.gov.service, gov_ocr)),
            _make_pdf("", pages=1),
            {"media_type": "application/pdf", "original_filename": "scan.pdf"},
        )
        self.assertEqual(r_ocr.status_code, 200, r_ocr.text)
        self.assertEqual(r_ocr.json()["preview"]["sample"], "none (scanned; OCR after commit)")
        self.assertNotIn("BEGIN_UNTRUSTED_DATA_", r_ocr.json()["preview"]["sample"])

        # 6. Wrong supervisor UID is refused via SO_PEERCRED before sending descriptor (422 inspection_failed)
        gov_bad_uid = make_gov(
            {
                "documents": {"cas_root": str(self.cas_root), "staging_dir": str(self.staging_dir)},
                "digester": {"socket": sup.path, "uid": os.geteuid() + 1},
            }
        )
        before_fds = len(sup.received_readonly_fds)
        r_uid = put_propose(
            TestClient(http.application(self.gov.service, gov_bad_uid)),
            _make_pdf("uid check", pages=1),
            {"media_type": "application/pdf", "original_filename": "uid.pdf"},
        )
        self.assertEqual(r_uid.status_code, 422, r_uid.text)
        self.assertEqual(r_uid.json()["code"], "inspection_failed")
        self.assertEqual(len(sup.received_readonly_fds), before_fds)


if __name__ == "__main__":
    unittest.main()
