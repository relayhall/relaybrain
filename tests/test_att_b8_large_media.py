"""Unit tests for ATT-B8: Large media (audio/video only, up to 256 MiB, <=4 MiB CAS chunk manifests,
independent 1/2 staging ceiling, size-scaled TTL, AV 'not scanned: too large', descriptor write.media,
windowed manifest reads, and 16 MiB document cap preservation)."""
from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import struct
import tempfile
import unittest
from unittest import mock

from relaybrain import governor, parsers
from relaybrain.foundation import blobstore
from relaybrain.foundation.postgres import access_encoding as enc
from relaybrain.foundation.postgres import deployment_config, native
from test_dd2_governor_documents import FakePgDocumentStore, _b64json, fixture_digester
from support import governor_fixture as gf


def _make_wav_header(total_bytes: int = 64) -> bytes:
    body = max(64, total_bytes)
    data = bytearray(body)
    data[0:4] = b"RIFF"
    struct.pack_into("<I", data, 4, max(36, body - 8))
    data[8:16] = b"WAVEfmt "
    struct.pack_into("<IHHIIHH", data, 16, 16, 1, 1, 16000, 32000, 2, 16)
    data[36:40] = b"data"
    struct.pack_into("<I", data, 40, max(0, body - 44))
    return bytes(data)


def _media_digester_stub(path, media_type):
    data = pathlib.Path(path).read_bytes() if os.path.getsize(path) <= 1024 * 1024 else b"RIFF....WAVEfmt "
    return {
        "pages": None,
        "dimensions": None,
        "sample_unfenced": "Audio (5.0s); transcribed if enabled",
        "scan": [
            {"check": "type", "result": "ok"},
            {"check": "structure", "result": "ok"},
            {"check": "active-content", "result": "clean"},
            {"check": "encryption", "result": "clean"},
            {"check": "secret-scan", "result": "not applicable until transcribed (none)"},
            {"check": "malware", "result": parsers.MALWARE_TOO_LARGE_STATUS},
        ],
    }


class FakeChunkStore(FakePgDocumentStore):
    def open_large_media_counts(self, account):
        import time
        now = int(time.time())
        with self.lock:
            live = [
                p for p in self.document_proposals.values()
                if p.get("upload_class") == "large_media"
                and p["state"] in ("open", "committing")
                and p["expires_epoch"] > now
            ]
            mine = [p for p in live if p["account"] == account]
            return len(mine), len(live)

    def open_document_counts(self, account):
        import time
        now = int(time.time())
        with self.lock:
            live = [
                p for p in self.document_proposals.values()
                if p.get("upload_class", "document") == "document"
                and p["state"] in ("open", "committing")
                and p["expires_epoch"] > now
            ]
            mine = [p for p in live if p["account"] == account]
            return len(mine), sum(int(p["byte_length"]) for p in mine), sum(int(p["byte_length"]) for p in live)

    def insert_document_proposal(
        self, v, event, state_ledger, *,
        max_open_proposals_per_account=8,
        max_staged_bytes_per_account=128 * 1024 * 1024,
        max_staged_bytes_global=512 * 1024 * 1024,
        max_open_large_media_per_account=1,
        max_open_large_media_global=2,
    ):
        import time
        now = int(time.time())
        upload_class = v.get("upload_class") or "document"
        with self.lock:
            if upload_class == "large_media":
                live = [
                    p for p in self.document_proposals.values()
                    if p.get("upload_class") == "large_media"
                    and p["state"] in ("open", "committing")
                    and p["expires_epoch"] > now
                ]
                mine = [p for p in live if p["account"] == v["account"]]
                if len(mine) >= max_open_large_media_per_account or len(live) >= max_open_large_media_global:
                    raise governor.Refusal("staging_full")
                self.document_proposals[v["proposal_id"]] = dict(v, expires_epoch=int(v["expires"]), state="open")
                state_ledger.write_event(event)
                return
        return super().insert_document_proposal(
            v, event, state_ledger,
            max_open_proposals_per_account=max_open_proposals_per_account,
            max_staged_bytes_per_account=max_staged_bytes_per_account,
            max_staged_bytes_global=max_staged_bytes_global,
        )


class AttB8UnitTests(gf.GovernorWorld, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.doc_dir = pathlib.Path(tempfile.mkdtemp(prefix="rb-att-b8-unit-"))
        self.cas_root = self.doc_dir / "cas"
        self.cas_root.mkdir(mode=0o700)
        self.staging_dir = self.doc_dir / "staging"
        self.staging_dir.mkdir(mode=0o700)
        import uuid
        store_cids = {("personal", acct): str(uuid.uuid4()) for acct in (gf.A, gf.B, gf.C)}
        for proj in (gf.P, gf.Q, gf.R, gf.S, gf.G):
            store_cids[("project", proj)] = str(uuid.uuid4())
        self.fake_native = FakeChunkStore(self.c, self.gov.deployment, self.cas_root, store_cids)
        self.gov.native = self.fake_native
        self.gov.doc_store = self.fake_native
        self.gov.doc_state = self.gov.state
        self.gov.shared_cid = self.fake_native.base_ids["shared"]
        self.gov.public_cid = self.fake_native.base_ids["public"]
        self.gov.configure_documents(
            cas_root=self.cas_root,
            staging_dir=self.staging_dir,
            max_bytes=16 * 1024 * 1024,
            max_open_proposals_per_account=8,
            max_staged_bytes_per_account=128 * 1024 * 1024,
            max_staged_bytes_global=512 * 1024 * 1024,
            daily_bytes=1024 * 1024 * 1024,
            min_free_bytes=2 * 1024 * 1024 * 1024,
        )
        self.gov.digester = _media_digester_stub

    def tearDown(self):
        shutil.rmtree(self.doc_dir, ignore_errors=True)
        super().tearDown()

    def doc_wa(self, op="propose", sub="sub-A", dsh=None, dln=None, **extra):
        changes = {"knd": "document", **extra}
        if op == "propose":
            if dsh is not None:
                changes["dsh"] = dsh
            if dln is not None:
                changes["dln"] = dln
        return self.wa(op, sub=sub, **changes)

    def test_descriptor_and_config_keep_document_at_16mib_and_add_media_at_256mib(self):
        desc = self.gov.descriptor_write()
        self.assertEqual(desc["document"]["maxBytes"], 16 * 1024 * 1024)
        self.assertEqual(desc["media"]["maxBytes"], 256 * 1024 * 1024)
        self.assertEqual(desc["media"]["mediaTypes"], sorted(parsers.AUDIO_VIDEO_MEDIA_TYPES))
        cfg = deployment_config._documents_config({"max_bytes": 16 * 1024 * 1024})
        self.assertEqual(cfg.max_bytes, 16 * 1024 * 1024)
        self.assertEqual(cfg.media_max_bytes, 256 * 1024 * 1024)
        self.assertEqual(cfg.media_max_open_proposals_per_account, 1)
        self.assertEqual(cfg.media_max_open_proposals_global, 2)
        with self.assertRaises(ValueError):
            deployment_config._documents_config({"max_bytes": 16 * 1024 * 1024 + 1})
        with self.assertRaises(ValueError):
            deployment_config._documents_config({"media_max_bytes": 256 * 1024 * 1024 + 1})

    def test_document_route_still_refuses_above_16mib_even_for_audio(self):
        dln = 16 * 1024 * 1024 + 1
        dsh = "a" * 64
        tok = self.doc_wa("propose", dsh=dsh, dln=dln)
        status, ans = self.gov.propose_document_stream(
            assertion=tok,
            meta_header=_b64json({"media_type": "audio/wav", "target": {"kind": "default"}}),
            content_type="application/octet-stream",
            stream=iter(()),
        )
        self.assertEqual(status, 413)
        self.assertEqual(ans["code"], "too_large")

    def test_media_route_refuses_non_audio_video_and_over_256mib(self):
        dln = 20 * 1024 * 1024
        dsh = "b" * 64
        for bad_mime in ("application/pdf", "text/plain", "image/png", "text/markdown"):
            tok = self.doc_wa("propose", dsh=dsh, dln=dln)
            status, ans = self.gov.propose_media_stream(
                assertion=tok,
                meta_header=_b64json({"media_type": bad_mime, "target": {"kind": "default"}}),
                content_type="application/octet-stream",
                stream=iter(()),
            )
            self.assertEqual(status, 415, bad_mime)
            self.assertEqual(ans["code"], "media_type_unsupported")

        over = 256 * 1024 * 1024 + 1
        tok_over = self.doc_wa("propose", dsh="c" * 64, dln=over)
        st2, ans2 = self.gov.propose_media_stream(
            assertion=tok_over,
            meta_header=_b64json({"media_type": "video/mp4", "target": {"kind": "default"}}),
            content_type="application/octet-stream",
            stream=iter(()),
        )
        self.assertEqual(st2, 413)
        self.assertEqual(ans2["code"], "too_large")

    def test_large_media_http_put_route_staging_ceiling_and_scaled_ttl(self):
        wav1 = _make_wav_header(4096)
        wav2 = _make_wav_header(8192)
        h1 = hashlib.sha256(wav1).hexdigest()
        h2 = hashlib.sha256(wav2).hexdigest()
        r1 = self.client.put(
            "/knowledge/write/media/propose",
            content=wav1,
            headers={
                "Authorization": "Bearer " + self.secret,
                "Content-Type": "application/octet-stream",
                "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-A", dsh=h1, dln=len(wav1)),
                "X-RH-Document-Meta": _b64json({"media_type": "audio/wav", "target": {"kind": "default"}, "original_filename": "clip1.wav"}),
            },
        )
        self.assertEqual(r1.status_code, 200, r1.text)
        p1 = r1.json()
        pid1 = p1["proposal_id"]
        row1 = self.fake_native.document_proposals[pid1]
        self.assertEqual(row1["upload_class"], "large_media")
        import time
        ttl1 = row1["expires_epoch"] - int(time.time())
        self.assertGreaterEqual(len(row1["manifest_chunks"]), 1)
        self.assertGreaterEqual(ttl1, 595)
        self.assertLessEqual(ttl1, 605)

        # Account A already has 1 open large-media proposal -> 2nd for Account A refused staging_full (429)
        r_dup_a = self.client.put(
            "/knowledge/write/media/propose",
            content=wav2,
            headers={
                "Authorization": "Bearer " + self.secret,
                "Content-Type": "application/octet-stream",
                "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-A", dsh=h2, dln=len(wav2)),
                "X-RH-Document-Meta": _b64json({"media_type": "audio/wav", "target": {"kind": "default"}}),
            },
        )
        self.assertEqual(r_dup_a.status_code, 429)
        self.assertEqual(r_dup_a.json()["code"], "staging_full")

        # Document staging quota for A stays unaffected (8 / 128 MiB independent of large media)
        doc_bytes = b"plain note document"
        r_doc = self.client.put(
            "/knowledge/write/document/propose",
            content=doc_bytes,
            headers={
                "Authorization": "Bearer " + self.secret,
                "Content-Type": "application/octet-stream",
                "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-A", dsh=hashlib.sha256(doc_bytes).hexdigest(), dln=len(doc_bytes)),
                "X-RH-Document-Meta": _b64json({"media_type": "text/plain", "target": {"kind": "default"}}),
            },
        )
        self.assertEqual(r_doc.status_code, 200, r_doc.text)

        # Account B can take slot 2 globally; Account C hits global ceiling of 2 -> staging_full (429)
        r_b = self.client.put(
            "/knowledge/write/media/propose",
            content=wav2,
            headers={
                "Authorization": "Bearer " + self.secret,
                "Content-Type": "application/octet-stream",
                "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-B", dsh=h2, dln=len(wav2)),
                "X-RH-Document-Meta": _b64json({"media_type": "audio/wav", "target": {"kind": "default"}}),
            },
        )
        self.assertEqual(r_b.status_code, 200, r_b.text)
        r_c = self.client.put(
            "/knowledge/write/media/propose",
            content=wav2,
            headers={
                "Authorization": "Bearer " + self.secret,
                "Content-Type": "application/octet-stream",
                "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-C", dsh=h2, dln=len(wav2)),
                "X-RH-Document-Meta": _b64json({"media_type": "audio/wav", "target": {"kind": "default"}}),
            },
        )
        self.assertEqual(r_c.status_code, 429)
        self.assertEqual(r_c.json()["code"], "staging_full")

    def test_large_media_ttl_scales_linearly_by_16mib_chunks(self):
        import time
        dln = 33 * 1024 * 1024  # ceil(33 / 16) = 3 -> 540 + 3*60 = 720s
        expected_ttl = 540 + 60 * 3
        head = _make_wav_header(4096)
        zeros = b"\x00" * (1024 * 1024)
        parts = [head] + [b"\x00" * (1024 * 1024 - len(head))] + [zeros] * 32
        h = hashlib.sha256()
        for part in parts:
            h.update(part)
        dsh = h.hexdigest()
        self.fake_native.free_bytes = 10 * 1024 * 1024 * 1024
        self.gov._free_bytes_fn = lambda _p: self.fake_native.free_bytes
        before = int(time.time())
        tok = self.doc_wa("propose", sub="sub-A", dsh=dsh, dln=dln)
        st, ans = self.gov.propose_media_stream(
            assertion=tok,
            meta_header=_b64json({"media_type": "audio/wav", "target": {"kind": "default"}}),
            content_type="application/octet-stream",
            stream=iter(parts),
        )
        after = int(time.time())
        self.assertEqual(st, 200, ans)
        prop = self.fake_native.document_proposals[ans["proposal_id"]]
        self.assertGreaterEqual(prop["expires_epoch"] - before, expected_ttl)
        self.assertLessEqual(prop["expires_epoch"] - after, expected_ttl)

    def test_probe_file_reports_not_scanned_too_large_above_16mib(self):
        fd, path_str = tempfile.mkstemp(prefix="rb-probe-lm-", dir=str(self.doc_dir))
        os.close(fd)
        p = pathlib.Path(path_str)
        try:
            with open(p, "wb") as f:
                f.write(_make_wav_header(4096))
                f.seek(16 * 1024 * 1024 + 512)
                f.write(b"\x00")
            with mock.patch.object(parsers, "probe_audio_video", return_value=(12.5, True)):
                res = parsers.probe_document(p, "audio/wav")
            self.assertEqual(res.status, "ok")
            malware_entry = next(item for item in res.scan if item["check"] == "malware")
            self.assertEqual(malware_entry["result"], "not scanned: too large")
        finally:
            p.unlink(missing_ok=True)

    def test_access_encoding_head_cap_keeps_documents_at_16mib_and_allows_256mib_for_large_media(self):
        h_ok = enc.Head("doc/" + "1" * 32, "11111111-1111-1111-1111-111111111111", 1, "a" * 64,
                        17 * 1024 * 1024, "big.wav", "p", "docs", "relaybrain:large-media")
        h_ok.entry()
        h_bad = enc.Head("doc/" + "2" * 32, "11111111-1111-1111-1111-111111111111", 1, "a" * 64,
                         17 * 1024 * 1024, "doc.pdf", "p", "docs", "relaybrain:document")
        with self.assertRaises(ValueError):
            h_bad.entry()

    def test_hydrate_manifest_window_reads_only_overlapping_chunks_and_verifies_sha(self):
        c0 = b"A" * 4194304
        c1 = b"B" * 4194304
        c2 = b"C" * 1024
        whole = c0 + c1 + c2
        chunks = [
            {"index": 0, "offset": 0, "length": len(c0), "sha256": hashlib.sha256(c0).hexdigest()},
            {"index": 1, "offset": len(c0), "length": len(c1), "sha256": hashlib.sha256(c1).hexdigest()},
            {"index": 2, "offset": len(c0) + len(c1), "length": len(c2), "sha256": hashlib.sha256(c2).hexdigest()},
        ]
        m_bytes, m_sha = blobstore.canonical_large_media_manifest(
            whole_sha256=hashlib.sha256(whole).hexdigest(),
            total_bytes=len(whole),
            media_type="audio/wav",
            chunks=chunks,
        )
        backend_reads = []

        class TrackingCasBackend:
            def __init__(self, store):
                self._s = store
            def get(self, digest):
                backend_reads.append(digest)
                return self._s[digest]

        store_map = {
            m_sha: m_bytes,
            chunks[0]["sha256"]: c0,
            chunks[1]["sha256"]: c1,
            chunks[2]["sha256"]: c2,
        }
        src = object.__new__(native.Source)
        src.cas = self.cas_root
        src.cas_backend = TrackingCasBackend(store_map)
        head = enc.Head("doc/" + "3" * 32, "11111111-1111-1111-1111-111111111111", 1, m_sha,
                        len(whole), "big.wav", "p", "docs", "relaybrain:large-media")
        # Window inside chunk 1 only -> chunk 0 and chunk 2 are NOT touched
        win, fsha = src.hydrate_manifest_window(head, 4194304 + 10, 50)
        self.assertEqual(win, b"B" * 50)
        self.assertEqual(fsha, hashlib.sha256(whole).hexdigest())
        self.assertEqual(backend_reads, [m_sha, chunks[1]["sha256"]])

        # Corrupt chunk 2 -> window in chunk 1 still succeeds, window touching chunk 2 refuses!
        store_map[chunks[2]["sha256"]] = b"X" * 1024
        src.hydrate_manifest_window(head, 4194304 + 10, 50)
        with self.assertRaises(native.ContentRefused):
            src.hydrate_manifest_window(head, 8388608, 10)

    def test_native_application_media_propose_route_and_fail_closed_auth(self):
        from starlette.testclient import TestClient

        src = object.__new__(native.Source)
        src.guardian = self.g
        src.governor = self.gov
        src.notes_driver = None
        src.stats_control = None
        src.drivers = ()
        src.enable_mcp = False
        src.with_codemap = False
        src.ready = None
        src.categories = ()
        monitor_ok = True
        src.monitor = lambda: monitor_ok

        app = native.application(src, governor=self.gov)
        client = TestClient(app)

        wav = _make_wav_header(4096)
        wa = self.doc_wa("propose", sub="sub-A", dsh=hashlib.sha256(wav).hexdigest(), dln=len(wav))
        meta = _b64json({"media_type": "audio/wav", "target": {"kind": "default"}, "original_filename": "native.wav"})

        # Unauthorized channel token -> fail closed 401
        r_unauth = client.put(
            "/knowledge/write/media/propose",
            content=wav,
            headers={
                "Authorization": "Bearer wrong-secret",
                "Content-Type": "application/octet-stream",
                "X-RH-Write-Assertion": wa,
                "X-RH-Document-Meta": meta,
            },
        )
        self.assertEqual(r_unauth.status_code, 401)
        self.assertEqual(r_unauth.json()["error"], "refused")

        # Missing write assertion -> fail closed 401/403 (never 200 or 404)
        r_no_wa = client.put(
            "/knowledge/write/media/propose",
            content=wav,
            headers={
                "Authorization": "Bearer " + self.secret,
                "Content-Type": "application/octet-stream",
                "X-RH-Document-Meta": meta,
            },
        )
        self.assertIn(r_no_wa.status_code, (401, 403), r_no_wa.text)

        # Monitor down -> fail closed 503 unavailable
        monitor_ok = False
        r_down = client.put(
            "/knowledge/write/media/propose",
            content=wav,
            headers={
                "Authorization": "Bearer " + self.secret,
                "Content-Type": "application/octet-stream",
                "X-RH-Write-Assertion": wa,
                "X-RH-Document-Meta": meta,
            },
        )
        self.assertEqual(r_down.status_code, 503)
        self.assertEqual(r_down.json()["code"], "unavailable")
        monitor_ok = True

        # Non-audio media_type -> fail closed 415
        txt = b"not audio"
        r_bad_type = client.put(
            "/knowledge/write/media/propose",
            content=txt,
            headers={
                "Authorization": "Bearer " + self.secret,
                "Content-Type": "application/octet-stream",
                "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-A", dsh=hashlib.sha256(txt).hexdigest(), dln=len(txt)),
                "X-RH-Document-Meta": _b64json({"media_type": "text/plain", "target": {"kind": "default"}}),
            },
        )
        self.assertEqual(r_bad_type.status_code, 415)

        # Wrong HTTP verb -> 405
        r_post = client.post(
            "/knowledge/write/media/propose",
            content=wav,
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(r_post.status_code, 405)

        # Valid PUT /knowledge/write/media/propose through native.application -> 200
        r_ok = client.put(
            "/knowledge/write/media/propose",
            content=wav,
            headers={
                "Authorization": "Bearer " + self.secret,
                "Content-Type": "application/octet-stream",
                "X-RH-Write-Assertion": wa,
                "X-RH-Document-Meta": meta,
            },
        )
        self.assertEqual(r_ok.status_code, 200, r_ok.text)
        pid = r_ok.json()["proposal_id"]
        self.assertEqual(self.fake_native.document_proposals[pid]["upload_class"], "large_media")
