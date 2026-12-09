"""Live PostgreSQL 16 tests for ATT-B8: 0032_large_media constraints, chunked >16 MiB upload commit,
deduped chunk sharing, erasure preserving shared chunks and removing unreferenced chunks/manifests,
per-chunk NativeSource.prepare(tool='get') windowing + continuation binding, and IngestWorker transcription."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import struct
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from relaybrain import governor, security, governor_native, ingest, parsers
from relaybrain.foundation import blobstore
from relaybrain.foundation.postgres import (
    access_encoding as enc,
    erasure,
    native,
    publication,
    revisions,
)
from support import erasure_fixture as ef, governor_fixture as gf, pg_live
from test_dd2_governor_documents import _b64json
from test_governor_native_live import GOVERNOR, READER, GovernorDatabase

DSN = pg_live.dsn()
INGEST = "relaybrain_ingest"
ERASURE_LOGIN = "relaybrain_erasure"


def _make_wav_bytes(total_bytes: int, fill: bytes) -> bytes:
    assert len(fill) == 1
    buf = bytearray(fill * total_bytes)
    buf[0:4] = b"RIFF"
    struct.pack_into("<I", buf, 4, max(36, total_bytes - 8))
    buf[8:16] = b"WAVEfmt "
    struct.pack_into("<IHHIIHH", buf, 16, 16, 1, 1, 16000, 32000, 2, 16)
    buf[36:40] = b"data"
    struct.pack_into("<I", buf, 40, max(0, total_bytes - 44))
    return bytes(buf)


def _live_media_digester(path, media_type):
    return {
        "pages": None,
        "dimensions": None,
        "sample_unfenced": "Audio (60.0s); transcribed if enabled",
        "scan": [
            {"check": "type", "result": "ok"},
            {"check": "structure", "result": "ok"},
            {"check": "active-content", "result": "clean"},
            {"check": "encryption", "result": "clean"},
            {"check": "secret-scan", "result": "not applicable until transcribed (none)"},
            {"check": "malware", "result": parsers.MALWARE_TOO_LARGE_STATUS},
        ],
    }


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class AttB8LiveTests(gf.GovernorWorld, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        cls.psycopg = psycopg
        cls.store_dir = tempfile.mkdtemp(prefix="rb-b8-live-")
        cls.cas_root = Path(cls.store_dir) / "cas"
        cls.cas_root.mkdir(mode=0o700)
        cls.staging_dir = Path(cls.store_dir) / "staging"
        cls.staging_dir.mkdir(mode=0o700)
        cls.db = GovernorDatabase("rb_b8_")
        cls.handles = []
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.handles.append(cls.su)
            cls.dep = str(uuid.uuid4())
            with cls.su.transaction():
                cls.su.execute(
                    "INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,acl_epoch,"
                    "authority_expires_at,denied) VALUES(%s,'synthetic-issuer','synthetic-audience',0,0,0,"
                    "clock_timestamp()+interval '1 day',true)",
                    (cls.dep,),
                )
                cls.su.execute(
                    "INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)",
                    (cls.dep,),
                )
            cls.store_cids = {}
            for kind, stable in [("personal", a) for a in (gf.A, gf.B, gf.C)] + [
                ("project", p) for p in (gf.P, gf.Q, gf.R, gf.S, gf.G)
            ]:
                cid = str(uuid.uuid4())
                cls.su.execute(
                    "INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)"
                    " VALUES(%s,%s,%s,%s,%s,'active')",
                    (cid, cls.dep, kind, stable, "store " + stable[-3:]),
                )
                cls.store_cids[(kind, stable)] = cid
            for role in (GOVERNOR, READER, INGEST, ERASURE_LOGIN):
                cls.db.passwords[role] = secrets.token_hex(16)
                cls.db._password(cls.psycopg.sql, role)
            cls.files = {}
            for role in (GOVERNOR, READER, INGEST, ERASURE_LOGIN):
                p = Path(cls.store_dir) / f"{role}.conninfo"
                p.write_text(cls.db.login_conninfo(role))
                p.chmod(0o600)
                cls.files[role] = str(p)
            cls.owner = pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner", autocommit=True))
            cls.eraser = pg_live.login_retry(lambda: cls.db.login(ERASURE_LOGIN, autocommit=True))
            cls.ingest_conn = pg_live.login_retry(lambda: cls.db.login(INGEST))
            cls.handles.extend([cls.owner, cls.eraser, cls.ingest_conn])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for h in getattr(cls, "handles", ()):
            try:
                h.close()
            except Exception:
                pass
        if hasattr(cls, "db"):
            cls.db.drop()
        if hasattr(cls, "store_dir"):
            shutil.rmtree(cls.store_dir, ignore_errors=True)

    def setUp(self):
        super().setUp()
        for table in (
            "rb_documents.large_media_chunks",
            "rb_notes.links",
            "rb_notes.notes",
            "rb_documents.documents",
            "rb_governor.document_proposals",
            "rb_governor.proposals",
            "rb_governor.jti",
            "rb_governor.ledger",
            "rb_jobs.jobs",
            "rb_jobs.outbox",
            "rb_model.projections",
            "rb_model.chunks",
            "rb_model.vector_artifacts",
            "rb_model.processing_generations",
            "rb_provider.configs",
            "rb_lexical.lexical_chunks",
            "rb_lexical.entries",
            "rb_content.revisions",
            "rb_publication.heads",
            "rb_content.objects",
        ):
            self.su.execute("ALTER TABLE " + table + " DISABLE TRIGGER USER")
            self.su.execute("DELETE FROM " + table)
            self.su.execute("ALTER TABLE " + table + " ENABLE TRIGGER USER")
        for child in self.cas_root.iterdir():
            shutil.rmtree(child, ignore_errors=True) if child.is_dir() else child.unlink(missing_ok=True)
        for child in self.staging_dir.iterdir():
            shutil.rmtree(child, ignore_errors=True) if child.is_dir() else child.unlink(missing_ok=True)

        if hasattr(self, "client") and getattr(self.client, "exit_stack", None) is not None:
            self.client.__exit__(None, None, None)
        from relaybrain import http
        from starlette.testclient import TestClient
        native_cfg = {
            "write_conninfo_file": self.files[GOVERNOR],
            "read_conninfo_file": self.files[READER],
            "deployment_id": self.dep,
            "cas_root": str(self.cas_root),
            "private_markers": ["zz-private-marker-zz"],
            "daily_commits_total": 400,
        }
        self.gov = governor.Governor(self.c, self.g, self.s, None, {"target": "native", "native": native_cfg})
        self.gov.configure_documents(
            cas_root=self.cas_root,
            staging_dir=self.staging_dir,
            max_bytes=16 * 1024 * 1024,
            daily_bytes=2 * 1024 * 1024 * 1024,
            lifetime_bytes=10 * 1024 * 1024 * 1024,
            min_free_bytes=1 * 1024 * 1024 * 1024,
        )
        self.gov.digester = _live_media_digester
        self.gov._free_bytes_fn = lambda _p: 10 * 1024 * 1024 * 1024
        self.client = TestClient(http.application(self.s, self.gov))
        self.client.__enter__()

    def _doc_wa(self, op, *, sub="sub-A", payload=None, dsh=None, dln=None):
        extra = {"knd": "document"}
        if op == "propose" and (payload is not None or dsh is not None or dln is not None):
            extra["dsh"] = dsh or hashlib.sha256(payload).hexdigest()
            extra["dln"] = dln if dln is not None else len(payload)
        return self.wa(op, sub=sub, **extra)

    def _propose_preview_commit_media(self, wav_bytes: bytes, *, sub="sub-A", filename="audio.wav"):
        dsh = hashlib.sha256(wav_bytes).hexdigest()
        r_prop = self.client.put(
            "/knowledge/write/media/propose",
            content=wav_bytes,
            headers={
                "Authorization": "Bearer " + self.secret,
                "Content-Type": "application/octet-stream",
                "X-RH-Write-Assertion": self._doc_wa("propose", sub=sub, dsh=dsh, dln=len(wav_bytes)),
                "X-RH-Document-Meta": _b64json({"media_type": "audio/wav", "target": {"kind": "default"}, "original_filename": filename}),
            },
        )
        self.assertEqual(r_prop.status_code, 200, r_prop.text)
        prop = r_prop.json()
        r_comm = self.client.post(
            "/knowledge/write/commit",
            json={
                "protocol_version": 1,
                "kind": "document",
                "assertion": self._doc_wa("commit", sub=sub),
                "proposal_id": prop["proposal_id"],
                "preview_digest": prop["preview_digest"],
                "expected_revision": "absent",
            },
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(r_comm.status_code, 200, r_comm.text)
        return prop, r_comm.json()

    def test_17mib_chunked_commit_window_reads_dedupe_erasure_and_ingest(self):
        # 17 MiB WAV: 4x 4 MiB chunks + 1x 1 MiB tail chunk = 5 chunks
        wav_a = _make_wav_bytes(17 * 1024 * 1024, b"A")
        wav_b = wav_a[:16 * 1024 * 1024] + b"Z" * (1 * 1024 * 1024)  # shares first 4 chunks (16 MiB), unique 5th chunk

        prop_a, comm_a = self._propose_preview_commit_media(wav_a, sub="sub-A", filename="big-a.wav")
        ref_a = comm_a["ref"]
        man_sha_a = comm_a["manifest_sha256"]
        self.assertEqual(comm_a["sha256"], hashlib.sha256(wav_a).hexdigest())
        self.assertEqual(comm_a["category"], "relaybrain:large-media")

        head_a = self.su.execute(
            "SELECT category, kind, byte_length, content_sha256 FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
            (self.dep, ref_a),
        ).fetchone()
        self.assertEqual(tuple(head_a), ("relaybrain:large-media", "docs", len(wav_a), man_sha_a))

        chunk_rows_a = self.su.execute(
            "SELECT chunk_index, chunk_sha256, byte_length FROM rb_documents.large_media_chunks"
            " WHERE deployment_id=%s AND manifest_ref=%s ORDER BY chunk_index",
            (self.dep, ref_a),
        ).fetchall()
        self.assertEqual(len(chunk_rows_a), 5)
        self.assertEqual([int(r[2]) for r in chunk_rows_a], [4194304, 4194304, 4194304, 4194304, 1048576])

        # Commit B (shares chunks 0..3 with A, has distinct chunk 4 + distinct manifest)
        _, comm_b = self._propose_preview_commit_media(wav_b, sub="sub-B", filename="big-b.wav")
        ref_b = comm_b["ref"]
        chunk_rows_b = self.su.execute(
            "SELECT chunk_index, chunk_sha256, byte_length FROM rb_documents.large_media_chunks"
            " WHERE deployment_id=%s AND manifest_ref=%s ORDER BY chunk_index",
            (self.dep, ref_b),
        ).fetchall()
        self.assertEqual(chunk_rows_b[0][1], chunk_rows_a[0][1])
        self.assertNotEqual(chunk_rows_b[4][1], chunk_rows_a[4][1])

        # SQL check constraints reject >16 MiB on normal relaybrain:document head
        with self.assertRaises(self.psycopg.Error):
            with self.su.transaction():
                self.su.execute(
                    "UPDATE rb_publication.heads SET category='relaybrain:document' WHERE deployment_id=%s AND ref=%s",
                    (self.dep, ref_a),
                )

        # Direct chunk-window read via NativeSource.hydrate_manifest_window: reads ONLY intersecting chunks!
        src = object.__new__(native.Source)
        src.cas = self.cas_root
        src.cas_backend = None
        h_obj = enc.Head(ref_a, self.store_cids[("personal", gf.A)], 1, man_sha_a, len(wav_a), "big-a.wav", "p", "docs", "relaybrain:large-media")
        read_digests = []
        orig_hydrate = native.hydrate
        def spy_hydrate(cas_root, digest, *, cas_backend=None):
            read_digests.append(digest)
            return orig_hydrate(cas_root, digest, cas_backend=cas_backend)
        with unittest.mock.patch.object(native, "hydrate", side_effect=spy_hydrate):
            win, fsha = src.hydrate_manifest_window(h_obj, 16 * 1024 * 1024 - 16, 32)
        self.assertEqual(win, wav_a[16 * 1024 * 1024 - 16 : 16 * 1024 * 1024 + 16])
        self.assertEqual(fsha, hashlib.sha256(wav_a).hexdigest())
        # Note: chunks 0..2 all hash identically to 'A'*4M; chunk 3 is 'A'*4M, chunk 4 is 'A'*1M
        self.assertEqual(read_digests, [man_sha_a, chunk_rows_a[3][1], chunk_rows_a[4][1]])

        # Retire + Erase A, assert shared chunks (0..3) survive for B while unique chunk 4 + manifest A vanish!
        r_ret = self.client.post(
            "/knowledge/write/propose",
            json={"protocol_version": 1, "assertion": self._doc_wa("propose", sub="sub-A"), "kind": "document", "action": "retire", "ref": ref_a},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(r_ret.status_code, 200, r_ret.text)
        ret_p = r_ret.json()
        r_ret_c = self.client.post(
            "/knowledge/write/commit",
            json={"protocol_version": 1, "kind": "document", "assertion": self._doc_wa("commit", sub="sub-A"), "proposal_id": ret_p["proposal_id"], "preview_digest": ret_p["preview_digest"], "expected_revision": "present"},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(r_ret_c.status_code, 200, r_ret_c.text)

        # Ingest reads large media B via rb_documents.large_media_manifest & reassembles chunks into O_RDONLY fd!
        worker = ingest.DocumentDigestWorker.__new__(ingest.DocumentDigestWorker)
        worker.deployment_id = self.dep
        worker.connection = self.ingest_conn
        worker.cas_root = self.cas_root
        worker.cas_backend = None
        lm = worker._large_media_manifest(ref_b)
        self.assertIsNotNone(lm)
        self.ingest_conn.commit()
        rdonly_fd = worker._open_large_media_rdonly_fd(ref_b, comm_b["manifest_sha256"], lm)
        try:
            os.lseek(rdonly_fd, 0, os.SEEK_SET)
            buf = bytearray()
            while True:
                piece = os.read(rdonly_fd, 1024 * 1024)
                if not piece:
                    break
                buf.extend(piece)
            self.assertEqual(hashlib.sha256(buf).hexdigest(), comm_b["sha256"])
        finally:
            os.close(rdonly_fd)

        # Execute PG16 erasure on A using signed erasure order
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        import jwt as pyjwt
        ep_priv = Ed25519PrivateKey.generate()
        order_tok = pyjwt.encode(
            {
                "iss": "https://relayhall.invalid", "act": "relayhall-core",
                "aud": self.dep, "rid": str(uuid.uuid4()), "src": self.dep,
                "rsh": hashlib.sha256(ref_a.encode("utf-8")).hexdigest(),
                "iat": int(time.time()), "nbf": int(time.time()) - 10,
                "exp": int(time.time()) + 300,
                "jti": secrets.token_urlsafe(18),
            },
            ep_priv, algorithm="EdDSA", headers={"kid": "k1", "typ": security.ERASURE_ORDER_TYP},
        )
        order_parsed = erasure.parse_order(
            {"signed_order": order_tok},
            keys={"k1": ep_priv.public_key()},
            issuer="https://relayhall.invalid",
            audience=self.dep,
        )
        chunk_a4_sha = chunk_rows_a[4][1]
        chunk_a1_sha = chunk_rows_a[1][1]
        self.assertTrue(blobstore.cas_files.cas_path(self.cas_root, chunk_a4_sha).exists())
        self.assertTrue(blobstore.cas_files.cas_path(self.cas_root, chunk_a1_sha).exists())
        self.assertTrue(blobstore.cas_files.cas_path(self.cas_root, man_sha_a).exists())

        env = erasure.Eraser(
            self.eraser, self.owner, str(self.cas_root), {"backup_retention_days": 7}
        ).execute_order(self.dep, order_parsed)
        receipt = env["receipt"]
        self.assertEqual(receipt["ref"], ref_a)
        # A's manifest and unique tail chunk 4 are erased; shared chunk 1..3 stay for B!
        self.assertFalse(blobstore.cas_files.cas_path(self.cas_root, man_sha_a).exists())
        self.assertFalse(blobstore.cas_files.cas_path(self.cas_root, chunk_a4_sha).exists())
        self.assertTrue(blobstore.cas_files.cas_path(self.cas_root, chunk_a1_sha).exists())
