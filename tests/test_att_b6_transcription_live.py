"""Live PostgreSQL 16 integration tests for ATT-B6: reading rb_provider.digestion_settings (0030)
as relaybrain_ingest, transcription off -> absent:stored-only-transcription-off, local speaches
transcription -> .text head + lexical chunks, and secret hit -> quarantined."""
from __future__ import annotations

import hashlib
import http.server
import json
import secrets
import shutil
import socketserver
import subprocess
import tempfile
import threading
import unittest
import uuid
from pathlib import Path

from relaybrain import ingest, parsers
from relaybrain.foundation.postgres import cas_files, digestion_settings
from support import pg_live
from test_dd4_post_commit_digestion import StubDigesterClient

DSN = pg_live.dsn()
HAS_FFMPEG = shutil.which("ffmpeg") is not None and shutil.which("ffprobe") is not None


@unittest.skipUnless(DSN and HAS_FFMPEG, "disposable PG16 (RB_TEST_PG_DSN) and ffmpeg required")
class TranscriptionLivePgTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = pg_live.OperatorDatabase("rb_b6_")
        cls._tmp = tempfile.TemporaryDirectory(prefix="rb-b6-live-")
        cls.tmp_path = Path(cls._tmp.name)
        cls.wav_path = cls.tmp_path / "sample.wav"
        subprocess.run(
            ["ffmpeg", "-y", "-v", "error", "-threads", "1", "-f", "lavfi", "-i", "sine=frequency=440:duration=1.5", "-ac", "1", "-ar", "16000", str(cls.wav_path)],
            stdin=subprocess.DEVNULL,
            timeout=30,
            check=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()
        cls.db.drop()

    def _run_speaches_mock(self, replies: list[str]):
        it = iter(replies)
        calls: list[bytes] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                calls.append(self.rfile.read(length))
                out = json.dumps({"text": next(it, "")}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1], calls

    def _seed_pg_doc(self, cas_root: Path, dep_id: str, comp_id: str, raw: bytes, media_type: str) -> str:
        sha = hashlib.sha256(raw).hexdigest()
        cas_p = cas_files.cas_path(cas_root, sha)
        cas_p.parent.mkdir(parents=True, exist_ok=True)
        if not cas_p.exists():
            cas_p.write_bytes(raw)
        doc_ref = "doc/" + secrets.token_hex(16)
        with self.db.connect() as conn:
            with conn.transaction():
                conn.execute("SET LOCAL session_replication_role=replica")
                conn.execute(
                    "INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,"
                    "acl_epoch,authority_expires_at,denied) VALUES(%s,'i','a',0,0,0,clock_timestamp()+interval '1 day',true) "
                    "ON CONFLICT (id) DO NOTHING",
                    (dep_id,),
                )
                conn.execute(
                    "INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s) ON CONFLICT (deployment_id) DO NOTHING",
                    (dep_id,),
                )
                conn.execute(
                    "INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state) "
                    "VALUES(%s,%s,'personal',%s,'b6','active') ON CONFLICT (id) DO NOTHING",
                    (comp_id, dep_id, str(uuid.uuid4())),
                )
                conn.execute(
                    "INSERT INTO rb_content.objects(digest,media_type,byte_length) "
                    "VALUES(%s,%s,%s) ON CONFLICT DO NOTHING",
                    (sha, media_type, len(raw)),
                )
                conn.execute(
                    "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,"
                    "kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,'Voice note','docs','relaybrain:document',1,false)",
                    (dep_id, doc_ref, comp_id, sha, len(raw)),
                )
                conn.execute(
                    "INSERT INTO rb_documents.documents(deployment_id,ref,compartment_id,owner_account,captured_by,"
                    "authority,media_type,byte_length,original_filename,digestion_state,review_paused,tombstoned,erased) "
                    "VALUES(%s,%s,%s,'acct-A','relaybrain/acct-A','human-authored',%s,%s,'voice-note.wav','queued',false,false,false)",
                    (dep_id, doc_ref, comp_id, media_type, len(raw)),
                )
        with self.db.login("relaybrain_ingest") as wconn:
            with wconn.transaction():
                ingest.enqueue_document_digest(wconn, dep_id, doc_ref)
        return doc_ref

    def test_live_pg_reads_digestion_settings_off_on_and_quarantine(self):
        cas_root = self.tmp_path / "cas"
        cas_root.mkdir(parents=True, exist_ok=True)
        raw = self.wav_path.read_bytes()
        port, calls = self._run_speaches_mock([
            "Live PostgreSQL voice transcript verified.",
            "Secret transcript Bearer live-pg-token-0123456789abcdef inside voice note.",
        ])

        class RealMediaDigesterClient(StubDigesterClient):
            def probe_fd(self, fd, mt, **kwargs):
                return parsers.probe_document(fd, mt)
            def extract_audio_fd(self, fd, mt, *, offset_seconds=0.0, duration_seconds=240.0, timeout=120.0):
                return parsers.extract_audio_segment(fd, mt, offset_seconds=offset_seconds, duration_seconds=duration_seconds)

        dep_id = str(uuid.uuid4())
        comp_id = str(uuid.uuid4())

        # 1. Default settings (no row in rb_provider.digestion_settings => transcription off)
        ref_off = self._seed_pg_doc(cas_root, dep_id, comp_id, raw, "audio/wav")
        with self.db.login("relaybrain_ingest") as wconn:
            worker = ingest.DocumentDigestWorker(
                wconn,
                dep_id,
                cas_root=cas_root,
                digester_client=RealMediaDigesterClient(),
                local_asr_endpoint=f"http://127.0.0.1:{port}",
                transcription_quota_state=ingest.StateFile(self.tmp_path / "quota-live.json"),
                free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
            )
            res_off = worker.cycle(limit=5)
        self.assertIn((ref_off, "stored-only:transcription-off"), res_off["outcomes"])
        self.assertEqual(len(calls), 0)

        # 2. Enable local transcription in rb_provider.digestion_settings (0030)
        with self.db.login("relaybrain_ingest") as wconn:
            with wconn.transaction():
                digestion_settings.save_settings(
                    wconn,
                    dep_id,
                    {
                        "embeddings": {"mode": "text", "provider": "local"},
                        "ocr": {"enabled": True, "languages": ["eng", "pol"]},
                        "transcription": {
                            "enabled": True,
                            "provider": "local",
                            "providerName": "speaches",
                            "model": "faster-whisper-small",
                            "maxMinutesPerFile": 60,
                            "maxMinutesPerDay": 240,
                        },
                    },
                    updated_by="paulina@example.com",
                    step_up_confirmed=True,
                )

        # Clean transcript -> .text head + lexical chunks in PG16
        ref_ok = self._seed_pg_doc(cas_root, dep_id, comp_id, raw + b"\x00\x00", "audio/wav")
        with self.db.login("relaybrain_ingest") as wconn:
            worker = ingest.DocumentDigestWorker(
                wconn,
                dep_id,
                cas_root=cas_root,
                digester_client=RealMediaDigesterClient(),
                local_asr_endpoint=f"http://127.0.0.1:{port}",
                transcription_quota_state=ingest.StateFile(self.tmp_path / "quota-live.json"),
                free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
            )
            res_ok = worker.cycle(limit=5)
        self.assertIn((ref_ok, "done"), res_ok["outcomes"])

        with self.db.connect() as conn:
            doc_row = conn.execute(
                "SELECT digestion_state, derived_ref, enriched_by FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
                (dep_id, ref_ok),
            ).fetchone()
            self.assertEqual(doc_row[0], "done")
            self.assertEqual(doc_row[1], ref_ok + ".text")
            self.assertTrue(str(doc_row[2]).startswith("ffmpeg+asr:speaches@1"))
            head_row = conn.execute(
                "SELECT category FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
                (dep_id, ref_ok + ".text"),
            ).fetchone()
            self.assertEqual(head_row[0], "relaybrain:document-text")

        # Secret transcript -> quarantined, zero .text head in PG16
        ref_sec = self._seed_pg_doc(cas_root, dep_id, comp_id, raw + b"\x00\x00\x00\x00", "audio/wav")
        with self.db.login("relaybrain_ingest") as wconn:
            worker = ingest.DocumentDigestWorker(
                wconn,
                dep_id,
                cas_root=cas_root,
                digester_client=RealMediaDigesterClient(),
                local_asr_endpoint=f"http://127.0.0.1:{port}",
                transcription_quota_state=ingest.StateFile(self.tmp_path / "quota-live.json"),
                free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
            )
            res_sec = worker.cycle(limit=5)
        self.assertIn((ref_sec, "quarantined"), res_sec["outcomes"])
        with self.db.connect() as conn:
            q_row = conn.execute(
                "SELECT digestion_state, review_paused FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
                (dep_id, ref_sec),
            ).fetchone()
            self.assertEqual((q_row[0], q_row[1]), ("quarantined", True))
            self.assertIsNone(
                conn.execute(
                    "SELECT 1 FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
                    (dep_id, ref_sec + ".text"),
                ).fetchone()
            )
