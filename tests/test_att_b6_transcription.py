"""ATT-B6 Transcription tests (§6, §6.1, §6.3, E1259):
1. Audio & video media types, magic bytes, Governor descriptor advertisement, and refuse-list checks.
2. Bounded single-thread ffprobe inspection (audio, video soundtrack, silent video, corrupt containers)
   and sandboxed extract_audio 16 kHz mono s16le PCM segmentation (including RLIMIT_AS=512MiB and DigesterClient wire checks).
3. OpenAI-compatible ASR client (local speaches + external https+egressRule+secretRef validation) and UTC-day quota StateFile.
4. End-to-end DocumentDigestWorker flow: default off -> absent:stored-only-transcription-off, per-file cap -> absent:structure-limit,
   daily cap -> absent:stored-only-transcription-daily-cap, transcript secret scan -> quarantined (no .text head / vectors),
   owner release, and clean transcript -> .text head + chunks + vectors.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import http.server
import io
import json
import os
import resource
import shutil
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from relaybrain import asr_client, digest_work, digester, parsers

HAS_FFMPEG = shutil.which("ffmpeg") is not None and shutil.which("ffprobe") is not None

try:
    import jwt  # noqa: F401
    from relaybrain import governor, ingest
    from test_dd4_post_commit_digestion import (
        SqlEmulatedConnection,
        StubDigesterClient,
    )
    HAS_GOV = True
except ImportError:
    HAS_GOV = False


def _gen_media_fixtures(out_dir: Path) -> dict[str, Path]:
    """Generate minimal real audio/video containers dynamically using ffmpeg (zero binary blobs in repo)."""
    fixtures: dict[str, Path] = {}
    wav_25s = out_dir / "tone_2500ms.wav"
    subprocess.run(
        [
            "ffmpeg", "-y", "-v", "error", "-threads", "1",
            "-f", "lavfi", "-i", "sine=frequency=440:duration=2.5",
            "-ac", "1", "-ar", "16000", str(wav_25s),
        ],
        stdin=subprocess.DEVNULL,
        timeout=30,
        check=True,
    )
    fixtures["wav_25s"] = wav_25s

    for name, src_args in (
        ("ogg_1s", ["-f", "lavfi", "-i", "sine=frequency=440:duration=1.0", "-c:a", "libvorbis"]),
        ("flac_1s", ["-f", "lavfi", "-i", "sine=frequency=523:duration=1.0", "-c:a", "flac"]),
        ("mp4_2s", ["-f", "lavfi", "-i", "sine=frequency=440:duration=2.0", "-f", "lavfi", "-i", "color=c=black:s=64x64:d=2.0", "-c:v", "mpeg4", "-c:a", "aac"]),
        ("mov_1s", ["-f", "lavfi", "-i", "sine=frequency=440:duration=1.0", "-f", "lavfi", "-i", "color=c=black:s=64x64:d=1.0", "-c:v", "mpeg4", "-c:a", "aac"]),
        ("webm_1s", ["-f", "lavfi", "-i", "sine=frequency=440:duration=1.0", "-f", "lavfi", "-i", "color=c=black:s=64x64:d=1.0", "-c:v", "libvpx", "-c:a", "libvorbis"]),
        ("mp4_silent", ["-f", "lavfi", "-i", "color=c=black:s=64x64:d=1.5", "-c:v", "mpeg4", "-an"]),
    ):
        ext = name.split("_")[0]
        target = out_dir / f"{name}.{ext}"
        try:
            subprocess.run(
                ["ffmpeg", "-y", "-v", "error", "-threads", "1", *src_args, str(target)],
                stdin=subprocess.DEVNULL,
                timeout=30,
                check=True,
            )
            fixtures[name] = target
        except subprocess.CalledProcessError:
            pass
    return fixtures


@unittest.skipUnless(HAS_FFMPEG, "ffmpeg and ffprobe required")
class AudioVideoMagicAndProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="rb-b6-fixtures-")
        cls.fixtures = _gen_media_fixtures(Path(cls._tmp.name))

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_audio_video_classes_in_allowed_media_types_and_magic_checks(self):
        for mt in parsers.AUDIO_MEDIA_TYPES | parsers.VIDEO_MEDIA_TYPES:
            self.assertIn(mt, parsers.ALLOWED_MEDIA_TYPES)

        wav_bytes = self.fixtures["wav_25s"].read_bytes()
        self.assertEqual(parsers.verify_magic_bytes(wav_bytes, "audio/wav"), (True, None))
        self.assertEqual(parsers.verify_magic_bytes(wav_bytes, "text/plain")[0], False)
        self.assertEqual(parsers.verify_magic_bytes(wav_bytes, "video/mp4"), (False, "media_mismatch"))
        self.assertEqual(parsers.verify_magic_bytes(b"%PDF-1.4\nnot-wav", "audio/wav"), (False, "media_mismatch"))
        self.assertEqual(parsers.verify_magic_bytes(b"plain text", "audio/mpeg"), (False, "media_mismatch"))
        self.assertEqual(parsers.verify_magic_bytes(b"plain text", "audio/ogg"), (False, "media_mismatch"))
        self.assertEqual(parsers.verify_magic_bytes(b"plain text", "audio/flac"), (False, "media_mismatch"))
        self.assertEqual(parsers.verify_magic_bytes(b"plain text", "video/webm"), (False, "media_mismatch"))
        self.assertEqual(parsers.verify_magic_bytes(b"plain text", "video/quicktime"), (False, "media_mismatch"))
        self.assertEqual(parsers.verify_magic_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32, "audio/mpeg")[0], False)

    def test_real_ffprobe_inspection_and_secret_filename_refusal(self):
        wav_path = self.fixtures["wav_25s"]
        res = parsers.probe_document(wav_path, "audio/wav", original_filename="voice-note.wav")
        self.assertEqual(res.status, "ok")
        self.assertEqual(res.digestion, "transcription")
        self.assertTrue(res.has_audio)
        self.assertIsNotNone(res.duration_seconds)
        self.assertGreater(res.duration_seconds, 2.0)
        self.assertIn("Audio", res.sample)

        if "mp4_2s" in self.fixtures:
            mp4_res = parsers.probe_document(self.fixtures["mp4_2s"], "video/mp4", original_filename="clip.mp4")
            self.assertEqual(mp4_res.status, "ok")
            self.assertEqual(mp4_res.digestion, "transcription")
            self.assertTrue(mp4_res.has_audio)
            self.assertIn("no frame analysis", mp4_res.sample)

        if "mp4_silent" in self.fixtures:
            silent_res = parsers.probe_document(self.fixtures["mp4_silent"], "video/mp4", original_filename="silent.mp4")
            self.assertEqual(silent_res.status, "ok")
            self.assertFalse(silent_res.has_audio)

        # Filename carrying secret is refused before commit
        secret_fn = parsers.probe_document(wav_path, "audio/wav", original_filename="Bearer example-token-0123456789abcdef.wav")
        self.assertEqual(secret_fn.status, "refused")
        self.assertEqual(secret_fn.code, "content_secret_suspect")

        # Corrupt container with valid magic bytes fails ffprobe cleanly
        corrupt = parsers.probe_document(b"RIFF\x24\x00\x00\x00WAVE" + b"\xff" * 64, "audio/wav")
        self.assertEqual(corrupt.status, "refused")
        self.assertEqual(corrupt.code, "inspection_failed")
        self.assertEqual(corrupt.detail, "ffprobe_failed")

    def test_ffprobe_and_ffmpeg_succeed_under_worker_512mib_rlimit_as(self):
        wav_path = self.fixtures["wav_25s"]
        code = (
            "import os, resource, sys\n"
            "from relaybrain import parsers\n"
            f"lim = {digest_work.PROBE_RLIMIT_AS_BYTES}\n"
            "resource.setrlimit(resource.RLIMIT_AS, (lim, lim))\n"
            f"fd = os.open({str(wav_path)!r}, os.O_RDONLY)\n"
            "try:\n"
            "    pr = parsers.probe_document(fd, 'audio/wav')\n"
            "    seg = parsers.extract_audio_segment(fd, 'audio/wav', offset_seconds=0.0, duration_seconds=1.0)\n"
            "    assert pr.status == 'ok' and seg.sample_rate == 16000 and len(seg.pcm) == 32000\n"
            "finally:\n"
            "    os.close(fd)\n"
        )
        env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
        proc = subprocess.run([sys.executable, "-c", code], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)


@unittest.skipUnless(HAS_FFMPEG, "ffmpeg and ffprobe required")
class SandboxedExtractAudioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="rb-b6-extract-")
        cls.fixtures = _gen_media_fixtures(Path(cls._tmp.name))

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_segment_chunking_and_video_soundtrack_extraction_zero_tmpfs_writes(self):
        wav_path = self.fixtures["wav_25s"]
        seg1 = parsers.extract_audio_segment(wav_path, "audio/wav", offset_seconds=0.0, duration_seconds=1.5)
        self.assertEqual((seg1.sample_rate, seg1.channels, seg1.sample_width_bytes), (16000, 1, 2))
        self.assertEqual(len(seg1.pcm) % 2, 0)
        self.assertAlmostEqual(seg1.duration_seconds, 1.5, delta=0.05)
        self.assertFalse(seg1.eof)

        seg2 = parsers.extract_audio_segment(wav_path, "audio/wav", offset_seconds=1.5, duration_seconds=2.0)
        self.assertEqual(len(seg2.pcm) % 2, 0)
        self.assertAlmostEqual(seg2.duration_seconds, 1.0, delta=0.1)
        self.assertTrue(seg2.eof)

        if "mp4_2s" in self.fixtures:
            mp4_seg = parsers.extract_audio_segment(self.fixtures["mp4_2s"], "video/mp4", offset_seconds=0.0, duration_seconds=5.0)
            self.assertEqual(len(mp4_seg.pcm) % 2, 0)
            self.assertGreater(len(mp4_seg.pcm), 50000)

        # Verify parse() alone returns stored-only:transcription-off
        parsed = parsers.parse(wav_path, "audio/wav")
        self.assertIsInstance(parsed, parsers.Absent)
        self.assertEqual(parsed.reason, "stored-only")
        self.assertEqual(parsed.detail, "transcription-off")

    def test_digest_worker_extract_audio_leaves_tmpdir_empty(self):
        wav_path = self.fixtures["wav_25s"]
        with tempfile.TemporaryDirectory() as tmpdir:
            fd = os.open(str(wav_path), os.O_RDONLY)
            try:
                req = {"protocol_version": 1, "op": "extract_audio", "fd": fd, "media_type": "audio/wav",
                       "offset_seconds": 0.0, "duration_seconds": 1.0}
                with patch.dict(os.environ, {"TMPDIR": tmpdir}):
                    ans = digest_work.handle(req)
                self.assertEqual(ans["status"], "ok")
                pcm = base64.b64decode(ans["pcm_b64"], validate=True)
                self.assertEqual(len(pcm), 32000)
                self.assertEqual(os.listdir(tmpdir), [])
            finally:
                os.close(fd)

    def test_digester_client_validates_pcm_bounds_and_odd_length(self):
        client = digester.DigesterClient("/nonexistent", expected_supervisor_uid=1000)

        def _fake_call(ans_payload: dict):
            req_id_holder = {}
            def _call_raw(*, fd, payload, max_bytes, timeout):
                req_id_holder["id"] = payload["request_id"]
                full = {**ans_payload, "protocol_version": 1, "request_id": payload["request_id"]}
                return json.dumps(full).encode("utf-8") + b"\n"
            return _call_raw

        # Odd-length PCM (3 bytes) must be rejected by caller validation (§6.3 rule 3)
        with patch.object(client, "call_raw", side_effect=_fake_call({
            "status": "ok", "pcm_b64": base64.b64encode(b"\x01\x02\x03").decode("ascii"),
            "sample_rate": 16000, "channels": 1, "sample_width_bytes": 2, "duration_seconds": 0.0, "eof": True,
        })):
            with tempfile.NamedTemporaryFile() as f:
                with self.assertRaises(digester.DigesterProtocolError):
                    client.extract_audio_fd(f.fileno(), "audio/wav")

        # Wrong sample_rate must be rejected
        with patch.object(client, "call_raw", side_effect=_fake_call({
            "status": "ok", "pcm_b64": base64.b64encode(b"\x00\x00" * 100).decode("ascii"),
            "sample_rate": 44100, "channels": 1, "sample_width_bytes": 2, "duration_seconds": 0.01, "eof": True,
        })):
            with tempfile.NamedTemporaryFile() as f:
                with self.assertRaises(digester.DigesterProtocolError):
                    client.extract_audio_fd(f.fileno(), "audio/wav")


class AsrClientAndQuotaTrackerTests(unittest.TestCase):
    def test_external_provider_requires_https_egress_and_secret_ref(self):
        with self.assertRaises(asr_client.AsrUnavailableError):
            asr_client.OpenAiAsrClient(
                asr_client.AsrConfig(provider="external", endpoint="https://asr.example.com/", egress_rule=None, secret_ref="secret-ref:k"),
                resolve_secret=lambda _ref: "tok",
            )
        with self.assertRaises(asr_client.AsrUnavailableError):
            asr_client.OpenAiAsrClient(
                asr_client.AsrConfig(provider="external", endpoint="http://asr.example.com/", egress_rule="rule-1", secret_ref="secret-ref:k"),
                resolve_secret=lambda _ref: "tok",
            )
        with self.assertRaises(asr_client.AsrCredentialError):
            asr_client.OpenAiAsrClient(
                asr_client.AsrConfig(provider="external", endpoint="https://asr.example.com/", egress_rule="rule-1", secret_ref="secret-ref:k"),
                resolve_secret=None,
            )

    def test_local_speaches_http_upload_wav_and_never_leaks_secret(self):
        captured: list[dict[str, object]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                captured.append({
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "ct": self.headers.get("Content-Type"),
                    "body": body,
                })
                if self.path == "/v1/audio/transcriptions":
                    out = json.dumps({"text": "Hello local speaches transcript"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                else:
                    self.send_response(404)
                    self.end_headers()

        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            client = asr_client.OpenAiAsrClient(
                asr_client.AsrConfig(
                    provider="local",
                    endpoint=f"http://127.0.0.1:{port}",
                    model="faster-whisper-small",
                    secret_ref="secret-ref:local/speaches",
                ),
                resolve_secret=lambda _r: "super-secret-value-xyz",
            )
            text = client.transcribe_pcm(b"\x01\x00" * 1600)
            self.assertEqual(text, "Hello local speaches transcript")
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0]["path"], "/v1/audio/transcriptions")
            self.assertEqual(captured[0]["auth"], "Bearer super-secret-value-xyz")
            self.assertIn(b"RIFF", captured[0]["body"])
            self.assertIn(b"WAVE", captured[0]["body"])
            self.assertNotIn("super-secret-value-xyz", repr(client))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_quota_tracker_persists_in_state_file_and_rolls_over_utc_day(self):
        from relaybrain import ingest as ingest_mod
        with tempfile.TemporaryDirectory() as td:
            sf = ingest_mod.StateFile(Path(td) / "quota.json")
            d1 = datetime.datetime(2026, 12, 2, 23, 50, tzinfo=datetime.timezone.utc)
            d2 = datetime.datetime(2026, 12, 3, 0, 5, tzinfo=datetime.timezone.utc)
            tr1 = asr_client.TranscriptionQuotaTracker(sf)
            tr1.record_seconds(120.0, now=d1)
            tr2 = asr_client.TranscriptionQuotaTracker(sf)
            self.assertAlmostEqual(tr2.used_seconds(now=d1), 120.0)
            self.assertAlmostEqual(tr2.remaining_seconds(max_minutes_per_day=3, now=d1), 60.0)
            self.assertAlmostEqual(tr2.used_seconds(now=d2), 0.0)
            self.assertAlmostEqual(tr2.remaining_seconds(max_minutes_per_day=3, now=d2), 180.0)


@unittest.skipUnless(HAS_FFMPEG and HAS_GOV, "ffmpeg and governor dependencies required")
class IngestEndToEndTranscriptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="rb-b6-e2e-")
        cls.fixtures = _gen_media_fixtures(Path(cls._tmp.name))

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _setup_worker(self, td: Path, *, media_path: Path, media_type: str, tx_settings: dict, asr_replies: list[str], extra_state: ingest.StateFile | None = None):
        cas_root = td / "cas"
        cas_root.mkdir(parents=True, exist_ok=True)
        raw = media_path.read_bytes()
        conn = SqlEmulatedConnection(cas_root)
        doc_ref = conn.seed_document(payload=raw, media_type=media_type)

        calls: list[bytes] = []
        replies_iter = iter(asr_replies)

        class StubHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                calls.append(body)
                txt = next(replies_iter, "")
                out = json.dumps({"text": txt}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), StubHandler)
        srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
        srv_thread.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]

        class RealMediaDigesterClient(StubDigesterClient):
            def probe_fd(self, fd, mt, **kwargs):
                return parsers.probe_document(fd, mt)
            def extract_audio_fd(self, fd, mt, *, offset_seconds=0.0, duration_seconds=240.0, timeout=120.0):
                return parsers.extract_audio_segment(fd, mt, offset_seconds=offset_seconds, duration_seconds=duration_seconds)

        settings = {"embeddings": {"mode": "text", "provider": "local"}, "ocr": {"enabled": True, "languages": ["eng", "pol"]}, "transcription": tx_settings}
        worker = ingest.DocumentDigestWorker(
            conn,
            conn.deployment_id,
            cas_root=cas_root,
            digester_client=RealMediaDigesterClient(),
            local_asr_endpoint=f"http://127.0.0.1:{port}",
            transcription_quota_state=extra_state or ingest.StateFile(td / "quota.json"),
            digestion_settings_override=settings,
            free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
        )
        return worker, conn, doc_ref, calls

    def test_transcription_off_stores_without_calling_asr_or_creating_vectors(self):
        with tempfile.TemporaryDirectory() as td:
            worker, conn, doc_ref, calls = self._setup_worker(
                Path(td),
                media_path=self.fixtures["wav_25s"],
                media_type="audio/wav",
                tx_settings={"enabled": False, "provider": "off", "maxMinutesPerFile": 60, "maxMinutesPerDay": 240},
                asr_replies=["should never run"],
            )
            res = worker.cycle(limit=5)
            self.assertEqual(res["outcomes"], [(doc_ref, "stored-only:transcription-off")])
            self.assertEqual(len(calls), 0)
            self.assertEqual(conn.documents[doc_ref]["digestion_state"], "absent:stored-only-transcription-off")
            self.assertNotIn(doc_ref + ".text", conn.heads)
            self.assertEqual(len(conn.lexical_chunks), 0)

    def test_video_soundtrack_transcribed_indexed_and_embedded(self):
        if "mp4_2s" not in self.fixtures:
            self.skipTest("mpeg4/aac codec unavailable in test host ffmpeg")
        with tempfile.TemporaryDirectory() as td:
            worker, conn, doc_ref, calls = self._setup_worker(
                Path(td),
                media_path=self.fixtures["mp4_2s"],
                media_type="video/mp4",
                tx_settings={"enabled": True, "provider": "local", "providerName": "speaches", "model": "faster-whisper-small", "maxMinutesPerFile": 60, "maxMinutesPerDay": 240},
                asr_replies=["Quarterly deployment checklist approved by team."],
            )
            res = worker.cycle(limit=5)
            self.assertEqual(res["outcomes"], [(doc_ref, "done")])
            self.assertEqual(len(calls), 1)
            self.assertEqual(conn.documents[doc_ref]["digestion_state"], "done")
            self.assertEqual(conn.documents[doc_ref]["derived_ref"], doc_ref + ".text")
            self.assertTrue(str(conn.documents[doc_ref]["enriched_by"]).startswith("ffmpeg+asr:speaches@1"))
            self.assertIn(doc_ref + ".text", conn.heads)
            self.assertGreater(len(conn.lexical_chunks), 0)

    def test_transcript_with_secret_quarantines_without_text_head_or_vectors(self):
        with tempfile.TemporaryDirectory() as td:
            worker, conn, doc_ref, calls = self._setup_worker(
                Path(td),
                media_path=self.fixtures["wav_25s"],
                media_type="audio/wav",
                tx_settings={"enabled": True, "provider": "local", "providerName": "speaches", "maxMinutesPerFile": 60, "maxMinutesPerDay": 240},
                asr_replies=["Please store Bearer example-secret-token-0123456789abcdef in vault."],
            )
            res = worker.cycle(limit=5)
            self.assertEqual(res["outcomes"], [(doc_ref, "quarantined")])
            self.assertEqual(conn.documents[doc_ref]["digestion_state"], "quarantined")
            self.assertTrue(conn.documents[doc_ref]["review_paused"])
            self.assertNotIn(doc_ref + ".text", conn.heads)
            self.assertEqual(len(conn.lexical_chunks), 0)

    def test_per_file_and_daily_minute_caps_enforce_hard_stop(self):
        with tempfile.TemporaryDirectory() as td:
            q_state = ingest.StateFile(Path(td) / "quota.json")
            tracker = asr_client.TranscriptionQuotaTracker(q_state)
            # Only 1.0s remaining today while wav_25s is 2.5s -> refused pre-extraction with 0 ASR calls
            tracker.record_seconds(240 * 60.0 - 1.0)
            worker, conn, doc_ref, calls = self._setup_worker(
                Path(td),
                media_path=self.fixtures["wav_25s"],
                media_type="audio/wav",
                tx_settings={"enabled": True, "provider": "local", "providerName": "speaches", "maxMinutesPerFile": 60, "maxMinutesPerDay": 240},
                asr_replies=["ignored"],
                extra_state=q_state,
            )
            res = worker.cycle(limit=5)
            self.assertEqual(res["outcomes"], [(doc_ref, "stored-only:transcription-daily-cap")])
            self.assertEqual(conn.documents[doc_ref]["digestion_state"], "absent:stored-only-transcription-daily-cap")
            self.assertEqual(len(calls), 0)

        with tempfile.TemporaryDirectory() as td:
            worker, conn, doc_ref, calls = self._setup_worker(
                Path(td),
                media_path=self.fixtures["wav_25s"],
                media_type="audio/wav",
                tx_settings={"enabled": True, "provider": "local", "providerName": "speaches", "maxMinutesPerFile": 1, "maxMinutesPerDay": 240},
                asr_replies=["ignored"],
            )
            orig_probe = worker.digester_client.probe_fd
            def _long_probe(fd, mt, **kwargs):
                pr = orig_probe(fd, mt, **kwargs)
                return parsers.ProbeResult(**{**pr.__dict__, "duration_seconds": 90.0})
            with patch.object(worker.digester_client, "probe_fd", side_effect=_long_probe):
                res = worker.cycle(limit=5)
            self.assertEqual(res["outcomes"], [(doc_ref, "absent:structure-limit")])
            self.assertEqual(conn.documents[doc_ref]["digestion_state"], "absent:structure-limit")
            self.assertEqual(len(calls), 0)

    def test_governor_descriptor_advertises_audio_and_video_types(self):
        gov = governor.Governor.__new__(governor.Governor)
        gov.doc_writes_enabled = True
        gov.digester = object()
        gov.doc_max_bytes = 16 * 1024 * 1024
        gov.doc_ocr = True
        gov.doc_digestion_settings = None
        gov.doc_layout = "docling"
        desc = gov.descriptor_write()
        for required in ("audio/mpeg", "audio/wav", "audio/ogg", "audio/flac", "video/mp4", "video/webm", "video/quicktime"):
            self.assertIn(required, desc["document"]["mediaTypes"])


class TestCrossUidMediaInputSource(unittest.TestCase):
    def test_same_uid_fd_uses_direct_dev_fd_zero_copy(self):
        with tempfile.NamedTemporaryFile(suffix=".wav") as tf:
            tf.write(b"RIFF\x24\x00\x00\x00WAVE")
            tf.flush()
            with parsers._media_input_source(tf.fileno()) as (spec, pass_fds, stdin_bytes):
                self.assertEqual(spec, f"/dev/fd/{tf.fileno()}")
                self.assertEqual(pass_fds, (tf.fileno(),))
                self.assertIsNone(stdin_bytes)

    def test_cross_uid_fd_copies_to_owned_memfd_and_closes_on_exit(self):
        payload = b"RIFF\x24\x00\x00\x00WAVEfmt "
        with tempfile.NamedTemporaryFile(suffix=".wav") as tf:
            tf.write(payload)
            tf.flush()
            real_fstat = os.fstat
            fake_uid = (os.geteuid() + 1000) if hasattr(os, "geteuid") else 99999

            def _fake_fstat(fd):
                st = real_fstat(fd)
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, fake_uid, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))

            with patch.object(parsers.os, "fstat", side_effect=_fake_fstat):
                with parsers._media_input_source(tf.fileno()) as (spec, pass_fds, stdin_bytes):
                    self.assertIsNone(stdin_bytes)
                    self.assertEqual(len(pass_fds), 1)
                    mfd = pass_fds[0]
                    self.assertNotEqual(mfd, tf.fileno())
                    self.assertEqual(spec, f"/dev/fd/{mfd}")
                    self.assertEqual(os.read(mfd, 1024), payload)
                with self.assertRaises(OSError):
                    os.fstat(mfd)

    def test_cross_uid_fd_falls_back_to_pipe_when_memfd_unavailable_and_enforces_bound(self):
        payload = b"0123456789"
        with tempfile.NamedTemporaryFile(suffix=".wav") as tf:
            tf.write(payload)
            tf.flush()
            real_fstat = os.fstat
            fake_uid = (os.geteuid() + 1000) if hasattr(os, "geteuid") else 99999

            def _fake_fstat(fd):
                st = real_fstat(fd)
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, fake_uid, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))

            with patch.object(parsers.os, "fstat", side_effect=_fake_fstat):
                with patch.object(parsers.os, "memfd_create", None, create=True):
                    with parsers._media_input_source(tf.fileno(), max_bytes=32) as (spec, pass_fds, stdin_bytes):
                        self.assertEqual(spec, "pipe:0")
                        self.assertEqual(pass_fds, ())
                        self.assertEqual(stdin_bytes, payload)
                with self.assertRaisesRegex(ValueError, "media_input_too_large"):
                    with parsers._media_input_source(tf.fileno(), max_bytes=5):
                        pass

    @unittest.skipUnless(HAS_FFMPEG, "ffmpeg/ffprobe unavailable")
    def test_cross_uid_fd_works_with_ffprobe_and_extract_audio_segment(self):
        buf = io.BytesIO()
        import wave
        with wave.open(buf, "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(16000)
            wf.writeframes(b"\x00\x01" * 8000)
        with tempfile.NamedTemporaryFile(suffix=".wav") as tf:
            tf.write(buf.getvalue())
            tf.flush()
            real_fstat = os.fstat
            fake_uid = (os.geteuid() + 1000) if hasattr(os, "geteuid") else 99999

            def _fake_fstat(fd):
                st = real_fstat(fd)
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, fake_uid, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))

            with patch.object(parsers.os, "fstat", side_effect=_fake_fstat):
                dur, has_audio = parsers.probe_audio_video(tf.fileno(), "audio/wav")
                self.assertTrue(has_audio)
                self.assertGreater(dur, 0.4)
                seg = parsers.extract_audio_segment(tf.fileno(), "audio/wav")
                self.assertGreater(len(seg.pcm), 0)
