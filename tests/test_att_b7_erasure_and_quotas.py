"""ATT-B7 unit tests: erasure extension (.transcript, large_media_chunks), storage quotas, and spend caps."""
from __future__ import annotations

import datetime
import json
import tempfile
import unittest
import uuid
from pathlib import Path

from relaybrain import asr_client, control, governor, ingest
from relaybrain.foundation.postgres import deployment_config, document_reads, erasure, migrations, quotas


class QuotaModuleTests(unittest.TestCase):
    def test_defaults_and_normalization(self):
        d = quotas.default_policy()
        self.assertEqual(d["accountDailyBytes"], 1024 * 1024 * 1024)
        self.assertEqual(d["accountLifetimeBytes"], 10 * 1024 * 1024 * 1024)
        self.assertEqual(d["accountLifetimeBytes"], 10737418240)
        self.assertIsNone(d["defaultProjectBytes"])
        self.assertEqual(d["transcriptionMaxMinutesPerDay"], 240)
        self.assertIsNone(d["externalDailySpendCapMicrousd"])

        norm = quotas.normalize_policy({"accountLifetimeBytes": 2048, "defaultProjectBytes": 1024, "externalDailySpendCapMicrousd": 0})
        self.assertEqual(norm["accountLifetimeBytes"], 2048)
        self.assertEqual(norm["defaultProjectBytes"], 1024)
        self.assertEqual(norm["externalDailySpendCapMicrousd"], 0)

        with self.assertRaises(quotas.QuotaError):
            quotas.normalize_policy({"unexpected": 1})
        with self.assertRaises(quotas.QuotaError):
            quotas.normalize_policy({"accountLifetimeBytes": 0})
        with self.assertRaises(quotas.QuotaError):
            quotas.normalize_policy({"externalDailySpendCapMicrousd": -1})

    def test_deployment_config_defaults_and_overrides(self):
        cfg = deployment_config._documents_config(None)
        self.assertEqual(cfg.lifetime_bytes, 10737418240)
        self.assertIsNone(cfg.external_daily_spend_cap_microusd)
        custom = deployment_config._documents_config({"lifetime_bytes": 4096, "external_daily_spend_cap_microusd": 5000})
        self.assertEqual(custom.lifetime_bytes, 4096)
        self.assertEqual(custom.external_daily_spend_cap_microusd, 5000)

    def test_spend_quota_tracker_enforces_hard_stop_and_rolls_utc_day(self):
        with tempfile.TemporaryDirectory() as td:
            sf = ingest.StateFile(Path(td) / "spend.json")
            tracker = quotas.SpendQuotaTracker(sf)
            day1 = datetime.datetime(2026, 12, 2, 23, 55, tzinfo=datetime.timezone.utc)
            day2 = datetime.datetime(2026, 12, 3, 0, 5, tzinfo=datetime.timezone.utc)

            ok, used = tracker.check_and_record(600, cap_microusd=1000, now=day1)
            self.assertTrue(ok)
            self.assertEqual(used, 600)

            ok2, used2 = tracker.check_and_record(500, cap_microusd=1000, now=day1)
            self.assertFalse(ok2)
            self.assertEqual(used2, 600)

            # Zero cap hard-blocks immediately
            ok_zero, _ = tracker.check_and_record(1, cap_microusd=0, now=day2)
            self.assertFalse(ok_zero)

            # Next UTC day resets spend allowance
            ok_next, used_next = tracker.check_and_record(800, cap_microusd=1000, now=day2)
            self.assertTrue(ok_next)
            self.assertEqual(used_next, 800)


class ErasureTranscriptAndTableExtensionTests(unittest.TestCase):
    def test_path_from_accepts_both_0022_and_0031_tables(self):
        self.assertEqual(
            erasure.path_from({"steps": list(erasure.DOCUMENTS_STEPS), "affected_tables": list(erasure.DOCUMENTS_AFFECTED_TABLES)}),
            (erasure.DOCUMENTS_STEPS, erasure.DOCUMENTS_AFFECTED_TABLES),
        )
        self.assertEqual(
            erasure.path_from({"steps": list(erasure.DOCUMENTS_STEPS), "affected_tables": list(erasure.LARGE_MEDIA_AFFECTED_TABLES)}),
            (erasure.DOCUMENTS_STEPS, erasure.LARGE_MEDIA_AFFECTED_TABLES),
        )
        self.assertIn("rb_documents.large_media_chunks", erasure.LARGE_MEDIA_AFFECTED_TABLES)

    def test_derived_transcript_head_refused_as_erasure_target_and_revalidated_on_read(self):
        base = "doc/" + "a" * 32
        self.assertTrue(erasure._is_derived_document_ref(base + ".text"))
        self.assertTrue(erasure._is_derived_document_ref(base + ".transcript"))
        self.assertFalse(erasure._is_derived_document_ref(base))
        self.assertIsNotNone(document_reads.DOCUMENT_REF.match(base + ".text"))
        self.assertIsNotNone(document_reads.DOCUMENT_REF.match(base + ".transcript"))

    def test_migration_0031_registered_and_checksum_matches(self):
        m = migrations.registered_migration(31)
        self.assertEqual(m.version, 31)
        sql_dir = Path(migrations.__file__).resolve().parent / "sql"
        reg = json.loads((sql_dir / "registry.json").read_text("utf-8"))
        self.assertEqual(reg["31"]["file"], "0031_erasure_extension_and_quotas.sql")
        self.assertEqual(reg["31"]["sha256"], m.sha256)

    def test_control_reasons_include_lifetime_and_project_quotas(self):
        self.assertIn("lifetime_quota", control.WRITE_EVENT_REASONS)
        self.assertIn("project_quota", control.WRITE_EVENT_REASONS)
        self.assertIn("daily_bytes", governor.STATUS)


class _QuotaBlockingDocStore:
    def __init__(self, *, refusal: str | None = None):
        self.refusal = refusal

    def daily_document_bytes(self, account, day):
        return 0

    def check_document_quotas(self, account, project_id, add_bytes, *, lifetime_bytes_default, project_quotas_fallback):
        return self.refusal


class GovernorQuotaUnitTests(unittest.TestCase):
    def test_check_document_quotas_raises_distinct_refusal_reasons_with_429_status(self):
        gov = object.__new__(governor.Governor)
        gov.doc_daily_bytes = 1024 * 1024
        gov.doc_lifetime_bytes = 10 * 1024**3
        gov.doc_project_quotas = {}

        gov.doc_store = _QuotaBlockingDocStore(refusal="lifetime_quota")
        with self.assertRaises(governor.Refusal) as ctx_l:
            gov._check_document_quotas("acct-1", None, 512, 0)
        self.assertEqual((ctx_l.exception.code, ctx_l.exception.reason), ("daily_bytes", "lifetime_quota"))
        self.assertEqual(governor.STATUS[ctx_l.exception.code], 429)

        gov.doc_store = _QuotaBlockingDocStore(refusal="project_quota")
        with self.assertRaises(governor.Refusal) as ctx_p:
            gov._check_document_quotas("acct-1", "proj-1", 512, 0)
        self.assertEqual((ctx_p.exception.code, ctx_p.exception.reason), ("daily_bytes", "project_quota"))


class _FakeConn:
    """Minimal emulated DB connection supporting fallback paths in ingest unit tests."""

    def transaction(self):
        class _Tx:
            def __enter__(self_inner):
                return self_inner
            def __exit__(self_inner, *a):
                return False
        return _Tx()

    def cursor(self):
        class _Cur:
            def execute(self_inner, sql, params=None):
                raise RuntimeError("unsupported SQL in unit test double")
        return _Cur()


class IngestSpendCapHardStopTests(unittest.TestCase):
    def test_external_asr_stops_before_provider_call_when_spend_cap_exceeded(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            calls = []

            class _FakeAsr:
                def transcribe_pcm(self, *a, **kw):
                    calls.append(a)
                    return "never reached"

            class _FakeDigester:
                def probe_fd(self, fd, media_type, timeout=10):
                    from relaybrain import parsers
                    return parsers.ProbeResult(status="ok", code=None, media_type=media_type, byte_length=68, sha256="0" * 64, pages=None, dimensions=None, word_count=None, sample="", digestion="transcription", scan=(), duration_seconds=10.0, has_audio=True)

            spend_file = ingest.StateFile(root / "spend.json")
            worker = ingest.DocumentDigestWorker(
                _FakeConn(),
                str(uuid.uuid4()),
                cas_root=root / "cas",
                digester_client=_FakeDigester(),
                asr_client_factory=lambda cfg: _FakeAsr(),
                external_daily_spend_cap_microusd=100,  # 10s @ 6000/min = 1000 microusd > 100 cap
                spend_quota_state=spend_file,
                digestion_settings_override={
                    "embeddings": {"mode": "text", "provider": "local"},
                    "ocr": {"enabled": True, "languages": ["eng"]},
                    "transcription": {
                        "enabled": True,
                        "provider": "external",
                        "providerName": "openai-whisper",
                        "model": "whisper-1",
                        "endpoint": "https://asr.example.com/v1",
                        "egressRule": "openai-asr",
                        "secretRef": "secret-ref:openai",
                        "maxMinutesPerFile": 60,
                        "maxMinutesPerDay": 240,
                    },
                },
            )
            recorded = []
            worker._record_outcome_and_finish = lambda fence, **kw: recorded.append(kw) or True
            worker._record_digestion_metadata = lambda **kw: None
            wav = b"RIFF" + b"\x00" * 64
            sha = __import__("hashlib").sha256(wav).hexdigest()
            from relaybrain.foundation.postgres import cas_files
            p = cas_files.cas_path(root / "cas", sha)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(wav)
            cand = {"ref": "doc/" + "b" * 32, "media_type": "audio/wav", "content_sha256": sha, "compartment_id": str(uuid.uuid4()), "title": "t"}
            outcome = worker._process_audio_video(cand, fence=("j1", "w", 1))
            self.assertEqual(outcome, "stored-only:spend-cap")
            self.assertEqual(calls, [])
            self.assertEqual(recorded[-1]["digestion_state"], "absent:stored-only-spend-cap")

    def test_external_embeddings_stop_before_pipeline_plan_when_spend_cap_exceeded(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            planned = []

            class _FakePipeline:
                cas_writer = None
                def plan(self, item):
                    planned.append(item)
                    return {}

            worker = ingest.DocumentDigestWorker(
                _FakeConn(),
                str(uuid.uuid4()),
                cas_root=root / "cas",
                digester_client=object(),
                pipeline=_FakePipeline(),
                external_daily_spend_cap_microusd=0,  # Hard stop!
                spend_quota_state=ingest.StateFile(root / "spend.json"),
                free_bytes_fn=lambda _p: 10 * 1024**3,
                digestion_settings_override={
                    "embeddings": {
                        "mode": "text",
                        "provider": "external",
                        "providerName": "ext-emb",
                        "endpoint": "https://emb.example.com/v1",
                        "egressRule": "ext-emb",
                        "secretRef": "secret-ref:emb",
                    },
                    "ocr": {"enabled": False, "languages": ["eng"]},
                    "transcription": {"enabled": False, "provider": "off", "maxMinutesPerFile": 60, "maxMinutesPerDay": 240},
                },
            )
            recorded = []
            meta_calls = []
            worker._record_outcome_and_finish = lambda fence, **kw: recorded.append(kw) or True
            worker._record_digestion_metadata = lambda **kw: meta_calls.append(kw)
            cand = {"ref": "doc/" + "c" * 32, "media_type": "application/pdf", "content_sha256": "d" * 64, "compartment_id": str(uuid.uuid4()), "title": "t"}
            outcome = worker._publish_derived_text(
                ("j2", "w", 1),
                cand,
                raw_text="Sample extracted document text needing embeddings.",
                enriched_base="digester@1",
                truncated_flag=False,
                page_count=1,
                skip_prescan=False,
            )
            self.assertEqual(outcome, "stored-only:spend-cap")
            self.assertEqual(planned, [])
            self.assertEqual(recorded[-1]["digestion_state"], "absent:stored-only-spend-cap")
            self.assertEqual(meta_calls[-1]["digest_class"], "stored-only")
            self.assertEqual(meta_calls[-1]["stored_only_reason"], "spend-cap")


if __name__ == "__main__":
    unittest.main()
