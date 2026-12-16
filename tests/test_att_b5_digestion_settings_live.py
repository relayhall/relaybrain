"""Live PostgreSQL 16 tests for ATT-B5: migration 0030, provider kinds, and rb_provider.digestion_settings (E1259)."""
import unittest
import uuid

from support import pg_live
from relaybrain.foundation.postgres import digestion_settings, provider_registry


DSN = pg_live.dsn()
DEPLOYMENT = str(uuid.UUID(int=0xB502))

ASR_PROVIDER = {
    "schema_version": 1,
    "provider_id": "speaches",
    "adapter_version": "1",
    "endpoint_identity": "https://speaches.invalid/",
    "model_id": "faster-whisper-small",
    "model_revision": "r1",
    "dimensions": 1,
    "metric": "cosine",
    "tokenizer": "whisper",
    "tokenizer_version": "1",
    "normalization": "none",
    "input_template_version": "1",
    "secret_ref": "secret-ref:local/speaches",
    "max_input_tokens": 512,
    "batch_size": 1,
    "concurrency": 1,
    "timeout_ms": 5000,
    "retry_budget": 1,
    "egress_policy": "disabled",
    "activation": "fixture",
}


@unittest.skipUnless(DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class DigestionSettingsLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.psycopg = pg_live.psycopg_module()
        cls.db = pg_live.OperatorDatabase("rb_b5_")

    @classmethod
    def tearDownClass(cls):
        cls.db.drop()

    def test_0030_provider_kinds_and_digestion_settings_constraints(self):
        with self.db.login("relaybrain_ingest") as writer:
            with writer.transaction():
                emb = provider_registry.register(writer, DEPLOYMENT, {**ASR_PROVIDER, "provider_id": "gemma"})
                asr = provider_registry.register(writer, DEPLOYMENT, ASR_PROVIDER, kind="asr")
                ocr = provider_registry.register(writer, DEPLOYMENT, {**ASR_PROVIDER, "provider_id": "tesseract", "model_id": "pol"}, kind="ocr")
                self.assertTrue(emb.created and asr.created and ocr.created)

        with self.db.login("relaybrain_store_reader") as reader:
            listed_asr = provider_registry.list_by_kind(reader, DEPLOYMENT, "asr")
            self.assertEqual(len(listed_asr), 1)
            self.assertEqual(listed_asr[0][0].config_digest, asr.config_digest)
            self.assertEqual(listed_asr[0][1], "asr")

            # Missing row returns local defaults (embeddings=text, ocr=True, transcription=off)
            initial = digestion_settings.get_settings(reader, DEPLOYMENT)
            self.assertEqual(initial["embeddings"]["mode"], "text")
            self.assertEqual(initial["transcription"]["provider"], "off")

        payload = {
            "embeddings": {
                "mode": "multimodal",
                "provider": "external",
                "providerName": "gemini-embedding-2",
                "endpoint": "https://gemini-embedding.example.com/",
                "egressRule": "relaybrain-prod-kf-egress",
                "secretRef": "secret-ref:prod/gemini",
            },
            "ocr": {"enabled": True, "languages": ["eng", "pol"]},
            "transcription": {
                "enabled": True,
                "provider": "external",
                "providerName": "openai",
                "model": "whisper-1",
                "endpoint": "https://openai-asr.example.com/",
                "egressRule": "relaybrain-prod-edge-firewall",
                "secretRef": "secret-ref:prod/openai",
                "maxMinutesPerFile": 45,
                "maxMinutesPerDay": 180,
            },
        }
        with self.db.login("relaybrain_ingest") as writer:
            with writer.transaction():
                saved = digestion_settings.save_settings(
                    writer,
                    DEPLOYMENT,
                    payload,
                    updated_by="paulina@example.com",
                    step_up_confirmed=True,
                )

        with self.db.login("relaybrain_store_reader") as reader:
            self.assertEqual(digestion_settings.get_settings(reader, DEPLOYMENT), saved)
            with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                digestion_settings.save_settings(
                    reader,
                    DEPLOYMENT,
                    payload,
                    updated_by="reader@example.com",
                    step_up_confirmed=True,
                )

        # DB CHECK constraint rejects direct SQL attempt to enable external provider without egress/secret_ref
        with self.assertRaises(self.psycopg.errors.CheckViolation):
            with self.db.connect() as conn:
                conn.execute(
                    "INSERT INTO rb_provider.digestion_settings(deployment_id,embeddings_provider,embeddings_provider_name)"
                    " VALUES(%s,'external','gemini-embedding-2')",
                    (str(uuid.uuid4()),),
                )

    def test_0038_ocr_vision_and_local_endpoints_live_constraints(self):
        with self.db.login("relaybrain_ingest") as writer:
            with writer.transaction():
                vis = provider_registry.register(
                    writer,
                    DEPLOYMENT,
                    {**ASR_PROVIDER, "provider_id": "vlm-vis", "model_id": "qwen2.5-vl-7b"},
                    kind="vision",
                )
                self.assertTrue(vis.created)

        with self.db.login("relaybrain_store_reader") as reader:
            listed_vis = provider_registry.list_by_kind(reader, DEPLOYMENT, "vision")
            self.assertEqual(len(listed_vis), 1)
            self.assertEqual(listed_vis[0][1], "vision")

        dep2 = str(uuid.uuid4())
        payload2 = {
            "embeddings": {"mode": "text", "provider": "local"},
            "ocr": {
                "enabled": True,
                "languages": ["eng", "pol"],
                "provider": "local",
                "mode": "openai-vision",
                "providerName": "local-vlm",
                "model": "qwen2.5-vl-7b",
                "endpoint": "http://127.0.0.1:8088/v1",
                "secretRef": "secret-ref:local/vlm",
                "maxPages": 10,
            },
            "vision": {
                "enabled": True,
                "provider": "external",
                "providerName": "openai",
                "model": "gpt-4o-mini",
                "endpoint": "https://openai.example.com/v1",
                "egressRule": "relaybrain-prod-vision-egress",
                "secretRef": "secret-ref:prod/openai-vision",
                "maxTokens": 768,
            },
            "transcription": {
                "enabled": True,
                "provider": "local",
                "endpoint": "http://speaches:8000/v1",
                "secretRef": "secret-ref:local/speaches",
                "maxMinutesPerFile": 30,
                "maxMinutesPerDay": 120,
            },
        }
        with self.db.login("relaybrain_ingest") as writer:
            with writer.transaction():
                saved2 = digestion_settings.save_settings(
                    writer, dep2, payload2, updated_by="paulina@example.com", step_up_confirmed=True
                )

        with self.db.login("relaybrain_store_reader") as reader:
            self.assertEqual(digestion_settings.get_settings_row(reader, dep2), saved2)

        # DB CHECK constraints reject unsafe combinations directly in SQL
        bad_sqls = [
            (
                "INSERT INTO rb_provider.digestion_settings(deployment_id,ocr_provider,ocr_model,ocr_endpoint)"
                " VALUES(%s,'local','','http://127.0.0.1:8080/v1')"
            ),
            (
                "INSERT INTO rb_provider.digestion_settings(deployment_id,ocr_provider,ocr_provider_name,ocr_model,ocr_endpoint,ocr_egress_rule,ocr_secret_ref)"
                " VALUES(%s,'external','mistral','mistral-ocr','http://mistral.example.com/v1','r','secret-ref:a/b')"
            ),
            (
                "INSERT INTO rb_provider.digestion_settings(deployment_id,vision_enabled,vision_provider)"
                " VALUES(%s,FALSE,'local')"
            ),
            (
                "INSERT INTO rb_provider.digestion_settings(deployment_id,vision_enabled,vision_provider,vision_provider_name,vision_model,vision_endpoint)"
                " VALUES(%s,TRUE,'external','openai','gpt-4o-mini','https://openai.example.com/v1')"
            ),
            (
                "INSERT INTO rb_provider.digestion_settings(deployment_id,transcription_enabled,transcription_provider,transcription_secret_ref)"
                " VALUES(%s,TRUE,'local','secret-ref:local/asr')"
            ),
        ]
        for stmt in bad_sqls:
            with self.assertRaises(self.psycopg.errors.CheckViolation):
                with self.db.connect() as conn:
                    conn.execute(stmt, (str(uuid.uuid4()),))

