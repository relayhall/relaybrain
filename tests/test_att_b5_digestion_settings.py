"""Unit tests for ATT-B5: provider kinds (embedding, asr, ocr) and deployment digestion settings (E1259)."""
import hashlib
import json
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from relaybrain.foundation import provider_config
from relaybrain.foundation.postgres import digestion_settings, migrations, provider_registry
from relaybrain import installer


DEPLOYMENT = str(uuid.UUID(int=0xB501))
ROOT = Path(__file__).resolve().parent.parent
SQL_30 = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0030_provider_kinds_and_digestion_settings.sql"

BASE_PROVIDER = {
    "schema_version": 1,
    "provider_id": "fixture",
    "adapter_version": "1",
    "endpoint_identity": "https://fixture.invalid/",
    "model_id": "whisper-small",
    "model_revision": "r1",
    "dimensions": 8,
    "metric": "cosine",
    "tokenizer": "whisper",
    "tokenizer_version": "1",
    "normalization": "none",
    "input_template_version": "1",
    "secret_ref": "secret-ref:fixture/asr-key",
    "max_input_tokens": 512,
    "batch_size": 4,
    "concurrency": 1,
    "timeout_ms": 1000,
    "retry_budget": 1,
    "egress_policy": "disabled",
    "activation": "fixture",
}


class _Cursor:
    def __init__(self, row=None, rows=None):
        self._row = row
        self._rows = list(rows or [])

    def fetchone(self):
        if self._rows:
            return self._rows.pop(0)
        return self._row


class _FakeTx:
    def __init__(self):
        self.calls = []
        self.settings_row = None
        self.provider_rows = []

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if sql == provider_registry.REGISTER_KIND_SQL:
            self.provider_rows.append(params)
            return _Cursor(row={"config_digest": params[1]})
        if sql == provider_registry.BY_KIND_SQL:
            dep, kind, _limit = params
            matched = [
                {
                    "deployment_id": r[0],
                    "config_digest": r[1],
                    "fingerprint": r[2],
                    "secret_ref": r[4],
                    "egress_policy": r[5],
                    "activation": r[6],
                    "config": r[7],
                    "kind": r[8],
                }
                for r in self.provider_rows
                if r[0] == dep and r[8] == kind
            ]
            return _Cursor(rows=matched)
        if sql == digestion_settings.GET_SQL:
            return _Cursor(row=self.settings_row)
        if sql == digestion_settings.UPSERT_SQL:
            self.settings_row = {
                "deployment_id": params[0],
                "embeddings_mode": params[1],
                "embeddings_provider": params[2],
                "embeddings_provider_name": params[3],
                "embeddings_endpoint": params[4],
                "embeddings_egress_rule": params[5],
                "embeddings_secret_ref": params[6],
                "ocr_enabled": params[7],
                "ocr_languages": params[8],
                "ocr_provider": params[9],
                "ocr_mode": params[10],
                "ocr_provider_name": params[11],
                "ocr_model": params[12],
                "ocr_endpoint": params[13],
                "ocr_egress_rule": params[14],
                "ocr_secret_ref": params[15],
                "ocr_max_pages": params[16],
                "vision_enabled": params[17],
                "vision_provider": params[18],
                "vision_provider_name": params[19],
                "vision_model": params[20],
                "vision_endpoint": params[21],
                "vision_egress_rule": params[22],
                "vision_secret_ref": params[23],
                "vision_max_tokens": params[24],
                "transcription_enabled": params[25],
                "transcription_provider": params[26],
                "transcription_provider_name": params[27],
                "transcription_model": params[28],
                "transcription_endpoint": params[29],
                "transcription_egress_rule": params[30],
                "transcription_secret_ref": params[31],
                "transcription_max_minutes_per_file": params[32],
                "transcription_max_minutes_per_day": params[33],
                "updated_by": params[34],
            }
            return _Cursor()
        return _Cursor()


class ProviderKindsAndDigestionSettingsUnit(unittest.TestCase):
    def test_migration_0030_registered_with_exact_digest(self):
        self.assertIn(30, migrations.REGISTRY)
        m = migrations.registered_migration(30)
        self.assertEqual(m.sha256, hashlib.sha256(SQL_30.read_bytes()).hexdigest())
        self.assertIn("CONSTRAINT digestion_embeddings_external_check", m.sql.decode("utf-8"))
        self.assertNotIn("GRANT ", m.sql.decode("utf-8"))

    def test_provider_kinds_validate_and_register_asr_and_ocr(self):
        self.assertEqual(provider_config.KINDS, ("embedding", "asr", "ocr", "vision"))
        for kind in ("embedding", "asr", "ocr", "vision"):
            self.assertEqual(provider_config.validate_kind(kind), kind)
        with self.assertRaises(provider_config.Invalid):
            provider_config.validate_kind("llm")

        tx = _FakeTx()
        asr_ref = provider_registry.register(tx, DEPLOYMENT, BASE_PROVIDER, kind="asr")
        self.assertTrue(asr_ref.created)
        ocr_ref = provider_registry.register(tx, DEPLOYMENT, {**BASE_PROVIDER, "model_id": "tesseract-pol"}, kind="ocr")
        self.assertTrue(ocr_ref.created)
        asrs = provider_registry.list_by_kind(tx, DEPLOYMENT, "asr")
        self.assertEqual(len(asrs), 1)
        self.assertEqual(asrs[0][1], "asr")
        self.assertEqual(asrs[0][0].config_digest, asr_ref.config_digest)

    def test_defaults_keep_local_embeddings_ocr_on_and_transcription_off(self):
        defaults = digestion_settings.get_settings(_FakeTx(), DEPLOYMENT)
        self.assertEqual(defaults["embeddings"]["mode"], "text")
        self.assertEqual(defaults["embeddings"]["provider"], "local")
        self.assertEqual(defaults["embeddings"]["providerName"], "embeddinggemma-2")
        self.assertTrue(defaults["ocr"]["enabled"])
        self.assertEqual(defaults["ocr"]["languages"], ["eng", "pol"])
        self.assertFalse(defaults["transcription"]["enabled"])
        self.assertEqual(defaults["transcription"]["provider"], "off")
        self.assertEqual(defaults["transcription"]["maxMinutesPerFile"], 60)
        self.assertEqual(defaults["transcription"]["maxMinutesPerDay"], 240)

    def test_e1259_external_provider_requires_step_up_egress_and_secret_ref(self):
        payload = {
            "embeddings": {
                "mode": "multimodal",
                "provider": "external",
                "providerName": "gemini-embedding-2",
                "endpoint": "https://gemini-embedding.example.com/",
                "egressRule": "relaybrain-prod-kf-egress",
                "secretRef": "secret-ref:prod/gemini-embeddings",
            }
        }
        with self.assertRaisesRegex(provider_config.Invalid, "step-up"):
            digestion_settings.validate_settings(payload, step_up_confirmed=False)
        with self.assertRaisesRegex(provider_config.Invalid, "egress"):
            missing_egress = json.loads(json.dumps(payload))
            del missing_egress["embeddings"]["egressRule"]
            digestion_settings.validate_settings(missing_egress, step_up_confirmed=True)
        with self.assertRaisesRegex(provider_config.Invalid, "secret-ref"):
            missing_secret = json.loads(json.dumps(payload))
            del missing_secret["embeddings"]["secretRef"]
            digestion_settings.validate_settings(missing_secret, step_up_confirmed=True)
        with self.assertRaisesRegex(provider_config.Invalid, "inline secret"):
            digestion_settings.validate_settings({
                "embeddings": {**payload["embeddings"], "api_key": "plaintext"},
            }, step_up_confirmed=True)

        validated = digestion_settings.validate_settings(payload, step_up_confirmed=True)
        warnings = digestion_settings.preview_warnings(validated)
        self.assertTrue(any("gemini-embedding-2" in w and "RelayBrain cannot erase" in w for w in warnings))
        desc = digestion_settings.descriptor_digestion(validated)
        self.assertEqual(desc["embeddings"], "multimodal")
        self.assertTrue(desc["embeddingsExternal"])
        self.assertEqual(desc["embeddingsProvider"], "gemini-embedding-2")
        self.assertNotIn("secretRef", desc)
        self.assertNotIn("endpoint", desc)

    def test_save_and_reload_round_trip(self):
        tx = _FakeTx()
        saved = digestion_settings.save_settings(
            tx,
            DEPLOYMENT,
            {
                "embeddings": {"mode": "off", "provider": "local"},
                "ocr": {"enabled": True, "languages": ["eng", "pol", "deu"]},
                "transcription": {"enabled": True, "provider": "local", "maxMinutesPerFile": 30, "maxMinutesPerDay": 120},
            },
            updated_by="admin@example.com",
            step_up_confirmed=False,
        )
        self.assertEqual(saved["embeddings"]["mode"], "off")
        self.assertEqual(saved["transcription"]["provider"], "local")
        reloaded = digestion_settings.get_settings(tx, DEPLOYMENT)
        self.assertEqual(reloaded, saved)
        desc = digestion_settings.descriptor_digestion(reloaded)
        self.assertEqual(desc["embeddings"], "off")
        self.assertEqual(desc["transcription"], "local")
        self.assertEqual(desc["transcriptionProvider"], "speaches")

    def test_installer_descriptor_emits_safe_default_digestion_flags(self):
        _, ks = installer._build_knowledge_descriptor(
            {"read_only": False, "digester": True},
            base_endpoint="https://rb.example.invalid",
            api_cfg={"documents": {"ocr": True}},
        )
        dig = ks["write"]["document"]["digestion"]
        self.assertEqual(dig["embeddings"], "text")
        self.assertFalse(dig["embeddingsExternal"])
        self.assertEqual(dig["transcription"], "off")
        self.assertFalse(dig["transcriptionExternal"])
        self.assertTrue(dig["ocr"])

    def test_0038_ocr_vision_and_local_custom_endpoints_and_4b_negative_http(self):
        SQL_38 = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0038_e1516_ocr_vision_settings.sql"
        self.assertIn(38, migrations.REGISTRY)
        m38 = migrations.registered_migration(38)
        self.assertEqual(m38.sha256, hashlib.sha256(SQL_38.read_bytes()).hexdigest())
        self.assertNotIn("GRANT ", m38.sql.decode("utf-8"))

        # Condition 4(b): non-local http:// MUST be refused under provider="local" across OCR, Vision, and Transcription
        for bad_url in ("http://public.example.com/v1", "http://198.51.100.10:8080/v1", "http://ocr-public.example.com/v1"):
            with self.assertRaisesRegex(provider_config.Invalid, "loopback or private"):
                digestion_settings.validate_settings({
                    "ocr": {"enabled": True, "provider": "local", "model": "qwen2.5-vl", "endpoint": bad_url}
                })
            with self.assertRaisesRegex(provider_config.Invalid, "loopback or private"):
                digestion_settings.validate_settings({
                    "vision": {"enabled": True, "provider": "local", "model": "qwen2.5-vl", "endpoint": bad_url}
                })
            with self.assertRaisesRegex(provider_config.Invalid, "loopback or private"):
                digestion_settings.validate_settings({
                    "transcription": {"enabled": True, "provider": "local", "endpoint": bad_url}
                })

        # Local http:// loopback/private/service host + https:// accepted without step-up; egressRule refused under local
        with self.assertRaisesRegex(provider_config.Invalid, "egressRule"):
            digestion_settings.validate_settings({
                "ocr": {"enabled": True, "provider": "local", "model": "glm-ocr", "endpoint": "http://127.0.0.1:8080/v1", "egressRule": "r"}
            })
        with self.assertRaisesRegex(provider_config.Invalid, "egressRule"):
            digestion_settings.validate_settings({
                "vision": {"enabled": True, "provider": "local", "model": "qwen2.5-vl", "endpoint": f"http://{'.'.join(('10', '0', '0', '5'))}:8080/v1", "egressRule": "r"}
            })

        tx = _FakeTx()
        saved = digestion_settings.save_settings(
            tx,
            DEPLOYMENT,
            {
                "ocr": {
                    "enabled": True,
                    "languages": ["eng", "pol"],
                    "provider": "local",
                    "mode": "ocr-json",
                    "providerName": "local-ocr",
                    "model": "glm-ocr",
                    "endpoint": "http://127.0.0.1:8088/v1",
                    "secretRef": "secret-ref:local/ocr-token",
                    "maxPages": 12,
                },
                "vision": {
                    "enabled": True,
                    "provider": "external",
                    "providerName": "openai",
                    "model": "gpt-4o-mini",
                    "endpoint": "https://openai.example.com/v1",
                    "egressRule": "relaybrain-prod-vision-egress",
                    "secretRef": "secret-ref:prod/openai-vision",
                    "maxTokens": 1024,
                },
                "transcription": {
                    "enabled": True,
                    "provider": "local",
                    "endpoint": "http://speaches:8000/v1",
                    "secretRef": "secret-ref:local/speaches",
                },
            },
            updated_by="admin@example.com",
            step_up_confirmed=True,
        )
        self.assertEqual(digestion_settings.get_settings(tx, DEPLOYMENT), saved)
        desc = digestion_settings.descriptor_digestion(saved)
        self.assertTrue(desc["captions"])
        self.assertEqual(desc["ocrProvider"], "local-ocr")
        self.assertEqual(desc["visionProvider"], "openai")
        self.assertEqual(desc["visionModel"], "gpt-4o-mini")
        self.assertNotIn("secretRef", desc)
        self.assertNotIn("endpoint", desc)

        warnings = digestion_settings.preview_warnings(saved)
        self.assertTrue(any("openai" in w and "image captioning" in w for w in warnings))

        # External OCR/Vision without step-up or egress/secretRef refused
        with self.assertRaisesRegex(provider_config.Invalid, "step-up"):
            digestion_settings.validate_settings({
                "ocr": {
                    "enabled": True, "provider": "external", "providerName": "mistral",
                    "model": "mistral-ocr", "endpoint": "https://mistral.example.com/v1",
                    "egressRule": "rule-ocr", "secretRef": "secret-ref:prod/mistral",
                }
            }, step_up_confirmed=False)
        with self.assertRaisesRegex(provider_config.Invalid, "step-up"):
            digestion_settings.validate_settings({
                "vision": {
                    "enabled": True, "provider": "external", "providerName": "openai",
                    "model": "gpt-4o-mini", "endpoint": "https://openai.example.com/v1",
                    "egressRule": "rule-vis", "secretRef": "secret-ref:prod/vis",
                }
            }, step_up_confirmed=False)

        # Disabling OCR or Vision normalizes provider and clears endpoint/egressRule/secretRef cleanly
        disabled = digestion_settings.validate_settings({
            "ocr": {"enabled": False, "provider": "external", "endpoint": "https://mistral.example.com/v1"},
            "vision": {"enabled": False, "provider": "off"},
        })
        self.assertEqual(disabled["ocr"]["provider"], "tesseract")
        self.assertIsNone(disabled["ocr"]["endpoint"])
        self.assertIsNone(disabled["ocr"]["secretRef"])
        self.assertEqual(disabled["vision"]["provider"], "off")
        self.assertIsNone(disabled["vision"]["endpoint"])

