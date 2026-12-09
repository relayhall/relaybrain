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
                "transcription_enabled": params[9],
                "transcription_provider": params[10],
                "transcription_provider_name": params[11],
                "transcription_model": params[12],
                "transcription_endpoint": params[13],
                "transcription_egress_rule": params[14],
                "transcription_secret_ref": params[15],
                "transcription_max_minutes_per_file": params[16],
                "transcription_max_minutes_per_day": params[17],
                "updated_by": params[18],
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
        self.assertEqual(provider_config.KINDS, ("embedding", "asr", "ocr"))
        for kind in ("embedding", "asr", "ocr"):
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
