"""Unit tests for E1516 Phase 2 DB-over-ingest.json precedence and fail-closed secret handling."""
import tempfile
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

import test_e1516_universal_ocr_vision as p1
from relaybrain import ingest, ocr_vision_client, parsers


class Phase2DigestionPrecedenceUnit(unittest.TestCase):
    def test_db_settings_override_startup_ingest_json_and_fallback_when_absent(self):
        with tempfile.TemporaryDirectory() as td:
            cas_root = Path(td) / "cas"
            cas_root.mkdir(parents=True, exist_ok=True)
            conn = p1.SqlEmulatedConnection(cas_root)
            doc1 = conn.seed_document(payload=p1._make_png_bytes(), media_type="image/png")

            calls: list[tuple[str, str, str | None]] = []

            class StubClient:
                def __init__(self, cfg):
                    self.cfg = cfg

                def extract_text_from_png(self, png, **kwargs):
                    calls.append(("ocr", self.cfg.endpoint, self.cfg.ca_file))
                    return "Text from DB endpoint"

                def analyze_image_png(self, png, **kwargs):
                    calls.append(("vision", self.cfg.endpoint, self.cfg.ca_file))
                    return "Caption from DB endpoint"

            class ImageExtractDigester(p1.StubDigesterClient):
                def extract_images_fd(self, fd, mt, *, max_pages=1, only_blank_text=False, timeout=120.0):
                    return parsers.ExtractedPngPages(pages=1, pngs=(p1._make_png_bytes(),), truncated=False)

            worker = ingest.DocumentDigestWorker(
                conn,
                conn.deployment_id,
                cas_root=cas_root,
                digester_client=ImageExtractDigester(),
                config=ingest.DocumentsDigestSettings(ocr=True),
                ocr_config=ocr_vision_client.OcrVisionConfig(
                    provider="local",
                    endpoint="http://127.0.0.1:18080/v1",
                    model="startup-ocr",
                ),
                vision_config=None,
                ocr_ca_file="/host/ocr-ca.pem",
                vision_ca_file="/host/vision-ca.pem",
                vision_prompt="Custom host prompt",
                ocr_vision_client_factory=StubClient,
                digestion_settings_override={
                    "embeddings": {"mode": "text", "provider": "local"},
                    "ocr": {
                        "enabled": True,
                        "languages": ["eng", "pol"],
                        "provider": "local",
                        "mode": "openai-vision",
                        "model": "db-ocr-model",
                        "endpoint": "http://127.0.0.1:28088/v1",
                        "maxPages": 4,
                    },
                    "vision": {
                        "enabled": True,
                        "provider": "local",
                        "model": "db-vision-model",
                        "endpoint": "http://127.0.0.1:29099/v1",
                        "maxTokens": 600,
                    },
                },
                free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
            )
            res = worker.cycle(limit=5)
            self.assertEqual(res["outcomes"], [(doc1, "done")])
            self.assertEqual(
                calls,
                [
                    ("ocr", "http://127.0.0.1:28088/v1", "/host/ocr-ca.pem"),
                    ("vision", "http://127.0.0.1:29099/v1", "/host/vision-ca.pem"),
                ],
            )
            self.assertIn(doc1 + ".text", conn.heads)

            # Without DB override or row, startup ocr_config (18080) governs again
            worker.digestion_settings_override = None
            calls.clear()
            doc2 = conn.seed_document(payload=p1._make_png_bytes(), media_type="image/png")
            res2 = worker.cycle(limit=5)
            self.assertEqual(res2["outcomes"], [(doc2, "done")])
            self.assertEqual(calls, [("ocr", "http://127.0.0.1:18080/v1", None)])

    def test_missing_secret_ref_fails_closed_with_absent_secret_unavailable(self):
        with tempfile.TemporaryDirectory() as td:
            cas_root = Path(td) / "cas"
            cas_root.mkdir(parents=True, exist_ok=True)
            conn = p1.SqlEmulatedConnection(cas_root)
            doc_ref = conn.seed_document(payload=p1._make_png_bytes(), media_type="image/png")

            class ImageExtractDigester(p1.StubDigesterClient):
                def extract_images_fd(self, fd, mt, *, max_pages=1, only_blank_text=False, timeout=120.0):
                    return parsers.ExtractedPngPages(pages=1, pngs=(p1._make_png_bytes(),), truncated=False)

            def missing_secret(_ref: str) -> str:
                raise RuntimeError("/run/secrets/private-path not readable")

            worker = ingest.DocumentDigestWorker(
                conn,
                conn.deployment_id,
                cas_root=cas_root,
                digester_client=ImageExtractDigester(),
                config=ingest.DocumentsDigestSettings(ocr=True),
                ocr_config=ocr_vision_client.OcrVisionConfig(
                    provider="local",
                    endpoint="http://127.0.0.1:8080/v1",
                    model="local-vlm",
                    secret_ref="secret-ref:local/missing",
                ),
                resolve_ocr_vision_secret=missing_secret,
                free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
            )
            res = worker.cycle(limit=5)
            self.assertEqual(res["outcomes"], [(doc_ref, "absent:secret-unavailable")])
            self.assertEqual(conn.documents[doc_ref]["digestion_state"], "absent:secret-unavailable")
            self.assertNotIn(doc_ref + ".text", conn.heads)


if __name__ == "__main__":
    unittest.main()
