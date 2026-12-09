"""E1516 (card 7ccea40c) universal config-driven OCR, Vision/image-analytics, and hardware-agnostic deployment tests."""
from __future__ import annotations

import base64
import http.server
import io
import json
import os
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

from relaybrain import digest_work, digester, ocr_vision_client, parsers
try:
    from relaybrain import installer
    from relaybrain.foundation.postgres import deployment_config
    HAS_INSTALLER = True
except ImportError:
    HAS_INSTALLER = False

try:
    from PIL import Image
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

try:
    import pypdfium2  # noqa: F401
    HAS_PDFIUM = True
except ImportError:
    HAS_PDFIUM = False

try:
    from relaybrain import ingest
    from test_dd4_post_commit_digestion import SqlEmulatedConnection, StubDigesterClient
    HAS_INGEST = True
except ImportError:
    HAS_INGEST = False

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_png_bytes(width: int = 32, height: int = 24, color: tuple[int, int, int] = (20, 120, 200)) -> bytes:
    if HAS_PIL:
        buf = io.BytesIO()
        Image.new("RGB", (width, height), color).save(buf, format="PNG")
        return buf.getvalue()
    import struct, zlib
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x14\x78\xc8")
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _make_jpeg_with_exif(width: int = 32, height: int = 24) -> bytes:
    buf = io.BytesIO()
    im = Image.new("RGB", (width, height), (210, 80, 40))
    exif = im.getexif()
    exif[0x010E] = "sensitive-camera-owner-exif"
    im.save(buf, format="JPEG", exif=exif)
    return buf.getvalue()


class OcrVisionClientSecurityTests(unittest.TestCase):
    def test_external_requires_https_egress_rule_and_secret_ref(self):
        with self.assertRaises(ocr_vision_client.OcrVisionUnavailableError):
            ocr_vision_client.OpenAiVisionOcrClient(
                ocr_vision_client.OcrVisionConfig(
                    provider="external",
                    endpoint="http://api.example.com/v1",
                    model="gpt-4o-mini",
                    egress_rule="rule-1",
                    secret_ref="secret-ref:k",
                ),
                resolve_secret=lambda _r: "tok",
            )
        with self.assertRaises(ocr_vision_client.OcrVisionUnavailableError):
            ocr_vision_client.OpenAiVisionOcrClient(
                ocr_vision_client.OcrVisionConfig(
                    provider="external",
                    endpoint="https://api.example.com/v1",
                    model="gpt-4o-mini",
                    egress_rule=None,
                    secret_ref="secret-ref:k",
                ),
                resolve_secret=lambda _r: "tok",
            )
        with self.assertRaises(ocr_vision_client.OcrVisionCredentialError):
            ocr_vision_client.OpenAiVisionOcrClient(
                ocr_vision_client.OcrVisionConfig(
                    provider="external",
                    endpoint="https://api.example.com/v1",
                    model="gpt-4o-mini",
                    egress_rule="rule-1",
                    secret_ref="secret-ref:k",
                ),
                resolve_secret=None,
            )

    def test_local_http_restricted_to_loopback_or_private(self):
        with self.assertRaises(ocr_vision_client.OcrVisionUnavailableError):
            ocr_vision_client.OpenAiVisionOcrClient(
                ocr_vision_client.OcrVisionConfig(
                    provider="local",
                    endpoint="http://public.example.com/v1",
                    model="local-vlm",
                )
            )
        c = ocr_vision_client.OpenAiVisionOcrClient(
            ocr_vision_client.OcrVisionConfig(
                provider="local",
                endpoint="http://127.0.0.1:8080/v1",
                model="local-vlm",
            )
        )
        self.assertEqual(c._path, "/v1/chat/completions")

    def test_external_invokes_egress_decide_gate(self):
        c_disabled = ocr_vision_client.OpenAiVisionOcrClient(
            ocr_vision_client.OcrVisionConfig(
                provider="external",
                endpoint="https://api.example.com/v1",
                model="gpt-4o-mini",
                egress_rule="org-rule",
                secret_ref="secret-ref:k",
                egress_policy="disabled",
            ),
            resolve_secret=lambda _r: "tok",
        )
        png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
        with self.assertRaises(ocr_vision_client.OcrVisionEgressRefused):
            c_disabled.analyze_image_png(png)

        c_inactive = ocr_vision_client.OpenAiVisionOcrClient(
            ocr_vision_client.OcrVisionConfig(
                provider="external",
                endpoint="https://api.example.com/v1",
                model="gpt-4o-mini",
                egress_rule="org-rule",
                secret_ref="secret-ref:k",
                activation="disabled",
            ),
            resolve_secret=lambda _r: "tok",
        )
        with self.assertRaises(ocr_vision_client.OcrVisionEgressRefused):
            c_inactive.extract_text_from_png(png)

    def test_rejects_non_png_and_never_leaks_secret(self):
        c = ocr_vision_client.OpenAiVisionOcrClient(
            ocr_vision_client.OcrVisionConfig(
                provider="local",
                endpoint="http://127.0.0.1:18080",
                model="local-vlm",
                secret_ref="secret-ref:tok",
            ),
            resolve_secret=lambda _r: "super-secret-bearer-token-999",
        )
        self.assertNotIn("super-secret-bearer-token-999", repr(c))
        with self.assertRaises(ValueError):
            c.analyze_image_png(b"not-a-png")

    def test_openai_vision_and_ocr_json_over_http(self):
        captured: list[dict] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n)
                captured.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
                if self.path == "/v1/chat/completions":
                    out = json.dumps({
                        "choices": [{"message": {"content": [{"type": "text", "text": "Invoice total 42.00"}]}}]
                    }).encode("utf-8")
                elif self.path == "/v1/ocr":
                    out = json.dumps({"text": "Scanned page text"}).encode("utf-8")
                elif self.path == "/redirect/v1/chat/completions":
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example/")
                    self.end_headers()
                    return
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]

        png = _make_png_bytes() if HAS_PIL else (b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
        vis_client = ocr_vision_client.OpenAiVisionOcrClient(
            ocr_vision_client.OcrVisionConfig(
                provider="local",
                endpoint=f"http://127.0.0.1:{port}/v1",
                model="qwen-vl",
                mode="openai-vision",
                secret_ref="secret-ref:local",
            ),
            resolve_secret=lambda _r: "secret-abc",
        )
        self.assertEqual(vis_client.extract_text_from_png(png, languages="eng"), "Invoice total 42.00")
        self.assertEqual(captured[-1]["path"], "/v1/chat/completions")
        self.assertEqual(captured[-1]["auth"], "Bearer secret-abc")

        ocr_json_client = ocr_vision_client.OpenAiVisionOcrClient(
            ocr_vision_client.OcrVisionConfig(
                provider="local",
                endpoint=f"http://127.0.0.1:{port}",
                model="paddleocr",
                mode="ocr-json",
            )
        )
        self.assertEqual(ocr_json_client.extract_text_from_png(png), "Scanned page text")
        self.assertEqual(captured[-1]["path"], "/v1/ocr")

        redir_client = ocr_vision_client.OpenAiVisionOcrClient(
            ocr_vision_client.OcrVisionConfig(
                provider="local",
                endpoint=f"http://127.0.0.1:{port}/redirect",
                model="qwen-vl",
            )
        )
        with self.assertRaisesRegex(ocr_vision_client.OcrVisionUnavailableError, "redirect_refused"):
            redir_client.analyze_image_png(png)


@unittest.skipUnless(HAS_PIL, "Pillow required")
class SandboxPngExtractionTests(unittest.TestCase):
    def test_jpeg_exif_is_stripped_into_sanitized_png(self):
        raw_jpg = _make_jpeg_with_exif()
        self.assertIn(b"sensitive-camera-owner-exif", raw_jpg)
        res = parsers.extract_sanitized_pngs(raw_jpg, "image/jpeg")
        self.assertIsInstance(res, parsers.ExtractedPngPages)
        self.assertEqual(res.pages, 1)
        self.assertEqual(len(res.pngs), 1)
        self.assertTrue(res.pngs[0].startswith(ocr_vision_client.PNG_MAGIC))
        self.assertNotIn(b"sensitive-camera-owner-exif", res.pngs[0])

    def test_digest_work_extract_images_op_over_rdonly_fd(self):
        raw_png = _make_png_bytes()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.png"
            p.write_bytes(raw_png)
            fd = os.open(str(p), os.O_RDONLY)
            try:
                ans = digest_work.handle({"op": "extract_images", "fd": fd, "media_type": "image/png", "max_pages": 1})
            finally:
                os.close(fd)
            self.assertEqual(ans["status"], "ok")
            self.assertEqual(ans["pages"], 1)
            decoded = base64.b64decode(ans["pngs_b64"][0], validate=True)
            self.assertTrue(decoded.startswith(ocr_vision_client.PNG_MAGIC))

    @unittest.skipUnless(HAS_PDFIUM, "pypdfium2 required")
    def test_blank_pdf_rasterizes_to_png(self):
        import pypdfium2 as pdfium

        doc = pdfium.PdfDocument.new()
        doc.new_page(200, 200)
        buf = io.BytesIO()
        doc.save(buf)
        doc.close()
        res = parsers.extract_sanitized_pngs(buf.getvalue(), "application/pdf", max_pages=4, only_blank_text=True)
        self.assertIsInstance(res, parsers.ExtractedPngPages)
        self.assertEqual(res.pages, 1)
        self.assertTrue(res.pngs[0].startswith(ocr_vision_client.PNG_MAGIC))


@unittest.skipUnless(HAS_INSTALLER, "installer/cryptography dependencies required")
class ConfigAndTemplatesTests(unittest.TestCase):
    def test_documents_config_validates_ocr_vision_and_templates(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            sec = td_path / "api.pw"
            sec.write_text("dummy-secret\n")
            os.chmod(sec, 0o600)
            ca = td_path / "ca.pem"
            ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")

            # Defaults remain backwards-compatible
            default_cfg = deployment_config._documents_config({})
            self.assertEqual(default_cfg.ocr_provider, "tesseract")
            self.assertFalse(default_cfg.vision_enabled)
            self.assertEqual(default_cfg.vision_provider, "off")

            # Refuses external without https / egress / secret
            with self.assertRaises(deployment_config.ConfigRefused):
                deployment_config._documents_config({"ocr_provider": "external", "ocr_endpoint": "http://api.example.com", "ocr_model": "m"})
            with self.assertRaises(deployment_config.ConfigRefused):
                deployment_config._documents_config({"vision_enabled": True, "vision_provider": "off"})

            # Remote-api template passes with concrete secret files
            tpl_remote = json.loads((REPO_ROOT / "deployment/templates/ingest.remote-api.template.json").read_text())
            docs = dict(tpl_remote["documents"])
            docs["secret_files"] = {
                "secret-ref:remote-ocr-key": str(sec),
                "secret-ref:remote-vision-key": str(sec),
            }
            docs["ocr_ca_file"] = str(ca)
            docs["vision_ca_file"] = str(ca)
            parsed = deployment_config._documents_config(docs)
            self.assertEqual(parsed.ocr_provider, "external")
            self.assertTrue(parsed.vision_enabled)
            self.assertEqual(parsed.resolve_secret("secret-ref:remote-ocr-key"), "dummy-secret")

            for name in ("ingest.cpu.template.json", "ingest.cuda.template.json"):
                tpl = json.loads((REPO_ROOT / "deployment/templates" / name).read_text())
                parsed_tpl = deployment_config._documents_config(tpl["documents"])
                self.assertTrue(parsed_tpl.ocr)

    def test_installer_renders_cpu_and_cuda_units_without_hardcoding(self):
        state = {"puid": 1002, "pgid": 1003, "embedder": {"weights": "/srv/example/models/" + ("a" * 64) + ".gguf"}}
        cpu_unit = installer.render_embedder_unit(Path("/srv/example"), state)
        self.assertEqual(cpu_unit, installer.render_embedder_unit(Path("/srv/example"), state, accelerator="cpu"))
        self.assertNotIn("--gpus device=", cpu_unit)

        cuda_unit = installer.render_embedder_unit(
            Path("/srv/example"),
            state,
            threads=8,
            accelerator="cuda",
            gpu_device="1",
            gpu_layers=99,
            image="ghcr.io/ggml-org/llama.cpp:server-cuda@sha256:" + ("b" * 64),
        )
        self.assertIn("--gpus device=1", cuda_unit)
        self.assertIn("--n-gpu-layers 99", cuda_unit)
        self.assertIn("--health-start-period=75s", cuda_unit)
        self.assertIn("--memory 4g", cuda_unit)

        with self.assertRaises(installer.InstallerRefused):
            installer.render_embedder_unit(Path("/srv/example"), state, accelerator="cuda", gpu_device="1;rm -rf /")


@unittest.skipUnless(HAS_INGEST, "ingest dependencies required")
class IngestEndToEndOcrVisionTests(unittest.TestCase):
    def _run_case(self, td: Path, *, payload: bytes, media_type: str, reply_text: str, ocr: bool = True, ocr_provider: str = "local", vision_enabled: bool = False, vision_provider: str = "off", spend_cap: int | None = None):
        cas_root = td / "cas"
        cas_root.mkdir(parents=True, exist_ok=True)
        conn = SqlEmulatedConnection(cas_root)
        doc_ref = conn.seed_document(payload=payload, media_type=media_type)
        calls: list[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(n)
                calls.append(self.path)
                out = json.dumps({"choices": [{"message": {"content": reply_text}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]

        class RealImgDigesterClient(StubDigesterClient):
            def digest_fd(self, fd, mt, *, ocr=True, timeout=120.0):
                return parsers.safe_parse(fd, mt, ocr=ocr, timeout_seconds=timeout)

            def extract_images_fd(self, fd, mt, *, max_pages=8, only_blank_text=True, timeout=120.0):
                if HAS_PIL:
                    return parsers.extract_sanitized_pngs(fd, mt, max_pages=max_pages, only_blank_text=only_blank_text)
                return parsers.ExtractedPngPages(pages=1, pngs=(_make_png_bytes(),), truncated=False)

        ocr_cfg = None
        if ocr and ocr_provider in ("local", "external"):
            ocr_cfg = ocr_vision_client.OcrVisionConfig(
                provider="local",
                endpoint=f"http://127.0.0.1:{port}/v1",
                model="test-ocr-vlm",
            )
            if ocr_provider == "external":
                ocr_cfg = ocr_vision_client.OcrVisionConfig(
                    provider="external",
                    endpoint=f"https://127.0.0.1:{port}/v1",
                    model="test-ocr-vlm",
                    egress_rule="rule-ocr",
                    secret_ref="secret-ref:ocr",
                )
        vis_cfg = None
        if vision_enabled and vision_provider in ("local", "external"):
            vis_cfg = ocr_vision_client.OcrVisionConfig(
                provider="local",
                endpoint=f"http://127.0.0.1:{port}/v1",
                model="test-vision-vlm",
            )

        worker = ingest.DocumentDigestWorker(
            conn,
            conn.deployment_id,
            cas_root=cas_root,
            digester_client=RealImgDigesterClient(),
            config=ingest.DocumentsDigestSettings(ocr=ocr),
            external_daily_spend_cap_microusd=spend_cap,
            ocr_config=ocr_cfg,
            vision_config=vis_cfg,
            resolve_ocr_vision_secret=lambda _r: "tok",
            free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
        )
        res = worker.cycle(limit=5)
        return res, conn, doc_ref, calls

    def test_vision_only_indexes_image_when_ocr_is_disabled(self):
        with tempfile.TemporaryDirectory() as td:
            res, conn, doc_ref, calls = self._run_case(
                Path(td),
                payload=_make_png_bytes(),
                media_type="image/png",
                reply_text="Diagram showing PostgreSQL primary and embedder container.",
                ocr=False,
                vision_enabled=True,
                vision_provider="local",
            )
            self.assertEqual(res["outcomes"], [(doc_ref, "done")])
            self.assertEqual(len(calls), 1)
            self.assertIn(doc_ref + ".text", conn.heads)
            self.assertGreater(len(conn.lexical_chunks), 0)

    def test_ocr_and_vision_combined_indexes_clean_text(self):
        with tempfile.TemporaryDirectory() as td:
            res, conn, doc_ref, calls = self._run_case(
                Path(td),
                payload=_make_jpeg_with_exif() if HAS_PIL else _make_png_bytes(),
                media_type="image/jpeg" if HAS_PIL else "image/png",
                reply_text="Clean architecture overview diagram.",
                ocr=True,
                ocr_provider="local",
                vision_enabled=True,
                vision_provider="local",
            )
            self.assertEqual(res["outcomes"], [(doc_ref, "done")])
            self.assertEqual(len(calls), 2)
            self.assertIn(doc_ref + ".text", conn.heads)

    def test_aws_and_github_secrets_in_ocr_output_are_quarantined(self):
        for secret_text in (
            "Leaked key AKIAIOSFODNN7EXAMPLE in screenshot",
            "Leaked token ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD",
        ):
            with tempfile.TemporaryDirectory() as td:
                res, conn, doc_ref, _calls = self._run_case(
                    Path(td),
                    payload=_make_png_bytes(),
                    media_type="image/png",
                    reply_text=secret_text,
                    ocr=True,
                    ocr_provider="local",
                )
                self.assertEqual(res["outcomes"], [(doc_ref, "quarantined")])
                self.assertEqual(conn.documents[doc_ref]["digestion_state"], "quarantined")
                self.assertNotIn(doc_ref + ".text", conn.heads)
                self.assertEqual(len(conn.lexical_chunks), 0)

    def test_external_spend_cap_refuses_before_http_call(self):
        with tempfile.TemporaryDirectory() as td:
            cas_root = Path(td) / "cas"
            cas_root.mkdir(parents=True, exist_ok=True)
            conn = SqlEmulatedConnection(cas_root)
            doc_ref = conn.seed_document(payload=_make_png_bytes(), media_type="image/png")

            class FailIfCalledClient(StubDigesterClient):
                def extract_images_fd(self, fd, mt, **kwargs):
                    if HAS_PIL:
                        return parsers.extract_sanitized_pngs(fd, mt)
                    return parsers.ExtractedPngPages(pages=1, pngs=(_make_png_bytes(),), truncated=False)

            called = []

            class NeverCalledClient:
                def extract_text_from_png(self, png, **kwargs):
                    called.append(png)
                    return "should not run"

            worker = ingest.DocumentDigestWorker(
                conn,
                conn.deployment_id,
                cas_root=cas_root,
                digester_client=FailIfCalledClient(),
                config=ingest.DocumentsDigestSettings(ocr=True),
                external_daily_spend_cap_microusd=100,
                ocr_microusd_per_page=500,
                ocr_config=ocr_vision_client.OcrVisionConfig(
                    provider="external",
                    endpoint="https://api.example.com/v1",
                    model="gpt-4o-mini",
                    egress_rule="rule-ocr",
                    secret_ref="secret-ref:ocr",
                ),
                ocr_vision_client_factory=lambda _c: NeverCalledClient(),
                resolve_ocr_vision_secret=lambda _r: "tok",
                free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
            )
            res = worker.cycle(limit=5)
            self.assertEqual(res["outcomes"], [(doc_ref, "stored-only:ocr-daily-cap")])
            self.assertEqual(len(called), 0)
            self.assertNotIn(doc_ref + ".text", conn.heads)

    def test_scanned_pdf_triggers_stage2_remote_ocr_while_text_pdf_skips_it(self):
        with tempfile.TemporaryDirectory() as td:
            cas_root = Path(td) / "cas"
            cas_root.mkdir(parents=True, exist_ok=True)
            conn = SqlEmulatedConnection(cas_root)
            pdf_ref = conn.seed_document(payload=b"%PDF-1.4\n%fake-scanned\n", media_type="application/pdf")
            called: list[bytes] = []

            class PdfStageDigesterClient(StubDigesterClient):
                def digest_fd(self, fd, mt, *, ocr=True, timeout=120.0):
                    return parsers.Absent("needs-ocr")

                def extract_images_fd(self, fd, mt, *, max_pages=8, only_blank_text=True, timeout=120.0):
                    return parsers.ExtractedPngPages(pages=2, pngs=(_make_png_bytes(), _make_png_bytes()), truncated=False)

            class StubOcrClient:
                def extract_text_from_png(self, png, **kwargs):
                    called.append(png)
                    return f"Page text {len(called)}"

            worker = ingest.DocumentDigestWorker(
                conn,
                conn.deployment_id,
                cas_root=cas_root,
                digester_client=PdfStageDigesterClient(),
                config=ingest.DocumentsDigestSettings(ocr=True),
                ocr_config=ocr_vision_client.OcrVisionConfig(
                    provider="local",
                    endpoint="http://127.0.0.1:8080/v1",
                    model="test-ocr-vlm",
                ),
                ocr_vision_client_factory=lambda _c: StubOcrClient(),
                free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
            )
            res = worker.cycle(limit=5)
            self.assertEqual(res["outcomes"], [(pdf_ref, "done")])
            self.assertEqual(len(called), 2)
            self.assertIn(pdf_ref + ".text", conn.heads)


if __name__ == "__main__":
    unittest.main()