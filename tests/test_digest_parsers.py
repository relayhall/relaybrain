"""The digester's parsers (document door design 5, 7.1, 7.4): media types, structure and active-content limits, the
probe, the R12 parser seam and the secret scan in the preview.

Tests that need a weight-free library (pypdfium2, python-docx, pillow, Tesseract) skip where it is not installed: the
RelayBrain CI venv does not carry the digester's lock (design 7.2). They run inside the digester image, where every
one of them is installed and none may skip (scripts/digest_drill_image.py copies this file into the drill image;
tests/test_digest_escape_drill_live.py runs it there with RB_TEST_DIGEST_REQUIRE_LIBS=1).
"""
from __future__ import annotations

import io
import os
import shutil
import stat
import struct
import sys
import tempfile
import unittest
from pathlib import Path
import zipfile
from unittest.mock import patch

from relaybrain import parsers


def _has(module: str) -> bool:
    try:
        __import__(module)
        return True
    except ImportError:
        return False


REQUIRE = os.environ.get("RB_TEST_DIGEST_REQUIRE_LIBS") == "1"
HAS_PDFIUM = _has("pypdfium2")
HAS_DOCX = _has("docx")
HAS_PIL = _has("PIL")
HAS_TESSERACT = shutil.which("tesseract") is not None


def needs(flag: bool, what: str):
    """Skip without the library, except where the digester image's suite requires every library."""
    if REQUIRE:
        return lambda fn: fn
    return unittest.skipUnless(flag, what + " is in the digester lock only (runs in the digester image)")


def make_minimal_pdf(
    text: str = "Hello RelayBrain Document Door",
    *,
    pages: int = 1,
    extra_catalog_bytes: bytes = b"",
    extra_trailer_bytes: bytes = b"",
    include_text: bool = True,
) -> bytes:
    """Build a valid minimal PDF (readable by pypdfium2 and stdlib scanner) with optional tokens."""
    objects: list[bytes] = []

    # 1: Catalog
    page_refs = " ".join(f"{3 + i * 2} 0 R" for i in range(pages))
    objects.append(
        b"<< /Type /Catalog /Pages 2 0 R " + extra_catalog_bytes + b" >>"
    )
    # 2: Pages
    objects.append(
        f"<< /Type /Pages /Kids [{page_refs}] /Count {pages} >>".encode("ascii")
    )

    encoded_text = text.encode("utf-8")
    hex_text = encoded_text.hex().encode("ascii")
    for i in range(pages):
        page_obj_num = 3 + i * 2
        content_obj_num = 4 + i * 2
        if include_text:
            # Use simple ASCII parentheses stream + Tj so pypdfium2 extracts text cleanly
            safe_ascii = (
                text.replace("\\", "\\\\")
                .replace("(", "\\(")
                .replace(")", "\\)")
                .encode("utf-8")
            )
            stream_data = b"BT /F1 12 Tf 72 720 Td (" + safe_ascii + b") Tj ET"
            objects.append(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> "
                f"/Contents {content_obj_num} 0 R >>".encode("ascii")
            )
            objects.append(
                f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
                + stream_data
                + b"\nendstream"
            )
        else:
            objects.append(
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"
            )
            objects.append(b"<< /Length 0 >>\nstream\n\nendstream")

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for idx, obj in enumerate(objects, start=1):
        offsets.append(buf.tell())
        buf.write(f"{idx} 0 obj\n".encode("ascii"))
        buf.write(obj)
        buf.write(b"\nendobj\n")

    xref_offset = buf.tell()
    total_objs = len(objects) + 1
    buf.write(f"xref\n0 {total_objs}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        f"trailer\n<< /Size {total_objs} /Root 1 0 R ".encode("ascii")
        + extra_trailer_bytes
        + f" >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return buf.getvalue()


def make_minimal_docx(
    paragraphs: list[str] | None = None,
    table_Cells: list[list[str]] | None = None,
    extra_parts: dict[str, bytes] | None = None,
    raw_document_xml: bytes | None = None,
) -> bytes:
    """Build a valid OOXML .docx archive."""
    if paragraphs is None:
        paragraphs = ["RelayBrain DOCX paragraph one.", "Second paragraph content."]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        content_types = (
            b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            b'<Default Extension="xml" ContentType="application/xml"/>'
            b'<Override PartName="/word/document.xml" '
            b'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            b"</Types>"
        )
        zf.writestr("[Content_Types].xml", content_types)
        rels = (
            b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" '
            b'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            b'Target="word/document.xml"/>'
            b"</Relationships>"
        )
        zf.writestr("_rels/.rels", rels)
        if raw_document_xml is not None:
            zf.writestr("word/document.xml", raw_document_xml)
        else:
            body_parts: list[str] = []
            for p in paragraphs:
                body_parts.append(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>")
            if table_Cells:
                rows_xml: list[str] = []
                for row in table_Cells:
                    cells_xml = "".join(
                        f"<w:tc><w:p><w:r><w:t>{cell}</w:t></w:r></w:p></w:tc>"
                        for cell in row
                    )
                    rows_xml.append(f"<w:tr>{cells_xml}</w:tr>")
                body_parts.append(f"<w:tbl>{''.join(rows_xml)}</w:tbl>")
            doc_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                f"<w:body>{''.join(body_parts)}</w:body>"
                "</w:document>"
            ).encode("utf-8")
            zf.writestr("word/document.xml", doc_xml)
        if extra_parts:
            for name, content in extra_parts.items():
                zf.writestr(name, content)
    return buf.getvalue()


def make_png_bytes(width: int = 16, height: int = 16, *, header_only_dimensions: bool = False) -> bytes:
    """Create a valid PNG or a PNG header with specified dimensions."""
    if not header_only_dimensions:
        try:
            from PIL import Image
            out = io.BytesIO()
            Image.new("RGB", (width, height), color=(255, 255, 255)).save(out, format="PNG")
            return out.getvalue()
        except ImportError:
            pass
    import zlib
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr_crc = struct.pack(">I", zlib.crc32(b"IHDR" + ihdr) & 0xFFFFFFFF)
    idat_data = zlib.compress(b"\x00" + b"\xff\xff\xff" * min(width, 4))
    idat_crc = struct.pack(">I", zlib.crc32(b"IDAT" + idat_data) & 0xFFFFFFFF)
    iend_crc = struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    return (
        b"\x89PNG\r\n\x1a\n"
        + struct.pack(">I", 13) + b"IHDR" + ihdr + ihdr_crc
        + struct.pack(">I", len(idat_data)) + b"IDAT" + idat_data + idat_crc
        + struct.pack(">I", 0) + b"IEND" + iend_crc
    )


class MediaTypeAndMagicBytesTests(unittest.TestCase):
    def test_allowed_media_types_covers_att_b4_classes(self):
        expected = (
            set(parsers.TEXT_MEDIA_TYPES)
            | set(parsers.IMAGE_MEDIA_TYPES)
            | set(parsers.AUDIO_VIDEO_MEDIA_TYPES)
            | {"application/pdf", parsers.DOCX_MEDIA_TYPE, parsers.XLSX_MEDIA_TYPE, parsers.PPTX_MEDIA_TYPE}
            | set(parsers.STORED_ONLY_MEDIA_TYPES)
        )
        self.assertEqual(set(parsers.ALLOWED_MEDIA_TYPES), expected)
        for required in (
            parsers.XLSX_MEDIA_TYPE,
            parsers.PPTX_MEDIA_TYPE,
            "text/csv",
            "application/json",
            "application/yaml",
            "text/x-python",
            "application/zip",
        ):
            self.assertIn(required, parsers.ALLOWED_MEDIA_TYPES)

    def test_svg_html_and_unlisted_media_types_refused_as_unsupported(self):
        svg_bytes = b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"></svg>'
        for mt in ("image/svg+xml", "video/x-msvideo", "audio/basic", "text/html"):
            with self.subTest(media_type=mt):
                res = parsers.probe_document(svg_bytes, mt)
                self.assertEqual(res.status, "refused")
                self.assertEqual(res.code, "media_type_unsupported")

    def test_magic_mismatch_refused_for_each_type(self):
        png = make_png_bytes(8, 8)
        pdf = make_minimal_pdf("test")
        plain_zip_buf = io.BytesIO()
        with zipfile.ZipFile(plain_zip_buf, "w") as zf:
            zf.writestr("hello.txt", b"not a docx")
        plain_zip = plain_zip_buf.getvalue()

        cases = [
            (png, "application/pdf"),
            (pdf, "image/png"),
            (pdf, "image/jpeg"),
            (pdf, "image/webp"),
            (pdf, "image/gif"),
            (plain_zip, "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            (png, "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            (png, "text/plain"),
            (b"\xff\xfe\xfd invalid utf8", "text/markdown"),
            (b"valid utf8 with \x00 nul byte", "text/plain"),
        ]
        for payload, declared in cases:
            with self.subTest(declared=declared, head=payload[:8]):
                res = parsers.probe_document(payload, declared)
                self.assertEqual(res.status, "refused")
                self.assertEqual(res.code, "media_mismatch")


class PdfProbeAndActiveContentTests(unittest.TestCase):
    @needs(HAS_PDFIUM, "pypdfium2")
    def test_clean_pdf_with_text_layer_extracts_pages_and_sample(self):
        pdf = make_minimal_pdf("Clean PDF sample text for preview", pages=2)
        res = parsers.probe_document(pdf, "application/pdf")
        self.assertEqual(res.status, "ok")
        self.assertIsNone(res.code)
        self.assertEqual(res.pages, 2)
        self.assertEqual(res.digestion, "text-layer")
        self.assertIn("Clean PDF sample text", res.sample)
        checks = {item["check"]: item["result"] for item in res.scan}
        self.assertEqual(checks["type"], "ok")
        self.assertEqual(checks["structure"], "ok")
        self.assertEqual(checks["active-content"], "clean")
        self.assertEqual(checks["encryption"], "clean")
        self.assertEqual(checks["secret-scan (sample)"], "clean")
        self.assertIn("not scanned", checks["malware"])

    @needs(HAS_PDFIUM, "pypdfium2")
    def test_scanned_pdf_without_text_layer_sets_ocr_placeholder_sample(self):
        pdf = make_minimal_pdf("", pages=1, include_text=False)
        res = parsers.probe_document(pdf, "application/pdf")
        self.assertEqual(res.status, "ok")
        self.assertEqual(res.pages, 1)
        self.assertEqual(res.digestion, "ocr")
        self.assertEqual(res.sample, "none (scanned; OCR after commit)")

    def test_pdf_active_content_tokens_refused(self):
        for token in (b"/JS (app.alert(1))", b"/JavaScript <<>>", b"/Launch <<>>",
                      b"/RichMedia <<>>", b"/EmbeddedFile <<>>", b"/XFA []"):
            with self.subTest(token=token):
                pdf = make_minimal_pdf("Text", extra_catalog_bytes=token)
                res = parsers.probe_document(pdf, "application/pdf")
                self.assertEqual(res.status, "refused")
                self.assertEqual(res.code, "active_content")

    def test_pdf_encryption_refused(self):
        pdf = make_minimal_pdf("Secret", extra_trailer_bytes=b"/Encrypt << /Filter /Standard >>")
        res = parsers.probe_document(pdf, "application/pdf")
        self.assertEqual(res.status, "refused")
        self.assertEqual(res.code, "encrypted")

    @needs(HAS_PDFIUM, "pypdfium2")
    def test_pdf_page_limit_exceeded_refused(self):
        pdf = make_minimal_pdf("Page text", pages=2001, include_text=False)
        res = parsers.probe_document(pdf, "application/pdf")
        self.assertEqual(res.status, "refused")
        self.assertEqual(res.code, "structure_limit")

    @needs(HAS_PDFIUM, "pypdfium2")
    def test_pdf_sample_truncated_to_2kib_on_utf8_boundary(self):
        long_text = ("é" * 2500)
        pdf = make_minimal_pdf(long_text, pages=1)
        res = parsers.probe_document(pdf, "application/pdf")
        self.assertEqual(res.status, "ok")
        encoded = res.sample.encode("utf-8")
        self.assertLessEqual(len(encoded), 2048)
        self.assertNotIn("\ufffd", res.sample)

    def test_pdf_hex_escaped_names_and_flate_objstm_refused(self):
        import zlib

        for hex_token in (b"/J#53 (app.alert(1))", b"/#4a#61vaScript <<>>"):
            with self.subTest(hex_token=hex_token):
                pdf = make_minimal_pdf("Text", extra_catalog_bytes=hex_token)
                res = parsers.probe_document(pdf, "application/pdf")
                self.assertEqual(res.status, "refused")
                self.assertEqual(res.code, "active_content")
                parsed = parsers.parse(pdf, "application/pdf", ocr=False)
                self.assertEqual(parsed, parsers.Absent("active-content"))

        enc_pdf = make_minimal_pdf("Secret", extra_trailer_bytes=b"/#45ncrypt << /Filter /Standard >>")
        enc_res = parsers.probe_document(enc_pdf, "application/pdf")
        self.assertEqual(enc_res.status, "refused")
        self.assertEqual(enc_res.code, "encrypted")
        self.assertEqual(parsers.parse(enc_pdf, "application/pdf", ocr=False), parsers.Absent("encrypted"))

        compressed_js = zlib.compress(b"10 0 << /Type /Action /S /JavaScript /JS (app.alert(1)) >>")
        objstm_block = (
            b"9 0 obj\n<< /Type /ObjStm /N 1 /First 5 /Filter /FlateDecode /Length "
            + str(len(compressed_js)).encode("ascii")
            + b" >>\nstream\r\n"
            + compressed_js
            + b"\r\nendstream\nendobj"
        )
        objstm_pdf = make_minimal_pdf("Clean visible text", extra_catalog_bytes=objstm_block)
        objstm_res = parsers.probe_document(objstm_pdf, "application/pdf")
        self.assertEqual(objstm_res.status, "refused")
        self.assertEqual(objstm_res.code, "active_content")
        self.assertEqual(
            parsers.parse(objstm_pdf, "application/pdf", ocr=False),
            parsers.Absent("active-content"),
        )


class DocxProbeAndParserTests(unittest.TestCase):
    DOCX_MT = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

    @needs(HAS_DOCX, "python-docx")
    def test_clean_docx_probe_and_parse(self):
        raw = make_minimal_docx(
            paragraphs=["Heading alpha beta", "Body gamma delta"],
            table_Cells=[["CellOne", "CellTwo"], ["CellThree", "CellFour"]],
        )
        probe = parsers.probe_document(raw, self.DOCX_MT)
        self.assertEqual(probe.status, "ok")
        self.assertIsNone(probe.pages)
        self.assertGreaterEqual(probe.word_count or 0, 8)
        self.assertIn("Heading alpha beta", probe.sample)
        self.assertIn("CellOne", probe.sample)

        parsed = parsers.safe_parse(raw, self.DOCX_MT)
        self.assertIsInstance(parsed, parsers.Derived)
        assert isinstance(parsed, parsers.Derived)
        self.assertIsNone(parsed.pages)
        self.assertGreaterEqual(parsed.word_count, 8)
        self.assertIn("Heading alpha beta", parsed.text)
        self.assertIn("CellFour", parsed.text)
        self.assertTrue(parsed.enriched_by.startswith("python-docx@"))

    def test_docx_vba_project_and_activex_and_ole_refused(self):
        for part in (
            "word/vbaProject.bin",
            "word/activeX/activeX1.xml",
            "word/embeddings/oleObject1.bin",
        ):
            with self.subTest(part=part):
                raw = make_minimal_docx(extra_parts={part: b"malicious payload"})
                res = parsers.probe_document(raw, self.DOCX_MT)
                self.assertEqual(res.status, "refused")
                self.assertEqual(res.code, "active_content")

    def test_docx_zip_entry_count_limit_refused(self):
        extra = {f"word/extra_{i}.xml": b"<x/>" for i in range(4096)}
        raw = make_minimal_docx(extra_parts=extra)
        res = parsers.probe_document(raw, self.DOCX_MT)
        self.assertEqual(res.status, "refused")
        self.assertEqual(res.code, "structure_limit")

    def test_docx_zip_compression_ratio_limit_refused(self):
        # 300 KiB of NULs compresses to ~300 bytes (> 100:1 ratio)
        bomb_part = b"A" * (300 * 1024)
        raw = make_minimal_docx(extra_parts={"word/bomb.xml": bomb_part})
        res = parsers.probe_document(raw, self.DOCX_MT)
        self.assertEqual(res.status, "refused")
        self.assertEqual(res.code, "structure_limit")

    def test_docx_zip_uncompressed_total_limit_refused(self):
        raw = make_minimal_docx()
        with patch.object(parsers, "DOCX_MAX_UNCOMPRESSED_BYTES", 512):
            res = parsers.probe_document(raw, self.DOCX_MT)
            self.assertEqual(res.status, "refused")
            self.assertEqual(res.code, "structure_limit")

    def test_docx_xxe_external_entity_and_dtd_refused(self):
        xxe_xml = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>'
            b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            b"<w:body><w:p><w:r><w:t>&xxe;</w:t></w:r></w:p></w:body></w:document>"
        )
        raw = make_minimal_docx(raw_document_xml=xxe_xml)
        res = parsers.probe_document(raw, self.DOCX_MT)
        self.assertEqual(res.status, "refused")
        self.assertEqual(res.code, "active_content")

    def test_docx_path_traversal_and_symlink_entries_refused(self):
        for bad_name in ("../evil.xml", "word/../../evil.xml", "/abs/evil.xml", "\\abs\\evil.xml"):
            with self.subTest(bad_name=bad_name):
                raw = make_minimal_docx(extra_parts={bad_name: b"<evil/>"})
                res = parsers.probe_document(raw, self.DOCX_MT)
                self.assertEqual(res.status, "refused")
                self.assertEqual(res.code, "structure_limit")
                parsed = parsers.parse(raw, self.DOCX_MT)
                self.assertEqual(parsed, parsers.Absent("structure-limit"))

        base_docx = make_minimal_docx()
        buf = io.BytesIO(base_docx)
        with zipfile.ZipFile(buf, "a") as zf:
            zi = zipfile.ZipInfo("word/symlink.xml")
            zi.create_system = 3
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, "/etc/passwd")
        symlink_docx = buf.getvalue()
        sym_res = parsers.probe_document(symlink_docx, self.DOCX_MT)
        self.assertEqual(sym_res.status, "refused")
        self.assertEqual(sym_res.code, "structure_limit")
        self.assertEqual(parsers.parse(symlink_docx, self.DOCX_MT), parsers.Absent("structure-limit"))


class ImageProbeAndDimensionLimitTests(unittest.TestCase):
    def test_valid_png_probed(self):
        png = make_png_bytes(32, 24)
        res = parsers.probe_document(png, "image/png")
        self.assertEqual(res.status, "ok")
        self.assertEqual(res.dimensions, {"width": 32, "height": 24})
        self.assertEqual(res.digestion, "ocr")

    def test_image_over_64_megapixels_refused_before_raster_decode(self):
        huge_png = make_png_bytes(8001, 8000, header_only_dimensions=True)
        res = parsers.probe_document(huge_png, "image/png")
        self.assertEqual(res.status, "refused")
        self.assertEqual(res.code, "structure_limit")

    @needs(HAS_PIL, "pillow")
    def test_gif_multi_frame_parses_first_frame_only(self):
        from PIL import Image
        buf = io.BytesIO()
        frame0 = Image.new("RGB", (20, 20), color=(255, 0, 0))
        frame1 = Image.new("RGB", (20, 20), color=(0, 255, 0))
        frame0.save(buf, format="GIF", save_all=True, append_images=[frame1])
        gif_bytes = buf.getvalue()

        seen_frames: list[int] = []

        def fake_ocr(img_bytes: bytes) -> str:
            im = Image.open(io.BytesIO(img_bytes))
            seen_frames.append(getattr(im, "n_frames", 1))
            return "OCR_FIRST_FRAME_TEXT"

        res = parsers.safe_parse(gif_bytes, "image/gif", ocr=True, ocr_runner=fake_ocr)
        self.assertIsInstance(res, parsers.Derived)
        assert isinstance(res, parsers.Derived)
        self.assertEqual(seen_frames, [1])
        self.assertEqual(res.text, "OCR_FIRST_FRAME_TEXT")

    def test_corrupted_image_headers_return_parse_error_without_raising(self):
        corrupt_jpeg = b"\xff\xd8\xff\xe0\x00\x01" + (b"\x00" * 24)
        with self.assertRaises(ValueError):
            parsers._parse_image_dimensions_from_header(corrupt_jpeg, "image/jpeg")
        probe_jpg = parsers.probe_document(corrupt_jpeg, "image/jpeg")
        self.assertEqual(probe_jpg.status, "refused")
        self.assertEqual(probe_jpg.code, "inspection_failed")
        self.assertEqual(parsers.parse(corrupt_jpeg, "image/jpeg"), parsers.Absent("parse-error"))

        for mt, payload in (
            ("image/png", b"\x89PNG\r\n\x1a\ntrunc"),
            ("image/gif", b"GIF89a\x01"),
            ("image/webp", b"RIFF\x10\x00\x00\x00WEBPvp8corrupt"),
            ("image/jpeg", b"\xff\xd8\xff\xd9"),
        ):
            with self.subTest(media_type=mt):
                self.assertEqual(parsers.parse(payload, mt), parsers.Absent("parse-error"))


class SecretScanInProbeTests(unittest.TestCase):
    def test_text_original_whole_text_secret_scan_detects_late_secret(self):
        # Place AWS access key id well past the first 2 KiB sample window
        prefix = "Safe paragraph text for documentation.\n" * 200  # > 7 KiB
        secret_tail = "\nAKIAIOSFODNN7EXAMPLE\n"
        payload = (prefix + secret_tail).encode("utf-8")
        res = parsers.probe_document(payload, "text/markdown")
        self.assertEqual(res.status, "refused")
        self.assertEqual(res.code, "content_secret_suspect")
        checks = {item["check"]: item["result"] for item in res.scan}
        self.assertEqual(checks.get("secret-scan (full)"), "hit")

    @needs(HAS_PDFIUM, "pypdfium2")
    def test_binary_original_scans_filename_and_sample(self):
        clean_pdf = make_minimal_pdf("Safe sample text")
        res_fn = parsers.probe_document(
            clean_pdf,
            "application/pdf",
            original_filename="key_AKIAIOSFODNN7EXAMPLE.pdf",
        )
        self.assertEqual(res_fn.status, "refused")
        self.assertEqual(res_fn.code, "content_secret_suspect")

        secret_pdf = make_minimal_pdf("Token ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD inside sample")
        res_sample = parsers.probe_document(secret_pdf, "application/pdf")
        self.assertEqual(res_sample.status, "refused")
        self.assertEqual(res_sample.code, "content_secret_suspect")


class ParserSeamAndDoclingAdapterTests(unittest.TestCase):
    @needs(HAS_PDFIUM, "pypdfium2")
    def test_safe_parse_returns_absent_on_corrupt_or_empty_or_needs_ocr(self):
        corrupt = parsers.safe_parse(b"%PDF-1.4 corrupt garbage", "application/pdf")
        self.assertEqual(corrupt, parsers.Absent("parse-error"))

        scanned_pdf = make_minimal_pdf("", pages=1, include_text=False)
        no_ocr = parsers.safe_parse(scanned_pdf, "application/pdf", ocr=False)
        self.assertEqual(no_ocr, parsers.Absent("needs-ocr"))

        empty_txt = parsers.safe_parse(b"   \n\t  ", "text/plain")
        self.assertEqual(empty_txt, parsers.Absent("empty-result"))

    def test_derived_text_truncated_at_16_mib_utf8_boundary(self):
        big_text = ("é" * 1024).encode("utf-8")  # 2048 bytes
        res = parsers.safe_parse(big_text, "text/plain", max_bytes=1001)
        self.assertIsInstance(res, parsers.Derived)
        assert isinstance(res, parsers.Derived)
        self.assertTrue(res.truncated)
        self.assertLessEqual(len(res.text.encode("utf-8")), 1001)
        self.assertEqual(len(res.text.encode("utf-8")) % 2, 0)


class OcrLanguageSettingTests(unittest.TestCase):
    """OCR languages are an operator setting (design 7.2): RB_DIGEST_OCR_LANGS reaches Tesseract's `-l` unchanged when
    it is a language list, "eng+pol" when unset, and a malformed value never reaches the command line."""

    def test_the_language_list_is_validated(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(parsers.OCR_LANGS_ENV, None)
            self.assertEqual(parsers.ocr_languages(), "eng+pol")
        for good in ("eng", "eng+pol", "pol", "chi_sim", "eng+pol+deu"):
            self.assertEqual(parsers.ocr_languages(good), good)
        self.assertEqual(parsers.ocr_languages(""), "eng+pol")
        for bad in ("ENG", "eng pol", "eng;id", "eng+", "+pol", "../eng", "eng\n", "en", "eng+pol+eng+pol+eng+pol+eng+pol+eng",
                    "eng+pol+deu+fra+spa+ita+por+nld+swe"):
            self.assertIsNone(parsers.ocr_languages(bad), bad)

    def _fake_tesseract(self, tmp):
        tool = Path(tmp) / "tesseract"
        tool.write_text("#!/bin/sh\necho \"$@\"\n", encoding="utf-8")
        tool.chmod(0o755)
        return tmp

    @unittest.skipUnless(sys.platform.startswith("linux"), "a POSIX shell stands in for Tesseract")
    def test_the_setting_reaches_the_tesseract_command_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._fake_tesseract(tmp)
            with patch.dict(os.environ, {"PATH": path, parsers.OCR_LANGS_ENV: "eng+pol"}):
                self.assertIn("-l eng+pol ", parsers._run_ocr_bytes(b"img"))
            with patch.dict(os.environ, {"PATH": path}):
                os.environ.pop(parsers.OCR_LANGS_ENV, None)
                self.assertIn("-l eng+pol ", parsers._run_ocr_bytes(b"img"))
            with patch.dict(os.environ, {"PATH": path, parsers.OCR_LANGS_ENV: "eng;touch"}):
                with self.assertRaises(parsers.ParserUnavailable):
                    parsers._run_ocr_bytes(b"img")

    def test_the_supervisor_passes_the_setting_and_refuses_a_malformed_one(self):
        from relaybrain import digester

        self.assertIn(parsers.OCR_LANGS_ENV, digester.WORKER_ENV_PASS)
        with patch.dict(os.environ, {parsers.OCR_LANGS_ENV: "eng pol"}):
            with patch.object(digester, "DigesterSupervisor", side_effect=AssertionError("must not start")):
                with patch.object(sys, "stderr", io.StringIO()) as err:
                    self.assertEqual(digester.main([]), 2)
        self.assertIn(parsers.OCR_LANGS_ENV + " is not a language list", err.getvalue())


def _pdf_text_page_then_blank_page(text: str) -> bytes:
    """Page 1 carries a text layer, page 2 has none (a scanned page: OCR must read it)."""
    stream = f"BT /F1 12 Tf 50 750 Td ({text}) Tj ET".encode("ascii")
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 6 0 R >> >> >>",
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for n, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{n} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


_PNG_16x16 = (b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + (16).to_bytes(4, "big") + (16).to_bytes(4, "big")
              + b"\x08\x02\x00\x00\x00" + b"\x00" * 4 + b"\x00\x00\x00\x00IEND\xaeB`\x82")

# A stand-in for Tesseract: `--list-langs` lists LANGS (one per line), any OCR call fails with exit 1 (as Tesseract
# does when a requested language pack is missing).
_FAKE_TESSERACT = """#!/bin/sh
if [ "$1" = "--list-langs" ]; then
  echo "List of available languages (2):"
  for l in LANGS; do echo "$l"; done
  exit 0
fi
echo "Failed loading language" >&2
exit 1
"""


@unittest.skipUnless(sys.platform.startswith("linux"), "a POSIX shell stands in for Tesseract")
class OcrPackAndFailureTests(unittest.TestCase):
    """A missing language pack refuses the digester's start-up, naming the language; an OCR failure at run time is a
    parser failure (`parse-error`, detail `ocr_failed`), never a document published without the pages OCR missed."""

    def _tesseract(self, tmp, langs):
        tool = Path(tmp) / "tesseract"
        tool.write_text(_FAKE_TESSERACT.replace("LANGS", " ".join(langs)), encoding="utf-8")
        tool.chmod(0o755)
        return tmp

    def test_a_missing_language_pack_refuses_start_up_and_names_it(self):
        from relaybrain import digester

        with tempfile.TemporaryDirectory() as tmp:
            path = self._tesseract(tmp, ["eng", "osd"])
            with patch.object(digester, "WORKER_PATH", path), patch.dict(os.environ, {parsers.OCR_LANGS_ENV: "eng+pol"}):
                self.assertEqual(parsers.missing_ocr_languages(str(Path(path) / "tesseract"), "eng+pol"), ["pol"])
                with patch.object(digester, "DigesterSupervisor", side_effect=AssertionError("must not start")):
                    with patch.object(sys, "stderr", io.StringIO()) as err:
                        self.assertEqual(digester.main([]), 2)
                self.assertIn("missing for: pol", err.getvalue())
                self.assertNotIn("eng", err.getvalue().split("missing for:", 1)[1])

    def test_installed_packs_or_no_explicit_setting_let_the_supervisor_start(self):
        from relaybrain import digester

        with tempfile.TemporaryDirectory() as tmp:
            path = self._tesseract(tmp, ["eng", "pol"])
            with patch.object(digester, "WORKER_PATH", path), patch.dict(os.environ, {parsers.OCR_LANGS_ENV: "eng+pol"}):
                self.assertIsNone(digester.ocr_start_refusal())
                with patch.object(digester, "DigesterSupervisor", side_effect=RuntimeError("reached the supervisor")):
                    with self.assertRaisesRegex(RuntimeError, "reached the supervisor"):
                        digester.main([])
        with tempfile.TemporaryDirectory() as empty:
            with patch.object(digester, "WORKER_PATH", empty):
                with patch.dict(os.environ, {parsers.OCR_LANGS_ENV: "eng+pol"}):
                    self.assertIn("not installed", digester.ocr_start_refusal())
                with patch.dict(os.environ, {}):
                    os.environ.pop(parsers.OCR_LANGS_ENV, None)
                    self.assertIsNone(digester.ocr_start_refusal())    # no OCR configured: PDF/DOCX still digest

    # Polish scans are read: with Tesseract installed, a digester without the `pol` pack refuses to start, even when
    # RB_DIGEST_OCR_LANGS names English only or is unset; with eng and pol installed it starts. (A comment, not a
    # docstring: scripts/split_digester_mutation_proof.py reads the one-line `-v` verdict.)
    def test_the_polish_pack_is_required_whatever_the_setting_names(self):
        from relaybrain import digester

        self.assertEqual(parsers.OCR_REQUIRED_PACKS, ("eng", "pol"))
        for setting in (None, "eng", "eng+deu"):
            with self.subTest(setting=setting), tempfile.TemporaryDirectory() as tmp:
                path = self._tesseract(tmp, ["eng", "deu", "osd"])
                env = {} if setting is None else {parsers.OCR_LANGS_ENV: setting}
                with patch.object(digester, "WORKER_PATH", path), patch.dict(os.environ, env):
                    if setting is None:
                        os.environ.pop(parsers.OCR_LANGS_ENV, None)
                    self.assertEqual(digester.ocr_start_refusal(), "the Tesseract language pack is missing for: pol")
                    with patch.object(digester, "DigesterSupervisor", side_effect=AssertionError("must not start")):
                        with patch.object(sys, "stderr", io.StringIO()) as err:
                            self.assertEqual(digester.main([]), 2)
                    self.assertIn("missing for: pol", err.getvalue())
            with self.subTest(setting=setting, packs="eng+pol"), tempfile.TemporaryDirectory() as tmp:
                path = self._tesseract(tmp, ["eng", "pol", "deu"])
                env = {} if setting is None else {parsers.OCR_LANGS_ENV: setting}
                with patch.object(digester, "WORKER_PATH", path), patch.dict(os.environ, env):
                    if setting is None:
                        os.environ.pop(parsers.OCR_LANGS_ENV, None)
                    self.assertIsNone(digester.ocr_start_refusal())
        # English is required as well: a pol-only Tesseract refuses, naming eng
        with tempfile.TemporaryDirectory() as tmp:
            path = self._tesseract(tmp, ["pol"])
            with patch.object(digester, "WORKER_PATH", path), patch.dict(os.environ, {parsers.OCR_LANGS_ENV: "pol"}):
                self.assertEqual(digester.ocr_start_refusal(), "the Tesseract language pack is missing for: eng")

    def test_an_ocr_error_on_an_image_is_a_parser_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._tesseract(tmp, ["eng"])
            with patch.dict(os.environ, {"PATH": path, parsers.OCR_LANGS_ENV: "eng"}):
                with self.assertRaises(parsers.OcrFailed):
                    parsers._run_ocr_bytes(b"img")
                res = parsers.safe_parse(_PNG_16x16, "image/png", ocr=True)
        self.assertEqual(res, parsers.Absent("parse-error", detail="ocr_failed"))

    @needs(HAS_PDFIUM and HAS_PIL, "pypdfium2 and pillow")
    def test_an_ocr_error_on_a_scanned_page_fails_the_document_instead_of_dropping_the_page(self):
        def failing(_img):
            raise parsers.OcrFailed("tesseract exit 1")

        pdf = _pdf_text_page_then_blank_page("TextLayerPageOne")
        res = parsers.safe_parse(pdf, "application/pdf", ocr=True, use_docling=False, ocr_runner=failing)
        self.assertEqual(res, parsers.Absent("parse-error", detail="ocr_failed"))
        # the control: OCR that answers keeps both pages
        ok = parsers.safe_parse(pdf, "application/pdf", ocr=True, use_docling=False, ocr_runner=lambda _i: "PageTwoOcr")
        self.assertIsInstance(ok, parsers.Derived)
        self.assertIn("TextLayerPageOne", ok.text)
        self.assertIn("PageTwoOcr", ok.text)


class ParserAvailabilityTests(unittest.TestCase):
    """Without its library a media type is `parser-unavailable` (digest) or `inspection_failed` (probe); no weaker
    parser stands in (the regex text reader and the stdlib DOCX reader of the first draft are gone)."""

    def test_pdf_without_pdfium_is_parser_unavailable(self):
        pdf = make_minimal_pdf("Text layer")
        with patch.dict(sys.modules, {"pypdfium2": None}):  # import raises ImportError, installed or not
            self.assertEqual(parsers.safe_parse(pdf, "application/pdf"),
                             parsers.Absent("parser-unavailable", detail="pypdfium2"))
            self.assertEqual(parsers.probe_document(pdf, "application/pdf").code, "inspection_failed")

    def test_docx_without_python_docx_is_parser_unavailable(self):
        raw = make_minimal_docx()
        with patch.dict(sys.modules, {"docx": None}):
            self.assertEqual(parsers.safe_parse(raw, DocxProbeAndParserTests.DOCX_MT),
                             parsers.Absent("parser-unavailable", detail="python-docx"))
            probe = parsers.probe_document(raw, DocxProbeAndParserTests.DOCX_MT)
            self.assertEqual((probe.code, probe.detail), ("inspection_failed", "parser_unavailable"))

    def test_the_docling_seam_is_used_only_with_weights_and_names_itself(self):
        pdf = make_minimal_pdf("Layout text")
        fake = parsers.Derived(text="docling markdown", pages=1, word_count=2, enriched_by="docling@test")
        with patch.object(parsers.DoclingAdapter, "convert_bytes", return_value=fake) as convert:
            with patch.dict(os.environ, {"DOCLING_ARTIFACTS_PATH": ""}):
                parsers.safe_parse(pdf, "application/pdf", ocr=False)
            convert.assert_not_called()  # no weights: never chosen
            with tempfile.TemporaryDirectory() as weights:
                Path(weights, "model.safetensors").write_bytes(b"x")
                with patch.dict(os.environ, {"DOCLING_ARTIFACTS_PATH": weights}):
                    result = parsers.safe_parse(pdf, "application/pdf", ocr=False)
        self.assertEqual((result.text, result.enriched_by), ("docling markdown", "docling@test"))

    def test_without_the_docling_package_the_adapter_is_parser_unavailable(self):
        with patch.dict(sys.modules, {"docling": None, "docling.datamodel": None,
                                      "docling.datamodel.base_models": None}):
            self.assertEqual(parsers.DoclingAdapter.convert_bytes(b"%PDF-", "application/pdf", artifacts_path="/x"),
                             parsers.Absent("parser-unavailable", detail="docling_not_installed"))

    @needs(HAS_PDFIUM, "pypdfium2")
    def test_a_failing_docling_stage_falls_back_to_the_weight_free_path(self):
        pdf = make_minimal_pdf("Fallback text")
        with tempfile.TemporaryDirectory() as weights:
            Path(weights, "model.safetensors").write_bytes(b"x")
            with patch.dict(os.environ, {"DOCLING_ARTIFACTS_PATH": weights}), \
                    patch.object(parsers.DoclingAdapter, "convert_bytes", side_effect=RuntimeError("boom")):
                result = parsers.safe_parse(pdf, "application/pdf", ocr=False)
        self.assertIsInstance(result, parsers.Derived)
        self.assertIn("Fallback text", result.text)
        self.assertTrue(result.enriched_by.startswith("pypdfium2@"))

    @needs(HAS_PDFIUM, "pypdfium2")
    def test_pdf_text_comes_from_pdfium_not_from_raw_bytes(self):
        """A string drawn outside the page (a Tj in an unreferenced stream) is not text a reader sees."""
        pdf = make_minimal_pdf("Visible words", extra_catalog_bytes=b"/Hidden (Invisible) /X 1")
        hidden = pdf.replace(b"trailer", b"9 0 obj\n<< /Length 29 >>\nstream\nBT (Unreferenced words) Tj ET\n"
                             b"endstream\nendobj\ntrailer", 1)
        result = parsers.safe_parse(hidden, "application/pdf", ocr=False)
        self.assertIsInstance(result, parsers.Derived)
        self.assertIn("Visible words", result.text)
        self.assertNotIn("Unreferenced", result.text)

    @needs(HAS_TESSERACT and HAS_PIL, "tesseract")
    def test_png_ocr_through_tesseract(self):
        from PIL import Image, ImageDraw, ImageFont
        image = Image.new("RGB", (900, 160), "white")
        ImageDraw.Draw(image).text((30, 40), "OCR WORKS", fill="black", font=ImageFont.load_default(size=64))
        buf = io.BytesIO()
        image.save(buf, format="PNG")
        result = parsers.safe_parse(buf.getvalue(), "image/png", ocr=True)
        self.assertIsInstance(result, parsers.Derived)
        self.assertIn("OCR", result.text.upper())
        self.assertTrue(result.enriched_by.startswith("pillow@") and result.enriched_by.endswith("+tesseract"))


if __name__ == "__main__":
    unittest.main()
