"""Document probe and R12 parser seam (weight-free path + optional Docling adapter)."""
from __future__ import annotations

import hashlib
import importlib.metadata
import io
import os
import pathlib
import re
import shutil
import stat
import struct
import subprocess
import time
import xml.etree.ElementTree as StdET
import zipfile
import zlib
from pathlib import PurePosixPath
from dataclasses import dataclass
from typing import Callable, Literal

from relaybrain.digest_prescan import secret_rule

PARSE_MAX_BYTES: int = 16 * 1024 * 1024  # 16 MiB derived text cap
PARSE_DEFAULT_TIMEOUT_SECONDS: float = 1800.0
PROBE_DEFAULT_TIMEOUT_SECONDS: float = 30.0
PROBE_SAMPLE_MAX_BYTES: int = 2048  # 2 KiB sample cap
PROBE_ANSWER_MAX_BYTES: int = 16 * 1024  # 16 KiB probe answer cap
DIGEST_ANSWER_MAX_BYTES: int = 16 * 1024 * 1024  # 16 MiB digest answer cap

PDF_MAX_PAGES: int = 2000
DOCX_MAX_ZIP_ENTRIES: int = 4096
DOCX_MAX_UNCOMPRESSED_BYTES: int = 256 * 1024 * 1024  # 256 MiB
DOCX_MAX_COMPRESSION_RATIO: float = 100.0
IMAGE_MAX_PIXELS: int = 64_000_000  # 64 megapixels

SCANNED_PDF_SAMPLE_PLACEHOLDER: str = "none (scanned; OCR after commit)"
MALWARE_SCAN_STATUS: str = "not scanned (no engine in this release)"

DOCX_MEDIA_TYPE: str = (
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
)

ALLOWED_MEDIA_TYPES: frozenset[str] = frozenset(
    {
        "application/pdf",
        DOCX_MEDIA_TYPE,
        "image/png",
        "image/jpeg",
        "image/webp",
        "image/gif",
        "text/markdown",
        "text/plain",
    }
)

TEXT_MEDIA_TYPES: frozenset[str] = frozenset({"text/markdown", "text/plain"})
IMAGE_MEDIA_TYPES: frozenset[str] = frozenset(
    {"image/png", "image/jpeg", "image/webp", "image/gif"}
)
BINARY_MEDIA_TYPES: frozenset[str] = ALLOWED_MEDIA_TYPES - TEXT_MEDIA_TYPES

AbsentReason = Literal[
    "unsupported",
    "parse-error",
    "empty-result",
    "needs-ocr",
    "timeout",
    "structure-limit",
    "active-content",
    "encrypted",
    "parser-unavailable",
]


@dataclass(frozen=True)
class Derived:
    """Extracted document text produced by the digester parser seam."""

    text: str
    pages: int | None
    word_count: int
    enriched_by: str
    truncated: bool = False


@dataclass(frozen=True)
class Absent:
    """Structured reason when derived text cannot be produced."""

    reason: AbsentReason
    detail: str | None = None


ParseResult = Derived | Absent


class ParserUnavailable(Exception):
    """The weight-free library a media type needs (pypdfium2, python-docx) is not installed in this process.

    The digester image always has them (requirements-digest.txt); a process without them answers
    `parser-unavailable` (digest) or `inspection_failed` (probe) instead of guessing with a weaker parser."""


@dataclass(frozen=True)
class ProbeResult:
    """Bounded pre-commit inspection result returned by a probe worker."""

    status: Literal["ok", "refused"]
    code: str | None
    media_type: str
    byte_length: int
    sha256: str
    pages: int | None
    dimensions: dict[str, int] | None
    word_count: int | None
    sample: str
    digestion: Literal["text-layer", "ocr", "none"]
    scan: tuple[dict[str, str], ...]
    secret_findings: tuple[str, ...] = ()
    detail: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "code": self.code,
            "media_type": self.media_type,
            "byte_length": self.byte_length,
            "sha256": self.sha256,
            "pages": self.pages,
            "dimensions": self.dimensions,
            "word_count": self.word_count,
            "sample": self.sample,
            "digestion": self.digestion,
            "scan": [dict(item) for item in self.scan],
            "secret_findings": list(self.secret_findings),
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "ProbeResult":
        raw_sample = str(data.get("sample") or "")
        clipped_sample, _ = truncate_utf8(raw_sample, PROBE_SAMPLE_MAX_BYTES)
        raw_scan = data.get("scan")
        scan_items: list[dict[str, str]] = []
        if isinstance(raw_scan, list):
            for entry in raw_scan:
                if isinstance(entry, dict):
                    scan_items.append(
                        {
                            "check": str(entry.get("check", "")),
                            "result": str(entry.get("result", "")),
                        }
                    )
        dims = data.get("dimensions")
        parsed_dims: dict[str, int] | None = None
        if isinstance(dims, dict) and "width" in dims and "height" in dims:
            parsed_dims = {"width": int(dims["width"]), "height": int(dims["height"])}
        pages_val = data.get("pages")
        wc_val = data.get("word_count")
        findings = data.get("secret_findings")
        return cls(
            status="ok" if data.get("status") == "ok" else "refused",
            code=str(data["code"]) if data.get("code") is not None else None,
            media_type=str(data.get("media_type", "")),
            byte_length=int(data.get("byte_length", 0)),
            sha256=str(data.get("sha256", "")),
            pages=int(pages_val) if isinstance(pages_val, int) else None,
            dimensions=parsed_dims,
            word_count=int(wc_val) if isinstance(wc_val, int) else None,
            sample=clipped_sample,
            digestion=(
                data["digestion"]
                if data.get("digestion") in ("text-layer", "ocr", "none")
                else "none"
            ),
            scan=tuple(scan_items),
            secret_findings=(
                tuple(str(x) for x in findings) if isinstance(findings, list) else ()
            ),
            detail=str(data["detail"]) if data.get("detail") is not None else None,
        )


def truncate_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    """Truncate text to at most max_bytes on a valid UTF-8 codepoint boundary."""
    if max_bytes <= 0:
        return ("", bool(text))
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return (text, False)
    sliced = raw[:max_bytes]
    return (sliced.decode("utf-8", errors="ignore"), True)


def _read_input_bytes(fd_or_bytes: int | bytes | pathlib.Path) -> bytes:
    if isinstance(fd_or_bytes, (bytes, bytearray, memoryview)):
        return bytes(fd_or_bytes)
    if isinstance(fd_or_bytes, pathlib.Path):
        return fd_or_bytes.read_bytes()
    if isinstance(fd_or_bytes, int):
        os.lseek(fd_or_bytes, 0, os.SEEK_SET)
        chunks: list[bytes] = []
        while True:
            buf = os.read(fd_or_bytes, 65536)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks)
    raise TypeError(f"Unsupported document input type: {type(fd_or_bytes)!r}")


def _pkg_version(dist_name: str, fallback: str = "builtin") -> str:
    try:
        return importlib.metadata.version(dist_name)
    except importlib.metadata.PackageNotFoundError:
        return fallback


_BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"%PDF-",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x07\x08",
    b"\x7fELF",
)


def verify_magic_bytes(data: bytes, declared_media_type: str) -> tuple[bool, str | None]:
    """Verify declared media_type against allowlist and magic-byte / UTF-8 rules."""
    if declared_media_type not in ALLOWED_MEDIA_TYPES:
        return (False, "media_type_unsupported")
    if not data:
        return (False, "media_mismatch")

    if declared_media_type == "application/pdf":
        if not data.startswith(b"%PDF-"):
            return (False, "media_mismatch")
        return (True, None)

    if declared_media_type == DOCX_MEDIA_TYPE:
        if not data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
            return (False, "media_mismatch")
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                names = set(zf.namelist())
        except zipfile.BadZipFile:
            return (False, "media_mismatch")
        if "[Content_Types].xml" not in names or "word/document.xml" not in names:
            return (False, "media_mismatch")
        return (True, None)

    if declared_media_type == "image/png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            return (False, "media_mismatch")
        return (True, None)

    if declared_media_type == "image/jpeg":
        if not data.startswith(b"\xff\xd8\xff"):
            return (False, "media_mismatch")
        return (True, None)

    if declared_media_type == "image/webp":
        if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
            return (False, "media_mismatch")
        return (True, None)

    if declared_media_type == "image/gif":
        if not data.startswith((b"GIF87a", b"GIF89a")):
            return (False, "media_mismatch")
        return (True, None)

    if declared_media_type in TEXT_MEDIA_TYPES:
        if data.startswith(_BINARY_MAGIC_PREFIXES):
            return (False, "media_mismatch")
        if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            return (False, "media_mismatch")
        if b"\x00" in data:
            return (False, "media_mismatch")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return (False, "media_mismatch")
        return (True, None)

    return (False, "media_type_unsupported")


_PDF_ENCRYPT_RE = re.compile(rb"/Encrypt(?![A-Za-z0-9_])")
_PDF_ACTIVE_CONTENT_RE = re.compile(
    rb"/(?:JS|JavaScript|Launch|RichMedia|EmbeddedFiles?|XFA)(?![A-Za-z0-9_])"
)
_PDF_HEX_ESCAPE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_STREAM_BLOCK_RE = re.compile(rb"stream(?:\r\n|\n|\r)(.*?)endstream", re.DOTALL)
_PDF_STREAM_MAX_DECOMPRESSED_BYTES: int = 16 * 1024 * 1024  # 16 MiB per stream
_PDF_TOTAL_MAX_DECOMPRESSED_BYTES: int = 64 * 1024 * 1024  # 64 MiB total across streams


def _unescape_pdf_name_hex(raw: bytes) -> bytes:
    return _PDF_HEX_ESCAPE_RE.sub(lambda m: bytes([int(m.group(1), 16)]), raw)


def _iter_pdf_scan_buffers(pdf_bytes: bytes) -> list[bytes]:
    buffers: list[bytes] = [pdf_bytes]
    unescaped = _unescape_pdf_name_hex(pdf_bytes)
    if unescaped != pdf_bytes:
        buffers.append(unescaped)
    total_decompressed = 0
    for match in _PDF_STREAM_BLOCK_RE.finditer(pdf_bytes):
        if total_decompressed >= _PDF_TOTAL_MAX_DECOMPRESSED_BYTES:
            break
        raw_stream = match.group(1).strip(b"\r\n")
        if not raw_stream:
            continue
        budget = min(
            _PDF_STREAM_MAX_DECOMPRESSED_BYTES,
            _PDF_TOTAL_MAX_DECOMPRESSED_BYTES - total_decompressed,
        )
        decompressed = b""
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                dobj = zlib.decompressobj(wbits)
                decompressed = dobj.decompress(raw_stream, budget)
                if decompressed:
                    break
            except Exception:
                continue
        if decompressed:
            total_decompressed += len(decompressed)
            buffers.append(decompressed)
            dec_unescaped = _unescape_pdf_name_hex(decompressed)
            if dec_unescaped != decompressed:
                buffers.append(dec_unescaped)
    return buffers


def _scan_pdf_streams_and_names(data: bytes) -> tuple[bool, bool]:
    """Scan raw PDF bytes, #XX hex-unescaped bytes, and bounded FlateDecode streams for /Encrypt and active content."""
    has_encrypt = False
    has_active = False
    for data in _iter_pdf_scan_buffers(data):
        if _PDF_ENCRYPT_RE.search(data):
            has_encrypt = True
        if _PDF_ACTIVE_CONTENT_RE.search(data):
            has_active = True
        if has_encrypt and has_active:
            break
    return (has_encrypt, has_active)


def _extract_pdf_pages_and_text(
    data: bytes,
    *,
    max_pages_to_read: int | None = None,
    ocr: bool = False,
    ocr_runner: Callable[[bytes], str] | None = None,
) -> tuple[int, str, bool, str]:
    """Return (page_count, extracted_text, used_ocr, enriched_by) from pdfium's own page tree and text layer.

    The page count is pdfium's: the page-count limit is checked before any page is read, so a 2001-page PDF is
    refused without rendering. No regex reading of raw PDF bytes produces text (it would bypass pdfium's
    decoding and report text a viewer never shows)."""
    try:
        import pypdfium2 as pdfium  # type: ignore[import-untyped]
    except ImportError as exc:
        raise ParserUnavailable("pypdfium2") from exc
    doc = pdfium.PdfDocument(data)
    try:
        n_pages = len(doc)
        ver = _pkg_version("pypdfium2")
        if n_pages == 0:
            raise ValueError("PDF has 0 pages")
        if n_pages > PDF_MAX_PAGES:
            return (n_pages, "", False, f"pypdfium2@{ver}")
        limit = min(n_pages, max_pages_to_read) if max_pages_to_read else n_pages
        page_texts: list[str] = []
        used_ocr = False
        for idx in range(limit):
            page = doc[idx]
            try:
                textpage = page.get_textpage()
                try:
                    txt = (textpage.get_text_range() or "").strip()
                finally:
                    textpage.close()
                if not txt and ocr:
                    bitmap = page.render(scale=2.0)
                    pil_img = bitmap.to_pil()
                    buf = io.BytesIO()
                    pil_img.save(buf, format="PNG")
                    ocr_txt = _run_ocr_bytes(buf.getvalue(), ocr_runner=ocr_runner).strip()
                    if ocr_txt:
                        txt = ocr_txt
                        used_ocr = True
            finally:
                page.close()
            if txt:
                page_texts.append(txt)
        joined = "\n\n".join(page_texts).strip()
        enriched = f"pypdfium2@{ver}+tesseract" if used_ocr else f"pypdfium2@{ver}"
        return (n_pages, joined, used_ocr, enriched)
    finally:
        doc.close()


_DOCX_ACTIVE_CONTENT_PATTERNS: tuple[str, ...] = (
    "vbaproject.bin",
    "activex/",
    "activex",
    "embeddings/oleobject",
    "oleobject",
)

_XML_ENTITY_DECL_RE = re.compile(
    rb"<!(?:ENTITY|DOCTYPE\b[^>]*\b(?:SYSTEM|PUBLIC|\[))", re.IGNORECASE
)


def _inspect_and_parse_docx(data: bytes) -> tuple[str | None, str, int, str]:
    """Inspect DOCX ZIP limits, active content, and XML safety; return (refusal_code, text, word_count, enriched_by)."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile:
        return ("media_mismatch", "", 0, "")

    with zf:
        infos = zf.infolist()
        if len(infos) > DOCX_MAX_ZIP_ENTRIES:
            return ("structure_limit", "", 0, "")

        for info in infos:
            if (
                info.filename.startswith(("/", "\\"))
                or ".." in PurePosixPath(info.filename.replace("\\", "/")).parts
            ):
                return ("structure_limit", "", 0, "")
            if stat.S_ISLNK(info.external_attr >> 16):
                return ("structure_limit", "", 0, "")
            lower_name = info.filename.lower().replace("\\", "/")
            for pat in _DOCX_ACTIVE_CONTENT_PATTERNS:
                if pat in lower_name:
                    return ("active_content", "", 0, "")

        total_uncompressed = 0
        xml_payloads: dict[str, bytes] = {}
        for info in infos:
            if info.file_size > DOCX_MAX_UNCOMPRESSED_BYTES:
                return ("structure_limit", "", 0, "")
            comp_size = max(info.compress_size, 1)
            if info.file_size > 1024 and (info.file_size / comp_size) > DOCX_MAX_COMPRESSION_RATIO:
                return ("structure_limit", "", 0, "")

            entry_bytes = bytearray()
            with zf.open(info, "r") as stream:
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    entry_bytes.extend(chunk)
                    total_uncompressed += len(chunk)
                    if total_uncompressed > DOCX_MAX_UNCOMPRESSED_BYTES:
                        return ("structure_limit", "", 0, "")
                    if len(entry_bytes) > 1024 and (len(entry_bytes) / comp_size) > DOCX_MAX_COMPRESSION_RATIO:
                        return ("structure_limit", "", 0, "")

            raw_entry = bytes(entry_bytes)
            if info.filename.endswith((".xml", ".rels")):
                if _XML_ENTITY_DECL_RE.search(raw_entry):
                    return ("active_content", "", 0, "")
                xml_payloads[info.filename] = raw_entry

        if "word/document.xml" not in xml_payloads:
            return ("media_mismatch", "", 0, "")

        for _name, xml_bytes in xml_payloads.items():
            try:
                from lxml import etree  # type: ignore[import-untyped]

                parser = etree.XMLParser(
                    resolve_entities=False,
                    no_network=True,
                    load_dtd=False,
                    huge_tree=False,
                )
                root = etree.fromstring(xml_bytes, parser=parser)
                docinfo = root.getroottree().docinfo
                if docinfo is not None and (
                    docinfo.internalDTD is not None or docinfo.externalDTD is not None
                ):
                    return ("active_content", "", 0, "")
            except ImportError:
                try:
                    StdET.fromstring(xml_bytes)
                except StdET.ParseError:
                    return ("inspection_failed", "", 0, "")
            except Exception as exc:
                msg = str(exc).lower()
                if "entity" in msg or "dtd" in msg:
                    return ("active_content", "", 0, "")
                if "huge" in msg or "depth" in msg or "amplification" in msg:
                    return ("structure_limit", "", 0, "")
                return ("inspection_failed", "", 0, "")

        blocks: list[str] = []
        try:
            import docx  # type: ignore[import-untyped]
        except ImportError as exc:
            raise ParserUnavailable("python-docx") from exc
        doc = docx.Document(io.BytesIO(data))
        for para in doc.paragraphs:
            t = para.text.strip()
            if t:
                blocks.append(t)
        for table in doc.tables:
            for row in table.rows:
                row_cells = [c.text.strip() for c in row.cells if c.text.strip()]
                if row_cells:
                    blocks.append(" | ".join(row_cells))
        enriched_by = f"python-docx@{_pkg_version('python-docx')}"

        full_text = "\n".join(blocks).strip()
        words = len(full_text.split()) if full_text else 0
        return (None, full_text, words, enriched_by)


def _parse_image_dimensions_from_header(data: bytes, media_type: str) -> tuple[int, int]:
    """Read (width, height) from image header before decoding full pixel raster."""
    if media_type == "image/png":
        if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
            raise ValueError("Invalid PNG header")
        w, h = struct.unpack(">II", data[16:24])
        return (int(w), int(h))

    if media_type == "image/gif":
        if len(data) < 10 or not data.startswith((b"GIF87a", b"GIF89a")):
            raise ValueError("Invalid GIF header")
        w, h = struct.unpack("<HH", data[6:10])
        return (int(w), int(h))

    if media_type == "image/webp":
        if len(data) < 30 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
            raise ValueError("Invalid WEBP header")
        chunk_type = data[12:16]
        if chunk_type == b"VP8 " and len(data) >= 30:
            w, h = struct.unpack("<HH", data[26:30])
            return (w & 0x3FFF, h & 0x3FFF)
        if chunk_type == b"VP8L" and len(data) >= 25:
            bits = struct.unpack("<I", data[21:25])[0]
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            return (int(w), int(h))
        if chunk_type == b"VP8X" and len(data) >= 30:
            w = int.from_bytes(data[24:27], "little") + 1
            h = int.from_bytes(data[27:30], "little") + 1
            return (w, h)

    if media_type == "image/jpeg":
        i = 2
        n = len(data)
        while i + 9 < n:
            if data[i] != 0xFF:
                i += 1
                continue
            while i < n and data[i] == 0xFF:
                i += 1
            if i >= n:
                break
            marker = data[i]
            i += 1
            if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7):
                continue
            if i + 2 > n:
                break
            seg_len = struct.unpack(">H", data[i : i + 2])[0]
            if seg_len < 2:
                raise ValueError("Corrupted JPEG segment")
            if i + seg_len > n:
                break
            if marker in (
                0xC0,
                0xC1,
                0xC2,
                0xC3,
                0xC5,
                0xC6,
                0xC7,
                0xC9,
                0xCA,
                0xCB,
                0xCD,
                0xCE,
                0xCF,
            ):
                if i + 7 <= n:
                    h, w = struct.unpack(">HH", data[i + 3 : i + 7])
                    return (int(w), int(h))
            i += seg_len

    try:
        from PIL import Image

        Image.MAX_IMAGE_PIXELS = IMAGE_MAX_PIXELS
        with Image.open(io.BytesIO(data)) as im:
            return (int(im.width), int(im.height))
    except Exception as exc:
        raise ValueError(f"Corrupted image header for {media_type}") from exc


def _run_ocr_bytes(
    image_bytes: bytes,
    *,
    ocr_runner: Callable[[bytes], str] | None = None,
) -> str:
    if ocr_runner is not None:
        return ocr_runner(image_bytes)
    tesseract_bin = shutil.which("tesseract")
    if not tesseract_bin:
        raise ParserUnavailable("tesseract")
    proc = subprocess.run(
        [tesseract_bin, "stdin", "stdout", "-l", "eng", "--oem", "1", "--psm", "3"],
        input=image_bytes,
        capture_output=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        return ""
    return proc.stdout.decode("utf-8", errors="replace")


_AWS_KEY_RE = re.compile(r"(?<![0-9A-Z])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])")
_GITHUB_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}(?![A-Za-z0-9])")


def _scan_one_string(value: str) -> list[str]:
    hits: list[str] = []
    rule = secret_rule(value)
    if rule is not None:
        hits.append(rule)
    if _AWS_KEY_RE.search(value):
        hits.append("aws_access_key")
    if _GITHUB_TOKEN_RE.search(value):
        hits.append("github_token")
    return hits


def prescan_text_secrets(text: str, original_filename: str | None = None) -> tuple[str, ...]:
    """Run RelayBrain's built-in secret pre-scan over original_filename and text."""
    findings: list[str] = []
    if original_filename:
        findings.extend(_scan_one_string(original_filename))
    if text:
        findings.extend(_scan_one_string(text))
    return tuple(dict.fromkeys(findings))


def probe_document(
    fd_or_bytes: int | bytes | pathlib.Path,
    media_type: str,
    *,
    original_filename: str | None = None,
) -> ProbeResult:
    """Run pre-commit probe: magic check, structure limits, active-content/encryption check, sample, and secret scan."""
    data = _read_input_bytes(fd_or_bytes)
    digest = hashlib.sha256(data).hexdigest()
    length = len(data)

    ok_magic, magic_err = verify_magic_bytes(data, media_type)
    if not ok_magic:
        return ProbeResult(
            status="refused",
            code=magic_err or "media_mismatch",
            media_type=media_type,
            byte_length=length,
            sha256=digest,
            pages=None,
            dimensions=None,
            word_count=None,
            sample="",
            digestion="none",
            scan=(
                {"check": "type", "result": magic_err or "media_mismatch"},
                {"check": "malware", "result": MALWARE_SCAN_STATUS},
            ),
        )

    if media_type in TEXT_MEDIA_TYPES:
        text = data.decode("utf-8")
        findings = prescan_text_secrets(text, original_filename=original_filename)
        sample, _ = truncate_utf8(text.strip(), PROBE_SAMPLE_MAX_BYTES)
        words = len(text.split())
        scan = (
            {"check": "type", "result": "ok"},
            {"check": "structure", "result": "ok"},
            {"check": "active-content", "result": "clean"},
            {"check": "encryption", "result": "clean"},
            {"check": "secret-scan (full)", "result": "hit" if findings else "clean"},
            {"check": "malware", "result": MALWARE_SCAN_STATUS},
        )
        if findings:
            return ProbeResult(
                status="refused",
                code="content_secret_suspect",
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=None,
                dimensions=None,
                word_count=words,
                sample="",
                digestion="none",
                scan=scan,
                secret_findings=findings,
            )
        return ProbeResult(
            status="ok",
            code=None,
            media_type=media_type,
            byte_length=length,
            sha256=digest,
            pages=None,
            dimensions=None,
            word_count=words,
            sample=sample,
            digestion="none",
            scan=scan,
        )

    if media_type == "application/pdf":
        has_encrypt, has_active = _scan_pdf_streams_and_names(data)
        if has_encrypt:
            return ProbeResult(
                status="refused",
                code="encrypted",
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=None,
                dimensions=None,
                word_count=None,
                sample="",
                digestion="none",
                scan=(
                    {"check": "type", "result": "ok"},
                    {"check": "encryption", "result": "encrypted"},
                    {"check": "malware", "result": MALWARE_SCAN_STATUS},
                ),
            )
        if has_active:
            return ProbeResult(
                status="refused",
                code="active_content",
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=None,
                dimensions=None,
                word_count=None,
                sample="",
                digestion="none",
                scan=(
                    {"check": "type", "result": "ok"},
                    {"check": "active-content", "result": "active_content"},
                    {"check": "malware", "result": MALWARE_SCAN_STATUS},
                ),
            )
        try:
            pages, sample_raw, _, _ = _extract_pdf_pages_and_text(
                data, max_pages_to_read=5, ocr=False
            )
        except Exception:
            return ProbeResult(
                status="refused",
                code="inspection_failed",
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=None,
                dimensions=None,
                word_count=None,
                sample="",
                digestion="none",
                scan=({"check": "structure", "result": "inspection_failed"},),
            )

        if pages > PDF_MAX_PAGES:
            return ProbeResult(
                status="refused",
                code="structure_limit",
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=pages,
                dimensions=None,
                word_count=None,
                sample="",
                digestion="none",
                scan=(
                    {"check": "type", "result": "ok"},
                    {"check": "structure", "result": "structure_limit"},
                    {"check": "malware", "result": MALWARE_SCAN_STATUS},
                ),
            )

        if sample_raw.strip():
            sample, _ = truncate_utf8(sample_raw.strip(), PROBE_SAMPLE_MAX_BYTES)
            digestion_mode: Literal["text-layer", "ocr", "none"] = "text-layer"
            findings = prescan_text_secrets(sample, original_filename=original_filename)
        else:
            sample = SCANNED_PDF_SAMPLE_PLACEHOLDER
            digestion_mode = "ocr"
            findings = prescan_text_secrets("", original_filename=original_filename)

        scan = (
            {"check": "type", "result": "ok"},
            {"check": "structure", "result": "ok"},
            {"check": "active-content", "result": "clean"},
            {"check": "encryption", "result": "clean"},
            {"check": "secret-scan (sample)", "result": "hit" if findings else "clean"},
            {"check": "malware", "result": MALWARE_SCAN_STATUS},
        )
        if findings:
            return ProbeResult(
                status="refused",
                code="content_secret_suspect",
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=pages,
                dimensions=None,
                word_count=None,
                sample="",
                digestion=digestion_mode,
                scan=scan,
                secret_findings=findings,
            )
        return ProbeResult(
            status="ok",
            code=None,
            media_type=media_type,
            byte_length=length,
            sha256=digest,
            pages=pages,
            dimensions=None,
            word_count=len(sample_raw.split()) if sample_raw else 0,
            sample=sample,
            digestion=digestion_mode,
            scan=scan,
        )

    if media_type == DOCX_MEDIA_TYPE:
        try:
            refusal, full_text, words, _ = _inspect_and_parse_docx(data)
        except Exception as exc:
            return ProbeResult(
                status="refused",
                code="inspection_failed",
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=None,
                dimensions=None,
                word_count=None,
                sample="",
                digestion="none",
                scan=({"check": "structure", "result": "inspection_failed"},),
                detail="parser_unavailable" if isinstance(exc, ParserUnavailable) else "parse_error",
            )
        if refusal is not None:
            return ProbeResult(
                status="refused",
                code=refusal,
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=None,
                dimensions=None,
                word_count=None,
                sample="",
                digestion="none",
                scan=(
                    {"check": "type", "result": "ok"},
                    {"check": "structure", "result": refusal},
                    {"check": "malware", "result": MALWARE_SCAN_STATUS},
                ),
            )
        sample, _ = truncate_utf8(full_text, PROBE_SAMPLE_MAX_BYTES)
        findings = prescan_text_secrets(sample, original_filename=original_filename)
        scan = (
            {"check": "type", "result": "ok"},
            {"check": "structure", "result": "ok"},
            {"check": "active-content", "result": "clean"},
            {"check": "encryption", "result": "clean"},
            {"check": "secret-scan (sample)", "result": "hit" if findings else "clean"},
            {"check": "malware", "result": MALWARE_SCAN_STATUS},
        )
        if findings:
            return ProbeResult(
                status="refused",
                code="content_secret_suspect",
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=None,
                dimensions=None,
                word_count=words,
                sample="",
                digestion="text-layer",
                scan=scan,
                secret_findings=findings,
            )
        return ProbeResult(
            status="ok",
            code=None,
            media_type=media_type,
            byte_length=length,
            sha256=digest,
            pages=None,
            dimensions=None,
            word_count=words,
            sample=sample,
            digestion="text-layer",
            scan=scan,
        )

    if media_type in IMAGE_MEDIA_TYPES:
        try:
            width, height = _parse_image_dimensions_from_header(data, media_type)
        except Exception:
            return ProbeResult(
                status="refused",
                code="inspection_failed",
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=None,
                dimensions=None,
                word_count=None,
                sample="",
                digestion="none",
                scan=({"check": "structure", "result": "inspection_failed"},),
            )
        if width <= 0 or height <= 0 or (width * height) > IMAGE_MAX_PIXELS:
            return ProbeResult(
                status="refused",
                code="structure_limit",
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=1,
                dimensions={"width": width, "height": height},
                word_count=None,
                sample="",
                digestion="none",
                scan=(
                    {"check": "type", "result": "ok"},
                    {"check": "structure", "result": "structure_limit"},
                    {"check": "malware", "result": MALWARE_SCAN_STATUS},
                ),
            )
        findings = prescan_text_secrets("", original_filename=original_filename)
        scan = (
            {"check": "type", "result": "ok"},
            {"check": "structure", "result": "ok"},
            {"check": "active-content", "result": "clean"},
            {"check": "encryption", "result": "clean"},
            {"check": "secret-scan (sample)", "result": "hit" if findings else "clean"},
            {"check": "malware", "result": MALWARE_SCAN_STATUS},
        )
        if findings:
            return ProbeResult(
                status="refused",
                code="content_secret_suspect",
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=1,
                dimensions={"width": width, "height": height},
                word_count=None,
                sample="",
                digestion="ocr",
                scan=scan,
                secret_findings=findings,
            )
        return ProbeResult(
            status="ok",
            code=None,
            media_type=media_type,
            byte_length=length,
            sha256=digest,
            pages=1,
            dimensions={"width": width, "height": height},
            word_count=None,
            sample=SCANNED_PDF_SAMPLE_PLACEHOLDER,
            digestion="ocr",
            scan=scan,
        )

    return ProbeResult(
        status="refused",
        code="media_type_unsupported",
        media_type=media_type,
        byte_length=length,
        sha256=digest,
        pages=None,
        dimensions=None,
        word_count=None,
        sample="",
        digestion="none",
        scan=({"check": "type", "result": "media_type_unsupported"},),
    )


class DoclingAdapter:
    """Optional R12 Docling adapter used when layout weights are installed and enabled."""

    @staticmethod
    def weights_available(artifacts_path: str | pathlib.Path | None = None) -> bool:
        path_str = str(artifacts_path or os.environ.get("DOCLING_ARTIFACTS_PATH", "")).strip()
        if not path_str:
            return False
        p = pathlib.Path(path_str)
        return p.is_dir() and any(p.iterdir())

    @classmethod
    def convert_bytes(
        cls,
        data: bytes,
        media_type: str,
        *,
        ocr: bool = True,
        artifacts_path: str | pathlib.Path | None = None,
    ) -> ParseResult:
        os.environ["OMP_NUM_THREADS"] = "1"
        os.environ["MKL_NUM_THREADS"] = "1"
        os.environ["OPENBLAS_NUM_THREADS"] = "1"
        os.environ["TORCH_NUM_THREADS"] = "1"
        try:
            from docling.datamodel.base_models import DocumentStream, InputFormat  # type: ignore[import-untyped]
            from docling.datamodel.pipeline_options import (  # type: ignore[import-untyped]
                TesseractCliOcrOptions,
                ThreadedPdfPipelineOptions,
            )
            from docling.document_converter import DocumentConverter, PdfFormatOption  # type: ignore[import-untyped]
        except ImportError:
            return Absent("parser-unavailable", detail="docling_not_installed")

        weights_dir = pathlib.Path(
            str(artifacts_path or os.environ.get("DOCLING_ARTIFACTS_PATH", ""))
        )
        if not weights_dir.is_dir():
            return Absent("parser-unavailable", detail="docling_weights_missing")

        pipeline_options = ThreadedPdfPipelineOptions(
            artifacts_path=weights_dir,
            do_ocr=ocr,
            ocr_options=TesseractCliOcrOptions(),
            layout_batch_size=1,
            table_batch_size=1,
            doc_batch_size=1,
        )
        converter = DocumentConverter(
            format_options={
                InputFormat.PDF: PdfFormatOption(pipeline_options=pipeline_options)
            }
        )
        ext = ".pdf" if media_type == "application/pdf" else ".docx"
        stream = DocumentStream(name=f"document{ext}", stream=io.BytesIO(data))
        conv_res = converter.convert(stream)
        md = (conv_res.document.export_to_markdown() or "").strip()
        if not md:
            return Absent("empty-result")
        pages = len(getattr(conv_res.document, "pages", [])) or None
        ver = _pkg_version("docling-slim", _pkg_version("docling", "2.133.0"))
        return Derived(
            text=md,
            pages=pages if media_type == "application/pdf" else None,
            word_count=len(md.split()),
            enriched_by=f"docling@{ver}",
            truncated=False,
        )


def parse(
    fd_or_bytes: int | bytes | pathlib.Path,
    media_type: str,
    *,
    ocr: bool = True,
    use_docling: bool | None = None,
    timeout_seconds: float | None = None,
    max_bytes: int = PARSE_MAX_BYTES,
    ocr_runner: Callable[[bytes], str] | None = None,
) -> ParseResult:
    """R12 Parser seam: extract Derived text or return structured Absent reason."""
    started = time.monotonic()
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    os.environ.setdefault("MKL_NUM_THREADS", "1")
    os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
    os.environ.setdefault("TORCH_NUM_THREADS", "1")

    data = _read_input_bytes(fd_or_bytes)
    ok_magic, magic_err = verify_magic_bytes(data, media_type)
    if not ok_magic:
        if magic_err == "media_type_unsupported":
            return Absent("unsupported")
        return Absent("parse-error", detail=magic_err)

    if timeout_seconds is not None and (time.monotonic() - started) > timeout_seconds:
        return Absent("timeout")

    if media_type in TEXT_MEDIA_TYPES:
        text = data.decode("utf-8").strip()
        if not text:
            return Absent("empty-result")
        clipped, was_truncated = truncate_utf8(text, max_bytes)
        return Derived(
            text=clipped,
            pages=None,
            word_count=len(clipped.split()),
            enriched_by="utf8-passthrough@1.0",
            truncated=was_truncated,
        )

    if media_type == "application/pdf":
        has_encrypt, has_active = _scan_pdf_streams_and_names(data)
        if has_encrypt:
            return Absent("encrypted")
        if has_active:
            return Absent("active-content")

        should_try_docling = (
            use_docling
            if use_docling is not None
            else DoclingAdapter.weights_available()
        )
        if should_try_docling and DoclingAdapter.weights_available():
            try:
                docling_res = DoclingAdapter.convert_bytes(data, media_type, ocr=ocr)
            except Exception:  # the Docling stage failing leaves the weight-free path, never no text
                docling_res = Absent("parse-error", detail="docling_failed")
            if isinstance(docling_res, Derived):
                clipped, was_truncated = truncate_utf8(docling_res.text, max_bytes)
                return Derived(
                    text=clipped,
                    pages=docling_res.pages,
                    word_count=len(clipped.split()),
                    enriched_by=docling_res.enriched_by,
                    truncated=was_truncated,
                )

        pages, text, _, enriched = _extract_pdf_pages_and_text(
            data, max_pages_to_read=None, ocr=ocr, ocr_runner=ocr_runner
        )
        if pages > PDF_MAX_PAGES:
            return Absent("structure-limit")
        if timeout_seconds is not None and (time.monotonic() - started) > timeout_seconds:
            return Absent("timeout")
        if not text.strip():
            return Absent("needs-ocr" if not ocr else "empty-result")
        clipped, was_truncated = truncate_utf8(text.strip(), max_bytes)
        return Derived(
            text=clipped,
            pages=pages,
            word_count=len(clipped.split()),
            enriched_by=enriched,
            truncated=was_truncated,
        )

    if media_type == DOCX_MEDIA_TYPE:
        refusal, text, words, enriched = _inspect_and_parse_docx(data)
        if refusal == "active_content":
            return Absent("active-content")
        if refusal == "structure_limit":
            return Absent("structure-limit")
        if refusal is not None:
            return Absent("parse-error", detail=refusal)
        if timeout_seconds is not None and (time.monotonic() - started) > timeout_seconds:
            return Absent("timeout")
        if not text.strip():
            return Absent("empty-result")
        clipped, was_truncated = truncate_utf8(text.strip(), max_bytes)
        return Derived(
            text=clipped,
            pages=None,
            word_count=len(clipped.split()) if was_truncated else words,
            enriched_by=enriched,
            truncated=was_truncated,
        )

    if media_type in IMAGE_MEDIA_TYPES:
        try:
            width, height = _parse_image_dimensions_from_header(data, media_type)
        except (ValueError, OSError):
            return Absent("parse-error")
        if width <= 0 or height <= 0 or (width * height) > IMAGE_MAX_PIXELS:
            return Absent("structure-limit")
        if not ocr:
            return Absent("needs-ocr")

        ocr_input = data
        if media_type == "image/gif":
            try:
                from PIL import Image

                Image.MAX_IMAGE_PIXELS = IMAGE_MAX_PIXELS
                with Image.open(io.BytesIO(data)) as im:
                    im.seek(0)
                    first_frame = im.convert("RGB")
                    out_buf = io.BytesIO()
                    first_frame.save(out_buf, format="PNG")
                    ocr_input = out_buf.getvalue()
            except ImportError as exc:
                raise ParserUnavailable("pillow") from exc
            except (ValueError, OSError):
                return Absent("parse-error")

        ocr_text = _run_ocr_bytes(ocr_input, ocr_runner=ocr_runner).strip()
        if timeout_seconds is not None and (time.monotonic() - started) > timeout_seconds:
            return Absent("timeout")
        if not ocr_text:
            return Absent("empty-result")
        clipped, was_truncated = truncate_utf8(ocr_text, max_bytes)
        pil_ver = _pkg_version("pillow")
        return Derived(
            text=clipped,
            pages=1,
            word_count=len(clipped.split()),
            enriched_by=f"pillow@{pil_ver}+tesseract",
            truncated=was_truncated,
        )

    return Absent("unsupported")


def safe_parse(
    fd_or_bytes: int | bytes | pathlib.Path,
    media_type: str,
    *,
    ocr: bool = True,
    use_docling: bool | None = None,
    timeout_seconds: float | None = None,
    max_bytes: int = PARSE_MAX_BYTES,
    ocr_runner: Callable[[bytes], str] | None = None,
) -> ParseResult:
    """Exception-safe wrapper around parse() enforcing Absent('parse-error') on unexpected failures."""
    try:
        return parse(
            fd_or_bytes,
            media_type,
            ocr=ocr,
            use_docling=use_docling,
            timeout_seconds=timeout_seconds,
            max_bytes=max_bytes,
            ocr_runner=ocr_runner,
        )
    except TimeoutError:
        return Absent("timeout")
    except ParserUnavailable as exc:
        return Absent("parser-unavailable", detail=str(exc))
    except Exception:
        return Absent("parse-error")
