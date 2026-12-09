"""Document probe and R12 parser seam (weight-free path + optional Docling adapter)."""
from __future__ import annotations

import base64
import contextlib
import csv
import hashlib
import importlib.metadata
import io
import json
import math
import wave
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
CSV_MAX_ROWS: int = 50_000
XLSX_MAX_CELLS: int = 200_000

SCANNED_PDF_SAMPLE_PLACEHOLDER: str = "none (scanned; OCR after commit)"
# OCR languages are an operator setting (document door design 7.2): RB_DIGEST_OCR_LANGS in the `-l` form of the
# Tesseract command line, for example "eng+pol". Unset means "eng+pol". A malformed value is never handed to
# Tesseract: OCR is then unavailable (and the supervisor refuses to start with it).
OCR_LANGS_ENV: str = "RB_DIGEST_OCR_LANGS"
OCR_LANGS_DEFAULT: str = "eng+pol"
# The packs every digester with Tesseract must carry, whatever RB_DIGEST_OCR_LANGS names (Polish scans are read):
# the supervisor refuses to start when Tesseract is installed and one of these packs is not.
OCR_REQUIRED_PACKS: tuple[str, ...] = ("eng", "pol")
_OCR_LANGS_RE = re.compile(r"[a-z]{3}(?:_[a-z]{3,4})?(?:\+[a-z]{3}(?:_[a-z]{3,4})?){0,7}")
MALWARE_SCAN_STATUS: str = "not scanned (no engine in this release)"
LARGE_MEDIA_SCANNER_LIMIT_BYTES: int = 16 * 1024 * 1024
MALWARE_TOO_LARGE_STATUS: str = "not scanned: too large"

DOCX_MEDIA_TYPE: str = (
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
)
XLSX_MEDIA_TYPE: str = (
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
)
PPTX_MEDIA_TYPE: str = (
    "application/vnd.openxmlformats-officedocument.presentationml.presentation"
)

CSV_MEDIA_TYPES: frozenset[str] = frozenset({"text/csv", "text/tab-separated-values"})
TEXT_MEDIA_TYPES: frozenset[str] = frozenset(
    {
        "text/plain",
        "text/markdown",
        "text/csv",
        "text/tab-separated-values",
        "application/json",
        "application/yaml",
        "text/yaml",
        "application/x-yaml",
        "application/xml",
        "text/xml",
        "text/x-log",
        "text/x-python",
        "application/x-python-code",
        "text/x-php",
        "application/x-php",
        "text/javascript",
        "application/javascript",
        "text/typescript",
        "application/typescript",
        "text/x-shellscript",
        "application/x-sh",
        "application/x-powershell",
        "text/x-powershell",
        "application/sql",
        "text/x-sql",
        "application/x-bat",
        "text/x-bat",
    }
)
IMAGE_MEDIA_TYPES: frozenset[str] = frozenset(
    {"image/png", "image/jpeg", "image/webp", "image/gif", "image/tiff"}
)
AUDIO_MEDIA_TYPES: frozenset[str] = frozenset(
    {
        "audio/mpeg",
        "audio/mp3",
        "audio/mp4",
        "audio/x-m4a",
        "audio/ogg",
        "audio/opus",
        "audio/wav",
        "audio/x-wav",
        "audio/wave",
        "audio/webm",
        "audio/flac",
        "audio/x-flac",
    }
)
VIDEO_MEDIA_TYPES: frozenset[str] = frozenset(
    {
        "video/mp4",
        "video/webm",
        "video/quicktime",
    }
)
AUDIO_VIDEO_MEDIA_TYPES: frozenset[str] = AUDIO_MEDIA_TYPES | VIDEO_MEDIA_TYPES

AUDIO_SAMPLE_RATE: int = 16000
AUDIO_CHANNELS: int = 1
AUDIO_SAMPLE_WIDTH_BYTES: int = 2
AUDIO_BYTES_PER_SECOND: int = AUDIO_SAMPLE_RATE * AUDIO_CHANNELS * AUDIO_SAMPLE_WIDTH_BYTES
AUDIO_SEGMENT_MAX_SECONDS: float = 240.0
AUDIO_SEGMENT_MAX_PCM_BYTES: int = 8 * 1024 * 1024  # 240s * 32000 B/s = 7.68 MB < 8 MiB
FFPROBE_TIMEOUT_SECONDS: float = 10.0
FFMPEG_EXTRACT_TIMEOUT_SECONDS: float = 120.0
MEDIA_INPUT_MAX_BYTES: int = 256 * 1024 * 1024
STORED_ONLY_MEDIA_TYPES: dict[str, str] = {
    "application/zip": "archive",
    "application/x-zip-compressed": "archive",
    "application/x-tar": "archive",
    "application/x-7z-compressed": "archive",
    "application/gzip": "archive",
    "application/x-gzip": "archive",
    "application/x-bzip2": "archive",
    "application/x-xz": "archive",
    "application/msword": "legacy-office",
    "application/vnd.ms-excel": "legacy-office",
    "application/vnd.ms-powerpoint": "legacy-office",
    "application/vnd.oasis.opendocument.text": "opendocument",
    "application/vnd.oasis.opendocument.spreadsheet": "opendocument",
    "application/vnd.oasis.opendocument.presentation": "opendocument",
    "image/heic": "heic",
    "image/heif": "heic",
    "image/x-adobe-dng": "raw-image",
    "image/x-canon-cr2": "raw-image",
    "image/x-nikon-nef": "raw-image",
    "image/x-sony-arw": "raw-image",
    "image/vnd.adobe.photoshop": "design-file",
    "application/postscript": "design-file",
    "application/vnd.sketchup.skp": "design-file",
    "application/x-indesign": "design-file",
    "application/octet-stream": "unsupported-format",
}
REFUSED_ACTIVE_OFFICE_MEDIA_TYPES: frozenset[str] = frozenset(
    {
        "application/vnd.ms-word.document.macroenabled.12",
        "application/vnd.ms-excel.sheet.macroenabled.12",
        "application/vnd.ms-powerpoint.presentation.macroenabled.12",
        "application/vnd.ms-word.template.macroenabled.12",
        "application/vnd.ms-excel.template.macroenabled.12",
        "application/vnd.ms-powerpoint.template.macroenabled.12",
    }
)
REFUSED_EXECUTABLE_OR_IMAGE_MEDIA_TYPES: frozenset[str] = frozenset(
    {
        "application/x-msdownload",
        "application/x-dosexec",
        "application/vnd.microsoft.portable-executable",
        "application/x-executable",
        "application/x-elf",
        "application/x-sharedlib",
        "application/x-mach-binary",
        "application/java-vm",
        "application/wasm",
        "application/x-msi",
        "application/x-apple-diskimage",
        "application/vnd.apple.installer+xml",
        "application/x-iso9660-image",
        "application/x-qemu-disk",
        "application/x-vhd-disk",
        "application/x-vhdx-disk",
        "application/x-vmdk-disk",
    }
)
ALLOWED_MEDIA_TYPES: frozenset[str] = (
    TEXT_MEDIA_TYPES
    | IMAGE_MEDIA_TYPES
    | AUDIO_VIDEO_MEDIA_TYPES
    | frozenset({"application/pdf", DOCX_MEDIA_TYPE, XLSX_MEDIA_TYPE, PPTX_MEDIA_TYPE})
    | frozenset(STORED_ONLY_MEDIA_TYPES)
)
BINARY_MEDIA_TYPES: frozenset[str] = ALLOWED_MEDIA_TYPES - TEXT_MEDIA_TYPES

AbsentReason = Literal[
    "unsupported",
    "stored-only",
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


class OcrFailed(Exception):
    """Tesseract ran and failed (a missing language pack, a crash, a refused image). A digest that needed OCR then
    fails as `parse-error` (detail `ocr_failed`) instead of being published with the pages OCR could not read."""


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
    digestion: Literal["text-layer", "ocr", "transcription", "none"]
    scan: tuple[dict[str, str], ...]
    secret_findings: tuple[str, ...] = ()
    detail: str | None = None
    duration_seconds: float | None = None
    has_audio: bool | None = None

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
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
        if self.duration_seconds is not None:
            out["duration_seconds"] = self.duration_seconds
        if self.has_audio is not None:
            out["has_audio"] = self.has_audio
        return out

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
                if data.get("digestion") in ("text-layer", "ocr", "transcription", "none")
                else "none"
            ),
            scan=tuple(scan_items),
            secret_findings=(
                tuple(str(x) for x in findings) if isinstance(findings, list) else ()
            ),
            detail=str(data["detail"]) if data.get("detail") is not None else None,
            duration_seconds=(
                float(data["duration_seconds"])
                if isinstance(data.get("duration_seconds"), (int, float))
                and not isinstance(data.get("duration_seconds"), bool)
                and math.isfinite(float(data["duration_seconds"]))
                else None
            ),
            has_audio=(
                bool(data["has_audio"])
                if isinstance(data.get("has_audio"), bool)
                else None
            ),
        )


@dataclass(frozen=True)
class ExtractedAudioSegment:
    """Plain 16 kHz mono signed 16-bit PCM extracted inside the sandboxed worker."""

    pcm: bytes
    sample_rate: int
    channels: int
    sample_width_bytes: int
    duration_seconds: float
    eof: bool


def pcm_to_wav(
    pcm: bytes,
    sample_rate: int = AUDIO_SAMPLE_RATE,
    channels: int = AUDIO_CHANNELS,
    sample_width_bytes: int = AUDIO_SAMPLE_WIDTH_BYTES,
) -> bytes:
    """Wrap raw validated PCM samples in a standard RIFF/WAVE header."""
    if len(pcm) % (channels * sample_width_bytes) != 0:
        raise ValueError("PCM byte length is not frame-aligned")
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(sample_width_bytes)
        wf.setframerate(sample_rate)
        wf.writeframes(pcm)
    return buf.getvalue()


def truncate_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    """Truncate text to at most max_bytes on a valid UTF-8 codepoint boundary."""
    if max_bytes <= 0:
        return ("", bool(text))
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return (text, False)
    sliced = raw[:max_bytes]
    return (sliced.decode("utf-8", errors="ignore"), True)


def _stream_prefix_and_sha256(
    fd_or_bytes: int | bytes | pathlib.Path,
    head_limit: int = 65536,
    tail_limit: int = 512,
) -> tuple[bytes, bytes, int, str]:
    """Stream fd_or_bytes to compute length, sha256, leading head bytes and trailing tail bytes cleanly."""
    hasher = hashlib.sha256()
    head = bytearray()
    tail = bytearray()
    total = 0

    def _consume(chunk: bytes) -> None:
        nonlocal total
        hasher.update(chunk)
        total += len(chunk)
        if len(head) < head_limit:
            head.extend(chunk[: head_limit - len(head)])
        if tail_limit > 0:
            if len(chunk) >= tail_limit:
                tail[:] = chunk[-tail_limit:]
            else:
                tail.extend(chunk)
                if len(tail) > tail_limit:
                    del tail[: len(tail) - tail_limit]

    if isinstance(fd_or_bytes, (bytes, bytearray, memoryview)):
        raw = bytes(fd_or_bytes)
        _consume(raw)
        return (bytes(head), bytes(tail), total, hasher.hexdigest())
    if isinstance(fd_or_bytes, pathlib.Path):
        with open(fd_or_bytes, "rb") as fh:
            while True:
                buf = fh.read(65536)
                if not buf:
                    break
                _consume(buf)
        return (bytes(head), bytes(tail), total, hasher.hexdigest())
    if isinstance(fd_or_bytes, int):
        os.lseek(fd_or_bytes, 0, os.SEEK_SET)
        while True:
            buf = os.read(fd_or_bytes, 65536)
            if not buf:
                break
            _consume(buf)
        os.lseek(fd_or_bytes, 0, os.SEEK_SET)
        return (bytes(head), bytes(tail), total, hasher.hexdigest())
    raise TypeError(f"Unsupported document input type: {type(fd_or_bytes)!r}")


def _write_all_fd(fd: int, data: bytes | bytearray | memoryview) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        written += os.write(fd, view[written:])


@contextlib.contextmanager
def _owned_memfd_or_pipe(chunks_iter):
    memfd_fn = getattr(os, "memfd_create", None)
    if memfd_fn is not None:
        mfd = memfd_fn("rb-media", os.MFD_CLOEXEC if hasattr(os, "MFD_CLOEXEC") else 0)
        try:
            for chunk in chunks_iter():
                _write_all_fd(mfd, chunk)
            os.lseek(mfd, 0, os.SEEK_SET)
            yield (f"/dev/fd/{mfd}", (mfd,), None)
        finally:
            os.close(mfd)
        return
    yield ("pipe:0", (), b"".join(bytes(c) for c in chunks_iter()))


@contextlib.contextmanager
def _media_input_source(fd_or_bytes: int | bytes | pathlib.Path, *, max_bytes: int = MEDIA_INPUT_MAX_BYTES):
    """Yield (input_spec, pass_fds, stdin_bytes) for ffmpeg/ffprobe without writing temporary files."""
    if isinstance(fd_or_bytes, int):
        os.lseek(fd_or_bytes, 0, os.SEEK_SET)
        st = os.fstat(fd_or_bytes)
        same_owner = (not hasattr(os, "geteuid")) or st.st_uid == os.geteuid()
        if same_owner:
            yield (f"/dev/fd/{fd_or_bytes}", (fd_or_bytes,), None)
            return
        # Cross-UID SCM_RIGHTS fds fail open("/dev/fd/N") with EACCES on 0600 host inodes; copy into an owned memfd.
        if st.st_size > max_bytes:
            raise ValueError("media_input_too_large")

        def _fd_chunks():
            total = 0
            while True:
                chunk = os.read(fd_or_bytes, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError("media_input_too_large")
                yield chunk

        with _owned_memfd_or_pipe(_fd_chunks) as source_spec:
            yield source_spec
        return
    if isinstance(fd_or_bytes, pathlib.Path):
        fd = os.open(str(fd_or_bytes), os.O_RDONLY | os.O_CLOEXEC)
        try:
            yield (f"/dev/fd/{fd}", (fd,), None)
        finally:
            os.close(fd)
        return
    if isinstance(fd_or_bytes, (bytes, bytearray, memoryview)):
        if len(fd_or_bytes) > max_bytes:
            raise ValueError("media_input_too_large")
        raw = bytes(fd_or_bytes)
        with _owned_memfd_or_pipe(lambda: (raw,)) as source_spec:
            yield source_spec
        return
    raise TypeError(f"Unsupported document input type: {type(fd_or_bytes)!r}")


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


_ZIP_MAGIC_PREFIXES: tuple[bytes, ...] = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_CFBF_MAGIC: bytes = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
# Windows Installer MSI root storage CLSID {000C1084-0000-0000-C000-000000000046}
_MSI_CLSID_LE: bytes = bytes.fromhex("84100c0000000000c000000000000046")

_BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"%PDF-",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"II*\x00",
    b"MM\x00*",
    *_ZIP_MAGIC_PREFIXES,
    _CFBF_MAGIC,
    b"7z\xbc\xaf\x27\x1c",
    b"\x1f\x8b",
    b"BZh",
    b"\xfd7zXZ\x00",
    b"\x7fELF",
    b"\x00asm",
    b"\xca\xfe\xba\xbe",
    b"\xca\xfe\xba\xbf",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"xar!",
    b"vhdxfile",
    b"QFI\xfb",
    b"KDMV",
    b"OggS",
    b"fLaC",
    b"ID3",
    b"\x1a\x45\xdf\xa3",
)

_OOXML_REQUIRED_XML: dict[str, str] = {
    DOCX_MEDIA_TYPE: "word/document.xml",
    XLSX_MEDIA_TYPE: "xl/workbook.xml",
    PPTX_MEDIA_TYPE: "ppt/presentation.xml",
}


def stored_only_reason(media_type: str) -> str | None:
    """Return the canonical stored-only reason slug if media_type belongs to the stored-only class."""
    return STORED_ONLY_MEDIA_TYPES.get(media_type.lower())


def _is_pe_mz(data: bytes) -> bool:
    if not data.startswith(b"MZ") or len(data) < 4:
        return False
    if len(data) >= 64:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if 0x40 <= pe_off <= len(data) - 4 and data[pe_off : pe_off + 4] == b"PE\x00\x00":
            return True
    if b"\x00" in data[:64]:
        return True
    try:
        data[:64].decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def _is_iso_or_udf(data: bytes) -> bool:
    for off in (0x8001, 0x8801, 0x9001):
        if len(data) >= off + 5 and data[off : off + 5] in (b"CD001", b"BEA01", b"NSR02", b"NSR03"):
            return True
    return False


def inspect_refused_magic(
    data: bytes,
    declared_media_type: str,
    original_filename: str | None = None,
) -> tuple[str, str] | None:
    """Check §6 refuse list by magic bytes and declared refusal types; return (code, detail) or None."""
    mt = (declared_media_type or "").lower()
    fname = (original_filename or "").lower()
    if mt in REFUSED_ACTIVE_OFFICE_MEDIA_TYPES or fname.endswith((".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm")):
        return ("active_content", "refused_active_office")
    if mt in REFUSED_EXECUTABLE_OR_IMAGE_MEDIA_TYPES:
        return ("media_type_unsupported", f"refused_type:{mt}")
    if data.startswith(b"\x7fELF"):
        return ("media_type_unsupported", "refused_executable:elf")
    if data.startswith((b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")):
        return ("media_type_unsupported", "refused_executable:macho")
    if data.startswith((b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")):
        return ("media_type_unsupported", "refused_executable:java_class_or_fat_macho")
    if data.startswith(b"\x00asm"):
        return ("media_type_unsupported", "refused_executable:wasm")
    if _is_pe_mz(data) or (data.startswith(b"MZ") and fname.endswith((".exe", ".dll", ".sys", ".scr", ".com"))):
        return ("media_type_unsupported", "refused_executable:pe_mz")
    if data.startswith(b"xar!"):
        return ("media_type_unsupported", "refused_installer:pkg")
    if len(data) >= 512 and data[-512:-508] == b"koly":
        return ("media_type_unsupported", "refused_installer:dmg")
    if data.startswith(_CFBF_MAGIC) and (_MSI_CLSID_LE in data or fname.endswith(".msi")):
        return ("media_type_unsupported", "refused_installer:msi")
    if data.startswith(b"vhdxfile") or data.startswith(b"QFI\xfb") or data.startswith(b"KDMV") or data.startswith(b"# Disk DescriptorFile"):
        return ("media_type_unsupported", "refused_disk_image")
    if (len(data) >= 512 and data[-512:-504] == b"conectix") or data.startswith(b"conectix"):
        return ("media_type_unsupported", "refused_disk_image:vhd")
    if _is_iso_or_udf(data):
        return ("media_type_unsupported", "refused_disk_image:iso")
    return None


def _is_plausible_text_string(text: str) -> bool:
    if "\x00" in text or "\ufffd" in text:
        return False
    for ch in text:
        code = ord(ch)
        if code < 32 and ch not in ("\t", "\n", "\r"):
            return False
        if 0xD800 <= code <= 0xDFFF:
            return False
    return True


def decode_text_bytes(data: bytes) -> tuple[str, str]:
    """Decode UTF-8 (strict) or UTF-16 (with BOM or verified BOM-less) text; raise ValueError on binary."""
    if not data:
        return ("", "utf-8")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        # Genuine UTF-16 text (ASCII/Latin/whitespace/punctuation/code/CSV) carries NUL high/low bytes;
        # raw invalid-UTF-8 byte sequences starting with ff fe without any NUL byte are mojibake, not UTF-16.
        if len(data) < 4 or b"\x00" not in data[2:]:
            raise ValueError("invalid utf-16 byte pattern")
        try:
            text = data.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise ValueError("invalid utf-16") from exc
        if not _is_plausible_text_string(text):
            raise ValueError("binary control characters in utf-16")
        return (text, "utf-16")
    if b"\x00" in data:
        # BOM-less UTF-16LE/BE only when even-length and decoded text contains only plausible text characters
        if len(data) % 2 != 0:
            raise ValueError("nul byte in text")
        for codec in ("utf-16-le", "utf-16-be"):
            try:
                text = data.decode(codec)
            except UnicodeDecodeError:
                continue
            if text and _is_plausible_text_string(text) and sum(ch.isascii() for ch in text) / len(text) >= 0.5:
                return (text, codec)
        raise ValueError("nul byte in text")
    try:
        text = data.decode("utf-8-sig" if data.startswith(b"\xef\xbb\xbf") else "utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid utf-8") from exc
    if not _is_plausible_text_string(text):
        raise ValueError("binary control characters in utf-8")
    return (text, "utf-8")


def cap_csv_rows(text: str, max_rows: int | None = None, *, delimiter: str = ",") -> tuple[str, bool]:
    """Cap CSV/TSV text at max_rows parsed records, returning (capped_text, truncated)."""
    if max_rows is None:
        max_rows = CSV_MAX_ROWS
    rows: list[str] = []
    truncated = False
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    for idx, row in enumerate(reader):
        if idx >= max_rows:
            truncated = True
            break
        out = io.StringIO()
        csv.writer(out, delimiter=delimiter, lineterminator="\n").writerow(row)
        rows.append(out.getvalue().rstrip("\n"))
    if not truncated:
        return (text, False)
    return ("\n".join(rows), True)


def _check_zip_bomb(data: bytes) -> tuple[zipfile.ZipFile | None, str | None]:
    """Open ZIP central directory and enforce §6 zip-bomb bounds without decompressing entries."""
    if not data.startswith(_ZIP_MAGIC_PREFIXES):
        return (None, "media_mismatch")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile:
        return (None, "media_mismatch")
    infos = zf.infolist()
    if len(infos) > DOCX_MAX_ZIP_ENTRIES:
        zf.close()
        return (None, "structure_limit")
    total_declared = 0
    for info in infos:
        if info.file_size > DOCX_MAX_UNCOMPRESSED_BYTES:
            zf.close()
            return (None, "structure_limit")
        total_declared += info.file_size
        if total_declared > DOCX_MAX_UNCOMPRESSED_BYTES:
            zf.close()
            return (None, "structure_limit")
        comp_size = max(info.compress_size, 1)
        if info.file_size > 1024 and (info.file_size / comp_size) > DOCX_MAX_COMPRESSION_RATIO:
            zf.close()
            return (None, "structure_limit")
    return (zf, None)


def verify_magic_bytes(data: bytes, declared_media_type: str) -> tuple[bool, str | None]:
    """Verify declared media_type against refuse list, allowed classes, and magic-byte / text rules."""
    mt = (declared_media_type or "").lower()
    if mt in REFUSED_ACTIVE_OFFICE_MEDIA_TYPES:
        return (False, "active_content")
    if mt in REFUSED_EXECUTABLE_OR_IMAGE_MEDIA_TYPES:
        return (False, "media_type_unsupported")
    if mt not in ALLOWED_MEDIA_TYPES:
        return (False, "media_type_unsupported")
    if not data:
        return (False, "media_mismatch")

    refused = inspect_refused_magic(data, mt)
    if refused is not None:
        return (False, refused[0])

    if mt == "application/pdf":
        return (True, None) if data.startswith(b"%PDF-") else (False, "media_mismatch")

    if mt in _OOXML_REQUIRED_XML:
        zf, bomb_err = _check_zip_bomb(data)
        if bomb_err is not None or zf is None:
            return (False, bomb_err or "media_mismatch")
        try:
            names = set(zf.namelist())
        finally:
            zf.close()
        req = _OOXML_REQUIRED_XML[mt]
        if "[Content_Types].xml" not in names or req not in names:
            return (False, "media_mismatch")
        return (True, None)

    if mt == "image/png":
        return (True, None) if data.startswith(b"\x89PNG\r\n\x1a\n") else (False, "media_mismatch")
    if mt == "image/jpeg":
        return (True, None) if data.startswith(b"\xff\xd8\xff") else (False, "media_mismatch")
    if mt == "image/webp":
        return (True, None) if (len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP") else (False, "media_mismatch")
    if mt == "image/gif":
        return (True, None) if data.startswith((b"GIF87a", b"GIF89a")) else (False, "media_mismatch")
    if mt == "image/tiff":
        return (True, None) if data.startswith((b"II*\x00", b"MM\x00*")) else (False, "media_mismatch")

    if mt in TEXT_MEDIA_TYPES:
        if data.startswith(_BINARY_MAGIC_PREFIXES):
            return (False, "media_mismatch")
        if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] in (b"WEBP", b"WAVE"):
            return (False, "media_mismatch")
        if len(data) >= 12 and data[4:8] == b"ftyp":
            return (False, "media_mismatch")
        try:
            decode_text_bytes(data)
        except ValueError:
            return (False, "media_mismatch")
        return (True, None)

    # Stored-only types verified by leading magic bytes where format defines them
    if mt in ("application/zip", "application/x-zip-compressed",
              "application/vnd.oasis.opendocument.text",
              "application/vnd.oasis.opendocument.spreadsheet",
              "application/vnd.oasis.opendocument.presentation"):
        return (True, None) if data.startswith(_ZIP_MAGIC_PREFIXES) else (False, "media_mismatch")
    if mt == "application/x-tar":
        return (True, None) if (len(data) >= 265 and data[257:262] == b"ustar") else (False, "media_mismatch")
    if mt == "application/x-7z-compressed":
        return (True, None) if data.startswith(b"7z\xbc\xaf\x27\x1c") else (False, "media_mismatch")
    if mt in ("application/gzip", "application/x-gzip"):
        return (True, None) if data.startswith(b"\x1f\x8b") else (False, "media_mismatch")
    if mt == "application/x-bzip2":
        return (True, None) if data.startswith(b"BZh") else (False, "media_mismatch")
    if mt == "application/x-xz":
        return (True, None) if data.startswith(b"\xfd7zXZ\x00") else (False, "media_mismatch")
    if mt in ("application/msword", "application/vnd.ms-excel", "application/vnd.ms-powerpoint"):
        return (True, None) if data.startswith(_CFBF_MAGIC) else (False, "media_mismatch")
    if mt in ("image/heic", "image/heif"):
        return (True, None) if (len(data) >= 12 and data[4:8] == b"ftyp") else (False, "media_mismatch")
    if mt == "image/vnd.adobe.photoshop":
        return (True, None) if data.startswith(b"8BPS") else (False, "media_mismatch")
    if mt == "application/postscript":
        return (True, None) if data.startswith(b"%!") else (False, "media_mismatch")

    # Audio & Video container magic bytes (decided by magic bytes, not extension)
    if mt in ("audio/mpeg", "audio/mp3"):
        is_mp3 = data.startswith(b"ID3") or (
            len(data) >= 2 and data[0] == 0xFF and (data[1] & 0xE0) == 0xE0
        )
        return (True, None) if is_mp3 else (False, "media_mismatch")
    if mt in ("audio/mp4", "audio/x-m4a", "video/mp4"):
        return (True, None) if (len(data) >= 12 and data[4:8] == b"ftyp") else (False, "media_mismatch")
    if mt == "video/quicktime":
        is_mov = len(data) >= 8 and data[4:8] in (b"ftyp", b"moov", b"mdat", b"wide", b"free")
        return (True, None) if is_mov else (False, "media_mismatch")
    if mt in ("audio/ogg", "audio/opus"):
        return (True, None) if data.startswith(b"OggS") else (False, "media_mismatch")
    if mt in ("audio/wav", "audio/x-wav", "audio/wave"):
        return (True, None) if (len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE") else (False, "media_mismatch")
    if mt in ("audio/webm", "video/webm"):
        return (True, None) if data.startswith(b"\x1a\x45\xdf\xa3") else (False, "media_mismatch")
    if mt in ("audio/flac", "audio/x-flac"):
        return (True, None) if data.startswith(b"fLaC") else (False, "media_mismatch")
    return (True, None)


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
_OOXML_MACRO_CT_RE = re.compile(rb"(?:macroEnabled|ms-office\.vbaProject)", re.IGNORECASE)


def _inspect_ooxml_zip(data: bytes, required_entry: str) -> str | None:
    """Inspect OOXML ZIP bounds, path traversal, active Office content, and XXE safety."""
    zf, bomb_err = _check_zip_bomb(data)
    if bomb_err is not None or zf is None:
        return bomb_err or "media_mismatch"

    with zf:
        infos = zf.infolist()
        for info in infos:
            if (
                info.filename.startswith(("/", "\\"))
                or ".." in PurePosixPath(info.filename.replace("\\", "/")).parts
            ):
                return "structure_limit"
            if stat.S_ISLNK(info.external_attr >> 16):
                return "structure_limit"
            lower_name = info.filename.lower().replace("\\", "/")
            for pat in _DOCX_ACTIVE_CONTENT_PATTERNS:
                if pat in lower_name:
                    return "active_content"

        total_uncompressed = 0
        xml_payloads: dict[str, bytes] = {}
        for info in infos:
            comp_size = max(info.compress_size, 1)
            entry_bytes = bytearray()
            with zf.open(info, "r") as stream:
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    entry_bytes.extend(chunk)
                    total_uncompressed += len(chunk)
                    if total_uncompressed > DOCX_MAX_UNCOMPRESSED_BYTES:
                        return "structure_limit"
                    if len(entry_bytes) > 1024 and (len(entry_bytes) / comp_size) > DOCX_MAX_COMPRESSION_RATIO:
                        return "structure_limit"

            raw_entry = bytes(entry_bytes)
            if info.filename.endswith((".xml", ".rels")):
                if _XML_ENTITY_DECL_RE.search(raw_entry):
                    return "active_content"
                if info.filename == "[Content_Types].xml" and _OOXML_MACRO_CT_RE.search(raw_entry):
                    return "active_content"
                xml_payloads[info.filename] = raw_entry

        if "[Content_Types].xml" not in xml_payloads or required_entry not in xml_payloads:
            return "media_mismatch"

        for xml_bytes in xml_payloads.values():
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
                    return "active_content"
            except ImportError:
                try:
                    StdET.fromstring(xml_bytes)
                except StdET.ParseError:
                    return "inspection_failed"
            except Exception as exc:
                msg = str(exc).lower()
                if "entity" in msg or "dtd" in msg:
                    return "active_content"
                if "huge" in msg or "depth" in msg or "amplification" in msg:
                    return "structure_limit"
                return "inspection_failed"
    return None


def _inspect_and_parse_docx(data: bytes) -> tuple[str | None, str, int, str]:
    """Inspect DOCX limits/active content and extract paragraphs + tables."""
    refusal = _inspect_ooxml_zip(data, "word/document.xml")
    if refusal is not None:
        return (refusal, "", 0, "")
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
    full_text = "\n".join(blocks).strip()
    words = len(full_text.split()) if full_text else 0
    return (None, full_text, words, f"python-docx@{_pkg_version('python-docx')}")


def _inspect_and_parse_xlsx(
    data: bytes, *, max_cells: int | None = None
) -> tuple[str | None, str, int, str, bool]:
    """Inspect XLSX limits/active content and extract cached cell values (read-only, data_only=True)."""
    if max_cells is None:
        max_cells = XLSX_MAX_CELLS
    refusal = _inspect_ooxml_zip(data, "xl/workbook.xml")
    if refusal is not None:
        return (refusal, "", 0, "", False)
    try:
        import openpyxl  # type: ignore[import-untyped]
        from openpyxl.utils import get_column_letter  # type: ignore[import-untyped]
    except ImportError as exc:
        raise ParserUnavailable("openpyxl") from exc

    lines: list[str] = []
    emitted = 0
    truncated = False
    wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    try:
        for sheet in wb.worksheets:
            if truncated:
                break
            for row_idx, row in enumerate(sheet.iter_rows(values_only=True), start=1):
                for col_idx, val in enumerate(row, start=1):
                    if val is None:
                        continue
                    if emitted >= max_cells:
                        truncated = True
                        break
                    coord = f"{get_column_letter(col_idx)}{row_idx}"
                    lines.append(f"{sheet.title}!{coord}: {val}")
                    emitted += 1
                if truncated:
                    break
    finally:
        wb.close()

    full_text = "\n".join(lines).strip()
    words = len(full_text.split()) if full_text else 0
    return (None, full_text, words, f"openpyxl@{_pkg_version('openpyxl')}", truncated)


def _inspect_and_parse_pptx(data: bytes) -> tuple[str | None, str, int | None, int, str]:
    """Inspect PPTX limits/active content and extract slide text + speaker notes."""
    refusal = _inspect_ooxml_zip(data, "ppt/presentation.xml")
    if refusal is not None:
        return (refusal, "", None, 0, "")
    try:
        import pptx  # type: ignore[import-untyped]
    except ImportError as exc:
        raise ParserUnavailable("python-pptx") from exc

    prs = pptx.Presentation(io.BytesIO(data))
    slides = list(prs.slides)
    blocks: list[str] = []
    for idx, slide in enumerate(slides, start=1):
        slide_lines: list[str] = []
        for shape in slide.shapes:
            if getattr(shape, "has_text_frame", False):
                for para in shape.text_frame.paragraphs:
                    txt = (para.text or "").strip()
                    if txt:
                        slide_lines.append(txt)
            if getattr(shape, "has_table", False):
                for row in shape.table.rows:
                    cells = [(c.text or "").strip() for c in row.cells if (c.text or "").strip()]
                    if cells:
                        slide_lines.append(" | ".join(cells))
        if getattr(slide, "has_notes_slide", False):
            notes_tf = getattr(slide.notes_slide, "notes_text_frame", None)
            notes_txt = (notes_tf.text if notes_tf is not None else "").strip()
            if notes_txt:
                slide_lines.append(f"[notes] {notes_txt}")
        if slide_lines:
            blocks.append(f"Slide {idx}:\n" + "\n".join(slide_lines))

    full_text = "\n\n".join(blocks).strip()
    words = len(full_text.split()) if full_text else 0
    return (None, full_text, len(slides), words, f"python-pptx@{_pkg_version('python-pptx')}")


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


def ocr_languages(value: str | None = None) -> str | None:
    """The Tesseract `-l` argument from RB_DIGEST_OCR_LANGS (or `value`): "eng+pol" when unset, None when malformed."""
    raw = os.environ.get(OCR_LANGS_ENV) if value is None else value
    if raw is None or raw == "":
        return OCR_LANGS_DEFAULT
    return raw if _OCR_LANGS_RE.fullmatch(raw) else None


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
    langs = ocr_languages()
    if langs is None:
        raise ParserUnavailable("tesseract-languages")
    proc = subprocess.run(
        [tesseract_bin, "stdin", "stdout", "-l", langs, "--oem", "1", "--psm", "3"],
        input=image_bytes,
        capture_output=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise OcrFailed(f"tesseract exit {proc.returncode}")
    return proc.stdout.decode("utf-8", errors="replace")


def missing_ocr_languages(tesseract_bin: str, languages: str) -> list[str]:
    """The languages of `languages` ("eng+pol") that `tesseract --list-langs` does not list, in order."""
    proc = subprocess.run([tesseract_bin, "--list-langs"], capture_output=True, timeout=30, check=False)
    lines = (proc.stdout + proc.stderr).decode("utf-8", errors="replace").splitlines()
    available = {ln.strip() for ln in lines if ln.strip() and not ln.lower().startswith("list of available")}
    return [lang for lang in languages.split("+") if proc.returncode != 0 or lang not in available]


_AWS_KEY_RE = re.compile(r"(?<![0-9A-Z])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])")
_GITHUB_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}(?![A-Za-z0-9])")


def _scan_one_string(value: str) -> list[str]:
    hits: list[str] = []
    rule = secret_rule(value)
    if rule is not None:
        hits.append(rule)
    if _AWS_KEY_RE.search(value) and "aws_access_key" not in hits:
        hits.append("aws_access_key")
    if _GITHUB_TOKEN_RE.search(value) and "github_token" not in hits:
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


def _resolve_media_tool(name: str, explicit: str | None = None) -> str:
    if explicit:
        return explicit
    found = shutil.which(name)
    if not found:
        raise ParserUnavailable(f"{name}_unavailable")
    return found


def probe_audio_video(
    fd_or_bytes: int | bytes | pathlib.Path,
    media_type: str,
    *,
    timeout_seconds: float = FFPROBE_TIMEOUT_SECONDS,
    ffprobe_bin: str | None = None,
) -> tuple[float, bool]:
    """Run bounded single-thread ffprobe over fd_or_bytes; return (duration_seconds, has_audio)."""
    tool = _resolve_media_tool("ffprobe", ffprobe_bin)
    with _media_input_source(fd_or_bytes) as (src, pass_fds, stdin_bytes):
        cmd = [
            tool,
            "-v",
            "error",
            "-threads",
            "1",
            "-show_entries",
            "format=duration:stream=codec_type,codec_name,sample_rate,channels,duration",
            "-of",
            "json",
            "-i",
            src,
        ]
        proc = subprocess.run(
            cmd,
            input=stdin_bytes,
            stdin=subprocess.DEVNULL if stdin_bytes is None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=pass_fds,
            close_fds=True,
            timeout=timeout_seconds,
        )
    if proc.returncode != 0:
        raise ValueError("ffprobe_failed")
    if len(proc.stdout) > 256 * 1024:
        raise ValueError("ffprobe_output_too_large")
    info = json.loads(proc.stdout.decode("utf-8"))
    if not isinstance(info, dict):
        raise ValueError("ffprobe_bad_json")
    streams = info.get("streams")
    if not isinstance(streams, list) or not streams:
        raise ValueError("ffprobe_no_streams")
    has_audio = any(isinstance(s, dict) and s.get("codec_type") == "audio" for s in streams)
    if media_type in AUDIO_MEDIA_TYPES and not has_audio:
        raise ValueError("ffprobe_no_audio_stream")

    dur_candidates: list[float] = []
    fmt = info.get("format")
    if isinstance(fmt, dict) and fmt.get("duration") not in (None, "N/A"):
        try:
            d = float(fmt["duration"])
            if math.isfinite(d) and d >= 0.0:
                dur_candidates.append(d)
        except (TypeError, ValueError):
            pass
    for s in streams:
        if isinstance(s, dict) and s.get("duration") not in (None, "N/A"):
            try:
                d = float(s["duration"])
                if math.isfinite(d) and d >= 0.0:
                    dur_candidates.append(d)
            except (TypeError, ValueError):
                pass
    duration = max(dur_candidates) if dur_candidates else 0.0
    return (duration, has_audio)


def extract_audio_segment(
    fd_or_bytes: int | bytes | pathlib.Path,
    media_type: str,
    *,
    offset_seconds: float = 0.0,
    duration_seconds: float = AUDIO_SEGMENT_MAX_SECONDS,
    max_pcm_bytes: int = AUDIO_SEGMENT_MAX_PCM_BYTES,
    timeout_seconds: float = FFMPEG_EXTRACT_TIMEOUT_SECONDS,
    ffmpeg_bin: str | None = None,
) -> ExtractedAudioSegment:
    """Decode one bounded segment of audio or video soundtrack to 16 kHz mono s16le PCM without tmpfs writes."""
    mt = (media_type or "").lower()
    if mt not in AUDIO_VIDEO_MEDIA_TYPES:
        raise ValueError("media_type_unsupported")
    if not math.isfinite(offset_seconds) or offset_seconds < 0.0:
        raise ValueError("invalid_offset")
    if not math.isfinite(duration_seconds) or duration_seconds <= 0.0 or duration_seconds > AUDIO_SEGMENT_MAX_SECONDS:
        raise ValueError("invalid_duration")

    head, tail, _total, _digest = _stream_prefix_and_sha256(fd_or_bytes)
    magic_probe = head if len(head) >= 512 or not tail else (head + tail)
    refused = inspect_refused_magic(magic_probe, mt)
    if refused is not None:
        raise ValueError(refused[1])
    ok_magic, magic_err = verify_magic_bytes(head, mt)
    if not ok_magic:
        raise ValueError(magic_err or "media_mismatch")

    tool = _resolve_media_tool("ffmpeg", ffmpeg_bin)
    with _media_input_source(fd_or_bytes) as (src, pass_fds, stdin_bytes):
        cmd = [
            tool,
            "-nostdin",
            "-v",
            "error",
            "-threads",
            "1",
            "-ss",
            f"{offset_seconds:.6f}",
            "-t",
            f"{duration_seconds:.6f}",
            "-i",
            src,
            "-vn",
            "-sn",
            "-dn",
            "-ac",
            str(AUDIO_CHANNELS),
            "-ar",
            str(AUDIO_SAMPLE_RATE),
            "-f",
            "s16le",
            "pipe:1",
        ]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=pass_fds,
            close_fds=True,
        )
        assert proc.stdout is not None and proc.stderr is not None
        if stdin_bytes is not None:
            assert proc.stdin is not None
            try:
                proc.stdin.write(stdin_bytes)
                proc.stdin.close()
            except BrokenPipeError:
                pass
        chunks: list[bytes] = []
        total_read = 0
        try:
            while total_read <= max_pcm_bytes:
                chunk = proc.stdout.read(min(65536, max_pcm_bytes + 1 - total_read))
                if not chunk:
                    break
                chunks.append(chunk)
                total_read += len(chunk)
            if total_read > max_pcm_bytes:
                proc.kill()
                proc.wait(timeout=5.0)
                raise ValueError("pcm_segment_too_large")
            rc = proc.wait(timeout=timeout_seconds)
            stderr_tail = proc.stderr.read(4096)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)
            raise TimeoutError("ffmpeg_timeout")
        finally:
            try:
                proc.stdout.close()
            except OSError:
                pass
            try:
                proc.stderr.close()
            except OSError:
                pass
    if rc != 0:
        raise ValueError(f"ffmpeg_failed:{stderr_tail.decode('utf-8', errors='replace')[:120]}")
    pcm = b"".join(chunks)
    if len(pcm) % AUDIO_SAMPLE_WIDTH_BYTES != 0:
        raise ValueError("pcm_odd_byte_length")
    actual_dur = len(pcm) / float(AUDIO_BYTES_PER_SECOND)
    expected_bytes = int(duration_seconds * AUDIO_BYTES_PER_SECOND)
    eof = (len(pcm) == 0) or (len(pcm) < max(0, expected_bytes - 3200))
    return ExtractedAudioSegment(
        pcm=pcm,
        sample_rate=AUDIO_SAMPLE_RATE,
        channels=AUDIO_CHANNELS,
        sample_width_bytes=AUDIO_SAMPLE_WIDTH_BYTES,
        duration_seconds=actual_dur,
        eof=eof,
    )


def probe_document(
    fd_or_bytes: int | bytes | pathlib.Path,
    media_type: str,
    *,
    original_filename: str | None = None,
) -> ProbeResult:
    """Run pre-commit probe: magic check, structure limits, active-content/encryption check, sample, and secret scan."""
    mt_lower = (media_type or "").lower()
    if mt_lower in AUDIO_VIDEO_MEDIA_TYPES:
        head, tail, length, digest = _stream_prefix_and_sha256(fd_or_bytes)
        malware_status = MALWARE_TOO_LARGE_STATUS if length > LARGE_MEDIA_SCANNER_LIMIT_BYTES else MALWARE_SCAN_STATUS
        magic_buf = head if not tail else (head + tail)
        refused = inspect_refused_magic(magic_buf, mt_lower, original_filename=original_filename)
        if refused is not None:
            r_code, r_detail = refused
            return ProbeResult(
                status="refused",
                code=r_code,
                media_type=media_type,
                byte_length=length,
                sha256=digest,
                pages=None,
                dimensions=None,
                word_count=None,
                sample="",
                digestion="none",
                scan=({"check": "type", "result": r_detail}, {"check": "malware", "result": malware_status}),
                detail=r_detail,
            )
        ok_magic, magic_err = verify_magic_bytes(head, mt_lower)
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
                scan=({"check": "type", "result": magic_err or "media_mismatch"}, {"check": "malware", "result": malware_status}),
            )
        try:
            duration_sec, has_audio = probe_audio_video(fd_or_bytes, mt_lower)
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
                scan=({"check": "type", "result": "ok"}, {"check": "structure", "result": "inspection_failed"}, {"check": "malware", "result": malware_status}),
                detail="parser_unavailable" if isinstance(exc, ParserUnavailable) else "ffprobe_failed",
            )
        findings = prescan_text_secrets("", original_filename=original_filename)
        is_video = mt_lower in VIDEO_MEDIA_TYPES
        if has_audio:
            summary = (
                f"Video soundtrack ({duration_sec:.1f}s); transcribed if enabled (no frame analysis)"
                if is_video
                else f"Audio ({duration_sec:.1f}s); transcribed if enabled"
            )
        else:
            summary = f"Video ({duration_sec:.1f}s, no audio stream; no frame analysis)"
        scan = (
            {"check": "type", "result": "ok"},
            {"check": "structure", "result": "ok" if has_audio else "no-audio-stream"},
            {"check": "active-content", "result": "clean"},
            {"check": "encryption", "result": "clean"},
            {"check": "secret-scan (none)", "result": "hit" if findings else ("clean (filename)" if original_filename else "not applicable until transcribed")},
            {"check": "malware", "result": malware_status},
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
                word_count=None,
                sample="",
                digestion="transcription",
                scan=scan,
                secret_findings=findings,
                duration_seconds=duration_sec,
                has_audio=has_audio,
            )
        return ProbeResult(
            status="ok",
            code=None,
            media_type=media_type,
            byte_length=length,
            sha256=digest,
            pages=None,
            dimensions=None,
            word_count=None,
            sample=summary,
            digestion="transcription",
            scan=scan,
            duration_seconds=duration_sec,
            has_audio=has_audio,
        )

    data = _read_input_bytes(fd_or_bytes)
    digest = hashlib.sha256(data).hexdigest()
    length = len(data)

    refused = inspect_refused_magic(data, media_type, original_filename=original_filename)
    if refused is not None:
        r_code, r_detail = refused
        return ProbeResult(
            status="refused",
            code=r_code,
            media_type=media_type,
            byte_length=length,
            sha256=digest,
            pages=None,
            dimensions=None,
            word_count=None,
            sample="",
            digestion="none",
            scan=(
                {"check": "type", "result": r_detail},
                {"check": "malware", "result": MALWARE_SCAN_STATUS},
            ),
            detail=r_detail,
        )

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
        text, _encoding = decode_text_bytes(data)
        findings = prescan_text_secrets(text, original_filename=original_filename)
        preview_source = (
            cap_csv_rows(text, delimiter="\t" if media_type == "text/tab-separated-values" else ",")[0]
            if media_type in CSV_MEDIA_TYPES
            else text
        )
        sample, _ = truncate_utf8(preview_source.strip(), PROBE_SAMPLE_MAX_BYTES)
        words = len(preview_source.split())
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

    if media_type in (DOCX_MEDIA_TYPE, XLSX_MEDIA_TYPE, PPTX_MEDIA_TYPE):
        ooxml_pages: int | None = None
        try:
            if media_type == DOCX_MEDIA_TYPE:
                refusal, full_text, words, _ = _inspect_and_parse_docx(data)
            elif media_type == XLSX_MEDIA_TYPE:
                refusal, full_text, words, _, _ = _inspect_and_parse_xlsx(data)
            else:
                refusal, full_text, ooxml_pages, words, _ = _inspect_and_parse_pptx(data)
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
                pages=ooxml_pages,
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
            pages=ooxml_pages,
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

    so_reason = stored_only_reason(media_type)
    if so_reason is not None:
        if media_type in ("application/zip", "application/x-zip-compressed"):
            zf, bomb_err = _check_zip_bomb(data)
            if zf is not None:
                zf.close()
            if bomb_err is not None:
                return ProbeResult(
                    status="refused",
                    code=bomb_err,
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
                        {"check": "structure", "result": bomb_err},
                        {"check": "malware", "result": MALWARE_SCAN_STATUS},
                    ),
                )
        findings = prescan_text_secrets("", original_filename=original_filename)
        archive_msg = "archive: contents not inspected"
        summary_msg = archive_msg if so_reason == "archive" else f"Stored, not searchable: {so_reason}"
        scan = (
            {"check": "type", "result": f"stored-only:{so_reason}"},
            {"check": "structure", "result": summary_msg},
            {"check": "active-content", "result": "not inspected (archive)" if so_reason == "archive" else "not applicable (stored-only)"},
            {"check": "encryption", "result": "not inspected (stored-only)"},
            {"check": "secret-scan (none)", "result": "hit" if findings else ("clean (filename)" if original_filename else "not applicable (stored-only)")},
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
                word_count=None,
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
            word_count=None,
            sample=summary_msg,
            digestion="none",
            scan=scan,
            detail=f"stored-only:{so_reason}",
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

    mt_lower = (media_type or "").lower()
    if mt_lower in AUDIO_VIDEO_MEDIA_TYPES:
        head, tail, _len, _dig = _stream_prefix_and_sha256(fd_or_bytes)
        if inspect_refused_magic(head if not tail else (head + tail), mt_lower) is not None:
            return Absent("unsupported")
        ok_magic, magic_err = verify_magic_bytes(head, mt_lower)
        if not ok_magic:
            return Absent("parse-error", detail=magic_err)
        return Absent("stored-only", detail="transcription-off")

    data = _read_input_bytes(fd_or_bytes)
    ok_magic, magic_err = verify_magic_bytes(data, media_type)
    if not ok_magic:
        if magic_err == "media_type_unsupported":
            return Absent("unsupported")
        return Absent("parse-error", detail=magic_err)

    if timeout_seconds is not None and (time.monotonic() - started) > timeout_seconds:
        return Absent("timeout")

    if media_type in TEXT_MEDIA_TYPES:
        text, encoding = decode_text_bytes(data)
        row_capped = False
        if media_type in CSV_MEDIA_TYPES:
            delim = "\t" if media_type == "text/tab-separated-values" else ","
            text, row_capped = cap_csv_rows(text, delimiter=delim)
        text = text.strip()
        if not text:
            return Absent("empty-result")
        clipped, was_truncated = truncate_utf8(text, max_bytes)
        return Derived(
            text=clipped,
            pages=None,
            word_count=len(clipped.split()),
            enriched_by=f"{encoding}-passthrough@1.0",
            truncated=bool(was_truncated or row_capped),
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

    if media_type in (DOCX_MEDIA_TYPE, XLSX_MEDIA_TYPE, PPTX_MEDIA_TYPE):
        ooxml_pages: int | None = None
        ooxml_truncated = False
        if media_type == DOCX_MEDIA_TYPE:
            refusal, text, words, enriched = _inspect_and_parse_docx(data)
        elif media_type == XLSX_MEDIA_TYPE:
            refusal, text, words, enriched, ooxml_truncated = _inspect_and_parse_xlsx(data)
        else:
            refusal, text, ooxml_pages, words, enriched = _inspect_and_parse_pptx(data)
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
            pages=ooxml_pages,
            word_count=len(clipped.split()) if was_truncated else words,
            enriched_by=enriched,
            truncated=bool(was_truncated or ooxml_truncated),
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
        if media_type in ("image/gif", "image/tiff"):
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

    so_reason = stored_only_reason(media_type)
    if so_reason is not None:
        return Absent("stored-only", detail=so_reason)

    return Absent("unsupported")


PNG_EXTRACT_MAX_PAGES: int = 32
PNG_EXTRACT_DEFAULT_PAGES: int = 8
PNG_EXTRACT_MAX_TOTAL_BYTES: int = 10 * 1024 * 1024


@dataclass(frozen=True)
class ExtractedPngPages:
    """Sanitized EXIF-stripped PNG images extracted inside the networkless digester sandbox (E1516)."""

    pages: int
    pngs: tuple[bytes, ...]
    truncated: bool = False


def extract_sanitized_pngs(
    fd_or_bytes: int | bytes | pathlib.Path,
    media_type: str,
    *,
    max_pages: int = PNG_EXTRACT_DEFAULT_PAGES,
    max_total_bytes: int = PNG_EXTRACT_MAX_TOTAL_BYTES,
    only_blank_text: bool = True,
) -> ExtractedPngPages | Absent:
    """Validate and re-encode untrusted images or PDF pages into clean EXIF-stripped PNGs (networkless)."""
    if type(max_pages) is not int or max_pages < 1 or max_pages > PNG_EXTRACT_MAX_PAGES:
        raise ValueError("max_pages out of bounds")
    mt = (media_type or "").split(";")[0].strip().lower()
    if mt not in IMAGE_MEDIA_TYPES and mt != "application/pdf":
        return Absent("unsupported")

    data = _read_input_bytes(fd_or_bytes)
    if len(data) > PARSE_MAX_BYTES:
        return Absent("structure-limit")
    ok_magic, _detected = verify_magic_bytes(data, mt)
    if not ok_magic:
        return Absent("parse-error")

    if mt in IMAGE_MEDIA_TYPES:
        try:
            width, height = _parse_image_dimensions_from_header(data, mt)
        except (ValueError, OSError):
            return Absent("parse-error")
        if width <= 0 or height <= 0 or (width * height) > IMAGE_MAX_PIXELS:
            return Absent("structure-limit")
        try:
            from PIL import Image

            Image.MAX_IMAGE_PIXELS = IMAGE_MAX_PIXELS
            with Image.open(io.BytesIO(data)) as im:
                im.seek(0)
                mode = "RGBA" if ("A" in im.getbands() or "transparency" in im.info) else "RGB"
                clean_im = im.convert(mode)
                out_buf = io.BytesIO()
                clean_im.save(out_buf, format="PNG")
                png_bytes = out_buf.getvalue()
        except ImportError as exc:
            raise ParserUnavailable("pillow") from exc
        except (ValueError, OSError):
            return Absent("parse-error")
        if len(png_bytes) > max_total_bytes:
            return Absent("structure-limit")
        return ExtractedPngPages(pages=1, pngs=(png_bytes,), truncated=False)

    # application/pdf
    try:
        import pypdfium2 as pdfium  # type: ignore[import-untyped]
    except ImportError as exc:
        raise ParserUnavailable("pypdfium2") from exc

    doc = pdfium.PdfDocument(data)
    try:
        n_pages = len(doc)
        if n_pages == 0:
            return Absent("parse-error")
        if n_pages > PDF_MAX_PAGES:
            return Absent("structure-limit")
        pngs: list[bytes] = []
        total = 0
        truncated = n_pages > max_pages
        limit = min(n_pages, max_pages)
        for idx in range(limit):
            page = doc[idx]
            try:
                if only_blank_text:
                    tp = page.get_textpage()
                    try:
                        txt_layer = (tp.get_text_range() or "").strip()
                    finally:
                        tp.close()
                    if txt_layer:
                        continue
                bitmap = page.render(scale=2.0)
                pil_img = bitmap.to_pil()
                buf = io.BytesIO()
                pil_img.save(buf, format="PNG")
                png_bytes = buf.getvalue()
                if total + len(png_bytes) > max_total_bytes:
                    truncated = True
                    break
                pngs.append(png_bytes)
                total += len(png_bytes)
            finally:
                page.close()
        if not pngs:
            return Absent("empty-result")
        return ExtractedPngPages(pages=n_pages, pngs=tuple(pngs), truncated=truncated)
    finally:
        doc.close()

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
    except OcrFailed:
        return Absent("parse-error", detail="ocr_failed")
    except Exception:
        return Absent("parse-error")
