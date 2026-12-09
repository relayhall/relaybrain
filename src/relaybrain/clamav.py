"""Optional ClamAV malware scanner client over local AF_UNIX socket (E1261, §7).

Off by default. Connects only to a configured Unix domain socket, verifies peer uid
via SO_PEERCRED, and transfers a single O_RDONLY | O_NOFOLLOW file descriptor via
SCM_RIGHTS (`zFILDES\0`). Uses standard library only (never links GPL code).
"""
from __future__ import annotations

import array
import dataclasses
import datetime
import fcntl
import os
import re
import socket
import stat
import struct
from pathlib import Path
from typing import Literal

DEFAULT_STREAM_MAX_BYTES = 26_214_400  # ClamAV clamd.conf default StreamMaxLength (25 MiB)
MIN_STREAM_MAX_BYTES = 1024
MAX_STREAM_MAX_BYTES = 268_435_456  # 256 MiB ceiling
DEFAULT_TIMEOUT_SECONDS = 30.0
MIN_TIMEOUT_SECONDS = 0.5
MAX_TIMEOUT_SECONDS = 120.0
_MAX_REPLY_BYTES = 4096
_CLAMAV_UID_MAX = (1 << 31) - 1
_ALLOWED_CONFIG_KEYS = frozenset({"enabled", "socket", "uid", "stream_max_bytes", "timeout_seconds"})
_SAFE_SIG_CHAR = re.compile(r"[^A-Za-z0-9._:/+-]")
_SAFE_DATE_CHAR = re.compile(r"[^A-Za-z0-9.: -]")


class ClamAvUnavailable(RuntimeError):
    """Scanner is unreachable, untrusted (SO_PEERCRED mismatch), timed out, or malformed."""


class ClamAvHit(RuntimeError):
    """Scanner reported malware (`FOUND`)."""

    def __init__(self, signature: str) -> None:
        clean = _sanitize_signature(signature)
        super().__init__(clean)
        self.signature = clean


@dataclasses.dataclass(frozen=True)
class ClamAvConfig:
    enabled: bool = False
    socket: str | None = None
    uid: int | None = None
    stream_max_bytes: int = DEFAULT_STREAM_MAX_BYTES
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS


@dataclasses.dataclass(frozen=True)
class ClamAvVerdict:
    status: Literal["clean", "too_large"]
    scan_result: str
    signature_date: str | None = None


def _sanitize_signature(value: str) -> str:
    cleaned = _SAFE_SIG_CHAR.sub("_", str(value or "").strip())[:128].strip("_")
    return cleaned or "unknown"


def _parse_signature_date(version_line: str) -> str:
    """Parse `ClamAV <ver>/<db_rev>/<db_date>` into YYYY-MM-DD (or sanitized date text)."""
    parts = [p.strip() for p in version_line.split("/")]
    if len(parts) < 3 or not parts[0].startswith("ClamAV ") or not parts[2]:
        raise ClamAvUnavailable("malformed clamd VERSION response")
    raw_date = parts[2]
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw_date):
        return raw_date
    for fmt in (
        "%a %b %d %H:%M:%S %Y",
        "%a %b  %d %H:%M:%S %Y",
        "%Y-%m-%d %H:%M:%S",
        "%d %b %Y",
    ):
        try:
            normalized = " ".join(raw_date.split())
            dt = datetime.datetime.strptime(normalized, fmt)
            return dt.strftime("%Y-%m-%d")
        except ValueError:
            continue
    safe = _SAFE_DATE_CHAR.sub("", raw_date).strip()[:64]
    if not safe:
        raise ClamAvUnavailable("unparseable clamd signature date")
    return safe


def parse_clamav_config(raw: object) -> ClamAvConfig:
    """Validate optional `clamav` config block. Raises ValueError on invalid fields."""
    if raw is None:
        return ClamAvConfig()
    if not isinstance(raw, dict):
        raise ValueError("invalid governor clamav settings")
    unknown = set(raw) - _ALLOWED_CONFIG_KEYS
    if unknown:
        raise ValueError("invalid governor clamav settings")
    enabled = raw.get("enabled", False)
    if type(enabled) is not bool:
        raise ValueError("invalid clamav.enabled")
    sock = raw.get("socket")
    if sock is not None:
        if not isinstance(sock, str) or not sock.startswith("/") or len(sock) > 512 or "\x00" in sock:
            raise ValueError("invalid clamav.socket")
    uid = raw.get("uid")
    if uid is not None:
        if type(uid) is not int or not (0 <= uid <= _CLAMAV_UID_MAX):
            raise ValueError("invalid clamav.uid")
    stream_max = raw.get("stream_max_bytes", DEFAULT_STREAM_MAX_BYTES)
    if type(stream_max) is not int or not (MIN_STREAM_MAX_BYTES <= stream_max <= MAX_STREAM_MAX_BYTES):
        raise ValueError("invalid clamav.stream_max_bytes")
    timeout_s = raw.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        raise ValueError("invalid clamav.timeout_seconds")
    timeout_f = float(timeout_s)
    if not (MIN_TIMEOUT_SECONDS <= timeout_f <= MAX_TIMEOUT_SECONDS):
        raise ValueError("invalid clamav.timeout_seconds")
    if enabled:
        if not sock:
            raise ValueError("clamav.socket required when enabled")
        if uid is None:
            raise ValueError("clamav.uid required when enabled")
    return ClamAvConfig(
        enabled=enabled,
        socket=sock,
        uid=uid,
        stream_max_bytes=stream_max,
        timeout_seconds=timeout_f,
    )


def _peer_uid(sock: socket.socket) -> int:
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)[1]


class ClamAvClient:
    """Local AF_UNIX clamd client using `zFILDES\0` + `SCM_RIGHTS` FD passing."""

    def __init__(
        self,
        socket_path: str | Path,
        *,
        expected_uid: int | None = None,
        stream_max_bytes: int = DEFAULT_STREAM_MAX_BYTES,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        sp = str(socket_path)
        if not sp.startswith("/") or "\x00" in sp:
            raise ValueError("invalid clamav socket path")
        if expected_uid is not None and (type(expected_uid) is not int or not (0 <= expected_uid <= _CLAMAV_UID_MAX)):
            raise ValueError("invalid clamav expected_uid")
        if type(stream_max_bytes) is not int or not (MIN_STREAM_MAX_BYTES <= stream_max_bytes <= MAX_STREAM_MAX_BYTES):
            raise ValueError("invalid clamav stream_max_bytes")
        timeout_f = float(timeout_seconds)
        if not (MIN_TIMEOUT_SECONDS <= timeout_f <= MAX_TIMEOUT_SECONDS):
            raise ValueError("invalid clamav timeout_seconds")
        self.socket_path = sp
        self.expected_uid = expected_uid
        self.stream_max_bytes = stream_max_bytes
        self.timeout_seconds = timeout_f

    def _connect(self) -> socket.socket:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout_seconds)
            sock.connect(self.socket_path)
            if self.expected_uid is not None:
                uid = _peer_uid(sock)
                if uid != self.expected_uid:
                    raise ClamAvUnavailable(f"clamd peer uid mismatch: got {uid}, expected {self.expected_uid}")
            return sock
        except ClamAvUnavailable:
            sock.close()
            raise
        except OSError as exc:
            sock.close()
            raise ClamAvUnavailable(f"clamd connect failed: {type(exc).__name__}") from None

    @staticmethod
    def _recv_nul_reply(sock: socket.socket) -> str:
        buf = bytearray()
        while len(buf) < _MAX_REPLY_BYTES:
            chunk = sock.recv(_MAX_REPLY_BYTES - len(buf))
            if not chunk:
                break
            nul = chunk.find(b"\x00")
            if nul != -1:
                buf.extend(chunk[:nul])
                return bytes(buf).decode("utf-8", errors="replace").strip()
            buf.extend(chunk)
        if buf and len(buf) < _MAX_REPLY_BYTES:
            # Tolerate newline-only replies without stray trailing bytes? Require NUL or newline end cleanly.
            text = bytes(buf).decode("utf-8", errors="replace").strip()
            if text:
                return text
        raise ClamAvUnavailable("clamd empty or oversized reply")

    def version_date(self) -> str:
        try:
            with self._connect() as sock:
                sock.sendall(b"zVERSION\x00")
                reply = self._recv_nul_reply(sock)
        except ClamAvUnavailable:
            raise
        except OSError as exc:
            raise ClamAvUnavailable(f"clamd VERSION failed: {type(exc).__name__}") from None
        return _parse_signature_date(reply)

    def _exceeds_stream_limit(self, size: int | None) -> bool:
        return size is not None and int(size) > self.stream_max_bytes

    def scan_path(self, path: str | Path, *, byte_length: int | None = None) -> ClamAvVerdict:
        if self._exceeds_stream_limit(byte_length):
            return ClamAvVerdict(status="too_large", scan_result="not scanned: too large")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(str(path), flags)
        except OSError as exc:
            raise ClamAvUnavailable(f"cannot open staged file read-only: {type(exc).__name__}") from None
        try:
            st = os.fstat(fd)
            fl = fcntl.fcntl(fd, fcntl.F_GETFL)
            if not stat.S_ISREG(st.st_mode) or (fl & os.O_ACCMODE) != os.O_RDONLY:
                raise ClamAvUnavailable("staged descriptor is not a read-only regular file")
            if self._exceeds_stream_limit(st.st_size):
                return ClamAvVerdict(status="too_large", scan_result="not scanned: too large")
            try:
                with self._connect() as sock:
                    sock.sendall(b"zFILDES\x00")
                    fds = array.array("i", [fd])
                    sock.sendmsg([b"\x00"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds)])
                    reply = self._recv_nul_reply(sock)
            except ClamAvUnavailable:
                raise
            except OSError as exc:
                raise ClamAvUnavailable(f"clamd FILDES failed: {type(exc).__name__}") from None
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

        return self._interpret_scan_reply(reply)

    def _interpret_scan_reply(self, reply: str) -> ClamAvVerdict:
        lower = reply.lower()
        if "size limit exceeded" in lower or "heuristics.limits.exceeded" in lower:
            return ClamAvVerdict(status="too_large", scan_result="not scanned: too large")
        if reply.endswith(": OK") or reply == "OK":
            sig_date = self.version_date()
            return ClamAvVerdict(
                status="clean",
                scan_result=f"clean (signatures of {sig_date})",
                signature_date=sig_date,
            )
        match = re.match(r"^[^:]+:\s+(.+?)\s+FOUND$", reply)
        if match:
            raise ClamAvHit(match.group(1))
        raise ClamAvUnavailable(f"unexpected clamd reply: {reply[:96]}")
