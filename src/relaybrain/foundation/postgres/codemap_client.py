"""Guardian -> codemap-service UDS client (Q2=A: <= 5s HMAC-SHA256 scope token over 0750/0660 UDS)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import time
from typing import Any, Callable


CODEMAP_HMAC_SECRET_RE = re.compile(r"^[A-Za-z0-9_-]{43}\n?$")
MIN_HMAC_SECRET_BYTES = 32
_MAX_SECRET_FILE_BYTES = 128
MAX_UDS_RESPONSE_BYTES = 2 * 1024 * 1024


class CodemapClientError(RuntimeError):
    """Raised when codemap-service returns an application error or protocol error."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class CodemapUnavailableError(CodemapClientError):
    """Raised when codemap-service UDS socket is unreachable, invalid, or times out."""

    def __init__(self, message: str = "codemap-service unavailable") -> None:
        super().__init__(503, "CODEMAP_UNAVAILABLE", message)


class CodemapSecretInvalidError(CodemapClientError):
    """Raised when codemap HMAC secret file is missing, wrong mode, or malformed."""

    def __init__(self, path_label: str) -> None:
        super().__init__(503, "CODEMAP_SECRET_INVALID", f"invalid codemap HMAC secret at {path_label}")
        self.path_label = path_label


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def parse_codemap_hmac_secret(raw: str | bytes, *, source: str = "<memory>") -> bytes:
    """Validate 43-char base64url (optional trailing LF) -> exact 32-byte key (V-13 Delta v2)."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise CodemapSecretInvalidError(source) from None
    elif isinstance(raw, str):
        text = raw
    else:
        raise CodemapSecretInvalidError(source)

    if not CODEMAP_HMAC_SECRET_RE.fullmatch(text):
        raise CodemapSecretInvalidError(source)

    token = text[:-1] if text.endswith("\n") else text
    try:
        decoded = base64.urlsafe_b64decode((token + "=").encode("ascii"))
    except Exception:
        raise CodemapSecretInvalidError(source) from None
    if len(decoded) != MIN_HMAC_SECRET_BYTES:
        raise CodemapSecretInvalidError(source)
    return decoded


def load_codemap_hmac_secret(path: str | Path | None, *, enforce_mode: bool = True) -> bytes:
    """Load Guardian HMAC secret via O_NOFOLLOW + regular file + strict 0400/0600 mode checks."""
    raw_path = os.fspath(path) if path is not None else ""
    if not raw_path:
        raise CodemapSecretInvalidError("<unset>")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(raw_path, flags)
    except OSError:
        raise CodemapSecretInvalidError(raw_path) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CodemapSecretInvalidError(raw_path)
        if enforce_mode and (st.st_mode & 0o077) != 0:
            raise CodemapSecretInvalidError(raw_path)
        if st.st_size <= 0 or st.st_size > _MAX_SECRET_FILE_BYTES:
            raise CodemapSecretInvalidError(raw_path)
        data = os.read(fd, _MAX_SECRET_FILE_BYTES + 1)
    except CodemapSecretInvalidError:
        raise
    except OSError:
        raise CodemapSecretInvalidError(raw_path) from None
    finally:
        os.close(fd)
    return parse_codemap_hmac_secret(data, source=raw_path)


def sign_guardian_scope_token(
    *,
    secret: bytes,
    deployment_id: str,
    authorized_compartment_ids: tuple[str, ...],
    decision_id: str,
    ttl_seconds: int = 5,
    now: int | None = None,
    route: str | None = None,
    repository_id: str | None = None,
) -> str:
    """Mint a <= 5s HMAC-SHA256 Guardian scope token for codemap-service."""
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < MIN_HMAC_SECRET_BYTES:
        raise ValueError("guardian hmac secret must be at least 32 bytes")
    if not isinstance(deployment_id, str) or not deployment_id:
        raise ValueError("deployment_id is required")
    if not (1 <= ttl_seconds <= 5):
        raise ValueError("guardian scope token ttl_seconds must be in 1..5")
    issued = int(time.time()) if now is None else int(now)
    payload: dict[str, object] = {
        "deployment_id": deployment_id,
        "authorized_compartment_ids": list(authorized_compartment_ids),
        "decision_id": decision_id,
        "iat": issued,
        "exp": issued + ttl_seconds,
    }
    if route is not None:
        payload["route"] = route
    if repository_id is not None:
        payload["repository_id"] = repository_id
    body = _b64u_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = _b64u_encode(hmac.new(bytes(secret), body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{sig}"


class CodemapUdsClient:
    """Unix Domain Socket client for Guardian -> codemap-service (/run/relaybrain-codemap/codemap-guardian.sock)."""

    def __init__(
        self,
        *,
        socket_path: str = "/run/relaybrain-codemap/codemap-guardian.sock",
        deployment_id: str,
        hmac_secret: bytes,
        timeout_seconds: float = 5.0,
        expected_supervisor_uid: int | None = None,
        max_response_bytes: int = MAX_UDS_RESPONSE_BYTES,
        transport_fn: Callable[[str, dict[str, str], dict[str, Any]], tuple[int, dict[str, Any]]] | None = None,
    ) -> None:
        if not isinstance(deployment_id, str) or not deployment_id:
            raise ValueError("deployment_id is required")
        if not isinstance(hmac_secret, (bytes, bytearray)) or len(hmac_secret) < MIN_HMAC_SECRET_BYTES:
            raise ValueError("hmac_secret must be at least 32 bytes")
        self.socket_path = socket_path
        self.deployment_id = deployment_id
        self.hmac_secret = bytes(hmac_secret)
        self.timeout_seconds = float(timeout_seconds)
        self.expected_supervisor_uid = expected_supervisor_uid
        self.max_response_bytes = int(max_response_bytes)
        self._transport_fn = transport_fn

    def call(
        self,
        path: str,
        body: dict[str, Any],
        *,
        authorized_compartment_ids: tuple[str, ...],
        decision_id: str,
        ttl_seconds: int = 5,
        route: str | None = None,
        repository_id: str | None = None,
    ) -> dict[str, Any]:
        token = sign_guardian_scope_token(
            secret=self.hmac_secret,
            deployment_id=self.deployment_id,
            authorized_compartment_ids=tuple(authorized_compartment_ids),
            decision_id=decision_id,
            ttl_seconds=ttl_seconds,
            route=path if route is None else route,
            repository_id=repository_id,
        )
        headers = {"x-guardian-scope-token": token}
        if self._transport_fn is not None:
            status, payload = self._transport_fn(path, headers, body)
        else:
            status, payload = self._uds_roundtrip(path, headers, body)
        if status >= 400:
            code = str(payload.get("error") or "CODEMAP_ERROR")
            msg = str(payload.get("message") or f"codemap-service returned {status}")
            raise CodemapClientError(status, code, msg)
        return payload

    def _uds_roundtrip(self, path: str, headers: dict[str, str], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if not hasattr(socket, "AF_UNIX"):
            raise CodemapUnavailableError("AF_UNIX not supported on this platform")
        try:
            st = os.lstat(self.socket_path)
        except OSError as exc:
            raise CodemapUnavailableError(f"codemap-service UDS path missing: {exc}") from exc
        if not stat.S_ISSOCK(st.st_mode):
            raise CodemapUnavailableError("codemap-service UDS path is not a socket")

        req_bytes = json.dumps({"path": path, "headers": headers, "body": body}, separators=(",", ":")).encode("utf-8") + b"\n"
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout_seconds)
        try:
            sock.connect(self.socket_path)
            if self.expected_supervisor_uid is not None and hasattr(socket, "SO_PEERCRED"):
                ucred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                _pid, peer_uid, _gid = struct.unpack("3i", ucred)
                if peer_uid != int(self.expected_supervisor_uid):
                    raise CodemapUnavailableError("codemap-service UDS peer uid mismatch")
            sock.sendall(req_bytes)
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > self.max_response_bytes:
                    raise CodemapUnavailableError("codemap-service UDS response exceeded maximum size")
                chunks.append(chunk)
                if b"\n" in chunk:
                    break
            raw = b"".join(chunks).split(b"\n", 1)[0]
            if not raw:
                raise CodemapUnavailableError("empty response from codemap-service")
            doc = json.loads(raw.decode("utf-8"))
            if not isinstance(doc, dict):
                raise CodemapUnavailableError("invalid UDS envelope from codemap-service")
            return int(doc.get("status", 500)), dict(doc.get("body") or {})
        except CodemapUnavailableError:
            raise
        except (OSError, ValueError, TypeError) as exc:
            raise CodemapUnavailableError(f"codemap-service UDS dial failed: {exc}") from exc
        finally:
            sock.close()
