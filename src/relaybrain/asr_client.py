"""ASR transcription client (local speaches or configured external OpenAI-compatible API) and UTC daily quota tracker.

What this module is, and is not:
- It runs ONLY inside the trusted ingest worker (`relaybrain-pg-ingest`), never inside the networkless digester sandbox.
- It accepts ONLY plain validated PCM samples (16 kHz mono signed 16-bit LE) wrapped into a clean in-memory RIFF/WAVE
  container via `parsers.pcm_to_wav`. Raw untrusted audio/video containers never reach the ASR service (design §6.3).
- External providers require explicit `https://`, an `egressRule`, and a resolved `secretRef` (design E1259); redirects
  are never followed, and resolved bearer tokens never appear in exceptions, attributes, or logs.
"""
from __future__ import annotations

import datetime
import http.client
import ipaddress
import json
import math
import ssl
import urllib.parse
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import parsers

ASR_RESPONSE_BYTES_MAX: int = 4 * 1024 * 1024
ASR_DEFAULT_TIMEOUT_SECONDS: float = 120.0
ASR_DEFAULT_LOCAL_MODEL: str = "faster-whisper-small"


class AsrError(RuntimeError):
    """Base failure raised by the ASR adapter without forwarding raw provider payloads or credentials."""

    reason: str = "asr-error"

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or self.reason)


class AsrUnavailableError(AsrError):
    reason = "asr-unavailable"


class AsrCredentialError(AsrError):
    reason = "asr-credential-unavailable"


class AsrTlsError(AsrError):
    reason = "asr-tls-refused"


class AsrTimeoutError(AsrError):
    reason = "asr-timeout"


@dataclass(frozen=True, repr=False)
class AsrConfig:
    provider: str  # "local" | "external"
    endpoint: str
    model: str | None = None
    provider_name: str | None = None
    egress_rule: str | None = None
    secret_ref: str | None = None
    ca_file: str | None = None
    timeout_seconds: float = ASR_DEFAULT_TIMEOUT_SECONDS


def _is_local_host(hostname: str) -> bool:
    host = hostname.strip().lower().strip("[]")
    if host in ("localhost", "speaches", "relaybrain-speaches"):
        return True
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_loopback or addr.is_private
    except ValueError:
        return "." not in host


def build_transcription_url(endpoint: str, *, provider: str) -> tuple[str, str, int, str]:
    """Validate ASR endpoint URL and return (scheme, host, port, request_path)."""
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise AsrUnavailableError("asr_endpoint_missing")
    u = urllib.parse.urlsplit(endpoint.strip())
    if u.username is not None or u.password is not None or u.query or u.fragment or not u.hostname:
        raise AsrUnavailableError("asr_endpoint_invalid")
    if provider == "external":
        if u.scheme != "https":
            raise AsrUnavailableError("external_asr_requires_https")
    elif provider == "local":
        if u.scheme not in ("http", "https"):
            raise AsrUnavailableError("local_asr_invalid_scheme")
        if u.scheme == "http" and not _is_local_host(u.hostname):
            raise AsrUnavailableError("plain_http_restricted_to_local_asr")
    else:
        raise AsrUnavailableError("unsupported_asr_provider")
    port = u.port if u.port is not None else (443 if u.scheme == "https" else 80)
    base_path = (u.path or "").rstrip("/")
    if base_path.endswith("/v1/audio/transcriptions") or base_path.endswith("/audio/transcriptions"):
        req_path = base_path
    elif base_path.endswith("/v1"):
        req_path = f"{base_path}/audio/transcriptions"
    else:
        req_path = f"{base_path}/v1/audio/transcriptions" if base_path else "/v1/audio/transcriptions"
    return (u.scheme, u.hostname, int(port), req_path)


def _encode_multipart_wav(
    wav_bytes: bytes,
    *,
    model: str,
    filename: str = "segment.wav",
    language: str | None = None,
) -> tuple[bytes, str]:
    boundary = f"rb-asr-{uuid.uuid4().hex}"
    parts: list[bytes] = []

    def _add_field(name: str, value: str) -> None:
        parts.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                f"{value}\r\n"
            ).encode("utf-8")
        )

    _add_field("model", model)
    _add_field("response_format", "json")
    if language:
        _add_field("language", language)

    safe_name = filename.replace('"', "").replace("\r", "").replace("\n", "") or "segment.wav"
    parts.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
            f"Content-Type: audio/wav\r\n\r\n"
        ).encode("utf-8")
        + wav_bytes
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return (b"".join(parts), f"multipart/form-data; boundary={boundary}")


class OpenAiAsrClient:
    """OpenAI `/v1/audio/transcriptions` multipart WAV client for local speaches or approved external ASR."""

    def __init__(
        self,
        config: AsrConfig,
        *,
        resolve_secret: Callable[[str], str] | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if config.provider == "external":
            if not config.egress_rule or not config.secret_ref:
                raise AsrUnavailableError("external_asr_requires_egress_and_secret_ref")
            if resolve_secret is None:
                raise AsrCredentialError("external_asr_secret_resolver_missing")
        self.config = config
        self._resolve_secret = resolve_secret
        self._scheme, self._host, self._port, self._path = build_transcription_url(
            config.endpoint, provider=config.provider
        )
        if ssl_context is not None:
            self._ssl_context = ssl_context
        elif self._scheme == "https":
            ctx = ssl.create_default_context(cafile=config.ca_file if config.ca_file else None)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self._ssl_context = ctx
        else:
            self._ssl_context = None

    def transcribe_pcm(
        self,
        pcm: bytes,
        *,
        sample_rate: int = parsers.AUDIO_SAMPLE_RATE,
        channels: int = parsers.AUDIO_CHANNELS,
        sample_width_bytes: int = parsers.AUDIO_SAMPLE_WIDTH_BYTES,
        language: str | None = None,
    ) -> str:
        """Wrap validated PCM in an in-memory WAV and send it to `/v1/audio/transcriptions`."""
        wav_bytes = parsers.pcm_to_wav(
            pcm,
            sample_rate=sample_rate,
            channels=channels,
            sample_width_bytes=sample_width_bytes,
        )
        return self.transcribe_wav(wav_bytes, language=language)

    def transcribe_wav(self, wav_bytes: bytes, *, language: str | None = None) -> str:
        """Send an in-memory WAV payload to the configured OpenAI-compatible ASR endpoint."""
        model = (self.config.model or ASR_DEFAULT_LOCAL_MODEL).strip() or ASR_DEFAULT_LOCAL_MODEL
        body, content_type = _encode_multipart_wav(wav_bytes, model=model, language=language)
        headers: dict[str, str] = {
            "Content-Type": content_type,
            "Accept": "application/json",
        }
        if self.config.secret_ref:
            if self._resolve_secret is None:
                raise AsrCredentialError("asr_secret_resolver_missing")
            token = self._resolve_secret(self.config.secret_ref)
            if not isinstance(token, str) or not token.strip():
                raise AsrCredentialError("asr_secret_empty")
            headers["Authorization"] = f"Bearer {token.strip()}"

        conn: http.client.HTTPConnection
        if self._scheme == "https":
            conn = http.client.HTTPSConnection(
                self._host,
                self._port,
                timeout=self.config.timeout_seconds,
                context=self._ssl_context,
            )
        else:
            conn = http.client.HTTPConnection(
                self._host,
                self._port,
                timeout=self.config.timeout_seconds,
            )
        try:
            conn.request("POST", self._path, body=body, headers=headers)
            resp = conn.getresponse()
            if 300 <= resp.status < 400:
                raise AsrUnavailableError("asr_redirect_refused")
            raw = resp.read(ASR_RESPONSE_BYTES_MAX + 1)
            if len(raw) > ASR_RESPONSE_BYTES_MAX:
                raise AsrError("asr_response_too_large")
            if resp.status < 200 or resp.status >= 300:
                raise AsrUnavailableError(f"asr_http_{resp.status}")
        except ssl.SSLError as exc:
            raise AsrTlsError("asr_tls_refused") from exc
        except TimeoutError as exc:
            raise AsrTimeoutError("asr_timeout") from exc
        except OSError as exc:
            raise AsrUnavailableError("asr_connection_failed") from exc
        finally:
            headers.clear()
            conn.close()

        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise AsrError("asr_invalid_json") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("text"), str):
            raise AsrError("asr_missing_text")
        text = payload["text"]
        if "\x00" in text:
            raise AsrError("asr_nul_in_text")
        return text


class TranscriptionQuotaTracker:
    """UTC-day audio minute consumption tracker backed by StateFile when persistent or dict in tests."""

    def __init__(self, state_file=None) -> None:
        self.state_file = state_file
        self._memory_state: dict[str, str] = {}

    @staticmethod
    def _day_key(now: datetime.datetime | None = None) -> str:
        dt = now if now is not None else datetime.datetime.now(datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d")

    def _read_map(self) -> dict[str, str]:
        if self.state_file is None:
            return dict(self._memory_state)
        raw = self.state_file.read()
        return {k: str(v) for k, v in raw.items() if isinstance(k, str) and v is not None}

    def _write_map(self, data: dict[str, str]) -> None:
        # Keep only the most recent 7 UTC-day keys to keep the atomic StateFile tiny.
        keys = sorted(k for k in data if len(k) == 10 and k[4] == "-" and k[7] == "-")[-7:]
        trimmed = {k: data[k] for k in keys}
        if self.state_file is None:
            self._memory_state = trimmed
        else:
            self.state_file.write(trimmed)

    def used_seconds(self, *, now: datetime.datetime | None = None) -> float:
        key = self._day_key(now)
        val = self._read_map().get(key)
        if val is None:
            return 0.0
        try:
            parsed = float(val)
            return parsed if math.isfinite(parsed) and parsed >= 0.0 else 0.0
        except ValueError:
            return 0.0

    def remaining_seconds(self, *, max_minutes_per_day: int, now: datetime.datetime | None = None) -> float:
        limit = max(0.0, float(max_minutes_per_day) * 60.0)
        return max(0.0, limit - self.used_seconds(now=now))

    def record_seconds(self, seconds: float, *, now: datetime.datetime | None = None) -> float:
        if not math.isfinite(seconds) or seconds <= 0.0:
            return self.used_seconds(now=now)
        key = self._day_key(now)
        state = self._read_map()
        current = 0.0
        if key in state:
            try:
                current = max(0.0, float(state[key]))
            except ValueError:
                current = 0.0
        updated = current + float(seconds)
        state[key] = f"{updated:.6f}"
        self._write_map(state)
        return updated
