"""Universal config-driven OCR and Vision/Image-Analytics HTTP(S) client (E1516, card 7ccea40c).

Security invariants (matching asr_client.py):
- Runs ONLY inside the trusted ingest worker (`relaybrain-pg-ingest`), never inside the `--network none` digester.
- Accepts ONLY clean PNG bytes re-encoded inside the networkless digester sandbox (`extract_images`), never raw
  untrusted PDF/TIFF/JPEG/GIF containers.
- External providers require explicit `https://`, an `egressRule`, and a resolved `secretRef` (never inline secrets);
  HTTP 3xx redirects are refused, TLS >= 1.2 is enforced, and resolved bearer tokens never appear in logs/exceptions.
"""
from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import ssl
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

from .foundation import egress
from .foundation.postgres.protocols import EgressRefused

OCR_VISION_RESPONSE_BYTES_MAX: int = 4 * 1024 * 1024
OCR_VISION_DEFAULT_TIMEOUT_SECONDS: float = 120.0
OCR_VISION_DEFAULT_MAX_TOKENS: int = 512
PNG_MAGIC: bytes = b"\x89PNG\r\n\x1a\n"

DEFAULT_OCR_PROMPT: str = (
    "Transcribe all visible text in this image accurately and verbatim. "
    "Preserve reading order and line breaks. Output only the extracted text, with no commentary."
)
DEFAULT_VISION_PROMPT: str = (
    "Describe the visual contents of this image concisely and factually for search indexing: "
    "identify objects, diagrams, UI elements, scenes, charts, and key visual relationships. "
    "Do not invent details not visible in the image."
)


class OcrVisionError(RuntimeError):
    """Base failure raised by the OCR/Vision client without forwarding raw provider payloads or secrets."""

    reason: str = "ocr-vision-error"

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or self.reason)


class OcrVisionUnavailableError(OcrVisionError):
    reason = "ocr-vision-unavailable"


class OcrVisionCredentialError(OcrVisionError):
    reason = "ocr-vision-credential-unavailable"


class OcrVisionTlsError(OcrVisionError):
    reason = "ocr-vision-tls-refused"


class OcrVisionTimeoutError(OcrVisionError):
    reason = "ocr-vision-timeout"


class OcrVisionEgressRefused(OcrVisionUnavailableError, EgressRefused):
    reason = "ocr-vision-egress-refused"


@dataclass(frozen=True, repr=False)
class OcrVisionConfig:
    provider: str  # "local" | "external"
    endpoint: str
    model: str
    mode: str = "openai-vision"  # "openai-vision" | "ocr-json"
    egress_rule: str | None = None
    secret_ref: str | None = None
    ca_file: str | None = None
    timeout_seconds: float = OCR_VISION_DEFAULT_TIMEOUT_SECONDS
    max_tokens: int = OCR_VISION_DEFAULT_MAX_TOKENS
    prompt: str | None = None
    egress_policy: str = "explicit-approved"
    activation: str = "fixture"


_PRIVATE_LAN_NETS = (
    ipaddress.IPv4Network((10 << 24, 8)),
    ipaddress.IPv4Network(((172 << 24) | (16 << 16), 12)),
    ipaddress.IPv4Network(((192 << 24) | (168 << 16), 16)),
    ipaddress.ip_network("fc00::/7"),
)


def _is_local_host(hostname: str) -> bool:
    host = hostname.strip().lower().strip("[]")
    if host in ("localhost", "vlm", "ocr", "litellm", "relaybrain-vlm", "relaybrain-ocr"):
        return True
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_loopback or any(addr in net for net in _PRIVATE_LAN_NETS)
    except ValueError:
        return "." not in host


def build_service_url(endpoint: str, *, provider: str, mode: str) -> tuple[str, str, int, str]:
    """Validate OCR/Vision endpoint URL and return (scheme, host, port, request_path)."""
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise OcrVisionUnavailableError("endpoint_missing")
    u = urllib.parse.urlsplit(endpoint.strip())
    if u.username is not None or u.password is not None or u.query or u.fragment or not u.hostname:
        raise OcrVisionUnavailableError("endpoint_invalid")
    if provider == "external":
        if u.scheme != "https":
            raise OcrVisionUnavailableError("external_endpoint_requires_https")
    elif provider == "local":
        if u.scheme not in ("http", "https"):
            raise OcrVisionUnavailableError("local_endpoint_invalid_scheme")
        if u.scheme == "http" and not _is_local_host(u.hostname):
            raise OcrVisionUnavailableError("plain_http_restricted_to_local_endpoint")
    else:
        raise OcrVisionUnavailableError("unsupported_provider")

    port = u.port if u.port is not None else (443 if u.scheme == "https" else 80)
    base_path = (u.path or "").rstrip("/")
    if mode == "openai-vision":
        if base_path.endswith("/v1/chat/completions") or base_path.endswith("/chat/completions"):
            req_path = base_path
        elif base_path.endswith("/v1"):
            req_path = f"{base_path}/chat/completions"
        else:
            req_path = f"{base_path}/v1/chat/completions" if base_path else "/v1/chat/completions"
    elif mode == "ocr-json":
        if base_path.endswith("/v1/ocr") or base_path.endswith("/ocr"):
            req_path = base_path
        elif base_path.endswith("/v1"):
            req_path = f"{base_path}/ocr"
        else:
            req_path = f"{base_path}/v1/ocr" if base_path else "/v1/ocr"
    else:
        raise OcrVisionUnavailableError("unsupported_mode")
    return (u.scheme, u.hostname, int(port), req_path)


def _encode_multipart_png(png_bytes: bytes, *, model: str, languages: str | None = None) -> tuple[bytes, str]:
    import uuid

    boundary = f"rb-ocr-{uuid.uuid4().hex}"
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
    if languages:
        _add_field("languages", languages)
    parts.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="page.png"\r\n'
            f"Content-Type: image/png\r\n\r\n"
        ).encode("utf-8")
        + png_bytes
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return (b"".join(parts), f"multipart/form-data; boundary={boundary}")


def _extract_chat_text(payload: object) -> str:
    if not isinstance(payload, dict):
        raise OcrVisionError("ocr_vision_invalid_json")
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise OcrVisionError("ocr_vision_missing_choices")
    msg = choices[0].get("message")
    if not isinstance(msg, dict):
        raise OcrVisionError("ocr_vision_missing_message")
    content = msg.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        chunks: list[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                chunks.append(item["text"])
        if chunks:
            return "\n".join(chunks)
    raise OcrVisionError("ocr_vision_missing_content")


class OpenAiVisionOcrClient:
    """OpenAI-compatible Vision (`/v1/chat/completions`) and REST OCR (`/v1/ocr`) client for sanitized PNGs."""

    def __init__(
        self,
        config: OcrVisionConfig,
        *,
        resolve_secret: Callable[[str], str] | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if config.provider == "external":
            if not config.egress_rule or not config.secret_ref:
                raise OcrVisionUnavailableError("external_provider_requires_egress_and_secret_ref")
            if resolve_secret is None:
                raise OcrVisionCredentialError("external_secret_resolver_missing")
        if not isinstance(config.model, str) or not config.model.strip():
            raise OcrVisionUnavailableError("model_missing")
        self.config = config
        self._resolve_secret = resolve_secret
        self._scheme, self._host, self._port, self._path = build_service_url(
            config.endpoint, provider=config.provider, mode=config.mode
        )
        if ssl_context is not None:
            self._ssl_context = ssl_context
        elif self._scheme == "https":
            ctx = ssl.create_default_context(cafile=config.ca_file if config.ca_file else None)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self._ssl_context = ctx
        else:
            self._ssl_context = None

    def _post(self, body: bytes, content_type: str) -> dict:
        headers: dict[str, str] = {
            "Content-Type": content_type,
            "Accept": "application/json",
        }
        if self.config.provider == "external":
            ep_port = "" if self._port == 443 else f":{self._port}"
            ep_id = f"https://{self._host}{ep_port}{self._path or '/'}"
            gate_cfg = {
                "schema_version": 1,
                "provider_id": str(self.config.egress_rule or "external-ocr-vision"),
                "adapter_version": f"ocr-vision/{self.config.mode}",
                "endpoint_identity": ep_id,
                "model_id": self.config.model.strip(),
                "model_revision": "1",
                "dimensions": 1,
                "metric": "cosine",
                "tokenizer": "none",
                "tokenizer_version": "1",
                "normalization": "none",
                "input_template_version": "1",
                "secret_ref": str(self.config.secret_ref or ""),
                "max_input_tokens": 1,
                "batch_size": 1,
                "concurrency": 1,
                "timeout_ms": max(1, min(300000, int(self.config.timeout_seconds * 1000))),
                "retry_budget": 0,
                "egress_policy": self.config.egress_policy,
                "activation": self.config.activation,
            }
            try:
                egress.decide(gate_cfg, "embed")
            except EgressRefused as exc:
                raise OcrVisionEgressRefused(str(exc)) from exc
            except Exception as exc:
                raise OcrVisionUnavailableError("egress_gate_invalid") from exc

        if self.config.secret_ref:
            if self._resolve_secret is None:
                raise OcrVisionCredentialError("secret_resolver_missing")
            try:
                token = self._resolve_secret(self.config.secret_ref)
            except OcrVisionCredentialError:
                raise
            except Exception:
                raise OcrVisionCredentialError("secret_unavailable") from None
            if not isinstance(token, str) or not token.strip():
                raise OcrVisionCredentialError("secret_empty")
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
                raise OcrVisionUnavailableError("redirect_refused")
            raw = resp.read(OCR_VISION_RESPONSE_BYTES_MAX + 1)
            if len(raw) > OCR_VISION_RESPONSE_BYTES_MAX:
                raise OcrVisionError("response_too_large")
            if resp.status < 200 or resp.status >= 300:
                raise OcrVisionUnavailableError(f"http_{resp.status}")
        except ssl.SSLError as exc:
            raise OcrVisionTlsError("tls_refused") from exc
        except TimeoutError as exc:
            raise OcrVisionTimeoutError("timeout") from exc
        except OSError as exc:
            raise OcrVisionUnavailableError("connection_failed") from exc
        finally:
            headers.clear()
            conn.close()

        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise OcrVisionError("invalid_json") from exc
        if not isinstance(payload, dict):
            raise OcrVisionError("invalid_json")
        return payload

    def _run_png(self, png_bytes: bytes, *, prompt: str, languages: str | None = None) -> str:
        if not isinstance(png_bytes, (bytes, bytearray)) or not bytes(png_bytes).startswith(PNG_MAGIC):
            raise ValueError("sanitized PNG bytes required")
        raw_png = bytes(png_bytes)
        if self.config.mode == "ocr-json":
            body, ctype = _encode_multipart_png(raw_png, model=self.config.model.strip(), languages=languages)
            payload = self._post(body, ctype)
            text = payload.get("text")
            if not isinstance(text, str):
                raise OcrVisionError("ocr_missing_text")
        else:
            b64 = base64.b64encode(raw_png).decode("ascii")
            req = {
                "model": self.config.model.strip(),
                "temperature": 0,
                "max_tokens": int(self.config.max_tokens),
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": prompt},
                            {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b64}"}},
                        ],
                    }
                ],
            }
            payload = self._post(json.dumps(req, separators=(",", ":")).encode("utf-8"), "application/json")
            text = _extract_chat_text(payload)
        if "\x00" in text:
            raise OcrVisionError("nul_in_text")
        return text.strip()

    def extract_text_from_png(self, png_bytes: bytes, *, languages: str | None = None) -> str:
        """Run configured OCR over one sanitized PNG image."""
        prompt = self.config.prompt or DEFAULT_OCR_PROMPT
        if languages and self.config.mode == "openai-vision":
            prompt = f"{prompt} Expected languages: {languages}."
        return self._run_png(png_bytes, prompt=prompt, languages=languages)

    def analyze_image_png(self, png_bytes: bytes, *, prompt: str | None = None) -> str:
        """Run configured Vision / image-analytics over one sanitized PNG image."""
        use_prompt = (prompt or self.config.prompt or DEFAULT_VISION_PROMPT).strip() or DEFAULT_VISION_PROMPT
        return self._run_png(png_bytes, prompt=use_prompt)