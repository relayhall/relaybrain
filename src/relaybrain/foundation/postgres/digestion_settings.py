"""Deployment-wide digestion settings store adapter and E1259 validator (ATT-B5, design section 6.1).

Stores the deployment's embeddings, OCR, and transcription configuration in `rb_provider.digestion_settings`.
Defaults:
  - embeddings: mode='text', provider='local' ('embeddinggemma-2')
  - ocr: enabled=True, languages=['eng', 'pol']
  - transcription: enabled=False, provider='off', max_minutes_per_file=60, max_minutes_per_day=240

E1259: No external provider is enabled by default. Turning on an external provider requires step-up,
an explicit egress allow rule name, and a validated secret reference (never an inline secret value).
"""
import copy
import ipaddress
import re
import urllib.parse
import uuid
from .protocols import FreshPrimaryTransaction
from ..provider_config import Invalid

EMBEDDING_MODES = ("off", "text", "multimodal")
EMBEDDING_PROVIDERS = ("local", "external")
OCR_PROVIDERS = ("tesseract", "local", "external")
OCR_MODES = ("openai-vision", "ocr-json")
VISION_PROVIDERS = ("off", "local", "external")
LOCAL_HTTP_HOSTS = frozenset({"localhost", "vlm", "ocr", "litellm", "speaches", "relaybrain-vlm", "relaybrain-ocr", "relaybrain-asr"})
TRANSCRIPTION_PROVIDERS = ("off", "local", "external")
LOCAL_EMBEDDING_PROVIDER = "embeddinggemma-2"
LOCAL_ASR_PROVIDER = "speaches"
LOCAL_ASR_MODEL = "faster-whisper-small"
SECRET_REF_RE = re.compile(r"^secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}$")
EGRESS_RULE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
PROVIDER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.:/-]{0,127}$")
OCR_LANG_RE = re.compile(r"^[a-z]{2,8}(?:_[a-z]{2,8})?$")
FORBIDDEN_SECRET_KEYS = frozenset({
    "api_key", "apikey", "secret", "secret_value", "secretvalue",
    "password", "token", "authorization", "cookie",
})

_GET_COLUMNS = (
    "deployment_id", "embeddings_mode", "embeddings_provider", "embeddings_provider_name",
    "embeddings_endpoint", "embeddings_egress_rule", "embeddings_secret_ref",
    "ocr_enabled", "ocr_languages",
    "ocr_provider", "ocr_mode", "ocr_provider_name", "ocr_model",
    "ocr_endpoint", "ocr_egress_rule", "ocr_secret_ref", "ocr_max_pages",
    "vision_enabled", "vision_provider", "vision_provider_name", "vision_model",
    "vision_endpoint", "vision_egress_rule", "vision_secret_ref", "vision_max_tokens",
    "transcription_enabled", "transcription_provider",
    "transcription_provider_name", "transcription_model", "transcription_endpoint",
    "transcription_egress_rule", "transcription_secret_ref",
    "transcription_max_minutes_per_file", "transcription_max_minutes_per_day",
    "updated_by", "updated_at",
)

GET_SQL = (
    "SELECT " + ",".join(_GET_COLUMNS) + " "
    "FROM rb_provider.digestion_settings WHERE deployment_id=%s"
)

UPSERT_SQL = (
    "INSERT INTO rb_provider.digestion_settings("
    "deployment_id,embeddings_mode,embeddings_provider,embeddings_provider_name,"
    "embeddings_endpoint,embeddings_egress_rule,embeddings_secret_ref,"
    "ocr_enabled,ocr_languages,"
    "ocr_provider,ocr_mode,ocr_provider_name,ocr_model,"
    "ocr_endpoint,ocr_egress_rule,ocr_secret_ref,ocr_max_pages,"
    "vision_enabled,vision_provider,vision_provider_name,vision_model,"
    "vision_endpoint,vision_egress_rule,vision_secret_ref,vision_max_tokens,"
    "transcription_enabled,transcription_provider,"
    "transcription_provider_name,transcription_model,transcription_endpoint,"
    "transcription_egress_rule,transcription_secret_ref,"
    "transcription_max_minutes_per_file,transcription_max_minutes_per_day,updated_by,updated_at"
    ") VALUES(" + ",".join(["%s"] * 35) + ",clock_timestamp()) "
    "ON CONFLICT (deployment_id) DO UPDATE SET "
    "embeddings_mode=EXCLUDED.embeddings_mode,"
    "embeddings_provider=EXCLUDED.embeddings_provider,"
    "embeddings_provider_name=EXCLUDED.embeddings_provider_name,"
    "embeddings_endpoint=EXCLUDED.embeddings_endpoint,"
    "embeddings_egress_rule=EXCLUDED.embeddings_egress_rule,"
    "embeddings_secret_ref=EXCLUDED.embeddings_secret_ref,"
    "ocr_enabled=EXCLUDED.ocr_enabled,"
    "ocr_languages=EXCLUDED.ocr_languages,"
    "ocr_provider=EXCLUDED.ocr_provider,ocr_mode=EXCLUDED.ocr_mode,"
    "ocr_provider_name=EXCLUDED.ocr_provider_name,ocr_model=EXCLUDED.ocr_model,"
    "ocr_endpoint=EXCLUDED.ocr_endpoint,ocr_egress_rule=EXCLUDED.ocr_egress_rule,"
    "ocr_secret_ref=EXCLUDED.ocr_secret_ref,ocr_max_pages=EXCLUDED.ocr_max_pages,"
    "vision_enabled=EXCLUDED.vision_enabled,vision_provider=EXCLUDED.vision_provider,"
    "vision_provider_name=EXCLUDED.vision_provider_name,vision_model=EXCLUDED.vision_model,"
    "vision_endpoint=EXCLUDED.vision_endpoint,vision_egress_rule=EXCLUDED.vision_egress_rule,"
    "vision_secret_ref=EXCLUDED.vision_secret_ref,vision_max_tokens=EXCLUDED.vision_max_tokens,"
    "transcription_enabled=EXCLUDED.transcription_enabled,"
    "transcription_provider=EXCLUDED.transcription_provider,"
    "transcription_provider_name=EXCLUDED.transcription_provider_name,"
    "transcription_model=EXCLUDED.transcription_model,"
    "transcription_endpoint=EXCLUDED.transcription_endpoint,"
    "transcription_egress_rule=EXCLUDED.transcription_egress_rule,"
    "transcription_secret_ref=EXCLUDED.transcription_secret_ref,"
    "transcription_max_minutes_per_file=EXCLUDED.transcription_max_minutes_per_file,"
    "transcription_max_minutes_per_day=EXCLUDED.transcription_max_minutes_per_day,"
    "updated_by=EXCLUDED.updated_by,"
    "updated_at=clock_timestamp()"
)


def default_settings() -> dict:
    return {
        "embeddings": {
            "mode": "text",
            "provider": "local",
            "providerName": LOCAL_EMBEDDING_PROVIDER,
            "endpoint": None,
            "egressRule": None,
            "secretRef": None,
        },
        "ocr": {
            "enabled": True,
            "languages": ["eng", "pol"],
            "provider": "tesseract",
            "mode": "openai-vision",
            "providerName": None,
            "model": None,
            "endpoint": None,
            "egressRule": None,
            "secretRef": None,
            "maxPages": 8,
        },
        "vision": {
            "enabled": False,
            "provider": "off",
            "providerName": None,
            "model": None,
            "endpoint": None,
            "egressRule": None,
            "secretRef": None,
            "maxTokens": 512,
        },
        "transcription": {
            "enabled": False,
            "provider": "off",
            "providerName": None,
            "model": None,
            "endpoint": None,
            "egressRule": None,
            "secretRef": None,
            "maxMinutesPerFile": 60,
            "maxMinutesPerDay": 240,
        },
    }


def _deployment_id(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("deployment_id shape")
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ValueError("deployment_id shape") from None


def _reject_inline_secrets(value: object) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            if str(k).lower() in FORBIDDEN_SECRET_KEYS:
                raise Invalid("inline secret fields are forbidden; pass a secretRef only")
            _reject_inline_secrets(v)
    elif isinstance(value, list):
        for item in value:
            _reject_inline_secrets(item)
    elif isinstance(value, str) and value.startswith("rh_"):
        raise Invalid("credential token strings are forbidden; pass a secretRef only")


def _https_endpoint(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 512:
        raise Invalid("external endpoint must be an https URL")
    u = urllib.parse.urlsplit(value)
    if u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None or u.query or u.fragment:
        raise Invalid("external endpoint must be a canonical https URL without credentials, query or fragment")
    try:
        port = u.port
    except ValueError:
        raise Invalid("invalid endpoint port") from None
    if port is not None and not 1 <= port <= 65535:
        raise Invalid("invalid endpoint port")
    canonical = urllib.parse.urlunsplit(("https", u.hostname + (":" + str(port) if port not in (None, 443) else ""), u.path or "/", "", ""))
    if value != canonical:
        raise Invalid("external endpoint must use canonical URL form")
    return value


_PRIVATE_LAN_NETS = (
    ipaddress.IPv4Network((10 << 24, 8)),
    ipaddress.IPv4Network(((172 << 24) | (16 << 16), 12)),
    ipaddress.IPv4Network(((192 << 24) | (168 << 16), 16)),
    ipaddress.ip_network("fc00::/7"),
)


def _is_local_host(hostname: str) -> bool:
    host = hostname.strip().lower().strip("[]")
    if host in LOCAL_HTTP_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_loopback or any(addr in net for net in _PRIVATE_LAN_NETS)
    except ValueError:
        return "." not in host


def _local_or_https_endpoint(value: object, *, label: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 512:
        raise Invalid(f"{label} must be a local HTTP(S) or canonical HTTPS URL")
    u = urllib.parse.urlsplit(value)
    if u.scheme not in ("http", "https") or not u.hostname or u.username is not None or u.password is not None or u.query or u.fragment:
        raise Invalid(f"{label} must be an http/https URL without credentials, query or fragment")
    try:
        port = u.port
    except ValueError:
        raise Invalid("invalid endpoint port") from None
    if port is not None and not 1 <= port <= 65535:
        raise Invalid("invalid endpoint port")
    if u.scheme == "http" and not _is_local_host(u.hostname):
        raise Invalid(f"{label} plain http:// is restricted to loopback or private hosts")
    host_part = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    default_port = 443 if u.scheme == "https" else 80
    port_part = "" if port in (None, default_port) else f":{port}"
    canonical_with_slash = urllib.parse.urlunsplit((u.scheme, host_part + port_part, u.path or "/", "", ""))
    canonical_exact = urllib.parse.urlunsplit((u.scheme, host_part + port_part, u.path, "", ""))
    if value not in (canonical_with_slash, canonical_exact):
        raise Invalid(f"{label} must use canonical URL form")
    return value


def _optional_secret_ref(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not SECRET_REF_RE.fullmatch(value):
        raise Invalid("invalid secret-ref:... reference")
    return value


def _secret_ref(value: object) -> str:
    if not isinstance(value, str) or not SECRET_REF_RE.fullmatch(value):
        raise Invalid("external provider requires a secret-ref:... reference")
    return value


def _egress_rule(value: object) -> str:
    if not isinstance(value, str) or not EGRESS_RULE_RE.fullmatch(value.strip()):
        raise Invalid("external provider requires an explicit egress allow rule name")
    return value.strip()


def _provider_name(value: object, *, label: str) -> str:
    if not isinstance(value, str) or not PROVIDER_NAME_RE.fullmatch(value.strip()):
        raise Invalid(f"invalid {label}")
    return value.strip()


def validate_settings(raw: object, *, step_up_confirmed: bool = False) -> dict:
    """Validate and normalize a proposed digestion settings payload, enforcing E1259."""
    if not isinstance(raw, dict):
        raise Invalid("digestion settings must be an object")
    _reject_inline_secrets(raw)
    allowed_top = {"embeddings", "ocr", "vision", "transcription"}
    if set(raw) - allowed_top:
        raise Invalid("unknown digestion settings section")

    base = copy.deepcopy(default_settings())

    if "embeddings" in raw:
        emb = raw["embeddings"]
        if not isinstance(emb, dict):
            raise Invalid("embeddings must be an object")
        if set(emb) - {"mode", "provider", "providerName", "endpoint", "egressRule", "secretRef"}:
            raise Invalid("unknown embeddings field")
        mode = emb.get("mode", base["embeddings"]["mode"])
        if not isinstance(mode, str) or mode not in EMBEDDING_MODES:
            raise Invalid("invalid embeddings.mode")
        provider = emb.get("provider", base["embeddings"]["provider"])
        if not isinstance(provider, str) or provider not in EMBEDDING_PROVIDERS:
            raise Invalid("invalid embeddings.provider")
        if provider == "external":
            if mode == "off":
                raise Invalid("cannot configure an external embeddings provider while embeddings.mode is off")
            if not step_up_confirmed:
                raise Invalid("turning on an external embeddings provider requires step-up confirmation (E1259)")
            base["embeddings"] = {
                "mode": mode,
                "provider": "external",
                "providerName": _provider_name(emb.get("providerName"), label="embeddings.providerName"),
                "endpoint": _https_endpoint(emb.get("endpoint")),
                "egressRule": _egress_rule(emb.get("egressRule")),
                "secretRef": _secret_ref(emb.get("secretRef")),
            }
        else:
            pname = LOCAL_EMBEDDING_PROVIDER if emb.get("providerName") is None else _provider_name(emb.get("providerName"), label="embeddings.providerName")
            base["embeddings"] = {
                "mode": mode,
                "provider": "local",
                "providerName": pname,
                "endpoint": None,
                "egressRule": None,
                "secretRef": None,
            }

    if "ocr" in raw:
        ocr = raw["ocr"]
        if not isinstance(ocr, dict):
            raise Invalid("ocr must be an object")
        if set(ocr) - {
            "enabled", "languages", "provider", "mode", "providerName",
            "model", "endpoint", "egressRule", "secretRef", "maxPages",
        }:
            raise Invalid("unknown ocr field")
        enabled = ocr.get("enabled", base["ocr"]["enabled"])
        if type(enabled) is not bool:
            raise Invalid("ocr.enabled must be boolean")
        langs_raw = ocr.get("languages", base["ocr"]["languages"])
        if not isinstance(langs_raw, list) or not 1 <= len(langs_raw) <= 16:
            raise Invalid("ocr.languages must contain between 1 and 16 language codes")
        langs: list[str] = []
        for lang in langs_raw:
            if not isinstance(lang, str) or not OCR_LANG_RE.fullmatch(lang):
                raise Invalid("invalid ocr language code")
            if lang not in langs:
                langs.append(lang)
        ocr_mode = ocr.get("mode", base["ocr"]["mode"])
        if not isinstance(ocr_mode, str) or ocr_mode not in OCR_MODES:
            raise Invalid("invalid ocr.mode")
        max_pages = ocr.get("maxPages", base["ocr"]["maxPages"])
        if type(max_pages) is not int or not 1 <= max_pages <= 32:
            raise Invalid("ocr.maxPages must be an integer between 1 and 32")
        provider = ocr.get("provider", base["ocr"]["provider"])
        if not isinstance(provider, str) or provider not in OCR_PROVIDERS:
            raise Invalid("invalid ocr.provider")
        if not enabled or provider == "tesseract":
            base["ocr"] = {
                "enabled": enabled, "languages": langs, "provider": "tesseract",
                "mode": ocr_mode, "providerName": None, "model": None,
                "endpoint": None, "egressRule": None, "secretRef": None, "maxPages": max_pages,
            }
        elif provider == "local":
            if ocr.get("egressRule") not in (None, ""):
                raise Invalid("local ocr provider cannot set an egressRule")
            pname = None if ocr.get("providerName") is None else _provider_name(ocr.get("providerName"), label="ocr.providerName")
            base["ocr"] = {
                "enabled": True, "languages": langs, "provider": "local",
                "mode": ocr_mode, "providerName": pname,
                "model": _provider_name(ocr.get("model"), label="ocr.model"),
                "endpoint": _local_or_https_endpoint(ocr.get("endpoint"), label="ocr.endpoint"),
                "egressRule": None, "secretRef": _optional_secret_ref(ocr.get("secretRef")),
                "maxPages": max_pages,
            }
        else:
            if not step_up_confirmed:
                raise Invalid("turning on an external ocr provider requires step-up confirmation (E1259)")
            base["ocr"] = {
                "enabled": True, "languages": langs, "provider": "external",
                "mode": ocr_mode,
                "providerName": _provider_name(ocr.get("providerName"), label="ocr.providerName"),
                "model": _provider_name(ocr.get("model"), label="ocr.model"),
                "endpoint": _https_endpoint(ocr.get("endpoint")),
                "egressRule": _egress_rule(ocr.get("egressRule")),
                "secretRef": _secret_ref(ocr.get("secretRef")),
                "maxPages": max_pages,
            }

    if "vision" in raw:
        vis = raw["vision"]
        if not isinstance(vis, dict):
            raise Invalid("vision must be an object")
        if set(vis) - {
            "enabled", "provider", "providerName", "model",
            "endpoint", "egressRule", "secretRef", "maxTokens",
        }:
            raise Invalid("unknown vision field")
        enabled = vis.get("enabled", base["vision"]["enabled"])
        if type(enabled) is not bool:
            raise Invalid("vision.enabled must be boolean")
        provider = vis.get("provider", "local" if enabled else "off")
        if not isinstance(provider, str) or provider not in VISION_PROVIDERS:
            raise Invalid("invalid vision.provider")
        max_tokens = vis.get("maxTokens", base["vision"]["maxTokens"])
        if type(max_tokens) is not int or not 64 <= max_tokens <= 2048:
            raise Invalid("vision.maxTokens must be an integer between 64 and 2048")
        if not enabled or provider == "off":
            if enabled and provider == "off":
                raise Invalid("vision.enabled=true cannot use provider 'off'")
            base["vision"] = {
                "enabled": False, "provider": "off", "providerName": None, "model": None,
                "endpoint": None, "egressRule": None, "secretRef": None, "maxTokens": max_tokens,
            }
        elif provider == "local":
            if vis.get("egressRule") not in (None, ""):
                raise Invalid("local vision provider cannot set an egressRule")
            pname = None if vis.get("providerName") is None else _provider_name(vis.get("providerName"), label="vision.providerName")
            base["vision"] = {
                "enabled": True, "provider": "local", "providerName": pname,
                "model": _provider_name(vis.get("model"), label="vision.model"),
                "endpoint": _local_or_https_endpoint(vis.get("endpoint"), label="vision.endpoint"),
                "egressRule": None, "secretRef": _optional_secret_ref(vis.get("secretRef")),
                "maxTokens": max_tokens,
            }
        else:
            if not step_up_confirmed:
                raise Invalid("turning on an external vision provider requires step-up confirmation (E1259)")
            base["vision"] = {
                "enabled": True, "provider": "external",
                "providerName": _provider_name(vis.get("providerName"), label="vision.providerName"),
                "model": _provider_name(vis.get("model"), label="vision.model"),
                "endpoint": _https_endpoint(vis.get("endpoint")),
                "egressRule": _egress_rule(vis.get("egressRule")),
                "secretRef": _secret_ref(vis.get("secretRef")),
                "maxTokens": max_tokens,
            }

    if "transcription" in raw:
        tr = raw["transcription"]
        if not isinstance(tr, dict):
            raise Invalid("transcription must be an object")
        if set(tr) - {"enabled", "provider", "providerName", "model", "endpoint", "egressRule", "secretRef", "maxMinutesPerFile", "maxMinutesPerDay"}:
            raise Invalid("unknown transcription field")
        enabled = tr.get("enabled", base["transcription"]["enabled"])
        if type(enabled) is not bool:
            raise Invalid("transcription.enabled must be boolean")
        provider = tr.get("provider", "local" if enabled else "off")
        if not isinstance(provider, str) or provider not in TRANSCRIPTION_PROVIDERS:
            raise Invalid("invalid transcription.provider")
        max_file = tr.get("maxMinutesPerFile", base["transcription"]["maxMinutesPerFile"])
        max_day = tr.get("maxMinutesPerDay", base["transcription"]["maxMinutesPerDay"])
        if type(max_file) is not int or not 1 <= max_file <= 1440:
            raise Invalid("transcription.maxMinutesPerFile must be an integer between 1 and 1440")
        if type(max_day) is not int or not 1 <= max_day <= 10080:
            raise Invalid("transcription.maxMinutesPerDay must be an integer between 1 and 10080")
        if not enabled or provider == "off":
            if enabled and provider == "off":
                raise Invalid("transcription.enabled=true cannot use provider 'off'")
            base["transcription"] = {
                "enabled": False,
                "provider": "off",
                "providerName": None,
                "model": None,
                "endpoint": None,
                "egressRule": None,
                "secretRef": None,
                "maxMinutesPerFile": max_file,
                "maxMinutesPerDay": max_day,
            }
        elif provider == "external":
            if not step_up_confirmed:
                raise Invalid("turning on an external transcription provider requires step-up confirmation (E1259)")
            base["transcription"] = {
                "enabled": True,
                "provider": "external",
                "providerName": _provider_name(tr.get("providerName"), label="transcription.providerName"),
                "model": _provider_name(tr.get("model"), label="transcription.model"),
                "endpoint": _https_endpoint(tr.get("endpoint")),
                "egressRule": _egress_rule(tr.get("egressRule")),
                "secretRef": _secret_ref(tr.get("secretRef")),
                "maxMinutesPerFile": max_file,
                "maxMinutesPerDay": max_day,
            }
        else:
            if tr.get("egressRule") not in (None, ""):
                raise Invalid("local transcription provider cannot set an egressRule")
            pname = LOCAL_ASR_PROVIDER if tr.get("providerName") is None else _provider_name(tr.get("providerName"), label="transcription.providerName")
            model = LOCAL_ASR_MODEL if tr.get("model") is None else _provider_name(tr.get("model"), label="transcription.model")
            ep = None if tr.get("endpoint") is None else _local_or_https_endpoint(tr.get("endpoint"), label="transcription.endpoint")
            sref = _optional_secret_ref(tr.get("secretRef"))
            if sref is not None and ep is None:
                raise Invalid("transcription.secretRef requires transcription.endpoint under local provider")
            base["transcription"] = {
                "enabled": True,
                "provider": "local",
                "providerName": pname,
                "model": model,
                "endpoint": ep,
                "egressRule": None,
                "secretRef": sref,
                "maxMinutesPerFile": max_file,
                "maxMinutesPerDay": max_day,
            }

    return base


def preview_warnings(settings: dict) -> list[str]:
    """Explicit privacy and capability warnings shown before committing digestion settings (section 8)."""
    warnings: list[str] = []
    emb = settings["embeddings"]
    if emb["provider"] == "external" and emb["mode"] != "off":
        what = "Text chunks, images, and audio" if emb["mode"] == "multimodal" else "Text chunks"
        warnings.append(
            f"{what} and search queries will be sent to {emb['providerName']} for embedding. "
            "RelayBrain cannot erase provider copies."
        )
    elif emb["mode"] == "off":
        warnings.append("Embeddings are off: uploads will be indexed for word search only.")
    ocr = settings.get("ocr") or {}
    if ocr.get("enabled") and ocr.get("provider") == "external":
        warnings.append(
            f"Scanned pages and images will be sent to {ocr.get('providerName')} ({ocr.get('model')}) for OCR. "
            "RelayBrain cannot erase provider copies."
        )
    vis = settings.get("vision") or {}
    if vis.get("enabled") and vis.get("provider") == "external":
        warnings.append(
            f"Images will be sent to {vis.get('providerName')} ({vis.get('model')}) for image captioning. "
            "RelayBrain cannot erase provider copies."
        )
    tr = settings["transcription"]
    if tr["enabled"] and tr["provider"] == "external":
        warnings.append(
            f"Audio tracks will be sent to {tr['providerName']} ({tr['model']}) for transcription. "
            "RelayBrain cannot erase provider copies."
        )
    elif not tr["enabled"]:
        warnings.append("Transcription is off: audio and video tracks will not be transcribed.")
    return warnings


def descriptor_digestion(settings: dict | None = None, *, layout: str = "docling") -> dict:
    """Public capability descriptor digestion block (section 6.1, no endpoints, egress rules, or secrets)."""
    s = settings if settings is not None else default_settings()
    emb = s["embeddings"]
    tr = s["transcription"]
    ocr = s["ocr"]
    vis = s.get("vision") or {"enabled": False, "provider": "off", "providerName": None, "model": None}
    out: dict = {
        "ocr": bool(ocr["enabled"]),
        "ocrLanguages": list(ocr["languages"]),
        "captions": bool(vis.get("enabled")),
        "layout": layout,
        "embeddings": emb["mode"],
        "embeddingsExternal": emb["provider"] == "external",
        "transcription": tr["provider"] if tr["enabled"] else "off",
        "transcriptionExternal": bool(tr["enabled"] and tr["provider"] == "external"),
        "transcriptionMaxMinutesPerFile": int(tr["maxMinutesPerFile"]),
        "transcriptionMaxMinutesPerDay": int(tr["maxMinutesPerDay"]),
    }
    if ocr.get("enabled") and ocr.get("provider", "tesseract") in ("local", "external"):
        out["ocrProvider"] = ocr.get("providerName") or ocr["provider"]
    if vis.get("enabled"):
        out["visionProvider"] = vis.get("providerName") or vis.get("provider")
        if vis.get("model"):
            out["visionModel"] = vis["model"]
    if emb["mode"] != "off" and emb["provider"] == "external" and emb.get("providerName"):
        out["embeddingsProvider"] = emb["providerName"]
    elif emb["mode"] != "off":
        out["embeddingsProvider"] = "local"
    if tr["enabled"] and tr.get("providerName"):
        out["transcriptionProvider"] = tr["providerName"]
    if tr["enabled"] and tr.get("model"):
        out["transcriptionModel"] = tr["model"]
    return out


def _from_row(row: dict) -> dict:
    return {
        "embeddings": {
            "mode": str(row["embeddings_mode"]),
            "provider": str(row["embeddings_provider"]),
            "providerName": str(row["embeddings_provider_name"]),
            "endpoint": row["embeddings_endpoint"],
            "egressRule": row["embeddings_egress_rule"],
            "secretRef": row["embeddings_secret_ref"],
        },
        "ocr": {
            "enabled": bool(row["ocr_enabled"]),
            "languages": [str(x) for x in row["ocr_languages"]],
            "provider": str(row.get("ocr_provider") or "tesseract"),
            "mode": str(row.get("ocr_mode") or "openai-vision"),
            "providerName": row.get("ocr_provider_name") or None,
            "model": row.get("ocr_model") or None,
            "endpoint": row.get("ocr_endpoint"),
            "egressRule": row.get("ocr_egress_rule"),
            "secretRef": row.get("ocr_secret_ref"),
            "maxPages": int(row["ocr_max_pages"]) if row.get("ocr_max_pages") is not None else 8,
        },
        "vision": {
            "enabled": bool(row.get("vision_enabled", False)),
            "provider": str(row.get("vision_provider") or "off"),
            "providerName": row.get("vision_provider_name") or None,
            "model": row.get("vision_model") or None,
            "endpoint": row.get("vision_endpoint"),
            "egressRule": row.get("vision_egress_rule"),
            "secretRef": row.get("vision_secret_ref"),
            "maxTokens": int(row["vision_max_tokens"]) if row.get("vision_max_tokens") is not None else 512,
        },
        "transcription": {
            "enabled": bool(row["transcription_enabled"]),
            "provider": str(row["transcription_provider"]),
            "providerName": row["transcription_provider_name"] or None,
            "model": row["transcription_model"] or None,
            "endpoint": row["transcription_endpoint"],
            "egressRule": row["transcription_egress_rule"],
            "secretRef": row["transcription_secret_ref"],
            "maxMinutesPerFile": int(row["transcription_max_minutes_per_file"]),
            "maxMinutesPerDay": int(row["transcription_max_minutes_per_day"]),
        },
    }


def get_settings_row(tx: FreshPrimaryTransaction, deployment_id: str) -> dict | None:
    """Load persisted digestion settings row for a deployment, or None when no row is saved."""
    deployment_id = _deployment_id(deployment_id)
    row = tx.execute(GET_SQL, (deployment_id,)).fetchone()
    if row is None:
        return None
    mapped = row if isinstance(row, dict) else dict(zip(_GET_COLUMNS, row))
    return _from_row(mapped)


def get_settings(tx: FreshPrimaryTransaction, deployment_id: str) -> dict:
    """Load persisted digestion settings for a deployment, falling back to safe local defaults."""
    row = get_settings_row(tx, deployment_id)
    return default_settings() if row is None else row


def save_settings(
    tx: FreshPrimaryTransaction,
    deployment_id: str,
    raw: dict,
    *,
    updated_by: str,
    step_up_confirmed: bool = False,
) -> dict:
    """Validate and persist deployment digestion settings; E1259 external providers require step-up."""
    deployment_id = _deployment_id(deployment_id)
    if not isinstance(updated_by, str) or not 1 <= len(updated_by.strip()) <= 255:
        raise ValueError("updated_by must be a non-empty actor label")
    normalized = validate_settings(raw, step_up_confirmed=step_up_confirmed)
    emb = normalized["embeddings"]
    ocr = normalized["ocr"]
    vis = normalized["vision"]
    tr = normalized["transcription"]
    tx.execute(
        UPSERT_SQL,
        (
            deployment_id,
            emb["mode"],
            emb["provider"],
            emb["providerName"],
            emb["endpoint"],
            emb["egressRule"],
            emb["secretRef"],
            ocr["enabled"],
            ocr["languages"],
            ocr["provider"],
            ocr["mode"],
            ocr["providerName"] or "",
            ocr["model"] or "",
            ocr["endpoint"],
            ocr["egressRule"],
            ocr["secretRef"],
            int(ocr["maxPages"]),
            vis["enabled"],
            vis["provider"],
            vis["providerName"] or "",
            vis["model"] or "",
            vis["endpoint"],
            vis["egressRule"],
            vis["secretRef"],
            int(vis["maxTokens"]),
            tr["enabled"],
            tr["provider"],
            tr["providerName"] or "",
            tr["model"] or "",
            tr["endpoint"],
            tr["egressRule"],
            tr["secretRef"],
            tr["maxMinutesPerFile"],
            tr["maxMinutesPerDay"],
            updated_by.strip(),
        ),
    )
    return normalized
