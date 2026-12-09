"""The default model as configuration: model profiles, runtime pins and the [C3] choice (default store N3; design section 6.2).

What this module is, and is not:
- It holds no weights, downloads nothing, starts no runtime and opens no socket. A model reaches the store only as a
  REGISTERED provider configuration (rb_provider.configs, 0010) that the embedder adapter (`embedder.Embedder.for_registered`)
  reads; this module only builds that configuration from two pieces of data:
  - a `ModelProfile` (in code: what the design fixes for a model: dimensions, metric, normalisation, the task-prefix
    templates, the licence terms an operator accepts, the runtimes that may serve it, the dtypes that are refused);
  - a `RuntimePin` (an operator's file, never in Git: which runtime, at which version and image digest, serves which
    weights, named by source and sha256; design 6.2 (b)).
- Every field of a pin that can change a vector is in the fingerprint of the configuration it yields: the runtime name,
  version, dtype and image digest are the configuration's `provider_id`; the weights digest is its `model_revision`; the
  model, tokenizer and tokenizer version are their own identity fields; the profile gives dimensions, metric,
  normalisation and the template (its `input_template_version`). The weights' source is not identity (the same bytes from
  another mirror are the same model): their digest is.
- `select_default` is the [C3] rule: EmbeddingGemma 2 768-d only if (a) the operator records that MM-4 slice 2 held its
  window, (b) a pin names a runtime that serves it with pinned weights, and (c) a parity report over the configuration that
  pin yields passes; otherwise bge-m3. Either way the S3 gate (N10) is still to pass, and the selection says so.
- `verify_weights` checks a local weights file against its pin (the air-gap import of section 6.2); it reads bytes only.
"""
import hashlib
import json
import os
import re
import stat
import urllib.parse
from dataclasses import dataclass

from .embedder import BGE_M3, EMBEDDINGGEMMA2, InputTemplates, build_config
from .provider_config import Invalid, fingerprint, text, validate

EMBEDDINGGEMMA2_768 = 'embeddinggemma2-768'
BGE_M3_1024 = 'bge-m3'
PIN_SCHEMA = 1
PIN_BYTES_MAX = 65536
SHA256 = re.compile(r'[0-9a-f]{64}')
IMAGE = re.compile(r'[a-z0-9][a-z0-9._/:-]{0,190}@sha256:[0-9a-f]{64}')
DTYPE = re.compile(r'[a-z0-9][a-z0-9_]{0,15}')
# A runtime version is one segment of the provider_id (name/version/dtype[/sha256:digest]): no '/' and at most 32 characters.
VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}')
# Half precision under the spellings the runtimes use. The EmbeddingGemma 2 card says "do not use float16".
HALF = ('f16', 'fp16', 'float16', 'half')


@dataclass(frozen=True)
class ModelProfile:
    name: str
    family: str
    dimensions: int
    metric: str
    normalization: str
    templates: InputTemplates
    licence_spdx: str
    licence_terms: tuple          # the terms the installer shows and the operator accepts (N6 records the acceptance)
    runtimes: tuple               # the runtimes that may serve it (design 6.2 (b))
    refused_dtypes: tuple


PROFILES = {
    EMBEDDINGGEMMA2_768: ModelProfile(
        name=EMBEDDINGGEMMA2_768, family='embeddinggemma-2', dimensions=768, metric='cosine', normalization='l2',
        templates=EMBEDDINGGEMMA2, licence_spdx='Apache-2.0', licence_terms=('Apache-2.0', 'Gemma Prohibited Use Policy'),
        runtimes=('llama.cpp', 'sentence-transformers'), refused_dtypes=HALF),
    BGE_M3_1024: ModelProfile(
        name=BGE_M3_1024, family='bge-m3', dimensions=1024, metric='cosine', normalization='l2', templates=BGE_M3,
        licence_spdx='MIT', licence_terms=('MIT',),
        runtimes=('llama.cpp', 'sentence-transformers', 'text-embeddings-inference'), refused_dtypes=()),
}

# What each runtime must pin besides the weights. llama.cpp serves a GGUF file; the image runtimes serve safetensors weights
# from an image whose digest (and, for the sentence-transformers fallback, size: design 6.2 (b)) is stated.
RUNTIMES = {
    'llama.cpp': {'format': 'gguf', 'image': False, 'image_size': False},
    'sentence-transformers': {'format': 'safetensors', 'image': True, 'image_size': True},
    'text-embeddings-inference': {'format': 'safetensors', 'image': True, 'image_size': False},
}

PIN_KEYS = frozenset({'pin_schema', 'profile', 'model_id', 'tokenizer', 'tokenizer_version', 'runtime', 'weights', 'licence'})
RUNTIME_KEYS = frozenset({'name', 'version', 'image', 'image_size_bytes'})
WEIGHTS_KEYS = frozenset({'source', 'sha256', 'format', 'dtype', 'size_bytes'})
LICENCE_KEYS = frozenset({'terms'})
OPERATIONAL = frozenset({'max_input_tokens', 'batch_size', 'concurrency', 'timeout_ms', 'retry_budget'})


class PinInvalid(Invalid):
    """A runtime pin that does not name exactly one runtime serving exactly one set of pinned weights."""


class WeightsMismatch(ValueError):
    """A local weights file that is not the pinned one (size, digest, or not a regular file)."""


@dataclass(frozen=True)
class RuntimePin:
    profile: str
    model_id: str
    tokenizer: str
    tokenizer_version: str
    runtime: str
    runtime_version: str
    image: str | None
    image_size_bytes: int | None
    weights_source: str
    weights_sha256: str
    weights_format: str
    weights_dtype: str
    weights_size_bytes: int
    licence_terms: tuple

    @property
    def model_profile(self) -> ModelProfile:
        return PROFILES[self.profile]

    @property
    def provider_id(self) -> str:
        """The runtime that serves the vectors, as the configuration's identity field: name/version/dtype[/image digest]."""
        parts = [self.runtime, self.runtime_version, self.weights_dtype]
        if self.image is not None:
            parts.append(self.image.rsplit('@', 1)[1])
        return '/'.join(parts)

    @property
    def model_revision(self) -> str:
        return 'sha256:' + self.weights_sha256


def _keys(value: object, keys: frozenset, what: str, optional: frozenset = frozenset()) -> dict:
    if type(value) is not dict or not set(value) <= keys or not keys - optional <= set(value):
        raise PinInvalid(what + ': missing or unknown field')
    return value


def _identifier(value: object, what: str, limit: int = 128) -> str:
    try:
        text(value, limit)
    except Invalid:
        raise PinInvalid(what + ' shape') from None
    return value


def _size(value: object, what: str) -> int:
    if type(value) is not int or not 1 <= value <= 1 << 40:
        raise PinInvalid(what + ' shape')
    return value


def _source(value: object) -> str:
    if type(value) is not str or not 1 <= len(value) <= 512 or not value.isascii() or not value.isprintable() or ' ' in value:
        raise PinInvalid('weights source shape')
    parts = urllib.parse.urlsplit(value)
    if parts.scheme != 'https' or not parts.hostname or parts.username is not None or parts.password is not None \
            or parts.query or parts.fragment:
        raise PinInvalid('weights source: an https URL without credentials, query or fragment')
    return value


def parse_pin(document: object) -> RuntimePin:
    """A RuntimePin from its JSON document, or PinInvalid. Every field is required (an image field only where its runtime
    needs it, and refused where it does not)."""
    pin = _keys(document, PIN_KEYS, 'pin')
    if type(pin['pin_schema']) is not int or pin['pin_schema'] != PIN_SCHEMA:
        raise PinInvalid('pin_schema')
    profile = PROFILES.get(pin['profile']) if type(pin['profile']) is str else None
    if profile is None:
        raise PinInvalid('unknown profile')
    runtime = _keys(pin['runtime'], RUNTIME_KEYS, 'runtime', optional=frozenset({'image', 'image_size_bytes'}))
    name = runtime['name']
    rules = RUNTIMES.get(name) if type(name) is str else None
    if rules is None or name not in profile.runtimes:
        raise PinInvalid('a runtime this profile may not be served by')
    image = runtime.get('image')
    image_size = runtime.get('image_size_bytes')
    if rules['image']:
        if type(image) is not str or IMAGE.fullmatch(image) is None:
            raise PinInvalid('runtime image: name@sha256:<digest> required')
    elif image is not None:
        raise PinInvalid('runtime image: not used by this runtime')
    if rules['image_size']:
        _size(image_size, 'runtime image size')
    elif image_size is not None:
        raise PinInvalid('runtime image size: not used by this runtime')
    weights = _keys(pin['weights'], WEIGHTS_KEYS, 'weights')
    if type(weights['sha256']) is not str or SHA256.fullmatch(weights['sha256']) is None:
        raise PinInvalid('weights sha256: 64 lower-case hex digits')
    if weights['format'] != rules['format']:
        raise PinInvalid('weights format: not the format this runtime serves')
    dtype = weights['dtype']
    if type(dtype) is not str or DTYPE.fullmatch(dtype) is None:
        raise PinInvalid('weights dtype shape')
    if dtype in profile.refused_dtypes:
        raise PinInvalid('weights dtype: refused for this profile')
    licence = _keys(pin['licence'], LICENCE_KEYS, 'licence')
    if type(licence['terms']) is not list or tuple(licence['terms']) != profile.licence_terms:
        raise PinInvalid("licence terms: exactly the profile's terms")
    if type(runtime['version']) is not str or VERSION.fullmatch(runtime['version']) is None:
        raise PinInvalid('runtime version shape')
    parsed = RuntimePin(
        profile=profile.name, model_id=_identifier(pin['model_id'], 'model_id'),
        tokenizer=_identifier(pin['tokenizer'], 'tokenizer'),
        tokenizer_version=_identifier(pin['tokenizer_version'], 'tokenizer_version'),
        runtime=name, runtime_version=_identifier(runtime['version'], 'runtime version', 32), image=image,
        image_size_bytes=image_size, weights_source=_source(weights['source']), weights_sha256=weights['sha256'],
        weights_format=weights['format'], weights_dtype=dtype, weights_size_bytes=_size(weights['size_bytes'], 'weights size'),
        licence_terms=profile.licence_terms)
    # The identity fields the pin yields are bounded here, at parse time, as the configuration's validator bounds them.
    _identifier(parsed.provider_id, 'provider_id (runtime name, version, dtype and image digest together)')
    _identifier(parsed.model_revision, 'model_revision')
    return parsed


def load_pin(path) -> RuntimePin:
    with open(path, 'rb') as handle:
        raw = handle.read(PIN_BYTES_MAX + 1)
    if len(raw) > PIN_BYTES_MAX:
        raise PinInvalid('pin file too large')
    try:
        document = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise PinInvalid('pin file: not JSON') from None
    return parse_pin(document)


def config_from_pin(pin: RuntimePin, *, endpoint_identity: str, secret_ref: str, egress_policy: str, activation: str,
                    **operational) -> dict:
    """The provider configuration a pinned runtime is registered with (registering it stays the operator's act).

    `operational` takes only the fields that are not identity (max_input_tokens, batch_size, concurrency, timeout_ms,
    retry_budget); identity comes only from the pin and its profile."""
    if type(pin) is not RuntimePin:
        raise PinInvalid('a parsed RuntimePin is required')
    unknown = set(operational) - OPERATIONAL
    if unknown:
        raise PinInvalid('not an operational field: ' + ','.join(sorted(unknown)))
    profile = pin.model_profile
    return build_config(profile.templates, provider_id=pin.provider_id, endpoint_identity=endpoint_identity,
                        model_id=pin.model_id, model_revision=pin.model_revision, dimensions=profile.dimensions,
                        secret_ref=secret_ref, metric=profile.metric, tokenizer=pin.tokenizer,
                        tokenizer_version=pin.tokenizer_version, normalization=profile.normalization,
                        egress_policy=egress_policy, activation=activation, **operational)


def pin_matches_config(pin: RuntimePin, config: dict) -> bool:
    """Whether `config` is a configuration of exactly this pin (every identity field the pin and its profile decide)."""
    config = validate(config)
    profile = pin.model_profile
    return (config['provider_id'], config['model_id'], config['model_revision'], config['dimensions'], config['metric'],
            config['normalization'], config['tokenizer'], config['tokenizer_version'], config['input_template_version']) == (
        pin.provider_id, pin.model_id, pin.model_revision, profile.dimensions, profile.metric, profile.normalization,
        pin.tokenizer, pin.tokenizer_version, profile.templates.version)


def verify_weights(path, pin: RuntimePin, *, chunk: int = 1 << 20) -> str:
    """The sha256 of a local weights file when it is the pinned one; WeightsMismatch otherwise (never a symlink or a
    non-regular file; the size is checked before the digest is computed)."""
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    except OSError:
        raise WeightsMismatch('weights file not readable (a symlink is refused)') from None
    try:
        info = os.fstat(descriptor)             # the file that was opened, not a name that can be swapped
        if not stat.S_ISREG(info.st_mode):
            raise WeightsMismatch('weights file: a regular file is required')
        if info.st_size != pin.weights_size_bytes:
            raise WeightsMismatch('weights file: not the pinned size')
        handle = os.fdopen(descriptor, 'rb')
    except BaseException:
        os.close(descriptor)
        raise
    digest = hashlib.sha256()
    with handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            digest.update(block)
    value = digest.hexdigest()
    if value != pin.weights_sha256:
        raise WeightsMismatch('weights file: not the pinned digest')
    return value


# ---- the [C3] choice ---------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Selection:
    profile: str
    reasons: tuple             # why EmbeddingGemma 2 is not the default (empty when it is)
    s3_gate: str = 'pending'   # model acceptance passes the S3 gate (N10) either way; nothing here passes it


def select_default(*, mm4_slice2_held: object, pin: object = None, config: object = None,
                   parity_report: object = None) -> Selection:
    """Design 6.2 [C3]: EmbeddingGemma 2 768-d only if (a), (b) and (c) all hold, else bge-m3.

    (a) `mm4_slice2_held` is exactly True (the operator's record that MM-4 slice 2 held its 7-day window on the Fabric);
    (b) `pin` is a RuntimePin of the EmbeddingGemma 2 profile (a named runtime, weights by source and digest) and `config`
        is a configuration of exactly that pin;
    (c) `parity_report` passes embedder_parity.verify_report (its digest, thresholds at or above the floor, the verdict
        recomputed from its figures, a reference in fp32 or bf16, a CPU latency figure) and was measured over `config`'s
        fingerprint with this profile.
    Every unmet condition is named in `reasons`."""
    from .embedder_parity import verify_report
    reasons = []
    if mm4_slice2_held is not True:
        reasons.append('mm4-slice2-not-held')
    gemma_pin = type(pin) is RuntimePin and pin.profile == EMBEDDINGGEMMA2_768
    if not gemma_pin:
        reasons.append('runtime-not-pinned')
    identity = None
    if type(config) is dict:
        try:
            identity = fingerprint(config)
        except Invalid:
            identity = None
    if gemma_pin and (identity is None or not pin_matches_config(pin, config)):
        reasons.append('config-not-of-pin')
    if parity_report is None:
        reasons.append('parity-missing')
    else:
        problems = verify_report(parity_report)
        if problems:
            reasons.extend('parity:' + p for p in problems)
        elif identity is None or parity_report['config_fingerprint'] != identity:
            reasons.append('parity-not-of-config')
        elif parity_report['profile'] != EMBEDDINGGEMMA2_768:
            reasons.append('parity-not-of-profile')
    if reasons:
        return Selection(BGE_M3_1024, tuple(reasons))
    return Selection(EMBEDDINGGEMMA2_768, ())


LLAMACPP_IMAGE = "ghcr.io/ggml-org/llama.cpp:server@sha256:472fde764c6c0d48d76f6563aeef68fedb7bb3514b2e2b5b71997cae26412ccb"

# Pinned MIT-licensed gpustack/bge-m3-GGUF (Q8_0, CLS pooling enforced by runtime args; E1119, E1121).
DEFAULT_BGE_M3_PIN_DOCUMENT = {
    "pin_schema": 1,
    "profile": BGE_M3_1024,
    "model_id": "gpustack/bge-m3-GGUF",
    "tokenizer": "BAAI/bge-m3",
    "tokenizer_version": "2d48f1737679ad900d5c26c5aad5410e9c70fdca",
    "runtime": {"name": "llama.cpp", "version": "b12826"},
    "weights": {
        "source": "https://huggingface.co/gpustack/bge-m3-GGUF/resolve/2d48f1737679ad900d5c26c5aad5410e9c70fdca/bge-m3-Q8_0.gguf",
        "sha256": "950f4a8e5e19477a6d3c26d2f162233c20002c601f75e4b002e3239997821167",
        "format": "gguf",
        "dtype": "q8_0",
        "size_bytes": 634553760,
    },
    "licence": {"terms": ["MIT"]},
}


def default_bge_m3_pin() -> RuntimePin:
    """Validated RuntimePin for the turnkey MIT-licensed bge-m3 GGUF default (E1119, E1121)."""
    return parse_pin(DEFAULT_BGE_M3_PIN_DOCUMENT)


def verify_turnkey_parity(pin: RuntimePin, config: dict, parity_report: object) -> tuple[str, ...]:
    """Gate default embedder activation on parity check passing (E1121). Returns empty tuple iff passed."""
    from .embedder_parity import verify_report
    reasons = []
    if type(pin) is not RuntimePin:
        reasons.append("pin-invalid")
        return tuple(reasons)
    if type(config) is not dict or not pin_matches_config(pin, config):
        reasons.append("config-not-of-pin")
    if parity_report is None:
        reasons.append("parity-missing")
        return tuple(reasons)
    problems = verify_report(parity_report)
    if problems:
        reasons.extend("parity:" + p for p in problems)
    elif type(config) is dict and parity_report.get("config_fingerprint") != fingerprint(config):
        reasons.append("parity-not-of-config")
    elif parity_report.get("profile") != pin.profile:
        reasons.append("parity-not-of-profile")
    return tuple(reasons)
