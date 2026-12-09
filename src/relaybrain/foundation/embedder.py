"""The one embedder adapter: an OpenAI-compatible `/embeddings` client over https (default store N3a; design section 6.1 [C2]).

What this module is, and is not:
- It is the only code that sends text to an embedding endpoint. It is built from a REGISTERED provider configuration
  (rb_provider.configs, migration 0010) and from nothing else: `Embedder.for_registered` reads the stored row, checks it
  against the validator, the digest and the fingerprint, and refuses an unknown digest before any socket exists. There is
  no constructor that takes a configuration dictionary (drill F11: no call without a registered provider).
- It does not choose a model, download weights, start a runtime or hold a credential. The configuration names a
  `secret-ref:`; the value is resolved by an injected callable at call time and appears in no exception, log or attribute.
- It never widens egress (contract :19, design R-e): the destination is the configuration's `endpoint_identity` and no
  other; `egress.decide` runs before every call; a redirect is refused, never followed; plain http is refused by the
  validator and again here; a certificate that does not verify (against the operator CA, or the system store when none is
  given) is refused, hostname included, and never retried.
- Every failure is a named class (EmbedderError subclasses; each is a ProviderFailure carrying the configuration's
  fingerprint and a fixed reason code, F:54). Provider text, response bodies and credentials never reach an exception.
- The `input_template` is part of the fingerprint. The registered configuration's `input_template_version` is DERIVED from
  the template text (`InputTemplates.version`, a sha256 over the query and document templates), and the adapter refuses a
  configuration whose version is not the version of the templates it was given. Changing a template therefore changes the
  fingerprint, and a template that disagrees with the registered fingerprint cannot be used.
"""
import hashlib
import http.client
import json
import math
import random
import re
import socket
import ssl
import struct
import time
import urllib.parse
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import egress
from .postgres import provider_registry
from .postgres.protocols import FreshPrimaryTransaction, ProbeDisclosure, ProviderFailure
from .provider_config import Invalid, fingerprint, validate

ADAPTER_VERSION = 'openai-embeddings/1'
PATH_SUFFIX = '/embeddings'
RESPONSE_BYTES_MAX = 32 * 1024 * 1024     # a batch of 1,024 vectors of 4,000 float32 values is ~ 25 MB as JSON text
INPUT_CHARS_MAX = 1_000_000
TOKEN_BYTES_MAX = 4096
BACKOFF_BASE_SECONDS = 0.25
BACKOFF_CAP_SECONDS = 4.0
RETRY_AFTER_CAP_SECONDS = 10.0
PROBE_TEXT = 'relaybrain probe'
CONFIG_SQL = 'SELECT config FROM rb_provider.configs WHERE deployment_id=%s AND config_digest=%s'


# ---- named failure classes ---------------------------------------------------------------------------------------------

class EmbedderError(ProviderFailure):
    """Base of every adapter failure: the failing fingerprint and a fixed reason code, nothing the provider sent."""
    reason = 'embedder-error'
    retryable = False

    def __init__(self, fingerprint_: str, attempts: int = 0):
        super().__init__(fingerprint_, self.reason)
        self.attempts = attempts


class ProviderNotRegistered(EmbedderError):
    reason = 'provider-not-registered'


class TemplateMismatch(EmbedderError):
    reason = 'template-mismatch'


class CredentialUnavailable(EmbedderError):
    reason = 'credential-unavailable'


class TlsRefused(EmbedderError):
    reason = 'tls-refused'


class EndpointUnreachable(EmbedderError):
    reason = 'endpoint-unreachable'
    retryable = True


class EmbedTimeout(EmbedderError):
    reason = 'timeout'
    retryable = True


class ProviderBusy(EmbedderError):
    reason = 'provider-busy'
    retryable = True


class ProviderServerError(EmbedderError):
    reason = 'provider-server-error'
    retryable = True


class ProviderAuthRefused(EmbedderError):
    reason = 'provider-auth-refused'


class ProviderRejected(EmbedderError):
    reason = 'provider-rejected-input'


class RedirectRefused(EmbedderError):
    reason = 'redirect-refused'


class ResponseTooLarge(EmbedderError):
    reason = 'response-too-large'


class MalformedResponse(EmbedderError):
    reason = 'malformed-response'


class ZeroNormVector(MalformedResponse):
    reason = 'zero-norm-vector'


class DimensionMismatch(MalformedResponse):
    reason = 'dimension-mismatch'


class InputRefused(EmbedderError):
    reason = 'input-refused'


class ProbeNotAcknowledged(EmbedderError):
    reason = 'probe-not-acknowledged'


# ---- the input template ------------------------------------------------------------------------------------------------

_PLACEHOLDER = re.compile(r'\{(text|title)\}')


def _check_template(value: object, what: str) -> str:
    if type(value) is not str or not 1 <= len(value) <= 256 or not value.isprintable():
        raise Invalid(what + ' template shape')
    rest = _PLACEHOLDER.sub('', value)
    if '{' in rest or '}' in rest:
        raise Invalid(what + ' template: only {text} and {title} placeholders are allowed')
    if len(re.findall(r'\{text\}', value)) != 1:
        raise Invalid(what + ' template: exactly one {text}')
    if len(re.findall(r'\{title\}', value)) > 1:
        raise Invalid(what + ' template: at most one {title}')
    return value


@dataclass(frozen=True)
class InputTemplates:
    """The query and the document templates of one model (the task prefixes of its card), one value.

    `{text}` is the input; `{title}` (documents) is the title, 'none' when there is none (EmbeddingGemma 2's own form).
    `version` is a digest of both templates and is what a configuration records as `input_template_version`, so the
    template text is part of the fingerprint.
    """
    query: str
    document: str

    def __post_init__(self):
        _check_template(self.query, 'query')
        _check_template(self.document, 'document')

    @property
    def version(self) -> str:
        canonical = json.dumps({'document': self.document, 'query': self.query, 'template_schema': 1}, sort_keys=True,
                               separators=(',', ':'), ensure_ascii=True)
        return 'tpl-' + hashlib.sha256(canonical.encode('ascii')).hexdigest()[:32]

    @staticmethod
    def _render(template: str, text: str, title: str) -> str:
        values = {'text': text, 'title': title}
        return _PLACEHOLDER.sub(lambda m: values[m.group(1)], template)   # one pass: inserted text is never re-expanded

    def render_query(self, text: str) -> str:
        return self._render(self.query, text, 'none')

    def render_document(self, text: str, title: str | None = None) -> str:
        return self._render(self.document, text, 'none' if title is None else title)


# EmbeddingGemma 2 (the card's task prefixes; design section 6.2) and bge-m3 (plain input): two configured templates.
EMBEDDINGGEMMA2 = InputTemplates(query='task: search result | query: {text}', document='title: {title} | text: {text}')
BGE_M3 = InputTemplates(query='{text}', document='{text}')


def build_config(templates: InputTemplates, *, provider_id: str, endpoint_identity: str, model_id: str, model_revision: str,
                 dimensions: int, secret_ref: str, metric: str = 'cosine', tokenizer: str, tokenizer_version: str,
                 normalization: str = 'l2', max_input_tokens: int = 2048, batch_size: int = 16, concurrency: int = 2,
                 timeout_ms: int = 30000, retry_budget: int = 2, egress_policy: str, activation: str) -> dict:
    """A validated provider configuration whose `input_template_version` is derived from `templates`.

    `egress_policy` and `activation` have no default: approving egress is the owner's explicit act (R-e), never a helper's
    guess. `activation` has one non-disabled value at migration 0010 ('fixture', the schema's CHECK); a real runtime uses it
    too. Registering the result (provider_registry.register) is the owner's act; this function registers nothing.
    """
    return validate({
        'schema_version': 1, 'provider_id': provider_id, 'adapter_version': ADAPTER_VERSION,
        'endpoint_identity': endpoint_identity, 'model_id': model_id, 'model_revision': model_revision,
        'dimensions': dimensions, 'metric': metric, 'tokenizer': tokenizer, 'tokenizer_version': tokenizer_version,
        'normalization': normalization, 'input_template_version': templates.version, 'secret_ref': secret_ref,
        'max_input_tokens': max_input_tokens, 'batch_size': batch_size, 'concurrency': concurrency,
        'timeout_ms': timeout_ms, 'retry_budget': retry_budget, 'egress_policy': egress_policy, 'activation': activation})


# ---- the client --------------------------------------------------------------------------------------------------------

def tls_context(*, ca_file: str | None = None, ca_data: str | None = None) -> ssl.SSLContext:
    """A verifying client context: the operator CA when given (the installer's), else the system store; TLS 1.2 or later."""
    context = ssl.create_default_context(cafile=ca_file, cadata=ca_data)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _float32(values: Sequence[float]) -> tuple:
    packed = struct.pack('<%df' % len(values), *values)
    return struct.unpack('<%df' % len(values), packed)


def _l2(values: tuple) -> tuple:
    norm = math.sqrt(sum(x * x for x in values))
    if not norm > 0.0 or not math.isfinite(norm):
        raise ValueError('zero norm')
    return _float32([x / norm for x in values])


class Embedder:
    """Embeds text for exactly one registered provider configuration. Build it with `for_registered`."""

    _KEY = object()

    def __init__(self, key, *, deployment_id, config_digest, config, identity, templates, resolve_secret, context, sleep, rng,
                 probe_only=False):
        if key is not Embedder._KEY:
            raise TypeError('an Embedder is built from a registered provider configuration: Embedder.for_registered')
        self.deployment_id = deployment_id
        self.config_digest = config_digest
        self.fingerprint = identity
        self.dimensions = config['dimensions']
        self._config = config
        self._templates = templates
        self._resolve_secret = resolve_secret
        self._context = context
        self._sleep = sleep
        self._rng = rng
        self._probe_only = probe_only
        parts = urllib.parse.urlsplit(config['endpoint_identity'])
        self._host = parts.hostname
        self._port = parts.port or 443
        self._path = (parts.path.rstrip('/') or '') + PATH_SUFFIX

    def __repr__(self):
        return 'Embedder(%s, %s)' % (self.fingerprint[:12], self._config['endpoint_identity'])

    @property
    def templates(self) -> InputTemplates:
        """The task-prefix templates this adapter renders with (their version is the registered one)."""
        return self._templates

    @classmethod
    def for_registered(cls, tx: FreshPrimaryTransaction, deployment_id: str, config_digest: str, *, templates: InputTemplates,
                       resolve_secret: Callable[[str], str], context: ssl.SSLContext | None = None,
                       sleep: Callable[[float], None] = time.sleep, rng: random.Random | None = None,
                       probe_only: bool = False) -> 'Embedder':
        """Read the registered configuration and build the adapter; no socket is opened here.

        Refused, in this order and before any network use: a digest the registry does not hold (ProviderNotRegistered);
        a stored row that is not a valid configuration or whose digest or fingerprint is not its own (ProviderNotRegistered);
        an adapter version that is not this adapter's, or a template version that is not the templates given
        (TemplateMismatch); an egress policy or activation that does not permit embedding (EgressRefused, egress.decide).
        `probe_only` builds an adapter that can only `probe` (the owner's explicit probe of a configuration that is
        registered but not yet activated, R-e): it is decided under the 'probe' intent and refuses every embedding call.
        """
        if not isinstance(templates, InputTemplates) or not callable(resolve_secret):
            raise ValueError('templates and resolve_secret are required')
        if context is None:
            context = tls_context()
        if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
            raise ValueError('a verifying TLS context is required')
        try:
            ref = provider_registry.get(tx, deployment_id, config_digest)
        except LookupError:
            raise ProviderNotRegistered('0' * 64) from None
        row = tx.execute(CONFIG_SQL, (ref.deployment_id, ref.config_digest)).fetchone()
        if row is None:
            raise ProviderNotRegistered(ref.fingerprint)
        stored = row['config']
        if isinstance(stored, str):
            stored = json.loads(stored)
        try:
            config = validate(stored)
            identity = fingerprint(config)
            digest = provider_registry.config_digest(config)
        except Invalid:
            raise ProviderNotRegistered(ref.fingerprint) from None
        if digest != ref.config_digest or identity != ref.fingerprint:
            raise ProviderNotRegistered(ref.fingerprint)
        if config['adapter_version'] != ADAPTER_VERSION or config['input_template_version'] != templates.version:
            raise TemplateMismatch(identity)
        egress.decide(config, 'probe' if probe_only else 'embed')
        return cls(cls._KEY, deployment_id=ref.deployment_id, config_digest=ref.config_digest, config=config, identity=identity,
                   templates=templates, resolve_secret=resolve_secret, context=context, sleep=sleep,
                   rng=rng if rng is not None else random.Random(), probe_only=probe_only)

    # ---- public calls ----

    def embed_documents(self, texts: Sequence[str], titles: Sequence[str | None] | None = None) -> tuple:
        """Vectors for document inputs (the document template), in input order."""
        egress.decide(self._config, 'embed')
        if self._probe_only:
            raise egress.EgressRefused('probe-only')
        texts = self._inputs(texts)
        if titles is not None and len(titles) != len(texts):
            raise InputRefused(self.fingerprint)
        rendered = [self._templates.render_document(t, None if titles is None else titles[i]) for i, t in enumerate(texts)]
        return self._embed(rendered, 'embed')

    def embed_query(self, text: str) -> tuple:
        """The vector of one query (the query template)."""
        egress.decide(self._config, 'query-embed')
        if self._probe_only:
            raise egress.EgressRefused('probe-only')
        (text,) = self._inputs([text])
        return self._embed([self._templates.render_query(text)], 'query-embed')[0]

    def probe(self, acknowledged: ProbeDisclosure) -> int:
        """One billable call, only after the owner acknowledged the disclosure of exactly this destination (R-e)."""
        disclosure = egress.probe_disclosure(self._config)
        if acknowledged != disclosure:
            raise ProbeNotAcknowledged(self.fingerprint)
        return len(self._embed([self._templates.render_query(PROBE_TEXT)], 'probe')[0])

    # ---- internals ----

    def _inputs(self, texts: Sequence[str]) -> list:
        if isinstance(texts, (str, bytes)) or not isinstance(texts, Sequence) or not 1 <= len(texts) <= 100000:
            raise InputRefused(self.fingerprint)
        for text in texts:
            if type(text) is not str or not 1 <= len(text) <= INPUT_CHARS_MAX:
                raise InputRefused(self.fingerprint)
        return list(texts)

    def _embed(self, rendered: list, intent: str) -> tuple:
        size = self._config['batch_size']
        batches = [rendered[i:i + size] for i in range(0, len(rendered), size)]
        if len(batches) == 1 or self._config['concurrency'] == 1:
            results = [self._call(batch, intent) for batch in batches]
        else:
            with ThreadPoolExecutor(max_workers=min(self._config['concurrency'], len(batches))) as pool:
                results = list(pool.map(lambda batch: self._call(batch, intent), batches))
        return tuple(vector for batch in results for vector in batch)

    def _token(self) -> str:
        token = None
        try:
            token = self._resolve_secret(self._config['secret_ref'])
        except Exception:
            token = None          # nothing of the resolver's failure is kept: it may name or quote the secret
        if (type(token) is not str or not 1 <= len(token) <= TOKEN_BYTES_MAX or not token.isascii()
                or not token.isprintable() or any(c.isspace() for c in token)):
            raise CredentialUnavailable(self.fingerprint)
        return token

    def _call(self, batch: list, intent: str) -> list:
        """One request for one batch, with the bounded retry the configuration allows; returns its vectors."""
        token = self._token()
        body = json.dumps({'model': self._config['model_id'], 'input': batch, 'encoding_format': 'float'},
                          separators=(',', ':'), ensure_ascii=True).encode('ascii')
        attempts = 1 + self._config['retry_budget']
        failure = None
        for attempt in range(attempts):
            if attempt:
                delay = min(BACKOFF_CAP_SECONDS, BACKOFF_BASE_SECONDS * (2 ** (attempt - 1)))
                if failure is not None and getattr(failure, 'retry_after', None):
                    delay = max(delay, min(RETRY_AFTER_CAP_SECONDS, failure.retry_after))
                self._sleep(delay + self._rng.uniform(0.0, 0.1))
            try:
                return self._once(body, token, len(batch), intent)
            except EmbedderError as error:
                error.attempts = attempt + 1
                if not error.retryable:
                    raise
                failure = error
        raise failure

    def _once(self, body: bytes, token: str, count: int, intent: str) -> list:
        egress.decide(self._config, intent)
        timeout = self._config['timeout_ms'] / 1000.0
        failure = None
        status = retry_after = payload = None
        connection = http.client.HTTPSConnection(self._host, self._port, timeout=timeout, context=self._context)
        try:
            connection.request('POST', self._path, body, {
                'Content-Type': 'application/json', 'Accept': 'application/json', 'Authorization': 'Bearer ' + token,
                'User-Agent': 'relaybrain-embedder/1'})
            response = connection.getresponse()
            status = response.status
            retry_after = response.getheader('Retry-After')
            payload = response.read(RESPONSE_BYTES_MAX + 1)
        except ssl.SSLError as error:
            failure = EmbedTimeout if 'timed out' in str(error) else TlsRefused
        except (socket.timeout, TimeoutError):
            failure = EmbedTimeout
        except (OSError, http.client.HTTPException):
            failure = EndpointUnreachable
        finally:
            connection.close()
        # Raised here, outside every except block: no exception of the transport (which can quote a host, a header or
        # a body) is kept as __context__ or __cause__ of the one the caller sees.
        if failure is not None:
            raise failure(self.fingerprint)
        if 300 <= status < 400:
            raise RedirectRefused(self.fingerprint)
        if status == 429:
            error = ProviderBusy(self.fingerprint)
            error.retry_after = _retry_after(retry_after)
            raise error
        if status in (401, 403):
            raise ProviderAuthRefused(self.fingerprint)
        if status == 408:
            raise EmbedTimeout(self.fingerprint)
        if 500 <= status < 600:
            raise ProviderServerError(self.fingerprint)
        if status != 200:
            raise ProviderRejected(self.fingerprint)
        if len(payload) > RESPONSE_BYTES_MAX:
            raise ResponseTooLarge(self.fingerprint)
        return self._vectors(payload, count)

    def _vectors(self, payload: bytes, count: int) -> list:
        failure = MalformedResponse
        slots = None
        try:
            slots = self._parse(payload, count)
        except _Reject as reject:
            failure = reject.kind
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            failure = MalformedResponse
        if slots is None:
            raise failure(self.fingerprint)
        return slots

    def _parse(self, payload: bytes, count: int) -> list:
        document = json.loads(payload)
        data = document['data']
        if type(data) is not list or len(data) != count:
            raise _Reject(MalformedResponse)
        slots = [None] * count
        for item in data:
            index, values = item['index'], item['embedding']
            if type(index) is not int or not 0 <= index < count or slots[index] is not None or type(values) is not list:
                raise _Reject(MalformedResponse)
            if len(values) != self.dimensions:
                raise _Reject(DimensionMismatch)
            if any(type(x) not in (int, float) or not math.isfinite(x) for x in values):
                raise _Reject(MalformedResponse)
            try:
                vector = _float32(values)
            except (OverflowError, struct.error):
                raise _Reject(MalformedResponse) from None
            if not all(math.isfinite(x) for x in vector):
                raise _Reject(MalformedResponse)
            if self._config['normalization'] == 'l2':
                try:
                    vector = _l2(vector)
                except ValueError:
                    raise _Reject(ZeroNormVector) from None
            slots[index] = vector
        return slots


class _Reject(Exception):
    """Internal: the parse refused the response; `kind` is the named error the caller sees."""

    def __init__(self, kind):
        super().__init__()
        self.kind = kind


def _retry_after(value: object) -> float | None:
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    return seconds if math.isfinite(seconds) and seconds > 0 else None
