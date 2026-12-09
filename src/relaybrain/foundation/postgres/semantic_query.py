"""Query-side vector embedding and pgvector retrieval for native Search / Explain (E1120, E1121).

Wraps VectorDriver (vector_search.py) so string search queries are embedded using the active
embedding model (bge-m3 via llama.cpp OpenAI-compatible /v1/embeddings with CLS pooling)
inside the search deadline budget, then queried against rb_model.projections.

When no active vector generation exists, or the embedder times out / is unreachable / fails,
raises SemanticFallback so Source._prepare_search cleanly falls back to keyword results with
retrieval.status="partial" and explicit fallback metadata (never failing the search with 503).
"""
import json
import math
import ssl
import struct
import time
import urllib.error
import urllib.request

from ..embedder import BGE_M3
from . import access_encoding as enc
from .vector_search import VectorDriver, VectorQuery

ACTIVE_GEN_CAP_SQL = (
    "SELECT generation_id,provider_config_id,embedding_fingerprint,dimensions,metric,status,indexed"
    " FROM rb_model.active_vector_generation(%s,%s)"
)
ACTIVE_GEN_DIRECT_SQL = (
    "SELECT h.generation_id,g.provider_config_id,g.embedding_fingerprint,g.dimensions,g.metric,g.status"
    " FROM rb_model.generation_heads h JOIN rb_model.processing_generations g"
    " ON g.deployment_id=h.deployment_id AND g.id=h.generation_id"
    " WHERE h.deployment_id=%s AND g.status='active'"
)


class SemanticFallback(Exception):
    """Signals Source._prepare_search to return keyword results with fallback metadata."""

    def __init__(self, retrieval_reason: str, fallback_reason: str):
        super().__init__(fallback_reason)
        self.retrieval_reason = retrieval_reason
        self.fallback_reason = fallback_reason


def _l2_normalize(values):
    floats = struct.unpack("<%df" % len(values), struct.pack("<%df" % len(values), *values))
    if any(not math.isfinite(x) for x in floats):
        raise ValueError("non-finite embedding")
    norm = math.sqrt(sum(x * x for x in floats))
    if norm <= 0.0 or not math.isfinite(norm):
        raise ValueError("zero-norm embedding")
    return tuple(x / norm for x in floats)


def _http_embed(endpoint: str, text: str, dimensions: int, timeout_s: float, *,
                ca_file: str | None = None, api_key_file: str | None = None) -> tuple:
    payload = json.dumps({"input": [BGE_M3.render_query(text)], "encoding_format": "float"},
                         ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if api_key_file is not None:
        try:
            with open(api_key_file, "r", encoding="ascii") as handle:
                token = handle.read().strip()
        except OSError:
            raise SemanticFallback("store-unavailable", "embedder_unavailable") from None
        if not token:
            raise SemanticFallback("store-unavailable", "embedder_unavailable")
        headers["Authorization"] = "Bearer " + token
    context = None
    if ca_file is not None:
        context = ssl.create_default_context(cafile=ca_file)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    req = urllib.request.Request(
        endpoint,
        data=payload,
        method="POST",
        headers=headers,
    )
    try:
        with urllib.request.urlopen(req, timeout=max(0.05, timeout_s), context=context) as resp:
            if getattr(resp, "status", 200) != 200:
                raise SemanticFallback("store-unavailable", "embedder_http_error")
            body = json.loads(resp.read(1 << 20).decode("utf-8"))
    except SemanticFallback:
        raise
    except TimeoutError:
        raise SemanticFallback("deadline", "embedder_timeout") from None
    except urllib.error.URLError as exc:
        if isinstance(getattr(exc, "reason", None), TimeoutError) or "timed out" in str(exc).lower():
            raise SemanticFallback("deadline", "embedder_timeout") from None
        raise SemanticFallback("store-unavailable", "embedder_unavailable") from None
    except (OSError, ValueError, UnicodeDecodeError):
        raise SemanticFallback("store-unavailable", "embedder_unavailable") from None

    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        raise SemanticFallback("store-unavailable", "embedder_bad_response")
    vec = data[0].get("embedding")
    if not isinstance(vec, list) or len(vec) != dimensions or any(type(x) not in (int, float) for x in vec):
        raise SemanticFallback("store-unavailable", "embedder_dimension_mismatch")
    try:
        return _l2_normalize(vec)
    except (OverflowError, struct.error, ValueError):
        raise SemanticFallback("store-unavailable", "embedder_bad_response") from None


class NativeSemanticQueryDriver:
    """Query-capable semantic leg bridging string queries -> active generation -> pgvector VectorDriver."""

    leg = "semantic"

    def __init__(
        self,
        deployment,
        pool,
        vector_driver: VectorDriver,
        *,
        chain=None,
        embedder_url=None,
        timeout_seconds: float = 2.0,
        embed_fn=None,
        ca_file=None,
        api_key_file=None,
    ):
        self.deployment = enc.uuid(deployment)
        self.pool = pool
        self.vector_driver = vector_driver
        self.chain = None if chain is None else enc.uuid(chain)
        self.embedder_url = embedder_url
        self.timeout_seconds = float(timeout_seconds)
        self.embed_fn = embed_fn
        self.ca_file = ca_file
        self.api_key_file = api_key_file

    def _active_generation(self):
        from psycopg.rows import dict_row
        with self.pool.connection(timeout=1.5) as conn:
            with conn.transaction():
                with conn.cursor(row_factory=dict_row) as cur:
                    if self.chain is not None:
                        return cur.execute(ACTIVE_GEN_CAP_SQL, (self.deployment, self.chain)).fetchone()
                    return cur.execute(ACTIVE_GEN_DIRECT_SQL, (self.deployment,)).fetchone()

    def query(self, q, ids, f, limit, deadline):
        if type(q) is VectorQuery:
            return self.vector_driver.query(q, ids, f, limit, deadline)
        if type(q) is not str or not q.strip():
            return []
        try:
            gen = self._active_generation()
        except TimeoutError:
            raise SemanticFallback("deadline", "embedder_store_timeout") from None
        except Exception:
            raise SemanticFallback("store-unavailable", "embedder_store_unavailable") from None
        if gen is None:
            raise SemanticFallback("store-unavailable", "no_active_generation")

        gen_id = str(gen["generation_id"])
        dims = int(gen["dimensions"])
        rem = deadline - time.monotonic()
        if rem < 0.05:
            raise SemanticFallback("deadline", "embedder_timeout")
        call_timeout = min(self.timeout_seconds, max(0.05, rem * 0.7))

        if self.embed_fn is not None:
            try:
                raw_vec = self.embed_fn(q, dims, call_timeout)
                vec = _l2_normalize(raw_vec)
            except SemanticFallback:
                raise
            except TimeoutError:
                raise SemanticFallback("deadline", "embedder_timeout") from None
            except Exception:
                raise SemanticFallback("store-unavailable", "embedder_unavailable") from None
            if len(vec) != dims:
                raise SemanticFallback("store-unavailable", "embedder_dimension_mismatch")
        elif self.embedder_url:
            vec = _http_embed(self.embedder_url, q, dims, call_timeout,
                              ca_file=self.ca_file, api_key_file=self.api_key_file)
        else:
            raise SemanticFallback("store-unavailable", "embedder_not_configured")

        return self.vector_driver.query(VectorQuery(gen_id, vec), ids, f, limit, deadline)


KEYWORD_ONLY_FALLBACK_REASON = "embedder_disabled"


class KeywordOnlySemanticLeg:
    """The semantic leg of a deployment installed keyword-only (`relaybrain install embedder --keyword-only`, E1121).

    It holds no pool and calls nothing: every string query raises SemanticFallback, so Source._prepare_search answers
    the keyword leg's results with retrieval.status="partial" (reason store-unavailable) and
    fallback={"mode": "keyword", "reason": "embedder_disabled"} instead of a bare complete answer that hides that meaning
    search did not run (E1126). Configured as the api.json driver entry {"type": "keyword-only"}.
    """

    leg = "semantic"
    compartments = None

    def query(self, q, ids, f, limit, deadline):
        raise SemanticFallback("store-unavailable", KEYWORD_ONLY_FALLBACK_REASON)
