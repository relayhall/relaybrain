"""Query-side vector embedding and pgvector retrieval for native Search / Explain (E1120, E1121).

Wraps VectorDriver (vector_search.py) so string search queries are embedded using the active
embedding model (bge-m3 via llama.cpp OpenAI-compatible /v1/embeddings with CLS pooling)
inside the search deadline budget, then queried against rb_model.projections.

When no active vector generation exists, or the embedder times out / is unreachable / fails,
raises SemanticFallback so Source._prepare_search cleanly falls back to keyword results with
retrieval.status="partial" and explicit fallback metadata (never failing the search with 503).
"""
import http.client
import json
import math
import os
import ssl
import struct
import threading
import time
import urllib.parse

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


_POOL_IDLE_MAX = 16
_RESPONSE_BYTES_MAX = 1 << 20


class _HttpEmbedClient:
    """Thread-safe keep-alive embedder client with cached SSLContext and stat-checked bearer key."""

    def __init__(self, endpoint: str, *, ca_file: str | None = None, api_key_file: str | None = None,
                 max_idle: int = _POOL_IDLE_MAX):
        parts = urllib.parse.urlsplit(endpoint)
        scheme = parts.scheme.lower()
        self._scheme = scheme
        self._host = parts.hostname or ""
        self._port = parts.port or (443 if scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path = path + "?" + parts.query
        self._path = path
        self._ca_file = ca_file
        self._api_key_file = api_key_file
        self._max_idle = max(1, int(max_idle))
        self._lock = threading.Lock()
        self._pool: list[http.client.HTTPConnection] = []
        self._closed = False
        self._ssl_sig: tuple[int, int, int] | None = None
        self._ssl_ctx: ssl.SSLContext | None = None
        self._key_sig: tuple[int, int, int] | None = None
        self._key_val: str | None = None

    @staticmethod
    def _stat_sig(path: str) -> tuple[int, int, int]:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size, st.st_ino)

    def _bearer_token(self) -> str | None:
        if self._api_key_file is None:
            return None
        try:
            sig = self._stat_sig(self._api_key_file)
            with self._lock:
                if self._key_sig == sig and self._key_val is not None:
                    return self._key_val
            with open(self._api_key_file, "r", encoding="ascii") as handle:
                token = handle.read().strip()
        except (OSError, UnicodeDecodeError):
            with self._lock:
                self._key_sig = None
                self._key_val = None
            raise SemanticFallback("store-unavailable", "embedder_unavailable") from None
        if not token:
            with self._lock:
                self._key_sig = None
                self._key_val = None
            raise SemanticFallback("store-unavailable", "embedder_unavailable")
        with self._lock:
            self._key_sig = sig
            self._key_val = token
        return token

    def _ssl_context(self) -> ssl.SSLContext | None:
        if self._scheme != "https":
            return None
        sig: tuple[int, int, int] | None = None
        if self._ca_file is not None:
            try:
                sig = self._stat_sig(self._ca_file)
            except OSError:
                with self._lock:
                    self._ssl_sig = None
                    self._ssl_ctx = None
                raise SemanticFallback("store-unavailable", "embedder_unavailable") from None
        with self._lock:
            if self._ssl_ctx is not None and self._ssl_sig == sig:
                return self._ssl_ctx
        try:
            context = ssl.create_default_context(cafile=self._ca_file)
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            context.minimum_version = ssl.TLSVersion.TLSv1_2
        except (OSError, ssl.SSLError, ValueError):
            raise SemanticFallback("store-unavailable", "embedder_unavailable") from None
        with self._lock:
            self._ssl_sig = sig
            self._ssl_ctx = context
        return context

    def _acquire(self, timeout_s: float) -> tuple[http.client.HTTPConnection, bool]:
        with self._lock:
            if self._pool:
                conn = self._pool.pop()
                conn.timeout = timeout_s
                if conn.sock is not None:
                    try:
                        conn.sock.settimeout(timeout_s)
                    except OSError:
                        try:
                            conn.close()
                        except OSError:
                            pass
                        conn = None
                if conn is not None:
                    return conn, True
        if self._scheme == "https":
            return http.client.HTTPSConnection(self._host, self._port, timeout=timeout_s, context=self._ssl_context()), False
        return http.client.HTTPConnection(self._host, self._port, timeout=timeout_s), False

    def _release(self, conn: http.client.HTTPConnection, keep: bool) -> None:
        if not keep:
            try:
                conn.close()
            except OSError:
                pass
            return
        with self._lock:
            if self._closed or len(self._pool) >= self._max_idle:
                drop = True
            else:
                self._pool.append(conn)
                drop = False
        if drop:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        with self._lock:
            self._closed = True
            conns = self._pool
            self._pool = []
        for conn in conns:
            try:
                conn.close()
            except OSError:
                pass

    def embed(self, text: str, dimensions: int, timeout_s: float) -> tuple:
        if self._scheme not in ("http", "https") or not self._host:
            raise SemanticFallback("store-unavailable", "embedder_not_configured")
        payload = json.dumps({"input": [BGE_M3.render_query(text)], "encoding_format": "float"},
                             ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json", "Connection": "keep-alive"}
        token = self._bearer_token()
        if token is not None:
            headers["Authorization"] = "Bearer " + token

        deadline = time.monotonic() + max(0.05, timeout_s)
        for attempt in range(2):
            rem = max(0.05, deadline - time.monotonic())
            conn, reused = self._acquire(rem)
            keep = False
            try:
                conn.request("POST", self._path, body=payload, headers=headers)
                resp = conn.getresponse()
                status = resp.status
                raw = resp.read(_RESPONSE_BYTES_MAX + 1)
                conn_hdr = (resp.getheader("Connection") or "").lower()
                keep = status == 200 and resp.version == 11 and "close" not in conn_hdr and len(raw) <= _RESPONSE_BYTES_MAX
            except (http.client.RemoteDisconnected, http.client.BadStatusLine, ConnectionResetError, BrokenPipeError):
                self._release(conn, False)
                if attempt == 0 and reused and deadline - time.monotonic() > 0.02:
                    continue
                raise SemanticFallback("store-unavailable", "embedder_unavailable") from None
            except TimeoutError:
                self._release(conn, False)
                raise SemanticFallback("deadline", "embedder_timeout") from None
            except ssl.SSLError as exc:
                self._release(conn, False)
                if "timed out" in str(exc).lower():
                    raise SemanticFallback("deadline", "embedder_timeout") from None
                raise SemanticFallback("store-unavailable", "embedder_unavailable") from None
            except (OSError, http.client.HTTPException):
                self._release(conn, False)
                raise SemanticFallback("store-unavailable", "embedder_unavailable") from None
            self._release(conn, keep)

            if status != 200:
                raise SemanticFallback("store-unavailable", "embedder_http_error")
            if len(raw) > _RESPONSE_BYTES_MAX:
                raise SemanticFallback("store-unavailable", "embedder_unavailable")
            try:
                body = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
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
        raise SemanticFallback("store-unavailable", "embedder_unavailable")


def _http_embed(endpoint: str, text: str, dimensions: int, timeout_s: float, *,
                ca_file: str | None = None, api_key_file: str | None = None,
                client: _HttpEmbedClient | None = None) -> tuple:
    if client is not None:
        return client.embed(text, dimensions, timeout_s)
    ad_hoc = _HttpEmbedClient(endpoint, ca_file=ca_file, api_key_file=api_key_file, max_idle=1)
    try:
        return ad_hoc.embed(text, dimensions, timeout_s)
    finally:
        ad_hoc.close()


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
        self._client = (
            _HttpEmbedClient(embedder_url, ca_file=ca_file, api_key_file=api_key_file)
            if embedder_url
            else None
        )

    def close(self) -> None:
        if self._client is not None:
            self._client.close()

    def _embed_for_dims(self, text: str, dims: int, call_timeout: float) -> tuple:
        if self.embed_fn is not None:
            try:
                raw_vec = self.embed_fn(text, dims, call_timeout)
                vec = _l2_normalize(raw_vec)
            except SemanticFallback:
                raise
            except TimeoutError:
                raise SemanticFallback("deadline", "embedder_timeout") from None
            except Exception:
                raise SemanticFallback("store-unavailable", "embedder_unavailable") from None
            if len(vec) != dims:
                raise SemanticFallback("store-unavailable", "embedder_dimension_mismatch")
            return vec
        if self._client is not None:
            return self._client.embed(text, dims, call_timeout)
        raise SemanticFallback("store-unavailable", "embedder_not_configured")

    def warm(self, sample_text: str = "warmup", timeout_seconds: float | None = None) -> bool:
        """Warm TLS/key state and one keep-alive embedder connection cleanly; returns False if unavailable."""
        try:
            gen = self._active_generation()
            if gen is None:
                return False
            dims = int(gen["dimensions"])
            t_out = self.timeout_seconds if timeout_seconds is None else float(timeout_seconds)
            self._embed_for_dims(sample_text, dims, max(0.05, t_out))
            return True
        except Exception:
            return False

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
        vec = self._embed_for_dims(q, dims, call_timeout)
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
