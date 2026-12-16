"""Isolated HTTP-only PostgreSQL composition. Not wired into runtime.build.

No connection creation, lifecycle thread, privilege installation or SQLite
fallback. All connections and clock admission are explicitly supplied by the
reviewed isolated harness. Public request data cannot supply adapters.
"""
import base64
import dataclasses
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import queue
import re
import threading
from threading import Lock, BoundedSemaphore
import time
from uuid import uuid4
from fastmcp import FastMCP
from jsonschema.exceptions import ValidationError
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect
from starlette.responses import Response, JSONResponse
from starlette.routing import Route, Mount
from ...security import Guardian, _verify_assertion, AssertionRefused, filter_normalize, fence
from ...service import validate, rrf, ratings, store_notes, RANK_AGREEMENT_K, Unavailable
from ...control import Denied, StoreUnavailable, AuditUnavailable as ControlAuditUnavailable
from ...budget import search_deadline, deadline_fired
from ...query_rules import analyze_query, _fold_title
from ...drivers.fabric import ATTACHMENT_CATEGORY, ATTACHMENT_MAX_BYTES, ref_path, split_frontmatter
from ...bm25 import MIN_TOKEN_CHARS as _SNIP_MIN_TOK, STOPWORDS as _SNIP_STOP
LARGE_MEDIA_CATEGORY = "relaybrain:large-media"
LARGE_MEDIA_CHUNK_BYTES = 4194304
LARGE_MEDIA_MAX_BYTES = 268435456
_SNAPSHOT_PREFIX = "relaybrain:note-"
_SNAPSHOT_SUFFIX = "-report-snapshot"
_MOC_CATEGORY = "relaybrain:note-moc"
_CANONICAL_CATEGORY = "relaybrain:note-canonical"


def _is_snapshot_category(category):
    return isinstance(category, str) and category.startswith(_SNAPSHOT_PREFIX) and category.endswith(_SNAPSHOT_SUFFIX)


_GOV_SNIP_LINK_RE = re.compile(
    r"\[((?:\\[\[\]\\]|[^\[\]\r\n])*)\]\((?:rb:link/[0-9a-f]{32}|rh-handle:[^()\s]*|relayhall:[^()\s]*|sha256:[^()\s]*)\)"
)
_WIKI_SNIP_LINK_RE = re.compile(r"\[\[([^\]]+)\]\]")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_UNESCAPE_SNIP_RE = re.compile(r"\\([\\\[\]])")
_SNIP_WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{1,63}")


def _clean_link_label(raw_label: str) -> str:
    label = _UNESCAPE_SNIP_RE.sub(r"\1", raw_label)
    if "|" in label:
        label = label.split("|", 1)[1]
    return label.strip()


def _strip_leading_metadata(text: str) -> str:
    _, body = split_frontmatter(text[:262144])
    if body is text and (text.startswith("---\n") or text.startswith("---\r\n")):
        lines = text.splitlines()[1:]
        idx = 0
        while idx < len(lines):
            ln = lines[idx].strip()
            if not ln or re.match(r"^[A-Za-z0-9_.-]+\s*:", ln) or ln.startswith("- "):
                idx += 1
                continue
            break
        if idx == len(lines):
            return ""
        body = "\n".join(lines[idx:])
    body = _HTML_COMMENT_RE.sub(" ", body)
    return body.lstrip()


def _clean_prose_text(raw: str) -> str:
    cleaned = _GOV_SNIP_LINK_RE.sub(lambda m: _clean_link_label(m.group(1)), raw)
    cleaned = _WIKI_SNIP_LINK_RE.sub(lambda m: _clean_link_label(m.group(1)), cleaned)
    return " ".join(cleaned.split())


def _native_snippet(text: str, query: str = "", max_chars: int = 380) -> str:
    """Build a front-matter-free, link-cleaned search excerpt preferring the best query-matching prose chunk."""
    body = _strip_leading_metadata(text)
    if not body:
        return ""
    q_toks = [
        tok.lower()
        for tok in _SNIP_WORD_RE.findall(query or "")
        if len(tok) >= _SNIP_MIN_TOK and tok.lower() not in _SNIP_STOP
    ]
    raw_chunks = [c.strip() for c in re.split(r"\n\s*\n+", body) if c.strip()]
    chunks = [_clean_prose_text(c) for c in raw_chunks]
    chunks = [c for c in chunks if c and not re.fullmatch(r"[-*_]{3,}", c)]
    if not chunks:
        return ""
    best_chunk = chunks[0]
    if q_toks:
        best_score = 0
        for ch in chunks:
            low = ch.lower()
            score = sum(1 for t in set(q_toks) if t in low)
            if score > best_score:
                best_score = score
                best_chunk = ch
        if best_score == 0 and len(chunks) > 1 and chunks[0].startswith("#"):
            best_chunk = chunks[1]
    elif len(chunks) > 1 and chunks[0].startswith("#"):
        best_chunk = f"{chunks[0]} \u2014 {chunks[1]}"
    if len(best_chunk) <= max_chars:
        return best_chunk
    start = 0
    if q_toks:
        low = best_chunk.lower()
        positions = [low.find(t) for t in q_toks if low.find(t) >= 0]
        if positions:
            first_pos = min(positions)
            if first_pos > max_chars // 2:
                start = max(0, first_pos - 60)
                if start > 0:
                    sp = best_chunk.find(" ", start)
                    if 0 <= sp < first_pos:
                        start = sp + 1
    window = best_chunk[start:start + max_chars]
    if start + max_chars < len(best_chunk) and max_chars > 20:
        cut = window.rfind(" ")
        if cut > max_chars // 2:
            window = window[:cut]
        window = window.rstrip(" ,.;:-") + "..."
    return window[:max_chars]


def _native_snapshot_key(category, title, text):
    """Collapse key for report snapshots derived from frontmatter report-id or normalized title."""
    if not _is_snapshot_category(category):
        return None
    family = category[len(_SNAPSHOT_PREFIX):-len(_SNAPSHOT_SUFFIX)]
    meta, _ = split_frontmatter(text[:65536])
    if family:
        val = meta.get(f"{family}-report-id")
        if isinstance(val, str) and val.strip():
            return f"{category}:{val.strip()}"
    return f"{category}:title:{(title or '').strip()}"


def _native_authority_weight(category):
    if category == _CANONICAL_CATEGORY:
        return 1.20
    if _is_snapshot_category(category):
        return 0.60
    return 1.0


def _native_rank_results(hydrated, filtered_rankings, legs, categories_filter, limit):
    """Rank native search candidates with weighted RRF, authority weights, MOC filter, and snapshot collapse."""
    scores = {}
    for ranking, leg in zip(filtered_rankings, legs):
        leg_weight = 0.5 if leg == "lexical" else 1.0
        for rank, ref in enumerate(dict.fromkeys(ranking), 1):
            scores[ref] = scores.get(ref, 0.0) + leg_weight / (RANK_AGREEMENT_K + rank)
    allow_moc = bool(categories_filter and _MOC_CATEGORY in categories_filter)
    weighted = []
    for ref, sc in scores.items():
        head, _data, _ext, _snippet, text, _orig_ref = hydrated[ref]
        if not allow_moc and head.category == _MOC_CATEGORY:
            continue
        w = _native_authority_weight(head.category)
        sk = _native_snapshot_key(head.category, head.title, text)
        weighted.append((-(sc * w), ref, sc * w, sk))
    weighted.sort(key=lambda item: (item[0], item[1]))
    seen_snapshots = set()
    out = []
    for _neg, ref, weighted_score, sk in weighted:
        if sk is not None:
            if sk in seen_snapshots:
                continue
            seen_snapshots.add(sk)
        out.append((ref, weighted_score))
        if len(out) >= limit:
            break
    return out
from ...drivers import vault_notes as vn
from ... import notes_door, stats_door
from ... import compartment_fields as cf
from . import final_access as fa
from . import import_alias
from . import owner_only
from . import access_encoding as enc
from .semantic_query import SemanticFallback
from . import access_release as rel
from . import neighbourhood as nb
from . import cas as _cas
from .cas_files import open_cas_file
from .authority import resolve_current
from .protocols import VerifiedClaims, Deployment, AuthorityDenied, AuthorityUnavailable
from types import SimpleNamespace
from .codemap_client import CodemapClientError, CodemapUnavailableError
from .transaction_bridge import _Transaction
from .lifecycle import _transaction, _one
from .native_repository import run_transient_retried
from .channel_samples import ChannelSamples


class ByteReadGateExceeded(Exception):
    """In-flight byte-read concurrency limit exceeded (2 per account / 4 global, non-queueing; §9.2)."""


class ByteReadGate:
    """Non-queueing in-flight byte-read concurrency gate (default: 2 per account / 4 global; §9.2)."""

    def __init__(self, per_account: int = 2, global_limit: int = 4):
        if type(per_account) is not int or per_account < 1 or type(global_limit) is not int or global_limit < per_account:
            raise ValueError("invalid byte-read gate bounds")
        self.per_account = per_account
        self.global_limit = global_limit
        self._lock = Lock()
        self._global_inflight = 0
        self._by_account: dict[str, int] = {}

    @contextmanager
    def acquire(self, account: str):
        key = str(account or "")
        with self._lock:
            acct_cur = self._by_account.get(key, 0)
            if acct_cur >= self.per_account or self._global_inflight >= self.global_limit:
                raise ByteReadGateExceeded("byte_read_gate_exceeded")
            self._by_account[key] = acct_cur + 1
            self._global_inflight += 1
        try:
            yield
        finally:
            with self._lock:
                rem = self._by_account.get(key, 1) - 1
                if rem <= 0:
                    self._by_account.pop(key, None)
                else:
                    self._by_account[key] = rem
                self._global_inflight = max(0, self._global_inflight - 1)


def hydrate(cas_root, digest, *, cas_backend=None):
    """The verified bytes of one CAS object (the get path and the CAS writer's read-back): opened through
    cas_backend (when configured) or cas_files.open_cas_file (the sharded cas_path, then a legacy flat file),
    at most 16 MiB, sha256 equal to the digest."""
    if cas_backend is not None:
        try:
            data = cas_backend.get(digest)
        except Exception:
            raise ContentRefused() from None
        if not isinstance(data, (bytes, bytearray)):
            raise ContentRefused()
        data = bytes(data)
    else:
        try:
            with open_cas_file(cas_root, digest) as file:
                data = file.read(16777217)
        except (OSError, _cas.ContentConflict):
            raise ContentRefused() from None
    if len(data) > 16777216 or enc.sha(data) != digest:
        raise ContentRefused()
    return data


def measure_hydrate_cost(cas_root, digest: str | None = None, *, byte_length: int = 16777216, windows: int = 64) -> dict:
    """Measure the full-file read + sha256 cost of hydrate() on a 16 MiB object across 256 KiB windows (§9.2)."""
    root = Path(cas_root)
    window_bytes = max(1, byte_length // max(1, windows))
    t0 = time.perf_counter()
    data = hydrate(root, digest)
    t1 = time.perf_counter()
    single_ms = max(0.001, (t1 - t0) * 1000.0)
    t2 = time.perf_counter()
    for i in range(windows):
        d = hydrate(root, digest)
        _ = d[i * window_bytes : (i + 1) * window_bytes]
    t3 = time.perf_counter()
    full_ms = max(0.001, (t3 - t2) * 1000.0)
    return {
        "byte_length": len(data),
        "windows": windows,
        "window_bytes": window_bytes,
        "single_hydrate_ms": single_ms,
        "full_64_windows_ms": full_ms,
    }


def filter_hash(normalized):
    # Exact JCS subset: fixed ASCII object keys, integer 2, arrays of scalar
    # strings; no floats or arbitrary keys. Array order is already normalized.
    enc.require(type(normalized) is dict and set(normalized) <= {"version", "kinds", "categories"}
        and type(normalized.get("version")) is int and normalized["version"] == 2 and "kinds" in normalized, "filter hash subset")
    for key in ("kinds", "categories"):
        if key in normalized:
            enc.require(type(normalized[key]) is list, "filter array")
            for value in normalized[key]:
                enc.scalar(value)
    return enc.sha(json.dumps(normalized, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


@dataclass(frozen=True)
class Admitted:
    claims: VerifiedClaims
    audiences: tuple
    verified: tuple
    expiry_ns: int
    admin: bool = False


def admit_claims(guardian, assertion):
    """PG adapter v1 bounds AFTER unchanged shared crypto, not a new verifier."""
    raw = _verify_assertion(assertion, guardian.keys, guardian.issuer, guardian.audience)
    try:
        audience = raw["aud"]
        if type(audience) is str:
            audiences = (audience,)
        else:
            enc.require(type(audience) is list, "audience type")
            audiences = tuple(audience)
        enc.require(1 <= len(audiences) <= 16, "audience count")
        for member in audiences:
            enc.require(bool(enc.scalar(member, 256)), "empty audience")
        enc.require(guardian.audience in audiences, "audience binding")
        enc.require(bool(enc.scalar(raw["sub"], 256)), "subject")
        enc.scalar(raw["jti"], 256)
        enc.scalar(raw["iss"], 256)
        enc.require(type(raw["grp"]) is list and len(raw["grp"]) <= 256, "groups")
        for g in raw["grp"]:
            enc.scalar(g, 256)
        claims = VerifiedClaims(raw["iss"], guardian.audience, raw["sub"], tuple(raw["grp"]))
        return Admitted(claims, audiences, (raw["sub"], raw["jti"], raw["iss"], guardian.audience, raw["act"]), raw["exp"] * 1000000000, admin=bool(raw.get("adm") is True))
    except (ValueError, KeyError, TypeError):
        raise AssertionRefused() from None


@dataclass(frozen=True)
class Failure:
    status: int
    body: bytes


def failed(status, code):
    return Failure(status, json.dumps({"error": code}, separators=(",", ":")).encode())


class ContentRefused(Exception):
    pass


class NotAvailableYetError(Exception):
    pass


class NotesDoorMissing(Exception):
    pass


class NotesInvalidRequest(ValueError):
    pass


class RequestOwner:
    """Single worker owns decision custody even if the ASGI waiter disconnects."""

    def __init__(self, source, tool, capture, truncated, operation=None):
        self.source = source
        self.tool = tool
        self.capture = capture
        self.truncated = truncated
        self.started_at = time.monotonic()
        self.release_deadline = None
        # The note neighbourhood read is audited as tool 'get' (notes design v1.2 section 6); its operation differs.
        self.operation = operation or tool
        self.neighbourhood = None
        self.id = str(uuid4())
        self.lock = Lock()
        self.suppressed = False
        self.state = "open"
        self.admitted = None
        self.request_hash = None
        self.query_hash = None
        self.attempt = None
        self.prepared = None
        self.assertion = None

    def suppress(self):
        with self.lock:
            self.suppressed = True

    def wanted(self):
        with self.lock:
            return not self.suppressed

    def release_window_open(self):
        return self.release_deadline is None or time.monotonic() < self.release_deadline

    def _deny(self, reason, status, code, *, evaluate=False):
        if self.state != "open":
            return failed(503, "unavailable")
        self.state = "inflight"
        fp = self.request_hash or enc.invalid_request(self.source.deployment.id, self.tool, self.capture, self.truncated)
        verified = self.admitted.verified if self.admitted else (None,) * 5
        try:
            with self.source.checkout() as c:
                fa.deny_request(
                    c, self.source.deployment, self.source.chain, self.id, fp, self.tool, reason,
                    verified=verified, query_hash=self.query_hash, evaluate=evaluate, repository=self.source.repository,
                )
            self.state = "committed"
            if code in ("content_refused", "content_changed", "not_available_yet"):
                out_code = "content_changed" if code == "content_changed" else ("not_available_yet" if code == "not_available_yet" else "refused")
                return Failure(200, json.dumps({"protocol_version": 2, "status": "refused", "code": out_code}, separators=(",", ":")).encode())
            return failed(status, code)
        except Exception:
            self.state = "suppressed"
            return failed(503, "unavailable")

    def run(self):
        try:
            if self.truncated:
                self.tool = "request"
                return self._deny("invalid_request", 413, "invalid_request")
            try:
                r = json.loads(self.capture)
                if type(r) is not dict:
                    raise ValueError()
            except (ValueError, TypeError, UnicodeError):
                self.tool = "request"
                return self._deny("invalid_request", 400, "invalid_request")
            self.assertion = r.get("assertion", "")
            try:
                self.admitted = admit_claims(self.source.guardian, self.assertion)
            except AssertionRefused:
                return self._deny("assertion_invalid", 403, "refused")
            try:
                f = filter_normalize(r.get("filter"))
                enc.require(set(f.get("categories", ())) <= self.source.categories | self._alias_categories(r), "category")
                r = {**r, "filter": f}
                if self.operation in ("links", "backlinks", "list", "edges"):
                    enc.require(set(r) <= notes_door.KEYS[self.operation], "notes keys")
                    enc.require(type(r.get("protocol_version")) is int and r["protocol_version"] == 2, "protocol")
                    if self.operation in notes_door.STARTED:
                        enc.require(isinstance(r.get("ref"), str) and isinstance(r.get("compartment_id"), str), "notes start")
                    fh = filter_hash(f)
                    params = {k: v for k, v in r.items() if k not in ("assertion", "filter")}
                    params["filter_hash"] = fh
                    canonical_params = json.dumps(params, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
                    self.request_hash = enc.door_fingerprint(self.source.deployment.id, self.assertion, self.operation, canonical_params)
                    self.attempt = fa.Attempt(
                        self.id, self.request_hash, "request", enc.sha(self.assertion.encode()),
                        self.admitted.claims, self.admitted.verified, None, (),
                        tuple(f["kinds"]), tuple(f.get("categories", ())), None,
                    )
                elif self.operation == "neighbourhood":
                    validate("filter", f)
                    fh = filter_hash(f)
                    if type(r) is not dict or not isinstance(r.get("ref"), str):
                        raise ValueError("neighbourhood ref")
                    kf_store = self.source._store_for(r["ref"])
                    if kf_store is not None and getattr(kf_store, "notes", None) is not None:
                        self.neighbourhood = _kf_neighbourhood_request(r)
                    else:
                        self.neighbourhood = nb.request(r)
                    depth, after = self.neighbourhood
                    self.request_hash = enc.neighbourhood_fingerprint(
                        self.source.deployment.id, self.assertion, fh,
                        reference=r["ref"], compartment=r["compartment_id"], depth=depth, after=after,
                    )
                    # No compartment narrowing: the neighbours may sit in any Compartment of the caller's scope; the
                    # start's compartment is pinned by its head (Source.prepare), which finalize re-reads.
                    self.attempt = fa.Attempt(
                        self.id, self.request_hash, "get", enc.sha(self.assertion.encode()),
                        self.admitted.claims, self.admitted.verified, None, (),
                        tuple(f["kinds"]), tuple(f.get("categories", ())), None,
                    )
                else:
                    schema_name = "sourceSearchRequest" if self.tool in ("search", "explain") else "sourceGetRequest"
                    validate(schema_name, r)
                    fh = filter_hash(f)
                    if self.tool in ("search", "explain"):
                        codemap_flags(r)
                        self.release_deadline = search_deadline(self.started_at, r.get("budget_ms"))
                        self.request_hash = enc.request_fingerprint(
                            self.source.deployment.id, self.tool, self.assertion, fh,
                            query=r["q"], limit=r.get("limit", 8),
                        )
                        self.query_hash = enc.sha(r["q"].encode())
                    else:
                        self.request_hash = enc.request_fingerprint(
                            self.source.deployment.id, "get", self.assertion, fh,
                            reference=r["ref"], compartment=r["compartment_id"], limit_bytes=r["limitBytes"],
                            offset=r.get("continueFrom", 0), content_hash=r.get("contentHash"), if_none_match=r.get("ifNoneMatch"),
                        )
                    self.attempt = fa.Attempt(
                        self.id, self.request_hash, self.tool, enc.sha(self.assertion.encode()),
                        self.admitted.claims, self.admitted.verified, self.query_hash,
                        (r["compartment_id"],) if self.tool == "get" else (),
                        tuple(f["kinds"]), tuple(f.get("categories", ())), r.get("contentHash"),
                    )
            except (ValueError, TypeError, KeyError, ValidationError, UnicodeError):
                self.request_hash = None
                self.query_hash = None
                return self._deny("invalid_request", 400, "invalid_request")
            self.prepared = self.source.prepare(self, r, f)
            return self.finish()
        except NotesDoorMissing:
            return failed(404, "not_found")
        except NotesInvalidRequest:
            return self._deny("invalid_request", 400, "invalid_request")
        except ByteReadGateExceeded:
            return self._deny("store_unavailable", 429, "unavailable", evaluate=True)
        except ContentRefused:
            return self._deny("content_refused", 403, "content_refused", evaluate=True)
        except NotAvailableYetError:
            return self._deny("store_unavailable", 200, "not_available_yet", evaluate=True)
        except AuthorityDenied:
            return self._deny("authority_refused", 403, "refused", evaluate=True)
        except Exception:
            return self._deny("store_unavailable", 503, "unavailable", evaluate=self.admitted is not None)

    def finish(self):
        if not self.release_window_open():
            return self._deny("store_unavailable", 503, "unavailable", evaluate=True)
        self.state = "inflight"
        try:
            with self.source.checkout() as c:
                envelope = fa.finalize(
                    c, self.source.deployment, self.source.chain, self.attempt, self.prepared,
                    assertion_current=self.same_assertion, repository=self.source.repository,
                )
            self.state = "committed"
            return envelope if self.release_window_open() else failed(503, "unavailable")
        except fa.AuditedDenied as e:
            self.state = "committed"
            if e.reason in ("content_refused", "content_changed") and (
                self.tool == "get" or self.operation in ("links", "backlinks", "neighbourhood", "list", "edges")
            ):
                code = "content_changed" if e.reason == "content_changed" else "refused"
                return Failure(200, json.dumps({"protocol_version": 2, "status": "refused", "code": code}, separators=(",", ":")).encode())
            return failed(403, "refused")
        except Exception:
            self.state = "suppressed"
            return failed(503, "unavailable")

    def _alias_categories(self, r):
        """A get on an old `kf:` ref no driver serves (design 4.6): its pinned filter may name the `kf:*` categories the
        pinned descriptor version declared, which this source no longer lists. Nothing else widens the filter rule."""
        if self.tool == "get" and self.operation == "get" and import_alias.wanted(r.get("ref")) \
                and getattr(self.source, "_store_for", lambda _reference: None)(r.get("ref")) is None:
            return import_alias.ALIAS_CATEGORIES
        return frozenset()

    def same_assertion(self):
        try:
            return admit_claims(self.source.guardian, self.assertion) == self.admitted
        except AssertionRefused:
            return False


class Dispatcher:
    """Fixed eight workers / 32 reservations, including expired queued jobs.

    Do not cancel queued Futures and release their slots early: an unresponsive
    driver must not permit an unbounded underlying executor queue.
    """

    def __init__(self):
        self.pool = ThreadPoolExecutor(max_workers=8)
        self.slots = BoundedSemaphore(32)

    def submit(self, driver, q, scope, f, limit, deadline):
        return self.submit_work(driver.query, (q, scope, f, limit, deadline), deadline)

    def submit_work(self, work, args, deadline):
        if not self.slots.acquire(False):
            return None

        def run():
            try:
                if time.monotonic() >= deadline:
                    raise TimeoutError()
                result = work(*args)
                if time.monotonic() >= deadline:
                    raise TimeoutError()
                return result
            finally:
                self.slots.release()

        try:
            return self.pool.submit(run)
        except BaseException:
            self.slots.release()
            raise

    def close(self):
        self.pool.shutdown(wait=False, cancel_futures=False)


COMPLETE = {"status": "complete", "reasons": []}
# CodeMap v2 (CQ4, design section 5.1.4; slice CM-2a): `include_codemap` / `codemap_only` on sourceSearchRequest. Prose
# search never reads a repository compartment (rb_access.native_scope leaves them out, 0028); CodeMap hits come only
# from the codemap-service channel (slice CM-5), which this build does not have. So a request that asks for CodeMap
# answers its prose part as before and reports the CodeMap part as store-unavailable (design section 2.1, "when
# --with-codemap is not enabled"); `codemap_only` skips the prose stores entirely. Absent or false, nothing changes.
CODEMAP_UNAVAILABLE = ("store-unavailable",)


def codemap_flags(r):
    """(include_codemap, codemap_only) of a schema-valid search request; codemap_only without include_codemap is refused."""
    include = r.get("include_codemap") is True
    only = r.get("codemap_only") is True
    enc.require(include or not only, "codemap_only needs include_codemap")
    return include, only


ERASURE_DECLARATION = {"protocol_version": 1, "kinds": ["note"]}
DOCUMENT_ERASURE_DECLARATION = {"protocol_version": 1, "kinds": ["note", "document"]}


def _row_value(row, index, name):
    return row[name] if isinstance(row, dict) or hasattr(row, "keys") else row[index]


def wire_catalog(source, ids):
    """{compartment id: (kind, stable_id)} for `ids`, read from this deployment's compartment catalog (S0b, design v0.2
    section 3 G2/C1): the native repository's catalog capability, or rb_authority.compartments directly. A source
    without a checkout (a unit-test stub) has no catalog: {} (no fields, which the core refuses for a Project-only
    caller). A failed read answers unavailable, never an answer that cannot state its compartments."""
    ids = sorted({i for i in ids if isinstance(i, str)})
    checkout = getattr(source, "checkout", None)
    if not ids or checkout is None:
        return {}
    repository = getattr(source, "repository", None)
    wanted = set(ids)

    def _once(cur):
        if repository is not None:
            rows = repository.catalog(cur)
        else:
            cur.execute(
                "SELECT id::text AS id, kind, stable_id FROM rb_authority.compartments"
                " WHERE deployment_id=%s AND id=ANY(%s::uuid[])", (source.deployment.id, ids))
            rows = cur.fetchall()
        out = {}
        for row in rows:
            cid = str(_row_value(row, 0, "id"))
            if cid in wanted:
                out[cid] = (_row_value(row, 1, "kind"), _row_value(row, 2, "stable_id"))
        return out

    try:
        with checkout() as c:
            return run_transient_retried(c, _once, transaction=_transaction)
    except Exception:
        raise AuthorityUnavailable("compartment catalog unavailable") from None


def annotate_compartments(source, answer):
    """Set compartment.kind / compartment.project on every released compartment object of `answer` (S0b)."""
    ids = cf.compartment_ids(answer)
    return cf.annotate(answer, wire_catalog(source, ids) if ids else {})


class Source:
    """Only explicit native PostgreSQL knowledge source; isolated Guardian cannot hold SQLite control."""

    def __init__(
        self, guardian, deployment, chain, checkout, cas, drivers, categories, bounds, monitor_ready, *,
        repository=None, ready=None, document_erasure=False,
        governor=None, notes_driver=None, stats_control=None,
        query_rules=None, enable_mcp=False, cas_backend=None, max_document=16 * 1024 * 1024,
        max_concurrency: int = 24, byte_read_per_account: int = 8, byte_read_global_limit: int = 16,
        codemap_client=None, with_codemap: bool = False, codemap_secret_error: str | None = None,
    ):
        if type(max_concurrency) is not int or not 1 <= max_concurrency <= 128:
            raise ValueError("max_concurrency")
        enc.require(type(document_erasure) is bool, "document erasure switch")
        enc.require(type(guardian) is Guardian and guardian.control is None and type(guardian._channel_sink) is ChannelSamples, "isolated Guardian")
        enc.require(type(deployment) is Deployment and guardian.issuer == deployment.issuer and guardian.audience == deployment.audience, "deployment")
        enc.uuid(deployment.id)
        enc.uuid(chain)
        enc.require(guardian._channel_sink.deployment == deployment.id and guardian._channel_sink.chain == chain, "channel segment binding")
        for value in (deployment.issuer, deployment.audience):
            enc.require(bool(enc.scalar(value, 256)), "configured identity")
        bounds.validate()
        enc.require(1 <= len(drivers) <= 8, "driver bound")
        if repository is not None:
            from .native_repository import NativeRepository
            enc.require(type(repository) is NativeRepository and repository.deployment == deployment.id and repository.chain == chain, "native repository binding")
        self.repository = repository
        self.ready = ready
        self.document_erasure = document_erasure
        self.guardian = guardian
        self.deployment = deployment
        self.chain = chain
        self.checkout = checkout
        self.cas = Path(cas)
        self.cas_backend = cas_backend
        self.max_document = int(max_document)
        self.drivers = tuple(drivers)
        self.categories = frozenset(categories)
        self.bounds = bounds
        self.monitor = monitor_ready
        self.governor = governor
        self.notes_driver = notes_driver if notes_driver is not None else next((d for d in self.drivers if getattr(d, "notes", None) is not None), None)
        self.stats_control = stats_control
        self.query_rules = query_rules
        self.enable_mcp = bool(enable_mcp)
        self._hydration = threading.local()
        self.dispatch = Dispatcher()
        self.capacity = BoundedSemaphore(max_concurrency)
        self.byte_read_gate = ByteReadGate(per_account=byte_read_per_account, global_limit=byte_read_global_limit)
        self.codemap_client = codemap_client
        self.with_codemap = bool(with_codemap)
        self.codemap_secret_error = codemap_secret_error

    def _store_for(self, reference):
        if not isinstance(reference, str):
            return None
        for d in getattr(self, "drivers", ()):
            prefix = getattr(d, "ref_prefix", None)
            if isinstance(prefix, str) and prefix and reference.startswith(prefix) and callable(getattr(d, "hydrate", None)):
                return d
        return None

    def _driver_setting(self, store, name, default):
        if getattr(self, name, None) is not None:
            return getattr(self, name)
        if store is not None and hasattr(store, name):
            return getattr(store, name)
        for d in getattr(self, "drivers", ()):
            if hasattr(d, name):
                return getattr(d, name)
        return default

    def descriptor(self):
        """The v2 knowledge-source block this native source can state about itself (the same shape as Service.descriptor)."""
        classes = [{"key": "documents", "content": "mixed"}]
        categories = set(self.categories)
        if self.with_codemap:
            classes.append({"key": "codemap", "content": "code"})
            categories.add("relaybrain:codemap")
        block = {"protocol_version": 2, "compartment_mode": "dynamic-opaque", "classes": classes, "categories": sorted(categories)}
        if self.repository is not None:
            block["erasure"] = json.loads(json.dumps(DOCUMENT_ERASURE_DECLARATION if self.document_erasure else ERASURE_DECLARATION))
        notes_drv = getattr(self, "notes_driver", None) or next((d for d in getattr(self, "drivers", ()) if getattr(d, "notes", None) is not None), None)
        if notes_drv is not None:
            desc_notes = getattr(notes_drv, "descriptor_notes", None)
            block["notes"] = dict(desc_notes) if isinstance(desc_notes, dict) else {"protocol_version": 1, "links": True, "list": True}
        if self.governor is not None and hasattr(self.governor, "descriptor_write"):
            write_block = self.governor.descriptor_write()
            block["write"] = write_block
            if "document" in (write_block.get("kinds") or ()):
                categories.add(LARGE_MEDIA_CATEGORY)
                block["categories"] = sorted(categories)
        return block

    def prefilter(self, owner):
        with self.checkout() as c:
            def _scope_once(cur):
                return self.repository.scope(cur, owner.admitted.claims, self.deployment) if self.repository is not None else resolve_current(owner.admitted.claims, self.deployment, _Transaction(cur))
            return run_transient_retried(c, _scope_once, transaction=_transaction)

    def _hydrate_external(self, store, reference, f, scope):
        deadline = getattr(self._hydration, "deadline", None)
        if deadline is None:
            deadline = time.monotonic() + getattr(store, "deadline_seconds", 2.5)
        self._require_hydration_time()
        try:
            item = store.hydrate(reference, scope, deadline)
        except Denied:
            raise ContentRefused() from None
        self._require_hydration_time()
        try:
            compartment = item["compartment"]
            sha256 = item["sha256"]
            title = item["title"]
            kind = item["kind"]
            category = item["category"]
            label = item["label"]
            owner_only = item.get("owner_only") is True
            data = item["data"]
            raw_snippet = item.get("snippet")
        except (KeyError, TypeError):
            raise ContentRefused() from None
        owned = getattr(scope, "owned_compartment_ids", ())
        if (
            compartment not in scope.compartment_ids
            or (owner_only and compartment not in owned)
            or kind not in f["kinds"]
            or ("categories" in f and category not in f["categories"])
        ):
            raise ContentRefused()
        max_len = ATTACHMENT_MAX_BYTES if category == ATTACHMENT_CATEGORY else getattr(self, "max_document", 16777216)
        if not isinstance(data, bytes) or len(data) > max_len or enc.sha(data) != sha256:
            raise ContentRefused()
        orig_ref = item.get("original") if (category == ATTACHMENT_CATEGORY and isinstance(item.get("original"), str)) else None
        ext = fa.ExternalCandidateHead(
            reference=reference,
            compartment=compartment,
            content_hash=sha256,
            total_bytes=len(data),
            title=title,
            label=label,
            kind=kind,
            category=category,
            owner_only=owner_only,
        )
        snippet = raw_snippet[:380] if isinstance(raw_snippet, str) else data[:380].decode("utf-8", "replace")
        return ext.to_head(), data, ext, snippet, orig_ref

    def _codemap_scope(self, owner):
        if self.repository is None:
            return SimpleNamespace(compartment_ids=(), owned_compartment_ids=())
        with self.checkout() as c:
            def _once(cur):
                return self.repository.codemap_scope(cur, owner.admitted.claims, self.deployment)
            return run_transient_retried(c, _once, transaction=_transaction)

    def _hydrate_codemap(self, owner, reference, compartment_id, f):
        if not self.with_codemap or self.codemap_client is None:
            raise ContentRefused()
        if "code" not in f["kinds"] or ("categories" in f and "relaybrain:codemap" not in f["categories"]):
            raise ContentRefused()
        cm_scope = self._codemap_scope(owner)
        if compartment_id not in cm_scope.compartment_ids:
            raise ContentRefused()
        try:
            payload = self.codemap_client.call(
                "/internal/codemap/hydrate",
                {"ref": reference, "compartment_id": compartment_id},
                authorized_compartment_ids=(compartment_id,),
                decision_id=owner.attempt.decision_id,
            )
        except CodemapClientError:
            raise ContentRefused() from None
        data = base64.b64decode(payload["content_base64"])
        digest = enc.sha(data)
        if digest != payload["sha256"]:
            raise ContentRefused()
        ext = fa.ExternalCandidateHead(
            reference=reference,
            compartment=compartment_id,
            label=compartment_id[:128],
            content_hash=digest,
            total_bytes=len(data),
            kind="code",
            category="relaybrain:codemap",
            title=reference[:400],
        )
        return ext.to_head(), data, ext, None, None

    def _require_hydration_time(self):
        deadline = getattr(self._hydration, "deadline", None)
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError()

    def _hydrate_candidate(self, owner, reference, f, scope, *, owner_checked=False):
        store = self._store_for(reference)
        if store is not None:
            return self._hydrate_external(store, reference, f, scope)
        head, data = self.hydrate(owner, reference, f, scope, owner_checked=owner_checked)
        self._require_hydration_time()
        return head, data, None, _native_snippet(data.decode("utf-8", "replace")), None

    def _owner_only_chain(self):
        """The bound chain of the owner-only rule's store functions in capability mode; None in direct mode."""
        return self.repository.chain if self.repository is not None else None

    def _filter_hidden_search_candidates(self, references, scope):
        """Batch-check native search candidate refs against owner-only rules once per settled driver wave."""
        if not references:
            return frozenset()
        native_refs = [ref for ref in references if self._store_for(ref) is None]
        if not native_refs:
            return frozenset()
        if (owner_only.is_hidden is owner_only._DEFAULT_IS_HIDDEN
                and not any(isinstance(ref, str) and owner_only._REF.fullmatch(ref) for ref in native_refs)):
            return frozenset()
        deadline = getattr(self._hydration, "deadline", None)
        if deadline is None:
            deadline = getattr(self, "_search_batch_deadline", None)
        with self.checkout() as c:
            def _hidden_once(cur):
                return owner_only.hidden_candidate_refs(cur, self.deployment.id, self._owner_only_chain(), native_refs, scope)
            return run_transient_retried(c, _hidden_once, transaction=_transaction, deadline=deadline)

    def _native_head(self, reference, f, scope, *, owner_checked=False):
        try:
            enc.ref(reference)
        except ValueError:
            raise ContentRefused() from None
        deadline = getattr(self._hydration, "deadline", None)
        self._require_hydration_time()
        with self.checkout() as c:
            def _head_once(cur):
                head = fa._head(cur, self.deployment.id, reference, self.repository)
                self._require_hydration_time()
                # E1439 (1): an imported private object answers every reader but its owner like an absent ref.
                if (not owner_checked and head is not None
                        and owner_only.is_hidden(cur, self.deployment.id, self._owner_only_chain(), head, scope)):
                    return None
                return head
            head = run_transient_retried(c, _head_once, transaction=_transaction,
                                         deadline=deadline, before=self._require_hydration_time)
        if (head is None or head.compartment not in scope.compartment_ids or head.kind not in f["kinds"]
            or ("categories" in f and head.category not in f["categories"])):
            raise ContentRefused()
        head.entry()
        return head

    @staticmethod
    def _parse_large_media_manifest(manifest_bytes: bytes, total_bytes: int) -> dict:
        try:
            doc = json.loads(manifest_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, TypeError):
            raise ContentRefused() from None
        if (not isinstance(doc, dict) or doc.get("version") != 1
                or type(doc.get("total_bytes")) is not int or doc["total_bytes"] != total_bytes
                or not (1 <= total_bytes <= LARGE_MEDIA_MAX_BYTES)
                or not isinstance(doc.get("whole_sha256"), str)
                or len(doc["whole_sha256"]) != 64
                or not isinstance(doc.get("chunks"), list) or not doc["chunks"]):
            raise ContentRefused()
        cursor = 0
        for idx, ch in enumerate(doc["chunks"]):
            if (not isinstance(ch, dict) or type(ch.get("index")) is not int or ch["index"] != idx
                    or type(ch.get("offset")) is not int or ch["offset"] != cursor
                    or type(ch.get("length")) is not int or not (1 <= ch["length"] <= LARGE_MEDIA_CHUNK_BYTES)
                    or not isinstance(ch.get("sha256"), str) or len(ch["sha256"]) != 64):
                raise ContentRefused()
            cursor += ch["length"]
        if cursor != total_bytes:
            raise ContentRefused()
        return doc

    def hydrate_manifest_window(self, head, offset: int, limit_bytes: int, manifest_bytes: bytes | None = None) -> tuple[bytes, str]:
        """Read and verify ONLY the CAS manifest plus the chunks intersecting [offset, offset + limit_bytes)."""
        if manifest_bytes is None:
            manifest_bytes = hydrate(self.cas, head.content_hash, cas_backend=getattr(self, "cas_backend", None))
            if enc.sha(manifest_bytes) != head.content_hash:
                raise ContentRefused()
        manifest = self._parse_large_media_manifest(manifest_bytes, head.total_bytes)
        total = head.total_bytes
        if offset > total or (offset == total and total > 0):
            raise ContentRefused()
        end = min(total, offset + int(limit_bytes))
        out = bytearray()
        cas_be = getattr(self, "cas_backend", None)
        for ch in manifest["chunks"]:
            ch_off = ch["offset"]
            ch_len = ch["length"]
            ch_end = ch_off + ch_len
            if ch_end <= offset:
                continue
            if ch_off >= end:
                break
            chunk_bytes = hydrate(self.cas, ch["sha256"], cas_backend=cas_be)
            if len(chunk_bytes) != ch_len or enc.sha(chunk_bytes) != ch["sha256"]:
                raise ContentRefused()
            sl_start = max(0, offset - ch_off)
            sl_end = min(ch_len, end - ch_off)
            out.extend(chunk_bytes[sl_start:sl_end])
        return bytes(out), manifest["whole_sha256"]

    def hydrate(self, owner, reference, f, scope, *, owner_checked=False):
        store = self._store_for(reference)
        if store is not None:
            head, data, _ext, _snip, _orig = self._hydrate_external(store, reference, f, scope)
            return head, data
        head = self._native_head(reference, f, scope, owner_checked=owner_checked)
        self._require_hydration_time()
        if head.category == LARGE_MEDIA_CATEGORY:
            manifest_bytes = hydrate(self.cas, head.content_hash, cas_backend=getattr(self, "cas_backend", None))
            if enc.sha(manifest_bytes) != head.content_hash:
                raise ContentRefused()
            self._parse_large_media_manifest(manifest_bytes, head.total_bytes)
            return head, manifest_bytes
        data = hydrate(self.cas, head.content_hash, cas_backend=getattr(self, "cas_backend", None))
        if len(data) != head.total_bytes or enc.sha(data) != head.content_hash:
            raise ContentRefused()
        return head, data

    def neighbourhood(self, owner, r, f, scope):
        """One page of a note's neighbourhood (notes design v1.2 section 6; neighbourhood.py states the rules)."""
        store = self._store_for(r["ref"])
        if store is not None and getattr(store, "notes", None) is not None:
            return self._prepare_kf_neighbourhood(owner, store, r, f, scope)
        depth, after = owner.neighbourhood
        if "categories" not in f:
            f = {**f, "categories": sorted(self.categories)}
        start, _ = self.hydrate(owner, r["ref"], f, scope)
        if start.compartment != r["compartment_id"] or not nb.is_note_head(start):
            raise ContentRefused()
        chain = self.repository.chain if self.repository is not None else None
        with self.checkout() as c:
            def _walk_once(cur):
                # E1439 (1): the walk never enters a compartment holding imported objects this caller may not read, so
                # it never walks to or through a hidden note (fail closed: that compartment's native notes are not
                # neighbours for this caller either).
                hidden = owner_only.hidden_compartments(cur, self.deployment.id, chain, scope.compartment_ids,
                                                        owner_only.owned_of(scope))
                walk_ids = [cid for cid in scope.compartment_ids if str(cid) not in hidden]
                p = nb.parameters(self.deployment.id, start.reference, walk_ids, f, depth, after)
                rows, references = nb.walk(cur, p, chain)
                page = rows[:nb.PAGE_NODES]
                heads = []
                for reference, _d, _l, _b in page:
                    head = fa._head(cur, self.deployment.id, reference, self.repository)
                    if head is None:
                        raise ContentRefused()
                    head.entry()
                    heads.append(head)
                return rows, references, page, heads
            rows, references, page, heads = run_transient_retried(c, _walk_once, transaction=_transaction)

        def node(head):
            return {"ref": head.reference, "title": head.title[:400], "contentKind": head.kind, "category": head.category,
                "compartment": {"id": head.compartment, "label": head.label[:128]}}

        truncated = len(rows) > nb.PAGE_NODES
        response = {"protocol_version": 2, "status": "neighbourhood", "start": {**node(start), "references": references},
            "nodes": [{**node(h), "depth": d, "linked": l, "backlinked": b} for h, (_r, d, l, b) in zip(heads, page)],
            "truncated": truncated, "retrieval": {"status": "complete", "reasons": []}}
        if truncated:
            response["after"] = nb.cursor(page[-1][1], page[-1][0])
        annotate_compartments(self, response)
        result = fa.Prepared("neighbourhood", (start, *heads), nb.body(response))
        result.fingerprint()
        return result

    def _prepare_kf_neighbourhood(self, owner, store, r, f, scope):
        try:
            try:
                result, refs = store.notes.neighbourhood(r, scope, f)
                notes_door.checked(result, "neighbourhood")
                result = notes_door._recheck("neighbourhood", result, self.prefilter(owner), driver=store)
                notes_door.checked(result, "neighbourhood")
            finally:
                if hasattr(store.notes, "clear_cluster_guards"):
                    store.notes.clear_cluster_guards()
        except vn.Refused:
            raise ContentRefused() from None
        except vn.NotAvailableYet:
            raise NotAvailableYetError() from None
        except (ValueError, TypeError, KeyError) as exc:
            raise NotesInvalidRequest(str(exc)) from None
        except (StoreUnavailable, TimeoutError, notes_door.AnswerContract):
            raise AuthorityUnavailable("notes door unavailable") from None
        released_nodes = [result["start"]] + list(result["nodes"])
        if len(released_nodes) > 25:
            raise AuthorityUnavailable("answer bound")
        ext_heads = []
        deadline = time.monotonic() + getattr(store, "deadline_seconds", 2.5)
        for node in released_nodes:
            _head, _data, ext, _snip = self._hydrate_kf_neighbourhood_node(store, node["ref"], scope, deadline)
            ext_heads.append(ext)
        annotate_compartments(self, result)
        body = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(body) > notes_door.MAX_ANSWER_BYTES:
            raise AuthorityUnavailable("answer bound")
        prep = fa.Prepared("neighbourhood", tuple(e.to_head() for e in ext_heads), body, external_heads=tuple(ext_heads))
        prep.fingerprint()
        return prep

    def _hydrate_kf_neighbourhood_node(self, store, reference, scope, deadline):
        try:
            item = store.hydrate(reference, scope, deadline)
        except Denied:
            raise ContentRefused() from None
        try:
            compartment = item["compartment"]
            sha256 = item["sha256"]
            title = item["title"]
            kind = item["kind"]
            category = item["category"]
            label = item["label"]
            owner_only = item.get("owner_only") is True
            data = item["data"]
        except (KeyError, TypeError):
            raise ContentRefused() from None
        owned = getattr(scope, "owned_compartment_ids", ())
        if (compartment not in scope.compartment_ids
                or (owner_only and compartment not in owned)
                or not isinstance(data, bytes)
                or len(data) > getattr(self, "max_document", 16777216)
                or enc.sha(data) != sha256):
            raise ContentRefused()
        ext = fa.ExternalCandidateHead(
            reference=reference,
            compartment=compartment,
            content_hash=sha256,
            total_bytes=len(data),
            title=title,
            label=label,
            kind=kind,
            category=category,
            owner_only=owner_only,
        )
        return ext.to_head(), data, ext, ""

    def _prepare_notes(self, owner, r, f, scope):
        notes_driver = getattr(self, "notes_driver", None) or next((d for d in getattr(self, "drivers", ()) if getattr(d, "notes", None) is not None), None)
        if notes_driver is None or getattr(notes_driver, "notes", None) is None:
            raise NotesDoorMissing()
        op = owner.operation
        try:
            try:
                result, refs = getattr(notes_driver.notes, op)(r, scope, f)
                notes_door.checked(result, op)
                result = notes_door._recheck(op, result, self.prefilter(owner), driver=notes_driver)
            finally:
                if hasattr(notes_driver.notes, "clear_cluster_guards"):
                    notes_driver.notes.clear_cluster_guards()
        except vn.Refused:
            raise ContentRefused() from None
        except vn.NotAvailableYet:
            raise NotAvailableYetError() from None
        except (ValueError, TypeError, KeyError) as exc:
            raise NotesInvalidRequest(str(exc)) from None
        except (StoreUnavailable, TimeoutError, notes_door.AnswerContract):
            raise AuthorityUnavailable("notes door unavailable") from None
        out_refs = (
            [refs[0]] + [x["ref"] for x in result[notes_door._nodes(op, result)]]
            if op in notes_door.STARTED
            else ([x["ref"] for x in result["notes"]] if op == "list" else refs)
        )
        annotate_compartments(self, result)
        notes_door.checked(result, op)
        body = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(out_refs) > 25 or len(body) > notes_door.MAX_ANSWER_BYTES:
            raise AuthorityUnavailable("answer bound")
        prep = fa.Prepared("door", (), body)
        prep.fingerprint()
        return prep

    def _populate_released_ratings(self, q, released, released_meta):
        for leg_name, score_key in (("lexical", "bm25"), ("semantic", "dense")):
            indices = [
                i for i, item in enumerate(released)
                if released_meta[i][3] is not None and leg_name in item.get("explain", {}).get("retrievers", ())
            ]
            indices.sort(key=lambda i: (
                0 if (released_meta[i][3].get("legScores") or {}).get(score_key) is not None else 1,
                -((released_meta[i][3].get("legScores") or {}).get(score_key) or 0.0),
                i,
            ))
            for rank, i in enumerate(indices, 1):
                released[i]["explain"].setdefault("legs", {})[leg_name] = rank
        for i, item in enumerate(released):
            path, raw_title, body_text, note, store = released_meta[i]
            if note is not None and "legs" in item.get("explain", {}):
                item["explain"]["legs"] = dict(sorted(item["explain"]["legs"].items()))
            if not self._driver_setting(store, "match", False) and note is None:
                continue
            words = word_match_share(q, raw_title, body_text)
            match_obj = {"words": words}
            if note is not None:
                leg_scores = note.get("legScores") or {}
                if "dense" in leg_scores:
                    match_obj["meaning"] = round(min(1.0, max(0.0, float(leg_scores["dense"]))), 2)
                if "wordScoreRaw" in note:
                    match_obj["wordScoreRaw"] = note["wordScoreRaw"]
            thresholds = self._driver_setting(store, "rating_thresholds", None)
            if thresholds is not None:
                tm, tw = thresholds["meaning"], thresholds["words"]
                meaning_val = match_obj.get("meaning")
                is_weak = (meaning_val is None or meaning_val < tm) and (words < tw)
                match_obj["strength"] = "weak" if is_weak else "strong"
            item["match"] = match_obj

    @staticmethod
    def _apply_s2_order(released, released_meta, analysis):
        rules_active = set(analysis["reading"]["rules"])
        exact_tokens = set(analysis["r1_tokens"]) | set(analysis["r2_tokens"]) | set(analysis["r3_tokens"])
        folded_title = analysis["folded_title"]
        scored_order = []
        for idx, (item, (path, raw_title, body_text, _note, _store)) in enumerate(zip(released, released_meta)):
            legs = item.get("explain", {}).get("legs") or {}
            lex_r = legs.get("lexical")
            sem_r = legs.get("semantic")
            if rules_active & {"R1", "R2", "R3"} and (lex_r is not None or sem_r is not None):
                w_rrf = (2.0 / (RANK_AGREEMENT_K + lex_r) if lex_r is not None else 0.0) + (
                    1.0 / (RANK_AGREEMENT_K + sem_r) if sem_r is not None else 0.0
                )
            else:
                w_rrf = item["score"]
            title_hit = "R7" in rules_active and bool(folded_title and _fold_title(raw_title) == folded_title)
            haystack = f"{path}\n{raw_title}".casefold()
            token_hit = bool(exact_tokens and any(tok in haystack for tok in exact_tokens))
            applied = []
            if title_hit:
                applied.append("R7")
            for r_code, toks in (("R1", analysis["r1_tokens"]), ("R2", analysis["r2_tokens"]), ("R3", analysis["r3_tokens"])):
                if r_code in rules_active and any(tok in haystack for tok in toks):
                    applied.append(r_code)
            scored_order.append((0 if (title_hit or token_hit) else 1, -w_rrf, idx, item, (path, raw_title, body_text, _note, _store), applied))
        scored_order.sort(key=lambda entry: (entry[0], entry[1], entry[2]))
        for new_idx, (_tier, _neg, old_idx, item, _meta, applied) in enumerate(scored_order):
            if new_idx < old_idx and applied and "match" in item:
                item["match"]["rules"] = applied
        released[:] = [entry[3] for entry in scored_order]
        released_meta[:] = [entry[4] for entry in scored_order]

    def _superseded(self, owner, results, noted, scope, f, deadline):
        self._hydration.deadline = deadline
        try:
            for item in results:
                path = (noted.get(item["ref"]) or {}).get("supersededPath")
                if path is None:
                    continue
                item["superseded"] = {}
                store = self._store_for(item["ref"])
                ref = store.ref_for(path) if store is not None and callable(getattr(store, "ref_for", None)) else None
                if ref is None or not owner.wanted() or time.monotonic() >= deadline:
                    continue
                try:
                    head, _data, _ext, _snip, _orig = self._hydrate_candidate(owner, ref, f, scope)
                    if time.monotonic() >= deadline:
                        continue
                except Exception:
                    continue
                item["superseded"] = {"by": {"ref": ref, "compartment": {"id": head.compartment, "label": head.label[:128]}}}
        finally:
            self._hydration.deadline = None

    def _search_codemap(self, owner, query, limit):
        if not self.with_codemap or self.codemap_client is None:
            return [], [], CODEMAP_UNAVAILABLE
        cm_scope = self._codemap_scope(owner)
        if not cm_scope.compartment_ids:
            return [], [], ()
        try:
            payload = self.codemap_client.call(
                "/internal/codemap/search",
                {"q": query, "limit": min(int(limit), 25)},
                authorized_compartment_ids=cm_scope.compartment_ids,
                decision_id=owner.attempt.decision_id,
            )
        except TimeoutError:
            return [], [], ("deadline",)
        except CodemapClientError:
            return [], [], CODEMAP_UNAVAILABLE
        items = []
        ext_heads = []
        for hit in (payload.get("results") or [])[:min(int(limit), 25)]:
            ref = str(hit["ref"])
            comp = hit["compartment"]
            comp_id = str(comp["id"])
            comp_label = str(comp.get("label") or comp_id)[:128]
            title = str(hit.get("title") or ref)[:400]
            snippet = str(hit.get("snippet") or "")[:380]
            digest = enc.sha(f"{ref}:{title}:{snippet}".encode("utf-8"))
            ext = fa.ExternalCandidateHead(
                reference=ref,
                compartment=comp_id,
                label=comp_label,
                content_hash=digest,
                total_bytes=len(snippet.encode("utf-8")),
                kind="code",
                category="relaybrain:codemap",
                title=title,
            )
            ext_heads.append(ext)
            items.append({
                "ref": ref,
                "title": fence(title),
                "snippet": fence(snippet),
                "contentKind": "code",
                "category": "relaybrain:codemap",
                "compartment": {"id": comp_id, "label": comp_label},
                "score": float(hit.get("score", 0.0)),
            })
        return items, ext_heads, ()

    def _hydrate_for_search(self, owner, reference, f, scope, prepare_until, owner_checked=False):
        if not owner.wanted():
            raise TimeoutError()
        self._hydration.deadline = prepare_until
        try:
            head, data, ext, snippet, orig_ref = self._hydrate_candidate(owner, reference, f, scope, owner_checked=owner_checked)
            if time.monotonic() >= prepare_until:
                raise TimeoutError()
            return head, data, ext, snippet, data.decode("utf-8", "replace"), orig_ref
        finally:
            self._hydration.deadline = None

    def _prepare_search(self, owner, r, f, scope):
        limit = min(int(r.get("limit", 8)), 25)
        budget = r.get("budget_ms")
        if owner.release_deadline is None:
            owner.release_deadline = search_deadline(time.monotonic(), budget)
        # Retrieval and hydration share the existing smaller cutoff. Assembly, current
        # authorization and release confirmation get the remaining source budget.
        prepare_until = owner.release_deadline - min(0.5, search_deadline(0.0, budget) / 5)
        include_codemap, codemap_only = codemap_flags(r)
        codemap_items, codemap_exts, codemap_reasons = (
            self._search_codemap(owner, r["q"], limit) if include_codemap else ([], [], ())
        )
        if codemap_only or (not scope.compartment_ids and not codemap_items):
            retrieval = {"status": "partial", "reasons": list(codemap_reasons)} if codemap_reasons else dict(COMPLETE)
            response = {"protocol_version": 2, "results": codemap_items[:limit], "retrieval": retrieval}
            validate("sourceSearchResponse", response)
            body = json.dumps(response, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
            if len(body) > 262144:
                raise AuthorityUnavailable("response oversize")
            prep = fa.Prepared(
                "results",
                tuple(e.to_head() for e in codemap_exts[:limit]),
                body,
                status=retrieval["status"],
                reasons=tuple(codemap_reasons),
                external_heads=tuple(codemap_exts[:limit]),
            )
            prep.fingerprint()
            return prep
        futures = []
        failures = []
        leg_of = {}
        for driver in getattr(self, "drivers", ()):
            compartments = getattr(driver, "compartments", None)
            if getattr(driver, "ref_prefix", None) == "kf:":
                if not any(True for _ in scope):
                    continue
                driver_scope = scope
            else:
                ids = set(scope.compartment_ids)
                if compartments is not None:
                    ids &= set(compartments)
                if not ids:
                    continue
                driver_scope = ids
            driver_limit = limit if getattr(driver, "ref_prefix", None) == "kf:" else min(25, max(limit, 25))
            future = self.dispatch.submit(driver, r["q"], driver_scope, f, driver_limit, prepare_until)
            if future is None:
                failures.append("store-unavailable")
            else:
                futures.append(future)
                leg_of[future] = getattr(driver, "leg", None)
        if not futures and not failures:
            retrieval = {"status": "partial", "reasons": list(codemap_reasons)} if codemap_reasons else dict(COMPLETE)
            response = {"protocol_version": 2, "results": codemap_items[:limit], "retrieval": retrieval}
            validate("sourceSearchResponse", response)
            body = json.dumps(response, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
            prep = fa.Prepared(
                "results",
                tuple(e.to_head() for e in codemap_exts[:limit]),
                body,
                status=retrieval["status"],
                reasons=tuple(codemap_reasons),
                external_heads=tuple(codemap_exts[:limit]),
            )
            prep.fingerprint()
            return prep
        semantic_fallback = None
        completed_rankings = {}
        pending = set(futures)
        attempted = set()
        checked_refs = set()
        hidden_refs = set()
        candidates = deque()
        hydrated = {}
        hydration = None
        reference = None
        hydration_stopped = False

        while pending or candidates or hydration is not None:
            remaining = prepare_until - time.monotonic()
            if remaining <= 0:
                failures.append("deadline")
                if any(leg_of[future] == "semantic" for future in pending):
                    semantic_fallback = {"mode": "keyword", "reason": "embedder_timeout"}
                # Running and expired queued work retain their Dispatcher slots until terminal.
                break

            if hydration is None and candidates and not hydration_stopped:
                reference = candidates.popleft()
                attempted.add(reference)
                hydration = self.dispatch.submit_work(
                    self._hydrate_for_search,
                    (owner, reference, f, scope, prepare_until, reference in checked_refs),
                    prepare_until,
                )
                if hydration is None:
                    # No more hydration is admitted for this request after capacity was refused.
                    failures.append("store-unavailable")
                    hydration_stopped = True
                    candidates.clear()

            waiting = pending if hydration is None else pending | {hydration}
            if not waiting:
                break
            done, _ = wait(waiting, timeout=max(0, prepare_until - time.monotonic()), return_when=FIRST_COMPLETED)
            if not done:
                continue

            if hydration in done:
                try:
                    hydrated[reference] = hydration.result()
                except ContentRefused:
                    pass
                except TimeoutError:
                    failures.append("deadline")
                    hydration_stopped = True
                    candidates.clear()
                except StoreUnavailable:
                    failures.append("store-unavailable")
                hydration = None

            settled_drivers = pending & done
            pending -= settled_drivers
            for future in futures:
                if future not in settled_drivers:
                    continue
                leg = leg_of[future]
                try:
                    ranking = future.result()
                    enc.require(isinstance(ranking, list) and len(ranking) <= 25
                                and all(type(ref) is str for ref in ranking), "bounded refs")
                    completed_rankings[future] = ranking
                except SemanticFallback as fb:
                    failures.append(fb.retrieval_reason)
                    if leg == "semantic":
                        semantic_fallback = {"mode": "keyword", "reason": fb.fallback_reason}
                except TimeoutError:
                    failures.append("deadline")
                    if leg == "semantic":
                        semantic_fallback = {"mode": "keyword", "reason": "embedder_timeout"}
                except Exception:
                    failures.append("store-unavailable")
                    if leg == "semantic":
                        semantic_fallback = {"mode": "keyword", "reason": "embedder_unavailable"}

            if settled_drivers and not hydration_stopped:
                # Completion order only controls when a candidate can be read.
                ready = [completed_rankings[future] for future in futures if future in completed_rankings]
                ranked_refs = [ref for ref, _score in rrf(ready) if ref not in attempted and ref not in hidden_refs]
                unchecked = [ref for ref in ranked_refs if ref not in checked_refs]
                if unchecked:
                    self._hydration.deadline = prepare_until
                    try:
                        batch_hidden = self._filter_hidden_search_candidates(unchecked, scope)
                    except TimeoutError:
                        failures.append("deadline")
                        hydration_stopped = True
                        candidates.clear()
                    except StoreUnavailable:
                        failures.append("store-unavailable")
                        hydration_stopped = True
                        candidates.clear()
                    else:
                        checked_refs.update(unchecked)
                        hidden_refs.update(batch_hidden)
                    finally:
                        self._hydration.deadline = None
                if not hydration_stopped:
                    candidates = deque(ref for ref in ranked_refs if ref not in hidden_refs)

        # Fusion and annotation always consume ranks in driver order.
        rankings = [completed_rankings[future] for future in futures if future in completed_rankings]
        legs = [leg_of[future] for future in futures if future in completed_rankings]
        if not rankings:
            raise AuthorityUnavailable("drivers unavailable")
        noted = store_notes(rankings)

        filtered_rankings = [[ref for ref in ranking if ref in hydrated] for ranking in rankings]
        results = []
        heads = []
        ext_heads = []
        released_meta = []
        ranked_pairs = rrf(filtered_rankings) if noted else _native_rank_results(
            hydrated, filtered_rankings, legs, f.get("categories"), limit
        )
        for reference, score in ranked_pairs:
            head, _data, ext, snippet, text, orig_ref = hydrated[reference]
            if ext is None:
                snippet = _native_snippet(text, r["q"])
            store = self._store_for(reference)
            note = noted.get(reference)
            if note is not None and store is not None and callable(getattr(store, "full_reader", None)):
                if not store.full_reader(scope):
                    note = {k: v for k, v in note.items() if k != "wordScoreRaw"}
                    if "explain" in note:
                        note["explain"] = {k: v for k, v in note["explain"].items() if k not in ("sourceScore", "sourceScoreMax", "scoreKind")}
            heads.append(head)
            if ext is not None:
                ext_heads.append(ext)
            item = {
                "ref": reference,
                "title": fence(head.title[:400]),
                "snippet": fence(snippet),
                "contentKind": head.kind,
                "category": head.category,
                "compartment": {"id": head.compartment, "label": head.label[:128]},
                "score": score,
            }
            if head.category == "relaybrain:document-text" and reference.endswith(".text"):
                item["original"] = reference[:-5]
            elif head.category == ATTACHMENT_CATEGORY and orig_ref:
                item["original"] = orig_ref
            item.update(ratings(reference, score, filtered_rankings, legs, note))
            results.append(item)
            _, body_text = split_frontmatter(text[:262144])
            released_meta.append((ref_path(reference) or reference, head.title, body_text, note, store))
            if len(results) >= limit:
                break

        qr_mode = self._driver_setting(None, "query_rules", None)
        if qr_mode in ("label", "on") or noted or self._driver_setting(None, "match", False):
            self._populate_released_ratings(r["q"], results, released_meta)

        if codemap_items:
            remaining = max(0, limit - len(results))
            if remaining > 0:
                for cm_item, cm_ext in zip(codemap_items[:remaining], codemap_exts[:remaining]):
                    results.append(cm_item)
                    heads.append(cm_ext.to_head())
                    ext_heads.append(cm_ext)

        failures.extend(codemap_reasons)
        status = "partial" if failures else "complete"
        reasons = tuple(sorted(set(failures)))
        response = {"protocol_version": 2, "results": results, "retrieval": {"status": status, "reasons": list(reasons)}}
        if semantic_fallback is not None:
            response["fallback"] = semantic_fallback
        if qr_mode in ("label", "on"):
            analysis = analyze_query(r["q"], [(p, t, b) for p, t, b, _, _ in released_meta])
            if qr_mode == "on" and len(results) > 1:
                self._apply_s2_order(results, released_meta, analysis)
            response["reading"] = analysis["reading"]
        superseded = [item for item in results if (noted.get(item["ref"]) or {}).get("supersededPath") is not None]
        if superseded:
            # Optional link hydration cannot mutate the prepared answer after the worker times out.
            for item in superseded:
                item["superseded"] = {}
            annotated = [dict(item) for item in results]
            extra = self.dispatch.submit_work(
                self._superseded, (owner, annotated, noted, scope, f, prepare_until), prepare_until,
            )
            if extra is not None:
                try:
                    extra.result(timeout=max(0, prepare_until - time.monotonic()))
                except TimeoutError:
                    pass
                else:
                    results[:] = annotated
        if "deadline" in reasons:
            response["deadline_fired"] = deadline_fired(budget)
        if owner.tool == "explain":
            external = sum(1 for x in results if self._store_for(x["ref"]) is not None)
            cited = len(results) - external
            provenance = "cited-CAS-revision" if not external else ("external-store" if not cited else "cited-CAS-revision+external-store")
            response["explanation"] = {
                "acl_basis": "container-mapped",
                "ranking": "reciprocal-rank-fusion",
                "rrf_k": 60,
                "authority": "current-Guardian-grants",
                "provenance": provenance,
            }
            if external:
                response["explanation"]["external_provenance"] = "store-read-sha256-verified"
        annotate_compartments(self, response)
        validate("sourceSearchResponse", response)
        body = json.dumps(response, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
        if len(body) > 262144:
            raise AuthorityUnavailable("response oversize")
        result = fa.Prepared(
            "results", tuple(heads), body, status=status, reasons=reasons, external_heads=tuple(ext_heads),
        )
        result.fingerprint()
        return result

    def _import_alias(self, reference):
        """The ref-map row of an old `kf:` ref (import_alias.lookup), read in its own short transaction."""
        repository = getattr(self, "repository", None)
        chain = repository.chain if repository is not None else self.chain
        with self.checkout() as c:
            def _lookup_once(cur):
                return import_alias.lookup(cur, self.deployment.id, chain, reference, repository)
            return run_transient_retried(c, _lookup_once, transaction=_transaction)

    def _get_candidate(self, owner, r, f, scope):
        """(head, bytes, external head or None, the category the answer states) of one get.

        A `kf:` ref that no configured driver serves is an old sealed handle (design 4.6): it is answered by the native
        object rb_import.ref_map maps it to, through that object's own native read (the same scope, kind and liveness
        checks as a get on its native ref; the pinned filter's categories are checked against the map row's category,
        which is the one the pinned descriptor version declared), under the map row's category. Everything else is the
        ordinary read. Every refusal is ContentRefused: an unmapped ref, an unreadable object and a filtered one answer
        alike. The final re-check (final_access.finalize) narrows on the native head's category in place of the old one."""
        reference = r["ref"]
        if not (import_alias.wanted(reference) and self._store_for(reference) is None):
            head, data, ext, _, _ = self._hydrate_candidate(owner, reference, f, scope)
            return head, data, ext, head.category
        alias = self._import_alias(reference)
        if alias is None or ("categories" in f and alias.kf_category not in f["categories"]):
            raise ContentRefused()
        native_filter = {k: v for k, v in f.items() if k != "categories"}
        head, data = self.hydrate(owner, alias.native_ref, native_filter, scope)
        if not import_alias.head_agrees(alias, head.category):
            raise ContentRefused()
        if owner.attempt is not None and owner.attempt.categories:
            owner.attempt = dataclasses.replace(owner.attempt, categories=(head.category,))
        return head, data, None, alias.kf_category

    def prepare(self, owner, r, f):
        scope = self.prefilter(owner)
        if owner.operation in ("links", "backlinks", "list", "edges"):
            return self._prepare_notes(owner, r, f, scope)
        if owner.operation == "neighbourhood":
            return self.neighbourhood(owner, r, f, scope)
        if owner.tool == "get":
            with self.byte_read_gate.acquire(owner.admitted.claims.subject):
                if r["ref"].startswith(("codemap/", "codemap:")):
                    head, data, ext, _, _ = self._hydrate_codemap(owner, r["ref"], r["compartment_id"], f)
                    category = head.category
                else:
                    head, data, ext, category = self._get_candidate(owner, r, f, scope)
                if head.compartment != r["compartment_id"]:
                    raise ContentRefused()
                offset = r.get("continueFrom", 0)
                if ("continueFrom" in r) != ("contentHash" in r) or ("ifNoneMatch" in r and "continueFrom" in r):
                    raise ContentRefused()
                file_sha256 = None
                total_bytes = head.total_bytes if (head.category == LARGE_MEDIA_CATEGORY and ext is None) else len(data)
                # Expected continuation hash is checked under final current authority
                # and publication locks, never classified from this earlier hydration.
                if r.get("ifNoneMatch") == head.content_hash:
                    response = {"protocol_version": 2, "status": "notModified"}
                    outcome = "notModified"
                    window = None
                    offset = None
                else:
                    if ext is None and head.category == LARGE_MEDIA_CATEGORY:
                        window, file_sha256 = self.hydrate_manifest_window(head, offset, r["limitBytes"], manifest_bytes=data)
                    else:
                        if offset > total_bytes or (offset == total_bytes and total_bytes > 0):
                            raise ContentRefused()
                        window = data[offset : offset + r["limitBytes"]]
                    outcome = "content"
                    response = {
                        "protocol_version": 2, "status": "content",
                        "content_base64": base64.b64encode(window).decode(),
                        "sha256": head.content_hash,
                        "compartment": {"id": head.compartment, "label": head.label[:128]},
                        "contentKind": head.kind, "category": category, "offset": offset,
                        "byteLength": len(window), "totalBytes": total_bytes,
                        "truncated": offset + len(window) < total_bytes,
                        "retrieval": {"status": "complete", "reasons": []},
                    }
                    if file_sha256 is not None:
                        response["fileSha256"] = file_sha256
                annotate_compartments(self, response)
                validate("sourceGetResponse", response)
                body = json.dumps(response, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
                result = fa.Prepared(
                    outcome, (head,), body, offset, window,
                    external_heads=(ext,) if ext is not None else (),
                )
                result.fingerprint()
                return result
        return self._prepare_search(owner, r, f, scope)

    def confirmation(self, owner, envelope):
        with self.checkout() as c:
            return fa.confirm_current(
                c, self.deployment, owner.attempt, owner.prepared, envelope,
                monotonic_ns=time.monotonic_ns, repository=self.repository,
            )

    def _resolve_repo_compartment_id(self, cur, repo_id: str) -> str | None:
        if self.repository is not None:
            cat = self.repository.catalog(cur)
            for r in cat:
                if _row_value(r, 1, "kind") == "repository" and _row_value(r, 2, "stable_id") == f"repo:{repo_id}":
                    return str(_row_value(r, 0, "id"))
            return None
        row = _one(
            cur,
            "SELECT id::text AS id FROM rb_authority.compartments WHERE deployment_id=%s AND kind='repository' AND stable_id=%s",
            (self.deployment.id, f"repo:{repo_id}"),
        )
        return str(_row_value(row, 0, "id")) if row else None

    def _admit_codemap_caller(self, body: dict, decision_id: str, fp: str):
        assertion = body.get("assertion")
        if not isinstance(assertion, str) or not assertion:
            with self.checkout() as c:
                fa.deny_request(
                    c, self.deployment, self.chain, decision_id, fp, "request",
                    "assertion_invalid", evaluate=False, repository=self.repository,
                )
            return None, (403, {"error": "refused", "reason": "assertion_invalid"})
        try:
            return admit_claims(self.guardian, assertion), None
        except AssertionRefused:
            with self.checkout() as c:
                fa.deny_request(
                    c, self.deployment, self.chain, decision_id, fp, "request",
                    "assertion_invalid", evaluate=False, repository=self.repository,
                )
            return None, (403, {"error": "refused", "reason": "assertion_invalid"})

    def codemap_route(self, action: str, body: dict):
        """Guardian handler for POST /knowledge/codemap/{status,search,neighborhood,path,file,discover,rebuild,sync-summary}."""
        if not self.with_codemap:
            return 503, {"error": "CODEMAP_EXTENSION_NOT_ENABLED", "message": "CodeMap extension is not enabled"}
        if action not in ("status", "search", "neighborhood", "path", "file", "sync-summary", "rebuild", "discover"):
            return 404, {"error": "NOT_FOUND"}
        if not self.monitor():
            return 503, {"error": "unavailable"}
        if not isinstance(body, dict) or body.get("protocol_version") != 2:
            return 400, {"error": "invalid_request"}

        decision_id = str(uuid4())
        fp = enc.sha(f"RBCODEMAP:{self.deployment.id}:{decision_id}:{action}".encode("utf-8"))
        admitted, auth_err = self._admit_codemap_caller(body, decision_id, fp)
        if auth_err is not None:
            return auth_err

        if self.codemap_secret_error is not None:
            return 503, {
                "error": "CODEMAP_SECRET_INVALID",
                "message": f"invalid codemap HMAC secret at {self.codemap_secret_error}",
            }
        if self.codemap_client is None:
            return 503, {"error": "CODEMAP_EXTENSION_NOT_ENABLED", "message": "CodeMap client is unavailable"}

        is_admin = bool(admitted.admin)
        authorized_compartments: tuple[str, ...] = ()

        if action in ("status", "search", "neighborhood", "path", "file", "rebuild"):
            repo_id = str(body.get("repository_id") or "")
            if not repo_id:
                return 400, {"error": "invalid_request", "message": "repository_id is required"}
            with self.checkout() as c:
                def _scope_once(cur):
                    cm_scope = self.repository.codemap_scope(cur, admitted.claims, self.deployment) if self.repository is not None else SimpleNamespace(compartment_ids=(), owned_compartment_ids=())
                    return cm_scope, self._resolve_repo_compartment_id(cur, repo_id)
                cm_scope, comp_id = run_transient_retried(c, _scope_once, transaction=_transaction)
            if action == "rebuild" and comp_id is None:
                return 404, {"error": "REPOSITORY_NOT_FOUND"}
            allowed = (comp_id is not None) and (comp_id in cm_scope.compartment_ids or (action == "rebuild" and is_admin))
            if not allowed:
                with self.checkout() as c:
                    fa.deny_request(
                        c, self.deployment, self.chain, decision_id, fp, "request",
                        "authority_refused", verified=admitted.verified, evaluate=True, repository=self.repository,
                    )
                return 403, {"error": "refused", "reason": "not_authorized"}
            authorized_compartments = (comp_id,)
        elif action == "sync-summary":
            with self.checkout() as c:
                cm_scope = run_transient_retried(
                    c,
                    lambda cur: self.repository.codemap_scope(cur, admitted.claims, self.deployment) if self.repository is not None else SimpleNamespace(compartment_ids=(), owned_compartment_ids=()),
                    transaction=_transaction,
                )
            opt_repo = str(body.get("repository_id") or "")
            if opt_repo:
                with self.checkout() as c:
                    comp_id = run_transient_retried(c, lambda cur: self._resolve_repo_compartment_id(cur, opt_repo), transaction=_transaction)
                if comp_id is None or comp_id not in cm_scope.compartment_ids:
                    with self.checkout() as c:
                        fa.deny_request(
                            c, self.deployment, self.chain, decision_id, fp, "request",
                            "authority_refused", verified=admitted.verified, evaluate=True, repository=self.repository,
                        )
                    return 403, {"error": "refused", "reason": "not_authorized"}
                authorized_compartments = (comp_id,)
            else:
                authorized_compartments = tuple(cm_scope.compartment_ids)
        elif action == "discover":
            if not is_admin:
                with self.checkout() as c:
                    fa.deny_request(
                        c, self.deployment, self.chain, decision_id, fp, "request",
                        "authority_refused", verified=admitted.verified, evaluate=True, repository=self.repository,
                    )
                return 403, {"error": "refused", "reason": "admin_required"}
            authorized_compartments = ()

        internal_path = "/internal/codemap/forge/discover" if action == "discover" else f"/internal/codemap/{action}"
        forward_body = {
            k: v for k, v in body.items()
            if k not in ("assertion", "protocol_version", "is_admin", "compartment_id", "allowed_compartment_ids")
        }
        if action in ("status", "sync-summary"):
            forward_body["is_admin"] = is_admin

        try:
            payload = self.codemap_client.call(
                internal_path,
                forward_body,
                authorized_compartment_ids=authorized_compartments,
                decision_id=decision_id,
                route=internal_path,
                repository_id=str(forward_body["repository_id"]) if forward_body.get("repository_id") else None,
            )
        except CodemapClientError as exc:
            return exc.status, {"error": exc.code, "message": str(exc)}

        if admitted is not None:
            raw_payload = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            res_hash = enc.result_fingerprint("door", (), raw_payload)
            resp_hash = enc.sha(raw_payload)
            verified = admitted.verified
            with self.checkout() as c:
                def _commit_once(cur):
                    chainrow = self.repository.chain_head(cur) if self.repository is not None else _one(
                        cur,
                        "SELECT sequence,encode(digest,'hex') AS digest FROM rb_access.chain_heads WHERE deployment_id=%s AND chain_id=%s FOR UPDATE",
                        (self.deployment.id, self.chain),
                    )
                    if chainrow is None:
                        raise AuthorityUnavailable("missing configured access segment")
                    obs = self.repository.observation(cur, admitted.claims.subject) if self.repository is not None else _one(
                        cur,
                        "SELECT d.mapping_epoch,d.acl_epoch,d.authority_generation,d.denied,d.authority_expires_at,p.mapping_version,clock_timestamp() AS checked_at FROM rb_authority.deployments d LEFT JOIN rb_authority.principal_bindings p ON p.deployment_id=d.id AND p.assertion_subject=%s WHERE d.id=%s FOR SHARE OF d",
                        (admitted.claims.subject, self.deployment.id),
                    )
                    checked = fa._micros(obs["checked_at"])
                    mv = obs["mapping_version"] if obs["mapping_version"] is not None else 0
                    basis = (obs["mapping_epoch"], mv, obs["acl_epoch"], obs["authority_generation"], checked, "final")
                    seq = chainrow["sequence"] + 1
                    acc_body = enc.access_body(
                        self.deployment.id, self.chain, seq, decision_id, fp,
                        "request", "allow", "allowed", checked, verified, None, (), basis,
                        res_hash, resp_hash, len(raw_payload),
                    )
                    evhash = enc.event_digest(self.deployment.id, self.chain, seq, chainrow["digest"], acc_body)
                    fa._insert(
                        cur, self.deployment.id, self.chain, seq, decision_id, fp,
                        "request", "allow", "allowed", checked, res_hash, resp_hash, len(raw_payload),
                        acc_body, chainrow["digest"], evhash, repository=self.repository,
                    )
                run_transient_retried(c, _commit_once, transaction=_transaction)

        return 200, payload

    def assertion_clock(self, owner):
        m = time.monotonic_ns()
        w = time.time_ns()
        admitted = admit_claims(self.guardian, owner.assertion)
        enc.require(admitted == owner.admitted, "same signed assertion")
        return rel.AssertionClock(m, w, admitted.expiry_ns, enc.sha(owner.assertion.encode()))


def _kf_neighbourhood_request(r):
    enc.require(type(r) is dict and set(r) <= notes_door.KEYS["neighbourhood"], "neighbourhood keys")
    enc.require(type(r.get("protocol_version")) is int and r["protocol_version"] == 2, "protocol")
    enc.require(type(r.get("assertion")) is str and bool(r["assertion"]), "assertion")
    enc.ref(r.get("ref"))
    enc.uuid(r.get("compartment_id"))
    depth = r.get("depth", 1)
    enc.require(type(depth) is int and 1 <= depth <= nb.MAX_DEPTH, "depth")
    after = r.get("after")
    if after is not None:
        enc.require(type(after) is str, "cursor")
        match = vn._NB_CURSOR.fullmatch(after)
        enc.require(match is not None and int(match.group(1)) <= depth and ref_path(match.group(2)) is not None, "cursor")
        after = (int(match.group(1)), match.group(2))
    return depth, after


class _StatsGuardianBridge:
    """Routes stats_door Guardian checks & audits through the native PG custody chain (no SQLite)."""

    def __init__(self, source):
        self.source = source
        self._local = threading.local()

    def bind_response(self, payload: bytes | None) -> None:
        self._local.bound_payload = payload

    def clear_last_committed(self) -> None:
        self._local.last_committed_body = None

    def take_last_committed(self) -> bytes | None:
        val = getattr(self._local, "last_committed_body", None)
        self._local.last_committed_body = None
        return val

    def verify(self, assertion, tool="get"):
        if not self.source.monitor():
            raise ControlAuditUnavailable("clock discipline invalid")
        try:
            admitted = admit_claims(self.source.guardian, assertion)
        except AssertionRefused:
            self.audit(tool, "deny", "assertion_invalid")
            raise Denied(audited=True) from None
        return {
            "sub": admitted.claims.subject,
            "iss": admitted.claims.issuer,
            "aud": list(admitted.audiences),
            "grp": list(admitted.claims.groups),
            "adm": admitted.admin,
            "_admitted": admitted,
        }

    def scope(self, a, tool="authorize"):
        if not self.source.monitor():
            raise ControlAuditUnavailable("clock discipline invalid")
        admitted = a["_admitted"]
        try:
            with self.source.checkout() as c:
                def _once(cur):
                    return (
                        self.source.repository.scope(cur, admitted.claims, self.source.deployment)
                        if self.source.repository is not None
                        else resolve_current(admitted.claims, self.source.deployment, _Transaction(cur))
                    )
                return run_transient_retried(c, _once, transaction=_transaction)
        except AuthorityDenied:
            self.audit(tool, "deny", "authority_refused", a)
            raise Denied(audited=True) from None
        except Exception:
            raise ControlAuditUnavailable("authority unavailable") from None

    def audit(self, tool, decision, reason, a=None, query=None, refs=()):
        admitted = a.get("_admitted") if isinstance(a, dict) else None
        verified = admitted.verified if admitted is not None else (None,) * 5
        decision_id = str(uuid4())
        fp = enc.sha(f"RBSTATS:{self.source.deployment.id}:{decision_id}".encode("utf-8"))
        try:
            if decision == "allow":
                if not self.source.monitor():
                    raise ControlAuditUnavailable("clock discipline invalid")
                payload = getattr(self._local, "bound_payload", None)
                self._local.bound_payload = None
                if not isinstance(payload, bytes) or not payload:
                    raise ControlAuditUnavailable("stats response bytes unbound")
                res_hash = enc.result_fingerprint("door", (), payload)
                resp_hash = enc.sha(payload)
            with self.source.checkout() as c:
                if decision == "deny":
                    fa.deny_request(
                        c, self.source.deployment, self.source.chain, decision_id, fp, "request",
                        reason, verified=verified, evaluate=(admitted is not None), repository=self.source.repository,
                    )
                    return

                def _allow_once(cur):
                    chainrow = (
                        self.source.repository.chain_head(cur)
                        if self.source.repository is not None
                        else _one(cur, "SELECT sequence,encode(digest,'hex') AS digest FROM rb_access.chain_heads WHERE deployment_id=%s AND chain_id=%s FOR UPDATE", (self.source.deployment.id, self.source.chain))
                    )
                    if chainrow is None:
                        raise ControlAuditUnavailable("missing configured access segment")
                    subj = admitted.claims.subject if admitted is not None else None
                    obs = (
                        self.source.repository.observation(cur, subj)
                        if self.source.repository is not None
                        else _one(
                            cur,
                            "SELECT d.mapping_epoch,d.acl_epoch,d.authority_generation,d.denied,d.authority_expires_at,p.mapping_version,clock_timestamp() AS checked_at FROM rb_authority.deployments d LEFT JOIN rb_authority.principal_bindings p ON p.deployment_id=d.id AND p.assertion_subject=%s WHERE d.id=%s FOR SHARE OF d",
                            (subj, self.source.deployment.id),
                        )
                    )
                    if obs is None or obs["denied"] or obs["checked_at"] >= obs["authority_expires_at"]:
                        raise ControlAuditUnavailable("authority denied or expired")
                    checked = fa._micros(obs["checked_at"])
                    mv = obs["mapping_version"] if obs["mapping_version"] is not None else 0
                    basis = (obs["mapping_epoch"], mv, obs["acl_epoch"], obs["authority_generation"], checked, "final")
                    seq = chainrow["sequence"] + 1
                    body = enc.access_body(
                        self.source.deployment.id, self.source.chain, seq, decision_id, fp,
                        "request", "allow", "allowed", checked, verified, None, tuple(refs)[:25], basis,
                        res_hash, resp_hash, len(payload),
                    )
                    evhash = enc.event_digest(self.source.deployment.id, self.source.chain, seq, chainrow["digest"], body)
                    fa._insert(
                        cur, self.source.deployment.id, self.source.chain, seq, decision_id, fp,
                        "request", "allow", "allowed", checked, res_hash, resp_hash, len(payload),
                        body, chainrow["digest"], evhash, repository=self.source.repository,
                    )
                    last = (
                        self.source.repository.fresh(cur)
                        if self.source.repository is not None
                        else _one(cur, "SELECT clock_timestamp()<authority_expires_at AS fresh FROM rb_authority.deployments WHERE id=%s", (self.source.deployment.id,))
                    )
                    if last is None or last["fresh"] is not True:
                        raise ControlAuditUnavailable("expired after append; rollback decision")

                run_transient_retried(c, _allow_once, transaction=_transaction)
                if not self.source.monitor():
                    raise ControlAuditUnavailable("clock discipline invalid after commit")
                self._local.last_committed_body = payload
        except ControlAuditUnavailable:
            raise
        except Exception:
            raise ControlAuditUnavailable("stats audit unavailable") from None


class _StatsServiceAdapter:
    def __init__(self, source, governor, control):
        self.source = source
        self.drivers = getattr(source, "drivers", ())
        self.categories = source.categories
        self.control = control or getattr(governor, "control", None)
        self.guardian = _StatsGuardianBridge(source)


def _run_owner_sync(source, tool, raw_body: bytes):
    """Run one synchronous RequestOwner request through PG custody & release (shared by MCP & tests)."""
    truncated = len(raw_body) > 65536
    capture = raw_body[:65537]
    owner = RequestOwner(source, tool, capture, truncated)
    if not source.capacity.acquire(False):
        raise Unavailable("capacity")
    reservation = Reservation(source.capacity)
    if not reservation.start():
        reservation.cancel()
        raise Unavailable("cancelled")
    try:
        try:
            result = owner.run()
        finally:
            reservation.finish()
        if type(result) is Failure:
            if result.status == 200:
                return json.loads(result.body)
            if result.status == 403:
                raise Denied(audited=True)
            if result.status in (400, 413):
                raise ValueError("invalid_request")
            raise Unavailable("unavailable")
        if not owner.release_window_open():
            raise Unavailable("release deadline")
        if not reservation.start():
            raise Unavailable("cancelled")
        try:
            conf = source.confirmation(owner, result)
        finally:
            reservation.finish()
        if not owner.release_window_open():
            raise Unavailable("release deadline")
        body, _ = result.release(
            bounds=source.bounds, confirm=lambda: conf,
            reverify=lambda: source.assertion_clock(owner),
            monitor_ready=source.monitor, monotonic_ns=time.monotonic_ns,
        )
        answer = json.loads(body)
        if not owner.release_window_open():
            raise Unavailable("release deadline")
        return answer
    finally:
        owner.suppress()
        reservation.cancel()


class ExactResponse:
    """One start and one body attempt; never fallback after an attempted send."""

    def __init__(self, source, owner, envelope, confirmation):
        self.source = source
        self.owner = owner
        self.envelope = envelope
        self.confirmation = confirmation

    async def __call__(self, scope, receive, send):
        if not self.owner.wanted():
            return
        if not self.owner.release_window_open():
            await Response(b'{"error":"unavailable"}', 503, media_type="application/json")(scope, receive, send)
            return
        try:
            body, _ = self.envelope.release(
                bounds=self.source.bounds, confirm=lambda: self.confirmation,
                reverify=lambda: self.source.assertion_clock(self.owner), monitor_ready=self.source.monitor,
                monotonic_ns=time.monotonic_ns,
            )
        except Exception:
            if self.owner.wanted():
                await Response(b'{"error":"unavailable"}', 503, media_type="application/json")(scope, receive, send)
            return
        if not self.owner.wanted():
            return
        if not self.owner.release_window_open():
            await Response(b'{"error":"unavailable"}', 503, media_type="application/json")(scope, receive, send)
            return
        async def send_current(message):
            if message["type"] == "http.response.body" and (
                not self.owner.wanted() or not self.owner.release_window_open()
            ):
                raise Unavailable("release deadline or cancellation")
            await send(message)

        # An uncertain or expired send must never be retried.
        try:
            await Response(body, 200, media_type="application/json")(scope, receive, send_current)
        except Exception:
            return  # Start/body may have reached peer; never retry/error-start.


class Disconnected:
    async def __call__(self, scope, receive, send):
        return  # No response after a known disconnect.


class Reservation:
    """One request slot through response termination and all running work."""

    def __init__(self, capacity):
        self.capacity = capacity
        self.lock = Lock()
        self.running = 0
        self.terminal = False
        self.closed = False

    def start(self):
        with self.lock:
            if self.terminal:
                return False
            self.running += 1
            return True

    def _release(self):
        if self.terminal and not self.running and not self.closed:
            self.closed = True
            self.capacity.release()

    def finish(self):
        with self.lock:
            if self.running:
                self.running -= 1
            self._release()

    def cancel(self):
        with self.lock:
            self.terminal = True
            self._release()


class ReservedResponse:
    """Own admission until ASGI termination, even on failed/cancelled sends."""

    def __init__(self, response, reservation, owner):
        self.response = response
        self.reservation = reservation
        self.owner = owner

    async def __call__(self, scope, receive, send):
        try:
            await self.response(scope, receive, send)
        finally:
            self.owner.suppress()
            self.reservation.cancel()


from ...service import word_match_share  # noqa: E402


def application(source, *, governor=None, notes_driver=None, stats_control=None, enable_mcp=None):
    """Build the unified PG Starlette application around an explicit isolated Source."""
    enc.require(type(source) is Source, "isolated source")
    eff_governor = governor if governor is not None else source.governor
    eff_notes_driver = notes_driver if notes_driver is not None else source.notes_driver
    eff_stats_control = stats_control if stats_control is not None else source.stats_control
    has_unified = eff_governor is not None or eff_notes_driver is not None or eff_stats_control is not None or any(
        getattr(d, "ref_prefix", None) == "kf:" for d in source.drivers
    )
    use_mcp = bool(enable_mcp) if enable_mcp is not None else bool(source.enable_mcp or eff_governor is not None or eff_notes_driver is not None or eff_stats_control is not None)

    async def native(request):
        capture = bytearray()
        truncated = False
        try:
            async for chunk in request.stream():
                remaining = 65537 - len(capture)
                capture.extend(chunk[:remaining])
                if len(capture) > 65536:
                    truncated = True
                    break
        except ClientDisconnect:
            return Disconnected()
        path = request.url.path
        operation = None
        if path.endswith("/notes/neighbourhood"):
            operation = "neighbourhood"
            tool = "get"
        elif "/notes/" in path:
            op = path.rsplit("/", 1)[1]
            if op in notes_door.OPS:
                operation = op
                tool = "request"
                if eff_notes_driver is None:
                    return JSONResponse({"error": "not_found"}, status_code=404)
            else:
                return JSONResponse({"error": "not_found"}, status_code=404)
        elif path.endswith("/explain"):
            tool = "explain"
        elif path.endswith("/get"):
            tool = "get"
        else:
            tool = "search"
        owner = RequestOwner(source, tool, bytes(capture), truncated, operation)
        if not source.capacity.acquire(False):
            return Response(b'{"error":"unavailable"}', 503, media_type="application/json")
        reservation = Reservation(source.capacity)

        def worker():
            if not reservation.start():
                return failed(503, "unavailable")
            try:
                return owner.run()
            finally:
                reservation.finish()

        try:
            result = await run_in_threadpool(worker)
            if not owner.wanted():
                reservation.cancel()
                return Disconnected()
            if type(result) is Failure:
                return ReservedResponse(Response(result.body, result.status, media_type="application/json"), reservation, owner)

            def confirm():
                if not owner.release_window_open() or not reservation.start():
                    return None
                try:
                    return source.confirmation(owner, result)
                finally:
                    reservation.finish()

            confirmation = await run_in_threadpool(confirm)
            return ReservedResponse(ExactResponse(source, owner, result, confirmation), reservation, owner)
        except BaseException as error:
            owner.suppress()
            reservation.cancel()
            if isinstance(error, Exception):
                return Response(b'{"error":"unavailable"}', 503, media_type="application/json")
            raise

    async def livez(request):
        return JSONResponse({"live": True, "state": "running"}, status_code=200)

    async def health(request):
        # One bounded readiness check per probe (readiness.Readiness.check). Not ready answers 503 with the reason
        # (e.g. lock_timeout while a lifecycle apply holds the deployment row, K1 DEV finding F-DEV46-1); nothing a
        # check raises becomes a 500, and nothing is kept between probes.
        readiness = source.ready
        if readiness is None:
            return JSONResponse({"ready": False, "reason": "not_configured"}, status_code=503)
        try:
            verdict = await readiness.check()
        except Exception:
            return JSONResponse({"ready": False, "reason": "error"}, status_code=503)
        if verdict.ready is True:
            return JSONResponse({"ready": True}, status_code=200)
        return JSONResponse({"ready": False, "reason": verdict.reason}, status_code=503)

    routes = [
        Route("/livez", livez, methods=["GET"]),
        Route("/healthz", health, methods=["GET"]),
        Route("/knowledge/search", native, methods=["POST"]),
        Route("/knowledge/explain", native, methods=["POST"]),
        Route("/knowledge/get", native, methods=["POST"]),
        Route("/knowledge/notes/neighbourhood", native, methods=["POST"]),
    ]

    if eff_notes_driver is not None:
        routes += [Route("/knowledge/notes/" + op, native, methods=["POST"]) for op in ("links", "backlinks", "list", "edges")]

    if source.with_codemap:
        async def codemap_endpoint(request):
            action = request.url.path.rsplit("/", 1)[-1]
            if not source.monitor():
                return JSONResponse({"error": "unavailable"}, 503)
            raw = bytearray()
            async for chunk in request.stream():
                raw.extend(chunk)
                if len(raw) > 65536:
                    return JSONResponse({"error": "invalid_request"}, 413)
            try:
                body = json.loads(raw)
            except (ValueError, TypeError):
                return JSONResponse({"error": "invalid_request"}, 400)
            st, res = await run_in_threadpool(source.codemap_route, action, body)
            return JSONResponse(res, status_code=st)

        routes += [
            Route("/knowledge/codemap/" + op, codemap_endpoint, methods=["POST"])
            for op in ("status", "search", "neighborhood", "path", "file", "discover", "rebuild", "sync-summary")
        ]

    if has_unified:
        stats_adapter = _StatsServiceAdapter(source, eff_governor, eff_stats_control)

        async def stats(request):
            if not source.monitor():
                return JSONResponse({"error": "unavailable"}, 503)
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > 65536:
                    return JSONResponse({"error": "invalid_request"}, 413)
            try:
                r = json.loads(body)
            except (ValueError, TypeError):
                r = None
            def _run_stats():
                stats_adapter.guardian.clear_last_committed()
                try:
                    st, res = stats_door.handle(stats_adapter, eff_governor, r)
                    committed = stats_adapter.guardian.take_last_committed()
                    return st, res, committed
                finally:
                    stats_adapter.guardian.bind_response(None)
                    stats_adapter.guardian.clear_last_committed()

            try:
                status, result, committed_body = await run_in_threadpool(_run_stats)
            except ControlAuditUnavailable:
                return JSONResponse({"error": "unavailable"}, 503)
            if not source.monitor():
                return JSONResponse({"error": "unavailable"}, 503)
            if status == 200:
                if committed_body is None:
                    return JSONResponse({"error": "unavailable"}, 503)
                return Response(committed_body, status, media_type="application/json")
            return JSONResponse(result, status)

        routes.append(Route("/knowledge/stats", stats, methods=["POST"]))

    if eff_governor is not None:
        async def write(request):
            if not source.monitor():
                return JSONResponse({"protocol_version": 1, "status": "refused", "code": "unavailable"}, 503)
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > 1048576:
                    return JSONResponse({"protocol_version": 1, "status": "refused", "code": "content_invalid"}, 413)
            try:
                r = json.loads(body)
            except (ValueError, TypeError):
                r = None
            status, result = await run_in_threadpool(eff_governor.handle, request.url.path.rsplit("/", 1)[1], r)
            return JSONResponse(result, status)

        async def _stream_propose(request, propose_fn):
            if not source.monitor():
                return JSONResponse({"protocol_version": 1, "status": "refused", "code": "unavailable"}, 503)
            assertion = request.headers.get("x-rh-write-assertion", "")
            meta_hdr = request.headers.get("x-rh-document-meta", "")
            content_type = request.headers.get("content-type", "")
            q = queue.Queue(maxsize=4)
            done_evt = threading.Event()

            def sync_stream():
                while True:
                    item = q.get()
                    if item is None:
                        break
                    if isinstance(item, BaseException):
                        raise item
                    yield item

            res_box = []

            def run_worker():
                try:
                    res_box.append(propose_fn(
                        assertion=assertion, meta_header=meta_hdr,
                        content_type=content_type, stream=sync_stream(),
                    ))
                except BaseException as exc:
                    res_box.append(exc)
                finally:
                    done_evt.set()

            t = threading.Thread(target=run_worker, daemon=True)
            t.start()
            try:
                async for chunk in request.stream():
                    if done_evt.is_set():
                        break
                    while not done_evt.is_set():
                        try:
                            q.put(bytes(chunk), timeout=0.02)
                            break
                        except queue.Full:
                            continue
                while not done_evt.is_set():
                    try:
                        q.put(None, timeout=0.02)
                        break
                    except queue.Full:
                        continue
            except BaseException as exc:
                while not done_evt.is_set():
                    try:
                        q.put(exc, timeout=0.02)
                        break
                    except queue.Full:
                        continue
            await run_in_threadpool(t.join)
            if not res_box or isinstance(res_box[0], BaseException):
                return JSONResponse({"protocol_version": 1, "status": "refused", "code": "internal_error"}, 500)
            status, result = res_box[0]
            return JSONResponse(result, status)

        async def write_document_propose(request):
            return await _stream_propose(request, eff_governor.propose_document_stream)

        async def write_media_propose(request):
            return await _stream_propose(request, eff_governor.propose_media_stream)

        async def document_status(request):
            if not source.monitor():
                return JSONResponse({"protocol_version": 2, "status": "refused", "code": "unavailable"}, 503)
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > 65536:
                    return JSONResponse({"error": "invalid_request"}, 413)
            try:
                r = json.loads(body)
            except (ValueError, TypeError):
                r = None
            status, result = await run_in_threadpool(eff_governor.document_status, r)
            return JSONResponse(result, status)

        async def documents_resolve(request):
            if not source.monitor():
                return JSONResponse({"protocol_version": 2, "status": "refused", "code": "unavailable"}, 503)
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > 65536:
                    return JSONResponse({"error": "invalid_request"}, 413)
            try:
                r = json.loads(body)
            except (ValueError, TypeError):
                r = None
            status, result = await run_in_threadpool(eff_governor.documents_resolve, r)
            return JSONResponse(result, status)

        routes += [Route("/knowledge/write/" + verb, write, methods=["POST"]) for verb in ("propose", "preview", "commit")]
        routes.append(Route("/knowledge/write/document/propose", write_document_propose, methods=["PUT"]))
        routes.append(Route("/knowledge/write/media/propose", write_media_propose, methods=["PUT"]))
        routes.append(Route("/knowledge/document/status", document_status, methods=["POST"]))
        routes.append(Route("/knowledge/documents/resolve", documents_resolve, methods=["POST"]))

    mcp_app = None
    if use_mcp:
        mcp = FastMCP("RelayBrain read source")

        @mcp.tool
        def source_search(request: dict) -> dict:
            return _run_owner_sync(source, "search", json.dumps(request, separators=(",", ":")).encode("utf-8"))

        @mcp.tool
        def source_get(request: dict) -> dict:
            return _run_owner_sync(source, "get", json.dumps(request, separators=(",", ":")).encode("utf-8"))

        @mcp.tool
        def source_explain(request: dict) -> dict:
            return _run_owner_sync(source, "explain", json.dumps(request, separators=(",", ":")).encode("utf-8"))

        mcp_app = mcp.http_app(path="/")
        routes.append(Mount("/mcp", mcp_app))

    @asynccontextmanager
    async def _services_running():
        if eff_notes_driver is not None and getattr(eff_notes_driver, "index_keeper", None) is not None:
            eff_notes_driver.index_keeper.start()
        if eff_governor is not None and hasattr(eff_governor, "start_janitor"):
            eff_governor.start_janitor()
        try:
            yield
        finally:
            if eff_governor is not None and hasattr(eff_governor, "stop_janitor"):
                eff_governor.stop_janitor()
            if eff_notes_driver is not None and getattr(eff_notes_driver, "index_keeper", None) is not None:
                eff_notes_driver.index_keeper.stop()

    @asynccontextmanager
    async def lifespan(app):
        if mcp_app is not None:
            async with mcp_app.lifespan(app):
                async with _services_running():
                    yield
        else:
            async with _services_running():
                yield

    app = Starlette(routes=routes, lifespan=lifespan)

    class Channel:
        async def __call__(self, scope, receive, send):
            if scope["type"] != "http":
                return await app(scope, receive, send)
            if scope.get("method") == "GET" and scope.get("path") == "/livez":
                return await app(scope, receive, send)
            try:
                source.guardian.channel(dict(scope.get("headers", ())).get(b"authorization", b""))
            except Denied:
                return await Response(b'{"error":"refused"}', 401, media_type="application/json")(scope, receive, send)
            return await app(scope, receive, send)

    return Channel()
