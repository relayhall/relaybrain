"""Bounded pgvector search over the active generation's projections (default store N2; design section 5 [C1]).

The vector driver: same seam as LexicalDriver (`query(q, ids, f, limit, deadline)` returning references
only), with `q` a VectorQuery (the generation the vector was embedded for, and the vector), over a qualified
psycopg ConnectionPool.

Capability mode (a chain is given; the production path, as for LexicalDriver): the driver calls
rb_model.search_projections (migration 0016, SECURITY DEFINER), which reads authority only for the deployment
its caller's login is bound to: session_user must be bound to (deployment, chain) in rb_access.native_logins,
exactly as rb_lexical.search_refs (0008) binds it. The login (relaybrain_native) holds no SELECT on the heads,
the Compartments, the revisions or the projections; the function runs the statements below, byte for byte
after `function_statement` (a pure test compares 0016 with them). Direct mode runs the same statements
itself; no runtime login holds the authority columns they read (the store reader lost them with 0016), so
that mode is the owner's (tests, scripts/measure_vector_paths.py) and must be asked for by name:
`direct=True` and no chain. A driver with neither a chain nor `direct=True` is refused at construction and
at every search (no silent fallback from the bound path to the direct one), and so is one with both.

Authorization (R-b). The Compartment scope comes from the primary prefilter, as for the lexical driver,
and is applied IN THE SAME STATEMENT as the distance search: every statement below joins
rb_publication.heads (current publication version and content hash, not tombstoned, kind and category
filters) and rb_authority.compartments (state 'active', the scope ids, this deployment). There is no
client-side filter; a reference leaves the database only if that join admitted it, and the finalizer
re-checks it as for every driver.

Paths. One transaction per query:
1. the generation head: the caller's generation must be the deployment's active generation, its
   dimensions the vector's length, and its partial HNSW index present (else unavailable, fail closed);
2. COUNT_SQL counts the authorized projection rows, stopping at exact_threshold + 1;
3. at or under exact_threshold: EXACT_SQL, an exact distance scan over the authorized rows only (no
   index; recall 1 by construction). This is the fallback the design asks for when the authorized
   candidate set is small, where a filtered HNSW scan would return too few rows;
4. above it: INDEX_SQL. An HNSW iterative scan (hnsw.iterative_scan = relaxed_order, bounded by
   hnsw.max_scan_tuples) fetches a FIXED number of nearest candidates of the generation (`candidates`,
   a materialized CTE), the authorization join judges every one of them, every candidate is grouped by
   reference and every group ranked (admitted groups first, by full-precision distance), and the first
   `limit` ranks are returned with the reference of an unadmitted group replaced by NULL.

Timing (design section 5: latency must not separate "no unauthorized neighbours" from "many"). The
README pattern puts the filter inside the iterative scan and stops at `limit` admitted rows, so its scan
length grows with the unauthorized rows near the query: a timing channel (the live tests measure it as
the positive control). Here the index path always fetches the same number of candidates, and every later
step (judgement, grouping, sorting, the rows returned, their client-side validation) handles all of them
the same way, so its work does not depend on how many of them the caller may read: the live work census
compares the executed plans row for row. The exact path's work depends only on the caller's own
authorized set; the count is capped at the same bound for every index-path query; the choice between the
paths depends on the caller's authorized count only (the caller's own data, not a neighbour's).

The recall cost of the fixed budget is the bound pgvector already has (hnsw.max_scan_tuples): admitted
rows beyond the first `candidates` nearest are not seen. With an authorized fraction s of the generation,
about candidates * s admitted rows are among them, which is why small authorized sets take the exact
path. docs/vector-projections.md has the step-by-step census, the measurements, the envelope and the
residual (crowding by more than `candidates` unreadable rows right at the query).

Planner pins, per transaction: plan_cache_mode = force_custom_plan and prepare=False (a generic plan
cannot match the per-generation partial index predicate), enable_seqscan = off (so the index path uses
the HNSW index and the joins use their indexes whatever the table statistics say), jit = off.
"""
import math
import re
import time
import uuid
from dataclasses import dataclass

from . import access_encoding as enc
from . import projections
from .lexical import MAX_SCOPE
from .lifecycle import _transaction
from .native_repository import run_transient_retried
from .protocols import AuthorityUnavailable
from ...security import filter_normalize
from ...service import validate

MAX_LIMIT = 25
# Defaults measured in N2 (scripts/measure_vector_paths.py, docs/vector-projections.md).
DEFAULT_CANDIDATES = 2000
DEFAULT_EXACT_THRESHOLD = 4000
DEFAULT_EF_SEARCH = 100
CANDIDATES_RANGE = (MAX_LIMIT, 20000)
EXACT_THRESHOLD_RANGE = (0, 100000)
EF_SEARCH_RANGE = (1, 1000)
# The iterative scan's visit bound (hnsw.max_scan_tuples). The candidate LIMIT ends the scan; this only bounds it.
# Measured: at twice the budget the scan still delivered the whole budget but of worse quality (recall@10 0.73 at
# 10% selectivity, 64 dimensions); from pgvector's default 20,000 up it was 1.0 (docs/vector-projections.md).
MIN_SCAN_TUPLES = 20000
SCAN_TUPLES_PER_CANDIDATE = 10

HEAD_SQL = ("SELECT h.generation_id, g.dimensions, g.metric, g.status, pg_catalog.to_regclass(%(index)s) IS NOT NULL AS indexed"
            " FROM rb_model.generation_heads h JOIN rb_model.processing_generations g"
            " ON g.deployment_id=h.deployment_id AND g.id=h.generation_id WHERE h.deployment_id=%(deployment)s")

# The Compartments of the scope that are active in this deployment, computed once per statement.
_SCOPE = ("scope AS MATERIALIZED (SELECT c.id FROM rb_authority.compartments c"
          " WHERE c.deployment_id=%(deployment)s AND c.state='active' AND c.id=ANY(%(scope)s::uuid[]))")
# The authorized projection rows of the generation: current publication, readable Compartment, filters.
_DOC_ORIG_JOIN = (" LEFT JOIN rb_documents.documents d_orig ON d_orig.deployment_id=h.deployment_id"
                  " AND d_orig.ref=regexp_replace(h.ref, '\\.text$', '')"
                  " LEFT JOIN rb_publication.heads h_orig ON h_orig.deployment_id=d_orig.deployment_id AND h_orig.ref=d_orig.ref")
_DOC_ORIG_PRED = ("(NOT (starts_with(h.ref,'doc/') AND char_length(regexp_replace(h.ref,'\\.text$',''))=36 AND substring(regexp_replace(h.ref,'\\.text$','') from 5) COLLATE \"C\" !~ '[^0-9a-f]') AND h.category NOT IN ('relaybrain:document', 'relaybrain:document-text')"
                  " OR (d_orig.ref IS NOT NULL AND h_orig.ref IS NOT NULL"
                  " AND NOT d_orig.tombstoned AND NOT d_orig.review_paused AND NOT d_orig.erased"
                  " AND d_orig.compartment_id=h.compartment_id"
                  " AND NOT h_orig.tombstoned AND h_orig.compartment_id=h.compartment_id))")
_AUTHORIZED = ("SELECT h.ref, p.embedding FROM rb_publication.heads h"
               " JOIN rb_content.revisions r ON r.deployment_id=h.deployment_id AND r.ref=h.ref"
               " AND r.publication_version=h.publication_version AND r.content_sha256=h.content_sha256"
               " JOIN rb_model.projections p ON p.deployment_id=r.deployment_id AND p.generation_id=%(generation)s"
               " AND p.revision_id=r.id"
               + _DOC_ORIG_JOIN +
               " WHERE h.deployment_id=%(deployment)s AND NOT h.tombstoned AND h.compartment_id IN (SELECT id FROM scope)"
               " AND h.kind=ANY(%(kinds)s::text[]) AND (%(categories)s::text[] IS NULL OR h.category=ANY(%(categories)s::text[]))"
               " AND " + _DOC_ORIG_PRED)
COUNT_SQL = "WITH " + _SCOPE + " SELECT count(*) AS n FROM (" + _AUTHORIZED + " LIMIT %(cap)s) authorized"
# {dims} {op} {index_type} are filled from the generation record (validated integers, a fixed operator map).
EXACT_SQL = ("WITH " + _SCOPE + ", authorized AS MATERIALIZED (" + _AUTHORIZED + ")"
             " SELECT ref FROM authorized GROUP BY ref"
             " ORDER BY min(authorized.embedding::public.vector({dims}) OPERATOR(public.{op}) %(vector)s::public.vector({dims})),"
             " ref COLLATE \"C\" LIMIT %(limit)s")
# The index path. Every step after the unfiltered candidate scan handles ALL `candidates` rows the same way,
# whatever the caller may read (design section 5: latency must not depend on unreadable neighbours):
# - judged: every candidate gets every predicate as its own column (no short-circuit over the conditions);
# - grouped: every candidate is grouped by its reference, admitted or not (the admission is an aggregate);
# - ranked: every group is ranked by one full sort (admitted groups first, then distance);
# - the outer query returns the first `limit` ranks whatever they are, with the reference of a group that
#   was not admitted replaced by NULL: the same number of rows crosses the wire, and no unadmitted
#   reference leaves the database.
INDEX_SQL = ("WITH " + _SCOPE + ", candidates AS MATERIALIZED ("
             "SELECT p.revision_id, p.embedding::public.vector({dims}) OPERATOR(public.{op}) %(vector)s::public.vector({dims}) AS distance"
             " FROM rb_model.projections p WHERE p.deployment_id=%(deployment)s AND p.generation_id=%(generation)s"
             " ORDER BY p.embedding::public.{index_type}({dims}) OPERATOR(public.{op}) %(vector)s::public.{index_type}({dims})"
             " LIMIT %(candidates)s),"
             " judged AS MATERIALIZED (SELECT candidates.distance, r.ref,"
             " coalesce(NOT h.tombstoned, false) AS live,"
             " coalesce(h.compartment_id IN (SELECT id FROM scope), false) AS in_scope,"
             " coalesce(h.kind=ANY(%(kinds)s::text[]), false) AS kind_ok,"
             " coalesce((%(categories)s::text[] IS NULL OR h.category=ANY(%(categories)s::text[])) AND " + _DOC_ORIG_PRED + ", false) AS category_ok"
             " FROM candidates LEFT JOIN rb_content.revisions r ON r.deployment_id=%(deployment)s AND r.id=candidates.revision_id"
             " LEFT JOIN rb_publication.heads h ON h.deployment_id=r.deployment_id AND h.ref=r.ref"
             " AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256"
             + _DOC_ORIG_JOIN + "),"
             " grouped AS MATERIALIZED (SELECT ref, bool_or(live AND in_scope AND kind_ok AND category_ok) AS admitted,"
             " min(distance) FILTER (WHERE live AND in_scope AND kind_ok AND category_ok) AS admitted_distance,"
             " min(distance) AS any_distance FROM judged GROUP BY ref),"
             " ranked AS MATERIALIZED (SELECT ref, admitted, row_number() OVER (ORDER BY admitted DESC,"
             " coalesce(admitted_distance, any_distance), ref COLLATE \"C\") AS rank FROM grouped)"
             " SELECT CASE WHEN admitted THEN ref END AS ref FROM ranked WHERE rank <= %(limit)s ORDER BY rank")
# A fixed, valid wire reference the client validates in place of a NULL row, so every returned row costs the same.
_UNADMITTED = "-"

# Capability mode: the bound definer of 0016. It checks the binding, the bounds and the generation head, then runs
# COUNT_SQL and EXACT_SQL or INDEX_SQL (as `function_statement` renders them) and returns (path, rank, ref) rows: one
# ('empty', 1, NULL) row when nothing is authorized, else the path's rows in rank order (NULL for an unadmitted rank).
SEARCH_SQL = ("SELECT path, rank, ref FROM rb_model.search_projections(%(deployment)s,%(chain)s,%(generation)s,%(vector)s,"
              "%(scope)s::uuid[],%(kinds)s::text[],%(categories)s::text[],%(limit)s,%(candidates)s,%(exact_threshold)s,"
              "%(ef_search)s) ORDER BY rank")
# The refusals of rb_model.search_projections a caller may see by name; any other error is "vector unavailable".
FUNCTION_REFUSALS = ("no active vector generation", "vector generation is not the active generation",
                     "vector dimensions differ from the generation", "vector projection index missing")
PATHS = ("empty", "exact", "index")
# The bind parameters of the statements above in the order 0016 passes them (EXECUTE ... USING $1..$9), and the
# generation-derived fields in the order it passes them to format() (%1$s, %2$s, %3$s).
FUNCTION_PARAMETERS = ("deployment", "generation", "scope", "kinds", "categories", "vector", "limit", "cap", "candidates")
FUNCTION_FIELDS = ("dims", "op", "index_type")


def function_statement(sql):
    """A driver statement as rb_model.search_projections (0016) executes it: %(name)s -> $n, {field} -> %n$s."""
    out = (
        sql.replace(_DOC_ORIG_JOIN, "")
        .replace(
            "coalesce((%(categories)s::text[] IS NULL OR h.category=ANY(%(categories)s::text[])) AND "
            + _DOC_ORIG_PRED
            + ", false) AS category_ok",
            "coalesce(%(categories)s::text[] IS NULL OR h.category=ANY(%(categories)s::text[]), false) AS category_ok",
        )
        .replace(" AND " + _DOC_ORIG_PRED, "")
    )
    for n, name in enumerate(FUNCTION_PARAMETERS, 1):
        out = out.replace("%(" + name + ")s", "$" + str(n))
    for n, name in enumerate(FUNCTION_FIELDS, 1):
        out = out.replace("{" + name + "}", "%" + str(n) + "$s")
    if re.search(r"%\(|\{[a-z_]+\}", out):
        raise ValueError("unmapped parameter")
    return out


def remaining(deadline, clock=time.monotonic):
    enc.require(type(deadline) in (int, float) and math.isfinite(deadline), "deadline")
    value = deadline - clock()
    if value < .001:
        raise AuthorityUnavailable("vector deadline")
    return value


@dataclass(frozen=True)
class VectorQuery:
    """A query vector and the generation it was embedded for (the driver refuses any other generation)."""
    generation: str
    vector: tuple


def _bounded(value, low_high, what):
    low, high = low_high
    enc.require(type(value) is int and low <= value <= high, what)
    return value


def inputs(q, ids, f, limit):
    """Validated (generation, float32 vector, scope, kinds, categories) or a refusal before any SQL."""
    enc.require(type(q) is VectorQuery, "vector query")
    try:
        generation = str(uuid.UUID(q.generation)) if isinstance(q.generation, str) else None
    except ValueError:
        generation = None
    enc.require(generation is not None, "vector query generation")
    try:
        vector = projections.float32_values(q.vector)
    except ValueError:
        raise ValueError("vector query vector") from None
    enc.require(any(vector), "vector query vector")  # a zero vector has no direction (cosine distance undefined)
    enc.require(type(limit) is int and 1 <= limit <= MAX_LIMIT, "limit")
    enc.require(type(ids) in (set, frozenset, list, tuple), "scope")
    if len(ids) > MAX_SCOPE:
        raise AuthorityUnavailable("vector scope bound")
    scope = sorted({enc.uuid(v) for v in ids})
    enc.require(type(f) is dict and type(f.get("version")) is int and f == filter_normalize(f), "normalized filter")
    validate("filter", f)
    return generation, vector, scope, list(f["kinds"]), f.get("categories")


def statements(dimensions, metric):
    """(EXACT, INDEX) statements for a generation's dimensions and metric."""
    if metric not in projections.METRIC_OPERATORS:
        raise AuthorityUnavailable("vector metric")
    kind = projections.index_type(dimensions)
    fields = {"dims": int(dimensions), "op": projections.METRIC_OPERATORS[metric], "index_type": kind}
    return EXACT_SQL.format(**fields), INDEX_SQL.format(**fields)


def _mode(chain, direct):
    """True for direct mode, False for capability mode; anything but exactly one of (a chain, direct=True) refuses."""
    enc.require(type(direct) is bool, "vector driver direct flag")
    enc.require(chain is not None or direct, "vector driver: a chain is required (direct mode only with direct=True)")
    enc.require(chain is None or not direct, "vector driver: a chain and direct=True are exclusive")
    return direct


class VectorDriver:
    """Only the qualified psycopg pool supplies genuinely bounded acquisition (as LexicalDriver)."""
    leg = "semantic"  # S9: this store's ranking is the semantic leg of the fused search

    def __init__(self, deployment, pool, *, chain=None, direct=False, candidates=DEFAULT_CANDIDATES,
                 exact_threshold=DEFAULT_EXACT_THRESHOLD, ef_search=DEFAULT_EF_SEARCH):
        from psycopg_pool import ConnectionPool
        enc.require(type(pool) is ConnectionPool, "qualified ConnectionPool required")
        self.deployment = enc.uuid(deployment)
        self.pool = pool
        self.chain = None if chain is None else enc.uuid(chain)
        self.direct = _mode(self.chain, direct)
        self.candidates = _bounded(candidates, CANDIDATES_RANGE, "candidates")
        self.exact_threshold = _bounded(exact_threshold, EXACT_THRESHOLD_RANGE, "exact_threshold")
        self.ef_search = _bounded(ef_search, EF_SEARCH_RANGE, "ef_search")

    def settings(self, ms):
        return {"statement_timeout": str(ms), "lock_timeout": str(min(1000, ms)), "plan_cache_mode": "force_custom_plan",
                "enable_seqscan": "off", "jit": "off", "hnsw.ef_search": str(self.ef_search),
                "hnsw.iterative_scan": "relaxed_order",
                "hnsw.max_scan_tuples": str(max(MIN_SCAN_TUPLES, SCAN_TUPLES_PER_CANDIDATE * self.candidates))}

    def query(self, q, ids, f, limit, deadline):
        return self.search(q, ids, f, limit, deadline)[1]

    def parameters(self, generation, vector, scope, kinds, categories, limit):
        """The bind parameters of every statement of one query (validated inputs, see `inputs`)."""
        return {"deployment": self.deployment, "generation": generation, "scope": scope, "kinds": kinds,
                "categories": categories, "vector": "[" + ",".join(repr(x) for x in vector) + "]", "limit": limit,
                "cap": self.exact_threshold + 1, "candidates": self.candidates,
                "index": "rb_model." + projections.index_name(self.deployment, generation),
                "chain": self.chain, "exact_threshold": self.exact_threshold, "ef_search": self.ef_search}

    def search(self, q, ids, f, limit, deadline):
        """(path, refs); path is "none" (empty scope), "empty" (nothing authorized), "exact" or "index"."""
        direct = _mode(self.chain, getattr(self, "direct", None))
        generation, vector, scope, kinds, categories = inputs(q, ids, f, limit)
        left = remaining(deadline)
        if not scope:
            return "none", []
        params = self.parameters(generation, vector, scope, kinds, categories, limit)
        try:
            with self.pool.connection(timeout=min(2.0, left)) as connection:
                def _search_once(c):
                    ms = min(3000, int(remaining(deadline) * 1000))
                    for name, value in self.settings(ms).items():
                        c.execute("SELECT set_config(%s,%s,true)", (name, value))
                    if not direct:
                        path, refs = self._capability(c, params, limit)
                        remaining(deadline)
                        return path, refs
                    c.execute(HEAD_SQL, params, prepare=False)
                    head = c.fetchone()
                    if head is None:
                        raise AuthorityUnavailable("no active vector generation")
                    active, dimensions, metric, status, indexed = head
                    if str(active) != generation or status != "active":
                        raise AuthorityUnavailable("vector generation is not the active generation")
                    if dimensions != len(vector):
                        raise AuthorityUnavailable("vector dimensions differ from the generation")
                    if indexed is not True:
                        raise AuthorityUnavailable("vector projection index missing")
                    exact, index = statements(dimensions, metric)
                    c.execute(COUNT_SQL, params, prepare=False)
                    authorized = c.fetchone()[0]
                    remaining(deadline)
                    if authorized == 0:
                        path, rows = "empty", []
                    elif authorized <= self.exact_threshold:
                        path = "exact"
                        c.execute(exact, params, prepare=False)
                        rows = c.fetchall()
                    else:
                        path = "index"
                        c.execute(index, params, prepare=False)
                        rows = c.fetchall()
                    remaining(deadline)
                    enc.require(len(rows) <= limit, "row bound")
                    # Every row is validated the same way; an index-path row whose group was not admitted
                    # arrives as NULL and is dropped here, after the same work as an admitted one.
                    refs = [ref for ref, checked in ((row[0], enc.ref(_UNADMITTED if row[0] is None else row[0]))
                                                     for row in rows) if ref is not None]
                    return path, refs
                path, refs = run_transient_retried(connection, _search_once, transaction=_transaction,
                                                   deadline=deadline, before=lambda: remaining(deadline))
            remaining(deadline)
            return path, refs
        except AuthorityUnavailable:
            raise
        except Exception as error:
            message = getattr(getattr(error, "diag", None), "message_primary", None)
            if message in FUNCTION_REFUSALS:
                raise AuthorityUnavailable(message) from None
            raise AuthorityUnavailable("vector unavailable") from None

    def _capability(self, c, params, limit):
        """One call of the bound definer; every row is validated the same way (as on the direct index path)."""
        c.execute(SEARCH_SQL, params, prepare=False)
        rows = c.fetchall()
        enc.require(1 <= len(rows) <= limit, "row bound")
        enc.require(len({row[0] for row in rows}) == 1 and rows[0][0] in PATHS, "vector path")
        enc.require([row[1] for row in rows] == list(range(1, len(rows) + 1)), "vector rank")
        path = rows[0][0]
        if path == "empty":
            enc.require(len(rows) == 1 and rows[0][2] is None, "empty path")
            return path, []
        refs = [ref for ref, checked in ((row[2], enc.ref(_UNADMITTED if row[2] is None else row[2]))
                                         for row in rows) if ref is not None]
        enc.require(path == "index" or len(refs) == len(rows), "exact path rows")
        # capability mode: drop hits of retired, paused or erased documents (DD-4; document door 9.1)
        from .document_reads import readable_refs
        return path, readable_refs(c, self.deployment, self.chain, refs)
