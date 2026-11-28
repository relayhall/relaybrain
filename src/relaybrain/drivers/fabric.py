"""Knowledge Fabric (KF) store driver: governed broker search and note read under the one Guardian.

Wire (read-only; one dedicated deployment credential, never a caller-chosen one):
  search  POST {broker}/v0/search  {query, limit, owner:"any", mode}   header X-KF-Credential
  read    GET  {broker}/v0/note?path=<percent-encoded path>            header X-KF-Credential

This module never decides access. It
  * maps a note path to exactly ONE RelayBrain compartment (hydrate), failing closed whenever a
    mapping is missing (unmapped users/<dir>, absent or disabled compartment, unknown project);
  * refuses a mapped private (users/<dir>) path BEFORE any broker call unless that account's personal
    compartment is one of the caller's own (scope.owned), so no other account's private note is read;
  * narrows broker candidates to the KF scopes the caller's current Guardian scope maps to (query),
    as defence in depth in front of the Guardian's own release check;
  * returns note bytes whose sha256 is recomputed here and must equal the broker's raw-file sha256.
Release is decided by service.Service through security.admits(current scope, row).

Compartments:
  knowledge/users/<dir>/  -> the mapped RelayHall account's personal compartment, owner_only
  knowledge/shared/       -> base compartment kf:shared    (every principal the Guardian admits)
  knowledge/projects/     -> base compartment kf:projects, or the RelayHall project compartment named
                             by frontmatter `relayhall_project: <uuid>` (narrows, never widens)
  knowledge/sources/      -> base compartment kf:sources
With `legacy_base_owner` (slice M, LegacyAreas) an untagged note of shared/, projects/ or sources/ maps instead to that
Account's personal compartment, owner_only (or to a configured `legacy_routes` target); tags still narrow first.
Navigation notes whose file stem starts with moc- or hub- are never search results. With the vault notes door enabled
(setting `notes`, knowledge views design v5 slice V1, vault_notes.py) get reads them only for a FULL READER of the
note (every base and project compartment in scope, every wikilink resolving through the vault index); a moc- note
carrying `relayhall-project-id` (or `relayhall_project`) maps to that project's compartment wherever it lives, and
one carrying `clawboard-project-id` is read only for a full reader. Without the door they are excluded everywhere.

Ratings (knowledge views S9): the broker's own per-hit fields are carried, never re-derived. A ranking this
driver returns is a `Ranking` (a plain list of refs) whose `explain` maps each ref to what the broker said:
  retrievers      the broker's `retrievers` (lexical and/or semantic);
  sourceScore     the broker's `score` (RRF k=60 x its authority weight), with sourceScoreMax, the best possible
                  score in the mode that ran: (retrievers the broker ran) x 1.2 / 61. Only when the broker's
                  score is of that family (an index answer, not a lexical scan) and not above that maximum, and
                  only to a FULL READER (every base and every active project compartment in scope; personal
                  compartments are not part of it): the broker ranks over notes the caller may not open, so a
                  score or maximum would show that they matched (design amendment v6 item k). Otherwise the hit
                  is "not scored"; rank order, retrievers and authority class are unchanged;
  authorityClass  canonical or wrap-up, by the broker's own layer rule (knowledge/shared/canonical|wrap-ups/);
  supersededPath  the broker's `superseded_by`. The Service releases a ref to it only when the caller may read
                  it (service.Service._superseded); this module never decides that.
`include_superseded` is passed to the broker only when the caller asked for older versions.

Latency: the broker's hybrid search (full-vault lexical scan + kf-rag semantic) commonly exceeds the
per-call deadline. The deadline is the search's own (the caller's `budget_ms` when it names one, see
budget.py) less the hydration reserve, `3 s - deadline_seconds`. A search that misses its deadline reports `deadline` (never a fabricated hit); the
broker call itself completes in the background and its path list is kept for `result_ttl_seconds`
under a key bound to the query AND the caller's exact scope, so a repeat of the same query by the
same account is answered from that real broker result. Notes are always re-read at hydration.
At most `max_pending` broker searches are pending in total and at most `max_pending_per_scope` of
them for one caller's exact scope, so one account's cold queries cannot exhaust the queue for others.
"""
import collections, concurrent.futures, contextlib, functools, hashlib, http.client, json, math, re, socket, threading, time
import urllib.error, urllib.parse, urllib.request
from ..control import Denied, StoreUnavailable
from ..budget import DEFAULT_SEARCH_SECONDS
from ..bm25 import TOKENIZER_VERSION, fold, tokenize, word_match_share
from ..query_rules import METADATA_ORDER_MODES, QUERY_RULE_MODES, RERANKER_MODES

REF_PREFIX = "kf:"
PRIVATE_ROOT = "knowledge/users/"
PRIVATE_CATEGORY = "kf:private"
GROUPS_ROOT = "knowledge/groups/"
GROUPS_CATEGORY = "kf:group"
PROJECTS_CATEGORY = "kf:project"
SOURCES_CATEGORY = "kf:source"
ATTACHMENT_CATEGORY = "kf:attachment"
ATTACHMENT_REF_PREFIX = "kf:attachment/"
OPTIONAL_CATEGORIES = (ATTACHMENT_CATEGORY,)
ATTACHMENT_MAX_BYTES = 64 * 1024 * 1024
# (base compartment name, path prefix, category)
SCOPES = (("shared", "knowledge/shared/", "kf:shared"),
          ("public", "knowledge/public/", "kf:public"),
          ("projects", "knowledge/projects/", PROJECTS_CATEGORY),
          ("sources", "knowledge/sources/", SOURCES_CATEGORY))
CATEGORIES = ("kf:private", "kf:project", "kf:shared", "kf:source", "kf:public", "kf:group")
BASE_LABELS = {"shared": "Knowledge Fabric: shared",
               "public": "Knowledge Fabric: public",
               "projects": "Knowledge Fabric: projects",
               "sources": "Knowledge Fabric: sources"}
ROOTS = (PRIVATE_ROOT, GROUPS_ROOT) + tuple(prefix for _, prefix, _ in SCOPES)
SETTINGS = {"broker_url", "credential_file", "identity_map", "deadline_seconds", "search_timeout_seconds",
            "result_ttl_seconds", "mode", "broker_limit", "max_note_bytes", "max_pending", "max_pending_per_scope",
            "cache_entries", "notes", "index_refresh_seconds", "index_max_age_seconds", "linkgraph_timeout_seconds",
            "linkgraph_max_bytes", "notes_deadline_seconds",
            "match", "query_rules", "metadata_order", "reranker", "rating_thresholds", "attachments_enabled",
            "legacy_base_owner", "legacy_routes"}

# The broker's ranking constants (kf broker/app.py: RRF_K, CANONICAL_BOOST, WRAPUP_DAMP, authority_weight).
RETRIEVERS = ("lexical", "semantic")
BROKER_RRF_K = 60
BROKER_WEIGHT_MAX = 1.2
AUTHORITY_CLASSES = (("knowledge/shared/canonical/", "canonical"), ("knowledge/shared/wrap-ups/", "wrap-up"))
STATS_TIMEOUT_SECONDS = 5.0
STATS_CACHE_TTL_SECONDS = 30.0
NOTE_CACHE_TTL_SECONDS = 5.0
NOTE_CACHE_MAX_ENTRIES = 512
STATS_PIPELINE_ADAPTERS = (
    ("clawboard_connector", "clawboard", "ClawBoard connector", "last_poll_age_s", "reports_total"),
    ("content_engine", "content-engine", "Content engine", "last_poll_age_s", "reports_total"),
    ("documents", "documents", "Documents", "last_run_age_s", "snapshots_total"),
    ("rag_indexer", "rag-indexer", "RAG indexer", "last_run_age_s", "notes_changed"),
)


def _pipeline_status(succ):
    if type(succ) is bool:
        return "ok" if succ else "error"
    if type(succ) in (int, float) and math.isfinite(succ) and succ in (0, 1):
        return "ok" if succ == 1 else "error"
    return "unknown"


def stats_pipelines(ingestion):
    """Normalize upstream broker `ingestion` health map into sorted public pipeline descriptors."""
    if not isinstance(ingestion, dict):
        return []
    seen, out = set(), []
    for raw_key, pid, label, age_k, item_k in STATS_PIPELINE_ADAPTERS:
        entry = ingestion.get(raw_key)
        if isinstance(entry, dict):
            seen.add(raw_key)
            out.append({
                "id": pid,
                "label": label,
                "ageSeconds": entry.get(age_k),
                "lastRunAt": entry.get("last_run_at"),
                "items": entry.get(item_k),
                "status": _pipeline_status(entry.get("success")),
            })
    for raw_key in sorted(ingestion):
        if raw_key in seen:
            continue
        entry = ingestion.get(raw_key)
        if not isinstance(entry, dict):
            continue
        pid = raw_key.replace("_", "-")
        age_val = entry["last_run_age_s"] if "last_run_age_s" in entry else entry.get("last_poll_age_s")
        items_val = next((entry[k] for k in ("items", "reports_total", "snapshots_total", "notes_changed") if k in entry), None)
        out.append({
            "id": pid,
            "label": pid.replace("-", " ").capitalize(),
            "ageSeconds": age_val,
            "lastRunAt": entry.get("last_run_at"),
            "items": items_val,
            "status": _pipeline_status(entry.get("success")),
        })
    return out


def authority_class(path):
    """The broker's own layer rule: canonical facts and wrap-up events; every other note has none."""
    for prefix, name in AUTHORITY_CLASSES:
        if path.startswith(prefix):
            return name
    return None


def score_max(legs):
    """The best broker score in a mode where `legs` retrievers ran: first in every leg, canonical."""
    return legs * BROKER_WEIGHT_MAX / (BROKER_RRF_K + 1)


class Ranking(list):
    """One store's ranked refs (a plain list to every caller) plus, per ref, what the store said about it."""
    __slots__ = ("explain",)

    def __init__(self, refs=(), explain=None):
        super().__init__(refs)
        self.explain = explain or {}


_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ACTOR = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_PRIVATE_PREFIX = re.compile(r"^knowledge/users/[A-Za-z0-9][A-Za-z0-9._-]{0,127}/$")
_GROUP_PREFIX = re.compile(r"^knowledge/groups/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/")
_UNSAFE = re.compile(r"[\x00-\x1f\x7f\\]")
_FM_END = re.compile(r"\r?\n(?:---|\.\.\.)[ \t]*(?:\r?\n|$)")
_CLOSE = "\n</kf-data>"
_ATT_ID_RE = re.compile(r"^(?:att|drv)_[a-z2-7]{26}$")
_ATT_ORIG_ID_RE = re.compile(r"^att_[a-z2-7]{26}$")
_ATT_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_ATT_SCOPE_UNSAFE = re.compile(r"[\x00-\x1f\x7f\\]")


def attachment_ref(record_id):
    if not isinstance(record_id, str) or not _ATT_ID_RE.match(record_id):
        return None
    return ATTACHMENT_REF_PREFIX + record_id


def ref_attachment_id(ref):
    if not isinstance(ref, str) or not ref.startswith(ATTACHMENT_REF_PREFIX) or len(ref) > 512:
        return None
    rid = ref[len(ATTACHMENT_REF_PREFIX):]
    return rid if _ATT_ID_RE.match(rid) else None


def _valid_scope_dir(scope_dir):
    if not isinstance(scope_dir, str) or not scope_dir.startswith("knowledge/") or scope_dir.endswith("/"):
        return False
    if _ATT_SCOPE_UNSAFE.search(scope_dir):
        return False
    return all(part not in ("", ".", "..") for part in scope_dir.split("/"))


def valid_path(path):
    """A vault-relative note path in one of the four KF roots; no traversal, control bytes or empty segments."""
    if not isinstance(path, str) or not 0 < len(path) <= 1024 or not path.startswith(ROOTS) or path.endswith("/"):
        return False
    if _UNSAFE.search(path):
        return False
    return all(part not in ("", ".", "..") for part in path.split("/"))


def excluded(path):
    """Navigation notes (moc-*, hub-*) are never search results; get reads them only under the curator rule."""
    stem = path.rsplit("/", 1)[-1]
    return stem.startswith(("moc-", "hub-"))


def note_ref(path):
    """Canonical ref: printable ASCII, no '<', '>' or backtick (percent-encoded UTF-8)."""
    return REF_PREFIX + urllib.parse.quote(path, safe="/")


def ref_path(ref):
    """Inverse of note_ref, accepting only the canonical spelling (no alias refs)."""
    if not isinstance(ref, str) or not ref.startswith(REF_PREFIX) or len(ref) > 512:
        return None
    try:
        path = urllib.parse.unquote(ref[len(REF_PREFIX):], errors="strict")
    except UnicodeDecodeError:
        return None
    if not valid_path(path) or note_ref(path) != ref:
        return None
    return path


def unwrap(path, content):
    """The broker serves `<kf-data source="<path>" notice="...">\\n<text>\\n</kf-data>`; return <text>."""
    if not isinstance(content, str):
        return None
    head, sep, rest = content.partition("\n")
    if not sep or not head.startswith('<kf-data source="' + path + '" notice="') or not head.endswith('">'):
        return None
    if not rest.endswith(_CLOSE):
        return None
    return rest[:-len(_CLOSE)]


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_SIMPLE_ESCAPES = {'"': '"', "\\": "\\", "n": "\n", "t": "\t", "r": "\r"}


def _decode_double_quoted(raw):
    if "\\" not in raw:
        return raw
    out = []
    i, n = 0, len(raw)
    while i < n:
        ch = raw[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = raw[i + 1]
        if nxt in _SIMPLE_ESCAPES:
            out.append(_SIMPLE_ESCAPES[nxt])
            i += 2
        elif nxt in ("u", "U"):
            width = 4 if nxt == "u" else 8
            hex_part = raw[i + 2:i + 2 + width]
            if len(hex_part) == width and all(c in _HEX_DIGITS for c in hex_part):
                cp = int(hex_part, 16)
                if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
                    out.append(chr(cp))
                    i += 2 + width
                    continue
            out.append("\\" + nxt)
            i += 2
        else:
            out.append("\\" + nxt)
            i += 2
    return "".join(out)


def split_frontmatter(text):
    if not (text.startswith("---\n") or text.startswith("---\r\n")):
        return {}, text
    opening = text.index("\n")
    end = _FM_END.search(text, opening, min(len(text), 65536))
    if end is None:
        return {}, text
    meta = {}
    for line in text[opening + 1:end.start()].splitlines():
        key, sep, value = line.partition(":")
        if not sep or not key or key[0].isspace():
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            if value[0] == '"':
                value = _decode_double_quoted(value[1:-1])
            else:
                value = value[1:-1].replace("''", "'")
        meta.setdefault(key.strip().lower(), value)
    return meta, text[end.end():]


def _clean(text, cap):
    return " ".join(str(text).split())[:cap]


def title_and_snippet(path, text):
    meta, body = split_frontmatter(text[:262144])
    title = _clean(meta.get("title", ""), 400)
    lines = body[:65536].splitlines()
    if not title:
        for line in lines[:200]:
            stripped = line.strip()
            if stripped.startswith("# "):
                title = _clean(stripped[2:], 400)
                break
    if not title:
        stem = path.rsplit("/", 1)[-1]
        title = _clean(stem[:-3] if stem.endswith(".md") else stem, 400)
    start = 0
    while start < len(lines) and (not lines[start].strip() or lines[start].lstrip().startswith("#")):
        start += 1
    return meta, title, _clean("\n".join(lines[start:start + 400]), 380)


class IdentityMap:
    """Static RelayHall account -> KF actor -> private path prefix map (deployment config only)."""

    def __init__(self, entries):
        if not isinstance(entries, list) or len(entries) > 64:
            raise ValueError("invalid kf identity map")
        self.entries, seen = [], set()
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {"account", "actor", "path_prefix"}:
                raise ValueError("invalid kf identity map")
            account, actor, prefix = entry["account"], entry["actor"], entry["path_prefix"]
            if not (isinstance(account, str) and _UUID.match(account) and isinstance(actor, str) and _ACTOR.match(actor)
                    and isinstance(prefix, str) and _PRIVATE_PREFIX.match(prefix)):
                raise ValueError("invalid kf identity map")
            for marker in (("account", account), ("actor", actor), ("prefix", prefix)):
                if marker in seen:
                    raise ValueError("duplicate kf identity map entry")
                seen.add(marker)
            self.entries.append((account, actor, prefix))

    def for_path(self, path):
        for entry in self.entries:
            if path.startswith(entry[2]):
                return entry
        return None


# Slice M (project access design v3, section 4 and Q17 A): the three old base areas this setting retires.
LEGACY_BASES = ("shared", "projects", "sources")
LEGACY_SELECTS = ("all", "maps")
MAX_LEGACY_ROUTES = 64
_LEGACY_PREFIX = re.compile(r"^knowledge/(shared|projects|sources)/(?:[A-Za-z0-9][A-Za-z0-9._-]{0,127}/){0,8}$")
_LEGACY_TO = re.compile(r"^(?:owner|public|(?:group|project):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")


class LegacyAreas:
    """Slice M: the old base areas (kf:shared, kf:projects, kf:sources) released to ONE owner Account only.

    A note RelayBrain maps to one of those bases today (untagged; a `relayhall_project` tag still narrows it to its
    project first, exactly as before) is mapped instead to the owner Account's personal compartment and marked
    owner_only, so the Guardian releases it only from the owner's own scope (consent never extends to it), as it does
    `knowledge/users/<dir>/` notes. No file moves; removing the setting restores today's mapping.

    `legacy_routes` (default empty) carries the owner's three open answers as configuration, never as code: an ordered
    list of {"prefix", "to", optional "select"}; the FIRST route whose prefix the path starts with (and, for
    select "maps", whose file is a moc-/hub- map) decides, and a path no route matches goes to the owner.
      to "public"          -> the public base compartment (read by every admitted principal);
      to "group:<uuid>"    -> that Group space's compartment (its readers);
      to "project:<uuid>"  -> that Project's compartment (its readers), without tagging any file;
      to "owner"           -> the owner (an exception inside a broader route).
    A missing or inactive owner, Group or Project compartment releases the note to nobody (fail closed)."""

    def __init__(self, owner, routes=()):
        if not isinstance(owner, str) or not _UUID.match(owner):
            raise ValueError("invalid kf setting legacy_base_owner")
        if not isinstance(routes, list) or len(routes) > MAX_LEGACY_ROUTES:
            raise ValueError("invalid kf setting legacy_routes")
        self.owner, self.routes, seen = owner, [], set()
        for route in routes:
            if not isinstance(route, dict) or not {"prefix", "to"} <= set(route) <= {"prefix", "to", "select"}:
                raise ValueError("invalid kf setting legacy_routes")
            prefix, to, select = route["prefix"], route["to"], route.get("select", "all")
            if (not isinstance(prefix, str) or not _LEGACY_PREFIX.match(prefix) or not isinstance(to, str)
                    or not _LEGACY_TO.match(to) or select not in LEGACY_SELECTS or (prefix, select) in seen):
                raise ValueError("invalid kf setting legacy_routes")
            seen.add((prefix, select))
            self.routes.append((prefix, select, to))
        self.check_order(self.routes)

    @staticmethod
    def check_order(routes):
        """Refuse a route an earlier route shadows (first match wins, so it would never, or only partly, apply).

        Route j is shadowed by an earlier route i when j's prefix lies inside i's (j.prefix starts with i.prefix): every
        file j names is decided by i first, wholly (i selects all, or both select maps) or for its maps (i selects maps).
        The one allowed overlap is the same prefix with i selecting maps and j all: maps to one target, the rest to another.
        Narrower routes therefore come first."""
        for j, (prefix, select, _to) in enumerate(routes):
            for i, (earlier, earlier_select, _t) in enumerate(routes[:j]):
                if prefix.startswith(earlier) and not (earlier == prefix and earlier_select == "maps" and select == "all"):
                    raise ValueError("invalid kf setting legacy_routes: route %d (%s, select %s) is shadowed by earlier "
                                     "route %d (%s, select %s); list narrower routes first"
                                     % (j + 1, prefix, select, i + 1, earlier, earlier_select))

    @classmethod
    def from_settings(cls, settings):
        """None when neither key is present (today's mapping); routes without an owner refuse to start."""
        if "legacy_base_owner" not in settings:
            if "legacy_routes" in settings:
                raise ValueError("invalid kf setting legacy_routes")
            return None
        return cls(settings["legacy_base_owner"], settings.get("legacy_routes", []))

    def target(self, path):
        """The route target of an untagged legacy-area path: 'owner', 'public', 'group:<id>' or 'project:<id>'."""
        is_map = excluded(path)
        for prefix, select, to in self.routes:
            if path.startswith(prefix) and (select == "all" or is_map):
                return to
        return "owner"

    def targets(self, name=None):
        """Every target a note of base area `name` (or of any legacy area) can reach under this setting."""
        out = {"owner"}
        for prefix, _select, to in self.routes:
            if name is None or prefix.startswith("knowledge/" + name + "/"):
                out.add(to)
        return out

    def target_compartment(self, to, lookup, base_ids):
        """(cid, label, owner_only) of one target, or None when its compartment is missing or inactive."""
        if to == "public":
            return base_ids["public"], BASE_LABELS["public"], False
        kind, stable = ("personal", self.owner) if to == "owner" else to.split(":", 1)
        found = lookup(kind, stable)
        if found is None:
            return None
        return found[0], found[1] or "", kind == "personal"

    def resolve(self, path, lookup, base_ids):
        """(cid, label, owner_only) for an untagged legacy-area note; Denied when its target is missing."""
        found = self.target_compartment(self.target(path), lookup, base_ids)
        if found is None:
            raise Denied()
        return found

    def admitted(self, to, scope, lookup, base_ids):
        """True when the caller holding `scope` would be released a note mapped to target `to`."""
        found = self.target_compartment(to, lookup, base_ids)
        if found is None or found[0] not in scope:
            return False
        return not found[2] or found[0] in getattr(scope, "owned", frozenset())


def _hit_fields(row):
    """One broker hit's own fields, bounded: (score or None, retrievers, superseded_by path or None, leg_scores)."""
    score = row.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score) or score < 0:
        score = None
    named = row.get("retrievers")
    retrievers = tuple(name for name in RETRIEVERS if isinstance(named, list) and name in named)
    superseded = row.get("superseded_by")
    if not (isinstance(superseded, str) and valid_path(superseded)) or superseded == row.get("path"):
        superseded = None
    raw_legs = row.get("legScores")
    leg_scores = {}
    if isinstance(raw_legs, dict):
        dense = raw_legs.get("dense")
        if not isinstance(dense, bool) and isinstance(dense, (int, float)) and math.isfinite(dense):
            leg_scores["dense"] = float(dense)
        bm25 = raw_legs.get("bm25")
        if not isinstance(bm25, bool) and isinstance(bm25, (int, float)) and math.isfinite(bm25):
            leg_scores["bm25"] = float(bm25)
    return (float(score) if score is not None else None), retrievers, superseded, leg_scores


def _validate_rating_thresholds(value):
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("invalid kf setting rating_thresholds")
    if set(value) == {"meaning", "words"}:
        tm, tw = value["meaning"], value["words"]
    elif set(value) == {"tm", "tw"}:
        tm, tw = value["tm"], value["tw"]
    else:
        raise ValueError("invalid kf setting rating_thresholds")
    for v in (tm, tw):
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not 0.0 <= float(v) <= 1.0:
            raise ValueError("invalid kf setting rating_thresholds")
    return {"meaning": float(tm), "words": float(tw)}


def _legs_ran(data, hits):
    """How many retrievers produced the broker's RRF-family scores, or None when its scores are not of that family.

    A lexical scan (the legacy lexical mode, or any answer the broker marks `fallback`) carries no RRF score.
    A hybrid answer ran both legs unless it says it is partial; then the legs that ran are the ones its hits name.
    The index engine's lexical mode is one leg (bm25) fused by the same RRF.
    """
    if data.get("fallback") is not None:
        return None
    mode = data.get("mode")
    if mode == "lexical":
        return 1 if data.get("engine") == "qdrant" else None
    if mode != "hybrid":
        return None
    if data.get("partial") or data.get("collections_missing") or data.get("coverage") == "partial":
        named = {name for hit in hits for name in hit[1]}
        return len(named) or None
    return 2


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect never carries the credential anywhere; the 3xx surfaces as an error


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _number(settings, key, default, low, high):
    value = settings.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        raise ValueError("invalid kf setting " + key)
    return value


def tag_project(name, path, meta, project_active):
    """The project id a note of base area `name` names by its OWN front matter, or None when it falls through to its
    base area. The one tag rule: the driver's mapping and the slice M dry run (legacy_areas.py) both use it.
    A moc- note anywhere: its relayhall project id; projects/: relayhall_project; sources/: relayhall_project, else
    under sources/clawboard/ an active project named by clawboard-project-id."""
    tag = meta.get("relayhall-project-id") or meta.get("relayhall_project")
    if path.rsplit("/", 1)[-1].startswith("moc-") or name == "projects":
        return tag or None
    if name == "sources":
        if tag:
            return tag
        if path.startswith("knowledge/sources/clawboard/"):
            cb_proj = meta.get("clawboard-project-id") or meta.get("clawboard_project")
            if cb_proj and _UUID.match(cb_proj) and project_active(cb_proj):
                return cb_proj
    return None


class KnowledgeFabricDriver:
    ref_prefix = REF_PREFIX
    compartments = None  # serves base and mapped personal compartments; Service passes the full current Scope
    supports_superseded = True  # the broker hides older report versions unless include_superseded is sent

    def __init__(self, control, deployment, broker_url, credential_file, identity_map, *, base_ids,
                 deadline_seconds=2.5, search_timeout_seconds=15.0, result_ttl_seconds=300.0, mode="hybrid",
                 broker_limit=20, max_note_bytes=16 * 1024 * 1024, max_pending=8, max_pending_per_scope=2,
                 cache_entries=256, transport=None, notes=False, index_refresh_seconds=600.0,
                 index_max_age_seconds=1800.0, linkgraph_timeout_seconds=130.0, linkgraph_max_bytes=64 * 1024 * 1024,
                 notes_deadline_seconds=6.0, match=True, query_rules="label", metadata_order="off",
                 reranker="off", rating_thresholds=None, note_clock=time.monotonic,
                 note_cache_ttl_seconds=NOTE_CACHE_TTL_SECONDS, note_cache_entries=NOTE_CACHE_MAX_ENTRIES,
                 attachments_enabled=False, raw_transport=None, legacy=None):
        parts = urllib.parse.urlsplit(broker_url) if isinstance(broker_url, str) else None
        if legacy is not None and not isinstance(legacy, LegacyAreas):
            raise ValueError("invalid kf setting legacy_base_owner")
        self.legacy = legacy  # slice M: None = today's mapping (the three old bases open to every admitted principal)
        if (parts is None or parts.scheme not in ("http", "https") or not parts.hostname or parts.username
                or parts.password or parts.query or parts.fragment or parts.path not in ("", "/")):
            raise ValueError("invalid kf broker_url")
        if not isinstance(credential_file, str) or not credential_file.startswith("/"):
            raise ValueError("invalid kf credential_file")
        if mode not in ("hybrid", "lexical"):
            raise ValueError("invalid kf mode")
        if set(base_ids) != {name for name, _, _ in SCOPES}:
            raise ValueError("kf base compartments required")
        if not 1 <= int(max_pending_per_scope) <= int(max_pending):
            raise ValueError("invalid kf setting max_pending_per_scope")
        if type(attachments_enabled) is not bool:
            raise ValueError("invalid kf setting attachments_enabled")
        self.attachments_enabled = attachments_enabled
        self._raw_transport = raw_transport or (self._http_raw if transport is None else None)
        self.control, self.deployment, self.identity = control, deployment, identity_map
        self.broker_url, self.credential_file = broker_url.rstrip("/"), credential_file
        self.base_ids, self.mode = dict(base_ids), mode
        self.deadline_seconds, self.search_timeout = float(deadline_seconds), float(search_timeout_seconds)
        # The part of the search budget kept back for hydration. `deadline_seconds` is the broker's share
        # of RelayBrain's own default budget, so the reserve is what remains of that budget; the same
        # reserve is kept back from a budget the caller names (card 3e0ae06e).
        self.hydration_reserve = max(0.0, DEFAULT_SEARCH_SECONDS - self.deadline_seconds)
        self.result_ttl, self.broker_limit, self.max_note_bytes = float(result_ttl_seconds), int(broker_limit), int(max_note_bytes)
        self.max_pending, self.cache_entries = int(max_pending), int(cache_entries)
        self.max_pending_per_scope = int(max_pending_per_scope)
        self._transport = transport or self._http
        self._lock = threading.RLock()
        self._cache = collections.OrderedDict()
        self._pending = {}
        self._pending_scope = {}  # pending key -> the submitting caller's exact scope key
        # Two workers: the broker admits two in-flight searches per credential.
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="kf-search")
        # Vault notes door (slice V1): the vault index is fetched off the request path; None when the door is off.
        if type(match) is not bool:
            raise ValueError("invalid kf setting match")
        if query_rules not in QUERY_RULE_MODES:
            raise ValueError("invalid kf setting query_rules")
        if metadata_order not in METADATA_ORDER_MODES:
            raise ValueError("invalid kf setting metadata_order")
        if reranker not in RERANKER_MODES:
            raise ValueError("invalid kf setting reranker")
        self.match = match
        self.query_rules = query_rules
        self.metadata_order = metadata_order
        self.reranker = reranker
        self.rating_thresholds = _validate_rating_thresholds(rating_thresholds)
        self._local = threading.local()
        self.linkgraph_timeout, self.linkgraph_max_bytes = float(linkgraph_timeout_seconds), int(linkgraph_max_bytes)
        self._stats_lock = threading.Lock()
        self._stats_cache = None
        self._stats_clock = time.monotonic
        self.stats_ttl = STATS_CACHE_TTL_SECONDS
        self.stats_timeout = STATS_TIMEOUT_SECONDS
        self._note_cache_lock = threading.Lock()
        self._note_cache = collections.OrderedDict()
        self._note_clock = note_clock
        self.note_cache_ttl = float(note_cache_ttl_seconds)
        self.note_cache_max_entries = int(note_cache_entries)
        self.index_keeper = self.notes = None
        if notes is True:
            from . import vault_notes
            self.index_keeper = vault_notes.IndexKeeper(self.fetch_linkgraph, interval=index_refresh_seconds,
                                                        max_age=index_max_age_seconds)
            self.notes = vault_notes.VaultNotes(self, self.index_keeper, deadline_seconds=notes_deadline_seconds)

    @classmethod
    def from_config(cls, control, deployment, settings, **kwargs):
        if not isinstance(settings, dict) or set(settings) - SETTINGS:
            raise ValueError("invalid kf settings")
        max_pending = int(_number(settings, "max_pending", 8, 1, 64))
        options = dict(
            deadline_seconds=_number(settings, "deadline_seconds", 2.5, 0.1, 3.0),
            search_timeout_seconds=_number(settings, "search_timeout_seconds", 15.0, 0.1, 60.0),
            result_ttl_seconds=_number(settings, "result_ttl_seconds", 300.0, 0.0, 3600.0),
            broker_limit=int(_number(settings, "broker_limit", 20, 1, 20)),
            max_note_bytes=int(_number(settings, "max_note_bytes", 16 * 1024 * 1024, 1, 16 * 1024 * 1024)),
            max_pending=max_pending,
            max_pending_per_scope=int(_number(settings, "max_pending_per_scope", min(2, max_pending), 1, 64)),
            cache_entries=int(_number(settings, "cache_entries", 256, 0, 4096)),
            mode=settings.get("mode", "hybrid"),
            index_refresh_seconds=_number(settings, "index_refresh_seconds", 600.0, 10.0, 86400.0),
            index_max_age_seconds=_number(settings, "index_max_age_seconds", 1800.0, 60.0, 259200.0),
            linkgraph_timeout_seconds=_number(settings, "linkgraph_timeout_seconds", 130.0, 1.0, 600.0),
            linkgraph_max_bytes=int(_number(settings, "linkgraph_max_bytes", 64 * 1024 * 1024, 1024, 512 * 1024 * 1024)),
            notes_deadline_seconds=_number(settings, "notes_deadline_seconds", 6.0, 0.1, 7.5))
        notes = settings.get("notes", False)
        if type(notes) is not bool:
            raise ValueError("invalid kf setting notes")
        options["notes"] = notes
        match = settings.get("match", True)
        if type(match) is not bool:
            raise ValueError("invalid kf setting match")
        options["match"] = match
        query_rules = settings.get("query_rules", "label")
        if query_rules not in QUERY_RULE_MODES:
            raise ValueError("invalid kf setting query_rules")
        options["query_rules"] = query_rules
        metadata_order = settings.get("metadata_order", "off")
        if metadata_order not in METADATA_ORDER_MODES:
            raise ValueError("invalid kf setting metadata_order")
        options["metadata_order"] = metadata_order
        reranker = settings.get("reranker", "off")
        if reranker not in RERANKER_MODES:
            raise ValueError("invalid kf setting reranker")
        options["reranker"] = reranker
        options["rating_thresholds"] = _validate_rating_thresholds(settings.get("rating_thresholds"))
        att_on = settings.get("attachments_enabled", False)
        if type(att_on) is not bool:
            raise ValueError("invalid kf setting attachments_enabled")
        options["attachments_enabled"] = att_on
        options["legacy"] = LegacyAreas.from_settings(settings)   # an invalid setting refuses to start
        identity = IdentityMap(settings.get("identity_map", []))
        base_ids = {name: control.ensure_base(deployment, "kf:" + name, BASE_LABELS[name], "deployment-config")
                    for name, _, _ in SCOPES}
        return cls(control, deployment, settings.get("broker_url"), settings.get("credential_file"), identity,
                   base_ids=base_ids, **options, **kwargs)

    # ---- transport -------------------------------------------------------------------------------
    def _credential(self):
        try:
            with open(self.credential_file, "rb") as handle:
                raw = handle.read(4097)
        except OSError:
            raise StoreUnavailable("kf credential unavailable") from None
        value = raw.strip()
        if not value or len(raw) > 4096 or any(b < 0x21 or b > 0x7e for b in value):
            raise StoreUnavailable("kf credential unavailable")
        return value.decode("ascii")

    def _http(self, method, target, body, timeout):
        headers = {"Accept": "application/json", "X-KF-Credential": self._credential()}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        if target.startswith("/v0/note"):
            cap = 2 * self.max_note_bytes + 65536
        elif target == "/v0/stats/linkgraph":
            cap = self.linkgraph_max_bytes
        else:
            cap = 1024 * 1024
        request = urllib.request.Request(self.broker_url + target, data=data, method=method, headers=headers)
        try:
            with _OPENER.open(request, timeout=max(0.001, timeout)) as response:
                status, raw = response.status, response.read(cap + 1)
        except urllib.error.HTTPError as error:
            status = error.code
            error.close()
            return status, None
        except urllib.error.URLError as error:
            if isinstance(error.reason, (TimeoutError, socket.timeout)):
                raise TimeoutError() from None
            raise StoreUnavailable("kf broker transport") from None
        except (TimeoutError, socket.timeout):
            raise TimeoutError() from None
        except (OSError, http.client.HTTPException, ValueError):
            raise StoreUnavailable("kf broker transport") from None
        if len(raw) > cap:
            raise StoreUnavailable("kf broker reply oversize")
        try:
            return status, json.loads(raw)
        except ValueError:
            raise StoreUnavailable("kf broker reply malformed") from None

    def _http_raw(self, method, target, timeout):
        headers = {"Accept": "*/*", "X-KF-Credential": self._credential()}
        request = urllib.request.Request(self.broker_url + target, method=method, headers=headers)
        cap = ATTACHMENT_MAX_BYTES
        try:
            with _OPENER.open(request, timeout=max(0.001, timeout)) as response:
                status = response.status
                raw = response.read(cap + 1)
                resp_headers = {k.lower(): v for k, v in response.headers.items()}
        except urllib.error.HTTPError as error:
            status = error.code
            error.close()
            return status, {}, b""
        except urllib.error.URLError as error:
            if isinstance(error.reason, (TimeoutError, socket.timeout)):
                raise TimeoutError() from None
            raise StoreUnavailable("kf broker transport") from None
        except (TimeoutError, socket.timeout):
            raise TimeoutError() from None
        except (OSError, http.client.HTTPException, ValueError):
            raise StoreUnavailable("kf broker transport") from None
        if len(raw) > cap:
            raise Denied()
        return status, resp_headers, raw

    # ---- compartments (mapping only; the Guardian decides) ----------------------------------------
    def _active_rows(self):
        if hasattr(self.control, "active_compartments"):
            return self.control.active_compartments()
        with self.control.connect() as c:
            return c.execute(
                "SELECT id, kind, stable_id, label FROM compartments WHERE deployment = ? AND state = 'active'",
                (self.deployment,),
            ).fetchall()

    @contextlib.contextmanager
    def lookup_snapshot(self):
        if getattr(self._local, "lookup_map", None) is not None:
            yield
            return
        rows = self._active_rows()
        self._local.lookup_map = {(r[1], r[2]): (r[0], r[3] or "") for r in rows}
        self._local.lookup_active = {r[0]: (r[1], r[3] or "") for r in rows}
        try:
            yield
        finally:
            self._local.lookup_map = None
            self._local.lookup_active = None

    def _lookup(self, kind, stable_id):
        snap = getattr(self._local, "lookup_map", None)
        if snap is not None:
            return snap.get((kind, stable_id))
        if getattr(self.control, "is_pg_authority", False) or not hasattr(self.control, "connect"):
            row = self.control.by_stable(kind, stable_id)
            return (row[0], row[3] or "") if row is not None else None
        with self.control.connect() as c:
            return c.execute("SELECT id,label FROM compartments WHERE deployment=? AND kind=? AND stable_id=? AND state='active'",
                             (self.deployment, kind, stable_id)).fetchone()

    def active_compartments(self):
        snap = getattr(self._local, "lookup_active", None)
        if snap is not None:
            return dict(snap)
        return {cid: (kind, label or "") for cid, kind, _sid, label in self._active_rows()}

    def _project_compartment(self, project, category):
        found = self._lookup("project", project) if _UUID.match(project) else None
        if found is None:
            raise Denied()
        return found[0], found[1] or "", False, category

    def _compartment(self, path, mapped, meta):
        if mapped is not None:
            found = self._lookup("personal", mapped[0])
            if found is None:
                raise Denied()
            return found[0], found[1] or "", True, PRIVATE_CATEGORY
        if path.startswith(GROUPS_ROOT):
            match = _GROUP_PREFIX.match(path)
            found = self._lookup("group", match.group(1)) if match else None
            if found is None:
                raise Denied()
            return found[0], found[1] or "", False, GROUPS_CATEGORY
        for name, prefix, category in SCOPES:
            if path.startswith(prefix):
                tagged = self._tagged_compartment(name, path, meta, category)
                if tagged is not None:
                    return tagged
                return self._base_compartment(name, path) + (category,)
        raise Denied()

    def _tagged_compartment(self, name, path, meta, category):
        """The project compartment a base-area note's own tag names (narrows, never widens), or None when the note
        falls through to its base area. Raises Denied for a tag naming no active project, as before."""
        project = tag_project(name, path, meta, lambda pid: self._lookup("project", pid) is not None)
        if project is None:
            return None
        # A curator project MOC (and its monthly archives) is that project's, wherever it lives (design v5
        # section 2.2, the core's concealment of project names); it keeps its area's category.
        moc = path.rsplit("/", 1)[-1].startswith("moc-")
        return self._project_compartment(project, category if moc else PROJECTS_CATEGORY)

    def _base_compartment(self, name, path):
        """(cid, label, owner_only) of an untagged note of base area `name`. Without `legacy_base_owner` this is the
        base compartment itself (today); with it, an old base area's note goes to its LegacyAreas target (slice M)."""
        if self.legacy is None or name not in LEGACY_BASES:
            return self.base_ids[name], BASE_LABELS[name], False
        return self.legacy.resolve(path, self._lookup, self.base_ids)

    def legacy_note(self, path, meta):
        """True when `legacy_base_owner` is set and `path` (with front matter `meta`) is an untagged note of an old
        base area, i.e. it is released through the slice M mapping. The Governor never revises such a note."""
        if self.legacy is None:
            return False
        name = next((n for n, prefix, _c in SCOPES if path.startswith(prefix)), None)
        if name not in LEGACY_BASES:
            return False
        try:
            return self._tagged_compartment(name, path, meta, None) is None
        except Denied:
            return False

    def _owns(self, scope, account):
        """True only when `account`'s active personal compartment is one of the caller's OWN (scope.owned).

        The one owned-prefix predicate: it narrows search candidates (_prefixes) and gates every private
        read before the broker is called (hydrate). Consent grants never satisfy it.
        """
        found = self._lookup("personal", account)
        return found is not None and found[0] in getattr(scope, "owned", frozenset())

    def _base_readable(self, name, scope):
        """The caller may be released an untagged note of base area `name`: the base is in scope (today); with
        slice M an old base area also needs one of its LegacyAreas targets to admit the caller."""
        if self.base_ids[name] not in scope:
            return False
        if self.legacy is None or name not in LEGACY_BASES:
            return True
        with self.lookup_snapshot():   # one catalog read for this caller's targets, not one lookup per target
            return any(self.legacy.admitted(to, scope, self._lookup, self.base_ids) for to in self.legacy.targets(name))

    def _prefixes(self, scope, f):
        categories = f.get("categories")
        out = [prefix for name, prefix, category in SCOPES
               if (categories is None or category in categories) and self._base_readable(name, scope)]
        # Tagged project notes live under sources/ (and, with slice M, under projects/ once that base is closed).
        tagged_roots = ("knowledge/sources/",) if self.legacy is None else ("knowledge/projects/", "knowledge/sources/")
        want_tagged = (categories is None or PROJECTS_CATEGORY in categories) and any(r not in out for r in tagged_roots)
        need_rows = want_tagged or (categories is None or GROUPS_CATEGORY in categories)
        active = self._active_rows() if need_rows else ()
        if want_tagged:
            if any(cid in scope for cid, kind, _sid, _lbl in active if kind == "project"):
                out.extend(r for r in tagged_roots if r not in out)
        if categories is None or PRIVATE_CATEGORY in categories:
            for account, _actor, prefix in self.identity.entries:
                if self._owns(scope, account):
                    out.append(prefix)
        if categories is None or GROUPS_CATEGORY in categories:
            for cid, kind, gid, _lbl in active:
                if kind == "group" and cid in scope and isinstance(gid, str) and _UUID.match(gid):
                    out.append(f"{GROUPS_ROOT}{gid}/")
        return tuple(out)

    # ---- search ----------------------------------------------------------------------------------
    def ref_for(self, path):
        """The canonical ref of a note path this driver could serve, or None (never a broker call)."""
        if not valid_path(path) or excluded(path):
            return None
        ref = note_ref(path)
        return ref if len(ref) <= 512 else None

    def _attachment_prefixes(self, scope):
        return self._prefixes(scope, {})

    def _search_attachments(self, q, scope, att_prefixes, limit, stop):
        remaining = stop - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        body = {"query": q, "limit": min(max(1, int(limit)), 20), "owner": "any", "prefixes": list(att_prefixes)}
        status, data = self._transport("POST", "/v1/attachment/search", body, remaining)
        if status == 404:
            return []
        if status == 503 and isinstance(data, dict) and isinstance(data.get("detail"), dict) \
                and data["detail"].get("code") == "attachments_disabled":
            return []
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise StoreUnavailable("kf attachment search refused")
        admitted = []
        for row in data["results"][:20]:
            if not isinstance(row, dict):
                continue
            rid = row.get("record_id")
            orig_id = row.get("original_id")
            scope_dir = row.get("scope_dir")
            ref = attachment_ref(rid)
            if ref is None or not isinstance(orig_id, str) or not _ATT_ORIG_ID_RE.match(orig_id):
                continue
            if not _valid_scope_dir(scope_dir):
                continue
            syn_path = scope_dir + "/" + rid
            if not syn_path.startswith(att_prefixes):
                continue
            if syn_path.startswith(PRIVATE_ROOT):
                mapped = self.identity.for_path(syn_path)
                if mapped is None or not self._owns(scope, mapped[0]):
                    continue
            admitted.append((ref, float(row.get("score") or 0.0)))
        return admitted

    def query(self, q, scope, f, limit, deadline, include_superseded=False):
        if not scope or "docs" not in f.get("kinds", ()):
            return Ranking()
        prefixes = self._prefixes(scope, f)
        categories = f.get("categories")
        want_att = self.attachments_enabled and (categories is None or ATTACHMENT_CATEGORY in categories)
        att_prefixes = self._attachment_prefixes(scope) if want_att else ()
        if not prefixes and not att_prefixes:
            return Ranking()
        if deadline is None:
            deadline = time.monotonic() + DEFAULT_SEARCH_SECONDS
        stop = deadline - self.hydration_reserve
        refs = Ranking()
        if prefixes:
            self._local.prefixes = prefixes
            try:
                paths, hits, legs = (self._search(q, scope, stop, include_superseded=True) if include_superseded is True
                                     else self._search(q, scope, stop))
            finally:
                self._local.prefixes = None
            scored = self.full_reader(scope)
            for path in paths:
                if not valid_path(path) or excluded(path) or not path.startswith(prefixes):
                    continue
                ref = note_ref(path)
                if len(ref) > 512 or ref in refs:
                    continue
                refs.append(ref)
                refs.explain[ref] = self._explain(path, hits.get(path), legs, scored)
                if len(refs) >= limit:
                    break
        if att_prefixes and len(refs) < limit:
            for ref, _score in self._search_attachments(q, scope, att_prefixes, limit - len(refs), stop):
                if ref in refs:
                    continue
                refs.append(ref)
                refs.explain[ref] = {"explain": {"retrievers": ["lexical"]}}
                if len(refs) >= limit:
                    break
        return refs

    @staticmethod
    def _explain(path, hit, legs, scored):
        """What the broker said about one released path (S9, S1); the broker's score is never rescaled. The score,
        maximum and raw BM25 go only when `scored` (the caller is a full reader); otherwise the hit is "not scored"."""
        if hit is None:
            score, retrievers, superseded, leg_scores = None, (), None, {}
        elif len(hit) == 3:
            score, retrievers, superseded = hit
            leg_scores = {}
        else:
            score, retrievers, superseded, leg_scores = hit
        out = {"explain": {"retrievers": list(retrievers)}}
        if scored and legs is not None and score is not None and score <= score_max(legs) * (1 + 1e-6):
            out["explain"].update(sourceScore=score, sourceScoreMax=score_max(legs), scoreKind="kf-weighted-rrf")
        cls = authority_class(path)
        if cls is not None:
            out["authorityClass"] = cls
        if superseded is not None:
            out["supersededPath"] = superseded
        if leg_scores:
            out["legScores"] = dict(leg_scores)
        if scored and "bm25" in leg_scores:
            out["wordScoreRaw"] = leg_scores["bm25"]
        return out

    def _search(self, q, scope, stop, include_superseded=False, prefixes=None):
        if prefixes is None:
            prefixes = getattr(self._local, "prefixes", None)
        if prefixes is None:
            prefixes = self._prefixes(scope, {})
        prefixes = tuple(prefixes)
        key = hashlib.sha256(json.dumps([q, sorted(scope), list(prefixes)] + ([True] if include_superseded else []),
                                        separators=(",", ":")).encode()).hexdigest()
        # The caller's exact scope (readable ids and owned ids): the unit of the per-caller pending cap.
        caller = hashlib.sha256(json.dumps([sorted(scope), sorted(getattr(scope, "owned", ()))],
                                           separators=(",", ":")).encode()).hexdigest()
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None and hit[0] > time.monotonic():
                self._cache.move_to_end(key)
                return hit[1]
            if hit is not None:
                del self._cache[key]
            future = self._pending.get(key)
            if future is None:
                if len(self._pending) >= self.max_pending:
                    raise StoreUnavailable("kf search queue full")
                # One caller's distinct cold queries cannot fill the shared queue for everyone else.
                if sum(1 for owner in self._pending_scope.values() if owner == caller) >= self.max_pending_per_scope:
                    raise StoreUnavailable("kf search queue full for this caller")
                future = self._pool.submit(self._broker_search, q, include_superseded, prefixes)
                self._pending[key] = future
                self._pending_scope[key] = caller
                future.add_done_callback(functools.partial(self._settle, key))
        try:
            return future.result(timeout=max(0.0, stop - time.monotonic()))
        except concurrent.futures.TimeoutError:
            raise TimeoutError() from None

    def _settle(self, key, future):
        with self._lock:
            if self._pending.get(key) is future:
                del self._pending[key]
                self._pending_scope.pop(key, None)
            if future.cancelled() or future.exception() is not None or self.result_ttl <= 0 or self.cache_entries <= 0:
                return
            self._cache[key] = (time.monotonic() + self.result_ttl, future.result())
            self._cache.move_to_end(key)
            while len(self._cache) > self.cache_entries:
                self._cache.popitem(last=False)

    def _broker_search(self, q, include_superseded=False, prefixes=()):
        body = {"query": q, "limit": self.broker_limit, "owner": "any", "mode": self.mode}
        if prefixes:
            body["prefixes"] = list(prefixes)
        if include_superseded:
            body["include_superseded"] = True
        status, data = self._transport("POST", "/v0/search", body, self.search_timeout)
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise StoreUnavailable("kf broker search refused")
        rows = [row for row in data["results"][:64] if isinstance(row, dict) and isinstance(row.get("path"), str)]
        hits = {}
        for row in rows:
            hits.setdefault(row["path"], _hit_fields(row))
        return tuple(row["path"] for row in rows), hits, _legs_ran(data, hits.values())

    def wait_idle(self, timeout):
        """Test/ops helper: wait for background broker searches to settle; True when none are pending."""
        stop = time.monotonic() + timeout
        while time.monotonic() < stop:
            with self._lock:
                pending = list(self._pending.values())
            if not pending:
                return True
            concurrent.futures.wait(pending, timeout=max(0.0, stop - time.monotonic()))
        with self._lock:
            return not self._pending

    def close(self):
        if self.index_keeper is not None:
            self.index_keeper.stop()
        if getattr(self, "notes", None) is not None and hasattr(self.notes, "close"):
            self.notes.close()
        self._pool.shutdown(wait=False, cancel_futures=True)

    def full_reader(self, scope):
        """Every base compartment and every active project compartment of this deployment is in `scope` (design v5
        section 2.2's full reader; personal compartments are not part of it). Never derived from a note's links."""
        if not all(cid in scope for cid in self.base_ids.values()):
            return False
        # Slice M: a full reader must also be released every old-area note (every LegacyAreas target admits it).
        if self.legacy is not None:
            with self.lookup_snapshot():
                if not all(self.legacy.admitted(to, scope, self._lookup, self.base_ids) for to in self.legacy.targets()):
                    return False
        snap = getattr(self._local, "lookup_map", None)
        if snap is not None:
            projects = [cid for (k, _s), (cid, _lbl) in snap.items() if k == "project"]
        else:
            projects = [cid for cid, kind, _sid, _lbl in self._active_rows() if kind == "project"]
        return all(pid in scope for pid in projects)

    # ---- vault notes door transport ---------------------------------------------------------------
    def fetch_linkgraph(self):
        status, data = self._transport("GET", "/v0/stats/linkgraph", None, self.linkgraph_timeout)
        if status != 200 or not isinstance(data, dict):
            raise StoreUnavailable("kf broker linkgraph refused")
        with self._note_cache_lock:
            self._note_cache.clear()
        return data

    def fetch_stats(self):
        """Fetch GET /v0/stats from kf-broker under a TTL cache + lock (5s timeout, 30s TTL)."""
        now = self._stats_clock()
        with self._stats_lock:
            if self._stats_cache is not None:
                cached_at, cached_data = self._stats_cache
                if now - cached_at < self.stats_ttl:
                    return cached_data
            status, data = self._transport("GET", "/v0/stats", None, self.stats_timeout)
            if status != 200 or not isinstance(data, dict):
                raise StoreUnavailable("kf broker stats unavailable")
            self._stats_cache = (self._stats_clock(), data)
            return data

    def note_exists(self, path, deadline):
        """True when the broker serves `path` to this credential now (a document's --tombstone.md probe). Anything but
        a clean 404 counts as present, so an unclear answer withholds the document (fail closed)."""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        status, _data = self._transport("GET", "/v0/note?path=" + urllib.parse.quote(path, safe=""), None, remaining)
        return status != 404

    # ---- hydration / get -------------------------------------------------------------------------
    def _fetch_attachment_bytes(self, rid, remaining):
        if remaining <= 0:
            raise TimeoutError()
        if self._raw_transport is not None:
            return self._raw_transport("GET", f"/v1/attachment/{rid}", remaining)
        res = self._transport("GET", f"/v1/attachment/{rid}", None, remaining)
        if isinstance(res, tuple) and len(res) == 3:
            return res[0], {str(k).lower(): v for k, v in (res[1] or {}).items()}, res[2]
        status, data = res
        if isinstance(data, dict) and isinstance(data.get("bytes_base64"), str):
            import base64
            raw = base64.b64decode(data["bytes_base64"].encode("ascii"), validate=True)
            hdrs = {str(k).lower(): v for k, v in (data.get("headers") or {}).items()}
            return status, hdrs, raw
        if isinstance(data, (bytes, bytearray)):
            return status, {}, bytes(data)
        raise StoreUnavailable("kf broker attachment payload malformed")

    @staticmethod
    def _unwrap_att_field(scope_dir, rid, value):
        if not isinstance(value, str):
            return ""
        src = scope_dir + "/" + rid
        unwrapped = unwrap(src, value)
        return unwrapped if unwrapped is not None else value

    def _validate_att_meta(self, rid, meta):
        if not isinstance(meta, dict) or meta.get("record_id") != rid:
            raise Denied()
        state = meta.get("state")
        if not isinstance(state, dict) or state.get("paused") is not False:
            raise Denied()
        rec = meta.get("record")
        if not isinstance(rec, dict) or rec.get("record-id") != rid:
            raise Denied()
        csha = rec.get("content-sha256")
        if not isinstance(csha, str) or not csha.startswith("sha256:") or not _ATT_SHA_RE.match(csha[7:]):
            raise Denied()
        scope_dir = meta.get("scope_dir")
        if not _valid_scope_dir(scope_dir):
            raise Denied()
        return rec, csha[7:], scope_dir

    def read_attachment(self, ref, scope, deadline):
        """Read and verify one governed kf:attachment record, revalidating original audience, pause & tombstone."""
        if not self.attachments_enabled:
            raise Denied()
        rid = ref_attachment_id(ref)
        if rid is None:
            raise Denied()
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError()
        st, meta = self._transport("GET", f"/v1/attachment/{rid}/meta", None, rem)
        if st in (403, 404):
            raise Denied()
        if st != 200:
            raise StoreUnavailable("kf broker attachment meta refused")
        rec, expected_sha, scope_dir = self._validate_att_meta(rid, meta)
        syn_path = scope_dir + "/" + rid
        mapped = None
        if syn_path.startswith(PRIVATE_ROOT):
            mapped = self.identity.for_path(syn_path)
            if mapped is None or not self._owns(scope, mapped[0]):
                raise Denied()
        role = rec.get("record-role")
        if role not in ("original", "derived"):
            raise Denied()
        orig_id = None
        orig_rec = rec
        if role == "derived":
            orig_id = rec.get("derived-from-record")
            if not isinstance(orig_id, str) or not _ATT_ORIG_ID_RE.match(orig_id) or orig_id == rid:
                raise Denied()
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError()
            ost, ometa = self._transport("GET", f"/v1/attachment/{orig_id}/meta", None, rem)
            if ost in (403, 404):
                raise Denied()
            if ost != 200:
                raise StoreUnavailable("kf broker original attachment meta refused")
            orig_rec, orig_sha, orig_scope_dir = self._validate_att_meta(orig_id, ometa)
            if (orig_rec.get("record-role") != "original"
                    or orig_scope_dir != scope_dir
                    or orig_rec.get("compartment") != rec.get("compartment")
                    or rec.get("derived-from") != ("sha256:" + orig_sha)):
                raise Denied()
        elif not _ATT_ORIG_ID_RE.match(rid):
            raise Denied()
        proj_meta = {}
        for mk in ("relayhall-project-id", "relayhall_project", "relay-project", "project"):
            if isinstance(orig_rec.get(mk), str) and orig_rec.get(mk):
                proj_meta["relayhall-project-id"] = orig_rec[mk]
                break
        compartment, label, owner_only, _cat = self._compartment(scope_dir + "/" + (orig_id or rid), mapped, proj_meta)
        if compartment not in scope or (owner_only and compartment not in getattr(scope, "owned", frozenset())):
            raise Denied()
        rem = deadline - time.monotonic()
        bst, hdrs, raw = self._fetch_attachment_bytes(rid, rem)
        if bst in (403, 404):
            raise Denied()
        if bst != 200 or not isinstance(raw, bytes) or len(raw) > ATTACHMENT_MAX_BYTES:
            raise StoreUnavailable("kf broker attachment bytes refused") if bst != 200 else Denied()
        if hashlib.sha256(raw).hexdigest() != expected_sha:
            raise Denied()
        hdr_sha = hdrs.get("x-kf-content-sha256")
        if hdr_sha is not None and hdr_sha.strip().lower() != expected_sha:
            raise Denied()
        fname = self._unwrap_att_field(scope_dir, orig_id or rid, orig_rec.get("original-filename"))
        title = (fname or rid)[:400]
        if role == "derived":
            text = raw.decode("utf-8", "replace").strip()
            snippet = text[:380] if text else f"{title} (derived text)"
        else:
            mt = str(orig_rec.get("media-type") or "application/octet-stream")
            snippet = f"{title} ({mt}, {len(raw)} bytes)"
        out = {"compartment": compartment, "label": label, "owner_only": owner_only,
               "sha256": expected_sha, "title": title, "snippet": snippet[:380],
               "kind": "docs", "category": ATTACHMENT_CATEGORY, "data": raw}
        if orig_id:
            out["original"] = attachment_ref(orig_id)
        return out

    def hydrate(self, ref, scope, deadline):
        """Read one note or governed attachment for the caller holding `scope` (the current Guardian Scope).

        A curator navigation note (moc-*, hub-*) is read only with the vault notes door on, and only for a full reader
        of that note: every wikilink of it resolves through the vault index (fail closed: no index, not full)."""
        if ref_attachment_id(ref) is not None:
            return self.read_attachment(ref, scope, deadline)
        path = ref_path(ref)
        if path is None or (excluded(path) and self.notes is None):
            raise Denied()
        item, _meta, text = self.read_note(ref, scope, deadline, cache=False)
        if excluded(path):
            index = self.index_keeper.current()
            if not self.notes.note_full(index, path, text, self.full_reader(scope)):
                raise Denied()
        return item

    def _fetch_note_data(self, path, remaining, *, cacheable):
        if cacheable and self.note_cache_ttl > 0 and self.note_cache_max_entries > 0:
            now = self._note_clock()
            with self._note_cache_lock:
                cached = self._note_cache.get(path)
                if cached is not None:
                    cached_at, cached_data = cached
                    if now - cached_at < self.note_cache_ttl:
                        self._note_cache.move_to_end(path)
                        return 200, dict(cached_data)
                    del self._note_cache[path]
        status, data = self._transport("GET", "/v0/note?path=" + urllib.parse.quote(path, safe=""), None, remaining)
        if cacheable and status == 200 and isinstance(data, dict):
            now = self._note_clock()
            with self._note_cache_lock:
                if self.note_cache_ttl > 0 and self.note_cache_max_entries > 0:
                    self._note_cache[path] = (now, dict(data))
                    self._note_cache.move_to_end(path)
                    while len(self._note_cache) > self.note_cache_max_entries:
                        self._note_cache.popitem(last=False)
        return status, data

    def read_note(self, ref, scope, deadline, *, cache=True):
        """The governed note read: (item, front matter, text). No curator raw-body rule here (the vault notes door
        applies it to what it releases); everything else is the get's: mapping, owned prefix, broker read, owner label,
        bytes, and the ClawBoard MOC rule."""
        path = ref_path(ref)
        if path is None:
            raise Denied()
        mapped = None
        if path.startswith(PRIVATE_ROOT):
            mapped = self.identity.for_path(path)
            if mapped is None:
                raise Denied()  # missing mapping fails closed before any broker call
            if not self._owns(scope, mapped[0]):
                raise Denied()  # another account's private note is never read, not even to refuse it later
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        status, data = self._fetch_note_data(path, remaining, cacheable=bool(cache) and not path.startswith(PRIVATE_ROOT))
        if status in (403, 404):
            raise Denied()
        if status != 200 or not isinstance(data, dict):
            raise StoreUnavailable("kf broker read refused")
        # The broker's own owner label must agree with the configured actor for this prefix.
        if data.get("path") != path or data.get("owner") != (mapped[1] if mapped else None):
            raise Denied()
        text = unwrap(path, data.get("content"))
        if text is None:
            raise Denied()
        try:
            raw = text.encode("utf-8")
        except UnicodeEncodeError:
            raise Denied() from None
        digest = hashlib.sha256(raw).hexdigest()
        # Bytes are served only when they are exactly the vault file (broker sha256 = raw file bytes).
        if len(raw) > self.max_note_bytes or data.get("sha256") != digest:
            raise Denied()
        meta, title, snippet = title_and_snippet(path, text)
        if path.rsplit("/", 1)[-1].startswith("moc-") and meta.get("clawboard-project-id") and not self.full_reader(scope):
            raise Denied()  # a ClawBoard project MOC (and its archives) goes only to full readers
        compartment, label, owner_only, category = self._compartment(path, mapped, meta)
        return ({"compartment": compartment, "label": label, "owner_only": owner_only, "sha256": digest,
                 "title": title, "snippet": snippet, "kind": "docs", "category": category, "data": raw}, meta, text)
