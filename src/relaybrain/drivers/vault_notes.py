"""Vault notes door (knowledge views design v5, slice V1; backlinks and graph design, slice G2): link, backlink,
neighbourhood, list and edge reads over the vault.

The Knowledge Fabric broker serves the whole vault link graph (GET /v0/stats/linkgraph) filtered to RelayBrain's read
credential. This module keeps a VAULT INDEX built from it OFF the request path (IndexKeeper: a background refresh every
`index_refresh_seconds`, stale-while-revalidate) and answers five reads for one caller under the one Guardian:

  POST /knowledge/notes/links          {ref, compartment_id, after?}          the note's outgoing links (needs K1)
  POST /knowledge/notes/backlinks      {ref, compartment_id, after?}          the notes linking here (needs K1W)
  POST /knowledge/notes/neighbourhood  {ref, compartment_id, depth?, after?}  both directions, 1 or 2 hops (needs K1W)
  POST /knowledge/notes/list           {compartment_id?, note_type?, group?, order?, after?}   notes / clusters (needs K1)
  POST /knowledge/notes/edges          {refs[<=25]}                            links among the held notes (needs K1W)

K1W is the graph field slice G1 adds: every node carries `wikilinks` (each distinct wikilink body of the note as
written, in order of first appearance) and `wikilinks_truncated` (K1W_LINKS / K1W_TRUNCATED below, the one place the
wire names live). Until EVERY node carries both, well typed (VaultIndex.complete, fail closed), backlinks,
neighbourhood and edges answer not_available_yet, decided before the start note is read: the same bytes for every
reader, every note and every hidden-note state. Backlinks are never stored: they are derived per reader on each call
from the complete lists through an inverted name map built with the index.

The index is never a release decision (the broker graph keeps retired relay notes and retracted documents). Release is
"metadata decides, the re-read confirms":
  1. candidates are filtered BEFORE the page limit by the path -> compartment mapping (with the K1 project fields),
     `_owns` for users/<dir>, `admits(scope, row)` and K1's tombstoned / retracted flags; the page holds at most
     PAGE admitted candidates and `truncated` comes from one further admitted candidate (the lookahead);
  2. every node about to be released (and the start note) is re-read through the driver's note read (GET /v0/note):
     403/404 refuse, the current front matter must give the index's compartment, and a document-path node is
     checked for its `--tombstone.md` (a second read). A refusal drops that node, marks the answer partial (with K1)
     and is NEVER replaced by another candidate. So one answer makes at most 25 note reads, 49 with document probes;
  3. cursors name the last considered candidate (body ordinal, (depth, ref), or the list order key).

Before K1 (an index whose nodes and edges lack the K1 fields) NO read here is served: links and list answer
`not_available_yet` (amendment v6 item j: before K1 a hidden link candidate can only be told by reading it, which makes
the work and the deadline depend on hidden notes). Backlinks, neighbourhood and edges answer `not_available_yet` even
with K1 until the index is complete (K1W): K1 keeps one edge per (source, the broker's own target), so a link whose
broker target is hidden, or dropped from the graph, loses every other name, and per-reader backlinks cannot be
computed from it. Every not_available_yet answer is decided before the start note is read, so it is the same bytes for
every reader and every note. With no index at all (or one older than `max_age`), every read here answers unavailable
(the reader shows "links loading").

Curator navigation notes (stem `moc-` or `hub-`): the raw body goes only to a FULL READER (every base and project
compartment of this deployment in scope, and every wikilink of the note resolving through the index; never derived
from the links alone). Everyone else gets, through `links`, the titles of the readable targets only: no `raw`, no
snippet, no curator text. A `hub-*` node released to someone who is not a full reader is titled "Topic hub" with an
empty snippet wherever it appears. A `moc-*` note carrying `relayhall-project-id` maps to that project's compartment
(fabric._compartment); one carrying `clawboard-project-id` is released only to full readers.

`raw` (the wikilink as written, alias included) is never sent for a link whose start or target is a curator note to a
caller who is not a full reader, and never for a link whose start the index marks tombstoned. The index's in / out /
degree figures and hub summary / members are never read into the index, so they cannot be sent.

Link names resolve PER READER (design amendment v6 item j). A wikilink's candidates are the notes the broker's builder
would match, in the builder's own order (VaultIndex.candidates; the builder's resolver tries the full relative path
first, and its full-path map keeps the LAST note with that path key; then one map shared by stems and aliases, filled
in node order, where the FIRST note whose stem or alias matches wins); the link goes to the FIRST CANDIDATE THE CALLER
MAY READ NOW by the K1 metadata (no read; the re-read only confirms the chosen one), and is unavailable when there is
none. So the answer never depends on whether a candidate the caller cannot read exists, and a caller who can read
every candidate gets the broker's (Obsidian's) target. The per-answer bound stays 25 note reads, 49 with probes.

One per-reader relation feeds backlinks, neighbourhood and edges (reader_links), so the reads always agree with the
outgoing links: a body of note A links A to note B FOR THIS READER exactly when B is the first candidate of that body
(broker order) the reader may read now by the index metadata, and B != A. Backlinks of B = every readable A with such
a body; the broker's global target is never used. Backlinks are ordered by source path, filtered by metadata BEFORE
the page limit (PAGE), `truncated` comes from one more admitted source, and only the sources on the page are re-read.
The answer never carries a total, a count or a `raw`. The neighbourhood walk steps only onto admitted notes and stops
after MAX_WALK_ADMITTED admitted visits (partial, reason deadline); hidden notes never count toward that cut. For a
caller who is not a full reader the walk also never steps onto a curator note (graph_admits): the native door re-reads
every released node under the curator rule (fabric.hydrate: a moc-/hub- note only for a full reader), so one curator
neighbour would refuse the whole graph. Links and backlinks still release them as described above.
"""
import bisect
import collections
import concurrent.futures
import contextlib
import hashlib
import hmac
import json
import re
import threading
import time
import weakref

from ..control import Denied, StoreUnavailable
from ..security import admits
from . import fabric

PAGE = 24                       # + the start note = 25 released refs, the access audit's bound (control.audit)
MAX_DEPTH = 2
MAX_NOTE_READS = PAGE + 1       # the start note + one page
MAX_PROBES = PAGE               # one --tombstone.md probe per document-path node on the page
MAX_EDGE_REFS = 25
MAX_REF = 512                   # fabric.ref_path's bound: a note whose ref is longer can never be read or released
MAX_CURSOR = 2048               # the core accepts a source cursor only as printable ASCII of at most this many characters
MAX_WALK_ADMITTED = 5000       # the neighbourhood walk stops after this many ADMITTED notes (design G2: starting value)
# The K1W wire contract (backlinks and graph design section 3.1/3.2, slice G1): the ONE place its field names and
# bounds live. A node over the bounds breaks the contract and makes the index not complete (fail closed).
K1W_LINKS = "wikilinks"                 # [str]: every distinct wikilink body as written, first appearance order
K1W_TRUNCATED = "wikilinks_truncated"   # bool: the note had more bodies than the cap, or an over-long body was left out
K1W_MAX_LINKS, K1W_MAX_BODY = 2000, 1024
TOPIC_HUB = "Topic hub"
NOT_AVAILABLE_YET = "not_available_yet"
K1_NODE_KEYS = ("aliases", "relayhall_project", "clawboard_project", "tombstoned", "retracted")
LIST_ORDERS = ("title", "path")
CONNECTIVITIES = ("all", "unlinked", "linked")
GROUPS = ("compartment", "category", "moc")
MAX_CLUSTERS = 60
MAX_CLUSTER_EDGES = 240
MAX_CLUSTER_COUNT = 1_000_000
MAX_CLUSTER_LABEL = 200
DEFAULT_MOC_LABEL = "Map of content"
CATEGORY_LABELS = {
    "kf:shared": "Shared",
    "kf:project": "Projects",
    "kf:source": "Sources",
    "kf:private": "Private",
    "kf:group": "Groups",
    "kf:public": "Public",
}
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
MAX_NODES, MAX_EDGES = 200000, 2000000
MAX_CANDIDATE_CACHE = 400000    # names whose candidates one index keeps computed (the rest are recomputed per call)
DOC_RE = re.compile(r"^(knowledge/sources/documents/[a-z0-9-]+?--[0-9a-f]{8})(--derived--[0-9a-f]{8}|--tombstone)?\.md$")

# The broker's own link grammar (vendored link_graph.py: LINK_RE over the code-stripped text, _norm, _link_target).
LINK_RE = re.compile(r"\[\[([^\]]+)\]\]")
CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`[^`]*`")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_LINKS_CURSOR = re.compile(r"o:(0|[1-9][0-9]{0,6})")
_NB_CURSOR = re.compile(r"([12]):(kf:[\x21-\x7e]{1,509})")
_BL_CURSOR = re.compile(r"s:(kf:[\x21-\x7e]{1,509})")
COMPLETE = {"status": "complete", "reasons": []}
# The selector-v2 retrieval reasons (contracts/selector-v2.schema.json $defs.retrieval), the only ones a notes answer
# may carry; notes_door.checked validates every answer against the contract itself. Mapping of a refused confirm read:
#   the re-read disagrees with the index (403/404, a compartment or project other than the index's, retracted or
#   retired since, the filter no longer admits it)                               -> ingest-stale (the index is older)
#   the read bound or the deadline ran out                                         -> deadline
#   the broker could not answer (transport, 5xx)                                   -> store-unavailable
#   (notes_door) a released node whose compartment left the caller's scope mid-read -> acl-stale
# Every "the note is not readable now" cause maps to ONE reason, so the reason never says whether a note was deleted,
# moved, retracted or became hidden.
INGEST_STALE, DEADLINE, STORE_UNAVAILABLE, ACL_STALE = "ingest-stale", "deadline", "store-unavailable", "acl-stale"


def clean_label(text, fallback):
    cleaned = " ".join(_CTRL_RE.sub(" ", str(text or "")).split())[:MAX_CLUSTER_LABEL]
    return cleaned if cleaned else fallback[:MAX_CLUSTER_LABEL]


def norm(s):
    s = s.replace("—", "-").replace("–", "-")
    return re.sub(r"\s+", " ", s.strip().lower())


def link_target(link):
    link = link.split("|", 1)[0].split("#", 1)[0].strip().rstrip("\\")
    if "/" in link:
        link = link.rsplit("/", 1)[-1]
    if link.endswith(".md"):
        link = link[:-3]
    return link


def link_body(raw):
    """The name part of a wikilink body (alias and heading cut), as the builder's resolver reads it."""
    return raw.split("|", 1)[0].split("#", 1)[0].strip().rstrip("\\")


def rel_key(raw):
    """The builder's full relative path key of a body (only a body with '/'), else None."""
    body = link_body(raw)
    if "/" not in body:
        return None
    return norm(body[:-3] if body.lower().endswith(".md") else body)


def stem_key(raw):
    """The builder's shared stem / alias key of a body."""
    return norm(link_target(raw))


def body_links(text):
    """Every wikilink body in the note, in body order, code stripped (the broker builder's scan)."""
    return LINK_RE.findall(INLINE_CODE_RE.sub("", CODE_FENCE_RE.sub("", text)))


def stem(path):
    return path.rsplit("/", 1)[-1]


def is_curator(path):
    return stem(path).startswith(("moc-", "hub-"))


def is_hub(path):
    return stem(path).startswith("hub-")


def is_moc(path):
    return stem(path).startswith("moc-")


def document_path(path):
    """(is a document-path note, its --tombstone.md path or None when it IS the tombstone), per kflib/nav.py."""
    m = DOC_RE.match(path)
    if not m:
        return False, None
    if m.group(2) == "--tombstone":
        return True, None
    return True, m.group(1) + "--tombstone.md"


def is_document_category(cat):
    return isinstance(cat, str) and ":" in cat and cat.split(":", 1)[1].startswith("document")


def is_document_node(path, cat):
    return document_path(path)[0] or is_document_category(cat)


Node = collections.namedtuple("Node", "path title type project clawboard tombstoned retracted aliases")
_Row = collections.namedtuple("_Row", "compartment owner_only")
_IndexEntry = collections.namedtuple(
    "_IndexEntry",
    "node path ref ref_ok is_hub is_moc is_curator is_doc_path root_kind group_slug base_scope "
    "base_cat node_cat node_cat_is_doc has_project project_uuid k1_present "
    "tombstoned_or_retracted clawboard_moc sort_key_title_full sort_key_title_masked "
    "sort_key_path moc_label_full moc_label_masked sort_key_moc_full sort_key_moc_masked "
    "name_keys path_key",
)
_MISSING = object()


def node_meta(node):
    """The index node's tag fields as the front-matter keys fabric.tag_project reads (no other field)."""
    return {"relayhall_project": node.project if isinstance(node.project, str) else "",
            "clawboard_project": node.clawboard if isinstance(node.clawboard, str) else ""}


class VaultIndex:
    """One immutable snapshot of the broker link graph: nodes in the builder's order, the builder's resolver maps and,
    with K1W, each note's complete wikilink list plus the inverted name map. `k1` is True only when EVERY node and edge
    carries the K1 fields, `complete` only when it is K1 and EVERY node carries the K1W fields; a partial or older graph
    is treated as having none (fail closed). The broker's own edges are only checked for K1, never used to link."""

    def __init__(self, graph, built_at):
        if not isinstance(graph, dict) or not isinstance(graph.get("nodes"), list) or not isinstance(graph.get("edges"), list):
            raise ValueError("linkgraph shape")
        if len(graph["nodes"]) > MAX_NODES or len(graph["edges"]) > MAX_EDGES:
            raise ValueError("linkgraph size")
        raw_nodes = []
        for idx, n in enumerate(graph["nodes"]):
            if (idx & 255) == 255:
                time.sleep(0)
            if isinstance(n, dict) and isinstance(n.get("path"), str) and fabric.valid_path(n["path"]) and n["path"].endswith(".md"):
                raw_nodes.append(n)
        k1 = bool(raw_nodes)
        if k1:
            for idx, n in enumerate(raw_nodes):
                if (idx & 255) == 255:
                    time.sleep(0)
                if not self._k1_node(n):
                    k1 = False
                    break
        if k1:
            for idx, e in enumerate(graph["edges"]):
                if (idx & 255) == 255:
                    time.sleep(0)
                if not (isinstance(e, dict) and "raw" in e and (e["raw"] is None or isinstance(e["raw"], str))):
                    k1 = False
                    break
        self.k1 = k1
        self.built_at = built_at
        self.nodes = collections.OrderedDict()
        for idx, n in enumerate(raw_nodes):
            if (idx & 255) == 255:
                time.sleep(0)
            if n["path"] in self.nodes:
                continue
            title = " ".join((n.get("title") if isinstance(n.get("title"), str) else "").split())[:400]
            kind = (n.get("type") if isinstance(n.get("type"), str) else "")[:64]
            if self.k1:
                project = n["relayhall_project"] or None
                clawboard = n["clawboard_project"] or None
                aliases = tuple(a for a in n["aliases"] if isinstance(a, str))[:64]
                node = Node(n["path"], title, kind, project, clawboard, n["tombstoned"], n["retracted"], aliases)
            else:
                node = Node(n["path"], title, kind, None, None, None, None, ())
            self.nodes[n["path"]] = node
        # The builder's resolver maps, rebuilt in its node order with EVERY match kept, so that the candidates of a name
        # are known (vendored link_graph.py build_graph/_resolve): the stem and the aliases of each node share one map
        # filled with setdefault in node order, so the builder picks the FIRST node whose stem or alias matches; the
        # full relative path map is plain assignment, so the builder picks the LAST node with that path key.
        self._key, self._relpath, self._candidates = {}, {}, {}
        entries_list = []
        self.entry_by_path = {}
        for idx, (path, node) in enumerate(self.nodes.items()):
            if (idx & 255) == 255:
                time.sleep(0)
            stem_s = path.rsplit("/", 1)[-1]
            nkeys = tuple(dict.fromkeys([norm(stem_s[:-3])] + [norm(alias) for alias in node.aliases]))
            pkey = norm(path[:-3])
            for k in nkeys:
                self._key.setdefault(k, []).append(path)
            self._relpath.setdefault(pkey, []).insert(0, path)

            ref = fabric.note_ref(path)
            ref_ok = len(ref) <= MAX_REF
            is_hub_flag = stem_s.startswith("hub-")
            is_moc_flag = stem_s.startswith("moc-")
            is_curator_flag = is_hub_flag or is_moc_flag
            is_doc_path = bool(DOC_RE.match(path))
            group_slug = None
            base_scope = None
            if path.startswith(fabric.PRIVATE_ROOT):
                root_kind = "private"
                base_cat = fabric.PRIVATE_CATEGORY
            elif path.startswith(fabric.GROUPS_ROOT):
                root_kind = "group"
                m = fabric._GROUP_PREFIX.match(path)
                group_slug = m.group(1) if m else None
                base_cat = fabric.GROUPS_CATEGORY
            else:
                base_scope = next((name for name, prefix, _ in fabric.SCOPES if path.startswith(prefix)), None)
                base_cat = next((cat for _name, prefix, cat in fabric.SCOPES if path.startswith(prefix)), None)
                root_kind = "base" if base_scope is not None else None
            if (not is_moc_flag and path.startswith("knowledge/sources/")
                    and node.tombstoned is not None and node.project is not None):
                node_cat = fabric.PROJECTS_CATEGORY
            else:
                node_cat = base_cat
            node_cat_is_doc = is_doc_path or is_document_category(node_cat)
            has_project = node.project is not None
            project_uuid = node.project if (isinstance(node.project, str) and _UUID.match(node.project)) else None
            k1_present = node.tombstoned is not None
            tombstoned_or_retracted = bool(node.tombstoned or node.retracted)
            clawboard_moc = bool(node.clawboard is not None and is_moc_flag)
            sort_key_title_full = (node.title.casefold(), ref)
            sort_key_title_masked = ((TOPIC_HUB if is_hub_flag else node.title).casefold(), ref)
            sort_key_path = ("", ref)
            if is_curator_flag:
                file_stem = stem_s[:-3] if path.endswith(".md") else stem_s
                raw_title = "" if node.title == file_stem else node.title
                moc_label_full = clean_label(raw_title, TOPIC_HUB if is_hub_flag else DEFAULT_MOC_LABEL)
                moc_label_masked = TOPIC_HUB if is_hub_flag else moc_label_full
                sort_key_moc_full = (moc_label_full.casefold(), ref)
                sort_key_moc_masked = (moc_label_masked.casefold(), ref)
            else:
                moc_label_full = moc_label_masked = ""
                sort_key_moc_full = sort_key_moc_masked = ("", "")
            entry = _IndexEntry(
                node, path, ref, ref_ok, is_hub_flag, is_moc_flag, is_curator_flag, is_doc_path,
                root_kind, group_slug, base_scope, base_cat, node_cat, node_cat_is_doc,
                has_project, project_uuid, k1_present, tombstoned_or_retracted, clawboard_moc,
                sort_key_title_full, sort_key_title_masked, sort_key_path,
                moc_label_full, moc_label_masked, sort_key_moc_full, sort_key_moc_masked,
                nkeys, pkey,
            )
            entries_list.append(entry)
            self.entry_by_path[path] = entry

        self.entries = tuple(entries_list)
        self.nodes_by_title_full = tuple(sorted(entries_list, key=lambda e: e.sort_key_title_full))
        self.nodes_by_title_masked = tuple(sorted(entries_list, key=lambda e: e.sort_key_title_masked))
        self.nodes_by_path = tuple(sorted(entries_list, key=lambda e: e.sort_key_path))
        self._keys_title_full = tuple(e.sort_key_title_full for e in self.nodes_by_title_full)
        self._keys_title_masked = tuple(e.sort_key_title_masked for e in self.nodes_by_title_masked)
        self._keys_path = tuple(e.sort_key_path for e in self.nodes_by_path)
        self.curator_entries = tuple(e for e in entries_list if e.is_curator)

        # Pre-group non-private entries by structural ACL/filter key so _grouped_list & stats evaluate
        # index_compartment once per structural bucket rather than once per node.
        buckets = {}
        priv = []
        for idx, entry in enumerate(entries_list):
            if (idx & 255) == 255:
                time.sleep(0)
            if entry.root_kind == "private":
                priv.append(entry)
                continue
            bkey = (
                entry.root_kind, entry.group_slug, entry.base_scope, entry.project_uuid,
                entry.has_project, entry.k1_present, entry.tombstoned_or_retracted,
                entry.clawboard_moc, entry.is_moc, entry.node_cat, entry.node.type, entry.ref_ok,
            )
            buckets.setdefault(bkey, []).append(entry)
        raw_buckets = list(buckets.values())
        self._acl_buckets = tuple(
            (
                b[0],
                tuple(e.path for e in b),
                sum(1 for e in b if e.node_cat_is_doc),
                sum(1 for e in b if e.is_curator),
                tuple(e for e in b if e.is_curator),
            )
            for b in raw_buckets
        )
        self._private_entries = tuple(priv)
        self._grouped_cache = {}
        self._grouped_cache_lock = threading.Lock()

        # K1W (backlinks and graph design section 3.3): `complete` replaces the former constant. True only when the
        # index is K1 AND every node carries well-typed K1W fields within the contract's bounds (fail closed, like
        # `k1`). It is read from the broker's answer only; no setting turns it on.
        complete = self.k1
        if complete:
            for idx, n in enumerate(raw_nodes):
                if (idx & 255) == 255:
                    time.sleep(0)
                if not self._k1w_node(n):
                    complete = False
                    break
        self.complete = complete
        # links_of[path]: the note's distinct wikilink bodies as written (K1W, bounded as received). The inverted name
        # map: for each key a body is looked up under (its stem / alias key, and its full-path key for a body with '/'),
        # the (source note, body) pairs that use it. A note's possible backlinks are the pairs under its own keys
        # (name_keys, path_key): exactly the bodies of which it is a candidate. Built here, off the request path.
        self.links_of, self._by_key, self._by_path, self._fast_links = {}, {}, {}, {}
        self._unambig_bucket_edges = {}
        self._bucket_orphan_masks = ()
        self._bucket_fallback_paths = ()
        self._ambig_out = frozenset()
        self._out_masks = {}
        self._in_masks = {}
        self._has_any_fallback = False
        if self.complete:
            path_to_bucket = {}
            for b_idx, b in enumerate(raw_buckets):
                for e in b:
                    path_to_bucket[e.path] = b_idx
            out_masks = {}
            in_masks = {}
            ambig_out = set()
            ambig_in_targets = set()
            node_out_buckets = {}
            for idx, n in enumerate(raw_nodes):
                if (idx & 255) == 255:
                    time.sleep(0)
                path = n["path"]
                if path in self.links_of:
                    continue
                bodies = tuple(dict.fromkeys(n[K1W_LINKS]))
                self.links_of[path] = bodies
                resolved = []
                b_u = path_to_bucket.get(path)
                is_ambig = b_u is None
                seen_targets = set()
                out_b_list = []
                omask = 0
                for raw in bodies:
                    self._by_key.setdefault(stem_key(raw), []).append((path, raw))
                    rel = rel_key(raw)
                    if rel is not None:
                        self._by_path.setdefault(rel, []).append((path, raw))
                    cands = self.candidates(raw)
                    if cands:
                        resolved.append(cands[0] if len(cands) == 1 else cands)
                        if len(cands) == 1:
                            v = cands[0]
                            if v != path:
                                b_v = path_to_bucket.get(v)
                                if b_v is None:
                                    is_ambig = True
                                    ambig_in_targets.add(v)
                                else:
                                    if v not in seen_targets:
                                        seen_targets.add(v)
                                        omask |= (1 << b_v)
                                        if b_u is not None:
                                            in_masks[v] = in_masks.get(v, 0) | (1 << b_u)
                                            out_b_list.append(b_v)
                                        else:
                                            ambig_in_targets.add(v)
                        else:
                            is_ambig = True
                            for c in cands:
                                if c != path:
                                    ambig_in_targets.add(c)
                if resolved:
                    self._fast_links[path] = tuple(resolved)
                if omask:
                    out_masks[path] = omask
                if is_ambig:
                    ambig_out.add(path)
                elif b_u is not None and out_b_list:
                    node_out_buckets[path] = (b_u, out_b_list)

            unambig_edges = {}
            for _p, (b_u, b_vs) in node_out_buckets.items():
                for b_v in b_vs:
                    pair = (b_u, b_v)
                    unambig_edges[pair] = unambig_edges.get(pair, 0) + 1
            b_orphan_masks = []
            b_fallbacks = []
            for b_idx, (_s, bpaths, _dc, _cc, _cur) in enumerate(self._acl_buckets):
                mask_counts = {}
                fb = []
                for idx, p in enumerate(bpaths):
                    if (idx & 255) == 255:
                        time.sleep(0)
                    if p in ambig_out or p in ambig_in_targets:
                        fb.append(p)
                    else:
                        mk = (out_masks.get(p, 0), in_masks.get(p, 0))
                        mask_counts[mk] = mask_counts.get(mk, 0) + 1
                b_orphan_masks.append(tuple((om, im, cnt) for (om, im), cnt in mask_counts.items()))
                b_fallbacks.append(tuple(fb))
                if fb:
                    self._has_any_fallback = True
            if priv:
                self._has_any_fallback = True
            self._unambig_bucket_edges = unambig_edges
            self._bucket_orphan_masks = tuple(b_orphan_masks)
            self._bucket_fallback_paths = tuple(b_fallbacks)
            self._ambig_out = frozenset(ambig_out)
            self._out_masks = out_masks
            self._in_masks = in_masks

    @staticmethod
    def name_keys(path, node):
        """The keys of the builder's shared stem / alias map under which `node` is found (its stem, then its aliases)."""
        return dict.fromkeys([norm(stem(path)[:-3])] + [norm(alias) for alias in node.aliases])

    @staticmethod
    def path_key(path):
        """The key of the builder's full relative path map under which `path` is found."""
        return norm(path[:-3])

    @staticmethod
    def _k1w_node(n):
        links = n.get(K1W_LINKS)
        return (type(n.get(K1W_TRUNCATED)) is bool and isinstance(links, list) and len(links) <= K1W_MAX_LINKS
                and all(isinstance(x, str) and 1 <= len(x) <= K1W_MAX_BODY for x in links))

    def naming(self, path):
        """[(source, [bodies])] in source path order: every note with a body of which `path` is a CANDIDATE (whether
        that body resolves to `path` is decided per reader by the caller). Empty when the index is not complete."""
        entry = self.entry_by_path.get(path)
        if entry is None or not self.complete:
            return []
        out = {}
        for k in entry.name_keys:
            for source, raw in self._by_key.get(k, ()):
                out.setdefault(source, {})[raw] = None
        for source, raw in self._by_path.get(entry.path_key, ()):
            out.setdefault(source, {})[raw] = None
        return [(source, list(bodies)) for source, bodies in sorted(out.items())]

    def has_incoming(self, path, readable, target_fn):
        """Short-circuiting equivalent of `any(target_fn(raw) == path for a, bodies in naming(path) if a != path and readable(a) for raw in bodies)`."""
        entry = self.entry_by_path.get(path)
        if entry is None or not self.complete:
            return False
        for k in entry.name_keys:
            for source, raw in self._by_key.get(k, ()):
                if source != path and readable(source) and target_fn(raw) == path:
                    return True
        for source, raw in self._by_path.get(entry.path_key, ()):
            if source != path and readable(source) and target_fn(raw) == path:
                return True
        return False

    def has_incoming_fast(self, path, readable_set):
        """Short-circuiting incoming-link check using precomputed candidates and readable path set."""
        entry = self.entry_by_path.get(path)
        if entry is None or not self.complete:
            return False
        cands_get = self._candidates.get
        for k in entry.name_keys:
            for source, raw in self._by_key.get(k, ()):
                if source != path and source in readable_set:
                    cands = cands_get(raw)
                    if cands is None:
                        cands = self.candidates(raw)
                    if len(cands) == 1:
                        if cands[0] == path:
                            return True
                    else:
                        for c in cands:
                            if c in readable_set:
                                if c == path:
                                    return True
                                break
        for source, raw in self._by_path.get(entry.path_key, ()):
            if source != path and source in readable_set:
                cands = cands_get(raw)
                if cands is None:
                    cands = self.candidates(raw)
                if len(cands) == 1:
                    if cands[0] == path:
                        return True
                else:
                    for c in cands:
                        if c in readable_set:
                            if c == path:
                                return True
                            break
        return False

    @staticmethod
    def _k1_node(n):
        return (all(k in n for k in K1_NODE_KEYS) and isinstance(n["aliases"], list)
                and type(n["tombstoned"]) is bool and type(n["retracted"]) is bool
                and (n["relayhall_project"] is None or isinstance(n["relayhall_project"], str))
                and (n["clawboard_project"] is None or isinstance(n["clawboard_project"], str)))

    def candidates(self, raw):
        """Every note the name `raw` can resolve to, in the broker's order: the full relative path (when the link has a
        '/'), then the stem or (with K1) alias matches in node order. The first one is the broker's own target."""
        found = self._candidates.get(raw)
        if found is None:
            out = []
            rel = rel_key(raw)
            if rel is not None:
                out += self._relpath.get(rel, ())
            out += self._key.get(stem_key(raw), ())
            found = tuple(dict.fromkeys(out))
            if len(self._candidates) < MAX_CANDIDATE_CACHE:
                self._candidates[raw] = found
        return found

    def resolve(self, raw):
        """The broker's resolver (its global target, for every reader alike). None = unresolved."""
        found = self.candidates(raw)
        return found[0] if found else None

    def reader_target(self, raw, readable):
        """The per-reader target of `raw`: its first candidate for which `readable(path)` is true, else None."""
        return next((c for c in self.candidates(raw) if readable(c)), None)


class IndexKeeper:
    """Holds the current VaultIndex; a daemon thread refreshes it every `interval` seconds, off the request path.
    A failed refresh keeps the previous index (stale-while-revalidate) until it is older than `max_age`; after that the
    reads answer unavailable rather than serve an index of unbounded age."""

    def __init__(self, fetch, interval=600.0, max_age=None, clock=time.time):
        self._fetch, self.interval, self._clock = fetch, float(interval), clock
        self.max_age = float(max_age) if max_age is not None else 3 * self.interval
        self._index, self._lock = None, threading.Lock()
        self._stop, self._thread = threading.Event(), None
        self.last_error = None

    def current(self):
        with self._lock:
            index = self._index
        if index is None or self._clock() - index.built_at > self.max_age:
            return None
        return index

    def set(self, index):
        with self._lock:
            self._index = index

    def refresh_once(self):
        try:
            index = VaultIndex(self._fetch(), self._clock())
        except Exception as error:  # the previous index stays; the class name is kept for health, never sent to callers
            self.last_error = type(error).__name__
            return False
        self.set(index)
        self.last_error = None
        return True

    def _run(self):
        while not self._stop.is_set():
            self.refresh_once()
            self._stop.wait(self.interval)

    def start(self):
        if self._thread is None:
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="kf-vault-index", daemon=True)
            self._thread.start()

    def stop(self):
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=5)


class _OverBudget(Exception):
    pass


class _Budget:
    """The per-answer broker read bound: at most MAX_NOTE_READS note reads and MAX_PROBES tombstone probes."""

    def __init__(self, deadline):
        self._lock = threading.Lock()
        self.notes = self.probes = 0
        self.deadline = deadline
        self.reasons = set()

    def refused(self, reason):
        """Record why a confirm read refused (one of the contract reasons above); the confirm answers None."""
        with self._lock:
            self.reasons.add(reason)

    def retrieval(self, partial):
        """The answer's retrieval: complete, or partial with the recorded reasons (sorted: the same bytes every time)."""
        with self._lock:
            reasons = sorted(self.reasons)
        return {"status": "partial", "reasons": reasons} if partial else dict(COMPLETE)

    def note(self):
        with self._lock:
            if self.notes >= MAX_NOTE_READS:
                raise _OverBudget()
            self.notes += 1

    def probe(self):
        with self._lock:
            if self.probes >= MAX_PROBES:
                raise _OverBudget()
            self.probes += 1


class Refused(Exception):
    """The start note fails the get arms: the answer is the get refusal, byte for byte."""


class NotAvailableYet(Exception):
    """The index lacks the fields this read needs (K1; K1W for backlinks, neighbourhood and edges): it is served only
    after the link index update."""


def _shutdown_confirm_pool(pool):
    pool.shutdown(wait=False, cancel_futures=True)


class VaultNotes:
    """The four reads, for one kf driver. Authority is the caller's current Guardian scope; nothing here widens it."""

    def __init__(self, driver, keeper, deadline_seconds=6.0):
        self.driver, self.keeper, self.deadline_seconds = driver, keeper, float(deadline_seconds)
        self._local = threading.local()
        self._confirm_pool = None
        self._confirm_pool_finalizer = None
        self._confirm_pool_lock = threading.Lock()

    def _get_confirm_pool(self):
        pool = self._confirm_pool
        if pool is None:
            with self._confirm_pool_lock:
                pool = self._confirm_pool
                if pool is None:
                    pool = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="vn-confirm")
                    self._confirm_pool = pool
                    self._confirm_pool_finalizer = weakref.finalize(self, _shutdown_confirm_pool, pool)
        return pool

    def close(self):
        with self._confirm_pool_lock:
            pool, self._confirm_pool = self._confirm_pool, None
            fin, self._confirm_pool_finalizer = self._confirm_pool_finalizer, None
        if fin is not None:
            fin.detach()
        if pool is not None:
            _shutdown_confirm_pool(pool)

    def clear_cluster_guards(self):
        self._local.cluster_guards = None

    def cluster_guards(self):
        return getattr(self._local, "cluster_guards", None)

    # ---- metadata (no broker read) -------------------------------------------------------------------------------
    def full_reader(self, scope):
        """Every base compartment and every active project compartment of this deployment is in the caller's scope.
        Personal compartments are not part of it. Never derived from any note's links."""
        return self.driver.full_reader(scope)

    def note_full(self, index, path, text, reader_full):
        """Full reader FOR THIS NOTE: a curator note also needs every one of its wikilinks to resolve (fail closed)."""
        if not reader_full:
            return False
        if is_curator(path):
            return index is not None and all(index.resolve(raw) is not None for raw in body_links(text))
        return True

    def _project(self, project):
        found = self.driver._lookup("project", project) if isinstance(project, str) and _UUID.match(project) else None
        return found[0] if found is not None else None

    @staticmethod
    def category(path):
        if path.startswith(fabric.PRIVATE_ROOT):
            return fabric.PRIVATE_CATEGORY
        if path.startswith(fabric.GROUPS_ROOT):
            return fabric.GROUPS_CATEGORY
        return next((category for _name, prefix, category in fabric.SCOPES if path.startswith(prefix)), None)

    def node_category(self, node):
        if (not is_moc(node.path) and node.path.startswith("knowledge/sources/")
                and node.tombstoned is not None and node.project is not None):
            return fabric.PROJECTS_CATEGORY
        return self.category(node.path)

    @staticmethod
    def passes(f, kind, category):
        """The caller's filter (the get's arm): the content kind and, when named, the category."""
        return kind in f["kinds"] and ("categories" not in f or category in f["categories"])

    def index_compartment(self, node, scope, reader_full, f):
        """The compartment the index metadata maps `node` to for this caller, or None when the metadata hides it.

        Without K1 only the path decides (the re-read decides the project). With K1: tombstoned or retracted hides; a
        project id names the compartment for projects/, sources/, and moc-* notes and, anywhere else, may only hide; a
        clawboard MOC is released only to a full reader."""
        path = node.path
        if not self.passes(f, "docs", self.node_category(node)):
            return None
        if path.startswith(fabric.PRIVATE_ROOT):
            mapped = self.driver.identity.for_path(path)
            if mapped is None or not self.driver._owns(scope, mapped[0]):
                return None
            found = self.driver._lookup("personal", mapped[0])
            if found is None:
                return None
            cid, owner_only = found[0], True
            if node.tombstoned or node.retracted:
                return None
        elif path.startswith(fabric.GROUPS_ROOT):
            m = fabric._GROUP_PREFIX.match(path)
            if not m or node.tombstoned or node.retracted:
                return None
            if node.clawboard is not None and is_moc(path) and not reader_full:
                return None
            found = self.driver._lookup("group", m.group(1))
            if found is None:
                return None
            if node.project is not None:
                pid = self._project(node.project)
                if pid is None or pid not in scope:
                    return None
            cid, owner_only = found[0], False
        else:
            base = next((name for name, prefix, _ in fabric.SCOPES if path.startswith(prefix)), None)
            if base is None:
                return None
            cid = None
            if node.tombstoned is not None:  # K1 metadata present
                if node.tombstoned or node.retracted:
                    return None
                if node.clawboard is not None and is_moc(path) and not reader_full:
                    return None
                if node.project is not None:
                    pid = self._project(node.project)
                    if pid is None or pid not in scope:
                        return None
                    if base in ("projects", "sources") or is_moc(path):
                        cid, owner_only = pid, False
            if cid is None:
                cid, owner_only = self._base_cid(base, path, self.driver._lookup)
                if cid is None:
                    return None
        return cid if admits(scope, _Row(cid, owner_only)) else None

    def _base_cid(self, base, path, lookup):
        """(cid, owner_only) of an untagged note of base area `base` (slice M: the driver's LegacyAreas target for an
        old base area when `legacy_base_owner` is set); (None, False) when that target is missing (fail closed)."""
        legacy = getattr(self.driver, "legacy", None)
        if legacy is None or base not in fabric.LEGACY_BASES:
            return self.driver.base_ids[base], False
        found = legacy.target_compartment(legacy.target(path), lookup, self.driver.base_ids)
        return (None, False) if found is None else (found[0], found[2])

    def _make_compartment_lookup(self, scope, reader_full, f):
        """Per-call memoized compartment resolver using pre-parsed _IndexEntry metadata."""
        driver = self.driver
        lookup = driver._lookup
        base_ids = driver.base_ids
        identity = driver.identity
        owns = driver._owns
        kinds = f["kinds"]
        cats = f.get("categories")
        group_memo = {}
        project_memo = {}
        personal_memo = {}
        owns_memo = {}
        admit_memo = {}
        cls = type(self)
        has_custom_ic = (
            cls.index_compartment is not _DEFAULT_VN_INDEX_COMPARTMENT
            or cls._project is not _DEFAULT_VN_PROJECT
            or cls.node_category is not _DEFAULT_VN_NODE_CATEGORY
            or cls.category is not _DEFAULT_VN_CATEGORY
            or cls._moc_label is not _DEFAULT_VN_MOC_LABEL
            or bool({"index_compartment", "_project", "node_category", "category", "_moc_label"} & self.__dict__.keys())
            # Slice M routes split a base area by sub-folder and map/non-map, which the structural buckets do not
            # key on: with routes configured every entry is decided on its own (index_compartment).
            or bool(getattr(getattr(driver, "legacy", None), "routes", None))
        )
        legacy_memo = {}

        def memo_lookup(kind, stable):
            key = (kind, stable)
            res = legacy_memo.get(key, _MISSING)
            if res is _MISSING:
                res = lookup(kind, stable)
                legacy_memo[key] = res
            return res

        def get_group(slug):
            res = group_memo.get(slug, _MISSING)
            if res is _MISSING:
                res = lookup("group", slug)
                group_memo[slug] = res
            return res

        def get_project(pid):
            if pid is None:
                return None
            res = project_memo.get(pid, _MISSING)
            if res is _MISSING:
                found = lookup("project", pid)
                res = found[0] if found is not None else None
                project_memo[pid] = res
            return res

        def get_personal(acct):
            res = personal_memo.get(acct, _MISSING)
            if res is _MISSING:
                res = lookup("personal", acct)
                personal_memo[acct] = res
            return res

        def get_owns(acct):
            res = owns_memo.get(acct, _MISSING)
            if res is _MISSING:
                res = owns(scope, acct)
                owns_memo[acct] = res
            return res

        def is_admitted(cid, owner_only):
            key = (cid, owner_only)
            res = admit_memo.get(key)
            if res is None:
                res = admits(scope, _Row(cid, owner_only))
                admit_memo[key] = res
            return res

        def entry_cid(entry):
            if has_custom_ic:
                return self.index_compartment(entry.node, scope, reader_full, f)
            if "docs" not in kinds or (cats is not None and entry.node_cat not in cats):
                return None
            rk = entry.root_kind
            if rk == "private":
                mapped = identity.for_path(entry.path)
                if mapped is None or not get_owns(mapped[0]):
                    return None
                found = get_personal(mapped[0])
                if found is None:
                    return None
                cid, owner_only = found[0], True
                if entry.tombstoned_or_retracted:
                    return None
            elif rk == "group":
                if entry.group_slug is None or entry.tombstoned_or_retracted:
                    return None
                if entry.clawboard_moc and not reader_full:
                    return None
                found = get_group(entry.group_slug)
                if found is None:
                    return None
                if entry.has_project:
                    pid = get_project(entry.project_uuid)
                    if pid is None or pid not in scope:
                        return None
                cid, owner_only = found[0], False
            elif rk == "base":
                cid = None
                if entry.k1_present:
                    if entry.tombstoned_or_retracted:
                        return None
                    if entry.clawboard_moc and not reader_full:
                        return None
                    if entry.has_project:
                        pid = get_project(entry.project_uuid)
                        if pid is None or pid not in scope:
                            return None
                        if entry.base_scope in ("projects", "sources") or entry.is_moc:
                            cid, owner_only = pid, False
                if cid is None:
                    cid, owner_only = self._base_cid(entry.base_scope, entry.path, memo_lookup)
                    if cid is None:
                        return None
            else:
                return None
            return cid if is_admitted(cid, owner_only) else None

        def entry_project(entry):
            if has_custom_ic:
                return self._project(entry.node.project)
            return get_project(entry.project_uuid) if entry.has_project else None

        return entry_cid, entry_project, has_custom_ic

    # ---- confirm (one broker read, plus a probe for a document path) ---------------------------------------------
    def _read_note(self, ref, scope, deadline, *, cache=True):
        if cache:
            return self.driver.read_note(ref, scope, deadline)
        try:
            return self.driver.read_note(ref, scope, deadline, cache=False)
        except TypeError as exc:
            if "cache" not in str(exc):
                raise
            return self.driver.read_note(ref, scope, deadline)

    def confirm(self, path, scope, f, budget, expect=None, *, cache=True, curator_index=None, curator_full=False):
        """Re-read `path` under current authority. The driver item, or None when refused (403/404, a compartment other
        than the index's, retracted now, over the read bound, past the deadline). The cause is recorded in `budget` as
        its contract reason (the mapping above COMPLETE)."""
        try:
            budget.note()
            item, _meta, text = self._read_note(fabric.note_ref(path), scope, budget.deadline, cache=cache)
            if expect is not None and item["compartment"] != expect:
                return budget.refused(INGEST_STALE)
            if not admits(scope, _Row(item["compartment"], item["owner_only"])) or not self.passes(f, item["kind"], item["category"]):
                return budget.refused(INGEST_STALE)
            if curator_index is not None and curator_full and is_curator(path) and not self.note_full(curator_index, path, text, curator_full):
                return budget.refused(INGEST_STALE)
            is_doc, tombstone = document_path(path)
            if is_doc:
                if tombstone is None:
                    return budget.refused(INGEST_STALE)
                budget.probe()
                if self.driver.note_exists(tombstone, budget.deadline):
                    return budget.refused(INGEST_STALE)
            return item
        except Denied:
            return budget.refused(INGEST_STALE)
        except (_OverBudget, TimeoutError):
            return budget.refused(DEADLINE)
        except StoreUnavailable:
            return budget.refused(STORE_UNAVAILABLE)

    # ---- shaping -------------------------------------------------------------------------------------------------
    @staticmethod
    def node_out(path, item, full):
        title = TOPIC_HUB if is_hub(path) and not full else item["title"]
        return {"ref": fabric.note_ref(path), "title": title[:400], "contentKind": item["kind"], "category": item["category"],
                "compartment": {"id": item["compartment"], "label": item["label"][:128]}}

    @staticmethod
    def graph_admits(path, reader_full):
        """The neighbourhood walk may step onto `path`: a curator note (moc-/hub-) only for a full reader, the same rule
        fabric.hydrate applies when the native door re-reads every released node. A caller who is not a full reader
        could never be released one (the re-read refuses), so it is not walked: no placeholder, no step through it."""
        return reader_full or not is_curator(path)

    @staticmethod
    def snippet_out(path, item, full):
        return "" if is_curator(path) and not full else item["snippet"][:380]

    # ---- Reviewer amendments A1 and A3 (independent design read of 13 Nov; pending the owner's ratification) -------
    @staticmethod
    def backlinks_cursor(last_admitted):
        """A1: the backlinks cursor names ONLY the last source ADMITTED for this reader on the page (the last page
        entry, chosen by metadata before any re-read), never a candidate the reader cannot read. So its length and
        structure never depend on hidden notes, and it still advances when every re-read on the page refuses.

        The ref is the canonical note ref (fabric.note_ref: the path percent-encoded as UTF-8, so printable ASCII
        without spaces) and only sources whose ref fits MAX_REF are candidates, so the cursor is at most MAX_REF + 2
        characters, a pure function of that one visible ref. Anything else fails closed (unavailable), never cut."""
        cursor = "s:" + fabric.note_ref(last_admitted)
        if len(cursor) > min(MAX_CURSOR, MAX_REF + 2) or not (cursor.isascii() and cursor.isprintable()) or " " in cursor:
            raise StoreUnavailable("cursor bound")
        return cursor

    def walk_done(self, budget):
        """A3: the read's time limit starts AFTER the index walk and covers the live re-reads only. The walk's time
        grows with every candidate, hidden ones included; restarting the deadline here means a partial answer never
        depends on how many hidden notes were walked (the walk itself is bounded by admitted counts alone)."""
        budget.deadline = time.monotonic() + self.deadline_seconds

    def _index(self):
        index = self.keeper.current()
        if index is None:
            raise StoreUnavailable("vault index not built")
        return index

    def _start(self, r, scope, f, budget, *, cache=True):
        """The start note through the get arms (its own compartment, current authority). Refused otherwise."""
        path = fabric.ref_path(r.get("ref"))
        if path is None:
            raise Refused()
        try:
            budget.note()
            item, _meta, text = self._read_note(r["ref"], scope, budget.deadline, cache=cache)
        except Denied:
            raise Refused() from None
        if (item["compartment"] != r.get("compartment_id") or not admits(scope, _Row(item["compartment"], item["owner_only"]))
                or not self.passes(f, item["kind"], item["category"])):
            raise Refused()
        return path, item, text

    # ---- the per-reader link relation over the complete lists (K1W) -----------------------------------------------
    def _admitted(self, index, scope, reader_full, f, found):
        """`readable(path)` by the index metadata for this caller, memoised in `found` (path -> compartment or None)."""
        def readable(c):
            if c not in found:
                found[c] = self.index_compartment(index.nodes[c], scope, reader_full, f)
            return found[c] is not None
        return readable

    @staticmethod
    def reader_links(index, readable):
        """(outs(p), ins(p)): the notes `p` links to and the readable notes linking to `p` FOR THIS READER (amendment
        v6 item j; backlinks and graph design section 3.3).

        Every body of a note's complete wikilink list resolves per reader to its first readable candidate, or nowhere;
        the broker's own target is never used. A self link is no link (the builder's rule). outs keeps body order;
        ins is in source path order (index.naming)."""
        memo = {}

        def target(raw):
            if raw not in memo:
                memo[raw] = index.reader_target(raw, readable)
            return memo[raw]

        def outs(p):
            return list(dict.fromkeys(t for raw in index.links_of.get(p, ()) if (t := target(raw)) is not None and t != p))

        def ins(p):
            return [a for a, bodies in index.naming(p) if a != p and readable(a) and any(target(raw) == p for raw in bodies)]
        return outs, ins

    # ---- links (outgoing; K1) ------------------------------------------------------------------------------------
    def links(self, r, scope, f):
        index = self._index()
        after, first = r.get("after"), 0
        if after is not None:
            m = _LINKS_CURSOR.fullmatch(after) if isinstance(after, str) else None
            if m is None:
                raise ValueError("cursor")
            first = int(m.group(1)) + 1
        # Before K1 a hidden candidate could only be told by reading it (work and deadline would depend on hidden
        # notes): not served. Decided before the start note is read, so the answer is the same for every reader.
        if not index.k1:
            raise NotAvailableYet()
        budget = _Budget(time.monotonic() + self.deadline_seconds)
        path, item, text = self._start(r, scope, f, budget, cache=False)
        reader_full = self.full_reader(scope)
        full = self.note_full(index, path, text, reader_full)
        start_node = index.nodes.get(path)
        start_retired = start_node is not None and start_node.tombstoned is True
        # Candidates: EVERY wikilink of the body, at its body position (the ordinal the cursor names). A link to a
        # note the caller cannot read and a link to nothing are one state: neither may change the page, the cursor,
        # `truncated` or `retrieval` (design v5 section 2.2). Each name resolves PER READER (amendment v6 item j): to
        # its first candidate the caller may read now. The first spelling per (per-reader) target is the one released.
        links = body_links(text)

        def release(target, got, raw):
            entry = self.node_out(target, got, full)
            if not start_retired and (full or not (is_curator(path) or is_curator(target))):
                entry["raw"] = raw[:1024]
            return entry

        out, partial, lookahead, last = [], False, False, None
        # With K1 the metadata decides which candidates are readable (no read), so a hidden link and a dangling one
        # both take no slot: the page is the next PAGE released targets and `truncated` comes from one more (the
        # lookahead). Only the chosen target is re-read; a refusal there is the staleness window or a permanent
        # fault: the entry is dropped, the answer says partial, and no other candidate replaces it.
        found = {}

        def readable(c):
            if c not in found:
                found[c] = self.index_compartment(index.nodes[c], scope, reader_full, f)
            return c == path or found[c] is not None

        page, taken = [], set()
        with getattr(self.driver, "lookup_snapshot", contextlib.nullcontext)():
            for ordinal, raw in enumerate(links):
                if (ordinal & 255) == 255:
                    time.sleep(0)
                target = index.reader_target(raw, readable)
                if target is None or target == path or target in taken:
                    continue
                taken.add(target)
                if ordinal < first:
                    continue
                if len(page) == PAGE:
                    lookahead = True
                    break
                page.append((ordinal, target, raw, found[target]))
                last = ordinal
        for _ordinal, target, raw, cid in page:
            got = self.confirm(target, scope, f, budget, expect=cid)
            if got is None:
                partial = True
                continue
            out.append(release(target, got, raw))
        result = {"protocol_version": 2, "status": "links", "start": self.node_out(path, item, full), "links": out,
                  "truncated": lookahead, "retrieval": budget.retrieval(partial)}
        if lookahead:
            result["after"] = "o:" + str(last)   # the body position of the last link considered for this page
        return result, [fabric.note_ref(path)] + [x["ref"] for x in out]

    # ---- backlinks (K1W; never stored, derived per reader) --------------------------------------------------------
    def backlinks(self, r, scope, f):
        """The notes this caller may read whose wikilinks resolve, FOR THIS CALLER, to the start note.

        Candidates are the sources of the inverted name map in source path order. Before the page limit each one is
        filtered by metadata only (index_compartment: compartment mapping with the K1 project fields, `_owns`, `admits`,
        tombstoned, retracted, the ClawBoard MOC rule, and the filter) and by the per-reader target check; the page
        holds at most PAGE admitted sources and `truncated` comes from one more (the lookahead). Only the page's
        sources are re-read; a refusal drops the entry, marks the answer partial and is never replaced. The cursor is
        the path ref of the last source considered for the page, so it advances even when every confirm read refuses.
        No total, no count, no `raw`, no body text."""
        index = self._index()
        after = r.get("after")
        if after is not None:
            m = _BL_CURSOR.fullmatch(after) if isinstance(after, str) else None
            after = fabric.ref_path(m.group(1)) if m is not None else None
            if after is None:
                raise ValueError("cursor")
        # Not served until the index carries each note's complete wikilink list (K1W); decided before the start note is
        # read, so the answer is the same for every reader and every note.
        if not index.complete:
            raise NotAvailableYet()
        budget = _Budget(time.monotonic() + self.deadline_seconds)
        path, item, text = self._start(r, scope, f, budget, cache=False)
        reader_full = self.full_reader(scope)
        full = self.note_full(index, path, text, reader_full)
        found = {}
        # Strictly the index metadata, for the start note too (design section 3.3), so backlinks agree with every
        # reader's outgoing links: a start note the metadata hides (an index older than the note) has no backlinks.
        admitted = readable = self._admitted(index, scope, reader_full, f, found)
        memo = {}
        page, lookahead = [], False
        with getattr(self.driver, "lookup_snapshot", contextlib.nullcontext)():
            for idx, (source, bodies) in enumerate(index.naming(path)):
                if (idx & 255) == 255:
                    time.sleep(0)
                if source == path or (after is not None and source <= after) or not admitted(source):
                    continue
                if len(fabric.note_ref(source)) > MAX_REF:   # never readable (the get refuses its ref): never a candidate
                    continue
                hit = False
                for raw in bodies:
                    if raw not in memo:
                        memo[raw] = index.reader_target(raw, readable)
                    if memo[raw] == path:
                        hit = True
                        break
                if not hit:
                    continue
                if len(page) == PAGE:
                    lookahead = True
                    break
                page.append((source, found[source]))
        self.walk_done(budget)   # A3
        out, partial = [], False
        for source, cid in page:
            got = self.confirm(source, scope, f, budget, expect=cid)
            if got is None:
                partial = True
                continue
            out.append(self.node_out(source, got, reader_full))
        result = {"protocol_version": 2, "status": "backlinks", "start": self.node_out(path, item, full), "backlinks": out,
                  "truncated": lookahead, "retrieval": budget.retrieval(partial)}
        if lookahead:
            result["after"] = self.backlinks_cursor(page[-1][0])   # A1: the last ADMITTED source of this page
        return result, [fabric.note_ref(path)] + [x["ref"] for x in out]

    # ---- neighbourhood (K1W) --------------------------------------------------------------------------------------
    def neighbourhood(self, r, scope, f):
        index = self._index()
        depth = r.get("depth", 1)
        if type(depth) is not int or not 1 <= depth <= MAX_DEPTH:
            raise ValueError("depth")
        after = r.get("after")
        if after is not None:
            m = _NB_CURSOR.fullmatch(after) if isinstance(after, str) else None
            if m is None or int(m.group(1)) > depth or fabric.ref_path(m.group(2)) is None:
                raise ValueError("cursor")
            after = (int(m.group(1)), m.group(2))
        # Not served until the index carries each note's complete wikilink list (K1W); decided before the start note
        # is read, so the answer is the same for every reader and every note.
        if not index.complete:
            raise NotAvailableYet()
        budget = _Budget(time.monotonic() + self.deadline_seconds)
        path, item, text = self._start(r, scope, f, budget, cache=False)
        reader_full = self.full_reader(scope)
        with getattr(self.driver, "lookup_snapshot", contextlib.nullcontext)():
            if path not in index.nodes or self.index_compartment(index.nodes[path], scope, reader_full, f) is None:
                raise Refused()
            full = self.note_full(index, path, text, reader_full)
            # The walk steps only onto notes the metadata admits, so it never passes THROUGH a hidden note. Its links are
            # the caller's own (per-reader resolution, amendment v6 item j), never the broker's global targets. It stops
            # after MAX_WALK_ADMITTED admitted notes (partial, deadline); hidden notes are never counted, so where it stops
            # never depends on them.
            level, found, frontier, cut = {}, {}, [path], False
            outs_of, ins_of = self.reader_links(index, self._admitted(index, scope, reader_full, f, found))
            for d in range(1, depth + 1):
                nxt = []
                for p in frontier:
                    for q in outs_of(p) + ins_of(p):
                        if q == path or q in level:
                            continue
                        if q not in found:
                            found[q] = self.index_compartment(index.nodes[q], scope, reader_full, f)
                        if found[q] is None or not self.graph_admits(q, reader_full):
                            continue
                        if is_curator(q) and any(index.resolve(raw) is None for raw in index.links_of.get(q, ())):
                            continue
                        if len(level) >= MAX_WALK_ADMITTED:
                            cut = True
                            break
                        level[q] = d
                        nxt.append(q)
                    if cut:
                        break
                frontier = nxt
                if cut:
                    budget.refused(DEADLINE)
                    break
            outs = {p: set(outs_of(p)) for p in [path, *level]}
        ordered = sorted(level.items(), key=lambda kv: (kv[1], fabric.note_ref(kv[0])))
        if after is not None:
            ordered = [kv for kv in ordered if (kv[1], fabric.note_ref(kv[0])) > after]
        page, lookahead = ordered[:PAGE], len(ordered) > PAGE
        self.walk_done(budget)   # A3
        out, partial = [], cut
        for q, d in page:
            got = self.confirm(q, scope, f, budget, expect=found[q], cache=False, curator_index=index, curator_full=reader_full)
            if got is None:
                partial = True
                continue
            prev = [path] if d == 1 else [p for p, pd in level.items() if pd == d - 1]
            linked = any(q in outs[p] for p in prev)
            backlinked = any(p in outs[q] for p in prev)
            out.append({**self.node_out(q, got, reader_full), "depth": d, "linked": linked, "backlinked": backlinked})
        start = {**self.node_out(path, item, full), "references": []}
        result = {"protocol_version": 2, "status": "neighbourhood", "start": start, "nodes": out, "truncated": lookahead,
                  "retrieval": budget.retrieval(partial)}
        if lookahead:
            result["after"] = str(page[-1][1]) + ":" + fabric.note_ref(page[-1][0])
        return result, [fabric.note_ref(path)] + [x["ref"] for x in out]

    # ---- list (K1) & overview clusters (KV-G6a) -----------------------------------------------------------------
    def moc_cluster_id(self, cid, path):
        """Opaque MOC cluster id (slice KV-G6a): keyed HMAC-SHA256 hex prefix, never derived from stem or path."""
        key = ("relaybrain/moc-cluster/v1:" + self.driver.deployment + ":" + cid).encode("utf-8")
        return "cluster:moc:" + hmac.new(key, path.encode("utf-8"), hashlib.sha256).hexdigest()[:24]

    @staticmethod
    def _moc_label(node, reader_full):
        if is_hub(node.path) and not reader_full:
            return TOPIC_HUB
        file_stem = stem(node.path)[:-3] if node.path.endswith(".md") else stem(node.path)
        raw_title = "" if node.title == file_stem else node.title
        return clean_label(raw_title, TOPIC_HUB if is_hub(node.path) else DEFAULT_MOC_LABEL)

    def _fast_link_helpers(self, index, scope, reader_full, f, found, *, has_custom_ic=False):
        if has_custom_ic:
            readable = self._admitted(index, scope, reader_full, f, found)
        else:
            def readable(c):
                return found.get(c) is not None
        target_memo = {}
        cand_get = index._candidates.get
        index_candidates = index.candidates
        links_of_get = index.links_of.get
        outs_cache = {}

        def resolve_target(raw):
            t = target_memo.get(raw, _MISSING)
            if t is not _MISSING:
                return t
            cands = cand_get(raw)
            if cands is None:
                cands = index_candidates(raw)
            if not cands:
                res = None
            elif len(cands) == 1:
                c0 = cands[0]
                res = c0 if readable(c0) else None
            else:
                res = None
                for c in cands:
                    if readable(c):
                        res = c
                        break
            target_memo[raw] = res
            return res

        def outs_of(p):
            cached = outs_cache.get(p)
            if cached is not None:
                return cached
            bodies = links_of_get(p, ())
            if not bodies:
                res = ()
            elif len(bodies) == 1:
                t0 = resolve_target(bodies[0])
                res = (t0,) if (t0 is not None and t0 != p) else ()
            else:
                seen = []
                seen_set = set()
                for raw in bodies:
                    t = resolve_target(raw)
                    if t is not None and t != p and t not in seen_set:
                        seen_set.add(t)
                        seen.append(t)
                res = tuple(seen)
            outs_cache[p] = res
            return res

        return readable, resolve_target, outs_of

    def _cluster_galaxy(self, index, scope, reader_full, f, found, admitted_notes, clusters, note_to_cids,
                        links=None, *, has_custom_ic=False, admitted_paths=None, admitted_set=None):
        """Per-reader orphanCount and weighted cross-cluster edges over K1W complete wikilink lists."""
        if admitted_paths is None:
            admitted_paths = [node.path for node, _cid, _cat in admitted_notes]
        if admitted_set is None:
            admitted_set = set(admitted_paths)
        kept_ids = {c["clusterId"] for c in clusters}
        filtered_cids = {}
        for p, cids in note_to_cids.items():
            fc = [c for c in cids if c in kept_ids]
            if fc:
                filtered_cids[p] = tuple(fc)

        edge_weights = collections.Counter()
        orphan_count = 0
        if links is None:
            readable, resolve_target, outs_of = self._fast_link_helpers(
                index, scope, reader_full, f, found, has_custom_ic=has_custom_ic,
            )
            has_in = set()
            no_out_paths = []
            for idx, p in enumerate(admitted_paths):
                if (idx & 255) == 255:
                    time.sleep(0)
                outs = outs_of(p)
                if outs:
                    for q in outs:
                        has_in.add(q)
                else:
                    no_out_paths.append(p)
                src_cids = filtered_cids.get(p)
                if not src_cids:
                    continue
                if len(src_cids) == 1:
                    ca = src_cids[0]
                    for q in outs:
                        if q not in admitted_set:
                            continue
                        dst_cids = filtered_cids.get(q)
                        if not dst_cids:
                            continue
                        if len(dst_cids) == 1:
                            cb = dst_cids[0]
                            if ca != cb:
                                k = (ca, cb) if ca < cb else (cb, ca)
                                edge_weights[k] = edge_weights.get(k, 0) + 1
                else:
                    for q in outs:
                        if q not in admitted_set:
                            continue
                        dst_cids = filtered_cids.get(q)
                        if not dst_cids:
                            continue
                        for a, b in {(ca, cb) if ca < cb else (cb, ca) for ca in src_cids for cb in dst_cids if ca != cb}:
                            edge_weights[(a, b)] += 1
            for idx, p in enumerate(no_out_paths):
                if (idx & 255) == 255:
                    time.sleep(0)
                if p not in has_in and not index.has_incoming(p, readable, resolve_target):
                    orphan_count += 1
        else:
            outs_of, ins_of = links
            for idx, p in enumerate(admitted_paths):
                if (idx & 255) == 255:
                    time.sleep(0)
                outs = outs_of(p)
                if not outs and not ins_of(p):
                    orphan_count += 1
                src_cids = filtered_cids.get(p)
                if not src_cids:
                    continue
                for q in outs:
                    if q not in admitted_set:
                        continue
                    dst_cids = filtered_cids.get(q)
                    if not dst_cids:
                        continue
                    for a, b in {(ca, cb) if ca < cb else (cb, ca) for ca in src_cids for cb in dst_cids if ca != cb}:
                        edge_weights[(a, b)] += 1
        ordered = sorted(edge_weights.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))[:MAX_CLUSTER_EDGES]
        return orphan_count, [{"from": a, "to": b, "weight": w} for (a, b), w in ordered]

    @staticmethod
    def _fast_outs_of(index, path, readable_set):
        fl = index._fast_links.get(path)
        if not fl:
            return ()
        outs = []
        seen = set()
        for item in fl:
            if type(item) is str:
                t = item if item in readable_set else None
            else:
                t = None
                for c in item:
                    if c in readable_set:
                        t = c
                        break
            if t is not None and t != path and t not in seen:
                seen.add(t)
                outs.append(t)
        return tuple(outs)

    def _grouped_list_custom(self, index, scope, f, reader_full, group, order, compartment, note_type, after):
        """Fallback _grouped_list when index_compartment/_project/node_category/_moc_label is patched."""
        found, admitted_notes, admitted_meta = {}, [], {}
        for idx, entry in enumerate(index.entries):
            if (idx & 255) == 255:
                time.sleep(0)
            node = entry.node
            cid = self.index_compartment(node, scope, reader_full, f)
            found[node.path] = cid
            if len(fabric.note_ref(node.path)) > MAX_REF:
                continue
            if note_type is not None and node.type != note_type:
                continue
            if cid is None or (compartment is not None and cid != compartment):
                continue
            cat = self.node_category(node)
            if cat is None:
                continue
            admitted_notes.append((node, cid, cat))
            admitted_meta[node.path] = (node, cid, cat)
        if group in ("compartment", "category"):
            active = self.driver.active_compartments() if group == "compartment" else None
            comp_cats, counts, guards, note_to_cids = {}, {}, {}, {}
            for node, cid, cat in admitted_notes:
                if group == "compartment" and cid not in active:
                    continue
                cluster_id = ("cluster:compartment:" + cid) if group == "compartment" else ("cluster:category:" + cat)
                if group == "compartment":
                    comp_cats.setdefault(cid, set()).add(cat)
                extra_pid = self._project(node.project) if node.project is not None else None
                contrib = (cid, cat == fabric.PRIVATE_CATEGORY, bool(node.clawboard is not None and is_moc(node.path)), extra_pid)
                guards.setdefault(cluster_id, set()).add(contrib)
                c = counts.setdefault(cluster_id, [0, 0, 0])
                c[0] += 1
                if is_document_node(node.path, cat):
                    c[1] += 1
                if is_curator(node.path):
                    c[2] += 1
                note_to_cids[node.path] = (cluster_id,)
            all_clusters = []
            if group == "compartment":
                for cid, cats in comp_cats.items():
                    cluster_id = "cluster:compartment:" + cid
                    _kind, raw_label = active[cid]
                    cat = next(iter(cats)) if len(cats) == 1 else None
                    c = counts[cluster_id]
                    all_clusters.append({
                        "clusterId": cluster_id, "kind": "compartment", "label": clean_label(raw_label, cid),
                        "category": cat, "compartment": cid, "noteCount": c[0], "documentCount": c[1], "mocCount": c[2],
                    })
            else:
                for cluster_id, c in counts.items():
                    cat = cluster_id[len("cluster:category:"):]
                    all_clusters.append({
                        "clusterId": cluster_id, "kind": "category", "label": clean_label(CATEGORY_LABELS.get(cat, cat), cat),
                        "category": cat, "compartment": None, "noteCount": c[0], "documentCount": c[1], "mocCount": c[2],
                    })
            sort_key = (lambda c: c["clusterId"]) if order == "path" else (lambda c: (c["label"].casefold(), c["clusterId"]))
            all_clusters.sort(key=sort_key)
            truncated_clusters = len(all_clusters) > MAX_CLUSTERS
            clusters = all_clusters[:MAX_CLUSTERS]
            self._local.cluster_guards = {c["clusterId"]: (tuple(guards[c["clusterId"]]), False) for c in clusters}
            result = {
                "protocol_version": 2, "status": "list", "clusters": clusters,
                "truncatedClusters": truncated_clusters, "notes": [], "truncated": False, "retrieval": dict(COMPLETE),
            }
            if index.complete:
                orphan_count, cluster_edges = self._cluster_galaxy(
                    index, scope, reader_full, f, found, admitted_notes, clusters, note_to_cids, has_custom_ic=True)
                result["orphanCount"] = orphan_count
                result["clusterEdges"] = cluster_edges
            return result, []
        def moc_key(node):
            ref = fabric.note_ref(node.path)
            if order == "path":
                return ("", ref)
            return (self._moc_label(node, reader_full).casefold(), ref)
        admitted_mocs = sorted(
            ((node, cid, moc_key(node), cat) for node, cid, cat in admitted_notes if is_curator(node.path)),
            key=lambda entry: entry[2],
        )
        outs_of = ins_of = None
        if index.complete:
            outs_of, ins_of = self.reader_links(index, self._admitted(index, scope, reader_full, f, found))
        admitted_set = set(admitted_meta)
        all_clusters, guards, moc_members = [], {}, {}
        for node, cid, _k, cat in admitted_mocs:
            cluster_id = self.moc_cluster_id(cid, node.path)
            if cluster_id in guards:
                continue
            extra_pid = self._project(node.project) if node.project is not None else None
            contrib = (cid, cat == fabric.PRIVATE_CATEGORY, bool(node.clawboard is not None and is_moc(node.path)), extra_pid)
            guards[cluster_id] = ((contrib,), is_hub(node.path))
            members = [node.path]
            if outs_of is not None:
                members.extend(q for q in outs_of(node.path) if q in admitted_set)
            moc_members[cluster_id] = members
            all_clusters.append({
                "clusterId": cluster_id, "kind": "moc", "label": self._moc_label(node, reader_full),
                "category": cat, "compartment": cid, "noteCount": len(members),
                "documentCount": sum(1 for p in members if is_document_node(p, admitted_meta[p][2])),
                "mocCount": sum(1 for p in members if is_curator(p)),
            })
        truncated_clusters = len(all_clusters) > MAX_CLUSTERS
        clusters = all_clusters[:MAX_CLUSTERS]
        page, lookahead = [], False
        for node, cid, k, _cat in admitted_mocs:
            if after is not None and k <= after:
                continue
            if len(page) == PAGE:
                lookahead = True
                break
            page.append((node.path, cid, k))
        budget = _Budget(time.monotonic() + self.deadline_seconds)
        confirmed = self._confirm_page(page, scope, f, budget)
        out, partial, stale_clusters = [], False, set()
        for (path, cid, _k), got in zip(page, confirmed):
            if got is None:
                partial = True
                stale_clusters.add(self.moc_cluster_id(cid, path))
                continue
            out.append({**self.node_out(path, got, reader_full), "snippet": self.snippet_out(path, got, reader_full)})
        if stale_clusters:
            clusters = [c for c in clusters if c["clusterId"] not in stale_clusters]
        self._local.cluster_guards = {c["clusterId"]: guards[c["clusterId"]] for c in clusters}
        result = {
            "protocol_version": 2, "status": "list", "clusters": clusters,
            "truncatedClusters": truncated_clusters, "notes": out, "truncated": lookahead,
            "retrieval": budget.retrieval(partial),
        }
        if index.complete:
            kept_ids = {c["clusterId"] for c in clusters}
            note_to_cids = {}
            for cluster_id in kept_ids:
                for p in moc_members.get(cluster_id, ()):
                    note_to_cids.setdefault(p, []).append(cluster_id)
            orphan_count, cluster_edges = self._cluster_galaxy(
                index, scope, reader_full, f, found, admitted_notes, clusters, note_to_cids,
                links=(outs_of, ins_of), has_custom_ic=True)
            result["orphanCount"] = orphan_count
            result["clusterEdges"] = cluster_edges
        if lookahead:
            result["after"] = json.dumps(list(page[-1][2]), ensure_ascii=True, separators=(",", ":"))
        return result, [x["ref"] for x in out]

    @staticmethod
    def _scan_buckets(index, get_cid, note_type, compartment, *, need_sets):
        """Evaluate compartment visibility once per structural bucket and per private entry."""
        readable_set = set() if need_sets else None
        admitted_set = set() if need_sets else None
        readable_mask = 0
        admitted_buckets = []
        visible_buckets = []
        for b_idx, (sample, bpaths, doc_cnt, cur_cnt, bcurators) in enumerate(index._acl_buckets):
            cid = get_cid(sample)
            if cid is None:
                continue
            readable_mask |= (1 << b_idx)
            if need_sets:
                readable_set.update(bpaths)
            if not sample.ref_ok:
                continue
            if note_type is not None and sample.node.type != note_type:
                continue
            if compartment is not None and cid != compartment:
                continue
            cat = sample.node_cat
            if cat is None:
                continue
            admitted_buckets.append(b_idx)
            if need_sets:
                admitted_set.update(bpaths)
            visible_buckets.append((b_idx, sample, cid, cat, bpaths, doc_cnt, cur_cnt, bcurators))
        priv_visible = []
        for entry in index._private_entries:
            cid = get_cid(entry)
            if cid is None:
                continue
            if need_sets:
                readable_set.add(entry.path)
            if not entry.ref_ok:
                continue
            if note_type is not None and entry.node.type != note_type:
                continue
            if compartment is not None and cid != compartment:
                continue
            cat = entry.node_cat
            if cat is None:
                continue
            if need_sets:
                admitted_set.add(entry.path)
            priv_visible.append((entry, cid, cat))
        return readable_mask, readable_set, admitted_set, admitted_buckets, visible_buckets, priv_visible

    def _compute_bucket_orphans(self, index, admitted_buckets, priv_paths, readable_mask, readable_set, *, collect_ambig_outs=False):
        """Compute orphanCount from precomputed bucket bitmasks plus any fallback nodes."""
        orphan_count = 0
        b_omasks = index._bucket_orphan_masks
        for b_idx in admitted_buckets:
            for om, im, cnt in b_omasks[b_idx]:
                if (om & readable_mask) == 0 and (im & readable_mask) == 0:
                    orphan_count += cnt
        ambig_outs_cache = {}
        if not index._has_any_fallback:
            return orphan_count, ambig_outs_cache
        fb_paths = []
        for b_idx in admitted_buckets:
            fb = index._bucket_fallback_paths[b_idx]
            if fb:
                fb_paths.extend(fb)
        fb_paths.extend(priv_paths)
        has_in = set()
        no_out_paths = []
        ambig_out = index._ambig_out
        in_masks = index._in_masks
        out_masks = index._out_masks
        for idx_fb, p in enumerate(fb_paths):
            if (idx_fb & 255) == 255:
                time.sleep(0)
            if p in ambig_out:
                outs = self._fast_outs_of(index, p, readable_set)
                if not outs:
                    no_out_paths.append(p)
                else:
                    has_in.update(outs)
                    if collect_ambig_outs:
                        ambig_outs_cache[p] = outs
            elif (out_masks.get(p, 0) & readable_mask) == 0:
                no_out_paths.append(p)
        for idx_fb, p in enumerate(no_out_paths):
            if (idx_fb & 255) == 255:
                time.sleep(0)
            if (in_masks.get(p, 0) & readable_mask) == 0 and p not in has_in and not index.has_incoming_fast(p, readable_set):
                orphan_count += 1
        return orphan_count, ambig_outs_cache

    def _grouped_list(self, index, scope, f, reader_full, group, order, compartment, note_type, after):
        with getattr(self.driver, "lookup_snapshot", contextlib.nullcontext)():
            get_cid, get_project, has_custom_ic = self._make_compartment_lookup(scope, reader_full, f)
            if has_custom_ic:
                return self._grouped_list_custom(index, scope, f, reader_full, group, order, compartment, note_type, after)

            snap = getattr(getattr(self.driver, "_local", None), "lookup_map", None)
            active_comp = self.driver.active_compartments() if group == "compartment" else None
            cache_key = None
            if snap is not None:
                active_sig = tuple(sorted(snap.items()))
                base_sig = tuple(sorted(self.driver.base_ids.items()))
                owned_sig = frozenset(getattr(scope, "owned", ()))
                comp_sig = (
                    tuple((k, tuple(v) if isinstance(v, list) else v) for k, v in sorted(active_comp.items()))
                    if active_comp is not None else None
                )
                cats_sig = tuple(f["categories"]) if "categories" in f else None
                cache_key = (
                    id(self.driver), active_sig, base_sig, comp_sig, group, order, compartment, note_type,
                    reader_full, tuple(f["kinds"]), cats_sig, frozenset(scope), owned_sig,
                )
                with index._grouped_cache_lock:
                    cached = index._grouped_cache.get(cache_key)
                if cached is not None:
                    if group in ("compartment", "category"):
                        c_clusters, c_truncated, c_guards, c_orphan, c_edges = cached
                        self._local.cluster_guards = c_guards
                        result = {
                            "protocol_version": 2, "status": "list",
                            "clusters": [dict(c) for c in c_clusters],
                            "truncatedClusters": c_truncated, "notes": [], "truncated": False, "retrieval": dict(COMPLETE),
                        }
                        if c_orphan is not None:
                            result["orphanCount"] = c_orphan
                            result["clusterEdges"] = [dict(e) for e in c_edges]
                        return result, []
                    c_clusters, c_truncated, c_guards, c_moc_members, c_admitted_set, c_readable_set, c_orphan, c_edges, c_all_pages = cached
                    page, lookahead = [], False
                    for entry_path, cid, k in c_all_pages:
                        if after is not None and k <= after:
                            continue
                        if len(page) == PAGE:
                            lookahead = True
                            break
                        page.append((entry_path, cid, k))
                    budget = _Budget(time.monotonic() + self.deadline_seconds)
                    confirmed = self._confirm_page(page, scope, f, budget)
                    out, partial, stale_clusters = [], False, set()
                    for (path, cid, _k), got in zip(page, confirmed):
                        if got is None:
                            partial = True
                            stale_clusters.add(self.moc_cluster_id(cid, path))
                            continue
                        out.append({**self.node_out(path, got, reader_full), "snippet": self.snippet_out(path, got, reader_full)})
                    if not stale_clusters:
                        self._local.cluster_guards = c_guards
                        result = {
                            "protocol_version": 2, "status": "list",
                            "clusters": [dict(c) for c in c_clusters], "truncatedClusters": c_truncated,
                            "notes": out, "truncated": lookahead, "retrieval": budget.retrieval(partial),
                        }
                        if c_orphan is not None:
                            result["orphanCount"] = c_orphan
                            result["clusterEdges"] = [dict(e) for e in c_edges]
                        if lookahead:
                            result["after"] = json.dumps(list(page[-1][2]), ensure_ascii=True, separators=(",", ":"))
                        return result, [x["ref"] for x in out]
                    clusters = [dict(c) for c in c_clusters if c["clusterId"] not in stale_clusters]
                    self._local.cluster_guards = {c["clusterId"]: c_guards[c["clusterId"]] for c in clusters}
                    result = {
                        "protocol_version": 2, "status": "list", "clusters": clusters,
                        "truncatedClusters": c_truncated, "notes": out, "truncated": lookahead,
                        "retrieval": budget.retrieval(partial),
                    }
                    if index.complete:
                        kept_ids = {c["clusterId"] for c in clusters}
                        note_to_cids = {}
                        for cluster_id in kept_ids:
                            for p in c_moc_members.get(cluster_id, ()):
                                note_to_cids.setdefault(p, []).append(cluster_id)
                        result["orphanCount"] = c_orphan
                        result["clusterEdges"] = self._moc_cluster_edges(index, note_to_cids, c_admitted_set, c_readable_set)
                    if lookahead:
                        result["after"] = json.dumps(list(page[-1][2]), ensure_ascii=True, separators=(",", ":"))
                    return result, [x["ref"] for x in out]

            need_sets = index.complete and (index._has_any_fallback or group == "moc")
            readable_mask, readable_set, admitted_set, admitted_buckets, visible_buckets, priv_visible = self._scan_buckets(
                index, get_cid, note_type, compartment, need_sets=need_sets,
            )
            priv_paths = [e.path for e, _cid, _cat in priv_visible]

            if group in ("compartment", "category"):
                active = active_comp
                comp_cats, counts, guards, bucket_cid, priv_cids = {}, {}, {}, {}, {}
                is_comp = group == "compartment"
                for b_idx, sample, cid, cat, bpaths, doc_cnt, cur_cnt, _cur in visible_buckets:
                    if is_comp and cid not in active:
                        continue
                    cluster_id = ("cluster:compartment:" + cid) if is_comp else ("cluster:category:" + cat)
                    if is_comp:
                        comp_cats.setdefault(cid, set()).add(cat)
                    extra_pid = get_project(sample)
                    guards.setdefault(cluster_id, set()).add((cid, cat == fabric.PRIVATE_CATEGORY, sample.clawboard_moc, extra_pid))
                    c = counts.get(cluster_id)
                    if c is None:
                        c = [0, 0, 0]
                        counts[cluster_id] = c
                    c[0] += len(bpaths)
                    c[1] += doc_cnt
                    c[2] += cur_cnt
                    bucket_cid[b_idx] = cluster_id
                for entry, cid, cat in priv_visible:
                    if is_comp and cid not in active:
                        continue
                    cluster_id = ("cluster:compartment:" + cid) if is_comp else ("cluster:category:" + cat)
                    if is_comp:
                        comp_cats.setdefault(cid, set()).add(cat)
                    extra_pid = get_project(entry)
                    guards.setdefault(cluster_id, set()).add((cid, cat == fabric.PRIVATE_CATEGORY, entry.clawboard_moc, extra_pid))
                    c = counts.get(cluster_id)
                    if c is None:
                        c = [0, 0, 0]
                        counts[cluster_id] = c
                    c[0] += 1
                    if entry.node_cat_is_doc:
                        c[1] += 1
                    if entry.is_curator:
                        c[2] += 1
                    priv_cids[entry.path] = cluster_id

                all_clusters = []
                if is_comp:
                    for cid, cats in comp_cats.items():
                        cluster_id = "cluster:compartment:" + cid
                        _kind, raw_label = active[cid]
                        cat = next(iter(cats)) if len(cats) == 1 else None
                        c = counts[cluster_id]
                        all_clusters.append({
                            "clusterId": cluster_id, "kind": "compartment", "label": clean_label(raw_label, cid),
                            "category": cat, "compartment": cid, "noteCount": c[0], "documentCount": c[1], "mocCount": c[2],
                        })
                else:
                    for cluster_id, c in counts.items():
                        cat = cluster_id[len("cluster:category:"):]
                        all_clusters.append({
                            "clusterId": cluster_id, "kind": "category", "label": clean_label(CATEGORY_LABELS.get(cat, cat), cat),
                            "category": cat, "compartment": None, "noteCount": c[0], "documentCount": c[1], "mocCount": c[2],
                        })
                sort_key = (lambda c: c["clusterId"]) if order == "path" else (lambda c: (c["label"].casefold(), c["clusterId"]))
                all_clusters.sort(key=sort_key)
                truncated_clusters = len(all_clusters) > MAX_CLUSTERS
                clusters = all_clusters[:MAX_CLUSTERS]
                final_guards = {c["clusterId"]: (tuple(guards[c["clusterId"]]), False) for c in clusters}
                self._local.cluster_guards = final_guards
                result = {
                    "protocol_version": 2, "status": "list", "clusters": clusters,
                    "truncatedClusters": truncated_clusters, "notes": [], "truncated": False, "retrieval": dict(COMPLETE),
                }
                orphan_count = cluster_edges = None
                if index.complete:
                    kept_ids = {c["clusterId"] for c in clusters}
                    kept_bucket_cid = {b: cid_s for b, cid_s in bucket_cid.items() if cid_s in kept_ids}
                    edge_weights = {}
                    for (b_u, b_v), cnt in index._unambig_bucket_edges.items():
                        ca = kept_bucket_cid.get(b_u)
                        cb = kept_bucket_cid.get(b_v)
                        if ca is not None and cb is not None and ca != cb:
                            k = (ca, cb) if ca < cb else (cb, ca)
                            edge_weights[k] = edge_weights.get(k, 0) + cnt
                    orphan_count, ambig_outs_cache = self._compute_bucket_orphans(
                        index, admitted_buckets, priv_paths, readable_mask, readable_set, collect_ambig_outs=True,
                    )
                    if ambig_outs_cache:
                        note_to_cid = dict(priv_cids)
                        for b_idx in admitted_buckets:
                            cid_s = kept_bucket_cid.get(b_idx)
                            if cid_s is not None:
                                note_to_cid.update(dict.fromkeys(index._acl_buckets[b_idx][1], cid_s))
                        for p, outs in ambig_outs_cache.items():
                            ca = note_to_cid.get(p)
                            if ca is not None and ca in kept_ids:
                                for q in outs:
                                    if q in admitted_set:
                                        cb = note_to_cid.get(q)
                                        if cb is not None and cb in kept_ids and ca != cb:
                                            k = (ca, cb) if ca < cb else (cb, ca)
                                            edge_weights[k] = edge_weights.get(k, 0) + 1
                    ordered = sorted(edge_weights.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))[:MAX_CLUSTER_EDGES]
                    cluster_edges = [{"from": a, "to": b, "weight": w} for (a, b), w in ordered]
                    result["orphanCount"] = orphan_count
                    result["clusterEdges"] = cluster_edges
                if cache_key is not None:
                    with index._grouped_cache_lock:
                        if len(index._grouped_cache) >= 64:
                            index._grouped_cache.clear()
                        index._grouped_cache[cache_key] = (
                            tuple(dict(c) for c in clusters), truncated_clusters, final_guards,
                            orphan_count, tuple(dict(e) for e in cluster_edges) if cluster_edges is not None else None,
                        )
                return result, []

            admitted_mocs = []
            for _b_idx, _sample, cid, cat, _bp, _dc, _cc, bcurators in visible_buckets:
                for entry in bcurators:
                    k = entry.sort_key_path if order == "path" else (entry.sort_key_moc_full if reader_full else entry.sort_key_moc_masked)
                    admitted_mocs.append((entry, cid, k, cat))
            for entry, cid, cat in priv_visible:
                if entry.is_curator:
                    k = entry.sort_key_path if order == "path" else (entry.sort_key_moc_full if reader_full else entry.sort_key_moc_masked)
                    admitted_mocs.append((entry, cid, k, cat))

            admitted_mocs.sort(key=lambda item: item[2])
            entry_by_path = index.entry_by_path
            all_clusters, guards, moc_members = [], {}, {}
            for entry, cid, _k, cat in admitted_mocs:
                cluster_id = self.moc_cluster_id(cid, entry.path)
                if cluster_id in guards:
                    continue
                extra_pid = get_project(entry)
                guards[cluster_id] = (((cid, cat == fabric.PRIVATE_CATEGORY, entry.clawboard_moc, extra_pid),), entry.is_hub)
                members = [entry.path]
                if index.complete:
                    members.extend(q for q in self._fast_outs_of(index, entry.path, readable_set) if q in admitted_set)
                moc_members[cluster_id] = members
                all_clusters.append({
                    "clusterId": cluster_id, "kind": "moc",
                    "label": entry.moc_label_full if reader_full else entry.moc_label_masked,
                    "category": cat, "compartment": cid, "noteCount": len(members),
                    "documentCount": sum(1 for p in members if entry_by_path[p].node_cat_is_doc),
                    "mocCount": sum(1 for p in members if entry_by_path[p].is_curator),
                })
            truncated_clusters = len(all_clusters) > MAX_CLUSTERS
            clusters = all_clusters[:MAX_CLUSTERS]
            all_pages = [(entry.path, cid, k) for entry, cid, k, _cat in admitted_mocs]
            page, lookahead = [], False
            for entry_path, cid, k in all_pages:
                if after is not None and k <= after:
                    continue
                if len(page) == PAGE:
                    lookahead = True
                    break
                page.append((entry_path, cid, k))
        budget = _Budget(time.monotonic() + self.deadline_seconds)
        confirmed = self._confirm_page(page, scope, f, budget)
        out, partial, stale_clusters = [], False, set()
        for (path, cid, _k), got in zip(page, confirmed):
            if got is None:
                partial = True
                stale_clusters.add(self.moc_cluster_id(cid, path))
                continue
            out.append({**self.node_out(path, got, reader_full), "snippet": self.snippet_out(path, got, reader_full)})
        base_clusters = clusters
        if stale_clusters:
            clusters = [c for c in clusters if c["clusterId"] not in stale_clusters]
        final_guards = {c["clusterId"]: guards[c["clusterId"]] for c in clusters}
        self._local.cluster_guards = final_guards
        result = {
            "protocol_version": 2, "status": "list", "clusters": clusters,
            "truncatedClusters": truncated_clusters, "notes": out, "truncated": lookahead,
            "retrieval": budget.retrieval(partial),
        }
        orphan_count = cluster_edges = None
        if index.complete:
            kept_ids = {c["clusterId"] for c in clusters}
            note_to_cids = {}
            for cluster_id in kept_ids:
                for p in moc_members.get(cluster_id, ()):
                    note_to_cids.setdefault(p, []).append(cluster_id)
            orphan_count, _ = self._compute_bucket_orphans(
                index, admitted_buckets, priv_paths, readable_mask, readable_set, collect_ambig_outs=False,
            )
            cluster_edges = self._moc_cluster_edges(index, note_to_cids, admitted_set, readable_set)
            result["orphanCount"] = orphan_count
            result["clusterEdges"] = cluster_edges
        if cache_key is not None and not stale_clusters:
            with index._grouped_cache_lock:
                if len(index._grouped_cache) >= 64:
                    index._grouped_cache.clear()
                index._grouped_cache[cache_key] = (
                    tuple(dict(c) for c in base_clusters), truncated_clusters, final_guards,
                    {k: tuple(v) for k, v in moc_members.items()},
                    frozenset(admitted_set) if admitted_set is not None else None,
                    frozenset(readable_set) if readable_set is not None else None,
                    orphan_count, tuple(dict(e) for e in cluster_edges) if cluster_edges is not None else None,
                    tuple(all_pages),
                )
        if lookahead:
            result["after"] = json.dumps(list(page[-1][2]), ensure_ascii=True, separators=(",", ":"))
        return result, [x["ref"] for x in out]

    def _moc_cluster_edges(self, index, note_to_cids, admitted_set, readable_set):
        edge_weights = {}
        for p, src_cids in note_to_cids.items():
            if p not in admitted_set:
                continue
            for q in self._fast_outs_of(index, p, readable_set):
                if q not in admitted_set:
                    continue
                dst_cids = note_to_cids.get(q)
                if not dst_cids:
                    continue
                for pair in {(ca, cb) if ca < cb else (cb, ca) for ca in src_cids for cb in dst_cids if ca != cb}:
                    edge_weights[pair] = edge_weights.get(pair, 0) + 1
        ordered = sorted(edge_weights.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))[:MAX_CLUSTER_EDGES]
        return [{"from": a, "to": b, "weight": w} for (a, b), w in ordered]

    def _confirm_page(self, page, scope, f, budget):
        if not page:
            return []
        return list(self._get_confirm_pool().map(lambda entry: self.confirm(entry[0], scope, f, budget, expect=entry[1]), page))

    def list(self, r, scope, f):
        self.clear_cluster_guards()
        index = self._index()
        order = r.get("order", "title")
        if order not in LIST_ORDERS:
            raise ValueError("order")
        compartment = r.get("compartment_id")
        if compartment is not None and (not isinstance(compartment, str) or not 1 <= len(compartment) <= 128):
            raise ValueError("compartment")
        note_type = r.get("note_type")
        if note_type is not None and (not isinstance(note_type, str) or not 1 <= len(note_type) <= 64):
            raise ValueError("note_type")
        group = r.get("group") if "group" in r else None
        if "group" in r and (not isinstance(group, str) or group not in GROUPS):
            raise ValueError("group")
        has_connectivity = "connectivity" in r
        connectivity = r.get("connectivity") if has_connectivity else "all"
        if has_connectivity and (type(connectivity) is not str or connectivity not in CONNECTIVITIES):
            raise ValueError("connectivity")
        if group is not None and connectivity != "all":
            raise ValueError("connectivity")
        after = r.get("after")
        if after is not None:
            try:
                after = json.loads(after) if isinstance(after, str) and len(after) <= 2048 else None
            except ValueError:
                after = None
            if not (isinstance(after, list) and len(after) == 2 and all(isinstance(x, str) for x in after)):
                raise ValueError("cursor")
            after = tuple(after)
        if not index.k1 or (connectivity != "all" and not index.complete):
            raise NotAvailableYet()
        page, lookahead = [], False
        conn_summary = None
        with getattr(self.driver, "lookup_snapshot", contextlib.nullcontext)():
            reader_full = self.full_reader(scope)
            if group is not None:
                return self._grouped_list(index, scope, f, reader_full, group, order, compartment, note_type, after)

            if order == "path":
                entries = index.nodes_by_path
                keys = index._keys_path
            elif reader_full:
                entries = index.nodes_by_title_full
                keys = index._keys_title_full
            else:
                entries = index.nodes_by_title_masked
                keys = index._keys_title_masked
            start_idx = bisect.bisect_right(keys, after) if after is not None else 0

            get_cid, _get_project, _custom = self._make_compartment_lookup(scope, reader_full, f)
            if has_connectivity and index.complete:
                entry_cids = {}
                admitted_paths = set()
                for idx, entry in enumerate(entries):
                    if (idx & 255) == 255:
                        time.sleep(0)
                    cid = get_cid(entry)
                    if cid is not None:
                        entry_cids[entry.path] = cid
                        admitted_paths.add(entry.path)
                outs, ins = self.reader_links(index, admitted_paths.__contains__)
                total_cnt = notes_cnt = docs_cnt = standalone_cnt = unresolved_cnt = 0
                for idx in range(len(entries)):
                    if (idx & 255) == 255:
                        time.sleep(0)
                    entry = entries[idx]
                    cid = entry_cids.get(entry.path)
                    if cid is None or (compartment is not None and cid != compartment):
                        continue
                    if note_type is not None and entry.node.type != note_type:
                        continue
                    is_connected = bool(outs(entry.path) or ins(entry.path))
                    if connectivity == "unlinked" and is_connected:
                        continue
                    if connectivity == "linked" and not is_connected:
                        continue
                    total_cnt += 1
                    if entry.node_cat_is_doc or document_path(entry.path)[0]:
                        docs_cnt += 1
                    else:
                        notes_cnt += 1
                    if not is_connected:
                        if index.links_of.get(entry.path):
                            unresolved_cnt += 1
                        else:
                            standalone_cnt += 1
                    if idx >= start_idx:
                        if len(page) == PAGE:
                            lookahead = True
                        elif len(page) < PAGE:
                            page.append((entry.path, cid, keys[idx], entry.node.type))
                conn_summary = {
                    "totalCount": total_cnt,
                    "notesCount": notes_cnt,
                    "documentsCount": docs_cnt,
                    "graphPredicateVersion": "v3",
                }
                if connectivity == "unlinked":
                    conn_summary["reasonBreakdown"] = {
                        "standalone": standalone_cnt,
                        "unresolvedReferences": unresolved_cnt,
                        "unavailableTargets": 0,
                        "unlinkedImports": 0,
                    }
            else:
                for idx in range(start_idx, len(entries)):
                    if (idx & 255) == 255:
                        time.sleep(0)
                    entry = entries[idx]
                    if note_type is not None and entry.node.type != note_type:
                        continue
                    cid = get_cid(entry)
                    if cid is None or (compartment is not None and cid != compartment):
                        continue
                    if len(page) == PAGE:
                        lookahead = True
                        break
                    page.append((entry.path, cid, keys[idx], entry.node.type))
        confirm_input = [(p, cid, k) for p, cid, k, _nt in page]
        budget = _Budget(time.monotonic() + self.deadline_seconds)
        confirmed = self._confirm_page(confirm_input, scope, f, budget)
        out, partial = [], False
        for (path, _cid, _k, nt), got in zip(page, confirmed):
            if got is None:
                partial = True
                if conn_summary is not None:
                    conn_summary["totalCount"] = max(0, conn_summary["totalCount"] - 1)
                    if is_document_node(path, self.node_category(index.nodes[path])):
                        conn_summary["documentsCount"] = max(0, conn_summary["documentsCount"] - 1)
                    else:
                        conn_summary["notesCount"] = max(0, conn_summary["notesCount"] - 1)
                continue
            item = {**self.node_out(path, got, reader_full), "snippet": self.snippet_out(path, got, reader_full)}
            if has_connectivity:
                item["recordKind"] = "document" if is_document_node(path, got.get("category")) else "note"
                if isinstance(nt, str) and nt:
                    item["noteType"] = nt
            out.append(item)
        result = {"protocol_version": 2, "status": "list", "notes": out, "truncated": lookahead,
                  "retrieval": budget.retrieval(partial)}
        if conn_summary is not None:
            result.update(conn_summary)
        if lookahead:
            result["after"] = json.dumps(list(page[-1][2]), ensure_ascii=True, separators=(",", ":"))
        return result, [x["ref"] for x in out]

    # ---- edges (K1W) ----------------------------------------------------------------------------------------------
    def edges(self, r, scope, f):
        index = self._index()
        refs = r.get("refs")
        if not isinstance(refs, list) or not 1 <= len(refs) <= MAX_EDGE_REFS:
            raise ValueError("refs")
        paths = []
        for ref in refs:
            path = fabric.ref_path(ref)
            if path is None:
                raise ValueError("ref")
            if path not in paths:
                paths.append(path)
        # Not served until the index carries each note's complete wikilink list (K1W). The answer names only edges
        # between the held refs (at most MAX_EDGE_REFS, the access audit's bound).
        if not index.complete:
            raise NotAvailableYet()
        budget = _Budget(time.monotonic() + self.deadline_seconds)
        with getattr(self.driver, "lookup_snapshot", contextlib.nullcontext)():
            reader_full = self.full_reader(scope)
            get_cid, _get_project, _custom = self._make_compartment_lookup(scope, reader_full, f)
            cids = []
            for idx, path in enumerate(paths):
                if (idx & 255) == 255:
                    time.sleep(0)
                entry = index.entry_by_path.get(path)
                cids.append(get_cid(entry) if entry is not None else None)
        held, partial = [], False
        for path, cid in zip(paths, cids):
            if cid is None:
                continue
            if self.confirm(path, scope, f, budget, expect=cid) is None:
                partial = True
                continue
            held.append(path)
        held_set = set(held)
        with getattr(self.driver, "lookup_snapshot", contextlib.nullcontext)():
            outs_of, _ins = self.reader_links(index, self._admitted(index, scope, reader_full, f, {}))
            out = [{"from": fabric.note_ref(a), "to": fabric.note_ref(b)} for a in held for b in outs_of(a) if b in held_set]
        result = {"protocol_version": 2, "status": "edges", "edges": out, "retrieval": budget.retrieval(partial)}
        return result, [fabric.note_ref(p) for p in held]

_DEFAULT_VN_CATEGORY = VaultNotes.category
_DEFAULT_VN_NODE_CATEGORY = VaultNotes.node_category
_DEFAULT_VN_INDEX_COMPARTMENT = VaultNotes.index_compartment
_DEFAULT_VN_PROJECT = VaultNotes._project
_DEFAULT_VN_MOC_LABEL = VaultNotes._moc_label
