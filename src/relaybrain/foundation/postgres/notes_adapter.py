"""Native PostgreSQL notes adapter for /knowledge/notes/{links,backlinks,list,edges} (E1120).

Serves native notes stored in PostgreSQL (rb_publication.heads + rb_notes.notes + rb_notes.links +
rb_authority.compartments + rb_documents.documents) with zero Knowledge Fabric or filesystem dependency.

In capability mode (chain is not None), every read executes exclusively through the bounded SECURITY DEFINER
SQL functions added in migration 0029_native_notes_and_stats.sql, bound to (deployment, chain) in
rb_access.native_logins. Direct mode (chain is None) runs equivalent SQL for non-capability tests.
"""
import datetime
import json
import re
import uuid

from ...control import StoreUnavailable
from ...drivers import vault_notes as vn
from ...security import fence
from . import access_encoding as enc
from . import owner_only

_DOC_OR_NOTE_REF = re.compile(r"^(?:note|doc)/[0-9a-f]{32}$")
_NOTE_REF = re.compile(r"^note/[0-9a-f]{32}$")
_LINKS_CURSOR = re.compile(r"^t:(rb:link/[0-9a-f]{32})$")
_BACKLINKS_CURSOR = re.compile(r"^r:(note/[0-9a-f]{32})$")
_NOTE_TYPE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAFE_LIST_CURSOR_MAX = 1024
# Owner-only (E1439 (1)): a page whose rows are hidden is refilled from the next raw page, at most this many times;
# then the read fails closed (StoreUnavailable) rather than answer with a cursor that names a hidden object.
_OWNER_ONLY_REFILLS = 32
_CONNECTIVITIES = ("all", "unlinked", "linked")

_HEAD_CAP_SQL = (
    "SELECT ref,title,kind,category,compartment_id,compartment_label,compartment_kind,note_type,publication_version"
    " FROM rb_notes.native_note_head(%s,%s,%s,%s,%s,%s)"
)
_LINKS_CAP_SQL = (
    "SELECT ref,title,kind,category,compartment_id,compartment_label,compartment_kind,token,anchor_text"
    " FROM rb_notes.native_links(%s,%s,%s,%s,%s,%s,%s,%s)"
)
_BACKLINKS_CAP_SQL = (
    "SELECT ref,title,kind,category,compartment_id,compartment_label,compartment_kind"
    " FROM rb_notes.native_backlinks(%s,%s,%s,%s,%s,%s,%s,%s)"
)
_EDGES_CAP_SQL = "SELECT from_ref,to_ref FROM rb_notes.native_edges(%s,%s,%s,%s,%s,%s)"
_LIST_CAP_SQL = (
    "SELECT ref,title,kind,category,compartment_id,compartment_label,compartment_kind,note_type,sort_key"
    " FROM rb_notes.native_list(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
)
_LIST_CONN_CAP_SQL = (
    "SELECT row_kind,ref,title,kind,category,compartment_id,compartment_label,compartment_kind,"
    "note_type,sort_key,created_at,total_count,notes_count,documents_count,"
    "reason_standalone,reason_unresolved,reason_unavailable,reason_imports"
    " FROM rb_notes.native_list_connectivity(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
)
_CLUSTERS_CAP_SQL = (
    "SELECT cluster_id,kind,label,category,compartment_id,note_count,document_count,moc_count"
    " FROM rb_notes.native_list_clusters(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
)
_CLUSTERS_PAGED_CAP_SQL = (
    "SELECT cluster_id,kind,label,category,compartment_id,note_count,document_count,moc_count,total_clusters"
    " FROM rb_notes.native_list_clusters_paged(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
)
_CLUSTER_ORDERS = ("count_desc", "label_asc")
_CLUSTER_KIND_MAP = {
    "all": None,
    "shared": "base",
    "base": "base",
    "project": "project",
    "group": "group",
    "personal": "personal",
    "repository": "repository",
}
_GALAXY_CAP_SQL = (
    "SELECT orphan_count,from_cluster,to_cluster,weight"
    " FROM rb_notes.native_list_galaxy(%s,%s,%s,%s,%s,%s,%s,%s,%s)"
)

_READABLE_PRED = """h.deployment_id=%(deployment)s AND NOT h.tombstoned AND c.state='active'
 AND h.compartment_id=ANY(%(compartments)s::uuid[])
 AND h.kind=ANY(%(kinds)s::text[])
 AND (%(categories)s::text[] IS NULL OR h.category=ANY(%(categories)s::text[]))
 AND (
  (starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
  OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned
      AND NOT d.review_paused AND NOT d.erased AND d.compartment_id=h.compartment_id
      AND NOT rb_documents.erasure_open(d.deployment_id, d.ref))
 )"""

_HEAD_DIRECT_SQL = (
    "SELECT h.ref,h.title,h.kind,h.category,h.compartment_id,c.label AS compartment_label,"
    " c.kind AS compartment_kind,n.note_type,h.publication_version"
    " FROM rb_publication.heads h"
    " JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id"
    " LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned"
    " LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref"
    " WHERE h.ref=%(start)s AND " + _READABLE_PRED
)

_LINKS_DIRECT_SQL = (
    "WITH dedup AS ("
    " SELECT DISTINCT ON (h.ref) h.ref,h.title,h.kind,h.category,h.compartment_id,"
    "  c.label AS compartment_label,c.kind AS compartment_kind,l.token,l.anchor_text"
    " FROM rb_publication.heads f"
    " JOIN rb_notes.links l ON l.deployment_id=f.deployment_id AND l.from_ref=f.ref AND l.from_version=f.publication_version"
    " JOIN rb_publication.heads h ON h.deployment_id=l.deployment_id AND h.ref=l.target"
    " JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id"
    " JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned"
    " WHERE f.deployment_id=%(deployment)s AND f.ref=%(start)s AND NOT f.tombstoned"
    "  AND l.link_kind='note' AND l.target<>%(start)s AND NOT h.tombstoned AND c.state='active'"
    "  AND h.compartment_id=ANY(%(compartments)s::uuid[]) AND h.kind=ANY(%(kinds)s::text[])"
    "  AND (%(categories)s::text[] IS NULL OR h.category=ANY(%(categories)s::text[]))"
    " ORDER BY h.ref, l.token COLLATE \"C\" ASC"
    ") SELECT ref,title,kind,category,compartment_id,compartment_label,compartment_kind,token,anchor_text"
    " FROM dedup WHERE %(after)s::text IS NULL OR token COLLATE \"C\" > %(after)s::text COLLATE \"C\""
    " ORDER BY token COLLATE \"C\" ASC LIMIT %(limit)s"
)

_BACKLINKS_DIRECT_SQL = (
    "WITH matched AS (SELECT DISTINCT h.ref,h.title,h.kind,h.category,h.compartment_id,"
    " c.label AS compartment_label,c.kind AS compartment_kind"
    " FROM rb_notes.links l"
    " JOIN rb_publication.heads h ON h.deployment_id=l.deployment_id AND h.ref=l.from_ref AND h.publication_version=l.from_version"
    " JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id"
    " JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned"
    " WHERE l.deployment_id=%(deployment)s AND l.link_kind='note' AND l.target=%(start)s AND l.from_ref<>%(start)s"
    "  AND NOT h.tombstoned AND c.state='active'"
    "  AND h.compartment_id=ANY(%(compartments)s::uuid[]) AND h.kind=ANY(%(kinds)s::text[])"
    "  AND (%(categories)s::text[] IS NULL OR h.category=ANY(%(categories)s::text[]))"
    "  AND (%(after)s::text IS NULL OR h.ref COLLATE \"C\" > %(after)s::text COLLATE \"C\"))"
    " SELECT ref,title,kind,category,compartment_id,compartment_label,compartment_kind FROM matched"
    " ORDER BY ref COLLATE \"C\" ASC LIMIT %(limit)s"
)

_EDGES_DIRECT_SQL = (
    "WITH visible AS ("
    " SELECT h.ref,h.publication_version FROM rb_publication.heads h"
    " JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id"
    " JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned"
    " WHERE h.deployment_id=%(deployment)s AND h.ref=ANY(%(refs)s::text[])"
    "  AND NOT h.tombstoned AND c.state='active'"
    "  AND h.compartment_id=ANY(%(compartments)s::uuid[]) AND h.kind=ANY(%(kinds)s::text[])"
    "  AND (%(categories)s::text[] IS NULL OR h.category=ANY(%(categories)s::text[]))"
    "), dedup AS (SELECT DISTINCT l.from_ref, l.target AS to_ref FROM visible vf"
    " JOIN rb_notes.links l ON l.deployment_id=%(deployment)s AND l.from_ref=vf.ref AND l.from_version=vf.publication_version"
    " JOIN visible vt ON vt.ref=l.target"
    " WHERE l.link_kind='note' AND l.from_ref<>l.target) SELECT from_ref,to_ref FROM dedup ORDER BY from_ref COLLATE \"C\", to_ref COLLATE \"C\""
)


def _uuid_str(value, what):
    if type(value) is not str:
        raise ValueError(what)
    try:
        parsed = str(uuid.UUID(value))
    except ValueError:
        raise ValueError(what) from None
    if parsed != value.lower():
        raise ValueError(what)
    return parsed


def _iso_utc(ts):
    if ts is None:
        return None
    if isinstance(ts, str):
        return ts
    if isinstance(ts, datetime.datetime):
        dt = ts if ts.tzinfo is not None else ts.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return None


def _node_out(row, *, include_connectivity_meta=False):
    cid = str(row["compartment_id"])
    raw_lbl = row["compartment_label"] if row.get("compartment_label") is not None else cid
    out = {
        "ref": row["ref"],
        "title": fence((row["title"] or row["ref"])[:400]),
        "contentKind": row["kind"],
        "category": row["category"],
        "compartment": {"id": cid, "label": str(raw_lbl)[:128]},
    }
    if include_connectivity_meta:
        out["recordKind"] = "document" if str(row["ref"]).startswith("doc/") else "note"
        nt = row.get("note_type")
        if isinstance(nt, str) and nt:
            out["noteType"] = nt
        created = _iso_utc(row.get("created_at"))
        if created is not None:
            out["createdAt"] = created
    return out


def _scope_compartments(scope):
    cids = sorted({str(c) for c in getattr(scope, "compartment_ids", ())})
    if len(cids) > 1024:
        raise StoreUnavailable("scope bound")
    return cids


class NativePgNotes:
    """Native PostgreSQL note graph reader bound to one deployment (and optional custody chain)."""

    def __init__(self, deployment, pool, *, chain=None, deadline_seconds=6.0):
        self.deployment = enc.uuid(deployment)
        self.pool = pool
        self.chain = None if chain is None else enc.uuid(chain)
        self.deadline_seconds = float(deadline_seconds)

    def clear_cluster_guards(self):
        return None

    def cluster_guards(self):
        return None

    def _run(self, fn):
        from psycopg.rows import dict_row
        try:
            ctx = self.pool() if callable(self.pool) else self.pool.connection(timeout=min(2.0, self.deadline_seconds))
            with ctx as conn:
                ms = max(250, min(5000, int(self.deadline_seconds * 1000)))
                with conn.transaction():
                    with conn.cursor(row_factory=dict_row) as cur:
                        cur.execute("SELECT set_config('statement_timeout',%s,true)", (str(ms),))
                        cur.execute("SELECT set_config('lock_timeout',%s,true)", (str(min(1000, ms)),))
                        return fn(cur)
        except vn.Refused:
            raise
        except ValueError:
            raise
        except TimeoutError:
            raise
        except Exception as exc:
            raise StoreUnavailable("native notes query failed") from exc

    def _head(self, conn, start_ref, comp_id, cids, kinds, categories, owned):
        if self.chain is not None:
            row = conn.execute(
                _HEAD_CAP_SQL, (self.deployment, self.chain, start_ref, cids, kinds, categories)
            ).fetchone()
        else:
            row = conn.execute(
                _HEAD_DIRECT_SQL,
                {"deployment": self.deployment, "start": start_ref, "compartments": cids, "kinds": kinds, "categories": categories},
            ).fetchone()
        if row is None or str(row["compartment_id"]) != comp_id:
            raise vn.Refused()
        # E1439 (1): an imported private object answers exactly like an unknown one.
        if owner_only.hidden_refs(conn, self.deployment, self.chain, ((row["ref"], row["compartment_id"]),), owned):
            raise vn.Refused()
        return row

    def _visible_page(self, conn, fetch, advance, owned):
        """Up to vn.PAGE + 1 rows the caller may read, in the store's order: rows of imported private objects it may
        not read (owner_only.hidden_refs) are dropped and the page is refilled from the next raw page, so neither the
        rows nor the cursor (taken from the last row kept) ever name a hidden object."""
        out = []
        after = None
        for _ in range(_OWNER_ONLY_REFILLS):
            rows = fetch(after)
            hidden = owner_only.hidden_refs(
                conn, self.deployment, self.chain, ((x["ref"], x["compartment_id"]) for x in rows), owned)
            out.extend(x for x in rows if x["ref"] not in hidden)
            if len(out) > vn.PAGE or len(rows) <= vn.PAGE:
                return out[:vn.PAGE + 1]
            after = advance(rows[-1])
        raise StoreUnavailable("owner-only page bound")

    def links(self, r, scope, f):
        ref = r.get("ref")
        comp = _uuid_str(r.get("compartment_id"), "compartment_id")
        if type(ref) is not str or _DOC_OR_NOTE_REF.fullmatch(ref) is None:
            raise vn.Refused()
        after_tok = None
        if r.get("after") is not None:
            after = r.get("after")
            m = _LINKS_CURSOR.fullmatch(after) if type(after) is str else None
            if m is None:
                raise ValueError("cursor")
            after_tok = m.group(1)
        cids = _scope_compartments(scope)
        if comp not in cids:
            raise vn.Refused()
        kinds = list(f["kinds"])
        categories = f.get("categories")

        owned = owner_only.owned_of(scope)

        def _work(conn):
            head = self._head(conn, ref, comp, cids, kinds, categories, owned)

            def fetch(after):
                after = after_tok if after is None else after
                if self.chain is not None:
                    return conn.execute(
                        _LINKS_CAP_SQL,
                        (self.deployment, self.chain, ref, cids, kinds, categories, after, vn.PAGE + 1),
                    ).fetchall()
                return conn.execute(
                    _LINKS_DIRECT_SQL,
                    {"deployment": self.deployment, "start": ref, "compartments": cids, "kinds": kinds,
                     "categories": categories, "after": after, "limit": vn.PAGE + 1},
                ).fetchall()
            return head, self._visible_page(conn, fetch, lambda x: x["token"], owned)

        head, rows = self._run(_work)
        truncated = len(rows) > vn.PAGE
        page = rows[:vn.PAGE]
        out = []
        for row in page:
            entry = _node_out(row)
            anchor = row.get("anchor_text")
            if isinstance(anchor, str) and anchor:
                entry["raw"] = anchor[:1024]
            out.append(entry)
        result = {
            "protocol_version": 2,
            "status": "links",
            "start": _node_out(head),
            "links": out,
            "truncated": truncated,
            "retrieval": {"status": "complete", "reasons": []},
        }
        if truncated and page:
            result["after"] = "t:" + page[-1]["token"]
        return result, [head["ref"]] + [x["ref"] for x in out]

    def backlinks(self, r, scope, f):
        ref = r.get("ref")
        comp = _uuid_str(r.get("compartment_id"), "compartment_id")
        if type(ref) is not str or _DOC_OR_NOTE_REF.fullmatch(ref) is None:
            raise vn.Refused()
        after_ref = None
        if r.get("after") is not None:
            after = r.get("after")
            m = _BACKLINKS_CURSOR.fullmatch(after) if type(after) is str else None
            if m is None:
                raise ValueError("cursor")
            after_ref = m.group(1)
        cids = _scope_compartments(scope)
        if comp not in cids:
            raise vn.Refused()
        kinds = list(f["kinds"])
        categories = f.get("categories")

        owned = owner_only.owned_of(scope)

        def _work(conn):
            head = self._head(conn, ref, comp, cids, kinds, categories, owned)

            def fetch(after):
                after = after_ref if after is None else after
                if self.chain is not None:
                    return conn.execute(
                        _BACKLINKS_CAP_SQL,
                        (self.deployment, self.chain, ref, cids, kinds, categories, after, vn.PAGE + 1),
                    ).fetchall()
                return conn.execute(
                    _BACKLINKS_DIRECT_SQL,
                    {"deployment": self.deployment, "start": ref, "compartments": cids, "kinds": kinds,
                     "categories": categories, "after": after, "limit": vn.PAGE + 1},
                ).fetchall()
            return head, self._visible_page(conn, fetch, lambda x: x["ref"], owned)

        head, rows = self._run(_work)
        truncated = len(rows) > vn.PAGE
        page = rows[:vn.PAGE]
        out = [_node_out(row) for row in page]
        result = {
            "protocol_version": 2,
            "status": "backlinks",
            "start": _node_out(head),
            "backlinks": out,
            "truncated": truncated,
            "retrieval": {"status": "complete", "reasons": []},
        }
        if truncated and page:
            result["after"] = "r:" + page[-1]["ref"]
        return result, [head["ref"]] + [x["ref"] for x in out]

    def edges(self, r, scope, f):
        refs_in = r.get("refs")
        if not isinstance(refs_in, list) or not 1 <= len(refs_in) <= vn.MAX_EDGE_REFS:
            raise ValueError("refs")
        refs = []
        seen = set()
        for item in refs_in:
            if type(item) is not str or _DOC_OR_NOTE_REF.fullmatch(item) is None:
                raise ValueError("refs")
            if item not in seen:
                seen.add(item)
                refs.append(item)
        cids = _scope_compartments(scope)
        if not cids:
            return {"protocol_version": 2, "status": "edges", "edges": [], "retrieval": {"status": "complete", "reasons": []}}, refs
        kinds = list(f["kinds"])
        categories = f.get("categories")

        owned = owner_only.owned_of(scope)

        def _work(conn):
            if self.chain is not None:
                rows = conn.execute(_EDGES_CAP_SQL, (self.deployment, self.chain, refs, cids, kinds, categories)).fetchall()
            else:
                rows = conn.execute(
                    _EDGES_DIRECT_SQL,
                    {"deployment": self.deployment, "refs": refs, "compartments": cids, "kinds": kinds,
                     "categories": categories},
                ).fetchall()
            # E1439 (1): no edge touches an imported private object the caller may not read.
            ends = {x["from_ref"] for x in rows} | {x["to_ref"] for x in rows}
            hidden = owner_only.hidden_refs(conn, self.deployment, self.chain, ((x, None) for x in ends), owned)
            return [x for x in rows if x["from_ref"] not in hidden and x["to_ref"] not in hidden]

        rows = self._run(_work)
        out = [{"from": row["from_ref"], "to": row["to_ref"]} for row in rows if row["from_ref"] != row["to_ref"]]
        return {"protocol_version": 2, "status": "edges", "edges": out, "retrieval": {"status": "complete", "reasons": []}}, refs

    def list(self, r, scope, f):
        comp_filter = None
        if r.get("compartment_id") is not None:
            comp_filter = _uuid_str(r.get("compartment_id"), "compartment_id")
        note_type = r.get("note_type")
        if note_type is not None and (type(note_type) is not str or _NOTE_TYPE.fullmatch(note_type) is None):
            raise ValueError("note_type")
        group = r.get("group")
        if group is not None and group not in vn.GROUPS:
            raise ValueError("group")
        has_connectivity = "connectivity" in r
        connectivity = r.get("connectivity") if has_connectivity else "all"
        if has_connectivity and (type(connectivity) is not str or connectivity not in _CONNECTIVITIES):
            raise ValueError("connectivity")
        if group is not None and connectivity != "all":
            raise ValueError("connectivity")
        order = r.get("order", "title")
        if order not in vn.LIST_ORDERS:
            raise ValueError("order")
        clusters_only = r.get("clustersOnly", False)
        if type(clusters_only) is not bool:
            raise ValueError("clustersOnly")
        cluster_order = r.get("clusterOrder")
        if cluster_order is not None and (type(cluster_order) is not str or cluster_order not in _CLUSTER_ORDERS):
            raise ValueError("clusterOrder")
        cluster_kind_raw = r.get("clusterKind")
        cluster_kind_sql = None
        if cluster_kind_raw is not None:
            if type(cluster_kind_raw) is not str or cluster_kind_raw not in _CLUSTER_KIND_MAP:
                raise ValueError("clusterKind")
            cluster_kind_sql = _CLUSTER_KIND_MAP[cluster_kind_raw]
        cluster_query = r.get("clusterQuery")
        if cluster_query is not None:
            if type(cluster_query) is not str or len(cluster_query) > 128 or vn._CTRL_RE.search(cluster_query):
                raise ValueError("clusterQuery")
            cluster_query = cluster_query.strip() or None
        after_c_cnt = after_c_lbl = after_c_id = None
        if r.get("clusterAfter") is not None:
            raw_ca = r.get("clusterAfter")
            if type(raw_ca) is not str or not raw_ca.startswith("c:") or len(raw_ca) > 512 or vn._CTRL_RE.search(raw_ca):
                raise ValueError("clusterAfter")
            try:
                ca_parsed = json.loads(raw_ca[2:])
            except ValueError:
                raise ValueError("clusterAfter") from None
            if (not isinstance(ca_parsed, list) or len(ca_parsed) != 3
                    or type(ca_parsed[0]) is not int or ca_parsed[0] < 0
                    or type(ca_parsed[1]) is not str or len(ca_parsed[1]) > 200
                    or type(ca_parsed[2]) is not str or not 1 <= len(ca_parsed[2]) <= 200):
                raise ValueError("clusterAfter")
            after_c_cnt, after_c_lbl, after_c_id = ca_parsed[0], ca_parsed[1], ca_parsed[2]
        use_paged_clusters = (
            clusters_only
            or cluster_order is not None
            or cluster_kind_raw is not None
            or cluster_query is not None
            or after_c_id is not None
        )
        if use_paged_clusters and group is None:
            raise ValueError("clusters")
        effective_cluster_order = cluster_order or "count_desc"
        after_key = after_ref = None
        if r.get("after") is not None:
            raw_after = r.get("after")
            if type(raw_after) is not str or not raw_after.startswith("k:") or len(raw_after) > _SAFE_LIST_CURSOR_MAX:
                raise ValueError("cursor")
            try:
                parsed = json.loads(raw_after[2:])
            except ValueError:
                raise ValueError("cursor") from None
            if (not isinstance(parsed, list) or len(parsed) != 2
                    or type(parsed[0]) is not str or type(parsed[1]) is not str
                    or _DOC_OR_NOTE_REF.fullmatch(parsed[1]) is None):
                raise ValueError("cursor")
            after_key, after_ref = parsed[0], parsed[1]

        cids = _scope_compartments(scope)
        if not cids or (comp_filter is not None and comp_filter not in cids):
            empty = {"protocol_version": 2, "status": "list", "notes": [], "truncated": False,
                     "retrieval": {"status": "complete", "reasons": []}}
            if group is not None:
                empty.update({"clusters": [], "truncatedClusters": False, "orphanCount": 0, "clusterEdges": []})
                if use_paged_clusters:
                    empty["totalClusters"] = 0
            elif has_connectivity:
                empty.update({"totalCount": 0, "notesCount": 0, "documentsCount": 0, "graphPredicateVersion": "v3"})
                if connectivity == "unlinked":
                    empty["reasonBreakdown"] = {
                        "standalone": 0, "unresolvedReferences": 0, "unavailableTargets": 0, "unlinkedImports": 0,
                    }
            return empty, []
        kinds = list(f["kinds"])
        categories = f.get("categories")
        owned = owner_only.owned_of(scope)

        def _work(conn):
            conn_meta = None
            if has_connectivity and group is None:
                hidden = owner_only.hidden_compartments(conn, self.deployment, self.chain, cids, owned)
                eff_cids = [c for c in cids if c not in hidden]
                if not eff_cids or (comp_filter is not None and comp_filter not in eff_cids):
                    return [], (), (), {
                        "totalCount": 0, "notesCount": 0, "documentsCount": 0, "graphPredicateVersion": "v3",
                        "reasonBreakdown": {"standalone": 0, "unresolvedReferences": 0, "unavailableTargets": 0, "unlinkedImports": 0},
                    }
                if self.chain is not None:
                    fetched = conn.execute(
                        _LIST_CONN_CAP_SQL,
                        (self.deployment, self.chain, eff_cids, kinds, categories, comp_filter, note_type,
                         order, connectivity, after_key, after_ref, vn.PAGE + 1),
                    ).fetchall()
                else:
                    sort_expr = "CASE WHEN %(order)s='path' THEN r.ref ELSE lower(r.title) END"
                    direct_conn_sql = (
                        "WITH readable AS ("
                        " SELECT h.ref,h.title,h.kind,h.category,h.compartment_id,c.label AS compartment_label,"
                        "  c.kind AS compartment_kind,"
                        "  COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS note_type,"
                        "  h.publication_version,COALESCE(n.created_at,d.created_at) AS created_at,"
                        "  COALESCE(n.captured_by,d.captured_by) AS captured_by"
                        " FROM rb_publication.heads h"
                        " JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id"
                        " LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned"
                        " LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref"
                        " WHERE " + _READABLE_PRED +
                        "), edges_readable AS ("
                        " SELECT DISTINCT l.from_ref, l.target AS to_ref"
                        " FROM readable rf"
                        " JOIN rb_notes.links l ON l.deployment_id=%(deployment)s AND l.from_ref=rf.ref AND l.from_version=rf.publication_version"
                        " JOIN readable rt ON rt.ref=l.target"
                        " WHERE l.link_kind='note' AND l.from_ref<>l.target"
                        "), connected AS ("
                        " SELECT from_ref AS ref FROM edges_readable UNION SELECT to_ref AS ref FROM edges_readable"
                        "), classified AS ("
                        f" SELECT r.ref,r.title,r.kind,r.category,r.compartment_id,r.compartment_label,r.compartment_kind,r.note_type,{sort_expr} AS sort_key,r.created_at,"
                        "  (co.ref IS NOT NULL) AS is_connected,"
                        "  CASE WHEN co.ref IS NOT NULL THEN 'connected'"
                        "   WHEN COALESCE(r.captured_by,'') ILIKE '%%import%%' THEN 'import'"
                        "   WHEN EXISTS(SELECT 1 FROM rb_notes.links l WHERE l.deployment_id=%(deployment)s AND l.from_ref=r.ref AND l.from_version=r.publication_version AND l.link_kind='note') THEN 'unresolved'"
                        "   ELSE 'standalone' END AS unlinked_reason"
                        " FROM readable r LEFT JOIN connected co ON co.ref=r.ref"
                        "), matching AS ("
                        " SELECT cl.* FROM classified cl"
                        " WHERE (%(comp_filter)s::uuid IS NULL OR cl.compartment_id=%(comp_filter)s::uuid)"
                        "  AND (%(note_type)s::text IS NULL OR cl.note_type=%(note_type)s::text)"
                        "  AND (%(connectivity)s='all' OR (%(connectivity)s='unlinked' AND NOT cl.is_connected) OR (%(connectivity)s='linked' AND cl.is_connected))"
                        "), summary_row AS ("
                        " SELECT 'summary'::text AS row_kind,NULL::text AS ref,NULL::text AS title,NULL::text AS kind,NULL::text AS category,"
                        "  NULL::uuid AS compartment_id,NULL::text AS compartment_label,NULL::text AS compartment_kind,"
                        "  NULL::text AS note_type,NULL::text AS sort_key,NULL::timestamptz AS created_at,"
                        "  LEAST(count(*)::integer,1000000) AS total_count,"
                        "  LEAST(count(*) FILTER (WHERE starts_with(m.ref,'note/'))::integer,1000000) AS notes_count,"
                        "  LEAST(count(*) FILTER (WHERE starts_with(m.ref,'doc/'))::integer,1000000) AS documents_count,"
                        "  LEAST(count(*) FILTER (WHERE m.unlinked_reason='standalone')::integer,1000000) AS reason_standalone,"
                        "  LEAST(count(*) FILTER (WHERE m.unlinked_reason='unresolved')::integer,1000000) AS reason_unresolved,"
                        "  0::integer AS reason_unavailable,"
                        "  LEAST(count(*) FILTER (WHERE m.unlinked_reason='import')::integer,1000000) AS reason_imports"
                        " FROM matching m"
                        "), item_rows AS ("
                        " SELECT 'item'::text AS row_kind,m.ref,m.title,m.kind,m.category,m.compartment_id,m.compartment_label,"
                        "  m.compartment_kind,m.note_type,m.sort_key,m.created_at,"
                        "  NULL::integer AS total_count,NULL::integer AS notes_count,NULL::integer AS documents_count,"
                        "  NULL::integer AS reason_standalone,NULL::integer AS reason_unresolved,"
                        "  NULL::integer AS reason_unavailable,NULL::integer AS reason_imports"
                        " FROM matching m"
                        " WHERE %(after_ref)s::text IS NULL OR m.sort_key COLLATE \"C\" > %(after_key)s::text COLLATE \"C\""
                        "  OR (m.sort_key COLLATE \"C\" = %(after_key)s::text COLLATE \"C\" AND m.ref COLLATE \"C\" > %(after_ref)s::text COLLATE \"C\")"
                        " ORDER BY m.sort_key COLLATE \"C\" ASC, m.ref COLLATE \"C\" ASC LIMIT %(limit)s"
                        ") SELECT * FROM summary_row UNION ALL SELECT * FROM item_rows"
                    )
                    fetched = conn.execute(
                        direct_conn_sql,
                        {"deployment": self.deployment, "compartments": eff_cids, "kinds": kinds, "categories": categories,
                         "comp_filter": comp_filter, "note_type": note_type, "order": order,
                         "connectivity": connectivity, "after_key": after_key, "after_ref": after_ref, "limit": vn.PAGE + 1},
                    ).fetchall()
                summary = next((row for row in fetched if row["row_kind"] == "summary"), None)
                item_rows = [row for row in fetched if row["row_kind"] == "item"]
                conn_meta = {
                    "totalCount": int(summary["total_count"] or 0) if summary else 0,
                    "notesCount": int(summary["notes_count"] or 0) if summary else 0,
                    "documentsCount": int(summary["documents_count"] or 0) if summary else 0,
                    "graphPredicateVersion": "v3",
                    "reasonBreakdown": {
                        "standalone": int(summary["reason_standalone"] or 0) if summary else 0,
                        "unresolvedReferences": int(summary["reason_unresolved"] or 0) if summary else 0,
                        "unavailableTargets": int(summary["reason_unavailable"] or 0) if summary else 0,
                        "unlinkedImports": int(summary["reason_imports"] or 0) if summary else 0,
                    },
                }
                return item_rows, (), (), conn_meta
            if self.chain is not None:
                if clusters_only:
                    rows = []
                else:
                    def fetch(after):
                        key, last = (after_key, after_ref) if after is None else after
                        return conn.execute(
                            _LIST_CAP_SQL,
                            (self.deployment, self.chain, cids, kinds, categories, comp_filter, note_type,
                             order, key, last, vn.PAGE + 1),
                        ).fetchall()
                    rows = self._visible_page(conn, fetch, lambda x: (x["sort_key"], x["ref"]), owned)
                clusters = galaxy = ()
                if group is not None:
                    # E1439 (1): the aggregates count no compartment holding an imported private object the caller
                    # may not read (fail closed: such a compartment's native notes drop out of them too).
                    hidden = owner_only.hidden_compartments(conn, self.deployment, self.chain, cids, owned)
                    agg = [c for c in cids if c not in hidden]
                    if agg:
                        if use_paged_clusters:
                            clusters = conn.execute(
                                _CLUSTERS_PAGED_CAP_SQL,
                                (self.deployment, self.chain, agg, kinds, categories, comp_filter, note_type,
                                 group, order, effective_cluster_order, cluster_kind_sql, cluster_query,
                                 after_c_cnt, after_c_lbl, after_c_id, vn.MAX_CLUSTERS + 1),
                            ).fetchall()
                        else:
                            clusters = conn.execute(
                                _CLUSTERS_CAP_SQL,
                                (self.deployment, self.chain, agg, kinds, categories, comp_filter, note_type,
                                 group, order, vn.MAX_CLUSTERS + 1),
                            ).fetchall()
                        kept_ids = [c["cluster_id"] for c in clusters[:vn.MAX_CLUSTERS]]
                        galaxy = conn.execute(
                            _GALAXY_CAP_SQL,
                            (self.deployment, self.chain, agg, kinds, categories, comp_filter, note_type,
                             group, kept_ids),
                        ).fetchall()
                return rows, clusters, galaxy, conn_meta
            # Direct mode fallback for unit/fixture tests with chain=None:
            note_filter_sql = " AND (%(note_type)s::text IS NULL OR COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END)=%(note_type)s::text)"
            sort_expr = "CASE WHEN %(order)s='path' THEN h.ref ELSE lower(h.title) END"
            list_sql = (
                "WITH readable AS ("
                " SELECT h.ref,h.title,h.kind,h.category,h.compartment_id,c.label AS compartment_label,"
                "  c.kind AS compartment_kind,COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS note_type,"
                f" {sort_expr} AS sort_key"
                " FROM rb_publication.heads h"
                " JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id"
                " LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned"
                " LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref"
                " WHERE (%(comp_filter)s::uuid IS NULL OR h.compartment_id=%(comp_filter)s::uuid) AND " + _READABLE_PRED + note_filter_sql +
                ") SELECT ref,title,kind,category,compartment_id,compartment_label,compartment_kind,note_type,sort_key FROM readable"
                " WHERE (%(after_ref)s::text IS NULL OR sort_key COLLATE \"C\" > %(after_key)s::text COLLATE \"C\""
                "  OR (sort_key COLLATE \"C\" = %(after_key)s::text COLLATE \"C\" AND ref COLLATE \"C\" > %(after_ref)s::text COLLATE \"C\"))"
                " ORDER BY sort_key COLLATE \"C\" ASC, ref COLLATE \"C\" ASC LIMIT %(limit)s"
            )
            def fetch(after):
                key, last = (after_key, after_ref) if after is None else after
                params = {"deployment": self.deployment, "compartments": cids, "kinds": kinds,
                          "categories": categories, "comp_filter": comp_filter, "note_type": note_type,
                          "order": order, "after_key": key, "after_ref": last, "limit": vn.PAGE + 1}
                return conn.execute(list_sql, params).fetchall()
            rows = self._visible_page(conn, fetch, lambda x: (x["sort_key"], x["ref"]), owned)
            return rows, (), (), None

        rows, cluster_rows, galaxy_rows, conn_meta = self._run(_work)
        truncated = len(rows) > vn.PAGE
        page = rows[:vn.PAGE]
        out = [_node_out(row, include_connectivity_meta=has_connectivity) for row in page]
        result = {
            "protocol_version": 2,
            "status": "list",
            "notes": out,
            "truncated": truncated,
            "retrieval": {"status": "complete", "reasons": []},
        }
        if conn_meta is not None:
            result["totalCount"] = conn_meta["totalCount"]
            result["notesCount"] = conn_meta["notesCount"]
            result["documentsCount"] = conn_meta["documentsCount"]
            result["graphPredicateVersion"] = conn_meta["graphPredicateVersion"]
            if connectivity == "unlinked":
                result["reasonBreakdown"] = conn_meta["reasonBreakdown"]
        if group is not None:
            truncated_clusters = len(cluster_rows) > vn.MAX_CLUSTERS
            kept_clusters = []
            for crow in cluster_rows[:vn.MAX_CLUSTERS]:
                kept_clusters.append({
                    "clusterId": crow["cluster_id"],
                    "kind": crow["kind"],
                    "label": str(crow["label"])[:vn.MAX_CLUSTER_LABEL],
                    "category": crow["category"],
                    "compartment": str(crow["compartment_id"]) if crow["compartment_id"] is not None else None,
                    "noteCount": int(crow["note_count"]),
                    "documentCount": int(crow["document_count"]),
                    "mocCount": int(crow["moc_count"]),
                })
            kept_set = {c["clusterId"] for c in kept_clusters}
            orphan_count = 0
            cluster_edges = []
            for grow in galaxy_rows:
                if grow["orphan_count"] is not None:
                    orphan_count = min(vn.MAX_CLUSTER_COUNT, max(0, int(grow["orphan_count"])))
                elif grow["from_cluster"] and grow["to_cluster"]:
                    src, dst = grow["from_cluster"], grow["to_cluster"]
                    if src < dst and src in kept_set and dst in kept_set:
                        cluster_edges.append({"from": src, "to": dst, "weight": int(grow["weight"])})
            result["clusters"] = kept_clusters
            result["truncatedClusters"] = truncated_clusters
            result["orphanCount"] = orphan_count
            result["clusterEdges"] = cluster_edges[:vn.MAX_CLUSTER_EDGES]
            if use_paged_clusters:
                if cluster_rows and "total_clusters" in cluster_rows[0]:
                    result["totalClusters"] = int(cluster_rows[0]["total_clusters"])
                elif after_c_id is None:
                    result["totalClusters"] = 0
                if truncated_clusters and kept_clusters:
                    last_c = kept_clusters[-1]
                    ca_str = "c:" + json.dumps([last_c["noteCount"], last_c["label"], last_c["clusterId"]], ensure_ascii=True, separators=(",", ":"))
                    if len(ca_str) <= vn.MAX_CURSOR and not vn._CTRL_RE.search(ca_str):
                        result["clusterAfter"] = ca_str
        if truncated and page:
            cursor_str = "k:" + json.dumps([page[-1]["sort_key"], page[-1]["ref"]], ensure_ascii=True, separators=(",", ":"))
            if len(cursor_str) <= _SAFE_LIST_CURSOR_MAX:
                result["after"] = cursor_str
        return result, [x["ref"] for x in out]


class NativePgNotesDriver:
    """Driver-shaped wrapper attaching NativePgNotes to Source.notes_driver / app."""

    def __init__(self, deployment, pool, *, chain=None, deadline_seconds=6.0):
        self.notes = NativePgNotes(deployment, pool, chain=chain, deadline_seconds=deadline_seconds)
        self.descriptor_notes = {
            "protocol_version": 1,
            "neighbourhood": True,
            "links": True,
            "list": True,
            "backlinks": True,
            "edges": True,
            "connectivityFilter": True,
        }
