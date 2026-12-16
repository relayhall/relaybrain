"""The HTTP face of the vault notes door (knowledge views design v5, slice V1; drivers/vault_notes.py has the rules).

Each read verifies the caller's assertion under the one Guardian, takes the caller's CURRENT scope, runs the read, and
re-checks the scope before release: a node whose compartment left the scope while the read ran is dropped and the
answer is marked partial ("acl-stale"). The read is audited as tool 'get' with the released refs (at most 25: the access audit's
bound, control.audit). Answers:

  200 {"protocol_version":2,"status":"links"|"backlinks"|"neighbourhood"|"list"|"edges", ...}
  200 {"protocol_version":2,"status":"refused","code":"refused"}            the start note fails the get arms
  200 {"protocol_version":2,"status":"refused","code":"not_available_yet"}  needs the link index update (K1 / K1W)
  400 {"error":"invalid_request"}   403 {"error":"refused"} (assertion)   503 {"error":"unavailable"} (no index, store)
"""
import contextlib
import json
import pathlib
import re

from jsonschema import Draft202012Validator

from .control import AuditUnavailable, Denied, StoreUnavailable
from .security import admits, filter_normalize
from .drivers import vault_notes as vn
from . import compartment_fields

OPS = ("links", "backlinks", "neighbourhood", "list", "edges")
KEYS = {
    "links": {"protocol_version", "assertion", "filter", "ref", "compartment_id", "after"},
    "backlinks": {"protocol_version", "assertion", "filter", "ref", "compartment_id", "after"},
    "neighbourhood": {"protocol_version", "assertion", "filter", "ref", "compartment_id", "depth", "after"},
    "list": {"protocol_version", "assertion", "filter", "compartment_id", "note_type", "group", "order", "after", "clusterOrder", "clusterKind", "clusterQuery", "clusterAfter", "clustersOnly", "connectivity"},
    "edges": {"protocol_version", "assertion", "filter", "refs"},
}
STARTED = ("links", "backlinks", "neighbourhood")   # the reads that start at one note (the get arms decide it)
MAX_ANSWER_BYTES = 262144
REFUSED = {"protocol_version": 2, "status": "refused", "code": "refused"}
NOT_YET = {"protocol_version": 2, "status": "refused", "code": vn.NOT_AVAILABLE_YET}
CONTENT_CHANGED = {"protocol_version": 2, "status": "refused", "code": "content_changed"}   # get only

# THE choke point for what a notes answer (and get's, service.Service._get) may say about its retrieval: validated
# against the selector-v2 contract itself ($defs.retrieval), never against a copy of its reason list. A refusal must be
# exactly one of the refusals above: the get refusals of the contract, or not_available_yet (the notes door's own code,
# which the core names only for exactly that three-key answer).
_DEFS = json.loads((pathlib.Path(__file__).parent / "contracts/selector-v2.schema.json").read_text())["$defs"]
_RETRIEVAL = Draft202012Validator({"$ref": "#/$defs/retrieval", "$defs": _DEFS})
_REFUSALS = (REFUSED, NOT_YET, CONTENT_CHANGED)
_CLUSTER_KEYS = {"clusterId", "kind", "label", "category", "compartment", "noteCount", "documentCount", "mocCount"}
_CLUSTER_EDGE_KEYS = {"from", "to", "weight"}
_CLUSTER_COMP_ID = re.compile(r"^cluster:compartment:([A-Za-z0-9._:-]{1,128})$")
_CLUSTER_CAT_ID = re.compile(r"^cluster:category:([a-z0-9][a-z0-9:._-]{0,127})$")
_CLUSTER_MOC_ID = re.compile(r"^cluster:moc:[0-9a-f]{12,64}$")
_CONNECTIVITY_REASON_KEYS = frozenset({"standalone", "unresolvedReferences", "unavailableTargets", "unlinkedImports"})
_PREDICATE_VERSIONS = frozenset({"v3"})


def _check_connectivity(answer, op):
    has_any = any(k in answer for k in ("totalCount", "notesCount", "documentsCount", "graphPredicateVersion", "reasonBreakdown"))
    if not has_any:
        return
    if op != "list":
        raise AnswerContract()
    for k in ("totalCount", "notesCount", "documentsCount"):
        if k in answer:
            v = answer[k]
            if type(v) is not int or not 0 <= v <= vn.MAX_CLUSTER_COUNT:
                raise AnswerContract()
    if "graphPredicateVersion" in answer and answer["graphPredicateVersion"] not in _PREDICATE_VERSIONS:
        raise AnswerContract()
    if "reasonBreakdown" in answer:
        rb = answer["reasonBreakdown"]
        if not isinstance(rb, dict) or not set(rb) <= _CONNECTIVITY_REASON_KEYS:
            raise AnswerContract()
        for rv in rb.values():
            if type(rv) is not int or not 0 <= rv <= vn.MAX_CLUSTER_COUNT:
                raise AnswerContract()


class AnswerContract(Exception):
    """An answer about to leave carries a status, code or retrieval outside the contract: never sent (fail closed)."""


def _check_clusters(answer, op):
    has_clusters, has_trunc = "clusters" in answer, "truncatedClusters" in answer
    has_orphan, has_edges = "orphanCount" in answer, "clusterEdges" in answer
    has_total, has_cafter = "totalClusters" in answer, "clusterAfter" in answer
    if not (has_clusters or has_trunc):
        if has_orphan or has_edges or has_total or has_cafter:
            raise AnswerContract()
        return
    if op != "list" or not (has_clusters and has_trunc) or type(answer["truncatedClusters"]) is not bool:
        raise AnswerContract()
    if has_total and (type(answer["totalClusters"]) is not int or not 0 <= answer["totalClusters"] <= vn.MAX_CLUSTER_COUNT):
        raise AnswerContract()
    if has_cafter and (not isinstance(answer["clusterAfter"], str) or not 1 <= len(answer["clusterAfter"]) <= vn.MAX_CURSOR or vn._CTRL_RE.search(answer["clusterAfter"])):
        raise AnswerContract()
    if has_orphan != has_edges:
        raise AnswerContract()
    clusters = answer["clusters"]
    if not isinstance(clusters, list) or len(clusters) > vn.MAX_CLUSTERS:
        raise AnswerContract()
    seen, kind0 = set(), None
    for c in clusters:
        if not isinstance(c, dict) or set(c) != _CLUSTER_KEYS:
            raise AnswerContract()
        cid_val, kind, label, cat, comp = c["clusterId"], c["kind"], c["label"], c["category"], c["compartment"]
        note_cnt, doc_cnt, moc_cnt = c["noteCount"], c["documentCount"], c["mocCount"]
        if kind not in vn.GROUPS or (kind0 is not None and kind != kind0):
            raise AnswerContract()
        kind0 = kind
        if not isinstance(cid_val, str) or cid_val in seen:
            raise AnswerContract()
        seen.add(cid_val)
        if not isinstance(label, str) or not 1 <= len(label) <= vn.MAX_CLUSTER_LABEL or vn._CTRL_RE.search(label):
            raise AnswerContract()
        if cat is not None and (not isinstance(cat, str) or not 1 <= len(cat) <= 128):
            raise AnswerContract()
        if comp is not None and (not isinstance(comp, str) or not 1 <= len(comp) <= 128):
            raise AnswerContract()
        if kind == "compartment":
            m = _CLUSTER_COMP_ID.fullmatch(cid_val)
            if m is None or comp is None or m.group(1) != comp:
                raise AnswerContract()
        elif kind == "category":
            m = _CLUSTER_CAT_ID.fullmatch(cid_val)
            if m is None or cat is None or m.group(1) != cat or comp is not None:
                raise AnswerContract()
        else:
            if _CLUSTER_MOC_ID.fullmatch(cid_val) is None or comp is None:
                raise AnswerContract()
        if type(note_cnt) is not int or not 1 <= note_cnt <= vn.MAX_CLUSTER_COUNT:
            raise AnswerContract()
        if type(doc_cnt) is not int or not 0 <= doc_cnt <= note_cnt or doc_cnt > vn.MAX_CLUSTER_COUNT:
            raise AnswerContract()
        if type(moc_cnt) is not int or not 0 <= moc_cnt <= note_cnt or moc_cnt > vn.MAX_CLUSTER_COUNT:
            raise AnswerContract()
    if has_orphan:
        orphan_cnt = answer["orphanCount"]
        if type(orphan_cnt) is not int or not 0 <= orphan_cnt <= vn.MAX_CLUSTER_COUNT:
            raise AnswerContract()
        edges = answer["clusterEdges"]
        if not isinstance(edges, list) or len(edges) > vn.MAX_CLUSTER_EDGES:
            raise AnswerContract()
        seen_edges = set()
        for edge in edges:
            if not isinstance(edge, dict) or set(edge) != _CLUSTER_EDGE_KEYS:
                raise AnswerContract()
            src, dst, weight = edge["from"], edge["to"], edge["weight"]
            if not isinstance(src, str) or not isinstance(dst, str) or not src < dst:
                raise AnswerContract()
            if src not in seen or dst not in seen or (src, dst) in seen_edges:
                raise AnswerContract()
            if type(weight) is not int or not 1 <= weight <= vn.MAX_CLUSTER_COUNT:
                raise AnswerContract()
            seen_edges.add((src, dst))


def checked(answer, op=None):
    """`answer`, unchanged, when it may leave; AnswerContract otherwise. `op` names a notes read (its status must be the
    op and it must carry a contract retrieval); without `op` (get) a present retrieval must be a contract one."""
    if not isinstance(answer, dict):
        raise AnswerContract()
    if answer.get("status") == "refused":
        if answer not in _REFUSALS:
            raise AnswerContract()
        return answer
    if op is not None and (answer.get("status") != op or "retrieval" not in answer):
        raise AnswerContract()
    if "retrieval" in answer and not _RETRIEVAL.is_valid(answer["retrieval"]):
        raise AnswerContract()
    _check_clusters(answer, op)
    _check_connectivity(answer, op)
    return answer


def _nodes(op, result):
    if op in ("links", "backlinks"):
        return op
    if op == "neighbourhood":
        return "nodes"
    if op == "list":
        return "notes"
    return None


def _category_admitted(cat, scope, driver, active_map):
    owned = getattr(scope, "owned", frozenset())
    if cat == vn.fabric.PRIVATE_CATEGORY:
        if not owned:
            return False
        return active_map is None or any(cid in owned and meta[0] == "personal" for cid, meta in active_map.items())
    if driver is None or active_map is None:
        return bool(scope)
    if cat == vn.fabric.GROUPS_CATEGORY:
        return any(cid in scope and meta[0] == "group" for cid, meta in active_map.items())
    base_cid = next((driver.base_ids[name] for name, _p, c in vn.fabric.SCOPES if c == cat), None)
    if cat == "kf:project":
        return (base_cid in scope) or any(cid in scope and meta[0] == "project" for cid, meta in active_map.items())
    if base_cid is not None:
        return base_cid in scope
    return bool(scope)


def _recheck(op, result, scope, driver=None):
    """Drop every released node or cluster whose compartment/category is no longer in the caller's current scope; mark partial."""
    key, dropped = _nodes(op, result), False
    if key is not None:
        kept = []
        removed = []
        for x in result[key]:
            if admits(scope, vn._Row(x["compartment"]["id"], x["category"] == "kf:private")):
                kept.append(x)
            else:
                removed.append(x)
        dropped = len(removed) > 0
        result[key] = kept
        if key == "notes" and removed:
            if "totalCount" in result and type(result["totalCount"]) is int:
                result["totalCount"] = max(len(kept), result["totalCount"] - len(removed))
            if "documentsCount" in result and type(result["documentsCount"]) is int:
                rm_docs = sum(1 for x in removed if x.get("recordKind") == "document" or str(x.get("ref", "")).startswith("doc/"))
                result["documentsCount"] = max(0, result["documentsCount"] - rm_docs)
            if "notesCount" in result and type(result["notesCount"]) is int:
                rm_notes = sum(1 for x in removed if not (x.get("recordKind") == "document" or str(x.get("ref", "")).startswith("doc/")))
                result["notesCount"] = max(0, result["notesCount"] - rm_notes)
    if "clusters" in result and isinstance(result["clusters"], list):
        snap_ctx = getattr(driver, "lookup_snapshot", contextlib.nullcontext) if driver is not None else contextlib.nullcontext
        with snap_ctx():
            active_map = driver.active_compartments() if driver is not None and hasattr(driver, "active_compartments") else None
            guards = driver.notes.cluster_guards() if driver is not None and getattr(driver, "notes", None) is not None and hasattr(driver.notes, "cluster_guards") else None
            full_now = driver.full_reader(scope) if driver is not None and hasattr(driver, "full_reader") else False
        kept_clusters = []
        for c in result["clusters"]:
            if not isinstance(c, dict):
                kept_clusters.append(c)
                continue
            comp, cat, kind = c.get("compartment"), c.get("category"), c.get("kind")
            if comp is not None:
                if active_map is not None and comp not in active_map:
                    dropped = True
                    continue
                is_priv = (cat == vn.fabric.PRIVATE_CATEGORY) or (active_map is not None and active_map.get(comp, (None,))[0] == "personal")
                if not admits(scope, vn._Row(comp, is_priv)):
                    dropped = True
                    continue
            elif kind == "category":
                if not _category_admitted(cat, scope, driver, active_map):
                    dropped = True
                    continue
            guard = guards.get(c.get("clusterId")) if guards is not None else None
            if guard is not None:
                contribs, is_hub_flag = guard
                if not any(admits(scope, vn._Row(cid, own)) and (not need_full or full_now) and (pid is None or pid in scope)
                           for cid, own, need_full, pid in contribs):
                    dropped = True
                    continue
                if is_hub_flag and not full_now and c.get("label") != vn.TOPIC_HUB:
                    c = {**c, "label": vn.TOPIC_HUB}
                    dropped = True
            kept_clusters.append(c)
        if "totalClusters" in result and type(result["totalClusters"]) is int:
            removed = len(result["clusters"]) - len(kept_clusters)
            if removed > 0:
                result["totalClusters"] = max(len(kept_clusters), result["totalClusters"] - removed)
        result["clusters"] = kept_clusters
        if "clusterEdges" in result and isinstance(result["clusterEdges"], list):
            kept_ids = {c["clusterId"] for c in kept_clusters if isinstance(c, dict) and "clusterId" in c}
            kept_edges = [e for e in result["clusterEdges"]
                          if isinstance(e, dict) and e.get("from") in kept_ids and e.get("to") in kept_ids]
            if len(kept_edges) != len(result["clusterEdges"]):
                dropped = True
            result["clusterEdges"] = kept_edges
    if "start" in result and not admits(scope, vn._Row(result["start"]["compartment"]["id"], result["start"]["category"] == "kf:private")):
        raise vn.Refused()
    if dropped:
        reasons = set(result["retrieval"]["reasons"]) | {vn.ACL_STALE}
        result["retrieval"] = {"status": "partial", "reasons": sorted(reasons)}
    return result


def handle(service, driver, op, r):
    """(HTTP status, JSON body) for one vault notes read."""
    if op not in OPS or driver is None or driver.notes is None:
        return 404, {"error": "not_found"}
    guardian, a = service.guardian, None
    try:
        if not isinstance(r, dict) or not set(r) <= KEYS[op] or r.get("protocol_version") != 2 or type(r.get("protocol_version")) is not int:
            raise ValueError("request")
        if not isinstance(r.get("assertion"), str) or not r["assertion"]:
            raise ValueError("assertion")
        a = guardian.verify(r["assertion"], tool="get")
        f = filter_normalize(r.get("filter"))
        if "categories" in f and not set(f["categories"]) <= service.categories:
            raise ValueError("category")
        if op in STARTED:
            if not isinstance(r.get("ref"), str) or not isinstance(r.get("compartment_id"), str):
                raise ValueError("ref")
        scope = guardian.scope(a, "get")
        try:
            result, refs = getattr(driver.notes, op)(r, scope, f)
            checked(result, op)
            result = _recheck(op, result, guardian.scope(a, "get"), driver=driver)
        finally:
            if hasattr(driver.notes, "clear_cluster_guards"):
                driver.notes.clear_cluster_guards()
        refs = [refs[0]] + [x["ref"] for x in result[_nodes(op, result)]] if op in STARTED else (
            [x["ref"] for x in result["notes"]] if op == "list" else refs)
        # S0b: compartment.kind / compartment.project from the Guardian control's catalog (compartment_fields.py).
        try:
            compartment_fields.annotate_from_control(result, getattr(guardian, "control", None))
        except Exception:
            raise StoreUnavailable("compartment catalog") from None
        if len(refs) > 25 or len(json.dumps(result).encode()) > MAX_ANSWER_BYTES:
            raise StoreUnavailable("answer bound")
        result = checked(result, op)
        guardian.audit("get", "allow", "allowed", a, None, refs)
        return 200, result
    except AuditUnavailable:
        return 503, {"error": "unavailable"}
    except Denied as error:
        if not error.audited:
            guardian.audit("get", "deny", "content_refused", a)
        return 403, {"error": "refused"}
    except vn.Refused:
        guardian.audit("get", "deny", "content_refused", a)
        return 200, checked(dict(REFUSED))
    except vn.NotAvailableYet:
        guardian.audit("get", "deny", "store_unavailable", a)
        return 200, checked(dict(NOT_YET))
    except (ValueError, TypeError, KeyError):
        guardian.audit("get", "deny", "invalid_request", a)
        return 400, {"error": "invalid_request"}
    except (StoreUnavailable, TimeoutError, AnswerContract):
        guardian.audit("get", "deny", "store_unavailable", a)
        return 503, {"error": "unavailable"}
