"""KV-V2 statistics door (`POST /knowledge/stats`) over VaultNotes, KnowledgeFabricDriver and native PG digestion."""
import contextlib
import datetime
import json
import math
import re
import time

from .control import AuditUnavailable, Denied, StoreUnavailable
from .drivers import fabric
from .drivers import vault_notes as vn
from .security import admits, filter_normalize

AUDIENCES = ("estate", "own")
ESTATE_KEYS = {"protocol_version", "audience"}
OWN_KEYS = {"protocol_version", "audience", "assertion", "filter"}
MAX_RESPONSE_BYTES = 262_144
_SAFE_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$")
_VECTOR_TIERS = ("kf_shared", "kf_public", "kf_groups", "kf_projects", "kf_sources", "users_total")
_OWN_TIERS = ("shared", "public", "groups", "projects", "personal", "sources")
_TIER_BY_CATEGORY = {
    "kf:shared": "shared",
    "kf:public": "public",
    "kf:group": "groups",
    "kf:project": "projects",
    "kf:private": "personal",
    "kf:source": "sources",
}
_ESTATE_FORBIDDEN_OWN_KEYS = frozenset({
    "broker", "vaultNotes", "vectors", "retrievalEval", "storage", "sync",
    "gitSnapshot", "backup", "restoreTest", "privacyCanary", "pipelines",
    "vaultHealth", "notesOverTime",
})
_UNAVAILABLE_DIGESTION = {"available": False}


class StatsContract(Exception):
    """Raised fail-closed whenever any stats payload violates schema bounds or threatens path/filename disclosure."""


def _assert_safe_string(text):
    if "/" in text or "\\" in text or ".md" in text.casefold():
        raise StatsContract()
    return text


def _check_safe_output(obj, *, is_own=False):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise StatsContract()
            _assert_safe_string(k)
            if is_own and k in _ESTATE_FORBIDDEN_OWN_KEYS:
                raise StatsContract()
            _check_safe_output(v, is_own=is_own)
    elif isinstance(obj, list):
        for item in obj:
            _check_safe_output(item, is_own=is_own)
    elif isinstance(obj, str):
        _assert_safe_string(obj)
    elif obj is None or type(obj) in (bool, int, float):
        if type(obj) is float and not math.isfinite(obj):
            raise StatsContract()
    else:
        raise StatsContract()


def _safe_slug(name):
    if not isinstance(name, str):
        raise StatsContract()
    _assert_safe_string(name)
    if not _SAFE_SLUG.fullmatch(name):
        raise StatsContract()
    return name


def _opt_int(val):
    if isinstance(val, str):
        _assert_safe_string(val)
        return None
    if type(val) is int and 0 <= val <= 10**15:
        return val
    return None


def _opt_num(val):
    if isinstance(val, str):
        _assert_safe_string(val)
        return None
    if type(val) is int and 0 <= val <= 10**15:
        return val
    if type(val) is float and math.isfinite(val) and 0.0 <= val <= 1e15:
        return round(val, 3)
    return None


def _opt_float(val):
    if isinstance(val, str):
        _assert_safe_string(val)
        return None
    if type(val) in (int, float) and math.isfinite(val) and 0.0 <= float(val) <= 1e15:
        return round(float(val), 6)
    return None


def _opt_bool(val):
    if isinstance(val, str):
        _assert_safe_string(val)
        return None
    if type(val) is bool:
        return val
    if type(val) is int and val in (0, 1):
        return bool(val)
    if type(val) is float and math.isfinite(val) and val in (0.0, 1.0):
        return bool(int(val))
    return None


def _safe_iso(val):
    if val is None:
        return None
    if not isinstance(val, str):
        return None
    _assert_safe_string(val)
    return val if (_ISO_RE.fullmatch(val) or _DATE_RE.fullmatch(val)) else None


def _iso_epoch(epoch):
    if not isinstance(epoch, (int, float)) or isinstance(epoch, bool) or not math.isfinite(epoch) or epoch < 0:
        return None
    return datetime.datetime.fromtimestamp(float(epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sum_int_or_dict(val):
    if isinstance(val, str):
        _assert_safe_string(val)
        return None
    if type(val) is int and 0 <= val <= 10**15:
        return val
    if isinstance(val, dict):
        total = 0
        for k, v in val.items():
            if isinstance(k, str):
                _assert_safe_string(k)
            n = _opt_int(v)
            if n is not None:
                total += n
        return total
    return None


def _shape_pipelines(ingestion):
    if not isinstance(ingestion, dict):
        return []
    out = []
    for item in fabric.stats_pipelines(ingestion):
        pid = _safe_slug(item["id"])
        label = item["label"]
        if not isinstance(label, str) or not 1 <= len(label) <= 128:
            raise StatsContract()
        _assert_safe_string(label)
        status = item.get("status", "unknown")
        if status not in ("ok", "error", "unknown"):
            raise StatsContract()
        out.append({
            "id": pid,
            "label": label,
            "ageSeconds": _opt_num(item.get("ageSeconds")),
            "lastRunAt": _safe_iso(item.get("lastRunAt")),
            "items": _opt_int(item.get("items")),
            "status": status,
        })
    return out


def _shape_broker_stats(raw):
    if not isinstance(raw, dict):
        raise StatsContract()

    notes = raw.get("notes") if isinstance(raw.get("notes"), dict) else {}
    by_source_raw = notes.get("by_source") if isinstance(notes.get("by_source"), dict) else {}
    by_source = {}
    for k, v in by_source_raw.items():
        by_source[_safe_slug(k)] = _opt_int(v)
    vault_notes = {
        "total": _opt_int(notes.get("total")),
        "bySource": by_source,
        "byTier": {
            "shared": _opt_int(notes.get("shared")),
            "public": _opt_int(notes.get("public")),
            "groups": _opt_int(notes.get("groups")),
            "projects": _opt_int(notes.get("projects")),
            "personal": _opt_int(notes.get("users_total")),
        },
    }

    vec = raw.get("vectors") if isinstance(raw.get("vectors"), dict) else {}
    vec_tiers_raw = vec.get("by_tier") if isinstance(vec.get("by_tier"), dict) else {}
    vec_tiers = {}
    for tier in _VECTOR_TIERS:
        entry = vec_tiers_raw.get(tier) if isinstance(vec_tiers_raw.get(tier), dict) else {}
        vec_tiers[tier] = {
            "notes": _opt_int(entry.get("notes")),
            "chunks": _opt_int(entry.get("chunks")),
            "livePoints": _opt_int(entry.get("live_points")),
        }
    live_raw = vec.get("live")
    live_points = None
    if isinstance(live_raw, dict) and "error" not in live_raw:
        collections = live_raw.get("collections")
        if isinstance(collections, list):
            pts = [_opt_int(col.get("points_count")) for col in collections if isinstance(col, dict)]
            non_null = [p for p in pts if p is not None]
            if non_null:
                live_points = sum(non_null)
        elif "live_points" in live_raw:
            live_points = _opt_int(live_raw.get("live_points"))
    vectors = {
        "ledgerNotes": _sum_int_or_dict(vec.get("ledger_notes")),
        "ledgerChunks": _sum_int_or_dict(vec.get("ledger_chunks")),
        "livePoints": live_points,
        "byTier": vec_tiers,
    }

    ev = raw.get("retrieval_eval")
    retrieval_eval = None
    if isinstance(ev, dict):
        hybrid = ev.get("hybrid") if isinstance(ev.get("hybrid"), dict) else {}
        eval_at = ev.get("evaluated_at")
        if isinstance(eval_at, str):
            _assert_safe_string(eval_at)
        eval_date = eval_at[:10] if isinstance(eval_at, str) and _DATE_RE.fullmatch(eval_at[:10]) else None
        retrieval_eval = {
            "hybridMrr": _opt_float(hybrid.get("mrr")),
            "recallAt5": _opt_float(hybrid.get("recall_at_5")),
            "evalDate": eval_date,
        }

    st = raw.get("storage") if isinstance(raw.get("storage"), dict) else {}
    total_b = _opt_int(st.get("fs_total_bytes"))
    free_b = _opt_int(st.get("fs_free_bytes"))
    used_b = (total_b - free_b) if (total_b is not None and free_b is not None and total_b >= free_b) else None
    used_pct = round((used_b / total_b) * 100, 1) if (used_b is not None and total_b > 0) else None
    storage = {"usedBytes": used_b, "totalBytes": total_b, "usedPercent": used_pct}

    sy = raw.get("sync") if isinstance(raw.get("sync"), dict) else {}
    couch_up = _opt_bool(sy.get("couchdb_up"))
    daemon_up = _opt_bool(sy.get("daemon_up"))
    sync_vault_size = _opt_int(sy.get("couchdb_vault_size_bytes"))
    sync_ok = (couch_up and daemon_up) if (couch_up is not None and daemon_up is not None) else None
    sync = (
        None
        if sync_ok is None
        else {
            "ok": sync_ok,
            "couchdbUp": couch_up,
            "daemonUp": daemon_up,
            "couchdbVaultSizeBytes": sync_vault_size,
        }
    )

    gs = raw.get("git_snapshot") if isinstance(raw.get("git_snapshot"), dict) else {}
    local_ok, gitea_ok = _opt_bool(gs.get("local_bare_ok")), _opt_bool(gs.get("gitea_ok"))
    gs_age, gs_last = _opt_num(gs.get("last_age_s")), _safe_iso(gs.get("last_at"))
    gs_ok = (local_ok and gitea_ok) if (local_ok is not None and gitea_ok is not None) else None
    git_snapshot = None if gs_ok is None else {"ok": gs_ok, "ageSeconds": gs_age, "lastAt": gs_last}

    bk = raw.get("backup") if isinstance(raw.get("backup"), dict) else {}
    bk_ok = _opt_bool(bk.get("success"))
    bk_age, bk_last = _opt_num(bk.get("last_run_age_s")), _safe_iso(bk.get("last_at"))
    backup = None if bk_ok is None else {"ok": bk_ok, "ageSeconds": bk_age, "lastAt": bk_last}

    rt = raw.get("restore_test") if isinstance(raw.get("restore_test"), dict) else {}
    rt_ok = _opt_bool(rt.get("success"))
    rt_age, rt_last = _opt_num(rt.get("last_run_age_s")), _safe_iso(rt.get("last_at"))
    restore_test = None if rt_ok is None else {"ok": rt_ok, "ageSeconds": rt_age, "lastAt": rt_last}

    pc = raw.get("privacy_canary") if isinstance(raw.get("privacy_canary"), dict) else {}
    s_leaks, r_leaks = _opt_int(pc.get("shared_leaks")), _opt_int(pc.get("rag_shared_leaks"))
    canary_age, canary_last = _opt_num(pc.get("last_run_age_s")), _safe_iso(pc.get("last_at"))
    canary_clean = (s_leaks == 0 and r_leaks == 0) if (s_leaks is not None and r_leaks is not None) else None
    privacy_canary = (
        None
        if canary_clean is None
        else {"clean": canary_clean, "ageSeconds": canary_age, "lastAt": canary_last}
    )

    vh = raw.get("vault_health") if isinstance(raw.get("vault_health"), dict) else {}
    vault_health = {
        "brokenLinks": _opt_int(vh.get("broken_links")),
        "missingFrontmatter": _opt_int(vh.get("missing_frontmatter")),
        "staleNotes": _opt_int(vh.get("stale_notes")),
        "duplicates": _opt_int(vh.get("duplicates")),
        "notesScanned": _opt_int(vh.get("notes_total")),
        "orphans": _opt_int(vh.get("orphans")),
        "wikilinkEdges": _opt_int(vh.get("edges")),
    }

    series_raw = raw.get("notes_over_time") if isinstance(raw.get("notes_over_time"), list) else []
    notes_over_time = []
    for entry in series_raw[-90:]:
        if not isinstance(entry, dict):
            continue
        date_val = entry.get("date")
        if not isinstance(date_val, str):
            continue
        _assert_safe_string(date_val)
        if not _DATE_RE.fullmatch(date_val):
            raise StatsContract()
        try:
            datetime.date.fromisoformat(date_val)
        except ValueError:
            raise StatsContract() from None
        notes_over_time.append({
            "date": date_val,
            "notes": _opt_int(entry.get("notes")),
            "orphans": _opt_int(entry.get("orphans")),
        })

    return {
        "reachable": True,
        "asOf": _safe_iso(raw.get("generated_at")),
        "vaultNotes": vault_notes,
        "vectors": vectors,
        "retrievalEval": retrieval_eval,
        "storage": storage,
        "sync": sync,
        "gitSnapshot": git_snapshot,
        "backup": backup,
        "restoreTest": restore_test,
        "privacyCanary": privacy_canary,
        "pipelines": _shape_pipelines(raw.get("ingestion")),
        "vaultHealth": vault_health,
        "notesOverTime": notes_over_time,
    }


def _digestion_response(native, *, admitted_targets=None, owner_account=None, include_paused_others=True):
    if native is None or not hasattr(native, "document_digestion_counts"):
        return dict(_UNAVAILABLE_DIGESTION)
    try:
        counts = native.document_digestion_counts(
            admitted_targets=admitted_targets,
            owner_account=owner_account,
            include_paused_others=include_paused_others,
        )
    except Exception:
        return dict(_UNAVAILABLE_DIGESTION)
    if not isinstance(counts, dict):
        return dict(_UNAVAILABLE_DIGESTION)
    return {
        "available": True,
        "working": int(counts.get("working", 0)),
        "digested": int(counts.get("digested", 0)),
        "reviewPaused": int(counts.get("reviewPaused", 0)),
        "failed": int(counts.get("failed", 0)),
    }


def _find_kf_driver(service):
    notes_first = next(
        (d for d in service.drivers if hasattr(d, "fetch_stats") and getattr(d, "notes", None) is not None),
        None,
    )
    if notes_first is not None:
        return notes_first
    return next((d for d in service.drivers if hasattr(d, "fetch_stats")), None)


def _own_readable_vault_stats(notes_driver, scope, f):
    if notes_driver is None or getattr(notes_driver, "notes", None) is None:
        return False, None, None
    vault_notes = notes_driver.notes
    index = vault_notes.keeper.current()
    if index is None or not index.complete:
        return False, None, None
    reader_full = vault_notes.full_reader(scope)
    found, admitted_notes = {}, []
    admitted_count = 0
    mocs = documents = 0
    by_tier = {tier: 0 for tier in _OWN_TIERS}
    with getattr(notes_driver, "lookup_snapshot", contextlib.nullcontext)():
        get_cid, _get_project, has_custom_ic = vault_notes._make_compartment_lookup(scope, reader_full, f)
        if has_custom_ic:
            for idx, entry in enumerate(index.entries):
                if (idx & 255) == 255:
                    time.sleep(0)
                cid = get_cid(entry)
                found[entry.path] = cid
                if cid is None or not entry.ref_ok:
                    continue
                cat = entry.node_cat
                if cat is None:
                    continue
                admitted_notes.append(entry.path)
                if entry.is_curator:
                    mocs += 1
                if entry.node_cat_is_doc:
                    documents += 1
                tier = _TIER_BY_CATEGORY.get(cat)
                if tier is not None:
                    by_tier[tier] += 1
            outs_of, ins_of = vault_notes.reader_links(
                index, vault_notes._admitted(index, scope, reader_full, f, found))
            admitted_set = set(admitted_notes)
            edges = orphans = 0
            for idx, p in enumerate(admitted_notes):
                if (idx & 255) == 255:
                    time.sleep(0)
                outs = outs_of(p)
                edges += sum(1 for q in outs if q in admitted_set)
                if not outs and not ins_of(p):
                    orphans += 1
            admitted_count = len(admitted_notes)
        else:
            readable_mask, readable_set, admitted_set, admitted_buckets, visible_buckets, priv_visible = (
                vault_notes._scan_buckets(index, get_cid, None, None, need_sets=index._has_any_fallback)
            )
            for _b_idx, _sample, _cid, cat, bpaths, doc_cnt, cur_cnt, _bcurators in visible_buckets:
                admitted_count += len(bpaths)
                mocs += cur_cnt
                documents += doc_cnt
                tier = _TIER_BY_CATEGORY.get(cat)
                if tier is not None:
                    by_tier[tier] += len(bpaths)
            priv_paths = []
            for entry, _cid, cat in priv_visible:
                admitted_count += 1
                priv_paths.append(entry.path)
                if entry.is_curator:
                    mocs += 1
                if entry.node_cat_is_doc:
                    documents += 1
                tier = _TIER_BY_CATEGORY.get(cat)
                if tier is not None:
                    by_tier[tier] += 1
            admitted_set_buckets = set(admitted_buckets)
            edges = sum(
                cnt for (b_u, b_v), cnt in index._unambig_bucket_edges.items()
                if b_u in admitted_set_buckets and b_v in admitted_set_buckets
            )
            orphans, ambig_outs_cache = vault_notes._compute_bucket_orphans(
                index, admitted_buckets, priv_paths, readable_mask, readable_set, collect_ambig_outs=True,
            )
            for _p, outs in ambig_outs_cache.items():
                edges += sum(1 for q in outs if q in admitted_set)
    readable = {
        "notes": admitted_count,
        "mocs": mocs,
        "documents": documents,
        "wikilinkEdges": edges,
        "orphans": orphans,
        "byTier": by_tier,
    }
    return True, _iso_epoch(index.built_at), readable


def _caller_account_and_targets(control, deployment, scope, subject):
    if getattr(control, "is_pg_authority", False) or (hasattr(control, "active_compartments") and not hasattr(control, "connect")):
        account = getattr(scope, "principal_id", None)
        rows = [(cid, kind, stable_id) for cid, kind, stable_id, _lbl in control.active_compartments()]
    else:
        with control.connect() as conn:
            p_row = conn.execute("SELECT principal FROM principals WHERE subject=?", (subject,)).fetchone()
            account = p_row[0] if p_row else None
            if deployment is not None:
                rows = conn.execute(
                    "SELECT id, kind, stable_id FROM compartments WHERE deployment=? AND state='active'",
                    (deployment,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, kind, stable_id FROM compartments WHERE state='active'"
                ).fetchall()
    targets = []
    seen = set()
    for cid, kind, stable_id in rows:
        if not admits(scope, vn._Row(cid, kind == "personal")):
            continue
        pair = (kind, stable_id)
        if pair not in seen:
            seen.add(pair)
            targets.append(pair)
    return account, targets


def _handle_estate(service, governor):
    driver = _find_kf_driver(service)
    if driver is None:
        broker = {"reachable": False}
    else:
        try:
            raw = driver.fetch_stats()
            broker = _shape_broker_stats(raw)
        except (StoreUnavailable, TimeoutError):
            broker = {"reachable": False}
    native = getattr(governor, "native", None)
    digestion = _digestion_response(native, admitted_targets=None, include_paused_others=True)
    result = {
        "protocol_version": 2,
        "audience": "estate",
        "broker": broker,
        "digestion": digestion,
    }
    _check_safe_output(result, is_own=False)
    body_bytes = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(body_bytes) > MAX_RESPONSE_BYTES or len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise StatsContract()
    if hasattr(service.guardian, "bind_response"):
        service.guardian.bind_response(body_bytes)
    try:
        service.guardian.audit("get", "allow", "allowed", None, None, [])
    finally:
        if hasattr(service.guardian, "bind_response"):
            service.guardian.bind_response(None)
    return 200, result


def _handle_own(service, governor, r):
    guardian = service.guardian
    a = None
    try:
        if set(r) != OWN_KEYS or not isinstance(r.get("assertion"), str) or not r["assertion"]:
            raise ValueError("request")
        a = guardian.verify(r["assertion"], tool="get")
        f = filter_normalize(r.get("filter"))
        if "categories" in f and not set(f["categories"]) <= service.categories:
            raise ValueError("category")
        scope = guardian.scope(a, "get")
        notes_driver = next((d for d in service.drivers if getattr(d, "notes", None) is not None), None)
        idx_complete, idx_updated_at, readable = _own_readable_vault_stats(notes_driver, scope, f)
        native = getattr(governor, "native", None)
        if native is None:
            digestion = dict(_UNAVAILABLE_DIGESTION)
        else:
            deployment = getattr(governor, "deployment", getattr(native, "deployment", None))
            account, targets = _caller_account_and_targets(getattr(service, "control", None) or governor.control, deployment, scope, a["sub"])
            if "docs" not in f["kinds"]:
                probe = _digestion_response(native, admitted_targets=[], owner_account=account,
                                            include_paused_others=bool(a.get("adm") is True))
                digestion = (
                    {"available": True, "working": 0, "digested": 0, "reviewPaused": 0, "failed": 0}
                    if probe.get("available") else probe
                )
            else:
                digestion = _digestion_response(
                    native,
                    admitted_targets=targets,
                    owner_account=account,
                    include_paused_others=bool(a.get("adm") is True),
                )
        result = {
            "protocol_version": 2,
            "audience": "own",
            "indexComplete": idx_complete,
            "indexUpdatedAt": idx_updated_at,
            "readable": readable,
            "digestion": digestion,
        }
        _check_safe_output(result, is_own=True)
        body_bytes = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(body_bytes) > MAX_RESPONSE_BYTES or len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > MAX_RESPONSE_BYTES:
            raise StatsContract()
        if hasattr(guardian, "bind_response"):
            guardian.bind_response(body_bytes)
        try:
            guardian.audit("get", "allow", "allowed", a, None, [])
        finally:
            if hasattr(guardian, "bind_response"):
                guardian.bind_response(None)
        return 200, result
    except AuditUnavailable:
        raise
    except Denied as error:
        if not error.audited:
            guardian.audit("get", "deny", "content_refused", a)
        return 403, {"error": "refused"}
    except (ValueError, TypeError, KeyError):
        guardian.audit("get", "deny", "invalid_request", a)
        return 400, {"error": "invalid_request"}
    except (StatsContract, StoreUnavailable, TimeoutError):
        guardian.audit("get", "deny", "store_unavailable", a)
        return 503, {"error": "unavailable"}


def handle(service, governor, r):
    """(HTTP status, JSON body) for POST /knowledge/stats (`audience`: 'estate' | 'own')."""
    guardian = service.guardian
    try:
        if not isinstance(r, dict) or type(r.get("protocol_version")) is not int or r.get("protocol_version") != 2:
            raise ValueError("request")
        audience = r.get("audience")
        if audience not in AUDIENCES:
            raise ValueError("audience")
        if audience == "estate":
            if set(r) != ESTATE_KEYS:
                raise ValueError("request")
            return _handle_estate(service, governor)
        return _handle_own(service, governor, r)
    except AuditUnavailable:
        return 503, {"error": "unavailable"}
    except (ValueError, TypeError, KeyError):
        guardian.audit("get", "deny", "invalid_request", None)
        return 400, {"error": "invalid_request"}
    except StatsContract:
        guardian.audit("get", "deny", "store_unavailable", None)
        return 503, {"error": "unavailable"}
