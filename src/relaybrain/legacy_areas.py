"""Slice M dry run (project access design v3, section 4): what `legacy_base_owner` (+ `legacy_routes`) would do.

Read-only. It answers, before the setting is switched on (or for the setting as configured):
  * per old area and second-level folder (shared/<sub>, projects/<sub>, sources/<sub>): how many items (notes, maps,
    documents) would go to each target (`owner` = owner-only, or a configured route), how many stay in their Project
    because their own tag names it, and how many are hidden already (tombstoned or retracted);
  * per target: which Accounts read it after the switch, and which exported Accounts lose the items mapped to it;
  * per Project: its reader Accounts and, for each, how many old-area items they lose or gain;
  * that only the owner can be a full reader with the setting on (what everyone else then loses), and whether the
    native store's shared base rb:shared exists (M does not close it; its note count is not readable here).

Governed read paths only: the vault index is the kf-broker's own metadata answer (`GET /v0/stats/linkgraph`, read with
the deployment's one read credential by path, exactly as the vault notes door reads it: paths and front-matter keys,
never a note body); readers come from the authority store's compartment catalog and read grants. Nothing is written.
Output is counts, folder names at most two levels deep, target names and account / group / project ids. No title,
body, snippet or deeper path is ever printed.

Before the switch every old-area item is readable by every admitted principal (the base rule), so "lose" is measured
against the exported Accounts (each has a personal compartment); the core's own Service gate may admit fewer.
Group subjects are reported as Group ids (RelayBrain does not hold Group membership).
"""
import argparse
import collections
import json
import pathlib
import sqlite3
import sys
import time

from .control import StoreUnavailable
from .drivers import fabric

ALL = "*"   # reader set of a base compartment: every admitted principal
FULL_READER_EFFECT = ("with the setting on only the owner can be a full reader (and only while she also reads every "
                      "Project and every route target); everyone else, a reader of every Project included, sees hub "
                      "titles masked as 'Topic hub', gets no raw map bodies, no imported board-project maps and no "
                      "search scores (sourceScore)")
NATIVE_SHARED_WHY = ("M does not close the native store's shared base rb:shared; no read function exposes its note "
                     "count to the read logins, so count it read-only on the host before the switch")


def area_of(path):
    """`<base>/<sub>` for a note under knowledge/<base>/<sub>/..., `<base>/(root)` for a file directly in the base."""
    parts = path.split("/")
    if len(parts) <= 3:
        return parts[1] + "/(root)"
    return parts[1] + "/" + parts[2]


def kind_of(entry):
    if entry.is_curator:
        return "maps"
    if entry.node_cat_is_doc:
        return "documents"
    return "notes"


def tagged_project(entry, project_active):
    """The project id the note's OWN tag maps it to (fabric.tag_project over index metadata), else None. Returned even
    when no active project has it: the read then refuses (an unreadable note, never moved)."""
    from .drivers.vault_notes import node_meta   # noqa: PLC0415
    return fabric.tag_project(entry.base_scope, entry.path, node_meta(entry.node), project_active)


def census(index, legacy, catalog, readers_of):
    """The dry-run answer as one JSON-able dict.

    index      a vault_notes.VaultIndex (metadata only);
    legacy     a fabric.LegacyAreas (the owner and routes to evaluate);
    catalog    [(cid, kind, stable_id)] of the ACTIVE compartments of this deployment;
    readers_of cid -> iterable of (type, subject) read-grant subjects of a project or group compartment."""
    by_stable = {(kind, sid): cid for cid, kind, sid in catalog}
    accounts = sorted(sid for _cid, kind, sid in catalog if kind == "personal")
    rows = collections.Counter()      # (area, target, kind) -> items
    tagged = collections.Counter()    # area -> items its own tag keeps in a Project
    hidden = collections.Counter()    # area -> tombstoned or retracted items (served to nobody today)
    per_target = collections.Counter()
    for entry in index.entries:
        if entry.root_kind != "base" or entry.base_scope not in fabric.LEGACY_BASES:
            continue
        area = area_of(entry.path)
        if entry.tombstoned_or_retracted:
            hidden[area] += 1
            continue
        if tagged_project(entry, lambda pid: ("project", pid) in by_stable) is not None:
            tagged[area] += 1
            continue
        to = legacy.target(entry.path)
        rows[(area, to, kind_of(entry))] += 1
        per_target[to] += 1

    def target_readers(to):
        """(user ids, group ids, present) after the switch."""
        if to == "public":
            return ALL, [], ("base", "kf:public") in by_stable
        if to == "owner":
            return [legacy.owner], [], ("personal", legacy.owner) in by_stable
        kind, sid = to.split(":", 1)
        cid = by_stable.get((kind, sid))
        if cid is None:
            return [], [], False
        subjects = sorted(set(readers_of(cid)))
        return ([s for t, s in subjects if t == "user"], [s for t, s in subjects if t == "group"], True)

    targets = {}
    for to in sorted(per_target):
        users, groups, present = target_readers(to)
        keep = accounts if users == ALL else sorted(set(users))
        targets[to] = {
            "items": per_target[to],
            "compartmentPresent": present,
            "readersAfter": "every admitted principal" if users == ALL else keep,
            "groupReadersAfter": groups,
            "accountsLosing": [] if users == ALL else [a for a in accounts if a not in set(keep)],
        }
    lost_by_account = {a: sum(t["items"] for t in targets.values() if a in t["accountsLosing"]) for a in accounts}
    projects = []
    for cid, kind, sid in sorted(catalog, key=lambda r: r[2]):
        if kind != "project":
            continue
        subjects = sorted(set(readers_of(cid)))
        users = [s for t, s in subjects if t == "user"]
        projects.append({
            "project": sid,
            "readerAccounts": users,
            "readerGroups": [s for t, s in subjects if t == "group"],
            "routedIn": per_target.get("project:" + sid, 0),
            # Before M every old-area item is readable by every admitted principal, so nobody gains; a reader loses
            # every moved item whose target does not read it.
            "lose": {a: lost_by_account.get(a, 0) for a in users if lost_by_account.get(a, 0)},
            "gain": {},
        })
    owner_lacks = sum(1 for pr in projects if legacy.owner not in pr["readerAccounts"])
    return {
        "fullReader": {
            "only": legacy.owner,
            "projectsWithoutOwnerDirectRead": owner_lacks,
            "effect": FULL_READER_EFFECT,
        },
        "nativeShared": {
            "present": ("base", "rb:shared") in by_stable,
            "notes": None,
            "why": NATIVE_SHARED_WHY,
        },
        "owner": legacy.owner,
        "ownerCompartmentPresent": ("personal", legacy.owner) in by_stable,
        "routes": [{"prefix": p, "select": s, "to": t} for p, s, t in legacy.routes],
        "indexBuiltAt": getattr(index, "built_at", None),
        "indexComplete": bool(getattr(index, "complete", False)),
        "totals": {"moving": sum(per_target.values()), "taggedStay": sum(tagged.values()),
                   "hidden": sum(hidden.values())},
        "areas": [{"area": a, "to": t, "kind": k, "items": n} for (a, t, k), n in sorted(rows.items())],
        "taggedStay": dict(sorted(tagged.items())),
        "hidden": dict(sorted(hidden.items())),
        "targets": targets,
        "exportedAccounts": len(accounts),
        "lostByAccount": {a: n for a, n in lost_by_account.items() if n},
        "projects": projects,
    }


def render(result):
    """Plain text for the dispatcher: counts and ids only."""
    out = ["Slice M dry run (read-only; counts only)",
           "owner %s (personal compartment %s)" % (result["owner"],
                                                   "present" if result["ownerCompartmentPresent"] else "MISSING"),
           "index complete: %s" % result["indexComplete"],
           "routes: %s" % (json.dumps(result["routes"]) if result["routes"] else "none (everything to the owner)"),
           "totals: moving %(moving)d, stay in their Project by tag %(taggedStay)d, hidden %(hidden)d" % result["totals"],
           "", "area / folder                  target                                         kind        items"]
    for row in result["areas"]:
        out.append("%-30s %-46s %-10s %6d" % (row["area"], row["to"], row["kind"], row["items"]))
    for label, key in (("stay in their Project by their own tag", "taggedStay"), ("hidden already", "hidden")):
        if result[key]:
            out.append("")
            out.append(label + ":")
            out.extend("  %-30s %6d" % (a, n) for a, n in result[key].items())
    out += ["", "targets:"]
    for to, t in result["targets"].items():
        readers = t["readersAfter"] if isinstance(t["readersAfter"], str) else ", ".join(t["readersAfter"]) or "nobody"
        out.append("  %s: %d items; compartment %s; readers after: %s%s" % (
            to, t["items"], "present" if t["compartmentPresent"] else "MISSING (read by nobody)", readers,
            ("; groups: " + ", ".join(t["groupReadersAfter"])) if t["groupReadersAfter"] else ""))
        out.append("    exported accounts losing these items: %s" % (", ".join(t["accountsLosing"]) or "none"))
    out += ["", "exported accounts: %d; items lost per account: %s" % (
        result["exportedAccounts"], json.dumps(result["lostByAccount"]) if result["lostByAccount"] else "none")]
    fr, ns = result["fullReader"], result["nativeShared"]
    out += ["", "full reader: only %s; Projects she has no direct read grant on: %d" % (
        fr["only"], fr["projectsWithoutOwnerDirectRead"]), "  " + fr["effect"]]
    out += ["", "native store shared base rb:shared: %s; notes: %s" % (
        "present" if ns["present"] else "not in the catalog", "unknown" if ns["notes"] is None else ns["notes"]),
        "  " + ns["why"]]
    out += ["", "projects (readers who lose or gain old-area items):"]
    for p in result["projects"]:
        if p["lose"] or p["gain"] or p["routedIn"]:
            out.append("  %s: readers %d, groups %d, routed in %d, lose %s, gain %s" % (
                p["project"], len(p["readerAccounts"]), len(p["readerGroups"]), p["routedIn"],
                json.dumps(p["lose"]), json.dumps(p["gain"]) if p["gain"] else "none"))
    if not any(p["lose"] or p["gain"] or p["routedIn"] for p in result["projects"]):
        out.append("  none")
    return "\n".join(out) + "\n"


# ---- authority store readers (read-only) ------------------------------------------------------------------------
class _SqliteCatalog:
    """Read-only view of a SQLite authority store (opened mode=ro: nothing can be written)."""

    def __init__(self, path, deployment):
        self.uri = pathlib.Path(path).resolve().as_uri() + "?mode=ro"
        self.deployment = deployment

    def _query(self, sql, args):
        with sqlite3.connect(self.uri, uri=True) as c:
            return c.execute(sql, args).fetchall()

    def catalog(self):
        return [(r[0], r[1], r[2]) for r in self._query(
            "SELECT id,kind,stable_id FROM compartments WHERE deployment=? AND state='active'", (self.deployment,))]

    def readers(self, cid):
        return [(t, s) for t, s in self._query(
            "SELECT type,subject FROM grants WHERE compartment=? AND operation='read'", (cid,))]


class _PgCatalog:
    """Read-only view through the PostgreSQL authority adapter (the service's own read functions)."""

    def __init__(self, authority):
        self.authority = authority

    def catalog(self):
        return [(cid, kind, sid) for cid, kind, sid, _lbl in self.authority.active_compartments()]

    def readers(self, cid):
        subjects, _kind = self.authority.readers(cid)
        return sorted(subjects or ())


class _CatalogControl:
    """The lookups KnowledgeFabricDriver needs, answered from a catalog (never ensure_base: nothing is created)."""

    def __init__(self, rows):
        self.rows = rows

    def active_compartments(self):
        return [(cid, kind, sid, "") for cid, kind, sid in self.rows]


def _load(config_path):
    """(kf settings, catalog reader, deployment id) from a private deployment config; nothing is written."""
    raw = json.loads(pathlib.Path(config_path).read_text())
    if "control_db" in raw:
        kf = dict(raw.get("kf") or {})
        for d in raw.get("drivers") or ():
            if isinstance(d, dict) and d.get("type") == "kf":
                kf.update({k: v for k, v in d.items() if k != "type"})
        return kf, _SqliteCatalog(raw["control_db"], raw["issuer"]), raw["issuer"]
    from .foundation.postgres.deployment_config import load_api_config   # noqa: PLC0415
    from .foundation.postgres.governor_authority import PgGovernorAuthority   # noqa: PLC0415
    import psycopg   # noqa: PLC0415
    c = load_api_config(config_path)
    kf = dict(c.kf or {})
    for d in c.drivers or ():
        if d.get("type") == "kf":
            kf.update({k: v for k, v in d.items() if k != "type"})
    authority = PgGovernorAuthority(c.deployment.id, c.deployment.issuer, c.deployment.audience,
                                    lambda: psycopg.connect(c.native_conninfo, autocommit=False), chain=c.chain)
    return kf, _PgCatalog(authority), c.deployment.id


def run(kf, reader, deployment, owner=None, routes=None, fetch=None):
    """The dry run over one deployment: `owner`/`routes` override the configured setting (to evaluate before it is
    on). `fetch` replaces the broker linkgraph read (tests)."""
    from .drivers import vault_notes   # noqa: PLC0415
    owner = owner if owner is not None else kf.get("legacy_base_owner")
    if owner is None:
        raise ValueError("no owner: pass --owner or set kf.legacy_base_owner")
    legacy = fabric.LegacyAreas(owner, routes if routes is not None else kf.get("legacy_routes", []))
    rows = reader.catalog()
    if fetch is None:
        bases = {sid.split(":", 1)[1]: cid for cid, kind, sid in rows if kind == "base" and sid.startswith("kf:")}
        if not {name for name, _p, _c in fabric.SCOPES} <= set(bases):
            raise ValueError("kf base compartments missing from the catalog")
        driver = fabric.KnowledgeFabricDriver(
            _CatalogControl(rows), deployment, kf.get("broker_url"), kf.get("credential_file"),
            fabric.IdentityMap(kf.get("identity_map", [])),
            base_ids={name: bases[name] for name, _p, _c in fabric.SCOPES},
            linkgraph_timeout_seconds=kf.get("linkgraph_timeout_seconds", 130.0),
            linkgraph_max_bytes=kf.get("linkgraph_max_bytes", 64 * 1024 * 1024))
        try:
            graph = driver.fetch_linkgraph()
        finally:
            driver.close()
    else:
        graph = fetch()
    index = vault_notes.VaultIndex(graph, time.time())
    return census(index, legacy, rows, reader.readers)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="relaybrain-legacy-areas", description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", required=True, help="the private deployment config the service runs with")
    parser.add_argument("--owner", help="evaluate this owner Account id instead of kf.legacy_base_owner")
    parser.add_argument("--routes", help="a JSON file with a legacy_routes list to evaluate instead of the configured one")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        routes = json.loads(pathlib.Path(args.routes).read_text()) if args.routes else None
        kf, reader, deployment = _load(args.config)
        result = run(kf, reader, deployment, owner=args.owner, routes=routes)
    except (ValueError, KeyError, OSError, StoreUnavailable) as error:
        # Reasons are fixed setting names or exception types: never a credential, path content or note text.
        print("relaybrain-legacy-areas: refused (%s)" % (error if isinstance(error, ValueError) else type(error).__name__),
              file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n" if args.json else render(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
