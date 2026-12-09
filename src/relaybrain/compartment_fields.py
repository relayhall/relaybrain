"""The compartment kind and Project on every released knowledge item (design v0.2 section 3 G2/C1, slice S0b).

Every compartment object a knowledge answer releases (`{"id", "label"}` on a search hit, a get answer, a superseded
pointer, a notes-door node and a neighbourhood node) also carries:

  * `kind`: the compartment's kind, one of `personal`, `project`, `group`, `base`;
  * `project`: always and only when `kind` is `project`, the Project's stable id (the core's Project UUID, lower case).

The core's Project-coverage allow-list (slice S0a) admits an item for a Project-only caller only when `kind` is
`project` and `project` is one of the Projects that caller's coverage matched; it refuses an item with either field
missing. So this module never guesses: both fields come from the deployment's compartment catalog (the authority
table, `rb_authority.compartments` or the SQLite control's `compartments`), keyed by the compartment id the answer
already releases, never from a driver or a note. A compartment the catalog does not name, a kind outside the four
above (for example `repository`), or a Project compartment whose stable id is not a canonical UUID gets NEITHER field:
the core then sees today's wire, refuses the item for a Project-only caller and leaves every other caller unaffected.
`kind: "project"` is never sent alone (V-169 B1): the core reads that pair as a malformed placement and rejects the
item for every caller. Any `kind`/`project` already on an object is replaced or removed, so only the catalog speaks.

This is a wire addition only. The Guardian, the scope, the assertions and which items are released are unchanged.
"""
import re

WIRE_KINDS = ("personal", "project", "group", "base")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
_MAX_DEPTH = 8


def wire_fields(kind, stable_id):
    """The fields one compartment carries for (kind, stable_id) from the catalog; {} for anything outside the contract."""
    if not isinstance(kind, str) or kind not in WIRE_KINDS:
        return {}
    if kind == "project":
        # Both or neither: a Project without a usable id sends no placement at all (V-169 B1).
        if not (isinstance(stable_id, str) and _UUID.match(stable_id)):
            return {}
        return {"kind": "project", "project": stable_id.lower()}
    return {"kind": kind}


def _objects(node, depth=0):
    """Every released compartment object in an answer: a dict value under the key `compartment` with a string `id`."""
    if depth > _MAX_DEPTH:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "compartment" and isinstance(value, dict) and isinstance(value.get("id"), str):
                yield value
            else:
                yield from _objects(value, depth + 1)
    elif isinstance(node, list):
        for value in node:
            yield from _objects(value, depth + 1)


def compartment_ids(answer):
    """The compartment ids an answer releases, sorted."""
    return sorted({obj["id"] for obj in _objects(answer)})


def annotate(answer, catalog):
    """Set `kind`/`project` on every released compartment object of `answer` (in place) from `catalog`
    ({compartment id: (kind, stable_id)}); return `answer`."""
    for obj in _objects(answer):
        obj.pop("kind", None)
        obj.pop("project", None)
        meta = catalog.get(obj["id"]) if catalog else None
        if meta is not None:
            obj.update(wire_fields(meta[0], meta[1]))
    return answer


def catalog_from_control(control, ids):
    """{id: (kind, stable_id)} for `ids` from a Guardian control: the PostgreSQL authority adapter (`catalog()`) or the
    SQLite `Control` (`compartments` table). {} when there is no control or no id. Errors propagate (the caller
    answers unavailable rather than an answer that cannot state its compartments)."""
    ids = sorted({i for i in ids if isinstance(i, str)})
    if not ids or control is None:
        return {}
    if getattr(control, "is_pg_authority", False) or (hasattr(control, "catalog") and not hasattr(control, "connect")):
        rows = control.catalog()
        return {cid: (meta[0], meta[1]) for cid, meta in rows.items() if cid in ids}
    if hasattr(control, "connect"):
        marks = ",".join("?" for _ in ids)
        with control.connect() as c:
            rows = c.execute("SELECT id, kind, stable_id FROM compartments WHERE id IN (" + marks + ")", ids).fetchall()
        return {str(r[0]): (r[1], r[2]) for r in rows}
    return {}


def annotate_from_control(answer, control):
    """`annotate(answer, ...)` with the catalog read from `control` for exactly the ids the answer releases."""
    ids = compartment_ids(answer)
    return annotate(answer, catalog_from_control(control, ids) if ids else {})
