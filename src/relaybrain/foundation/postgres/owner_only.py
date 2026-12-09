"""Imported private Fabric objects stay owner-only (owner ruling E1439 (1), confirming D-41; card 029705b4; V-184).

The Knowledge Fabric released every note and attachment it mapped to a personal compartment to that compartment's own
Account only (drivers/fabric.py: owner_only, `_owns`; a personal consent never reached it). Natively, a personal
compartment's objects follow its read grants, a consent included. The ruling keeps the Fabric's rule for what was
imported: an object the importer brought in (a row in rb_import.ref_map, migration 0033) whose head sits in a personal
compartment is released only from the caller's OWN personal compartments (the scope's owned_compartment_ids), whatever
other grant (a personal consent, an operator or group grant) covers that compartment. There is no administrator
exception: the native read has none (its scope is grants only). A native object in the same compartment keeps following
the compartment's grants.

The store says which objects the rule covers: rb_import.owner_only_refs and rb_import.owner_only_compartments
(migration 0034, bound to the native login like rb_import.mapped_ref) in capability mode (`chain` given), the same
statements on the tables in direct mode (`chain` None). Two questions only:
- hidden_refs: which of these heads may this caller not see?  (per object, exact)
- hidden_compartments: which compartments of this caller's scope hold objects it may not see?  (for the reads that
  aggregate or walk: they leave such a compartment out entirely, fail closed)

Where it is applied (every native read path):
- native.Source._native_head: get, the alias get of an old `kf:` ref, every search and explain candidate, a
  neighbourhood start (a hidden object answers exactly like an unknown id);
- final_access.finalize and confirm_current: the final re-check of every released native head;
- the notes door (notes_adapter): the start of links/backlinks, and the links, backlinks, list rows and edges per
  object; the list's clusters and galaxy (aggregates) leave out hidden_compartments;
- the neighbourhood walk (native.Source.neighbourhood): traverses no compartment of hidden_compartments, so it never
  walks to or through a hidden note;
- own statistics (stats_door): count no compartment of hidden_compartments.
The document door (governor document_status, documents_resolve) and the Governor's native reads already release a
personal compartment's objects to its owner only.

Presence: in capability mode the rule needs both functions executable by the login; in direct mode it needs
rb_import.ref_map readable. Without them nothing was imported into this store (the importer refuses to write unless the
native login holds both functions: vault_import.PgStore.read_guard_ready), so nothing is hidden. One state fails closed
instead: in capability mode the login executes 0033's rb_import.mapped_ref (the import map is provisioned, so objects
may have been imported) but not both 0034 functions (0034 applied without provision-import.sql re-run, or not applied):
every read that would ask the rule is refused as StoreUnavailable until the grants are in place.
"""
import re

from ...control import StoreUnavailable

MAX_ITEMS = 1024
_REF = re.compile(r"(?:note/[0-9a-f]{32}|doc/[0-9a-f]{32}(?:\.(?:text|transcript))?)")

FUNCTIONS = ("owner_only_refs", "owner_only_compartments")
# n: the 0034 functions this login executes; m: whether it executes 0033's mapped_ref (imports possible).
CAP_PRESENT_SQL = (
    "SELECT count(*) FILTER (WHERE p.proname IN ('owner_only_refs','owner_only_compartments')) AS n,"
    " count(*) FILTER (WHERE p.proname='mapped_ref') AS m"
    " FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace"
    " WHERE n.nspname='rb_import' AND p.proname IN ('owner_only_refs','owner_only_compartments','mapped_ref')"
    " AND has_schema_privilege(n.oid,'USAGE') AND has_function_privilege(p.oid,'EXECUTE')")
DIRECT_PRESENT_SQL = (
    "SELECT count(*) AS n FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace"
    " WHERE n.nspname='rb_import' AND c.relname='ref_map' AND has_schema_privilege(n.oid,'USAGE')"
    " AND has_table_privilege(c.oid,'SELECT')")

REFS_CAP_SQL = "SELECT ref, compartment_id::text AS compartment_id FROM rb_import.owner_only_refs(%s,%s,%s::text[])"
COMPARTMENTS_CAP_SQL = ("SELECT compartment_id::text AS compartment_id"
                        " FROM rb_import.owner_only_compartments(%s,%s,%s::uuid[])")
# Direct mode: the bodies of the two 0034 functions on the tables (the parity check's native side reads these too).
REFS_DIRECT_SQL = (
    "SELECT DISTINCT r.x AS ref, h.compartment_id::text AS compartment_id FROM unnest(%s::text[]) AS r(x)"
    " JOIN rb_import.ref_map m ON m.deployment_id=%s"
    "  AND m.note_ref=CASE WHEN starts_with(r.x,'doc/') THEN left(r.x,36) ELSE r.x END"
    " JOIN rb_publication.heads h ON h.deployment_id=m.deployment_id AND h.ref=m.note_ref"
    " JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id"
    " WHERE c.kind='personal'")
COMPARTMENTS_DIRECT_SQL = (
    "SELECT c.id::text AS compartment_id FROM rb_authority.compartments c"
    " WHERE c.deployment_id=%s AND c.id=ANY(%s::uuid[]) AND c.kind='personal'"
    " AND EXISTS(SELECT 1 FROM rb_publication.heads h"
    "  JOIN rb_import.ref_map m ON m.deployment_id=h.deployment_id AND m.note_ref=h.ref"
    "  WHERE h.deployment_id=c.deployment_id AND h.compartment_id=c.id AND NOT h.tombstoned)")


def owned_of(scope):
    """The caller's own personal compartments: PrefilterScope.owned_compartment_ids (or a Scope's `owned`)."""
    owned = getattr(scope, "owned_compartment_ids", None)
    if owned is None:
        owned = getattr(scope, "owned", ())
    return frozenset(str(c) for c in owned)


def _rows(cursor, sql, params):
    result = cursor.execute(sql, params)
    source = result if result is not None and hasattr(result, "fetchall") else cursor
    return source.fetchall()


def _value(row, index, name):
    return row[name] if isinstance(row, dict) or hasattr(row, "keys") else row[index]


def _present(cursor, chain):
    rows = _rows(cursor, CAP_PRESENT_SQL if chain is not None else DIRECT_PRESENT_SQL, None)
    if chain is None:
        return bool(rows) and int(_value(rows[0], 0, "n")) == 1
    if rows and int(_value(rows[0], 0, "n")) == len(FUNCTIONS):
        return True
    if rows and int(_value(rows[0], 1, "m")) > 0:
        # The import map is provisioned for this login but the rule is not: fail closed.
        raise StoreUnavailable("owner-only rule unavailable")
    return False


def _chunks(values):
    values = sorted(values)
    for start in range(0, len(values), MAX_ITEMS):
        yield values[start:start + MAX_ITEMS]


def hidden_refs(cursor, deployment, chain, items, owned):
    """The refs among `items` ((ref, compartment id) of native heads the caller may otherwise read) that the caller may
    NOT read: imported objects of a personal compartment that is not one of `owned`. `chain` None = direct mode."""
    owned = frozenset(owned)
    refs = {ref for ref, compartment in items
            if str(compartment) not in owned and isinstance(ref, str) and _REF.fullmatch(ref)}
    if not refs or not _present(cursor, chain):
        return frozenset()
    hidden = set()
    for chunk in _chunks(refs):
        rows = (_rows(cursor, REFS_CAP_SQL, (deployment, chain, chunk)) if chain is not None
                else _rows(cursor, REFS_DIRECT_SQL, (chunk, deployment)))
        hidden.update(_value(r, 0, "ref") for r in rows if str(_value(r, 1, "compartment_id")) not in owned)
    return frozenset(hidden)


def hidden_compartments(cursor, deployment, chain, compartments, owned):
    """The compartments among `compartments` (the caller's scope) that hold objects the caller may NOT read: personal
    compartments other than `owned` that hold a live imported object. `chain` None = direct mode."""
    owned = frozenset(owned)
    candidates = {str(c) for c in compartments} - owned
    if not candidates or not _present(cursor, chain):
        return frozenset()
    hidden = set()
    for chunk in _chunks(candidates):
        rows = (_rows(cursor, COMPARTMENTS_CAP_SQL, (deployment, chain, chunk)) if chain is not None
                else _rows(cursor, COMPARTMENTS_DIRECT_SQL, (deployment, chunk)))
        hidden.update(str(_value(r, 0, "compartment_id")) for r in rows)
    return frozenset(hidden & candidates)


def is_hidden(cursor, deployment, chain, head, scope):
    """True when the native head `head` (final_access.Head) is an imported object the caller holding `scope` may not
    read."""
    return bool(hidden_refs(cursor, deployment, chain, ((head.reference, head.compartment),), owned_of(scope)))
