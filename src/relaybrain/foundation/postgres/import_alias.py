"""Old `kf:` refs after the cut: the alias get (stand-alone design v0.2 sections 4.3 and 4.6; act B item N1).

Handles never expire. A handle sealed before act B pins a descriptor version that declares the `kf:*` categories and
a `kf:` ref; after act B no driver serves `kf:` refs any more. The core re-checks every get answer against the PINNED
version (KnowledgeGetExecutor validateV2KnowledgeContent: same compartment id as the handle, a category the pinned
version declares and the pinned filter admits). So a get on an old `kf:` ref that `rb_import.ref_map` (migration 0033,
written by relaybrain-import-vault) maps is answered with the mapped native object's CURRENT bytes, in the SAME
compartment (the importer wrote it into the compartment the Fabric driver resolved, so it equals the handle's), under
the ORIGINAL category `ref_map.kf_category`, which is the one the pinned version declares.

What the alias never does:
- it never widens access: the native object's own scope check runs exactly as for a get on its native ref (compartment
  in the caller's current scope, content kind, live head; for a document its original live, not paused, not erased),
  and every refusal answers like an absent ref;
- it never answers a ref a driver still serves (while the `kf` driver is configured, it answers `kf:` refs itself);
- it never invents a field: the answer is an ordinary sourceGetResponse (no `superseded` on get; see docs);
- it never answers an unmapped ref, an object whose kind disagrees with the map row, or a category outside the seven
  the 0033 CHECK admits.

The map is read through `rb_import.mapped_ref` (bound to the native login's deployment and chain, 0033 +
provision-import.sql) in capability mode, and from `rb_import.ref_map` directly in direct mode. A store without 0033, or
a login that was not granted the read, has no map: every `kf:` ref then answers like an absent ref (fail closed).
"""
from dataclasses import dataclass
import re

KF_PREFIX = "kf:"
# Exactly the kf_category values the 0033 CHECK on rb_import.ref_map admits.
ALIAS_CATEGORIES = frozenset(("kf:private", "kf:project", "kf:shared", "kf:source", "kf:public", "kf:group",
                              "kf:attachment"))
ATTACHMENT_CATEGORY = "kf:attachment"
NOTE_CATEGORY_PREFIX = "relaybrain:note-"
DOCUMENT_CATEGORY = "relaybrain:document"
_KF_REF = re.compile(r"kf:[!-~]+")
_NATIVE_REF = re.compile(r"(note|doc)/[0-9a-f]{32}")

# Capability mode: the bound definer, present and executable by this login.
MAPPED_PRESENT_SQL = (
    "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace"
    " WHERE n.nspname='rb_import' AND p.proname='mapped_ref' AND has_schema_privilege(n.oid,'USAGE')"
    " AND has_function_privilege(p.oid,'EXECUTE')) AS present")
MAPPED_SQL = "SELECT note_ref, target_kind, kf_category FROM rb_import.mapped_ref(%s,%s,%s)"
# Direct mode: the table, present and readable by this login.
DIRECT_PRESENT_SQL = (
    "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace"
    " WHERE n.nspname='rb_import' AND c.relname='ref_map' AND has_schema_privilege(n.oid,'USAGE')"
    " AND has_table_privilege(c.oid,'SELECT')) AS present")
DIRECT_SQL = "SELECT note_ref, target_kind, kf_category FROM rb_import.ref_map WHERE deployment_id=%s AND kf_ref=%s"


@dataclass(frozen=True)
class Alias:
    kf_ref: str
    native_ref: str
    target_kind: str
    kf_category: str


def wanted(reference):
    """True for a syntactically valid `kf:` ref (the only refs the alias ever looks up)."""
    return (isinstance(reference, str) and reference.startswith(KF_PREFIX) and len(reference) <= 512
            and _KF_REF.fullmatch(reference) is not None)


def _value(row, index, name):
    if row is None:
        return None
    return row[name] if isinstance(row, dict) or hasattr(row, "keys") else row[index]


def _rows(cursor, sql, params=None):
    result = cursor.execute(sql, params) if params is not None else cursor.execute(sql)
    source = result if result is not None and hasattr(result, "fetchall") else cursor
    return source.fetchall()


def lookup(cursor, deployment, chain, reference, repository=None):
    """The map row of `reference` as an Alias, or None (unmapped, malformed, or no readable map)."""
    if not wanted(reference):
        return None
    present = _rows(cursor, MAPPED_PRESENT_SQL if repository is not None else DIRECT_PRESENT_SQL)
    if not present or _value(present[0], 0, "present") is not True:
        return None
    if repository is not None:
        rows = _rows(cursor, MAPPED_SQL, (deployment, chain, reference))
    else:
        rows = _rows(cursor, DIRECT_SQL, (deployment, reference))
    if len(rows) != 1:
        return None
    native = _value(rows[0], 0, "note_ref")
    kind = _value(rows[0], 1, "target_kind")
    category = _value(rows[0], 2, "kf_category")
    if not (isinstance(native, str) and _NATIVE_REF.fullmatch(native) and category in ALIAS_CATEGORIES):
        return None
    if kind == "note" and native.startswith("note/") and category != ATTACHMENT_CATEGORY:
        return Alias(reference, native, kind, category)
    if kind == "document" and native.startswith("doc/") and category == ATTACHMENT_CATEGORY:
        return Alias(reference, native, kind, category)
    return None


def head_agrees(alias, head_category):
    """The native head the alias resolved to is of the kind its map row names (a note head for a note row, an original
    document head for an attachment row); anything else is answered like an absent ref."""
    if alias.target_kind == "note":
        return isinstance(head_category, str) and head_category.startswith(NOTE_CATEGORY_PREFIX)
    return head_category == DOCUMENT_CATEGORY
