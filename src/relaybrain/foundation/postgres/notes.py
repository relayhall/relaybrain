"""Native note storage: refs, note types and their categories (notes design v1.2 sections 2.2 and 2.3, slice D-1).

A note in the native store is a head of rb_publication.heads with kind 'docs' and category 'relaybrain:note-<type>',
plus its row in rb_notes.notes (proposed migration 0017_notes, docs/proposals/0017-notes/). Its ref is
'note/<32 hex random>', chosen here at create from the operating system's random source: no title, slug, owner or
compartment is in it. The store accepts a note head only from relaybrain_governor and only in that shape.

Six note types get special treatment (a declared category, navigation); other types matching TYPE_PATTERN are free
values with the same category rule. The native source declares the six categories in its descriptor list
(declared_categories, used by runtime_pg.build_native), so the core's category narrowing can filter by note type; the
two document categories (document-door design 2.1) are declared after them.
"""
import re
import secrets

NOTE_TYPES = ("note", "moc", "architecture", "decision", "session", "howto")
CATEGORY_PREFIX = "relaybrain:note-"
NOTE_CATEGORIES = tuple(CATEGORY_PREFIX + t for t in NOTE_TYPES)
DOCUMENT_CATEGORIES = ("relaybrain:document", "relaybrain:document-text")
RELAYHALL_KIND_CATEGORIES = {
    "relayhall-report": "relayhall:report",
    "relayhall-task": "relayhall:task",
    "relayhall-project": "relayhall:project",
}
TYPE_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,31}")
REF_PREFIX = "note/"
REF_PATTERN = re.compile(r"note/[0-9a-f]{32}")
REF_RANDOM_BYTES = 16
SHARED_STABLE_ID = "rb:shared"
PUBLIC_STABLE_ID = "rb:public"
GOVERNOR_ROLE = "relaybrain_governor"


def note_category(note_type):
    """The head category of a note of `note_type`."""
    if type(note_type) is not str or TYPE_PATTERN.fullmatch(note_type) is None:
        raise ValueError("note type")
    return CATEGORY_PREFIX + note_type


def new_note_ref(random_hex=secrets.token_hex):
    """A fresh note ref: 'note/' + 32 hex digits of operating-system randomness (128 bits)."""
    ref = REF_PREFIX + random_hex(REF_RANDOM_BYTES)
    if REF_PATTERN.fullmatch(ref) is None:
        raise ValueError("note ref")
    return ref


def is_note_ref(value):
    return type(value) is str and REF_PATTERN.fullmatch(value) is not None


def declared_categories(categories):
    """The configured categories, in their order, followed by every note category and then every document category
    (document-door design 2.1 and section 16 DD-1 "descriptor categories") the configuration does not list."""
    configured = tuple(categories)
    return configured + tuple(c for c in NOTE_CATEGORIES + DOCUMENT_CATEGORIES if c not in configured)


def derive_api_categories(configured=None, *, ingest_cfg=None, codemap_enabled=False):
    """Preserve configured categories and auto-derive categories required by enabled ingest/codemap features."""
    base = list(configured) if configured else ["relaybrain:note"]
    out = list(declared_categories(base))
    src = ingest_cfg.get("relayhall_source") if isinstance(ingest_cfg, dict) else None
    if isinstance(src, dict):
        kinds = src.get("kinds")
        if not isinstance(kinds, (list, tuple)) or not kinds:
            kinds = ("relayhall-report", "relayhall-task")
        for kind in kinds:
            cat = RELAYHALL_KIND_CATEGORIES.get(kind)
            if cat and cat not in out:
                out.append(cat)
    if codemap_enabled and "relaybrain:codemap" not in out:
        out.append("relaybrain:codemap")
    return out
