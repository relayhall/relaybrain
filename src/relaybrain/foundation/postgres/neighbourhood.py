"""The neighbourhood read of a note (notes design v1.2 section 6, slice D-3).

POST /knowledge/notes/neighbourhood on the native source answers, for one start note the caller may get, the notes
linked to it and from it, to depth 1 or 2, one page of at most PAGE_NODES neighbours at a time, plus the start note's
Report and Task links as ids with their cited revisions. The core unseals the caller's handle into the request's
(ref, compartment_id, filter), seals every returned ref into a handle, drops every Report or Task link its caller
cannot read, and seals the `after` cursor; the caller never sees a raw ref or cursor.

The rules, as section 6 states them:
- the start note passes the get arms (native.Source.hydrate: current head, active Compartment of the caller's scope,
  the filter, the CAS bytes; plus the request's compartment and the note shape), else the get refusal, byte for byte;
- the traversal is ONE statement over rb_notes.links joined to the heads and the Compartments under the caller's read
  scope (the R-b prefilter of lexical.template.sql). Every step of the walk lands only on a note the caller may read
  (current head, not tombstoned, active Compartment in the scope, the caller's filter), so
  it never traverses THROUGH a hidden note and never returns one; a link counts only when it was written by the
  CURRENT version of a readable note (a retired note's links stop counting; an erased note has none);
- the page cap and the order (depth, then ref in "C" order) apply AFTER that filter: the statement asks for
  PAGE_NODES + 1 rows of the filtered set, and `truncated` is true only when that extra readable row exists; the
  `after` cursor names the last released node's (depth, ref), so the next page continues the same filtered set;
- every released note (the start and the page) passes the final access check before release (final_access.finalize,
  which re-reads each head under current authority and refuses the whole answer on any change), and the read is
  audited as tool 'get' with the released refs in element 17 (at most 25: the start note plus PAGE_NODES);
- the answer carries no count of anything omitted.

Two statement forms, one text: STATEMENT (direct mode, the isolated owner-fixture path) and the body of the proposed
function rb_notes.neighbourhood (capability mode, the production path, where the native login reads no table itself);
REFERENCES likewise for rb_notes.note_references. capability_sql() renders the direct text into the function body,
and tests/test_note_neighbourhood.py pins that the proposal (docs/proposals/0020-note-neighbourhood/) carries exactly
that rendering.
"""
import json
import re

from . import access_encoding as enc
from . import notes

MAX_DEPTH = 2
PAGE_NODES = 24                     # + the start note = 25 released refs, the access audit's element-17 bound (0003)
ROW_LIMIT = PAGE_NODES + 1          # one lookahead row decides `truncated` after the scope filter
MAX_REFERENCES = 200                # a note version carries at most 200 links (0017)
CURSOR = re.compile(r"([12]):(note/[0-9a-f]{32})")
REQUEST_KEYS = frozenset(("protocol_version", "assertion", "ref", "compartment_id", "filter", "depth", "after"))

# The readable predicate of every step, over a head `h` joined to its Compartment `c`: exactly the R-b prefilter of
# search (lexical.QUERY): current head, not tombstoned, active Compartment of the caller's scope, the caller's filter.
# An erased note keeps its tombstone (0014/0017), so the tombstone hides it; its link rows are gone. The rows the walk
# can reach are notes by the store's own constraints (a link's target is a note ref, its from_ref a note row).
READABLE = """NOT h.tombstoned AND c.state='active'
  AND h.compartment_id=ANY(%(compartments)s::uuid[]) AND h.kind=ANY(%(kinds)s::text[])
  AND (%(categories)s::text[] IS NULL OR h.category=ANY(%(categories)s::text[]))"""

STATEMENT = """WITH RECURSIVE walk(ref,depth,linked,backlinked) AS (
 SELECT h.ref,0,false,false
 FROM rb_publication.heads h
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 WHERE h.deployment_id=%(deployment)s AND h.ref=%(start)s AND """ + READABLE + """
 UNION ALL
 SELECT h.ref,w.depth+1,e.linked,e.backlinked
 FROM walk w
 CROSS JOIN LATERAL (
  SELECT l.target AS ref,true AS linked,false AS backlinked
  FROM rb_publication.heads f
  JOIN rb_notes.links l ON l.deployment_id=f.deployment_id AND l.from_ref=f.ref AND l.from_version=f.publication_version
  WHERE f.deployment_id=%(deployment)s AND f.ref=w.ref AND l.link_kind='note'
  UNION ALL
  SELECT l.from_ref AS ref,false AS linked,true AS backlinked
  FROM rb_notes.links l
  JOIN rb_publication.heads f ON f.deployment_id=l.deployment_id AND f.ref=l.from_ref AND f.publication_version=l.from_version
  WHERE l.deployment_id=%(deployment)s AND l.link_kind='note' AND l.target=w.ref
 ) e
 JOIN rb_publication.heads h ON h.deployment_id=%(deployment)s AND h.ref=e.ref
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 WHERE w.depth<%(depth)s AND """ + READABLE + """
),
nearest AS (
 SELECT w.ref,min(w.depth) AS depth FROM walk w WHERE w.ref<>%(start)s GROUP BY w.ref
)
SELECT n.ref,n.depth,bool_or(w.linked) AS linked,bool_or(w.backlinked) AS backlinked
 FROM nearest n JOIN walk w ON w.ref=n.ref AND w.depth=n.depth
 WHERE %(after_depth)s::integer IS NULL OR n.depth>%(after_depth)s::integer
  OR (n.depth=%(after_depth)s::integer AND n.ref COLLATE "C">%(after_ref)s::text COLLATE "C")
 GROUP BY n.ref,n.depth
 ORDER BY n.depth ASC,n.ref COLLATE "C" ASC LIMIT %(limit)s"""

# The start note's Report and Task links at its current version, each (kind, id, cited revision) once.
REFERENCES = """SELECT DISTINCT l.link_kind,l.target,l.cited_revision
 FROM rb_publication.heads h
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 JOIN rb_notes.links l ON l.deployment_id=h.deployment_id AND l.from_ref=h.ref AND l.from_version=h.publication_version
 WHERE h.deployment_id=%(deployment)s AND h.ref=%(start)s AND """ + READABLE + """
  AND l.link_kind IN ('report','task')
 ORDER BY l.link_kind ASC,l.target ASC,l.cited_revision ASC LIMIT %(references)s"""

CAPABILITY_STATEMENT = ("SELECT ref,depth,linked,backlinked FROM rb_notes.neighbourhood"
                        "(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)")
CAPABILITY_REFERENCES = "SELECT link_kind,target,cited_revision FROM rb_notes.note_references(%s,%s,%s,%s,%s,%s,%s)"
PARAMETER = re.compile(r"%\((\w+)\)s")


def capability_sql(statement):
    """The direct statement as the body of its proposed SECURITY DEFINER function: every %(name)s becomes p_name."""
    return PARAMETER.sub(lambda m: "p_" + m.group(1), statement)


def request(r):
    """The validated (depth, after) of a neighbourhood request; ValueError on any other shape (invalid_request).

    ref, compartment_id and filter are checked as a get's are; a ref that is not a note ref is NOT an invalid request
    but a refused one (the get refusal), decided in native.Source.prepare."""
    enc.require(type(r) is dict and set(r) <= REQUEST_KEYS, "neighbourhood keys")
    enc.require(r.get("protocol_version") == 2 and type(r.get("protocol_version")) is int, "protocol")
    enc.require(type(r.get("assertion")) is str and bool(r["assertion"]), "assertion")
    enc.ref(r.get("ref")); enc.uuid(r.get("compartment_id"))
    depth = r.get("depth", 1)
    enc.require(type(depth) is int and 1 <= depth <= MAX_DEPTH, "depth")
    after = r.get("after")
    if after is not None:
        enc.require(type(after) is str, "cursor")
        match = CURSOR.fullmatch(after)
        enc.require(match is not None and int(match.group(1)) <= depth, "cursor")
        after = (int(match.group(1)), match.group(2))
    return depth, after


def cursor(depth, ref):
    enc.require(type(depth) is int and 1 <= depth <= MAX_DEPTH and notes.is_note_ref(ref), "cursor node")
    return str(depth) + ":" + ref


def is_note_head(head):
    """A neighbourhood starts only at a note: a note ref (the store gives every note ref a note category)."""
    return notes.is_note_ref(head.reference)


def parameters(deployment, start, scope_ids, f, depth, after):
    return {"deployment": enc.uuid(deployment), "start": enc.ref(start),
            "compartments": sorted({enc.uuid(v) for v in scope_ids}), "kinds": list(f["kinds"]),
            "categories": f.get("categories"), "depth": depth,
            "after_depth": None if after is None else after[0], "after_ref": None if after is None else after[1],
            "limit": ROW_LIMIT, "references": MAX_REFERENCES}


def walk(cur, p, chain=None):
    """The filtered, ordered neighbour rows (ref, depth, linked, backlinked), at most ROW_LIMIT, and the start note's
    Report/Task references, in one transaction `cur` (statement_timeout and lock_timeout are its own)."""
    if chain is None:
        cur.execute(STATEMENT, p)
        rows = cur.fetchall()
        cur.execute(REFERENCES, p)
        references = cur.fetchall()
    else:
        cur.execute(CAPABILITY_STATEMENT, (p["deployment"], enc.uuid(chain), p["start"], p["compartments"], p["kinds"],
                                           p["categories"], p["depth"], p["after_depth"], p["after_ref"], p["limit"]))
        rows = cur.fetchall()
        cur.execute(CAPABILITY_REFERENCES, (p["deployment"], enc.uuid(chain), p["start"], p["compartments"], p["kinds"],
                                            p["categories"], p["references"]))
        references = cur.fetchall()
    enc.require(len(rows) <= ROW_LIMIT and len(references) <= MAX_REFERENCES, "row bound")
    out = []
    for ref, depth, linked, backlinked in rows:
        enc.require(notes.is_note_ref(ref) and ref != p["start"] and type(depth) is int and 1 <= depth <= p["depth"]
                    and type(linked) is bool and type(backlinked) is bool and (linked or backlinked), "walk row")
        out.append((ref, depth, linked, backlinked))
    enc.require(len({r[0] for r in out}) == len(out), "walk refs")
    refs = []
    for kind, target, revision in references:
        enc.require(kind in ("report", "task") and type(target) is str and type(revision) is str, "reference row")
        refs.append({"kind": kind, "id": target, "revision": revision})
    return out, refs


def body(response):
    return json.dumps(response, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
