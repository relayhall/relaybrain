"""The vault import's parity check (stand-alone design v0.2 section 4.2; the gate card adb54bc9 names).

Machine-checked, one report with numbers. It recomputes what the Fabric serves (through the broker, read routes only,
the KF driver's own compartment rules) and compares it with what the native store holds, element by element:

  counts       per compartment: readable Fabric notes (minus the import report's listed exclusions) = mapped native
               notes; every mapped note sits in the compartment the Fabric resolves for it; no map row is extra.
  content      for every mapped pair, the native body with its governed links rendered back to [[wikilinks]] hashes
               to the Fabric's current sha256 (the importer stores the Fabric bytes unchanged apart from the links).
  links        per note: the broker's own edges, mapped through the ref map, = the native link targets of the
               current version; edges to notes not imported are counted as unresolved (listed by the importer).
  attachments  every mapped attachment's native document holds the bytes the Fabric record names (sha256 from the
               broker's meta), is live, and is held for review exactly when it is non-personal and not text (G1).
  access       design 4.2 item 4, the authorization proof: for every mapped note and attachment, the set of principals
               that may read it BEFORE the cut (through the Fabric: the KF driver's compartment, released only from the
               owner's own scope when the driver marks it owner-only) equals the set that may read it AFTER (natively:
               the native object's compartment, while the object is live and readable, and only from the owner's own
               scope when the store's owner-only rule covers it: an imported object in a personal compartment, owner
               ruling E1439 (1), foundation/postgres/owner_only.py; the reader asks the store which mapped objects
               the rule covers, never assumes it). Readers come from the grant
               tables the Guardian's scope resolution reads (foundation/postgres/authority.RESOLVE_SQL): active `user:`
               principals and active `group:` bindings holding a read grant on the compartment, and `*` (every eligible
               principal) for an active base compartment; a compartment that is not active has none. Equal reader sets
               per item give equal readable-ref sets for every Account, whatever its group memberships (the core
               asserts those per request); the report also lists, per Account in the lifecycle snapshot (all, or 50
               sampled when there are more), how many mapped refs it reads before and after. A non-personal binary
               attachment the importer holds for review (G1) has no native reader until L8 releases it: it is listed as
               held, not counted as a mismatch, and the attachments element checks the hold itself.
  search       a fixed question set (JSONL: {"id", "q", "expect": [kf refs]}): recall@10 of the Fabric search and of
               the native keyword search (rb_lexical, the native login). ADVISORY: the binding search-quality gate is
               S3's (design 5.3, hybrid with the vector leg after act A); it never decides the result here.

RESULT is PASS only when counts, content, links, attachments and access all pass. The parity check reads; it never
writes.

`export_ref_map` writes the ref map for the search-quality gate (scripts/search_quality_gate.py, S3), format
relaybrain-ref-map-export/1: refs, categories and content digests only, never a body.
"""
import hashlib
import json
import re

from .control import StoreUnavailable
from .drivers import fabric
from . import vault_import

REPORT_FORMAT = "relaybrain-vault-parity/1"
REF_MAP_FORMAT = "relaybrain-ref-map-export/1"
_GOVERNED_LINK = re.compile(r"\[((?:\\[\[\]\\]|[^\[\]\r\n])*)\]\(rb:link/([0-9a-f]{32})\)")
_UNESCAPE_ANCHOR = re.compile(r"\\([\\\[\]])")
ELEMENTS = ("counts", "content", "links", "attachments", "access")
EVERYONE = "*"
ACCOUNT_SAMPLE = 50


def _anchor_unsafe_skipped_targets(restored_body, missing_want, index, note_maps):
    """Targets in `missing_want` whose every matching wikilink outside code in `restored_body` fails
    `vault_import.link_body`'s anchor gate (> MAX_ANCHOR or `_ANCHOR_UNSAFE`); any safe link keeps the mismatch."""
    saw_unsafe, saw_safe = set(), set()
    for is_code, chunk in vault_import._code_split(restored_body):
        if is_code:
            continue
        for raw in vault_import.vault_notes.LINK_RE.findall(chunk):
            target_path = index.resolve(raw)
            if target_path is None:
                continue
            mapping = note_maps.get(fabric.note_ref(target_path))
            if mapping is None or mapping["target_kind"] != "note":
                continue
            target_ref = mapping["note_ref"]
            if target_ref not in missing_want:
                continue
            if len(raw) > vault_import.MAX_ANCHOR or vault_import._ANCHOR_UNSAFE.search(raw):
                saw_unsafe.add(target_ref)
            else:
                saw_safe.add(target_ref)
    return saw_unsafe - saw_safe


def render_back(text, links):
    """The native body with every governed link of its current version written back as the wikilink it came from."""
    anchors = {row["token"][len("rb:link/"):]: row["anchor_text"] for row in links}

    def swap(match):
        token = match.group(2)
        raw_anchor = _UNESCAPE_ANCHOR.sub(r"\1", match.group(1))
        if token in anchors and anchors[token] == raw_anchor:
            return "[[" + raw_anchor + "]]"
        return match.group(0)
    return _GOVERNED_LINK.sub(swap, text)


def listed_exclusions(import_report):
    out = set()
    for refs in (import_report.get("excluded") or {}).values():
        out.update(refs)
    out.update(c["kf_ref"] for c in import_report.get("conflicts") or ())
    return out


def run_parity(source, reader, import_report, *, questions=None):
    graph = source.graph()
    nodes, edges = vault_import.graph_paths(graph)
    listed = listed_exclusions(import_report)
    refused = set(import_report.get("refused_links") or ())
    mappings = reader.mappings()
    note_maps = {k: v for k, v in mappings.items() if v["target_kind"] == "note"}
    expected, fabric_sha, owner_only = {}, {}, {}
    for path in sorted(nodes):
        node, kf_ref = nodes[path], fabric.note_ref(path)
        if node.get("tombstoned") is True or node.get("retracted") is True or len(kf_ref) > 512:
            continue
        try:
            text, _raw, sha, mapped = source.note(path)
        except vault_import.NotReadable:
            continue
        meta, _title, _snippet = fabric.title_and_snippet(path, text)
        where = source.compartment(path, mapped, meta)
        if where is None or kf_ref in listed:
            continue
        expected[kf_ref] = (str(where[0]), path)
        owner_only[kf_ref] = bool(where[2])
        fabric_sha[kf_ref] = sha

    # counts
    natives, by_comp, missing, extra, moved = {}, {}, [], [], []
    for kf_ref, (cid, _path) in expected.items():
        row = by_comp.setdefault(cid, {"compartment": cid, "fabric": 0, "native": 0})
        row["fabric"] += 1
        mapping = note_maps.get(kf_ref)
        state = reader.note(mapping["note_ref"]) if mapping else None
        if state is None or state["tombstoned"]:
            missing.append(kf_ref)
            continue
        natives[kf_ref] = state
        by_comp.setdefault(state["compartment_id"], {"compartment": state["compartment_id"], "fabric": 0,
                                                     "native": 0})["native"] += 1
        if state["compartment_id"] != cid:
            moved.append(kf_ref)
    for kf_ref in sorted(set(note_maps) - set(expected) - listed):
        extra.append(kf_ref)
    counts_ok = not missing and not extra and not moved and all(r["fabric"] == r["native"] for r in by_comp.values())
    counts = {"status": "PASS" if counts_ok else "FAIL", "fabric_total": len(expected),
              "native_total": len(natives), "listed_exclusions": len(listed),
              "by_compartment": sorted(by_comp.values(), key=lambda r: r["compartment"]),
              "missing": sorted(missing), "extra": extra, "compartment_mismatch": sorted(moved)}

    # content
    mismatched = []
    for kf_ref, state in sorted(natives.items()):
        body = render_back(state["body"].decode("utf-8"), state["links"])
        if hashlib.sha256(body.encode("utf-8")).hexdigest() != fabric_sha[kf_ref]:
            mismatched.append(kf_ref)
    content = {"status": "PASS" if not mismatched else "FAIL", "pairs": len(natives), "mismatched": mismatched}

    # links
    out_edges = {}
    for frm, to in edges:
        out_edges.setdefault(frm, set()).add(to)
    fabric_edges = native_resolved = unresolved = anchor_unsafe_skipped = 0
    link_bad = []
    index = None
    for kf_ref, state in sorted(natives.items()):
        path = expected[kf_ref][1]
        targets = out_edges.get(path, set())
        fabric_edges += len(targets)
        want = set()
        for target in targets:
            mapping = note_maps.get(fabric.note_ref(target))
            if mapping is None:
                unresolved += 1
            else:
                want.add(mapping["note_ref"])
        have = {row["target"] for row in state["links"]}
        native_resolved += len(have)
        if kf_ref in refused:
            continue
        missing_want = want - have
        if missing_want:
            if index is None:
                index = vault_import.vault_notes.VaultIndex(graph, 0.0)
            skipped = _anchor_unsafe_skipped_targets(
                render_back(state["body"].decode("utf-8"), state["links"]),
                missing_want,
                index,
                note_maps,
            )
            if skipped:
                anchor_unsafe_skipped += len(skipped)
                want = want - skipped
        if have != want:
            link_bad.append(kf_ref)
    links = {"status": "PASS" if not link_bad else "FAIL", "fabric_edges": fabric_edges,
             "native_resolved_targets": native_resolved, "unresolved_edges": unresolved,
             "refused_listed": len(refused), "anchor_unsafe_skipped": anchor_unsafe_skipped,
             "mismatched": link_bad}

    # attachments
    att_bad, verified = [], 0
    att_maps = {k: v for k, v in mappings.items() if v["target_kind"] == "document"}
    att_seen = {}
    for kf_ref, mapping in sorted(att_maps.items()):
        doc = reader.document(mapping["note_ref"])
        rid = kf_ref[len(fabric.ATTACHMENT_REF_PREFIX):]
        try:
            meta = source.attachment_meta(rid)
        except vault_import.NotReadable:
            meta = None
        att_seen[kf_ref] = (doc, meta)
        if doc is None or doc["tombstoned"] or meta is None or doc["sha256"] != meta["sha256"] \
                or doc["sha256"] != mapping["kf_content_sha256"] or doc["compartment_id"] != str(meta["compartment"]) \
                or doc["review_paused"] != (not meta["owner_only"] and not doc["media_type"].startswith("text/")):
            att_bad.append(kf_ref)
        else:
            verified += 1
    listed_att = sum(len(v) for v in ((import_report.get("attachments") or {}).get("excluded") or {}).values())
    attachments = {"status": "PASS" if not att_bad else "FAIL", "mapped": len(att_maps), "verified": verified,
                   "mismatched": att_bad, "listed_excluded": listed_att,
                   "derived_not_mapped": len((import_report.get("attachments") or {}).get("derived_not_mapped") or ())}

    access = run_access(reader, expected, owner_only, natives, att_seen, mappings)
    search = run_search(source, reader, mappings, questions)
    elements = {"counts": counts, "content": content, "links": links, "attachments": attachments, "access": access,
                "search": search}
    result = "PASS" if all(elements[e]["status"] == "PASS" for e in ELEMENTS) else "FAIL"
    return {"format": REPORT_FORMAT, "deployment": getattr(reader, "dep", None), "run_at": vault_import._utc(),
            "result": result, "elements": elements}


def item_readers(compartments, cid, owner_only):
    """The principals that may read an item in compartment `cid` (RESOLVE_SQL's grant rule): none for an unknown or
    inactive compartment; with `owner_only`, only the personal compartment's own principal, and only while it holds a
    read grant there (the scope's owned_compartment_ids)."""
    row = compartments.get(str(cid)) if cid is not None else None
    if row is None or row["state"] != "active":
        return frozenset()
    readers = frozenset(row["readers"]) | (frozenset((EVERYONE,)) if row["kind"] == "base" else frozenset())
    if owner_only:
        own = "user:" + str(row["stable_id"])
        return frozenset((own,)) if row["kind"] == "personal" and own in readers else frozenset()
    return readers


def _reads(readers, account):
    return EVERYONE in readers or ("user:" + account) in readers


def run_access(reader, expected, owner_only, natives, att_seen, mappings):
    """Design 4.2 item 4 (see the module text): per item, the readers before (Fabric) and after (native) are equal.
    AFTER applies the native owner-only rule exactly where the store says it covers the object (reader.owner_only_refs,
    the same statement the native read path asks), so an object the store treats as native is compared as native."""
    compartments = reader.compartment_readers()
    native_ref = {kf_ref: m["note_ref"] for kf_ref, m in mappings.items()}
    native_owner_only = frozenset(reader.owner_only_refs(sorted(
        {native_ref[k] for k in natives if k in native_ref} | {native_ref[k] for k in att_seen if k in native_ref})))
    items = {}                      # kf_ref -> (fabric compartment, before, after)
    for kf_ref, (cid, _path) in expected.items():
        before = item_readers(compartments, cid, owner_only[kf_ref])
        state = natives.get(kf_ref)
        after = (item_readers(compartments, state["compartment_id"], native_ref.get(kf_ref) in native_owner_only)
                 if state is not None else frozenset())
        items[kf_ref] = (cid, before, after)
    held = []
    for kf_ref, (doc, meta) in sorted(att_seen.items()):
        if meta is None:
            continue
        before = item_readers(compartments, str(meta["compartment"]), meta["owner_only"])
        live = doc is not None and not doc["tombstoned"] and not doc.get("erased", False)
        if live and doc["review_paused"] and not meta["owner_only"] and not doc["media_type"].startswith("text/"):
            held.append(kf_ref)
            continue
        after = (item_readers(compartments, doc["compartment_id"], native_ref.get(kf_ref) in native_owner_only)
                 if live and not doc["review_paused"] else frozenset())
        items[kf_ref] = (str(meta["compartment"]), before, after)
    mismatched, by_comp = [], {}
    for kf_ref, (cid, before, after) in sorted(items.items()):
        row = by_comp.setdefault(cid, {"compartment": cid, "kind": (compartments.get(cid) or {}).get("kind"),
                                       "items": 0, "mismatched": 0, "readers_before": set(), "readers_after": set()})
        row["items"] += 1
        row["readers_before"] |= before
        row["readers_after"] |= after
        if before != after:
            row["mismatched"] += 1
            mismatched.append({"kf_ref": kf_ref, "compartment": cid, "only_before": sorted(before - after),
                               "only_after": sorted(after - before)})
    accounts = sorted(reader.accounts())
    sampled = len(accounts) > ACCOUNT_SAMPLE
    if sampled:
        accounts = sorted(accounts, key=lambda a: hashlib.sha256(a.encode("utf-8")).hexdigest())[:ACCOUNT_SAMPLE]
    per_account = []
    for account in sorted(accounts):
        before = sum(1 for _c, b, _a in items.values() if _reads(b, account))
        after = sum(1 for _c, _b, a in items.values() if _reads(a, account))
        per_account.append({"account": account, "readable_before": before, "readable_after": after})
    return {"status": "PASS" if not mismatched else "FAIL", "items": len(items), "held_g1": held,
            "mismatched": mismatched,
            "by_compartment": [dict(r, readers_before=sorted(r["readers_before"]), readers_after=sorted(r["readers_after"]))
                               for r in sorted(by_comp.values(), key=lambda r: r["compartment"])],
            "accounts": {"total": len(reader.accounts()), "checked": len(per_account), "sampled": sampled,
                         "per_account": per_account,
                         "group_grants": "compared as group principals (equal reader sets hold for any membership)"}}


def recall(hits, expect):
    return len(set(hits[:10]) & set(expect)) / len(expect) if expect else 0.0


def run_search(source, reader, mappings, questions):
    if not questions or not getattr(reader, "search_enabled", hasattr(reader, "search")):
        return {"status": "NOT RUN", "questions": 0}
    back = {v["note_ref"]: k for k, v in mappings.items()}
    rows, f_total, n_total = [], 0.0, 0.0
    for q in questions:
        f_hits = source.search(q["q"], 10)
        n_hits = [back.get(ref, ref) for ref in reader.search(q["q"], 10)]
        f, n = recall(f_hits, q["expect"]), recall(n_hits, q["expect"])
        f_total, n_total = f_total + f, n_total + n
        rows.append({"id": q["id"], "fabric_recall_at_10": round(f, 4), "native_recall_at_10": round(n, 4)})
    f_avg, n_avg = f_total / len(questions), n_total / len(questions)
    return {"status": "ADVISORY PASS" if n_avg >= f_avg else "ADVISORY FAIL", "questions": len(questions),
            "fabric_recall_at_10": round(f_avg, 4), "native_recall_at_10": round(n_avg, 4),
            "native_leg": "keyword (rb_lexical); the vector leg is S3/act A", "per_question": rows}


def load_questions(path):
    out = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            q = json.loads(line)
            if (not isinstance(q, dict) or not {"id", "q", "expect"} <= set(q)
                    or not set(q) <= {"id", "q", "expect", "origin", "meaning_only"}
                    or not isinstance(q["q"], str)
                    or ("origin" in q and q["origin"] not in ("fabric-eval", "board"))
                    or ("meaning_only" in q and not isinstance(q["meaning_only"], bool))
                    or not isinstance(q["expect"], list) or not 1 <= len(q["expect"]) <= 3
                    or not all(isinstance(r, str) and r.startswith("kf:") for r in q["expect"])):
                raise vault_import.ImportRefused("question set line %d shape" % number)
            out.append(q)
    return out


def render_text(result):
    e = result["elements"]
    lines = ["relaybrain vault parity  format %s" % result["format"],
             "deployment %s  run %s" % (result["deployment"], result["run_at"]),
             "counts       %-4s fabric %d  native %d  listed exclusions %d  compartments %d  missing %d  extra %d"
             "  moved %d" % (e["counts"]["status"], e["counts"]["fabric_total"], e["counts"]["native_total"],
                             e["counts"]["listed_exclusions"], len(e["counts"]["by_compartment"]),
                             len(e["counts"]["missing"]), len(e["counts"]["extra"]),
                             len(e["counts"]["compartment_mismatch"])),
             "content      %-4s pairs %d  mismatched %d" % (e["content"]["status"], e["content"]["pairs"],
                                                           len(e["content"]["mismatched"])),
             "links        %-4s fabric edges %d  native targets %d  unresolved edges %d  refused (listed) %d"
             "  anchor unsafe %d  mismatched %d" % (
                 e["links"]["status"], e["links"]["fabric_edges"], e["links"]["native_resolved_targets"],
                 e["links"]["unresolved_edges"], e["links"]["refused_listed"],
                 e["links"].get("anchor_unsafe_skipped", 0), len(e["links"]["mismatched"])),
             "attachments  %-4s mapped %d  verified %d  listed excluded %d  derived not mapped %d  mismatched %d"
             % (e["attachments"]["status"], e["attachments"]["mapped"], e["attachments"]["verified"],
                e["attachments"]["listed_excluded"], e["attachments"]["derived_not_mapped"],
                len(e["attachments"]["mismatched"])),
             "access       %-4s items %d  compartments %d  accounts checked %d%s  held (G1) %d  mismatched %d"
             % (e["access"]["status"], e["access"]["items"], len(e["access"]["by_compartment"]),
                e["access"]["accounts"]["checked"], " (sampled)" if e["access"]["accounts"]["sampled"] else "",
                len(e["access"]["held_g1"]), len(e["access"]["mismatched"]))]
    s = e["search"]
    if s["status"] == "NOT RUN":
        lines.append("search       NOT RUN (no question set or no native search login)")
    else:
        lines.append("search       %s  questions %d  fabric recall@10 %.4f  native recall@10 %.4f"
                     % (s["status"], s["questions"], s["fabric_recall_at_10"], s["native_recall_at_10"]))
    lines.append("RESULT %s" % result["result"])
    return "\n".join(lines)


class PgReader:
    """The native side, read-only: a READ ONLY transaction on the parity login (the migration owner on a rehearsal copy),
    CAS bytes verified by their sha256; the native search leg on the native login when configured."""

    def __init__(self, cfg, connect=None):
        from .foundation import blobstore  # noqa: PLC0415
        self.dep = cfg["deployment_id"]
        self.cfg = cfg
        self._connect = connect or vault_import._psycopg_connect
        self.cas_root = blobstore.CasWriter(cfg["cas_root"]).root
        self._blobstore = blobstore
        self.search_enabled = cfg.get("native_search") is not None
        self._conn = None

    def _read(self, sql, params, one=False):
        """Every read of one parity run in ONE read-only REPEATABLE READ transaction: one consistent snapshot, one
        connection (the migration owner has CONNECTION LIMIT 1)."""
        if self._conn is None:
            self._conn = self._connect(vault_import.read_conninfo(self.cfg["parity_conninfo_file"]))
            self._conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            self._conn.execute("SET LOCAL idle_in_transaction_session_timeout = 0")
        cur = self._conn.execute(sql, params)
        return cur.fetchone() if one else cur.fetchall()

    def close(self):
        if self._conn is not None:
            try:
                self._conn.rollback()
            finally:
                self._conn.close()
                self._conn = None

    def mappings(self):
        rows = self._read("SELECT kf_ref, note_ref, target_kind, kf_category, kf_content_sha256, native_content_sha256,"
                          " native_version FROM rb_import.ref_map WHERE deployment_id=%s", (self.dep,))
        return {r["kf_ref"]: dict(r) for r in rows}

    def _blob(self, digest):
        with self._blobstore.open_cas_file(self.cas_root, digest) as handle:
            data = handle.read(vault_import.MAX_OBJECT_BYTES + 1)
        if hashlib.sha256(data).hexdigest() != digest:
            raise StoreUnavailable("CAS object does not match its digest")
        return data

    def note(self, ref):
        head = self._read("SELECT h.publication_version AS version, h.content_sha256 AS sha256, h.tombstoned,"
                          " n.compartment_id::text AS compartment_id FROM rb_publication.heads h JOIN rb_notes.notes n"
                          " ON n.deployment_id=h.deployment_id AND n.ref=h.ref WHERE h.deployment_id=%s AND h.ref=%s",
                          (self.dep, ref), one=True)
        if head is None:
            return None
        links = self._read("SELECT token, target, anchor_text FROM rb_notes.links WHERE deployment_id=%s AND from_ref=%s"
                           " AND from_version=%s AND link_kind='note'", (self.dep, ref, head["version"]))
        return dict(head, body=self._blob(head["sha256"]), links=[dict(r) for r in links])

    def document(self, ref):
        row = self._read("SELECT h.content_sha256 AS sha256, d.tombstoned, d.review_paused, d.erased, d.media_type,"
                         " d.compartment_id::text AS compartment_id FROM rb_publication.heads h JOIN"
                         " rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref"
                         " WHERE h.deployment_id=%s AND h.ref=%s", (self.dep, ref), one=True)
        return dict(row) if row else None

    def compartment_readers(self):
        """{compartment id: {kind, stable_id, state, readers}} of the deployment: the read grants the Guardian's scope
        resolution counts (an active user binding or an active group binding), as `user:<principal>`/`group:<id>`."""
        rows = self._read(
            "SELECT c.id::text AS id, c.kind, c.stable_id, c.state, ARRAY(SELECT g.subject_type||':'||g.subject_id"
            " FROM rb_authority.compartment_grants g WHERE g.deployment_id=c.deployment_id AND g.compartment_id=c.id"
            " AND g.operation='read' AND ((g.subject_type='user' AND EXISTS(SELECT 1 FROM rb_authority.principal_bindings"
            " p WHERE p.deployment_id=c.deployment_id AND p.principal_id=g.subject_id AND p.active))"
            " OR (g.subject_type='group' AND EXISTS(SELECT 1 FROM rb_authority.group_bindings b"
            " WHERE b.deployment_id=c.deployment_id AND b.group_id=g.subject_id AND b.active)))"
            " ORDER BY 1) AS readers FROM rb_authority.compartments c WHERE c.deployment_id=%s", (self.dep,))
        return {r["id"]: {"kind": r["kind"], "stable_id": r["stable_id"], "state": r["state"],
                          "readers": list(r["readers"])} for r in rows}

    def accounts(self):
        """The Accounts of the applied lifecycle snapshot (active principal bindings)."""
        return [r["principal_id"] for r in self._read(
            "SELECT principal_id FROM rb_authority.principal_bindings WHERE deployment_id=%s AND active"
            " ORDER BY principal_id", (self.dep,))]

    def owner_only_refs(self, refs):
        """Of the native refs `refs`, those the store's owner-only rule covers (an imported object whose head sits in a
        personal compartment; foundation/postgres/owner_only.REFS_DIRECT_SQL, the body of rb_import.owner_only_refs)."""
        from .foundation.postgres import owner_only  # noqa: PLC0415
        refs = sorted(set(refs))
        out = set()
        for start in range(0, len(refs), owner_only.MAX_ITEMS):
            out.update(r["ref"] for r in self._read(owner_only.REFS_DIRECT_SQL,
                                                    (refs[start:start + owner_only.MAX_ITEMS], self.dep)))
        return out

    def ref_map_rows(self):
        """Every ref-map row with its native head's current digest (one snapshot; no body is read)."""
        return [dict(r) for r in self._read(
            "SELECT m.kf_ref, m.note_ref, m.target_kind, m.kf_category, m.kf_content_sha256,"
            " m.native_content_sha256 AS imported_native_sha256, m.native_version AS imported_native_version,"
            " h.content_sha256 AS head_sha256, h.publication_version AS head_version, h.tombstoned AS head_tombstoned"
            " FROM rb_import.ref_map m LEFT JOIN rb_publication.heads h ON h.deployment_id=m.deployment_id"
            " AND h.ref=m.note_ref WHERE m.deployment_id=%s ORDER BY m.kf_ref", (self.dep,))]

    def search(self, q, limit=10):
        ns = self.cfg["native_search"]
        comps = [r["compartment_id"] for r in self._read(
            "SELECT DISTINCT h.compartment_id FROM rb_import.ref_map m JOIN rb_publication.heads h"
            " ON h.deployment_id=m.deployment_id AND h.ref=m.note_ref WHERE m.deployment_id=%s", (self.dep,))]
        with self._connect(vault_import.read_conninfo(ns["conninfo_file"])) as c:
            rows = c.execute("SELECT ref FROM rb_lexical.search_chunk_refs(%s,%s,%s,%s::uuid[],ARRAY['docs'],NULL,%s)",
                             (self.dep, ns["chain_id"], q, comps, int(limit))).fetchall()
            c.rollback()
        out = []
        for r in rows:
            if r["ref"] not in out:
                out.append(r["ref"])
        return out[:limit]


def export_ref_map(reader):
    """The ref map in the S3 gate's format (relaybrain-ref-map-export/1). Per row: the old ref, the native ref, the kind,
    the Fabric category, the Fabric digest last imported (the Fabric side's get answer), and the native head's CURRENT
    digest (the native side's get answer; null when the head is retired or missing). `native_moved` marks a head that
    changed since the importer last wrote it. Never a body."""
    rows = []
    for r in reader.ref_map_rows():
        live = r["head_sha256"] is not None and r["head_tombstoned"] is False
        rows.append({"kf_ref": r["kf_ref"], "note_ref": r["note_ref"], "target_kind": r["target_kind"],
                     "kf_category": r["kf_category"], "kf_content_sha256": r["kf_content_sha256"],
                     "native_content_sha256": r["head_sha256"] if live else None,
                     "native_moved": bool(live and (r["head_sha256"] != r["imported_native_sha256"]
                                                    or int(r["head_version"]) != int(r["imported_native_version"])))})
    rows.sort(key=lambda row: row["kf_ref"])
    return {"format": REF_MAP_FORMAT, "deployment_id": getattr(reader, "dep", None), "exported_at": vault_import._utc(),
            "counts": {"rows": len(rows), "notes": sum(1 for r in rows if r["target_kind"] == "note"),
                       "documents": sum(1 for r in rows if r["target_kind"] == "document"),
                       "native_retired": sum(1 for r in rows if r["native_content_sha256"] is None),
                       "native_moved": sum(1 for r in rows if r["native_moved"])},
            "rows": rows}


def cli(cfg, source, args):
    if "parity_conninfo_file" not in cfg:
        raise vault_import.ImportRefused("the parity check needs parity_conninfo_file in the config")
    with open(args.import_report, "rb") as handle:
        raw = handle.read()
    report = json.loads(raw)
    if report.get("format") != vault_import.REPORT_FORMAT or report.get("dry_run"):
        raise vault_import.ImportRefused("not an import report of a writing run")
    questions = load_questions(args.questions) if args.questions else None
    reader = PgReader(cfg)
    try:
        result = run_parity(source, reader, report, questions=questions)
    finally:
        reader.close()
    result["import_report_sha256"] = hashlib.sha256(raw).hexdigest()
    if args.questions:
        with open(args.questions, "rb") as handle:
            result["questions_sha256"] = hashlib.sha256(handle.read()).hexdigest()
    return result
