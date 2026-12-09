"""relaybrain-import-vault: the offline Knowledge Fabric vault importer (stand-alone design v0.2 sections 4.1-4.3, slice
S4, migration 0033).

Reads the Fabric ONLY through the kf-broker, with the read credential and the very compartment resolution the KF driver
uses (drivers/fabric.py: IdentityMap, LegacyAreas, project tags, base areas), so every imported note lands in the
compartment RelayBrain resolves for it today and access is identical by construction. The broker is called with GET
only (ReadOnlyTransport refuses every other method): GET /v0/stats/linkgraph (the notes the credential reads), GET
/v0/note per note, GET /v1/attachment/{id}/meta and /v1/attachment/{id} per attachment. The vault filesystem is never
touched.

Writes ONLY as relaybrain_governor (the session user is checked on every connection) through the store's one note door
(0017) and document door (0022), one note per transaction in governor_native.NativeStore's shape: CAS object, head,
revision, note row, link rows, outbox 'notes/index' (documents: 'documents/digest/...'), plus the 0033 ref-map row.

Two passes:
  pass 1  every readable note the map does not hold yet is created at version 1, its body the Fabric bytes unchanged
          (wikilinks left as text). A note the map holds with the same Fabric sha256 is unchanged (idempotent re-run).
  pass 2  each note's [[wikilinks]] are resolved with the broker's own resolver (vault_notes.VaultIndex) against the
          map; every resolvable one becomes a governed link `[<wikilink body>](rb:link/<token>)` with an rb_notes.links
          row (target: the native note, cited revision: its current version). The note gets one new version when that
          body differs from the native head. Unresolvable links stay text and are listed; more than 200 distinct links
          in one note is refused (the body stays as it is) and listed, never truncated.
Delta mode is the same run again: a note whose Fabric bytes changed gets ONE new version (in pass 2); a note whose
native head changed since the importer last wrote it is never overwritten and is listed as a conflict, as is a note
whose resolved compartment changed (a note never moves between compartments).

Attachments (kf:attachment/att_...): original records only, named by an ids file (the broker has no list route) plus
every id the imported notes mention; each becomes a native document (head, revision, document row, digest outbox) in
the compartment the KF driver resolves for it. A non-personal non-text attachment is imported with review_paused set
(stand-alone design G1: imported, not readable and not digested until the post-commit scan rules, L8, release it).
Derived records (drv_...) are
not imported: the native digester derives its own text, so old drv_ handles are NOT mapped and are listed. Records
over 16 MiB are listed, not imported (large media is a later slice).

Dates (0033): created_at/updated_at come from the note's front matter (`date`/`created`, `updated`), an attachment's
from its `captured-at`, and the store keeps them only while the migration owner holds an import session open; the
importer refuses to write without one unless --native-dates is given (design Q2's fallback: native dates, original
dates still in the unchanged front matter).

Owner-only (owner ruling E1439 (1), migration 0034): an imported object in a personal compartment is read natively by its
owner only (foundation/postgres/owner_only.py). The importer refuses to write unless the native read login holds EXECUTE
on both 0034 functions (PgStore.read_guard_ready), so a store whose read path cannot apply the rule is never filled.

Every exclusion is listed by kf ref in the run report (JSON). Nothing here prints a credential or a connection string.
"""
import argparse
import datetime
import hashlib
import json
import re
import secrets
import sys
import time
import urllib.parse
import uuid
from pathlib import Path

from .control import Denied, StoreUnavailable
from .drivers import fabric, vault_notes
from .foundation.postgres import notes as note_store

REPORT_FORMAT = "relaybrain-vault-import/1"
WRITE_ROLE = "relaybrain_governor"
MAX_LINKS = 200
MAX_ANCHOR = 200
MAX_OBJECT_BYTES = 16 * 1024 * 1024
IMPORT_CAPTURED_BY = "import:kf"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ATT_ID = re.compile(r"\batt_[a-z2-7]{26}\b")
_DRV_ID = re.compile(r"\bdrv_[a-z2-7]{26}\b")
_ANCHOR_UNSAFE = re.compile(r"[\r\n]")


def _escape_anchor(raw):
    return raw.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")
_DATE = re.compile(r"(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?)?\s*(Z|[+-]\d{2}:?\d{2})?")
CONFIG_KEYS = {"deployment_id", "write_conninfo_file", "parity_conninfo_file", "cas_root", "kf", "base_owner_account",
               "native_search", "broker_timeout_seconds", "reverse_credential_file"}
READ_TARGETS = ("/v0/stats/linkgraph", "/v0/note?path=", "/v1/attachment/")


class ImportRefused(Exception):
    """A precondition of the run failed; nothing was written."""


class Conflict(Exception):
    """The native head moved since the importer last wrote it (compare-and-set failed)."""


# ---------------------------------------------------------------------------------------------------- configuration
def load_config(path):
    with open(path, "rb") as handle:
        cfg = json.loads(handle.read(1024 * 1024))
    if not isinstance(cfg, dict) or set(cfg) - CONFIG_KEYS:
        raise ImportRefused("invalid import config keys")
    for key in ("deployment_id", "base_owner_account"):
        if not isinstance(cfg.get(key), str) or not _UUID.fullmatch(cfg[key]):
            raise ImportRefused("invalid import config " + key)
    for key in ("write_conninfo_file", "cas_root"):
        if not isinstance(cfg.get(key), str) or not cfg[key].startswith("/"):
            raise ImportRefused("invalid import config " + key)
    for key in ("parity_conninfo_file", "reverse_credential_file"):
        if key in cfg and (not isinstance(cfg[key], str) or not cfg[key].startswith("/")):
            raise ImportRefused("invalid import config " + key)
    if not isinstance(cfg.get("kf"), dict):
        raise ImportRefused("invalid import config kf")
    search = cfg.get("native_search")
    if search is not None and (not isinstance(search, dict) or set(search) != {"conninfo_file", "chain_id"}
                               or not str(search["conninfo_file"]).startswith("/")
                               or not _UUID.fullmatch(str(search["chain_id"]))):
        raise ImportRefused("invalid import config native_search")
    return cfg


def read_conninfo(path):
    """A connection string from its file (never logged, never part of an exception)."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(4097)
    except OSError:
        raise StoreUnavailable("conninfo file unreadable") from None
    value = raw.strip()
    if not value or len(raw) > 4096:
        raise StoreUnavailable("conninfo file shape")
    return value.decode("utf-8")


# ---------------------------------------------------------------------------------------------------- the Fabric side
class ReadOnlyTransport:
    """The broker transport the importer hands the KF driver: GET on the three read routes only. `allow_search` adds
    POST /v0/search (a read) for the parity check's search leg; nothing else is ever sent."""

    def __init__(self, inner, allow_search=False):
        self.inner, self.allow_search = inner, allow_search
        self.calls = []

    def _check(self, method, target):
        ok = method == "GET" and target.startswith(READ_TARGETS)
        if self.allow_search and method == "POST" and target == "/v0/search":
            ok = True
        if not ok:
            raise ImportRefused("the importer reads the Fabric through the broker's read routes only")
        self.calls.append((method, target.split("?", 1)[0]))

    def __call__(self, method, target, body, timeout):
        self._check(method, target)
        return self.inner(method, target, body, timeout)

    def raw(self, inner):
        def call(method, target, timeout):
            self._check(method, target)
            return inner(method, target, timeout)
        return call


class NotReadable(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class FabricSource:
    """The Fabric as the importer reads it: the KF driver's transport (wrapped read-only) and its compartment rules."""

    def __init__(self, driver, *, timeout=30.0, allow_search=False):
        self.driver = driver
        self.timeout = float(timeout)
        self.transport = ReadOnlyTransport(driver._transport, allow_search=allow_search)
        driver._transport = self.transport
        if driver._raw_transport is not None:
            driver._raw_transport = self.transport.raw(driver._raw_transport)

    # -- enumeration
    def graph(self):
        status, data = self.transport("GET", "/v0/stats/linkgraph", None, self.driver.linkgraph_timeout)
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("nodes"), list) \
                or not isinstance(data.get("edges"), list):
            raise StoreUnavailable("kf broker linkgraph refused")
        return data

    # -- one note, validated exactly as the driver's governed read validates it
    def note(self, path):
        mapped = None
        if path.startswith(fabric.PRIVATE_ROOT):
            mapped = self.driver.identity.for_path(path)
            if mapped is None:
                raise NotReadable("unmapped_private_prefix")
        status, data = self.transport("GET", "/v0/note?path=" + urllib.parse.quote(path, safe=""), None, self.timeout)
        if status in (403, 404):
            raise NotReadable("broker_%d" % status)
        if status != 200 or not isinstance(data, dict):
            raise StoreUnavailable("kf broker read refused")
        if data.get("path") != path or data.get("owner") != (mapped[1] if mapped else None):
            raise NotReadable("owner_label_mismatch")
        text = fabric.unwrap(path, data.get("content"))
        if text is None:
            raise NotReadable("unwrap_failed")
        raw = text.encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        if data.get("sha256") != digest:
            raise NotReadable("sha256_mismatch")
        if len(raw) > min(self.driver.max_note_bytes, MAX_OBJECT_BYTES):
            raise NotReadable("over_16_mib")
        return text, raw, digest, mapped

    def compartment(self, path, mapped, meta):
        """(compartment id, label, owner_only, kf category) as the KF driver maps it today, or None (Denied)."""
        try:
            with self.driver.lookup_snapshot():
                return self.driver._compartment(path, mapped, meta)
        except Denied:
            return None

    # -- one original attachment record
    def attachment_meta(self, rid):
        """The record's meta as the driver validates it, and the compartment the driver maps it to."""
        status, meta = self.transport("GET", "/v1/attachment/%s/meta" % rid, None, self.timeout)
        if status in (403, 404):
            raise NotReadable("broker_%d" % status)
        if status != 200:
            raise StoreUnavailable("kf broker attachment meta refused")
        try:
            rec, sha, scope_dir = self.driver._validate_att_meta(rid, meta)
        except Denied:
            raise NotReadable("meta_invalid") from None
        if rec.get("record-role") != "original":
            raise NotReadable("derived_record")
        syn_path = scope_dir + "/" + rid
        mapped = None
        if syn_path.startswith(fabric.PRIVATE_ROOT):
            mapped = self.driver.identity.for_path(syn_path)
            if mapped is None:
                raise NotReadable("unmapped_private_prefix")
        proj_meta = {}
        for key in ("relayhall-project-id", "relayhall_project", "relay-project", "project"):
            if isinstance(rec.get(key), str) and rec.get(key):
                proj_meta["relayhall-project-id"] = rec[key]
                break
        where = self.compartment(syn_path, mapped, proj_meta)
        if where is None:
            raise NotReadable("compartment_unmapped")
        length = rec.get("byte-length", rec.get("size"))
        if isinstance(length, int) and length > MAX_OBJECT_BYTES:
            raise NotReadable("over_16_mib")
        name = self.driver._unwrap_att_field(scope_dir, rid, rec.get("original-filename"))
        return {"rid": rid, "sha256": sha, "compartment": where[0], "owner_only": bool(where[2]), "mapped": mapped,
                "media_type": str(rec.get("media-type") or "application/octet-stream")[:255],
                "filename": (name or rid)[:400], "captured_at": rec.get("captured-at"),
                "authority": rec.get("authority"), "task": rec.get("task-id"),
                "project": proj_meta.get("relayhall-project-id")}

    def attachment(self, rid):
        att = self.attachment_meta(rid)
        bstatus, _headers, payload = self.driver._fetch_attachment_bytes(rid, self.timeout)
        if bstatus in (403, 404):
            raise NotReadable("broker_%d" % bstatus)
        if bstatus != 200 or not isinstance(payload, bytes):
            raise StoreUnavailable("kf broker attachment bytes refused")
        if len(payload) > MAX_OBJECT_BYTES:
            raise NotReadable("over_16_mib")
        if hashlib.sha256(payload).hexdigest() != att["sha256"]:
            raise NotReadable("sha256_mismatch")
        att["bytes"] = payload
        return att

    def search(self, q, limit=10):
        """Parity's Fabric search leg: the broker's own hybrid search for this credential, as kf refs."""
        status, data = self.transport("POST", "/v0/search", {"query": q, "limit": 20, "owner": "any", "mode": "hybrid"},
                                      self.timeout)
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise StoreUnavailable("kf broker search refused")
        out = []
        for row in data["results"]:
            path = row.get("path") if isinstance(row, dict) else None
            if isinstance(path, str) and fabric.valid_path(path):
                ref = fabric.note_ref(path)
                if ref not in out:
                    out.append(ref)
            if len(out) >= limit:
                break
        return out


# ---------------------------------------------------------------------------------------------------- note fields
def parse_date(value):
    """A front-matter date as an aware UTC datetime, or None."""
    if not isinstance(value, str):
        return None
    m = _DATE.fullmatch(value.strip().strip('"').strip("'"))
    if m is None:
        return None
    y, mo, d, h, mi, s, tz = m.groups()
    try:
        when = datetime.datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), int(s or 0))
    except ValueError:
        return None
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        when -= sign * datetime.timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
    return when.replace(tzinfo=datetime.timezone.utc)


def note_dates(meta, now):
    created = parse_date(meta.get("date")) or parse_date(meta.get("created"))
    updated = parse_date(meta.get("updated")) or parse_date(meta.get("modified"))
    created = min(created or now, now)
    updated = min(max(updated or created, created), now)
    return created, updated


def note_type_of(path, meta):
    """(note type, the out-of-pattern value it replaced or None). Curator maps become 'moc' (design 4.1)."""
    if vault_notes.is_curator(path):
        return "moc", None
    value = meta.get("type")
    value = value.strip().lower() if isinstance(value, str) else ""
    if value and note_store.TYPE_PATTERN.fullmatch(value) and value != "erased":
        return value, None
    return "note", (value or None)


def _bounded(value, cap=256):
    if isinstance(value, str):
        value = value.strip().strip('"')
        if 1 <= len(value) <= cap:
            return value
    return None


def note_fields(path, meta, where, mapped, legacy_owner, base_owner):
    """The note row of one imported note (design 4.1 field mapping)."""
    cid, _label, owner_only, category = where
    if owner_only:
        owner = mapped[0] if mapped is not None else legacy_owner
    else:
        candidate = _bounded(meta.get("owner"))
        owner = candidate if candidate and _UUID.fullmatch(candidate) else base_owner
    authority = meta.get("authority") if meta.get("authority") in ("agent-derived", "human-authored") else "agent-derived"
    captured = _bounded(meta.get("captured-by")) or _bounded(meta.get("captured_by")) or IMPORT_CAPTURED_BY
    project = _bounded(meta.get("relayhall_project")) or _bounded(meta.get("relayhall-project-id"))
    task = _bounded(meta.get("relayhall-task-id"))
    return {"compartment_id": cid, "kf_category": category, "owner_account": owner, "captured_by": captured,
            "authority": authority, "project_id": project, "task_id": task}


# ---------------------------------------------------------------------------------------------------- pass 2: links
def _code_split(text):
    """[(is_code, chunk)] in order; code = fenced blocks, then inline code spans (the broker builder's scan)."""
    out, pos = [], 0
    for fence in vault_notes.CODE_FENCE_RE.finditer(text):
        out += _inline_split(text[pos:fence.start()])
        out.append((True, fence.group(0)))
        pos = fence.end()
    return out + _inline_split(text[pos:])


def _inline_split(text):
    out, pos = [], 0
    for span in vault_notes.INLINE_CODE_RE.finditer(text):
        out.append((False, text[pos:span.start()]))
        out.append((True, span.group(0)))
        pos = span.end()
    out.append((False, text[pos:]))
    return out


def link_token(note_ref, raw):
    """The governed link token of one wikilink body in one note: deterministic, so a re-run writes the same bytes."""
    return "rb:link/" + hashlib.sha256(("rb-vault-import\x00%s\x00%s" % (note_ref, raw)).encode("utf-8")).hexdigest()[:32]


def link_body(text, note_ref, resolve):
    """Pass 2 of one note: (new text, link rows, unresolved bodies, refused). `resolve(raw)` -> (target note ref,
    cited version) or None. More than MAX_LINKS distinct resolvable bodies refuses every link (text unchanged)."""
    segments = _code_split(text)
    resolved, unresolved = {}, []
    for is_code, chunk in segments:
        if is_code:
            continue
        for raw in vault_notes.LINK_RE.findall(chunk):
            if raw in resolved or raw in unresolved:
                continue
            target = resolve(raw)
            if target is not None and target[0] == note_ref:
                continue
            if target is None or len(raw) > MAX_ANCHOR or _ANCHOR_UNSAFE.search(raw):
                unresolved.append(raw)
            else:
                resolved[raw] = target
    if len(resolved) > MAX_LINKS:
        return text, [], unresolved + list(resolved), True

    def swap(match):
        raw = match.group(1)
        if raw not in resolved:
            return match.group(0)
        return "[%s](%s)" % (_escape_anchor(raw), link_token(note_ref, raw))

    new = "".join(chunk if is_code else vault_notes.LINK_RE.sub(swap, chunk) for is_code, chunk in segments)
    rows = [{"token": link_token(note_ref, raw), "kind": "note", "target": target, "cited_revision": str(version),
             "anchor_text": raw} for raw, (target, version) in resolved.items()]
    return new, rows, unresolved, False


# ---------------------------------------------------------------------------------------------------- the store side
def _psycopg_connect(conninfo, timeout=5):
    import psycopg  # noqa: PLC0415 - the PostgreSQL store only
    from psycopg.rows import dict_row  # noqa: PLC0415
    return psycopg.connect(conninfo, connect_timeout=timeout, row_factory=dict_row)


class PgStore:
    """RelayBrain's PostgreSQL store as the importer writes it: relaybrain_governor only, one transaction per object."""

    def __init__(self, deployment_id, conninfo_file, cas_root, *, connect=None, cas_backend=None):
        from .foundation import blobstore  # noqa: PLC0415
        self.dep = str(uuid.UUID(deployment_id))
        self.conninfo_file = conninfo_file
        self._connect = connect or _psycopg_connect
        self.cas = blobstore.CasWriter(cas_root, cas_backend=cas_backend)
        self.session = None

    def writer(self):
        connection = self._connect(read_conninfo(self.conninfo_file))
        try:
            user = connection.execute("SELECT session_user AS u").fetchone()["u"]
            connection.rollback()
        except Exception:
            connection.close()
            raise StoreUnavailable("store unreachable") from None
        if user != WRITE_ROLE:
            connection.close()
            raise ImportRefused("the import write login must be relaybrain_governor")
        return connection

    # -- reads
    def open_session_id(self):
        with self.writer() as c:
            row = c.execute("SELECT rb_import.open_session_id(%s) AS id", (self.dep,)).fetchone()
            c.rollback()
        return str(row["id"]) if row and row["id"] is not None else None

    def read_guard_ready(self):
        """True when the native read login (relaybrain_native) may execute both owner-only functions of migration 0034,
        so the native read path applies the owner-only rule to what this import writes. Any error answers False."""
        try:
            with self.writer() as c:
                row = c.execute(
                    "SELECT has_function_privilege('relaybrain_native','rb_import.owner_only_refs(uuid,uuid,text[])',"
                    "'EXECUTE') AND has_function_privilege('relaybrain_native',"
                    "'rb_import.owner_only_compartments(uuid,uuid,uuid[])','EXECUTE') AS ok").fetchone()
                c.rollback()
            return bool(row and row["ok"] is True)
        except Exception:
            return False

    def mappings(self):
        with self.writer() as c:
            rows = c.execute("SELECT kf_ref, note_ref, target_kind, kf_category, kf_content_sha256, native_content_sha256,"
                             " native_version FROM rb_import.ref_map WHERE deployment_id=%s", (self.dep,)).fetchall()
            c.rollback()
        return {r["kf_ref"]: dict(r) for r in rows}

    def note_state(self, ref):
        with self.writer() as c:
            row = c.execute("SELECT h.publication_version AS version, h.content_sha256 AS sha256, n.compartment_id::text"
                            " AS compartment_id, n.tombstoned, n.note_type FROM rb_publication.heads h JOIN rb_notes.notes n"
                            " ON n.deployment_id=h.deployment_id AND n.ref=h.ref WHERE h.deployment_id=%s AND h.ref=%s",
                            (self.dep, ref)).fetchone()
            c.rollback()
        return dict(row) if row else None

    # -- writes
    def _map(self, c, m):
        c.execute(
            "INSERT INTO rb_import.ref_map(deployment_id,kf_ref,note_ref,target_kind,kf_category,kf_content_sha256,"
            "native_content_sha256,native_version,session_id) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)"
            " ON CONFLICT (deployment_id,kf_ref) DO UPDATE SET kf_content_sha256=EXCLUDED.kf_content_sha256,"
            " native_content_sha256=EXCLUDED.native_content_sha256, native_version=EXCLUDED.native_version,"
            " session_id=EXCLUDED.session_id",
            (self.dep, m["kf_ref"], m["note_ref"], m["target_kind"], m["kf_category"], m["kf_content_sha256"],
             m["native_content_sha256"], m["native_version"], self.session))

    def create_note(self, kf_ref, raw, title, note_type, fields, created_at, updated_at, kf_sha):
        from .foundation.postgres import publication, revisions  # noqa: PLC0415
        ref = note_store.new_note_ref()
        digest = hashlib.sha256(raw).hexdigest()
        with self.writer() as c:
            with c.transaction():
                self.cas.put(c, raw, "text/markdown")
                c.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,"
                          "title,kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,%s,'docs',%s,1,false)",
                          (self.dep, ref, fields["compartment_id"], digest, len(raw), title,
                           note_store.note_category(note_type)))
                c.execute("INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,"
                          "authority,project_id,task_id,created_at,updated_at,tombstoned)"
                          " VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,false)",
                          (self.dep, ref, fields["compartment_id"], note_type, fields["owner_account"],
                           fields["captured_by"], fields["authority"], fields["project_id"], fields["task_id"],
                           created_at, updated_at))
                revisions.record(c, self.dep, ref, 1, digest, publication.revision_id(self.dep, ref, 1, digest))
                c.execute("INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,'notes/index')", (str(uuid.uuid4()),))
                self._map(c, {"kf_ref": kf_ref, "note_ref": ref, "target_kind": "note", "kf_category": fields["kf_category"],
                              "kf_content_sha256": kf_sha, "native_content_sha256": digest, "native_version": 1})
        return ref, 1, digest

    def update_note(self, kf_ref, mapping, raw, title, note_type, fields, updated_at, kf_sha, links):
        from .foundation.postgres import publication, revisions  # noqa: PLC0415
        ref = mapping["note_ref"]
        digest = hashlib.sha256(raw).hexdigest()
        with self.writer() as c:
            with c.transaction():
                self.cas.put(c, raw, "text/markdown")
                row = c.execute("UPDATE rb_publication.heads SET content_sha256=%s,byte_length=%s,title=%s,kind='docs',"
                                "category=%s,publication_version=publication_version+1 WHERE deployment_id=%s AND ref=%s"
                                " AND publication_version=%s AND content_sha256=%s RETURNING publication_version",
                                (digest, len(raw), title, note_store.note_category(note_type), self.dep, ref,
                                 mapping["native_version"], mapping["native_content_sha256"])).fetchone()
                if row is None:
                    raise Conflict(ref)
                version = int(row["publication_version"])
                c.execute("UPDATE rb_notes.notes SET note_type=%s,captured_by=%s,authority=%s,task_id=%s,updated_at=%s"
                          " WHERE deployment_id=%s AND ref=%s",
                          (note_type, fields["captured_by"], fields["authority"], fields["task_id"], updated_at,
                           self.dep, ref))
                revisions.record(c, self.dep, ref, version, digest, publication.revision_id(self.dep, ref, version, digest))
                for link in links:
                    c.execute("INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,"
                              "cited_revision,anchor_text) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",
                              (self.dep, ref, version, link["token"], link["kind"], link["target"],
                               link["cited_revision"], link["anchor_text"]))
                c.execute("INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,'notes/index')", (str(uuid.uuid4()),))
                self._map(c, {"kf_ref": kf_ref, "note_ref": ref, "target_kind": "note", "kf_category": mapping["kf_category"],
                              "kf_content_sha256": kf_sha, "native_content_sha256": digest, "native_version": version})
        return version, digest

    def create_document(self, kf_ref, att, owner, authority, review_paused, created_at):
        from .foundation.postgres import publication, revisions  # noqa: PLC0415
        from .governor_native import doc_digest_kind  # noqa: PLC0415
        ref = "doc/" + secrets.token_hex(16)
        payload, digest = att["bytes"], att["sha256"]
        with self.writer() as c:
            with c.transaction():
                self.cas.put(c, payload, att["media_type"])
                c.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,"
                          "title,kind,category,publication_version,tombstoned)"
                          " VALUES(%s,%s,%s,%s,%s,%s,'docs','relaybrain:document',1,false)",
                          (self.dep, ref, att["compartment"], digest, len(payload), att["filename"]))
                revisions.record(c, self.dep, ref, 1, digest, publication.revision_id(self.dep, ref, 1, digest))
                c.execute("INSERT INTO rb_documents.documents(deployment_id,ref,compartment_id,owner_account,captured_by,"
                          "authority,project_id,task_id,media_type,byte_length,original_filename,digestion_state,"
                          "review_paused,tombstoned,erased,created_at)"
                          " VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'queued',%s,false,false,%s)",
                          (self.dep, ref, att["compartment"], owner, IMPORT_CAPTURED_BY, authority,
                           _bounded(att.get("project")), _bounded(att.get("task")), att["media_type"], len(payload),
                           att["filename"][:1024], bool(review_paused), created_at))
                if not review_paused:       # a held (G1) document is not digested until it is released (L8)
                    c.execute("INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,%s)",
                              (str(uuid.uuid4()), doc_digest_kind(self.dep, ref)))
                self._map(c, {"kf_ref": kf_ref, "note_ref": ref, "target_kind": "document", "kf_category": "kf:attachment",
                              "kf_content_sha256": digest, "native_content_sha256": digest, "native_version": 1})
        return ref


# ---------------------------------------------------------------------------------------------------- the run
class Report:
    def __init__(self, deployment, dry_run, session):
        self.data = {"format": REPORT_FORMAT, "deployment": deployment, "dry_run": bool(dry_run), "session": session,
                     "started": _utc(), "finished": None,
                     "counts": {"graph_nodes": 0, "graph_edges": 0, "created": 0, "updated": 0, "unchanged": 0,
                                "linked": 0, "excluded": 0, "conflicts": 0, "attachments_created": 0,
                                "attachments_unchanged": 0, "attachments_excluded": 0},
                     "created": [], "updated": [], "excluded": {}, "conflicts": [], "unresolved_links": {},
                     "refused_links": [], "type_normalised": {}, "attachments": {"created": [], "excluded": {},
                                                                                "derived_not_mapped": []}}

    def exclude(self, reason, ref):
        self.data["excluded"].setdefault(reason, []).append(ref)
        self.data["counts"]["excluded"] += 1

    def exclude_attachment(self, reason, ref):
        self.data["attachments"]["excluded"].setdefault(reason, []).append(ref)
        self.data["counts"]["attachments_excluded"] += 1

    def conflict(self, ref, reason):
        self.data["conflicts"].append({"kf_ref": ref, "reason": reason})
        self.data["counts"]["conflicts"] += 1

    def finish(self):
        self.data["finished"] = _utc()
        for key in ("excluded",):
            self.data[key] = {k: sorted(v) for k, v in sorted(self.data[key].items())}
        return self.data


def _utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def graph_paths(graph):
    """{path: node} of every note node in the broker's graph, and [(from path, to path)] of its edges."""
    nodes, ids = {}, {}
    for n in graph["nodes"]:
        if isinstance(n, dict) and isinstance(n.get("path"), str) and fabric.valid_path(n["path"]) \
                and n["path"].endswith(".md"):
            nodes.setdefault(n["path"], n)
            if "id" in n:
                ids[n["id"]] = n["path"]
    edges = [(ids[e["from"]], ids[e["to"]]) for e in graph["edges"]
             if isinstance(e, dict) and e.get("from") in ids and e.get("to") in ids]
    return nodes, edges


def run_import(source, store, *, base_owner, attachment_ids=(), dry_run=False, native_dates=False, now=None):
    """Both passes (and the attachment pass) over everything the Fabric serves this credential. Returns the report."""
    if not dry_run:
        if not store.read_guard_ready():
            raise ImportRefused("the native read path cannot apply the owner-only rule (migration 0034 and"
                                " provision-import.sql: relaybrain_native needs EXECUTE on rb_import.owner_only_refs and"
                                " rb_import.owner_only_compartments); refusing to write")
        store.session = store.open_session_id()
        if store.session is None and not native_dates:
            raise ImportRefused("no open import session (rb_import.open_session); refusing to write native dates")
    report = Report(getattr(store, "dep", None), dry_run, getattr(store, "session", None))
    now = now or datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    graph = source.graph()
    nodes, edges = graph_paths(graph)
    report.data["counts"]["graph_nodes"], report.data["counts"]["graph_edges"] = len(nodes), len(edges)
    index = vault_notes.VaultIndex(graph, time.time())
    mappings = store.mappings()
    legacy_owner = source.driver.legacy.owner if source.driver.legacy is not None else None
    readable = {}           # kf_ref -> dict(path, text, kf_sha, fields, note_type, title, dates)
    mentioned = set()

    # ---- pass 1
    for path in sorted(nodes):
        node, kf_ref = nodes[path], fabric.note_ref(path)
        if len(kf_ref) > 512:
            report.exclude("ref_too_long", kf_ref)
            continue
        if node.get("tombstoned") is True or node.get("retracted") is True:
            report.exclude("tombstoned_or_retracted" if kf_ref not in mappings else "retired_in_fabric_after_import",
                           kf_ref)
            continue
        try:
            text, raw, kf_sha, mapped = source.note(path)
        except NotReadable as why:
            report.exclude(why.reason, kf_ref)
            continue
        meta, title, _snippet = fabric.title_and_snippet(path, text)
        if "rb:link/" in text:
            report.exclude("contains_rb_link_token", kf_ref)
            continue
        where = source.compartment(path, mapped, meta)
        if where is None:
            report.exclude("compartment_unmapped", kf_ref)
            continue
        if where[2] and mapped is None and legacy_owner is None:
            report.exclude("owner_unknown", kf_ref)
            continue
        note_type, replaced = note_type_of(path, meta)
        if replaced is not None:
            report.data["type_normalised"][kf_ref] = replaced
        fields = note_fields(path, meta, where, mapped, legacy_owner, base_owner)
        created_at, updated_at = note_dates(meta, now)
        mentioned.update(_ATT_ID.findall(text))
        for drv in _DRV_ID.findall(text):
            report.data["attachments"]["derived_not_mapped"].append("kf:attachment/" + drv)
        entry = {"path": path, "text": text, "raw": raw, "kf_sha": kf_sha, "fields": fields, "note_type": note_type,
                 "title": title[:400], "created_at": created_at, "updated_at": updated_at}
        mapping = mappings.get(kf_ref)
        if mapping is not None:
            if mapping["target_kind"] != "note":
                report.exclude("ref_map_kind_mismatch", kf_ref)
                continue
            state = store.note_state(mapping["note_ref"])
            if state is None or state.get("note_type") is None:
                report.conflict(kf_ref, "native_note_erased")
                continue
            if state["compartment_id"] != str(fields["compartment_id"]):
                report.conflict(kf_ref, "compartment_changed")
                continue
            entry["state"] = state
            readable[kf_ref] = entry
            continue
        if dry_run:
            report.data["created"].append(kf_ref)
            report.data["counts"]["created"] += 1
            readable[kf_ref] = entry
            continue
        ref, version, native_sha = store.create_note(kf_ref, raw, entry["title"], note_type, fields, created_at,
                                                     updated_at, kf_sha)
        mappings[kf_ref] = {"kf_ref": kf_ref, "note_ref": ref, "target_kind": "note", "kf_category": fields["kf_category"],
                            "kf_content_sha256": kf_sha, "native_content_sha256": native_sha, "native_version": version}
        entry["state"] = {"version": version, "sha256": native_sha}
        report.data["created"].append(kf_ref)
        report.data["counts"]["created"] += 1
        readable[kf_ref] = entry

    # ---- pass 2
    def resolver():
        def resolve(raw):
            target = index.resolve(raw)
            if target is None:
                return None
            mapping = mappings.get(fabric.note_ref(target))
            if mapping is None or mapping["target_kind"] != "note":
                return None
            return mapping["note_ref"], int(mapping["native_version"])
        return resolve

    for kf_ref in sorted(readable):
        entry = readable[kf_ref]
        mapping = mappings.get(kf_ref)
        own_ref = mapping["note_ref"] if mapping else "note/" + "0" * 32
        body, links, unresolved, refused = link_body(entry["text"], own_ref, resolver())
        if unresolved:
            report.data["unresolved_links"][kf_ref] = unresolved
        if refused:
            report.data["refused_links"].append(kf_ref)
        if dry_run or mapping is None:
            continue
        raw = body.encode("utf-8")
        state = entry["state"]
        if hashlib.sha256(raw).hexdigest() == mapping["native_content_sha256"] \
                and mapping["kf_content_sha256"] == entry["kf_sha"]:
            if kf_ref not in report.data["created"]:
                report.data["counts"]["unchanged"] += 1
            continue
        if state["sha256"] != mapping["native_content_sha256"] or int(state["version"]) != int(mapping["native_version"]):
            report.conflict(kf_ref, "native_changed_since_import")
            continue
        try:
            version, native_sha = store.update_note(kf_ref, mapping, raw, entry["title"], entry["note_type"],
                                                    entry["fields"], entry["updated_at"], entry["kf_sha"], links)
        except Conflict:
            report.conflict(kf_ref, "native_changed_since_import")
            continue
        mappings[kf_ref] = dict(mapping, kf_content_sha256=entry["kf_sha"], native_content_sha256=native_sha,
                                native_version=version)
        if links:
            report.data["counts"]["linked"] += 1
        if kf_ref not in report.data["created"]:
            report.data["updated"].append(kf_ref)
            report.data["counts"]["updated"] += 1

    # ---- attachments
    ids = sorted(set(attachment_ids) | mentioned)
    for rid in ids:
        kf_ref = fabric.ATTACHMENT_REF_PREFIX + rid
        if rid.startswith("drv_"):
            report.data["attachments"]["derived_not_mapped"].append(kf_ref)
            continue
        if kf_ref in mappings:
            report.data["counts"]["attachments_unchanged"] += 1
            continue
        try:
            att = source.attachment(rid)
        except NotReadable as why:
            report.exclude_attachment(why.reason, kf_ref)
            continue
        if att["owner_only"]:
            owner = att["mapped"][0] if att["mapped"] is not None else legacy_owner
        else:
            owner = base_owner
        if owner is None:
            report.exclude_attachment("owner_unknown", kf_ref)
            continue
        binary = not att["media_type"].startswith("text/")
        review_paused = binary and not att["owner_only"]
        authority = att["authority"] if att["authority"] in ("agent-derived", "human-authored") else "agent-derived"
        created_at = min(parse_date(att["captured_at"]) or now, now)
        if dry_run:
            report.data["attachments"]["created"].append({"kf_ref": kf_ref, "review_paused": review_paused})
            report.data["counts"]["attachments_created"] += 1
            continue
        doc_ref = store.create_document(kf_ref, att, owner, authority, review_paused, created_at)
        mappings[kf_ref] = {"kf_ref": kf_ref, "note_ref": doc_ref, "target_kind": "document",
                            "kf_category": "kf:attachment", "kf_content_sha256": att["sha256"],
                            "native_content_sha256": att["sha256"], "native_version": 1}
        report.data["attachments"]["created"].append({"kf_ref": kf_ref, "review_paused": review_paused})
        report.data["counts"]["attachments_created"] += 1
    report.data["attachments"]["derived_not_mapped"] = sorted(set(report.data["attachments"]["derived_not_mapped"]))
    return report.finish()


# ---------------------------------------------------------------------------------------------------- command line
def build_source(cfg, store_connect, *, allow_search=False):
    """The KF driver over the store's own compartment catalogue (PgGovernorAuthority on the governor login)."""
    from .foundation.postgres import governor_authority  # noqa: PLC0415
    authority = governor_authority.PgGovernorAuthority(cfg["deployment_id"], "urn:relaybrain:vault-import",
                                                       "relaybrain:vault-import", store_connect)
    settings = dict(cfg["kf"])
    settings["notes"] = False       # no vault-notes index thread: the importer reads the graph itself, once
    driver = fabric.KnowledgeFabricDriver.from_config(authority, cfg["deployment_id"], settings)
    return FabricSource(driver, timeout=cfg.get("broker_timeout_seconds", 30.0), allow_search=allow_search)


def read_ids(path):
    if path is None:
        return []
    text = Path(path).read_text("utf-8")
    values = json.loads(text) if text.lstrip().startswith("[") else text.split()
    out = [v for v in values if isinstance(v, str) and re.fullmatch(r"(att|drv)_[a-z2-7]{26}", v)]
    if len(out) != len(values):
        raise ImportRefused("the attachment ids file holds a value that is not a record id")
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(prog="relaybrain-import-vault", description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("import", help="pass 1, pass 2 and the attachment pass (re-run = delta)")
    run.add_argument("--config", required=True)
    run.add_argument("--attachment-ids")
    run.add_argument("--dry-run", action="store_true")
    run.add_argument("--native-dates", action="store_true")
    run.add_argument("--report", required=True)
    par = sub.add_parser("parity", help="the machine-checked parity report (design 4.2)")
    par.add_argument("--config", required=True)
    par.add_argument("--import-report", required=True)
    par.add_argument("--questions")
    par.add_argument("--report", required=True)
    rev = sub.add_parser("reverse", help="act B way back: native notes written since the cut -> the Fabric's write door"
                                         " (dry run unless --apply)")
    rev.add_argument("--config", required=True)
    rev.add_argument("--since", required=True, help="the cut, UTC, e.g. 2026-12-06T10:00:00Z")
    rev.add_argument("--apply", action="store_true", help="send to the broker and record the map rows")
    rev.add_argument("--report", required=True)
    exp = sub.add_parser("ref-map-export", help="the ref map for the search-quality gate (refs, categories, digests)")
    exp.add_argument("--config", required=True)
    exp.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    if args.command == "reverse":
        from . import vault_reverse  # noqa: PLC0415
        result = vault_reverse.cli(cfg, args)
        _write_report(args.report, result)
        print(json.dumps(dict(result["counts"], dry_run=result["dry_run"]), sort_keys=True))
        return 2 if result["counts"]["refused"] else 0
    if args.command == "ref-map-export":
        from . import vault_parity  # noqa: PLC0415
        if "parity_conninfo_file" not in cfg:
            raise ImportRefused("the ref-map export reads with parity_conninfo_file")
        reader = vault_parity.PgReader(cfg)
        try:
            result = vault_parity.export_ref_map(reader)
        finally:
            reader.close()
        _write_report(args.out, result)
        print(json.dumps(result["counts"], sort_keys=True))
        return 0
    store = PgStore(cfg["deployment_id"], cfg["write_conninfo_file"], cfg["cas_root"])
    if args.command == "import":
        source = build_source(cfg, store.writer)
        try:
            result = run_import(source, store, base_owner=cfg["base_owner_account"],
                                attachment_ids=read_ids(args.attachment_ids), dry_run=args.dry_run,
                                native_dates=args.native_dates)
        finally:
            source.driver.close()
        _write_report(args.report, result)
        print(json.dumps(result["counts"], sort_keys=True))
        return 0
    from . import vault_parity  # noqa: PLC0415
    source = build_source(cfg, store.writer, allow_search=True)
    try:
        result = vault_parity.cli(cfg, source, args)
    finally:
        source.driver.close()
    _write_report(args.report, result)
    print(vault_parity.render_text(result))
    return 0 if result["result"] == "PASS" else 2


def _write_report(path, data):
    target = Path(path)
    if target.exists():
        raise ImportRefused("the report file exists already; give a new path")
    with open(target, "x", encoding="utf-8", newline="\n") as handle:
        json.dump(data, handle, indent=1, sort_keys=True, default=str)
        handle.write("\n")


if __name__ == "__main__":
    sys.exit(main())
