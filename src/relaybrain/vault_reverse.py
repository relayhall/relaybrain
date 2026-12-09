"""relaybrain-import-vault reverse: the act B way back (stand-alone design v0.2 section 7, act B "Way back"; act B
checklist item N2).

After a rollback the Knowledge Fabric serves notes again. Native notes written AFTER the cut would be lost to it, so this
command exports them back into the Fabric through the broker's governed write door, the same relay door the Governor
uses while its target is the Fabric (RB-11: POST /v1/capture/preview or /v1/update/preview, then POST /v1/write/commit,
with the relay write credential and the X-KF-Relay-* headers). Nothing else is ever sent: no delete, no retire (no
`tombstoned`), no attachment route, no fixed slug. DRY RUN BY DEFAULT: without --apply nothing is sent to the broker and
nothing is written anywhere but the report.

Which notes: every live native note whose row changed at or after --since (the cut) and
  * that the ref map (0033) does not hold: CAPTURED as a new Fabric note in the area of its compartment (a personal
    compartment -> the owner's private directory, a Project compartment -> that Project's directory, the shared base
    -> the shared root); or
  * that the map holds and whose native head moved since the importer (or an earlier reverse run) last wrote it:
    UPDATED at its old Fabric path, compare-and-set on the Fabric bytes the map recorded. The broker's own rules still
    decide: a note it did not render for this Account (not_own_note) or changed in the Fabric meanwhile (cas_conflict)
    is refused and listed, never forced.
Listed, never exported: notes retired natively (the Fabric copy stays as it is), notes in a group, public or other base
compartment (the relay door has no such capture target), fields the relay door refuses (title over 200 characters, a
note type or tags outside its patterns, a body that starts like front matter), and documents written after the cut (the
attachment door is not used here).

The body sent is the native body without its front matter (the broker renders the C.10 front matter itself), with every
governed link of the current version written back as the [[wikilink]] it stands for. With --apply, each exported note's
map row is written (as relaybrain_governor, the importer's login): a captured note gets a new row (its new Fabric path,
the category the Fabric driver gives that area, the Fabric digest), an updated one its new Fabric digest and native
head, so a re-run exports nothing twice and the next delta import sees the pair as known.

Every outcome is listed by native ref in the JSON report (format relaybrain-vault-reverse/1). Nothing here prints a
credential or a connection string.
"""
import hashlib
import http.client
import json
import re
import socket
import urllib.error
import urllib.request
import uuid

from .control import StoreUnavailable
from .drivers import fabric
from . import vault_import, vault_parity

REPORT_FORMAT = "relaybrain-vault-reverse/1"
WRITE_TARGETS = ("/v1/capture/preview", "/v1/update/preview", "/v1/write/commit")
SHARED_STABLES = frozenset(("kf:shared", "rb:shared"))
MAX_TITLE = 200
MAX_TAGS = 16
_TAG = re.compile(r"[a-z0-9-]{1,32}")
_NOTE_TYPE = re.compile(r"[a-z][a-z0-9-]{0,31}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_FM_OPENER = re.compile(r"﻿?\s*---[ \t]*(?:\r?\n|$)")
AREA_CATEGORY = {"private": fabric.PRIVATE_CATEGORY, "project": fabric.PROJECTS_CATEGORY, "shared": "kf:shared"}


class WriteTransport:
    """The broker's relay write door, and nothing else: POST to the three write routes only (anything else is refused
    before a byte is sent). The credential is read from its file on every call and never logged."""

    def __init__(self, broker_url, credential_file, timeout=30.0, opener=None):
        if not isinstance(broker_url, str) or not broker_url.startswith(("http://", "https://")):
            raise vault_import.ImportRefused("invalid broker url")
        self.broker_url = broker_url.rstrip("/")
        self.credential_file = credential_file
        self.timeout = float(timeout)
        self.opener = opener or fabric._OPENER
        self.calls = []

    def _credential(self):
        try:
            with open(self.credential_file, "rb") as handle:
                raw = handle.read(4097)
        except OSError:
            raise StoreUnavailable("write credential unreadable") from None
        value = raw.strip()
        if not value or len(raw) > 4096 or any(b < 0x21 or b > 0x7e for b in value):
            raise StoreUnavailable("write credential shape")
        return value.decode("ascii")

    def __call__(self, target, body, headers):
        if target not in WRITE_TARGETS or not isinstance(body, dict) or "tombstoned" in body or "fixed_slug" in body:
            raise vault_import.ImportRefused("the reverse export writes through the relay capture/update/commit door only")
        self.calls.append(("POST", target))
        request = urllib.request.Request(self.broker_url + target, data=json.dumps(body).encode("utf-8"), method="POST",
                                         headers={"Accept": "application/json", "Content-Type": "application/json",
                                                  "X-KF-Credential": self._credential(), **headers})
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                status, raw = response.status, response.read(1024 * 1024 + 1)
        except urllib.error.HTTPError as error:
            status, raw = error.code, error.read(65537)
            error.close()
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError, TimeoutError, socket.timeout):
            raise StoreUnavailable("kf broker unreachable") from None
        try:
            return status, json.loads(raw) if raw else None
        except ValueError:
            return status, None


def kf_code(data):
    detail = data.get("detail") if isinstance(data, dict) else None
    code = detail.get("code") if isinstance(detail, dict) else None
    return code if isinstance(code, str) and len(code) <= 64 else "unexpected"


def parse_since(value):
    when = vault_import.parse_date(value)
    if when is None or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?Z", value.strip()):
        raise vault_import.ImportRefused("--since must be a UTC time, e.g. 2026-12-06T10:00:00Z")
    return when


def target_of(row, identity_entries):
    """(target_scope, relay headers without account/decision, Fabric category) of a note's compartment, or
    (None, reason, None) when the relay door has no capture target for it."""
    kind, stable, state = row["compartment_kind"], row["compartment_stable_id"], row["compartment_state"]
    if state != "active":
        return None, "compartment_not_active", None
    if kind == "personal":
        actor = next((e[1] for e in identity_entries if e[0] == stable), None)
        if actor is None or row["owner_account"] != stable:
            return None, "personal_owner_not_mapped", None
        return "private", {"X-KF-Relay-Actor": actor}, AREA_CATEGORY["private"]
    if kind == "project":
        if not _UUID.fullmatch(str(stable)):
            return None, "project_id_not_a_uuid", None
        return "project", {"X-KF-Relay-Project": stable}, AREA_CATEGORY["project"]
    if kind == "base" and stable in SHARED_STABLES:
        return "shared", {"X-KF-Relay-Area": "shared"}, AREA_CATEGORY["shared"]
    return None, "no_relay_target_for_%s" % ("group" if kind == "group" else "this_compartment"), None


def body_and_fields(row, state):
    """(title, note_type, tags, body) the relay door takes, from the native head bytes and link rows, or raises
    ValueError(reason) for a field the door would refuse."""
    text = state["body"].decode("utf-8")
    meta, body = fabric.split_frontmatter(text)
    body = vault_parity.render_back(body, state["links"]).lstrip("\r\n")
    if _FM_OPENER.match(body):
        raise ValueError("body_starts_like_front_matter")
    title = row["title"] or ""
    if not 1 <= len(title) <= MAX_TITLE:
        raise ValueError("title_length")
    note_type = row["note_type"]
    if not isinstance(note_type, str) or not _NOTE_TYPE.fullmatch(note_type):
        raise ValueError("note_type_pattern")
    raw_tags = meta.get("tags")
    tags = []
    if raw_tags not in (None, ""):
        try:
            tags = json.loads(raw_tags)
        except ValueError:
            raise ValueError("tags_pattern") from None
    if not isinstance(tags, list) or len(tags) > MAX_TAGS or not all(isinstance(t, str) and _TAG.fullmatch(t)
                                                                         for t in tags):
        raise ValueError("tags_pattern")
    return title, note_type, tags, body


def _headers(row, area_headers, decision):
    h = {"X-KF-Relay-Account": row["owner_account"], "X-KF-Relay-Decision": decision, **area_headers}
    if row.get("authority") in ("agent-derived", "human-authored"):
        h["X-KF-Relay-Authority"] = row["authority"]
    task = row.get("task_id")
    if isinstance(task, str) and _UUID.fullmatch(task) and "X-KF-Relay-Area" not in area_headers:
        h["X-KF-Task-Id"] = task
    return h


class Report:
    def __init__(self, deployment, since, apply):
        self.data = {"format": REPORT_FORMAT, "deployment": deployment, "since": since, "dry_run": not apply,
                     "started": vault_import._utc(), "finished": None,
                     "counts": {"candidates": 0, "captured": 0, "updated": 0, "refused": 0, "listed": 0,
                                "documents_not_exported": 0},
                     "captured": [], "updated": [], "refused": [], "listed": {}, "documents_not_exported": []}

    def list(self, reason, ref):
        self.data["listed"].setdefault(reason, []).append(ref)
        self.data["counts"]["listed"] += 1

    def refuse(self, ref, step, status, code):
        self.data["refused"].append({"ref": ref, "step": step, "status": status, "code": code})
        self.data["counts"]["refused"] += 1

    def finish(self):
        self.data["finished"] = vault_import._utc()
        self.data["listed"] = {k: sorted(v) for k, v in sorted(self.data["listed"].items())}
        return self.data


def run_reverse(reader, store, transport, identity_entries, since, *, apply=False):
    """The reverse export (module text). `reader`: the native side (read only); `store`: the map writer (apply only);
    `transport`: WriteTransport (called with --apply only)."""
    report = Report(getattr(reader, "dep", None), since.strftime("%Y-%m-%dT%H:%M:%SZ"), apply)
    for row in reader.reverse_candidates(since):
        mapping = row["mapping"]
        moved = mapping is None or (row["sha256"] != mapping["native_content_sha256"]
                                    or int(row["version"]) != int(mapping["native_version"]))
        if not moved:
            continue
        report.data["counts"]["candidates"] += 1
        ref = row["ref"]
        if row["tombstoned"]:
            report.list("retired_natively_not_exported", ref)
            continue
        scope, area, category = target_of(row, identity_entries)
        if scope is None:
            report.list(area, ref)
            continue
        old_path = None
        if mapping is not None:
            old_path = fabric.ref_path(mapping["kf_ref"])
            if old_path is None or mapping["target_kind"] != "note":
                report.list("mapped_ref_not_a_note_path", ref)
                continue
        state = reader.note(ref)
        if state is None or state["sha256"] != row["sha256"]:
            report.list("native_head_moved_during_the_run", ref)
            continue
        try:
            title, note_type, tags, body = body_and_fields(row, state)
        except (ValueError, UnicodeDecodeError) as why:
            report.list(str(why) if isinstance(why, ValueError) else "body_not_utf8", ref)
            continue
        decision = str(uuid.uuid4())
        entry = {"ref": ref, "decision": decision, "target_scope": scope,
                 "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest()}
        if mapping is not None:
            entry["kf_ref"] = mapping["kf_ref"]
        if not apply:
            report.data["updated" if mapping else "captured"].append(dict(entry, written=False))
            report.data["counts"]["updated" if mapping else "captured"] += 1
            continue
        headers = _headers(row, area, decision)
        if mapping is None:
            status, data = transport("/v1/capture/preview", {"title": title, "content": body, "note_type": note_type,
                                                             "tags": tags, "target_scope": scope}, headers)
        else:
            status, data = transport("/v1/update/preview", {"path": old_path, "new_content": body,
                                                            "expected_sha256": mapping["kf_content_sha256"],
                                                            "title": title, "note_type": note_type, "tags": tags},
                                     headers)
        preview_id = data.get("preview_id") if isinstance(data, dict) else None
        path = data.get("path") if isinstance(data, dict) else None
        rendered = data.get("rendered") if isinstance(data, dict) else None
        if status != 200 or not isinstance(preview_id, str) or not isinstance(rendered, str) \
                or not isinstance(path, str) or not fabric.valid_path(path) \
                or (old_path is not None and path != old_path) or body.rstrip() not in rendered:
            report.refuse(ref, "preview", status, kf_code(data) if status != 200 else "preview_shape")
            continue
        status, data = transport("/v1/write/commit", {"preview_id": preview_id}, headers)
        if status != 200 or not isinstance(data, dict) or data.get("written") != path:
            report.refuse(ref, "commit", status, kf_code(data) if status != 200 else "commit_shape")
            continue
        kf_sha = data.get("sha256") if isinstance(data.get("sha256"), str) else \
            hashlib.sha256(rendered.encode("utf-8")).hexdigest()
        kf_ref = fabric.note_ref(path)
        entry.update(kf_ref=kf_ref, kf_content_sha256=kf_sha, written=True)
        store.record_reverse({"kf_ref": kf_ref, "note_ref": ref, "target_kind": "note",
                              "kf_category": mapping["kf_category"] if mapping else category,
                              "kf_content_sha256": kf_sha, "native_content_sha256": row["sha256"],
                              "native_version": int(row["version"])})
        report.data["updated" if mapping else "captured"].append(entry)
        report.data["counts"]["updated" if mapping else "captured"] += 1
    for ref in reader.documents_since(since):
        report.data["documents_not_exported"].append(ref)
        report.data["counts"]["documents_not_exported"] += 1
    return report.finish()


class ReverseReader(vault_parity.PgReader):
    """The native side of the reverse export: one read-only snapshot on the parity login."""

    def reverse_candidates(self, since):
        rows = self._read(
            "SELECT n.ref, n.compartment_id::text AS compartment_id, n.note_type, n.owner_account, n.authority,"
            " n.task_id, n.updated_at, h.publication_version AS version, h.content_sha256 AS sha256, h.title,"
            " (h.tombstoned OR n.tombstoned) AS tombstoned, c.kind AS compartment_kind,"
            " c.stable_id AS compartment_stable_id, c.state AS compartment_state, m.kf_ref, m.target_kind,"
            " m.kf_category, m.kf_content_sha256, m.native_content_sha256, m.native_version"
            " FROM rb_notes.notes n JOIN rb_publication.heads h ON h.deployment_id=n.deployment_id AND h.ref=n.ref"
            " JOIN rb_authority.compartments c ON c.deployment_id=n.deployment_id AND c.id=n.compartment_id"
            " LEFT JOIN rb_import.ref_map m ON m.deployment_id=n.deployment_id AND m.note_ref=n.ref"
            " WHERE n.deployment_id=%s AND n.note_type IS NOT NULL AND n.updated_at>=%s ORDER BY n.ref",
            (self.dep, since))
        out = []
        for r in rows:
            r = dict(r)
            mapping = None
            if r["kf_ref"] is not None:
                mapping = {k: r[k] for k in ("kf_ref", "target_kind", "kf_category", "kf_content_sha256",
                                             "native_content_sha256", "native_version")}
            for k in ("kf_ref", "target_kind", "kf_category", "kf_content_sha256", "native_content_sha256",
                      "native_version"):
                r.pop(k)
            r["task_id"] = str(r["task_id"]) if r["task_id"] is not None else None
            r["mapping"] = mapping
            out.append(r)
        return out

    def documents_since(self, since):
        return [r["ref"] for r in self._read(
            "SELECT d.ref FROM rb_documents.documents d WHERE d.deployment_id=%s AND d.created_at>=%s"
            " AND NOT EXISTS(SELECT 1 FROM rb_import.ref_map m WHERE m.deployment_id=d.deployment_id"
            " AND m.note_ref=d.ref) ORDER BY d.ref", (self.dep, since))]


def record_reverse(store, m):
    """One map row for an exported note, as relaybrain_governor (vault_import.PgStore's login and door)."""
    with store.writer() as c:
        with c.transaction():
            store._map(c, m)


def cli(cfg, args):
    since = parse_since(args.since)
    cred = cfg.get("reverse_credential_file")
    if args.apply:
        if not isinstance(cred, str) or not cred.startswith("/"):
            raise vault_import.ImportRefused("--apply needs reverse_credential_file (the relay write credential)")
        if cred == cfg["kf"].get("credential_file"):
            raise vault_import.ImportRefused("the write credential must not be the read credential")
    if "parity_conninfo_file" not in cfg:
        raise vault_import.ImportRefused("the reverse export reads the native side with parity_conninfo_file")
    identity = fabric.IdentityMap(cfg["kf"].get("identity_map", []))
    reader = ReverseReader(cfg)
    store = vault_import.PgStore(cfg["deployment_id"], cfg["write_conninfo_file"], cfg["cas_root"])
    store.record_reverse = lambda m: record_reverse(store, m)
    transport = WriteTransport(cfg["kf"].get("broker_url"), cred, cfg.get("broker_timeout_seconds", 30.0)) \
        if args.apply else None
    try:
        return run_reverse(reader, store, transport, identity.entries, since, apply=args.apply)
    finally:
        reader.close()
