"""Test world of the vault importer (slice S4): a fake kf-broker over real HTTP, a fake compartment catalogue for the KF
driver, and an in-memory native store that keeps the store's note-door rules the importer relies on.

The fake broker serves the broker's read routes in the broker's own shapes (broker/app.py: /v0/stats/linkgraph with
nodes and id-keyed edges, /v0/note with the <kf-data> wrapper and the raw-file sha256, /v1/attachment/{id}/meta and the
attachment bytes, POST /v0/search) and logs every request; it answers 405 to anything else. Its edges come from its
own simple stem resolver (not the importer's VaultIndex), so the parity check compares against an independent graph.

With the RELAY WRITE credential (a different one) it serves the broker's relay write door only, in the broker's shapes
and with its rules (broker/app.py: /v1/capture/preview private | project | shared with exactly one X-KF-Relay-Actor /
-Project / -Area, the C.10 render, no front matter in the body, no fixed_slug, curator names refused;
/v1/update/preview with the own-note rule `captured-by: relaybrain/<account>` and compare-and-set on the stored bytes;
/v1/write/commit of a preview of the same account). The read credential is refused there and the write credential on
the read routes. `vault.refuse` makes the next call of a route answer a given status and code.
"""
import hashlib
import http.server
import json
import re
import threading
import urllib.parse
import uuid

from relaybrain.drivers import fabric
from relaybrain.foundation.postgres import notes as note_store

ALICE = "11111111-1111-4111-8111-111111111111"
BOB = "22222222-2222-4222-8222-222222222222"
BASE_OWNER = "33333333-3333-4333-8333-333333333333"
PROJECT = "44444444-4444-4444-8444-444444444444"
CREDENTIAL = "kf-test-credential-0123456789"
WRITE_CREDENTIAL = "kf-test-relay-write-credential-9876543210"
ACTOR_DIR = {"alice": "knowledge/users/alice", "bob": "knowledge/users/bob"}
PROJECT_SLUGS = {PROJECT: "proj-a"}
_LINK = re.compile(r"\[\[([^\]]+)\]\]")


def _stem_key(raw):
    body = raw.split("|", 1)[0].split("#", 1)[0].strip()
    body = body.rsplit("/", 1)[-1]
    if body.endswith(".md"):
        body = body[:-3]
    return re.sub(r"\s+", " ", body.strip().lower())


class FakeVault:
    def __init__(self):
        self.notes = {}          # path -> {"text", "tombstoned", "status"}
        self.attachments = {}    # rid -> {"record", "bytes", "scope_dir", "status"}
        self.requests = []
        self.writes = []         # (route, headers, body) of every relay write call
        self.previews = {}
        self.refuse = {}         # route -> (status, code) for the next call
        self.lock = threading.Lock()

    def put(self, path, text, *, tombstoned=False, status=200):
        self.notes[path] = {"text": text, "tombstoned": tombstoned, "status": status}

    def put_attachment(self, rid, data, *, scope_dir="knowledge/shared/attachments", media_type="application/pdf",
                       role="original", filename="file.bin", captured_at="2026-01-02T03:04:05Z", project=None,
                       derived_from=None):
        record = {"record-id": rid, "record-role": role, "content-sha256": "sha256:" + hashlib.sha256(data).hexdigest(),
                  "media-type": media_type, "original-filename": filename, "captured-at": captured_at,
                  "compartment": "c-" + scope_dir, "authority": "human-authored"}
        if project:
            record["relayhall_project"] = project
        if derived_from:
            record["derived-from-record"] = derived_from
        self.attachments[rid] = {"record": record, "bytes": data, "scope_dir": scope_dir, "status": 200}

    @staticmethod
    def actor(path):
        if path.startswith("knowledge/users/alice/"):
            return "alice"
        if path.startswith("knowledge/users/bob/"):
            return "bob"
        return None

    def graph(self):
        nodes, by_stem = [], {}
        paths = sorted(self.notes)
        for i, path in enumerate(paths):
            note = self.notes[path]
            meta, title, _ = fabric.title_and_snippet(path, note["text"])
            bodies = list(dict.fromkeys(_LINK.findall(re.sub(r"```.*?```", "", note["text"], flags=re.S))))
            nodes.append({"id": i, "path": path, "title": title, "type": meta.get("type", ""), "aliases": [],
                          "relayhall_project": meta.get("relayhall_project") or None, "clawboard_project": None,
                          "tombstoned": note["tombstoned"], "retracted": False, "wikilinks": bodies,
                          "wikilinks_truncated": False})
            by_stem.setdefault(_stem_key(path), i)
        edges = []
        for node in nodes:
            seen = set()
            for raw in node["wikilinks"]:
                target = by_stem.get(_stem_key(raw))
                if target is not None and target not in seen:
                    seen.add(target)
                    edges.append({"from": node["id"], "to": target, "raw": raw})
        return {"nodes": nodes, "edges": edges, "stats": {"node_count": len(nodes), "edge_count": len(edges)}}

    def search(self, query):
        words = [w for w in query.lower().split() if w]
        return [{"path": p, "score": 1.0} for p in sorted(self.notes)
                if not self.notes[p]["tombstoned"] and all(w in self.notes[p]["text"].lower() for w in words)][:20]


class _Handler(http.server.BaseHTTPRequestHandler):
    vault = None

    def log_message(self, *args):
        pass

    def _send(self, status, body=None, raw=None, headers=None):
        payload = raw if raw is not None else json.dumps(body if body is not None else {}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream" if raw is not None else "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _authorised(self, method):
        v = self.vault
        with v.lock:
            v.requests.append((method, self.path.split("?", 1)[0]))
        if self.headers.get("X-KF-Credential") != CREDENTIAL:
            self._send(401 if self.headers.get("X-KF-Credential") != WRITE_CREDENTIAL else 403,
                       {"detail": "bad credential"})
            return False
        return True

    # ---- the relay write door (write credential only)
    def _relay(self, body):
        v, h = self.vault, self.headers
        route = self.path
        with v.lock:
            v.writes.append((route, {k.lower(): h.get(k) for k in h.keys() if k.lower().startswith("x-kf-") and
                                     k.lower() != "x-kf-credential"}, dict(body)))
            refused = v.refuse.pop(route, None)
        if refused:
            return self._send(refused[0], {"detail": {"code": refused[1]}})
        uuid_re = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
        account, decision = h.get("X-KF-Relay-Account"), h.get("X-KF-Relay-Decision")
        actor, project, area, task = (h.get("X-KF-Relay-Actor"), h.get("X-KF-Relay-Project"), h.get("X-KF-Relay-Area"),
                                      h.get("X-KF-Task-Id"))
        authority = h.get("X-KF-Relay-Authority") or "agent-derived"
        if not (account and uuid_re.fullmatch(account) and decision and uuid_re.fullmatch(decision)) \
                or authority not in ("agent-derived", "human-authored"):
            return self._send(400, {"detail": {"code": "relay_headers_invalid"}})
        if route == "/v1/write/commit":
            p = v.previews.pop(body.get("preview_id"), None)
            if p is None or p["account"] != account:
                return self._send(403, {"detail": {"code": "preview_unknown"}})
            old = v.notes.get(p["path"])
            if p["expected"] is not None and (old is None or hashlib.sha256(old["text"].encode()).hexdigest()
                                              != p["expected"]):
                return self._send(409, {"detail": {"code": "cas_conflict"}})
            v.put(p["path"], p["content"])
            return self._send(200, {"written": p["path"], "op": p["op"],
                                    "sha256": hashlib.sha256(p["content"].encode()).hexdigest(),
                                    "provenance": "kf-broker v0.10 relay"})
        if sum(x is not None for x in (actor, project, area)) != 1 or (area is not None and task is not None) \
                or (actor is not None and actor not in ACTOR_DIR) or (area is not None and area != "shared") \
                or (project is not None and not uuid_re.fullmatch(project)):
            return self._send(400, {"detail": {"code": "relay_headers_invalid"}})
        if "tombstoned" in body or "fixed_slug" in body:
            return self._send(400, {"detail": {"code": "content_invalid"}})
        title, note_type, tags = body.get("title"), body.get("note_type"), body.get("tags")
        if not (isinstance(title, str) and 1 <= len(title) <= 200 and isinstance(note_type, str)
                and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", note_type) and isinstance(tags, list) and len(tags) <= 16
                and all(isinstance(t, str) and re.fullmatch(r"[a-z0-9-]{1,32}", t) for t in tags)):
            return self._send(400, {"detail": {"code": "content_invalid"}})
        content = body.get("content") if route == "/v1/capture/preview" else body.get("new_content")
        if not isinstance(content, str) or re.match(r"\ufeff?\s*---[ \t]*(?:\r?\n|$)", content):
            return self._send(400, {"detail": {"code": "content_has_frontmatter"}})
        if project is not None and project not in PROJECT_SLUGS:
            return self._send(403, {"detail": {"code": "project_unmapped"}})
        if route == "/v1/capture/preview":
            scope = body.get("target_scope")
            if scope == "private" and actor:
                base, visibility = ACTOR_DIR[actor], "private"
            elif scope == "project" and project:
                base, visibility = "knowledge/projects/" + PROJECT_SLUGS[project], "project"
            elif scope == "shared" and area:
                base, visibility = "knowledge/shared", "shared"
            else:
                return self._send(400, {"detail": {"code": "relay_headers_invalid"}})
            slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60] or "note"
            path = "%s/%s--%s.md" % (base, slug, uuid.uuid4().hex[:6])
            if slug.startswith(("moc-", "hub-")):
                return self._send(403, {"detail": {"code": "reserved_name"}})
            expected, op = None, "capture"
        elif route == "/v1/update/preview":
            path = body.get("path")
            old = v.notes.get(path)
            if old is None or old["tombstoned"]:
                return self._send(404, {"detail": {"code": "not_found"}})
            if ("captured-by: relaybrain/" + account) not in old["text"].split("\n---\n", 1)[0].split("\n"):
                return self._send(403, {"detail": {"code": "not_own_note"}})
            if hashlib.sha256(old["text"].encode()).hexdigest() != body.get("expected_sha256"):
                return self._send(409, {"detail": {"code": "cas_conflict"}})
            visibility = "private" if path.startswith("knowledge/users/") else (
                "shared" if path.startswith("knowledge/shared/") else "project")
            expected, op = body.get("expected_sha256"), "update"
        else:
            return self._send(405, {"detail": "no route"})
        rendered = ("---\ntitle: %s\ndate: 2026-12-06T10:00:00Z\nupdated: 2026-12-06T10:00:00Z\ntype: %s\ntags: %s\n"
                    "visibility: %s\nauthority: %s\nconfidence: stated\ncaptured-by: relaybrain/%s\nowner: %s\n"
                    % (json.dumps(title), note_type, json.dumps(tags), visibility, authority, account, account)
                    + ("relayhall_project: %s\ngroup: %s\n" % (project, project) if project else "")
                    + ("relayhall-task-id: %s\n" % json.dumps(task) if task else "")
                    + "ai-first: true\n---\n\n" + content.rstrip() + "\n")
        pid = uuid.uuid4().hex[:24]
        v.previews[pid] = {"path": path, "content": rendered, "expected": expected, "op": op, "account": account}
        return self._send(200, {"preview_id": pid, "path": path, "rendered": rendered, "expires_in_s": 600})

    def do_GET(self):  # noqa: N802
        if not self._authorised("GET"):
            return
        v, parts = self.vault, urllib.parse.urlsplit(self.path)
        if parts.path == "/v0/stats/linkgraph":
            return self._send(200, v.graph())
        if parts.path == "/v0/note":
            path = urllib.parse.parse_qs(parts.query).get("path", [""])[0]
            note = v.notes.get(path)
            if note is None or note["tombstoned"]:
                return self._send(404, {"detail": "not found"})
            if note["status"] != 200:
                return self._send(note["status"], {"detail": "refused"})
            raw = note["text"].encode("utf-8")
            wrapped = '<kf-data source="%s" notice="vault data">\n%s\n</kf-data>' % (path, note["text"])
            return self._send(200, {"path": path, "owner": v.actor(path), "content": wrapped,
                                    "sha256": hashlib.sha256(raw).hexdigest()})
        m = re.fullmatch(r"/v1/attachment/((?:att|drv)_[a-z2-7]{26})(/meta)?", parts.path)
        if m:
            att = v.attachments.get(m.group(1))
            if att is None or att["status"] != 200:
                return self._send(404, {"detail": "not found"})
            if m.group(2):
                return self._send(200, {"record_id": m.group(1), "record": att["record"], "fenced": [],
                                        "state": {"paused": False}, "scope_dir": att["scope_dir"]})
            return self._send(200, raw=att["bytes"],
                              headers={"X-KF-Content-SHA256": hashlib.sha256(att["bytes"]).hexdigest()})
        return self._send(404, {"detail": "no route"})

    def do_POST(self):  # noqa: N802
        if self.headers.get("X-KF-Credential") == WRITE_CREDENTIAL and self.path in (
                "/v1/capture/preview", "/v1/update/preview", "/v1/write/commit"):
            with self.vault.lock:
                self.vault.requests.append(("POST", self.path))
            length = int(self.headers.get("Content-Length") or 0)
            return self._relay(json.loads(self.rfile.read(length) or b"{}"))
        if not self._authorised("POST"):
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/v0/search":
            return self._send(200, {"results": self.vault.search(body.get("query", ""))})
        return self._send(405, {"detail": "not a read route"})

    def do_PUT(self):  # noqa: N802
        self._authorised("PUT")
        self._send(405, {"detail": "not a read route"})


class FakeBroker:
    def __init__(self, vault):
        handler = type("Handler", (_Handler,), {"vault": vault})
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FakeAuthority:
    """The compartment catalogue the KF driver reads (the PG authority's adapter surface)."""
    is_pg_authority = True

    def __init__(self, deployment):
        self.deployment = deployment
        self.rows = {}
        for kind, stable in (("personal", ALICE), ("personal", BOB), ("project", PROJECT)):
            self.rows[(kind, stable)] = (str(uuid.uuid4()), kind, stable, kind + "-" + stable[:4], "active")
        # The read grants of the lifecycle snapshot (the access parity element's model of the grant tables): each
        # Account reads its own personal compartment, Alice holds the project; tests add consents or group grants.
        self.accounts = {ALICE, BOB}
        self.grants = {self.rows[("project", PROJECT)][0]: {"user:" + ALICE}}

    def compartment_readers(self):
        out = {}
        for (kind, stable), row in self.rows.items():
            readers = set(self.grants.get(row[0], ()))
            if kind == "personal":
                readers.add("user:" + stable)
            readers = {r for r in readers if not r.startswith("user:") or r[len("user:"):] in self.accounts}
            out[row[0]] = {"kind": kind, "stable_id": stable, "state": row[4], "readers": sorted(readers)}
        return out

    def ensure_base(self, deployment, stable_id, label="", provenance=""):
        key = ("base", stable_id)
        if key not in self.rows:
            self.rows[key] = (str(uuid.uuid4()), "base", stable_id, label or stable_id, "active")
        return self.rows[key][0]

    def by_stable(self, kind, stable_id):
        row = self.rows.get((kind, stable_id))
        return row if row and row[4] == "active" else None

    def active_compartments(self):
        return [(r[0], r[1], r[2], r[3]) for r in self.rows.values() if r[4] == "active"]

    def cid(self, kind, stable):
        return self.rows[(kind, stable)][0]


def kf_settings(url, credential_file):
    return {"broker_url": url, "credential_file": credential_file, "attachments_enabled": True,
            "identity_map": [{"account": ALICE, "actor": "alice", "path_prefix": "knowledge/users/alice/"},
                             {"account": BOB, "actor": "bob", "path_prefix": "knowledge/users/bob/"}]}


class MemoryStore:
    """The native store as the importer and the parity check see it, in memory, with the door rules they rely on:
    create-only heads, compare-and-set updates, at most 200 links per version, a note never moves compartment."""

    def __init__(self, deployment, session="55555555-5555-4555-8555-555555555555", authority=None):
        self.dep = deployment
        self.authority = authority
        self.session_value = session
        self.session = None
        self.heads, self.notes, self.links, self.blobs, self.map, self.documents = {}, {}, {}, {}, {}, {}
        self.writes = 0
        self.search_enabled = False

    # importer surface
    def open_session_id(self):
        return self.session_value

    def mappings(self):
        return {k: dict(v) for k, v in self.map.items()}

    def note_state(self, ref):
        head, note = self.heads.get(ref), self.notes.get(ref)
        if head is None or note is None:
            return None
        return {"version": head["version"], "sha256": head["sha256"], "compartment_id": note["compartment_id"],
                "tombstoned": head["tombstoned"], "note_type": note["note_type"]}

    def _put(self, raw):
        digest = hashlib.sha256(raw).hexdigest()
        self.blobs[digest] = bytes(raw)
        return digest

    def create_note(self, kf_ref, raw, title, note_type, fields, created_at, updated_at, kf_sha):
        ref = note_store.new_note_ref()
        assert ref not in self.heads
        digest = self._put(raw)
        note_store.note_category(note_type)
        self.heads[ref] = {"version": 1, "sha256": digest, "title": title, "tombstoned": False,
                           "category": note_store.note_category(note_type), "compartment_id": str(fields["compartment_id"])}
        self.notes[ref] = dict(fields, note_type=note_type, created_at=created_at, updated_at=updated_at,
                               compartment_id=str(fields["compartment_id"]))
        self.map[kf_ref] = {"kf_ref": kf_ref, "note_ref": ref, "target_kind": "note", "kf_category": fields["kf_category"],
                            "kf_content_sha256": kf_sha, "native_content_sha256": digest, "native_version": 1}
        self.writes += 1
        return ref, 1, digest

    def update_note(self, kf_ref, mapping, raw, title, note_type, fields, updated_at, kf_sha, links):
        from relaybrain.vault_import import Conflict
        ref = mapping["note_ref"]
        head = self.heads[ref]
        if head["version"] != mapping["native_version"] or head["sha256"] != mapping["native_content_sha256"]:
            raise Conflict(ref)
        if len(links) > 200:
            raise AssertionError("at most 200 links per note version")
        if str(fields["compartment_id"]) != self.notes[ref]["compartment_id"]:
            raise AssertionError("a note does not move between compartments")
        digest = self._put(raw)
        head.update(version=head["version"] + 1, sha256=digest, title=title, category=note_store.note_category(note_type))
        self.notes[ref].update(note_type=note_type, updated_at=updated_at)
        self.links[(ref, head["version"])] = [dict(link) for link in links]
        self.map[kf_ref] = dict(mapping, kf_content_sha256=kf_sha, native_content_sha256=digest,
                                native_version=head["version"])
        self.writes += 1
        return head["version"], digest

    def create_document(self, kf_ref, att, owner, authority, review_paused, created_at):
        ref = "doc/" + uuid.uuid4().hex
        digest = self._put(att["bytes"])
        assert digest == att["sha256"]
        self.documents[ref] = {"sha256": digest, "tombstoned": False, "review_paused": bool(review_paused),
                               "media_type": att["media_type"], "compartment_id": str(att["compartment"]),
                               "owner_account": owner, "created_at": created_at, "authority": authority}
        self.map[kf_ref] = {"kf_ref": kf_ref, "note_ref": ref, "target_kind": "document", "kf_category": "kf:attachment",
                            "kf_content_sha256": digest, "native_content_sha256": digest, "native_version": 1}
        self.writes += 1
        return ref

    # parity reader surface
    def note(self, ref):
        head = self.heads.get(ref)
        if head is None:
            return None
        return {"version": head["version"], "sha256": head["sha256"], "tombstoned": head["tombstoned"],
                "compartment_id": self.notes[ref]["compartment_id"], "body": self.blobs[head["sha256"]],
                "links": [dict(r) for r in self.links.get((ref, head["version"]), [])]}

    def document(self, ref):
        doc = self.documents.get(ref)
        return dict(doc) if doc else None

    def compartment_readers(self):
        return self.authority.compartment_readers()

    def owner_only_refs(self, refs):
        """The store's owner-only rule (E1439 (1), rb_import.owner_only_refs): of `refs`, the mapped objects whose head
        sits in a personal compartment."""
        mapped = {m["note_ref"] for m in self.map.values()}
        kinds = {row[0]: row[1] for row in self.authority.rows.values()}
        out = set()
        for ref in refs:
            obj = self.notes.get(ref) or self.documents.get(ref)
            if ref in mapped and obj is not None and kinds.get(str(obj["compartment_id"])) == "personal":
                out.add(ref)
        return out

    def read_guard_ready(self):
        """The importer's precondition: the native read path can apply the owner-only rule."""
        return getattr(self, "guard_ready", True)

    def accounts(self):
        return sorted(self.authority.accounts)

    def ref_map_rows(self):
        out = []
        for kf_ref, m in sorted(self.map.items()):
            head = self.heads.get(m["note_ref"]) if m["target_kind"] == "note" else self.documents.get(m["note_ref"])
            out.append({"kf_ref": kf_ref, "note_ref": m["note_ref"], "target_kind": m["target_kind"],
                        "kf_category": m["kf_category"], "kf_content_sha256": m["kf_content_sha256"],
                        "imported_native_sha256": m["native_content_sha256"],
                        "imported_native_version": m["native_version"],
                        "head_sha256": head["sha256"] if head else None,
                        "head_version": head.get("version", 1) if head else None,
                        "head_tombstoned": head["tombstoned"] if head else None})
        return out

    # test helper: a native edit through the door (a user changed the note after the import)
    def native_edit(self, ref, raw, updated_at=None, links=()):
        head = self.heads[ref]
        head.update(version=head["version"] + 1, sha256=self._put(raw))
        if links:
            self.links[(ref, head["version"])] = [dict(link) for link in links]
        if updated_at is not None:
            self.notes[ref]["updated_at"] = updated_at

    # test helper: a note the Governor wrote natively after the cut
    def native_note(self, compartment_id, title, raw, *, note_type="note", owner=ALICE, updated_at=None,
                    authority="agent-derived", task=None, links=()):
        ref = note_store.new_note_ref()
        self.heads[ref] = {"version": 1, "sha256": self._put(raw), "title": title, "tombstoned": False,
                           "category": note_store.note_category(note_type), "compartment_id": str(compartment_id)}
        self.notes[ref] = {"compartment_id": str(compartment_id), "note_type": note_type, "owner_account": owner,
                           "authority": authority, "task_id": task, "captured_by": "relaybrain/" + owner,
                           "created_at": updated_at, "updated_at": updated_at}
        if links:
            self.links[(ref, 1)] = [dict(link) for link in links]
        return ref

    # reverse export surface (vault_reverse)
    def reverse_candidates(self, since):
        rows = {r[0]: r for r in self.authority.rows.values()}
        out = []
        for ref in sorted(self.notes):
            note, head = self.notes[ref], self.heads.get(ref)
            if head is None or note.get("note_type") is None or note.get("updated_at") is None                     or note["updated_at"] < since:
                continue
            comp = rows[note["compartment_id"]]
            mapping = next(({k: m[k] for k in ("kf_ref", "target_kind", "kf_category", "kf_content_sha256",
                                               "native_content_sha256", "native_version")}
                            for m in self.map.values() if m["note_ref"] == ref), None)
            out.append({"ref": ref, "compartment_id": note["compartment_id"], "note_type": note["note_type"],
                        "owner_account": note["owner_account"], "authority": note.get("authority"),
                        "task_id": note.get("task_id"), "updated_at": note["updated_at"], "version": head["version"],
                        "sha256": head["sha256"], "title": head["title"], "tombstoned": head["tombstoned"],
                        "compartment_kind": comp[1], "compartment_stable_id": comp[2], "compartment_state": comp[4],
                        "mapping": mapping})
        return out

    def documents_since(self, since):
        mapped = {m["note_ref"] for m in self.map.values()}
        return sorted(ref for ref, d in self.documents.items() if ref not in mapped and d.get("created_at") is not None
                      and d["created_at"] >= since)

    def record_reverse(self, m):
        old = self.map.get(m["kf_ref"])
        if old is not None and (old["note_ref"], old["kf_category"]) != (m["note_ref"], m["kf_category"]):
            raise AssertionError("immutable ref map identity")
        if old is not None and m["native_version"] < old["native_version"]:
            raise AssertionError("the mapped native version only moves forward")
        self.map[m["kf_ref"]] = dict(m)
        self.writes += 1
