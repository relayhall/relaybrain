"""RB-11 Governor v0 test world: a signed lifecycle snapshot, the kf driver, the Governor behind the HTTP app,
and a synthetic broker double that speaks the read pair the driver uses AND the relay write wire.

The double renders relay notes exactly as the broker's relay class does (RB-11 C.10, written out here
literally, not imported), keeps an audit list shaped like the broker's, and records every call in order so
tests can check what reached the broker, with which headers, and when. Synthetic identities only.
"""
import base64, hashlib, json, logging, os, pathlib, re, secrets, tempfile, time, urllib.parse, uuid
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient
from relaybrain.control import Control
from relaybrain.lifecycle import Lifecycle
from relaybrain.security import Guardian, WRITE_TYP
from relaybrain.service import Service
from relaybrain.http import application
from relaybrain.drivers.fabric import KnowledgeFabricDriver, CATEGORIES, note_ref
from relaybrain.governor import Governor

ISSUER, AUDIENCE = "synthetic-core", "synthetic-source"
A, B, C = ("00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b",
           "00000000-0000-4000-8000-00000000000c")
P, Q, R, S, G = ("00000000-0000-4000-8000-000000000101", "00000000-0000-4000-8000-000000000102",
                 "00000000-0000-4000-8000-000000000103", "00000000-0000-4000-8000-000000000104",
                 "00000000-0000-4000-8000-000000000105")
TASK = "00000000-0000-4000-8000-0000000000f1"
PREFIX = {"alpha": "knowledge/users/alpha-1/", "beta": "knowledge/users/beta-2/"}
MAP = [{"account": A, "actor": "alpha", "path_prefix": PREFIX["alpha"]},
       {"account": B, "actor": "beta", "path_prefix": PREFIX["beta"]}]
SLUG = {P: "proj-p", Q: "proj-q", R: "proj-r", S: "proj-s", G: "proj-g"}
SHARED = "knowledge/shared/canonical/rules.md"
PRIV_A = PREFIX["alpha"] + "diary.md"
PRIV_B = PREFIX["beta"] + "plans.md"
UTC = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"
ABSENT = object()      # snapshot(shared_writers=ABSENT): the snapshot carries no `shared_writers` element

# 549cc51f: the Governor logs which writer-list source decided, once per generation per instance, at WARNING so a
# deployment sees it without logging configuration. Every test world builds a new Governor; keep that line off the
# runner's stderr. assertLogs and root-logger captures still see every record (this handler does not stop
# propagation).
logging.getLogger("relaybrain.governor").addHandler(logging.NullHandler())


def relay_render(*, title, date, updated, note_type, tags, visibility, account, project, task, body,
                 authority="agent-derived", retire=False, group=None):
    lines = ["---", f"title: {json.dumps(title)}", f"date: {date}", f"updated: {updated}", f"type: {note_type}",
             f"tags: {json.dumps(tags)}", f"visibility: {visibility}", f"authority: {authority}",
             "confidence: stated", f"captured-by: relaybrain/{account}", f"owner: {account}"]
    if project:
        lines.extend([f"relayhall_project: {project}", f"group: {project}"])
    elif group:
        lines.append(f"group: {group}")
    if task:
        lines.append(f"relayhall-task-id: {json.dumps(task)}")
    lines.append("ai-first: true")
    if retire:
        lines.append("tombstoned: true")
    lines += ["---", ""]
    return "\n".join(lines) + "\n" + body.rstrip() + "\n"


def broker_slug(title):
    """The broker's capture slug rule, written out literally (not imported from relaybrain)."""
    s = re.sub(r"[^a-zA-Z0-9\u0105\u0107\u0119\u0142\u0144\u00f3\u015b\u017a\u017c\u0104\u0106\u0118\u0141\u0143\u00d3\u015a\u0179\u017b -]",
               "", title).strip().lower().replace(" ", "-")
    return re.sub(r"-+", "-", s)[:60] or "note"


class FakeRelayBroker:
    owners = {PREFIX["alpha"]: "alpha", PREFIX["beta"]: "beta"}
    actor_dir = {"alpha": "knowledge/users/alpha-1", "beta": "knowledge/users/beta-2"}

    def __init__(self):
        self.notes, self.calls, self.audit, self.previews, self.issued = {}, [], [], {}, []
        self.render_override = None      # callable(rendered) -> rendered: a broker that stamps wrongly
        self.read_tamper = set()         # paths whose /v0/note bytes differ from the vault file
        self.commit_status = None        # (status, code): force a broker refusal at commit
        self.on_commit = None            # hook(call) at the moment the commit reaches the broker
        self.down = False
        self.path_stem = "note"          # the file stem a capture gets (a moc-/hub- stem drills reserved_name)
        self.slug_titles = False         # dd59ef60: True = the stem is slug(title), as the real broker names a capture

    def add(self, path, text):
        self.notes[path] = text.encode() if isinstance(text, str) else text

    # -- the read pair (driver transport: method, target, body, timeout)
    def __call__(self, method, target, body, timeout):
        if self.down:
            from relaybrain.control import StoreUnavailable
            raise StoreUnavailable()
        if target == "/v0/search":
            self.calls.append(("search", None, None))
            return 200, {"results": []}
        path = urllib.parse.unquote(target.split("path=", 1)[1])
        self.calls.append(("note", path, None))
        if path not in self.notes:
            return 404, None
        raw = self.notes[path]
        served = raw + b"tampered\n" if path in self.read_tamper else raw
        owner = next((a for p, a in self.owners.items() if path.startswith(p)), None)
        content = '<kf-data source="' + path + '" notice="synthetic">\n' + served.decode() + "\n</kf-data>"
        return 200, {"path": path, "owner": owner, "content": content, "sha256": hashlib.sha256(served).hexdigest()}

    # -- the relay write wire (governor transport: target, body, headers, timeout)
    def relay(self, target, body, headers, timeout):
        if self.down:
            from relaybrain.control import StoreUnavailable
            raise StoreUnavailable()
        self.calls.append((target, body, dict(headers)))
        assert headers["X-KF-Relay-Account"] and headers["X-KF-Relay-Decision"]
        account, decision = headers["X-KF-Relay-Account"], headers["X-KF-Relay-Decision"]
        actor, project, task = headers.get("X-KF-Relay-Actor"), headers.get("X-KF-Relay-Project"), headers.get("X-KF-Task-Id")
        group = headers.get("X-KF-Relay-Group")
        area = headers.get("X-KF-Relay-Area")        # RB-11 A1 (E258) & K1/K2: shared or public area, root only
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if target == "/v1/capture/preview":
            assert sum(x is not None for x in (actor, project, group, area)) == 1
            if area is not None and (area not in ("shared", "public") or body["target_scope"] != area):
                return 400, {"detail": {"code": "relay_headers_invalid"}}
            if group is not None and body["target_scope"] != "group":
                return 400, {"detail": {"code": "relay_headers_invalid"}}
            if project and project not in SLUG:
                return 403, {"detail": {"code": "project_unmapped"}}
            base = (self.actor_dir[actor] if actor else ("knowledge/public" if area == "public" else "knowledge/shared") if area
                    else ("knowledge/groups/" + group if group else "knowledge/projects/" + SLUG[project]))
            visibility = "private" if actor else ("public" if area == "public" else "shared") if area else ("group" if group else "project")
            rendered = relay_render(title=body["title"], date=now, updated=now, note_type=body["note_type"],
                                    tags=body["tags"], visibility=visibility, account=account,
                                    project=project, group=group, task=task, body=body["content"])
            stem = broker_slug(body["title"]) if self.slug_titles else self.path_stem
            path = f"{base}/{stem}--{secrets.token_hex(3)}.md"
            expected = None
            self.audit.append({"tool": "capture.preview", "account": account, "relay_decision": decision, "path": path})
        elif target == "/v1/update/preview":
            path = body["path"]
            raw = self.notes.get(path)
            if raw is None:
                return 404, {"detail": {"code": "not_found"}}
            fm = re.match(rb"^---\n(.*?\n)---\n", raw, re.S)
            lines = fm.group(1).decode().split("\n") if fm else []
            if f"captured-by: relaybrain/{account}" not in lines:
                return 403, {"detail": {"code": "not_own_note"}}
            if hashlib.sha256(raw).hexdigest() != body["expected_sha256"]:
                return 409, {"detail": {"code": "cas_conflict"}}
            stored = next((ln[6:] for ln in lines if ln.startswith("date: ")), "")
            rendered = relay_render(title=body["title"], date=stored if re.fullmatch(UTC, stored) else now, updated=now,
                                    note_type=body["note_type"], tags=body["tags"],
                                    visibility="private" if path.startswith("knowledge/users/")
                                    else "public" if path.startswith("knowledge/public/")
                                    else "shared" if path.startswith("knowledge/shared/")
                                    else "group" if path.startswith("knowledge/groups/") else "project",
                                    account=account, project=project, group=group, task=task, body=body["new_content"])
            expected = body["expected_sha256"]
            self.audit.append({"tool": "update.preview", "account": account, "relay_decision": decision, "path": path})
        elif target == "/v1/write/commit":
            if self.on_commit:
                self.on_commit()
            p = self.previews.pop(body["preview_id"], None)
            if p is None or p["account"] != account:
                return 403, {"detail": {"code": "preview_unknown"}}
            if self.commit_status:
                return self.commit_status[0], {"detail": {"code": self.commit_status[1]}}
            current = self.notes.get(p["path"])
            if (p["expected"] is None and current is not None) or (
                    p["expected"] is not None and (current is None or hashlib.sha256(current).hexdigest() != p["expected"])):
                return 409, {"detail": {"code": "cas_conflict"}}
            self.notes[p["path"]] = p["content"].encode()
            self.audit.append({"tool": "write.commit", "account": account, "relay_decision": decision, "path": p["path"],
                               **({"task_id": p["task"]} if p["task"] else {})})
            return 200, {"written": p["path"], "op": p["op"], "sha256": hashlib.sha256(p["content"].encode()).hexdigest()}
        else:
            raise AssertionError(target)
        if self.render_override:
            rendered = self.render_override(rendered)
        pid = secrets.token_hex(12)
        self.issued.append(pid)
        self.previews[pid] = {"path": path, "content": rendered, "expected": expected, "account": account,
                              "task": task, "op": "capture" if expected is None else "update"}
        return 200, {"preview_id": pid, "path": path, "rendered": rendered, "expires_in_s": 600}


class GovernorWorld:
    """Mixin for unittest.TestCase: setUp builds the world, helpers drive the three verbs."""
    credential_value = "relay-test-credential-" + "x" * 24

    def setUp(self):
        # The world's sqlite files live in memory-backed /dev/shm when the host has it: every request commits
        # several small transactions, and on a loaded disk each fsync costs seconds. The suite measures
        # behaviour, not disk latency (same result, ~100x faster on a busy runner).
        shm = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None
        self.tmp = tempfile.TemporaryDirectory(dir=shm)
        self.root = pathlib.Path(self.tmp.name)
        self.c = Control(self.root / "control.db")
        self.key, self.lkey, self.secret = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate(), secrets.token_urlsafe(32)
        self.lc = Lifecycle(self.c, {"lc": self.lkey.public_key()}, ISSUER, AUDIENCE, "v1")
        self.generation = 0
        self.snapshot()
        self.broker = FakeRelayBroker()
        self.broker.add(SHARED, "---\ntitle: Rules\n---\nshared rules\n")
        self.broker.add(PRIV_A, "---\ntitle: Diary\n---\nalpha private\n")
        self.broker.add(PRIV_B, "---\ntitle: Plans\n---\nbeta private\n")
        self.driver = KnowledgeFabricDriver.from_config(self.c, ISSUER, {
            "broker_url": "http://broker.invalid:8940", "credential_file": "/nonexistent/kf-read",
            "identity_map": MAP}, transport=self.broker)
        self.g = Guardian(self.c, {"test": self.key.public_key()}, ISSUER, AUDIENCE, self.secret)
        self.s = Service(self.g, self.root / "cas", [self.driver], ["relaybrain:note", *CATEGORIES])
        self.cred = self.root / "kf-governor-credential"
        self.cred.write_text(self.credential_value + "\n")
        self.gov = self.make_governor()
        self.client = TestClient(application(self.s, self.gov))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.driver.close()
        self.tmp.cleanup()

    def make_governor(self, **settings):
        return Governor(self.c, self.g, self.s, self.driver, {"credential_file": str(self.cred), **settings},
                        transport=self.broker.relay)

    # -- lifecycle snapshot (accounts, groups, project grants)
    def projects(self):
        g = lambda subject, op, typ="user": {"subject_type": typ, "subject_id": subject, "operation": op, "consent_ref": "test"}
        return [
            {"id": P, "label": "Project P", "active": True, "grants": [g(A, "read"), g(A, "write")]},
            {"id": Q, "label": "Project Q", "active": True, "grants": [g(A, "read"), g(A, "write"), g(B, "read")]},
            {"id": R, "label": "Project R", "active": True, "grants": [g(A, "read")]},
            {"id": S, "label": "Project S", "active": True, "grants": [g(A, "write")]},
            {"id": G, "label": "Project G", "active": True,
             "grants": [g("grp-team", "read", "group"), g("grp-team", "write", "group")]},
        ]

    def snapshot(self, projects=None, accounts=None, shared_writers=ABSENT, group_spaces=ABSENT, schema_version=None, expect=True):
        """Sign and apply the next generation. `shared_writers` adds that top-level element (549cc51f) unless
        ABSENT; `group_spaces` (or `schema_version=2`) switches to schema_version 2; `expect` is whether the
        snapshot must be applied (False: it must be denied)."""
        self.generation += 1
        now = int(time.time())
        sv = schema_version if schema_version is not None else (2 if group_spaces is not ABSENT else 1)
        data = {"schema_version": sv, "iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + 60,
                "generation": self.generation, "complete": True, "source_config_version": "v1", "actor_ref": "fixture",
                "accounts": accounts or [{"id": a, "assertion_sub": "sub-" + n, "label": "Account " + n, "active": True}
                                         for a, n in ((A, "A"), (B, "B"), (C, "C"))],
                "groups": [{"id": "grp-team", "assertion_grp": "team-claim", "active": True}],
                "projects": projects if projects is not None else self.projects(), "personal_consents": []}
        if group_spaces is not ABSENT:
            data["group_spaces"] = group_spaces
        elif sv == 2:
            data["group_spaces"] = []
        if shared_writers is not ABSENT:
            data["shared_writers"] = shared_writers
        raw = jwt.encode(data, self.lkey, algorithm="EdDSA", headers={"kid": "lc", "typ": "rb-lifecycle-snapshot+jwt"})
        applied = self.lc.apply(raw.encode())
        assert applied is expect, (applied, expect)
        return raw.encode()

    def cid(self, kind, stable_id):
        with self.c.connect() as db:
            return db.execute("SELECT id FROM compartments WHERE kind=? AND stable_id=?", (kind, stable_id)).fetchone()[0]

    def base_cid(self, name):
        return self.driver.base_ids[name]

    # -- assertions and calls
    def wa(self, op, sub="sub-A", task=None, typ=WRITE_TYP, key=None, kid="test", headers=None, drop=(), **changes):
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": AUDIENCE, "act": "relayhall-core", "sub": sub, "grp": [], "iat": now,
                  "nbf": now - 10, "exp": now + 30, "jti": secrets.token_hex(12), "op": op, "via": "connector"}
        if task:
            claims["tsk"], claims["prj"] = TASK, task
        claims.update(changes)
        claims = {k: v for k, v in claims.items() if k not in drop}
        return jwt.encode(claims, key or self.key, algorithm="EdDSA", headers={"kid": kid, "typ": typ, **(headers or {})})

    def call(self, verb, body, status=None):
        response = self.client.post("/knowledge/write/" + verb, json=body, headers={"Authorization": "Bearer " + self.secret})
        if status is not None:
            self.assertEqual(response.status_code, status, response.text)
        self.responses = getattr(self, "responses", []) + [response.text]
        return response.json()

    def propose(self, status=200, sub="sub-A", task=None, assertion=None, **fields):
        body = {"protocol_version": 1, "assertion": assertion or self.wa("propose", sub=sub, task=task),
                "title": "Governor probe", "content": "A durable decision.\n\nWith detail.", "expected_revision": "absent",
                **fields}
        return self.call("propose", {k: v for k, v in body.items() if v is not ...}, status)

    def preview(self, pid, status=200, sub="sub-A", assertion=None):
        return self.call("preview", {"protocol_version": 1, "assertion": assertion or self.wa("preview", sub=sub),
                                     "proposal_id": pid}, status)

    def commit(self, proposal, status=200, sub="sub-A", assertion=None, digest=None, expected=None):
        return self.call("commit", {"protocol_version": 1, "assertion": assertion or self.wa("commit", sub=sub),
                                    "proposal_id": proposal["proposal_id"],
                                    "preview_digest": digest or proposal["preview_digest"],
                                    "expected_revision": expected or proposal["expected_revision"]}, status)

    def get(self, ref, compartment, sub="sub-A"):
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": AUDIENCE, "act": "relayhall-core", "sub": sub, "grp": [], "iat": now,
                  "nbf": now - 10, "exp": now + 30, "jti": secrets.token_hex(12)}
        token = jwt.encode(claims, self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"})
        r = self.client.post("/knowledge/get", json={"protocol_version": 2, "ref": ref, "compartment_id": compartment,
                                                      "limitBytes": 262144, "filter": {"version": 2, "kinds": ["docs"]},
                                                      "assertion": token},
                             headers={"Authorization": "Bearer " + self.secret})
        return r.json()

    def events(self, kind="write"):
        with self.c.connect() as db:
            return [json.loads(r[0]) for r in db.execute("SELECT body FROM events ORDER BY seq")
                    if json.loads(r[0]).get("kind") == kind]

    def relay_calls(self, target=None):
        return [c for c in self.broker.calls if c[0].startswith("/v1/") and (target is None or c[0] == target)]
