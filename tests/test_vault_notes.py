"""Vault notes door (knowledge views design v5, slice V1) under the one Guardian. Synthetic vault, synthetic identities.

The broker double serves GET /v0/note and GET /v0/stats/linkgraph. Its link graph is built HERE, independently of the
code under test, the way the Knowledge Fabric builder and K1 build it: nodes in sorted path order, wikilinks resolved
by full path, then stem or alias, first spelling per edge in body order, and (when `k1` is on) the K1 node and edge
fields. Like the real broker it also sends in / out / degree and hub summary / members, which must never come back.

Viewers (RelayBrain gives every admitted principal every base compartment, control.authority, so "not a full reader"
means "misses a project compartment"):
  OWNER     reads every project compartment: the full reader
  MEMBER    reads project X only
  OUTSIDER  reads no project
  AGENT     reads only an unrelated project Y (an Agent under an unrelated Warrant)

Backlinks, neighbourhood and edges need the K1W graph fields (slice G1: per node `wikilinks`, every distinct wikilink
body as written, and `wikilinks_truncated`). The double sends them when `k1w` is on (the default here), built from the
note bodies the way the design states G1's contract; NotServedTests runs with K1 only (production today) and checks
that those three reads answer not_available_yet. tests/test_vault_backlinks.py holds the slice G2 tests.
"""
import base64, hashlib, json, re, secrets, tempfile, threading, pathlib, time, unittest, urllib.parse
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient
from relaybrain.control import Control, Denied
from relaybrain.security import Guardian
from relaybrain.service import Service, validate
from relaybrain import notes_door, stats_door
from relaybrain.http import application
from relaybrain.drivers.fabric import BASE_LABELS, CATEGORIES, KnowledgeFabricDriver, PROJECTS_CATEGORY, SOURCES_CATEGORY, note_ref, ref_path
from relaybrain.drivers import vault_notes
from unittest import mock

OWNER, MEMBER, OUTSIDER, AGENT, OTHER = (f"00000000-0000-4000-8000-0000000000{x}" for x in ("a1", "a2", "a3", "a4", "a5"))
PX, PY = "11111111-2222-4333-8444-555555555555", "22222222-3333-4444-8555-666666666666"
PX_NAME = "Project Xylophone"          # the concealed project name
CB_NAME = "Clawboard Zebra"            # the concealed ClawBoard project name
OWNER_DIR, OTHER_DIR = "knowledge/users/owner-1/", "knowledge/users/other-2/"
MAP = [{"account": OWNER, "actor": "owner", "path_prefix": OWNER_DIR},
       {"account": OTHER, "actor": "other", "path_prefix": OTHER_DIR}]
SUBS = {"owner": OWNER, "member": MEMBER, "outsider": OUTSIDER, "agent": AGENT}
DOCS = "knowledge/sources/documents/"
HUBS = "knowledge/shared/hubs/"


def fm(title, extra=""):
    return "---\ntitle: " + title + "\ntype: note\n" + extra + "---\n\n"


def moc_fm(title, extra=""):
    return ('---\ntitle: "MOC: ' + title + '"\ntype: moc\ncaptured-by: kf-curator-mocs\n' + extra + "---\n\n")


def strip_code(text):
    return re.sub(r"`[^`]*`", "", re.sub(r"```.*?```", "", text, flags=re.S))


def parse_fm(text):
    if not text.startswith("---\n"):
        return {}
    end = text.find("\n---", 3)
    out = {}
    for line in text[4:end].splitlines():
        k, sep, v = line.partition(":")
        if sep and k and not k[0].isspace():
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            out.setdefault(k.strip().lower(), v)
    return out


class Broker:
    """GET /v0/note and GET /v0/stats/linkgraph over a synthetic vault (the double; see the module doc)."""
    owners = {OWNER_DIR: "owner", OTHER_DIR: "other"}

    def __init__(self):
        self.notes, self.calls, self.k1, self.gone, self.graph_status = {}, [], True, set(), 200
        self.k1w = True
        self.graph_override, self.slow, self.fail = None, set(), set()

    def add(self, path, text):
        self.notes[path] = text

    def retired(self, text):
        meta = parse_fm(text)
        return meta.get("tombstoned") == "true" and meta.get("captured-by", "").startswith("relaybrain/")

    def graph(self):
        if self.graph_override is not None:
            return self.graph_override
        paths = sorted(self.notes)
        key, rel, nodes = {}, {}, []
        for p in paths:
            meta = parse_fm(self.notes[p])
            s = p.rsplit("/", 1)[-1][:-3]
            key.setdefault(s.lower(), p)
            rel[p[:-3].lower()] = p
            aliases = [a.strip().strip("\"'") for a in meta.get("aliases", "").strip("[]").split(",") if a.strip()]
            for a in aliases:
                key.setdefault(a.lower(), p)
            node = {"id": p, "path": p, "title": meta.get("title", s), "type": meta.get("type", ""),
                    "folder": p.split("/")[0], "in": 7, "out": 7, "degree": 14}
            if s.startswith("hub-"):
                node["summary"], node["members"] = "SECRET SUMMARY", 99
            if self.k1:
                moc = s.startswith("moc-")
                retired = self.retired(self.notes[p])
                m = re.match(r"^(knowledge/sources/documents/[a-z0-9-]+?--[0-9a-f]{8})(--derived--[0-9a-f]{8}|--tombstone)?\.md$", p)
                retracted = bool(m) and (m.group(2) == "--tombstone" or (m.group(1) + "--tombstone.md") in self.notes)
                project = (meta.get("relayhall-project-id") or meta.get("relayhall_project")) if moc else meta.get("relayhall_project")
                node.update({"aliases": [] if retired else aliases, "relayhall_project": None if retired else (project or None),
                             "clawboard_project": None if retired or not moc else (meta.get("clawboard-project-id") or None),
                             "tombstoned": retired, "retracted": retracted})
                if self.k1w:   # the G1 contract: distinct bodies in first-appearance order; retired and _CLAUDE.md: []
                    bodies = [] if retired or s == "_CLAUDE" else list(
                        dict.fromkeys(re.findall(r"\[\[([^\]]+)\]\]", strip_code(self.notes[p]))))
                    node.update({"wikilinks": bodies, "wikilinks_truncated": False})
            nodes.append(node)
        edges = []
        for p in paths:
            seen = set()
            for raw in re.findall(r"\[\[([^\]]+)\]\]", strip_code(self.notes[p])):
                body = raw.split("|", 1)[0].split("#", 1)[0].strip()
                target = rel.get(body.lower()[:-3] if body.lower().endswith(".md") else body.lower()) if "/" in body else None
                target = target or key.get(body.rsplit("/", 1)[-1].lower())
                if target is None or target == p or target in seen:
                    continue
                seen.add(target)
                edge = {"from": p, "to": target}
                if self.k1:
                    edge["raw"] = raw
                edges.append(edge)
        return {"nodes": nodes, "edges": edges, "stats": {"node_count": len(nodes)}}

    def __call__(self, method, target, body, timeout):
        assert method == "GET"
        if target == "/v0/stats/linkgraph":
            self.calls.append(("graph", None))
            return (self.graph_status, self.graph()) if self.graph_status == 200 else (self.graph_status, None)
        assert target.startswith("/v0/note?path=")
        path = urllib.parse.unquote(target.split("path=", 1)[1])
        self.calls.append(("note", path))
        if path in self.slow:
            raise TimeoutError()
        if path in self.fail:
            return 500, None
        if path not in self.notes or path in self.gone or self.retired(self.notes[path]):
            return 404, None
        raw = self.notes[path].encode()
        owner = next((a for p, a in self.owners.items() if path.startswith(p)), None)
        content = '<kf-data source="' + path + '" notice="synthetic">\n' + self.notes[path] + "\n</kf-data>"
        return 200, {"path": path, "owner": owner, "content": content, "sha256": hashlib.sha256(raw).hexdigest()}


class VaultNotesBase(unittest.TestCase):
    k1 = True
    k1w = True        # the broker double sends the K1W fields (slice G1's contract); False = production today

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.c = Control(root / "control.db")
        self.key, self.secret = Ed25519PrivateKey.generate(), secrets.token_urlsafe(32)
        for name, account in SUBS.items():
            self.c.bind("sub-" + name, account, "fixture")
        self.personal = {OWNER: self.c.ensure("synthetic", "personal", OWNER, "Owner", "fixture", owner=OWNER)["id"],
                         OTHER: self.c.ensure("synthetic", "personal", OTHER, "Other", "fixture", owner=OTHER)["id"]}
        self.px = self.c.ensure("synthetic", "project", PX, PX_NAME, "fixture",
                                grants=[("user", OWNER, "read", "project"), ("user", MEMBER, "read", "project")])["id"]
        self.py = self.c.ensure("synthetic", "project", PY, "Project Y", "fixture",
                                grants=[("user", OWNER, "read", "project"), ("user", AGENT, "read", "project")])["id"]
        self.broker = Broker()
        self.broker.k1 = self.k1
        self.broker.k1w = self.k1w
        self.populate()
        self.driver = KnowledgeFabricDriver.from_config(self.c, "synthetic", {
            "broker_url": "http://broker.invalid:8940", "credential_file": "/nonexistent/kf-credential",
            "identity_map": MAP, "notes": True}, transport=self.broker)
        self.assertTrue(self.driver.index_keeper.refresh_once())
        self.g = Guardian(self.c, {"test": self.key.public_key()}, "synthetic-core", "synthetic-source", self.secret)
        self.s = Service(self.g, root / "cas", [self.driver], ["relaybrain:note", *CATEGORIES])
        self.client = TestClient(application(self.s))

    def tearDown(self):
        self.driver.close()
        self.tmp.cleanup()

    def populate(self):
        pass

    def rebuild(self):
        self.assertTrue(self.driver.index_keeper.refresh_once())

    def assertion(self, who):
        now = int(time.time())
        claims = {"iss": "synthetic-core", "aud": "synthetic-source", "act": "relayhall-core", "sub": "sub-" + who, "grp": [],
                  "iat": now, "nbf": now - 10, "exp": now + 30, "jti": secrets.token_hex(12)}
        return jwt.encode(claims, self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"})

    def cid(self, path):
        meta = parse_fm(self.broker.notes[path])
        if path.startswith(OWNER_DIR):
            return self.personal[OWNER]
        if path.startswith(OTHER_DIR):
            return self.personal[OTHER]
        stem = path.rsplit("/", 1)[-1]
        project = (meta.get("relayhall-project-id") or meta.get("relayhall_project")) if stem.startswith("moc-") else (
            meta.get("relayhall_project") if path.startswith("knowledge/projects/") else None)
        if project:
            return {PX: self.px, PY: self.py}[project]
        for name, prefix in (("shared", "knowledge/shared/"), ("projects", "knowledge/projects/"), ("sources", "knowledge/sources/")):
            if path.startswith(prefix):
                return self.driver.base_ids[name]

    def call(self, op, who, status=200, raw=False, **body):
        gone_snap = frozenset(self.broker.gone)
        if getattr(self, "_last_gone_snap", gone_snap) != gone_snap:
            self.driver._note_cache.clear()
        self._last_gone_snap = gone_snap
        payload = {"protocol_version": 2, "assertion": self.assertion(who), "filter": {"version": 2, "kinds": ["docs"]}, **body}
        response = self.client.post("/knowledge/notes/" + op, json=payload, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(response.status_code, status, response.text)
        return response.content if raw else response.json()

    def links(self, path, who, **more):
        return self.call("links", who, ref=note_ref(path), compartment_id=self.cid(path), **more)

    def nb(self, path, who, **more):
        return self.call("neighbourhood", who, ref=note_ref(path), compartment_id=self.cid(path), **more)

    def get(self, path, who):
        body = {"protocol_version": 2, "ref": note_ref(path), "compartment_id": self.cid(path), "limitBytes": 262144,
                "filter": {"version": 2, "kinds": ["docs"]}, "assertion": self.assertion(who)}
        response = self.client.post("/knowledge/get", json=body, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def paths(self, rows):
        return [ref_path(x["ref"]) for x in rows]

    def note_reads(self):
        return [p for kind, p in self.broker.calls if kind == "note"]

    def audits(self):
        with self.c.connect() as c:
            return [json.loads(r[0]) for r in c.execute("SELECT body FROM events ORDER BY rowid")] if self._has_events(c) else []

    @staticmethod
    def _has_events(c):
        return c.execute("SELECT 1 FROM sqlite_master WHERE name='events'").fetchone() is not None


# --------------------------------------------------------------------------------------------------------------------
class OutgoingLinksTests(VaultNotesBase):
    A, B, C = "knowledge/shared/alpha.md", OTHER_DIR + "bravo.md", "knowledge/shared/start.md"

    def populate(self):
        self.broker.add(self.A, fm("Alpha") + "alpha body\n")
        self.broker.add(self.B, fm("Bravo private") + "secret\n")
        self.broker.add(self.C, fm("Start") + "see [[alpha|the alpha]] and [[bravo]] and [[charlie-dangling]]\n")

    def test_readable_only_and_bytes_equal_with_and_without_a_personal_note_of_another(self):
        first = self.call("links", "outsider", raw=True, ref=note_ref(self.C), compartment_id=self.cid(self.C))
        body = json.loads(first)
        self.assertEqual(self.paths(body["links"]), [self.A])
        self.assertEqual(body["links"][0]["raw"], "alpha|the alpha")
        self.assertNotIn(self.B, self.note_reads(), "another account's personal note is never read")
        del self.broker.notes[self.B]
        self.rebuild()
        second = self.call("links", "outsider", raw=True, ref=note_ref(self.C), compartment_id=self.cid(self.C))
        self.assertEqual(first, second)

    def test_the_owner_of_the_personal_note_sees_it(self):
        self.broker.notes[self.C] = fm("Start") + "[[alpha]] [[owned]]\n"
        self.broker.add(OWNER_DIR + "owned.md", fm("Owned") + "mine\n")
        self.rebuild()
        self.assertEqual(self.paths(self.links(self.C, "owner")["links"]), [self.A, OWNER_DIR + "owned.md"])
        self.assertEqual(self.paths(self.links(self.C, "outsider")["links"]), [self.A])

    def test_start_note_the_caller_cannot_read_is_the_get_refusal(self):
        body = self.call("links", "outsider", ref=note_ref(self.B), compartment_id=self.cid(self.B))
        self.assertEqual(body, {"protocol_version": 2, "status": "refused", "code": "refused"})
        wrong = self.call("links", "outsider", ref=note_ref(self.C), compartment_id=self.px)
        self.assertEqual(wrong, {"protocol_version": 2, "status": "refused", "code": "refused"})

    def test_no_index_is_unavailable_and_get_of_ordinary_notes_still_works(self):
        self.driver.index_keeper.set(None)
        self.call("links", "outsider", status=503, ref=note_ref(self.C), compartment_id=self.cid(self.C))
        self.assertEqual(self.get(self.C, "outsider")["status"], "content")

    def test_a_stale_index_past_its_max_age_is_unavailable(self):
        self.driver.index_keeper.max_age = 0.0
        time.sleep(0.01)
        self.call("links", "outsider", status=503, ref=note_ref(self.C), compartment_id=self.cid(self.C))

    def test_refresh_failure_keeps_the_previous_index(self):
        self.broker.graph_status = 502
        self.assertFalse(self.driver.index_keeper.refresh_once())
        self.assertEqual(self.paths(self.links(self.C, "outsider")["links"]), [self.A])

    def test_invalid_requests(self):
        self.call("links", "outsider", status=400, ref=note_ref(self.C), compartment_id=self.cid(self.C), after="x:1")
        self.call("links", "outsider", status=400, ref=note_ref(self.C), compartment_id=self.cid(self.C), extra=1)
        self.call("links", "outsider", status=400, compartment_id=self.cid(self.C))


class PagingTests(VaultNotesBase):
    START = "knowledge/shared/sixty.md"

    def populate(self):
        for i in range(60):
            self.broker.add("knowledge/shared/t%02d.md" % i, fm("Target %02d" % i) + "x\n")
        self.broker.add(self.START, fm("Sixty") + "".join("[[t%02d]]\n" % i for i in reversed(range(60))))

    def test_sixty_links_answer_24_24_12_in_body_order_with_at_most_25_refs(self):
        pages, after, seen = [], None, []
        while True:
            more = {"after": after} if after else {}
            self.broker.calls.clear()
            body = self.links(self.START, "outsider", **more)
            self.assertLessEqual(len(self.note_reads()), 25)
            pages.append(len(body["links"]))
            seen += self.paths(body["links"])
            if not body["truncated"]:
                self.assertNotIn("after", body)
                break
            after = body["after"]
        self.assertEqual(pages, [24, 24, 12])
        self.assertEqual(seen, ["knowledge/shared/t%02d.md" % i for i in reversed(range(60))])
        refs = [e["refs"] for e in self.audits() if e.get("kind") == "access" and e.get("decision") == "allow"]
        self.assertTrue(refs and all(len(r) <= 25 for r in refs))

    def test_list_pages_hold_at_most_24(self):
        body = self.call("list", "outsider", order="path")
        self.assertEqual(len(body["notes"]), 24)
        self.assertTrue(body["truncated"])


class CuratorTests(VaultNotesBase):
    """B8: MOC raw body, moc-index, hubs, the hub title everywhere, project and ClawBoard MOCs, a dangling MOC link."""
    MOC = HUBS + "moc-guide.md"
    INDEX = HUBS + "moc-index.md"
    HUB = HUBS + "hub-xylo.md"
    PMOC = HUBS + "moc-rh-xylo.md"
    PARCH = HUBS + "moc-rh-xylo-2026-10.md"
    CBMOC = HUBS + "moc-cb-zebra.md"
    SHARED, HIDDEN, MEMBER_NOTE = "knowledge/shared/handbook.md", "knowledge/projects/xylo-plan.md", "knowledge/shared/member.md"

    def populate(self):
        b = self.broker
        b.add(self.SHARED, fm("Handbook") + "procedures\n")
        b.add(self.MEMBER_NOTE, fm("Member note") + "member body\n")
        b.add(self.HIDDEN, fm(PX_NAME + " plan", "relayhall_project: " + PX + "\n") + "plan [[handbook]]\n")
        b.add(self.MOC, moc_fm("Guide") + "- [[handbook|Handbook (12 reports)]]\n- [[xylo-plan|" + PX_NAME + " plan]]\n")
        b.add(self.PMOC, moc_fm(PX_NAME, 'relayhall-project-id: "' + PX + '"\n')
              + "## Reports (latest 30 of 77)\n- [[xylo-plan]]\n- [[moc-rh-xylo-2026-10|2026-10 (5 reports)]]\n")
        b.add(self.PARCH, moc_fm(PX_NAME + " 2026-10", 'relayhall-project-id: "' + PX + '"\n') + "- [[handbook]]\n")
        b.add(self.CBMOC, moc_fm(CB_NAME, 'clawboard-project-id: "cb-7"\n') + "- [[handbook]]\n")
        b.add(self.INDEX, moc_fm("Knowledge Fabric index") + "- [[moc-rh-xylo|" + PX_NAME + " (77 reports)]]\n"
              + "- [[moc-cb-zebra|" + CB_NAME + " (3 entries)]]\n- [[hub-xylo|Xylo hub]]\n- [[moc-guide|Guide (9 entries)]]\n")
        b.add(self.HUB, '---\ntitle: "' + PX_NAME + ' plan"\ntype: hub\nsummary: "SECRET SUMMARY"\nmembers: 2\n---\n\n'
              + "Covers things.\n- [[member]]\n- [[xylo-plan]]\n…and 7 more\n")

    def everything(self, who):
        """Every V1 read a caller can make over the curator fixture, as raw answer bytes."""
        out = []
        for path in (self.MOC, self.INDEX, self.HUB, self.PMOC, self.PARCH, self.CBMOC, self.SHARED, self.MEMBER_NOTE):
            out.append(json.dumps(self.get(path, who)))
            out.append(self.call("links", who, raw=True, ref=note_ref(path), compartment_id=self.cid(path)).decode())
            out.append(self.call("neighbourhood", who, raw=True, ref=note_ref(path), compartment_id=self.cid(path), depth=2).decode())
            out.append(self.call("backlinks", who, raw=True, ref=note_ref(path), compartment_id=self.cid(path)).decode())
        for order in ("title", "path"):
            out.append(self.call("list", who, raw=True, order=order).decode())
        out.append(self.call("edges", who, raw=True, refs=[note_ref(p) for p in sorted(self.broker.notes)][:25]).decode())
        return "\n".join(out)

    def test_moc_raw_body_only_to_the_full_reader(self):
        self.assertEqual(self.get(self.MOC, "outsider"), {"protocol_version": 2, "status": "refused", "code": "refused"})
        body = self.links(self.MOC, "outsider")
        self.assertEqual(self.paths(body["links"]), [self.SHARED])
        self.assertNotIn("raw", body["links"][0])
        text = json.dumps(body)
        for leak in ("12 reports", PX_NAME, "xylo-plan"):
            self.assertNotIn(leak, text)
        got = self.get(self.MOC, "owner")
        self.assertEqual(got["status"], "content")
        self.assertIn("12 reports", base64.b64decode(got["content_base64"]).decode())
        owner = self.links(self.MOC, "owner")
        self.assertEqual([x.get("raw") for x in owner["links"]], ["handbook|Handbook (12 reports)", "xylo-plan|" + PX_NAME + " plan"])

    def test_moc_plain_list_bytes_equal_with_and_without_the_hidden_target(self):
        first = self.call("links", "outsider", raw=True, ref=note_ref(self.MOC), compartment_id=self.cid(self.MOC))
        self.broker.notes[self.MOC] = moc_fm("Guide") + "- [[handbook|Handbook (12 reports)]]\n"
        self.rebuild()
        second = self.call("links", "outsider", raw=True, ref=note_ref(self.MOC), compartment_id=self.cid(self.MOC))
        self.assertEqual(first, second)

    def test_moc_index_to_a_caller_without_every_project(self):
        self.assertEqual(self.get(self.INDEX, "member")["status"], "refused")
        body = self.links(self.INDEX, "member")
        self.assertLessEqual(len(body["links"]), 24)
        text = json.dumps(body)
        self.assertNotRegex(text, r"\(\d+ (reports|entries)\)")
        self.assertNotIn("raw", text)
        self.assertIn(self.PMOC, self.paths(body["links"]))   # a member of X sees the X MOC
        self.assertNotIn(self.CBMOC, self.paths(body["links"]))
        self.assertIn("Topic hub", [x["title"] for x in body["links"]])

    def test_hub_with_an_unlisted_project_member_reads_as_topic_hub(self):
        self.assertEqual(self.get(self.HUB, "outsider")["status"], "refused")
        body = self.links(self.HUB, "outsider")
        self.assertEqual(body["start"]["title"], "Topic hub")
        self.assertEqual(self.paths(body["links"]), [self.MEMBER_NOTE])
        listed = [x for x in self.call("list", "outsider")["notes"] if ref_path(x["ref"]) == self.HUB]
        self.assertEqual([(x["title"], x["snippet"]) for x in listed], [("Topic hub", "")])
        text = self.everything("outsider")
        for leak in ("SECRET SUMMARY", "members", "and 7 more", PX_NAME, "Covers things"):
            self.assertNotIn(leak, text)

    def test_hub_title_everywhere_backlinks_and_neighbourhood(self):
        # The local graph never walks onto a curator note for a non-full reader (the native re-read would refuse the
        # whole graph: tests/test_graph_neighbourhood_curators.py); backlinks still release it as "Topic hub".
        body = self.nb(self.MEMBER_NOTE, "outsider")
        self.assertEqual([x for x in body["nodes"] if ref_path(x["ref"]) == self.HUB], [])
        back = self.call("backlinks", "outsider", ref=note_ref(self.MEMBER_NOTE), compartment_id=self.cid(self.MEMBER_NOTE))
        self.assertEqual([x["title"] for x in back["backlinks"] if ref_path(x["ref"]) == self.HUB], ["Topic hub"])
        self.assertNotIn(PX_NAME, json.dumps(back))
        edges = self.call("edges", "outsider", refs=[note_ref(self.HUB), note_ref(self.MEMBER_NOTE)])
        self.assertEqual(edges["edges"], [{"from": note_ref(self.HUB), "to": note_ref(self.MEMBER_NOTE)}])
        self.assertNotIn(PX_NAME, json.dumps(body))
        owner = self.nb(self.MEMBER_NOTE, "owner")
        self.assertEqual([x["title"] for x in owner["nodes"] if ref_path(x["ref"]) == self.HUB], [PX_NAME + " plan"])

    def test_no_project_name_through_any_v1_read(self):
        for who in ("outsider", "agent"):
            text = self.everything(who)
            self.assertNotIn(PX_NAME, text, who)
            self.assertNotIn(CB_NAME, text, who)
        member = self.call("list", "member", order="path")
        self.assertIn(self.PMOC, self.paths(member["notes"]))
        self.assertIn("MOC: " + PX_NAME, [x["title"] for x in member["notes"]])
        self.assertNotIn(self.CBMOC, self.paths(member["notes"]))
        owner = self.call("list", "owner", order="path")
        self.assertIn(self.CBMOC, self.paths(owner["notes"]))

    def test_project_moc_maps_to_the_project_compartment(self):
        got = self.get(self.PMOC, "owner")
        self.assertEqual(got["compartment"]["id"], self.px)
        listed = {ref_path(x["ref"]): x["compartment"]["id"] for x in self.call("list", "member", order="path")["notes"]}
        self.assertEqual(listed[self.PMOC], self.px)
        self.assertEqual(listed[self.PARCH], self.px)

    def test_a_dangling_link_in_a_moc_gives_even_the_owner_the_plain_list(self):
        self.broker.notes[self.MOC] = moc_fm("Guide") + "- [[handbook|Handbook (12 reports)]]\n- [[nowhere-at-all]]\n"
        self.rebuild()
        self.assertEqual(self.get(self.MOC, "owner")["status"], "refused")
        body = self.links(self.MOC, "owner")
        self.assertEqual(self.paths(body["links"]), [self.SHARED])
        self.assertNotIn("raw", body["links"][0])

    def test_no_raw_for_a_link_to_a_curator_note_for_a_non_full_reader(self):
        self.broker.notes[self.SHARED] = fm("Handbook") + "see [[hub-xylo|the " + PX_NAME + " hub (9)]] and [[member]]\n"
        self.rebuild()
        body = self.links(self.SHARED, "outsider")
        by = {ref_path(x["ref"]): x for x in body["links"]}
        self.assertNotIn("raw", by[self.HUB])
        self.assertEqual(by[self.HUB]["title"], "Topic hub")
        self.assertEqual(by[self.MEMBER_NOTE]["raw"], "member")
        self.assertNotIn(PX_NAME, json.dumps(body))
        owner = {ref_path(x["ref"]): x for x in self.links(self.SHARED, "owner")["links"]}
        self.assertEqual(owner[self.HUB]["raw"], "hub-xylo|the " + PX_NAME + " hub (9)")

    def test_index_figures_never_leave(self):
        text = self.everything("owner")
        for key in ('"degree"', '"in"', '"out"', '"summary"', '"members"'):
            self.assertNotIn(key, text)


class ReleaseRuleTests(VaultNotesBase):
    """B7: retired, retracted and project notes; the page boundary; no replacement read; the read bound."""
    HUBNOTE = "knowledge/shared/centre.md"

    def populate(self):
        b = self.broker
        b.add(self.HUBNOTE, fm("Centre") + "centre\n")
        b.add("knowledge/shared/retired.md", "---\ntitle: Retired\ncaptured-by: relaybrain/x\ntombstoned: true\n---\n\n[[centre|retired link text 42]]\n")
        b.add("knowledge/projects/xnote.md", fm(PX_NAME + " note", "relayhall_project: " + PX + "\n") + "[[centre]]\n")
        b.add(DOCS + "annual--0a1b2c3d.md", fm("Annual") + "[[centre]]\n")
        b.add(DOCS + "annual--0a1b2c3d--tombstone.md", fm("Annual retracted") + "gone\n")

    def backlinks(self, who, **more):
        return self.paths(self.nb(self.HUBNOTE, who, **more)["nodes"])

    def test_non_member_sees_none_of_retired_retracted_project_member_sees_project(self):
        # Metadata decides before the limit: none of them is even read, so the answers are complete.
        body = self.nb(self.HUBNOTE, "outsider")
        self.assertEqual((self.paths(body["nodes"]), body["retrieval"]["status"]), ([], "complete"))
        self.assertEqual(self.backlinks("member"), ["knowledge/projects/xnote.md"])
        listed = self.call("list", "outsider", order="path")
        self.assertEqual((self.paths(listed["notes"]), listed["retrieval"]["status"]), ([self.HUBNOTE], "complete"))
        self.assertNotIn("knowledge/shared/retired.md", self.paths(self.call("list", "owner", order="path")["notes"]))

    def test_page_boundary_bytes_identical_with_and_without_hidden_candidates(self):
        b = self.broker
        for path in list(b.notes):
            if path != self.HUBNOTE:
                del b.notes[path]
        # 30 readable backlinks; 5 hidden project-X ones and 1 retired one interleaved in the first 25 index positions
        for i in range(30):
            b.add("knowledge/shared/r%02d.md" % (2 * i + 1), fm("Readable %02d" % i) + "[[centre]]\n")
        hidden = ["knowledge/shared/r%02d.md" % (2 * i) for i in (1, 3, 5, 7, 9)]
        for path in hidden:
            b.add(path, fm(PX_NAME + " hidden", "relayhall_project: " + PX + "\n") + "[[centre]]\n")
        b.add("knowledge/shared/r22.md", "---\ntitle: Retired\ncaptured-by: relaybrain/x\ntombstoned: true\n---\n\n[[centre]]\n")
        self.rebuild()
        order = sorted(n["path"] for n in b.graph()["nodes"])
        self.assertTrue(all(order.index(p) < 25 for p in hidden + ["knowledge/shared/r22.md"]))

        def pages():
            out, after = [], None
            while True:
                more = {"after": after} if after else {}
                raw = self.call("neighbourhood", "outsider", raw=True, ref=note_ref(self.HUBNOTE),
                                compartment_id=self.cid(self.HUBNOTE), **more)
                body = json.loads(raw)
                out.append(raw)
                if not body["truncated"]:
                    return out
                after = body["after"]
        with_hidden = pages()
        self.assertEqual([len(json.loads(p)["nodes"]) for p in with_hidden], [24, 6])
        self.assertEqual([json.loads(p)["truncated"] for p in with_hidden], [True, False])
        for path in hidden + ["knowledge/shared/r22.md"]:
            del b.notes[path]
        self.rebuild()
        self.assertEqual(with_hidden, pages())

    def test_no_replacement_read_after_a_refused_confirm(self):
        b = self.broker
        for i in range(30):
            b.add("knowledge/shared/s%02d.md" % i, fm("S %02d" % i) + "[[centre]]\n")
        self.rebuild()
        b.gone.add("knowledge/shared/s05.md")    # K1 says readable; the note read answers 404 (the staleness window)
        b.calls.clear()
        body = self.nb(self.HUBNOTE, "outsider")
        self.assertEqual(len(body["nodes"]), 23)
        self.assertEqual(body["retrieval"], {"status": "partial", "reasons": ["ingest-stale"]})   # a contract reason
        self.assertTrue(body["truncated"])
        self.assertLessEqual(len(self.note_reads()), 25)
        self.assertNotIn("knowledge/shared/s24.md", self.note_reads())

    def test_compartment_changed_since_the_index_drops_the_node(self):
        self.broker.add("knowledge/projects/moved.md", fm("Moved") + "[[centre]]\n")
        self.rebuild()
        self.broker.notes["knowledge/projects/moved.md"] = fm("Moved", "relayhall_project: " + PX + "\n") + "[[centre]]\n"
        body = self.nb(self.HUBNOTE, "member")
        self.assertNotIn("knowledge/projects/moved.md", self.paths(body["nodes"]))
        self.assertEqual(body["retrieval"]["status"], "partial")

    def test_read_bound_49_with_document_notes_otherwise_25(self):
        b = self.broker
        for i in range(30):
            b.add(DOCS + "d%02d--%08x.md" % (i, i), fm("Doc %02d" % i) + "[[centre]]\n")
        self.rebuild()
        b.calls.clear()
        body = self.nb(self.HUBNOTE, "outsider")
        self.assertEqual(len(body["nodes"]), 24)
        reads = self.note_reads()
        self.assertLessEqual(len(reads), 49)
        self.assertEqual(sum(1 for p in reads if p.endswith("--tombstone.md")), 24)
        self.assertLessEqual(sum(1 for p in reads if not p.endswith("--tombstone.md")), 25)
        b.calls.clear()
        self.call("list", "outsider", order="path", compartment_id=self.driver.base_ids["shared"])
        self.assertLessEqual(len(self.note_reads()), 25)

    def test_retracted_document_dropped_by_the_live_probe(self):
        b = self.broker
        b.add(DOCS + "later--0b1c2d3e.md", fm("Later") + "[[centre]]\n")
        self.rebuild()
        b.add(DOCS + "later--0b1c2d3e--tombstone.md", fm("Later retracted") + "gone\n")   # retracted after the index
        body = self.nb(self.HUBNOTE, "outsider")
        self.assertNotIn(DOCS + "later--0b1c2d3e.md", self.paths(body["nodes"]))

    def test_no_raw_for_links_from_a_note_the_index_marks_retired(self):
        path = "knowledge/shared/was-retired.md"
        self.broker.add(path, "---\ntitle: W\ncaptured-by: relaybrain/x\ntombstoned: true\n---\n\n[[centre|retired text 42]]\n")
        self.rebuild()
        self.broker.notes[path] = fm("W") + "[[centre|retired text 42]]\n"   # un-retired after the index was built
        body = self.links(path, "outsider")
        self.assertEqual(self.paths(body["links"]), [self.HUBNOTE])
        self.assertNotIn("raw", body["links"][0])
        self.assertNotIn("retired text 42", json.dumps(body))

    def test_edges_only_between_readable_notes(self):
        refs = [note_ref(p) for p in sorted(self.broker.notes)]
        out = self.call("edges", "outsider", refs=refs)
        self.assertEqual(out["edges"], [])
        member = self.call("edges", "member", refs=refs)
        self.assertEqual(member["edges"], [{"from": note_ref("knowledge/projects/xnote.md"), "to": note_ref(self.HUBNOTE)}])
        self.call("edges", "member", status=400, refs=refs * 13)


class PreK1Tests(VaultNotesBase):
    k1 = False
    START = "knowledge/shared/start.md"

    def populate(self):
        b = self.broker
        b.add(self.START, fm("Start") + "[[shared-a]] [[annual--0a1b2c3d]] [[gone]] [[aliased]]\n")
        b.add("knowledge/shared/shared-a.md", fm("Shared A", "aliases: [aliased]\n") + "[[start]]\n")
        b.add("knowledge/shared/gone.md", "---\ntitle: Gone\ncaptured-by: relaybrain/x\ntombstoned: true\n---\n\nx\n")
        b.add(DOCS + "annual--0a1b2c3d.md", fm("Annual") + "x\n")
        b.add(DOCS + "annual--0a1b2c3d--tombstone.md", fm("Annual retracted") + "gone\n")

    def test_nothing_is_served_before_k1(self):
        # Amendment v6 item j (steering ruling, round 2): before K1 even the outgoing links answer not_available_yet.
        self.assertFalse(self.driver.index_keeper.current().k1)
        for op, extra in (("links", {"ref": note_ref(self.START), "compartment_id": self.cid(self.START)}),
                          ("neighbourhood", {"ref": note_ref(self.START), "compartment_id": self.cid(self.START)}),
                          ("backlinks", {"ref": note_ref(self.START), "compartment_id": self.cid(self.START)}),
                          ("list", {}), ("edges", {"refs": [note_ref(self.START)]})):
            self.assertEqual(self.call(op, "owner", **extra), {"protocol_version": 2, "status": "refused", "code": "not_available_yet"}, op)

    def test_a_mixed_graph_is_treated_as_pre_k1(self):
        self.broker.k1 = True
        graph = self.broker.graph()
        del graph["nodes"][0]["tombstoned"]
        self.broker.graph_override = graph
        self.rebuild()
        self.assertFalse(self.driver.index_keeper.current().k1)

class HiddenVsDanglingK1Tests(VaultNotesBase):
    """B1 (round 2): a link to a note the caller cannot read and a link to nothing are ONE state (design v5 section
    2.2). For a non-member the COMPLETE paged answer sequence (every page's bytes: sizes, cursors, truncated, retrieval)
    is identical with the hidden targets present and with them deleted. K1 here; the pre-K1 subclass runs the same
    matrix (round 1; before K1 links are no longer served, NotServedPreK1Tests). The member's sequence must differ (the fixture really hides something)."""
    k1 = True
    READER = "knowledge/shared/inv-reader.md"
    LAYOUTS = {                     # body positions of hidden links among 30 readable ones (+ dangling links)
        "first": ([0], []),
        "last": ([30], []),
        "boundary-23": ([23], []),
        "boundary-24": ([24], []),
        "boundary-47-48": ([47, 48], []),
        "mixed": ([2, 9, 24, 31], [5, 23, 40]),
    }

    def build(self, hidden_at, dangling_at, hidden_present=True):
        b = self.broker
        for path in [p for p in b.notes if "/inv-" in p]:
            del b.notes[path]
        links = ["[[inv-r%02d]]" % i for i in range(30)]
        inserts = sorted([(pos, "[[inv-secret-%d]]" % n) for n, pos in enumerate(hidden_at)]
                         + [(pos, "[[inv-nothing-%d]]" % n) for n, pos in enumerate(dangling_at)])
        for pos, link in inserts:
            links.insert(pos, link)
        for i in range(30):
            b.add("knowledge/shared/inv-r%02d.md" % i, fm("Readable %02d" % i) + "body\n")
        if hidden_present:
            for n in range(len(hidden_at)):
                b.add("knowledge/projects/inv-secret-%d.md" % n,
                      fm(PX_NAME + " secret %d" % n, "relayhall_project: " + PX + "\n") + "x\n")
        b.add(self.READER, fm("Inv reader") + "\n".join(links) + "\n")
        self.rebuild()

    def sequence(self, who):
        pages, after = [], None
        for _ in range(10):
            raw = self.call("links", who, raw=True, ref=note_ref(self.READER), compartment_id=self.cid(self.READER),
                            **({"after": after} if after else {}))
            pages.append(raw)
            body = json.loads(raw)
            if not body["truncated"]:
                return pages
            after = body["after"]
        self.fail("more than 10 pages")

    def test_the_complete_paged_sequence_is_identical_hidden_present_or_deleted(self):
        for name, (hidden_at, dangling_at) in self.LAYOUTS.items():
            with self.subTest(layout=name):
                self.build(hidden_at, dangling_at, hidden_present=True)
                present = self.sequence("outsider")
                member = self.sequence("member")
                self.build(hidden_at, dangling_at, hidden_present=False)
                deleted = self.sequence("outsider")
                self.assertEqual(present, deleted)
                self.assertNotEqual(member, present, "the member must see the hidden targets")
                released = [ref_path(x["ref"]) for page in present for x in json.loads(page)["links"]]
                self.assertEqual(released, ["knowledge/shared/inv-r%02d.md" % i for i in range(30)])
                self.assertTrue(all(json.loads(page)["retrieval"]["status"] == "complete" for page in present))


class OtherReadsHiddenVsAbsentTests(VaultNotesBase):
    """The same class of leak in the other three reads: a hidden note present vs absent changes no page, cursor,
    `truncated` or `retrieval` for a non-member."""
    CENTRE = "knowledge/shared/centre.md"

    def build(self, hidden_present):
        b = self.broker
        b.notes.clear()
        b.add(self.CENTRE, fm("Centre") + "centre\n")
        for i in range(30):
            b.add("knowledge/shared/n%02d.md" % (2 * i + 1), fm("Note %02d" % i) + "[[centre]]\n")
        # A readable note reachable from the centre only THROUGH hidden notes: the walk must never pass through them.
        b.add("knowledge/projects/via-hidden.md", fm("Via hidden") + "[[n00]]\n")
        if hidden_present:
            for i in (0, 12, 24, 46, 48):      # interleaved in path order and around the page boundary
                b.add("knowledge/shared/n%02d.md" % i,
                      fm(PX_NAME + " h", "relayhall_project: " + PX + "\n") + "[[centre]] [[via-hidden]]\n")
        self.rebuild()

    def pages(self, op, **body):
        out, after = [], None
        for _ in range(10):
            raw = self.call(op, "outsider", raw=True, **body, **({"after": after} if after else {}))
            out.append(raw)
            parsed = json.loads(raw)
            if not parsed.get("truncated"):
                return out
            after = parsed["after"]
        self.fail("more than 10 pages")

    def run_all(self):
        return {
            "neighbourhood-1": self.pages("neighbourhood", ref=note_ref(self.CENTRE), compartment_id=self.cid(self.CENTRE)),
            "neighbourhood-2": self.pages("neighbourhood", ref=note_ref(self.CENTRE), compartment_id=self.cid(self.CENTRE), depth=2),
            "list-path": self.pages("list", order="path"),
            "list-title": self.pages("list", order="title"),
            "list-shared": self.pages("list", order="path", compartment_id=self.driver.base_ids["shared"]),
            "edges": [self.call("edges", "outsider", raw=True, refs=[note_ref(self.CENTRE)] + [
                note_ref("knowledge/shared/n%02d.md" % i) for i in (0, 1, 12, 13, 24, 25, 46, 47, 48, 49)])],
        }

    def test_neighbourhood_list_and_edges_identical_hidden_present_or_absent(self):
        self.build(True)
        present = self.run_all()
        self.build(False)
        absent = self.run_all()
        for read in present:
            with self.subTest(read=read):
                self.assertEqual(present[read], absent[read])
        self.assertTrue(any(json.loads(p)["truncated"] for p in present["list-path"]))
        self.assertEqual(sum(len(json.loads(p)["nodes"]) for p in present["neighbourhood-1"]), 30)


class ListOrderAndRecheckTests(VaultNotesBase):
    def populate(self):
        b = self.broker
        b.add("knowledge/shared/alpha.md", fm("Alpha") + "a\n")
        b.add("knowledge/shared/zulu.md", fm("Zulu") + "z\n")
        b.add(HUBS + "hub-aardvark.md", '---\ntitle: "Aardvark"\ntype: hub\n---\n\nhub [[alpha]]\n')
        b.add("knowledge/projects/px-note.md", fm("Px note", "relayhall_project: " + PX + "\n") + "p\n")

    def test_a_hub_sorts_as_topic_hub_for_a_non_full_reader(self):
        titles = [x["title"] for x in self.call("list", "outsider", order="title")["notes"]]
        self.assertEqual(titles, ["Alpha", "Topic hub", "Zulu"])
        owner = [x["title"] for x in self.call("list", "owner", order="title")["notes"]]
        self.assertEqual(owner, ["Aardvark", "Alpha", "Px note", "Zulu"])

    def test_the_release_time_scope_recheck_drops_what_left_the_scope(self):
        real, calls = self.g.scope, []

        def scope(a, tool="authorize"):
            current = real(a, tool)
            calls.append(tool)
            if len(calls) >= 2:   # the access the read began with is gone by release time
                from relaybrain.control import Scope
                return Scope(set(current) - {self.px}, owned=current.owned)
            return current
        self.g.scope = scope
        body = self.call("list", "member", order="path")
        self.assertNotIn("knowledge/projects/px-note.md", self.paths(body["notes"]))
        self.assertEqual(body["retrieval"], {"status": "partial", "reasons": ["acl-stale"]})   # the caller's own scope changed


class PerReaderNamesK1Tests(VaultNotesBase):
    """Amendment v6 item (j): a link name resolves PER READER, to its first candidate (broker order: full path, then the
    stem / alias map in node order) the caller may read now. The roadmap case: a shared note links `roadmap`;
    `knowledge/projects/x/roadmap.md` (project X, hidden from a non-member; it sorts first, so it is the broker's
    target) and `knowledge/shared/roadmap.md` both carry the name. A non-member's COMPLETE paged answers are
    byte-identical with the hidden note present, absent, renamed and tombstoned, and the link opens the shared note; a
    member of X gets the project note; the owner (every candidate readable) gets the broker's target. With K1 the same
    holds for backlinks, neighbourhood and edges over the complete lists (K1W)."""
    k1 = True
    S = "knowledge/shared/plans.md"
    X = "knowledge/projects/x/roadmap.md"
    Y = "knowledge/projects/y/roadmap.md"
    R = "knowledge/shared/roadmap.md"
    STATES = ("present", "absent", "renamed", "tombstoned")
    # body positions of the four spellings among 30 readable filler links (page boundaries at 24 and 48)
    SPELLINGS = {0: "[[roadmap]]", 23: "[[Road Map|the map]]", 24: "[[knowledge/projects/x/roadmap|the plan]]",
                 40: "[[roadmap#Goals]]"}

    def build(self, state, three=False):
        b = self.broker
        b.notes.clear()
        links = ["[[fill-%02d]]" % i for i in range(30)]
        for pos in sorted(self.SPELLINGS):
            links.insert(pos, self.SPELLINGS[pos])
        for i in range(30):
            b.add("knowledge/shared/fill-%02d.md" % i, fm("Fill %02d" % i) + "body\n")
        b.add(self.S, fm("Plans") + "\n".join(links) + "\n")
        b.add(self.R, fm("Shared roadmap", "aliases: [Road Map]\n") + "the shared roadmap\n")
        hidden = fm(PX_NAME + " roadmap", "relayhall_project: " + PX + "\naliases: [Road Map]\n") + "x\n"
        if state == "present":
            b.add(self.X, hidden)
        elif state == "renamed":
            b.add("knowledge/projects/x/roadmap-old.md", hidden)
        elif state == "tombstoned":
            b.add(self.X, "---\ntitle: Gone\ncaptured-by: relaybrain/x\ntombstoned: true\n---\n\nx\n")
        if three:
            b.add(self.Y, fm("Project Y roadmap", "relayhall_project: " + PY + "\n") + "y\n")
        self.rebuild()

    def pages(self, op, who, **body):
        out, after = [], None
        for _ in range(10):
            raw = self.call(op, who, raw=True, **body, **({"after": after} if after else {}))
            out.append(raw)
            parsed = json.loads(raw)
            if not parsed.get("truncated"):
                return out
            after = parsed["after"]
        self.fail("more than 10 pages")

    def link_pages(self, who):
        return self.pages("links", who, ref=note_ref(self.S), compartment_id=self.cid(self.S))

    def released(self, pages):
        return [(ref_path(x["ref"]), x.get("raw")) for p in pages for x in json.loads(p)["links"]]

    def test_roadmap_non_member_bytes_identical_present_absent_renamed_tombstoned(self):
        sequences = {}
        for state in self.STATES:
            self.build(state)
            sequences[state] = self.link_pages("outsider")
        for state in self.STATES[1:]:
            self.assertEqual(sequences["present"], sequences[state], state)
        released = self.released(sequences["present"])
        # every spelling resolves to the shared roadmap for the non-member; the first spelling is the one released
        self.assertEqual([p for p, _raw in released if "roadmap" in p], [self.R])
        self.assertEqual(released[0], (self.R, "roadmap"))
        self.assertEqual(len(released), 31)
        self.assertEqual(self.get(self.R, "outsider")["status"], "content")   # the link opens the shared note

    def test_roadmap_member_gets_the_project_note_owner_the_brokers_target(self):
        self.build("present")
        for who in ("member", "owner"):
            released = self.released(self.link_pages(who))
            self.assertEqual([p for p, _raw in released if "roadmap" in p], [self.X], who)
            self.assertEqual(released[0], (self.X, "roadmap"), who)
        self.assertNotEqual(self.link_pages("member"), self.link_pages("outsider"))

    def test_each_spelling_alone_resolves_per_reader(self):
        for spelling, name in (("[[roadmap]]", "stem"), ("[[Road Map|the map]]", "alias"),
                               ("[[knowledge/projects/x/roadmap|the plan]]", "full path")):
            with self.subTest(spelling=name):
                answers = {}
                for state in self.STATES:
                    self.build(state)
                    self.broker.notes[self.S] = fm("Plans") + spelling + "\n"
                    self.rebuild()
                    answers[state] = self.link_pages("outsider")
                    if state == "present":
                        member = self.paths(json.loads(self.link_pages("member")[0])["links"])
                self.assertEqual(member, [self.X])
                self.assertEqual(self.paths(json.loads(answers["present"][0])["links"]), [self.R])
                for state in self.STATES[1:]:
                    self.assertEqual(answers["present"], answers[state], state)

    def test_three_candidates(self):
        self.build("present", three=True)
        self.broker.notes[self.S] = fm("Plans") + "[[roadmap]]\n"
        self.rebuild()
        got = {who: self.paths(self.links(self.S, who)["links"]) for who in ("outsider", "member", "agent", "owner")}
        self.assertEqual(got, {"outsider": [self.R], "member": [self.X], "agent": [self.Y], "owner": [self.X]})
        absent = {}
        for state in self.STATES:
            self.build(state, three=True)
            self.broker.notes[self.S] = fm("Plans") + "[[roadmap]]\n"
            self.rebuild()
            absent[state] = (self.link_pages("outsider"), self.link_pages("agent"))
        for state in self.STATES[1:]:
            self.assertEqual(absent["present"], absent[state], state)

    def test_full_path_twins_follow_the_brokers_last_path_wins(self):
        # The builder's full-path map keeps the LAST note with a path key; its stem map keeps the FIRST.
        b = self.broker
        b.notes.clear()
        b.add("knowledge/shared/Guide.md", fm("Upper guide") + "u\n")
        b.add("knowledge/shared/guide.md", fm("Lower guide") + "l\n")
        b.add(self.S, fm("Plans") + "[[knowledge/shared/GUIDE]]\n")
        self.rebuild()
        self.assertEqual(self.paths(self.links(self.S, "owner")["links"]), ["knowledge/shared/guide.md"])
        b.notes[self.S] = fm("Plans") + "[[guide]]\n"
        self.rebuild()
        self.assertEqual(self.paths(self.links(self.S, "owner")["links"]), ["knowledge/shared/Guide.md"])

    # ---- backlinks, neighbourhood and edges (K1 only) ----------------------------------------------------------
    def other_reads(self, who):
        return {
            "nb-R-1": self.pages("neighbourhood", who, ref=note_ref(self.R), compartment_id=self.cid(self.R)),
            "nb-R-2": self.pages("neighbourhood", who, ref=note_ref(self.R), compartment_id=self.cid(self.R), depth=2),
            "nb-S-1": self.pages("neighbourhood", who, ref=note_ref(self.S), compartment_id=self.cid(self.S)),
            "edges": [self.call("edges", who, raw=True, refs=[note_ref(p) for p in (self.S, self.R, self.X)])],
        }

    def test_backlinks_neighbourhood_edges_per_reader_bytes_identical(self):
        answers = {}
        for state in self.STATES:
            self.build(state)
            answers[state] = self.other_reads("outsider")
        for state in self.STATES[1:]:
            for read in answers["present"]:
                self.assertEqual(answers["present"][read], answers[state][read], (state, read))
        nb = json.loads(answers["present"]["nb-R-1"][0])
        by = {ref_path(x["ref"]): x for x in nb["nodes"]}
        self.assertTrue(by[self.S]["backlinked"])                     # the shared note links the shared roadmap
        edges = json.loads(answers["present"]["edges"][0])["edges"]
        self.assertEqual(edges, [{"from": note_ref(self.S), "to": note_ref(self.R)}])
        # the member: the shared note links the project note, not the shared roadmap
        self.build("present")
        member_r = json.loads(self.call("neighbourhood", "member", raw=True, ref=note_ref(self.R), compartment_id=self.cid(self.R)))
        self.assertNotIn(self.S, self.paths(member_r["nodes"]))
        member_x = json.loads(self.call("neighbourhood", "member", raw=True, ref=note_ref(self.X), compartment_id=self.cid(self.X)))
        self.assertIn(self.S, self.paths(member_x["nodes"]))
        member_edges = self.call("edges", "member", refs=[note_ref(p) for p in (self.S, self.R, self.X)])["edges"]
        self.assertEqual(member_edges, [{"from": note_ref(self.S), "to": note_ref(self.X)}])
        owner_edges = self.call("edges", "owner", refs=[note_ref(p) for p in (self.S, self.R, self.X)])["edges"]
        self.assertEqual(owner_edges, [{"from": note_ref(self.S), "to": note_ref(self.X)}])   # the broker's own edge

    def test_the_brokers_edges_are_never_used_only_the_lists(self):
        # The relation comes from the K1W lists alone: a broker edge without a body in the list links nothing, and a
        # body in the list links even when the broker sent no edge for it.
        b = self.broker
        b.notes.clear()
        b.add(self.R, fm("Shared roadmap") + "r\n")
        b.add(self.S, fm("Plans") + "[[roadmap]]\n")
        graph = b.graph()
        for node in graph["nodes"]:
            node["wikilinks"] = []
        b.graph_override = graph
        self.rebuild()
        self.assertTrue(self.driver.index_keeper.current().complete)
        self.assertEqual(self.call("edges", "owner", refs=[note_ref(self.S), note_ref(self.R)])["edges"], [])
        self.assertEqual(self.nb(self.R, "owner")["nodes"], [])
        b.graph_override = None
        graph = b.graph()
        graph["edges"] = []
        b.graph_override = graph
        self.rebuild()
        self.assertEqual(self.call("edges", "owner", refs=[note_ref(self.S), note_ref(self.R)])["edges"],
                         [{"from": note_ref(self.S), "to": note_ref(self.R)}])


    def test_the_start_note_counts_as_readable_for_its_own_name(self):
        # The index still says the start note is project X's (it was moved out of the project since the index was
        # built), so the metadata hides it; the caller has just read it. Its own name resolves to itself, a self link,
        # as the broker resolves it: never on to the next note with that name.
        b = self.broker
        b.notes.clear()
        start = "knowledge/projects/plan.md"
        b.add(start, fm("Plan", "relayhall_project: " + PX + "\n") + "[[plan]]\n")
        b.add("knowledge/shared/plan.md", fm("Shared plan") + "s\n")
        self.rebuild()
        b.notes[start] = fm("Plan") + "[[plan]]\n"
        for who in ("outsider", "owner"):
            self.assertEqual(self.links(start, who)["links"], [], who)

    def test_links_read_bound_25_and_49_with_documents(self):
        # Every name has hidden candidates (project X notes sorting first): with K1 they cost no read.
        b = self.broker
        b.notes.clear()
        for i in range(30):
            b.add("knowledge/shared/n%02d.md" % i, fm("N %02d" % i) + "x\n")
            for h in range(5):
                b.add("knowledge/projects/h%d/n%02d.md" % (h, i), fm(PX_NAME + " h", "relayhall_project: " + PX + "\n") + "x\n")
            b.add(DOCS + "d%02d--%08x.md" % (i, i), fm("Doc %02d" % i) + "x\n")
        b.add(self.S, fm("Plans") + "".join("[[n%02d]]\n" % i for i in range(30)))
        b.add("knowledge/shared/docs.md", fm("Docs") + "".join("[[d%02d--%08x]]\n" % (i, i) for i in range(30)))
        self.rebuild()
        for who in ("outsider", "member", "owner"):
            b.calls.clear()
            self.driver._note_cache.clear()
            body = self.links(self.S, who)
            self.assertEqual(len(body["links"]), 24, who)
            self.assertEqual(len(self.note_reads()), 25, who)
            b.calls.clear()
            body = self.links("knowledge/shared/docs.md", who)
            self.assertEqual(len(body["links"]), 24, who)
            reads = self.note_reads()
            self.assertEqual(len(reads), 49, who)
            self.assertEqual(sum(1 for p in reads if p.endswith("--tombstone.md")), 24, who)


class NotServedTests(VaultNotesBase):
    """What a running service answers today (K1, no K1W): backlinks, neighbourhood and edges are not_available_yet with
    K1, and before K1 every read is. Each refusal is the same bytes for every reader, every start note (readable,
    hidden, absent) and every hidden-note state, and is decided without a broker note read."""
    k1w = False
    NOT_YET = {"protocol_version": 2, "status": "refused", "code": "not_available_yet"}
    S, X, R = PerReaderNamesK1Tests.S, PerReaderNamesK1Tests.X, PerReaderNamesK1Tests.R
    build = PerReaderNamesK1Tests.build
    STATES = PerReaderNamesK1Tests.STATES
    SPELLINGS = PerReaderNamesK1Tests.SPELLINGS
    READERS = ("owner", "member", "outsider", "agent")

    def requests(self):
        shared = self.driver.base_ids["shared"]
        out = []
        for path, cid in ((self.S, shared), (self.R, shared), (self.X, self.px), ("knowledge/shared/no-such.md", shared)):
            for depth in (1, 2):
                out.append(("neighbourhood", {"ref": note_ref(path), "compartment_id": cid, "depth": depth}))
            out.append(("neighbourhood", {"ref": note_ref(path), "compartment_id": cid, "after": "1:" + note_ref(self.R)}))
            out.append(("backlinks", {"ref": note_ref(path), "compartment_id": cid}))
            out.append(("backlinks", {"ref": note_ref(path), "compartment_id": cid, "after": "s:" + note_ref(self.R)}))
        out.append(("edges", {"refs": [note_ref(p) for p in (self.S, self.R, self.X)]}))
        out.append(("edges", {"refs": [note_ref(self.X)]}))
        return out

    def answers(self, ops=None):
        got = []
        for op, body in self.requests() + list(ops or ()):
            for who in self.READERS:
                got.append(self.call(op, who, raw=True, **body))
        return got

    def test_neighbourhood_and_edges_answer_not_available_yet_identically(self):
        for state in self.STATES:
            self.build(state)
            self.assertTrue(self.driver.index_keeper.current().k1)
            self.assertFalse(self.driver.index_keeper.current().complete)
            self.broker.calls.clear()
            got = self.answers()
            self.assertEqual({json.loads(x).get("code") for x in got}, {"not_available_yet"}, state)
            self.assertEqual(len(set(got)), 1, state)
            self.assertEqual(json.loads(got[0]), self.NOT_YET)
            self.assertEqual(self.note_reads(), [], state)   # decided before any note read

    def test_links_and_list_are_served_with_k1(self):
        self.build("present")
        self.assertEqual(self.paths(self.links(self.S, "outsider")["links"])[0], self.R)
        self.assertEqual(self.call("list", "outsider", order="path")["status"], "list")


class NotServedPreK1Tests(NotServedTests):
    k1 = False

    def test_neighbourhood_and_edges_answer_not_available_yet_identically(self):
        shared = self.driver.base_ids["shared"]
        links = [("links", {"ref": note_ref(p), "compartment_id": c}) for p, c in
                 ((self.S, shared), (self.R, shared), (self.X, self.px), ("knowledge/shared/no-such.md", shared))]
        links.append(("links", {"ref": note_ref(self.S), "compartment_id": shared, "after": "o:23"}))
        links.append(("list", {"order": "path"}))
        first = None
        for state in self.STATES:
            self.build(state)
            self.assertFalse(self.driver.index_keeper.current().k1)
            self.broker.calls.clear()
            got = self.answers(links)
            self.assertEqual(len(set(got)), 1, state)
            self.assertEqual(json.loads(got[0]), self.NOT_YET)
            self.assertEqual(self.note_reads(), [], state)
            first = first or got[0]
            self.assertEqual(got[0], first)

    def test_links_and_list_are_served_with_k1(self):
        self.skipTest("before K1 nothing is served")


class PartialReasonsTests(VaultNotesBase):
    """A partial answer names its cause with a selector-v2 retrieval reason, never anything else (the core refuses a page
    with any other reason as a protocol error). Mapping (vault_notes, above COMPLETE): a confirm read that disagrees with
    the index (deleted, moved, retired, retracted or narrowed to a project since the index was built) -> ingest-stale;
    deadline or read bound -> deadline; broker failure -> store-unavailable; the caller's own scope changed mid-read
    (notes_door) -> acl-stale. Every "not readable now" cause is ONE reason, so a non-member cannot tell a note that was
    deleted from one that became hidden, and the hidden-note states still give byte-identical pages."""
    k1w = False
    S, X, R = PerReaderNamesK1Tests.S, PerReaderNamesK1Tests.X, PerReaderNamesK1Tests.R
    STATES = PerReaderNamesK1Tests.STATES
    SPELLINGS = PerReaderNamesK1Tests.SPELLINGS
    build = PerReaderNamesK1Tests.build
    pages = PerReaderNamesK1Tests.pages
    link_pages = PerReaderNamesK1Tests.link_pages
    P = "knowledge/projects/open-plan.md"            # a project-area note readable by everyone at index time
    DOC = DOCS + "annual--0a1b2c3d.md"

    def setup_targets(self, hidden_state="present"):
        """The roadmap fixture plus a project-area note and a document, both linked from the shared note."""
        self.build_hidden(hidden_state)
        b = self.broker
        b.slow.clear()
        b.fail.clear()
        b.add(self.P, fm("Open plan") + "open\n")
        b.add(self.DOC, fm("Annual") + "x\n")
        b.notes[self.S] = b.notes[self.S].rstrip("\n") + "\n[[open-plan]]\n[[annual--0a1b2c3d]]\n"
        self.rebuild()
        if hidden_state in ("moved-since-index", "deleted-since-index"):
            self.after_index_hidden(hidden_state)

    def build_hidden(self, state):
        self.build("present" if state.endswith("since-index") else state)

    def after_index_hidden(self, state):
        """The HIDDEN candidate changes after the index was built: the index still lists it where it was."""
        b = self.broker
        text = b.notes.pop(self.X)
        if state == "moved-since-index":
            b.add("knowledge/projects/x/elsewhere/roadmap-2.md", text)

    def change(self, what):
        """A readable target changes after the index was built (the staleness window)."""
        b = self.broker
        if what == "deleted":
            del b.notes[self.P]
        elif what == "moved":
            b.add("knowledge/projects/moved/open-plan.md", b.notes.pop(self.P))
        elif what == "retired":
            b.notes[self.P] = "---\ntitle: Gone\ncaptured-by: relaybrain/x\ntombstoned: true\n---\n\nx\n"
        elif what == "now-hidden":
            b.notes[self.P] = fm("Open plan", "relayhall_project: " + PX + "\n") + "open\n"
        elif what == "retracted":
            b.add(DOCS + "annual--0a1b2c3d--tombstone.md", fm("Annual retracted") + "gone\n")
        elif what == "R-deleted":
            del b.notes[self.R]

    def answer_pages(self, who="outsider"):
        out = self.link_pages(who)
        for page in out:
            body = json.loads(page)
            validate("retrieval", body["retrieval"])   # the contract schema, on the real answer
        return out

    def released(self, pages):
        return [ref_path(x["ref"]) for p in pages for x in json.loads(p)["links"]]

    def retrievals(self, pages):
        return [json.loads(p)["retrieval"] for p in pages]

    def test_each_cause_maps_to_its_contract_reason(self):
        cases = {
            "deleted": ("ingest-stale", self.P), "moved": ("ingest-stale", self.P), "retired": ("ingest-stale", self.P),
            "now-hidden": ("ingest-stale", self.P), "retracted": ("ingest-stale", self.DOC),
            "R-deleted": ("ingest-stale", self.R),
        }
        for what, (reason, gone) in cases.items():
            with self.subTest(cause=what):
                self.setup_targets()
                self.change(what)
                pages = self.answer_pages()
                self.assertIn({"status": "partial", "reasons": [reason]}, self.retrievals(pages))
                self.assertNotIn(gone, self.released(pages))
        for kind, reason in (("slow", "deadline"), ("fail", "store-unavailable")):
            with self.subTest(cause=kind):
                self.setup_targets()
                getattr(self.broker, kind).add(self.P)
                pages = self.answer_pages()
                self.assertIn({"status": "partial", "reasons": [reason]}, self.retrievals(pages))
        with self.subTest(cause="two causes on one page"):
            self.setup_targets()
            self.change("R-deleted")                              # both on the first page
            self.broker.fail.add("knowledge/shared/fill-01.md")
            first = json.loads(self.answer_pages()[0])
            self.assertEqual(first["retrieval"], {"status": "partial", "reasons": ["ingest-stale", "store-unavailable"]})

    def test_a_non_member_cannot_tell_deleted_from_hidden(self):
        # The same readable-at-index-time note deleted, moved, retired or narrowed to project X since the index: the
        # outsider's complete paged answers are the same bytes.
        answers = {}
        for what in ("deleted", "moved", "retired", "now-hidden"):
            self.setup_targets()
            self.change(what)
            answers[what] = self.answer_pages()
        self.assertEqual(len({tuple(v) for v in answers.values()}), 1, answers)
        self.assertEqual(json.loads(answers["deleted"][-1])["retrieval"]["status"], "partial")

    def test_partial_pages_byte_identical_across_hidden_states(self):
        for what in (None, "deleted", "now-hidden", "R-deleted", "retracted"):
            sequences = {}
            for state in self.STATES + ("moved-since-index", "deleted-since-index"):
                self.setup_targets(state)
                if what:
                    self.change(what)
                sequences[state] = self.answer_pages()
            with self.subTest(change=what):
                self.assertEqual(len({tuple(v) for v in sequences.values()}), 1)
                partial = any(r["status"] == "partial" for r in self.retrievals(sequences["present"]))
                self.assertEqual(partial, what is not None)
            if what is None:   # the member's own view differs (it chose the project note, deleted since the index)
                self.assertNotEqual(self.answer_pages("member"), sequences["deleted-since-index"])

    def test_the_choke_point_refuses_any_answer_outside_the_contract(self):
        self.setup_targets()
        start = {"ref": note_ref(self.S), "title": "Plans", "contentKind": "docs", "category": "kf:shared",
                 "compartment": {"id": self.driver.base_ids["shared"], "label": "x"}}
        bad = [{"status": "partial", "reasons": ["refused"]}, {"status": "partial", "reasons": []},
               {"status": "complete", "reasons": ["deadline"]}, {"status": "broken", "reasons": []}, None]
        for retrieval in bad:
            with self.subTest(retrieval=retrieval):
                answer = {"protocol_version": 2, "status": "links", "start": start, "links": [], "truncated": False}
                if retrieval is not None:
                    answer["retrieval"] = retrieval
                with mock.patch.object(vault_notes.VaultNotes, "links", lambda *a, _x=answer: (dict(_x), [note_ref(self.S)])):
                    self.call("links", "outsider", status=503, ref=note_ref(self.S), compartment_id=self.cid(self.S))
        for other in ({"protocol_version": 2, "status": "refused", "code": "nope"},
                      {"protocol_version": 2, "status": "list", "notes": [], "truncated": False,
                       "retrieval": {"status": "complete", "reasons": []}}):
            self.assertRaises(notes_door.AnswerContract, notes_door.checked, other, "links")
        self.assertEqual(notes_door.checked(dict(notes_door.NOT_YET)), notes_door.NOT_YET)
        # get goes through the same choke point
        bad_get = {"protocol_version": 2, "status": "content", "content_base64": "", "sha256": "0" * 64,
                   "compartment": {"id": "x", "label": "x"}, "contentKind": "docs", "category": "kf:shared", "offset": 0,
                   "byteLength": 0, "totalBytes": 0, "truncated": False, "retrieval": {"status": "partial", "reasons": ["refused"]}}
        with mock.patch.object(Service, "_get", lambda *a: dict(bad_get)):
            body = {"protocol_version": 2, "ref": note_ref(self.S), "compartment_id": self.cid(self.S), "limitBytes": 1024,
                    "filter": {"version": 2, "kinds": ["docs"]}, "assertion": self.assertion("outsider")}
            response = self.client.post("/knowledge/get", json=body, headers={"Authorization": "Bearer " + self.secret})
            self.assertEqual(response.status_code, 503, response.text)

    def test_real_answers_validate_against_the_contract_schema(self):
        self.setup_targets()
        self.change("deleted")
        for page in self.answer_pages() + self.answer_pages("owner"):
            validate("retrieval", json.loads(page)["retrieval"])
        listed = self.call("list", "outsider", order="path")
        validate("retrieval", listed["retrieval"])
        for refusal in (self.call("neighbourhood", "outsider", ref=note_ref(self.S), compartment_id=self.cid(self.S)),
                        self.call("links", "outsider", ref=note_ref(self.X), compartment_id=self.px)):
            self.assertIn(refusal, (notes_door.REFUSED, notes_door.NOT_YET))
        validate("sourceGetResponse", self.call("links", "outsider", ref=note_ref(self.X), compartment_id=self.px))
        got = self.get(self.S, "outsider")
        validate("sourceGetResponse", got)
        validate("retrieval", got["retrieval"])


class DescriptorAndSwitchTests(unittest.TestCase):
    def test_descriptor_and_routes_follow_the_notes_setting(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = Control(pathlib.Path(tmp) / "control.db")
            key = Ed25519PrivateKey.generate()
            g = Guardian(c, {"test": key.public_key()}, "i", "a", "s" * 32)
            for notes in (False, True):
                driver = KnowledgeFabricDriver.from_config(c, "synthetic", {
                    "broker_url": "http://broker.invalid:8940", "credential_file": "/nonexistent/kf", "notes": notes},
                    transport=Broker())
                s = Service(g, pathlib.Path(tmp) / "cas", [driver], ["relaybrain:note", *CATEGORIES])
                d = s.descriptor()
                if notes:
                    # neighbourhood is NOT declared: it is not served until the index carries complete wikilink lists
                    self.assertEqual(d["notes"], {"protocol_version": 1, "links": True, "list": True, "connectivityFilter": True})
                else:
                    self.assertNotIn("notes", d)
                client = TestClient(application(s))
                status = client.post("/knowledge/notes/links", json={}, headers={"Authorization": "Bearer " + "s" * 32}).status_code
                self.assertEqual(status, 400 if notes else 404)
                driver.close()
            with self.assertRaises(ValueError):
                KnowledgeFabricDriver.from_config(c, "synthetic", {"broker_url": "http://b.invalid", "credential_file": "/x",
                                                                   "notes": "yes"})

    def test_moc_and_hub_stay_out_of_search_and_get_without_the_door(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = Control(pathlib.Path(tmp) / "control.db")
            driver = KnowledgeFabricDriver.from_config(c, "synthetic", {
                "broker_url": "http://broker.invalid:8940", "credential_file": "/nonexistent/kf"}, transport=Broker())
            from relaybrain.control import Denied
            with self.assertRaises(Denied):
                driver.hydrate(note_ref(HUBS + "moc-index.md"), frozenset(), time.monotonic() + 1)
            driver.close()


GX = "33333333-4444-4555-8666-777777777777"
GX_NAME = "Group Orion"
GROUP_DIR = "knowledge/groups/" + GX + "/"


class OverviewClusterTests(VaultNotesBase):
    """KV-G6a overview clusters (`group=compartment|category|moc`) under the Vault Notes Door."""

    def populate(self):
        b = self.broker
        b.add("knowledge/shared/alpha.md", fm("Alpha") + "shared body\n")
        b.add(HUBS + "moc-shared-canary-stem.md", moc_fm("Shared Navigation") + "[[alpha]]\n")
        b.add(HUBS + "moc-untitled-canary.md", "---\ntype: moc\ncaptured-by: kf-curator-mocs\n---\n\n[[alpha]]\n")
        b.add(HUBS + "hub-aardvark-canary.md", '---\ntitle: "Aardvark Hub"\ntype: hub\n---\n\n[[alpha]]\n')
        b.add(HUBS + "moc-px-canary.md",
              moc_fm(PX_NAME + " Map", "relayhall-project-id: " + PX + "\n") + "[[px-plan]]\n")
        b.add(HUBS + "moc-cb-canary.md",
              moc_fm(CB_NAME + " Map", "clawboard-project-id: 99999999-0000-4000-8000-000000000099\n") + "[[alpha]]\n")
        b.add("knowledge/projects/subdir-secret/px-plan.md",
              fm(PX_NAME + " Plan", "relayhall_project: " + PX + "\n") + "project body\n")
        b.add(OWNER_DIR + "diary.md", fm("Owner Diary") + "private body\n")
        b.add(OWNER_DIR + "moc-owner-canary.md", moc_fm("Owner Personal Map") + "[[diary]]\n")
        b.add(OTHER_DIR + "secret.md", fm("Other Secret") + "other private\n")
        b.add(OTHER_DIR + "moc-other-canary.md", moc_fm("Other Secret Map") + "[[secret]]\n")

    def test_ungrouped_list_and_descriptor_remain_byte_identical(self):
        # Ungrouped list omits clusters and truncatedClusters; descriptor stays v5/v6 compatible (zero new flags).
        self.assertEqual(self.s.descriptor()["notes"], {"protocol_version": 1, "links": True, "list": True, "connectivityFilter": True})
        self.assertEqual(self.s.descriptor()["categories"], sorted(["relaybrain:note", *CATEGORIES]))
        res = self.call("list", "outsider", order="path")
        self.assertEqual(set(res), {"protocol_version", "status", "notes", "truncated", "retrieval"})
        self.assertNotIn("clusters", res)
        self.assertNotIn("truncatedClusters", res)
        for bad in (None, "", "unknown", "all", "MOC", True, False, 0, 1, ["moc"], {"kind": "moc"}):
            with self.subTest(bad=bad):
                self.broker.calls.clear()
                err = self.call("list", "outsider", status=400, group=bad)
                self.assertEqual(err, {"error": "invalid_request"})
                self.assertEqual(self.note_reads(), [])
        self.assertEqual(self.call("list", "outsider", status=400, group="moc", extra_key=1), {"error": "invalid_request"})

    def test_group_compartment_and_category_shapes_zero_leakage_and_zero_note_reads(self):
        # Outsider: sees only shared (sources has 0 notes, projects has only PX's hidden note -> neither appears).
        self.broker.calls.clear()
        comp_out = self.call("list", "outsider", group="compartment")
        self.assertEqual(self.note_reads(), [])
        self.assertFalse(comp_out["truncatedClusters"])
        self.assertFalse(comp_out["truncated"])
        self.assertEqual(comp_out["notes"], [])
        self.assertEqual(comp_out["retrieval"], {"status": "complete", "reasons": []})
        shared_cid = self.driver.base_ids["shared"]
        self.assertEqual(comp_out["clusters"], [{
            "clusterId": "cluster:compartment:" + shared_cid,
            "kind": "compartment",
            "label": "Knowledge Fabric: shared",
            "category": "kf:shared",
            "compartment": shared_cid,
            "noteCount": 4,
            "documentCount": 0,
            "mocCount": 3,
        }])
        self.assertEqual(comp_out["orphanCount"], 0)
        self.assertEqual(comp_out["clusterEdges"], [])

        # Member: sees shared + PX (spanning kf:project and kf:shared via moc-px -> category=None), never PY or private.
        comp_mem = self.call("list", "member", group="compartment")
        by_comp = {c["compartment"]: c for c in comp_mem["clusters"]}
        self.assertEqual(set(by_comp), {shared_cid, self.px})
        self.assertEqual(by_comp[self.px]["label"], PX_NAME)
        self.assertIsNone(by_comp[self.px]["category"])

        # Owner: sees Owner personal (kf:private), PX, shared; never OTHER personal, never empty PY or empty sources.
        comp_own = self.call("list", "owner", group="compartment")
        by_own = {c["compartment"]: c for c in comp_own["clusters"]}
        self.assertEqual(set(by_own), {shared_cid, self.px, self.personal[OWNER]})
        self.assertEqual(by_own[self.personal[OWNER]]["category"], "kf:private")
        self.assertNotIn(self.personal[OTHER], by_own)
        self.assertNotIn(self.py, by_own)

        # Category overview: outsider sees only kf:shared; member sees kf:project + kf:shared; owner also sees kf:private.
        self.broker.calls.clear()
        cat_out = self.call("list", "outsider", group="category")
        self.assertEqual(self.note_reads(), [])
        self.assertEqual([c["category"] for c in cat_out["clusters"]], ["kf:shared"])
        self.assertTrue(all(c["compartment"] is None for c in cat_out["clusters"]))
        cat_mem = self.call("list", "member", group="category")
        self.assertEqual([c["category"] for c in cat_mem["clusters"]], ["kf:project", "kf:shared"])
        cat_own = self.call("list", "owner", group="category")
        self.assertEqual([c["category"] for c in cat_own["clusters"]], ["kf:private", "kf:project", "kf:shared"])

        # Access audit records 0 refs for compartment/category overview calls.
        with self.c.connect() as conn:
            last_row = conn.execute("SELECT body FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        self.assertEqual(json.loads(last_row[0])["refs"], [])

    def test_private_category_and_compartment_absent_when_owner_has_zero_readable_private_notes(self):
        # Retire/delete all of OWNER's private notes while OTHER still has private notes: kf:private must not appear.
        del self.broker.notes[OWNER_DIR + "diary.md"]
        self.broker.notes[OWNER_DIR + "moc-owner-canary.md"] = (
            "---\ntitle: Gone\ncaptured-by: relaybrain/x\ntombstoned: true\n---\n\nx\n"
        )
        self.rebuild()
        cat_own = self.call("list", "owner", group="category")
        self.assertNotIn("kf:private", [c["category"] for c in cat_own["clusters"]])
        comp_own = self.call("list", "owner", group="compartment")
        self.assertNotIn(self.personal[OWNER], [c["compartment"] for c in comp_own["clusters"]])

    def test_moc_cluster_ids_never_expose_paths_or_stems(self):
        # Test both natural linkgraph stem-fallback (untitled MOC -> node.title == stem) AND empty title="":
        # neither clusterId nor label may ever expose vault paths or moc-*/hub-* file stems.
        for override_empty in (False, True):
            if override_empty:
                graph = self.broker.graph()
                for n in graph["nodes"]:
                    if n["path"].endswith("moc-untitled-canary.md"):
                        n["title"] = ""
                self.broker.graph_override = graph
                self.rebuild()
            for who in ("outsider", "member", "owner"):
                res = self.call("list", who, group="moc", order="title")
                res_again = self.call("list", who, group="moc", order="title")
                self.assertEqual(res["clusters"], res_again["clusters"])
                clusters_json = json.dumps(res["clusters"])
                for forbidden in ("canary", "knowledge/", "hubs/", "subdir-secret", "owner-1", "other-2", ".md", "moc-", "hub-"):
                    self.assertNotIn(forbidden, clusters_json, (override_empty, who, forbidden))
                for c in res["clusters"]:
                    self.assertEqual(
                        set(c),
                        {"clusterId", "kind", "label", "category", "compartment", "noteCount", "documentCount", "mocCount"},
                    )
                    self.assertRegex(c["clusterId"], r"^cluster:moc:[0-9a-f]{24}$")
                    self.assertEqual(c["kind"], "moc")
                    self.assertTrue(1 <= len(c["label"]) <= 200)
                self.assertEqual(len({c["clusterId"] for c in res["clusters"]}), len(res["clusters"]))
            out_labels = [c["label"] for c in self.call("list", "outsider", group="moc", order="title")["clusters"]]
            self.assertEqual(out_labels, ["Map of content", "MOC: Shared Navigation", "Topic hub"])

    def test_curator_rules_on_moc_clusters_and_confirm_staleness(self):
        # Non-full readers get "Topic hub" on hub-* in both clusters[] and notes[], and never see ClawBoard MOCs.
        out = self.call("list", "outsider", group="moc", order="title")
        self.assertEqual([c["label"] for c in out["clusters"]],
                         ["Map of content", "MOC: Shared Navigation", "Topic hub"])
        self.assertEqual([n["title"] for n in out["notes"] if n["ref"].endswith("hub-aardvark-canary.md")], ["Topic hub"])
        self.assertEqual([n["snippet"] for n in out["notes"] if n["ref"].endswith("hub-aardvark-canary.md")], [""])

        # Member sees PX MOC mapped to self.px, still not ClawBoard MOC, hub still "Topic hub".
        mem = self.call("list", "member", group="moc", order="title")
        mem_labels = [c["label"] for c in mem["clusters"]]
        self.assertIn("MOC: " + PX_NAME + " Map", mem_labels)
        self.assertNotIn("MOC: " + CB_NAME + " Map", mem_labels)
        px_cluster = next(c for c in mem["clusters"] if c["label"] == "MOC: " + PX_NAME + " Map")
        self.assertEqual(px_cluster["compartment"], self.px)
        self.assertEqual(px_cluster["category"], "kf:shared")

        # Owner (full reader) sees real hub title "Aardvark Hub" and ClawBoard MOC.
        own = self.call("list", "owner", group="moc", order="title")
        own_labels = [c["label"] for c in own["clusters"]]
        self.assertIn("Aardvark Hub", own_labels)
        self.assertIn("MOC: " + CB_NAME + " Map", own_labels)
        self.assertIn("MOC: Owner Personal Map", own_labels)
        self.assertNotIn("MOC: Other Secret Map", own_labels)

        # Narrowing by compartment_id and note_type works cleanly.
        px_only = self.call("list", "member", group="moc", compartment_id=self.px)
        self.assertEqual([c["label"] for c in px_only["clusters"]], ["MOC: " + PX_NAME + " Map"])
        hubs_only = self.call("list", "owner", group="moc", note_type="hub")
        self.assertEqual([c["label"] for c in hubs_only["clusters"]], ["Aardvark Hub"])

        # Staleness window: MOC deleted from broker after index build is dropped from BOTH clusters[] and notes[].
        del self.broker.notes[HUBS + "moc-shared-canary-stem.md"]
        self.driver._note_cache.clear()
        stale = self.call("list", "outsider", group="moc", order="title")
        self.assertNotIn("MOC: Shared Navigation", [c["label"] for c in stale["clusters"]])
        self.assertNotIn(HUBS + "moc-shared-canary-stem.md", self.paths(stale["notes"]))
        self.assertEqual(stale["retrieval"], {"status": "partial", "reasons": ["ingest-stale"]})


class OverviewProjectAndGroupConcealmentTests(VaultNotesBase):
    """Mandatory KV-G6a synthetic concealment test: hidden Project (`kind='project'`) + hidden Group (`kind='group'`,
    E932) compartments with notes and MOCs produce byte-identical responses for an unentitled caller across all `group`
    modes, orders, cursors and narrowings."""

    def setUp(self):
        super().setUp()
        # Register an active E932 Group compartment (`kind='group'`) in SQLite granted to OWNER and MEMBER only.
        self.gx = "44444444-5555-4666-8777-888888888888"
        with self.c.connect() as conn:
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (self.gx, "synthetic", "group", GX, GX_NAME))
            for subj in (OWNER, MEMBER):
                conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gx, subj))
        self.s = Service(self.g, pathlib.Path(self.tmp.name) / "cas", [self.driver],
                         ["relaybrain:note", *CATEGORIES, "kf:group"])
        self.client = TestClient(application(self.s))

    def build_vault(self, hidden_present):
        b = self.broker
        b.notes.clear()
        for i in range(10):
            b.add("knowledge/shared/note-%02d.md" % i, fm("Shared Note %02d" % i) + "body\n")
        # 28 readable MOCs/hubs so `group=moc` exercises multi-page `notes[]` cursor paging (> 24).
        for i in range(26):
            b.add(HUBS + "moc-pub-%02d.md" % i, moc_fm("Public Map %02d" % i) + "[[note-00]]\n")
        b.add(HUBS + "hub-pub-00.md", '---\ntitle: "Public Hub Alpha"\ntype: hub\n---\n\n[[note-00]]\n')
        b.add(HUBS + "hub-pub-01.md", '---\ntitle: "Public Hub Beta"\ntype: hub\n---\n\n[[note-01]]\n')
        if hidden_present:
            # (a) Hidden Project compartment (`kind='project'`) notes + MOCs interleaved around boundaries
            for i in range(8):
                b.add("knowledge/projects/px-secret-%02d.md" % i,
                      fm("AAA " + PX_NAME + " %02d" % i, "relayhall_project: " + PX + "\n") + "secret\n")
                b.add(HUBS + "moc-aa-px-%02d.md" % i,
                      moc_fm("AAA " + PX_NAME + " Map %02d" % i, "relayhall-project-id: " + PX + "\n") + "[[note-00]]\n")
            # (b) Hidden Group compartment (`kind='group'`, E932) notes + MOCs under knowledge/groups/<GX>/
            for i in range(8):
                b.add(GROUP_DIR + "gx-secret-%02d.md" % i, fm("AAA " + GX_NAME + " %02d" % i) + "group secret\n")
                b.add(GROUP_DIR + "moc-aa-gx-%02d.md" % i, moc_fm("AAA " + GX_NAME + " Map %02d" % i) + "[[note-00]]\n")
            # (c) Hidden personal notes/MOCs of OTHER + tombstoned/retracted decoys
            b.add(OTHER_DIR + "other-note.md", fm("AAA Other Note") + "other\n")
            b.add(OTHER_DIR + "moc-other.md", moc_fm("AAA Other Map") + "[[note-00]]\n")
            b.add(HUBS + "moc-tombstoned.md",
                  "---\ntitle: AAA Retired\ntype: moc\ncaptured-by: relaybrain/x\ntombstoned: true\n---\n\nx\n")
        self.rebuild()

    def paged_raw(self, who, **body):
        pages, after = [], None
        for _ in range(10):
            raw = self.call("list", who, raw=True, **body, **({"after": after} if after else {}))
            pages.append(raw)
            parsed = json.loads(raw)
            if not parsed["truncated"]:
                return pages
            after = parsed["after"]
        self.fail("exceeded 10 pages")

    def snapshot_outsider(self):
        return {
            "comp-title": self.paged_raw("outsider", group="compartment", order="title"),
            "comp-path": self.paged_raw("outsider", group="compartment", order="path"),
            "cat-title": self.paged_raw("outsider", group="category", order="title"),
            "cat-path": self.paged_raw("outsider", group="category", order="path"),
            "moc-title": self.paged_raw("outsider", group="moc", order="title"),
            "moc-path": self.paged_raw("outsider", group="moc", order="path"),
            "narrow-px": self.paged_raw("outsider", group="moc", compartment_id=self.px),
            "narrow-gx": self.paged_raw("outsider", group="moc", compartment_id=self.gx),
            "narrow-cat-group": self.paged_raw("outsider", group="compartment",
                                               filter={"version": 2, "kinds": ["docs"], "categories": ["kf:group"]}),
            "narrow-cat-proj": self.paged_raw("outsider", group="compartment",
                                              filter={"version": 2, "kinds": ["docs"], "categories": ["kf:project"]}),
        }

    def test_project_and_group_compartments_are_byte_identically_concealed_from_unentitled_caller(self):
        self.build_vault(True)
        present = self.snapshot_outsider()
        # Positive check: entitled member sees BOTH Project PX and Group GX across compartment, category and moc!
        mem_comp = self.call("list", "member", group="compartment")
        self.assertEqual({c["compartment"] for c in mem_comp["clusters"]},
                         {self.driver.base_ids["shared"], self.px, self.gx})
        mem_cat = self.call("list", "member", group="category")
        self.assertEqual([c["category"] for c in mem_cat["clusters"]], ["kf:group", "kf:project", "kf:shared"])
        mem_moc = self.call("list", "member", group="moc")
        self.assertEqual(len(mem_moc["clusters"]), 28 + 8 + 8)
        self.assertTrue(any(c["compartment"] == self.gx for c in mem_moc["clusters"]))
        self.assertTrue(any(c["compartment"] == self.px for c in mem_moc["clusters"]))

        self.build_vault(False)
        absent = self.snapshot_outsider()
        for key in present:
            with self.subTest(query=key):
                self.assertEqual(present[key], absent[key])
        # Verify multi-page MOC browse returned 28 notes across 2 pages (24 + 4) and 28 clusters on page 1.
        moc_pages = [json.loads(p) for p in present["moc-title"]]
        self.assertEqual([len(p["notes"]) for p in moc_pages], [24, 4])
        self.assertEqual(len(moc_pages[0]["clusters"]), 28)
        self.assertFalse(moc_pages[0]["truncatedClusters"])


class OverviewClusterCapTests(VaultNotesBase):
    """Readable-only `<= 60` cluster cap across `moc`, `compartment`, and `category`, plus `<= 25` ref audit cap."""

    def setUp(self):
        super().setUp()
        self.gx = "55555555-6666-4777-8888-999999999999"
        with self.c.connect() as conn:
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (self.gx, "synthetic", "group", GX, GX_NAME))
            conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gx, MEMBER))
        self.s = Service(self.g, pathlib.Path(self.tmp.name) / "cas", [self.driver],
                         ["relaybrain:note", *CATEGORIES, "kf:group"])
        self.client = TestClient(application(self.s))

    def build_mocs(self, readable_count, hidden_present):
        b = self.broker
        b.notes.clear()
        b.add("knowledge/shared/anchor.md", fm("Anchor") + "x\n")
        for i in range(readable_count):
            b.add(HUBS + "moc-r-%03d.md" % i, moc_fm("Readable Map %03d" % i) + "[[anchor]]\n")
        if hidden_present:
            for i in range(15):
                b.add(HUBS + "moc-000-px-%02d.md" % i,
                      moc_fm("000 Hidden Project %02d" % i, "relayhall-project-id: " + PX + "\n") + "[[anchor]]\n")
                b.add(GROUP_DIR + "moc-000-gx-%02d.md" % i,
                      moc_fm("000 Hidden Group %02d" % i) + "[[anchor]]\n")
        self.rebuild()

    def test_moc_cluster_cap_60_cuts_strictly_after_readable_filtering_and_audits_at_most_24_refs(self):
        # 60 readable + 30 hidden sorting first -> 60 clusters, truncatedClusters=False, byte-identical to hidden absent!
        self.build_mocs(60, True)
        self.broker.calls.clear()
        at_60_present = self.call("list", "outsider", raw=True, group="moc", order="title")
        reads_60 = self.note_reads()
        self.build_mocs(60, False)
        at_60_absent = self.call("list", "outsider", raw=True, group="moc", order="title")
        self.assertEqual(at_60_present, at_60_absent)
        parsed_60 = json.loads(at_60_present)
        self.assertEqual(len(parsed_60["clusters"]), 60)
        self.assertFalse(parsed_60["truncatedClusters"])
        self.assertEqual(len(parsed_60["notes"]), 24)
        self.assertTrue(parsed_60["truncated"])
        self.assertEqual(len(reads_60), 24)

        # 75 readable + 30 hidden sorting first -> 60 readable clusters, truncatedClusters=True, byte-identical!
        self.build_mocs(75, True)
        over_60_present = self.call("list", "outsider", raw=True, group="moc", order="title")
        self.build_mocs(75, False)
        over_60_absent = self.call("list", "outsider", raw=True, group="moc", order="title")
        self.assertEqual(over_60_present, over_60_absent)
        parsed_75 = json.loads(over_60_present)
        self.assertEqual(len(parsed_75["clusters"]), 60)
        self.assertTrue(parsed_75["truncatedClusters"])
        self.assertEqual([c["label"] for c in parsed_75["clusters"]],
                         ["MOC: Readable Map %03d" % i for i in range(60)])
        with self.c.connect() as conn:
            last_audit = json.loads(conn.execute("SELECT body FROM events ORDER BY seq DESC LIMIT 1").fetchone()[0])
        self.assertEqual(len(last_audit["refs"]), 24)

    def test_compartment_and_category_caps_at_60_readable_clusters(self):
        # Create 65 projects granted to member + 20 hidden projects granted to nobody (sorting first as "000 Hidden").
        b = self.broker
        b.notes.clear()
        b.add("knowledge/shared/base.md", fm("Base") + "x\n")
        member_pids = []
        for i in range(65):
            pid_ext = "66666666-0000-4000-8000-%012d" % i
            cid = self.c.ensure("synthetic", "project", pid_ext, "Member Project %03d" % i, "fixture",
                                grants=[("user", MEMBER, "read", "project")])["id"]
            member_pids.append((pid_ext, cid))
        for i in range(20):
            pid_ext = "77777777-0000-4000-8000-%012d" % i
            self.c.ensure("synthetic", "project", pid_ext, "000 Hidden Project %03d" % i, "fixture", grants=[])
            b.add("knowledge/projects/hid-%03d.md" % i, fm("H", "relayhall_project: " + pid_ext + "\n") + "x\n")

        # 59 member projects + 1 shared = 60 readable compartments (plus 20 hidden) -> truncatedClusters=False.
        for i in range(59):
            b.add("knowledge/projects/mp-%03d.md" % i,
                  fm("M", "relayhall_project: " + member_pids[i][0] + "\n") + "x\n")
        self.rebuild()
        res_60 = self.call("list", "member", group="compartment")
        self.assertEqual(len(res_60["clusters"]), 60)
        self.assertFalse(res_60["truncatedClusters"])

        # Add remaining 6 member projects -> 66 readable compartments -> capped at 60, truncatedClusters=True.
        for i in range(59, 65):
            b.add("knowledge/projects/mp-%03d.md" % i,
                  fm("M", "relayhall_project: " + member_pids[i][0] + "\n") + "x\n")
        self.rebuild()
        res_66 = self.call("list", "member", group="compartment")
        self.assertEqual(len(res_66["clusters"]), 60)
        self.assertTrue(res_66["truncatedClusters"])
        self.assertTrue(all(not c["label"].startswith("000 Hidden") for c in res_66["clusters"]))

        # Category cap > 60 via synthetic 70-category classification on readable shared notes.
        for i in range(70):
            b.add("knowledge/shared/cat-%03d.md" % i, fm("Cat %03d" % i) + "x\n")
        self.rebuild()
        extra_cats = ["kf:cat-%03d" % i for i in range(70)]
        self.s = Service(self.g, pathlib.Path(self.tmp.name) / "cas", [self.driver],
                         ["relaybrain:note", *CATEGORIES, *extra_cats])
        self.client = TestClient(application(self.s))
        orig_cat = vault_notes.VaultNotes.category

        def synthetic_cat(path):
            m = re.search(r"cat-(\d{3})\.md$", path)
            return ("kf:cat-" + m.group(1)) if m else orig_cat(path)

        with mock.patch.object(vault_notes.VaultNotes, "category", staticmethod(synthetic_cat)):
            cat_res = self.call("list", "outsider", group="category")
        self.assertEqual(len(cat_res["clusters"]), 60)
        self.assertTrue(cat_res["truncatedClusters"])


class OverviewRecheckAndContractTests(VaultNotesBase):
    """`_recheck` mid-read stale-ACL concealment over `clusters[]`, pre-K1 refusal, and `checked()` fail-closed bounds."""

    def setUp(self):
        super().setUp()
        self.gx = "88888888-9999-4aaa-8bbb-cccccccccccc"
        with self.c.connect() as conn:
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (self.gx, "synthetic", "group", GX, GX_NAME))
            for subj in (OWNER, MEMBER):
                conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gx, subj))
        self.s = Service(self.g, pathlib.Path(self.tmp.name) / "cas", [self.driver],
                         ["relaybrain:note", *CATEGORIES, "kf:group"])
        self.client = TestClient(application(self.s))

    def populate(self):
        b = self.broker
        b.add("knowledge/shared/open.md", fm("Open") + "shared\n")
        b.add(HUBS + "moc-open.md", moc_fm("Open Map") + "[[open]]\n")
        b.add(HUBS + "hub-aardvark.md", '---\ntitle: "Aardvark"\ntype: hub\n---\n\n[[open]]\n')
        b.add(HUBS + "moc-cb.md",
              moc_fm(CB_NAME, "clawboard-project-id: 99999999-0000-4000-8000-000000000099\n") + "[[open]]\n")
        b.add("knowledge/projects/px-only.md", fm("PX Note", "relayhall_project: " + PX + "\n") + "px\n")
        b.add(HUBS + "moc-px.md", moc_fm(PX_NAME + " Map", "relayhall-project-id: " + PX + "\n") + "[[px-only]]\n")
        b.add(GROUP_DIR + "gx-only.md", fm("GX Note") + "gx\n")
        b.add(GROUP_DIR + "moc-gx.md", moc_fm(GX_NAME + " Map") + "[[gx-only]]\n")
        b.add(OWNER_DIR + "priv.md", fm("Owner Priv") + "priv\n")
        b.add(OWNER_DIR + "moc-priv.md", moc_fm("Owner Priv Map") + "[[priv]]\n")

    def test_recheck_drops_revoked_project_and_group_clusters_including_zero_contributor_categories(self):
        from relaybrain.control import Scope
        real = self.g.scope

        for group_mode in ("compartment", "category", "moc"):
            calls = []

            def shrink(a, tool="authorize"):
                cur = real(a, tool)
                calls.append(tool)
                if len(calls) >= 2:
                    return Scope(set(cur) - {self.px, self.gx}, owned=cur.owned)
                return cur

            self.g.scope = shrink
            try:
                res = self.call("list", "member", group=group_mode)
            finally:
                self.g.scope = real
            with self.subTest(group=group_mode):
                self.assertEqual(res["retrieval"], {"status": "partial", "reasons": ["acl-stale"]})
                if group_mode == "compartment":
                    self.assertEqual([c["compartment"] for c in res["clusters"]], [self.driver.base_ids["shared"]])
                elif group_mode == "category":
                    # Even though base_ids["projects"] stayed in scope, PX was the ONLY contributor to kf:project!
                    self.assertEqual([c["category"] for c in res["clusters"]], ["kf:shared"])
                else:
                    self.assertNotIn(self.px, [c["compartment"] for c in res["clusters"]])
                    self.assertNotIn(self.gx, [c["compartment"] for c in res["clusters"]])
                    self.assertNotIn(HUBS + "moc-px.md", self.paths(res["notes"]))
                    self.assertNotIn(GROUP_DIR + "moc-gx.md", self.paths(res["notes"]))

    def test_recheck_enforces_owner_only_on_private_clusters_and_full_reader_loss_on_hubs_and_clawboard(self):
        from relaybrain.control import Scope
        real = self.g.scope

        # 1. Owner loses `owned` mid-read while personal[OWNER] stays in `scope` (consent-only cannot release private!).
        for group_mode in ("compartment", "category", "moc"):
            calls = []

            def lose_owned(a, tool="authorize"):
                cur = real(a, tool)
                calls.append(tool)
                if len(calls) >= 2:
                    return Scope(set(cur), owned=frozenset())
                return cur

            self.g.scope = lose_owned
            try:
                res = self.call("list", "owner", group=group_mode)
            finally:
                self.g.scope = real
            with self.subTest(private_mode=group_mode):
                self.assertEqual(res["retrieval"], {"status": "partial", "reasons": ["acl-stale"]})
                self.assertNotIn("kf:private", [c["category"] for c in res["clusters"]])
                self.assertNotIn(self.personal[OWNER], [c["compartment"] for c in res["clusters"]])
        # Also verify standalone _recheck defense-in-depth when thread-local cluster_guards are absent:
        self.driver.notes.clear_cluster_guards()
        consent_only_scope = Scope({self.personal[OWNER], self.driver.base_ids["shared"]}, owned=frozenset())
        direct_env = {
            "protocol_version": 2, "status": "list", "notes": [], "truncated": False, "truncatedClusters": False,
            "retrieval": {"status": "complete", "reasons": []},
            "clusters": [{
                "clusterId": "cluster:compartment:" + self.personal[OWNER],
                "kind": "compartment", "label": "Owner", "category": None, "compartment": self.personal[OWNER],
            }],
        }
        rechecked = notes_door._recheck("list", direct_env, consent_only_scope, driver=self.driver)
        self.assertEqual(rechecked["clusters"], [])
        self.assertEqual(rechecked["retrieval"], {"status": "partial", "reasons": ["acl-stale"]})

        # 2. Owner loses project PX mid-read -> no longer a full_reader -> ClawBoard MOC dropped & hub label neutralised!
        calls = []

        def lose_full(a, tool="authorize"):
            cur = real(a, tool)
            calls.append(tool)
            if len(calls) >= 2:
                return Scope(set(cur) - {self.px}, owned=cur.owned)
            return cur

        self.g.scope = lose_full
        try:
            res = self.call("list", "owner", group="moc")
        finally:
            self.g.scope = real
        self.assertEqual(res["retrieval"], {"status": "partial", "reasons": ["acl-stale"]})
        labels = [c["label"] for c in res["clusters"]]
        self.assertNotIn("MOC: " + CB_NAME, labels)
        self.assertNotIn("Aardvark", labels)
        self.assertIn("Topic hub", labels)

    def test_pre_k1_grouped_list_returns_not_available_yet_with_zero_note_reads(self):
        self.broker.k1 = False
        self.rebuild()
        self.assertFalse(self.driver.index_keeper.current().k1)
        for group_mode in ("compartment", "category", "moc"):
            for who in ("outsider", "member", "owner"):
                self.broker.calls.clear()
                res = self.call("list", who, group=group_mode)
                self.assertEqual(res, notes_door.NOT_YET)
                self.assertEqual(self.note_reads(), [])

    def test_choke_point_rejects_malformed_or_leaky_cluster_envelopes_fail_closed(self):
        base = {
            "protocol_version": 2,
            "status": "list",
            "notes": [],
            "truncated": False,
            "retrieval": {"status": "complete", "reasons": []},
        }
        good_moc = {
            "clusterId": "cluster:moc:" + "a1b2c3d4e5f6" * 2,
            "kind": "moc",
            "label": "Valid MOC",
            "category": "kf:shared",
            "compartment": self.driver.base_ids["shared"],
            "noteCount": 1,
            "documentCount": 0,
            "mocCount": 1,
        }
        good_moc_b = {**good_moc, "clusterId": "cluster:moc:" + "b1c2d3e4f5a6" * 2}
        self.assertEqual(notes_door.checked({**base, "clusters": [good_moc], "truncatedClusters": False}, "list")["status"], "list")

        bad_envelopes = [
            {**base, "clusters": []},                                                       # missing truncatedClusters
            {**base, "truncatedClusters": False},                                           # missing clusters
            {**base, "clusters": [], "truncatedClusters": 0},                               # int instead of bool
            {**base, "clusters": "not-a-list", "truncatedClusters": False},                 # non-list clusters
            {**base, "clusters": [{**good_moc, "clusterId": "cluster:moc:%024x" % i} for i in range(61)],
             "truncatedClusters": True},                                                    # > 60 clusters
            {**base, "clusters": [{**good_moc, "ref": "kf:knowledge/shared/open.md"}],
             "truncatedClusters": False},                                                   # forbidden ref key
            {**base, "clusters": [{**good_moc, "handle": "h1_opaque_token"}],
             "truncatedClusters": False},                                                   # forbidden handle key
            {**base, "clusters": [{**good_moc, "noteId": "nid1_" + "a" * 22}],
             "truncatedClusters": False},                                                   # forbidden noteId key
            {**base, "clusters": [{**good_moc, "count": 5}], "truncatedClusters": False},   # forbidden count key
            {**base, "clusters": [{**good_moc, "clusterId": "cluster:moc:moc-open"}],
             "truncatedClusters": False},                                                   # stem-derived moc id!
            {**base, "clusters": [{**good_moc, "clusterId": "cluster:moc:knowledge/shared/hubs/moc-open.md"}],
             "truncatedClusters": False},                                                   # path-derived moc id!
            {**base, "clusters": [{**good_moc, "label": ""}], "truncatedClusters": False},  # empty label
            {**base, "clusters": [{**good_moc, "label": "x" * 201}],
             "truncatedClusters": False},                                                   # overlong label (> 200)
            {**base, "clusters": [{**good_moc, "label": "bad\nlabel"}],
             "truncatedClusters": False},                                                   # control char in label
            {**base, "clusters": [good_moc, good_moc], "truncatedClusters": False},         # duplicate clusterId
            {**base, "clusters": [good_moc, {
                "clusterId": "cluster:category:kf:shared", "kind": "category", "label": "Shared",
                "category": "kf:shared", "compartment": None, "noteCount": 1, "documentCount": 0, "mocCount": 0}],
             "truncatedClusters": False},                                                   # mixed kinds
            {**base, "clusters": [{"clusterId": "cluster:category:kf:shared", "kind": "category",
                "label": "Shared", "category": "kf:shared", "compartment": "non-null",
                "noteCount": 1, "documentCount": 0, "mocCount": 0}],
             "truncatedClusters": False},                                                   # category with compartment
            {**base, "clusters": [{"clusterId": "cluster:compartment:abc", "kind": "compartment",
                "label": "Comp", "category": "kf:shared", "compartment": "xyz",
                "noteCount": 1, "documentCount": 0, "mocCount": 0}],
             "truncatedClusters": False},                                                   # mismatched compartment id
            {**base, "clusters": [{"clusterId": "cluster:category:kf:shared", "kind": "category",
                "label": "Shared", "category": "kf:shared", "compartment": self.driver.base_ids["shared"],
                "noteCount": 1, "documentCount": 0, "mocCount": 0}],
             "truncatedClusters": False},                                                   # category with in-scope comp
            {**base, "clusters": [{"clusterId": "cluster:compartment:wrong-id", "kind": "compartment",
                "label": "Comp", "category": "kf:shared", "compartment": self.driver.base_ids["shared"],
                "noteCount": 1, "documentCount": 0, "mocCount": 0}],
             "truncatedClusters": False},                                                   # mismatched in-scope comp id
            {**base, "clusters": [{**good_moc, "noteCount": 0, "mocCount": 0}], "truncatedClusters": False},   # zero noteCount
            {**base, "clusters": [{**good_moc, "noteCount": True}], "truncatedClusters": False},              # bool noteCount
            {**base, "clusters": [{**good_moc, "documentCount": 2}], "truncatedClusters": False},             # doc > noteCount
            {**base, "clusters": [{**good_moc, "mocCount": -1}], "truncatedClusters": False},                 # negative mocCount
            {**base, "clusters": [{**good_moc, "noteCount": 1_000_001}], "truncatedClusters": False},         # count over cap
            {**base, "clusters": [good_moc], "truncatedClusters": False, "orphanCount": 0},                   # missing clusterEdges
            {**base, "clusters": [good_moc], "truncatedClusters": False, "clusterEdges": []},                 # missing orphanCount
            {**base, "orphanCount": 0},                                                                       # orphanCount without clusters
            {**base, "clusters": [good_moc], "truncatedClusters": False, "orphanCount": -1, "clusterEdges": []},
            {**base, "clusters": [good_moc], "truncatedClusters": False, "orphanCount": False, "clusterEdges": []},
            {**base, "clusters": [good_moc, good_moc_b], "truncatedClusters": False, "orphanCount": 0,
             "clusterEdges": [{"from": good_moc_b["clusterId"], "to": good_moc["clusterId"], "weight": 1}]},   # from > to
            {**base, "clusters": [good_moc], "truncatedClusters": False, "orphanCount": 0,
             "clusterEdges": [{"from": good_moc["clusterId"], "to": good_moc["clusterId"], "weight": 1}]},     # self edge
            {**base, "clusters": [good_moc, good_moc_b], "truncatedClusters": False, "orphanCount": 0,
             "clusterEdges": [{"from": good_moc["clusterId"], "to": "cluster:moc:" + "f" * 24, "weight": 1}]}, # missing cluster
            {**base, "clusters": [good_moc, good_moc_b], "truncatedClusters": False, "orphanCount": 0,
             "clusterEdges": [{"from": good_moc["clusterId"], "to": good_moc_b["clusterId"], "weight": 0}]},   # zero weight
            {**base, "clusters": [good_moc, good_moc_b], "truncatedClusters": False, "orphanCount": 0,
             "clusterEdges": [{"from": good_moc["clusterId"], "to": good_moc_b["clusterId"], "weight": True}]},
            {**base, "clusters": [good_moc, good_moc_b], "truncatedClusters": False, "orphanCount": 0,
             "clusterEdges": [{"from": good_moc["clusterId"], "to": good_moc_b["clusterId"], "weight": 1, "extra": 1}]},
            {**base, "clusters": [good_moc, good_moc_b], "truncatedClusters": False, "orphanCount": 0,
             "clusterEdges": [{"from": good_moc["clusterId"], "to": good_moc_b["clusterId"], "weight": 1}] * 2}, # duplicate pair
        ]
        for idx, bad in enumerate(bad_envelopes):
            with self.subTest(idx=idx):
                self.assertRaises(notes_door.AnswerContract, notes_door.checked, bad, "list")
                with mock.patch.object(vault_notes.VaultNotes, "list", lambda *a, _b=bad: (dict(_b), [])):
                    self.call("list", "outsider", status=503, group="moc")
        # clusters on a non-list op fails closed too
        self.assertRaises(notes_door.AnswerContract, notes_door.checked,
                          {"protocol_version": 2, "status": "links", "links": [], "clusters": [],
                           "truncatedClusters": False, "truncated": False,
                           "retrieval": {"status": "complete", "reasons": []}}, "links")

    def test_t8_group_and_public_notes_across_all_five_vault_notes_endpoints(self):
        b = self.broker
        pub_cid = self.driver.base_ids["public"]
        b.add("knowledge/public/pub-intro.md", fm("Public Intro") + "See [[gx-only]] and [[open]]\n")
        b.add(GROUP_DIR + "gx-hub.md", fm("GX Hub") + "Links to [[gx-only]], [[gx-py-hidden]] and [[pub-intro]]\n")
        b.add(GROUP_DIR + "gx-px-narrow.md", fm("GX PX Narrow", "relayhall_project: " + PX + "\n") + "[[gx-only]]\n")
        b.add(GROUP_DIR + "gx-py-hidden.md", fm("GX PY Hidden", "relayhall_project: " + PY + "\n") + "[[gx-only]]\n")
        b.add(GROUP_DIR + "gx-tomb.md", fm("GX Tomb", "tombstoned: true\ncaptured-by: relaybrain/x\n") + "[[gx-only]]\n")
        self.rebuild()

        gx_only_ref = note_ref(GROUP_DIR + "gx-only.md")
        gx_hub_ref = note_ref(GROUP_DIR + "gx-hub.md")
        gx_px_ref = note_ref(GROUP_DIR + "gx-px-narrow.md")
        gx_py_ref = note_ref(GROUP_DIR + "gx-py-hidden.md")
        gx_tomb_ref = note_ref(GROUP_DIR + "gx-tomb.md")
        pub_ref = note_ref("knowledge/public/pub-intro.md")

        # 1. list: member (granted GX and PX) sees gx-only, gx-hub, gx-px-narrow (kept in compartment self.gx!), and pub-intro;
        #    never sees gx-py-hidden (narrowed by PY not in scope) or gx-tomb; outsider sees pub-intro, never GX notes.
        mem_list = self.call("list", "member")
        mem_by_ref = {n["ref"]: n for n in mem_list["notes"]}
        self.assertIn(gx_only_ref, mem_by_ref)
        self.assertIn(gx_hub_ref, mem_by_ref)
        self.assertIn(gx_px_ref, mem_by_ref)
        self.assertIn(pub_ref, mem_by_ref)
        self.assertNotIn(gx_py_ref, mem_by_ref)
        self.assertNotIn(gx_tomb_ref, mem_by_ref)
        self.assertEqual(mem_by_ref[gx_only_ref]["category"], "kf:group")
        self.assertEqual(mem_by_ref[gx_only_ref]["compartment"], {"id": self.gx, "label": GX_NAME, "kind": "group"})
        self.assertEqual(mem_by_ref[gx_px_ref]["compartment"], {"id": self.gx, "label": GX_NAME, "kind": "group"})
        self.assertEqual(mem_by_ref[pub_ref]["category"], "kf:public")
        self.assertEqual(mem_by_ref[pub_ref]["compartment"]["id"], pub_cid)

        out_list = self.call("list", "outsider")
        out_refs = {n["ref"] for n in out_list["notes"]}
        self.assertIn(pub_ref, out_refs)
        self.assertFalse({gx_only_ref, gx_hub_ref, gx_px_ref, gx_py_ref, gx_tomb_ref} & out_refs)

        # 2. links: member reading gx-hub resolves [[gx-only]] (kf:group) and [[pub-intro]] (kf:public) while hiding [[gx-py-hidden]];
        #    outsider reading pub-intro resolves [[open]] but not hidden [[gx-only]]; outsider refused on gx-hub start.
        mem_links = self.call("links", "member", ref=gx_hub_ref, compartment_id=self.gx)
        self.assertEqual([x["ref"] for x in mem_links["links"]], [gx_only_ref, pub_ref])
        out_pub_links = self.call("links", "outsider", ref=pub_ref, compartment_id=pub_cid)
        self.assertEqual([x["ref"] for x in out_pub_links["links"]], [note_ref("knowledge/shared/open.md")])
        self.assertEqual(self.call("links", "outsider", ref=gx_hub_ref, compartment_id=self.gx), notes_door.REFUSED)
        self.assertEqual(self.call("links", "member", ref=gx_hub_ref, compartment_id=self.px), notes_door.REFUSED)

        # 3. backlinks: member on gx-only sees pub-intro, gx-hub, gx-px-narrow (never gx-py-hidden or gx-tomb).
        mem_bl = self.call("backlinks", "member", ref=gx_only_ref, compartment_id=self.gx)
        bl_refs = {x["ref"] for x in mem_bl["backlinks"]}
        self.assertTrue({pub_ref, gx_hub_ref, gx_px_ref}.issubset(bl_refs))
        self.assertNotIn(gx_py_ref, bl_refs)
        self.assertNotIn(gx_tomb_ref, bl_refs)
        self.assertEqual(self.call("backlinks", "outsider", ref=gx_only_ref, compartment_id=self.gx), notes_door.REFUSED)

        # 4. neighbourhood: member on gx-only walks depth 1 into admitted group & public neighbours only.
        mem_nb = self.call("neighbourhood", "member", ref=gx_only_ref, compartment_id=self.gx, depth=1)
        nb_refs = {x["ref"] for x in mem_nb["nodes"]}
        self.assertTrue({pub_ref, gx_hub_ref, gx_px_ref}.issubset(nb_refs))
        self.assertNotIn(gx_py_ref, nb_refs)
        self.assertNotIn(gx_tomb_ref, nb_refs)

        # 5. edges: member gets edges among held group & public refs; outsider drops group refs and keeps only public/shared.
        all_refs = [gx_hub_ref, gx_only_ref, pub_ref, gx_py_ref]
        mem_edges = self.call("edges", "member", refs=all_refs)
        self.assertIn({"from": gx_hub_ref, "to": gx_only_ref}, mem_edges["edges"])
        self.assertIn({"from": gx_hub_ref, "to": pub_ref}, mem_edges["edges"])
        self.assertIn({"from": pub_ref, "to": gx_only_ref}, mem_edges["edges"])
        out_edges = self.call("edges", "outsider", refs=all_refs)
        self.assertEqual(out_edges["edges"], [])


GY = "44444444-5555-4666-8777-888888888888"
GY_NAME = "Group Hidden"
GY_DIR = "knowledge/groups/" + GY + "/"


class OverviewGalaxyG7aTests(VaultNotesBase):
    '''KV-G7a per-reader overview cluster counts, orphanCount, weighted clusterEdges, and strict concealment.'''

    def setUp(self):
        super().setUp()
        self.gx = "88888888-9999-4aaa-8bbb-cccccccccccc"
        self.gy = "99999999-aaaa-4bbb-8ccc-dddddddddddd"
        with self.c.connect() as conn:
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (self.gx, "synthetic", "group", GX, GX_NAME))
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (self.gy, "synthetic", "group", GY, GY_NAME))
            for subj in (OWNER, MEMBER):
                conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gx, subj))
            conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gy, AGENT))

    def populate(self):
        b = self.broker
        b.add("knowledge/shared/s1.md", fm("Shared One") + "[[report--a1b2c3d4]]\n")
        b.add("knowledge/shared/s-orphan.md", fm("Shared Orphan") + "[[py-hidden]] [[gy-hidden]]\n")
        b.add(HUBS + "moc-shared.md", moc_fm("Shared MOC") + "[[s1]] [[px-one]] [[gx-one]]\n")
        b.add(DOCS + "report--a1b2c3d4.md", fm("Report Doc") + "[[gx-doc--deadbeef]]\n")
        b.add("knowledge/projects/px/px-one.md", fm("PX One", "relayhall_project: " + PX + "\n") + "[[s1]]\n")
        b.add("knowledge/projects/px/px-orphan.md", fm("PX Orphan", "relayhall_project: " + PX + "\n") + "orphan px\n")
        b.add(GROUP_DIR + "gx-one.md", fm("GX One") + "[[s1]] [[moc-gx]]\n")
        b.add(GROUP_DIR + "moc-gx.md", moc_fm("GX MOC") + "[[gx-one]] [[report--a1b2c3d4]]\n")
        b.add(DOCS + "gx-doc--deadbeef.md", fm("Hidden Py Doc", "relayhall_project: " + PY + "\n") + "[[s-orphan]]\n")
        b.add("knowledge/projects/py/py-hidden.md", fm("PY Hidden", "relayhall_project: " + PY + "\n") + "[[s-orphan]]\n")
        b.add(GY_DIR + "gy-hidden.md", fm("GY Hidden") + "[[s-orphan]]\n")
        b.add(GY_DIR + "moc-gy.md", moc_fm("GY MOC") + "[[gy-hidden]] [[s1]]\n")

    def test_per_reader_counts_orphans_weighted_edges_and_filters(self):
        shared_cid = self.driver.base_ids["shared"]
        sources_cid = self.driver.base_ids["sources"]

        # Outsider: reads shared (3: s1, s-orphan, moc-shared; 1 moc) and sources (1: report doc; 1 doc).
        # report--a1b2c3d4 is linked FROM s1, so report isn't orphan; s-orphan links only to hidden PY/GY -> orphanCount == 1!
        comp_out = self.call("list", "outsider", group="compartment")
        by_cid = {c["compartment"]: c for c in comp_out["clusters"]}
        self.assertEqual(set(by_cid), {shared_cid, sources_cid})
        self.assertEqual(by_cid[shared_cid]["noteCount"], 3)
        self.assertEqual(by_cid[shared_cid]["documentCount"], 0)
        self.assertEqual(by_cid[shared_cid]["mocCount"], 1)
        self.assertEqual(by_cid[sources_cid]["noteCount"], 1)
        self.assertEqual(by_cid[sources_cid]["documentCount"], 1)
        self.assertEqual(by_cid[sources_cid]["mocCount"], 0)
        self.assertEqual(comp_out["orphanCount"], 1)
        exp_pair = tuple(sorted(["cluster:compartment:" + shared_cid, "cluster:compartment:" + sources_cid]))
        self.assertEqual(comp_out["clusterEdges"], [{"from": exp_pair[0], "to": exp_pair[1], "weight": 1}])

        # Member: also sees PX (2 notes: px-one, px-orphan; 0 docs; 0 mocs) and GX (2 notes: gx-one, moc-gx; 1 moc).
        # Orphans for member: s-orphan (1) + px-orphan (1) == 2 (py-hidden & gy-hidden stay invisible!).
        comp_mem = self.call("list", "member", group="compartment")
        by_cid_m = {c["compartment"]: c for c in comp_mem["clusters"]}
        self.assertEqual(set(by_cid_m), {shared_cid, sources_cid, self.px, self.gx})
        self.assertEqual((by_cid_m[self.px]["noteCount"], by_cid_m[self.px]["documentCount"], by_cid_m[self.px]["mocCount"]),
                         (2, 0, 0))
        self.assertEqual((by_cid_m[self.gx]["noteCount"], by_cid_m[self.gx]["documentCount"], by_cid_m[self.gx]["mocCount"]),
                         (2, 0, 1))
        self.assertEqual(comp_mem["orphanCount"], 2)
        mem_edges = {(e["from"], e["to"]): e["weight"] for e in comp_mem["clusterEdges"]}
        # shared <-> gx: moc-shared -> gx-one (+1) and gx-one -> s1 (+1) => weight 2
        pair_sg = tuple(sorted(["cluster:compartment:" + shared_cid, "cluster:compartment:" + self.gx]))
        self.assertEqual(mem_edges[pair_sg], 2)
        # shared <-> px: moc-shared -> px-one (+1) and px-one -> s1 (+1) => weight 2
        pair_sp = tuple(sorted(["cluster:compartment:" + shared_cid, "cluster:compartment:" + self.px]))
        self.assertEqual(mem_edges[pair_sp], 2)

        # Group="category" for member: documents in kf:source has 1 doc.
        cat_mem = self.call("list", "member", group="category")
        by_cat = {c["category"]: c for c in cat_mem["clusters"]}
        self.assertEqual(set(by_cat), {"kf:shared", "kf:source", "kf:project", "kf:group"})
        self.assertEqual(by_cat["kf:source"]["documentCount"], 1)
        self.assertEqual(cat_mem["orphanCount"], 2)

        # Group="moc" for member: moc-shared contains {moc-shared, s1, px-one, gx-one} -> 4 notes, 1 moc;
        # moc-gx contains {moc-gx, gx-one, report--a1b2c3d4} -> 3 notes, 1 doc, 1 moc!
        # Since gx-one belongs to BOTH moc-shared and moc-gx, cross-cluster edges exist between those two MOCs.
        moc_mem = self.call("list", "member", group="moc", order="title")
        by_label = {c["label"]: c for c in moc_mem["clusters"]}
        self.assertEqual(set(by_label), {"MOC: GX MOC", "MOC: Shared MOC"})
        self.assertEqual((by_label["MOC: Shared MOC"]["noteCount"],
                          by_label["MOC: Shared MOC"]["documentCount"],
                          by_label["MOC: Shared MOC"]["mocCount"]), (4, 0, 1))
        self.assertEqual((by_label["MOC: GX MOC"]["noteCount"],
                          by_label["MOC: GX MOC"]["documentCount"],
                          by_label["MOC: GX MOC"]["mocCount"]), (3, 1, 1))
        self.assertEqual(moc_mem["orphanCount"], 2)
        self.assertEqual(len(moc_mem["clusterEdges"]), 1)
        self.assertGreaterEqual(moc_mem["clusterEdges"][0]["weight"], 1)

        # note_type="moc" filter restricts admitted notes + cluster counts + clusterEdges strictly.
        # Both moc-shared (3 outs) and moc-gx (2 outs + 1 in) have caller-readable links -> orphanCount == 0.
        moc_filtered = self.call("list", "member", group="category", note_type="moc")
        self.assertEqual({c["category"]: c["noteCount"] for c in moc_filtered["clusters"]},
                         {"kf:shared": 1, "kf:group": 1})
        self.assertEqual(moc_filtered["orphanCount"], 0)
        self.assertEqual(moc_filtered["clusterEdges"], [])

        # compartment_id filter restricts clusters & clusterEdges to that compartment.
        comp_filtered = self.call("list", "member", group="compartment", compartment_id=self.gx)
        self.assertEqual(len(comp_filtered["clusters"]), 1)
        self.assertEqual(comp_filtered["clusterEdges"], [])

    def test_document_category_classification_and_k1_without_k1w_omits_galaxy_fields(self):
        self.assertTrue(vault_notes.is_document_node("knowledge/other/plain.md", "custom:document-v1"))
        self.assertFalse(vault_notes.is_document_node("knowledge/shared/s1.md", "kf:shared"))

        self.broker.k1w = False
        self.rebuild()
        for mode in ("compartment", "category", "moc"):
            res = self.call("list", "member", group=mode)
            self.assertNotIn("orphanCount", res)
            self.assertNotIn("clusterEdges", res)
            self.assertTrue(all(c["noteCount"] >= 1 for c in res["clusters"]))

    def test_concealment_byte_identical_across_hidden_project_and_hidden_group(self):
        def snapshot(who):
            return {
                mode: json.dumps(self.call("list", who, group=mode, order="path"), sort_keys=True, separators=(",", ":"))
                for mode in ("compartment", "category", "moc")
            }

        before_outsider = snapshot("outsider")
        before_member = snapshot("member")

        # Add dense notes, docs, MOCs, hubs and cross-links inside hidden project PY and hidden group GY.
        b = self.broker
        for i in range(12):
            b.add(f"knowledge/projects/py/py-extra-{i}.md",
                  fm(f"PY Extra {i}", "relayhall_project: " + PY + "\n") + "[[s1]] [[s-orphan]] [[px-orphan]]\n")
            b.add(f"{GY_DIR}gy-extra-{i}.md",
                  fm(f"GY Extra {i}") + "[[s1]] [[s-orphan]] [[px-orphan]]\n")
        b.add(DOCS + "py-doc-1--12345678.md", fm("PY Doc 1", "relayhall_project: " + PY + "\n") + "[[s1]] [[s-orphan]]\n")
        b.add(DOCS + "py-doc-2--87654321--derived--abcdef01.md",
              fm("PY Doc 2", "relayhall_project: " + PY + "\n") + "[[s1]]\n")
        b.add(HUBS + "moc-py-hidden.md",
              moc_fm("PY Map Hidden", "relayhall-project-id: " + PY + "\n") + "[[s1]] [[s-orphan]] [[py-extra-0]]\n")
        b.add(GY_DIR + "hub-gy-hidden.md",
              '---\ntitle: "GY Secret Hub"\ntype: hub\n---\n\n[[s1]] [[s-orphan]] [[gy-extra-0]]\n')
        self.rebuild()

        self.assertEqual(snapshot("outsider"), before_outsider)
        self.assertEqual(snapshot("member"), before_member)

    def test_cluster_edges_capped_at_240_sorted_by_descending_weight_and_pruned_on_acl_stale(self):
        from relaybrain.control import Scope
        b = self.broker
        # Create 25 in-scope MOCs in shared where every pair has an edge (25*24/2 = 300 > 240).
        # Higher-weight pairs connect early MOCs via multiple distinct notes.
        mocs = [f"moc-c-{i:02d}" for i in range(25)]
        for idx, stem_name in enumerate(mocs):
            next_targets = " ".join(f"[[{mocs[j]}]]" for j in range(idx + 1, len(mocs)))
            b.add(f"{HUBS}{stem_name}.md", moc_fm(f"Cluster {idx:02d}") + next_targets + "\n")
        # Boost weight specifically on moc-c-23 <-> moc-c-24 via extra shared notes linking both cleanly into cluster.
        b.add(f"{HUBS}moc-c-23.md", moc_fm("Cluster 23") + "[[moc-c-24]] [[boost-a]]\n")
        b.add("knowledge/shared/boost-a.md", fm("Boost A") + "[[moc-c-24]] [[moc-c-23]]\n")
        self.rebuild()
        res = self.call("list", "outsider", group="moc", order="path")
        self.assertEqual(len(res["clusterEdges"]), 240)
        self.assertEqual(res["clusterEdges"][0]["weight"], max(e["weight"] for e in res["clusterEdges"]))
        keys = [(-e["weight"], e["from"], e["to"]) for e in res["clusterEdges"]]
        self.assertEqual(keys, sorted(keys))

        # Mid-read ACL shrink drops GX/PX clusters and any clusterEdges touching them without violating AnswerContract.
        real = self.g.scope
        calls = []

        def shrink(a, tool="authorize"):
            cur = real(a, tool)
            calls.append(tool)
            if len(calls) >= 2:
                return Scope(set(cur) - {self.px, self.gx}, owned=cur.owned)
            return cur

        self.g.scope = shrink
        try:
            stale_res = self.call("list", "member", group="compartment")
        finally:
            self.g.scope = real
        self.assertEqual(stale_res["retrieval"], {"status": "partial", "reasons": ["acl-stale"]})
        kept_ids = {c["clusterId"] for c in stale_res["clusters"]}
        self.assertNotIn("cluster:compartment:" + self.px, kept_ids)
        self.assertNotIn("cluster:compartment:" + self.gx, kept_ids)
        self.assertTrue(all(e["from"] in kept_ids and e["to"] in kept_ids for e in stale_res["clusterEdges"]))


class RbG8ListBurstAndEscapesTests(VaultNotesBase):
    """RB-G8 tests: double-quoted YAML frontmatter escape decoding in list(), concurrent 4-worker confirm() order &
    thread-safe _Budget enforcement, cross-caller private isolation & per-call ACL checks, and >= 10-thread burst."""

    def populate(self):
        b = self.broker
        b.add(
            "knowledge/shared/escaped-emdash.md",
            '---\ntitle: "Alpha \\u2014 Architecture \\U0001F680"\ntype: note\n---\n\nBody alpha\n',
        )
        b.add(
            "knowledge/shared/single-quoted.md",
            "---\ntitle: 'Bravo ''Quoted'' \\u2014 Literal'\ntype: note\n---\n\nBody bravo\n",
        )
        b.add(
            "knowledge/shared/surrogate-safe.md",
            '---\ntitle: "Charlie \\uD800 \\u123Z \\"Clean\\""\ntype: note\n---\n\nBody charlie\n',
        )

    def test_list_decodes_double_quoted_frontmatter_unicode_escapes(self):
        res = self.call("list", "outsider", order="path")
        by_path = {ref_path(n["ref"]): n["title"] for n in res["notes"]}
        self.assertEqual(
            by_path["knowledge/shared/escaped-emdash.md"],
            "Alpha — Architecture 🚀",
        )
        self.assertEqual(
            by_path["knowledge/shared/single-quoted.md"],
            "Bravo 'Quoted' \\u2014 Literal",
        )
        self.assertEqual(
            by_path["knowledge/shared/surrogate-safe.md"],
            'Charlie \\uD800 \\u123Z "Clean"',
        )

    def test_list_concurrent_confirm_preserves_order_budget_and_partial_reasons(self):
        b = self.broker
        b.notes.clear()
        for i in range(20):
            b.add(
                f"knowledge/shared/item-{i:02d}.md",
                fm(f"Title {i:02d}") + f"snippet {i:02d}\n",
            )
        self.rebuild()
        self.driver._note_cache.clear()

        # Inject variable delay so earlier items finish AFTER later items across the 4 worker threads
        active_lock = threading.Lock()
        active_now = [0]
        max_active = [0]
        real_call = b.__call__

        def delayed_transport(method, target, body, timeout):
            if target.startswith("/v0/note?path="):
                with active_lock:
                    active_now[0] += 1
                    if active_now[0] > max_active[0]:
                        max_active[0] = active_now[0]
                try:
                    if "item-00" in target or "item-01" in target:
                        time.sleep(0.03)
                    else:
                        time.sleep(0.004)
                    return real_call(method, target, body, timeout)
                finally:
                    with active_lock:
                        active_now[0] -= 1
            return real_call(method, target, body, timeout)

        self.driver._transport = delayed_transport
        try:
            res = self.call("list", "outsider", order="title")
        finally:
            self.driver._transport = b

        self.assertEqual(res["retrieval"], {"status": "complete", "reasons": []})
        self.assertEqual([n["title"] for n in res["notes"]], [f"Title {i:02d}" for i in range(20)])
        self.assertGreaterEqual(max_active[0], 2, "confirm() must run concurrently across workers")
        self.assertLessEqual(max_active[0], 8, "confirm() worker pool must be bounded to max_workers=8")

        # Verify thread-safe _Budget note & probe bounds and deterministic sorted partial reasons
        budget = vault_notes._Budget(time.monotonic() + 10.0)
        budget.notes = vault_notes.MAX_NOTE_READS - 5  # only 5 note reads remain in budget
        scope_out = self.g.scope({"sub": "sub-outsider", "act": "relayhall-core", "grp": []}, "get")
        f_docs = {"kinds": ["docs"]}
        page = [(f"knowledge/shared/item-{i:02d}.md", self.driver.base_ids["shared"], ("", "")) for i in range(12)]
        confirmed = self.driver.notes._confirm_page(page, scope_out, f_docs, budget)
        self.assertEqual(budget.notes, vault_notes.MAX_NOTE_READS)
        self.assertEqual(sum(1 for x in confirmed if x is not None), 5)
        self.assertEqual(sum(1 for x in confirmed if x is None), 7)
        self.assertEqual(budget.retrieval(True), {"status": "partial", "reasons": ["deadline"]})

        # Verify probe budget bound under concurrency
        for i in range(6):
            b.add(DOCS + f"doc-{i:02d}--0000000{i}.md", fm(f"Doc {i:02d}") + "doc body\n")
        self.rebuild()
        probe_budget = vault_notes._Budget(time.monotonic() + 10.0)
        probe_budget.probes = vault_notes.MAX_PROBES - 2  # only 2 tombstone probes remain
        doc_page = [(DOCS + f"doc-{i:02d}--0000000{i}.md", self.driver.base_ids["sources"], ("", "")) for i in range(6)]
        doc_confirmed = self.driver.notes._confirm_page(doc_page, scope_out, f_docs, probe_budget)
        self.assertEqual(probe_budget.probes, vault_notes.MAX_PROBES)
        self.assertEqual(sum(1 for x in doc_confirmed if x is not None), 2)
        self.assertEqual(probe_budget.retrieval(True), {"status": "partial", "reasons": ["deadline"]})

        # Multiple concurrent partial reasons are sorted deterministically
        b.gone.add("knowledge/shared/item-02.md")
        b.slow.add("knowledge/shared/item-05.md")
        b.fail.add("knowledge/shared/item-08.md")
        try:
            mixed = self.call("list", "outsider", order="title")
        finally:
            b.gone.clear()
            b.slow.clear()
            b.fail.clear()
        self.assertEqual(
            mixed["retrieval"],
            {"status": "partial", "reasons": ["deadline", "ingest-stale", "store-unavailable"]},
        )

    def test_list_cross_caller_private_isolation_and_per_call_acl_checks(self):
        b = self.broker
        b.notes.clear()
        priv_path = OWNER_DIR + "private-alpha.md"
        px_path = "knowledge/projects/px-plan.md"
        cb_moc_path = HUBS + "moc-cb-only.md"
        shared_path = "knowledge/shared/common-note.md"

        b.add(priv_path, fm("Owner Private Secret") + "owner private body\n")
        b.add(px_path, fm("Project X Plan", "relayhall_project: " + PX + "\n") + "px body\n")
        b.add(cb_moc_path, moc_fm("CB Map", "clawboard-project-id: " + PX + "\n") + f"[[{shared_path}]]\n")
        b.add(shared_path, fm("Common Shared") + "shared body\n")
        self.rebuild()

        fake_clock = [2000.0]
        self.driver._note_clock = lambda: fake_clock[0]
        self.driver._note_cache.clear()
        b.calls.clear()

        # 1. Owner (full reader) lists all 4 notes
        owner_res = self.call("list", "owner", order="path")
        owner_paths = self.paths(owner_res["notes"])
        self.assertEqual(owner_paths, sorted([priv_path, px_path, cb_moc_path, shared_path]))
        self.assertNotIn(priv_path, self.driver._note_cache, "PRIVATE_ROOT path must never enter _note_cache")
        self.assertIn(px_path, self.driver._note_cache)
        self.assertIn(cb_moc_path, self.driver._note_cache)
        self.assertIn(shared_path, self.driver._note_cache)

        # 2. Outsider immediately lists within 5.0s TTL: shared_path hits cache (0 broker calls), zero leakage of private/PX/CB
        b.calls.clear()
        fake_clock[0] += 1.0
        outsider_res = self.call("list", "outsider", order="path")
        self.assertEqual(self.paths(outsider_res["notes"]), [shared_path])
        self.assertEqual(self.note_reads(), [], "cached shared note must not re-query broker within TTL")

        # 3. Direct confirm() by outsider on warm-cached PX project note, warm-cached CB MOC, and mismatched expect/filter
        # MUST still run per-call security checks and refuse with ingest-stale!
        scope_outsider = self.g.scope({"sub": "sub-outsider", "act": "relayhall-core", "grp": []}, "get")
        scope_member = self.g.scope({"sub": "sub-member", "act": "relayhall-core", "grp": []}, "get")
        f_docs = {"kinds": ["docs"]}

        b.calls.clear()
        budget1 = vault_notes._Budget(time.monotonic() + 10.0)
        self.assertIsNone(self.driver.notes.confirm(px_path, scope_outsider, f_docs, budget1, expect=self.px))
        self.assertEqual(budget1.reasons, {"ingest-stale"})
        self.assertEqual(self.note_reads(), [], "warm cache used, refused by admits(scope, ...)")

        budget2 = vault_notes._Budget(time.monotonic() + 10.0)
        self.assertIsNone(self.driver.notes.confirm(cb_moc_path, scope_member, f_docs, budget2, expect=self.driver.base_ids["shared"]))
        self.assertEqual(budget2.reasons, {"ingest-stale"})
        self.assertEqual(self.note_reads(), [], "warm cache used, refused by clawboard-project-id full_reader check")

        budget3 = vault_notes._Budget(time.monotonic() + 10.0)
        self.assertIsNone(self.driver.notes.confirm(shared_path, scope_outsider, {"kinds": ["docs"], "categories": ["kf:source"]}, budget3, expect=self.driver.base_ids["shared"]))
        self.assertEqual(budget3.reasons, {"ingest-stale"})

        budget4 = vault_notes._Budget(time.monotonic() + 10.0)
        self.assertIsNone(self.driver.notes.confirm(shared_path, scope_outsider, f_docs, budget4, expect=self.px))
        self.assertEqual(budget4.reasons, {"ingest-stale"})

    def test_list_concurrent_burst_12_threads_no_timeouts_or_leakage(self):
        b = self.broker
        b.notes.clear()
        for i in range(18):
            b.add(
                f"knowledge/shared/burst-{i:02d}.md",
                f'---\ntitle: "Burst Note \\u2014 {i:02d}"\ntype: note\n---\n\nShared burst body {i:02d}\n',
            )
        b.add(OWNER_DIR + "owner-only.md", fm("Owner Burst Secret") + "private burst\n")
        b.add("knowledge/projects/px-burst.md", fm("PX Burst Note", "relayhall_project: " + PX + "\n") + "px burst\n")
        self.rebuild()
        self.driver._note_cache.clear()
        b.calls.clear()

        real_call = b.__call__

        def simulated_latency_transport(method, target, body, timeout):
            if target.startswith("/v0/note?path="):
                time.sleep(0.015)
            return real_call(method, target, body, timeout)

        self.driver._transport = simulated_latency_transport
        barrier = threading.Barrier(12)
        viewers = ["outsider", "member", "owner"] * 4
        results = [None] * 12
        errors = []

        def worker(idx, who):
            try:
                assertion = self.assertion(who)
                payload = {"protocol_version": 2, "assertion": assertion, "filter": {"version": 2, "kinds": ["docs"]}, "order": "path"}
                barrier.wait(timeout=5.0)
                status, ans = notes_door.handle(self.s, self.driver, "list", payload)
                results[idx] = (who, status, ans)
            except Exception as exc:
                errors.append((idx, who, exc))

        t0 = time.monotonic()
        try:
            threads = [threading.Thread(target=worker, args=(i, viewers[i])) for i in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
        finally:
            self.driver._transport = b
        elapsed = time.monotonic() - t0

        self.assertEqual(errors, [])
        self.assertLess(elapsed, 4.0, f"12-thread concurrent /notes/list burst took too long: {elapsed:.2f}s")
        for idx, (who, status, ans) in enumerate(results):
            self.assertEqual(status, 200, f"thread {idx} ({who}) failed: {ans}")
            self.assertEqual(ans["status"], "list")
            self.assertEqual(ans["retrieval"], {"status": "complete", "reasons": []})
            paths = self.paths(ans["notes"])
            titles = [n["title"] for n in ans["notes"]]
            self.assertIn("Burst Note — 00", titles)
            if who == "outsider":
                self.assertNotIn(OWNER_DIR + "owner-only.md", paths)
                self.assertNotIn("knowledge/projects/px-burst.md", paths)
                self.assertEqual(len(paths), 18)
            elif who == "member":
                self.assertNotIn(OWNER_DIR + "owner-only.md", paths)
                self.assertIn("knowledge/projects/px-burst.md", paths)
                self.assertEqual(len(paths), 19)
            elif who == "owner":
                self.assertIn(OWNER_DIR + "owner-only.md", paths)
                self.assertIn("knowledge/projects/px-burst.md", paths)
                self.assertEqual(len(paths), 20)
        self.assertNotIn(OWNER_DIR + "owner-only.md", self.driver._note_cache)




class _SourceProjectBroker(Broker):
    """Test double matching KF-P6 linkgraph fields plus /v0/search."""

    def __init__(self, mapped_projects=()):
        super().__init__()
        self.mapped_projects = {p.lower() for p in mapped_projects}
        self.search_bodies = []

    def graph(self):
        data = super().graph()
        if not self.k1:
            return data
        for node in data["nodes"]:
            p = node["path"]
            raw = self.notes[p]
            meta = parse_fm(raw)
            moc = p.rsplit("/", 1)[-1].startswith("moc-")
            retired = self.retired(raw)
            if retired:
                node["relayhall_project"] = None
                node["clawboard_project"] = None
                continue
            if moc:
                node["relayhall_project"] = (meta.get("relayhall-project-id") or meta.get("relayhall_project")) or None
                node["clawboard_project"] = meta.get("clawboard-project-id") or None
                continue
            node["clawboard_project"] = None
            if p.startswith("knowledge/sources/clawboard/"):
                rh = meta.get("relayhall-project-id") or meta.get("relayhall_project")
                if rh:
                    node["relayhall_project"] = rh
                else:
                    cb = meta.get("clawboard-project-id") or meta.get("clawboard_project")
                    node["relayhall_project"] = cb if (cb and cb.lower() in self.mapped_projects) else None
            else:
                node["relayhall_project"] = (meta.get("relayhall-project-id") or meta.get("relayhall_project")) or None
        return data

    def __call__(self, method, target, body, timeout):
        if method == "POST" and target == "/v0/search":
            self.calls.append(("search", body["query"]))
            self.search_bodies.append(dict(body))
            results = [
                {"path": p, "score": 0.5, "scope": "x"}
                for p in self.notes
                if not p.endswith("--tombstone.md") and not self.retired(self.notes[p])
            ]
            return 200, {"results": results[:body["limit"]]}
        return super().__call__(method, target, body, timeout)


class RbP6SourceProjectsTests(unittest.TestCase):
    """RB-P6: project mapping and category/stats parity for knowledge/sources/ notes."""

    UNREGISTERED = "99999999-8888-4777-8666-555555555555"
    CB_SOURCE_ROOT = "knowledge/sources/clawboard/"
    RH_SOURCE_ROOT = "knowledge/sources/relayhall/"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.c = Control(root / "control.db")
        self.key, self.secret = Ed25519PrivateKey.generate(), "test-channel-secret"
        for name, account in SUBS.items():
            self.c.bind("sub-" + name, account, "fixture")
        self.personal = {
            OWNER: self.c.ensure("synthetic", "personal", OWNER, "Owner", "fixture", owner=OWNER)["id"],
            OTHER: self.c.ensure("synthetic", "personal", OTHER, "Other", "fixture", owner=OTHER)["id"],
        }
        self.px = self.c.ensure(
            "synthetic", "project", PX, PX_NAME, "fixture",
            grants=[("user", OWNER, "read", "project"), ("user", MEMBER, "read", "project")],
        )["id"]
        self.py = self.c.ensure(
            "synthetic", "project", PY, "Project Y", "fixture",
            grants=[("user", OWNER, "read", "project"), ("user", AGENT, "read", "project")],
        )["id"]
        self.pz_id = "aabbccdd-2222-4333-8444-555555555555"
        self.pz = self.c.ensure(
            "synthetic", "project", self.pz_id, "Project Zeta", "fixture",
            grants=[("user", OWNER, "read", "project"), ("user", MEMBER, "read", "project")],
        )["id"]
        self.gx = "88888888-9999-4aaa-8bbb-cccccccccccc"
        self.gy = "99999999-aaaa-4bbb-8ccc-dddddddddddd"
        with self.c.connect() as conn:
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')", (self.gx, "synthetic", "group", GX, GX_NAME))
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')", (self.gy, "synthetic", "group", GY, GY_NAME))
            for subj in (OWNER, MEMBER):
                conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gx, subj))
            conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gy, AGENT))

        self.broker = _SourceProjectBroker(mapped_projects=(PX, PY))
        self.driver = KnowledgeFabricDriver.from_config(
            self.c,
            "synthetic",
            {"broker_url": "http://broker.invalid:8940", "credential_file": "/nonexistent/kf-credential",
             "identity_map": MAP, "notes": True},
            transport=self.broker,
        )
        self.fixed_now = float(int(time.time()))
        self.driver.index_keeper._clock = lambda: self.fixed_now
        self.g = Guardian(self.c, {"test": self.key.public_key()}, "synthetic-core", "synthetic-source", self.secret)
        self.s = Service(self.g, root / "cas", [self.driver], ["relaybrain:note", *CATEGORIES])
        self.client = TestClient(application(self.s))

    def tearDown(self):
        self.driver.close()
        self.tmp.cleanup()

    def rebuild(self):
        self.driver._note_cache.clear()
        self.assertTrue(self.driver.index_keeper.refresh_once())

    def assertion(self, who, adm=False):
        now = int(time.time())
        claims = {
            "iss": "synthetic-core", "aud": "synthetic-source", "act": "relayhall-core",
            "sub": "sub-" + who, "grp": [], "iat": now, "nbf": now - 10, "exp": now + 30,
            "jti": f"{who}-{now}-{time.monotonic_ns()}",
        }
        if adm:
            claims["adm"] = True
        return jwt.encode(claims, self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"})

    def scope_of(self, who):
        return self.g.scope(self.g.verify(self.assertion(who)), "get")

    def search(self, who, q="needle", categories=None, status=200):
        f = {"version": 2, "kinds": ["docs"]}
        if categories is not None:
            f["categories"] = categories
        resp = self.client.post(
            "/knowledge/search",
            json={"protocol_version": 2, "q": q, "limit": 25, "budget_ms": 8000,
                  "assertion": self.assertion(who), "filter": f},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(resp.status_code, status, resp.text)
        data = resp.json()
        if status == 200:
            self.assertEqual(data["retrieval"], {"status": "complete", "reasons": []}, data)
        return data

    def get(self, path, who, compartment, categories=None, status=200):
        f = {"version": 2, "kinds": ["docs"]}
        if categories is not None:
            f["categories"] = categories
        resp = self.client.post(
            "/knowledge/get",
            json={"protocol_version": 2, "ref": note_ref(path), "compartment_id": compartment,
                  "limitBytes": 262144, "assertion": self.assertion(who), "filter": f},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(resp.status_code, status, resp.text)
        return resp.json()

    def notes_call(self, op, who, categories=None, status=200, **extra):
        f = {"version": 2, "kinds": ["docs"]}
        if categories is not None:
            f["categories"] = categories
        resp = self.client.post(
            "/knowledge/notes/" + op,
            json={"protocol_version": 2, "assertion": self.assertion(who), "filter": f, **extra},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(resp.status_code, status, resp.text)
        return resp.json()

    def stats_own(self, who, categories=None, status=200):
        f = {"version": 2, "kinds": ["docs"]}
        if categories is not None:
            f["categories"] = categories
        resp = self.client.post(
            "/knowledge/stats",
            json={"protocol_version": 2, "audience": "own", "assertion": self.assertion(who), "filter": f},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(resp.status_code, status, resp.text)
        return resp.json()

    def test_mapped_relayhall_reports_and_documents_route_to_project_and_enforce_acl(self):
        rep_hyphen = self.RH_SOURCE_ROOT + "rep-hyphen.md"
        rep_under = self.RH_SOURCE_ROOT + "rep-under.md"
        doc_px = DOCS + "px-report--11223344.md"
        hub_px = self.RH_SOURCE_ROOT + "hub-px-source.md"
        rep_py = self.RH_SOURCE_ROOT + "rep-py.md"

        b = self.broker
        b.add(rep_hyphen, fm("RH Hyphen Report", f"relayhall-project-id: {PX}\n") + "needle rh hyphen\n")
        b.add(rep_under, fm("RH Under Report", f"relayhall_project: {PX}\n") + "needle rh under\n")
        b.add(doc_px, fm("PX Document", f"relayhall_project: {PX}\n") + "needle px doc\n")
        b.add(hub_px, '---\ntitle: "PX Source Hub"\ntype: hub\nrelayhall_project: ' + PX + "\n---\n\nneedle hub\n")
        b.add(rep_py, fm("PY Secret Report", f"relayhall-project-id: {PY}\n") + "needle py secret\n")
        self.rebuild()

        for path in (rep_hyphen, rep_under, doc_px, hub_px):
            self.assertEqual(
                self.driver._compartment(path, None, parse_fm(b.notes[path])),
                (self.px, PX_NAME, False, PROJECTS_CATEGORY),
            )

        mem_rows = {ref_path(r["ref"]): r for r in self.search("member")["results"]}
        self.assertEqual(set(mem_rows), {rep_hyphen, rep_under, doc_px})
        for path in (rep_hyphen, rep_under, doc_px):
            self.assertEqual(mem_rows[path]["category"], "kf:project")
            self.assertEqual(mem_rows[path]["compartment"]["id"], self.px)

        self.assertEqual(self.search("outsider")["results"], [])
        self.assertEqual({ref_path(r["ref"]) for r in self.search("agent")["results"]}, {rep_py})
        self.assertEqual({ref_path(r["ref"]) for r in self.search("member", categories=["kf:project"])["results"]},
                         {rep_hyphen, rep_under, doc_px})
        self.assertEqual(self.search("member", categories=["kf:source"])["results"], [])

        sources_cid = self.driver.base_ids["sources"]
        self.assertEqual(self.get(rep_hyphen, "member", self.px)["status"], "content")
        self.assertEqual(self.get(rep_hyphen, "member", self.px, categories=["kf:project"])["status"], "content")
        self.assertEqual(self.get(rep_hyphen, "member", self.px, categories=["kf:source"])["status"], "refused")
        self.assertEqual(self.get(rep_hyphen, "member", sources_cid)["status"], "refused")
        self.assertEqual(self.get(rep_hyphen, "outsider", self.px)["status"], "refused")
        self.assertEqual(self.get(rep_py, "member", self.py)["status"], "refused")

        # Retracted document under knowledge/sources/documents/ still fails confirm() even with project mapping
        b.add(DOCS + "px-report--11223344--tombstone.md", fm("PX Retracted") + "gone\n")
        budget = vault_notes._Budget(time.monotonic() + 10.0)
        self.assertIsNone(self.driver.notes.confirm(doc_px, self.scope_of("member"), {"kinds": ["docs"]}, budget, expect=self.px))
        self.assertEqual(budget.reasons, {"ingest-stale"})

    def test_mapped_and_unmapped_clawboard_notes_and_precedence(self):
        cb_hyphen = self.CB_SOURCE_ROOT + "px/cb-hyphen.md"
        cb_under = self.CB_SOURCE_ROOT + "px/cb-under.md"
        cb_py = self.CB_SOURCE_ROOT + "py/cb-py.md"
        cb_rh_override = self.CB_SOURCE_ROOT + "both/cb-rh-override.md"
        cb_bad_rh = self.CB_SOURCE_ROOT + "bad/cb-bad-rh.md"
        cb_slug = self.CB_SOURCE_ROOT + "legacy/cb-slug.md"
        cb_unmapped_uuid = self.CB_SOURCE_ROOT + "legacy/cb-unmapped-uuid.md"
        cb_plain = self.CB_SOURCE_ROOT + "legacy/cb-plain.md"
        non_cb_with_cb_key = self.RH_SOURCE_ROOT + "only-cb-key.md"

        b = self.broker
        b.add(cb_hyphen, fm("CB Hyphen", f"clawboard-project-id: {PX}\n") + "needle cb hyphen\n")
        b.add(cb_under, fm("CB Under", f"clawboard_project: {PX}\n") + "needle cb under\n")
        b.add(cb_py, fm("CB PY", f"clawboard-project-id: {PY}\n") + "needle cb py\n")
        b.add(cb_rh_override, fm("CB Override", f"relayhall-project-id: {PX}\nclawboard-project-id: {PY}\n") + "needle override\n")
        b.add(cb_bad_rh, fm("CB Bad RH", f"relayhall-project-id: {self.UNREGISTERED}\nclawboard-project-id: {PX}\n") + "needle bad rh\n")
        b.add(cb_slug, fm("CB Slug", 'clawboard-project-id: "cb-legacy-7"\n') + "needle legacy slug\n")
        b.add(cb_unmapped_uuid, fm("CB Unmapped UUID", f"clawboard-project-id: {self.UNREGISTERED}\n") + "needle unmapped uuid\n")
        b.add(cb_plain, fm("CB Plain") + "needle plain cb\n")
        b.add(non_cb_with_cb_key, fm("Non-CB Source", f"clawboard-project-id: {PX}\n") + "needle non-cb\n")
        self.rebuild()

        sources_cid = self.driver.base_ids["sources"]
        sources_comp = (sources_cid, BASE_LABELS["sources"], False, SOURCES_CATEGORY)
        px_comp = (self.px, PX_NAME, False, PROJECTS_CATEGORY)

        self.assertEqual(self.driver._compartment(cb_hyphen, None, parse_fm(b.notes[cb_hyphen])), px_comp)
        self.assertEqual(self.driver._compartment(cb_under, None, parse_fm(b.notes[cb_under])), px_comp)
        self.assertEqual(self.driver._compartment(cb_rh_override, None, parse_fm(b.notes[cb_rh_override])), px_comp)
        with self.assertRaises(Denied):
            self.driver._compartment(cb_bad_rh, None, parse_fm(b.notes[cb_bad_rh]))
        for unmapped in (cb_slug, cb_unmapped_uuid, cb_plain, non_cb_with_cb_key):
            self.assertEqual(self.driver._compartment(unmapped, None, parse_fm(b.notes[unmapped])), sources_comp)

        mem_rows = {ref_path(r["ref"]): r for r in self.search("member")["results"]}
        self.assertEqual(
            set(mem_rows),
            {cb_hyphen, cb_under, cb_rh_override, cb_slug, cb_unmapped_uuid, cb_plain, non_cb_with_cb_key},
        )
        for p in (cb_hyphen, cb_under, cb_rh_override):
            self.assertEqual(mem_rows[p]["category"], "kf:project")
            self.assertEqual(mem_rows[p]["compartment"]["id"], self.px)
        for p in (cb_slug, cb_unmapped_uuid, cb_plain, non_cb_with_cb_key):
            self.assertEqual(mem_rows[p]["category"], "kf:source")
            self.assertEqual(mem_rows[p]["compartment"]["id"], sources_cid)

        self.assertEqual(
            {ref_path(r["ref"]) for r in self.search("outsider")["results"]},
            {cb_slug, cb_unmapped_uuid, cb_plain, non_cb_with_cb_key},
        )
        self.assertEqual(
            {ref_path(r["ref"]) for r in self.search("member", categories=["kf:project"])["results"]},
            {cb_hyphen, cb_under, cb_rh_override},
        )
        self.assertEqual(
            {ref_path(r["ref"]) for r in self.search("member", categories=["kf:source"])["results"]},
            {cb_slug, cb_unmapped_uuid, cb_plain, non_cb_with_cb_key},
        )
        self.assertEqual(self.get(cb_bad_rh, "owner", sources_cid)["status"], "refused")
        self.assertEqual(self.get(cb_bad_rh, "owner", self.px)["status"], "refused")
        self.assertEqual(self.get(cb_hyphen, "member", self.px)["status"], "content")
        self.assertEqual(self.get(cb_hyphen, "outsider", self.px)["status"], "refused")
        self.assertEqual(self.get(cb_slug, "outsider", sources_cid)["status"], "content")

    def test_tombstoned_unregistered_and_malformed_projects_fail_closed(self):
        unreg_src = self.RH_SOURCE_ROOT + "unreg.md"
        malformed_src = self.RH_SOURCE_ROOT + "malformed.md"
        upper_src = self.RH_SOURCE_ROOT + "upper.md"
        active_px_src = self.RH_SOURCE_ROOT + "active-px.md"
        cb_px_src = self.CB_SOURCE_ROOT + "px/cb-px.md"

        b = self.broker
        b.add(unreg_src, fm("Unreg", f"relayhall-project-id: {self.UNREGISTERED}\n") + "needle unreg\n")
        b.add(malformed_src, fm("Malformed", 'relayhall-project-id: "not-a-uuid"\n') + "needle bad\n")
        b.add(upper_src, fm("Upper", f"relayhall-project-id: {self.pz_id.upper()}\n") + "needle upper\n")
        b.add(active_px_src, fm("Active PX", f"relayhall-project-id: {PX}\n") + "needle px\n")
        b.add(cb_px_src, fm("CB PX", f"clawboard-project-id: {PX}\n") + "needle cb px\n")
        self.rebuild()

        index = self.driver.index_keeper.current()
        scope_own = self.scope_of("owner")
        f_all = {"kinds": ["docs"]}
        for bad_path in (unreg_src, malformed_src, upper_src):
            with self.assertRaises(Denied):
                self.driver._compartment(bad_path, None, parse_fm(b.notes[bad_path]))
            self.assertEqual(self.get(bad_path, "owner", self.driver.base_ids["sources"])["status"], "refused")
            self.assertIsNone(self.driver.notes.index_compartment(index.nodes[bad_path], scope_own, True, f_all))

        self.assertEqual(
            {ref_path(r["ref"]) for r in self.search("owner")["results"]},
            {active_px_src, cb_px_src},
        )

        # Tombstone / deactivate PX compartment: RelayHall report MUST fail closed; CB falls back when unmapped
        self.c.deactivate(self.px, "operator")
        scope_own_after = self.scope_of("owner")
        with self.assertRaises(Denied):
            self.driver._compartment(active_px_src, None, parse_fm(b.notes[active_px_src]))
        self.assertEqual(self.get(active_px_src, "owner", self.px)["status"], "refused")
        self.assertEqual(self.get(active_px_src, "owner", self.driver.base_ids["sources"])["status"], "refused")
        self.assertIsNone(self.driver.notes.index_compartment(index.nodes[active_px_src], scope_own_after, True, f_all))
        self.assertIsNone(self.driver.notes.index_compartment(index.nodes[cb_px_src], scope_own_after, True, f_all))
        self.assertEqual(
            self.driver._compartment(cb_px_src, None, parse_fm(b.notes[cb_px_src])),
            (self.driver.base_ids["sources"], BASE_LABELS["sources"], False, SOURCES_CATEGORY),
        )

    def test_moc_behavior_intact_across_shared_and_sources(self):
        moc_shared = HUBS + "moc-px.md"
        moc_src = self.RH_SOURCE_ROOT + "moc-src-px.md"
        moc_src_missing = self.RH_SOURCE_ROOT + "moc-src-missing.md"
        moc_cb = self.CB_SOURCE_ROOT + "moc-cb-px.md"
        shared_anchor = "knowledge/shared/anchor.md"

        b = self.broker
        b.add(shared_anchor, fm("Shared Anchor") + "anchor\n")
        b.add(moc_shared, moc_fm("PX Shared MOC", f"relayhall-project-id: {PX}\n") + "[[anchor]]\n")
        b.add(moc_src, moc_fm("PX Source MOC", f"relayhall-project-id: {PX}\n") + "[[anchor]]\n")
        b.add(moc_src_missing, moc_fm("Missing Source MOC", f"relayhall-project-id: {self.UNREGISTERED}\n") + "[[anchor]]\n")
        b.add(moc_cb, moc_fm("CB Source MOC", f"clawboard-project-id: {PX}\n") + "[[anchor]]\n")
        self.rebuild()

        index = self.driver.index_keeper.current()
        vn = self.driver.notes
        self.assertEqual(vn.node_category(index.nodes[moc_shared]), "kf:shared")
        self.assertEqual(vn.node_category(index.nodes[moc_src]), "kf:source")
        self.assertEqual(vn.node_category(index.nodes[moc_cb]), "kf:source")

        self.assertEqual(
            self.driver._compartment(moc_shared, None, parse_fm(b.notes[moc_shared])),
            (self.px, PX_NAME, False, "kf:shared"),
        )
        self.assertEqual(
            self.driver._compartment(moc_src, None, parse_fm(b.notes[moc_src])),
            (self.px, PX_NAME, False, "kf:source"),
        )
        with self.assertRaises(Denied):
            self.driver._compartment(moc_src_missing, None, parse_fm(b.notes[moc_src_missing]))

        scope_mem = self.scope_of("member")
        scope_own = self.scope_of("owner")
        f_all = {"kinds": ["docs"]}
        self.assertEqual(vn.index_compartment(index.nodes[moc_shared], scope_mem, False, f_all), self.px)
        self.assertEqual(vn.index_compartment(index.nodes[moc_src], scope_mem, False, f_all), self.px)
        self.assertIsNone(vn.index_compartment(index.nodes[moc_src_missing], scope_own, True, f_all))
        self.assertIsNone(vn.index_compartment(index.nodes[moc_cb], scope_mem, False, f_all))
        self.assertEqual(vn.index_compartment(index.nodes[moc_cb], scope_own, True, f_all), self.driver.base_ids["sources"])

        # Pre-K1 index falls back to self.category(node.path)
        self.broker.k1 = False
        try:
            self.rebuild()
            k0_index = self.driver.index_keeper.current()
            for p in (moc_src, shared_anchor):
                self.assertIsNone(k0_index.nodes[p].tombstoned)
                self.assertEqual(vn.node_category(k0_index.nodes[p]), vn.category(p))
        finally:
            self.broker.k1 = True

    def test_prefixes_include_sources_only_when_project_in_scope_and_category_allows(self):
        scope_out = self.scope_of("outsider")
        scope_mem = self.scope_of("member")

        p_out_proj = self.driver._prefixes(scope_out, {"kinds": ["docs"], "categories": ["kf:project"]})
        self.assertEqual(p_out_proj, ("knowledge/projects/",))

        p_mem_proj = self.driver._prefixes(scope_mem, {"kinds": ["docs"], "categories": ["kf:project"]})
        self.assertEqual(p_mem_proj, ("knowledge/projects/", "knowledge/sources/"))

        p_mem_all = self.driver._prefixes(scope_mem, {"kinds": ["docs"]})
        self.assertEqual(p_mem_all.count("knowledge/sources/"), 1)

        p_mem_src = self.driver._prefixes(scope_mem, {"kinds": ["docs"], "categories": ["kf:source"]})
        self.assertEqual(p_mem_src, ("knowledge/sources/",))

        self.c.deactivate(self.driver.base_ids["sources"], "operator")
        scope_out_no_src = self.scope_of("outsider")
        scope_mem_no_src = self.scope_of("member")
        self.assertNotIn("knowledge/sources/", self.driver._prefixes(scope_out_no_src, {"kinds": ["docs"]}))
        self.assertIn("knowledge/sources/", self.driver._prefixes(scope_mem_no_src, {"kinds": ["docs"]}))
        self.assertIn(
            "knowledge/sources/",
            self.driver._prefixes(scope_mem_no_src, {"kinds": ["docs"], "categories": ["kf:project"]}),
        )

    def test_confirm_and_all_vault_notes_endpoints_agree_with_zero_ingest_stale(self):
        rep_px = self.RH_SOURCE_ROOT + "rep-px.md"
        cb_px = self.CB_SOURCE_ROOT + "px/cb-px.md"
        doc_px = DOCS + "px-doc--aabbccdd.md"
        cb_unmapped = self.CB_SOURCE_ROOT + "legacy/cb-unmapped.md"
        moc_src = self.RH_SOURCE_ROOT + "moc-src-px.md"
        px_note = "knowledge/projects/px/px-main.md"
        shared_note = "knowledge/shared/shared-main.md"

        b = self.broker
        b.add(shared_note, fm("Shared Main") + "[[rep-px]] [[cb-unmapped]]\n")
        b.add(px_note, fm("PX Main", f"relayhall_project: {PX}\n") + "[[rep-px]] [[cb-px]] [[px-doc--aabbccdd]]\n")
        b.add(rep_px, fm("Rep PX", f"relayhall-project-id: {PX}\n") + "[[px-main]] [[cb-px]] [[shared-main]]\n")
        b.add(cb_px, fm("CB PX", f"clawboard-project-id: {PX}\n") + "[[rep-px]] [[px-main]]\n")
        b.add(doc_px, fm("Doc PX", f"relayhall-project-id: {PX}\n") + "[[rep-px]]\n")
        b.add(cb_unmapped, fm("CB Legacy") + "[[shared-main]]\n")
        b.add(moc_src, moc_fm("Source PX Map", f"relayhall-project-id: {PX}\n") + "[[rep-px]] [[cb-px]]\n")
        self.rebuild()

        vn = self.driver.notes
        index = self.driver.index_keeper.current()
        scope_mem = self.scope_of("member")
        sources_cid = self.driver.base_ids["sources"]

        checks = [
            (rep_px, self.px, "kf:project"),
            (cb_px, self.px, "kf:project"),
            (doc_px, self.px, "kf:project"),
            (cb_unmapped, sources_cid, "kf:source"),
            (moc_src, self.px, "kf:source"),
        ]
        for path, exp_cid, exp_cat in checks:
            for flt in ({"kinds": ["docs"]}, {"kinds": ["docs"], "categories": [exp_cat]}):
                with self.subTest(path=path, flt=flt):
                    idx_cid = vn.index_compartment(index.nodes[path], scope_mem, False, flt)
                    self.assertEqual(idx_cid, exp_cid)
                    self.assertEqual(vn.node_category(index.nodes[path]), exp_cat)
                    budget = vault_notes._Budget(time.monotonic() + 10.0)
                    got = vn.confirm(path, scope_mem, flt, budget, expect=idx_cid)
                    self.assertIsNotNone(got)
                    self.assertEqual(got["compartment"], exp_cid)
                    self.assertEqual(got["category"], exp_cat)
                    self.assertEqual(budget.reasons, set())

        lst_proj = self.notes_call("list", "member", categories=["kf:project"], order="path")
        self.assertEqual(lst_proj["retrieval"], {"status": "complete", "reasons": []})
        self.assertEqual([ref_path(n["ref"]) for n in lst_proj["notes"]], sorted([px_note, rep_px, cb_px, doc_px]))

        lst_src = self.notes_call("list", "member", categories=["kf:source"], order="path")
        self.assertEqual(lst_src["retrieval"], {"status": "complete", "reasons": []})
        self.assertEqual([ref_path(n["ref"]) for n in lst_src["notes"]], sorted([cb_unmapped, moc_src]))

        links_res = self.notes_call("links", "member", ref=note_ref(px_note), compartment_id=self.px)
        self.assertEqual(links_res["retrieval"], {"status": "complete", "reasons": []})
        self.assertEqual([ref_path(n["ref"]) for n in links_res["links"]], [rep_px, cb_px, doc_px])

        bl_res = self.notes_call("backlinks", "member", ref=note_ref(rep_px), compartment_id=self.px)
        self.assertEqual(bl_res["retrieval"], {"status": "complete", "reasons": []})
        self.assertEqual({ref_path(n["ref"]) for n in bl_res["backlinks"]}, {px_note, cb_px, doc_px, moc_src, shared_note})

        nb_res = self.notes_call("neighbourhood", "member", ref=note_ref(rep_px), compartment_id=self.px, depth=1)
        self.assertEqual(nb_res["retrieval"], {"status": "complete", "reasons": []})

        edges_res = self.notes_call("edges", "member", refs=[note_ref(px_note), note_ref(rep_px), note_ref(cb_px)])
        self.assertEqual(edges_res["retrieval"], {"status": "complete", "reasons": []})
        self.assertGreaterEqual(len(edges_res["edges"]), 3)

    def test_group_category_group_compartment_and_own_bytier_parity_and_concealment(self):
        b = self.broker
        b.add("knowledge/shared/s-open.md", fm("Shared Open") + "[[px-doc--12345678]] [[cb-unmapped]]\n")
        b.add("knowledge/public/p-open.md", fm("Public Open") + "[[s-open]]\n")
        b.add(GROUP_DIR + "g-open.md", fm("Group X") + "[[s-open]]\n")
        b.add(OWNER_DIR + "own-priv.md", fm("Owner Private") + "priv\n")
        b.add(OTHER_DIR + "other-priv.md", fm("Other Private") + "other priv\n")
        b.add("knowledge/projects/px/px-one.md", fm("PX One", f"relayhall_project: {PX}\n") + "[[rep-px-1]]\n")
        b.add(self.RH_SOURCE_ROOT + "rep-px-1.md", fm("Rep PX 1", f"relayhall-project-id: {PX}\n") + "[[cb-px-1]]\n")
        b.add(DOCS + "px-doc--12345678.md", fm("PX Doc", f"relayhall_project: {PX}\n") + "[[px-one]]\n")
        b.add(self.CB_SOURCE_ROOT + "px/cb-px-1.md", fm("CB PX 1", f"clawboard-project-id: {PX}\n") + "[[px-one]]\n")
        b.add(self.CB_SOURCE_ROOT + "legacy/cb-unmapped.md", fm("CB Unmapped", 'clawboard-project-id: "legacy-0"\n') + "[[s-open]]\n")
        b.add(DOCS + "open-doc--87654321.md", fm("Open Doc") + "[[s-open]]\n")
        b.add(self.RH_SOURCE_ROOT + "rep-py-hid.md", fm("Rep PY", f"relayhall-project-id: {PY}\n") + "[[s-open]]\n")
        b.add(self.CB_SOURCE_ROOT + "py/cb-py-hid.md", fm("CB PY", f"clawboard-project-id: {PY}\n") + "[[s-open]]\n")
        b.add(DOCS + "py-doc--deadbeef.md", fm("PY Doc", f"relayhall_project: {PY}\n") + "[[s-open]]\n")
        self.rebuild()

        tier_to_cat = {
            "shared": "kf:shared",
            "public": "kf:public",
            "groups": "kf:group",
            "projects": "kf:project",
            "personal": "kf:private",
            "sources": "kf:source",
        }
        expected_by_who = {
            "outsider": {"shared": 1, "public": 1, "groups": 0, "projects": 0, "personal": 0, "sources": 2},
            "member": {"shared": 1, "public": 1, "groups": 1, "projects": 4, "personal": 0, "sources": 2},
            "agent": {"shared": 1, "public": 1, "groups": 0, "projects": 3, "personal": 0, "sources": 2},
            "owner": {"shared": 1, "public": 1, "groups": 1, "projects": 7, "personal": 1, "sources": 2},
        }
        sources_cid = self.driver.base_ids["sources"]

        for who, expected_tiers in expected_by_who.items():
            with self.subTest(who=who):
                cat_res = self.notes_call("list", who, group="category")
                comp_res = self.notes_call("list", who, group="compartment")
                own_res = self.stats_own(who)

                self.assertTrue(own_res["indexComplete"])
                self.assertEqual(own_res["readable"]["byTier"], expected_tiers)
                self.assertEqual(own_res["readable"]["notes"], sum(expected_tiers.values()))

                by_cat = {c["category"]: c for c in cat_res["clusters"]}
                for tier, cat in tier_to_cat.items():
                    if expected_tiers[tier] == 0:
                        self.assertNotIn(cat, by_cat)
                    else:
                        self.assertEqual(by_cat[cat]["noteCount"], expected_tiers[tier])

                by_comp = {c["compartment"]: c for c in comp_res["clusters"]}
                self.assertEqual(by_comp[sources_cid]["noteCount"], expected_tiers["sources"])
                self.assertEqual(by_comp[sources_cid]["documentCount"], 1)
                self.assertEqual(by_comp[sources_cid]["category"], "kf:source")

                if who in ("member", "owner"):
                    self.assertEqual(by_comp[self.px]["noteCount"], 4)
                    self.assertEqual(by_comp[self.px]["documentCount"], 1)
                    self.assertEqual(by_comp[self.px]["category"], "kf:project")
                else:
                    self.assertNotIn(self.px, by_comp)

                if who in ("agent", "owner"):
                    self.assertEqual(by_comp[self.py]["noteCount"], 3)
                    self.assertEqual(by_comp[self.py]["documentCount"], 1)
                    self.assertEqual(by_comp[self.py]["category"], "kf:project")
                else:
                    self.assertNotIn(self.py, by_comp)

                cat_proj = self.notes_call("list", who, group="category", categories=["kf:project"])
                own_proj = self.stats_own(who, categories=["kf:project"])
                self.assertEqual(own_proj["readable"]["notes"], expected_tiers["projects"])
                self.assertEqual(own_proj["readable"]["byTier"]["projects"], expected_tiers["projects"])
                self.assertEqual(own_proj["readable"]["byTier"]["sources"], 0)
                if expected_tiers["projects"] == 0:
                    self.assertEqual(cat_proj["clusters"], [])
                else:
                    self.assertEqual(len(cat_proj["clusters"]), 1)
                    self.assertEqual(cat_proj["clusters"][0]["noteCount"], expected_tiers["projects"])

        snap_before = {
            who: (
                json.dumps(self.notes_call("list", who, group="category"), sort_keys=True),
                json.dumps(self.notes_call("list", who, group="compartment"), sort_keys=True),
                json.dumps(self.stats_own(who), sort_keys=True),
            )
            for who in ("outsider", "member")
        }
        for i in range(5):
            b.add(self.RH_SOURCE_ROOT + f"py-extra-{i}.md", fm(f"PY Extra {i}", f"relayhall-project-id: {PY}\n") + "[[s-open]]\n")
            b.add(self.CB_SOURCE_ROOT + f"py/cb-extra-{i}.md", fm(f"CB PY Extra {i}", f"clawboard-project-id: {PY}\n") + "[[s-open]]\n")
        self.rebuild()
        for who in ("outsider", "member"):
            self.assertEqual(
                (
                    json.dumps(self.notes_call("list", who, group="category"), sort_keys=True),
                    json.dumps(self.notes_call("list", who, group="compartment"), sort_keys=True),
                    json.dumps(self.stats_own(who), sort_keys=True),
                ),
                snap_before[who],
            )



    def test_lookup_snapshot_scales_to_1000_project_mapped_nodes_in_o1_connects_and_fast(self):
        # Re-entrancy, exception safety, and zero leakage outside lookup_snapshot().
        connects = 0
        orig_connect = self.c.connect

        def counting_connect(*args, **kwargs):
            nonlocal connects
            connects += 1
            return orig_connect(*args, **kwargs)

        with mock.patch.object(self.c, "connect", side_effect=counting_connect):
            with self.driver.lookup_snapshot():
                snap = self.driver._local.lookup_map
                self.assertIsInstance(snap, dict)
                with self.driver.lookup_snapshot():
                    self.assertIs(self.driver._local.lookup_map, snap)
                    self.assertEqual(self.driver._lookup("project", PX), (self.px, PX_NAME))
                self.assertIs(self.driver._local.lookup_map, snap)
            self.assertIsNone(getattr(self.driver._local, "lookup_map", None))
            self.assertEqual(connects, 1)

            with self.assertRaises(RuntimeError):
                with self.driver.lookup_snapshot():
                    raise RuntimeError("boom")
            self.assertIsNone(getattr(self.driver._local, "lookup_map", None))
            self.assertEqual(connects, 2)

        # Build 1,000+ project-mapped nodes across projects/, sources/clawboard/, and sources/relayhall/.
        b = self.broker
        start_shared = "knowledge/shared/start-1k.md"
        px_target = self.RH_SOURCE_ROOT + "z-px-target.md"
        moc_1k = "knowledge/projects/moc-1k.md"
        b.add(start_shared, fm("Shared Start 1K") + "[[cand-1k]]\n")
        b.add(moc_1k, moc_fm("PX 1K MOC", f"relayhall-project-id: {PX}\n") + "[[z-px-target]]\n")
        b.add(
            px_target,
            f'---\ntitle: "PX Target 1K"\ntype: note\naliases: ["cand-1k"]\nrelayhall-project-id: {PX}\n---\n\nneedle px target\n',
        )
        for i in range(999):
            if i < 333:
                path = f"knowledge/projects/a-{i:04d}.md"
                hdr = f"relayhall-project-id: {PY}\n"
            elif i < 666:
                path = self.CB_SOURCE_ROOT + f"py/a-{i:04d}.md"
                hdr = f"clawboard-project-id: {PY}\n"
            else:
                path = self.RH_SOURCE_ROOT + f"a-{i:04d}.md"
                hdr = f"relayhall-project-id: {PY}\n"
            b.add(path, f'---\ntitle: "PY 1K {i}"\ntype: note\naliases: ["cand-1k"]\n{hdr}---\n\nbody {i}\n')
        self.rebuild()

        owner_scope = self.scope_of("owner")
        member_scope = self.scope_of("member")
        f = {"kinds": ("docs",)}
        shared_cid = self.driver.base_ids["shared"]

        with mock.patch.object(self.c, "connect", side_effect=counting_connect):
            # 1. list(group="compartment") across 1,002 nodes
            connects = 0
            t0 = time.monotonic()
            res_comp, _ = self.driver.notes.list({"group": "compartment"}, owner_scope, f)
            dt_comp = time.monotonic() - t0
            self.assertLessEqual(connects, 3)
            self.assertLess(dt_comp, 0.2)
            by_comp = {c["compartment"]: c for c in res_comp["clusters"]}
            self.assertEqual(by_comp[self.py]["noteCount"], 999)
            self.assertEqual(by_comp[self.px]["noteCount"], 2)

            # 2. list(group="category") across 1,002 nodes
            connects = 0
            t0 = time.monotonic()
            res_cat, _ = self.driver.notes.list({"group": "category"}, owner_scope, f)
            dt_cat = time.monotonic() - t0
            self.assertLessEqual(connects, 3)
            self.assertLess(dt_cat, 0.2)
            by_cat = {c["category"]: c for c in res_cat["clusters"]}
            self.assertEqual(by_cat["kf:project"]["noteCount"], 1001)

            # 3. list(group="moc") across 1,002 nodes; confirm() must see lookup_map is None
            confirm_snaps = []
            orig_read = self.driver.read_note

            def spy_read(*args, **kwargs):
                confirm_snaps.append(getattr(self.driver._local, "lookup_map", None))
                return orig_read(*args, **kwargs)

            with mock.patch.object(self.driver, "read_note", side_effect=spy_read):
                connects = 0
                t0 = time.monotonic()
                res_moc, _ = self.driver.notes.list({"group": "moc"}, member_scope, f)
                dt_moc = time.monotonic() - t0
            self.assertLessEqual(connects, 3)
            self.assertLess(dt_moc, 0.2)
            self.assertEqual(len(res_moc["clusters"]), 1)
            self.assertEqual(res_moc["clusters"][0]["noteCount"], 2)
            self.assertTrue(confirm_snaps)
            self.assertTrue(all(s is None for s in confirm_snaps))

            # 4. links() walking all 999 hidden PY candidates before hitting PX target; confirm() live
            confirm_snaps.clear()
            with mock.patch.object(self.driver, "read_note", side_effect=spy_read):
                connects = 0
                t0 = time.monotonic()
                res_links, _ = self.driver.notes.links(
                    {"ref": note_ref(start_shared), "compartment_id": shared_cid}, member_scope, f
                )
                dt_links = time.monotonic() - t0
            self.assertLessEqual(connects, 3)
            self.assertLess(dt_links, 0.2)
            self.assertEqual([ref_path(x["ref"]) for x in res_links["links"]], [px_target])
            self.assertEqual(len(confirm_snaps), 2)
            self.assertTrue(all(s is None for s in confirm_snaps))

            # 5. _own_readable_vault_stats across 1,002 nodes
            connects = 0
            t0 = time.monotonic()
            idx_ok, _updated_at, readable = stats_door._own_readable_vault_stats(self.driver, owner_scope, f)
            dt_stats = time.monotonic() - t0
            self.assertTrue(idx_ok)
            self.assertLessEqual(connects, 3)
            self.assertLess(dt_stats, 0.2)
            self.assertEqual(readable["byTier"]["projects"], 1001)

    def test_lookup_snapshot_zero_cross_request_staleness_and_live_confirm(self):
        pz_note = self.RH_SOURCE_ROOT + "pz-live.md"
        b = self.broker
        b.add(pz_note, fm("PZ Live Report", f"relayhall-project-id: {self.pz_id}\n") + "needle pz\n")
        self.rebuild()

        before = self.notes_call("list", "member", group="compartment")
        self.assertIn(self.pz, {c["compartment"] for c in before["clusters"]})
        before_stats = self.stats_own("member")
        self.assertEqual(before_stats["readable"]["byTier"]["projects"], 1)

        with self.c.connect() as conn:
            conn.execute("UPDATE compartments SET state='archived' WHERE id=?", (self.pz,))

        after = self.notes_call("list", "member", group="compartment")
        self.assertNotIn(self.pz, {c["compartment"] for c in after["clusters"]})
        after_cat = self.notes_call("list", "member", group="category")
        self.assertNotIn("kf:project", {c["category"] for c in after_cat["clusters"]})
        after_stats = self.stats_own("member")
        self.assertEqual(after_stats["readable"]["byTier"]["projects"], 0)

        # Reactivate and prove deactivation right before confirm() fails closed via live control.db (never snapshot).
        with self.c.connect() as conn:
            conn.execute("UPDATE compartments SET state='active' WHERE id=?", (self.pz,))

        orig_read = self.driver.read_note
        flipped = False

        def archive_during_confirm(ref, *args, **kwargs):
            nonlocal flipped
            self.assertIsNone(getattr(self.driver._local, "lookup_map", None))
            if not flipped and ref == note_ref(pz_note):
                flipped = True
                with self.c.connect() as conn:
                    conn.execute("UPDATE compartments SET state='archived' WHERE id=?", (self.pz,))
            return orig_read(ref, *args, **kwargs)

        member_scope = self.scope_of("member")
        with mock.patch.object(self.driver, "read_note", side_effect=archive_during_confirm):
            res, refs = self.driver.notes.list({"compartment_id": self.pz}, member_scope, {"kinds": ("docs",)})
        self.assertTrue(flipped)
        self.assertEqual(res["notes"], [])
        self.assertEqual(refs, [])
        self.assertEqual(res["retrieval"], {"status": "partial", "reasons": ["ingest-stale"]})

if __name__ == "__main__":
    unittest.main()
