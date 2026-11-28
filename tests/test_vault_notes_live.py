"""Vault notes door against a REAL Knowledge Fabric broker process serving the K1 fixture vault (no double).

Runs only when RB_TEST_KF_VAULT_BROKER is exactly a loopback URL (http://127.0.0.1:<port>) and
RB_TEST_KF_VAULT_CREDENTIAL_FILE names a credential file: a DISPOSABLE broker started by the test harness from the
Knowledge Fabric checkout that carries the K1 link-graph fields, over that repository's synthetic K1 fixture vault
(tests/fixtures/linkgraph_k1_vault.py there), with its household test credential. Never a shared broker: any other
URL is refused. Every path below is a synthetic fixture path.

What only the real process can show: the broker's own link graph (its builder, its title head-read, its superseded-hub
filter, its K1 annotation) and its own note read (404 for a retired relay note) drive RelayBrain's release rules
across the real HTTP seam.
"""
import base64, json, os, pathlib, re, secrets, tempfile, time, unittest
from unittest import mock
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient
from relaybrain.control import Control
from relaybrain.security import Guardian
from relaybrain.service import Service
from relaybrain.http import application
from relaybrain.drivers.fabric import KnowledgeFabricDriver, CATEGORIES, note_ref, ref_path
from relaybrain.drivers.vault_notes import VaultIndex

BROKER = os.environ.get("RB_TEST_KF_VAULT_BROKER", "")
CREDENTIAL = os.environ.get("RB_TEST_KF_VAULT_CREDENTIAL_FILE", "")
LOOPBACK = re.fullmatch(r"http://127\.0\.0\.1:[0-9]{2,5}", BROKER) is not None

# The K1 fixture vault's synthetic ids and paths.
RH_PROJECT = "11111111-2222-4333-8444-555555555555"
RH_MOC_PROJECT = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
ID_STEM = "0b6f3e1c-1111-4c2d-9e3f-0123456789ab--20261111T120000Z--x"
OWNER, MEMBER, OUTSIDER = ("00000000-0000-4000-8000-0000000000%s" % x for x in ("b1", "b2", "b3"))
LINKER, HANDBOOK = "knowledge/shared/linker.md", "knowledge/shared/team-handbook.md"
PLAN, IDNOTE = "knowledge/projects/project-plan.md", "knowledge/projects/" + ID_STEM + ".md"
INDEX, HUB = "knowledge/shared/hubs/moc-index.md", "knowledge/shared/hubs/hub-fixture.md"
PMOC, CBMOC = "knowledge/shared/hubs/moc-rh-alpha.md", "knowledge/shared/hubs/moc-alpha-cb.md"
DOC = "knowledge/sources/documents/annual-report--0a1b2c3d"


@unittest.skipUnless(LOOPBACK and CREDENTIAL, "a disposable loopback Knowledge Fabric broker over the K1 fixture vault only")
class LiveVaultNotesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(cls.tmp.name)
        c = cls.c = Control(root / "control.db")
        for name, account in (("owner", OWNER), ("member", MEMBER), ("outsider", OUTSIDER)):
            c.bind("sub-" + name, account, "live-test")
        cls.plan_cid = c.ensure("live", "project", RH_PROJECT, "Fixture project", "live-test",
                                grants=[("user", OWNER, "read", "p"), ("user", MEMBER, "read", "p")])["id"]
        cls.moc_cid = c.ensure("live", "project", RH_MOC_PROJECT, "Alpha", "live-test", grants=[("user", OWNER, "read", "p")])["id"]
        cls.driver = KnowledgeFabricDriver.from_config(c, "live", {
            "broker_url": BROKER, "credential_file": CREDENTIAL, "notes": True, "identity_map": []})
        cls.reads = []
        real = cls.driver._transport

        def counted(method, target, body, timeout):
            cls.reads.append(target)
            return real(method, target, body, timeout)
        cls.driver._transport = counted
        assert cls.driver.index_keeper.refresh_once(), cls.driver.index_keeper.last_error
        cls.key, cls.secret = Ed25519PrivateKey.generate(), secrets.token_urlsafe(32)
        g = Guardian(c, {"live": cls.key.public_key()}, "live-core", "live-source", cls.secret)
        cls.client = TestClient(application(Service(g, root / "cas", [cls.driver], ["relaybrain:note", *CATEGORIES])))

    @classmethod
    def tearDownClass(cls):
        cls.driver.close()
        cls.tmp.cleanup()

    def assertion(self, who):
        now = int(time.time())
        return jwt.encode({"iss": "live-core", "aud": "live-source", "act": "relayhall-core", "sub": "sub-" + who, "grp": [],
                           "iat": now, "nbf": now - 10, "exp": now + 30, "jti": secrets.token_hex(12)},
                          self.key, algorithm="EdDSA", headers={"kid": "live", "typ": "rh-knowledge-assertion+jwt"})

    def post(self, path, who, **body):
        payload = {"protocol_version": 2, "assertion": self.assertion(who), "filter": {"version": 2, "kinds": ["docs"]}, **body}
        response = self.client.post(path, json=payload, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def cid(self, path):
        if path in (PLAN,):
            return self.plan_cid
        if path in (PMOC,):
            return self.moc_cid
        name = path.split("/")[1]
        return self.driver.base_ids[name]

    def links(self, path, who):
        return self.post("/knowledge/notes/links", who, ref=note_ref(path), compartment_id=self.cid(path))

    def get(self, path, who):
        return self.post("/knowledge/get", who, ref=note_ref(path), compartment_id=self.cid(path), limitBytes=262144)

    def test_the_real_graph_carries_k1(self):
        index = self.driver.index_keeper.current()
        self.assertTrue(index.k1)
        self.assertNotIn("knowledge/shared/hubs/hub-old.md", index.nodes)    # the broker's superseded-hub filter
        self.assertTrue(index.nodes["knowledge/shared/retired.md"].tombstoned)

    def test_outgoing_links_alias_id_style_project_retired_dangling(self):
        outsider = self.links(LINKER, "outsider")
        self.assertEqual([ref_path(x["ref"]) for x in outsider["links"]], [IDNOTE, HANDBOOK])
        self.assertEqual([x.get("raw") for x in outsider["links"]], [ID_STEM, "Handbook Alias|the handbook"])
        member = self.links(LINKER, "member")
        self.assertEqual([ref_path(x["ref"]) for x in member["links"]], [IDNOTE, HANDBOOK, PLAN])
        self.assertEqual(member["links"][2]["raw"], "knowledge/projects/project-plan|plan")   # first spelling only

    def test_moc_index_plain_list_and_owner_raw(self):
        self.assertEqual(self.get(INDEX, "member")["status"], "refused")
        plain = self.links(INDEX, "member")
        self.assertEqual(plain["links"], [])
        self.assertNotIn("Alpha", json.dumps(plain))
        got = self.get(INDEX, "owner")
        self.assertEqual(got["status"], "content")
        self.assertIn("[[moc-rh-alpha|Alpha]]", base64.b64decode(got["content_base64"]).decode())
        owner = self.links(INDEX, "owner")
        self.assertEqual([ref_path(x["ref"]) for x in owner["links"]], [PMOC, CBMOC])
        self.assertEqual(owner["links"][0]["compartment"]["id"], self.moc_cid)

    def test_neighbourhood_and_edges_are_not_served(self):
        # Not served until the index carries each note's complete wikilink list (K1W): the same answer for every reader
        # and note. A broker that already sends K1W serves them (the next test).
        if self.driver.index_keeper.current().complete:
            self.skipTest("the broker sends the K1W fields")
        answers = set()
        for who in ("owner", "member", "outsider"):
            for path in (HANDBOOK, PLAN, LINKER):
                answers.add(json.dumps(self.post("/knowledge/notes/neighbourhood", who, ref=note_ref(path), compartment_id=self.cid(path))))
            answers.add(json.dumps(self.post("/knowledge/notes/edges", who, refs=[note_ref(HANDBOOK), note_ref(PLAN)])))
        self.assertEqual(answers, {json.dumps({"protocol_version": 2, "status": "refused", "code": "not_available_yet"})})

    def test_backlinks_hub_title_and_no_retired_or_hidden(self):
        if not self.driver.index_keeper.current().complete:
            self.skipTest("the broker does not send the K1W fields yet (slice G1)")
        # The local graph never walks onto a curator note for a non-full reader (the native re-read would refuse the
        # whole graph: tests/test_graph_neighbourhood_curators.py); backlinks still release it as "Topic hub".
        nb = self.post("/knowledge/notes/neighbourhood", "outsider", ref=note_ref(HANDBOOK), compartment_id=self.cid(HANDBOOK))
        by = {ref_path(x["ref"]): x for x in nb["nodes"]}
        self.assertNotIn(HUB, by)
        self.assertNotIn(PLAN, by)
        self.assertNotIn("knowledge/shared/retired.md", by)
        self.assertEqual(nb["retrieval"]["status"], "complete")
        back = self.post("/knowledge/notes/backlinks", "outsider", ref=note_ref(HANDBOOK), compartment_id=self.cid(HANDBOOK))
        back_by = {ref_path(x["ref"]): x for x in back["backlinks"]}
        self.assertEqual(back_by[HUB]["title"], "Topic hub")
        self.assertNotIn(PLAN, back_by)
        text = json.dumps([nb, back])
        for leak in ("Covers fixture things", "Hub: Fixture", '"members"', '"degree"'):
            self.assertNotIn(leak, text)

    def test_list_excludes_retracted_retired_private_and_concealed_mocs(self):
        seen, after = [], None
        while True:
            body = self.post("/knowledge/notes/list", "outsider", order="path", **({"after": after} if after else {}))
            seen += [ref_path(x["ref"]) for x in body["notes"]]
            if not body["truncated"]:
                break
            after = body["after"]
        self.assertIn("knowledge/sources/documents/other-report--deadbeef.md", seen)
        for hidden in (DOC + ".md", DOC + "--derived--1234abcd.md", DOC + "--tombstone.md", "knowledge/shared/retired.md",
                       PLAN, PMOC, CBMOC, "knowledge/shared/hubs/moc-rh-alpha-2026-10.md"):
            self.assertNotIn(hidden, seen)
        self.assertFalse(any(p.startswith("knowledge/users/") for p in seen))

    def test_private_notes_and_the_per_answer_read_bound(self):
        # The identity map is empty here, so every users/<dir> note fails closed, even for the full reader.
        listed = self.post("/knowledge/notes/list", "owner", order="path")
        self.assertFalse(any(ref_path(x["ref"]).startswith("knowledge/users/") for x in listed["notes"]))
        for who in ("owner", "outsider"):
            self.reads.clear()
            self.links(LINKER, who)
            self.assertLessEqual(len([t for t in self.reads if t.startswith("/v0/note")]), 25)
        self.assertNotIn("/v0/stats/linkgraph", self.reads)   # the index is never refreshed on the request path


VAULT_DIR = os.environ.get("RB_TEST_KF_VAULT_DIR", "")


@unittest.skipUnless(LOOPBACK and CREDENTIAL and VAULT_DIR and os.path.isdir(os.path.join(VAULT_DIR, "knowledge")),
                     "a disposable loopback broker whose fixture vault directory this test may write (KF_GRAPH_TTL=0)")
class LiveHiddenVsDanglingTests(unittest.TestCase):
    """B1 against the real broker process: for a non-member the complete paged links sequence is identical with the
    hidden targets present and deleted, with the broker's K1 graph and with that same graph stripped of K1 (the pre-K1
    path). The test writes its own synthetic notes into the disposable fixture vault and removes them afterwards; the
    broker rebuilds its graph on every call (KF_GRAPH_TTL=0)."""
    READER = "knowledge/shared/inv-reader.md"
    setUpClass = classmethod(LiveVaultNotesTests.setUpClass.__func__)
    tearDownClass = classmethod(LiveVaultNotesTests.tearDownClass.__func__)
    assertion = LiveVaultNotesTests.assertion
    LAYOUTS = {"first": ([0], []), "last": ([30], []), "boundary-23": ([23], []), "boundary-24": ([24], []),
               "mixed": ([2, 9, 24, 31], [5, 23, 40])}

    def write(self, rel, text):
        path = os.path.join(VAULT_DIR, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.created.add(path)

    def tearDown(self):
        for path in getattr(self, "created", ()):
            if os.path.exists(path):
                os.remove(path)

    def build(self, hidden_at, dangling_at, present, k1):
        self.created = getattr(self, "created", set())
        for path in list(self.created):
            if os.path.exists(path):
                os.remove(path)
        links = ["[[inv-r%02d]]" % i for i in range(30)]
        for pos, link in sorted([(p, "[[inv-secret-%d]]" % n) for n, p in enumerate(hidden_at)]
                                + [(p, "[[inv-nothing-%d]]" % n) for n, p in enumerate(dangling_at)]):
            links.insert(pos, link)
        for i in range(30):
            self.write("knowledge/shared/inv-r%02d.md" % i, "---\ntitle: Inv %02d\ntype: note\n---\n\nbody\n" % i)
        if present:
            for n in range(len(hidden_at)):
                self.write("knowledge/projects/inv-secret-%d.md" % n,
                           "---\ntitle: Secret %d\ntype: note\nrelayhall_project: %s\n---\n\nx\n" % (n, RH_PROJECT))
        self.write(self.READER, "---\ntitle: Inv reader\ntype: note\n---\n\n" + "\n".join(links) + "\n")
        graph = self.driver.fetch_linkgraph()
        for node in graph["nodes"]:   # this test pins the K1-only answers (before K1W, slice G1)
            node.pop("wikilinks", None)
            node.pop("wikilinks_truncated", None)
        if not k1:
            for node in graph["nodes"]:
                for key in ("aliases", "relayhall_project", "clawboard_project", "tombstoned", "retracted"):
                    node.pop(key, None)
            for edge in graph["edges"]:
                edge.pop("raw", None)
        from relaybrain.drivers.vault_notes import VaultIndex
        index = VaultIndex(graph, time.time())
        self.assertEqual(index.k1, k1)
        self.driver.index_keeper.set(index)

    def sequence(self, who):
        pages, after = [], None
        for _ in range(10):
            payload = {"protocol_version": 2, "assertion": self.assertion(who), "filter": {"version": 2, "kinds": ["docs"]},
                       "ref": note_ref(self.READER), "compartment_id": self.driver.base_ids["shared"]}
            if after:
                payload["after"] = after
            response = self.client.post("/knowledge/notes/links", json=payload, headers={"Authorization": "Bearer " + self.secret})
            self.assertEqual(response.status_code, 200, response.text)
            pages.append(response.content)
            body = response.json()
            if not body.get("truncated"):
                return pages
            after = body["after"]
        self.fail("more than 10 pages")

    def test_hidden_vs_dangling_complete_sequences_k1_and_pre_k1(self):
        for k1 in (True, False):
            for name, (hidden_at, dangling_at) in self.LAYOUTS.items():
                with self.subTest(k1=k1, layout=name):
                    self.build(hidden_at, dangling_at, True, k1)
                    present, member = self.sequence("outsider"), self.sequence("member")
                    self.build(hidden_at, dangling_at, False, k1)
                    deleted = self.sequence("outsider")
                    self.assertEqual(present, deleted)
                    if not k1:   # before K1 links are not served: one not_available_yet answer, the same for everyone
                        self.assertEqual(member, present)
                        self.assertEqual(json.loads(present[0]), {"protocol_version": 2, "status": "refused", "code": "not_available_yet"})
                        continue
                    self.assertNotEqual(member, present)
                    released = [ref_path(x["ref"]) for p in present for x in json.loads(p)["links"]]
                    self.assertEqual(released, ["knowledge/shared/inv-r%02d.md" % i for i in range(30)])
        self.driver.index_keeper.refresh_once()


@unittest.skipUnless(LOOPBACK and CREDENTIAL and VAULT_DIR and os.path.isdir(os.path.join(VAULT_DIR, "knowledge")),
                     "a disposable loopback broker whose fixture vault directory this test may write (KF_GRAPH_TTL=0)")
class LivePerReaderNamesTests(unittest.TestCase):
    """Amendment v6 item (j) against the real broker process: a shared note links `kv5-roadmap`; a project note with
    that stem (hidden from a non-member, first in the broker's order, so the broker's own target) and a shared one
    exist. With K1 the non-member's complete paged links are byte-identical with the project note present, absent,
    renamed and tombstoned; the link goes to the shared note; the member gets the project note. Neighbourhood and edges,
    and before K1 the links too, answer not_available_yet, the same bytes for both readers in every state."""
    S, X, R = "knowledge/shared/kv5-plans.md", "knowledge/projects/kv5/kv5-roadmap.md", "knowledge/shared/kv5-roadmap.md"
    setUpClass = classmethod(LiveVaultNotesTests.setUpClass.__func__)
    tearDownClass = classmethod(LiveVaultNotesTests.tearDownClass.__func__)
    assertion = LiveVaultNotesTests.assertion
    write, tearDown = LiveHiddenVsDanglingTests.write, LiveHiddenVsDanglingTests.tearDown

    def build(self, state, k1):
        self.created = getattr(self, "created", set())
        for path in list(self.created):
            if os.path.exists(path):
                os.remove(path)
        links = ["[[kv5-fill-%02d]]" % i for i in range(30)]
        for pos, link in ((0, "[[kv5-roadmap]]"), (24, "[[knowledge/projects/kv5/kv5-roadmap|the plan]]")):
            links.insert(pos, link)
        for i in range(30):
            self.write("knowledge/shared/kv5-fill-%02d.md" % i, "---\ntitle: Fill %02d\ntype: note\n---\n\nbody\n" % i)
        self.write(self.S, "---\ntitle: Plans\ntype: note\n---\n\n" + "\n".join(links) + "\n")
        self.write(self.R, "---\ntitle: Shared roadmap\ntype: note\n---\n\nshared\n")
        hidden = "---\ntitle: Secret roadmap\ntype: note\nrelayhall_project: %s\n---\n\nx\n" % RH_PROJECT
        if state == "present":
            self.write(self.X, hidden)
        elif state == "renamed":
            self.write("knowledge/projects/kv5/kv5-roadmap-old.md", hidden)
        elif state == "tombstoned":
            self.write(self.X, "---\ntitle: Gone\ntype: note\ncaptured-by: relaybrain/00000000-0000-4000-8000-0000000000b9\n"
                               "tombstoned: true\n---\n\ngone\n")
        graph = self.driver.fetch_linkgraph()
        for node in graph["nodes"]:   # this test pins the K1-only answers (before K1W, slice G1)
            node.pop("wikilinks", None)
            node.pop("wikilinks_truncated", None)
        if not k1:
            for node in graph["nodes"]:
                for key in ("aliases", "relayhall_project", "clawboard_project", "tombstoned", "retracted"):
                    node.pop(key, None)
            for edge in graph["edges"]:
                edge.pop("raw", None)
        from relaybrain.drivers.vault_notes import VaultIndex
        index = VaultIndex(graph, time.time())
        self.assertEqual(index.k1, k1)
        if state == "present":
            self.assertEqual(index.resolve("kv5-roadmap"), self.X)   # the broker's own target is the hidden note
        self.driver.index_keeper.set(index)

    def pages(self, op, who, **body):
        out, after = [], None
        for _ in range(10):
            payload = {"protocol_version": 2, "assertion": self.assertion(who), "filter": {"version": 2, "kinds": ["docs"]}, **body}
            if after:
                payload["after"] = after
            response = self.client.post("/knowledge/notes/" + op, json=payload, headers={"Authorization": "Bearer " + self.secret})
            self.assertEqual(response.status_code, 200, response.text)
            out.append(response.content)
            parsed = response.json()
            if not parsed.get("truncated"):
                return out
            after = parsed["after"]
        self.fail("more than 10 pages")

    def read_all(self, who, k1):
        shared = self.driver.base_ids["shared"]
        out = {"links": self.pages("links", who, ref=note_ref(self.S), compartment_id=shared)}
        out["nb-R"] = self.pages("neighbourhood", who, ref=note_ref(self.R), compartment_id=shared, depth=2)
        out["edges"] = self.pages("edges", who, refs=[note_ref(p) for p in (self.S, self.R, self.X)])
        return out

    def test_roadmap_per_reader_k1_and_pre_k1(self):
        for k1 in (True, False):
            answers = {}
            for state in ("present", "absent", "renamed", "tombstoned"):
                with self.subTest(k1=k1, state=state):
                    self.build(state, k1)
                    answers[state] = self.read_all("outsider", k1)
                    if state == "present":
                        member = self.read_all("member", k1)
                    self.assertEqual(answers["present"], answers[state])
            not_yet = [json.dumps({"protocol_version": 2, "status": "refused", "code": "not_available_yet"}).encode()]
            self.assertEqual([json.loads(x) for x in answers["present"]["nb-R"]], [json.loads(not_yet[0])])
            for read in ("nb-R", "edges") + (() if k1 else ("links",)):
                self.assertEqual([json.loads(x) for x in member[read]], [json.loads(x) for x in answers["present"][read]], read)
                self.assertEqual(len(answers["present"][read]), 1, read)
                self.assertEqual(json.loads(answers["present"][read][0])["code"], "not_available_yet", read)
            if k1:
                outsider = [ref_path(x["ref"]) for p in answers["present"]["links"] for x in json.loads(p)["links"]]
                self.assertEqual([p for p in outsider if "roadmap" in p], [self.R])
                mine = [ref_path(x["ref"]) for p in member["links"] for x in json.loads(p)["links"]]
                self.assertEqual([p for p in mine if "roadmap" in p], [self.X])
        self.driver.index_keeper.refresh_once()

    def test_partial_answers_carry_a_contract_reason_and_tell_nothing(self):
        # The shared roadmap is deleted after the index was built: the non-member's page is partial with the contract
        # reason "ingest-stale", the same bytes whether the hidden project note is present or was itself deleted since.
        from relaybrain.service import validate
        answers = {}
        for hidden in ("present", "deleted-since-index"):
            self.build("present", True)
            if hidden == "deleted-since-index":
                os.remove(os.path.join(VAULT_DIR, self.X))
            os.remove(os.path.join(VAULT_DIR, self.R))
            answers[hidden] = self.pages("links", "outsider", ref=note_ref(self.S), compartment_id=self.driver.base_ids["shared"])
            for page in answers[hidden]:
                validate("retrieval", json.loads(page)["retrieval"])
        self.assertEqual(answers["present"], answers["deleted-since-index"])
        first = json.loads(answers["present"][0])
        self.assertEqual(first["retrieval"], {"status": "partial", "reasons": ["ingest-stale"]})
        self.assertNotIn(self.R, [ref_path(x["ref"]) for x in first["links"]])
        self.driver.index_keeper.refresh_once()


if __name__ == "__main__":
    unittest.main()
