"""Knowledge Fabric driver under the one Guardian. Synthetic broker double, synthetic identities only."""
import base64, hashlib, http.server, json, pathlib, secrets, tempfile, threading, time, unittest, urllib.parse
from types import SimpleNamespace
from unittest import mock
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient
import relaybrain.service as service_module
from relaybrain.budget import DEFAULT_SEARCH_SECONDS
from relaybrain.control import Control, Scope, StoreUnavailable
from relaybrain.security import Guardian
from relaybrain.service import Service, validate
from relaybrain.http import application
from relaybrain.drivers.fabric import (KnowledgeFabricDriver, IdentityMap, CATEGORIES, note_ref, ref_path,
                                       split_frontmatter)

ACCOUNT_A = "00000000-0000-4000-8000-00000000000a"
ACCOUNT_B = "00000000-0000-4000-8000-00000000000b"
ACCOUNT_C = "00000000-0000-4000-8000-00000000000c"
PROJECT = "00000000-0000-4000-8000-000000000101"
PREFIX_A, PREFIX_B = "knowledge/users/alpha-1/", "knowledge/users/beta-2/"
MAP = [{"account": ACCOUNT_A, "actor": "alpha", "path_prefix": PREFIX_A},
       {"account": ACCOUNT_B, "actor": "beta", "path_prefix": PREFIX_B}]
SHARED = "knowledge/shared/canonical/guardian-rules.md"
WRAP = "knowledge/shared/wrap-ups/2026-10-09-rb5.md"
SOURCE = "knowledge/sources/clawboard/00000000-0000-4000-8000-0000000000aa/2026-10-09--abcdef12.md"
PRIV_A, PRIV_B = PREFIX_A + "diary.md", PREFIX_B + "plans.md"
UNMAPPED = "knowledge/users/gamma-3/notes.md"
MOC, HUB = "knowledge/shared/hubs/moc-index.md", "knowledge/shared/hubs/hub-relaybrain.md"
PROJ_META, PROJ_PLAIN = "knowledge/projects/p1/plan.md", "knowledge/projects/general.md"


ANSWER_SLACK_SECONDS = 2.0  # scheduling allowance past the search's own deadline; never a budget


class FakeBroker:
    """Speaks the two broker routes the driver uses; never filters moc/hub (the driver must)."""
    owners = {PREFIX_A: "alpha", PREFIX_B: "beta", "knowledge/users/gamma-3/": "gamma"}

    def __init__(self):
        self.notes, self.order, self.calls = {}, [], []
        self.search_delay, self.search_status, self.read_status, self.tamper = 0.0, 200, 200, set()
        self.search_gate = None  # a threading.Event: searches block until it is set (load-independent pending)

    def add(self, path, text):
        self.notes[path] = text if isinstance(text, bytes) else text.encode()
        self.order.append(path)

    def __call__(self, method, target, body, timeout):
        if target == "/v0/search":
            self.calls.append(("search", body["query"]))
            assert body["owner"] == "any" and body["mode"] == "hybrid" and 1 <= body["limit"] <= 20
            if self.search_delay:
                time.sleep(self.search_delay)
            if self.search_gate is not None:
                self.search_gate.wait(30)
            if self.search_status != 200:
                return self.search_status, None
            return 200, {"results": [{"path": p, "score": 0.5, "scope": "x"} for p in self.order][:body["limit"]]}
        assert method == "GET" and target.startswith("/v0/note?path=")
        path = urllib.parse.unquote(target.split("path=", 1)[1])
        self.calls.append(("note", path))
        if self.read_status != 200:
            return self.read_status, None
        if path not in self.notes:
            return 404, None
        raw = self.notes[path]
        owner = next((a for p, a in self.owners.items() if path.startswith(p)), None)
        content = '<kf-data source="' + path + '" notice="synthetic notice">\n' + raw.decode(errors="replace") + "\n</kf-data>"
        digest = "0" * 64 if path in self.tamper else hashlib.sha256(raw).hexdigest()
        return 200, {"path": path, "owner": owner, "content": content, "sha256": digest, "provenance": "fake"}


class KnowledgeFabricTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.c = Control(self.root / "control.db")
        self.key, self.secret = Ed25519PrivateKey.generate(), secrets.token_urlsafe(32)
        self.personal = {}
        for sub, account, label in (("sub-A", ACCOUNT_A, "Alpha"), ("sub-B", ACCOUNT_B, "Beta"), ("sub-C", ACCOUNT_C, "Gamma")):
            self.c.bind(sub, account, "fixture")
            self.personal[sub] = self.c.ensure("synthetic", "personal", account, label, "fixture", owner=account)["id"]
        self.project = self.c.ensure("synthetic", "project", PROJECT, "Project P", "fixture",
                                     grants=[("user", ACCOUNT_C, "read", "project")])["id"]
        self.broker = FakeBroker()
        self.broker.add(SHARED, "---\ntitle: Guardian rules\ntags: [rb]\n---\n# Guardian rules\n\nneedle shared canonical body\n")
        self.broker.add(PRIV_A, "# Alpha diary\nneedle alpha private\n")
        self.broker.add(PRIV_B, "# Beta plans\nneedle beta private\n")
        self.broker.add(UNMAPPED, "needle unmapped private\n")
        self.broker.add(MOC, "needle moc\n")
        self.broker.add(HUB, "needle hub\n")
        self.broker.add(WRAP, "needle wrap-up\n")
        self.broker.add(SOURCE, "needle source snapshot\n")
        self.broker.add(PROJ_META, "---\nrelayhall_project: " + PROJECT + "\n---\nneedle project scoped\n")
        self.broker.add(PROJ_PLAIN, "needle project general\n")
        self.driver = self.make_driver()
        self.g = Guardian(self.c, {"test": self.key.public_key()}, "synthetic-core", "synthetic-source", self.secret)
        self.s = Service(self.g, self.root / "cas", [self.driver], ["relaybrain:note", *CATEGORIES])
        self.client = TestClient(application(self.s))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.driver.close()
        self.tmp.cleanup()

    def make_driver(self, identity_map=MAP, **settings):
        config = {"broker_url": "http://broker.invalid:8940", "credential_file": "/nonexistent/kf-credential",
                  "identity_map": identity_map, **settings}
        return KnowledgeFabricDriver.from_config(self.c, "synthetic", config, transport=self.broker)

    def assertion(self, sub="sub-A", **changes):
        now = int(time.time())
        claims = {"iss": "synthetic-core", "aud": "synthetic-source", "act": "relayhall-core", "sub": sub, "grp": [],
                  "iat": now, "nbf": now - 10, "exp": now + 30, "jti": secrets.token_hex(12), **changes}
        return jwt.encode(claims, self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"})

    def search(self, sub="sub-A", status=200, **changes):
        body = {"protocol_version": 2, "q": "needle", "limit": 25, "assertion": self.assertion(sub),
                "filter": {"version": 2, "kinds": ["docs"]}, **changes}
        response = self.client.post("/knowledge/search", json=body, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(response.status_code, status, response.text)
        return response.json()

    def paths(self, sub="sub-A", **changes):
        return {ref_path(row["ref"]) for row in self.search(sub, **changes)["results"]}

    def get(self, path, sub="sub-A", compartment=None, status=200, **changes):
        if compartment is None:
            compartment = self.compartment_of(path)
        body = {"protocol_version": 2, "ref": note_ref(path), "compartment_id": compartment, "limitBytes": 262144,
                "filter": {"version": 2, "kinds": ["docs"]}, "assertion": self.assertion(sub), **changes}
        response = self.client.post("/knowledge/get", json=body, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(response.status_code, status, response.text)
        return response.json()

    def compartment_of(self, path):
        if path.startswith(PREFIX_A):
            return self.personal["sub-A"]
        if path.startswith(PREFIX_B):
            return self.personal["sub-B"]
        if path == PROJ_META:
            return self.project
        for name in ("shared", "public", "projects", "sources"):
            if path.startswith("knowledge/" + name + "/"):
                return self.driver.base_ids[name]
        return "00000000-0000-4000-8000-0000000000ff"

    # ---- identity map ----------------------------------------------------------------------------
    def test_identity_map_rejects_malformed_or_ambiguous_entries(self):
        good = dict(MAP[0])
        for bad in ([{**good, "account": "A"}], [{**good, "account": ACCOUNT_A.upper()}], [{**good, "actor": ""}],
                    [{**good, "path_prefix": "knowledge/shared/"}], [{**good, "path_prefix": "knowledge/users/x"}],
                    [{**good, "path_prefix": "knowledge/users/../x/"}], [{**good, "extra": 1}],
                    [good, {**MAP[1], "account": ACCOUNT_A}], [good, {**MAP[1], "actor": "alpha"}],
                    [good, {**MAP[1], "path_prefix": PREFIX_A}], {"account": ACCOUNT_A}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                IdentityMap(bad)
        self.assertEqual(IdentityMap(MAP).for_path(PRIV_B)[0], ACCOUNT_B)
        self.assertIsNone(IdentityMap(MAP).for_path(UNMAPPED))

    def test_settings_are_bounded_and_closed(self):
        for bad in ({"deadline_seconds": 4}, {"deadline_seconds": True}, {"mode": "semantic"},
                    {"broker_url": "http://user:pw@h:1"}, {"broker_url": "ftp://h"}, {"broker_url": "http://h/x"},
                    {"credential_file": "relative"}, {"unknown_key": 1}, {"broker_limit": 21},
                    {"max_pending_per_scope": 0}, {"max_pending": 2, "max_pending_per_scope": 3}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.make_driver(**bad).close()

    # ---- fencing: private notes reach only the mapped account ------------------------------------
    def test_each_account_sees_only_its_own_private_notes(self):
        common = {SHARED, WRAP, SOURCE, PROJ_PLAIN}
        self.assertEqual(self.paths("sub-A"), common | {PRIV_A})
        self.assertEqual(self.paths("sub-B"), common | {PRIV_B})
        self.assertEqual(self.paths("sub-C"), common | {PROJ_META})
        rows = {ref_path(r["ref"]): r for r in self.search("sub-A")["results"]}
        self.assertEqual(rows[PRIV_A]["category"], "kf:private")
        self.assertEqual(rows[PRIV_A]["compartment"], {"id": self.personal["sub-A"], "label": "Alpha", "kind": "personal"})
        self.assertEqual(rows[SHARED]["category"], "kf:shared")
        self.assertEqual(rows[SHARED]["compartment"], {"id": self.driver.base_ids["shared"], "label": "Knowledge Fabric: shared", "kind": "base"})
        self.assertEqual(rows[SOURCE]["category"], "kf:source")
        self.assertEqual(rows[PROJ_PLAIN]["category"], "kf:project")
        for row in rows.values():
            self.assertEqual(row["contentKind"], "docs")
            self.assertTrue(0 <= row["score"] <= 1)
        self.assertEqual(self.get(PRIV_A, "sub-A")["status"], "content")
        self.assertEqual(self.get(PRIV_B, "sub-A", compartment=self.personal["sub-B"])["status"], "refused")
        self.assertEqual(self.get(PRIV_A, "sub-B", compartment=self.personal["sub-A"])["status"], "refused")
        self.assertEqual(self.get(PROJ_META, "sub-A")["status"], "refused")
        self.assertEqual(self.get(PROJ_META, "sub-C")["status"], "content")

    def test_consent_never_extends_to_external_private_notes_red_proof(self):
        # B consents to A reading B's personal compartment: CAS content would be readable, KF private notes are not.
        self.c.grant(self.personal["sub-B"], "user", ACCOUNT_A, "read", "consent-B", "fixture")
        self.assertIn(self.personal["sub-B"], self.g.scope(self.g.verify(self.assertion("sub-A"))))
        self.assertNotIn(PRIV_B, self.paths("sub-A"))
        # A hostile or stale driver returning B's ref directly is still stopped by the Guardian.
        original = self.driver.query
        self.driver.query = lambda *args: [note_ref(PRIV_B)] + original(*args)
        self.assertNotIn(PRIV_B, self.paths("sub-A"))
        self.assertEqual(self.get(PRIV_B, "sub-A", compartment=self.personal["sub-B"])["status"], "refused")
        # Two independent layers. With the driver's owned-prefix check widened (it then reads B's note),
        # the Guardian's owner-only release clause alone still refuses release.
        with mock.patch.object(self.driver, "_owns", lambda scope, account: True):
            self.assertNotIn(PRIV_B, self.paths("sub-A"))
            self.assertEqual(self.get(PRIV_B, "sub-A", compartment=self.personal["sub-B"])["status"], "refused")
            # Mutation control: with the owner-only clause ALSO removed from the release predicate, the same
            # requests leak B's private note to A. The clause is therefore load-bearing.
            with mock.patch("relaybrain.service.admits", lambda scope, row: row[0] in scope):
                self.assertIn(PRIV_B, self.paths("sub-A"))
                self.assertEqual(self.get(PRIV_B, "sub-A", compartment=self.personal["sub-B"])["status"], "content")
        self.assertNotIn(PRIV_B, self.paths("sub-A"))
        self.assertEqual(self.get(PRIV_B, "sub-A", compartment=self.personal["sub-B"])["status"], "refused")

    def notes_read(self, since, prefix=None):
        return [p for kind, p in self.broker.calls[since:] if kind == "note" and (prefix is None or p.startswith(prefix))]

    def test_foreign_private_get_makes_zero_broker_calls_red_proof(self):
        # R2(a): A's get of B's private ref is refused BEFORE any broker call, with or without B's consent.
        for consented in (False, True):
            if consented:
                self.c.grant(self.personal["sub-B"], "user", ACCOUNT_A, "read", "consent-B", "fixture")
            for compartment in (self.personal["sub-B"], self.personal["sub-A"]):
                before = len(self.broker.calls)
                self.assertEqual(self.get(PRIV_B, "sub-A", compartment=compartment)["status"], "refused")
                self.assertEqual(self.broker.calls[before:], [], (consented, compartment))
        # Non-vacuity: the owner's own get does reach the broker and returns content.
        before = len(self.broker.calls)
        self.assertEqual(self.get(PRIV_B, "sub-B")["status"], "content")
        self.assertEqual(self.notes_read(before), [PRIV_B])
        # Mutation: widening the owned-prefix check makes A's get read B's note (release is still refused
        # by the Guardian), so the zero-call assertion above is what this check carries.
        with mock.patch.object(self.driver, "_owns", lambda scope, account: True):
            before = len(self.broker.calls)
            self.assertEqual(self.get(PRIV_B, "sub-A", compartment=self.personal["sub-B"])["status"], "refused")
            self.assertEqual(self.notes_read(before), [PRIV_B])

    def test_search_never_reads_foreign_private_notes_red_proof(self):
        # R2(b): the broker's search returns every note (owner any), B's private ones included; A's search
        # never turns one of them into a /v0/note read, nor into a candidate ref.
        candidates = []
        original = self.driver.query

        def spy(*args):
            refs = original(*args)
            candidates.extend(refs)
            return refs
        self.driver.query = spy
        before = len(self.broker.calls)
        self.assertEqual(self.paths("sub-A") & {PRIV_B}, set())
        self.assertEqual(self.notes_read(before, PREFIX_B), [])
        self.assertIn(PRIV_A, self.notes_read(before))  # non-vacuity: A's own private note is read
        self.assertFalse([r for r in candidates if ref_path(r).startswith(PREFIX_B)])
        # A hostile or stale candidate list naming B's note still causes no read of it.
        self.driver.query = lambda *args: [note_ref(PRIV_B)] + spy(*args)
        before = len(self.broker.calls)
        self.assertNotIn(PRIV_B, self.paths("sub-A"))
        self.assertEqual(self.notes_read(before, PREFIX_B), [])
        self.driver.query = spy
        # Mutation: widening the owned-prefix filter puts B's note among A's candidates and reads it from
        # the broker (the Guardian still refuses release), so both assertions above redden.
        with mock.patch.object(self.driver, "_owns", lambda scope, account: True):
            candidates.clear()
            before = len(self.broker.calls)
            self.assertNotIn(PRIV_B, self.paths("sub-A"))
            self.assertEqual(self.notes_read(before, PREFIX_B), [PRIV_B])
            self.assertIn(note_ref(PRIV_B), candidates)

    def test_unmapped_private_directory_fails_closed_without_a_read(self):
        self.driver.query = lambda *args: [note_ref(UNMAPPED), note_ref(SHARED)]
        self.assertEqual(self.paths("sub-A"), {SHARED})
        self.assertEqual(self.get(UNMAPPED, "sub-A", compartment=self.personal["sub-A"])["status"], "refused")
        self.assertNotIn(("note", UNMAPPED), self.broker.calls)

    def test_misconfigured_actor_is_refused_by_the_broker_owner_cross_check(self):
        swapped = [{"account": ACCOUNT_A, "actor": "alpha", "path_prefix": PREFIX_B},
                   {"account": ACCOUNT_B, "actor": "beta", "path_prefix": PREFIX_A}]
        self.driver.close()
        self.driver = self.make_driver(swapped)
        self.s.drivers = [self.driver]
        self.assertNotIn(PRIV_B, self.paths("sub-A"))
        self.assertNotIn(PRIV_A, self.paths("sub-B"))
        self.assertEqual(self.get(PRIV_B, "sub-A", compartment=self.personal["sub-A"])["status"], "refused")

    # ---- shared scopes ---------------------------------------------------------------------------
    def test_shared_scopes_reach_every_admitted_principal_and_no_one_else(self):
        for sub in ("sub-A", "sub-B", "sub-C"):
            self.assertIn(SHARED, self.paths(sub))
            self.assertEqual(self.get(SHARED, sub)["status"], "content")
        self.search("sub-unbound", status=403)
        self.assertEqual(self.get(SHARED, "sub-unbound")["status"], "refused")  # get refuses in-band (existing contract)
        with self.c.connect() as db:
            db.execute("UPDATE state SET value=0 WHERE key='acl_fresh'")
        self.search("sub-A", status=403)
        with self.c.connect() as db:
            db.execute("UPDATE state SET value=1 WHERE key='acl_fresh'")
        # Operator kill switch: a disabled base compartment leaves every scope, and stays disabled on restart.
        self.c.deactivate(self.driver.base_ids["shared"], "operator")
        self.assertNotIn(SHARED, self.paths("sub-B"))
        self.assertEqual(self.get(SHARED, "sub-B")["status"], "refused")
        again = self.make_driver()
        self.assertEqual(again.base_ids, self.driver.base_ids)
        again.close()
        self.assertNotIn(SHARED, self.paths("sub-B"))

    def test_base_compartments_are_idempotent_and_outside_lifecycle_management(self):
        from relaybrain.lifecycle import Lifecycle
        with self.c.connect() as db:
            before = db.execute("SELECT count(*) FROM events").fetchone()[0]
        again = self.make_driver()
        again.close()
        with self.c.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], before)
        key = Ed25519PrivateKey.generate()
        lifecycle = Lifecycle(self.c, {"control": key.public_key()}, "synthetic", "synthetic-source", "v1")
        now = int(time.time())
        snapshot = {"schema_version": 1, "iss": "synthetic", "aud": "synthetic-source", "iat": now, "exp": now + 60,
                    "generation": 1, "complete": True, "source_config_version": "v1", "actor_ref": "fixture",
                    "accounts": [{"id": ACCOUNT_A, "assertion_sub": "sub-A", "label": "Alpha", "active": True}],
                    "groups": [], "projects": [], "personal_consents": []}
        token = jwt.encode(snapshot, key, algorithm="EdDSA", headers={"kid": "control", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
        self.assertTrue(lifecycle.apply(token))
        with self.c.connect() as db:
            states = dict(db.execute("SELECT stable_id,state FROM compartments WHERE kind='base'"))
            managed = {r[0] for r in db.execute("SELECT id FROM managed_compartments")}
        self.assertEqual(states, {"kf:shared": "active", "kf:public": "active", "kf:projects": "active", "kf:sources": "active"})
        self.assertFalse(managed & set(self.driver.base_ids.values()))
        self.assertIn(SHARED, self.paths("sub-A"))
        self.search("sub-B", status=403)  # B is no longer in the live snapshot

    # ---- navigation notes, categories, fencing of title/snippet ----------------------------------
    def test_navigation_notes_are_excluded_from_search_and_get(self):
        found = self.paths("sub-A")
        self.assertFalse({MOC, HUB} & found)
        self.assertEqual(self.get(HUB, "sub-A")["status"], "refused")
        self.assertEqual(self.get(MOC, "sub-A")["status"], "refused")
        self.assertNotIn(("note", HUB), self.broker.calls)
        self.assertNotIn(("note", MOC), self.broker.calls)

    def test_category_filter_and_declared_categories(self):
        self.assertEqual(self.paths("sub-A", filter={"version": 2, "kinds": ["docs"], "categories": ["kf:shared"]}), {SHARED, WRAP})
        self.assertEqual(self.paths("sub-A", filter={"version": 2, "kinds": ["docs"], "categories": ["kf:private"]}), {PRIV_A})
        self.assertEqual(self.paths("sub-B", filter={"version": 2, "kinds": ["docs"], "categories": ["kf:private"]}), {PRIV_B})
        self.assertEqual(self.paths("sub-A", filter={"version": 2, "kinds": ["code"]}), set())
        self.search("sub-A", status=400, filter={"version": 2, "kinds": ["docs"], "categories": ["kf:undeclared"]})
        self.assertEqual(self.s.descriptor()["categories"], sorted(["relaybrain:note", *CATEGORIES]))
        self.assertEqual(self.get(SHARED, "sub-A", filter={"version": 2, "kinds": ["docs"], "categories": ["kf:source"]})["status"], "refused")

    def test_group_and_public_search_get_prefixes_and_concealment(self):
        gid_a = "00000000-0000-4000-8000-000000000201"
        gid_c = "00000000-0000-4000-8000-000000000202"
        grp_a = "55555555-6666-4777-8888-000000000201"
        grp_c = "55555555-6666-4777-8888-000000000202"
        with self.c.connect() as conn:
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (grp_a, "synthetic", "group", gid_a, "Group A"))
            conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-a')", (grp_a, ACCOUNT_A))
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (grp_c, "synthetic", "group", gid_c, "Group C"))
            conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-c')", (grp_c, ACCOUNT_C))
        pub_path = "knowledge/public/open-guide.md"
        grp_a_path = f"knowledge/groups/{gid_a}/team-note.md"
        grp_c_path = f"knowledge/groups/{gid_c}/secret-note.md"
        self.broker.add(pub_path, "---\ntitle: Open Guide\n---\nneedle public guide\n")
        self.broker.add(grp_a_path, "---\ntitle: Team Note\n---\nneedle group a\n")
        self.broker.add(grp_c_path, "---\ntitle: Secret Note\n---\nneedle group c\n")

        # 1. _prefixes narrows to only the caller's granted group prefixes + public
        scope_a = self.g.scope(self.g.verify(self.assertion("sub-A")))
        scope_b = self.g.scope(self.g.verify(self.assertion("sub-B")))
        prefs_a = self.driver._prefixes(scope_a, {"kinds": ["docs"]})
        prefs_b = self.driver._prefixes(scope_b, {"kinds": ["docs"]})
        self.assertIn("knowledge/public/", prefs_a)
        self.assertIn(f"knowledge/groups/{gid_a}/", prefs_a)
        self.assertNotIn(f"knowledge/groups/{gid_c}/", prefs_a)
        self.assertNotIn(f"knowledge/groups/{gid_a}/", prefs_b)
        self.assertNotIn(f"knowledge/groups/{gid_c}/", prefs_b)
        self.assertEqual(
            self.driver._prefixes(scope_a, {"kinds": ["docs"], "categories": ["kf:group"]}),
            (f"knowledge/groups/{gid_a}/",),
        )
        self.assertEqual(
            self.driver._prefixes(scope_b, {"kinds": ["docs"], "categories": ["kf:group"]}),
            (),
        )

        # 2. Search and get: sub-A sees pub_path and grp_a_path, never reads or releases grp_c_path; sub-B sees pub_path, neither group note
        before = len(self.broker.calls)
        paths_a = self.paths("sub-A")
        self.assertIn(pub_path, paths_a)
        self.assertIn(grp_a_path, paths_a)
        self.assertNotIn(grp_c_path, paths_a)
        self.assertNotIn(grp_c_path, self.notes_read(before))

        before_b = len(self.broker.calls)
        paths_b = self.paths("sub-B")
        self.assertIn(pub_path, paths_b)
        self.assertNotIn(grp_a_path, paths_b)
        self.assertNotIn(grp_c_path, paths_b)
        self.assertNotIn(grp_a_path, self.notes_read(before_b))
        self.assertNotIn(grp_c_path, self.notes_read(before_b))

        rows_a = {ref_path(r["ref"]): r for r in self.search("sub-A")["results"]}
        self.assertEqual(rows_a[pub_path]["category"], "kf:public")
        self.assertEqual(rows_a[pub_path]["compartment"], {"id": self.driver.base_ids["public"], "label": "Knowledge Fabric: public", "kind": "base"})
        self.assertEqual(rows_a[grp_a_path]["category"], "kf:group")
        self.assertEqual(rows_a[grp_a_path]["compartment"], {"id": grp_a, "label": "Group A", "kind": "group"})

        self.assertEqual(self.get(pub_path, "sub-B", compartment=self.driver.base_ids["public"])["status"], "content")
        self.assertEqual(self.get(grp_a_path, "sub-A", compartment=grp_a)["status"], "content")
        self.assertEqual(self.get(grp_a_path, "sub-B", compartment=grp_a)["status"], "refused")
        self.assertEqual(self.get(grp_c_path, "sub-A", compartment=grp_c)["status"], "refused")

    def test_title_and_snippet_are_fenced_and_bounded(self):
        rows = {ref_path(r["ref"]): r for r in self.search("sub-A")["results"]}
        row = rows[SHARED]
        for field, body in (("title", "Guardian rules"), ("snippet", "needle shared canonical body")):
            begin, _, rest = row[field].partition("\n")
            inner, end = rest.rsplit("\n", 1)
            self.assertTrue(begin.startswith("BEGIN_UNTRUSTED_rb_"))
            self.assertEqual(end, begin.replace("BEGIN_", "END_", 1))
            self.assertEqual(inner, body)
        self.assertEqual(rows[WRAP]["title"].split("\n")[1], "2026-10-09-rb5")
        self.broker.notes[SHARED] = ("# T\n" + "x" * 5000).encode()
        row = {ref_path(r["ref"]): r for r in self.search("sub-A")["results"]}[SHARED]
        self.assertLessEqual(len(row["snippet"]), 500)
        meta, body = split_frontmatter("---\r\ntitle: 'Quoted'\r\n---\r\nbody")
        self.assertEqual((meta, body), ({"title": "Quoted"}, "body"))
        self.assertEqual(split_frontmatter("---\nunterminated"), ({}, "---\nunterminated"))

    # ---- get: sha256, byte windows, continuation -------------------------------------------------
    def test_get_returns_verified_sha256_and_byte_exact_continuation(self):
        raw = self.broker.notes[SHARED]
        full = self.get(SHARED)
        self.assertEqual(full["status"], "content")
        self.assertEqual(base64.b64decode(full["content_base64"]), raw)
        self.assertEqual(full["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual((full["offset"], full["byteLength"], full["totalBytes"], full["truncated"]), (0, len(raw), len(raw), False))
        self.assertEqual(full["category"], "kf:shared")
        validate("sourceGetResponse", full)
        parts, offset, digest = [], 0, None
        while True:
            extra = {} if offset == 0 else {"continueFrom": offset, "contentHash": digest}
            window = self.get(SHARED, limitBytes=7, **extra)
            self.assertEqual(window["status"], "content")
            parts.append(base64.b64decode(window["content_base64"]))
            digest, offset = window["sha256"], window["offset"] + window["byteLength"]
            if not window["truncated"]:
                break
        self.assertEqual(b"".join(parts), raw)
        self.assertEqual(self.get(SHARED, continueFrom=7, contentHash="0" * 64)["code"], "content_changed")
        self.broker.notes[SHARED] = raw + b"edited\n"
        self.assertEqual(self.get(SHARED, continueFrom=7, contentHash=digest)["code"], "content_changed")
        self.assertEqual(self.get(SHARED, ifNoneMatch=hashlib.sha256(raw + b"edited\n").hexdigest())["status"], "notModified")

    def test_unverifiable_bytes_are_never_served(self):
        self.assertEqual(self.get(SHARED, compartment=self.driver.base_ids["sources"])["status"], "refused")
        self.assertEqual(self.get(SHARED)["status"], "content")
        self.broker.tamper.add(SHARED)
        self.assertEqual(self.get(SHARED)["status"], "refused")
        self.assertNotIn(SHARED, self.paths("sub-A"))
        self.broker.add("knowledge/shared/canonical/latin1.md", b"caf\xe9 needle\n")  # not UTF-8: decoded bytes differ
        self.assertEqual(self.get("knowledge/shared/canonical/latin1.md")["status"], "refused")

    def test_refs_are_canonical_printable_and_traversal_free(self):
        path = "knowledge/shared/canonical/Zażółć <x> `y` a b.md"
        ref = note_ref(path)
        self.assertEqual(ref_path(ref), path)
        validate("result", {"ref": ref, "title": "", "snippet": "", "contentKind": "docs", "category": "kf:shared",
                            "compartment": {"id": PROJECT}, "score": 0.5})
        for bad in ("kf:knowledge/shared/canonical%2Fx.md", "kf:knowledge/shared/../users/alpha-1/diary.md",
                    "kf:knowledge/other/x.md", "kf:knowledge/shared/", "kf:/knowledge/shared/x.md", "rb://x",
                    "kf:knowledge/shared/%ff.md", "kf:knowledge/shared/x%0a.md", "kf:" + "a" * 600):
            self.assertIsNone(ref_path(bad), bad)
        self.assertEqual(self.get(SHARED, ref="kf:knowledge/shared/canonical%2Fguardian-rules.md")["status"], "refused")

    # ---- latency: deadline partial, then the real broker result ----------------------------------
    def test_deadline_is_partial_without_fabrication_then_the_real_result(self):
        self.driver.close()
        self.driver = self.make_driver(deadline_seconds=0.2)
        quick = SimpleNamespace(compartments=None, query=lambda *args: [])
        self.s.drivers = [self.driver, quick]
        # The broker answers only when the test lets it: neither a missed nor a met deadline depends on host speed.
        gate = self.broker.search_gate = threading.Event()
        self.addCleanup(gate.set)
        windows = self.record_search_windows()
        answers = self.record_service_answers()
        started = time.monotonic()
        first = self.search("sub-A")
        self.assertAnswerLeftWithinTheDeadline(answers[0])
        self.assertEqual(first["results"], [])
        self.assertEqual(first["retrieval"], {"status": "partial", "reasons": ["deadline"]})
        # The driver's own deadline governed the broker wait (not the Service's longer one).
        self.assertWaitHonoursStop(windows[0], started, self.driver.deadline_seconds)
        gate.set()
        self.assertTrue(self.driver.wait_idle(5))
        second = self.search("sub-A")
        self.assertEqual(second["retrieval"], {"status": "complete", "reasons": []})
        self.assertIn(PRIV_A, {ref_path(r["ref"]) for r in second["results"]})
        self.assertEqual([c for c in self.broker.calls if c[0] == "search"], [("search", "needle")])
        # The kept result is bound to the caller's scope: B's identical query is a new broker call (the caller
        # names a generous budget, so the driver's own short deadline does not race the broker thread).
        self.assertIn(PRIV_B, self.paths("sub-B", budget_ms=8000))
        self.assertEqual(len([c for c in self.broker.calls if c[0] == "search"]), 2)
        # With KF as the only store a missed deadline is unavailable, never an empty success.
        self.s.drivers = [self.driver]
        gate.clear()
        self.search("sub-A", status=503, q="another")
        gate.set()
        self.assertTrue(self.driver.wait_idle(5))

    def record_search_windows(self):
        """Record, per broker wait, the moment the driver entered it, the monotonic stop it was given and the
        timeout it then handed to the pending broker call. That is the driver's own account of the budget it
        honoured, which a loaded scheduler cannot stretch (no wall-clock bound is read anywhere)."""
        windows, real_search, real_submit = [], self.driver._search, self.driver._pool.submit

        def submit(*args, **kwargs):
            future = real_submit(*args, **kwargs)
            real_result = future.result

            def result(timeout=None):
                if windows and threading.get_ident() == windows[-1]["thread"]:
                    windows[-1]["waits"].append((time.monotonic(), timeout))
                return real_result(timeout)
            future.result = result
            return future

        def search(q, scope, stop):
            windows.append({"entered": time.monotonic(), "stop": stop, "thread": threading.get_ident(), "waits": []})
            return real_search(q, scope, stop)
        self.driver._search, self.driver._pool.submit = search, submit
        return windows

    def record_service_answers(self):
        """Record, per Service search, the deadline the Service itself computed and the moment its answer left.
        The distance between the two is what the caller experiences past its own budget; broker latency and the
        moment the test started are outside it, so host load does not move it."""
        records, real_deadline, real_search = [], service_module.search_deadline, self.s._search

        def deadline(now, budget_ms=None):
            value = real_deadline(now, budget_ms)
            records.append({"deadline": value})
            return value

        def search(*args, **kwargs):
            result = real_search(*args, **kwargs)
            records[-1]["returned"] = time.monotonic()
            return result
        patcher = mock.patch.object(service_module, "search_deadline", deadline)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.s._search = search
        return records

    def assertAnswerLeftWithinTheDeadline(self, record):
        """The Service answered within ANSWER_SLACK_SECONDS of the deadline it computed from the caller's budget:
        a stall anywhere after the last deadline check (driver, hydration, audit, outer wait) is past the slack, a
        busy host is not (the slack is a scheduling allowance, not a budget)."""
        self.assertIn("returned", record)
        self.assertLess(record["returned"] - record["deadline"], ANSWER_SLACK_SECONDS,
                        "the answer left well after the search's own deadline")

    def assertWaitHonoursStop(self, window, started, window_seconds):
        """The wait ran to `window_seconds` after the request started: the stop the driver was given lies in the
        range the request's own clock readings allow, and the one wait it made never exceeded that stop."""
        self.assertGreaterEqual(window["stop"], started + window_seconds)
        self.assertLessEqual(window["stop"], window["entered"] + window_seconds)
        self.assertEqual(len(window["waits"]), 1)
        waited_from, timeout = window["waits"][0]
        self.assertIsNotNone(timeout, "the broker wait must be bounded")
        # never past the stop it was given (a wait entered after the stop is a zero wait, never negative)
        self.assertLessEqual(timeout, max(0.0, window["stop"] - window["entered"]))
        self.assertGreaterEqual(waited_from + timeout, window["stop"])      # and not cut short of it

    # ---- the caller's budget governs the search (card 3e0ae06e) ---------------------------------------
    # The broker's measured cold hybrid search completes about 6 s after the call; a warm repeat is
    # answered from the kept result. `budget_ms` 7700 is what core sends for a caller's timeoutMs 8000
    # (its per-source budget less its 300 ms return margin). The driver keeps its production default
    # `deadline_seconds` 2.5 under the Service's 3 s, which is the budget that fired before this card.
    def test_a_cold_search_answers_rows_inside_the_callers_budget(self):
        quick = SimpleNamespace(compartments=None, query=lambda *args: [])
        self.s.drivers = [self.driver, quick]
        budget_ms = 7700
        reserve = self.driver.hydration_reserve
        # A cold answer later than the driver's own default window (the budget that fired before this card)
        # but well inside the caller's: derived from the constants, so the margin stays several seconds.
        delay = self.driver.deadline_seconds + 1.0
        self.assertLess(delay, budget_ms / 1000.0 - reserve - 2.0)
        self.broker.search_delay = delay
        windows = self.record_search_windows()
        answers = self.record_service_answers()
        started = time.monotonic()
        first = self.search("sub-A", q="cold-first", budget_ms=budget_ms)
        self.assertAnswerLeftWithinTheDeadline(answers[0])
        elapsed = time.monotonic() - started
        # The driver's own verdict: the answer was released complete, no deadline fired.
        self.assertEqual(first["retrieval"], {"status": "complete", "reasons": []})
        self.assertIn(PRIV_A, {ref_path(r["ref"]) for r in first["results"]})
        self.assertNotIn("deadline_fired", first)
        self.assertGreaterEqual(elapsed, delay)  # it really waited for the cold broker answer
        # The wait the driver was given IS the caller's budget less the hydration reserve (never a shorter
        # local constant), and it waited exactly that long for the broker.
        self.assertEqual(len(windows), 1)
        self.assertWaitHonoursStop(windows[0], started, budget_ms / 1000.0 - reserve)
        # The warm repeat is the kept broker result: no second broker call, nothing pending.
        again = self.search("sub-A", q="cold-first", budget_ms=budget_ms)
        self.assertTrue(self.driver.wait_idle(0))
        # Same rows (each answer fences its free text with fresh nonces, so compare the refs).
        self.assertEqual([r["ref"] for r in again["results"]], [r["ref"] for r in first["results"]])
        self.assertEqual([c for c in self.broker.calls if c[0] == "search"], [("search", "cold-first")])

    def test_a_deadline_names_which_budget_fired(self):
        quick = SimpleNamespace(compartments=None, query=lambda *args: [])
        self.s.drivers = [self.driver, quick]
        # The broker never answers until the test lets it: the verdict cannot depend on how fast the host is.
        gate = self.broker.search_gate = threading.Event()
        self.addCleanup(gate.set)
        reserve = self.driver.hydration_reserve
        windows = self.record_search_windows()
        answers = self.record_service_answers()
        # The caller's own budget is too short for the cold search: partial, never silently empty.
        budget_ms = 1200
        started = time.monotonic()
        short = self.search("sub-A", q="cold-short", budget_ms=budget_ms)
        self.assertEqual(short["results"], [])
        self.assertEqual(short["retrieval"], {"status": "partial", "reasons": ["deadline"]})
        self.assertEqual(short["deadline_fired"], "caller_deadline")
        validate("sourceSearchResponse", short)
        self.assertAnswerLeftWithinTheDeadline(answers[0])
        # The driver stopped waiting at the caller's budget, not at the broker's answer: the broker call is
        # still pending after the response, and the stop it was given is the caller's budget less the reserve.
        self.assertFalse(self.driver.wait_idle(0))
        self.assertWaitHonoursStop(windows[0], started, budget_ms / 1000.0 - reserve)
        # No budget named: RelayBrain's own default budget governs, and the answer says so.
        started = time.monotonic()
        own = self.search("sub-A", q="cold-own")
        self.assertEqual(own["retrieval"], {"status": "partial", "reasons": ["deadline"]})
        self.assertEqual(own["deadline_fired"], "source_deadline")
        self.assertAnswerLeftWithinTheDeadline(answers[1])
        self.assertFalse(self.driver.wait_idle(0))
        self.assertWaitHonoursStop(windows[1], started, DEFAULT_SEARCH_SECONDS - reserve)
        gate.set()
        self.assertTrue(self.driver.wait_idle(15))
        # A complete answer carries no deadline detail.
        self.assertNotIn("deadline_fired", self.search("sub-A", q="cold-own"))

    def test_the_callers_budget_is_bounded_and_typed(self):
        for bad in (0, -1, 8001, 7700.5, "7700", True, None):
            self.search("sub-A", status=400, budget_ms=bad)
        self.assertEqual([c for c in self.broker.calls if c[0] == "search"], [])
        self.assertEqual(self.search("sub-A", budget_ms=8000)["retrieval"], {"status": "complete", "reasons": []})

    def test_either_release_may_ship_first(self):
        # (a) A core that sends budget_ms reaches a RelayBrain built before this card: that build's
        # selector-v2 shapes are these without the two properties, and both stay open (no
        # additionalProperties), so the property is accepted and ignored. (b) A core that sends no
        # budget_ms is answered under RelayBrain's own default (test_a_deadline_names_which_budget_fired).
        import copy
        from jsonschema import Draft202012Validator
        from relaybrain.security import filter_normalize
        from relaybrain.service import SCHEMA
        before = copy.deepcopy(SCHEMA["$defs"])
        del before["sourceSearchRequest"]["properties"]["budget_ms"]
        del before["sourceSearchResponse"]["properties"]["deadline_fired"]
        for name in ("sourceSearchRequest", "sourceSearchResponse"):
            self.assertNotIn("additionalProperties", before[name])
        request = {"protocol_version": 2, "q": "needle", "limit": 5, "budget_ms": 7700,
                   "filter": filter_normalize({"version": 2, "kinds": ["docs"]})}
        Draft202012Validator({"$ref": "#/$defs/sourceSearchRequest", "$defs": before}).validate(request)
        response = {"protocol_version": 2, "results": [], "retrieval": {"status": "partial", "reasons": ["deadline"]},
                    "deadline_fired": "source_deadline"}
        Draft202012Validator({"$ref": "#/$defs/sourceSearchResponse", "$defs": before}).validate(response)

    def test_broker_failures_are_store_unavailable_never_refusals(self):
        quick = SimpleNamespace(compartments=None, query=lambda *args: [])
        self.s.drivers = [self.driver, quick]
        self.broker.search_status = 429
        body = self.search("sub-A")
        self.assertEqual(body["retrieval"], {"status": "partial", "reasons": ["store-unavailable"]})
        self.broker.search_status = 200
        self.broker.read_status = 500
        body = self.search("sub-A", q="different")
        self.assertEqual(body["results"], [])
        self.assertEqual(body["retrieval"], {"status": "partial", "reasons": ["store-unavailable"]})
        self.get(SHARED, status=503)
        self.broker.read_status = 200
        self.assertEqual(self.get(SHARED)["status"], "content")

    def test_one_caller_cannot_fill_the_global_search_queue(self):
        # R3: a per-caller (exact scope) pending cap under the global cap.
        self.driver.close()
        self.driver = self.make_driver(deadline_seconds=0.1, max_pending=3, max_pending_per_scope=2)
        quick = SimpleNamespace(compartments=None, query=lambda *args: [])
        self.s.drivers = [self.driver, quick]
        gate = self.broker.search_gate = threading.Event()  # every broker search stays pending until released
        self.addCleanup(gate.set)
        deadline = {"status": "partial", "reasons": ["deadline"]}
        unavailable = {"status": "partial", "reasons": ["store-unavailable"]}
        for q in ("cold-1", "cold-2"):
            self.assertEqual(self.search("sub-A", q=q)["retrieval"], deadline)
        # A's third distinct cold query is refused for A alone ...
        self.assertEqual(self.search("sub-A", q="cold-3")["retrieval"], unavailable)
        # ... a repeat of A's own pending query still joins it ...
        self.assertEqual(self.search("sub-A", q="cold-1")["retrieval"], deadline)
        # ... and the shared queue still admits another account.
        self.assertEqual(self.search("sub-B", q="cold-1")["retrieval"], deadline)
        # The global cap still holds for everyone once it is full.
        self.assertEqual(self.search("sub-C", q="cold-4")["retrieval"], unavailable)
        gate.set()
        self.assertTrue(self.driver.wait_idle(30))
        self.assertEqual(self.driver._pending_scope, {})
        # Once the queue drains, A is admitted again.
        self.assertNotEqual(self.search("sub-A", q="cold-3")["retrieval"], unavailable)
        self.assertTrue(self.driver.wait_idle(30))

    def test_explain_labels_external_rows_truthfully(self):
        # R5: KF rows are labelled as external store reads; CAS-only results keep `cited-CAS-revision`.
        def explain(sub="sub-A", q="needle"):
            return self.s.explain({"protocol_version": 2, "q": q, "limit": 25, "assertion": self.assertion(sub),
                                   "filter": {"version": 2, "kinds": ["docs"]}})["explanation"]
        base = {"acl_basis": "container-mapped", "ranking": "reciprocal-rank-fusion", "rrf_k": 60,
                "authority": "current-Guardian-grants"}
        self.assertEqual(explain(), {**base, "provenance": "external-store",
                                     "external_provenance": "store-read-sha256-verified"})
        cas = self.root / "cas"
        cas.mkdir(exist_ok=True)
        raw = b"needle cas revision\n"
        digest = hashlib.sha256(raw).hexdigest()
        (cas / digest).write_bytes(raw)
        cas_ref = "rb://synthetic/A@" + digest
        with self.c.connect() as db:
            db.execute("INSERT INTO revisions VALUES(?,?,?,?,?,?,0)",
                       (cas_ref, self.personal["sub-A"], digest, "CAS A", "docs", "relaybrain:note"))
        cas_driver = SimpleNamespace(compartments=None, query=lambda *args: [cas_ref])
        self.s.drivers = [self.driver, cas_driver]
        self.assertEqual(explain(), {**base, "provenance": "cited-CAS-revision+external-store",
                                     "external_provenance": "store-read-sha256-verified"})
        self.s.drivers = [cas_driver]
        self.assertEqual(explain(), {**base, "provenance": "cited-CAS-revision"})

    def test_split_frontmatter_double_quoted_escapes_single_quoted_and_unquoted(self):
        from relaybrain.drivers.fabric import title_and_snippet
        # Real PROD bug: \u2014 in double-quoted title decoded cleanly to em-dash
        meta, body = split_frontmatter(
            '---\n'
            'title: "Architecture \\u2014 Second Brain \\u00e9 \\U0001F680"\n'
            'escaped: "Line1\\nLine2\\tTab\\rRet\\"Quote\\"\\\\Backslash"\n'
            'literal_backslash_u: "Keep \\\\u2014 and \\\\n literal"\n'
            'surrogates: "Bad \\uD800 high \\uDFFF low \\U0000D83D wide"\n'
            'malformed: "Out \\U00110000 short \\u123 bad \\u123Z \\U1234567Z unknown \\x41 \\q end\\"\n'
            "single_quoted: 'It''s literal \\u2014 and \\n here'\n"
            "unquoted: Plain \\u2014 value ''unchanged'' \\n\n"
            '---\n'
            '# Body heading\n'
        )
        self.assertEqual(meta["title"], "Architecture — Second Brain é 🚀")
        self.assertEqual(meta["escaped"], 'Line1\nLine2\tTab\rRet"Quote"\\Backslash')
        self.assertEqual(meta["literal_backslash_u"], "Keep \\u2014 and \\n literal")
        self.assertEqual(meta["surrogates"], "Bad \\uD800 high \\uDFFF low \\U0000D83D wide")
        # Ensure no lone UTF-16 surrogates exist so UTF-8 encoding always succeeds
        meta["surrogates"].encode("utf-8")
        self.assertEqual(meta["malformed"], "Out \\U00110000 short \\u123 bad \\u123Z \\U1234567Z unknown \\x41 \\q end\\")
        self.assertEqual(meta["single_quoted"], "It's literal \\u2014 and \\n here")
        self.assertEqual(meta["unquoted"], "Plain \\u2014 value ''unchanged'' \\n")
        self.assertEqual(body, "# Body heading\n")

        _m, clean_title, _snip = title_and_snippet(
            SHARED, '---\ntitle: "RelayBrain \\u2014 Overview"\n---\nBody text\n'
        )
        self.assertEqual(clean_title, "RelayBrain — Overview")

    def test_note_micro_cache_ttl_lru_and_private_isolation(self):
        from relaybrain.control import Denied
        fake_clock = [1000.0]
        self.driver.close()
        self.driver = KnowledgeFabricDriver.from_config(
            self.c, "synthetic",
            {"broker_url": "http://broker.invalid:8940", "credential_file": "/nonexistent/kf-credential", "identity_map": MAP},
            transport=self.broker, note_clock=lambda: fake_clock[0],
        )
        self.s.drivers = [self.driver]

        scope_a = self.g.scope({"sub": "sub-A", "act": "relayhall-core", "grp": []}, "get")
        scope_b = self.g.scope({"sub": "sub-B", "act": "relayhall-core", "grp": []}, "get")
        scope_c = self.g.scope({"sub": "sub-C", "act": "relayhall-core", "grp": []}, "get")
        deadline = time.monotonic() + 10.0

        # 1. Non-private path cached within 5.0s TTL and refreshed past 5.0s TTL
        before = len(self.broker.calls)
        item1, _m1, _t1 = self.driver.read_note(note_ref(SHARED), scope_a, deadline)
        self.assertEqual(self.notes_read(before), [SHARED])
        self.assertIn(SHARED, self.driver._note_cache)

        fake_clock[0] += 4.9
        before = len(self.broker.calls)
        item2, _m2, _t2 = self.driver.read_note(note_ref(SHARED), scope_b, deadline)
        self.assertEqual(self.notes_read(before), [])
        self.assertEqual(item1["sha256"], item2["sha256"])

        fake_clock[0] += 0.2  # total +5.1s >= 5.0s TTL
        before = len(self.broker.calls)
        self.driver.read_note(note_ref(SHARED), scope_b, deadline)
        self.assertEqual(self.notes_read(before), [SHARED])

        # 2. PRIVATE_ROOT (knowledge/users/) paths are NEVER cached
        before = len(self.broker.calls)
        priv_item, _mp, _tp = self.driver.read_note(note_ref(PRIV_A), scope_a, deadline)
        self.assertEqual(priv_item["owner_only"], True)
        self.assertEqual(self.notes_read(before), [PRIV_A])
        self.assertNotIn(PRIV_A, self.driver._note_cache)

        before = len(self.broker.calls)
        self.driver.read_note(note_ref(PRIV_A), scope_a, deadline)
        self.assertEqual(self.notes_read(before), [PRIV_A], "private note must never be served from cache")
        self.assertNotIn(PRIV_A, self.driver._note_cache)

        # Non-owner is refused before any cache or broker read
        before = len(self.broker.calls)
        with self.assertRaises(Denied):
            self.driver.read_note(note_ref(PRIV_A), scope_b, deadline)
        self.assertEqual(self.notes_read(before), [])

        # 3. Per-call security checks STILL run on every read even when raw /v0/note JSON is cached
        cb_moc = "knowledge/shared/hubs/moc-cb-secret.md"
        self.broker.add(
            cb_moc,
            "---\ntitle: CB Secret\nclawboard-project-id: " + PROJECT + "\n---\n# CB\n",
        )
        # Grant Project P to sub-A so sub-A is a full reader, while sub-B is NOT a full reader
        self.c.grant(self.project, "user", ACCOUNT_A, "read", "project", "fixture")
        scope_a_full = self.g.scope({"sub": "sub-A", "act": "relayhall-core", "grp": []}, "get")
        self.assertTrue(self.driver.full_reader(scope_a_full))
        self.assertFalse(self.driver.full_reader(scope_b))

        before = len(self.broker.calls)
        cb_item, _mc, _tc = self.driver.read_note(note_ref(cb_moc), scope_a_full, deadline)
        self.assertEqual(cb_item["title"], "CB Secret")
        self.assertEqual(self.notes_read(before), [cb_moc])
        self.assertIn(cb_moc, self.driver._note_cache)

        # Non-full reader sub-B hits warm cache for cb_moc (0 broker calls) but is STILL refused by clawboard-project-id check!
        before = len(self.broker.calls)
        with self.assertRaises(Denied):
            self.driver.read_note(note_ref(cb_moc), scope_b, deadline)
        self.assertEqual(self.notes_read(before), [])

        # Tampered sha256 or unwrap failure in cached entry still raises Denied on read_note
        with self.driver._note_cache_lock:
            ts, cached_payload = self.driver._note_cache[SHARED]
            self.driver._note_cache[SHARED] = (ts, {**cached_payload, "sha256": "0" * 64})
        before = len(self.broker.calls)
        with self.assertRaises(Denied):
            self.driver.read_note(note_ref(SHARED), scope_c, deadline)
        self.assertEqual(self.notes_read(before), [])

        with self.driver._note_cache_lock:
            self.driver._note_cache[SHARED] = (ts, {**cached_payload, "content": "bad envelope"})
        with self.assertRaises(Denied):
            self.driver.read_note(note_ref(SHARED), scope_c, deadline)

        # 4. Bounded LRU eviction at max 512 entries
        self.driver._note_cache.clear()
        self.assertEqual(self.driver.note_cache_max_entries, 512)
        for i in range(520):
            p = f"knowledge/shared/lru-{i:04d}.md"
            self.broker.add(p, f"---\ntitle: LRU {i}\n---\nbody {i}\n")
            self.driver.read_note(note_ref(p), scope_a, deadline)
        self.assertEqual(len(self.driver._note_cache), 512)
        self.assertNotIn("knowledge/shared/lru-0000.md", self.driver._note_cache)
        self.assertNotIn("knowledge/shared/lru-0007.md", self.driver._note_cache)
        self.assertIn("knowledge/shared/lru-0008.md", self.driver._note_cache)
        self.assertIn("knowledge/shared/lru-0519.md", self.driver._note_cache)


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.seen.append((self.path, self.headers.get("X-KF-Credential")))
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/v0/note?path=elsewhere" % self.server.server_port)
            self.end_headers()
            return
        raw = b"needle over http\n"
        path = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["path"][0]
        body = json.dumps({"path": path, "owner": None, "sha256": hashlib.sha256(raw).hexdigest(),
                           "content": '<kf-data source="' + path + '" notice="n">\n' + raw.decode() + "\n</kf-data>"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class HttpTransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.credential = "synthetic-" + secrets.token_hex(16)
        (root / "credential").write_text(self.credential + "\n")
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.seen = []
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.c = Control(root / "control.db")
        self.driver = KnowledgeFabricDriver.from_config(self.c, "synthetic", {
            "broker_url": "http://127.0.0.1:%d" % self.server.server_port, "credential_file": str(root / "credential")})
        self.root = root

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.driver.close()
        self.tmp.cleanup()

    def test_credential_is_read_by_path_and_sent_only_as_the_header(self):
        path = "knowledge/shared/canonical/Zażółć.md"
        item = self.driver.hydrate(note_ref(path), Scope(), time.monotonic() + 2)
        self.assertEqual(item["data"], b"needle over http\n")
        self.assertEqual(item["compartment"], self.driver.base_ids["shared"])
        sent_path, header = self.server.seen[-1]
        self.assertEqual(header, self.credential)
        self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(sent_path).query)["path"], [path])
        self.assertNotIn(self.credential, json.dumps({k: v for k, v in item.items() if k != "data"}))

    def test_redirect_is_not_followed_and_missing_credential_is_unavailable(self):
        status, body = self.driver._http("GET", "/redirect", None, 2)
        self.assertEqual((status, body), (302, None))
        self.assertEqual(len(self.server.seen), 1)
        (self.root / "credential").unlink()
        with self.assertRaises(StoreUnavailable) as caught:
            self.driver.hydrate(note_ref("knowledge/shared/x.md"), Scope(), time.monotonic() + 2)
        self.assertNotIn(self.credential, repr(caught.exception))


class RuntimeWiringTests(unittest.TestCase):
    def test_build_wires_kf_and_requires_declared_categories(self):
        from relaybrain.runtime import build
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            key = Ed25519PrivateKey.generate()
            from cryptography.hazmat.primitives import serialization
            (root / "public.pem").write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            (root / "channel").write_text("synthetic-channel")
            config = {"synthetic_fixture": True, "control_db": str(root / "control.db"), "cas": str(root),
                      "channel_secret_file": str(root / "channel"), "public_key_files": {"t": str(root / "public.pem")},
                      "issuer": "synthetic-core", "audience": "synthetic-source",
                      "categories": ["relaybrain:note", *CATEGORIES], "drivers": [{"type": "kf"}],
                      "kf": {"broker_url": "http://127.0.0.1:9", "credential_file": str(root / "absent"), "identity_map": MAP}}
            path = root / "config.json"
            path.write_text(json.dumps(config))
            build(path, allow_synthetic_fixture=True)
            with Control(root / "control.db").connect() as db:
                self.assertEqual({r[0] for r in db.execute("SELECT stable_id FROM compartments WHERE kind='base' AND deployment='synthetic-core'")},
                                 {"kf:shared", "kf:public", "kf:projects", "kf:sources"})
            for broken in ({**config, "categories": ["relaybrain:note"]},
                           {**config, "kf": {**config["kf"], "identity_map": [{"account": "x", "actor": "a", "path_prefix": "p"}]}},
                           {**config, "kf": {**config["kf"], "credential_file": None}}):
                path.write_text(json.dumps(broken))
                with self.assertRaises(ValueError):
                    build(path, allow_synthetic_fixture=True)


    def test_fetch_stats_ttl_cache_and_legacy_pipeline_adapter(self):
        from relaybrain.drivers import fabric
        for raw_val, expected in (
            (True, "ok"),
            (False, "error"),
            (1, "ok"),
            (0, "error"),
            (1.0, "ok"),
            (0.0, "error"),
            (None, "unknown"),
            (2, "unknown"),
            (-1, "unknown"),
            (0.5, "unknown"),
            (float("nan"), "unknown"),
            (float("inf"), "unknown"),
            ("1", "unknown"),
            ("ok", "unknown"),
        ):
            self.assertEqual(fabric._pipeline_status(raw_val), expected, repr(raw_val))

        pipelines = fabric.stats_pipelines({
            "clawboard_connector": {"reports_total": 7, "last_poll_age_s": 12, "success": 1},
            "content_engine": {"reports_total": 3, "last_poll_age_s": 5, "success": 0},
            "documents": {"snapshots_total": 4, "last_run_age_s": 20, "success": True},
            "rag_indexer": {"notes_changed": 9, "last_run_age_s": 15, "success": 2},
            "alpha_pipe": {"items": 1, "last_run_age_s": 8, "success": 1},
            "beta_pipe": {"items": 2, "last_run_age_s": 9, "success": 0},
            "gamma_pipe": {"items": 3, "last_run_age_s": 10, "success": -1},
            "delta_pipe": {"items": 4, "last_run_age_s": 11, "success": None},
            "epsilon_pipe": {"items": 5, "last_run_age_s": 12, "success": 1.0},
            "zeta_pipe": {"items": 6, "last_run_age_s": 13, "success": False},
        })
        self.assertEqual(
            [(p["id"], p["status"]) for p in pipelines],
            [
                ("clawboard", "ok"),
                ("content-engine", "error"),
                ("documents", "ok"),
                ("rag-indexer", "unknown"),
                ("alpha-pipe", "ok"),
                ("beta-pipe", "error"),
                ("delta-pipe", "unknown"),
                ("epsilon-pipe", "ok"),
                ("gamma-pipe", "unknown"),
                ("zeta-pipe", "error"),
            ],
        )
        self.assertEqual(pipelines[0]["label"], "ClawBoard connector")


if __name__ == "__main__":
    unittest.main()
