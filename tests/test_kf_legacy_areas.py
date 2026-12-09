"""Slice M: `legacy_base_owner` (+ `legacy_routes`) on the Knowledge Fabric driver, and its read-only dry run.

Synthetic broker double and synthetic identities only (the FakeBroker of test_kf_driver). Every check that the
setting closes something is paired with a mutation control that reopens it, so the assertion is load-bearing."""
import json, pathlib, tempfile, time, unittest
from types import SimpleNamespace
from unittest import mock

from relaybrain import legacy_areas
from relaybrain.control import Denied
from relaybrain.drivers import fabric, vault_notes
from relaybrain.drivers.fabric import LegacyAreas, note_ref, ref_path
from relaybrain.governor import Governor, Refusal

import test_kf_driver as kf_base
from test_kf_driver import (ACCOUNT_A, ACCOUNT_B, ACCOUNT_C, HUB, MOC, PRIV_A, PRIV_B, PROJ_META, PROJ_PLAIN, PROJECT,
                            SHARED, SOURCE, WRAP)

GROUP = "00000000-0000-4000-8000-000000000201"
LEGACY = {SHARED, WRAP, SOURCE, PROJ_PLAIN}     # the untagged old-area notes of the fixture
SOURCE_DIR = SOURCE.rsplit("/", 2)[0] + "/"     # the fixture source note's second-level folder


class LegacyOwnerTests(kf_base.KnowledgeFabricTests):
    """The base fixture (accounts A, B, C; C reads Project P) with the slice M setting on: owner = A."""

    def setUp(self):
        super().setUp()
        self.driver.close()
        self.driver = self.make_driver(legacy_base_owner=ACCOUNT_A)
        self.s.drivers = [self.driver]

    def use(self, **settings):
        self.driver.close()
        self.driver = self.make_driver(**settings)
        self.s.drivers = [self.driver]

    def scope(self, sub):
        return self.g.scope(self.g.verify(self.assertion(sub)))

    # ---- the setting itself ----------------------------------------------------------------------------------------
    def test_invalid_setting_refuses_to_start(self):
        good = {"prefix": "knowledge/shared/canonical/", "to": "public"}
        for bad in ({"legacy_base_owner": "A"}, {"legacy_base_owner": ACCOUNT_A.upper()}, {"legacy_base_owner": None},
                    {"legacy_routes": []},                                            # routes without an owner
                    {"legacy_base_owner": ACCOUNT_A, "legacy_routes": {}},
                    {"legacy_base_owner": ACCOUNT_A, "legacy_routes": [{**good, "to": "everyone"}]},
                    {"legacy_base_owner": ACCOUNT_A, "legacy_routes": [{**good, "to": "group:" + GROUP.replace("0201", "020A")}]},
                    {"legacy_base_owner": ACCOUNT_A, "legacy_routes": [{**good, "to": "personal:" + ACCOUNT_B}]},
                    {"legacy_base_owner": ACCOUNT_A, "legacy_routes": [{**good, "prefix": "knowledge/public/"}]},
                    {"legacy_base_owner": ACCOUNT_A, "legacy_routes": [{**good, "prefix": "knowledge/users/x/"}]},
                    {"legacy_base_owner": ACCOUNT_A, "legacy_routes": [{**good, "prefix": "knowledge/shared"}]},
                    {"legacy_base_owner": ACCOUNT_A, "legacy_routes": [{**good, "prefix": "knowledge/shared/../x/"}]},
                    {"legacy_base_owner": ACCOUNT_A, "legacy_routes": [{**good, "select": "docs"}]},
                    {"legacy_base_owner": ACCOUNT_A, "legacy_routes": [{**good, "extra": 1}]},
                    {"legacy_base_owner": ACCOUNT_A, "legacy_routes": [good, dict(good)]},
                    {"legacy_base_owner": ACCOUNT_A, "legacy_routes": [good] * 65}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.make_driver(**bad).close()
        # Non-vacuity: the same shapes, valid, start.
        self.make_driver(legacy_base_owner=ACCOUNT_A, legacy_routes=[
            {**good, "select": "maps"}, good, {"prefix": "knowledge/sources/", "to": "project:" + PROJECT},
            {"prefix": "knowledge/projects/x/", "to": "group:" + GROUP}, {"prefix": "knowledge/shared/", "to": "owner"}]).close()

    def test_shadowed_route_refuses_to_start_naming_both(self):
        hubs = {"prefix": "knowledge/shared/hubs/", "to": "owner"}
        maps = {"prefix": "knowledge/shared/", "select": "maps", "to": "group:" + GROUP}
        broad = {"prefix": "knowledge/shared/", "to": "public"}
        for routes, later, earlier in (
                ([broad, hubs], "route 2 (knowledge/shared/hubs/, select all)", "route 1 (knowledge/shared/, select all)"),
                ([maps, hubs], "route 2 (knowledge/shared/hubs/, select all)", "route 1 (knowledge/shared/, select maps)"),
                ([broad, {**hubs, "select": "maps"}], "route 2", "route 1"),
                ([broad, {**broad, "select": "maps", "to": "owner"}], "route 2 (knowledge/shared/, select maps)",
                 "route 1 (knowledge/shared/, select all)")):
            with self.assertRaises(ValueError) as refused:
                self.make_driver(legacy_base_owner=ACCOUNT_A, legacy_routes=routes).close()
            self.assertIn("shadowed", str(refused.exception))
            self.assertIn(later, str(refused.exception))
            self.assertIn(earlier, str(refused.exception))
        # Mutation control: without the order check the review's example starts, and its owner exception is dead.
        with mock.patch.object(LegacyAreas, "check_order", staticmethod(lambda routes: None)):
            dead = LegacyAreas(ACCOUNT_A, [maps, hubs])
            self.assertEqual(dead.target(HUB), "group:" + GROUP)           # meant to stay the owner's

    def test_narrow_before_broad_is_accepted_and_each_route_reaches_its_folder(self):
        routes = [{"prefix": "knowledge/shared/hubs/", "to": "owner"},
                  {"prefix": "knowledge/shared/canonical/", "to": "public"},
                  {"prefix": "knowledge/shared/", "select": "maps", "to": "group:" + GROUP},
                  {"prefix": "knowledge/shared/", "to": "project:" + PROJECT},
                  {"prefix": SOURCE_DIR, "to": "project:" + PROJECT}]
        legacy = LegacyAreas(ACCOUNT_A, routes)
        self.assertEqual([legacy.target(p) for p in (HUB, MOC, SHARED, "knowledge/shared/moc-top.md", WRAP, SOURCE,
                                                      PROJ_PLAIN)],
                         ["owner", "owner", "public", "group:" + GROUP, "project:" + PROJECT, "project:" + PROJECT,
                          "owner"])
        # End to end with the real driver: B (no Project) reads only the public folder; C (Project P) reads the
        # folders routed to P; A (owner) keeps hubs/ and the unrouted projects/ note.
        self.use(legacy_base_owner=ACCOUNT_A, legacy_routes=routes)
        self.assertEqual(self.paths("sub-B"), {PRIV_B, SHARED})
        self.assertEqual(self.paths("sub-C"), {PROJ_META, SHARED, WRAP, SOURCE})
        self.assertEqual(self.paths("sub-A"), {PRIV_A, SHARED, PROJ_PLAIN})
        self.assertEqual(self.get(HUB, "sub-C", compartment=self.personal["sub-A"])["status"], "refused")

    def test_unset_is_todays_mapping(self):
        self.use()
        self.assertIsNone(self.driver.legacy)
        for sub, own in (("sub-A", PRIV_A), ("sub-B", PRIV_B)):
            self.assertEqual(self.paths(sub), LEGACY | {own})
        self.assertEqual(self.paths("sub-C"), LEGACY | {PROJ_META})
        self.assertEqual(self.driver._prefixes(self.scope("sub-B"), {}),
                         ("knowledge/shared/", "knowledge/public/", "knowledge/projects/", "knowledge/sources/",
                          "knowledge/users/beta-2/"))
        self.assertEqual(self.get(SHARED, "sub-B")["status"], "content")

    # ---- owner-only release ----------------------------------------------------------------------------------------
    def test_old_areas_go_to_the_owner_only(self):
        self.assertEqual(self.paths("sub-A"), LEGACY | {PRIV_A})
        self.assertEqual(self.paths("sub-B"), {PRIV_B})
        self.assertEqual(self.paths("sub-C"), {PROJ_META})          # the tagged project note stays the project's
        mine = self.personal["sub-A"]
        rows = {ref_path(r["ref"]): r for r in self.search("sub-A")["results"]}
        self.assertEqual(rows[SHARED]["compartment"], {"id": mine, "label": "Alpha", "kind": "personal"})
        self.assertEqual(rows[SHARED]["category"], "kf:shared")     # the area's own category is kept for filters
        self.assertEqual(rows[SOURCE]["category"], "kf:source")
        for path in LEGACY:
            self.assertEqual(self.get(path, "sub-A", compartment=mine)["status"], "content", path)
            for sub in ("sub-B", "sub-C"):
                for cid in (mine, self.driver.base_ids[path.split("/")[1]]):
                    self.assertEqual(self.get(path, sub, compartment=cid)["status"], "refused", (path, sub))
        self.assertEqual(self.get(PROJ_META, "sub-C")["status"], "content")

    def test_mutation_control_mapping_is_load_bearing(self):
        # Both layers reopened (search narrowing and the mapping): B reads the old areas again.
        with mock.patch.object(LegacyAreas, "resolve",
                               lambda self, path, lookup, base_ids: (base_ids[path.split("/")[1]], "x", False)),                 mock.patch.object(LegacyAreas, "admitted", lambda self, to, scope, lookup, base_ids: True):
            self.assertEqual(LEGACY & self.paths("sub-B"), LEGACY)
            self.assertEqual(self.get(SHARED, "sub-B", compartment=self.driver.base_ids["shared"])["status"], "content")
        # The mapping alone is load-bearing: with only the search narrowing reopened, nothing is released.
        with mock.patch.object(LegacyAreas, "admitted", lambda self, to, scope, lookup, base_ids: True):
            self.assertFalse(LEGACY & self.paths("sub-B"))
        self.assertFalse(LEGACY & self.paths("sub-B"))

    def test_consent_on_the_owner_area_never_extends_to_old_areas(self):
        self.c.grant(self.personal["sub-A"], "user", ACCOUNT_B, "read", "consent-A", "fixture")
        self.assertIn(self.personal["sub-A"], self.scope("sub-B"))
        self.assertFalse(LEGACY & self.paths("sub-B"))
        self.assertEqual(self.get(SHARED, "sub-B", compartment=self.personal["sub-A"])["status"], "refused")
        # Mutation control: without owner_only on the mapping the consent leaks the old areas.
        with mock.patch.object(LegacyAreas, "target_compartment",
                               lambda self, to, lookup, base_ids: lookup("personal", self.owner) + (False,)):
            self.assertEqual(self.get(SHARED, "sub-B", compartment=self.personal["sub-A"])["status"], "content")

    def test_missing_owner_compartment_releases_to_nobody(self):
        self.c.deactivate(self.personal["sub-A"], "fixture")
        for sub in ("sub-A", "sub-B", "sub-C"):
            self.assertFalse(LEGACY & self.paths(sub), sub)
        with self.assertRaises(Denied):
            self.driver.legacy.resolve(SHARED, self.driver._lookup, self.driver.base_ids)

    def test_search_narrowing_and_full_reader(self):
        self.assertEqual(self.driver._prefixes(self.scope("sub-B"), {}), ("knowledge/public/", "knowledge/users/beta-2/"))
        self.assertEqual(self.driver._prefixes(self.scope("sub-C"), {}),
                         ("knowledge/public/", "knowledge/projects/", "knowledge/sources/"))
        self.assertEqual(self.driver._prefixes(self.scope("sub-A"), {}),
                         ("knowledge/shared/", "knowledge/public/", "knowledge/projects/", "knowledge/sources/",
                          "knowledge/users/alpha-1/"))
        # Full reader: every base and project AND every old-area target. B with Project P is not one; A with it is.
        for sub, account in (("sub-A", ACCOUNT_A), ("sub-B", ACCOUNT_B)):
            self.c.grant(self.project, "user", account, "read", "project", "fixture")
        self.assertTrue(self.driver.full_reader(self.scope("sub-A")))
        self.assertFalse(self.driver.full_reader(self.scope("sub-B")))
        self.use()
        self.assertTrue(self.driver.full_reader(self.scope("sub-B")))    # control: today B is a full reader

    # ---- routes (the three open questions as configuration) -------------------------------------------------------
    def test_routes_send_chosen_folders_elsewhere(self):
        self.use(legacy_base_owner=ACCOUNT_A, legacy_routes=[
            {"prefix": "knowledge/shared/canonical/", "to": "public"},
            {"prefix": SOURCE_DIR, "to": "project:" + PROJECT},
            {"prefix": "knowledge/projects/", "to": "owner"}])
        self.assertEqual(self.paths("sub-B"), {PRIV_B, SHARED})                    # canonical is public
        self.assertEqual(self.paths("sub-C"), {PROJ_META, SHARED, SOURCE})         # the routed folder is P's
        self.assertEqual(self.paths("sub-A"), {PRIV_A, SHARED, WRAP, PROJ_PLAIN})   # A does not read P
        self.assertEqual(self.get(SOURCE, "sub-C", compartment=self.project)["status"], "content")
        self.assertEqual(self.get(WRAP, "sub-B", compartment=self.personal["sub-A"])["status"], "refused")

    def test_route_order_and_maps_select(self):
        legacy = LegacyAreas(ACCOUNT_A, [{"prefix": "knowledge/shared/hubs/", "to": "owner"},
                                         {"prefix": "knowledge/shared/", "to": "public", "select": "maps"},
                                         {"prefix": "knowledge/shared/", "to": "group:" + GROUP}])
        self.assertEqual(legacy.target(MOC), "owner")                                # first match wins
        self.assertEqual(legacy.target("knowledge/shared/moc-top.md"), "public")
        self.assertEqual(legacy.target("knowledge/shared/hub-top.md"), "public")
        self.assertEqual(legacy.target(SHARED), "group:" + GROUP)
        self.assertEqual(legacy.target(SOURCE), "owner")
        self.assertEqual(legacy.targets("sources"), {"owner"})
        self.assertEqual(legacy.targets("shared"), {"owner", "public", "group:" + GROUP})

    def test_route_to_a_missing_group_fails_closed(self):
        self.use(legacy_base_owner=ACCOUNT_A, legacy_routes=[{"prefix": "knowledge/shared/", "to": "group:" + GROUP}])
        for sub in ("sub-A", "sub-B", "sub-C"):
            self.assertFalse({SHARED, WRAP} & self.paths(sub), sub)
        self.assertIn(SOURCE, self.paths("sub-A"))

    # ---- vault notes door (index metadata) ------------------------------------------------------------------------
    def index(self, extra=()):
        nodes = []
        for path, project in ((SHARED, None), (WRAP, None), (SOURCE, None), (PROJ_PLAIN, None), (PROJ_META, PROJECT),
                              (MOC, None), (HUB, None), *extra):
            nodes.append({"id": path, "path": path, "title": "t", "type": "note", "aliases": [],
                          "relayhall_project": project, "clawboard_project": None, "tombstoned": False,
                          "retracted": False})
        return vault_notes.VaultIndex({"nodes": nodes, "edges": []}, time.time())

    def cids(self, sub, routes=False):
        vn = vault_notes.VaultNotes.__new__(vault_notes.VaultNotes)
        vn.driver = self.driver
        f = {"version": 2, "kinds": ["docs"]}
        scope = self.scope(sub)
        get_cid, _gp, custom = vn._make_compartment_lookup(scope, False, f)
        self.assertEqual(custom, routes)
        index = self.index()
        fast = {e.path: get_cid(e) for e in index.entries}
        slow = {e.path: vn.index_compartment(e.node, scope, False, f) for e in index.entries}
        self.assertEqual(fast, slow)
        return {p for p, c in fast.items() if c is not None}

    def test_index_metadata_follows_the_mapping(self):
        self.assertEqual(self.cids("sub-B"), set())
        self.assertEqual(self.cids("sub-C"), {PROJ_META})
        self.assertEqual(self.cids("sub-A"), LEGACY | {MOC, HUB})
        self.use()
        self.assertEqual(self.cids("sub-B"), LEGACY | {MOC, HUB})       # control: today everyone
        self.use(legacy_base_owner=ACCOUNT_A, legacy_routes=[{"prefix": "knowledge/shared/", "to": "public",
                                                              "select": "maps"}])
        self.assertEqual(self.cids("sub-B", routes=True), {MOC, HUB})

    # ---- Governor: the shared area is retired; old-area notes are never revised ------------------------------------
    def governor(self):
        gov = Governor.__new__(Governor)
        gov.driver, gov.legacy, gov.control, gov.native = self.driver, self.driver.legacy, self.c, None
        gov.identity = self.driver.identity
        gov.shared_cid, gov.public_cid = self.driver.base_ids["shared"], self.driver.base_ids["public"]
        return gov

    def test_governor_refuses_the_shared_target_and_old_area_revisions(self):
        gov = self.governor()
        shared_row = (gov.shared_cid, "base", "kf:shared", "Knowledge Fabric: shared", "active")
        with self.assertRaises(Refusal) as refused:
            gov._as_target(shared_row, ACCOUNT_A)
        self.assertEqual(refused.exception.code, "target_not_writable")
        self.assertEqual(gov._as_target((gov.public_cid, "base", "kf:public", "p", "active"), ACCOUNT_A).kind, "base")
        rev = {"ref": note_ref(SHARED), "compartment": self.personal["sub-A"]}
        with self.assertRaises(Refusal):
            gov._stored_note(rev, self.scope("sub-A"), ACCOUNT_A, time.monotonic() + 5)
        # Mutation controls: without the guards the shared base is a target again and A could revise the old note.
        gov.legacy = None
        self.assertEqual(gov._as_target(shared_row, ACCOUNT_A).stable_id, "kf:shared")
        with mock.patch.object(self.driver, "legacy_note", lambda path, meta: False):
            gov.legacy = self.driver.legacy
            target, path, _data = gov._stored_note(rev, self.scope("sub-A"), ACCOUNT_A, time.monotonic() + 5)
            self.assertEqual((target.kind, path), ("personal", SHARED))

    def test_legacy_note_classification(self):
        self.assertTrue(self.driver.legacy_note(SHARED, {}))
        self.assertTrue(self.driver.legacy_note(PROJ_PLAIN, {}))
        self.assertFalse(self.driver.legacy_note(PROJ_META, {"relayhall_project": PROJECT}))
        self.assertFalse(self.driver.legacy_note("knowledge/public/x.md", {}))
        self.assertFalse(self.driver.legacy_note(PRIV_A, {}))
        self.use()
        self.assertFalse(self.driver.legacy_note(SHARED, {}))


# The base class's own tests run in test_kf_driver; only this module's tests run here (same fixture, setting on).
for _name in dir(kf_base.KnowledgeFabricTests):
    if _name.startswith("test") and _name not in LegacyOwnerTests.__dict__:
        setattr(LegacyOwnerTests, _name, None)


class DryRunTests(unittest.TestCase):
    """The read-only dry run: counts per area and target, readers who lose, per Project. Never a title or body."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = LegacyOwnerTests("test_unset_is_todays_mapping")
        self.base = base
        base.setUp()
        self.addCleanup(base.tearDown)
        self.addCleanup(self.tmp.cleanup)

    def graph(self):
        nodes = []
        for path, project, title in ((SHARED, None, "SECRET-TITLE-1"), (WRAP, None, "t"), (SOURCE, None, "t"),
                                     ("knowledge/sources/documents/x--0123abcd.md", None, "t"),
                                     (PROJ_PLAIN, None, "t"), (PROJ_META, PROJECT, "t"), (MOC, None, "t"),
                                     ("knowledge/shared/old.md", None, "t"), (PRIV_A, None, "t"),
                                     ("knowledge/public/p.md", None, "t")):
            nodes.append({"id": path, "path": path, "title": title, "type": "note", "aliases": [],
                          "relayhall_project": project, "clawboard_project": None,
                          "tombstoned": path == "knowledge/shared/old.md", "retracted": False})
        return {"nodes": nodes, "edges": []}

    def reader(self):
        db = self.base.root / "control.db"
        return legacy_areas._SqliteCatalog(db, "synthetic")

    def test_counts_targets_and_losers(self):
        result = legacy_areas.run({}, self.reader(), "synthetic", owner=ACCOUNT_A, fetch=self.graph)
        self.assertEqual(result["totals"], {"moving": 6, "taggedStay": 1, "hidden": 1})
        areas = {(r["area"], r["to"], r["kind"]): r["items"] for r in result["areas"]}
        self.assertEqual(areas, {("shared/canonical", "owner", "notes"): 1, ("shared/wrap-ups", "owner", "notes"): 1,
                                 ("shared/hubs", "owner", "maps"): 1, (legacy_areas.area_of(SOURCE), "owner", "notes"): 1,
                                 ("sources/documents", "owner", "documents"): 1,
                                 ("projects/(root)", "owner", "notes"): 1})
        self.assertEqual(result["taggedStay"], {"projects/p1": 1})
        self.assertEqual(result["hidden"], {"shared/(root)": 1})
        owner = result["targets"]["owner"]
        self.assertEqual((owner["readersAfter"], owner["accountsLosing"]), ([ACCOUNT_A], [ACCOUNT_B, ACCOUNT_C]))
        self.assertEqual(result["lostByAccount"], {ACCOUNT_B: 6, ACCOUNT_C: 6})
        self.assertEqual(result["projects"][0]["project"], PROJECT)
        self.assertEqual(result["projects"][0]["lose"], {ACCOUNT_C: 6})
        self.assertEqual(result["fullReader"]["only"], ACCOUNT_A)
        self.assertEqual(result["fullReader"]["projectsWithoutOwnerDirectRead"], 1)
        self.assertIn("Topic hub", result["fullReader"]["effect"])
        self.assertEqual(result["nativeShared"], {"present": False, "notes": None, "why": legacy_areas.NATIVE_SHARED_WHY})
        text = legacy_areas.render(result)
        self.assertIn("full reader: only " + ACCOUNT_A, text)
        self.assertIn("rb:shared: not in the catalog; notes: unknown", text)
        self.assertNotIn("SECRET-TITLE-1", text + json.dumps(result))
        self.assertNotIn("guardian-rules", text + json.dumps(result))       # no file name below two folder levels

    def test_routes_change_targets_and_losers(self):
        routes = [{"prefix": "knowledge/shared/", "to": "public", "select": "maps"},
                  {"prefix": SOURCE_DIR, "to": "project:" + PROJECT}]
        result = legacy_areas.run({}, self.reader(), "synthetic", owner=ACCOUNT_A, routes=routes, fetch=self.graph)
        self.assertEqual(result["targets"]["public"]["items"], 1)
        self.assertEqual(result["targets"]["public"]["accountsLosing"], [])
        self.assertEqual(result["targets"]["project:" + PROJECT]["readersAfter"], [ACCOUNT_C])
        self.assertEqual(result["lostByAccount"], {ACCOUNT_A: 1, ACCOUNT_B: 5, ACCOUNT_C: 4})  # A does not read P
        self.assertEqual(result["projects"][0]["routedIn"], 1)

    def test_configured_setting_is_the_default_and_owner_is_required(self):
        result = legacy_areas.run({"legacy_base_owner": ACCOUNT_B}, self.reader(), "synthetic", fetch=self.graph)
        self.assertEqual(result["owner"], ACCOUNT_B)
        with self.assertRaises(ValueError):
            legacy_areas.run({}, self.reader(), "synthetic", fetch=self.graph)
        with self.assertRaises(ValueError):
            legacy_areas.run({}, self.reader(), "synthetic", owner="nope", fetch=self.graph)

    def test_sqlite_catalog_is_read_only(self):
        reader = self.reader()
        with self.assertRaises(Exception):
            reader._query("DELETE FROM grants", ())
        self.assertTrue(reader.catalog())

    def test_cli_reads_the_broker_linkgraph_only(self):
        config = pathlib.Path(self.tmp.name) / "config.json"
        config.write_text(json.dumps({"control_db": str(self.base.root / "control.db"), "issuer": "synthetic",
                                      "kf": {"broker_url": "http://broker.invalid:8940",
                                             "credential_file": "/nonexistent/kf-credential"}}))
        calls = []

        def transport(driver_self, method, target, body, timeout):
            calls.append((method, target))
            return 200, self.graph()
        with mock.patch.object(fabric.KnowledgeFabricDriver, "_http", transport):
            out = []
            with mock.patch("sys.stdout", SimpleNamespace(write=out.append)):
                self.assertEqual(legacy_areas.main(["--config", str(config), "--owner", ACCOUNT_A, "--json"]), 0)
        self.assertEqual(calls, [("GET", "/v0/stats/linkgraph")])            # metadata only; no note read
        self.assertEqual(json.loads("".join(out))["totals"]["moving"], 6)
        err = []
        with mock.patch("sys.stderr", SimpleNamespace(write=err.append, flush=lambda: None)):
            self.assertEqual(legacy_areas.main(["--config", str(config)]), 2)     # no owner configured: refused
        self.assertIn("refused (no owner", "".join(err))


if __name__ == "__main__":
    unittest.main()
