"""S0b (design v0.2 section 3 G2/C1): compartment.kind and compartment.project on every released knowledge item.

Synthetic data only. Four parts:
  * the field rule itself (compartment_fields.wire_fields / annotate), per kind and per edge;
  * the contract: the selector-v2 schema accepts the fields additively and refuses every malformed pair;
  * the native PostgreSQL catalog read (foundation/postgres/native.wire_catalog) in both modes, with a fake cursor;
  * a cross-check through the real legacy Service, the real SQLite Control and the Knowledge Fabric driver: for every
    compartment kind (personal, project, group, base) the released search hit, get answer and notes-door node carry
    exactly the kind and Project the Control's own compartments table holds.
"""
import contextlib
import pathlib
import sys
import types
import unittest
from unittest import mock

from jsonschema.exceptions import ValidationError

TESTS = pathlib.Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

from relaybrain import compartment_fields as cf
from relaybrain import notes_door
from relaybrain.service import validate
from relaybrain.foundation.postgres import native
from relaybrain.foundation.postgres.protocols import AuthorityUnavailable
from relaybrain.drivers.fabric import note_ref
import test_kf_driver as kf
from test_kf_driver import ACCOUNT_A, PROJECT, PRIV_A, PROJ_META, SHARED, SOURCE, WRAP, PROJ_PLAIN

P_UPPER = "0000000A-0000-4000-8000-0000000000BB"
CID = "11111111-1111-4111-8111-111111111111"
CID2 = "22222222-2222-4222-8222-222222222222"
GROUP = "00000000-0000-4000-8000-000000000201"
GROUP_NOTE = "knowledge/groups/" + GROUP + "/charter.md"


def hit(cid, label="L", **extra):
    return {"ref": "note/x-" + cid[:8], "title": "t", "snippet": "s", "contentKind": "docs", "category": "relaybrain:note",
            "compartment": {"id": cid, "label": label, **extra}, "score": 0.5}


class WireFieldTests(unittest.TestCase):
    def test_each_kind(self):
        self.assertEqual(cf.wire_fields("personal", ACCOUNT_A), {"kind": "personal"})
        self.assertEqual(cf.wire_fields("project", PROJECT), {"kind": "project", "project": PROJECT})
        self.assertEqual(cf.wire_fields("group", GROUP), {"kind": "group"})
        self.assertEqual(cf.wire_fields("base", "kf:shared"), {"kind": "base"})

    def test_project_id_is_lower_case_and_canonical_or_no_placement_at_all(self):
        self.assertEqual(cf.wire_fields("project", P_UPPER), {"kind": "project", "project": P_UPPER.lower()})
        # V-169 B1: never `kind: "project"` alone (the core reads it as malformed for every caller): no fields at all
        for odd in ("p1", "{" + PROJECT + "}", PROJECT.replace("-", ""), PROJECT + "\n", "", None, 7):
            self.assertEqual(cf.wire_fields("project", odd), {}, repr(odd))

    def test_a_project_without_a_usable_id_is_released_with_no_placement(self):
        answer = {"results": [hit(CID, kind="project", project=PROJECT)], "start": {"compartment": {"id": CID2, "label": "M"}}}
        cf.annotate(answer, {CID: ("project", "not-a-uuid"), CID2: ("project", PROJECT)})
        self.assertEqual(answer["results"][0]["compartment"], {"id": CID, "label": "L"})
        self.assertEqual(answer["start"]["compartment"], {"id": CID2, "label": "M", "kind": "project", "project": PROJECT})
        for obj in cf._objects(answer):
            self.assertEqual(obj.get("kind") == "project", "project" in obj)

    def test_kinds_outside_the_contract_carry_nothing(self):
        for kind in ("repository", "public", "", None, "Project", "PROJECT"):
            self.assertEqual(cf.wire_fields(kind, PROJECT), {}, repr(kind))

    def test_annotate_every_released_shape(self):
        answer = {
            "results": [hit(CID), {**hit(CID2), "superseded": {"by": {"ref": "note/y", "compartment": {"id": CID, "label": "L"}}}}],
            "start": {"ref": "note/s", "compartment": {"id": CID2, "label": "M"}},
            "nodes": [{"ref": "note/n", "compartment": {"id": CID, "label": "L"}}],
            "links": [{"ref": "note/l", "compartment": {"id": CID2, "label": "M"}}],
            "clusters": [{"clusterId": "cluster:compartment:" + CID, "kind": "compartment", "compartment": CID}],
        }
        self.assertEqual(cf.compartment_ids(answer), sorted([CID, CID2]))
        cf.annotate(answer, {CID: ("project", PROJECT), CID2: ("personal", ACCOUNT_A)})
        proj = {"id": CID, "label": "L", "kind": "project", "project": PROJECT}
        pers = {"id": CID2, "label": "L", "kind": "personal"}
        pers_m = {"id": CID2, "label": "M", "kind": "personal"}
        self.assertEqual(answer["results"][0]["compartment"], proj)
        self.assertEqual(answer["results"][1]["compartment"], pers)
        self.assertEqual(answer["results"][1]["superseded"]["by"]["compartment"], proj)
        self.assertEqual(answer["start"]["compartment"], pers_m)
        self.assertEqual(answer["nodes"][0]["compartment"], proj)
        self.assertEqual(answer["links"][0]["compartment"], pers_m)
        # a cluster names its compartment by id string: not a released compartment object, untouched
        self.assertEqual(answer["clusters"][0], {"clusterId": "cluster:compartment:" + CID, "kind": "compartment", "compartment": CID})

    def test_only_the_catalog_speaks(self):
        answer = {"results": [hit(CID, kind="project", project=PROJECT), hit(CID2, kind="project", project=PROJECT)]}
        cf.annotate(answer, {CID2: ("base", "kf:shared")})
        self.assertEqual(answer["results"][0]["compartment"], {"id": CID, "label": "L"})          # unknown: nothing
        self.assertEqual(answer["results"][1]["compartment"], {"id": CID2, "label": "L", "kind": "base"})
        answer = {"results": [hit(CID, kind="project", project=PROJECT)]}
        cf.annotate(answer, {})
        self.assertEqual(answer["results"][0]["compartment"], {"id": CID, "label": "L"})
        answer = {"results": [hit(CID, kind="project", project=PROJECT)]}
        cf.annotate(answer, {CID: ("repository", PROJECT)})
        self.assertEqual(answer["results"][0]["compartment"], {"id": CID, "label": "L"})

    def test_catalog_from_controls(self):
        self.assertEqual(cf.catalog_from_control(None, [CID]), {})
        self.assertEqual(cf.catalog_from_control(object(), []), {})
        pg = types.SimpleNamespace(is_pg_authority=True, catalog=lambda: {
            CID: ("project", PROJECT, "P", "active"), CID2: ("group", GROUP, "G", "active"),
            "33333333-3333-4333-8333-333333333333": ("base", "kf:shared", "shared", "active")})
        self.assertEqual(cf.catalog_from_control(pg, [CID, CID2]), {CID: ("project", PROJECT), CID2: ("group", GROUP)})


class ContractSchemaTests(unittest.TestCase):
    def search(self, compartment):
        return {"protocol_version": 2, "results": [{**hit(CID), "compartment": compartment}],
                "retrieval": {"status": "complete", "reasons": []}}

    def get(self, compartment):
        return {"protocol_version": 2, "status": "content", "content_base64": "", "sha256": "0" * 64,
                "compartment": compartment, "contentKind": "docs", "category": "relaybrain:note", "offset": 0,
                "byteLength": 0, "totalBytes": 0, "truncated": False, "retrieval": {"status": "complete", "reasons": []}}

    def test_additive_fields_validate(self):
        for comp in ({"id": CID}, {"id": CID, "label": "L"}, {"id": CID, "label": "L", "kind": "personal"},
                     {"id": CID, "kind": "group"}, {"id": CID, "kind": "base"},
                     {"id": CID, "label": "L", "kind": "project", "project": PROJECT}):
            validate("sourceSearchResponse", self.search(comp))
            validate("sourceGetResponse", self.get(comp))

    def test_malformed_pairs_are_refused(self):
        for comp in ({"id": CID, "kind": "project"}, {"id": CID, "label": "L", "kind": "project"},
                     {"id": CID, "kind": "repository"}, {"id": CID, "kind": "Project"},
                     {"id": CID, "project": PROJECT}, {"id": CID, "kind": "personal", "project": PROJECT},
                     {"id": CID, "kind": "base", "project": PROJECT}, {"id": CID, "kind": "project", "project": P_UPPER},
                     {"id": CID, "kind": "project", "project": "p1"}, {"id": CID, "kind": "project", "project": 1}):
            with self.assertRaises(ValidationError, msg=repr(comp)):
                validate("sourceSearchResponse", self.search(comp))
            with self.assertRaises(ValidationError, msg=repr(comp)):
                validate("sourceGetResponse", self.get(comp))

    def test_every_value_the_rule_can_emit_validates(self):
        for kind, sid in (("personal", ACCOUNT_A), ("project", PROJECT), ("project", P_UPPER), ("project", "p1"),
                          ("group", GROUP), ("base", "kf:shared"), ("repository", "r"), (None, None)):
            comp = {"id": CID, "label": "L", **cf.wire_fields(kind, sid)}
            validate("sourceSearchResponse", self.search(comp))


class _Cursor:
    def __init__(self, rows, fail=False):
        self.rows, self.fail, self.calls = rows, fail, []

    def execute(self, sql, args=()):
        self.calls.append((sql, args))
        if self.fail:
            raise RuntimeError("synthetic failure")
        return self

    def fetchall(self):
        return self.rows


class NativeCatalogTests(unittest.TestCase):
    DEP = "44444444-4444-4444-8444-444444444444"

    def source(self, cursor, repository=None):
        @contextlib.contextmanager
        def checkout():
            yield object()
        return types.SimpleNamespace(checkout=checkout, repository=repository,
                                     deployment=types.SimpleNamespace(id=self.DEP)), cursor

    def run_with(self, src, cursor, fn):
        @contextlib.contextmanager
        def tx(_connection):
            yield cursor
        with mock.patch.object(native, "_transaction", tx):
            return fn(src)

    def test_direct_mode_reads_the_authority_table_for_exactly_the_ids(self):
        cur = _Cursor([(CID, "project", PROJECT), (CID2, "personal", ACCOUNT_A)])
        src, _ = self.source(cur)
        got = self.run_with(src, cur, lambda s: native.wire_catalog(s, [CID2, CID, CID]))
        self.assertEqual(got, {CID: ("project", PROJECT), CID2: ("personal", ACCOUNT_A)})
        sql, args = cur.calls[0]
        self.assertIn("rb_authority.compartments", sql)
        self.assertEqual(args, (self.DEP, sorted([CID, CID2])))

    def test_repository_mode_uses_the_catalog_capability(self):
        rows = [{"id": CID, "kind": "group", "stable_id": GROUP, "label": "G", "state": "active"},
                {"id": CID2, "kind": "base", "stable_id": "kf:shared", "label": "s", "state": "active"}]
        repo = mock.Mock()
        repo.catalog.return_value = rows
        cur = _Cursor([])
        src, _ = self.source(cur, repository=repo)
        got = self.run_with(src, cur, lambda s: native.wire_catalog(s, [CID]))
        self.assertEqual(got, {CID: ("group", GROUP)})
        repo.catalog.assert_called_once_with(cur)
        self.assertEqual(cur.calls, [])

    def test_answer_annotation_and_failure_modes(self):
        cur = _Cursor([(CID, "project", PROJECT)])
        src, _ = self.source(cur)
        answer = {"protocol_version": 2, "results": [hit(CID)], "retrieval": {"status": "complete", "reasons": []}}
        self.run_with(src, cur, lambda s: native.annotate_compartments(s, answer))
        self.assertEqual(answer["results"][0]["compartment"], {"id": CID, "label": "L", "kind": "project", "project": PROJECT})
        validate("sourceSearchResponse", answer)
        # no ids: no read at all
        empty = _Cursor([])
        src2, _ = self.source(empty)
        self.run_with(src2, empty, lambda s: native.annotate_compartments(s, {"results": []}))
        self.assertEqual(empty.calls, [])
        # a stub without a checkout states nothing (the core then refuses it for a Project-only caller)
        stub = types.SimpleNamespace()
        self.assertEqual(native.wire_catalog(stub, [CID]), {})
        # a failed catalog read is unavailable, never an answer without its compartments' fields
        bad = _Cursor([], fail=True)
        src3, _ = self.source(bad)
        with self.assertRaises(AuthorityUnavailable):
            self.run_with(src3, bad, lambda s: native.annotate_compartments(s, {"results": [hit(CID)]}))


class CrossCheckTests(unittest.TestCase):
    """Real Service + Control + Knowledge Fabric driver; one note per compartment kind; the field values are checked
    against the Control's own compartments table, read here independently."""
    setUp_base = kf.KnowledgeFabricTests.setUp
    tearDown = kf.KnowledgeFabricTests.tearDown
    make_driver = kf.KnowledgeFabricTests.make_driver
    assertion = kf.KnowledgeFabricTests.assertion
    search = kf.KnowledgeFabricTests.search
    get = kf.KnowledgeFabricTests.get
    compartment_of = kf.KnowledgeFabricTests.compartment_of

    def setUp(self):
        self.setUp_base()
        self.group = "55555555-5555-4555-8555-555555555555"
        with self.c.connect() as db:
            db.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')", (self.group, "synthetic", "group", GROUP, "Group G"))
        self.c.grant(self.group, "user", ACCOUNT_A, "read", "group", "fixture")
        self.broker.add(GROUP_NOTE, "needle group charter\n")
        # sub-A reads the project too, so one caller sees all four kinds
        self.c.grant(self.project, "user", ACCOUNT_A, "read", "project", "fixture")

    def table(self, cid):
        with self.c.connect() as db:
            row = db.execute("SELECT kind, stable_id FROM compartments WHERE id=?", (cid,)).fetchone()
        return row

    def expected(self, cid, label):
        kind, sid = self.table(cid)
        out = {"id": cid, "label": label, "kind": kind}
        if kind == "project":
            out["project"] = sid
        return out

    def test_search_hits_carry_the_catalog_kind_and_project(self):
        answer = self.search("sub-A")
        validate("sourceSearchResponse", answer)
        by_path = {r["ref"]: r["compartment"] for r in answer["results"]}
        want_kind = {PRIV_A: "personal", PROJ_META: "project", GROUP_NOTE: "group",
                     SHARED: "base", WRAP: "base", SOURCE: "base", PROJ_PLAIN: "base"}
        for path, kind in want_kind.items():
            comp = by_path[note_ref(path)]
            self.assertEqual(comp, self.expected(comp["id"], comp["label"]), path)
            self.assertEqual(comp["kind"], kind, path)
            self.assertEqual("project" in comp, kind == "project", path)
        self.assertEqual(by_path[note_ref(PROJ_META)]["project"], PROJECT)
        self.assertEqual(by_path[note_ref(PROJ_META)]["id"], self.project)
        self.assertEqual(by_path[note_ref(GROUP_NOTE)]["id"], self.group)
        # every released hit carries a kind
        self.assertTrue(all("kind" in r["compartment"] for r in answer["results"]))

    def test_get_answers_carry_the_catalog_kind_and_project(self):
        for path, cid, kind in ((PRIV_A, self.personal["sub-A"], "personal"), (PROJ_META, self.project, "project"),
                                (GROUP_NOTE, self.group, "group"), (SHARED, self.driver.base_ids["shared"], "base")):
            answer = self.get(path, "sub-A", compartment=cid)
            self.assertEqual(answer["status"], "content", path)
            validate("sourceGetResponse", answer)
            self.assertEqual(answer["compartment"], self.expected(cid, answer["compartment"]["label"]), path)
            self.assertEqual(answer["compartment"]["kind"], kind, path)
        self.assertEqual(self.get(PROJ_META, "sub-A", compartment=self.project)["compartment"]["project"], PROJECT)

    def test_notes_door_nodes_carry_the_catalog_kind_and_project(self):
        node = lambda path, cid: {"ref": note_ref(path), "title": "t", "contentKind": "docs",
                                  "category": "kf:project" if cid == self.project else "kf:shared",
                                  "compartment": {"id": cid, "label": "x"}}
        result = {"protocol_version": 2, "status": "links", "start": node(SHARED, self.driver.base_ids["shared"]),
                  "links": [node(PROJ_META, self.project), node(GROUP_NOTE, self.group)],
                  "truncated": False, "retrieval": {"status": "complete", "reasons": []}}
        notes = types.SimpleNamespace(links=lambda r, scope, f: (result, [note_ref(SHARED)]))
        driver = types.SimpleNamespace(notes=notes)
        r = {"protocol_version": 2, "assertion": self.assertion("sub-A"), "ref": note_ref(SHARED),
             "compartment_id": self.driver.base_ids["shared"], "filter": {"version": 2, "kinds": ["docs"]}}
        status, answer = notes_door.handle(self.s, driver, "links", r)
        self.assertEqual(status, 200, answer)
        self.assertEqual(answer["start"]["compartment"]["kind"], "base")
        self.assertEqual(answer["links"][0]["compartment"], {"id": self.project, "label": "x", "kind": "project", "project": PROJECT})
        self.assertEqual(answer["links"][1]["compartment"], {"id": self.group, "label": "x", "kind": "group"})


if __name__ == "__main__":
    unittest.main()
