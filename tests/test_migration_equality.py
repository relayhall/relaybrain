"""Pure S1 migration-equality tests: real legacy Control/Lifecycle/FTSDriver on a synthetic SQLite fixture,
a recording fake for the PostgreSQL side. No database connection, no production data, no vectors."""
from contextlib import contextmanager
from enum import Enum
import hashlib
import inspect
import json
import re
import shutil
import sqlite3
import tempfile
import time
from types import SimpleNamespace
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from relaybrain.control import Control
from relaybrain.lifecycle import Lifecycle
from relaybrain.drivers.read import FTSDriver
from relaybrain.service import Service
from relaybrain.foundation.postgres import migration_equality as me
from relaybrain.foundation.postgres.transaction_bridge import SETUP, READINESS_SQL

ISS, AUD = "synthetic-core", "synthetic-brain"
DEPLOYMENT = "00000000-0000-0000-0000-00000000a2a2"
MAPPING = me.DeploymentMapping(ISS, DEPLOYMENT, ISS, AUD)
NOTE = "relaybrain:note"
DOCS = (  # ref, compartment key, kind, text, deleted
    ("a1.md", "A", "docs", "alpha note one", 0),
    ("a2.md", "A", "docs", "alpha tombstoned ZEBRAQUARTZ", 1),
    ("b1.md", "B", "docs", "alpha note b", 0),
    ("c1.md", "C", "docs", "alpha disabled owner", 0),
    ("p1.md", "P1", "docs", "beta only", 0),
    ("p1b.md", "P1", "docs", "alpha in project one", 0),
    ("p2.md", "P2", "docs", "alpha project two", 0),
    ("ops.py", "OPS", "code", "alpha code", 0),
)
ASSERTIONS = (
    me.Assertion("A-alpha", "pair-A", (), "alpha"),
    me.Assertion("A-alpha-code", "pair-A", (), "alpha", kinds=("code",)),
    me.Assertion("A-category-miss", "pair-A", (), "alpha", categories=("relaybrain:other",)),
    me.Assertion("B-alpha", "pair-B", (), "alpha"),
    me.Assertion("B-g1-alpha", "pair-B", ("grp-1",), "alpha"),
    me.Assertion("B-g1-beta", "pair-B", ("grp-1",), "beta"),
    me.Assertion("B-unknown-group", "pair-B", ("grp-nope",), "alpha"),
    me.Assertion("B-g2-inactive", "pair-B", ("grp-2",), "alpha"),
    me.Assertion("C-inactive", "pair-C", (), "alpha"),
    me.Assertion("X-unbound", "pair-X", (), "alpha"),
)


def build_fixture(path, *, cas=None, revoke=False):
    control = Control(path)
    key = Ed25519PrivateKey.generate()
    lc = Lifecycle(control, {"control": key.public_key()}, ISS, AUD, "v1")
    now = int(time.time())
    payload = {"schema_version": 1, "iss": ISS, "aud": AUD, "iat": now, "exp": now + 60, "generation": 1, "complete": True,
               "source_config_version": "v1", "actor_ref": "synthetic",
               "accounts": [{"id": "A", "assertion_sub": "pair-A", "label": "A", "active": True},
                            {"id": "B", "assertion_sub": "pair-B", "label": "B", "active": True},
                            {"id": "C", "assertion_sub": "pair-C", "label": "C", "active": False}],
               "groups": [{"id": "G1", "assertion_grp": "grp-1", "active": True}, {"id": "G2", "assertion_grp": "grp-2", "active": False}],
               "projects": [{"id": "P1", "label": "Project One", "active": True, "grants": [
                                {"subject_type": "group", "subject_id": "G1", "operation": "read", "consent_ref": "consent-g1"},
                                {"subject_type": "group", "subject_id": "G2", "operation": "read", "consent_ref": "consent-g2"}]},
                            {"id": "P2", "label": "Project Two", "active": True, "grants": [
                                {"subject_type": "user", "subject_id": "B", "operation": "read", "consent_ref": "consent-b"},
                                {"subject_type": "user", "subject_id": "A", "operation": "write", "consent_ref": "consent-aw"}]}],
               "personal_consents": [{"owner_id": "A", "reader_id": "B", "consent_ref": "consent-ab"}]}
    raw = jwt.encode(payload, key, algorithm="EdDSA", headers={"kid": "control", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
    assert lc.apply(raw), "fixture snapshot must apply"
    with control.connect() as c:
        ids = {stable: cid for cid, stable in c.execute("SELECT id,stable_id FROM compartments")}
    control.grant(ids["P2"], "user", "A", "read", "consent-op", "operator")
    ids["OPS"] = control.ensure(ISS, "project", "OPS", "Ops", "operator", grants=(("user", "A", "read", "consent-ops"),))["id"]
    if revoke:
        control.revoke(ids["P2"], "user", "A", "read", "operator")
    with control.connect() as c:
        for ref, key_, kind, text, deleted in DOCS:
            data = text.encode()
            h = hashlib.sha256(data).hexdigest()
            c.execute("INSERT INTO revisions VALUES(?,?,?,?,?,?,?)", (ref, ids[key_], h, "Title " + ref, kind, NOTE, deleted))
            c.execute("INSERT INTO lexical VALUES(?,?,?,?,?)", (ref, ids[key_], kind, NOTE, text))
            if cas is not None:
                with open(cas + "/" + h, "wb") as file:
                    file.write(data)
    control.audit("search", "allow", "allowed", {"sub": "pair-A", "jti": "SECRET-JTI-SENTINEL"}, "secret query text", ["a1.md"])
    return control, ids


def copy_db(source, target):
    src = sqlite3.connect(source)
    dst = sqlite3.connect(target)
    src.backup(dst)
    dst.close()
    src.close()
    return Control(target)


def rehash(export):
    export["section_hashes"] = {name: me.digest_of(export[name]) for name in me.SECTIONS}
    export["digest"] = me.digest_of(export["section_hashes"])
    return export


class _Status(Enum):
    IDLE = "IDLE"


_SETUP = {" ".join(s.split()) for s in SETUP}
_READY = " ".join(READINESS_SQL.split())


class FakeCursor:
    """Records every statement; stores INSERT rows per table and answers the fixed SELECT/UPDATE shapes used here."""
    def __init__(self, db, log):
        self.db, self.log, self._rows, self.description = db, log, [], None

    def close(self):
        pass

    def _set(self, names, rows):
        self.description = [SimpleNamespace(name=n) for n in names]
        self._rows = list(rows)

    def fetchone(self):
        return self._rows.pop(0) if self._rows else None

    def fetchall(self):
        rows, self._rows = self._rows, []
        return rows

    def execute(self, sql, params=None):
        s = " ".join(sql.split())
        self.log.append((s, params))
        if s in _SETUP:
            return
        if s == _READY:
            self._set(["in_recovery", "read_only", "isolation", "statement_ms", "lock_ms", "idle_ms"], [(False, "off", "read committed", 3000, 1000, 5000)])
            return
        m = re.match(r"INSERT INTO ([\w.]+)\(([^)]*)\) VALUES", s)
        if m:
            self.db.setdefault(m.group(1), []).append(dict(zip(m.group(2).split(","), params)))
            return
        m = re.match(r"UPDATE ([\w.]+) SET (.*) WHERE (\w+)=%s$", s)
        if m:
            values = list(params[:-1])
            for row in self.db[m.group(1)]:
                if row[m.group(3)] == params[-1]:
                    for item in m.group(2).split(","):
                        column, expression = item.split("=", 1)
                        row[column] = expression == "true" if expression in ("true", "false") else values.pop(0)
            return
        if s == "SELECT digest,byte_length FROM rb_content.objects WHERE digest = ANY(%s)":
            wanted = set(params[0])
            self._set(["digest", "byte_length"],
                      [(r["digest"], r["byte_length"]) for r in self.db.get("rb_content.objects", []) if r["digest"] in wanted])
            return
        m = re.match(r"SELECT count\(\*\) AS n FROM ([\w.]+) WHERE deployment_id=%s$", s)
        if m:
            self._set(["n"], [(sum(1 for r in self.db.get(m.group(1), []) if r.get("deployment_id") == params[0]),)])
            return
        m = re.match(r"SELECT count\(\*\) AS n FROM ([\w.]+)$", s)  # deployment-unscoped global count
        if m:
            self._set(["n"], [(len(self.db.get(m.group(1), [])),)])
            return
        if s == "SELECT coalesce(max(sequence),0) AS n FROM rb_access.chain_heads WHERE deployment_id=%s":
            self._set(["n"], [(max([r["sequence"] for r in self.db.get("rb_access.chain_heads", []) if r["deployment_id"] == params[0]] or [0]),)])
            return
        m = re.match(r"SELECT (.*) FROM ([\w.]+) WHERE (\w+)=%s( FOR UPDATE)?$", s)
        if m:
            names, sources = [], []
            for item in m.group(1).split(","):
                if " AS " in item:
                    names.append(item.split(" AS ")[-1])
                    sources.append(re.search(r"FROM (\w+)\)", item).group(1))
                else:
                    names.append(item)
                    sources.append(item)
            rows = [r for r in self.db.get(m.group(2), []) if r[m.group(3)] == params[0]]
            self._set(names, [tuple(r[src] for src in sources) for r in rows])
            return
        raise AssertionError("unexpected SQL: " + s)


class FakeConnection:
    closed = False
    autocommit = False

    def __init__(self, db):
        self.db, self.log, self.info = db, [], SimpleNamespace(transaction_status=_Status.IDLE)

    @contextmanager
    def transaction(self):
        yield

    def cursor(self):
        return FakeCursor(self.db, self.log)


def bootstrapped():
    return {"rb_authority.deployments": [{"id": DEPLOYMENT, "issuer": ISS, "audience": AUD, "authority_generation": 0, "mapping_epoch": 0,
                                          "acl_epoch": 0, "authority_expires_at": 0, "denied": True}],
            "rb_authority.lifecycle_checkpoints": [{"deployment_id": DEPLOYMENT, "snapshot_digest": None, "last_iat": None,
                                                    "source_config_version": None, "initialized": False}],
            "rb_access.decisions": [], "rb_access.chain_heads": []}


class MigrationEqualityTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.cas = self.dir + "/cas"
        import os
        os.mkdir(self.cas)
        self.control, self.ids = build_fixture(self.dir + "/control.db", cas=self.cas)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def export(self, control=None, cas=True):
        with (control or self.control).connect() as c:
            return me.export_legacy(c, cas=self.cas if cas else None)

    def plan(self, export=None):
        return me.plan_import(export or self.export(), MAPPING, config_version="v1")

    def legacy(self, control=None, assertions=ASSERTIONS):
        control = control or self.control
        return me.legacy_reference_sets(control, FTSDriver(control, None), assertions)

    # ---- export

    def test_export_is_deterministic_secret_free_and_census_bound(self):
        first, second = self.export(), self.export()
        self.assertEqual(first["digest"], second["digest"])
        self.assertEqual(me.canonical(first), me.canonical(second))
        text = me.canonical(first)
        for secret in ("SECRET-JTI-SENTINEL", "ZEBRAQUARTZ", "secret query text", "alpha note one"):
            self.assertNotIn(secret, text)
        self.assertEqual(first["census"]["lexical"], ["ref", "compartment", "kind", "category", "text"])
        self.assertEqual(set(first["census"]), set(me.CORE_TABLES) | set(me.LIFECYCLE_TABLES))
        self.assertEqual(me.verify_export(first), first["digest"])
        self.assertEqual(first["journal"]["count"], 4)  # snapshot, grant, ensure, audit: every legacy event, hashed only
        self.assertTrue(first["journal"]["chain_valid"])
        self.assertEqual({e["kind"] for e in first["journal"]["events"]}, {"control", "access"})

    def test_stable_ids_and_flags_are_carried_literally(self):
        export = self.export()
        self.assertEqual({c["id"] for c in export["compartments"]}, set(self.ids.values()))
        by_id = {c["id"]: c for c in export["compartments"]}
        self.assertTrue(by_id[self.ids["P1"]]["managed"] and not by_id[self.ids["OPS"]]["managed"])
        self.assertEqual(by_id[self.ids["C"]]["state"], "disabled")
        grants = {(g["compartment"], g["type"], g["subject"], g["operation"]): g for g in export["grants"]}
        self.assertEqual(len(grants), 13)
        self.assertFalse(grants[(self.ids["P2"], "user", "A", "read")]["managed"])
        self.assertTrue(grants[(self.ids["P2"], "user", "A", "write")]["managed"])
        self.assertEqual(grants[(self.ids["A"], "user", "B", "read")]["consent"], "consent-ab")
        self.assertEqual([r["deleted"] for r in export["revisions"] if r["ref"] == "a2.md"], [True])
        self.assertTrue(all(row["text_matches_revision"] for row in export["lexical"]))
        self.assertEqual({r["byte_length"] for r in export["revisions"] if r["ref"] == "a1.md"}, {len(b"alpha note one")})
        self.assertIsNone(self.export(cas=False)["revisions"][0]["byte_length"])
        self.assertEqual(export["lifecycle"]["generation"], 1)
        self.assertEqual(export["state"]["lifecycle_enabled"], 1)

    def test_export_refuses_unknown_table_and_column_drift(self):
        with self.control.connect() as c:
            c.execute("CREATE TABLE extra(x)")
        with self.assertRaisesRegex(me.MigrationRefused, "unknown legacy table: extra"):
            self.export()
        with self.control.connect() as c:
            c.execute("DROP TABLE extra")
            c.execute("ALTER TABLE compartments ADD COLUMN owner TEXT")
        with self.assertRaisesRegex(me.MigrationRefused, "legacy column drift: compartments"):
            self.export()

    def test_journal_chain_is_verified_and_a_tampered_chain_refuses_import(self):
        with self.control.connect() as c:
            c.execute("UPDATE events SET digest='f'*64 WHERE seq=(SELECT max(seq) FROM events)")
        export = self.export()
        self.assertFalse(export["journal"]["chain_valid"])
        with self.assertRaisesRegex(me.MigrationRefused, "legacy journal chain invalid"):
            self.plan(export)

    # ---- plan

    def test_plan_preserves_ids_and_maps_provenance(self):
        plan = self.plan()
        inserted = {(p[0], p[3]) for sql, p in plan["statements"] if "compartments(" in sql and "managed" not in sql}
        self.assertEqual(inserted, {(cid, stable) for stable, cid in self.ids.items()})
        grants = [p for sql, p in plan["statements"] if "compartment_grants" in sql]
        self.assertEqual(len(grants), 13)
        managed = [p for p in grants if p[5] == "lifecycle"]
        operator = [p for p in grants if p[5] == "operator"]
        self.assertEqual((len(managed), len(operator)), (11, 2))
        self.assertTrue(all(p[7] == 1 for p in managed) and all(p[7] is None for p in operator))
        self.assertTrue(all((p[2] == "user") == (p[8] is not None) and (p[2] == "group") == (p[9] is not None) for p in grants))
        self.assertEqual(plan["counts"], {"rb_authority.principal_bindings": 3, "rb_authority.group_bindings": 2, "rb_authority.compartments": 6,
                                          "rb_authority.managed_compartments": 5, "rb_authority.compartment_grants": 13, "rb_publication.heads": 8,
                                          "rb_content.revisions": 8})
        heads = {p[1]: p for sql, p in plan["statements"] if "rb_publication.heads" in sql}
        self.assertTrue(heads["a2.md"][9] is True and heads["a1.md"][9] is False and heads["a1.md"][8] == 1)
        self.assertEqual(plan["not_imported"]["journal"]["events"], 4)
        self.assertEqual(plan["not_imported"]["lexical"]["refs"], sorted(d[0] for d in DOCS))

    def test_restore_starts_denied(self):
        plan = self.plan()
        self.assertIs(plan["deployment"]["denied"], True)
        update = [sql for sql, _ in plan["statements"] if sql.startswith("UPDATE rb_authority.deployments")]
        self.assertEqual(len(update), 1)
        self.assertIn("denied=true", update[0])
        self.assertFalse(any("denied=false" in sql or "denied=%s" in sql for sql, _ in plan["statements"]))
        self.assertTrue(plan["deployment"]["checkpoint_initialized"])
        self.assertEqual(plan["deployment"]["authority_generation"], 1)

    def test_plan_refuses_unknown_mapping_kind_subjects_and_missing_data(self):
        base = self.export()
        cases = []
        def case(reason, mutate, **kw):
            export = json.loads(json.dumps(base))
            mutate(export)
            cases.append((reason, rehash(export), kw))
        case("unknown deployment mapping", lambda e: e["compartments"][0].__setitem__("deployment", "other-core"))
        case("unknown compartment kind", lambda e: e["compartments"][0].__setitem__("kind", "team"))
        case("unknown compartment state", lambda e: e["compartments"][0].__setitem__("state", "archived"))
        case("unknown grant type", lambda e: e["grants"][0].__setitem__("type", "role"))
        case("unknown grant operation", lambda e: e["grants"][0].__setitem__("operation", "admin"))
        case("grant to unbound user subject: Z", lambda e: e["grants"].append({"compartment": self.ids["P1"], "type": "user", "subject": "Z", "operation": "read", "consent": "c", "managed": False}))
        case("grant to unknown group: G9", lambda e: e["grants"].append({"compartment": self.ids["P1"], "type": "group", "subject": "G9", "operation": "read", "consent": "c", "managed": False}))
        case("byte_length unavailable for a1.md", lambda e: [r.__setitem__("byte_length", None) for r in e["revisions"] if r["ref"] == "a1.md"])
        case("unknown revision kind: video", lambda e: e["revisions"][0].__setitem__("kind", "video"))
        case("revision ref bounds", lambda e: e["revisions"][0].__setitem__("ref", "bad<ref>"))
        case("revision ref bounds", lambda e: e["revisions"][0].__setitem__("ref", e["revisions"][0]["ref"] + "\n"))
        case("revision hash", lambda e: e["revisions"][0].__setitem__("hash", e["revisions"][0]["hash"] + "\n"))
        case("lifecycle digest", lambda e: e["lifecycle"].__setitem__("digest", e["lifecycle"]["digest"] + "\n"))
        case("state counter: lifecycle_enabled", lambda e: e["state"].pop("lifecycle_enabled"))
        case("lifecycle_enabled must be 1", lambda e: e["state"].__setitem__("lifecycle_enabled", 0))
        case("compartment id canonical uuid", lambda e: e["compartments"][0].__setitem__("id", e["compartments"][0]["id"].upper()))
        case("managed grant without a lifecycle generation", lambda e: e.__setitem__("lifecycle", None))
        case("lifecycle checkpoint needs the source config revision", lambda e: None, config_version=None)
        case("config revision admission", lambda e: None, config_version="v1 ")
        for reason, export, kw in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(me.MigrationRefused, re.escape(reason)):
                me.plan_import(export, MAPPING, **({"config_version": "v1"} | kw))
        tampered = json.loads(json.dumps(base))
        tampered["grants"][0]["consent"] = "tampered"
        with self.assertRaisesRegex(me.MigrationRefused, "export section hash mismatch"):
            me.plan_import(tampered, MAPPING, config_version="v1")
        for mapping, reason in ((me.DeploymentMapping("other", DEPLOYMENT, ISS, AUD), "unknown deployment mapping"),
                                (me.DeploymentMapping(ISS, DEPLOYMENT.upper(), ISS, AUD), "canonical form"),
                                (me.DeploymentMapping(ISS, "not-a-uuid", ISS, AUD), "mapping deployment uuid")):
            with self.subTest(mapping=mapping), self.assertRaisesRegex(me.MigrationRefused, reason):
                me.plan_import(base, mapping, config_version="v1")
        with self.assertRaisesRegex(me.MigrationRefused, "mapping type"):
            me.plan_import(base, {"id": DEPLOYMENT}, config_version="v1")

    # ---- apply / reverse / rollback on the recording fake

    def apply(self, db, export=None, **kw):
        return me.apply_plan(FakeConnection(db), export or self.export(), MAPPING, config_version="v1", **kw)

    def test_apply_requires_a_fresh_empty_bootstrapped_target(self):
        db = bootstrapped()
        db["rb_authority.compartments"] = [{"id": "x", "deployment_id": DEPLOYMENT, "kind": "personal"}]
        connection = FakeConnection(db)
        with self.assertRaisesRegex(me.MigrationRefused, "target not empty: rb_authority.compartments"):
            me.apply_plan(connection, self.export(), MAPPING, config_version="v1")
        self.assertFalse(any(s.startswith(("INSERT", "UPDATE")) for s, _ in connection.log))
        db = bootstrapped()
        db["rb_lexical.entries"] = [{"deployment_id": DEPLOYMENT, "ref": "stale"}]
        with self.assertRaisesRegex(me.MigrationRefused, "target not empty: rb_lexical.entries"):
            self.apply(db)
        db = bootstrapped()
        db["rb_authority.deployments"][0]["denied"] = False
        with self.assertRaisesRegex(me.MigrationRefused, "not freshly bootstrapped"):
            self.apply(db)
        db = bootstrapped()
        db["rb_authority.lifecycle_checkpoints"][0]["initialized"] = True
        with self.assertRaisesRegex(me.MigrationRefused, "checkpoint must be uninitialized"):
            self.apply(db)
        db = bootstrapped()
        db["rb_authority.deployments"][0]["audience"] = "other"
        with self.assertRaisesRegex(me.MigrationRefused, "configured identity mismatch"):
            self.apply(db)
        with self.assertRaisesRegex(me.MigrationRefused, "missing explicit bootstrap"):
            self.apply({"rb_authority.deployments": []})

    def test_a_base_compartment_is_neither_a_stale_row_nor_part_of_the_reverse_export(self):
        # 0017 gives every deployment its fixed shared area (kind 'base'); no legacy export has one.
        export = self.export()
        plan = me.plan_import(export, MAPPING, config_version="v1")
        db = bootstrapped()
        db["rb_authority.compartments"] = [{"id": "00000000-0000-4000-8000-0000000000b1", "deployment_id": DEPLOYMENT, "kind": "base",
                                            "stable_id": "rb:shared", "label": "shared", "state": "active"}]
        me.apply_plan(FakeConnection(db), export, MAPPING, config_version="v1")
        self.assertEqual(sum(1 for r in db["rb_authority.compartments"] if r["kind"] == "base"), 1)
        reverse = me.reverse_export(FakeConnection(db), MAPPING)
        self.assertNotIn("base", [c["kind"] for c in reverse["compartments"]])
        verdict = me.round_trip(export, reverse)
        self.assertTrue(verdict["lossless"], verdict)
        self.assertEqual(me.rollback_decision(verdict, reverse, plan)["decision"], "matched-restore")

    def test_apply_replans_from_the_verified_export_and_refuses_a_tampered_plan(self):
        export = self.export()
        plan = me.plan_import(export, MAPPING, config_version="v1")
        # A persisted plan (JSON round trip turns tuples into lists) must equal the re-derived plan.
        persisted = json.loads(json.dumps(plan))
        connection = FakeConnection(bootstrapped())
        result = me.apply_plan(connection, export, MAPPING, config_version="v1", expected_plan=persisted)
        self.assertEqual((result["export_digest"], me.canonical(result["plan"])), (export["digest"], me.canonical(plan)))
        foreign = json.loads(json.dumps(plan))
        foreign["statements"].append(["DELETE FROM rb_access.decisions WHERE deployment_id=%s", [DEPLOYMENT]])
        connection = FakeConnection(bootstrapped())
        with self.assertRaisesRegex(me.MigrationRefused, "does not match the plan re-derived"):
            me.apply_plan(connection, export, MAPPING, config_version="v1", expected_plan=foreign)
        self.assertEqual(connection.log, [])
        edited = json.loads(json.dumps(plan))
        edited["statements"][0][1][4] = 99  # move one binding to a foreign mapping version
        with self.assertRaisesRegex(me.MigrationRefused, "does not match the plan re-derived"):
            me.apply_plan(FakeConnection(bootstrapped()), export, MAPPING, config_version="v1", expected_plan=edited)
        unbound = json.loads(json.dumps(plan))
        unbound["export_digest"] = "0" * 64
        with self.assertRaisesRegex(me.MigrationRefused, "not bound to this export"):
            me.apply_plan(FakeConnection(bootstrapped()), export, MAPPING, config_version="v1", expected_plan=unbound)
        tampered = json.loads(json.dumps(export))
        tampered["grants"][0]["consent"] = "forged"
        connection = FakeConnection(bootstrapped())
        with self.assertRaisesRegex(me.MigrationRefused, "export section hash mismatch"):
            me.apply_plan(connection, tampered, MAPPING, config_version="v1")
        self.assertEqual(connection.log, [])
        with self.assertRaisesRegex(me.MigrationRefused, "config revision"):
            me.apply_plan(FakeConnection(bootstrapped()), export, MAPPING, config_version=None)

    def test_round_trip_hashes_are_equal_and_rollback_is_a_matched_restore(self):
        export = self.export()
        plan = me.plan_import(export, MAPPING, config_version="v1")
        db = bootstrapped()
        connection = FakeConnection(db)
        result = me.apply_plan(connection, export, MAPPING, config_version="v1")
        self.assertEqual({k: v for k, v in result.items() if k != "plan"}, {"applied": True, "deployment": DEPLOYMENT, "counts": plan["counts"], "denied": True, "export_digest": export["digest"]})
        self.assertEqual(me.canonical(result["plan"]), me.canonical(plan))
        self.assertIs(db["rb_authority.deployments"][0]["denied"], True)
        self.assertEqual(db["rb_authority.deployments"][0]["authority_generation"], 1)
        self.assertTrue(db["rb_authority.lifecycle_checkpoints"][0]["initialized"])
        self.assertEqual(db["rb_authority.lifecycle_checkpoints"][0]["snapshot_digest"], export["lifecycle"]["digest"])
        reverse = me.reverse_export(FakeConnection(db), MAPPING)
        verdict = me.round_trip(export, reverse)
        self.assertTrue(verdict["lossless"], verdict)
        self.assertEqual(verdict["projection_digest"], me.digest_of(reverse["section_hashes"]))
        self.assertEqual(verdict["reverse_digest"], reverse["digest"])
        self.assertEqual(set(verdict["irreversible"]), set(me.IRREVERSIBLE))
        self.assertEqual([r["deleted"] for r in reverse["revisions"] if r["ref"] == "a2.md"], [True])
        decision = me.rollback_decision(verdict, reverse, plan)
        self.assertEqual(decision["decision"], "matched-restore")
        self.assertEqual(decision["restore_point"], export["digest"])
        # An unrelated plan cannot be bound to this verdict.
        other = dict(plan, export_digest="0" * 64)
        with self.assertRaisesRegex(me.MigrationRefused, "plan/verdict binding"):
            me.rollback_decision(verdict, reverse, other)
        # The reverse digest covers deployment + post-import evidence; a different reverse cannot be paired with this verdict.
        db2 = bootstrapped()
        me.apply_plan(FakeConnection(db2), export, MAPPING, config_version="v1")
        db2["rb_access.decisions"].append({"deployment_id": DEPLOYMENT})
        written = me.reverse_export(FakeConnection(db2), MAPPING)
        self.assertEqual(written["section_hashes"], reverse["section_hashes"])
        self.assertNotEqual(written["digest"], reverse["digest"])
        with self.assertRaisesRegex(me.MigrationRefused, "verdict/reverse binding"):
            me.rollback_decision(verdict, written, plan)
        forged = json.loads(json.dumps(reverse))
        forged["post_import_writes"]["decisions"] = 0
        forged["deployment"]["denied"] = True
        forged["digest"] = reverse["digest"]
        forged["deployment"]["acl_epoch"] += 1
        with self.assertRaisesRegex(me.MigrationRefused, "reverse export hash mismatch"):
            me.rollback_decision(verdict, forged, plan)
        with self.assertRaisesRegex(me.MigrationRefused, "reverse export hash mismatch"):
            me.round_trip(export, forged)

    def test_post_import_writes_and_divergence_refuse_rollback(self):
        export = self.export()
        plan = me.plan_import(export, MAPPING, config_version="v1")
        db = bootstrapped()
        me.apply_plan(FakeConnection(db), export, MAPPING, config_version="v1")
        db["rb_access.decisions"].append({"deployment_id": DEPLOYMENT})
        reverse = me.reverse_export(FakeConnection(db), MAPPING)
        verdict = me.round_trip(export, reverse)
        self.assertTrue(verdict["lossless"])
        decision = me.rollback_decision(verdict, reverse, plan)
        self.assertEqual(decision["decision"], "refuse")
        self.assertIn("post-write", decision["reason"])
        self.assertEqual({k: decision["post_import_writes"][k] for k in ("decisions", "chain_sequence")},
                         {"decisions": 1, "chain_sequence": 0})
        db["rb_access.decisions"].clear()
        db["rb_authority.deployments"][0]["denied"] = False  # a fresh lifecycle re-enabled the deployment
        reverse = me.reverse_export(FakeConnection(db), MAPPING)
        verdict = me.round_trip(export, reverse)
        self.assertTrue(verdict["lossless"])  # reversible sections unchanged; only the deployment flag drifted
        decision = me.rollback_decision(verdict, reverse, plan)
        self.assertEqual(decision["decision"], "refuse")
        self.assertEqual(decision["deployment_drift"], {"denied": (True, False)})
        db["rb_authority.deployments"][0]["denied"] = True
        for row in db["rb_authority.compartment_grants"]:
            if row["consent_ref"] == "consent-ab":
                row["consent_ref"] = "consent-forged"
        reverse = me.reverse_export(FakeConnection(db), MAPPING)
        verdict = me.round_trip(export, reverse)
        self.assertFalse(verdict["lossless"])
        self.assertEqual([n for n, s in verdict["sections"].items() if not s["equal"]], ["grants"])
        decision = me.rollback_decision(verdict, reverse, plan)
        self.assertEqual((decision["decision"], decision["sections"]), ("refuse", ["grants"]))

    # ---- equivalence

    def test_legacy_reference_sets_and_export_scope_model_agree(self):
        export = self.export()
        left = self.legacy()
        expected = {"A-alpha": {"a1.md", "p2.md"}, "A-alpha-code": {"ops.py"}, "A-category-miss": set(),
                    "B-alpha": {"a1.md", "b1.md", "p2.md"}, "B-g1-alpha": {"a1.md", "b1.md", "p2.md", "p1b.md"}, "B-g1-beta": {"p1.md"},
                    "B-unknown-group": {"a1.md", "b1.md", "p2.md"}, "B-g2-inactive": {"a1.md", "b1.md", "p2.md"}}
        for name, refs in expected.items():
            self.assertEqual(set(left[name]["refs"]), refs, name)
            self.assertFalse(left[name]["denied"])
        for name in ("C-inactive", "X-unbound"):
            self.assertEqual(left[name], {"denied": True, "scope": [], "refs": []})
        self.assertNotIn("a2.md", left["B-alpha"]["refs"])  # tombstone never released
        self.assertNotIn("c1.md", left["B-g1-alpha"]["refs"])  # disabled compartment never in scope
        for a in ASSERTIONS:
            model = me.export_scope(export, a.subject, a.groups)
            self.assertEqual(model, None if left[a.name]["denied"] else left[a.name]["scope"], a.name)
        self.assertEqual(left["B-unknown-group"]["scope"], left["B-alpha"]["scope"])
        self.assertEqual(left["A-alpha"]["scope"], sorted((self.ids["A"], self.ids["P2"], self.ids["OPS"])))

    def test_equivalence_passes_on_a_copy_and_reddens_on_an_injected_grant(self):
        other = copy_db(self.dir + "/control.db", self.dir + "/copy.db")
        left, right = self.legacy(), self.legacy(other)
        verdict = me.compare_reference_sets(ASSERTIONS, left, right)
        self.assertTrue(verdict["equal"], verdict)
        self.assertTrue(all(verdict["order"].values()))
        other.grant(self.ids["P1"], "user", "A", "read", "consent-injected", "attacker")
        verdict = me.compare_reference_sets(ASSERTIONS, left, self.legacy(other))
        self.assertFalse(verdict["equal"])
        kinds = {(d["assertion"], d["kind"]) for d in verdict["differences"]}
        self.assertEqual(kinds, {("A-alpha", "scope"), ("A-alpha", "refs"), ("A-alpha-code", "scope"), ("A-category-miss", "scope")})
        refs = next(d for d in verdict["differences"] if d["kind"] == "refs")
        self.assertEqual((refs["left_only"], refs["right_only"]), ([], ["p1b.md"]))
        # Same-cardinality substitution: one ref swapped for another must surface on BOTH sides.
        substituted = dict(left["A-alpha"], refs=[("a2.md" if r == "a1.md" else r) for r in left["A-alpha"]["refs"]])
        self.assertEqual(len(substituted["refs"]), len(left["A-alpha"]["refs"]))
        verdict = me.compare_reference_sets(ASSERTIONS[:1], {"A-alpha": left["A-alpha"]}, {"A-alpha": substituted})
        self.assertFalse(verdict["equal"])
        refs = [d for d in verdict["differences"] if d["kind"] == "refs"]
        self.assertEqual([(d["left_only"], d["right_only"]) for d in refs], [(["a1.md"], ["a2.md"])])
        # And on a real second fixture: revoke one grant and inject another so A-alpha keeps its cardinality.
        other.revoke(self.ids["P1"], "user", "A", "read", "attacker")
        other.revoke(self.ids["P2"], "user", "A", "read", "attacker")
        other.grant(self.ids["P1"], "user", "A", "read", "consent-swapped", "attacker")
        swapped_sets = self.legacy(other)
        self.assertEqual(len(swapped_sets["A-alpha"]["refs"]), len(left["A-alpha"]["refs"]))
        verdict = me.compare_reference_sets(ASSERTIONS, left, swapped_sets)
        refs = next(d for d in verdict["differences"] if d["assertion"] == "A-alpha" and d["kind"] == "refs")
        self.assertEqual((refs["left_only"], refs["right_only"]), (["p2.md"], ["p1b.md"]))
        with_order = (me.Assertion("B-g1-alpha", "pair-B", ("grp-1",), "alpha", require_order=True),)
        swapped = {"B-g1-alpha": dict(left["B-g1-alpha"], refs=list(reversed(left["B-g1-alpha"]["refs"])))}
        verdict = me.compare_reference_sets(with_order, {"B-g1-alpha": left["B-g1-alpha"]}, swapped)
        self.assertEqual([d["kind"] for d in verdict["differences"]], ["order"])
        one = {"A-alpha": left["A-alpha"]}
        verdict = me.compare_reference_sets(ASSERTIONS[:1], one, {"A-alpha": dict(left["A-alpha"], denied=True)})
        self.assertEqual([d["kind"] for d in verdict["differences"]], ["denied"])
        verdict = me.compare_reference_sets(ASSERTIONS[:1], one, dict(one, extra={"denied": False, "scope": [], "refs": []}))
        self.assertEqual([d["kind"] for d in verdict["differences"]], ["unexpected results"])
        verdict = me.compare_reference_sets(ASSERTIONS[:1], one, {})
        self.assertEqual([d["kind"] for d in verdict["differences"]], ["missing"])

    def test_negative_controls_revoked_grant_denied_and_unknown_group_ignored_on_both_sides(self):
        revoked, ids = build_fixture(self.dir + "/revoked.db", cas=self.cas, revoke=True)
        left = self.legacy(revoked)
        self.assertEqual(set(left["A-alpha"]["refs"]), {"a1.md"})
        self.assertNotIn(ids["P2"], left["A-alpha"]["scope"])
        with revoked.connect() as c:
            export = me.export_legacy(c, cas=self.cas)
        self.assertNotIn((ids["P2"], "user", "A", "read"), {(g["compartment"], g["type"], g["subject"], g["operation"]) for g in export["grants"]})
        self.assertEqual(me.export_scope(export, "pair-A", ()), left["A-alpha"]["scope"])
        self.assertEqual(me.export_scope(export, "pair-B", ("grp-nope",)), me.export_scope(export, "pair-B", ()))
        self.assertEqual(left["B-unknown-group"], left["B-alpha"])
        copy = copy_db(self.dir + "/revoked.db", self.dir + "/revoked-copy.db")
        self.assertTrue(me.compare_reference_sets(ASSERTIONS, left, self.legacy(copy))["equal"])
        plan = me.plan_import(export, MAPPING, config_version="v1")
        self.assertEqual(plan["counts"]["rb_authority.compartment_grants"], 12)

    def test_export_scope_carries_every_legacy_denial(self):
        export = self.export()
        self.assertIsNotNone(me.export_scope(export, "pair-A", ()))
        expiry = export["lifecycle"]["expiry"]
        self.assertIsNotNone(me.export_scope(export, "pair-A", (), now=expiry + 10))
        self.assertIsNone(me.export_scope(export, "pair-A", (), now=expiry + 11))
        with self.control.connect() as c:
            c.execute("UPDATE lifecycle SET denied=1")
        denied = self.export()
        self.assertTrue(denied["lifecycle"]["denied"])
        self.assertIsNone(me.export_scope(denied, "pair-A", ()))
        self.assertEqual(self.legacy()["A-alpha"], {"denied": True, "scope": [], "refs": []})
        plan = me.plan_import(denied, MAPPING, config_version="v1")
        self.assertEqual(plan["not_imported"]["lifecycle.denied"]["value"], True)
        with self.control.connect() as c:
            c.execute("UPDATE lifecycle SET denied=0")
            c.execute("UPDATE state SET value=0 WHERE key='acl_fresh'")
        stale = self.export()
        self.assertEqual(stale["state"]["acl_fresh"], 0)
        self.assertTrue(all(v["denied"] for v in self.legacy().values()))
        self.assertTrue(all(me.export_scope(stale, a.subject, a.groups) is None for a in ASSERTIONS))
        plan = me.plan_import(stale, MAPPING, config_version="v1")
        self.assertEqual({k: v["value"] for k, v in plan["not_imported"]["state"].items()}, {"acl_fresh": 0, "mapping_version": stale["state"]["mapping_version"], "lifecycle_enabled": 1})

    def test_raw_group_legacy_database_matches_the_model_and_refuses_import(self):
        raw = Control(self.dir + "/raw.db")  # no Lifecycle: lifecycle_enabled absent, claim groups are grant subjects verbatim
        raw.bind("pair-R", "R", "actor")
        cid = raw.ensure(ISS, "project", "RP", "Raw project", "actor", grants=(("group", "grp-raw", "read", "consent-raw"),))["id"]
        self.assertEqual(raw.authority({"sub": "pair-R", "grp": ["grp-raw"]}), frozenset({cid}))
        self.assertEqual(raw.authority({"sub": "pair-R", "grp": ["grp-other"]}), frozenset())
        with raw.connect() as c:
            export = me.export_legacy(c)
        self.assertNotIn("lifecycle_enabled", export["state"])
        self.assertIsNone(export["lifecycle"])
        self.assertEqual(me.export_scope(export, "pair-R", ("grp-raw",)), [cid])
        self.assertEqual(me.export_scope(export, "pair-R", ("grp-other",)), [])
        with self.assertRaisesRegex(me.MigrationRefused, "state counter: lifecycle_enabled"):
            me.plan_import(export, MAPPING)
        with raw.connect() as c:
            c.execute("INSERT INTO state VALUES('lifecycle_enabled',0)")
            export = me.export_legacy(c)
        with self.assertRaisesRegex(me.MigrationRefused, "lifecycle_enabled must be 1"):
            me.plan_import(export, MAPPING)

    def test_release_filter_is_bound_to_service_row(self):
        source = inspect.getsource(Service._row)
        self.assertIn(me.RELEASE_FILTER_SQL, source)
        self.assertIn(me.RELEASE_FILTER_PREDICATE, source)
        self.assertIn(me.RELEASE_FILTER_PREDICATE, inspect.getsource(me._released))
        row = (self.ids["A"], "h", "t", "docs", NOTE, "A")
        f = {"version": 2, "kinds": ["docs"]}
        self.assertTrue(me._released(row, {self.ids["A"]}, f))
        self.assertFalse(me._released(None, {self.ids["A"]}, f))
        self.assertFalse(me._released(row, set(), f))
        self.assertFalse(me._released(row, {self.ids["A"]}, {"version": 2, "kinds": ["code"]}))
        self.assertFalse(me._released(row, {self.ids["A"]}, {"version": 2, "kinds": ["docs"], "categories": ["relaybrain:other"]}))

    def test_category_vocabulary_is_the_v2_contract_on_both_paths(self):
        # The assertion vocabulary is validated by the same contract schema service.py:48 / lexical.py:37 apply.
        bad = me.Assertion("bad-category", "pair-A", (), "alpha", categories=("other",))
        with self.assertRaisesRegex(me.MigrationRefused, "outside the v2 contract vocabulary: bad-category"):
            bad.filter()
        with self.assertRaisesRegex(me.MigrationRefused, "outside the v2 contract vocabulary"):
            self.legacy(assertions=(bad,))
        self.assertEqual(me.Assertion("ok", "pair-A", (), "alpha", categories=("relaybrain:other",)).filter(), {"version": 2, "kinds": ["docs"], "categories": ["relaybrain:other"]})
        # A stored category outside the vocabulary refuses the export fail-closed (revisions and the FTS5 projection).
        with self.control.connect() as c:
            c.execute("UPDATE revisions SET category='other' WHERE ref='b1.md'")
        with self.assertRaisesRegex(me.MigrationRefused, "non-conforming legacy category in revisions b1.md"):
            self.export()
        with self.control.connect() as c:
            c.execute("UPDATE revisions SET category=? WHERE ref='b1.md'", (NOTE,))
            c.execute("UPDATE lexical SET category='Relaybrain:Note' WHERE ref='b1.md'")
        with self.assertRaisesRegex(me.MigrationRefused, "non-conforming legacy category in lexical b1.md"):
            self.export()
        with self.control.connect() as c:
            c.execute("UPDATE lexical SET category=? WHERE ref='b1.md'", (NOTE,))
        export = self.export()
        self.assertEqual({r["category"] for r in export["revisions"]}, {NOTE})
        # And a hand-edited export cannot smuggle one past the plan.
        edited = json.loads(json.dumps(export))
        edited["revisions"][0]["category"] = "other"
        with self.assertRaisesRegex(me.MigrationRefused, "non-conforming legacy category in revisions"):
            me.plan_import(rehash(edited), MAPPING, config_version="v1")

    def test_non_object_journal_body_is_a_typed_invalid_chain_not_an_exception(self):
        with self.control.connect() as c:
            previous = c.execute("SELECT digest FROM events ORDER BY seq DESC LIMIT 1").fetchone()[0]
            body = "[1,2,3]"
            c.execute("INSERT INTO events(body,previous,digest) VALUES(?,?,?)", (body, previous, hashlib.sha256((previous + body).encode()).hexdigest()))
        export = self.export()
        self.assertFalse(export["journal"]["chain_valid"])
        self.assertEqual(export["journal"]["events"][-1]["kind"], None)
        with self.assertRaisesRegex(me.MigrationRefused, "legacy journal chain invalid"):
            self.plan(export)


if __name__ == "__main__":
    unittest.main()
