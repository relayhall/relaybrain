"""The importer's CAS and revision writes: rb_content.objects commitments and rb_content.revisions rows.

Card 635af901, the slice that discharges Q4-ORDERING-COMPATIBILITY-REVIEW condition C2. No live
PostgreSQL, no driver, no network, no SQLite: the export is a synthetic dict sealed with the module's
own digest helper, and a locally declared recording double (the tests/test_migration_equality.py
shape, declared here because test modules do not import each other) answers the fixed statement
shapes. tests/test_migration_equality.py stays the owner of every property it already covers; nothing
here re-proves one.

UNVERIFIED, carried verbatim into docs/migration-import-content.md: no PostgreSQL ran, so the 0012
foreign keys these statements exist to satisfy remain unexecuted; ON CONFLICT (digest) DO NOTHING,
"= ANY(%s)" binding and immediate-FK ordering are argued from the DDL text and the single-transaction
structure, not observed. The doubles answer as told and cannot fail like a real server.
"""
from contextlib import contextmanager
from enum import Enum
import json
import re
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

from relaybrain.foundation.postgres import migration_equality as me
from relaybrain.foundation.postgres.transaction_bridge import SETUP, READINESS_SQL

ISS, AUD = "synthetic-core", "synthetic-brain"
LEGACY = "legacy-deployment"
DEPLOYMENT = "00000000-0000-0000-0000-00000000a2a2"
MAPPING = me.DeploymentMapping(LEGACY, DEPLOYMENT, ISS, AUD)
COMPARTMENT = "00000000-0000-0000-0000-0000000000c1"

# Outside anchors: the namespace literal and the ids it yields for (DEPLOYMENT, ref, 1). These are
# written down, not recomputed from me.REVISION_NAMESPACE, so changing that constant reddens I6.
NAMESPACE_LITERAL = "b06150d8-c472-5175-93bd-3210c240e743"
EXPECTED_IDS = {"a1.md": "86b7be9a-037d-57d8-811b-69952e218456",
                "a2.md": "617b4170-caf6-5f27-aa5d-3fdfe0541cf1",
                "b1.md": "e1e2703c-0f39-5255-9865-911efa0639cb",
                "dup.md": "5709d73b-8c6e-5ec9-9efb-e5f648bf7824"}

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
# a1.md and dup.md deliberately share DIGEST_A: the dedupe case. a2.md is the tombstoned ref.
DOCS = (("a1.md", DIGEST_A, 40, False), ("a2.md", DIGEST_B, 70, True),
        ("b1.md", "c" * 64, 10, False), ("dup.md", DIGEST_A, 40, False))


def export_of(revisions):
    """A synthetic legacy export sealed with the module's own digest helper (verify_export is not the property here)."""
    body = {"format": me.FORMAT,
            "principals": [{"subject": "user-a", "principal": "p-a", "version": 1, "active": True}],
            "group_bindings": [{"id": "g-a", "assertion_grp": "grp-a", "active": True}],
            "compartments": [{"id": COMPARTMENT, "deployment": LEGACY, "kind": "personal", "stable_id": "A",
                              "label": "Alpha", "state": "active", "managed": False}],
            "grants": [{"compartment": COMPARTMENT, "type": "user", "subject": "p-a", "operation": "read",
                        "consent": "consent-a", "managed": False}],
            "revisions": list(revisions),
            "lexical": [{"ref": "a1.md", "compartment": COMPARTMENT, "kind": "docs", "category": "note:plain", "text": "x"}],
            "state": {"version": 3, "acl_version": 2, "mapping_version": 3, "acl_fresh": 1, "lifecycle_enabled": 1},
            "lifecycle": None,
            "journal": {"count": 0, "head_digest": "0" * 64, "chain_valid": True}}
    hashes = {name: me.digest_of(body[name]) for name in me.SECTIONS}
    body["section_hashes"] = hashes
    body["digest"] = me.digest_of(hashes)
    return body


def revision(ref, digest, byte_length, deleted, **over):
    row = {"ref": ref, "compartment": COMPARTMENT, "hash": digest, "title": "T " + ref, "kind": "docs",
           "category": "note:plain", "deleted": deleted, "byte_length": byte_length}
    row.update(over)
    return row


def standard():
    return export_of([revision(*d) for d in DOCS])


def plain():
    """The same export without the tombstoned head: I4 owns tombstone carriage, the apply tests do not."""
    return export_of([revision(*d) for d in DOCS if not d[3]])


def plan_of(export=None):
    return me.plan_import(export or standard(), MAPPING, config_version=None)


# ---------------------------------------------------------------- the recording double

class _Status(Enum):
    IDLE = "IDLE"


_SETUP = {" ".join(s.split()) for s in SETUP}
_READY = " ".join(READINESS_SQL.split())
_OBJECT_INSERT = " ".join(me.OBJECT_SQL.split())
_READBACK = " ".join(me.OBJECT_READBACK_SQL.split())


class FakeCursor:
    """Records every statement; models ON CONFLICT (digest) DO NOTHING on the shared CAS table."""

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
            self._set(["in_recovery", "read_only", "isolation", "statement_ms", "lock_ms", "idle_ms"],
                      [(False, "off", "read committed", 3000, 1000, 5000)])
            return
        if s == _READBACK:
            wanted = set(params[0])
            rows = [r for r in self.db.get("rb_content.objects", []) if r["digest"] in wanted]
            self._set(["digest", "byte_length"], [(r["digest"], r["byte_length"]) for r in rows])
            return
        if s == _OBJECT_INSERT:
            rows = self.db.setdefault("rb_content.objects", [])
            if not any(r["digest"] == params[0] for r in rows):  # DO NOTHING: a held digest is left alone
                rows.append({"digest": params[0], "byte_length": params[1], "media_type": None})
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
        m = re.match(r"SELECT count\(\*\) AS n FROM ([\w.]+) WHERE deployment_id=%s$", s)
        if m:
            self._set(["n"], [(sum(1 for r in self.db.get(m.group(1), []) if r["deployment_id"] == params[0]),)])
            return
        m = re.match(r"SELECT (.*) FROM ([\w.]+) WHERE (\w+)=%s( FOR UPDATE)?$", s)
        if m:
            names = m.group(1).split(",")
            rows = [r for r in self.db.get(m.group(2), []) if r[m.group(3)] == params[0]]
            self._set(names, [tuple(r[n] for n in names) for r in rows])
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


def bootstrapped(objects=()):
    return {"rb_authority.deployments": [{"id": DEPLOYMENT, "issuer": ISS, "audience": AUD, "authority_generation": 0,
                                          "mapping_epoch": 0, "acl_epoch": 0, "authority_expires_at": 0, "denied": True}],
            "rb_authority.lifecycle_checkpoints": [{"deployment_id": DEPLOYMENT, "snapshot_digest": None, "last_iat": None,
                                                    "source_config_version": None, "initialized": False}],
            "rb_content.objects": [dict(o) for o in objects],
            "rb_access.decisions": [], "rb_access.chain_heads": []}


def statements_of(plan, table):
    return [(sql, params) for sql, params in plan["statements"] if table in sql]


def index_of(plan, table):
    return [i for i, (sql, _) in enumerate(plan["statements"]) if table in sql]


# ---------------------------------------------------------------- objects

class ObjectCommitmentTests(unittest.TestCase):
    def test_plan_emits_one_object_commitment_per_distinct_digest(self):  # I1 (M1, M11)
        plan = plan_of()
        objects = statements_of(plan, "rb_content.objects")
        self.assertEqual(len(objects), 3, "four heads, three distinct digests: a1.md and dup.md share one")
        self.assertEqual([p[0] for _, p in objects], sorted({d[1] for d in DOCS}), "emitted in digest order")
        self.assertEqual(dict(p for _, p in objects), {DIGEST_A: 40, DIGEST_B: 70, "c" * 64: 10})
        for sql, params in objects:
            self.assertIn("ON CONFLICT (digest) DO NOTHING", sql, "the shared CAS table is never written blindly")
            self.assertNotIn("DO UPDATE", sql, "a pre-existing commitment is never overwritten by the importer")
            self.assertIn("media_type", sql)
            self.assertIn("VALUES(%s,%s,NULL)", sql, "media_type is a literal NULL: the legacy schema has no such column")
            self.assertEqual(len(params), 2, "only digest and byte_length are bound")

    def test_object_statements_precede_heads_which_precede_revisions(self):  # I2 (M2)
        plan = plan_of()
        objects, heads, revisions = (index_of(plan, t) for t in ("rb_content.objects", "rb_publication.heads", "rb_content.revisions"))
        self.assertTrue(objects and heads and revisions)
        self.assertLess(max(objects), min(heads), "Q4 order: every object commitment precedes every head")
        self.assertLess(max(heads), min(revisions), "Q4 order: every head precedes every revision")
        grants = index_of(plan, "rb_authority.compartment_grants")
        self.assertLess(max(grants), min(objects), "the pre-existing authority statements keep their relative order")

    def test_disagreeing_byte_length_for_one_digest_refuses_before_any_statement(self):  # I3 (M3)
        clashing = export_of([revision("a1.md", DIGEST_A, 40, False), revision("dup.md", DIGEST_A, 41, False)])
        with self.assertRaisesRegex(me.MigrationRefused, "object length disagreement for digest " + DIGEST_A):
            me.plan_import(clashing, MAPPING, config_version=None)
        connection = FakeConnection(bootstrapped())
        with self.assertRaisesRegex(me.MigrationRefused, "object length disagreement"):
            me.apply_plan(connection, clashing, MAPPING, config_version=None)
        self.assertEqual(connection.log, [], "the refusal precedes the plan's statement list, so nothing is ever issued")

    def test_missing_byte_length_still_refuses_before_any_object_statement(self):  # I11 (M12)
        headless = export_of([revision("a1.md", DIGEST_A, None, False)])
        with self.assertRaisesRegex(me.MigrationRefused, "byte_length unavailable for a1.md"):
            me.plan_import(headless, MAPPING, config_version=None)
        connection = FakeConnection(bootstrapped())
        with self.assertRaisesRegex(me.MigrationRefused, "byte_length unavailable"):
            me.apply_plan(connection, headless, MAPPING, config_version=None)
        self.assertEqual(connection.log, [], "nothing is issued: the refusal precedes every statement")
        # Both defects at once: the gate's POSITION is what decides which refusal is raised.
        both = export_of([revision("a1.md", DIGEST_A, None, False), revision("dup.md", DIGEST_A, 40, False)])
        with self.assertRaisesRegex(me.MigrationRefused, "byte_length unavailable for a1.md"):
            me.plan_import(both, MAPPING, config_version=None)


# ---------------------------------------------------------------- revisions

class RevisionRowTests(unittest.TestCase):
    def test_revision_rows_are_written_for_every_head_including_tombstoned(self):  # I4 (M4)
        plan = plan_of()
        revisions = statements_of(plan, "rb_content.revisions")
        self.assertEqual([p[2] for _, p in revisions], sorted(d[0] for d in DOCS), "one per head, in ref order")
        self.assertIn("a2.md", [p[2] for _, p in revisions], "a tombstoned head still gets a revision row (Q4 section 2)")
        self.assertEqual({p[3] for _, p in revisions}, {1}, "publication_version is the literal 1, as the head is written")
        self.assertEqual({p[0] for _, p in revisions}, {DEPLOYMENT})
        by_ref = {p[2]: p for _, p in revisions}
        self.assertEqual(by_ref["a2.md"][4], DIGEST_B, "the tombstoned ref carries its own digest")
        for sql, params in revisions:
            self.assertNotIn("tombstone", sql)
            self.assertNotIn("deleted", sql)
            self.assertEqual(len(params), 5, "no tombstone value is carried (and none for created_at, a literal NULL)")
        self.assertFalse(any(v is True or v is False for _, p in revisions for v in p),
                         "no boolean is bound at all, so no tombstone value can be carried")

    def test_revision_created_at_is_explicit_null(self):  # I5 (M5)
        plan = plan_of()
        for sql, params in statements_of(plan, "rb_content.revisions"):
            self.assertIn("created_at", sql, "the column is named, not left to the database default")
            self.assertIn("VALUES(%s,%s,%s,%s,%s,NULL)", sql)
            self.assertEqual((sql.count("%s"), len(params)), (5, 5), "Q4 C4: created_at is the SQL literal NULL, no value is bound")
            self.assertNotIn("clock_timestamp", sql)
            self.assertNotIn("now()", sql)

    def test_revision_ids_are_deterministic_and_never_uuid4(self):  # I6 (M6, M7)
        self.assertEqual(str(me.REVISION_NAMESPACE), NAMESPACE_LITERAL, "the namespace is a fixed one-way constant")
        with mock.patch.object(uuid, "uuid4", side_effect=AssertionError("uuid4 must never be called on the import path")):
            first = plan_of()
            second = plan_of()
        ids = {p[2]: p[1] for _, p in statements_of(first, "rb_content.revisions")}
        self.assertTrue(ids)
        for ref, value in ids.items():
            self.assertEqual(value, EXPECTED_IDS[ref], "ids are pinned to written-down values, not recomputed from the constant")
        self.assertEqual(me.canonical(first), me.canonical(second), "the same export replays byte-for-byte")
        for value in ids.values():
            self.assertEqual(uuid.UUID(value).version, 5)
        other_ref = {p[2]: p[1] for _, p in statements_of(plan_of(export_of([revision("other.md", DIGEST_A, 40, False)])), "rb_content.revisions")}
        self.assertNotIn(ids["a1.md"], other_ref.values(), "a different ref is a different revision")
        other_deployment = me.plan_import(standard(), me.DeploymentMapping(LEGACY, "00000000-0000-0000-0000-0000000000ff", ISS, AUD), config_version=None)
        self.assertEqual({p[1] for _, p in statements_of(other_deployment, "rb_content.revisions")} & set(ids.values()), set(),
                         "a different deployment is a different revision")
        name = DEPLOYMENT + "\x00a1.md\x002"
        self.assertNotEqual(str(uuid.uuid5(me.REVISION_NAMESPACE, name)), ids["a1.md"], "a different version is a different revision")


# ---------------------------------------------------------------- apply

class ApplyTests(unittest.TestCase):
    def test_expected_plan_control_still_holds_across_the_new_statements(self):  # I7 (M6)
        export = plain()
        plan = me.plan_import(export, MAPPING, config_version=None)
        persisted = json.loads(json.dumps(plan))
        result = me.apply_plan(FakeConnection(bootstrapped()), export, MAPPING, config_version=None, expected_plan=persisted)
        self.assertEqual(me.canonical(result["plan"]), me.canonical(plan), "the re-derivation survives the new rows")
        for label, mutate in (("revision id", lambda p: p["statements"][index_of(plan, "rb_content.revisions")[0]][1].__setitem__(1, str(uuid.uuid4()))),
                              ("object length", lambda p: p["statements"][index_of(plan, "rb_content.objects")[0]][1].__setitem__(1, 999)),
                              ("dropped object", lambda p: p["statements"].pop(index_of(plan, "rb_content.objects")[0]))):
            tampered = json.loads(json.dumps(plan))
            mutate(tampered)
            connection = FakeConnection(bootstrapped())
            with self.subTest(tampered=label), self.assertRaisesRegex(me.MigrationRefused, "does not match the plan re-derived"):
                me.apply_plan(connection, export, MAPPING, config_version=None, expected_plan=tampered)
            self.assertEqual(connection.log, [], label)

    def test_apply_verifies_every_planned_digest_and_refuses_a_divergent_stored_length(self):  # I8 (M8, M9)
        export = plain()
        connection = FakeConnection(bootstrapped())
        me.apply_plan(connection, export, MAPPING, config_version=None)
        readback = [(sql, params) for sql, params in connection.log if sql.startswith("SELECT digest,byte_length")]
        self.assertEqual(len(readback), 1, "one statement, not one per digest")
        self.assertEqual(readback[0][1], ([DIGEST_A, "c" * 64],), "every planned digest is read back")
        held = me.apply_plan(FakeConnection(bootstrapped(objects=[{"digest": DIGEST_A, "byte_length": 40, "media_type": None}])),
                             export, MAPPING, config_version=None)
        self.assertIs(held["applied"], True, "a pre-existing IDENTICAL commitment is not a refusal")
        for stored, why in ((41, "a longer stored object"), (39, "a shorter stored object")):
            db = bootstrapped(objects=[{"digest": DIGEST_A, "byte_length": stored, "media_type": None}])
            with self.subTest(stored=stored), self.assertRaisesRegex(me.MigrationRefused, "content object commitment after import"):
                me.apply_plan(FakeConnection(db), export, MAPPING, config_version=None)
            self.assertEqual([r for r in db["rb_content.objects"] if r["digest"] == DIGEST_A][0]["byte_length"], stored,
                             why + " is left untouched, never overwritten")


# ---------------------------------------------------------------- the plan's own shape

class PlanShapeTests(unittest.TestCase):
    def test_target_tables_gained_revisions_and_not_objects(self):  # I9 (M10)
        self.assertIn("rb_content.revisions", me.TARGET_TABLES, "a fresh deployment must have no revisions")
        self.assertIn("rb_content.revisions", me.EMPTY_TABLES)
        self.assertNotIn("rb_content.objects", me.TARGET_TABLES,
                         "Q4 C5: objects has no deployment_id, so the count shape cannot express it")
        self.assertNotIn("rb_content.objects", me.EMPTY_TABLES,
                         "requiring the shared CAS table to be empty would refuse a legal import")
        self.assertEqual(set(me.EMPTY_TABLES) - set(me.TARGET_TABLES), {"rb_lexical.entries"})
        # The count shapes are read back off the recording log - what apply_plan actually issued - never
        # rebuilt here: a string this test concatenates would end in "deployment_id=%s" whatever the module does.
        connection = FakeConnection(bootstrapped())
        me.apply_plan(connection, standard(), MAPPING, config_version=None)
        # Base compartments (0017's fixed shared area) are neither required absent nor counted, so that table's rows are
        # read (kind only) and counted here, not by a count(*).
        counted = [re.match(r"SELECT (?:count\(\*\) AS n|kind) FROM ([\w.]+) WHERE deployment_id=%s$", sql)
                   for sql, _ in connection.log if sql.startswith(("SELECT count(*)", "SELECT kind FROM rb_authority.compartments"))]
        self.assertTrue(counted and all(counted), "every count the importer issues is deployment-scoped")
        self.assertEqual({m.group(1) for m in counted}, set(me.EMPTY_TABLES),
                         "the tables actually counted are exactly the empty/target set")
        self.assertNotIn("rb_content.objects", {m.group(1) for m in counted},
                         "Q4 C5: the shared CAS table is never counted per deployment")
        self.assertNotIn("rb_content.objects", "".join(me.TARGET_TABLES + me.EMPTY_TABLES))
        self.assertEqual(set(plan_of()["counts"]), set(me.TARGET_TABLES),
                         "apply_plan indexes counts by TARGET_TABLES, so an unmatched member is an unrunnable plan")

    def test_counts_cover_revisions_and_the_object_set_is_carried_separately(self):  # I10 (M8, M10)
        plan = plan_of()
        self.assertEqual(plan["counts"]["rb_content.revisions"], len(DOCS))
        self.assertEqual(plan["counts"]["rb_publication.heads"], len(DOCS))
        self.assertNotIn("rb_content.objects", plan["counts"], "Q4 C5 again: it cannot be counted per deployment")
        self.assertEqual(plan["content_objects"], [{"byte_length": 40, "digest": DIGEST_A}, {"byte_length": 70, "digest": DIGEST_B},
                                                   {"byte_length": 10, "digest": "c" * 64}],
                         "the planned object set is carried explicitly and sorted by digest")
        self.assertEqual([o["digest"] for o in plan["content_objects"]], sorted(o["digest"] for o in plan["content_objects"]))
        self.assertEqual(json.loads(json.dumps(plan))["content_objects"], plan["content_objects"], "it survives a plan.json round trip")


if __name__ == "__main__":
    unittest.main()
