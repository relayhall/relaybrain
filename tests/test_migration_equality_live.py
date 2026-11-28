"""migration_equality's PostgreSQL side against a real, disposable PostgreSQL 16 (default store N1).

The pure suite (tests/test_migration_equality.py) runs the legacy side for real and the PostgreSQL side
against a recording fake. This module runs the PostgreSQL side for real: a database migrated by the
migration runner to the highest registered version, an explicit `lifecycle.bootstrap`, then
`apply_plan` of the same synthetic legacy fixture, `reverse_export`, `round_trip` and
`rollback_decision` through the real transaction bridge. Skipped unless RB_TEST_PG_DSN names a
disposable server. No legacy data is involved: the fixture is the pure suite's synthetic one.

Not covered here: `postgres_reference_sets` (the authority + LexicalDriver path), which needs the
lexical projection re-staged from CAS and a bound native chain; it stays an open S1 gate.
"""
import hashlib
import json
import os
import secrets
import shutil
import tempfile
import unittest

from support import pg_live
from relaybrain.foundation.postgres import lifecycle
from relaybrain.foundation.postgres import migration_equality as me
from relaybrain.foundation.postgres import migration_runner as mr
from relaybrain.foundation.postgres import notes
from relaybrain.foundation.postgres import revisions

import test_migration_equality as pure  # the pure suite's synthetic fixture, reused unchanged

DSN = pg_live.dsn()


class PlanStatementShape(unittest.TestCase):
    """Pure (no database): every planned statement binds exactly as many values as it has placeholders.

    The recording fake never checked this; the first live run (N1) found the revision statement binding six
    values to five placeholders, which psycopg refuses. This keeps the class of defect visible without a DSN."""

    def test_every_plan_statement_binds_one_value_per_placeholder(self):
        tmp = tempfile.mkdtemp()
        try:
            os.mkdir(tmp + "/cas")
            control, _ = pure.build_fixture(tmp + "/control.db", cas=tmp + "/cas")
            with control.connect() as c:
                export = me.export_legacy(c, cas=tmp + "/cas")
            plan = me.plan_import(export, pure.MAPPING, config_version="v1")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        self.assertTrue(plan["statements"])
        for sql, params in plan["statements"]:
            with self.subTest(sql=sql[:60]):
                self.assertEqual(sql.count("%s"), len(params))


@unittest.skipUnless(DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class MigrationEqualityLive(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.cas = self.dir + "/cas"
        os.mkdir(self.cas)
        self.control, self.ids = pure.build_fixture(self.dir + "/control.db", cas=self.cas)
        with self.control.connect() as c:
            self.export = me.export_legacy(c, cas=self.cas)
        self.db = pg_live.DisposableDatabase("rb_equal_")
        self.connection = self.db.connect()
        mr.Runner(self.connection, past_reserved=True).upgrade()
        lifecycle.bootstrap(self.connection, pure.DEPLOYMENT, pure.ISS, pure.AUD)

    def tearDown(self):
        self.connection.close()
        self.db.drop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_import_round_trip_and_matched_restore_on_a_real_database(self):
        plan = me.plan_import(self.export, pure.MAPPING, config_version="v1")
        result = me.apply_plan(self.connection, self.export, pure.MAPPING, config_version="v1", expected_plan=plan)
        self.assertEqual({k: v for k, v in result.items() if k != "plan"},
                         {"applied": True, "deployment": pure.DEPLOYMENT, "counts": plan["counts"], "denied": True,
                          "export_digest": self.export["digest"]})
        with self.connection.transaction():
            row = self.connection.execute("SELECT denied, authority_generation FROM rb_authority.deployments WHERE id=%s",
                                          (pure.DEPLOYMENT,)).fetchone()
        self.assertEqual(row, (True, 1), "a restore starts denied")
        reverse = me.reverse_export(self.connection, pure.MAPPING)
        verdict = me.round_trip(self.export, reverse)
        self.assertTrue(verdict["lossless"], json.dumps(verdict)[:2000])
        self.assertEqual(set(verdict["irreversible"]), set(me.IRREVERSIBLE))
        self.assertEqual([r["deleted"] for r in reverse["revisions"] if r["ref"] == "a2.md"], [True])
        decision = me.rollback_decision(verdict, reverse, plan)
        self.assertEqual(decision["decision"], "matched-restore")
        self.assertEqual(decision["restore_point"], self.export["digest"])
        # The import wrote its own content commitments: disclosed as unattributed, not decisive (Q7).
        self.assertEqual(reverse["post_import_writes"]["unscoped"]["rb_content.objects"], len(plan["content_objects"]))

    def test_a_second_import_and_a_post_import_change_are_refused_on_a_real_database(self):
        plan = me.plan_import(self.export, pure.MAPPING, config_version="v1")
        me.apply_plan(self.connection, self.export, pure.MAPPING, config_version="v1")
        with self.assertRaisesRegex(me.MigrationRefused, "not freshly bootstrapped"):
            me.apply_plan(self.connection, self.export, pure.MAPPING, config_version="v1")
        verdict = me.round_trip(self.export, me.reverse_export(self.connection, pure.MAPPING))
        self.assertTrue(verdict["lossless"])
        with self.connection.transaction():  # a post-import change the decision measures: the deployment re-enabled
            self.connection.execute("UPDATE rb_authority.deployments SET denied=false WHERE id=%s", (pure.DEPLOYMENT,))
        reverse = me.reverse_export(self.connection, pure.MAPPING)
        verdict = me.round_trip(self.export, reverse)
        self.assertTrue(verdict["lossless"], "only the deployment flag drifted")
        decision = me.rollback_decision(verdict, reverse, plan)
        self.assertEqual((decision["decision"], decision["deployment_drift"]), ("refuse", {"denied": (True, False)}))

    # ---- E580: the note tables are counted (defence in depth)

    def imported(self):
        plan = me.plan_import(self.export, pure.MAPPING, config_version="v1")
        me.apply_plan(self.connection, self.export, pure.MAPPING, config_version="v1", expected_plan=plan)
        reverse = me.reverse_export(self.connection, pure.MAPPING)
        verdict = me.round_trip(self.export, reverse)
        self.assertTrue(verdict["lossless"])
        decision = me.rollback_decision(verdict, reverse, plan)
        self.assertEqual(decision["decision"], "matched-restore")  # control: the matched restore passes
        for table in ("rb_notes.notes", "rb_notes.links"):
            self.assertEqual(reverse["post_import_writes"]["scoped"][table], 0, table)
        return plan

    def shared_area(self):
        with self.connection.transaction():
            return str(self.connection.execute(
                "SELECT id FROM rb_authority.compartments WHERE deployment_id=%s AND kind='base' AND stable_id='rb:shared'",
                (pure.DEPLOYMENT,),
            ).fetchone()[0])

    def without_triggers(self, *statements):
        """Rows no write path makes today (a note row without its head, a link without its note): the store's door and
        agreement triggers and its foreign keys would refuse them, so they are written with triggers off (replica role,
        superuser only, one committed transaction). The check constraints still apply."""
        with self.connection.transaction():
            self.connection.execute("SET LOCAL session_replication_role = replica")
            for sql, params in statements:
                self.connection.execute(sql, params)

    def decided(self, plan):
        reverse = me.reverse_export(self.connection, pure.MAPPING)
        verdict = me.round_trip(self.export, reverse)
        return verdict, me.rollback_decision(verdict, reverse, plan), reverse

    NOTE_SQL = ("INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority)"
                " VALUES(%s,%s,%s,'note','account-1','connector-1','agent-derived')")
    LINK_SQL = ("INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,cited_revision,anchor_text)"
                " VALUES(%s,%s,1,%s,'attachment',%s,NULL,'synthetic anchor')")

    def test_a_note_row_missing_from_the_restore_point_refuses_on_a_real_database(self):
        plan = self.imported()
        self.without_triggers((self.NOTE_SQL, (pure.DEPLOYMENT, notes.new_note_ref(), self.shared_area())))
        verdict, decision, reverse = self.decided(plan)
        self.assertTrue(verdict["lossless"], "no head, so every reversible section still matches")
        self.assertEqual(reverse["post_import_writes"]["scoped"]["rb_notes.notes"], 1)
        self.assertEqual((decision["decision"], decision["written_tables"]), ("refuse", ["rb_notes.notes"]))

    def test_a_link_row_missing_from_the_restore_point_refuses_on_a_real_database(self):
        plan = self.imported()
        self.without_triggers((self.LINK_SQL, (pure.DEPLOYMENT, notes.new_note_ref(), "rb:link/" + secrets.token_hex(16), "c" * 64)))
        verdict, decision, reverse = self.decided(plan)
        self.assertTrue(verdict["lossless"])
        self.assertEqual(reverse["post_import_writes"]["scoped"]["rb_notes.links"], 1)
        self.assertEqual((decision["decision"], decision["written_tables"]), ("refuse", ["rb_notes.links"]))

    def test_a_whole_note_written_after_the_import_still_refuses_on_a_real_database(self):
        # A note as the Governor writes one (head, revision, note row, link). It was refused before E580 too: its head
        # changes the reversible revisions section, so the verdict is unchanged (the decision refuses on divergence).
        plan = self.imported()
        ref, body = notes.new_note_ref(), b"synthetic note body"
        digest = hashlib.sha256(body).hexdigest()
        self.without_triggers(
            ("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,"
             "publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,'synthetic note','docs',%s,1,false)",
             (pure.DEPLOYMENT, ref, self.shared_area(), digest, len(body), notes.note_category("note"))),
            (revisions.RECORD_SQL, (pure.DEPLOYMENT, "6f1d0c2e-0000-4000-8000-0000000000e5", ref, 1, digest)),
            (self.NOTE_SQL, (pure.DEPLOYMENT, ref, self.shared_area())),
            (self.LINK_SQL, (pure.DEPLOYMENT, ref, "rb:link/" + secrets.token_hex(16), digest)))
        verdict, decision, reverse = self.decided(plan)
        self.assertFalse(verdict["lossless"])
        self.assertEqual((decision["decision"], decision["sections"]), ("refuse", ["revisions"]))
        self.assertEqual((reverse["post_import_writes"]["scoped"]["rb_notes.notes"],
                          reverse["post_import_writes"]["scoped"]["rb_notes.links"]), (1, 1))

    def test_a_divergent_section_is_named_on_a_real_database(self):
        plan = me.plan_import(self.export, pure.MAPPING, config_version="v1")
        me.apply_plan(self.connection, self.export, pure.MAPPING, config_version="v1")
        with self.connection.transaction():
            changed = self.connection.execute("UPDATE rb_authority.compartment_grants SET consent_ref='consent-forged'"
                                              " WHERE deployment_id=%s AND consent_ref='consent-ab'", (pure.DEPLOYMENT,)).rowcount
        self.assertEqual(changed, 1)
        reverse = me.reverse_export(self.connection, pure.MAPPING)
        verdict = me.round_trip(self.export, reverse)
        self.assertFalse(verdict["lossless"])
        self.assertEqual([n for n, s in verdict["sections"].items() if not s["equal"]], ["grants"])
        decision = me.rollback_decision(verdict, reverse, plan)
        self.assertEqual((decision["decision"], decision["sections"]), ("refuse", ["grants"]))


if __name__ == "__main__":
    unittest.main()
