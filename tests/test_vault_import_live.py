"""Slice S4 on a real PostgreSQL 16: migration 0033 (rb_import), the importer writing through the store's doors as
relaybrain_governor, and the parity check reading the result.

Skipped unless RB_TEST_PG_DSN names a disposable PostgreSQL 16 + pgvector (tests/support/pg_live.py). The database is
built the operator's way (OperatorDatabase: every registered migration through 0033, the runner verifies it), then
deployment/target-roles/provision-import.sql runs as the superuser. The Fabric is the fake broker over real HTTP
(support/vault_fixture.py); the KF driver maps compartments over this database's own catalogue (PgGovernorAuthority on
the governor login), exactly as build_source wires the command line. RB_TEST_SQL_MUTANT (scripts/
vault_import_mutation_proof.py) replaces one 0033 function after the build; the tracked files are never edited.

Proofs:
- the runner applied the registered 0033 (and every later migration) and verifies the database (version 34);
- an import writes notes, links, documents and map rows through the doors; original dates are kept inside an import
  session and replaced by the clock outside one; a held (G1) document gets no digest job; a re-run writes nothing;
  the parity check passes on the result;
- the ref map: only the governor writes it, its identity never changes, its native version only moves forward, a row
  is never deleted, a row must agree with its native head;
- sessions: only the migration owner opens and closes one, one open per deployment, a closed one never changes;
- mapped_ref: answers the native login bound to (deployment, chain) only.
"""
import datetime
import hashlib
import os
import secrets
import shutil
import tempfile
import unittest
import uuid

from relaybrain import vault_import, vault_parity
from relaybrain.drivers import fabric
from relaybrain.foundation.postgres import lifecycle, migration_runner as mr
from support import pg_live
from support import vault_fixture as vf
from test_vault_import import ATT_PRIV, ATT_TXT, NOW, populate

ISS, AUD = "urn:relayhall:vault-import-live", "relaybrain:vault-import-live"


@unittest.skipUnless(pg_live.dsn(), "RB_TEST_PG_DSN not set")
class VaultImportLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        cls.psycopg = psycopg
        cls.db = pg_live.OperatorDatabase("rb_vimport_")
        cls.dir = tempfile.mkdtemp(prefix="rb-vimport-live-")
        cls.vault = vf.FakeVault()
        populate(cls.vault)
        cls.broker = vf.FakeBroker(cls.vault)
        try:
            cls.db.superuser_script("provision-import.sql")
            for role in ("relaybrain_governor", "relaybrain_native"):
                cls.db.passwords[role] = secrets.token_hex(16)
                cls.db._password(psycopg.sql, role)
            cls.dep, cls.chain = str(uuid.uuid4()), str(uuid.uuid4())
            with pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner")) as owner:
                lifecycle.bootstrap(owner, cls.dep, ISS, AUD)
            with cls.db.connect(autocommit=True) as su:
                for kind, stable in (("personal", vf.ALICE), ("personal", vf.BOB), ("project", vf.PROJECT)):
                    su.execute("INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)"
                               " VALUES(%s,%s,%s,%s,%s,'active')", (str(uuid.uuid4()), cls.dep, kind, stable, kind))
            cls.files = {}
            for role in ("relaybrain_governor", "relaybrain_migration_owner", "relaybrain_native"):
                path = os.path.join(cls.dir, role + ".conninfo")
                with open(path, "w") as handle:
                    handle.write(cls.db.login_conninfo(role))
                os.chmod(path, 0o600)
                cls.files[role] = path
            cls.cred = os.path.join(cls.dir, "kf.credential")
            with open(cls.cred, "w") as handle:
                handle.write(vf.CREDENTIAL)
            cls.cas = os.path.join(cls.dir, "cas")
            os.mkdir(cls.cas)
            cls.cfg = {"deployment_id": cls.dep, "write_conninfo_file": cls.files["relaybrain_governor"],
                       "parity_conninfo_file": cls.files["relaybrain_migration_owner"], "cas_root": cls.cas,
                       "base_owner_account": vf.BASE_OWNER, "kf": vf.kf_settings(cls.broker.url, cls.cred)}
            cls.session = cls.owner_one("SELECT rb_import.open_session(%s,'live import') AS id", (cls.dep,))["id"]
            cls.import_session = str(cls.session)        # the session the setUp import ran in (later tests reopen one)
            cls.store = vault_import.PgStore(cls.dep, cls.files["relaybrain_governor"], cls.cas)
            cls.report = cls.run_import()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            cls.broker.close()
        finally:
            shutil.rmtree(cls.dir, ignore_errors=True)
            cls.db.drop()

    @classmethod
    def owner_one(cls, sql, params=()):
        with pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner", row_factory=cls._rows())) as c:
            row = c.execute(sql, params).fetchone()
            c.commit()
        return row

    @staticmethod
    def _rows():
        from psycopg.rows import dict_row
        return dict_row

    @classmethod
    def run_import(cls, **kwargs):
        source = vault_import.build_source(cls.cfg, cls.store.writer)
        try:
            return vault_import.run_import(source, cls.store, base_owner=vf.BASE_OWNER, now=NOW,
                                           attachment_ids=[ATT_TXT, ATT_PRIV], **kwargs)
        finally:
            source.driver.close()

    def su(self, sql, params=()):
        with self.db.connect(autocommit=True) as c:
            cur = c.execute(sql, params)
            return cur.fetchall() if cur.description else None

    def as_role(self, role, sql, params=()):
        with self.db.login(role) as c:
            c.execute(sql, params)
            c.commit()

    def refused(self, role, sql, params, state):
        with self.assertRaises(self.psycopg.Error) as ctx:
            self.as_role(role, sql, params)
        self.assertEqual(ctx.exception.sqlstate, state, str(ctx.exception))

    def mapping(self, kf_ref):
        return self.su("SELECT note_ref, target_kind, kf_category, native_version, native_content_sha256, session_id::text"
                       " FROM rb_import.ref_map WHERE deployment_id=%s AND kf_ref=%s", (self.dep, kf_ref))[0]

    # ---- the migration
    def test_the_runner_applied_the_registered_0033_and_verifies_the_database(self):
        head = max(mr.migrations.REGISTRY)
        self.assertGreaterEqual(head, 40)
        self.assertEqual(self.db.verified, {"version": head, "verified": True})
        self.assertEqual(self.su("SELECT max(version) FROM rb_migrations.applied")[0][0], head)

    # ---- the import through the doors
    def test_the_import_wrote_notes_links_documents_and_map_rows(self):
        counts = self.report["counts"]
        self.assertEqual((counts["created"], counts["conflicts"], counts["attachments_created"]), (7, 0, 3))
        alpha = self.mapping(fabric.note_ref("knowledge/shared/alpha.md"))
        self.assertEqual((alpha[1], alpha[2], alpha[3], alpha[5]), ("note", "kf:shared", 2, self.import_session))
        links = self.su("SELECT anchor_text, link_kind, target FROM rb_notes.links WHERE deployment_id=%s AND from_ref=%s"
                        " AND from_version=2 ORDER BY anchor_text COLLATE \"C\"", (self.dep, alpha[0]))
        beta = self.mapping(fabric.note_ref("knowledge/shared/beta.md"))[0]
        self.assertEqual([(r[0], r[1]) for r in links], [("Gamma|the gamma note", "note"), ("beta", "note")])
        self.assertEqual(links[1][2], beta)
        head = self.su("SELECT category, publication_version FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
                       (self.dep, alpha[0]))[0]
        self.assertEqual(head, ("relaybrain:note-decision", 2))
        note = self.su("SELECT created_at, updated_at, owner_account, captured_by FROM rb_notes.notes"
                       " WHERE deployment_id=%s AND ref=%s", (self.dep, alpha[0]))[0]
        self.assertEqual(note[0], datetime.datetime(2025, 3, 1, 10, 0, tzinfo=datetime.timezone.utc))
        self.assertEqual(note[1], datetime.datetime(2025, 4, 2, tzinfo=datetime.timezone.utc))
        self.assertEqual(note[2:], (vf.BASE_OWNER, vault_import.IMPORT_CAPTURED_BY))
        personal = self.su("SELECT c.kind, c.stable_id FROM rb_notes.notes n JOIN rb_authority.compartments c"
                           " ON c.deployment_id=n.deployment_id AND c.id=n.compartment_id WHERE n.deployment_id=%s"
                           " AND n.ref=%s", (self.dep, self.mapping(fabric.note_ref("knowledge/users/alice/private.md"))[0]))
        self.assertEqual(personal, [("personal", vf.ALICE)])

    def test_documents_and_the_g1_hold(self):
        held = self.mapping("kf:attachment/att_" + "a" * 26)
        text = self.mapping("kf:attachment/" + ATT_TXT)
        self.assertEqual((held[1], held[2]), ("document", "kf:attachment"))
        rows = dict(self.su("SELECT ref, review_paused FROM rb_documents.documents WHERE deployment_id=%s", (self.dep,)))
        self.assertTrue(rows[held[0]])
        self.assertFalse(rows[text[0]])
        kinds = [r[0] for r in self.su("SELECT effect_kind FROM rb_jobs.outbox WHERE effect_kind LIKE %s",
                                         ("documents/digest/" + self.dep + "/%",))]
        self.assertNotIn("documents/digest/%s/%s" % (self.dep, held[0]), kinds)
        self.assertIn("documents/digest/%s/%s" % (self.dep, text[0]), kinds)
        created = self.su("SELECT created_at FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
                          (self.dep, held[0]))[0][0]
        self.assertEqual(created, datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc))

    def test_a_rerun_writes_nothing(self):
        before = self.su("SELECT (SELECT count(*) FROM rb_content.revisions), (SELECT count(*) FROM rb_jobs.outbox),"
                         " (SELECT count(*) FROM rb_import.ref_map)")
        report = self.run_import()
        self.assertEqual((report["counts"]["created"], report["counts"]["updated"], report["counts"]["conflicts"]),
                         (0, 0, 0))
        self.assertEqual(self.su("SELECT (SELECT count(*) FROM rb_content.revisions), (SELECT count(*) FROM rb_jobs.outbox),"
                                 " (SELECT count(*) FROM rb_import.ref_map)"), before)

    def test_the_parity_check_passes(self):
        source = vault_import.build_source(self.cfg, self.store.writer, allow_search=True)
        try:
            reader = vault_parity.PgReader(self.cfg)
            result = vault_parity.run_parity(source, reader, self.report)
        finally:
            reader.close()
            source.driver.close()
        self.assertEqual(result["result"], "PASS", vault_parity.render_text(result))
        self.assertEqual(result["elements"]["counts"]["native_total"], 7)
        self.assertEqual(result["elements"]["attachments"]["verified"], 3)

    # ---- the date clause
    def test_outside_a_session_the_clock_decides_the_dates(self):
        self.owner_one("SELECT rb_import.close_session(%s,%s) AS at", (self.dep, self.session))
        try:
            fields = {"compartment_id": self.su("SELECT id FROM rb_authority.compartments WHERE deployment_id=%s AND"
                                                " kind='personal' AND stable_id=%s", (self.dep, vf.BOB))[0][0],
                      "kf_category": "kf:private", "owner_account": vf.BOB, "captured_by": "import:kf",
                      "authority": "agent-derived", "project_id": None, "task_id": None}
            old = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
            store = vault_import.PgStore(self.dep, self.files["relaybrain_governor"], self.cas)
            store._map = lambda c, m: None      # a note outside the import: no map row (the parity test stays exact)
            ref, _v, _s = store.create_note("kf:knowledge/users/bob/outside.md", b"outside\n", "outside", "note", fields,
                                            old, old, hashlib.sha256(b"outside\n").hexdigest())
            created, updated = self.su("SELECT created_at, updated_at FROM rb_notes.notes WHERE deployment_id=%s AND ref=%s",
                                       (self.dep, ref))[0]
            self.assertGreater(created, datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))
            self.assertEqual(created, updated)
        finally:
            type(self).session = self.owner_one("SELECT rb_import.open_session(%s,'live import, reopened') AS id",
                                                (self.dep,))["id"]

    def test_a_date_later_than_the_clock_is_refused_inside_a_session(self):
        ref = self.mapping(fabric.note_ref("knowledge/shared/gamma.md"))[0]
        self.refused("relaybrain_governor", "UPDATE rb_notes.notes SET updated_at=clock_timestamp()+interval '1 day'"
                     " WHERE deployment_id=%s AND ref=%s", (self.dep, ref), "22008")

    # ---- the ref map's door
    def test_only_the_governor_writes_the_ref_map(self):
        gamma = self.mapping(fabric.note_ref("knowledge/shared/gamma.md"))
        self.refused("relaybrain_migration_owner",
                     "INSERT INTO rb_import.ref_map(deployment_id,kf_ref,note_ref,target_kind,kf_category,kf_content_sha256,"
                     "native_content_sha256,native_version) VALUES(%s,'kf:knowledge/shared/x.md',%s,'note','kf:shared',%s,%s,1)",
                     (self.dep, gamma[0], "0" * 64, "0" * 64), "42501")

    def test_ref_map_rows_are_never_deleted_and_keep_their_identity(self):
        kf_ref = fabric.note_ref("knowledge/shared/gamma.md")
        self.refused("relaybrain_migration_owner", "DELETE FROM rb_import.ref_map WHERE deployment_id=%s AND kf_ref=%s",
                     (self.dep, kf_ref), "23514")
        other = self.mapping(fabric.note_ref("knowledge/shared/beta.md"))[0]
        self.refused("relaybrain_governor", "UPDATE rb_import.ref_map SET note_ref=%s WHERE deployment_id=%s AND kf_ref=%s",
                     (other, self.dep, kf_ref), "23514")
        self.refused("relaybrain_governor", "UPDATE rb_import.ref_map SET kf_category='kf:public' WHERE deployment_id=%s"
                     " AND kf_ref=%s", (self.dep, kf_ref), "23514")
        self.refused("relaybrain_governor", "UPDATE rb_import.ref_map SET native_version=1 WHERE deployment_id=%s"
                     " AND kf_ref=%s", (self.dep, fabric.note_ref("knowledge/shared/alpha.md")), "23514")

    def test_a_ref_map_row_agrees_with_its_native_head(self):
        alpha = self.mapping(fabric.note_ref("knowledge/shared/alpha.md"))
        self.refused("relaybrain_governor", "UPDATE rb_import.ref_map SET native_version=99 WHERE deployment_id=%s"
                     " AND kf_ref=%s", (self.dep, fabric.note_ref("knowledge/shared/alpha.md")), "23514")
        doc = self.mapping("kf:attachment/" + ATT_TXT)[0]       # a note row naming a document head: the shape CHECK
        self.refused("relaybrain_governor",
                     "INSERT INTO rb_import.ref_map(deployment_id,kf_ref,note_ref,target_kind,kf_category,kf_content_sha256,"
                     "native_content_sha256,native_version) VALUES(%s,'kf:knowledge/shared/y.md',%s,'note','kf:shared',%s,%s,1)",
                     (self.dep, doc, "0" * 64, "0" * 64), "23514")
        self.assertEqual(alpha[3], 2)

    # ---- sessions
    def test_sessions_are_the_migration_owners(self):
        self.refused("relaybrain_governor", "SELECT rb_import.open_session(%s,'x')", (self.dep,), "42501")
        self.refused("relaybrain_migration_owner", "SELECT rb_import.open_session(%s,'second')", (self.dep,), "23505")
        self.refused("relaybrain_migration_owner", "DELETE FROM rb_import.sessions WHERE deployment_id=%s", (self.dep,),
                     "23514")
        sid = self.session
        self.owner_one("SELECT rb_import.close_session(%s,%s) AS at", (self.dep, sid))
        try:
            self.refused("relaybrain_migration_owner", "UPDATE rb_import.sessions SET closed_at=NULL WHERE deployment_id=%s"
                         " AND id=%s", (self.dep, sid), "23514")
            self.refused("relaybrain_migration_owner", "SELECT rb_import.close_session(%s,%s)", (self.dep, sid), "22023")
        finally:
            type(self).session = self.owner_one("SELECT rb_import.open_session(%s,'live import, reopened') AS id",
                                                (self.dep,))["id"]

    # ---- the bound read
    def test_mapped_ref_answers_the_bound_native_login_only(self):
        kf_ref = fabric.note_ref("knowledge/shared/alpha.md")
        self.refused("relaybrain_native", "SELECT * FROM rb_import.mapped_ref(%s,%s,%s)", (self.dep, self.chain, kf_ref),
                     "42501")
        self.refused("relaybrain_governor", "SELECT * FROM rb_import.mapped_ref(%s,%s,%s)", (self.dep, self.chain, kf_ref),
                     "42501")
        from test_unified_native_a3_live import register_synthetic_segment
        with self.db.connect() as su_seg:
            register_synthetic_segment(su_seg, self.dep, self.chain, hashlib.sha256(b"vimport-manifest").hexdigest())
        self.su("INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id) VALUES('relaybrain_native',%s,%s)"
                " ON CONFLICT DO NOTHING", (self.dep, self.chain))
        with self.db.login("relaybrain_native") as c:
            row = c.execute("SELECT * FROM rb_import.mapped_ref(%s,%s,%s)", (self.dep, self.chain, kf_ref)).fetchone()
            missing = c.execute("SELECT * FROM rb_import.mapped_ref(%s,%s,%s)",
                                (self.dep, self.chain, "kf:knowledge/shared/none.md")).fetchone()
        self.assertEqual(row[1:], ("note", "kf:shared"))
        self.assertEqual(row[0], self.mapping(kf_ref)[0])
        self.assertIsNone(missing)


if __name__ == "__main__":
    unittest.main()
