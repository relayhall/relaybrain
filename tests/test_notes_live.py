"""Native note storage on a real PostgreSQL 16, slice D-1 (notes, MOCs and documents design v1.2; proposal 0017_notes).

Skipped unless RB_TEST_PG_DSN names a disposable PostgreSQL 16 + pgvector (tests/support/pg_live.py). The database is
built the operator's way (pg_live.OperatorDatabase: the runner applies the registered migrations, the provisioning
files run), here only through 0016; a deployment is created; then the REGISTERED migration 0017_notes (owner ruling
E570) is applied by the runner as the migration owner, and its deployment/target-roles/provision-notes.sql as the
superuser. The runner applies every later registered migration in the same run (0018_lexical_chunks, 0019_governor
and 0020_note_neighbourhood, then their provisioning files), so every proof here runs with 0018-0020 on top of 0017. RB_TEST_NOTES_PROPOSAL names another copy of
the migration (scripts/notes_mutation_proof.py: one guard removed), which is then applied alone as plain SQL without a
ledger row; the tracked file is never edited.

Proofs:
- the runner applies the registered 0017 as the migration owner, which owns its schema, and verifies the result; a
  second application is refused before anything changes (the schema snapshot is
  identical), and so is an application while an erasure request is open or without 0014;
- the shared area: the deployment that existed before the migration and every new one get exactly one active,
  unmanaged base compartment 'rb:shared'; it cannot be changed, disabled or removed (by the table owner or a
  superuser either), no other row becomes one, and it takes no grant;
- every other relaybrain_* role (SET ROLE by the superuser) and the superuser are refused a note's revision, head,
  head update, note row and link row; the reviewer's probes: a governor revision of another document and an ingest
  revision of a note ref are refused, and both documents' real next versions stay free;
- the migration is also refused where a head already looks like a note, and its open-request check waits for an
  open() in progress (the journal lock); inside an erasure a head's category changes only to the erased one, and only
  for a note;
- one write door (E254): relaybrain_governor writes a note through the statements of the store adapters (CAS
  object, head, revision with the head re-read, outbox row, note row, links of every kind), updates it by
  compare-and-set and retires it; every other role (the ingest worker even with heads privileges, the table owner,
  a superuser) is refused a note head by ref alone or by category alone, on insert and update, and every write to the
  note tables; the governor is refused every head that is not a note, a malformed note head, a move between
  compartments and a change of a note's identity even where a wider grant would allow the statement;
- at commit a note head and its row agree (the row without its head, the head without its row, a compartment,
  tombstone or type that differ are refused);
- links: written with the head's current version only, at most 200 per version, never while an erasure is open;
  append-only;
- erasure (section 4.6): a note with links of every kind over three versions, retired, then erased by the executor on
  the path the database reports: the step 'notes' runs before 'revisions', its link rows are gone, its note row keeps
  only ref, compartment and tombstone, the head keeps its tombstone with the title redacted and the category
  'relaybrain:note-erased', the note tables were
  rewritten, and the OUTSIDE ANCHORS (pageinspect over every page of every store relation and of rb_notes, a COPY dump,
  the CAS directory) find none of its markers while a linked neighbour stays untouched; the erased note can never
  be written again; a crash inside the 'notes' step resumes to one receipt; close refuses while a link row or an
  unredacted note row remains; a reference that is not a note is erased on the same path with nothing to redact;
- least privilege: the governor's privileges are exactly the ones provision-notes.sql names; no other login holds
  any privilege on rb_notes or executes its helpers; relaybrain_erasure executes rb_erasure.path() besides its twelve.
"""
import contextlib
import os
import secrets
import shutil
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from types import MappingProxyType

from support import pg_live
from support import erasure_fixture as ef

DSN = pg_live.dsn()
ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0017_notes.sql"
PROVISIONING = ROOT / "deployment" / "target-roles" / "provision-notes.sql"
PROPOSAL_ENV = "RB_TEST_NOTES_PROPOSAL"
GOVERNOR = "relaybrain_governor"
RETENTION = {"backup_retention_days": 14, "wal_archive_retention_days": None}
SCHEMAS = ef.STORE_SCHEMAS + ("rb_notes",)
OTHER_LOGINS = ("relaybrain_ingest", "relaybrain_store_reader", "relaybrain_erasure", "relaybrain_native", "relaybrain_lifecycle",
                "relaybrain_channel")


def proposal_text():
    return Path(os.environ.get(PROPOSAL_ENV) or MIGRATION).read_text("utf-8")


def token():
    return "rb:link/" + secrets.token_hex(16)


def sqlstate(error):
    return getattr(error, "sqlstate", None)


class NotesDatabase(pg_live.OperatorDatabase):
    """The operator's build of the registered migrations through 0016, then (apply()) 0017 and its provisioning."""

    # The build stops before 0017, so provision-notes.sql (which needs rb_notes), provision-ingest.sql (which needs
    # 0018), provision-governor.sql (which needs 0019) and provision-neighbourhood.sql (which needs 0020) are run by
    # apply(), after the migrations.
    PROVISIONING = tuple(n for n in pg_live.STORE_PROVISIONING
                         if n not in ("provision-notes.sql", "provision-ingest.sql", "provision-governor.sql",
                                      "provision-neighbourhood.sql", "provision-cutover.sql", "provision-native-notes-stats.sql") + pg_live.DOCUMENTS_PROVISIONING)

    def __init__(self, prefix):
        from relaybrain.foundation.postgres import migrations
        full = migrations.REGISTRY
        # The corpus of these tests must exist BEFORE 0017 (the shared area is made for deployments that exist): the
        # build sees the registry without 17 and apply() restores it.
        migrations.REGISTRY = MappingProxyType({v: e for v, e in full.items() if v <= 16})
        try:
            super().__init__(prefix)
        finally:
            migrations.REGISTRY = full
        self.via_runner = None

    def apply(self):
        from relaybrain.foundation.postgres import migration_runner
        self.via_runner = not os.environ.get(PROPOSAL_ENV)
        if self.via_runner:       # the real registered path: the runner, the ledger row, the version-17 snapshot check
            self.upgraded = pg_live.upgrade_past_provisioned(
                self,
                lambda: self.login("relaybrain_migration_owner"),
                past_reserved=True,
            )
        else:                     # a mutant of one guard: its bytes are not the registered ones, so the runner would refuse it
            with pg_live.login_retry(lambda: self.login("relaybrain_migration_owner", autocommit=True)) as owner:
                owner.execute(proposal_text())
        self.superuser_script_at(PROVISIONING)
        if self.via_runner:       # the runner applied 0018-0023 after 0017: their provisioning, as pg_live.STORE_PROVISIONING orders it
            for name in ("provision-neighbourhood.sql", "provision-ingest.sql", "provision-governor.sql") + pg_live.DOCUMENTS_PROVISIONING + ("provision-cutover.sql", "provision-native-notes-stats.sql"):
                self.superuser_script(name)
        try:      # after the runner: the snapshot of the installed base lists the extensions, and pageinspect is no part of it
            with self.connect(autocommit=True) as connection:
                connection.execute("CREATE EXTENSION IF NOT EXISTS pageinspect")
        except BaseException:
            self.drop()
            raise
        self.passwords[GOVERNOR] = secrets.token_hex(16)
        self._password(self.psycopg.sql, GOVERNOR)

    def superuser_script_at(self, path):
        with self.connect(autocommit=True) as connection:
            connection.execute(Path(path).read_text("utf-8"))

    def drop(self):
        try:
            super().drop()
        finally:
            admin = pg_live.admin_connection()
            try:
                pg_live.drop_roles(admin, (GOVERNOR,))
            finally:
                admin.close()


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class NotesLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from relaybrain.foundation.postgres import cas, erasure, migration_runner, migrations, notes, revisions, schema_snapshot
        cls.psycopg, cls.cas_sql, cls.erasure, cls.runner = psycopg, cas, erasure, migration_runner
        cls.migrations, cls.notes, cls.revisions, cls.schema_snapshot = migrations, notes, revisions, schema_snapshot
        cls.cas = tempfile.mkdtemp(prefix="rb-d1-notes-")
        cls.db = NotesDatabase("rb_notes_")
        cls.handles = []
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.handles.append(cls.su)
            cls.corpus = ef.Corpus(cls.su, cls.cas, 1026)      # the deployment that exists before the migration
            cls.comp = cls.corpus.compartment()
            cls.other_comp = cls.corpus.compartment()
            cls.db.apply()
            cls.gov = cls.db.login(GOVERNOR)
            cls.handles.append(cls.gov)
            cls.owner = pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner", autocommit=True))
            cls.handles.append(cls.owner)
            cls.eraser_login = cls.db.login("relaybrain_erasure", autocommit=True)
            cls.handles.append(cls.eraser_login)
        except BaseException:
            cls.cleanup()
            raise

    @classmethod
    def cleanup(cls):
        for handle in cls.handles:
            handle.close()
        cls.db.drop()
        shutil.rmtree(cls.cas, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    # ---- helpers ------------------------------------------------------------------------------------------------------

    @property
    def dep(self):
        return self.corpus.deployment

    def eraser(self, fault=None):
        return self.erasure.Eraser(self.eraser_login, self.owner, self.cas, RETENTION, fault=fault)

    def without_erased_head_guard(self, statement, params):
        """The statement as the governor with 0018's erased-head guard disabled, in a transaction that is rolled back."""
        with self.su.transaction(force_rollback=True):
            self.su.execute("ALTER TABLE rb_publication.heads DISABLE TRIGGER erased_head_guard")
            self.su.execute("SET LOCAL ROLE " + GOVERNOR)
            self.su.execute(statement, params)

    def refused(self, state, fragment, call):
        with self.assertRaises(self.psycopg.Error) as caught:
            call()
        self.assertEqual(sqlstate(caught.exception), state, str(caught.exception))
        if fragment:
            self.assertIn(fragment, str(caught.exception))
        return caught.exception

    def as_role(self, connection, statement, args=()):
        """One statement in its own transaction on `connection` (autocommit or not)."""
        if connection.autocommit:
            return connection.execute(statement, args)
        with connection.transaction():
            return connection.execute(statement, args)

    def write(self, ref, compartment, version, text, *, note_type="note", tombstoned=False, links=(), owner="account-1",
              title="synthetic note", captured_by="connector-1", connection=None, extra=None):
        """One note version through the governor, with the store adapters' own statements (cas.ENSURE_SQL,
        revisions.HEAD_SQL and RECORD_SQL), as the Governor's native commit will issue them."""
        c = connection or self.gov
        data = text.encode("utf-8")
        digest = ef.sha(data)
        (Path(self.cas) / digest).write_bytes(data)
        with c.transaction():
            c.execute(self.cas_sql.ENSURE_SQL, (digest, len(data), "text/markdown"))
            category = self.notes.note_category(note_type)
            if version == 1:
                c.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,"
                          "publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,%s,'docs',%s,1,%s)",
                          (self.dep, ref, compartment, digest, len(data), title, category, tombstoned))
                c.execute("INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority,"
                          "project_id,task_id,tombstoned) VALUES(%s,%s,%s,%s,%s,%s,'agent-derived',%s,%s,%s)",
                          (self.dep, ref, compartment, note_type, owner, captured_by, "project-1", None, tombstoned))
            else:
                cursor = c.execute("UPDATE rb_publication.heads SET content_sha256=%s,byte_length=%s,title=%s,kind='docs',category=%s,"
                                   "publication_version=publication_version+1,tombstoned=%s WHERE deployment_id=%s AND ref=%s"
                                   " AND publication_version=%s", (digest, len(data), title, category, tombstoned, self.dep, ref, version - 1))
                self.assertEqual(cursor.rowcount, 1)
                c.execute("UPDATE rb_notes.notes SET note_type=%s,captured_by=%s,updated_at=clock_timestamp(),tombstoned=%s"
                          " WHERE deployment_id=%s AND ref=%s", (note_type, captured_by, tombstoned, self.dep, ref))
            self.assertEqual(c.execute(self.revisions.HEAD_SQL, (self.dep, ref)).fetchone(), (version, digest))
            self.assertIsNotNone(c.execute(self.revisions.RECORD_SQL, (self.dep, str(uuid.uuid4()), ref, version, digest)).fetchone())
            c.execute("INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,'notes/index')", (str(uuid.uuid4()),))
            for kind, target, cited, anchor in links:
                c.execute("INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,cited_revision,anchor_text)"
                          " VALUES(%s,%s,%s,%s,%s,%s,%s,%s)", (self.dep, ref, version, token(), kind, target, cited, anchor))
            if extra is not None:
                extra(c)
        return digest

    def note(self, compartment=None, **kw):
        ref = self.notes.new_note_ref()
        self.write(ref, compartment or self.comp, 1, "synthetic note body " + ref, **kw)
        return ref

    def retire(self, ref, version, **kw):
        self.write(ref, self.comp, version, "retired " + ref, tombstoned=True, **kw)

    @contextlib.contextmanager
    def granted(self, statement, revoke):
        self.su.execute(statement)
        try:
            yield
        finally:
            self.su.execute(revoke)

    def links_for(self, ref):
        return self.su.execute("SELECT from_version, link_kind, target, cited_revision, anchor_text FROM rb_notes.links"
                               " WHERE deployment_id=%s AND from_ref=%s ORDER BY from_version, link_kind, target", (self.dep, ref)).fetchall()

    def note_row(self, ref):
        return self.su.execute("SELECT ref, compartment_id::text, note_type, owner_account, captured_by, authority, project_id, task_id,"
                               " created_at, updated_at, tombstoned FROM rb_notes.notes WHERE deployment_id=%s AND ref=%s",
                               (self.dep, ref)).fetchone()

    # ---- the migration -------------------------------------------------------------------------------------------------

    def test_the_runner_applied_the_registered_migration_and_verifies_the_database_that_carries_it(self):
        self.assertEqual(self.migrations.REGISTRY[17][0], "0017_notes.sql")
        self.assertEqual(dict(self.migrations.RESERVED), {})   # 0024 (E854) registered at its approved bytes (P-2718)
        self.assertEqual(self.su.execute("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='rb_notes'").fetchone()[0],
                         "relaybrain_migration_owner")
        ledger = self.su.execute("SELECT count(*) FROM rb_migrations.applied WHERE version=17 AND filename='0017_notes.sql'").fetchone()[0]
        if not self.db.via_runner:
            self.assertEqual(ledger, 0)     # a mutant is applied as plain SQL and has no ledger row
            return
        self.assertEqual(ledger, 1)
        self.assertEqual(self.db.upgraded["applied"], ["0017_notes.sql", "0018_lexical_chunks.sql", "0019_governor.sql",
                                                       "0020_note_neighbourhood.sql", "0021_proposal_byte_length.sql",
                                                       "0022_documents.sql", "0023_documents_ingest_door.sql",
                                                       "0024_governor_basis_kind.sql",
                                                       "0025_lifecycle_schema_v2_group_spaces.sql",
                                                       "0026_group_and_public_compartments.sql",
                                                       "0027_pg_cutover_parity_and_audit_archive.sql", "0028_codemap_foundations.sql", "0029_native_notes_and_stats.sql", "0030_provider_kinds_and_digestion_settings.sql",
                  "0031_erasure_extension_and_quotas.sql", "0032_large_media.sql", "0033_vault_import_map.sql", "0034_import_owner_only.sql", "0035_overview_stats_v3.sql", "0036_graph_cluster_paging.sql", "0037_codemap_erasure_registry.sql", "0038_e1516_ocr_vision_settings.sql", "0039_notes_connectivity_list.sql", "0040_vector_search_hnsw_stability.sql"])
        # The runner checked the version-17 snapshot when it applied the migration (before pageinspect was added).

    def test_replaying_the_proposal_is_refused_before_anything_changes(self):
        with self.su.transaction():
            before = self.schema_snapshot.snapshot(self.su.cursor())
        self.refused("55000", "0017_notes is already applied", lambda: self.owner.execute(proposal_text()))
        with self.su.transaction():
            after = self.schema_snapshot.snapshot(self.su.cursor())
        self.assertEqual(before, after)

    def test_the_proposal_is_refused_while_an_erasure_is_open_and_without_0014(self):
        ref = "secret/d1-open-" + uuid.uuid4().hex[:12]
        self.corpus.publish(ref, self.comp, "synthetic open request")
        self.corpus.tombstone(ref)
        owner = self.owner              # autocommit: BEGIN ... ROLLBACK below is one server transaction, undone whole
        for prepare, message in (
                (lambda: owner.execute("SELECT rb_erasure.open(%s,%s,%s)", (self.dep, str(uuid.uuid4()), ref)),
                 "an erasure request is open"),
                (lambda: owner.execute("ALTER SCHEMA rb_erasure RENAME TO rb_erasure_d1hidden"),
                 "0017_notes needs the erasure path of 0014")):
            with self.subTest(message=message):
                owner.execute("BEGIN")
                try:
                    prepare()            # first: the extended open() reads rb_notes
                    owner.execute("ALTER SCHEMA rb_notes RENAME TO rb_notes_d1hidden")
                    self.refused("55000", message, lambda: owner.execute(proposal_text()))
                finally:
                    owner.execute("ROLLBACK")
        self.assertEqual(self.su.execute("SELECT nspname FROM pg_namespace WHERE nspname IN ('rb_notes','rb_erasure') ORDER BY 1").fetchall(),
                         [("rb_erasure",), ("rb_notes",)])
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_erasure.requests WHERE ref=%s", (ref,)).fetchone()[0], 0)

    def test_the_proposal_is_refused_where_a_head_already_looks_like_a_note(self):
        su = self.su                    # autocommit: BEGIN ... ROLLBACK is one server transaction, undone whole
        su.execute("BEGIN")
        try:
            su.execute("SET LOCAL session_replication_role = replica")     # behind every trigger, for this transaction only
            su.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,"
                       "category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,1,'t','docs','topic:general',1,false)",
                       (self.dep, self.notes.new_note_ref(), self.comp, "e" * 64))
            su.execute("SET LOCAL session_replication_role = origin")
            su.execute("ALTER SCHEMA rb_notes RENAME TO rb_notes_d1hidden")
            self.refused("55000", "a head already uses the note ref or category prefix", lambda: su.execute(proposal_text()))
        finally:
            su.execute("ROLLBACK")
        self.assertEqual(su.execute("SELECT count(*) FROM pg_namespace WHERE nspname='rb_notes'").fetchone()[0], 1)

    def test_an_erasure_opening_while_the_proposal_runs_is_waited_for(self):
        ref = "secret/d1-lock-" + uuid.uuid4().hex[:12]
        self.corpus.publish(ref, self.comp, "synthetic lock race")
        self.corpus.tombstone(ref)
        outcome = {}
        with self.db.login("relaybrain_erasure") as opener:
            opener.execute(self.erasure.OPEN_SQL, (self.dep, str(uuid.uuid4()), ref))      # not committed yet

            def migrate():
                owner = self.owner
                owner.execute("BEGIN")
                try:
                    owner.execute("ALTER SCHEMA rb_notes RENAME TO rb_notes_d1hidden")
                    owner.execute(proposal_text())
                    outcome["result"] = "applied"
                except self.psycopg.Error as error:
                    outcome["result"] = str(error).splitlines()[0]
                finally:
                    owner.execute("ROLLBACK")
            thread = threading.Thread(target=migrate)
            thread.start()
            thread.join(1.0)
            self.assertTrue(thread.is_alive(), "the migration did not wait for the open(): %r" % outcome)
            opener.commit()
            thread.join(60)
            self.assertFalse(thread.is_alive())
        self.assertIn("an erasure request is open", outcome["result"])
        request = [r for r, q in self.eraser().open_requests(self.dep) if q == ref][0]
        self.eraser().run(self.dep, request)

    def relaybrain_roles(self):
        return [r[0] for r in self.su.execute("SELECT rolname FROM pg_roles WHERE rolname LIKE 'relaybrain\\_%%' AND rolname<>%s ORDER BY 1",
                                               (GOVERNOR,)).fetchall()]

    def test_every_other_relaybrain_role_is_refused_every_note_write(self):
        # The reviewer's sweep: every relaybrain_* role but the governor (SET ROLE by the superuser), and the superuser itself.
        ref = self.note()
        digest = self.su.execute("SELECT content_sha256 FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s", (self.dep, ref)).fetchone()[0]
        roles = self.relaybrain_roles()
        for expected in ("relaybrain_ingest", "relaybrain_migration_owner", "relaybrain_store_reader", "relaybrain_erasure",
                         "relaybrain_native", "relaybrain_lifecycle", "relaybrain_capability_owner", "relaybrain_vector_owner"):
            self.assertIn(expected, roles)
        writes = (
            ("a note's revision", "rb_content.revisions",
             [(c, "INSERT") for c in ("deployment_id", "id", "ref", "publication_version", "content_sha256")], "INSERT INTO rb_content.revisions(deployment_id,id,ref,publication_version,content_sha256) VALUES(%s,%s,%s,2,%s)",
             lambda: (self.dep, str(uuid.uuid4()), ref, digest)),
            ("a note head", "rb_publication.heads", [(c, "INSERT") for c in ("deployment_id", "ref", "compartment_id", "content_sha256", "byte_length", "title", "kind", "category", "publication_version", "tombstoned")], "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,"
                            "publication_version,tombstoned) VALUES(%s,%s,%s,%s,1,'t','docs','relaybrain:note-note',1,false)",
             lambda: (self.dep, self.notes.new_note_ref(), self.comp, digest)),
            ("a note head update", "rb_publication.heads",
             [("title", "UPDATE"), ("publication_version", "UPDATE"), ("deployment_id", "SELECT"), ("ref", "SELECT"),
              ("publication_version", "SELECT")], "UPDATE rb_publication.heads SET title='x',publication_version=publication_version+1 WHERE deployment_id=%s AND ref=%s",
             lambda: (self.dep, ref)),
            ("a note row", "rb_notes.notes", [(c, "INSERT") for c in ("deployment_id", "ref", "compartment_id", "note_type", "owner_account",
                                                                      "captured_by", "authority", "tombstoned")], "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority,tombstoned)"
                           " VALUES(%s,%s,%s,'note','a','b','agent-derived',false)", lambda: (self.dep, self.notes.new_note_ref(), self.comp)),
            ("a link row", "rb_notes.links", [(c, "INSERT") for c in ("deployment_id", "from_ref", "from_version", "token", "link_kind", "target",
                                                                      "cited_revision", "anchor_text")], "INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,cited_revision,anchor_text)"
                           " VALUES(%s,%s,1,%s,'attachment',%s,NULL,'x')", lambda: (self.dep, ref, token(), "e" * 64)))
        held = 0
        for role in roles + [None]:
            for what, table, needed, statement, args in writes:
                with self.subTest(role=role or "superuser", write=what):
                    # A role holding every privilege the statement needs reaches the door and gets its message; any other
                    # is refused by the privilege system first.
                    holds = role is None or (self.su.execute("SELECT has_schema_privilege(%s,%s,'USAGE')",
                                                             (role, table.split(".")[0])).fetchone()[0]
                                             and all(self.su.execute("SELECT has_column_privilege(%s,%s::regclass,%s,%s)",
                                                                     (role, table, column, privilege)).fetchone()[0]
                                                     for column, privilege in needed))
                    held += holds and role is not None

                    def attempt():
                        with self.su.transaction():
                            if role is not None:
                                self.su.execute(self.psycopg.sql.SQL("SET LOCAL ROLE {}").format(self.psycopg.sql.Identifier(role)))
                            self.su.execute(statement, args())
                    self.refused("42501", "only through the governed door" if holds else "permission denied", attempt)
        self.assertGreaterEqual(held, 4)        # the ingest worker's revision insert and the table owner's writes at least
        # Reviewer probe P04: the ingest worker's revision of a note ref is refused, so the governor's next version is free.
        self.write(ref, self.comp, 2, "synthetic second version after the probe")
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s",
                                         (self.dep, ref)).fetchone()[0], 2)

    # ---- the shared area -----------------------------------------------------------------------------------------------

    def shared(self, deployment):
        return self.su.execute("SELECT id::text, kind, stable_id, label, state, EXISTS(SELECT 1 FROM rb_authority.managed_compartments m"
                               " WHERE m.deployment_id=c.deployment_id AND m.compartment_id=c.id) FROM rb_authority.compartments c"
                               " WHERE deployment_id=%s AND kind='base' ORDER BY c.stable_id", (deployment,)).fetchall()

    def test_every_deployment_has_one_fixed_shared_area(self):
        expected_bases = ([("base", "rb:public", "public", "active", False), ("base", "rb:shared", "shared", "active", False)]
                          if self.db.via_runner else [("base", "rb:shared", "shared", "active", False)])
        existing = self.shared(self.dep)
        self.assertEqual([r[1:] for r in existing], expected_bases)
        new = str(uuid.uuid4())
        with self.su.transaction():
            self.su.execute("INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,acl_epoch,"
                            "authority_expires_at,denied) VALUES(%s,'synthetic-issuer','synthetic-audience',0,0,0,clock_timestamp(),true)", (new,))
            self.su.execute("INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)", (new,))
        self.assertEqual([r[1:] for r in self.shared(new)], expected_bases)
        self.assertNotEqual(self.shared(new)[0][0], existing[0][0])
        for base_row in existing:
            base = base_row[0]
            for connection in (self.su, self.owner):
                for statement, args in (("UPDATE rb_authority.compartments SET state='disabled' WHERE id=%s", (base,)),
                                        ("UPDATE rb_authority.compartments SET label='renamed' WHERE id=%s", (base,)),
                                        ("DELETE FROM rb_authority.compartments WHERE id=%s", (base,)),
                                        ("UPDATE rb_authority.compartments SET kind='base',stable_id='rb:shared',label='shared' WHERE id=%s",
                                         (self.other_comp,))):
                    with self.subTest(base=base_row[2], statement=statement, role=connection.info.user):
                        self.refused("23514", "base compartment is fixed", lambda: connection.execute(statement, args))
        # No other base compartment, and only one rb:shared (and rb:public) per deployment.
        self.refused("23514", "compartments_base_shape", lambda: self.su.execute(
            "INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state) VALUES(%s,%s,'base','rb:other','shared','active')",
            (str(uuid.uuid4()), self.dep)))
        self.refused("23505", None, lambda: self.su.execute(
            "INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state) VALUES(%s,%s,'base','rb:shared','shared','active')",
            (str(uuid.uuid4()), self.dep)))
        # The managed-compartment sweep of every lifecycle apply leaves it as it is.
        self.su.execute("UPDATE rb_authority.compartments c SET state='disabled' WHERE c.deployment_id=%s AND EXISTS(SELECT 1 FROM"
                        " rb_authority.managed_compartments m WHERE m.deployment_id=c.deployment_id AND m.compartment_id=c.id)", (self.dep,))
        self.assertEqual(self.shared(self.dep), existing)

    def test_the_shared_area_takes_no_grant(self):
        subject = "principal-" + uuid.uuid4().hex[:8]
        self.su.execute("INSERT INTO rb_authority.principal_bindings(deployment_id,assertion_subject,principal_id,active,mapping_version)"
                        " VALUES(%s,%s,%s,true,0)", (self.dep, "sub-" + subject, subject))
        grant = ("INSERT INTO rb_authority.compartment_grants(deployment_id,compartment_id,subject_type,subject_id,operation,provenance,"
                 "consent_ref,managed_generation,user_id,group_id) VALUES(%s,%s,'user',%s,%s,'operator','synthetic',NULL,%s,NULL)")
        self.su.execute(grant, (self.dep, self.other_comp, subject, "read", subject))     # control: a project compartment takes one
        for base_row in self.shared(self.dep):
            base = base_row[0]
            for operation in ("read", "write"):
                with self.subTest(base=base_row[2], operation=operation):
                    self.refused("23514", "takes no grant", lambda: self.su.execute(grant, (self.dep, base, subject, operation, subject)))
            self.refused("23514", "takes no grant", lambda: self.su.execute(
                "UPDATE rb_authority.compartment_grants SET compartment_id=%s WHERE compartment_id=%s AND subject_id=%s", (base, self.other_comp, subject)))

    # ---- one write door ------------------------------------------------------------------------------------------------

    def test_the_governor_writes_updates_and_retires_a_note_through_the_store_statements(self):
        target = self.note(note_type="decision")
        report, task, entry = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
        ref = self.notes.new_note_ref()
        v1 = (("note", target, "1", "a decision"), ("report", report, "c" * 64, "the report"), ("task", task, entry, "the task"),
              ("attachment", "d" * 64, None, "a figure"))
        self.write(ref, self.comp, 1, "synthetic moc one", note_type="moc", links=v1)
        self.write(ref, self.comp, 2, "synthetic moc two", note_type="moc", links=v1[:2])
        self.retire(ref, 3, note_type="moc")
        head = self.su.execute("SELECT publication_version, kind, category, tombstoned, compartment_id::text FROM rb_publication.heads"
                               " WHERE deployment_id=%s AND ref=%s", (self.dep, ref)).fetchone()
        self.assertEqual(head, (3, "docs", "relaybrain:note-moc", True, self.comp))
        row = self.note_row(ref)
        self.assertEqual(row[:8], (ref, self.comp, "moc", "account-1", "connector-1", "agent-derived", "project-1", None))
        self.assertTrue(row[10])
        self.assertGreaterEqual(row[9], row[8])
        self.assertEqual(len(self.links_for(ref)), 6)
        self.assertEqual({r[1] for r in self.links_for(ref)}, {"note", "report", "task", "attachment"})
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s", (self.dep, ref)).fetchone()[0], 3)
        # The store chose the ref: random, nothing of the title or owner in it.
        self.assertRegex(ref, r"^note/[0-9a-f]{32}$")
        # Un-retiring is an ordinary update of the tombstoned head.
        self.write(ref, self.comp, 4, "synthetic moc back", note_type="moc")
        self.assertFalse(self.note_row(ref)[10])

    def test_every_other_role_is_refused_a_note_head(self):
        existing = self.note()
        plain = "public/d1-plain-" + uuid.uuid4().hex[:12]
        self.corpus.publish(plain, self.comp, "synthetic plain document")
        digest = ef.sha(b"synthetic plain document")
        insert = ("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,"
                  "publication_version,tombstoned) VALUES(%s,%s,%s,%s,1,'t','docs',%s,1,false)")
        with self.granted("GRANT INSERT,UPDATE ON rb_publication.heads TO relaybrain_ingest",
                          "REVOKE INSERT,UPDATE ON rb_publication.heads FROM relaybrain_ingest"), \
                self.db.login("relaybrain_ingest") as ingest:
            for name, connection in (("superuser", self.su), ("table owner", self.owner), ("ingest worker", ingest)):
                for what, statement, args in (
                        ("note ref only", insert, (self.dep, self.notes.new_note_ref(), self.comp, digest, "topic:general")),
                        ("note category only", insert, (self.dep, "docs/d1-" + uuid.uuid4().hex, self.comp, digest, "relaybrain:note-moc")),
                        ("update a note head", "UPDATE rb_publication.heads SET title='changed',publication_version=publication_version+1"
                                               " WHERE deployment_id=%s AND ref=%s", (self.dep, existing)),
                        ("make a head a note", "UPDATE rb_publication.heads SET category='relaybrain:note-note',"
                                               "publication_version=publication_version+1 WHERE deployment_id=%s AND ref=%s", (self.dep, plain))):
                    with self.subTest(role=name, attempt=what):
                        self.refused("42501", "only through the governed door", lambda: self.as_role(connection, statement, args))
                with self.subTest(role=name, attempt="control: a plain head"):
                    self.as_role(connection, "UPDATE rb_publication.heads SET title=%s,publication_version=publication_version+1"
                                             " WHERE deployment_id=%s AND ref=%s", ("plain " + name, self.dep, plain))

    def test_the_governor_writes_nothing_but_notes(self):
        plain = "public/d1-governor-" + uuid.uuid4().hex[:12]
        self.corpus.publish(plain, self.comp, "synthetic governor control")
        digest = ef.sha(b"synthetic governor control")
        insert = ("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,"
                  "publication_version,tombstoned) VALUES(%s,%s,%s,%s,1,'t',%s,%s,1,false)")
        for what, args, state, message in (
                ("a plain head", (self.dep, "docs/d1-" + uuid.uuid4().hex, self.comp, digest, "docs", "topic:general"), "42501", "notes only"),
                ("a note ref without the category", (self.dep, self.notes.new_note_ref(), self.comp, digest, "docs", "topic:general"),
                 "42501", "notes only"),
                ("the category without a note ref", (self.dep, "docs/d1-" + uuid.uuid4().hex, self.comp, digest, "docs", "relaybrain:note-note"),
                 "42501", "notes only"),
                ("a short note ref", (self.dep, "note/abc", self.comp, digest, "docs", "relaybrain:note-note"), "23514", "note head shape"),
                ("a capital category", (self.dep, self.notes.new_note_ref(), self.comp, digest, "docs", "relaybrain:note-Moc"), "23514",
                 "note head shape"),
                ("another kind", (self.dep, self.notes.new_note_ref(), self.comp, digest, "code", "relaybrain:note-note"), "23514",
                 "note head shape"),
                ("the erased category", (self.dep, self.notes.new_note_ref(), self.comp, digest, "docs", "relaybrain:note-erased"), "23514",
                 "note head shape")):
            with self.subTest(attempt=what):
                self.refused(state, message, lambda: self.as_role(self.gov, insert, args))
        self.refused("42501", "notes only", lambda: self.as_role(
            self.gov, "UPDATE rb_publication.heads SET title='governor',publication_version=publication_version+1"
                      " WHERE deployment_id=%s AND ref=%s", (self.dep, plain)))
        # Nor a revision or an outbox row of another document; its helpers lock note heads only.
        self.refused("42501", "notes only", lambda: self.as_role(self.gov, self.revisions.RECORD_SQL, (self.dep, str(uuid.uuid4()), plain, 2, digest)))
        self.refused("42501", "notes only", lambda: self.as_role(
            self.gov, "INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,'ingest/index')", (str(uuid.uuid4()),)))
        for call in ("SELECT rb_notes.admit_link(%s,%s,1)", "SELECT rb_notes.erasure_open(%s,%s)"):
            with self.subTest(helper=call):
                self.refused("22023", "not a note reference", lambda: self.as_role(self.gov, call, (self.dep, plain)))
        # The document's real next version is still free (reviewer probe P07).
        self.corpus.publish(plain, self.comp, "synthetic governor control two")
        # A wider grant would not let it move a note between compartments either.
        ref = self.note()
        with self.granted("GRANT UPDATE(compartment_id) ON rb_publication.heads TO relaybrain_governor",
                          "REVOKE UPDATE(compartment_id) ON rb_publication.heads FROM relaybrain_governor"):
            self.refused("23514", "does not move between compartments", lambda: self.as_role(
                self.gov, "UPDATE rb_publication.heads SET compartment_id=%s,publication_version=publication_version+1"
                          " WHERE deployment_id=%s AND ref=%s", (self.other_comp, self.dep, ref)))

    def test_the_note_tables_have_one_writer(self):
        ref = self.note()
        values = ("INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority,tombstoned)"
                  " VALUES(%s,%s,%s,'note','a','b','agent-derived',false)")
        for name, connection in (("superuser", self.su), ("table owner", self.owner)):
            with self.subTest(role=name):
                self.refused("42501", "only through the governed door", lambda: connection.execute(values, (self.dep, self.notes.new_note_ref(), self.comp)))
                self.refused("42501", "only through the governed door", lambda: connection.execute(
                    "UPDATE rb_notes.notes SET captured_by='x' WHERE deployment_id=%s AND ref=%s", (self.dep, ref)))
                self.refused("23514", "never deleted", lambda: connection.execute(
                    "DELETE FROM rb_notes.notes WHERE deployment_id=%s AND ref=%s", (self.dep, ref)))
                self.refused("23514", "never truncated", lambda: connection.execute("TRUNCATE rb_notes.notes CASCADE"))
                self.refused("42501", "only through the governed door", lambda: connection.execute(
                    "INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,cited_revision,anchor_text)"
                    " VALUES(%s,%s,1,%s,'attachment',%s,NULL,'x')", (self.dep, ref, token(), "e" * 64)))
        # Outside an erasure the table owner cannot redact a note row either (only the erasure path, for its reference).
        retired = self.note()
        self.retire(retired, 2)
        self.refused("42501", "only through the governed door", lambda: self.owner.execute(
            "UPDATE rb_notes.notes SET note_type=NULL,owner_account=NULL,captured_by=NULL,authority=NULL,project_id=NULL,task_id=NULL,"
            "created_at=NULL,updated_at=NULL WHERE deployment_id=%s AND ref=%s", (self.dep, retired)))
        linked = self.note(links=(("attachment", "f" * 64, None, "kept"),))
        for name, connection in (("superuser", self.su), ("table owner", self.owner)):
            with self.subTest(role=name, table="links"):
                self.refused("23514", "append only", lambda: connection.execute(
                    "UPDATE rb_notes.links SET anchor_text='changed' WHERE deployment_id=%s AND from_ref=%s", (self.dep, linked)))
                self.refused("23514", "append only", lambda: connection.execute(
                    "DELETE FROM rb_notes.links WHERE deployment_id=%s AND from_ref=%s", (self.dep, linked)))
                self.refused("23514", "never truncated", lambda: connection.execute("TRUNCATE rb_notes.links"))
        self.assertEqual(len(self.links_for(linked)), 1)
        # A wider grant would not let the governor change who owns a note or when it was made.
        with self.granted("GRANT UPDATE(owner_account,created_at,compartment_id) ON rb_notes.notes TO relaybrain_governor",
                          "REVOKE UPDATE(owner_account,created_at,compartment_id) ON rb_notes.notes FROM relaybrain_governor"):
            for column, value in (("owner_account", "account-2"), ("created_at", "2000-01-01T00:00:00Z"), ("compartment_id", self.other_comp)):
                with self.subTest(column=column):
                    self.refused("23514", "immutable note identity", lambda: self.as_role(
                        self.gov, "UPDATE rb_notes.notes SET " + column + "=%s WHERE deployment_id=%s AND ref=%s", (value, self.dep, ref)))

    def test_a_note_head_and_its_row_agree_at_commit(self):
        data = b"synthetic agreement"
        digest = ef.sha(data)

        def attempt(head=True, row=True, row_comp=None, row_type="note", row_tomb=False, category="relaybrain:note-note"):
            r = self.notes.new_note_ref()
            with self.gov.transaction():
                self.gov.execute(self.cas_sql.ENSURE_SQL, (digest, len(data), "text/markdown"))
                if row:
                    self.gov.execute("INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority,"
                                     "tombstoned) VALUES(%s,%s,%s,%s,'a','b','agent-derived',%s)", (self.dep, r, row_comp or self.comp, row_type, row_tomb))
                if head:
                    self.gov.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,"
                                     "category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,'t','docs',%s,1,false)",
                                     (self.dep, r, self.comp, digest, len(data), category))
            return r
        self.refused("23503", "notes_head", lambda: attempt(head=False))
        self.refused("23503", "a note head without its note row", lambda: attempt(row=False))
        self.refused("23514", "disagree on the compartment", lambda: attempt(row_comp=self.other_comp))
        self.refused("23514", "disagree on the tombstone", lambda: attempt(row_tomb=True))
        self.refused("23514", "disagree on the type", lambda: attempt(row_type="decision"))
        made = attempt()                                                              # control: agreement commits
        self.assertEqual(self.note_row(made)[2], "note")
        # A later version that changes the head alone is refused at commit too.
        self.refused("23514", "disagree on the tombstone", lambda: self.as_role(
            self.gov, "UPDATE rb_publication.heads SET tombstoned=true,publication_version=publication_version+1 WHERE deployment_id=%s AND ref=%s",
            (self.dep, made)))
        self.refused("23514", "disagree on the type", lambda: self.as_role(
            self.gov, "UPDATE rb_publication.heads SET category='relaybrain:note-moc',publication_version=publication_version+1"
                      " WHERE deployment_id=%s AND ref=%s", (self.dep, made)))

    # ---- links ---------------------------------------------------------------------------------------------------------

    def test_links_are_written_with_their_version_bounded_and_never_while_an_erasure_is_open(self):
        ref = self.note()
        self.write(ref, self.comp, 2, "synthetic second version")
        insert = ("INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,cited_revision,anchor_text)"
                  " VALUES(%s,%s,%s,%s,'attachment',%s,NULL,'a')")
        self.refused("23514", "current version of their note", lambda: self.as_role(self.gov, insert, (self.dep, ref, 1, token(), "a" * 64)))
        many = tuple(("attachment", "%064x" % i, None, "a") for i in range(200))
        bounded = self.note(links=many)                                                            # 200: admitted
        self.assertEqual(len(self.links_for(bounded)), 200)
        self.refused("54000", "at most 200 links", lambda: self.note(links=many + (("attachment", "b" * 64, None, "a"),)))
        self.refused("54000", "at most 200 links", lambda: self.as_role(self.gov, insert, (self.dep, bounded, 1, token(), "c" * 64)))
        # While an erasure is open for the note: no link row, no note row change.
        self.retire(ref, 3)
        request, _ = self.eraser().open(self.dep, ref)
        self.refused("55006", "an erasure is open", lambda: self.as_role(self.gov, insert, (self.dep, ref, 3, token(), "d" * 64)))
        self.refused("55006", "an erasure is open", lambda: self.as_role(
            self.gov, "UPDATE rb_notes.notes SET captured_by='late' WHERE deployment_id=%s AND ref=%s", (self.dep, ref)))
        self.eraser().run(self.dep, request)

    def test_a_note_write_racing_open_waits_for_it_and_is_refused(self):
        # open() locks the head FOR UPDATE and commits the request; a governor write that started meanwhile waits on the
        # head lock (erasure_open, admit_link), then sees the request and is refused instead of slipping past the plan.
        # (A comment, not a docstring: the mutation proof reads one verbose result line per test.)
        insert = ("INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,cited_revision,anchor_text)"
                  " VALUES(%s,%s,2,%s,'attachment',%s,NULL,'race')")
        for what, statement in (
                ("note row", "UPDATE rb_notes.notes SET captured_by='racer' WHERE deployment_id=%s AND ref=%s"),
                ("link row", insert)):
            with self.subTest(write=what):
                ref = self.note()
                self.retire(ref, 2)
                args = (self.dep, ref) if what == "note row" else (self.dep, ref, token(), "9" * 64)
                outcome = {}
                with self.db.login("relaybrain_erasure") as opener, self.db.login(GOVERNOR) as racer:
                    opener.execute(self.erasure.OPEN_SQL, (self.dep, str(uuid.uuid4()), ref))     # not committed yet

                    def race():
                        try:
                            with racer.transaction():
                                racer.execute(statement, args)
                            outcome["result"] = "committed"
                        except self.psycopg.Error as error:
                            outcome["result"] = sqlstate(error)
                    thread = threading.Thread(target=race)
                    thread.start()
                    thread.join(1.0)
                    self.assertTrue(thread.is_alive(), "the write did not wait for open: %r" % outcome)
                    opener.commit()
                    thread.join(30)
                    self.assertFalse(thread.is_alive())
                self.assertEqual(outcome["result"], "55006")
                request = [r for r, q in self.eraser().open_requests(self.dep) if q == ref][0]
                self.eraser().run(self.dep, request)

    # ---- erasure -------------------------------------------------------------------------------------------------------

    def test_erasing_a_note_with_links_leaves_only_its_tombstone(self):
        tag = uuid.uuid4().hex[:12]
        marks = {"anchor": "zqxanchor" + tag, "captured": "zqxcaptured" + tag, "owner": "zqxowner" + tag, "title": "zqxtitle" + tag,
                 "body": "zqxbody" + tag}
        neighbour = self.note(note_type="decision", links=(("attachment", "a" * 64, None, "neighbour keeps this"),))
        ref = self.notes.new_note_ref()
        links = (("note", neighbour, "1", "see " + marks["anchor"]), ("report", str(uuid.uuid4()), "b" * 64, marks["anchor"]),
                 ("task", str(uuid.uuid4()), str(uuid.uuid4()), "task " + marks["anchor"]), ("attachment", "c" * 64, None, marks["anchor"]))
        kw = {"note_type": "session", "owner": marks["owner"], "captured_by": marks["captured"], "title": "session " + marks["title"]}
        self.write(ref, self.comp, 1, "synthetic one " + marks["body"], links=links, **kw)
        self.write(ref, self.comp, 2, "synthetic two " + marks["body"], links=links[:3], **kw)
        # The neighbour links back to the note that is erased: that row is the neighbour's, and stays.
        self.write(neighbour, self.comp, 2, "synthetic neighbour two", note_type="decision", links=(("note", ref, "2", "back"),))
        self.retire(ref, 3, **kw)
        self.corpus.analyze()
        rels = ef.relations(self.su, SCHEMAS)
        patterns = {name: word.encode() for name, word in marks.items() if name != "body"}
        before = ef.page_hits(self.su, patterns, rels)
        for name in patterns:
            self.assertTrue(before[name], "anchor not armed for " + name)
        self.assertTrue(any(r.startswith("rb_notes.") for r in before["anchor"]), before["anchor"])
        dump = ef.logical_dump(self.su, SCHEMAS)
        for name, pattern in patterns.items():
            self.assertIn(pattern, dump, "dump not armed for " + name)
        self.assertTrue(ef.cas_hits(self.cas, {"body": marks["body"].encode()})["body"])

        request, receipt = self.eraser().erase(self.dep, ref)

        expected_steps = list(self.erasure.DOCUMENTS_STEPS if self.db.via_runner else self.erasure.NOTES_STEPS)
        self.assertEqual(self.eraser().state(self.dep, request)["steps"], expected_steps)
        self.assertEqual(receipt["erased"]["notes"], 7)                  # 4 links of version 1 and 3 of version 2
        self.assertEqual(receipt["erased"]["revisions"], 3)
        detail = self.su.execute("SELECT detail FROM rb_erasure.steps WHERE request_id=%s AND step='notes'", (request,)).fetchone()[0]
        self.assertEqual(detail["notes_redacted"], 1)
        self.assertEqual(len(receipt["residuals"]), 6)
        self.assertEqual(self.links_for(ref), [])
        row = self.note_row(ref)
        self.assertEqual((row[0], row[1], row[10]), (ref, self.comp, True))
        self.assertEqual(row[2:10], (None,) * 8)
        head = self.su.execute("SELECT tombstoned, title, category FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s", (self.dep, ref)).fetchone()
        self.assertEqual(head, (True, "", "relaybrain:note-erased"))     # the type (content-derived) is neutralised too
        # Nothing of it in any page of the store or of rb_notes, in a dump, or in the CAS.
        after = ef.page_hits(self.su, patterns, ef.relations(self.su, SCHEMAS))
        self.assertEqual(after, {name: [] for name in patterns})
        dump = ef.logical_dump(self.su, SCHEMAS)
        for name, pattern in patterns.items():
            self.assertNotIn(pattern, dump, name)
        self.assertEqual(ef.cas_hits(self.cas, {"body": marks["body"].encode()})["body"], [])
        # The neighbour is untouched, its link to the erased note included.
        self.assertEqual([r[1:] for r in self.links_for(neighbour)], [("attachment", "a" * 64, None, "neighbour keeps this"), ("note", ref, "2", "back")])
        self.assertEqual(self.note_row(neighbour)[2], "decision")
        # The erased note is never written again: not a new version, not its head alone, not its row. With 0018 on top
        # (the runner's build) a head write is refused first by 0018's rb_erasure.erased_head_guard (23514), which fires
        # before 0017's note door (BEFORE ROW triggers fire in name order); 0017's own refusal (55000) is then shown with
        # that one guard disabled in a rolled-back transaction, so each guard refuses on its own.
        head_update = ("UPDATE rb_publication.heads SET title='again',publication_version=publication_version+1"
                       " WHERE deployment_id=%s AND ref=%s")
        if self.db.via_runner:
            first = ("23514", "an erased reference is never published again")
        else:                     # a mutant of 0017 is applied alone: no 0018
            first = ("55000", "erased and is never written again")
        self.refused(*first, lambda: self.write(ref, self.comp, 5, "synthetic again", **kw))
        self.refused(*first, lambda: self.as_role(self.gov, head_update, (self.dep, ref)))
        if self.db.via_runner:
            self.refused("55000", "erased and is never written again", lambda: self.without_erased_head_guard(head_update, (self.dep, ref)))
            self.assertEqual(self.su.execute("SELECT tgenabled FROM pg_trigger WHERE tgname='erased_head_guard'"
                                             " AND tgrelid='rb_publication.heads'::regclass").fetchone()[0], "O")
        self.refused("55000", "erased and is never written again", lambda: self.as_role(
            self.gov, "UPDATE rb_notes.notes SET tombstoned=true WHERE deployment_id=%s AND ref=%s", (self.dep, ref)))

    def test_inside_an_erasure_a_head_changes_only_as_the_path_says(self):
        # Even the erasure's own transaction (the table owner with the request set) may change a head's category only to
        # 'relaybrain:note-erased', and only for a note head.
        note = self.note(note_type="decision")
        self.retire(note, 2, note_type="decision")
        plain = "secret/d1-guard-" + uuid.uuid4().hex[:12]
        self.corpus.publish(plain, self.comp, "synthetic guard plain")
        self.corpus.tombstone(plain)
        for ref, category in ((note, "relaybrain:note-moc"), (plain, "relaybrain:note-erased")):
            with self.subTest(ref=ref, category=category):
                request, _ = self.eraser().open(self.dep, ref)
                owner = self.owner
                owner.execute("BEGIN")
                try:
                    owner.execute("SELECT set_config('rb_erasure.request', %s, true)", (self.dep + "/" + request,))
                    self.refused("55006", "an erasure is open", lambda: owner.execute(
                        "UPDATE rb_publication.heads SET title='',category=%s,publication_version=publication_version+1"
                        " WHERE deployment_id=%s AND ref=%s", (category, self.dep, ref)))
                finally:
                    owner.execute("ROLLBACK")
                receipt = self.eraser().run(self.dep, request)
                self.assertTrue(receipt["closed_at"])
        self.assertEqual(self.su.execute("SELECT category FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
                                         (self.dep, plain)).fetchone()[0], "topic:general")

    def test_the_erasure_exception_covers_only_its_own_reference(self):
        # The reviewer's probe: the table owner with rb_erasure.request set to the open request of ANOTHER reference is
        # refused every write of a note: a revision, a head update, a note row update, a link row insert and delete.
        other = "secret/d1-other-" + uuid.uuid4().hex[:12]
        self.corpus.publish(other, self.comp, "synthetic other erased")
        self.corpus.tombstone(other)
        request, _ = self.eraser().open(self.dep, other)
        ref = self.note(links=(("attachment", "5" * 64, None, "kept"),))
        digest = self.su.execute("SELECT content_sha256 FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s", (self.dep, ref)).fetchone()[0]
        for what, state, message, statement, args in (
                ("a revision", "42501", "only through the governed door",
                 "INSERT INTO rb_content.revisions(deployment_id,id,ref,publication_version,content_sha256) VALUES(%s,%s,%s,2,%s)",
                 (self.dep, str(uuid.uuid4()), ref, digest)),
                ("a head update", "42501", "only through the governed door",
                 "UPDATE rb_publication.heads SET title='',publication_version=publication_version+1 WHERE deployment_id=%s AND ref=%s",
                 (self.dep, ref)),
                ("a note row", "42501", "only through the governed door",
                 "UPDATE rb_notes.notes SET note_type=NULL,owner_account=NULL,captured_by=NULL,authority=NULL,project_id=NULL,task_id=NULL,"
                 "created_at=NULL,updated_at=NULL WHERE deployment_id=%s AND ref=%s", (self.dep, ref)),
                ("a link insert", "42501", "only through the governed door",
                 "INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,cited_revision,anchor_text)"
                 " VALUES(%s,%s,1,%s,'attachment',%s,NULL,'x')", (self.dep, ref, token(), "6" * 64)),
                ("a link delete", "23514", "append only",
                 "DELETE FROM rb_notes.links WHERE deployment_id=%s AND from_ref=%s", (self.dep, ref))):
            with self.subTest(write=what):
                owner = self.owner
                owner.execute("BEGIN")
                try:
                    owner.execute("SELECT set_config('rb_erasure.request', %s, true)", (self.dep + "/" + request,))
                    self.refused(state, message, lambda: owner.execute(statement, args))
                finally:
                    owner.execute("ROLLBACK")
        self.assertEqual(len(self.links_for(ref)), 1)
        self.assertEqual(self.note_row(ref)[2], "note")
        self.eraser().run(self.dep, request)

    def test_a_crash_inside_the_notes_step_resumes_to_one_receipt(self):
        class Crash(Exception):
            pass

        def fault(step, phase):
            if (step, phase) == ("notes", "inside"):
                raise Crash()
        ref = self.note(links=(("attachment", "1" * 64, None, "a"), ("attachment", "2" * 64, None, "b")))
        self.retire(ref, 2)
        request, _ = self.eraser().open(self.dep, ref)
        with self.assertRaises(Crash):
            self.eraser(fault).run(self.dep, request)
        self.assertEqual(self.eraser().state(self.dep, request)["steps"], ["lexical", "projections", "chunks", "artifacts"])
        self.assertEqual(len(self.links_for(ref)), 2)                    # rolled back with the step
        receipt = self.eraser().run(self.dep, request)
        self.assertEqual(receipt["erased"]["notes"], 2)
        self.assertEqual(self.eraser().run(self.dep, request), receipt)
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_erasure.steps WHERE request_id=%s AND step='notes'", (request,)).fetchone()[0], 1)

    def test_close_refuses_while_a_link_row_or_an_unredacted_note_remains(self):
        for leftover in ("note links", "an unredacted note"):
            with self.subTest(leftover=leftover):
                ref = self.note(links=(("attachment", "3" * 64, None, "a"),))
                self.retire(ref, 2)
                planted = []

                def plant(step, phase):
                    # Behind every guard (a superuser in replica mode: no trigger, no foreign key), after the steps ran.
                    if (step, phase) != ("compact", "after") or planted:
                        return
                    planted.append(True)
                    with self.su.transaction():
                        self.su.execute("SET LOCAL session_replication_role = replica")
                        if leftover == "note links":
                            self.su.execute("INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,"
                                            "cited_revision,anchor_text) VALUES(%s,%s,2,%s,'attachment',%s,NULL,'late')", (self.dep, ref, token(), "4" * 64))
                        else:
                            self.su.execute("UPDATE rb_notes.notes SET note_type='note',owner_account='a',captured_by='b',authority='agent-derived',"
                                            "created_at=clock_timestamp(),updated_at=clock_timestamp() WHERE deployment_id=%s AND ref=%s", (self.dep, ref))
                request, _ = self.eraser().open(self.dep, ref)
                self.refused("55000", "erasure close refused: " + leftover + " remain", lambda: self.eraser(plant).run(self.dep, request))
                self.assertFalse(self.eraser().state(self.dep, request)["closed"])
                with self.su.transaction():
                    self.su.execute("SET LOCAL session_replication_role = replica")
                    self.su.execute("DELETE FROM rb_notes.links WHERE deployment_id=%s AND from_ref=%s", (self.dep, ref))
                    self.su.execute("UPDATE rb_notes.notes SET note_type=NULL,owner_account=NULL,captured_by=NULL,authority=NULL,created_at=NULL,"
                                    "updated_at=NULL WHERE deployment_id=%s AND ref=%s", (self.dep, ref))
                self.assertTrue(self.eraser().run(self.dep, request)["closed_at"])

    def test_a_reference_that_is_not_a_note_is_erased_on_the_same_path(self):
        ref = "secret/d1-plain-" + uuid.uuid4().hex[:12]
        self.corpus.publish(ref, self.comp, "synthetic plain erased")
        self.corpus.tombstone(ref)
        request, receipt = self.eraser().erase(self.dep, ref)
        self.assertEqual(receipt["erased"]["notes"], 0)
        self.assertEqual(self.su.execute("SELECT category, title FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
                                         (self.dep, ref)).fetchone(), ("topic:general", ""))   # a non-note keeps its category
        expected_steps = self.erasure.DOCUMENTS_STEPS if self.db.via_runner else self.erasure.NOTES_STEPS
        self.assertEqual(self.eraser().state(self.dep, request)["steps"], list(expected_steps))
        tables = self.erasure.LARGE_MEDIA_AFFECTED_TABLES if self.db.via_runner else self.erasure.NOTES_AFFECTED_TABLES
        self.assertEqual(self.eraser().path(), (expected_steps, tables))

    # ---- least privilege -----------------------------------------------------------------------------------------------

    def privileges(self, role):
        """{relation: (sorted table privileges, {privilege: sorted columns})} of `role` over every table of the rb_ schemas."""
        tables = self.su.execute("SELECT c.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace"
                                 " WHERE n.nspname LIKE 'rb\\_%%' AND c.relkind IN ('r','p','v','m')").fetchall()
        out = {}
        for (table,) in tables:
            whole = sorted(p for p in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
                           if self.su.execute("SELECT has_table_privilege(%s,%s,%s)", (role, table, p)).fetchone()[0])
            columns = {}
            for column, privilege in self.su.execute(
                    "SELECT a.attname, p FROM pg_attribute a, unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) p"
                    " WHERE a.attrelid=%s::regclass AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege(%s,%s::regclass,a.attnum,p)"
                    " AND NOT has_table_privilege(%s,%s,p) ORDER BY 1", (table, role, table, role, table)).fetchall():
                columns.setdefault(privilege, []).append(column)
            if whole or columns:
                out[table] = (whole, columns)
        return out

    def executes(self, role):
        return sorted(r[0] for r in self.su.execute(
            "SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace"
            " WHERE n.nspname LIKE 'rb\\_%%' AND has_function_privilege(%s,p.oid,'EXECUTE')", (role,)).fetchall())

    def test_least_privilege(self):
        attributes = self.su.execute("SELECT rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls"
                                     " FROM pg_roles WHERE rolname=%s", (GOVERNOR,)).fetchone()
        self.assertEqual(attributes, (False, False, False, False, True, False, False))
        self.assertEqual(self.su.execute("SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member WHERE r.rolname=%s",
                                         (GOVERNOR,)).fetchone()[0], 0)
        heads = ["deployment_id", "ref", "compartment_id", "content_sha256", "byte_length", "title", "kind", "category",
                 "publication_version", "tombstoned"]
        # Since 0019 is registered (E601) the runner applies it here too, and provision-governor.sql gives the same login its
        # Governor state rights; a mutant of 0017 is applied alone, without 0018 and 0019.
        governor_state = {
            "rb_governor.proposals": (["INSERT", "SELECT"], {"UPDATE": sorted(["status", "digest", "committed", "result_json"])}),
            "rb_governor.kf_proposals": (["INSERT", "SELECT"], {"UPDATE": sorted(["status", "digest", "committed", "result_json"])}),
            "rb_governor.document_proposals": (["INSERT", "SELECT", "UPDATE"], {}),
            "rb_governor.jti": (["DELETE", "INSERT", "SELECT"], {}),
            "rb_documents.documents": (["INSERT", "SELECT"], {"UPDATE": sorted(["tombstoned", "review_paused", "released_sha256"])}),
            "rb_documents.large_media_chunks": (["INSERT", "SELECT"], {}),
            "rb_documents.quota_policies": (["SELECT"], {}),
            "rb_documents.project_quotas": (["SELECT"], {}),
        } if self.db.via_runner else {}
        self.assertEqual(self.privileges(GOVERNOR), {
            **governor_state,
            "rb_publication.heads": ([], {"INSERT": sorted(heads),
                                          "SELECT": sorted(["deployment_id", "ref", "publication_version", "content_sha256"]),
                                          "UPDATE": sorted(["content_sha256", "byte_length", "title", "kind", "category", "publication_version",
                                                            "tombstoned"])}),
            "rb_content.objects": (["INSERT"], {"SELECT": sorted(["digest", "byte_length", "media_type"])}),
            "rb_content.revisions": (["INSERT"], {"SELECT": sorted(["deployment_id", "id", "ref", "publication_version", "content_sha256"])}),
            "rb_jobs.outbox": (["INSERT"], {}),
            "rb_notes.notes": (["INSERT", "SELECT"], {"UPDATE": sorted(["note_type", "captured_by", "authority", "project_id", "task_id",
                                                                        "updated_at", "tombstoned"])}),
            "rb_notes.links": (["INSERT", "SELECT"], {}),
        })
        self.assertEqual(self.executes(GOVERNOR), (["rb_documents.account_lifetime_used_bytes(uuid,text)",
                                                    "rb_documents.erasure_open(uuid,text)",
                                                    "rb_documents.large_media_manifest(uuid,text)",
                                                    "rb_documents.project_used_bytes(uuid,text)",
                                                    "rb_governor.active_compartments(uuid)",
                                                    "rb_governor.append_event(uuid,jsonb)",
                                                    "rb_governor.compartment_meta(uuid,uuid)",
                                                    "rb_governor.ensure_kf_bases(uuid)",
                                                    "rb_governor.ledger_state(uuid)",
                                                    "rb_governor.store_compartment(uuid,text,text)",
                                                    "rb_governor.write_scope(uuid,text,text[],text,text)"]
                                                   if self.db.via_runner else [])
                         + ["rb_notes.admit_link(uuid,text,bigint)", "rb_notes.erasure_open(uuid,text)"])
        schemas = [r[0] for r in self.su.execute("SELECT nspname FROM pg_namespace WHERE nspname LIKE 'rb\\_%%' AND has_schema_privilege(%s,oid,'USAGE')"
                                                  " ORDER BY 1", (GOVERNOR,)).fetchall()]
        self.assertEqual(schemas, sorted(["rb_content", "rb_jobs", "rb_notes", "rb_publication"]
                                         + (["rb_documents", "rb_governor"] if self.db.via_runner else [])))
        self.assertEqual(self.su.execute("SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'rb\\_%%' AND has_schema_privilege(%s,oid,'CREATE')",
                                         (GOVERNOR,)).fetchone()[0], 0)
        self.assertFalse(self.su.execute("SELECT has_database_privilege(%s,current_database(),'CREATE')"
                                         " OR has_database_privilege(%s,current_database(),'TEMPORARY')", (GOVERNOR, GOVERNOR)).fetchone()[0])
        # Nobody else holds anything on rb_notes or runs its helpers, except the native login since 0020 (E613): USAGE on
        # rb_notes and EXECUTE on the two neighbourhood read functions (provision-neighbourhood.sql), never a table; the
        # erasure login also runs rb_erasure.path(). A mutant of 0017 is applied alone, without 0020.
        reads = (sorted([
                  "rb_notes.native_backlinks(uuid,uuid,text,uuid[],text[],text[],text,integer)",
                  "rb_notes.native_edges(uuid,uuid,text[],uuid[],text[],text[])",
                  "rb_notes.native_estate_growth(uuid,uuid,text,integer,uuid,text,text)",
                  "rb_notes.native_estate_stats(uuid,uuid)",
                  "rb_notes.native_estate_stats_v3(uuid,uuid)",
                  "rb_notes.native_links(uuid,uuid,text,uuid[],text[],text[],text,integer)",
                  "rb_notes.native_list(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,integer)",
                  "rb_notes.native_list_clusters(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,integer)",
                  "rb_notes.native_list_clusters_paged(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,text,text,integer,text,text,integer)",
                  "rb_notes.native_list_connectivity(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,text,integer)",
                  "rb_notes.native_list_galaxy(uuid,uuid,uuid[],text[],text[],uuid,text,text,text[])",
                  "rb_notes.native_note_head(uuid,uuid,text,uuid[],text[],text[])",
                  "rb_notes.native_own_growth(uuid,uuid,uuid[],text[],text[],text,integer,uuid,text,text)",
                  "rb_notes.native_own_stats(uuid,uuid,uuid[],text[],text[])",
                  "rb_notes.native_own_stats_v3(uuid,uuid,uuid[],text[],text[])",
                  "rb_notes.neighbourhood(uuid,uuid,text,uuid[],text[],text[],integer,integer,text,integer)",
                  "rb_notes.note_references(uuid,uuid,text,uuid[],text[],text[],integer)",
                 ]) if self.db.via_runner else [])
        for login in OTHER_LOGINS:
            with self.subTest(login=login):
                held = {t: v for t, v in self.privileges(login).items() if t.startswith("rb_notes.")}
                self.assertEqual(held, {})
                native = login == "relaybrain_native"
                self.assertEqual([f for f in self.executes(login) if f.startswith("rb_notes.")], reads if native else [])
                self.assertEqual(self.su.execute("SELECT has_schema_privilege(%s,'rb_notes','USAGE')", (login,)).fetchone()[0],
                                 bool(native and reads))
        self.assertIn("rb_erasure.path()", self.executes("relaybrain_erasure"))
        self.assertEqual(len([f for f in self.executes("relaybrain_erasure") if f.startswith("rb_erasure.")]), 13)


if __name__ == "__main__":
    unittest.main()
