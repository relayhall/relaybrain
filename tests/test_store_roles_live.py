"""Role provisioning past migration 8 on a real, disposable PostgreSQL 16 (default store N1, design 7.3).

Skipped unless RB_TEST_PG_DSN names a disposable server. Roles are cluster-wide, so the class refuses a
server that already holds relaybrain_* roles, and drops every role it created at the end.

The database is built the way an operator builds it (docs/migration-runner.md): a superuser runs
deployment/target-roles/provision-vector.sql (pg_live.DisposableDatabase does), the migration owner runs
the migration runner to version 8, a superuser runs deployment/target-roles/provision.sql, the migration
owner runs the runner to the highest version, a superuser runs provision-store.sql, provision-erasure.sql (0014),
provision-store-capabilities.sql (0015, 0016), provision-ingest.sql (0018, the N5 publication path) and
provision-governor.sql (0019). Then:

- the writer (relaybrain_ingest) can run every statement the store adapters emit, proven by planning
  each statement constant of the seven adapter modules under that login (EXPLAIN checks privileges), with
  the reader as the negative control; real cas/jobs transactions also run under the writer;
- the writer cannot DDL, delete, truncate or update a column no adapter updates; the reader cannot
  write at all; neither reaches the ledger or jobs (reader); outside the store schemas the writer reads and
  writes exactly the head columns the publication path (N5) reads, inserts and updates (never ref or deployment_id
  by UPDATE, never a Compartment or grant: it resolves a Compartment through rb_publication.ingest_compartment) and
  the reader nothing (since 0016 the vector driver's authorization join runs in the bound
  rb_model.search_projections, so the reader's N2 head and Compartment columns are revoked), and no login can
  execute any rb_* function except the writer's ensure_projection_index, verify_rollback (0015) and
  ingest_compartment (0018);
- the privilege matrix over every table of the store schemas (rb_erasure of 0014, rb_notes of 0017, rb_lexical and
  rb_governor of 0019 included) equals the reviewed
  one, and a table nobody classified fails the census.
"""
import hashlib
import random
import re
import secrets
import unittest
import uuid
from pathlib import Path

from support import pg_live
from relaybrain.foundation.postgres import cas, chunks, digestion_settings, generations, jobs, projections, provider_registry, publication, revisions, vector_artifacts
from relaybrain.foundation.postgres import migration_runner as mr
from relaybrain.foundation.postgres.transaction_bridge import SETUP, _Transaction

DSN = pg_live.dsn()
ROLES = Path(__file__).resolve().parent.parent / "deployment" / "target-roles"
PROVISION_ROLES = ("relaybrain_migration_owner", "relaybrain_capability_owner", "relaybrain_channel_owner",
                   "relaybrain_native_owner", "relaybrain_lexical_owner", "relaybrain_lifecycle", "relaybrain_native",
                   "relaybrain_channel")
STORE_LOGINS = ("relaybrain_ingest", "relaybrain_store_reader")
STORE_SCHEMAS = ("rb_content", "rb_jobs", "rb_provider", "rb_model", "rb_erasure", "rb_notes", "rb_lexical", "rb_governor", "rb_documents", "rb_archive")
CAPABILITY_ROLES = ("relaybrain_erasure", "relaybrain_vector_owner", "relaybrain_governor", "relaybrain_governor_reader", "relaybrain_archive_auditor")
STORE_MODULES = (cas, jobs, provider_registry, digestion_settings, generations, revisions, chunks, vector_artifacts, projections, publication)
PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")

# The reviewed contract: table -> {login: (table privileges, column-limited UPDATE columns)}.
RW, R = ("SELECT", "INSERT"), ("SELECT",)
EXPECTED = {
    "rb_content.objects": {"relaybrain_ingest": (RW, ()), "relaybrain_store_reader": (R, ())},
    "rb_content.revisions": {"relaybrain_ingest": (RW, ()), "relaybrain_store_reader": (R, ())},
    "rb_jobs.outbox": {"relaybrain_ingest": (RW, ()), "relaybrain_store_reader": ((), ())},
    "rb_jobs.jobs": {"relaybrain_ingest": (RW, ("attempts", "lease_epoch", "lease_owner", "lease_until", "next_attempt_at", "state")),
                     "relaybrain_store_reader": ((), ())},
    "rb_provider.configs": {"relaybrain_ingest": (RW, ()), "relaybrain_store_reader": (R, ())},
    "rb_provider.digestion_settings": {
        "relaybrain_ingest": (RW, (
            "embeddings_egress_rule", "embeddings_endpoint", "embeddings_mode", "embeddings_provider",
            "embeddings_provider_name", "embeddings_secret_ref", "ocr_egress_rule", "ocr_enabled",
            "ocr_endpoint", "ocr_languages", "ocr_max_pages", "ocr_mode", "ocr_model",
            "ocr_provider", "ocr_provider_name", "ocr_secret_ref",
            "transcription_egress_rule", "transcription_enabled", "transcription_endpoint",
            "transcription_max_minutes_per_day", "transcription_max_minutes_per_file", "transcription_model",
            "transcription_provider", "transcription_provider_name", "transcription_secret_ref",
            "updated_at", "updated_by",
            "vision_egress_rule", "vision_enabled", "vision_endpoint", "vision_max_tokens",
            "vision_model", "vision_provider", "vision_provider_name", "vision_secret_ref",
        )),
        "relaybrain_store_reader": (R, ()),
    },
    "rb_model.processing_generations": {"relaybrain_ingest": (RW, ("status",)), "relaybrain_store_reader": (R, ())},
    "rb_model.generation_heads": {"relaybrain_ingest": (RW, ("generation_id", "publication_epoch")), "relaybrain_store_reader": (R, ())},
    "rb_model.rollback_preparations": {"relaybrain_ingest": (RW, ()), "relaybrain_store_reader": ((), ())},
    "rb_model.vector_artifacts": {"relaybrain_ingest": (RW, ()), "relaybrain_store_reader": (R, ())},
    "rb_model.chunks": {"relaybrain_ingest": (RW, ()), "relaybrain_store_reader": (R, ())},
    "rb_model.projections": {"relaybrain_ingest": (RW, ()), "relaybrain_store_reader": (R, ())},
    # 0015: the verification journal is written by rb_model.verify_rollback only (it runs as the table owner).
    "rb_model.rollback_verifications": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    # 0014: the erasure journal is reached through the twelve functions of relaybrain_erasure only.
    "rb_erasure.requests": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_erasure.steps": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_erasure.horizons": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    # 0028 (CodeMap CM-2a, E538 R2-B1): the erasure step and table registries are written by the migration owner only.
    "rb_erasure.step_registry": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_erasure.table_registry": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    # 0017 (E570): the note tables are written by relaybrain_governor only (provision-notes.sql, which this build runs
    # with the rest of pg_live.STORE_PROVISIONING) behind the door triggers; neither store login holds any privilege on them.
    "rb_notes.notes": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_notes.links": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    # 0008: the per-head keyword rows stay owner-only (the lexical owner's bound search reads them).
    "rb_lexical.entries": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    # 0018 (N5): the chunk keyword rows the publication path inserts; immutable (no UPDATE), deleted only by erasure.
    "rb_lexical.lexical_chunks": {"relaybrain_ingest": (RW, ()), "relaybrain_store_reader": ((), ())},
    # 0019 (E601): the Governor's state tables are reached by relaybrain_governor (provision-governor.sql, which this build
    # runs with the rest of pg_live.STORE_PROVISIONING) only; neither store login holds any privilege on them.
    "rb_governor.proposals": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_governor.jti": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_governor.ledger": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_governor.document_proposals": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_governor.kf_proposals": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_archive.cutover_manifests": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_archive.legacy_sqlite_events": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_archive.legacy_sqlite_write_proposals": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    # 0021 (DD-1): the documents table is written by relaybrain_governor only; neither store login holds direct table privileges on it.
    "rb_documents.documents": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_documents.large_media_chunks": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_documents.quota_policies": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_documents.project_quotas": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
    "rb_documents.account_daily_usage": {"relaybrain_ingest": ((), ()), "relaybrain_store_reader": ((), ())},
}
# Outside the store schemas: login -> {table: readable columns}; nothing else in any rb_* schema. The reader's N2 head
# and Compartment columns were revoked with 0016: the bound search reads them.
HEAD_COLUMNS = ("byte_length", "category", "compartment_id", "content_sha256", "deployment_id", "kind", "publication_version",
                "ref", "title", "tombstoned")
OUTSIDE_COLUMNS = {
    "relaybrain_ingest": {"rb_publication.heads": HEAD_COLUMNS},
    "relaybrain_store_reader": {},
}
# Outside the store schemas, what each login may write: {(table, privilege): columns}. N5's publication path inserts a
# head and updates every column a new version or a versioned tombstone changes; never ref or deployment_id by UPDATE.
OUTSIDE_WRITES = {
    "relaybrain_ingest": {("rb_publication.heads", "INSERT"): HEAD_COLUMNS,
                          ("rb_publication.heads", "UPDATE"): tuple(c for c in HEAD_COLUMNS if c not in ("deployment_id", "ref"))},
    "relaybrain_store_reader": {},
}
EXECUTABLE = {"relaybrain_ingest": ["rb_documents.admit_derived_head(uuid,text,uuid)",
                                    "rb_documents.check_and_record_external_spend(uuid,text,bigint,bigint)",
                                    "rb_documents.check_and_record_transcription_seconds(uuid,text,integer,integer)",
                                    # 0023 (provision-documents-ingest.sql): post-commit digestion, no table privilege
                                    "rb_documents.ingest_candidates(uuid,text)",
                                    "rb_documents.large_media_manifest(uuid,text)",
                                    "rb_documents.record_digestion_metadata(uuid,text,text,text,text,text,text)",
                                    "rb_documents.record_digestion(uuid,text,text,boolean,text,integer,text,text,text,integer)",
                                    "rb_model.ensure_projection_index(uuid,uuid)", "rb_model.verify_rollback(uuid,uuid)",
                                    "rb_publication.ingest_compartment(uuid,text)"],
              "relaybrain_store_reader": None}
READER_TABLES = frozenset(t for t, logins in EXPECTED.items() if logins["relaybrain_store_reader"][0])
DEPLOYMENT = str(uuid.UUID(int=0xA11CE))


def store_statements():
    """Every complete statement constant (*_SQL) of the seven store adapter modules."""
    out = {}
    for module in STORE_MODULES:
        for name, value in vars(module).items():
            if name.endswith("_SQL") and isinstance(value, str) and re.match(r"\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\b", value):
                out[module.__name__.rsplit(".", 1)[1] + "." + name] = value
    return out


def numbered(sql):
    counter = iter(range(1, 1000))
    return re.sub(r"%s", lambda _: "$" + str(next(counter)), sql)


def writes(sql):
    return re.match(r"\s*(INSERT|UPDATE|DELETE)\b", sql) is not None or "FOR UPDATE" in sql or re.search(r"\)\s*UPDATE\b", sql)


@unittest.skipUnless(DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class StoreRolesLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        psycopg = pg_live.psycopg_module()
        cls.sql = psycopg.sql
        cls.errors = psycopg.errors
        admin = pg_live.admin_connection()
        try:
            pg_live.no_relaybrain_roles(admin)
        finally:
            admin.close()
        cls.db = pg_live.DisposableDatabase("rb_roles_")
        cls.passwords = {name: secrets.token_hex(16) for name in ("relaybrain_migration_owner",) + STORE_LOGINS}
        try:
            cls.build()
        except BaseException:
            cls.cleanup()
            raise

    @classmethod
    def admin_execute(cls, statement, params=None):
        cls.db.admin.execute(statement, params) if params else cls.db.admin.execute(statement)

    @classmethod
    def superuser_script(cls, name):
        with cls.db.connect(autocommit=True) as connection:
            connection.execute((ROLES / name).read_text("utf-8"))

    @classmethod
    def set_password(cls, role):
        cls.admin_execute(cls.sql.SQL("ALTER ROLE {} PASSWORD {}").format(cls.sql.Identifier(role), cls.sql.Literal(cls.passwords[role])))

    @classmethod
    def build(cls):
        owner = "relaybrain_migration_owner"
        cls.admin_execute(f"CREATE ROLE {owner} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS")
        cls.set_password(owner)
        cls.admin_execute(f'GRANT CREATE ON DATABASE "{cls.db.name}" TO {owner}')
        with cls.db.connect_as(owner, cls.passwords[owner]) as connection:
            mr.Runner(connection).upgrade(8)
        cls.superuser_script("provision.sql")
        cls.upgrade = pg_live.upgrade_past_provisioned(
            cls.db,
            lambda: cls.db.connect_as(owner, cls.passwords[owner]),
            past_reserved=True,
        )
        for name in pg_live.STORE_PROVISIONING:
            cls.superuser_script(name)
        for login in STORE_LOGINS:
            cls.set_password(login)

    @classmethod
    def cleanup(cls):
        cls.db.drop()
        admin = pg_live.admin_connection()
        try:
            pg_live.drop_roles(admin, STORE_LOGINS + CAPABILITY_ROLES + PROVISION_ROLES)
        finally:
            admin.close()

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    def login(self, role, **kwargs):
        return self.db.connect_as(role, self.passwords[role], **kwargs)

    def superuser(self, **kwargs):
        return self.db.connect(**kwargs)

    def assertDenied(self, connection, statement, params=None):
        with self.assertRaises(self.errors.InsufficientPrivilege, msg=statement):
            with connection.transaction():
                connection.execute(statement, params)

    # ---- the build ------------------------------------------------------------------------------

    def test_the_runner_ran_as_the_migration_owner_and_the_store_tables_are_its_own(self):
        self.assertEqual(len(self.upgrade["applied"]), len(mr.migrations.REGISTRY) - 8)   # 9..18, every registered version past 8
        with self.superuser() as connection:
            owners = connection.execute(
                "SELECT DISTINCT pg_get_userbyid(c.relowner) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace"
                " WHERE n.nspname = ANY(%s) AND c.relkind='r'", (list(STORE_SCHEMAS),)).fetchall()
            self.assertEqual(owners, [("relaybrain_migration_owner",)])
            applied_by = connection.execute("SELECT DISTINCT applied_by::text FROM rb_migrations.applied").fetchall()
            self.assertEqual(applied_by, [("relaybrain_migration_owner",)])

    # ---- writer: every adapter statement, and real transactions -----------------------------------

    def test_writer_can_plan_every_store_statement_and_the_reader_only_its_reads(self):
        statements = store_statements()
        self.assertGreaterEqual(len(statements), 25)
        with self.login("relaybrain_ingest", autocommit=True) as writer, self.login("relaybrain_store_reader", autocommit=True) as reader:
            for name, sql in statements.items():
                with self.subTest(statement=name, role="writer"):
                    writer.execute("EXPLAIN (GENERIC_PLAN) " + numbered(sql))
                tables = set(re.findall(r"\brb_[a-z]+\.[a-z_]+", sql))
                # N2: the reader also reads the head columns of the vector driver's authorization join
                # (OUTSIDE_COLUMNS), which include the four revisions.HEAD_SQL reads, so the reader may plan it.
                reader_ok = not writes(sql) and tables <= READER_TABLES | set(OUTSIDE_COLUMNS["relaybrain_store_reader"])
                with self.subTest(statement=name, role="reader", expected="allowed" if reader_ok else "denied"):
                    if reader_ok:
                        reader.execute("EXPLAIN (GENERIC_PLAN) " + numbered(sql))
                    else:
                        with self.assertRaises(self.errors.InsufficientPrivilege):
                            reader.execute("EXPLAIN (GENERIC_PLAN) " + numbered(sql))

    def in_tx(self, connection, body):
        with connection.transaction():
            cursor = connection.cursor()
            for statement in SETUP:
                cursor.execute(statement)
            return body(_Transaction(cursor))

    def test_writer_runs_real_cas_and_job_transactions(self):
        payload = secrets.token_bytes(32)
        digest = hashlib.sha256(payload).hexdigest()
        with self.login("relaybrain_ingest") as writer:
            ref = self.in_tx(writer, lambda tx: cas.ensure_object(tx, digest, len(payload), "text/plain"))
            self.assertTrue(ref.created)
            self.assertFalse(self.in_tx(writer, lambda tx: cas.ensure_object(tx, digest, len(payload), "text/plain")).created)
            done, failing = str(uuid.uuid4()), str(uuid.uuid4())
            self.in_tx(writer, lambda tx: (jobs.Outbox.enqueue(tx, "n1.roles", str(uuid.uuid4()), done),
                                           jobs.Outbox.enqueue(tx, "n1.roles", str(uuid.uuid4()), failing)))
            leases = {lease.job_id: lease for lease in self.in_tx(writer, lambda tx: jobs.claim(tx, "worker-n1", 30, 2))}
            self.assertEqual(set(leases), {done, failing})
            self.in_tx(writer, lambda tx: jobs.renew(tx, done, "worker-n1", leases[done].epoch, 30))
            self.in_tx(writer, lambda tx: jobs.commit_stage(tx, done, "worker-n1", leases[done].epoch))
            failed = self.in_tx(writer, lambda tx: jobs.fail(tx, failing, "worker-n1", leases[failing].epoch, 0, random.Random(1)))
            self.assertEqual(failed["state"], "ready")
        with self.superuser() as connection:
            states = dict(connection.execute("SELECT id::text, state FROM rb_jobs.jobs").fetchall())
        self.assertEqual(states, {done: "done", failing: "ready"})

    def test_writer_updates_only_the_columns_adapters_update_and_triggers_still_guard(self):
        config = "c" * 64
        gid = str(uuid.uuid4())
        with self.login("relaybrain_ingest") as writer:
            with writer.transaction():
                writer.execute("INSERT INTO rb_provider.configs(deployment_id,config_digest,fingerprint,schema_version,secret_ref,"
                               "egress_policy,activation,config) VALUES(%s,%s,%s,1,'secret-ref:fixture/n1','disabled','fixture',"
                               "'{\"secret_ref\":\"secret-ref:fixture/n1\"}'::jsonb)", (DEPLOYMENT, config, "f" * 64))
                writer.execute("INSERT INTO rb_model.processing_generations(deployment_id,id,parser_spec,chunker_spec,"
                               "provider_config_id,embedding_fingerprint,dimensions,metric) VALUES(%s,%s,'p','c',%s,%s,8,'cosine')",
                               (DEPLOYMENT, gid, config, "f" * 64))
            with writer.transaction():  # an allowed edge, through the guard trigger the writer cannot EXECUTE directly
                writer.execute("UPDATE rb_model.processing_generations SET status='validating' WHERE deployment_id=%s AND id=%s",
                               (DEPLOYMENT, gid))
            with self.assertRaises(self.errors.CheckViolation):
                with writer.transaction():
                    writer.execute("UPDATE rb_model.processing_generations SET status='active' WHERE deployment_id=%s AND id=%s",
                                   (DEPLOYMENT, gid))
            self.assertDenied(writer, "UPDATE rb_model.processing_generations SET parser_spec='x' WHERE id=%s", (gid,))
            self.assertDenied(writer, "UPDATE rb_jobs.jobs SET max_attempts=1")
            self.assertDenied(writer, "UPDATE rb_jobs.jobs SET outbox_id=id")
            self.assertDenied(writer, "UPDATE rb_content.objects SET media_type=NULL")
            self.assertDenied(writer, "UPDATE rb_model.chunks SET ordinal=0")
            self.assertDenied(writer, "UPDATE rb_publication.heads SET ref='x'")
            self.assertDenied(writer, "UPDATE rb_publication.heads SET deployment_id=deployment_id")
            self.assertDenied(writer, "SELECT label FROM rb_authority.compartments")
            self.assertDenied(writer, "UPDATE rb_lexical.lexical_chunks SET ordinal=0")
            self.assertDenied(writer, "SELECT rb_model.status_edge_guard()")

    # ---- negatives: no DDL for the writer, no writes for the reader --------------------------------

    DDL = (
        "CREATE TABLE rb_content.n1_probe(i integer)",
        "CREATE TABLE rb_jobs.n1_probe(i integer)",
        "CREATE SCHEMA n1_probe",
        "CREATE TABLE public.n1_probe(i integer)",
        "CREATE TEMPORARY TABLE n1_probe(i integer)",
        "ALTER TABLE rb_content.objects ADD COLUMN n1_probe integer",
        "ALTER TABLE rb_jobs.jobs DISABLE TRIGGER ALL",
        "DROP TABLE rb_jobs.jobs",
        "CREATE INDEX n1_probe ON rb_jobs.jobs(lease_owner)",
        "CREATE FUNCTION rb_model.n1_probe() RETURNS integer LANGUAGE sql AS 'SELECT 1'",
        "COMMENT ON TABLE rb_content.objects IS 'n1'",
        "TRUNCATE rb_jobs.jobs",
        "CREATE TABLE rb_migrations.n1_probe(i integer)",
        "INSERT INTO rb_migrations.applied(version,filename,sha256,method) VALUES(99,'0099_x.sql',repeat('a',64),'applied')",
        "SELECT * FROM rb_authority.deployments",
    )

    def test_writer_cannot_ddl_delete_or_truncate(self):
        with self.login("relaybrain_ingest") as writer:
            for statement in self.DDL + tuple(f"DELETE FROM {table}" for table in EXPECTED) + tuple(f"TRUNCATE {table}" for table in EXPECTED):
                with self.subTest(statement=statement):
                    self.assertDenied(writer, statement)

    def test_reader_cannot_write_or_ddl_and_reads_only_its_tables(self):
        with self.superuser() as connection:
            first = {table: connection.execute("SELECT attname FROM pg_attribute WHERE attrelid=%s::regclass AND attnum=1",
                                               (table,)).fetchone()[0] for table in EXPECTED}
        with self.login("relaybrain_store_reader") as reader:
            for table in EXPECTED:
                column = first[table]
                for statement in (f"DELETE FROM {table}", f"TRUNCATE {table}", f"UPDATE {table} SET {column}={column}",
                                  f"INSERT INTO {table} DEFAULT VALUES"):
                    with self.subTest(statement=statement):
                        self.assertDenied(reader, statement)
                with self.subTest(table=table, read=table in READER_TABLES):
                    if table in READER_TABLES:
                        with reader.transaction():
                            reader.execute(f"SELECT count(*) FROM {table}").fetchone()
                    else:
                        self.assertDenied(reader, f"SELECT count(*) FROM {table}")
            for statement in self.DDL:
                with self.subTest(statement=statement):
                    self.assertDenied(reader, statement)

    # ---- the privilege census -------------------------------------------------------------------

    def test_privilege_matrix_is_exactly_the_reviewed_contract(self):
        with self.superuser() as connection:
            tables = [f"{s}.{t}" for s, t in connection.execute(
                "SELECT n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace"
                " WHERE n.nspname = ANY(%s) AND c.relkind IN ('r','p','v','m','f') ORDER BY 1,2", (list(STORE_SCHEMAS),)).fetchall()]
            self.assertEqual(sorted(tables), sorted(EXPECTED), "every store table must be classified for both logins")
            for table in tables:
                for login in STORE_LOGINS:
                    granted = tuple(p for p in PRIVILEGES if connection.execute(
                        "SELECT has_table_privilege(%s, %s, %s)", (login, table, p)).fetchone()[0])
                    columns = tuple(sorted(c for (c,) in connection.execute(
                        "SELECT a.attname FROM pg_attribute a WHERE a.attrelid=%s::regclass AND a.attnum>0 AND NOT a.attisdropped"
                        " AND has_column_privilege(%s, a.attrelid, a.attnum, 'UPDATE')", (table, login)).fetchall()))
                    with self.subTest(table=table, login=login):
                        self.assertEqual((granted, columns), EXPECTED[table][login])
            for login in STORE_LOGINS + ("relaybrain_native", "relaybrain_lifecycle", "relaybrain_channel"):
                with self.subTest(login=login):
                    row = connection.execute("SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolinherit"
                                             " FROM pg_roles WHERE rolname=%s", (login,)).fetchone()
                    self.assertEqual(row, (False, False, False, False, False, False))
                    self.assertEqual(connection.execute("SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member"
                                                        " WHERE r.rolname=%s", (login,)).fetchone()[0], 0)
                    self.assertFalse(connection.execute("SELECT has_database_privilege(%s, current_database(), 'CREATE')"
                                                        " OR has_database_privilege(%s, current_database(), 'TEMPORARY')",
                                                        (login, login)).fetchone()[0])
                    created = connection.execute("SELECT array_agg(nspname ORDER BY nspname) FROM pg_namespace"
                                                 " WHERE has_schema_privilege(%s, oid, 'CREATE')", (login,)).fetchone()[0]
                    self.assertIsNone(created, f"{login} may CREATE in {created}")
            ledger = connection.execute("SELECT has_schema_privilege(%s,'rb_migrations','USAGE') OR has_schema_privilege(%s,'rb_migrations','USAGE')",
                                        STORE_LOGINS).fetchone()[0]
            self.assertFalse(ledger)
            public_execute = connection.execute(
                "SELECT array_agg(p.proname ORDER BY p.proname) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace"
                " WHERE n.nspname = ANY(%s) AND has_function_privilege('public', p.oid, 'EXECUTE')", (list(STORE_SCHEMAS),)).fetchone()[0]
            self.assertIsNone(public_execute, "trigger functions executable by PUBLIC")

    def test_outside_the_store_each_login_reads_exactly_its_columns_and_executes_no_other_function(self):
        with self.superuser() as connection:
            for login in STORE_LOGINS:
                with self.subTest(login=login):
                    rows = connection.execute(
                        "SELECT n.nspname||'.'||c.relname, a.attname FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid"
                        " JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname ~ '^rb_' AND NOT (n.nspname = ANY(%s))"
                        " AND c.relkind IN ('r','p','v','m','f') AND a.attnum>0 AND NOT a.attisdropped"
                        " AND has_column_privilege(%s, a.attrelid, a.attnum, 'SELECT') ORDER BY 1,2", (list(STORE_SCHEMAS), login)).fetchall()
                    reach = {}
                    for table, column in rows:
                        reach.setdefault(table, []).append(column)
                    self.assertEqual({t: tuple(c) for t, c in reach.items()}, OUTSIDE_COLUMNS[login])
                    writable = {}
                    for privilege in ("INSERT", "UPDATE"):
                        for table, column in connection.execute(
                                "SELECT n.nspname||'.'||c.relname, a.attname FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid"
                                " JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname ~ '^rb_' AND NOT (n.nspname = ANY(%s))"
                                " AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped"
                                " AND has_column_privilege(%s, a.attrelid, a.attnum, %s) ORDER BY 1,2",
                                (list(STORE_SCHEMAS), login, privilege)).fetchall():
                            writable.setdefault((table, privilege), []).append(column)
                    self.assertEqual({k: tuple(v) for k, v in writable.items()}, OUTSIDE_WRITES[login])
                    executable = connection.execute(
                        "SELECT array_agg(p.oid::regprocedure::text ORDER BY p.oid::regprocedure::text) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace"
                        " WHERE n.nspname ~ '^rb_' AND has_function_privilege(%s, p.oid, 'EXECUTE')", (login,)).fetchone()[0]
                    self.assertEqual(executable, EXECUTABLE[login])

    # 0028 (CodeMap CM-2a, E538 R2-B1): the three registries are the migration owner's alone. No login and no
    # capability role holds any privilege on them or EXECUTE on their functions, and a runtime write is refused.
    REGISTRIES = ("rb_publication.door_registry", "rb_erasure.step_registry", "rb_erasure.table_registry")
    REGISTRY_FUNCTIONS = ("rb_erasure.registry_guard()", "rb_erasure.base_affected_tables()", "rb_access.codemap_scope(uuid,uuid,text,text[],text,text)")

    def test_the_0028_registries_are_owner_only_for_every_runtime_role(self):
        runtime = STORE_LOGINS + CAPABILITY_ROLES + ("relaybrain_native", "relaybrain_lifecycle", "relaybrain_channel",
                                                     "relaybrain_capability_owner", "relaybrain_channel_owner",
                                                     "relaybrain_native_owner", "relaybrain_lexical_owner")
        with self.superuser() as connection:
            for table in self.REGISTRIES:
                owner = connection.execute("SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid=%s::regclass", (table,)).fetchone()[0]
                self.assertEqual(owner, "relaybrain_migration_owner", table)
                for role in runtime:
                    if connection.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (role,)).fetchone() is None:
                        continue
                    with self.subTest(table=table, role=role):
                        granted = [p for p in PRIVILEGES if connection.execute(
                            "SELECT has_table_privilege(%s, %s, %s)", (role, table, p)).fetchone()[0]]
                        self.assertEqual(granted, [])
            for function in self.REGISTRY_FUNCTIONS:
                for role in runtime + ("public",):
                    if role != "public" and connection.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (role,)).fetchone() is None:
                        continue
                    with self.subTest(function=function, role=role):
                        self.assertFalse(connection.execute("SELECT has_function_privilege(%s, %s, 'EXECUTE')",
                                                            (role, function)).fetchone()[0])
            self.assertEqual(connection.execute("SELECT count(*) FROM rb_publication.door_registry").fetchone()[0], 6)
        with self.login("relaybrain_ingest") as writer:
            self.assertDenied(writer, "INSERT INTO rb_erasure.step_registry(step_order,schema_name,step_name,step_function)"
                                      " VALUES(450,'rb_notes','probe','rb_notes.head_door()'::regprocedure)")
            self.assertDenied(writer, "INSERT INTO rb_erasure.table_registry(table_rel,added_by) VALUES('rb_jobs.jobs'::regclass,'probe')")
            self.assertDenied(writer, "DELETE FROM rb_publication.door_registry")
            self.assertDenied(writer, "SELECT * FROM rb_publication.door_registry")

    def test_provision_store_is_idempotent(self):
        def acls():
            with self.superuser() as connection:
                schemas = list(STORE_SCHEMAS) + ["rb_publication", "rb_migrations", "rb_authority", "rb_access", "rb_lexical"]
                return {
                    "relations": connection.execute(
                        "SELECT n.nspname, c.relname, c.relacl::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace"
                        " WHERE n.nspname = ANY(%s) ORDER BY 1,2", (schemas,)).fetchall(),
                    "columns": connection.execute(
                        "SELECT a.attrelid::regclass::text, a.attname, a.attacl::text FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid"
                        " JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname = ANY(%s) AND a.attacl IS NOT NULL ORDER BY 1,2",
                        (schemas,)).fetchall(),
                    "schemas": connection.execute("SELECT nspname, nspacl::text FROM pg_namespace WHERE nspname = ANY(%s) ORDER BY 1",
                                                  (schemas,)).fetchall(),
                    "functions": connection.execute(
                        "SELECT p.oid::regprocedure::text, p.proacl::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace"
                        " WHERE n.nspname = ANY(%s) ORDER BY 1", (schemas,)).fetchall(),
                    "database": connection.execute("SELECT datacl::text FROM pg_database WHERE datname=current_database()").fetchall(),
                }
        before = acls()
        self.assertTrue(any("relaybrain_ingest" in (row[2] or "") for row in before["relations"]))
        self.assertTrue(any("relaybrain_ingest" in (row[2] or "") for row in before["columns"]))
        self.superuser_script("provision.sql")
        for name in pg_live.STORE_PROVISIONING:
            self.superuser_script(name)
        self.assertEqual(acls(), before)

    def test_the_reader_lost_the_authority_columns_and_reads_the_store(self):
        # 0016: the store reader keeps the store tables and loses every authority column N2 gave it; the
        # bound search's owner holds exactly those columns, and only the native login may call it.
        with self.superuser() as connection:
            for table, column in (("rb_publication.heads", "tombstoned"), ("rb_publication.heads", "compartment_id"),
                                  ("rb_authority.compartments", "state")):
                with self.subTest(table=table, column=column):
                    self.assertFalse(connection.execute("SELECT has_column_privilege('relaybrain_store_reader',%s,%s,'SELECT')",
                                                        (table, column)).fetchone()[0])
                    self.assertTrue(connection.execute("SELECT has_column_privilege('relaybrain_vector_owner',%s,%s,'SELECT')",
                                                       (table, column)).fetchone()[0])
            for schema in ("rb_publication", "rb_authority"):
                self.assertFalse(connection.execute("SELECT has_schema_privilege('relaybrain_store_reader',%s,'USAGE')",
                                                    (schema,)).fetchone()[0], schema)
        with self.login("relaybrain_store_reader") as reader:
            self.assertDenied(reader, "SELECT ref, tombstoned FROM rb_publication.heads")
            self.assertDenied(reader, "SELECT state FROM rb_authority.compartments")
            with reader.transaction():
                reader.execute("SELECT count(*) FROM rb_model.projections").fetchone()


if __name__ == "__main__":
    unittest.main()
