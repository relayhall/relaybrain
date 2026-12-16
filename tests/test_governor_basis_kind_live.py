"""Migration 0024_governor_basis_kind (amendment E854, registered P-2718) on a real PostgreSQL 16: backfill and ledger.

Skipped unless RB_TEST_PG_DSN names a disposable PostgreSQL 16 + pgvector (tests/support/pg_live.py). The database is
built the operator's way through the registered migrations 1..23 and their provisioning: the installed base (DEV and
PROD) 0024 is applied to. Proposal and ledger rows of every kind are written there as the Governor wrote them before
E854 (no basis_kind; ledger schema 1). Then the runner applies the registered 0024 only, as the migration owner (ledger
row, version-24 snapshot check), and verifies. RB_TEST_0024_MUTANT names a mutant copy instead: its bytes are not the
registered ones, so the migration owner applies it as plain SQL and it has no ledger row.

Proofs: every existing row gets the basis the Governor inferred for it (task project -> task, else a base target ->
shared, else personal; none becomes project_write); the column is NOT NULL, closed, shaped against the row and
immutable; the ledger keeps its schema-1 rows byte for byte, admits schema 2 only with a `basis` of the closed set,
and its hash chain verifies across both; a second application is refused 55000; the registered files are untouched.
"""
import hashlib
import json
import os
import secrets
import unittest
import uuid
from pathlib import Path
from types import MappingProxyType

from support import pg_live

DSN = pg_live.dsn()
ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0024_governor_basis_kind.sql"
APPROVED = "d7da2765c65237953678635e2573019f1a17ad2595028cfccacc7ad6b361867d"     # P-2718, a literal independent of migrations.REGISTRY
MUTANT_ENV = "RB_TEST_0024_MUTANT"
OWNER = "relaybrain_migration_owner"
P = "00000000-0000-4000-8000-000000000101"
A = "00000000-0000-4000-8000-00000000000a"


def sqlstate(error):
    return getattr(error, "sqlstate", None)


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class BasisKindBackfillLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        cls.psycopg = psycopg
        from relaybrain.foundation.postgres import migration_runner, migrations
        cls.migration_runner = migration_runner
        full = migrations.REGISTRY
        migrations.REGISTRY = MappingProxyType({v: e for v, e in full.items() if v <= 23})     # the installed base at 23
        try:
            cls.db = pg_live.OperatorDatabase("rb_0024_")
        finally:
            migrations.REGISTRY = full
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.dep = str(uuid.uuid4())
            with cls.su.transaction():
                cls.su.execute("INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,acl_epoch,"
                               "authority_expires_at,denied) VALUES(%s,'synthetic-issuer','synthetic-audience',0,0,0,"
                               "clock_timestamp()+interval '1 day',true)", (cls.dep,))
                cls.su.execute("INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)", (cls.dep,))
            cls.store = {}
            for kind, stable in (("personal", A), ("project", P)):
                cid = str(uuid.uuid4())
                cls.su.execute("INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)"
                               " VALUES(%s,%s,%s,%s,%s,'active')", (cid, cls.dep, kind, stable, "store " + kind))
                cls.store[kind] = cid
            # the store's shared area has its own fixed shape (0017); a row's store_compartment is only a foreign key here,
            # and its basis is derived from target_kind and project, so a shared-target row points at the project one
            cls.store["base"] = cls.store["project"]
            # Rows as the Governor wrote them before E854: (name, target kind, task project, task, status).
            cls.rows = {}
            for name, kind, project, task, status in (
                    ("task-project", "project", P, str(uuid.uuid4()), "committed"),
                    ("task-personal", "personal", P, str(uuid.uuid4()), "open"),
                    ("shared", "base", None, None, "committed"),
                    ("personal-open", "personal", None, None, "open"),
                    ("personal-refused", "personal", None, None, "refused"),
                    ("project-without-task", "project", None, None, "refused")):    # refused at propose, never inserted
                cls.rows[name] = cls.insert(kind, project, task, status)
            cls.legacy = []
            for i in range(3):
                body = {"kind": "write", "schema_version": 1, "decision_id": str(uuid.uuid4()), "op": "propose",
                        "phase": "decision", "decision": "allow", "reason": "allowed", "kf_code": None, "jti": f"legacy-{i}",
                        "sub": "sub-A", "account": A, "proposal_id": None, "target_compartment": None,
                        "audience_digest": None, "content_sha256": None, "kf_path_sha256": None, "task": None,
                        "project": None, "acl_version": 1, "generation": 1}
                cls.su.execute("SELECT rb_governor.append_event(%s,%s::jsonb)", (cls.dep, json.dumps(body)))
            cls.ledger_before = cls.ledger_rows()
            cls.mutant = os.environ.get(MUTANT_ENV)
            cls.applied_sql = Path(cls.mutant or MIGRATION).read_text("utf-8")
            if cls.mutant:            # a mutant of one guard: the runner would refuse its bytes
                with pg_live.login_retry(lambda: cls.db.login(OWNER, autocommit=True)) as owner:
                    owner.execute(cls.applied_sql)
            else:                     # the registered path: the runner applies 0024..26, then verifies
                cls.upgraded = pg_live.upgrade_past_provisioned(cls.db, lambda: cls.db.login(OWNER))
                with pg_live.login_retry(lambda: cls.db.login(OWNER)) as connection:
                    cls.verified = migration_runner.Runner(connection).verify()
        except BaseException:
            cls.db.drop()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.su.close()
        cls.db.drop()

    NO_COLUMN = object()

    @classmethod
    def insert(cls, kind, project, task, status, basis=NO_COLUMN):
        """One proposal row; without `basis` the row is written as before 0024 (the column is not named)."""
        pid = str(uuid.uuid4())
        committed = 1_700_000_100 if status == "committed" else None
        result = json.dumps({"status": "committed"}) if status == "committed" else None
        extra_col, extra_val, extra = ("", "", ()) if basis is cls.NO_COLUMN else (",basis_kind", ",%s", (basis,))
        cls.su.execute(
            "INSERT INTO rb_governor.proposals(deployment_id,id,sub,account,op,ref,ref_sha256,content_sha256,byte_length,"
            "note_type,title,target_cid,target_kind,store_compartment,project,task,expected_revision,expected_version,"
            "revision_of_ref,basis_json,digest,generation,created,expires,status,committed,result_json" + extra_col + ")"
            " VALUES(%s,%s,'sub-A',%s,'capture',%s,%s,%s,10,'note','t',%s,%s,%s,%s,%s,'absent',NULL,NULL,'[]'::jsonb,%s,1,"
            "1700000000,1700000540,%s,%s,%s::jsonb" + extra_val + ")",
            (cls.dep, pid, A, "note/" + secrets.token_hex(16), "a" * 64, "b" * 64, "relay-" + kind, kind, cls.store[kind],
             project, task, "c" * 64, status, committed, result, *extra))
        return pid

    @classmethod
    def ledger_rows(cls):
        return cls.su.execute("SELECT seq, body::text, prev_hash, hash FROM rb_governor.ledger WHERE deployment_id=%s"
                              " ORDER BY seq", (cls.dep,)).fetchall()

    def basis(self, pid):
        return self.su.execute("SELECT basis_kind FROM rb_governor.proposals WHERE deployment_id=%s AND id=%s",
                               (self.dep, pid)).fetchone()[0]

    def test_every_existing_row_gets_the_basis_the_governor_inferred_for_it(self):
        self.assertEqual({name: self.basis(pid) for name, pid in self.rows.items()},
                         {"task-project": "task", "task-personal": "task", "shared": "shared", "personal-open": "personal",
                          "personal-refused": "personal", "project-without-task": "personal"})
        # among the rows that existed before 0024 (other tests of this class add rows of their own)
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_governor.proposals WHERE id::text = ANY(%s) AND"
                                         " (basis_kind IS NULL OR basis_kind='project_write')",
                                         (list(self.rows.values()),)).fetchone()[0], 0)
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_governor.proposals WHERE id::text = ANY(%s)",
                                         (list(self.rows.values()),)).fetchone()[0], len(self.rows))

    def test_the_column_is_not_null_closed_shaped_and_immutable(self):
        column = self.su.execute("SELECT is_nullable, data_type FROM information_schema.columns WHERE table_schema='rb_governor'"
                                 " AND table_name='proposals' AND column_name='basis_kind'").fetchone()
        self.assertEqual(column, ("NO", "text"))
        for kind, project, basis in (("project", None, "project_write"), ("project", P, "task"), ("personal", P, "task"),
                                     ("base", None, "shared"), ("personal", None, "personal"), ("project", None, "personal")):
            pid = self.insert(kind, project, None, "open", basis=basis)
            self.assertEqual(self.basis(pid), basis)
            self.su.execute("UPDATE rb_governor.proposals SET status='refused' WHERE id=%s", (pid,))   # status still moves
        for kind, project, basis, code in (("project", None, "project", "23514"), ("project", P, "project_write", "23514"),
                                           ("personal", None, "project_write", "23514"), ("project", None, "task", "23514"),
                                           ("personal", P, "personal", "23514"), ("project", None, "shared", "23514"),
                                           ("base", None, "personal", None), ("project", None, None, "23502")):
            if code is None:
                continue      # personal with a base target: not reachable (no-task base is always shared), not constrained
            with self.assertRaises(self.psycopg.Error) as caught:
                self.insert(kind, project, None, "open", basis=basis)
            self.assertEqual(sqlstate(caught.exception), code, (kind, project, basis))
        for name, pid in self.rows.items():
            with self.assertRaises(self.psycopg.Error) as caught:
                self.su.execute("UPDATE rb_governor.proposals SET basis_kind=CASE WHEN basis_kind='personal' THEN 'shared'"
                                " ELSE 'personal' END WHERE id=%s", (pid,))
            self.assertEqual(sqlstate(caught.exception), "23514", name)
            self.assertIn("immutable proposal basis", str(caught.exception), name)

    def test_a_new_row_carries_its_own_basis_and_project_write_needs_a_project_target_without_a_task(self):
        pid = str(uuid.uuid4())
        self.su.execute(
            "INSERT INTO rb_governor.proposals(deployment_id,id,sub,account,op,ref,ref_sha256,content_sha256,byte_length,"
            "note_type,title,target_cid,target_kind,store_compartment,project,task,expected_revision,basis_json,digest,"
            "generation,created,expires,basis_kind) VALUES(%s,%s,'sub-A',%s,'capture',%s,%s,%s,10,'note','t','relay-p',"
            "'project',%s,NULL,NULL,'absent','[]'::jsonb,%s,1,1700000000,1700000540,'project_write')",
            (self.dep, pid, A, "note/" + secrets.token_hex(16), "a" * 64, "b" * 64, self.store["project"], "c" * 64))
        self.assertEqual(self.basis(pid), "project_write")

    def test_the_ledger_keeps_schema_1_rows_and_its_chain_verifies_across_schema_2(self):
        self.assertEqual(self.ledger_rows()[:len(self.ledger_before)], self.ledger_before)
        new = {"kind": "write", "schema_version": 2, "decision_id": str(uuid.uuid4()), "op": "propose", "phase": "decision",
               "decision": "allow", "reason": "allowed", "basis": "project_write", "account": A, "acl_version": 1,
               "generation": 1}
        self.su.execute("SELECT rb_governor.append_event(%s,%s::jsonb)", (self.dep, json.dumps(new)))
        self.su.execute("SELECT rb_governor.append_event(%s,%s::jsonb)", (self.dep, json.dumps({**new, "basis": None})))
        rows = self.ledger_rows()
        prev = "0" * 64
        for seq, body, prev_hash, digest in rows:
            self.assertEqual(prev_hash, prev, seq)
            self.assertEqual(hashlib.sha256((prev_hash + body).encode()).hexdigest(), digest, seq)
            prev = digest
        self.assertEqual([json.loads(r[1])["schema_version"] for r in rows][-2:], [2, 2])
        for bad in ({**new, "schema_version": 3}, {k: v for k, v in new.items() if k != "basis"},
                    {**new, "basis": "project"}, {**new, "basis": 7}, {**new, "kind": "access"}):
            with self.assertRaises(self.psycopg.Error) as caught:
                self.su.execute("SELECT rb_governor.append_event(%s,%s::jsonb)", (self.dep, json.dumps(bad)))
            self.assertEqual(sqlstate(caught.exception), "23514", bad)

    def test_a_second_application_is_refused_and_the_registered_files_are_untouched(self):
        with pg_live.login_retry(lambda: self.db.login(OWNER, autocommit=True)) as owner:
            with self.assertRaises(self.psycopg.Error) as caught:
                owner.execute(self.applied_sql)
        self.assertEqual(sqlstate(caught.exception), "55000")
        from relaybrain.foundation.postgres import migrations
        self.assertEqual(dict(migrations.RESERVED), {})
        self.assertEqual(migrations.REGISTRY[24], ("0024_governor_basis_kind.sql", APPROVED))
        self.assertEqual(hashlib.sha256(MIGRATION.read_bytes()).hexdigest(), APPROVED)
        for version in (19, 21, 22, 23, 24):
            self.assertEqual(migrations.registered_migration(version).sha256, migrations.REGISTRY[version][1])
        top = 23 if self.mutant else 40     # a mutant is plain SQL without a ledger row
        self.assertEqual(self.su.execute("SELECT max(version) FROM rb_migrations.applied").fetchone()[0], top)
        if not self.mutant:
            self.assertEqual((self.upgraded["applied"], self.upgraded["previous"], self.upgraded["version"]),
                             (["0024_governor_basis_kind.sql", "0025_lifecycle_schema_v2_group_spaces.sql",
                               "0026_group_and_public_compartments.sql", "0027_pg_cutover_parity_and_audit_archive.sql", "0028_codemap_foundations.sql", "0029_native_notes_and_stats.sql", "0030_provider_kinds_and_digestion_settings.sql", "0031_erasure_extension_and_quotas.sql", "0032_large_media.sql", "0033_vault_import_map.sql", "0034_import_owner_only.sql", "0035_overview_stats_v3.sql", "0036_graph_cluster_paging.sql", "0037_codemap_erasure_registry.sql", "0038_e1516_ocr_vision_settings.sql", "0039_notes_connectivity_list.sql", "0040_vector_search_hnsw_stability.sql"], 23, 40))
            self.assertEqual(self.verified, {"version": 40, "verified": True})


if __name__ == "__main__":
    unittest.main()
