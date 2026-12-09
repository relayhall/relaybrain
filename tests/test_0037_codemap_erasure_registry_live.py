from pathlib import Path
import tempfile
import unittest
import uuid

from support import pg_live
from relaybrain.foundation.postgres import authority, erasure
from relaybrain.foundation.postgres import migration_runner as mr

DSN = pg_live.dsn()


def _seed_deployment(su, dep):
    su.execute(
        "INSERT INTO rb_authority.deployments(id, issuer, audience, mapping_epoch, acl_epoch, authority_generation, authority_expires_at, denied)"
        " VALUES(%s, 'iss', 'aud', 1, 1, 1, now() + interval '1 hour', false)",
        (dep,),
    )
    su.execute(
        "INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id, snapshot_digest, last_iat, source_config_version, initialized)"
        " VALUES(%s, repeat('0', 64), now(), 'v1', true)",
        (dep,),
    )


@unittest.skipUnless(DSN, "RB_TEST_PG_DSN is not set")
class CodemapErasureRegistryLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = pg_live.OperatorDatabase("rb_cm2b_")
        cls.psycopg = cls.db.psycopg
        cls.db.superuser_script("provision-codemap-base.sql")

    @classmethod
    def tearDownClass(cls):
        cls.db.drop()

    def connect(self, role):
        return self.db.login(role)

    def test_01_step_order_preserved_when_registry_empty_and_base_role_provisioned(self):
        with self.db.connect() as su:
            order = su.execute("SELECT rb_erasure.step_order()").fetchone()[0]
            self.assertEqual(tuple(order), erasure.DOCUMENTS_STEPS)
            self.assertTrue(su.execute("SELECT has_schema_privilege('relaybrain_codemap','rb_content','USAGE')").fetchone()[0])
            self.assertTrue(su.execute("SELECT has_schema_privilege('relaybrain_codemap','rb_publication','USAGE')").fetchone()[0])
            self.assertTrue(su.execute("SELECT has_table_privilege('relaybrain_codemap','rb_content.objects','SELECT, INSERT')").fetchone()[0])
            self.assertFalse(su.execute("SELECT has_table_privilege('relaybrain_codemap','rb_content.objects','DELETE')").fetchone()[0])
            for col in ("deployment_id", "ref", "publication_version", "content_sha256"):
                self.assertTrue(su.execute("SELECT has_column_privilege('relaybrain_codemap','rb_publication.heads',%s,'SELECT')", (col,)).fetchone()[0])
            self.assertFalse(su.execute("SELECT has_table_privilege('relaybrain_codemap','rb_publication.heads','INSERT, UPDATE, DELETE')").fetchone()[0])
            for schema in ("rb_authority", "rb_access", "rb_erasure", "rb_notes", "rb_documents", "rb_governor", "rb_lexical", "rb_model", "rb_archive"):
                self.assertFalse(su.execute("SELECT has_schema_privilege('relaybrain_codemap',%s,'USAGE')", (schema,)).fetchone()[0], schema)
            for reg in ("rb_publication.door_registry", "rb_erasure.step_registry", "rb_erasure.table_registry"):
                for role in ("relaybrain_ingest", "relaybrain_store_reader", "relaybrain_codemap", "relaybrain_native", "relaybrain_governor", "relaybrain_erasure"):
                    self.assertFalse(su.execute("SELECT has_table_privilege(%s,%s,'SELECT, INSERT, UPDATE, DELETE, TRUNCATE')", (role, reg)).fetchone()[0], (role, reg))
            self.assertTrue(su.execute("SELECT has_function_privilege('relaybrain_native','rb_access.codemap_scope(uuid,uuid,text,text[],text,text)','EXECUTE')").fetchone()[0])

    def test_02_codemap_head_reserve_blocks_direct_writes(self):
        dep = str(uuid.uuid4())
        comp = str(uuid.uuid4())
        digest = "a" * 64
        with self.db.connect() as su:
            with su.transaction():
                _seed_deployment(su, dep)
                su.execute(
                    "INSERT INTO rb_authority.compartments(id, deployment_id, kind, stable_id, label, state)"
                    " VALUES(%s, %s, 'repository', %s, 'Repo', 'active')",
                    (comp, dep, f"repo:{uuid.uuid4()}"),
                )
            with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                with su.transaction():
                    su.execute(
                        "INSERT INTO rb_publication.heads(deployment_id, ref, compartment_id, content_sha256, byte_length, kind, category, title, publication_version, tombstoned)"
                        " VALUES(%s, %s, %s, %s, 10, 'data', 'relaybrain:codemap-slice', 't', 1, false)",
                        (dep, f"codemap/{uuid.uuid4().hex}/{'b'*16}", comp, digest),
                    )

    def test_03_governor_write_scope_and_authority_exclude_repository_kind(self):
        dep = str(uuid.uuid4())
        repo_comp = str(uuid.uuid4())
        base_comp = str(uuid.uuid4())
        with self.db.connect() as su:
            with su.transaction():
                _seed_deployment(su, dep)
                su.execute(
                    "INSERT INTO rb_authority.principal_bindings(deployment_id, assertion_subject, principal_id, mapping_version, active)"
                    " VALUES(%s, 'sub-1', 'user-1', 1, true)",
                    (dep,),
                )
                base_comp = str(su.execute(
                    "SELECT id FROM rb_authority.compartments WHERE deployment_id=%s AND kind='base' AND stable_id='rb:public'",
                    (dep,),
                ).fetchone()[0])
                su.execute(
                    "INSERT INTO rb_authority.compartments(id, deployment_id, kind, stable_id, label, state)"
                    " VALUES(%s, %s, 'repository', %s, 'Repo', 'active')",
                    (repo_comp, dep, f"repo:{uuid.uuid4()}"),
                )
                su.execute(
                    "INSERT INTO rb_authority.compartment_grants"
                    " VALUES(%s, %s, 'user', 'user-1', 'read', 'operator', 'c1', NULL, 'user-1', NULL)",
                    (dep, repo_comp),
                )
            row = su.execute(
                "SELECT read_compartments, write_compartments FROM rb_governor.write_scope(%s, 'sub-1', '{}', 'iss', 'aud')",
                (dep,),
            ).fetchone()
            self.assertIn(base_comp, [str(x) for x in row[0]]); self.assertNotIn(repo_comp, [str(x) for x in row[0]])
            self.assertEqual(row[1], [])
            res = su.execute(
                authority.RESOLVE_SQL,
                ("sub-1", dep, "iss", "aud", "read", []),
            ).fetchone()
            self.assertIn(base_comp, res[7]); self.assertNotIn(repo_comp, res[7])

    def test_04_dynamic_step_registry_erasure_and_zero_head_compartment(self):
        dep = str(uuid.uuid4())
        comp = str(uuid.uuid4())
        ref = f"codemap/{uuid.uuid4().hex}/{'c'*16}"
        digest = "d" * 64
        with self.db.connect() as su:
            with su.transaction():
                su.execute("CREATE SCHEMA rb_cm2b_test AUTHORIZATION relaybrain_migration_owner")
                su.execute("CREATE TABLE rb_cm2b_test.items(deployment_id uuid NOT NULL, ref text NOT NULL)"); su.execute("ALTER TABLE rb_cm2b_test.items OWNER TO relaybrain_migration_owner")
                su.execute(
                    "CREATE FUNCTION rb_cm2b_test.purge(p_deployment uuid, p_ref text) RETURNS bigint"
                    " LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$"
                    " DECLARE n bigint; BEGIN"
                    "  DELETE FROM rb_cm2b_test.items WHERE deployment_id=p_deployment AND ref=p_ref;"
                    "  GET DIAGNOSTICS n = ROW_COUNT; RETURN n;"
                    " END $f$"
                )
                su.execute(
                    "INSERT INTO rb_erasure.table_registry(table_rel, added_by) VALUES('rb_cm2b_test.items'::regclass, 'rb_cm2b_test:1')"
                )
                su.execute("ALTER FUNCTION rb_cm2b_test.purge(uuid,text) OWNER TO relaybrain_migration_owner")
                su.execute(
                    "INSERT INTO rb_erasure.step_registry(step_order, schema_name, step_name, step_function)"
                    " VALUES(450, 'rb_cm2b_test', 'cm2b_purge', 'rb_cm2b_test.purge(uuid,text)'::regprocedure)"
                )
                _seed_deployment(su, dep)
                su.execute(
                    "INSERT INTO rb_authority.compartments(id, deployment_id, kind, stable_id, label, state)"
                    " VALUES(%s, %s, 'repository', %s, 'RepoE', 'active')",
                    (comp, dep, f"repo:{uuid.uuid4()}"),
                )
                su.execute("SELECT set_config('rb_codemap.door', '1', true)")
                su.execute(
                    "INSERT INTO rb_publication.heads(deployment_id, ref, compartment_id, content_sha256, byte_length, kind, category, title, publication_version, tombstoned)"
                    " VALUES(%s, %s, %s, %s, 10, 'data', 'relaybrain:codemap-slice', 'slice', 1, true)",
                    (dep, ref, comp, digest),
                )
                su.execute("INSERT INTO rb_cm2b_test.items(deployment_id, ref) VALUES(%s, %s)", (dep, ref))

        with self.connect("relaybrain_erasure") as er_conn, self.connect("relaybrain_migration_owner") as owner_conn:
            with tempfile.TemporaryDirectory() as cas_dir:
                ex = erasure.Eraser(er_conn, owner_conn, cas_dir, {"backup_retention_days": 7})
                steps, tables = ex.path()
                self.assertIn("cm2b_purge", steps)
                self.assertIn("rb_cm2b_test.items", tables)
                req_id, receipt = ex.erase(dep, ref)
                self.assertEqual(receipt["erased"]["cm2b_purge"], 1)
                zero_receipt = ex.erase_repository_compartment(dep, comp, refs=())
                self.assertTrue(zero_receipt["zero_head_purged"])

        with self.db.connect() as su:
            self.assertEqual(su.execute("SELECT count(*) FROM rb_cm2b_test.items").fetchone()[0], 0)
            with su.transaction():
                su.execute("DELETE FROM rb_erasure.step_registry WHERE step_name='cm2b_purge'")
                su.execute("DELETE FROM rb_erasure.table_registry WHERE added_by='rb_cm2b_test:1'")
                su.execute("DROP SCHEMA rb_cm2b_test CASCADE")


if __name__ == "__main__":
    unittest.main()
