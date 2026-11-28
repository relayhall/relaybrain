import re,unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent/"deployment"
TARGET=ROOT/"target-roles"
RENAMES={"fixture_capability_owner":"relaybrain_capability_owner","fixture_lifecycle":"relaybrain_lifecycle",
    "fixture_channel_owner":"relaybrain_channel_owner","fixture_channel":"relaybrain_channel",
    "fixture_native_owner":"relaybrain_native_owner","fixture_native":"relaybrain_native",
    "fixture_lexical_owner":"relaybrain_lexical_owner"}

def statements(text):
    body=re.sub(r"--[^\n]*","",text)
    return [re.sub(r"\s+"," ",s).strip() for s in body.split(";") if s.strip()]

class TargetRoleTests(unittest.TestCase):
    def setUp(self):
        self.provision=(TARGET/"provision.sql").read_text();self.statements=statements(self.provision)
    def test_consolidates_every_reviewed_fixture_grant(self):
        expected=[]
        for name in ("lifecycle-capabilities/roles.sql","channel-capability/roles.sql","native-capabilities/roles.sql","lexical-capability/roles.sql"):
            for s in statements((ROOT/name).read_text()):
                if s.startswith(("GRANT ","ALTER FUNCTION ","ALTER DEFAULT PRIVILEGES")):
                    for old,new in sorted(RENAMES.items(),key=lambda kv:-len(kv[0])):s=re.sub(r"\b"+old+r"\b",new,s)
                    expected.append(s)
        present=set(self.statements)
        missing=[s for s in expected if s not in present]
        self.assertEqual(missing,[])
    def test_no_secrets_public_grants_or_broad_table_updates(self):
        for path in TARGET.glob("*.sql"):
            text=";".join(statements(path.read_text()))  # comments stripped
            self.assertNotRegex(text,r"(?i)\bPASSWORD\b",path.name)
            self.assertNotRegex(text,r"(?i)GRANT [^;]* TO PUBLIC",path.name)
            self.assertNotRegex(text,r"(?i)GRANT [^;]*\bROLE\b",path.name)
            for s in statements(path.read_text()):  # per statement: a positive attribute anywhere refuses
                self.assertNotRegex(s,r"(?i)(?<!NO)\b(SUPERUSER|CREATEDB|CREATEROLE|REPLICATION|BYPASSRLS)\b",path.name)
        for s in self.statements:
            if s.startswith("GRANT UPDATE"):
                self.assertRegex(s,r"^GRANT UPDATE\([a-z_,]+\) ON ",s)
                self.assertNotRegex(s,r" TO relaybrain_(lifecycle|native|channel)\b")  # never a login role
        self.assertNotRegex(self.provision,r"(?i)\bCREATE ROLE\b(?![^;]*%I)")
        self.assertIn("IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=r)",self.provision)
    def test_login_roles_receive_only_usage_and_execute(self):
        for login in ("relaybrain_lifecycle","relaybrain_native","relaybrain_channel"):
            grants=[s for s in self.statements if s.startswith("GRANT ") and re.search(r"\b"+login+r"\b",s.split(" TO ")[-1])]
            self.assertTrue(grants,login)
            for s in grants:self.assertRegex(s,r"^GRANT (USAGE ON SCHEMA|EXECUTE ON FUNCTION) ",s)
        lifecycle=[s for s in self.statements if s.startswith("GRANT EXECUTE") and s.endswith(" TO relaybrain_lifecycle")]
        # The SET of executable functions is the reviewed contract; no statement count is asserted.
        self.assertEqual(set(re.findall(r"rb_authority\.[a-z_]+\([a-z,\[\]]*\)"," ".join(lifecycle))),
            {"rb_authority.lifecycle_deny()","rb_authority.lifecycle_apply(jsonb,text,text,integer)","rb_authority.lifecycle_matches_deployment(uuid)"})
    def test_every_owner_has_global_public_execute_revocation(self):
        for owner in ("relaybrain_migration_owner","relaybrain_capability_owner","relaybrain_channel_owner","relaybrain_native_owner","relaybrain_lexical_owner"):
            self.assertIn("ALTER DEFAULT PRIVILEGES FOR ROLE "+owner+" REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC",self.statements)
        for owner in ("relaybrain_capability_owner","relaybrain_channel_owner","relaybrain_native_owner","relaybrain_lexical_owner"):
            self.assertIn("ALTER ROLE "+owner+" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS",self.statements)
        self.assertIn("ALTER ROLE relaybrain_lifecycle LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1",self.statements)
    def test_canary_and_binding_are_transactional(self):
        canary=(TARGET/"canary.sql").read_text()
        self.assertTrue(canary.strip().endswith("ROLLBACK;"));self.assertIn("has_function_privilege('public'",canary)
        for runtime in ("relaybrain_lifecycle","relaybrain_native","relaybrain_channel"):self.assertIn("'"+runtime+"'",canary)
        bind=(TARGET/"bind-logins.sql").read_text()
        self.assertTrue(bind.lstrip("-\n ").split("\n")[0]);self.assertIn("ON CONFLICT (login_name) DO NOTHING",bind)
        self.assertIn("RAISE EXCEPTION 'relaybrain_lifecycle is bound",bind);self.assertTrue(bind.strip().endswith("COMMIT;"))
        self.assertNotIn("relaybrain_migration_owner",bind)

class StoreRoleTests(unittest.TestCase):
    """provision-store.sql (default store N1): roles past migration 8, statically. Live: test_store_roles_live.py."""
    IMMUTABLE=("rb_content.objects","rb_content.revisions","rb_jobs.outbox","rb_provider.configs","rb_model.vector_artifacts",
               "rb_model.chunks","rb_model.rollback_preparations","rb_model.projections")
    # N2: the one EXECUTE grant, on the definer that creates only the derived per-generation HNSW index.
    EXECUTE=["GRANT EXECUTE ON FUNCTION rb_model.ensure_projection_index(uuid,uuid) TO relaybrain_ingest"]
    def setUp(self):
        self.text=(TARGET/"provision-store.sql").read_text();self.statements=statements(self.text)
        self.grants=[s for s in self.statements if s.startswith("GRANT ") and s not in self.EXECUTE]
    def test_logins_get_only_usage_select_insert_and_column_limited_update(self):
        self.assertTrue(self.grants)
        self.assertEqual([s for s in self.statements if s.startswith("GRANT EXECUTE")],self.EXECUTE)
        for s in self.grants:
            self.assertRegex(s,r"^GRANT (USAGE ON SCHEMA|SELECT,INSERT ON|SELECT ON|SELECT\([a-z0-9_,]+\) ON|UPDATE\([a-z0-9_,]+\) ON) ",s)
            self.assertRegex(s,r" TO relaybrain_(ingest|store_reader)$",s)
            self.assertNotRegex(s,r"(?i)\b(DELETE|TRUNCATE|REFERENCES|TRIGGER|ALL|CREATE|TEMPORARY|EXECUTE)\b",s)
    def test_no_update_on_an_append_only_table_and_the_reader_never_writes(self):
        for s in self.grants:
            if s.startswith("GRANT UPDATE"):
                self.assertFalse(any(" ON "+t+" " in s for t in self.IMMUTABLE),s)
                self.assertTrue(s.endswith(" TO relaybrain_ingest"),s)
            if s.endswith(" TO relaybrain_store_reader"):
                # 0016: the store tables only; the authority columns N2 gave it are revoked (the bound search reads them).
                self.assertRegex(s,r"^GRANT (USAGE ON SCHEMA|SELECT ON) ",s)
                self.assertNotRegex(s,r"rb_jobs|rb_publication|rb_authority|rb_access",s)
        self.assertIn("REVOKE ALL ON rb_publication.heads,rb_authority.compartments FROM relaybrain_store_reader",self.statements)
        self.assertIn("REVOKE ALL ON SCHEMA rb_publication,rb_authority FROM relaybrain_store_reader",self.statements)
    def test_roles_are_logins_without_attributes_and_temporary_is_revoked(self):
        for login in ("relaybrain_ingest","relaybrain_store_reader"):
            self.assertIn("ALTER ROLE "+login+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS",self.statements)
        self.assertIn("REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC",self.text)
        self.assertIn("IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=r)",self.text)
        self.assertNotRegex(self.text,r"(?i)\bCREATE ROLE\b(?![^;]*%I)")
    def test_every_trigger_function_of_9_to_12_loses_public_execute(self):
        sql=Path(__file__).resolve().parent.parent/"src"/"relaybrain"/"foundation"/"postgres"/"sql"
        created=set()
        for name in ("0009_content_and_jobs.sql","0010_provider_configs.sql","0011_generations.sql","0012_revisions_and_chunks.sql"):
            created|=set(re.findall(r"CREATE FUNCTION (rb_[a-z]+\.[a-z_]+)\(\)",(sql/name).read_text()))
        revoke=next(s for s in self.statements if s.startswith("REVOKE ALL ON FUNCTION"))
        self.assertEqual(set(re.findall(r"(rb_[a-z]+\.[a-z_]+)\(\)",revoke)),created)
        self.assertTrue(revoke.endswith("FROM PUBLIC"))
    def test_every_function_of_0013_loses_public_execute_in_the_migration_and_here(self):
        sql=Path(__file__).resolve().parent.parent/"src"/"relaybrain"/"foundation"/"postgres"/"sql"/"0013_projections.sql"
        text=sql.read_text()
        created={m.group(1)+"("+m.group(2)+")" for m in re.finditer(r"CREATE FUNCTION (rb_[a-z]+\.[a-z_]+)\(([a-z_ ,]*)\)",text)}
        signatures={re.sub(r"p_[a-z]+ ","",c) for c in created}
        self.assertEqual(signatures,{"rb_model.projection_guard()","rb_model.ensure_projection_index(uuid,uuid)"})
        for signature in signatures:
            self.assertIn("REVOKE ALL ON FUNCTION "+signature+" FROM PUBLIC",statements(text))
        revoke=[s for s in self.statements if s.startswith("REVOKE ALL ON FUNCTION")][1]
        self.assertEqual(revoke,"REVOKE ALL ON FUNCTION rb_model.projection_guard(),rb_model.ensure_projection_index(uuid,uuid) FROM PUBLIC")

class StoreCapabilityRoleTests(unittest.TestCase):
    """provision-store-capabilities.sql (0015 verifier, 0016 bound vector search), statically. Live: test_store_roles_live.py,
    test_rollback_verifier_live.py, test_vector_search_live.py."""
    SQL=Path(__file__).resolve().parent.parent/"src"/"relaybrain"/"foundation"/"postgres"/"sql"
    SEARCH="rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)"
    def setUp(self):
        self.text=(TARGET/"provision-store-capabilities.sql").read_text();self.statements=statements(self.text)
        self.grants=[s for s in self.statements if s.startswith("GRANT ")]
    def test_each_login_gets_exactly_its_one_function(self):
        by_grantee={}
        for s in self.grants:by_grantee.setdefault(s.rsplit(" TO ",1)[1],[]).append(s)
        self.assertEqual(sorted(by_grantee),["relaybrain_ingest","relaybrain_native","relaybrain_vector_owner"])
        self.assertEqual(by_grantee["relaybrain_ingest"],["GRANT EXECUTE ON FUNCTION rb_model.verify_rollback(uuid,uuid) TO relaybrain_ingest"])
        self.assertEqual(by_grantee["relaybrain_native"],["GRANT USAGE ON SCHEMA rb_model TO relaybrain_native",
                                                          "GRANT EXECUTE ON FUNCTION "+self.SEARCH+" TO relaybrain_native"])
    def test_the_vector_owner_reads_exactly_the_columns_of_the_bound_search(self):
        # Column grants only (no table-level SELECT); necessity of each column is proven live
        # (test_vector_search_live.test_the_function_owner_holds_exactly_the_columns_it_reads).
        owner=[s for s in self.grants if s.endswith(" TO relaybrain_vector_owner")]
        self.assertEqual(owner,[
            "GRANT USAGE ON SCHEMA rb_access,rb_publication,rb_authority,rb_content,rb_model TO relaybrain_vector_owner",
            "GRANT SELECT(login_name,deployment_id,chain_id) ON rb_access.native_logins TO relaybrain_vector_owner",
            "GRANT SELECT(deployment_id,ref,compartment_id,content_sha256,kind,category,publication_version,tombstoned) ON rb_publication.heads TO relaybrain_vector_owner",
            "GRANT SELECT(deployment_id,id,state) ON rb_authority.compartments TO relaybrain_vector_owner",
            "GRANT SELECT(deployment_id,id,ref,publication_version,content_sha256) ON rb_content.revisions TO relaybrain_vector_owner",
            "GRANT SELECT(deployment_id,generation_id,revision_id,embedding) ON rb_model.projections TO relaybrain_vector_owner",
            "GRANT SELECT(deployment_id,generation_id) ON rb_model.generation_heads TO relaybrain_vector_owner",
            "GRANT SELECT(deployment_id,id,dimensions,metric,status) ON rb_model.processing_generations TO relaybrain_vector_owner"])
        # Every right on the seven tables is revoked BEFORE the column grants, so a re-run narrows an older, wider base.
        revoke=("REVOKE ALL ON rb_access.native_logins,rb_publication.heads,rb_authority.compartments,rb_content.revisions,"
                "rb_model.projections,rb_model.generation_heads,rb_model.processing_generations FROM relaybrain_vector_owner")
        joined=[s.replace(", ",",") for s in self.statements]
        self.assertIn(revoke,joined)
        first_select=min(i for i,s in enumerate(joined) if s.startswith("GRANT SELECT") and s.endswith(" TO relaybrain_vector_owner"))
        self.assertLess(joined.index(revoke),first_select)
        tables={re.search(r" ON ([a-z_]+\.[a-z_]+) TO ",s).group(1) for s in owner if s.startswith("GRANT SELECT(")}
        self.assertEqual(tables,set(revoke.split(" ON ",1)[1].split(" FROM ")[0].split(",")))
        self.assertIn("ALTER FUNCTION "+self.SEARCH+" OWNER TO relaybrain_vector_owner",self.statements)
        self.assertIn("ALTER ROLE relaybrain_vector_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS",self.statements)
        self.assertIn("ALTER DEFAULT PRIVILEGES FOR ROLE relaybrain_vector_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC",self.statements)
    def test_the_file_runs_as_one_transaction(self):
        # Review round 2: `psql -f` sends statement after statement, so without its own transaction a failure half-way
        # (after the owner's REVOKE ALL, before its column grants) would leave a half-provisioned base. The file is
        # one BEGIN ... COMMIT; ON_ERROR_STOP then ends the session inside it and the server rolls all of it back.
        self.assertEqual(self.statements[0],"BEGIN")
        self.assertEqual(self.statements[-1],"COMMIT")
        control=[s for s in self.statements if s.upper() in ("BEGIN","COMMIT","ROLLBACK","END","START TRANSACTION") or s.upper().startswith(("COMMIT ","ROLLBACK ","SAVEPOINT","RELEASE"))]
        self.assertEqual(control,["BEGIN","COMMIT"])
        self.assertNotIn("psql -1",self.text);self.assertNotIn("--single-transaction -f",self.text)
    def test_the_dev_smoke_grants_nothing_and_ends_in_rollback(self):
        # deployment/target-roles/smoke-store-capabilities.sql is a check, not provisioning: one transaction that ends
        # in ROLLBACK, no GRANT, REVOKE, ALTER, CREATE or DROP outside its DO block (live: test_rollback_verifier_live).
        text=(TARGET/"smoke-store-capabilities.sql").read_text()
        body=re.sub(r"--[^\n]*","",text)
        outside=re.sub(r"\$smoke\$.*?\$smoke\$","",body,flags=re.S)
        self.assertEqual([s.strip() for s in outside.split(";") if s.strip()],["BEGIN","DO","ROLLBACK"])
        self.assertNotRegex(body,r"(?i)\b(GRANT|REVOKE|ALTER|CREATE|DROP|INSERT|UPDATE|DELETE|TRUNCATE|COMMIT)\b")
        self.assertIn("RAISE NOTICE 'store capabilities smoke: ok'",body)
    def test_every_function_of_0015_and_0016_loses_public_execute_in_the_migration_and_here(self):
        for name in ("0015_rollback_verifier.sql","0016_vector_search.sql"):
            text=(self.SQL/name).read_text()
            self.assertNotRegex("\n".join(statements(text)),r"(?i)\bGRANT\b",name)
            created={re.sub(r"p_[a-z_]+ ","",m.group(1)+"("+re.sub(r"\s+"," ",m.group(2)).strip()+")")
                     for m in re.finditer(r"CREATE (?:OR REPLACE )?FUNCTION (rb_[a-z]+\.[a-z_]+)\(([a-z_ ,\[\]\s]*)\)",text)}
            revoked=set()
            for s in statements(text)+self.statements:
                if s.startswith("REVOKE ALL ON FUNCTION ") and s.endswith(" FROM PUBLIC"):
                    revoked|=set(re.findall(r"rb_[a-z]+\.[a-z_]+\([a-z,\[\]]*\)",s.replace(", ",",")))
            self.assertTrue(created,name)
            self.assertIn("search_projections" if name.startswith("0016") else "verify_rollback"," ".join(created))
            self.assertLessEqual({c.replace(", ",",") for c in created},revoked,name)

if __name__=="__main__":unittest.main()
