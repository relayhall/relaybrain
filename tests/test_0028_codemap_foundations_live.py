"""Live PostgreSQL 16 verification of migration 0028_codemap_foundations (CodeMap v2 slice CM-2a).

Skipped unless RB_TEST_PG_DSN names a disposable server (tests/support/pg_live.py). Synthetic identities only.

- Codemap0028Live builds the operator's database (pg_live.OperatorDatabase, every registered migration and every
  provisioning file) and drives the real lifecycle login through CapabilityLifecycleConsumer: the snapshot's
  `repositories` element becomes managed repository compartments with read grants; rb_access.native_scope and
  native_scope_v2 answer exactly what they answer without any repository; rb_access.codemap_scope answers the
  repository compartments only and no login executes it until it is provisioned; the registries are guarded and
  rb_erasure.affected_tables()/path() are the 0022 ones while the table registry is empty.
- Upgrade0028FromProvisioned27Live builds a provisioned base at 27 and runs the documented operator upgrade
  (docs/migration-runner.md item 12): refused without the ownership hand-back, applied with it, then
  provision-cutover.sql restores the capability owners and the grants survive.
"""
import hashlib
import json
import secrets
import time
import unittest
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import jwt

from support import pg_live
from relaybrain.foundation.postgres import erasure, lifecycle, migration_runner as mr
from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer

DSN = pg_live.dsn()
ALICE = str(uuid.uuid5(uuid.NAMESPACE_DNS, "cm2a-alice"))
BOB = str(uuid.uuid5(uuid.NAMESPACE_DNS, "cm2a-bob"))
TEAM = str(uuid.uuid5(uuid.NAMESPACE_DNS, "cm2a-team"))
PROJECT = str(uuid.uuid5(uuid.NAMESPACE_DNS, "cm2a-project"))
REPO_A = str(uuid.uuid5(uuid.NAMESPACE_DNS, "cm2a-repo-a"))
REPO_B = str(uuid.uuid5(uuid.NAMESPACE_DNS, "cm2a-repo-b"))
REPO_C = str(uuid.uuid5(uuid.NAMESPACE_DNS, "cm2a-repo-c"))
SCOPE_FUNCTIONS = ("native_scope", "native_scope_v2", "codemap_scope")
CODEMAP_SCOPE = "rb_access.codemap_scope(uuid,uuid,text,text[],text,text)"
REPLACED = ("rb_access.native_scope(uuid,uuid,text,text[],text,text)",
            "rb_access.native_scope_v2(uuid,uuid,text,text[],text,text)",
            "rb_authority.lifecycle_apply_v2(jsonb,jsonb,text,text,integer)")


def repository(rid, label, active, grants):
    return {"id": rid, "label": label, "active": active, "enabled": True,
            "url": "https://forge.example.org/team/" + label.lower().replace(" ", "-") + ".git", "branch": None,
            "interval_hours": 24, "quiet_window": None, "credential_ref": None,
            "grants": [{"subject_type": t, "subject_id": s, "operation": "read", "consent_ref": "attachment:" + label}
                       for t, s in grants]}


REPOSITORIES = [repository(REPO_A, "Repo A", True, [("group", TEAM)]),
                repository(REPO_B, "Repo B", True, [("user", BOB)]),
                repository(REPO_C, "Repo C", False, [("user", ALICE)])]


@unittest.skipUnless(DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class Codemap0028Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.psycopg = pg_live.psycopg_module()
        cls.db = pg_live.OperatorDatabase("rb_cm2a_")
        try:
            cls.passwords = dict(cls.db.passwords)
            for role in ("relaybrain_lifecycle", "relaybrain_native"):
                cls.passwords[role] = secrets.token_hex(16)
                cls.db.admin.execute(f"ALTER ROLE {role} LOGIN PASSWORD '{cls.passwords[role]}'")
            cls.dep, cls.chain = str(uuid.uuid4()), str(uuid.uuid4())
            cls.issuer, cls.audience, cls.config = "https://core.invalid", "relaybrain-source", "cfg-cm2a"
            cls.key = Ed25519PrivateKey.generate()
            with cls.db.connect() as su:
                with su.transaction():
                    su.execute("INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,acl_epoch,"
                               "authority_expires_at,denied) VALUES(%s,%s,%s,0,0,0,now()-interval '1 hour',true)",
                               (cls.dep, cls.issuer, cls.audience))
                    su.execute("INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)", (cls.dep,))
                    su.execute("INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,minimum_lifetime)"
                               " VALUES('relaybrain_lifecycle',%s,%s,30)", (cls.dep, cls.config))
                    su.execute("INSERT INTO rb_access.chain_heads(deployment_id,chain_id,sequence,digest,segment_manifest_sha256)"
                               " VALUES(%s,%s,0,sha256(convert_to('RBACCESS3-GENESIS','UTF8')||decode('00','hex')||uuid_send(%s::uuid)"
                               "||uuid_send(%s::uuid)||decode(repeat('00',32),'hex')),decode(repeat('00',32),'hex'))",
                               (cls.dep, cls.chain, cls.dep, cls.chain))
                    su.execute("INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id) VALUES('relaybrain_native',%s,%s)",
                               (cls.dep, cls.chain))
        except BaseException:
            cls.db.drop()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.db.drop()

    def connect(self, role):
        return self.db.connect_as(role, self.passwords[role])

    def snapshot(self, generation, repositories=None):
        now = int(time.time())
        payload = {"schema_version": 1, "iss": self.issuer, "aud": self.audience, "iat": now, "exp": now + 60,
                   "generation": generation, "complete": True, "source_config_version": self.config, "actor_ref": "synthetic",
                   "accounts": [{"id": ALICE, "assertion_sub": "sub-alice", "label": "Alice", "active": True},
                                {"id": BOB, "assertion_sub": "sub-bob", "label": "Bob", "active": True}],
                   "groups": [{"id": TEAM, "assertion_grp": "team-a", "active": True}],
                   "projects": [{"id": PROJECT, "label": "Project", "active": True,
                                 "grants": [{"subject_type": "group", "subject_id": TEAM, "operation": "read", "consent_ref": "p"}]}],
                   "personal_consents": []}
        if repositories is not None:
            payload["repositories"] = repositories
        return jwt.encode(payload, self.key, algorithm="EdDSA", headers={"kid": "k", "typ": "rb-lifecycle-snapshot+jwt"}).encode()

    def apply(self, *raws):
        admission = lifecycle.Admission(minimum_lifetime=30, measured_renewal_seconds=15, measured_apply_seconds=1,
                                        skew_bound_seconds=1, safety_margin_seconds=5, sample_duration_seconds=121)
        with self.connect("relaybrain_lifecycle") as connection:
            with CapabilityLifecycleConsumer(connection, self.dep, {"k": self.key.public_key()}, self.issuer, self.audience,
                                             self.config, admission) as consumer:
                return [consumer.receive(raw) for raw in raws]

    def scopes(self, function, subject, groups):
        with self.connect("relaybrain_native") as connection:
            row = connection.execute(f"SELECT compartment_ids FROM rb_access.{function}(%s,%s,%s,%s,%s,%s)",
                                     (self.dep, self.chain, subject, groups, self.issuer, self.audience)).fetchone()
            connection.rollback()
        return tuple(row[0] or ())

    def repository_rows(self):
        with self.db.connect() as su:
            return su.execute(
                "SELECT c.stable_id, c.label, c.state, EXISTS(SELECT 1 FROM rb_authority.managed_compartments m"
                " WHERE m.deployment_id=c.deployment_id AND m.compartment_id=c.id), c.id::text,"
                " (SELECT array_agg(g.subject_type||':'||g.subject_id||':'||g.operation ORDER BY 1) FROM rb_authority.compartment_grants g"
                "  WHERE g.compartment_id=c.id)"
                " FROM rb_authority.compartments c WHERE c.deployment_id=%s AND c.kind='repository' ORDER BY c.stable_id",
                (self.dep,)).fetchall()

    def test_01_the_runner_verifies_28(self):
        head = max(mr.migrations.REGISTRY)
        self.assertGreaterEqual(head, 40)
        self.assertEqual(self.db.verified, {"version": head, "verified": True})

    def test_02_repositories_become_read_only_compartments_outside_every_prose_scope(self):
        callers = (("sub-alice", ["team-a"]), ("sub-bob", []), ("sub-nobody", ["team-a"]))
        self.assertEqual(self.apply(self.snapshot(10)), [{"generation": 10, "replayed": False}])
        self.assertEqual(self.repository_rows(), [])
        prose = {(f, s): self.scopes(f, s, g) for f in SCOPE_FUNCTIONS[:2] for s, g in callers}
        self.assertTrue(prose[("native_scope", "sub-alice")], "the fixture gives Alice a prose scope")

        out = self.apply(self.snapshot(11, REPOSITORIES), self.snapshot(11, REPOSITORIES))
        self.assertEqual(out, [{"generation": 11, "replayed": False}, {"generation": 11, "replayed": True}])
        rows = self.repository_rows()
        self.assertEqual([(r[0], r[1], r[2], r[3]) for r in rows], sorted([
            ("repo:" + REPO_A, "Repo A", "active", True), ("repo:" + REPO_B, "Repo B", "active", True),
            ("repo:" + REPO_C, "Repo C", "disabled", True)]))
        grants = {r[0]: r[5] for r in rows}
        self.assertEqual(grants["repo:" + REPO_A], ["group:" + TEAM + ":read"])
        self.assertEqual(grants["repo:" + REPO_B], ["user:" + BOB + ":read"])
        ids = {r[0]: r[4] for r in rows}
        # I-7: the prose scopes are exactly what they were without any repository.
        for (function, subject), before in prose.items():
            groups = dict(callers)[subject]
            with self.subTest(function=function, subject=subject):
                self.assertEqual(self.scopes(function, subject, groups), before)
                self.assertFalse(set(ids.values()) & set(self.scopes(function, subject, groups)))

        # Inert until provisioned: no login executes codemap_scope.
        with self.connect("relaybrain_native") as connection:
            with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                connection.execute("SELECT * FROM rb_access.codemap_scope(%s,%s,'sub-alice','{}','i','a')", (self.dep, self.chain))
        # What the CodeMap service slice will provision (owner = the native owner, EXECUTE to the native login).
        with self.db.connect(autocommit=True) as su:
            su.execute(f"ALTER FUNCTION {CODEMAP_SCOPE} OWNER TO relaybrain_native_owner")
            su.execute(f"GRANT EXECUTE ON FUNCTION {CODEMAP_SCOPE} TO relaybrain_native")
        self.assertEqual(self.scopes("codemap_scope", "sub-alice", ["team-a"]), (ids["repo:" + REPO_A],))
        self.assertEqual(self.scopes("codemap_scope", "sub-alice", []), ())
        self.assertEqual(self.scopes("codemap_scope", "sub-bob", []), (ids["repo:" + REPO_B],))
        self.assertEqual(self.scopes("codemap_scope", "sub-nobody", ["team-a"]), ())

        # The next generation without the element: every repository compartment is disabled, no grant remains.
        self.assertEqual(self.apply(self.snapshot(12)), [{"generation": 12, "replayed": False}])
        self.assertEqual({r[2] for r in self.repository_rows()}, {"disabled"})
        self.assertEqual({r[5] for r in self.repository_rows()}, {None})
        self.assertEqual(self.scopes("codemap_scope", "sub-alice", ["team-a"]), ())
        for (function, subject), before in prose.items():
            self.assertEqual(self.scopes(function, subject, dict(callers)[subject]), before)
        # And back: the same compartments, active again (no second row per repository).
        self.apply(self.snapshot(13, REPOSITORIES))
        again = self.repository_rows()
        self.assertEqual({r[0]: r[4] for r in again}, ids)
        self.assertEqual(self.scopes("codemap_scope", "sub-bob", []), (ids["repo:" + REPO_B],))

        # A repository compartment takes read grants only, whoever writes the row.
        with self.db.connect() as su:
            with self.assertRaises(self.psycopg.errors.CheckViolation):
                with su.transaction():
                    su.execute("INSERT INTO rb_authority.compartment_grants VALUES(%s,%s,'user',%s,'write','operator','probe',NULL,%s,NULL)",
                               (self.dep, ids["repo:" + REPO_B], BOB, BOB))
            with self.assertRaises(self.psycopg.errors.CheckViolation):
                with su.transaction():
                    su.execute("INSERT INTO rb_authority.compartments VALUES(gen_random_uuid(),%s,'repository','repo:not-a-uuid','x','active')",
                               (self.dep,))

    def test_03_the_sql_refuses_a_malformed_repository_element_on_its_own(self):
        base = {"accounts": [{"id": ALICE, "active": True}], "groups": []}
        bad = {
            "write grant": [{"id": REPO_A, "label": "A", "active": True, "grants": [{"subject_type": "user", "subject_id": ALICE, "operation": "write", "consent_ref": "c"}]}],
            "no grant": [{"id": REPO_A, "label": "A", "active": True, "grants": []}],
            "unknown subject": [{"id": REPO_A, "label": "A", "active": True, "grants": [{"subject_type": "user", "subject_id": BOB, "operation": "read", "consent_ref": "c"}]}],
            "upper-case id": [{"id": REPO_A.upper(), "label": "A", "active": True, "grants": [{"subject_type": "user", "subject_id": ALICE, "operation": "read", "consent_ref": "c"}]}],
            "not a list": {"id": REPO_A},
        }
        with self.connect("relaybrain_lifecycle") as connection:
            for name, value in bad.items():
                with self.subTest(name=name):
                    with self.assertRaises(self.psycopg.errors.CheckViolation) as caught:
                        with connection.transaction():
                            connection.execute("SELECT * FROM rb_authority.lifecycle_apply_v2(%s::jsonb,NULL,%s,%s,30)",
                                               (json.dumps({**base, "repositories": value}), "a" * 64, self.config))
                    self.assertIn("repositories_malformed", str(caught.exception))

    def test_04_registries_are_guarded_and_the_erasure_path_is_unchanged_while_empty(self):
        with self.db.connect() as su:
            doors = su.execute("SELECT schema_name, door_function::text, content_kind, category_prefix, active"
                               " FROM rb_publication.door_registry ORDER BY 1,2").fetchall()
            self.assertEqual(doors, [
                ("rb_documents", "rb_documents.document_door()", "docs", "relaybrain:document", True),
                ("rb_notes", "rb_notes.head_door()", "docs", "relaybrain:note-", True),
                ("rb_notes", "rb_notes.link_door()", "docs", "relaybrain:note-", True),
                ("rb_notes", "rb_notes.note_door()", "docs", "relaybrain:note-", True),
                ("rb_notes", "rb_notes.outbox_door()", "docs", "relaybrain:note-", True),
                ("rb_notes", "rb_notes.revision_door()", "docs", "relaybrain:note-", True)])
            self.assertEqual(su.execute("SELECT count(*) FROM rb_erasure.step_registry").fetchone()[0], 0)
            self.assertEqual(su.execute("SELECT count(*) FROM rb_erasure.table_registry").fetchone()[0], 1)
            tables = [t for (t,) in su.execute("SELECT unnest(rb_erasure.affected_tables())::text").fetchall()]
            self.assertEqual(tuple(tables), erasure.LARGE_MEDIA_AFFECTED_TABLES)
            path = su.execute("SELECT rb_erasure.path()").fetchone()[0]
            self.assertEqual(erasure.path_from(path), (erasure.DOCUMENTS_STEPS, erasure.LARGE_MEDIA_AFFECTED_TABLES))
            su.rollback()
            refused = (
                "INSERT INTO rb_publication.door_registry(schema_name,door_function) VALUES('rb_documents','rb_notes.head_door()'::regprocedure)",
                "INSERT INTO rb_erasure.step_registry(step_order,schema_name,step_name,step_function)"
                " VALUES(450,'rb_notes','probe','rb_notes.head_door()'::regprocedure)",
                "INSERT INTO rb_erasure.step_registry(step_order,schema_name,step_name,step_function)"
                " VALUES(450,'rb_notes','compact','rb_notes.head_door()'::regprocedure)",
                "INSERT INTO rb_erasure.table_registry(table_rel,added_by) VALUES('rb_publication.heads'::regclass,'probe')",
                "INSERT INTO rb_erasure.table_registry(table_rel,added_by) VALUES('pg_catalog.pg_class'::regclass,'probe')",
                "INSERT INTO rb_erasure.table_registry(table_rel,added_by) VALUES('rb_erasure.requests_pkey'::regclass,'probe')",
            )
            for statement in refused:
                with self.subTest(statement=statement):
                    with self.assertRaises(self.psycopg.errors.CheckViolation):
                        with su.transaction():
                            su.execute(statement)
            # A well-formed registration extends affected_tables() after the base tables; the executor then refuses
            # the unknown path (fail closed) until the CodeMap erasure slice teaches it the extended path.
            try:
                with su.transaction():
                    su.execute("CREATE SCHEMA rb_cm2a_probe")
                    su.execute("CREATE TABLE rb_cm2a_probe.rows(i integer)")
                    su.execute("CREATE FUNCTION rb_cm2a_probe.erase(p_deployment uuid, p_ref text) RETURNS bigint"
                               " LANGUAGE sql AS 'SELECT 0::bigint'")
                    su.execute("INSERT INTO rb_erasure.table_registry(table_rel,added_by) VALUES('rb_cm2a_probe.rows'::regclass,'probe')")
                    su.execute("INSERT INTO rb_erasure.step_registry(step_order,schema_name,step_name,step_function)"
                               " VALUES(450,'rb_cm2a_probe','probe_purge','rb_cm2a_probe.erase(uuid,text)'::regprocedure)")
                    extended = [t for (t,) in su.execute("SELECT unnest(rb_erasure.affected_tables())::text").fetchall()]
                    self.assertEqual(tuple(extended), erasure.DOCUMENTS_AFFECTED_TABLES + ("rb_cm2a_probe.rows", "rb_documents.large_media_chunks"))
                    steps_got, tables_got = erasure.path_from(su.execute("SELECT rb_erasure.path()").fetchone()[0])
                    self.assertIn("probe_purge", steps_got)
                    self.assertEqual(tables_got, erasure.DOCUMENTS_AFFECTED_TABLES + ("rb_cm2a_probe.rows", "rb_documents.large_media_chunks"))
                    raise _Rollback()
            except _Rollback:
                pass
            self.assertEqual(su.execute("SELECT count(*) FROM rb_erasure.table_registry").fetchone()[0], 1)


    def test_05_the_contract_maximum_applies_well_inside_the_renewal_period(self):
        """R2 (review N1): lifecycle-repositories-v1 maximumSnapshot counts (9999 accounts + 1 group = the entity cap,
        1000 repositories x 20 distinct user grants) apply through lifecycle_apply_v2 as the real lifecycle login. Before
        the repair the repository check scanned every account for every grant (31 s at this size against a renewal of
        about 15 s). The bound is the renewal period itself, generous on purpose: the plan shape is pinned by the pure
        test (test_the_repository_grant_check_probes_a_subject_set_built_once); this one proves the outcome at scale."""
        def ident(kind, index):
            digest = bytearray(hashlib.sha256(f"{kind}:{index}".encode()).digest()[:16])
            digest[6] = (digest[6] & 0x0F) | 0x40
            digest[8] = (digest[8] & 0x3F) | 0x80
            return str(uuid.UUID(bytes=bytes(digest)))

        timings = {}
        for generation, (accounts, records, per_record) in ((100, (50, 20, 5)), (101, (1000, 200, 20)), (102, (9999, 1000, 20))):
            ids = [ident("account", i) for i in range(accounts)]
            now = int(time.time())
            payload = {
                "schema_version": 1, "iss": self.issuer, "aud": self.audience, "iat": now, "exp": now + 60,
                "generation": generation, "complete": True, "source_config_version": self.config, "actor_ref": "synthetic",
                "accounts": [{"id": a, "assertion_sub": "sub-" + a, "label": "L" * 256, "active": True} for a in ids],
                "groups": [{"id": TEAM, "assertion_grp": "team-a", "active": True}], "projects": [], "personal_consents": [],
                "repositories": [{"id": ident("repository", r), "label": "R" * 256, "active": True,
                                  "grants": [{"subject_type": "user", "subject_id": ids[(r * per_record + k) % accounts],
                                              "operation": "read", "consent_ref": "attachment:%d:%d" % (r, k)}
                                             for k in range(per_record)]}
                                 for r in range(records)],
            }
            with self.connect("relaybrain_lifecycle") as connection:
                started = time.monotonic()
                row = connection.execute("SELECT generation, replayed FROM rb_authority.lifecycle_apply_v2(%s::jsonb,NULL,%s,%s,30)",
                                         (json.dumps(payload), secrets.token_hex(32), self.config)).fetchone()
                connection.commit()
                timings[(accounts, records, per_record)] = round(time.monotonic() - started, 3)
            self.assertEqual(tuple(row), (generation, False))
            with self.db.connect() as su:
                applied = su.execute(
                    "SELECT count(DISTINCT c.id), count(g.*) FROM rb_authority.compartments c"
                    " JOIN rb_authority.compartment_grants g ON g.compartment_id=c.id AND g.managed_generation=%s"
                    " WHERE c.deployment_id=%s AND c.kind='repository' AND c.state='active'", (generation, self.dep)).fetchone()
            self.assertEqual(tuple(applied), (records, records * per_record))
        print("\nlifecycle_apply_v2 with repositories (accounts, records, grants per record) -> seconds:", timings)
        self.assertLess(timings[(9999, 1000, 20)], 15.0, timings)


class _Rollback(Exception):
    pass


@unittest.skipUnless(DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class Upgrade0028FromProvisioned27Live(unittest.TestCase):
    """docs/migration-runner.md item 12 on a provisioned base at 27."""

    @classmethod
    def setUpClass(cls):
        admin = pg_live.admin_connection()
        try:
            pg_live.no_relaybrain_roles(admin)
        finally:
            admin.close()
        cls.db = pg_live.DisposableDatabase("rb_up28_")
        cls.owner = "relaybrain_migration_owner"
        cls.password = secrets.token_hex(16)
        try:
            cls.db.admin.execute(f"CREATE ROLE {cls.owner} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS")
            cls.db.admin.execute(f"ALTER ROLE {cls.owner} PASSWORD '{cls.password}'")
            cls.db.admin.execute(f'GRANT CREATE ON DATABASE "{cls.db.name}" TO {cls.owner}')
            with cls.owner_login() as connection:
                mr.Runner(connection).upgrade(8)
            cls.superuser_script("provision.sql")
            cls.at27 = pg_live.upgrade_past_provisioned(cls.db, cls.owner_login, target=27, past_reserved=True)
            for name in pg_live.STORE_PROVISIONING:
                if name != "provision-native-notes-stats.sql":
                    cls.superuser_script(name)
        except BaseException:
            cls.cleanup()
            raise

    @classmethod
    def owner_login(cls):
        return pg_live.login_retry(lambda: cls.db.connect_as(cls.owner, cls.password))

    @classmethod
    def superuser_script(cls, name):
        with cls.db.connect(autocommit=True) as connection:
            connection.execute((pg_live.TARGET_ROLES / name).read_text("utf-8"))

    @classmethod
    def cleanup(cls):
        cls.db.drop()
        admin = pg_live.admin_connection()
        try:
            pg_live.drop_roles(admin, pg_live.STORE_LOGINS + pg_live.CAPABILITY_ROLES + pg_live.PROVISION_ROLES)
        finally:
            admin.close()

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    def owners(self):
        with self.db.connect() as su:
            return {fn: su.execute("SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE oid=%s::regprocedure", (fn,)).fetchone()[0]
                    for fn in REPLACED}

    def test_the_operator_upgrade_from_27(self):
        self.assertEqual(self.at27["version"], 27)
        before = self.owners()
        self.assertEqual(before, {REPLACED[0]: "relaybrain_native_owner", REPLACED[1]: "relaybrain_native_owner",
                                  REPLACED[2]: "relaybrain_capability_owner"})
        # Without the hand-back the migration refuses itself and nothing is applied.
        with self.owner_login() as connection:
            with self.assertRaises(mr.MigrationFailed) as caught:
                mr.Runner(connection).upgrade()
        self.assertIn("requires ownership", str(caught.exception))
        with self.owner_login() as connection:
            self.assertEqual(mr.Runner(connection).status()["version"], 27)
        # The documented procedure.
        head = max(mr.migrations.REGISTRY)
        with self.db.connect(autocommit=True) as su:
            for fn in REPLACED:
                su.execute(f"ALTER FUNCTION {fn} OWNER TO relaybrain_migration_owner")
            if head >= 40:
                for sig in (
                    "rb_model.ensure_projection_index(uuid,uuid)",
                    "rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)",
                ):
                    if su.execute("SELECT to_regprocedure(%s) IS NOT NULL", (sig,)).fetchone()[0]:
                        su.execute(f"ALTER FUNCTION {sig} OWNER TO relaybrain_migration_owner")
        with self.owner_login() as connection:
            self.assertEqual(mr.Runner(connection).upgrade()["version"], head)
        self.superuser_script("provision-cutover.sql")
        self.superuser_script("provision-native-notes-stats.sql")
        if head >= 40:
            self.superuser_script("provision-store-capabilities.sql")
        with self.owner_login() as connection:
            self.assertEqual(mr.Runner(connection).verify(), {"version": head, "verified": True})
        self.assertEqual(self.owners(), before)
        with self.db.connect() as su:
            for role, fn, expected in (("relaybrain_native", REPLACED[0], True), ("relaybrain_native", REPLACED[1], True),
                                       ("relaybrain_lifecycle", REPLACED[2], True), ("relaybrain_native", CODEMAP_SCOPE, False),
                                       ("relaybrain_lifecycle", CODEMAP_SCOPE, False)):
                with self.subTest(role=role, function=fn):
                    self.assertIs(su.execute("SELECT has_function_privilege(%s,%s,'EXECUTE')", (role, fn)).fetchone()[0], expected)


if __name__ == "__main__":
    unittest.main()
