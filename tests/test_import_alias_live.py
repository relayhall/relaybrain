"""Act B item N1 on a real PostgreSQL 16, through the served HTTP door: old `kf:` refs after the cut (design 4.3, 4.6).

Skipped unless RB_TEST_PG_DSN names a disposable PostgreSQL 16 + pgvector (tests/support/pg_live.py). The database is
built the operator's way (every registered migration through 0033, provision-import.sql), a lifecycle snapshot applies
two Accounts and one Project, and the S4 importer fills the native store from the fake broker (support/vault_fixture.py)
exactly as test_vault_import_live does. Then the native source is built the production way AFTER act B: capability mode
on the native login, no `kf` driver (runtime_pg.build_native), served by native.application; every get goes over HTTP
(starlette TestClient) with a signed assertion, through the Guardian, the native scope, the final re-check
(final_access.finalize) and the audited response.

Proofs (design 4.6 tests (a), on the RelayBrain side of the seam):
- a get on a mapped `kf:` ref answers the mapped native object's CURRENT bytes, in the handle's compartment, under the
  ORIGINAL category, and the answer passes the checks the core's validateV2KnowledgeContent applies against the
  pre-cut pinned version (category declared by it, compartment id = the handle's, kind in the filter, bytes = sha256);
- a pinned filter naming the old category passes the final re-check; one naming another category is refused;
- the native scope decides: Bob is refused Alice's private note and its attachment; Alice reads both;
- an unmapped `kf:` ref, a wrong compartment, a held (G1) attachment and a retired native note answer refused;
- a continuation started on the Fabric bytes answers content_changed (design 4.6 item 3);
- the map read is the bound definer: a direct-mode reader without 0033's grants has no map (fail closed).
"""
import base64
import hashlib
import os
import secrets
import shutil
import tempfile
import time
import unittest
import uuid

from support import pg_live
from support import vault_fixture as vf
from test_vault_import import ATT_PRIV, ATT_TXT, NOW, populate

DSN = pg_live.dsn()
ISS = "https://core.invalid"
AUD = "relaybrain-source"
CFG = "cfg-alias"
CHAN = "channel-secret-alias-live"
ATT_PDF = "att_" + "a" * 26
# The categories the PRE-CUT descriptor version declared (the KF driver's, plus its attachment category): what an old
# handle's pinned version lets the core accept.
PINNED_CATEGORIES = ("kf:private", "kf:project", "kf:shared", "kf:source", "kf:public", "kf:group", "kf:attachment")


@unittest.skipUnless(DSN, "RB_TEST_PG_DSN not set")
class ImportAliasLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from relaybrain import runtime_pg, vault_import
        from relaybrain.foundation.postgres import access_release as rel, lifecycle
        from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor
        from relaybrain.foundation.postgres.final_access import register_synthetic_segment
        from relaybrain.foundation.postgres.native import application
        from relaybrain.foundation.postgres.protocols import Deployment
        from relaybrain.foundation.postgres.runtime_config import Resources
        cls.psycopg, cls.lifecycle = psycopg, lifecycle
        cls.db = pg_live.OperatorDatabase("rb_alias_")
        cls.dir = tempfile.mkdtemp(prefix="rb-alias-live-")
        cls.vault = vf.FakeVault()
        populate(cls.vault)
        cls.broker = vf.FakeBroker(cls.vault)
        cls.constructed = None
        try:
            cls.db.superuser_script("provision-import.sql")
            for role in ("relaybrain_lifecycle", "relaybrain_native", "relaybrain_channel", "relaybrain_governor"):
                cls.db.passwords[role] = secrets.token_hex(16)
                cls.db._password(psycopg.sql, role)
            cls.dep, cls.chain = str(uuid.uuid4()), str(uuid.uuid4())
            cls.lc_key, cls.assert_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
            cls.generation = 0
            with pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner")) as owner:
                lifecycle.bootstrap(owner, cls.dep, ISS, AUD)
            with cls.db.connect() as su:
                register_synthetic_segment(su, cls.dep, cls.chain, hashlib.sha256(b"alias-manifest").hexdigest())
            with cls.db.connect(autocommit=True) as su:
                with su.transaction():
                    su.execute("INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,"
                               "minimum_lifetime) VALUES('relaybrain_lifecycle',%s,%s,60)", (cls.dep, CFG))
                    su.execute("INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id)"
                               " VALUES('relaybrain_native',%s,%s)", (cls.dep, cls.chain))
                    su.execute("INSERT INTO rb_access.channel_logins(login_name,deployment_id,chain_id)"
                               " VALUES('relaybrain_channel',%s,%s)", (cls.dep, cls.chain))
            cls.apply_snapshot()

            # the S4 import, as relaybrain-import-vault runs it (test_vault_import_live's wiring)
            cls.files = {}
            for role in ("relaybrain_governor", "relaybrain_migration_owner"):
                path = os.path.join(cls.dir, role + ".conninfo")
                with open(path, "w") as handle:
                    handle.write(cls.db.login_conninfo(role))
                os.chmod(path, 0o600)
                cls.files[role] = path
            cred = os.path.join(cls.dir, "kf.credential")
            with open(cred, "w") as handle:
                handle.write(vf.CREDENTIAL)
            cls.cas = os.path.join(cls.dir, "cas")
            os.mkdir(cls.cas)
            cfg = {"deployment_id": cls.dep, "write_conninfo_file": cls.files["relaybrain_governor"],
                   "parity_conninfo_file": cls.files["relaybrain_migration_owner"], "cas_root": cls.cas,
                   "base_owner_account": vf.BASE_OWNER, "kf": vf.kf_settings(cls.broker.url, cred)}
            with pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner")) as owner:
                owner.execute("SELECT rb_import.open_session(%s,'alias live import')", (cls.dep,))
                owner.commit()
            store = vault_import.PgStore(cls.dep, cls.files["relaybrain_governor"], cls.cas)
            source = vault_import.build_source(cfg, store.writer)
            try:
                cls.report = vault_import.run_import(source, store, base_owner=vf.BASE_OWNER, now=NOW,
                                                     attachment_ids=[ATT_TXT, ATT_PRIV])
            finally:
                source.driver.close()
            assert cls.report["counts"]["created"] >= 7, cls.report["counts"]

            # the native source AFTER act B: capability mode, no kf driver, no kf:* category
            cls.bounds = rel.ClockBounds(2_000_000_000, 2_000_000_000, 500, 1_000_000, 500_000_000)
            cls.monitor = DisciplineMonitor(cls.bounds, "host-alias", "primary-alias")
            cls.refresh_clock()
            cls.pools = runtime_pg.Pools(cls.db.login_conninfo("relaybrain_native"),
                                         cls.db.login_conninfo("relaybrain_channel"), Resources())
            cls.constructed = runtime_pg.build_native(
                pools=cls.pools, deployment=Deployment(cls.dep, ISS, AUD), chain=cls.chain,
                public_keys={"k1": cls.assert_key.public_key()}, channel_secret=CHAN, cas=cls.cas,
                categories=["relaybrain:note"], bounds=cls.bounds, monitor=cls.monitor, capability_mode=True,
                login="relaybrain_native")
            assert not any(getattr(d, "ref_prefix", None) == "kf:" for d in cls.constructed.source.drivers)
            assert not any(c.startswith("kf:") for c in cls.constructed.source.categories)
            cls.app = application(cls.constructed.source)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            if cls.__dict__.get("constructed") is not None:
                cls.constructed.close()
        finally:
            try:
                cls.broker.close()
            finally:
                shutil.rmtree(cls.dir, ignore_errors=True)
                cls.db.drop()

    @classmethod
    def refresh_clock(cls):
        from relaybrain.foundation.postgres.clock_monitor import Observation
        now = time.monotonic_ns()
        valid = now + 600_000_000_000
        cls.monitor.update(Observation("host-alias", now, valid, 1_000, 10, True),
                           Observation("primary-alias", now, valid, 1_000, 10, True))

    @classmethod
    def apply_snapshot(cls):
        import jwt
        from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer
        cls.generation += 1
        now = int(time.time())
        payload = {"schema_version": 2, "iss": ISS, "aud": AUD, "iat": now, "exp": now + 60,
                   "generation": cls.generation, "complete": True, "source_config_version": CFG,
                   "actor_ref": "alias-test",
                   "accounts": [{"id": vf.ALICE, "label": "Alice", "active": True, "assertion_sub": "sub-alice"},
                                {"id": vf.BOB, "label": "Bob", "active": True, "assertion_sub": "sub-bob"}],
                   "groups": [],
                   "projects": [{"id": vf.PROJECT, "label": "Project", "active": True, "grants": [
                       {"subject_type": "user", "subject_id": vf.ALICE, "operation": "read", "consent_ref": "c-1"}]}],
                   "group_spaces": [], "personal_consents": [],
                   "shared_writers": [{"scope": "organisation", "accounts": [vf.ALICE]}]}
        raw = jwt.encode(payload, cls.lc_key, algorithm="EdDSA",
                         headers={"kid": "k1", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
        adm = cls.lifecycle.Admission(60, 10, 1, 1, 1, 121)
        with cls.db.login("relaybrain_lifecycle") as lc:
            with CapabilityLifecycleConsumer(lc, cls.dep, {"k1": cls.lc_key.public_key()}, ISS, AUD, CFG, adm) as c:
                assert c.receive(raw).get("generation") == cls.generation

    def setUp(self):
        self.refresh_clock()
        self.apply_snapshot()       # the snapshot lives 60 s; each test starts with a fresh one

    # ---- helpers
    def assertion(self, sub):
        import jwt
        now = int(time.time())
        return jwt.encode({"iss": ISS, "aud": AUD, "sub": sub, "jti": secrets.token_hex(8), "act": "relayhall-core",
                           "grp": [], "iat": now, "nbf": now - 10, "exp": now + 30},
                          self.assert_key, algorithm="EdDSA", headers={"kid": "k1", "typ": "rh-knowledge-assertion+jwt"})

    def su(self, sql, params=()):
        with self.db.connect(autocommit=True) as c:
            cur = c.execute(sql, params)
            return cur.fetchall() if cur.description else None

    def mapping(self, kf_ref):
        rows = self.su("SELECT m.note_ref, m.kf_category, h.compartment_id::text, h.content_sha256, h.category"
                       " FROM rb_import.ref_map m JOIN rb_publication.heads h ON h.deployment_id=m.deployment_id"
                       " AND h.ref=m.note_ref WHERE m.deployment_id=%s AND m.kf_ref=%s", (self.dep, kf_ref))
        return rows[0] if rows else None

    def get(self, sub, ref, compartment, categories=None, **extra):
        from starlette.testclient import TestClient
        flt = {"version": 2, "kinds": ["docs"]}
        if categories is not None:
            flt["categories"] = list(categories)
        body = {"protocol_version": 2, "assertion": self.assertion(sub), "ref": ref, "compartment_id": compartment,
                "limitBytes": 262144, "filter": flt, **extra}
        with TestClient(self.app) as client:
            response = client.post("/knowledge/get", headers={"authorization": "Bearer " + CHAN}, json=body)
        return response.status_code, response.json()

    def assert_core_accepts(self, answer, compartment, pinned_filter_categories=None):
        """The checks the core's validateV2KnowledgeContent runs on a v2 get answer against the handle's PINNED
        descriptor version (KnowledgeGetExecutor.ts), restated on the answer this source sent."""
        from relaybrain.service import validate
        validate("sourceGetResponse", answer)
        self.assertEqual(answer["status"], "content")
        self.assertEqual(answer["compartment"]["id"], compartment)
        self.assertIn(answer["category"], PINNED_CATEGORIES)
        if pinned_filter_categories is not None:
            self.assertIn(answer["category"], pinned_filter_categories)
        self.assertEqual(answer["contentKind"], "docs")
        data = base64.b64decode(answer["content_base64"])
        self.assertEqual((answer["offset"], answer["byteLength"], answer["totalBytes"], answer["truncated"]),
                         (0, len(data), len(data), False))
        self.assertEqual(hashlib.sha256(data).hexdigest(), answer["sha256"])
        self.assertNotIn("superseded", answer)
        return data

    # ---- tests
    def test_a_mapped_shared_note_answers_its_native_bytes_under_the_old_category(self):
        kf_ref = "kf:knowledge/shared/alpha.md"
        note_ref, category, compartment, digest, native_category = self.mapping(kf_ref)
        self.assertEqual((category, native_category[:16]), ("kf:shared", "relaybrain:note-"))
        for sub in ("sub-alice", "sub-bob"):
            status, answer = self.get(sub, kf_ref, compartment)
            self.assertEqual(status, 200, answer)
            data = self.assert_core_accepts(answer, compartment)
            self.assertEqual(answer["category"], "kf:shared")
            self.assertEqual(answer["sha256"], digest)              # the native head, not the Fabric bytes
            self.assertIn(b"](rb:link/", data)                      # pass 2's governed links: the native version
        # the same object under its native ref answers the same bytes under its native category
        status, native = self.get("sub-bob", note_ref, compartment)
        self.assertEqual((status, native["category"], native["sha256"]), (200, native_category, digest))

    def test_a_pinned_filter_naming_the_old_category_passes_the_final_recheck(self):
        kf_ref = "kf:knowledge/shared/beta.md"
        _n, _c, compartment, digest, _nc = self.mapping(kf_ref)
        status, answer = self.get("sub-bob", kf_ref, compartment, categories=["kf:shared", "kf:public"])
        self.assertEqual(status, 200, answer)
        self.assert_core_accepts(answer, compartment, ["kf:shared", "kf:public"])
        self.assertEqual(answer["sha256"], digest)
        status, answer = self.get("sub-bob", kf_ref, compartment, categories=["kf:private"])
        self.assertEqual((status, answer), (200, {"protocol_version": 2, "status": "refused", "code": "refused"}))

    def test_the_native_scope_decides_who_reads_a_private_note_and_its_attachment(self):
        for kf_ref, category in (("kf:knowledge/users/alice/private.md", "kf:private"),
                                 ("kf:attachment/" + ATT_PRIV, "kf:attachment")):
            _n, mapped_category, compartment, digest, _nc = self.mapping(kf_ref)
            self.assertEqual(mapped_category, category)
            status, answer = self.get("sub-alice", kf_ref, compartment)
            self.assertEqual(status, 200, answer)
            self.assert_core_accepts(answer, compartment)
            self.assertEqual((answer["category"], answer["sha256"]), (category, digest))
            status, answer = self.get("sub-bob", kf_ref, compartment)
            self.assertEqual((status, answer["status"], answer.get("code")), (200, "refused", "refused"))

    def test_a_text_attachment_answers_its_original_bytes(self):
        kf_ref = "kf:attachment/" + ATT_TXT
        _n, _c, compartment, digest, native_category = self.mapping(kf_ref)
        self.assertEqual(native_category, "relaybrain:document")
        status, answer = self.get("sub-bob", kf_ref, compartment)
        self.assertEqual(status, 200, answer)
        data = self.assert_core_accepts(answer, compartment)
        self.assertEqual((answer["category"], data), ("kf:attachment", b"plain text attachment\n"))

    def test_refusals_answer_like_an_absent_ref(self):
        refused = {"protocol_version": 2, "status": "refused", "code": "refused"}
        _n, _c, shared, _d, _nc = self.mapping("kf:knowledge/shared/alpha.md")
        held = self.mapping("kf:attachment/" + ATT_PDF)
        cases = [("kf:knowledge/shared/never-imported.md", shared),       # unmapped
                 ("kf:knowledge/shared/alpha.md", str(uuid.uuid4())),      # not the handle's compartment
                 ("kf:knowledge/shared/old.md", shared)]                    # tombstoned in the Fabric, never imported
        if held is not None:
            cases.append(("kf:attachment/" + ATT_PDF, held[2]))           # held for review (G1)
        for kf_ref, compartment in cases:
            status, answer = self.get("sub-alice", kf_ref, compartment)
            self.assertEqual((status, answer), (200, refused), kf_ref)

    def test_a_continuation_started_on_the_fabric_bytes_answers_content_changed(self):
        kf_ref = "kf:knowledge/shared/alpha.md"
        _n, _c, compartment, _d, _nc = self.mapping(kf_ref)
        fabric_sha = hashlib.sha256(self.vault.notes["knowledge/shared/alpha.md"]["text"].encode()).hexdigest()
        status, answer = self.get("sub-alice", kf_ref, compartment, continueFrom=10, contentHash=fabric_sha)
        self.assertEqual((status, answer), (200, {"protocol_version": 2, "status": "refused", "code": "content_changed"}))

    def test_the_map_is_read_through_the_bound_definer_only(self):
        from relaybrain.foundation.postgres import import_alias, native_repository
        repo = native_repository.NativeRepository(self.dep, self.chain)
        with self.db.login("relaybrain_native") as c:
            alias = import_alias.lookup(c, self.dep, self.chain, "kf:knowledge/shared/gamma.md", repo)
            self.assertEqual((alias.target_kind, alias.kf_category), ("note", "kf:shared"))
            self.assertIsNone(import_alias.lookup(c, self.dep, self.chain, "kf:knowledge/shared/not-mapped.md", repo))
            c.rollback()
            # another chain is not this login's binding: the definer refuses (42501), never answers
            with self.assertRaises(self.psycopg.Error) as ctx:
                import_alias.lookup(c, self.dep, str(uuid.uuid4()), "kf:knowledge/shared/gamma.md", repo)
            self.assertEqual(ctx.exception.sqlstate, "42501")
            c.rollback()
            # direct mode on the native login: the table itself is not readable by it, so there is no map
            self.assertIsNone(import_alias.lookup(c, self.dep, self.chain, "kf:knowledge/shared/gamma.md", None))
            c.rollback()
        with self.db.connect() as su:
            alias = import_alias.lookup(su, self.dep, None, "kf:knowledge/shared/gamma.md", None)
            self.assertEqual(alias.target_kind, "note")

    def test_zz_a_retired_native_note_answers_refused(self):
        kf_ref = "kf:knowledge/shared/gamma.md"
        note_ref, _c, compartment, _d, _nc = self.mapping(kf_ref)
        self.assertEqual(self.get("sub-alice", kf_ref, compartment)[1]["status"], "content")
        with self.db.connect(autocommit=True) as su:
            with su.transaction():
                su.execute("SET LOCAL session_replication_role=replica")
                su.execute("UPDATE rb_publication.heads SET tombstoned=true WHERE deployment_id=%s AND ref=%s",
                           (self.dep, note_ref))
        status, answer = self.get("sub-alice", kf_ref, compartment)
        self.assertEqual((status, answer["status"]), (200, "refused"))


if __name__ == "__main__":
    unittest.main()
