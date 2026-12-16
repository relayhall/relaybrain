"""Owner ruling E1439 (1) on a real PostgreSQL 16, through the served HTTP door: imported private Fabric objects stay
owner-only; personal consents and every other grant do not reach them (card 029705b4; D-41; Verifier V-184).

Skipped unless RB_TEST_PG_DSN names a disposable PostgreSQL 16 + pgvector (tests/support/pg_live.py). The database is
built the operator's way (every registered migration, provision-import.sql); the S4 importer fills the native store from
the fake broker (support/vault_fixture.py) as test_import_alias_live does; then the native source is built the
production way AFTER act B (capability mode on the native login, no `kf` driver) and served by native.application.
Every read goes over HTTP with a signed assertion.

The world: Alice owns her personal compartment A. It holds, imported from `knowledge/users/alice/`, the note `private.md`
(it links to the shared note alpha), the note `secret.md` and the attachment ATT_PRIV; and, written natively after the
cut, the note NATIVE (it links to alpha too) and the text document NATIVE_DOC. Readers of A other than Alice:
- Bob holds a personal read consent from Alice (lifecycle personal_consents);
- Carol holds an operator read grant on A through the group `grp-readers`;
- Dave is an administrator (`adm`) in the same group;
- Erin holds a Project grant only (A is not in her scope at all).

Proofs, for every read path (get, the alias get of the old `kf:` ref, attachments, search, the notes door's links,
backlinks, list (rows and clusters) and edges, the neighbourhood, own statistics):
- Alice reads every imported object of A;
- Bob, Carol, Dave and Erin are refused each imported object with the answer of an unknown id, and no answer names it;
- the native note and document of A still follow A's grants (Bob, Carol and Dave read them; Erin does not);
- the two 0034 store functions answer the bound native login only (another chain: 42501; a ref of another shape:
  23514; the governor login holds no EXECUTE), and a store whose import map is provisioned but whose rule is not
  fails closed (503) for every reader but the owner.
Aggregates and walks (list clusters, the neighbourhood, own statistics) leave out a compartment holding imported objects
the caller may not read, so A's native objects drop out of those for Bob, Carol and Dave too (fail closed).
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
CFG = "cfg-owner-only"
CHAN = "channel-secret-owner-only-live"
CAROL = "33333333-3333-4333-8333-333333333333"
DAVE = "44444444-4444-4444-8444-444444444444"
ERIN = "66666666-6666-4666-8666-666666666666"
READERS = "77777777-7777-4777-8777-777777777777"
PRIV_NOTE = "kf:knowledge/users/alice/private.md"
SECRET_NOTE = "kf:knowledge/users/alice/secret.md"
PRIV_ATT = "kf:attachment/" + ATT_PRIV
SECRET_WORD = "quokkaprivatissimum"
NATIVE_WORD = "quokkanativeword"
REFUSED = {"protocol_version": 2, "status": "refused", "code": "refused"}
KEYWORD_ONLY_DRIVERS = ({"type": "lexical"}, {"type": "keyword-only"})
OTHERS = ("sub-bob", "sub-carol", "sub-dave", "sub-erin")
GRANTED = ("sub-bob", "sub-carol", "sub-dave")          # A is in their scope, not as their own


@unittest.skipUnless(DSN, "RB_TEST_PG_DSN not set")
class OwnerOnlyLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from relaybrain import ingest, runtime_pg, vault_import
        from relaybrain.foundation.postgres import access_release as rel, lifecycle
        from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor
        from relaybrain.foundation.postgres.final_access import register_synthetic_segment
        from relaybrain.foundation.postgres.native import application
        from relaybrain.foundation.postgres.protocols import Deployment
        from relaybrain.foundation.postgres.runtime_config import Resources
        cls.psycopg, cls.lifecycle = psycopg, lifecycle
        cls.db = pg_live.OperatorDatabase("rb_owneronly_")
        cls.dir = tempfile.mkdtemp(prefix="rb-owner-only-live-")
        cls.vault = vf.FakeVault()
        populate(cls.vault)
        cls.vault.put("knowledge/users/alice/secret.md",
                      "---\ntitle: Secret plan\n---\nThe %s plan stays with Alice.\n" % SECRET_WORD)
        cls.broker = vf.FakeBroker(cls.vault)
        cls.constructed = None
        try:
            cls.db.superuser_script("provision-import.sql")
            for role in ("relaybrain_lifecycle", "relaybrain_native", "relaybrain_channel", "relaybrain_governor",
                         "relaybrain_ingest"):
                cls.db.passwords[role] = secrets.token_hex(16)
                cls.db._password(psycopg.sql, role)
            cls.dep, cls.chain = str(uuid.uuid4()), str(uuid.uuid4())
            cls.lc_key, cls.assert_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
            cls.generation = 0
            with pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner")) as owner:
                lifecycle.bootstrap(owner, cls.dep, ISS, AUD)
            with cls.db.connect() as su:
                register_synthetic_segment(su, cls.dep, cls.chain, hashlib.sha256(b"owner-only-manifest").hexdigest())
            with cls.db.connect(autocommit=True) as su:
                with su.transaction():
                    su.execute("INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,"
                               "minimum_lifetime) VALUES('relaybrain_lifecycle',%s,%s,60)", (cls.dep, CFG))
                    su.execute("INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id)"
                               " VALUES('relaybrain_native',%s,%s)", (cls.dep, cls.chain))
                    su.execute("INSERT INTO rb_access.channel_logins(login_name,deployment_id,chain_id)"
                               " VALUES('relaybrain_channel',%s,%s)", (cls.dep, cls.chain))
            cls.apply_snapshot()

            # the S4 import, as relaybrain-import-vault runs it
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
                owner.execute("SELECT rb_import.open_session(%s,'owner-only live import')", (cls.dep,))
                owner.commit()
            store = vault_import.PgStore(cls.dep, cls.files["relaybrain_governor"], cls.cas)
            source = vault_import.build_source(cfg, store.writer)
            try:
                cls.report = vault_import.run_import(source, store, base_owner=vf.BASE_OWNER, now=NOW,
                                                     attachment_ids=[ATT_TXT, ATT_PRIV])
            finally:
                source.driver.close()
            assert cls.report["counts"]["created"] >= 8, cls.report["counts"]

            # Alice's personal compartment and the two objects written natively after the cut
            cls.A = cls.su_one("SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND"
                               " kind='personal' AND stable_id=%s", (cls.dep, vf.ALICE))
            cls.alpha = cls.su_one("SELECT note_ref FROM rb_import.ref_map WHERE deployment_id=%s AND kf_ref=%s",
                                   (cls.dep, "kf:knowledge/shared/alpha.md"))
            cls.native_note = cls.write_native_note()
            cls.native_doc = cls.write_native_document()

            # one pass of the relaybrain-ingest note indexer: every note (imported and native) gets keyword rows
            with cls.db.login("relaybrain_ingest") as ing:
                indexed = ingest.NoteIndexWorker(ing, cls.dep, cas_root=cls.cas).cycle()
            assert indexed["failed"] == 0 and indexed["indexed"] >= 8, indexed

            # the native source AFTER act B: capability mode, no kf driver, keyword search
            cls.bounds = rel.ClockBounds(2_000_000_000, 2_000_000_000, 500, 1_000_000, 500_000_000)
            cls.monitor = DisciplineMonitor(cls.bounds, "host-oo", "primary-oo")
            cls.refresh_clock()
            cls.pools = runtime_pg.Pools(cls.db.login_conninfo("relaybrain_native"),
                                         cls.db.login_conninfo("relaybrain_channel"), Resources())
            cls.constructed = runtime_pg.build_native(
                pools=cls.pools, deployment=Deployment(cls.dep, ISS, AUD), chain=cls.chain,
                public_keys={"k1": cls.assert_key.public_key()}, channel_secret=CHAN, cas=cls.cas,
                categories=["relaybrain:note"], bounds=cls.bounds, monitor=cls.monitor, capability_mode=True,
                login="relaybrain_native", drivers_config=KEYWORD_ONLY_DRIVERS)
            assert not any(getattr(d, "ref_prefix", None) == "kf:" for d in cls.constructed.source.drivers)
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
    def su_one(cls, sql, params=()):
        with cls.db.connect(autocommit=True) as c:
            return c.execute(sql, params).fetchone()[0]

    @classmethod
    def refresh_clock(cls):
        from relaybrain.foundation.postgres.clock_monitor import Observation
        now = time.monotonic_ns()
        valid = now + 600_000_000_000
        cls.monitor.update(Observation("host-oo", now, valid, 1_000, 10, True),
                           Observation("primary-oo", now, valid, 1_000, 10, True))

    @classmethod
    def apply_snapshot(cls, consent=True):
        import jwt
        from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer
        cls.generation += 1
        now = int(time.time())
        accounts = [(vf.ALICE, "sub-alice"), (vf.BOB, "sub-bob"), (CAROL, "sub-carol"), (DAVE, "sub-dave"),
                    (ERIN, "sub-erin")]
        payload = {"schema_version": 2, "iss": ISS, "aud": AUD, "iat": now, "exp": now + 60,
                   "generation": cls.generation, "complete": True, "source_config_version": CFG,
                   "actor_ref": "owner-only-test",
                   "accounts": [{"id": a, "label": s, "active": True, "assertion_sub": s} for a, s in accounts],
                   "groups": [{"id": READERS, "assertion_grp": "grp-readers", "active": True}],
                   "projects": [{"id": vf.PROJECT, "label": "Project", "active": True, "grants": [
                       {"subject_type": "user", "subject_id": vf.ALICE, "operation": "read", "consent_ref": "c-1"},
                       {"subject_type": "user", "subject_id": ERIN, "operation": "read", "consent_ref": "c-2"}]}],
                   "group_spaces": [],
                   "personal_consents": [{"owner_id": vf.ALICE, "reader_id": vf.BOB, "consent_ref": "consent-1"}]
                   if consent else [],
                   "shared_writers": [{"scope": "organisation", "accounts": [vf.ALICE]}]}
        raw = jwt.encode(payload, cls.lc_key, algorithm="EdDSA",
                         headers={"kid": "k1", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
        adm = cls.lifecycle.Admission(60, 10, 1, 1, 1, 121)
        with cls.db.login("relaybrain_lifecycle") as lc:
            with CapabilityLifecycleConsumer(lc, cls.dep, {"k1": cls.lc_key.public_key()}, ISS, AUD, CFG, adm) as c:
                assert c.receive(raw).get("generation") == cls.generation
        if getattr(cls, "A", None) is not None:
            cls.operator_grant()

    @classmethod
    def operator_grant(cls):
        """An operator's read grant on Alice's compartment to the group grp-readers (RelayBrain-side provenance)."""
        with cls.db.connect(autocommit=True) as su:
            su.execute("INSERT INTO rb_authority.compartment_grants(deployment_id,compartment_id,subject_type,subject_id,"
                       "operation,provenance,consent_ref,group_id) VALUES(%s,%s,'group',%s,'read','operator','op-1',%s)"
                       " ON CONFLICT DO NOTHING", (cls.dep, cls.A, READERS, READERS))

    @classmethod
    def write_native_note(cls):
        """A note Alice writes natively in her own compartment after the cut (the 0017 door, as the governor), linking
        to the shared note alpha."""
        from relaybrain.foundation import blobstore
        from relaybrain.foundation.postgres import notes, publication, revisions
        from psycopg.rows import dict_row
        raw = ("# Native note\n\nWritten after the cut: %s. See [alpha](rb:link/%s).\n"
               % (NATIVE_WORD, "1" * 32)).encode()
        ref, digest = notes.new_note_ref(), hashlib.sha256(raw).hexdigest()
        with cls.db.login("relaybrain_governor", row_factory=dict_row) as c:
            with c.transaction():
                blobstore.CasWriter(cls.cas).put(c, raw, "text/markdown")
                c.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,"
                          "title,kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,'Native note','docs',"
                          "%s,1,false)", (cls.dep, ref, cls.A, digest, len(raw), notes.note_category("note")))
                c.execute("INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,"
                          "authority,project_id,task_id,tombstoned) VALUES(%s,%s,%s,'note',%s,%s,'human-authored',NULL,"
                          "NULL,false)", (cls.dep, ref, cls.A, vf.ALICE, "relaybrain/" + vf.ALICE))
                revisions.record(c, cls.dep, ref, 1, digest, publication.revision_id(cls.dep, ref, 1, digest))
                version = c.execute("SELECT publication_version FROM rb_publication.heads WHERE deployment_id=%s AND"
                                    " ref=%s", (cls.dep, cls.alpha)).fetchone()["publication_version"]
                c.execute("INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,"
                          "cited_revision,anchor_text) VALUES(%s,%s,1,%s,'note',%s,%s,'alpha')",
                          (cls.dep, ref, "rb:link/" + "1" * 32, cls.alpha, str(version)))
                c.execute("INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,'notes/index')", (str(uuid.uuid4()),))
        return ref

    @classmethod
    def write_native_document(cls):
        """A text document Alice uploads natively in her own compartment after the cut (the 0022 door's row shape)."""
        from relaybrain.foundation import blobstore
        from relaybrain.foundation.postgres import publication, revisions
        from psycopg.rows import dict_row
        raw = b"native document text\n"
        ref, digest = "doc/" + secrets.token_hex(16), hashlib.sha256(raw).hexdigest()
        with cls.db.login("relaybrain_governor", row_factory=dict_row) as c:
            with c.transaction():
                blobstore.CasWriter(cls.cas).put(c, raw, "text/plain")
                c.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,"
                          "title,kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,'native.txt','docs',"
                          "'relaybrain:document',1,false)", (cls.dep, ref, cls.A, digest, len(raw)))
                revisions.record(c, cls.dep, ref, 1, digest, publication.revision_id(cls.dep, ref, 1, digest))
                c.execute("INSERT INTO rb_documents.documents(deployment_id,ref,compartment_id,owner_account,captured_by,"
                          "authority,media_type,byte_length,original_filename,digestion_state,review_paused,tombstoned,"
                          "erased) VALUES(%s,%s,%s,%s,%s,'human-authored','text/plain',%s,'native.txt','queued',false,"
                          "false,false)", (cls.dep, ref, cls.A, vf.ALICE, "relaybrain/" + vf.ALICE, len(raw)))
        return ref

    def setUp(self):
        self.refresh_clock()
        self.apply_snapshot()       # the snapshot lives 60 s; each test starts with a fresh one

    # ---- helpers
    def assertion(self, sub):
        import jwt
        now = int(time.time())
        claims = {"iss": ISS, "aud": AUD, "sub": sub, "jti": secrets.token_hex(8), "act": "relayhall-core",
                  "grp": ["grp-readers"] if sub in ("sub-carol", "sub-dave") else [],
                  "iat": now, "nbf": now - 10, "exp": now + 30}
        if sub == "sub-dave":
            claims["adm"] = True
        return jwt.encode(claims, self.assert_key, algorithm="EdDSA",
                          headers={"kid": "k1", "typ": "rh-knowledge-assertion+jwt"})

    def mapped(self, kf_ref):
        return self.su_one("SELECT note_ref FROM rb_import.ref_map WHERE deployment_id=%s AND kf_ref=%s",
                           (self.dep, kf_ref))

    def post(self, path, body):
        from starlette.testclient import TestClient
        with TestClient(self.app) as client:
            response = client.post(path, headers={"authorization": "Bearer " + CHAN}, json=body)
        return response.status_code, response.json()

    def get(self, sub, ref, compartment=None):
        return self.post("/knowledge/get", {
            "protocol_version": 2, "assertion": self.assertion(sub), "ref": ref,
            "compartment_id": compartment or self.A, "limitBytes": 262144, "filter": {"version": 2, "kinds": ["docs"]}})

    def notes(self, op, sub, **extra):
        return self.post("/knowledge/notes/" + op, {
            "protocol_version": 2, "assertion": self.assertion(sub), "filter": {"version": 2, "kinds": ["docs"]},
            **extra})

    def search(self, sub, q):
        status, answer = self.post("/knowledge/search", {
            "protocol_version": 2, "assertion": self.assertion(sub), "q": q, "limit": 8,
            "filter": {"version": 2, "kinds": ["docs"]}})
        self.assertEqual(status, 200, answer)
        return [r["ref"] for r in answer["results"]]

    def imported(self):
        """The native refs of A's imported objects (note, note, attachment), from the map."""
        return [self.mapped(PRIV_NOTE), self.mapped(SECRET_NOTE), self.mapped(PRIV_ATT)]

    def unknown(self, sub):
        """The answer to an id nobody holds, in A: what every hidden object must answer."""
        return self.get(sub, "note/" + secrets.token_hex(16))

    # ---- get, the alias get and attachments
    def test_get_the_owner_reads_every_imported_object_and_every_other_reader_gets_the_unknown_id_answer(self):
        for ref in self.imported():
            status, answer = self.get("sub-alice", ref)
            self.assertEqual((status, answer.get("status")), (200, "content"), (ref, answer))
        for sub in OTHERS:
            unknown = self.unknown(sub)
            self.assertEqual(unknown, (200, REFUSED))
            for ref in self.imported():
                self.assertEqual(self.get(sub, ref), unknown, (sub, ref))

    def test_the_alias_get_of_the_old_kf_ref_is_owner_only_too(self):
        for kf_ref in (PRIV_NOTE, SECRET_NOTE, PRIV_ATT):
            status, answer = self.get("sub-alice", kf_ref)
            self.assertEqual((status, answer.get("status")), (200, "content"), (kf_ref, answer))
            for sub in OTHERS:
                self.assertEqual(self.get(sub, kf_ref), (200, REFUSED), (sub, kf_ref))

    def test_native_objects_of_the_same_compartment_still_follow_its_grants(self):
        for ref in (self.native_note, self.native_doc):
            for sub in ("sub-alice",) + GRANTED:
                status, answer = self.get(sub, ref)
                self.assertEqual((status, answer.get("status")), (200, "content"), (sub, ref, answer))
                data = base64.b64decode(answer["content_base64"])
                self.assertEqual(hashlib.sha256(data).hexdigest(), answer["sha256"])
            self.assertEqual(self.get("sub-erin", ref), (200, REFUSED))

    # ---- search
    def test_search_never_returns_an_imported_object_to_another_reader(self):
        secret = self.mapped(SECRET_NOTE)
        self.assertIn(secret, self.search("sub-alice", SECRET_WORD))
        for sub in OTHERS:
            self.assertEqual(self.search(sub, SECRET_WORD), [], sub)
        for sub in ("sub-alice",) + GRANTED:
            self.assertIn(self.native_note, self.search(sub, NATIVE_WORD), sub)
        self.assertEqual(self.search("sub-erin", NATIVE_WORD), [])

    # ---- the notes door
    def test_links_from_an_imported_note_answer_the_unknown_id_answer(self):
        priv = self.mapped(PRIV_NOTE)
        status, answer = self.notes("links", "sub-alice", ref=priv, compartment_id=self.A)
        self.assertEqual((status, answer["status"]), (200, "links"), answer)
        self.assertIn(self.alpha, [x["ref"] for x in answer["links"]])
        for sub in OTHERS:
            unknown = self.notes("links", sub, ref="note/" + secrets.token_hex(16), compartment_id=self.A)
            self.assertEqual(unknown, (200, REFUSED))
            self.assertEqual(self.notes("links", sub, ref=priv, compartment_id=self.A), unknown, sub)
        status, answer = self.notes("links", "sub-bob", ref=self.native_note, compartment_id=self.A)
        self.assertEqual([x["ref"] for x in answer["links"]], [self.alpha], answer)

    def test_backlinks_never_name_an_imported_note_to_another_reader(self):
        shared = self.su_one("SELECT compartment_id::text FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
                             (self.dep, self.alpha))
        priv = self.mapped(PRIV_NOTE)
        status, answer = self.notes("backlinks", "sub-alice", ref=self.alpha, compartment_id=shared)
        self.assertEqual(status, 200, answer)
        self.assertTrue({priv, self.native_note} <= {x["ref"] for x in answer["backlinks"]}, answer)
        for sub in GRANTED:
            status, answer = self.notes("backlinks", sub, ref=self.alpha, compartment_id=shared)
            refs = {x["ref"] for x in answer["backlinks"]}
            self.assertNotIn(priv, refs, sub)
            self.assertIn(self.native_note, refs, sub)
            self.assertNotIn("Mine", str(answer))
        status, answer = self.notes("backlinks", "sub-erin", ref=self.alpha, compartment_id=shared)
        self.assertFalse({priv, self.native_note} & {x["ref"] for x in answer["backlinks"]})

    def test_list_rows_and_clusters_never_name_an_imported_object_to_another_reader(self):
        imported = set(self.imported())
        status, answer = self.notes("list", "sub-alice", compartment_id=self.A)
        self.assertEqual(status, 200, answer)
        self.assertTrue(imported | {self.native_note, self.native_doc} <= {x["ref"] for x in answer["notes"]}, answer)
        for sub in GRANTED:
            status, answer = self.notes("list", sub, compartment_id=self.A)
            refs = {x["ref"] for x in answer["notes"]}
            self.assertFalse(refs & imported, (sub, answer))
            self.assertTrue({self.native_note, self.native_doc} <= refs, (sub, answer))
            self.assertNotIn("Secret plan", str(answer))
            status, grouped = self.notes("list", sub, group="compartment")
            self.assertEqual(status, 200, grouped)
            self.assertFalse(refs & imported)
            self.assertFalse(imported & {x["ref"] for x in grouped["notes"]}, sub)
            # an aggregate over A would count Alice's imported objects: A is left out of the clusters (fail closed)
            self.assertNotIn(self.A, [c.get("compartment") for c in grouped["clusters"]], (sub, grouped["clusters"]))
        status, grouped = self.notes("list", "sub-alice", group="compartment")
        self.assertIn(self.A, [c.get("compartment") for c in grouped["clusters"]])

    def test_edges_never_name_an_imported_note_to_another_reader(self):
        priv = self.mapped(PRIV_NOTE)
        refs = [priv, self.alpha, self.native_note]
        status, answer = self.notes("edges", "sub-alice", refs=refs)
        self.assertEqual(status, 200, answer)
        self.assertIn({"from": priv, "to": self.alpha}, answer["edges"])
        self.assertIn({"from": self.native_note, "to": self.alpha}, answer["edges"])
        for sub in GRANTED:
            status, answer = self.notes("edges", sub, refs=refs)
            self.assertFalse([e for e in answer["edges"] if priv in (e["from"], e["to"])], (sub, answer))
            self.assertIn({"from": self.native_note, "to": self.alpha}, answer["edges"], sub)

    def test_the_neighbourhood_never_walks_to_or_through_an_imported_note_of_another_reader(self):
        shared = self.su_one("SELECT compartment_id::text FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
                             (self.dep, self.alpha))
        priv = self.mapped(PRIV_NOTE)
        body = {"ref": self.alpha, "compartment_id": shared, "depth": 2}
        status, answer = self.notes("neighbourhood", "sub-alice", **body)
        self.assertEqual((status, answer.get("status")), (200, "neighbourhood"), answer)
        self.assertIn(priv, [n["ref"] for n in answer["nodes"]])
        for sub in GRANTED:
            status, answer = self.notes("neighbourhood", sub, **body)
            self.assertEqual((status, answer.get("status")), (200, "neighbourhood"), answer)
            self.assertNotIn(priv, [n["ref"] for n in answer["nodes"]], sub)
            self.assertNotIn("Mine", str(answer))
        # the start itself: an imported note answers like an unknown id
        for sub in OTHERS:
            self.assertEqual(self.notes("neighbourhood", sub, ref=priv, compartment_id=self.A), (200, REFUSED), sub)

    # ---- own statistics
    def test_own_statistics_count_nothing_of_a_compartment_holding_imported_objects_of_another_owner(self):
        def own(sub):
            status, answer = self.post("/knowledge/stats", {
                "protocol_version": 2, "audience": "own", "stats_version": 2, "assertion": self.assertion(sub),
                "filter": {"version": 2, "kinds": ["docs"]}})
            self.assertEqual(status, 200, answer)
            return answer["readable"]
        with_consent = own("sub-bob")
        self.apply_snapshot(consent=False)
        without = own("sub-bob")
        self.assertEqual(with_consent, without)
        alice = own("sub-alice")
        self.assertGreater(alice["notes"], without["notes"])


    # ---- the store functions (migration 0034)
    def test_the_store_functions_answer_the_bound_native_login_only(self):
        from psycopg.rows import dict_row
        priv = self.mapped(PRIV_NOTE)
        with self.db.login("relaybrain_native", row_factory=dict_row) as c:
            rows = c.execute("SELECT ref, compartment_id::text AS c FROM rb_import.owner_only_refs(%s,%s,%s::text[])",
                             (self.dep, self.chain, [priv, self.native_note])).fetchall()
            self.assertEqual(rows, [{"ref": priv, "c": self.A}])
            rows = c.execute("SELECT compartment_id::text AS c FROM rb_import.owner_only_compartments(%s,%s,%s::uuid[])",
                             (self.dep, self.chain, [self.A])).fetchall()
            self.assertEqual(rows, [{"c": self.A}])
            c.rollback()
            for sql, arg in (("SELECT * FROM rb_import.owner_only_refs(%s,%s,%s::text[])", [priv]),
                             ("SELECT * FROM rb_import.owner_only_compartments(%s,%s,%s::uuid[])", [self.A])):
                with self.assertRaises(self.psycopg.Error) as caught:
                    c.execute(sql, (self.dep, str(uuid.uuid4()), arg)).fetchall()
                self.assertEqual(caught.exception.sqlstate, "42501")
                self.assertIn("import owner-only binding", str(caught.exception))
                c.rollback()
            with self.assertRaises(self.psycopg.Error) as caught:
                c.execute("SELECT * FROM rb_import.owner_only_refs(%s,%s,%s::text[])",
                          (self.dep, self.chain, ["kf:knowledge/users/alice/private.md"])).fetchall()
            self.assertEqual(caught.exception.sqlstate, "23514")
            c.rollback()
        with pg_live.login_retry(lambda: self.db.login("relaybrain_governor")) as c:
            with self.assertRaises(self.psycopg.Error) as caught:
                c.execute("SELECT * FROM rb_import.owner_only_refs(%s,%s,%s::text[])", (self.dep, self.chain, [priv]))
            self.assertEqual(caught.exception.sqlstate, "42501")             # no EXECUTE: only the native login has it
            c.rollback()


    def test_a_store_with_the_import_map_but_without_the_rule_fails_closed(self):
        """0034 applied but its grant missing (provision-import.sql not re-run): every read that would ask the rule is
        refused as unavailable, never answered as if nothing were imported; the owner's own reads need no question."""
        fn = "rb_import.owner_only_refs(uuid,uuid,text[])"
        with self.db.connect(autocommit=True) as su:
            su.execute("REVOKE EXECUTE ON FUNCTION %s FROM relaybrain_native" % fn)
        try:
            for ref in self.imported() + [self.native_note]:
                status, answer = self.get("sub-bob", ref)
                self.assertNotEqual(answer.get("status"), "content", (ref, status, answer))
                self.assertEqual(status, 503, (ref, answer))
            status, answer = self.get("sub-alice", self.mapped(PRIV_NOTE))
            self.assertEqual((status, answer.get("status")), (200, "content"), answer)
        finally:
            with self.db.connect(autocommit=True) as su:
                su.execute("GRANT EXECUTE ON FUNCTION %s TO relaybrain_native" % fn)
        status, answer = self.get("sub-bob", self.native_note)
        self.assertEqual((status, answer.get("status")), (200, "content"), answer)

    def test_revoking_both_mapped_ref_and_0034_or_schema_usage_fails_closed_when_ref_map_has_rows(self):
        """V-210 item (1): if the native login holds neither mapped_ref nor 0034 functions while ref_map has rows
        (even with USAGE on rb_import revoked), non-owner reads fail closed (503) on both warm and fresh connections."""
        from relaybrain.foundation.postgres import owner_only
        fns = (
            "rb_import.owner_only_refs(uuid,uuid,text[])",
            "rb_import.owner_only_compartments(uuid,uuid,uuid[])",
            "rb_import.mapped_ref(uuid,uuid,text)",
        )
        with self.db.connect(autocommit=True) as su:
            for fn in fns:
                su.execute("REVOKE EXECUTE ON FUNCTION %s FROM relaybrain_native" % fn)
            su.execute("REVOKE USAGE ON SCHEMA rb_import FROM relaybrain_native")
        try:
            # 1) Warm pooled connections (whose privilege error invalidates cache -> 503)
            for ref in self.imported() + [self.native_note]:
                status, answer = self.get("sub-bob", ref)
                self.assertNotEqual(answer.get("status"), "content", (ref, status, answer))
                self.assertEqual(status, 503, (ref, answer))
            # 2) Clear cache so CAP_PRESENT_SQL itself executes with m=0, n=0 and must still see r=True -> 503.
            owner_only.clear_presence_cache()
            for ref in (self.mapped(PRIV_NOTE), self.native_note):
                status, answer = self.get("sub-bob", ref)
                self.assertEqual(status, 503, (ref, answer))
            # Owner still reads their own imported private note without invoking owner_only functions.
            status, answer = self.get("sub-alice", self.mapped(PRIV_NOTE))
            self.assertEqual((status, answer.get("status")), (200, "content"), answer)
        finally:
            owner_only.clear_presence_cache()
            with self.db.connect(autocommit=True) as su:
                su.execute("GRANT USAGE ON SCHEMA rb_import TO relaybrain_native")
                for fn in fns:
                    su.execute("GRANT EXECUTE ON FUNCTION %s TO relaybrain_native" % fn)
        status, answer = self.get("sub-bob", self.native_note)
        self.assertEqual((status, answer.get("status")), (200, "content"), answer)


if __name__ == "__main__":
    unittest.main()
