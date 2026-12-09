"""Act B items N2, N3 and the parity access element (N5) on a real PostgreSQL 16, through the command line.

Skipped unless RB_TEST_PG_DSN names a disposable PostgreSQL 16 + pgvector (tests/support/pg_live.py). The database is
built the operator's way (every registered migration through 0034, provision-import.sql); a lifecycle snapshot applies
two Accounts and one Project, so the native scope is the Guardian's own (rb_access.native_scope_v2 on the native
login); the S4 importer fills the native store from the fake broker (support/vault_fixture.py), whose relay write door
then receives the reverse export.

Proofs:
- `parity`: RESULT PASS with the access element; its reader model agrees, for every Account and every mapped item,
  with the Guardian's real scope (owned compartments for the Fabric's owner-only items; for the native read, the
  scope's compartments, and its owned ones where the store's real owner-only function, rb_import.owner_only_refs on
  the native login, covers the object: owner ruling E1439 (1)) - the outside anchor of the element; after a personal
  consent the element still PASSES (the native read keeps the imported private items owner-only, with no exemption)
  and the real scope agrees;
- `ref-map-export`: the file holds every map row with refs, categories and digests (the native ones = the heads), no
  body, and is what the S3 gate loads;
- `reverse`: a dry run sends nothing; --apply captures a note written natively after the cut through preview + commit,
  records its map row through the governor's door (0033 accepts it), and a re-run exports nothing.
"""
import datetime
import hashlib
import json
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
ISS, AUD, CFG = "https://core.invalid", "relaybrain-source", "cfg-actb"


@unittest.skipUnless(DSN, "RB_TEST_PG_DSN not set")
class ActBLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from relaybrain import vault_import
        from relaybrain.foundation.postgres import lifecycle
        cls.psycopg, cls.lifecycle, cls.vault_import = psycopg, lifecycle, vault_import
        cls.db = pg_live.OperatorDatabase("rb_actb_")
        cls.dir = tempfile.mkdtemp(prefix="rb-actb-live-")
        cls.vault = vf.FakeVault()
        populate(cls.vault)
        cls.broker = vf.FakeBroker(cls.vault)
        try:
            cls.db.superuser_script("provision-import.sql")
            for role in ("relaybrain_lifecycle", "relaybrain_native", "relaybrain_governor"):
                cls.db.passwords[role] = secrets.token_hex(16)
                cls.db._password(psycopg.sql, role)
            cls.dep, cls.chain = str(uuid.uuid4()), str(uuid.uuid4())
            cls.lc_key = Ed25519PrivateKey.generate()
            cls.generation = 0
            with pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner")) as owner:
                lifecycle.bootstrap(owner, cls.dep, ISS, AUD)
            from relaybrain.foundation.postgres.final_access import register_synthetic_segment
            with cls.db.connect() as su:
                register_synthetic_segment(su, cls.dep, cls.chain, hashlib.sha256(b"actb-manifest").hexdigest())
            with cls.db.connect(autocommit=True) as su:
                su.execute("INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,"
                           "minimum_lifetime) VALUES('relaybrain_lifecycle',%s,%s,60)", (cls.dep, CFG))
                su.execute("INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id)"
                           " VALUES('relaybrain_native',%s,%s)", (cls.dep, cls.chain))
            cls.apply_snapshot()
            cls.files = {}
            for role in ("relaybrain_governor", "relaybrain_migration_owner"):
                path = os.path.join(cls.dir, role + ".conninfo")
                with open(path, "w") as handle:
                    handle.write(cls.db.login_conninfo(role))
                os.chmod(path, 0o600)
                cls.files[role] = path
            cls.cred, cls.write_cred = os.path.join(cls.dir, "kf.credential"), os.path.join(cls.dir, "kf-write.credential")
            for path, value in ((cls.cred, vf.CREDENTIAL), (cls.write_cred, vf.WRITE_CREDENTIAL)):
                with open(path, "w") as handle:
                    handle.write(value)
            cls.cas = os.path.join(cls.dir, "cas")
            os.mkdir(cls.cas)
            cls.cfg = {"deployment_id": cls.dep, "write_conninfo_file": cls.files["relaybrain_governor"],
                       "parity_conninfo_file": cls.files["relaybrain_migration_owner"], "cas_root": cls.cas,
                       "base_owner_account": vf.BASE_OWNER, "kf": vf.kf_settings(cls.broker.url, cls.cred),
                       "reverse_credential_file": cls.write_cred}
            cls.cfg_file = os.path.join(cls.dir, "import.json")
            with open(cls.cfg_file, "w") as handle:
                json.dump(cls.cfg, handle)
            session = cls.owner_one("SELECT rb_import.open_session(%s,'actb live import') AS id", (cls.dep,))["id"]
            store = vault_import.PgStore(cls.dep, cls.files["relaybrain_governor"], cls.cas)
            source = vault_import.build_source(cls.cfg, store.writer)
            try:
                cls.report = vault_import.run_import(source, store, base_owner=vf.BASE_OWNER, now=NOW,
                                                     attachment_ids=[ATT_TXT, ATT_PRIV])
            finally:
                source.driver.close()
            cls.owner_one("SELECT rb_import.close_session(%s,%s) AS at", (cls.dep, session))
            cls.import_report = os.path.join(cls.dir, "import-report.json")
            with open(cls.import_report, "w") as handle:
                json.dump(cls.report, handle, default=str)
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
        from psycopg.rows import dict_row
        with pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner", row_factory=dict_row)) as c:
            row = c.execute(sql, params).fetchone()
            c.commit()
        return row

    @classmethod
    def apply_snapshot(cls, consents=(), inactive=()):
        import jwt
        from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer
        cls.generation += 1
        now = int(time.time())
        payload = {"schema_version": 2, "iss": ISS, "aud": AUD, "iat": now, "exp": now + 60,
                   "generation": cls.generation, "complete": True, "source_config_version": CFG, "actor_ref": "actb",
                   "accounts": [{"id": vf.ALICE, "label": "Alice", "active": True, "assertion_sub": "sub-alice"},
                                {"id": vf.BOB, "label": "Bob", "active": True, "assertion_sub": "sub-bob"}]
                   + [{"id": a, "label": "Inactive", "active": False, "assertion_sub": "sub-" + a} for a in inactive],
                   "groups": [],
                   "projects": [{"id": vf.PROJECT, "label": "Project", "active": True, "grants": [
                       {"subject_type": "user", "subject_id": vf.ALICE, "operation": "read", "consent_ref": "c-1"}]}],
                   "group_spaces": [],
                   "personal_consents": [{"owner_id": o, "reader_id": r, "consent_ref": "consent-%d" % i}
                                         for i, (o, r) in enumerate(consents)],
                   "shared_writers": [{"scope": "organisation", "accounts": [vf.ALICE]}]}
        raw = jwt.encode(payload, cls.lc_key, algorithm="EdDSA",
                         headers={"kid": "k1", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
        adm = cls.lifecycle.Admission(60, 10, 1, 1, 1, 121)
        with cls.db.login("relaybrain_lifecycle") as lc:
            with CapabilityLifecycleConsumer(lc, cls.dep, {"k1": cls.lc_key.public_key()}, ISS, AUD, CFG, adm) as c:
                assert c.receive(raw).get("generation") == cls.generation

    def setUp(self):
        self.apply_snapshot()

    def su(self, sql, params=()):
        with self.db.connect(autocommit=True) as c:
            cur = c.execute(sql, params)
            return cur.fetchall() if cur.description else None

    def path(self, name):
        return os.path.join(self.dir, "%s-%s.json" % (name, uuid.uuid4().hex[:8]))

    def main(self, *argv):
        from contextlib import redirect_stdout
        import io
        out = io.StringIO()
        with redirect_stdout(out):
            rc = self.vault_import.main(list(argv))
        return rc, out.getvalue()

    def real_scope(self, sub):
        """The Guardian's own scope for an Account: native_scope_v2 on the native login (NativeRepository.scope)."""
        from relaybrain.foundation.postgres import native_repository
        from relaybrain.foundation.postgres.protocols import Deployment, VerifiedClaims
        from psycopg.rows import dict_row
        repo = native_repository.NativeRepository(self.dep, self.chain)
        with self.db.login("relaybrain_native", row_factory=dict_row) as c:
            with c.cursor() as cur:
                scope = repo.scope(cur, VerifiedClaims(ISS, AUD, sub, ()), Deployment(self.dep, ISS, AUD))
            c.rollback()
        return set(scope.compartment_ids), set(scope.owned_compartment_ids)

    def native_owner_only(self, refs):
        """The native refs the store's own owner-only function covers, asked on the native login (the read path's call)."""
        from psycopg.rows import dict_row
        with self.db.login("relaybrain_native", row_factory=dict_row) as c:
            rows = c.execute("SELECT ref FROM rb_import.owner_only_refs(%s,%s,%s::text[])",
                             (self.dep, self.chain, sorted(refs))).fetchall()
            c.rollback()
        return {r["ref"] for r in rows}

    def items(self):
        """{kf_ref: (Fabric compartment, Fabric owner-only, native compartment or None, held, native owner-only)} from
        the import's own view and the store's own owner-only function."""
        from relaybrain import vault_import
        from relaybrain.drivers import fabric
        store = vault_import.PgStore(self.dep, self.files["relaybrain_governor"], self.cas)
        source = vault_import.build_source(self.cfg, store.writer)
        out = {}
        rows = self.su("SELECT m.kf_ref, h.compartment_id::text, (h.tombstoned OR coalesce(d.review_paused,false)),"
                       " m.note_ref FROM rb_import.ref_map m JOIN rb_publication.heads h"
                       " ON h.deployment_id=m.deployment_id AND h.ref=m.note_ref LEFT JOIN rb_documents.documents d"
                       " ON d.deployment_id=m.deployment_id AND d.ref=m.note_ref WHERE m.deployment_id=%s", (self.dep,))
        covered = self.native_owner_only({row[3] for row in rows})
        try:
            for row in rows:
                kf_ref, native_cid, hidden, note_ref = row
                if kf_ref.startswith(fabric.ATTACHMENT_REF_PREFIX):
                    meta = source.attachment_meta(kf_ref[len(fabric.ATTACHMENT_REF_PREFIX):])
                    out[kf_ref] = (str(meta["compartment"]), meta["owner_only"], None if hidden else native_cid, hidden,
                                   note_ref in covered)
                else:
                    path = fabric.ref_path(kf_ref)
                    text, _raw, _sha, mapped = source.note(path)
                    meta, _t, _s = fabric.title_and_snippet(path, text)
                    where = source.compartment(path, mapped, meta)
                    out[kf_ref] = (str(where[0]), bool(where[2]), None if hidden else native_cid, False, note_ref in covered)
        finally:
            source.driver.close()
        return out

    def parity(self):
        report = self.path("parity")
        rc, text = self.main("parity", "--config", self.cfg_file, "--import-report", self.import_report,
                             "--report", report)
        with open(report) as handle:
            return rc, text, json.load(handle)

    # ---- the access element and its outside anchor
    def anchor(self, result):
        """Per Account and item: the element's reader sets say what the Guardian's real scope says."""
        from relaybrain import vault_parity
        access = result["elements"]["access"]
        items = self.items()
        per_account = {r["account"]: (r["readable_before"], r["readable_after"])
                       for r in access["accounts"]["per_account"]}
        for account, sub in ((vf.ALICE, "sub-alice"), (vf.BOB, "sub-bob")):
            ids, owned = self.real_scope(sub)
            before = {k for k, (cid, owner_only, _n, held, _no) in items.items() if not held
                      and cid in ids and (not owner_only or cid in owned)}
            after = {k for k, (_c, _o, native_cid, held, native_oo) in items.items() if not held
                     and native_cid in ids and (not native_oo or native_cid in owned)}
            self.assertEqual(per_account[account], (len(before), len(after)), account)
            mism = {m["kf_ref"] for m in access["mismatched"]}
            self.assertEqual(before ^ after <= mism, True, (account, before ^ after, mism))
        return items

    def test_parity_passes_with_the_access_element_and_agrees_with_the_real_scope(self):
        rc, text, result = self.parity()
        self.assertEqual((rc, result["result"]), (0, "PASS"), text)
        self.assertEqual(result["elements"]["access"]["status"], "PASS")
        self.assertIn("access       PASS", text)
        items = self.anchor(result)
        self.assertEqual(result["elements"]["access"]["items"], len([i for i in items.values() if not i[3]]))

    def test_a_personal_consent_keeps_the_owner_only_items_and_the_access_element_passes(self):
        """E1439 (1): a personal consent no longer widens an imported private item natively; the element passes with no
        exemption, and the real scope plus the store's real owner-only function agree."""
        self.apply_snapshot(consents=[(vf.ALICE, vf.BOB)])
        rc, text, result = self.parity()
        self.assertEqual((rc, result["result"], result["elements"]["access"]["status"]), (0, "PASS", "PASS"), text)
        self.assertEqual(result["elements"]["access"]["mismatched"], [])
        items = self.anchor(result)
        covered = {k for k, i in items.items() if i[4]}
        self.assertEqual(covered, {"kf:knowledge/users/alice/private.md", "kf:attachment/" + ATT_PRIV})
        ids, owned = self.real_scope("sub-bob")
        alice_personal = self.su("SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND"
                                 " kind='personal' AND stable_id=%s", (self.dep, vf.ALICE))[0][0]
        self.assertIn(alice_personal, ids)                 # the consent: Bob's real scope holds Alice's compartment
        self.assertNotIn(alice_personal, owned)            # ... but not as his own (the Fabric's owner-only rule)

    def test_a_consent_to_an_inactive_account_widens_nothing(self):
        carol = "55555555-5555-4555-8555-555555555555"
        self.apply_snapshot(consents=[(vf.ALICE, carol)], inactive=[carol])
        alice_personal = self.su("SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND"
                                 " kind='personal' AND stable_id=%s", (self.dep, vf.ALICE))[0][0]
        self.assertEqual(self.su("SELECT count(*) FROM rb_authority.compartment_grants WHERE deployment_id=%s AND"
                                 " compartment_id=%s AND subject_id=%s AND operation='read'",
                                 (self.dep, alice_personal, carol))[0][0], 1)
        rc, text, result = self.parity()
        self.assertEqual((rc, result["elements"]["access"]["status"]), (0, "PASS"), text)
        self.assertEqual(result["elements"]["access"]["accounts"]["total"], 2)
        # the reader model itself: the inactive Account holds a grant row but is no reader (since E1439 (1) the imported
        # private items are owner-only on both sides, so the element alone no longer shows this)
        from relaybrain import vault_parity
        reader = vault_parity.PgReader(self.cfg)
        try:
            readers = reader.compartment_readers()[alice_personal]["readers"]
        finally:
            reader.close()
        self.assertEqual(readers, ["user:" + vf.ALICE])

    # ---- the ref-map export
    def test_the_ref_map_export_is_every_row_with_digests_and_no_body(self):
        out = self.path("ref-map")
        rc, text = self.main("ref-map-export", "--config", self.cfg_file, "--out", out)
        self.assertEqual(rc, 0, text)
        with open(out, encoding="utf-8") as handle:
            raw = handle.read()
        doc = json.loads(raw)
        table = {r[0]: r[1:] for r in self.su(
            "SELECT m.kf_ref, m.note_ref, m.target_kind, m.kf_category, m.kf_content_sha256, h.content_sha256"
            " FROM rb_import.ref_map m JOIN rb_publication.heads h ON h.deployment_id=m.deployment_id"
            " AND h.ref=m.note_ref WHERE m.deployment_id=%s", (self.dep,))}
        self.assertEqual((doc["format"], doc["deployment_id"], doc["counts"]["rows"]),
                         ("relaybrain-ref-map-export/1", self.dep, len(table)))
        for row in doc["rows"]:
            self.assertEqual((row["note_ref"], row["target_kind"], row["kf_category"], row["kf_content_sha256"]),
                             table[row["kf_ref"]][:4])
            if row["native_content_sha256"] is not None:
                self.assertEqual(row["native_content_sha256"], table[row["kf_ref"]][4])
        self.assertNotIn("Back to", raw)               # beta's body
        self.assertNotIn("Project note.", raw)         # tagged's body
        with self.assertRaises(self.vault_import.ImportRefused):
            self.main("ref-map-export", "--config", self.cfg_file, "--out", out)      # never overwrites a file

    # ---- the reverse export
    def native_note_after_the_cut(self, title, body):
        """A note the Governor writes natively after the cut, through the 0017 door as relaybrain_governor."""
        from relaybrain.foundation import blobstore
        from relaybrain.foundation.postgres import notes, publication, revisions
        shared = self.su("SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND kind='base'"
                         " AND stable_id='kf:shared'", (self.dep,))[0][0]
        raw = ("---\ntitle: %s\ndate: 2026-12-06T11:00:00Z\nupdated: 2026-12-06T11:00:00Z\ntype: note\ntags: []\n"
               "visibility: shared\nauthority: agent-derived\nconfidence: stated\ncaptured-by: relaybrain/%s\n"
               "owner: %s\nai-first: true\n---\n\n%s\n" % (json.dumps(title), vf.ALICE, vf.ALICE, body)).encode()
        ref, digest = notes.new_note_ref(), hashlib.sha256(raw).hexdigest()
        from psycopg.rows import dict_row
        cas = blobstore.CasWriter(self.cas)
        with self.db.login("relaybrain_governor", row_factory=dict_row) as c:
            with c.transaction():
                cas.put(c, raw, "text/markdown")
                c.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,"
                          "title,kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,%s,'docs',%s,1,false)",
                          (self.dep, ref, shared, digest, len(raw), title, notes.note_category("note")))
                c.execute("INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,"
                          "authority,project_id,task_id,tombstoned) VALUES(%s,%s,%s,'note',%s,%s,'agent-derived',NULL,"
                          "NULL,false)", (self.dep, ref, shared, vf.ALICE, "relaybrain/" + vf.ALICE))
                revisions.record(c, self.dep, ref, 1, digest, publication.revision_id(self.dep, ref, 1, digest))
        return ref, digest

    def test_z_reverse_dry_run_then_apply_then_nothing_twice(self):
        """Last: it adds a Fabric note and a map row the parity tests above do not expect."""
        cut = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) - datetime.timedelta(seconds=1)
        since = cut.strftime("%Y-%m-%dT%H:%M:%SZ")
        ref, digest = self.native_note_after_the_cut("Written after the cut", "Native body after the cut.")
        writes = len(self.vault.writes)
        dry = self.path("reverse-dry")
        rc, text = self.main("reverse", "--config", self.cfg_file, "--since", since, "--report", dry)
        with open(dry) as handle:
            report = json.load(handle)
        self.assertEqual((rc, report["dry_run"], report["counts"]["captured"]), (0, True, 1), text)
        self.assertEqual(len(self.vault.writes), writes)
        self.assertEqual(self.su("SELECT count(*) FROM rb_import.ref_map WHERE deployment_id=%s AND note_ref=%s",
                                 (self.dep, ref))[0][0], 0)
        done = self.path("reverse-apply")
        rc, text = self.main("reverse", "--config", self.cfg_file, "--since", since, "--apply", "--report", done)
        with open(done) as handle:
            report = json.load(handle)
        self.assertEqual((rc, report["dry_run"], report["counts"]["captured"], report["counts"]["refused"]),
                         (0, False, 1, 0), text)
        entry = report["captured"][0]
        path = entry["kf_ref"][len("kf:"):]
        self.assertTrue(path.startswith("knowledge/shared/"), path)
        self.assertTrue(self.vault.notes[path]["text"].endswith("\n\nNative body after the cut.\n"))
        self.assertEqual({w[0] for w in self.vault.writes[writes:]}, {"/v1/capture/preview", "/v1/write/commit"})
        row = self.su("SELECT note_ref, target_kind, kf_category, kf_content_sha256, native_content_sha256,"
                      " native_version FROM rb_import.ref_map WHERE deployment_id=%s AND kf_ref=%s",
                      (self.dep, entry["kf_ref"]))[0]
        self.assertEqual(row, (ref, "note", "kf:shared",
                               hashlib.sha256(self.vault.notes[path]["text"].encode()).hexdigest(), digest, 1))
        again = self.path("reverse-again")
        rc, _text = self.main("reverse", "--config", self.cfg_file, "--since", since, "--apply", "--report", again)
        with open(again) as handle:
            self.assertEqual(json.load(handle)["counts"]["candidates"], 0)
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
