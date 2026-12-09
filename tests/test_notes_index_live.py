"""Live PostgreSQL 16 proof of E1126 FAIL 2: a committed native note is keyword-indexed through the governor's
'notes/index' outbox row, and a keyword-only deployment answers meaning search with explicit fallback metadata.

Skipped unless RB_TEST_PG_DSN names a disposable server (tests/support/pg_live.py). The database is built the operator's
way (pg_live.OperatorDatabase: every registered migration and its provisioning files), so every statement below runs
under the real grants: the note is written as relaybrain_governor exactly as governor_native.NativeTarget.write_note
writes it (CAS file + object row, head, note row, revision, ONE outbox row 'notes/index'); the indexer runs as
relaybrain_ingest (ingest.NoteIndexWorker, the loop runtime_pg_ingest.main runs); the search runs as relaybrain_native
through /knowledge/search with the api.json driver list `relaybrain install embedder --keyword-only` writes.

Clean-room acceptance before the fix: the outbox row stayed unconsumed (no job, no lease) for 8+ minutes, the note had
no keyword chunk, keyword search answered results [] and meaning search answered a bare complete [] with no fallback.
"""
import hashlib
import secrets
import shutil
import tempfile
import time
import unittest
import uuid
from types import SimpleNamespace

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient

from relaybrain import ingest, runtime_pg, runtime_pg_ingest
from relaybrain.foundation import blobstore
from relaybrain.foundation.postgres import (
    clock_monitor,
    governor_authority,
    lifecycle,
    notes as pg_notes,
    publication,
    revisions,
)
from relaybrain.foundation.postgres.access_release import ClockBounds
from relaybrain.foundation.postgres.deployment_config import Resources
from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer
from relaybrain.foundation.postgres.protocols import Deployment
from relaybrain.governor_native import OUTBOX_KIND
from support import pg_live
from test_unified_native_a3_live import register_synthetic_segment

CHAN_SECRET = "n" * 40
ISS = "urn:relayhall:notes-index-test"
AUD = "relaybrain:notes-index-test"
ALICE_ID = "11111111-1111-4111-8111-11111111aaaa"
BOB_ID = "22222222-2222-4222-8222-22222222bbbb"
PROJ_ID = "33333333-3333-4333-8333-33333333cccc"
CFG_VER = "cfg-notes-index"
KEYWORD_ONLY_DRIVERS = ({"type": "lexical"}, {"type": "keyword-only"})


@unittest.skipUnless(pg_live.dsn(), "RB_TEST_PG_DSN not set")
class NotesIndexOutboxLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        cls.psycopg = psycopg
        cls.db = pg_live.OperatorDatabase("rb_notesidx_")
        cls.workdir = tempfile.mkdtemp(prefix="rb-notes-index-live-")
        try:
            cls.su = cls.db.connect(autocommit=True)
            for role in ("relaybrain_native", "relaybrain_channel", "relaybrain_lifecycle", "relaybrain_governor",
                         "relaybrain_ingest"):
                cls.db.passwords[role] = secrets.token_hex(16)
                cls.db._password(psycopg.sql, role)
            cls.dep = str(uuid.uuid4())
            cls.chain = str(uuid.uuid4())
            cls.lc_key = Ed25519PrivateKey.generate()
            cls.assert_key = Ed25519PrivateKey.generate()
            cls.bounds = ClockBounds(2_000_000_000, 2_000_000_000, 500, 1_000_000, 500_000_000)
            with pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner")) as owner_conn:
                lifecycle.bootstrap(owner_conn, cls.dep, ISS, AUD)
            with cls.db.connect() as su_seg:
                register_synthetic_segment(su_seg, cls.dep, cls.chain, hashlib.sha256(b"notes-index-manifest").hexdigest())
            with cls.su.transaction():
                cls.su.execute("INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id)"
                               " VALUES('relaybrain_native',%s,%s)", (cls.dep, cls.chain))
                cls.su.execute("INSERT INTO rb_access.channel_logins(login_name,deployment_id,chain_id)"
                               " VALUES('relaybrain_channel',%s,%s)", (cls.dep, cls.chain))
                cls.su.execute("INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,"
                               "minimum_lifetime) VALUES('relaybrain_lifecycle',%s,%s,60)", (cls.dep, CFG_VER))
            now = int(time.time())
            snapshot = {
                "schema_version": 2, "iss": ISS, "aud": AUD, "iat": now, "exp": now + 60, "generation": 1,
                "complete": True, "source_config_version": CFG_VER, "actor_ref": "notes-index-test",
                "accounts": [
                    {"id": ALICE_ID, "label": "Alice", "active": True, "assertion_sub": "sub-alice"},
                    {"id": BOB_ID, "label": "Bob", "active": True, "assertion_sub": "sub-bob"},
                ],
                "groups": [],
                "projects": [{"id": PROJ_ID, "label": "Project Alpha", "active": True, "grants": [
                    {"subject_type": "user", "subject_id": ALICE_ID, "operation": "read", "consent_ref": "c-1"}]}],
                "group_spaces": [], "personal_consents": [],
                "shared_writers": [{"scope": "organisation", "accounts": [ALICE_ID]}],
            }
            raw_snap = jwt.encode(snapshot, cls.lc_key, algorithm="EdDSA",
                                  headers={"kid": "lk1", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
            adm = lifecycle.Admission(60, 10, 1, 1, 1, 121)
            with cls.db.login("relaybrain_lifecycle") as lc_conn:
                with CapabilityLifecycleConsumer(lc_conn, cls.dep, {"lk1": cls.lc_key.public_key()}, ISS, AUD,
                                                 CFG_VER, adm) as consumer:
                    assert consumer.receive(raw_snap).get("generation") == 1
            pg_auth = governor_authority.PgGovernorAuthority(cls.dep, ISS, AUD, lambda: cls.db.login("relaybrain_governor"))
            cls.shared_cid = pg_auth.ensure_kf_bases()["shared"]
            cls.proj_cid = str(cls.su.execute(
                "SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND kind='project' AND stable_id=%s",
                (cls.dep, PROJ_ID)).fetchone()[0])
            cls.monitor = clock_monitor.DisciplineMonitor(cls.bounds, "host-nix", "primary-nix")
            now_ns = time.monotonic_ns()
            cls.monitor.update(
                clock_monitor.Observation("host-nix", now_ns, now_ns + 120_000_000_000, 0, 0, True),
                clock_monitor.Observation("primary-nix", now_ns, now_ns + 120_000_000_000, 0, 0, True),
            )
            cls.pools = runtime_pg.Pools(cls.db.login_conninfo("relaybrain_native"),
                                         cls.db.login_conninfo("relaybrain_channel"), Resources())
            cls.built = runtime_pg.build_native(
                pools=cls.pools, deployment=Deployment(cls.dep, ISS, AUD), chain=cls.chain,
                public_keys={"k1": cls.assert_key.public_key()}, channel_secret=CHAN_SECRET, cas=cls.workdir,
                categories=["relaybrain:note"], bounds=cls.bounds, monitor=cls.monitor, capability_mode=True,
                login="relaybrain_native", drivers_config=KEYWORD_ONLY_DRIVERS,
            )
            cls.ingest_conn = cls.db.login("relaybrain_ingest")
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "ingest_conn"):
            try:
                cls.ingest_conn.close()
            except Exception:
                pass
        if hasattr(cls, "built"):
            try:
                cls.built.close()
            except Exception:
                pass
        elif hasattr(cls, "pools"):
            try:
                cls.pools.close()
            except Exception:
                pass
        if hasattr(cls, "su"):
            try:
                cls.su.close()
            except Exception:
                pass
        if hasattr(cls, "db"):
            cls.db.drop()
        if hasattr(cls, "workdir"):
            shutil.rmtree(cls.workdir, ignore_errors=True)

    # ---- helpers ----------------------------------------------------------------------------------------------------

    def _jwt(self, sub, tool="search"):
        now = int(time.time())
        claims = {"iss": ISS, "sub": sub, "aud": AUD, "iat": now, "nbf": now - 10, "exp": now + 60,
                  "act": "relayhall-core", "grp": [], "jti": secrets.token_hex(12), "tool": tool, "op": tool}
        return jwt.encode(claims, self.assert_key, algorithm="EdDSA",
                          headers={"kid": "k1", "typ": "rh-knowledge-assertion+jwt"})

    def _commit_note(self, ref, cid, title, body, *, version=1, previous=None):
        """The note as governor_native.NativeTarget.write_note commits it, as the relaybrain_governor login."""
        raw = body.encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        category = pg_notes.note_category("note")
        outbox_id = str(uuid.uuid4())
        with self.db.login("relaybrain_governor") as gov:
            from psycopg.rows import dict_row
            gov.row_factory = dict_row                  # as the governor's own connections read rows
            with gov.transaction():
                blobstore.CasWriter(self.workdir).put(gov, raw, "text/markdown")
                if version == 1:
                    gov.execute(
                        "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,"
                        "kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,%s,'docs',%s,1,false)",
                        (self.dep, ref, cid, digest, len(raw), title, category))
                    gov.execute(
                        "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,"
                        "authority,project_id,task_id,tombstoned) VALUES(%s,%s,%s,'note',%s,%s,'human-authored',NULL,NULL,false)",
                        (self.dep, ref, cid, ALICE_ID, "relaybrain/" + ALICE_ID))
                else:
                    row = gov.execute(
                        "UPDATE rb_publication.heads SET content_sha256=%s,byte_length=%s,title=%s,kind='docs',category=%s,"
                        "publication_version=publication_version+1,tombstoned=false WHERE deployment_id=%s AND ref=%s"
                        " AND publication_version=%s AND content_sha256=%s RETURNING publication_version",
                        (digest, len(raw), title, category, self.dep, ref, version - 1, previous)).fetchone()
                    assert row is not None and row["publication_version"] == version, row
                    gov.execute("UPDATE rb_notes.notes SET updated_at=clock_timestamp() WHERE deployment_id=%s AND ref=%s",
                                (self.dep, ref))
                revisions.record(gov, self.dep, ref, version, digest, publication.revision_id(self.dep, ref, version, digest))
                gov.execute("INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,%s)", (outbox_id, OUTBOX_KIND))
        return digest, outbox_id

    def _job_of(self, outbox_id):
        row = self.su.execute("SELECT state FROM rb_jobs.jobs WHERE outbox_id=%s", (outbox_id,)).fetchone()
        return None if row is None else row[0]

    def _chunks(self, ref, version):
        return self.su.execute(
            "SELECT count(*) FROM rb_lexical.lexical_chunks l JOIN rb_content.revisions r"
            " ON r.deployment_id=l.deployment_id AND r.id=l.revision_id"
            " WHERE l.deployment_id=%s AND r.ref=%s AND r.publication_version=%s", (self.dep, ref, version)).fetchone()[0]

    def _search(self, client, sub, q):
        r = client.post("/knowledge/search", headers={"Authorization": "Bearer " + CHAN_SECRET}, json={
            "protocol_version": 2, "q": q, "limit": 8, "filter": {"version": 2, "kinds": ["docs"]},
            "assertion": self._jwt(sub)})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def _assert_keyword_fallback(self, data):
        self.assertEqual(data["retrieval"], {"status": "partial", "reasons": ["store-unavailable"]})
        self.assertEqual(data.get("fallback"), {"mode": "keyword", "reason": "embedder_disabled"})

    # ---- the proof --------------------------------------------------------------------------------------------------

    def test_commit_notes_index_consumed_keyword_hits_and_meaning_fallback_partial(self):
        worker = ingest.NoteIndexWorker(self.ingest_conn, self.dep, cas_root=self.workdir)
        loop = SimpleNamespace(notes_indexer=worker)
        ref_shared = pg_notes.new_note_ref()
        ref_proj = pg_notes.new_note_ref()
        sha1, outbox_shared = self._commit_note(ref_shared, self.shared_cid, "E1126 Note",
                                                "# E1126 Note\n\nzephyrquartz clean-room acceptance body\n")
        _, outbox_proj = self._commit_note(ref_proj, self.proj_cid, "Alpha plan", "# Alpha plan\n\nobsidianlark project only\n")

        # before the worker runs: the clean-room state (outbox row, no job, no keyword chunk, no hit)
        self.assertIsNone(self._job_of(outbox_shared))
        self.assertEqual(self._chunks(ref_shared, 1), 0)
        with TestClient(self.built.app) as client:
            before = self._search(client, "sub-alice", "zephyrquartz")
            self.assertEqual(before["results"], [])
            self._assert_keyword_fallback(before)        # meaning search never silently "complete" when keyword-only

        # one pass of the relaybrain-ingest loop (runtime_pg_ingest.main: run_notes_index, then the document cycle)
        result = runtime_pg_ingest.run_notes_index(loop)
        self.assertEqual((result["adopted"], result["claimed"], result["completed"], result["failed"]), (2, 2, 2, 0))
        self.assertEqual(result["indexed"], 2)
        self.assertEqual(self._job_of(outbox_shared), "done")
        self.assertEqual(self._job_of(outbox_proj), "done")
        self.assertGreater(self._chunks(ref_shared, 1), 0)
        self.assertGreater(self._chunks(ref_proj, 1), 0)
        self.assertEqual(self.su.execute(
            "SELECT count(*) FROM rb_jobs.jobs j JOIN rb_jobs.outbox o ON o.id=j.outbox_id"
            " WHERE o.effect_kind='notes/index' AND j.state<>'done'").fetchone()[0], 0)
        # rb_lexical.entries (0008's per-head projection) has no runtime writer: lexical_chunks (0018) is the index
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_lexical.entries WHERE deployment_id=%s",
                                         (self.dep,)).fetchone()[0], 0)

        # an idle pass adopts and claims nothing and does not re-read the store
        idle = worker.cycle()
        self.assertEqual((idle["adopted"], idle["claimed"], idle["indexed"]), (0, 0, 0))

        with TestClient(self.built.app) as client:
            hit = self._search(client, "sub-alice", "zephyrquartz")
            self.assertEqual([x["ref"] for x in hit["results"]], [ref_shared])
            self.assertIn("E1126 Note", hit["results"][0]["title"])
            self._assert_keyword_fallback(hit)
            # the compartment rule still holds for the indexed note: Bob reads the shared note, never the project one
            self.assertEqual([x["ref"] for x in self._search(client, "sub-bob", "zephyrquartz")["results"]], [ref_shared])
            self.assertEqual(self._search(client, "sub-bob", "obsidianlark")["results"], [])
            self.assertEqual([x["ref"] for x in self._search(client, "sub-alice", "obsidianlark")["results"]], [ref_proj])

        # an update is a new revision: its outbox row indexes it and the old words stop matching the current head
        _, outbox_v2 = self._commit_note(ref_shared, self.shared_cid, "E1126 Note",
                                         "# E1126 Note\n\nheliotropewren revised body\n", version=2, previous=sha1)
        result2 = worker.cycle()
        self.assertEqual((result2["adopted"], result2["claimed"], result2["indexed"]), (1, 1, 1))
        self.assertEqual(self._job_of(outbox_v2), "done")
        self.assertGreater(self._chunks(ref_shared, 2), 0)
        with TestClient(self.built.app) as client:
            self.assertEqual([x["ref"] for x in self._search(client, "sub-alice", "heliotropewren")["results"]], [ref_shared])
            self.assertEqual(self._search(client, "sub-alice", "zephyrquartz")["results"], [])

    def test_sweep_indexes_a_note_whose_outbox_row_another_worker_completed(self):
        """The outbox row names no deployment: a note whose job was completed elsewhere is still indexed by the
        periodic sweep (NOTES_INDEX_SWEEP_SECONDS), never left unindexed."""
        ref = pg_notes.new_note_ref()
        _, outbox_id = self._commit_note(ref, self.shared_cid, "Swept note", "# Swept note\n\nlapiscormorant sweep\n")
        with self.ingest_conn.transaction():
            self.ingest_conn.execute("INSERT INTO rb_jobs.jobs(id,outbox_id,max_attempts) VALUES(%s,%s,1)",
                                     (ingest.notes_index_job_id(outbox_id), outbox_id))
            self.ingest_conn.execute("UPDATE rb_jobs.jobs SET state='done' WHERE outbox_id=%s", (outbox_id,))
        ticks = iter([0.0, 0.0, 0.0, 0.0, 1000.0, 1000.0, 1000.0, 1000.0])
        worker = ingest.NoteIndexWorker(self.ingest_conn, self.dep, cas_root=self.workdir, clock=lambda: next(ticks))
        first = worker.cycle()                           # first pass always sweeps
        self.assertEqual(first["claimed"], 0)
        self.assertGreaterEqual(first["indexed"], 1)
        self.assertGreater(self._chunks(ref, 1), 0)
        with TestClient(self.built.app) as client:
            self.assertEqual([x["ref"] for x in self._search(client, "sub-alice", "lapiscormorant")["results"]], [ref])

    def test_default_lexical_only_build_keeps_its_complete_answer(self):
        """Regression guard: a native build WITHOUT the keyword-only driver entry answers exactly as before."""
        pools = runtime_pg.Pools(self.db.login_conninfo("relaybrain_native"),
                                 self.db.login_conninfo("relaybrain_channel"), Resources())
        monitor = clock_monitor.DisciplineMonitor(self.bounds, "host-nix2", "primary-nix2")   # close() owns its monitor
        now_ns = time.monotonic_ns()
        monitor.update(
            clock_monitor.Observation("host-nix2", now_ns, now_ns + 120_000_000_000, 0, 0, True),
            clock_monitor.Observation("primary-nix2", now_ns, now_ns + 120_000_000_000, 0, 0, True),
        )
        built = runtime_pg.build_native(
            pools=pools, deployment=Deployment(self.dep, ISS, AUD), chain=self.chain,
            public_keys={"k1": self.assert_key.public_key()}, channel_secret=CHAN_SECRET, cas=self.workdir,
            categories=["relaybrain:note"], bounds=self.bounds, monitor=monitor, capability_mode=True,
            login="relaybrain_native")
        try:
            with TestClient(built.app) as client:
                data = self._search(client, "sub-alice", "nothingmatchesthisword")
            self.assertEqual(data["retrieval"], {"status": "complete", "reasons": []})
            self.assertNotIn("fallback", data)
        finally:
            built.close()


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(pg_live.dsn(), "RB_TEST_PG_DSN not set")
class NotesMeaningSearchLiveTests(unittest.TestCase):
    """Item 13 live PG16 proof: activate-embedder -> NoteIndexWorker embeds new notes -> semantic search finds by meaning."""

    def test_clean_activate_and_note_found_by_meaning_without_shared_keywords(self):
        import json
        import os
        import psycopg
        from pathlib import Path
        from relaybrain import installer
        from relaybrain.foundation import embedding_models, embedder as emb_mod
        from relaybrain.foundation.postgres import reembedding
        from support.embeddings_stub import Authority, StubEmbeddingServer

        db = pg_live.OperatorDatabase("rb_meaning_")
        workdir = tempfile.mkdtemp(prefix="rb-meaning-live-")
        try:
            su = db.connect(autocommit=True)
            for role in ("relaybrain_native", "relaybrain_channel", "relaybrain_lifecycle", "relaybrain_governor",
                         "relaybrain_ingest"):
                db.passwords[role] = secrets.token_hex(16)
                db._password(psycopg.sql, role)
            dep = str(uuid.uuid4())
            chain = str(uuid.uuid4())
            lc_key = Ed25519PrivateKey.generate()
            assert_key = Ed25519PrivateKey.generate()
            bounds = ClockBounds(2_000_000_000, 2_000_000_000, 500, 1_000_000, 500_000_000)
            with pg_live.login_retry(lambda: db.login("relaybrain_migration_owner")) as owner_conn:
                lifecycle.bootstrap(owner_conn, dep, ISS, AUD)
            with db.connect() as su_seg:
                register_synthetic_segment(su_seg, dep, chain, hashlib.sha256(b"meaning-manifest").hexdigest())
            with su.transaction():
                su.execute("INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id)"
                           " VALUES('relaybrain_native',%s,%s)", (dep, chain))
                su.execute("INSERT INTO rb_access.channel_logins(login_name,deployment_id,chain_id)"
                           " VALUES('relaybrain_channel',%s,%s)", (dep, chain))
                su.execute("INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,"
                           "minimum_lifetime) VALUES('relaybrain_lifecycle',%s,%s,60)", (dep, CFG_VER))
            now = int(time.time())
            snapshot = {
                "schema_version": 2, "iss": ISS, "aud": AUD, "iat": now, "exp": now + 60, "generation": 1,
                "complete": True, "source_config_version": CFG_VER, "actor_ref": "meaning-live-test",
                "accounts": [{"id": ALICE_ID, "label": "Alice", "active": True, "assertion_sub": "sub-alice"}],
                "groups": [], "projects": [], "group_spaces": [], "personal_consents": [],
                "shared_writers": [{"scope": "organisation", "accounts": [ALICE_ID]}],
            }
            raw_snap = jwt.encode(snapshot, lc_key, algorithm="EdDSA",
                                  headers={"kid": "lk1", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
            adm = lifecycle.Admission(60, 10, 1, 1, 1, 121)
            with db.login("relaybrain_lifecycle") as lc_conn:
                with CapabilityLifecycleConsumer(lc_conn, dep, {"lk1": lc_key.public_key()}, ISS, AUD,
                                                 CFG_VER, adm) as consumer:
                    self.assertEqual(consumer.receive(raw_snap).get("generation"), 1)
            pg_auth = governor_authority.PgGovernorAuthority(dep, ISS, AUD, lambda: db.login("relaybrain_governor"))
            shared_cid = pg_auth.ensure_kf_bases()["shared"]

            # TLS + Bearer embedder server (bge-m3 1024-d) returning distinct semantic axes
            auth = Authority(workdir, "emb")
            emb_token = secrets.token_urlsafe(24)

            def _axis(i):
                v = [0.0] * 1024
                v[i] = 1.0
                return v

            def _behaviour(req):
                hdrs = {k.lower(): v for k, v in req["headers"].items()}
                if hdrs.get("authorization") != "Bearer " + emb_token:
                    return 401, {}, b'{"error":"unauthorized"}'
                inputs = req["body"].get("input") or []
                data = []
                for idx, txt in enumerate(inputs):
                    low = txt.lower()
                    if any(w in low for w in ("canine", "puppy", "young dog", "hound")):
                        vec = _axis(0)
                    elif any(w in low for w in ("carburetor", "engine", "automobile")):
                        vec = _axis(1)
                    else:
                        vec = _axis(2)
                    data.append({"object": "embedding", "index": idx, "embedding": vec})
                return 200, {"Content-Type": "application/json"}, json.dumps({"object": "list", "data": data}).encode()

            with StubEmbeddingServer(auth, dimensions=1024, behaviour=_behaviour) as srv:
                cas_dir = Path(workdir) / "cas"
                cas_dir.mkdir(mode=0o700)
                emb_pw = Path(workdir) / "embedder.pw"
                emb_pw.write_text(emb_token + "\n")
                os.chmod(emb_pw, 0o600)
                endpoint_base = f"https://127.0.0.1:{srv.port}/v1"
                pin = embedding_models.default_bge_m3_pin()
                with db.login("relaybrain_ingest") as act_conn:
                    act_res = installer._activate_embedder_with_conn(
                        act_conn, deployment_id=dep, cas_root=str(cas_dir), pin=pin,
                        endpoint_base=endpoint_base, ca_file=auth.ca_file,
                        secret_file=str(emb_pw), secret_ref=installer.EMBEDDER_SECRET_REF,
                    )
                self.assertTrue(act_res["ok"])

                # Verify active generation and HNSW index exist
                gen_row = su.execute("SELECT generation_id::text FROM rb_model.generation_heads WHERE deployment_id=%s",
                                     (dep,)).fetchone()
                self.assertIsNotNone(gen_row)

                # Commit a new note with ZERO overlap with the search query "young dog"
                note_ref = pg_notes.new_note_ref()
                raw_note = b"# Canine Nutrition\n\nBalanced puppy nutrition keeps every hound healthy.\n"
                digest = hashlib.sha256(raw_note).hexdigest()
                outbox_id = str(uuid.uuid4())
                with db.login("relaybrain_governor") as gov:
                    from psycopg.rows import dict_row
                    gov.row_factory = dict_row
                    with gov.transaction():
                        blobstore.CasWriter(str(cas_dir)).put(gov, raw_note, "text/markdown")
                        gov.execute(
                            "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,"
                            "title,kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,%s,'docs',%s,1,false)",
                            (dep, note_ref, shared_cid, digest, len(raw_note), "Canine Nutrition",
                             pg_notes.note_category("note")))
                        gov.execute(
                            "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,"
                            "authority,project_id,task_id,tombstoned) VALUES(%s,%s,%s,'note',%s,%s,'human-authored',NULL,NULL,false)",
                            (dep, note_ref, shared_cid, ALICE_ID, "relaybrain/" + ALICE_ID))
                        revisions.record(gov, dep, note_ref, 1, digest,
                                         publication.revision_id(dep, note_ref, 1, digest))
                        gov.execute("INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,%s)", (outbox_id, OUTBOX_KIND))

                # Run NoteIndexWorker with embedding pipeline
                with db.login("relaybrain_ingest") as ing_conn:
                    writer = blobstore.CasWriter(str(cas_dir))
                    pipeline = publication.Pipeline(
                        ing_conn, dep, cas_writer=writer, blobs=reembedding.CasBlobs(writer),
                        templates=embedding_models.PROFILES["bge-m3"].templates,
                        resolve_secret=lambda r: emb_token if r == installer.EMBEDDER_SECRET_REF else "",
                        context=emb_mod.tls_context(ca_file=auth.ca_file),
                    )
                    worker = ingest.NoteIndexWorker(ing_conn, dep, cas_root=cas_dir, pipeline=pipeline)
                    cyc = worker.cycle()
                    self.assertEqual((cyc["adopted"], cyc["completed"], cyc["indexed"]), (1, 1, 1))

                # Query API over HTTPS+Bearer NativeSemanticQueryDriver
                monitor = clock_monitor.DisciplineMonitor(bounds, "host-m", "primary-m")
                now_ns = time.monotonic_ns()
                monitor.update(
                    clock_monitor.Observation("host-m", now_ns, now_ns + 120_000_000_000, 0, 0, True),
                    clock_monitor.Observation("primary-m", now_ns, now_ns + 120_000_000_000, 0, 0, True),
                )
                pools = runtime_pg.Pools(db.login_conninfo("relaybrain_native"),
                                             db.login_conninfo("relaybrain_channel"), Resources())
                embed_ep = endpoint_base + "/embeddings"
                built = runtime_pg.build_native(
                    pools=pools, deployment=Deployment(dep, ISS, AUD), chain=chain,
                    public_keys={"k1": assert_key.public_key()}, channel_secret=CHAN_SECRET, cas=str(cas_dir),
                    categories=["relaybrain:note"], bounds=bounds, monitor=monitor, capability_mode=True,
                    login="relaybrain_native",
                    drivers_config=[{"type": "lexical"}, {"type": "vector", "embedder_url": embed_ep, "timeout_seconds": 2.0}],
                    embedder_config={"endpoint": embed_ep, "profile": "bge-m3", "pooling": "cls",
                                     "timeout_seconds": 2.0, "ca_file": auth.ca_file, "api_key_file": str(emb_pw)},
                )
                try:
                    with TestClient(built.app) as client:
                        claims = {"iss": ISS, "sub": "sub-alice", "aud": AUD, "act": "relayhall-core",
                                  "grp": [], "iat": int(time.time()), "nbf": int(time.time()) - 10,
                                  "exp": int(time.time()) + 60, "jti": secrets.token_hex(12),
                                  "tool": "search", "op": "search"}
                        token_jwt = jwt.encode(claims, assert_key, algorithm="EdDSA",
                                               headers={"kid": "k1", "typ": "rh-knowledge-assertion+jwt"})
                        r = client.post("/knowledge/search", headers={"Authorization": "Bearer " + CHAN_SECRET}, json={
                            "protocol_version": 2, "q": "young dog", "limit": 8,
                            "filter": {"version": 2, "kinds": ["docs"]}, "assertion": token_jwt,
                        })
                        self.assertEqual(r.status_code, 200, r.text)
                        body = r.json()
                        self.assertEqual(body["retrieval"], {"status": "complete", "reasons": []})
                        self.assertNotIn("fallback", body)
                        self.assertEqual([x["ref"] for x in body["results"]], [note_ref])
                        self.assertEqual(body["results"][0]["explain"]["retrievers"], ["semantic"])
                        self.assertEqual(body["results"][0]["explain"]["legs"], {"semantic": 1})
                        st_resp = client.post("/knowledge/stats", headers={"Authorization": "Bearer " + CHAN_SECRET}, json={
                            "protocol_version": 2, "audience": "estate", "stats_version": 2,
                        })
                        self.assertEqual(st_resp.status_code, 200, st_resp.text)
                        vecs = st_resp.json()["nativeStore"]["vectors"]
                        self.assertTrue(vecs["activeGeneration"])
                        self.assertTrue(vecs["indexed"])
                        self.assertEqual(vecs["dimensions"], 1024)
                        self.assertEqual(vecs["metric"], "cosine")
                        self.assertEqual(vecs["projectionsCount"], 1)
                finally:
                    built.close()
        finally:
            try:
                su.close()
            except Exception:
                pass
            db.drop()
            shutil.rmtree(workdir, ignore_errors=True)
