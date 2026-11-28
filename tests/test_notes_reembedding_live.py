"""Notes (0017_notes) and re-embedding over generations (N3a) composed, on a real, disposable PostgreSQL 16 + pgvector.

Skipped unless RB_TEST_PG_DSN names a disposable server (tests/support/pg_live.py). The database is built the operator's way
(pg_live.OperatorDatabase: every registered migration through 0017 and its provisioning files). The two features meet in
the store: a note's revision is a row of rb_content.revisions behind a note head, written only through the governed door
(0017), and the catch-up of a new generation (foundation/postgres/reembedding.py) copies and embeds the chunks of every
CURRENT revision, notes included; the erasure path as 0017 extends it must then reach a note's rows in EVERY generation,
the one the catch-up wrote included, and the rollback verifier of 0015 must keep refusing while that is not done.

Proofs (outside anchors: the superuser reads the tables, the vectors are recomputed from the exact rendered texts):
- the door does not stand in the catch-up's way: the ingest login seeds and embeds a note's chunks into the operator-created
  generation like any document's (the door guards heads, revisions, outbox rows and the note tables, never rb_model), and
  the note's text goes to the provider rendered with the document template;
- a retired note that the retired generation still holds keeps the rollback refused (the verifier's tombstone rule), and
  so does its erasure while it is open;
- the erasure runs the step order the database reports ('notes' before 'revisions') and removes the note's chunks,
  projections and artifacts from the generation it started in AND the one the catch-up built, and the catch-up's vector
  blob files from the object store; its link rows are gone and its note row keeps only ref, compartment and tombstone,
  while the documents keep their projections in both generations;
- afterwards the rollback is verified and moves the pointer back.
"""
import json
import secrets
import shutil
import tempfile
import unittest
import uuid
from pathlib import Path

from support import erasure_fixture as ef
from support import pg_live
from support.embeddings_stub import Authority, StubEmbeddingServer, stub_vector

DSN = pg_live.dsn()
DIMS = 8
SECRET_REF = 'secret-ref:stub/notes-reembed'
GOVERNOR = "relaybrain_governor"
RETENTION = {"backup_retention_days": 14, "wal_archive_retention_days": None}


def expected_vector(text):
    """The document-template vector the stub gives `text`, as float32 (normalization none)."""
    return ef.f32(stub_vector('title: none | text: ' + text, DIMS))


class Reader:
    """The ContentReader double: chunk -> text from a dictionary."""

    def __init__(self, texts):
        self.texts = texts

    def read(self, deployment_id, chunk):
        return self.texts[(chunk.revision_id, chunk.ordinal)]


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class NotesReembeddingLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from relaybrain.foundation import egress, embedder
        from relaybrain.foundation.postgres import cas, erasure, notes, provider_registry, reembedding, revisions
        from relaybrain.foundation.postgres.transaction_bridge import SETUP, _Transaction
        cls.egress, cls.embedder, cls.cas_sql, cls.erasure, cls.notes = egress, embedder, cas, erasure, notes
        cls.registry, cls.re, cls.revisions, cls.SETUP, cls._Transaction = provider_registry, reembedding, revisions, SETUP, _Transaction
        cls.psycopg = pg_live.psycopg_module()
        cls.dir = tempfile.mkdtemp(prefix="rb-notes-n3a-live-")
        cls.cas = Path(cls.dir) / "cas"
        cls.cas.mkdir()
        cls.authority = Authority(cls.dir, "live")
        cls.context = embedder.tls_context(ca_file=cls.authority.ca_file)
        cls.db = pg_live.OperatorDatabase("rb_notes_reembed_")
        cls.handles = []
        try:
            cls.db.passwords[GOVERNOR] = secrets.token_hex(16)
            cls.db._password(cls.psycopg.sql, GOVERNOR)
            cls.su = cls.db.connect(autocommit=True)
            cls.handles.append(cls.su)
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
            try:
                handle.close()
            except Exception:
                pass
        cls.db.drop()
        shutil.rmtree(cls.dir, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    # ---- fixtures ---------------------------------------------------------------------------------------------------

    def setUp(self):
        self.ingest_login = self.db.login("relaybrain_ingest")
        self.addCleanup(self.ingest_login.close)
        self.token = secrets.token_hex(12)
        from relaybrain.foundation.blobstore import CasWriter
        # The object store the erasure path deletes from: vector blobs live in the CAS root (N5: both writers require it).
        self.blobs = self.re.CasBlobs(CasWriter(self.cas))

    def ingest(self, body):
        with self.ingest_login.transaction():
            cursor = self.ingest_login.cursor()
            for statement in self.SETUP:
                cursor.execute(statement)
            return body(self._Transaction(cursor))

    def serve(self):
        server = StubEmbeddingServer(self.authority, dimensions=DIMS)
        server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        return server

    def write_note(self, d, ref, compartment, version, text, *, tombstoned=False, links=()):
        """One note version through the governor, with the store adapters' own statements (as tests/test_notes_live.py)."""
        data = text.encode("utf-8")
        digest = ef.sha(data)
        p_cas = ef.cas_path(self.cas, digest)
        p_cas.parent.mkdir(parents=True, exist_ok=True)
        p_cas.write_bytes(data)
        c = self.gov
        category = self.notes.note_category("note")
        with c.transaction():
            c.execute(self.cas_sql.ENSURE_SQL, (digest, len(data), "text/markdown"))
            if version == 1:
                c.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,"
                          "publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,'synthetic note','docs',%s,1,%s)",
                          (d, ref, compartment, digest, len(data), category, tombstoned))
                c.execute("INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority,"
                          "project_id,task_id,tombstoned) VALUES(%s,%s,%s,'note','account-1','connector-1','agent-derived','project-1',NULL,%s)",
                          (d, ref, compartment, tombstoned))
            else:
                cursor = c.execute("UPDATE rb_publication.heads SET content_sha256=%s,byte_length=%s,publication_version=publication_version+1,"
                                   "tombstoned=%s WHERE deployment_id=%s AND ref=%s AND publication_version=%s",
                                   (digest, len(data), tombstoned, d, ref, version - 1))
                self.assertEqual(cursor.rowcount, 1)
                c.execute("UPDATE rb_notes.notes SET updated_at=clock_timestamp(),tombstoned=%s WHERE deployment_id=%s AND ref=%s",
                          (tombstoned, d, ref))
            self.assertEqual(c.execute(self.revisions.HEAD_SQL, (d, ref)).fetchone(), (version, digest))
            self.assertIsNotNone(c.execute(self.revisions.RECORD_SQL, (d, str(uuid.uuid4()), ref, version, digest)).fetchone())
            c.execute("INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,'notes/index')", (str(uuid.uuid4()),))
            for kind, target, cited, anchor in links:
                c.execute("INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,cited_revision,anchor_text)"
                          " VALUES(%s,%s,%s,%s,%s,%s,%s,%s)", (d, ref, version, "rb:link/" + secrets.token_hex(16), kind, target, cited, anchor))

    def project_into(self, corpus, generation, revision, vectors):
        """Chunks, artifacts and projections of `revision` in `generation` (the superuser, as erasure_fixture.publish does)."""
        fingerprint, dims = corpus.generations[generation]
        with self.su.transaction():
            for ordinal, values in enumerate(vectors):
                values = ef.f32(values)
                content_hash = ef.h("chunk", ef.vtext(values))
                blob = ef.vector_bytes(values)
                blob_digest = ef.sha(blob)
                p_blob = ef.cas_path(self.cas, blob_digest)
                p_blob.parent.mkdir(parents=True, exist_ok=True)
                p_blob.write_bytes(blob)
                self.su.execute("INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,%s,'application/x-rbv1')"
                                " ON CONFLICT DO NOTHING", (blob_digest, len(blob)))
                self.su.execute("INSERT INTO rb_model.chunks(deployment_id,revision_id,generation_id,ordinal,content_hash,offsets,context_hash)"
                                " VALUES(%s,%s,%s,%s,%s,%s::jsonb,%s)", (corpus.deployment, revision, generation, ordinal, content_hash,
                                                                         json.dumps({"end": ordinal + 1, "start": ordinal}),
                                                                         ef.h("context", content_hash)))
                self.su.execute("INSERT INTO rb_model.vector_artifacts(deployment_id,embedding_fingerprint,input_hash,vector_blob_hash,dimensions)"
                                " VALUES(%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING", (corpus.deployment, fingerprint, content_hash, blob_digest, dims))
                self.su.execute("INSERT INTO rb_model.projections(deployment_id,generation_id,revision_id,ordinal,embedding_fingerprint,input_hash,"
                                "embedding) VALUES(%s,%s,%s,%s,%s,%s,%s::public.vector)",
                                (corpus.deployment, generation, revision, ordinal, fingerprint, content_hash, ef.vtext(values)))

    def per_generation(self, d, revisions, table="rb_model.projections"):
        """{generation: rows} of `table` for `revisions` (read directly)."""
        rows = self.su.execute("SELECT generation_id::text, count(*) FROM " + table + " WHERE deployment_id=%s"
                               " AND revision_id=ANY(%s::uuid[]) GROUP BY 1", (d, list(revisions))).fetchall()
        return dict(rows)

    def head(self, d):
        return self.su.execute("SELECT generation_id::text, publication_epoch FROM rb_model.generation_heads WHERE deployment_id=%s",
                               (d,)).fetchone()

    def refused(self, fragment, call):
        with self.assertRaises(self.psycopg.Error) as caught:
            call()
        self.assertIn(fragment, str(caught.exception))

    # ---- the composition --------------------------------------------------------------------------------------------

    def test_a_note_is_caught_up_into_a_new_generation_and_its_erasure_reaches_every_generation(self):
        corpus = ef.Corpus(self.su, str(self.cas), secrets.randbits(32))
        d = corpus.deployment
        a = corpus.generation(DIMS, "cosine", active=True)
        comp = corpus.compartment()
        for i in range(3):
            corpus.publish("doc/%d" % i, comp, "doc %d" % i,
                           vectors={a: [[0.1 + i, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8 + k] for k in range(2)]})
        note = self.notes.new_note_ref()
        neighbour = self.notes.new_note_ref()
        self.write_note(d, neighbour, comp, 1, "synthetic neighbour " + neighbour)
        self.write_note(d, note, comp, 1, "synthetic note body " + note, links=(("note", neighbour, "1", "see neighbour"),))
        note_rev = self.su.execute("SELECT id::text FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s", (d, note)).fetchone()[0]
        self.project_into(corpus, a, note_rev, [[0.9, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1 + k] for k in range(2)])
        texts = {}
        for rev, ref in self.su.execute("SELECT id::text, ref FROM rb_content.revisions WHERE deployment_id=%s", (d,)).fetchall():
            for k in range(2):
                texts[(rev, k)] = "%s chunk %d" % (ref, k)
        docs = [r[0] for r in self.su.execute("SELECT id::text FROM rb_content.revisions WHERE deployment_id=%s AND ref LIKE 'doc/%%'",
                                              (d,)).fetchall()]

        # The operator creates generation B; the catch-up (the ingest login) embeds the note's chunks like any document's.
        server = self.serve()
        config = self.embedder.build_config(
            self.embedder.EMBEDDINGGEMMA2, provider_id="stub-embeddings", endpoint_identity=server.base, model_id="stub-model",
            model_revision="rev1", dimensions=DIMS, secret_ref=SECRET_REF, tokenizer="stub-tokenizer", tokenizer_version="1",
            normalization="none", timeout_ms=5000, retry_budget=0, batch_size=4, concurrency=1,
            egress_policy="explicit-approved", activation="fixture")
        ref = self.ingest(lambda t: self.registry.register(t, d, config))
        spec = {"id": str(uuid.UUID(int=secrets.randbits(128))), "parser_spec": "synthetic-parser/1",
                "chunker_spec": "synthetic-chunker/1", "provider_config_id": ref.config_digest,
                "embedding_fingerprint": ref.fingerprint, "dimensions": DIMS, "metric": "cosine"}
        act = self.re.OperatorAct("operator-a", self.egress.probe_disclosure(config))
        b = self.ingest(lambda t: self.re.begin(t, d, spec, act)).id
        connection = self.db.login("relaybrain_ingest")
        self.addCleanup(connection.close)
        run = self.re.Reembedding(connection, d, b, templates=self.embedder.EMBEDDINGGEMMA2,
                                  resolve_secret=lambda r: self.token if r == SECRET_REF else self.fail(r), reader=Reader(texts),
                                  blobs=self.blobs, cas_writer=self.blobs.cas_writer, context=self.context, sleep=lambda s: None,
                                  batch_size=4)
        run.prepare_index()
        state = run.run()
        self.assertTrue(state.complete, state)
        self.assertEqual(self.per_generation(d, [note_rev]), {a: 2, b: 2})
        got = {o: ef.f32(json.loads(v)) for o, v in self.su.execute(
            "SELECT ordinal, embedding::text FROM rb_model.projections WHERE deployment_id=%s AND generation_id=%s AND revision_id=%s",
            (d, b, note_rev)).fetchall()}
        self.assertEqual(got, {k: expected_vector(texts[(note_rev, k)]) for k in range(2)})
        self.assertIn("title: none | text: " + texts[(note_rev, 0)], server.texts())
        note_blobs = sorted(r[0] for r in self.su.execute(
            "SELECT DISTINCT a.vector_blob_hash FROM rb_model.vector_artifacts a JOIN rb_model.chunks c ON c.deployment_id=a.deployment_id"
            " AND c.content_hash=a.input_hash WHERE a.deployment_id=%s AND a.embedding_fingerprint=%s AND c.generation_id=%s"
            " AND c.revision_id=%s", (d, ref.fingerprint, b, note_rev)).fetchall())
        self.assertEqual(len(note_blobs), 2)
        self.assertTrue(all(ef.cas_path(self.cas, digest).is_file() for digest in note_blobs))
        run.flip(1)
        self.assertEqual(self.head(d), (b, 2))

        # Retired, the note's rows in the now retired generation A keep the rollback refused (the tombstone rule) ...
        self.write_note(d, note, comp, 2, "retired " + note, tombstoned=True)
        self.refused("tombstoned references; erase them first", lambda: run.rollback(a, 2, 3600))
        self.assertEqual(self.head(d), (b, 2))
        # ... and so does its erasure while it is open.
        eraser = self.erasure.Eraser(self.eraser_login, self.owner, self.cas, RETENTION)
        request, _ = eraser.open(d, note)
        self.refused("an erasure is open in this deployment", lambda: run.rollback(a, 2, 3600))
        self.assertEqual(self.head(d), (b, 2))

        receipt = eraser.run(d, request)
        self.assertEqual(eraser.state(d, request)["steps"], list(self.erasure.DOCUMENTS_STEPS))
        self.assertEqual(receipt["erased"]["notes"], 1)                 # its one link row
        # Nothing of the note is left in either generation, nor the catch-up's vector blobs in the object store.
        for table in ("rb_model.projections", "rb_model.chunks"):
            self.assertEqual(self.per_generation(d, [note_rev], table), {}, table)
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_model.vector_artifacts WHERE deployment_id=%s AND vector_blob_hash=ANY(%s)",
                                         (d, note_blobs)).fetchone()[0], 0)
        self.assertFalse(any(ef.cas_path(self.cas, digest).exists() for digest in note_blobs))
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s",
                                         (d, note)).fetchone()[0], 0)
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_notes.links WHERE deployment_id=%s AND from_ref=%s",
                                         (d, note)).fetchone()[0], 0)
        self.assertEqual(self.su.execute("SELECT note_type, owner_account, tombstoned FROM rb_notes.notes WHERE deployment_id=%s AND ref=%s",
                                         (d, note)).fetchone(), (None, None, True))
        # The documents keep their projections in both generations.
        self.assertEqual(self.per_generation(d, docs), {a: 6, b: 6})

        # The rollback is now verified and moves the pointer back.
        head = run.rollback(a, 2, 3600)
        self.assertEqual((head.generation_id, head.publication_epoch), (a, 3))


if __name__ == "__main__":
    unittest.main()
