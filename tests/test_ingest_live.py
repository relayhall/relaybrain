"""The ingest pipeline on a real, disposable PostgreSQL 16 + pgvector (default store N5; design sections 8.2, 8.3, 13).

Skipped unless RB_TEST_PG_DSN names a disposable server (tests/support/pg_live.py). The database is built the operator's
way (pg_live.OperatorDatabase: the runner to 0018, every provisioning file including provision-ingest.sql); the pipeline
runs as relaybrain_ingest, the keyword search as relaybrain_native through the bound function, the erasure as
relaybrain_erasure. The active generation is created by the code under test (begin, catch-up, flip from epoch 0) from a
provider REGISTERED in the database and served by the stub https server of tests/support/embeddings_stub.py. Every
expectation is computed by an OUTSIDE ANCHOR: the superuser reads the tables and the raw pages directly, the CAS file is
read from disk, the chunks are recomputed here from the bytes, and the vectors from the rendered texts (stub_vector).

Proofs (design section 13 row N5: S2 tests and real-PostgreSQL suites; section 8.3: S2 tests come first):
- one write transaction publishes every stage: head, revision, CAS file and commitment, chunk keyword rows, chunk rows and
  projections under every write target; the keyword search finds a word of any chunk through the bound function, for
  the current revision only, never for a tombstoned head or a Compartment out of scope;
- S2 replay: a repeat is a no-op; an exception inside the write transaction leaves nothing (no head, no row, no CAS
  file: the pipeline discards the file it created) and the retried job publishes once; a process KILLED inside the write
  (SIGKILL, so nothing of it can clean up) leaves the original as a file with no row, which the next worker cycle's
  orphan scrub removes under the per-digest lock; a worker whose lease was taken over writes nothing (LeaseLost);
- S2 100 duplicates: one change enqueued 100 times is one job, and 100 concurrent publications of one document are one
  publication;
- S2 erasure: a published, then tombstoned, document erased through the erasure path leaves no chunk keyword row, no CAS
  file and no raw page holding its words; an ingest while the erasure is open is refused, and after it is refused for
  good (ErasedReference) and the database refuses any update of the erased head (0018's guard, for every role while the
  trigger is enabled); 0018
  itself refuses to apply while an erasure request is open; on top of 0017 the erasure path the database reports is
  0017's step order and 0017's tables (read off the registered 0017 file) with the chunk keyword rows after them;
- the head lock at the pipeline's entry point (the N3a review's probe P1): vectors planned before a generation was
  created or flipped are refused (TargetsChanged, nothing written), and the pipeline plans again;
- authority: an unknown or disabled Compartment writes nothing (Withheld); the connector's items reach the store through
  the worker end to end; the ingest login cannot delete a keyword row or change a head's identity.
"""
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

from support import erasure_fixture as ef
from support import pg_live
from support import vector_fixture as vf
from support.embeddings_stub import Authority, StubEmbeddingServer, stub_vector
from support.relayhall_stub import CoreStub, report_row

DSN = pg_live.dsn()
DIMS = 8
SECRET_REF = "secret-ref:stub/ingest"
NATIVE = "relaybrain_native"
ERASURE_LOGIN = "relaybrain_erasure"
RETENTION = {"backup_retention_days": 14, "wal_archive_retention_days": None}
CORE_TOKEN = "synthetic-core-token-2"
CORE_REF = "secret-ref:stub/core"


def expected_vector(text):
    return ef.f32(stub_vector("title: none | text: " + text, DIMS))


class IngestDatabase(pg_live.OperatorDatabase):
    """The operator's build plus pageinspect for the raw-page anchor (superuser only, like the erasure suite's)."""

    def __init__(self, prefix):
        super().__init__(prefix)
        try:
            with self.connect(autocommit=True) as connection:
                connection.execute("CREATE EXTENSION IF NOT EXISTS pageinspect")
        except BaseException:
            self.drop()
            raise


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class IngestLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from relaybrain import ingest
        from relaybrain.connectors import relayhall
        from relaybrain.foundation import blobstore, chunker, embedder, parser
        from relaybrain.foundation.postgres import erasure, jobs, provider_registry, publication, reembedding
        from relaybrain.foundation.postgres.transaction_bridge import SETUP, _Transaction
        cls.ingest_mod, cls.rh, cls.blobstore, cls.chunker, cls.embedder, cls.parser = ingest, relayhall, blobstore, chunker, embedder, parser
        cls.erasure, cls.jobs, cls.registry, cls.pub, cls.re = erasure, jobs, provider_registry, publication, reembedding
        cls.SETUP, cls._Transaction = SETUP, _Transaction
        cls.psycopg = pg_live.psycopg_module()
        cls.dir = tempfile.mkdtemp(prefix="rb-n5-live-")
        cls.cas = Path(cls.dir) / "cas"
        cls.cas.mkdir()
        cls.authority = Authority(cls.dir, "ingest")
        cls.context = embedder.tls_context(ca_file=cls.authority.ca_file)
        cls.db = IngestDatabase("rb_ingest_")
        cls.open = []
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.owner = pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner", autocommit=True))
            cls.eraser_login = cls.db.login(ERASURE_LOGIN, autocommit=True)
            cls.db.passwords[NATIVE] = secrets.token_hex(16)
            cls.db._password(cls.db.psycopg.sql, NATIVE)
            cls.native = cls.db.login(NATIVE, autocommit=True)
        except BaseException:
            cls.cleanup()
            raise

    @classmethod
    def cleanup(cls):
        try:
            for name in ("native", "eraser_login", "owner", "su"):
                thing = cls.__dict__.get(name)
                if thing is not None:
                    thing.close()
            db = cls.__dict__.get("db")        # absent when the build itself failed: the directory is removed anyway
            if db is not None:
                db.drop()
        finally:
            shutil.rmtree(cls.dir, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    # ---- fixtures ---------------------------------------------------------------------------------------------------

    def login(self):
        connection = self.db.login("relaybrain_ingest")
        self.addCleanup(connection.close)
        return connection

    def tx(self, body, connection=None):
        connection = connection or self.ingest_login
        with connection.transaction():
            cursor = connection.cursor()
            for statement in self.SETUP:
                cursor.execute(statement)
            return body(self._Transaction(cursor))

    def setUp(self):
        self.ingest_login = self.login()
        self.token = secrets.token_hex(12)
        self.server = StubEmbeddingServer(self.authority, dimensions=DIMS)
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.writer = self.blobstore.CasWriter(self.cas)
        self.blobs = self.re.CasBlobs(self.writer)            # vector blobs live in the CAS root (both writers require it)

    def resolve(self, ref):
        if ref != SECRET_REF:
            raise AssertionError("unexpected secret reference")
        return self.token

    def register(self, d, **overrides):
        fields = dict(provider_id="stub-embeddings", endpoint_identity=self.server.base, model_id="stub-model", model_revision="rev1",
                      dimensions=DIMS, secret_ref=SECRET_REF, tokenizer="stub-tokenizer", tokenizer_version="1",
                      normalization="none", timeout_ms=5000, retry_budget=0, batch_size=4, concurrency=1,
                      egress_policy="explicit-approved", activation="fixture")
        fields.update(overrides)
        config = self.embedder.build_config(self.embedder.EMBEDDINGGEMMA2, **fields)
        return config, self.tx(lambda t: self.registry.register(t, d, config))

    def generation(self, d, flip_from=None, **overrides):
        """An operator-created generation with the pipeline's specs; flipped to the head from `flip_from` (an epoch)."""
        from relaybrain.foundation import egress
        config, ref = self.register(d, **overrides)
        spec = {"id": str(uuid.uuid4()), "parser_spec": self.parser.PARSER_SPEC, "chunker_spec": self.chunker.CHUNKER_SPEC,
                "provider_config_id": ref.config_digest, "embedding_fingerprint": ref.fingerprint, "dimensions": DIMS,
                "metric": "cosine"}
        act = self.re.OperatorAct("operator-a", egress.probe_disclosure(config))
        generation = self.tx(lambda t: self.re.begin(t, d, spec, act))
        run = self.re.Reembedding(self.login(), d, generation.id, templates=self.embedder.EMBEDDINGGEMMA2, cas_writer=self.writer,
                                  resolve_secret=self.resolve, reader=self, blobs=self.blobs, context=self.context,
                                  sleep=lambda s: None)
        run.prepare_index()
        if flip_from is not None:
            self.assertTrue(run.run().complete)
            run.flip(flip_from)
        return generation, run

    def read(self, deployment_id, chunk):
        """The ContentReader of the catch-up: the chunk's text cut from the CAS file the publication wrote."""
        row = self.su.execute("SELECT content_sha256 FROM rb_content.revisions WHERE deployment_id=%s AND id=%s",
                              (deployment_id, chunk.revision_id)).fetchone()
        return self.blobstore.cas_path(self.cas, row[0]).read_bytes()[chunk.start:chunk.end].decode("utf-8")

    def world(self, generations=True):
        c = ef.Corpus(self.su, str(self.cas), secrets.randbits(32))
        comp = c.compartment()
        stable = self.su.execute("SELECT stable_id FROM rb_authority.compartments WHERE id=%s", (comp,)).fetchone()[0]
        w = type("World", (), {"c": c, "d": c.deployment, "comp": comp, "stable": stable, "g": None, "run": None,
                               "nonce": secrets.token_hex(6)})
        if generations:
            w.g, w.run = self.generation(w.d, flip_from=0)
        return w

    def pipeline(self, w, connection=None, fault=None):
        return self.pub.Pipeline(connection or self.ingest_login, w.d, cas_writer=self.writer, blobs=self.blobs,
                                 templates=self.embedder.EMBEDDINGGEMMA2, resolve_secret=self.resolve, context=self.context,
                                 embedder_options={"sleep": lambda s: None}, fault=fault)

    def document(self, w, ref="relayhall/report/" + "0" * 8 + "-0000-0000-0000-000000000001", text=None, title="Synthetic",
                 compartment=None):
        text = text if text is not None else "# Synthetic %s\n\n" % w.nonce + "\n\n".join(
            "paragraph %d %s" % (i, " ".join("w%dx%d" % (i, k) for k in range(60))) for i in range(12))
        return self.pub.Document(ref, compartment or w.stable, title, "relayhall:report", "text/markdown", text.encode("utf-8"))

    # ---- outside anchors ----------------------------------------------------------------------------------------------

    def head(self, w, ref):
        row = self.su.execute("SELECT publication_version, tombstoned, content_sha256, title, compartment_id::text FROM"
                              " rb_publication.heads WHERE deployment_id=%s AND ref=%s", (w.d, ref)).fetchone()
        return None if row is None else row

    def count(self, w, table, where="", params=()):
        return self.su.execute("SELECT count(*) FROM %s WHERE deployment_id=%%s %s" % (table, where), (w.d,) + tuple(params)).fetchone()[0]

    def search(self, w, query, compartments=None, kinds=("docs",)):
        """The bound chunk keyword search as the native login, bound to the deployment as bind-logins.sql binds it."""
        chain = vf.bind_native(self.su, w.d, NATIVE)
        rows = self.native.execute("SELECT ref FROM rb_lexical.search_chunk_refs(%s,%s,%s,%s,%s,%s,%s)",
                                   (w.d, chain, query, list(compartments if compartments is not None else [w.comp]),
                                    list(kinds), None, 25)).fetchall()
        return [r[0] for r in rows]

    def expected_chunks(self, document):
        return self.chunker.chunk(self.parser.parse(document.media_type, document.data))

    # ---- one write transaction publishes every stage -----------------------------------------------------------------

    def test_a_document_is_published_with_every_stage_in_one_transaction(self):
        w = self.world()
        doc = self.document(w)
        outcome = self.pipeline(w).publish(doc)
        pieces = self.expected_chunks(doc)
        self.assertGreater(len(pieces), 2, "the fixture has several chunks")
        self.assertEqual((outcome.action, outcome.publication_version, outcome.chunks), ("published", 1, len(pieces)))
        digest = hashlib.sha256(doc.data).hexdigest()
        version, tombstoned, sha, title, comp = self.head(w, doc.ref)
        self.assertEqual((version, tombstoned, sha, title, comp), (1, False, digest, "Synthetic", w.comp))
        self.assertEqual(self.blobstore.cas_path(self.cas, digest).read_bytes(), doc.data)
        self.assertEqual(self.su.execute("SELECT byte_length, media_type FROM rb_content.objects WHERE digest=%s", (digest,)).fetchone(),
                         (len(doc.data), "text/markdown"))
        revision = self.su.execute("SELECT id::text FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s", (w.d, doc.ref)).fetchall()
        self.assertEqual([r[0] for r in revision], [outcome.revision_id])
        lex = self.su.execute("SELECT ordinal, content_hash, offsets, chunker_spec FROM rb_lexical.lexical_chunks WHERE deployment_id=%s"
                              " AND revision_id=%s ORDER BY ordinal", (w.d, outcome.revision_id)).fetchall()
        self.assertEqual([(o, h, json.loads(off) if isinstance(off, str) else off, s) for o, h, off, s in lex],
                         [(p.ordinal, p.content_hash, {"start": p.start, "end": p.end}, self.chunker.CHUNKER_SPEC) for p in pieces])
        rows = self.su.execute("SELECT ordinal, content_hash, context_hash FROM rb_model.chunks WHERE deployment_id=%s AND revision_id=%s"
                               " AND generation_id=%s ORDER BY ordinal", (w.d, outcome.revision_id, w.g.id)).fetchall()
        self.assertEqual(rows, [(p.ordinal, p.content_hash, p.context_hash) for p in pieces])
        got = {o: ef.f32(json.loads(v)) for o, v in self.su.execute(
            "SELECT ordinal, embedding::text FROM rb_model.projections WHERE deployment_id=%s AND revision_id=%s AND generation_id=%s",
            (w.d, outcome.revision_id, w.g.id)).fetchall()}
        self.assertEqual(got, {p.ordinal: expected_vector(p.text) for p in pieces})
        # a word of the LAST chunk (far past any per-head prefix) is found through the bound function
        self.assertEqual(self.search(w, "w11x59"), [doc.ref])
        self.assertEqual(self.search(w, "w11x59", compartments=[w.c.compartment()]), [], "a Compartment out of scope")
        self.assertTrue(w.run.progress().complete, "the active generation covers the publication")

    def test_a_repeat_is_a_no_op_and_a_new_version_is_the_only_one_searched(self):
        w = self.world()
        pipe = self.pipeline(w)
        doc = self.document(w)
        first = pipe.publish(doc)
        calls = len(self.server.requests)
        again = pipe.publish(doc)
        self.assertEqual((again.action, again.publication_version), ("unchanged", 1))
        self.assertEqual(len(self.server.requests), calls, "a replay costs no provider call (the plan reuses the artifacts)")
        self.assertEqual(self.count(w, "rb_content.revisions"), 1)
        changed = self.document(w, text="# Synthetic\n\nreplacement wordzeta only\n")
        second = pipe.publish(changed)
        self.assertEqual((second.action, second.publication_version), ("published", 2))
        self.assertEqual(self.search(w, "wordzeta"), [doc.ref])
        self.assertEqual(self.search(w, "w11x59"), [], "the old revision is not current")
        self.assertEqual(self.count(w, "rb_content.revisions"), 2)

    def test_a_tombstone_hides_and_a_restore_publishes_again(self):
        w = self.world()
        pipe = self.pipeline(w)
        doc = self.document(w)
        pipe.publish(doc)
        gone = pipe.publish(self.pub.Tombstone(doc.ref, "archived"))
        self.assertEqual((gone.action, gone.publication_version), ("tombstoned", 2))
        self.assertEqual(self.head(w, doc.ref)[1], True)
        self.assertEqual(self.search(w, "w11x59"), [])
        self.assertEqual(pipe.publish(self.pub.Tombstone(doc.ref, "archived")).action, "unchanged")
        self.assertEqual(pipe.publish(self.pub.Tombstone("relayhall/report/never", "absent")).action, "absent")
        # a keyword row under the tombstoned (current) revision itself is never found either
        current = self.su.execute("SELECT r.id::text FROM rb_content.revisions r JOIN rb_publication.heads h ON h.deployment_id=r.deployment_id"
                                  " AND h.ref=r.ref AND h.publication_version=r.publication_version WHERE r.deployment_id=%s AND r.ref=%s",
                                  (w.d, doc.ref)).fetchone()[0]
        self.su.execute("INSERT INTO rb_lexical.lexical_chunks(deployment_id,revision_id,ordinal,chunker_spec,content_hash,offsets,"
                        "search_config,projection_version,lexemes) VALUES(%s,%s,0,'synthetic/1',%s,'{\"start\":0,\"end\":1}'::jsonb,"
                        "'simple',1,to_tsvector('simple','wordtombstoned'))", (w.d, current, "a" * 64))
        self.assertEqual(self.search(w, "wordtombstoned"), [])
        back = pipe.publish(doc)
        self.assertEqual((back.action, back.publication_version), ("published", 3))
        self.assertEqual(self.search(w, "w11x59"), [doc.ref])

    def test_a_disabled_compartment_hides_what_it_published(self):
        w = self.world()
        doc = self.document(w)
        self.pipeline(w).publish(doc)
        self.assertEqual(self.search(w, "w3x7"), [doc.ref])
        w.c.set_state(w.comp, "disabled")
        self.assertEqual(self.search(w, "w3x7"), [])

    def test_the_lexical_driver_finds_chunk_rows_in_capability_mode(self):
        from psycopg_pool import ConnectionPool
        from relaybrain.foundation.postgres.lexical import LexicalDriver
        w = self.world()
        doc = self.document(w)
        self.pipeline(w).publish(doc)
        chain = vf.bind_native(self.su, w.d, NATIVE)
        pool = ConnectionPool(self.db.login_conninfo(NATIVE), min_size=1, max_size=1, open=True,
                              configure=lambda connection: pg_live.check_connection(connection), timeout=10)
        self.addCleanup(pool.close)
        driver = LexicalDriver(w.d, pool, chain=chain)
        f = {"version": 2, "kinds": ["docs"], "categories": ["relayhall:report"]}
        self.assertEqual(driver.query("w11x59", [w.comp], f, 5, time.monotonic() + 10), [doc.ref])
        self.assertEqual(driver.query("w11x59", [w.c.compartment()], f, 5, time.monotonic() + 10), [])

    def test_a_target_generation_with_another_chunker_is_refused(self):
        from relaybrain.foundation import egress
        w = self.world()
        config, ref = self.register(w.d, model_revision="rev-other")
        spec = {"id": str(uuid.uuid4()), "parser_spec": self.parser.PARSER_SPEC, "chunker_spec": "another-chunker/9",
                "provider_config_id": ref.config_digest, "embedding_fingerprint": ref.fingerprint, "dimensions": DIMS,
                "metric": "cosine"}
        self.tx(lambda t: self.re.begin(t, w.d, spec, self.re.OperatorAct("operator-a", egress.probe_disclosure(config))))
        with self.assertRaises(self.pub.ChunkerMismatch):
            self.pipeline(w).publish(self.document(w))
        self.assertEqual(self.count(w, "rb_publication.heads"), 0)

    def test_a_keyword_only_install_publishes_with_no_generation(self):
        w = self.world(generations=False)
        outcome = self.pipeline(w).publish(self.document(w))
        self.assertEqual(outcome.action, "published")
        self.assertEqual(outcome.projected, {})
        self.assertEqual(self.search(w, "w5x3"), [outcome.ref])
        self.assertEqual(len(self.server.requests), 0, "no provider call without a generation")

    # ---- authority ----------------------------------------------------------------------------------------------------

    def test_a_document_without_an_active_project_compartment_writes_nothing(self):
        w = self.world()
        pipe = self.pipeline(w)
        disabled = w.c.compartment(state="disabled")
        disabled_stable = self.su.execute("SELECT stable_id FROM rb_authority.compartments WHERE id=%s", (disabled,)).fetchone()[0]
        for stable in ("c-unknown", disabled_stable):
            doc = self.document(w, compartment=stable)
            with self.subTest(stable=stable), self.assertRaises(self.pub.Withheld):
                pipe.publish(doc)
        self.assertEqual((self.count(w, "rb_publication.heads"), self.count(w, "rb_content.revisions")), (0, 0))
        self.assertFalse(self.blobstore.cas_path(self.cas, hashlib.sha256(doc.data).hexdigest()).exists(), "a withheld document left a CAS file")

    def test_a_payload_the_parser_refuses_writes_nothing(self):
        w = self.world()
        doc = self.pub.Document("relayhall/report/x", w.stable, "x", "relayhall:report", "application/pdf", b"%PDF-1.7")
        with self.assertRaises(self.parser.ParseRefused):
            self.pipeline(w).publish(doc)
        self.assertEqual(self.count(w, "rb_publication.heads"), 0)

    def test_the_ingest_login_cannot_delete_keyword_rows_or_change_a_heads_identity(self):
        w = self.world()
        outcome = self.pipeline(w).publish(self.document(w))
        for sql in ("DELETE FROM rb_lexical.lexical_chunks WHERE deployment_id=%s",
                    "UPDATE rb_publication.heads SET ref='other' WHERE deployment_id=%s",
                    "DELETE FROM rb_publication.heads WHERE deployment_id=%s",
                    "UPDATE rb_lexical.lexical_chunks SET ordinal=99 WHERE deployment_id=%s",
                    "SELECT label FROM rb_authority.compartments WHERE deployment_id=%s",
                    "SELECT * FROM rb_lexical.entries WHERE deployment_id=%s"):
            with self.subTest(sql=sql), self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                self.tx(lambda t: t.execute(sql, (w.d,)).fetchone())
        self.assertEqual(self.count(w, "rb_lexical.lexical_chunks", "AND revision_id=%s", (outcome.revision_id,)), outcome.chunks)
        with self.assertRaises(self.psycopg.errors.CheckViolation):          # even the owner: the rows are immutable
            self.su.execute("UPDATE rb_lexical.lexical_chunks SET ordinal=ordinal WHERE deployment_id=%s", (w.d,))

    def test_the_cas_writer_replaces_a_torn_file_under_the_erasure_lock(self):
        w = self.world(generations=False)
        pipe = self.pipeline(w)
        doc = self.document(w)
        digest = hashlib.sha256(doc.data).hexdigest()
        path = self.blobstore.cas_path(self.cas, digest)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(doc.data[:-7])                       # a torn file under the digest's name
        # while the erasure path holds the digest's lock, the writer waits for it (and gives up at its lock_timeout)
        holder = self.db.connect()
        self.addCleanup(holder.close)
        with holder.transaction():
            holder.execute("SELECT pg_advisory_xact_lock(%s)", (self.erasure.cas_lock_key(digest),))
            with self.assertRaises(self.psycopg.errors.LockNotAvailable):
                pipe.publish(doc)
            self.assertEqual(self.count(w, "rb_publication.heads"), 0)
            self.assertEqual(path.read_bytes(), doc.data[:-7], "the writer touched the file while the lock was held")
        self.assertEqual(pipe.publish(doc).action, "published")
        self.assertEqual(path.read_bytes(), doc.data)
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o400")

    # ---- the head lock at the pipeline's entry point (the N3a review's probe P1) --------------------------------------

    def test_vectors_planned_before_a_generation_was_created_are_refused_and_the_pipeline_plans_again(self):
        w = self.world()
        pipe = self.pipeline(w)
        doc = self.document(w)
        stale = pipe.plan(doc)                                         # the plan knows only the head
        second, run = self.generation(w.d, model_revision="rev2")      # another fingerprint: the plan has no vector for it
        with self.assertRaises(self.pub.TargetsChanged):
            self.tx(lambda t: self.pub.publish(t, w.d, doc, vectors=stale, cas_writer=self.writer, blobs=self.blobs))
        self.assertEqual((self.count(w, "rb_publication.heads"), self.count(w, "rb_content.revisions")), (0, 0))
        outcome = pipe.publish(doc)                                    # plans again under the current targets
        self.assertEqual(set(outcome.projected), {w.g.id, second.id})
        self.assertTrue(run.progress().complete)

    def test_vectors_planned_before_a_flip_never_land_in_the_retired_generation(self):
        w = self.world()
        pipe = self.pipeline(w)
        doc = self.document(w)
        stale = pipe.plan(doc)
        second, run = self.generation(w.d, flip_from=1, model_revision="rev2")       # A retired, B the head
        self.assertEqual(self.su.execute("SELECT status FROM rb_model.processing_generations WHERE id=%s", (w.g.id,)).fetchone()[0], "retired")
        with self.assertRaises(self.pub.TargetsChanged):
            self.tx(lambda t: self.pub.publish(t, w.d, doc, vectors=stale, cas_writer=self.writer, blobs=self.blobs))
        self.assertEqual(self.count(w, "rb_model.projections", "AND generation_id=%s", (w.g.id,)), 0)
        outcome = pipe.publish(doc)
        self.assertEqual(set(outcome.projected), {second.id})
        self.assertEqual(self.count(w, "rb_model.projections", "AND generation_id=%s", (w.g.id,)), 0)

    # ---- S2: crash and replay -----------------------------------------------------------------------------------------

    def source(self, core):
        client = self.rh.RelayHallClient(core.base, credential_ref=CORE_REF,
                                         resolve_secret=lambda r: CORE_TOKEN if r == CORE_REF else None, pause=0)
        return self.rh.RelayHallSource(client, self.projects, self.rh.Policy(), kinds=(self.rh.REPORT_KIND,))

    def worker(self, w, core, owner="worker-a", lease_seconds=60.0, fault=None):
        connection = self.login()
        state = self.ingest_mod.StateFile(Path(tempfile.mkdtemp(dir=self.dir)) / "state.json")
        return self.ingest_mod.IngestWorker(connection, self.pipeline(w, connection, fault=fault), self.source(core), state,
                                            owner=owner, lease_seconds=lease_seconds)

    def core_with_report(self, w, **fields):
        core = CoreStub(CORE_TOKEN)
        core.__enter__()
        self.addCleanup(core.__exit__, None, None, None)
        project = str(uuid.uuid4())
        self.projects = self.rh.ProjectMap([self.rh.Project(project, "Synthetic", w.stable)])
        row = report_row(project_id=project, title="Worker report", content="body text wordomega", **fields)
        core.reports.append(row)
        return core, row

    def kind(self, w, row):
        return "ingest/%s/relayhall-report/%s" % (w.d, row["id"])

    def test_the_worker_publishes_a_report_end_to_end(self):
        w = self.world()
        core, row = self.core_with_report(w)
        result = self.worker(w, core).cycle()
        ref = "relayhall/report/" + row["id"]
        self.assertEqual((result.seen, result.enqueued, result.outcomes), (1, 1, [(self.kind(w, row), "published")]))
        self.assertEqual(self.search(w, "wordomega"), [ref])
        self.assertEqual(self.count(w, "rb_publication.heads"), 1)
        row["status"], row["updated_at"] = "archived", "2026-10-26T11:00:00Z"
        again = self.worker(w, core).cycle()
        self.assertIn((self.kind(w, row), "tombstoned"), again.outcomes)
        self.assertEqual(self.search(w, "wordomega"), [])

    def test_a_worker_claims_only_its_own_deployments_jobs(self):
        w = self.world()
        core, row = self.core_with_report(w)
        foreign = str(uuid.uuid4())
        change = self.rh.Change(self.rh.REPORT_KIND, row["id"], row["updated_at"])
        outbox, job = self.ingest_mod.change_ids(foreign, change)
        self.tx(lambda t: self.jobs.enqueue_once(t, self.ingest_mod.effect_kind(foreign, change), outbox, job))
        result = self.worker(w, core).cycle(limit=50)
        self.assertEqual(result.outcomes, [(self.kind(w, row), "published")])
        self.assertEqual(self.su.execute("SELECT state, lease_epoch FROM rb_jobs.jobs WHERE id=%s", (job,)).fetchone(), ("ready", 0))

    def test_a_crash_inside_the_write_leaves_nothing_and_the_retry_publishes_once(self):
        w = self.world()
        core, row = self.core_with_report(w)

        def crash(outcome):
            raise RuntimeError("crash injected after every write, before the commit")
        failing = self.worker(w, core, fault=crash)
        result = failing.cycle()
        self.assertEqual([name for _, name in result.failed], ["RuntimeError"])
        self.assertEqual((self.count(w, "rb_publication.heads"), self.count(w, "rb_content.revisions"),
                          self.count(w, "rb_lexical.lexical_chunks")), (0, 0, 0))
        self.assertEqual([p.name for p in self.cas.rglob("*") if p.is_file() and not p.name.startswith(".")
                          and p.read_bytes().find(b"wordomega") >= 0], [], "the crashed write left its CAS file")
        job = self.su.execute("SELECT state, attempts FROM rb_jobs.jobs j JOIN rb_jobs.outbox o ON o.id=j.outbox_id"
                              " WHERE o.effect_kind=%s", (self.kind(w, row),)).fetchone()
        self.assertEqual(job, ("ready", 1))
        self.su.execute("UPDATE rb_jobs.jobs SET next_attempt_at=clock_timestamp() WHERE state='ready'")
        retry = self.worker(w, core).work()
        self.assertEqual(retry.outcomes, [(self.kind(w, row), "published")])
        self.assertEqual((self.count(w, "rb_publication.heads"), self.count(w, "rb_content.revisions")), (1, 1))

    def test_a_worker_whose_lease_was_taken_over_writes_nothing(self):
        w = self.world()
        core, row = self.core_with_report(w)
        slow = self.worker(w, core, owner="worker-slow", lease_seconds=1.0)
        slow.poll()
        leases = slow._tx(lambda t: self.jobs.claim(t, "worker-slow", 1.0, 1, kind_prefix="ingest/%s/" % w.d))
        self.assertEqual([lease.effect_kind for lease in leases], [self.kind(w, row)])
        time.sleep(1.3)                                                 # the lease expires
        fast = self.worker(w, core, owner="worker-fast")
        self.assertEqual(fast.work().outcomes, [(self.kind(w, row), "published")])
        lease = leases[0]
        from relaybrain.foundation.postgres.protocols import LeaseLost
        with self.assertRaises(LeaseLost):
            slow.pipeline.publish(slow.source.fetch(lease.effect_kind.split("/", 2)[2]), fence=(lease.job_id, "worker-slow", lease.epoch))
        self.assertEqual(self.head(w, "relayhall/report/" + row["id"])[0], 1)
        self.assertEqual(self.count(w, "rb_content.revisions"), 1)

    # ---- S2: 100 duplicates -------------------------------------------------------------------------------------------

    def test_one_change_enqueued_100_times_is_one_job(self):
        w = self.world()
        change = self.rh.Change(self.rh.REPORT_KIND, str(uuid.uuid4()), "2026-10-26T10:00:00Z")
        connection = self.login()
        wrote = 0
        kind = self.ingest_mod.effect_kind(w.d, change)
        for _ in range(100):
            outbox, job = self.ingest_mod.change_ids(w.d, change)
            wrote += self.tx(lambda t: self.jobs.enqueue_once(t, kind, outbox, job), connection)
        self.assertEqual(wrote, 1)
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_jobs.outbox WHERE effect_kind=%s", (kind,)).fetchone()[0], 1)
        with self.assertRaises(ValueError):
            outbox, job = self.ingest_mod.change_ids(w.d, change)
            self.tx(lambda t: self.jobs.enqueue_once(t, "other/kind", outbox, job), connection)

    def test_100_concurrent_publications_of_one_document_are_one_publication(self):
        w = self.world()
        doc = self.document(w)
        outcomes, errors = [], []
        lock = threading.Lock()

        def run(n):
            connection = self.db.login("relaybrain_ingest")
            try:
                pipe = self.pipeline(w, connection)
                for _ in range(n):
                    try:
                        got = pipe.publish(doc).action
                    except BaseException as error:
                        got = "error " + repr(error)
                        with lock:
                            errors.append(got)
                    with lock:
                        outcomes.append(got)
            finally:
                connection.close()
        threads = [threading.Thread(target=run, args=(n,)) for n in [13] * 4 + [12] * 4]
        for t in threads:
            t.start()
        for t in threads:
            t.join(120)
        self.assertEqual(errors, [])
        self.assertEqual(len(outcomes), 100)
        self.assertEqual((outcomes.count("published"), outcomes.count("unchanged")), (1, 99))
        pieces = self.expected_chunks(doc)
        self.assertEqual(self.head(w, doc.ref)[0], 1)
        self.assertEqual(self.count(w, "rb_content.revisions"), 1)
        self.assertEqual(self.count(w, "rb_lexical.lexical_chunks"), len(pieces))
        self.assertEqual(self.count(w, "rb_model.chunks", "AND generation_id=%s", (w.g.id,)), len(pieces))
        self.assertEqual(self.count(w, "rb_model.projections", "AND generation_id=%s", (w.g.id,)), len(pieces))

    # ---- S2: erasure --------------------------------------------------------------------------------------------------

    def test_an_erased_document_leaves_no_keyword_row_no_cas_file_and_no_raw_page(self):
        w = self.world()
        pipe = self.pipeline(w)
        marker = "zqxingest" + secrets.token_hex(4)
        doc = self.document(w, ref="secret/erase-" + marker[-8:], text="# Erase me\n\nfirst paragraph\n\n" +
                            "\n\n".join("para %d %s tail" % (i, marker) for i in range(6)))
        published = pipe.publish(doc)
        digest = hashlib.sha256(doc.data).hexdigest()
        blob_files = [self.blobstore.cas_path(self.cas, d) for (d,) in self.su.execute(
            "SELECT DISTINCT a.vector_blob_hash FROM rb_model.vector_artifacts a JOIN rb_model.chunks c ON c.deployment_id=a.deployment_id"
            " AND c.content_hash=a.input_hash WHERE c.deployment_id=%s AND c.revision_id=%s", (w.d, published.revision_id)).fetchall()]
        self.assertTrue(blob_files and all(p.exists() for p in blob_files), "positive control: the vector blobs are in the CAS root")
        rels = [r for r in ef.relations(self.su) if r.startswith("rb_lexical.lexical_chunks") or "lexical_chunks" in r]
        before = ef.page_hits(self.su, {"marker": marker.encode()})
        self.assertIn("rb_lexical.lexical_chunks", before["marker"], "positive control: the marker is in the keyword rows")
        pipe.publish(self.pub.Tombstone(doc.ref, "archived"))
        eraser = self.erasure.Eraser(self.eraser_login, self.owner, self.cas, RETENTION)
        request = str(uuid.uuid4())
        eraser.open(w.d, doc.ref, request)
        # while the request is open, a new version of the reference is refused by the database
        with self.assertRaises(self.psycopg.errors.ObjectInUse):              # 55006, the erasure guards
            pipe.publish(self.document(w, ref=doc.ref, text="# Erase me\n\nnew text during the erasure\n"))
        receipt = eraser.run(w.d, request)
        self.assertEqual(receipt["ref"], doc.ref)
        self.assertEqual(self.count(w, "rb_lexical.lexical_chunks", "AND revision_id=%s", (published.revision_id,)), 0)
        self.assertFalse(self.blobstore.cas_path(self.cas, digest).exists(), "the CAS file of the erased original")
        self.assertEqual([p.name for p in blob_files if p.exists()], [], "an erased document's vector blob survived (V1)")
        after = ef.page_hits(self.su, {"marker": marker.encode()})
        self.assertEqual(after, {"marker": []}, "a raw page still holds the erased words")
        self.assertEqual(self.search(w, marker), [])
        with self.assertRaises(self.pub.ErasedReference):
            pipe.publish(doc)
        self.assertTrue(rels, "the keyword rows' relations were found")
        # the database, not only the pipeline, keeps the erased head erased: no role lifts the tombstone or retitles it
        lift = ("UPDATE rb_publication.heads SET tombstoned=false, title='back again', publication_version=publication_version+1"
                " WHERE deployment_id=%s AND ref=%s")
        with self.assertRaises(self.psycopg.errors.CheckViolation):
            self.tx(lambda t: t.execute(lift, (w.d, doc.ref)))
        with self.assertRaises(self.psycopg.errors.CheckViolation):
            self.su.execute(lift, (w.d, doc.ref))
        self.assertEqual(self.head(w, doc.ref)[1:4:2], (True, ""))

    # ---- vector blobs: where erasure acts, discarded on failure, locked to the COMMIT (E558 review 1: V1, V2, V3) -------

    def test_vector_blobs_must_live_in_the_cas_root(self):
        w = self.world(generations=False)
        elsewhere = self.re.DirectoryBlobs(tempfile.mkdtemp(dir=self.dir))
        for blobs in (elsewhere, self.re.DirectoryBlobs(self.cas),
                      self.re.CasBlobs(self.blobstore.CasWriter(tempfile.mkdtemp(dir=self.dir)))):
            with self.subTest(blobs=str(blobs.directory)), self.assertRaises(ValueError):
                self.pub.Pipeline(self.ingest_login, w.d, cas_writer=self.writer, blobs=blobs,
                                  templates=self.embedder.EMBEDDINGGEMMA2, resolve_secret=self.resolve)
        with self.assertRaises(ValueError):
            self.re.CasBlobs(self.cas)                    # only a CasWriter's root

    def test_the_catch_up_refuses_a_blob_store_outside_the_cas_root(self):
        """E558 review 2: the catch-up wrote committed vector blobs into an outside directory, and an erasure of the
        document then left them there. Reembedding accepts only the CAS-rooted store."""
        w = self.world()
        outside = tempfile.mkdtemp(dir=self.dir)
        hollow = object.__new__(self.re.CasBlobs)       # never initialised: no bound root
        hollow.directory = Path(outside)
        cases = {"a DirectoryBlobs outside": self.re.DirectoryBlobs(outside),
                 "a DirectoryBlobs on the root": self.re.DirectoryBlobs(self.cas),
                 "a CasBlobs over another CasWriter": self.re.CasBlobs(self.blobstore.CasWriter(outside)),
                 "a CasBlobs built without __init__": hollow}
        # uninitialised but pointing AT the CAS root: only the bound-root clause refuses these (the reviewer's MA)
        unbound = object.__new__(self.re.CasBlobs)
        unbound.directory = Path(self.cas)
        cases["a CasBlobs without __init__ whose directory is the root"] = unbound
        misbound = object.__new__(self.re.CasBlobs)
        misbound.directory, misbound._root = Path(self.cas), Path(outside).resolve()
        cases["a CasBlobs whose directory is the root but whose bound root is another"] = misbound
        for name, blobs in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                self.re.Reembedding(self.login(), w.d, w.g.id, templates=self.embedder.EMBEDDINGGEMMA2, cas_writer=self.writer,
                                    resolve_secret=self.resolve, reader=self, blobs=blobs, context=self.context)
        with self.assertRaises(ValueError):                # the CAS root itself must be named
            self.re.Reembedding(self.login(), w.d, w.g.id, templates=self.embedder.EMBEDDINGGEMMA2, cas_writer=None,
                                resolve_secret=self.resolve, reader=self, blobs=self.blobs, context=self.context)

    def test_a_blob_store_moved_after_construction_still_writes_into_the_cas_root(self):
        w = self.world()
        self.pipeline(w).publish(self.document(w))
        second, run = self.generation(w.d, model_revision="rev-moved")
        outside = Path(tempfile.mkdtemp(dir=self.dir))
        run.blobs.directory = outside                     # the reviewer's N3: a later patch must not move the writes
        self.assertTrue(run.run().complete)
        self.assertEqual(list(outside.iterdir()), [], "a vector blob was written outside the CAS root")
        blobs = [d for (d,) in self.su.execute(
            "SELECT DISTINCT a.vector_blob_hash FROM rb_model.vector_artifacts a JOIN rb_model.processing_generations g"
            " ON g.deployment_id=a.deployment_id AND g.embedding_fingerprint=a.embedding_fingerprint WHERE g.id=%s", (second.id,)).fetchall()]
        self.assertTrue(blobs and all(self.blobstore.cas_path(self.cas, d).exists() for d in blobs))

    def test_the_scrub_ignores_caller_candidates_that_are_not_digests(self):
        root = Path(tempfile.mkdtemp(dir=self.dir))
        (root / "not-a-digest").write_bytes(b"keep")
        old = time.time() - 3600
        os.utime(root / "not-a-digest", (old, old))
        counts = self.tx(lambda t: self.blobstore.CasWriter(root).scrub(t, candidates=["not-a-digest", "../outside"]))
        self.assertTrue((root / "not-a-digest").exists(), counts)
        self.assertEqual((counts["candidates"], counts["removed"]), (0, 0))

    def test_an_erasure_removes_the_vector_blobs_the_catch_up_wrote(self):
        w = self.world()
        marker = "zqxcatch" + secrets.token_hex(4)
        doc = self.document(w, ref="secret/catch-" + marker[-8:], text="# Catch up\n\n" +
                            "\n\n".join("para %d %s" % (i, marker) for i in range(5)))
        pipe = self.pipeline(w)
        published = pipe.publish(doc)
        second, run = self.generation(w.d, model_revision="rev-catch")      # another fingerprint: the catch-up embeds
        self.assertTrue(run.run().complete)
        blobs = {d for (d,) in self.su.execute(
            "SELECT DISTINCT a.vector_blob_hash FROM rb_model.vector_artifacts a JOIN rb_model.chunks c ON c.deployment_id=a.deployment_id"
            " AND c.content_hash=a.input_hash JOIN rb_model.processing_generations g ON g.deployment_id=c.deployment_id"
            " AND g.id=c.generation_id AND g.embedding_fingerprint=a.embedding_fingerprint"
            " WHERE c.deployment_id=%s AND c.revision_id=%s AND c.generation_id=%s", (w.d, published.revision_id, second.id)).fetchall()}
        self.assertTrue(blobs and all(self.blobstore.cas_path(self.cas, d).exists() for d in blobs), "positive control: the catch-up wrote blobs")
        pipe.publish(self.pub.Tombstone(doc.ref, "archived"))
        self.erasure.Eraser(self.eraser_login, self.owner, self.cas, RETENTION).erase(w.d, doc.ref, str(uuid.uuid4()))
        self.assertEqual(sorted(d for d in blobs if self.blobstore.cas_path(self.cas, d).exists()), [], "the catch-up's vector blobs survived erasure")

    def test_a_row_committed_between_the_batch_read_and_the_lock_keeps_its_file(self):
        root = Path(tempfile.mkdtemp(dir=self.dir))
        writer = self.blobstore.CasWriter(root)
        payload = ("late commit " + secrets.token_hex(6)).encode()
        digest = hashlib.sha256(payload).hexdigest()
        (root / digest).write_bytes(payload)
        old = time.time() - 3600
        os.utime(root / digest, (old, old))

        def commit_now(unreferenced):                   # after the batch read saw no row, before the try-lock
            self.assertIn(digest, unreferenced)
            self.su.execute("INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,%s,'text/plain')",
                            (digest, len(payload)))
        counts = self.tx(lambda t: writer.scrub(t, between=commit_now))
        self.assertTrue((root / digest).exists(), counts)
        self.assertEqual((counts["removed"], counts["kept"]), (0, 1))

    def test_a_failed_write_discards_the_vector_blobs_it_created(self):
        w = self.world()
        seen = {}

        def crash(outcome):
            seen["blobs"] = [self.blobstore.cas_path(self.cas, d) for d in outcome.created_blobs]
            seen["existed"] = [p.exists() for p in seen["blobs"]]
            raise RuntimeError("crash injected after every write, before the commit")
        doc = self.document(w)
        with self.assertRaises(RuntimeError):
            self.pipeline(w, fault=crash).publish(doc)
        self.assertTrue(seen["blobs"], "the write created vector blobs")
        self.assertTrue(all(seen["existed"]))
        self.assertEqual([p.name for p in seen["blobs"] if p.exists()], [], "a failed write left its vector blobs (V2)")
        self.assertFalse(self.blobstore.cas_path(self.cas, hashlib.sha256(doc.data).hexdigest()).exists())

    def test_a_scrub_between_the_blob_write_and_the_commit_removes_nothing_the_commit_needs(self):
        w = self.world()
        counts = {}
        scrubber = self.db.connect()
        self.addCleanup(scrubber.close)

        def scrub_now(outcome):                        # inside the open write transaction, after every write
            counts["blobs"] = list(outcome.created_blobs)
            with scrubber.transaction():
                counts["scrub"] = self.writer.scrub(self._Transaction(scrubber.cursor()), min_age=0)
                # the blob write holds each digest's lock to its COMMIT, so the erasure executor and the governed
                # reclaim (which act on the sharded tree the scrub never lists) wait for it (V3)
                counts["locked"] = [d for d in counts["blobs"] if scrubber.execute(
                    "SELECT pg_try_advisory_xact_lock(%s)", (self.erasure.cas_lock_key(d),)).fetchone()[0] is not True]
        outcome = self.pipeline(w, fault=scrub_now).publish(self.document(w))
        self.assertEqual(outcome.action, "published")
        self.assertTrue(counts["blobs"])
        self.assertEqual(sorted(counts["locked"]), sorted(counts["blobs"]), "a blob write in flight without its lock")
        missing = [d for d in counts["blobs"] if not self.blobstore.cas_path(self.cas, d).exists()]
        self.assertEqual(missing, [], "the scrub deleted a committed artifact's vector blob (V3)")
        for d in counts["blobs"]:
            self.assertIsNotNone(self.su.execute("SELECT 1 FROM rb_content.objects WHERE digest=%s", (d,)).fetchone())

    def test_the_scrub_reaches_an_orphan_behind_more_committed_files_than_its_bound(self):
        root = Path(tempfile.mkdtemp(dir=self.dir))  # a root of its own: 8 committed files, then the one orphan
        writer = self.blobstore.CasWriter(root)
        for i in range(1, 9):                          # committed files that sort before the orphan
            name = "%064x" % (i + int(secrets.token_hex(4), 16) * 1000)
            (root / name).write_bytes(b"committed")
            self.su.execute("INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,9,'text/plain')"
                            " ON CONFLICT DO NOTHING", (name,))
        orphan = root / ("f" * 56 + secrets.token_hex(4))
        orphan.write_bytes(b"orphan")
        old = time.time() - 3600
        for path in root.iterdir():
            os.utime(path, (old, old))
        counts = self.tx(lambda t: writer.scrub(t, limit=3))
        self.assertFalse(orphan.exists(), counts)
        self.assertGreaterEqual(counts["kept"], 8)

    # ---- 0018's precondition ------------------------------------------------------------------------------------------

    def test_0018_refuses_to_apply_while_an_erasure_request_is_open(self):
        from relaybrain.foundation.postgres import migrations
        db = pg_live.DisposableDatabase("rb_pre18_")
        self.addCleanup(db.drop)
        with db.connect(autocommit=True) as connection:
            for version in [v for v in sorted(migrations.REGISTRY) if v < 18]:
                connection.execute(migrations.registered_migration(version).sql.decode("utf-8"))
            d, request = str(uuid.uuid4()), str(uuid.uuid4())
            columns = [r[0] for r in connection.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_schema='rb_erasure' AND table_name='requests'"
                " AND is_nullable='NO' AND column_default IS NULL").fetchall()]
            values = {"deployment_id": d, "id": request, "ref": "secret/x", "tombstone_version": 1, "plan": "{}", "opened_by": "op"}
            self.assertTrue(set(columns) <= set(values), columns)
            names = sorted(values)
            connection.execute("ALTER TABLE rb_erasure.requests DISABLE TRIGGER ALL")     # a bare journal row, no FK chain
            connection.execute("INSERT INTO rb_erasure.requests(%s) VALUES(%s)" % (",".join(names), ",".join(["%s"] * len(names))),
                               [values[n] for n in names])
            with self.assertRaises(self.psycopg.errors.ObjectInUse) as caught:
                connection.execute(migrations.registered_migration(18).sql.decode("utf-8"))
            self.assertIn("0018 refused: an erasure request is open", str(caught.exception))
            self.assertIsNone(connection.execute("SELECT to_regclass('rb_lexical.lexical_chunks')").fetchone()[0])

    def test_the_erasure_path_at_0018_is_0017s_with_the_chunk_keyword_rows_after_it(self):
        # E584: 0018 replaces rb_erasure.affected_tables with the list 0017_notes left (read here off the registered
        # 0017 file, which 0018 never edits) and rb_lexical.lexical_chunks after it; 0017's rb_erasure.path() reports it to
        # the executor, and the owner's own read before compaction is the same list.
        from relaybrain.foundation.postgres import migrations
        text = migrations.registered_migration(17).sql.decode("utf-8")
        steps = re.findall(r"'([a-z]+)'", re.search(r"FUNCTION rb_erasure\.step_order\(\).*?SELECT ARRAY\[([^\]]*)\]::text\[\]",
                                                    text, re.S).group(1))
        tables = re.findall(r"'([a-z_.]+)'", re.search(r"FUNCTION rb_erasure\.affected_tables\(\).*?SELECT ARRAY\[([^\]]*)\]::regclass\[\]",
                                                       text, re.S).group(1))
        self.assertEqual(len(tables), 9)
        self.assertIn("rb_notes.notes", tables)
        path = self.su.execute("SELECT rb_erasure.path()").fetchone()[0]
        expected_steps = list(self.erasure.DOCUMENTS_STEPS)
        expected_tables = tables + ["rb_lexical.lexical_chunks", "rb_documents.documents", "rb_documents.large_media_chunks"]
        self.assertEqual(path, {"steps": expected_steps, "affected_tables": expected_tables})
        listed = [row[0] for row in self.owner.execute(self.erasure.AFFECTED_SQL).fetchall()]
        self.assertEqual(listed, path["affected_tables"])
        self.assertEqual(self.erasure.Eraser(self.eraser_login, self.owner, self.cas, RETENTION).path(),
                         (tuple(expected_steps), tuple(expected_tables)))

    # ---- S2: a process killed inside the write ------------------------------------------------------------------------

    def test_a_process_killed_inside_the_write_leaves_an_orphan_only_the_governed_reclaim_removes(self):
        # The writers write the sharded layout (document-door design 6.1). Design 6.2: an orphan there is reported by
        # the reconcile and removed only by the governed reclaim, with a receipt; the worker's per-cycle scrub keeps
        # its flat-root scope and leaves it, however old.
        w = self.world(generations=False)
        text = "# Killed\n\nkilled inside its write wordsigkill%s\n" % w.nonce
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        descriptor, path = tempfile.mkstemp(dir=self.dir, suffix=".json")
        pidfile, readyfile = path + ".pid", path + ".ready"
        spec = {"dsn": self.db.login_conninfo("relaybrain_ingest"), "deployment": w.d, "cas": str(self.cas),
                "blobs": str(self.blobs.directory), "pidfile": pidfile, "readyfile": readyfile,
                "ref": "relayhall/report/killed-" + w.nonce, "compartment": w.stable, "text": text}
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(spec, handle)
        os.chmod(path, 0o600)
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
        script = str(Path(__file__).parent / "support" / "ingest_child.py")
        outcome = {}

        def child():                                    # bounded: the census of tests/test_ci_shards.py wants a timeout
            outcome["done"] = subprocess.run([sys.executable, script, path], stdin=subprocess.DEVNULL, capture_output=True,
                                             text=True, env=env, timeout=120)
        runner = threading.Thread(target=child)
        runner.start()
        deadline = time.monotonic() + 60
        while not os.path.exists(readyfile):
            self.assertLess(time.monotonic(), deadline, "the child never reached its write")
            self.assertTrue(runner.is_alive(), outcome.get("done") and outcome["done"].stderr)
            time.sleep(0.02)
        pid = int(Path(pidfile).read_text("utf-8"))
        self.assertEqual(Path(readyfile).read_text("utf-8"), digest, "the child wrote the CAS file in its transaction")
        os.kill(pid, signal.SIGKILL)                    # inside the open write transaction: nothing of it can clean up
        runner.join(30)
        self.assertFalse(runner.is_alive())
        self.assertEqual(outcome["done"].returncode, -signal.SIGKILL)
        orphan = self.blobstore.cas_path(self.cas, digest)
        self.assertTrue(orphan.exists(), "the kill left the original as a file")
        self.assertIsNone(self.su.execute("SELECT 1 FROM rb_content.objects WHERE digest=%s", (digest,)).fetchone())
        self.assertEqual(self.count(w, "rb_publication.heads"), 0)
        core, row = self.core_with_report(w)
        worker = self.worker(w, core, owner="worker-scrub")
        worker.cycle()
        os.utime(orphan, (time.time() - 3600, time.time() - 3600))  # an hour later, the next cycle of any worker
        worker.cycle()
        self.assertTrue(orphan.exists(), worker.scrubbed)
        self.assertEqual(worker.scrubbed["candidates"], 0, worker.scrubbed)
        # the reconcile reports it (deleting nothing); the reclaim, as the erasure login, removes it with a receipt
        later = time.time() + 700
        report_path = Path(self.dir) / ("reconcile-" + w.nonce + ".json")
        report = self.blobstore.reconcile_cas(self.eraser_login, self.cas, report_out=report_path, clock=lambda: later)
        self.assertIn(digest, report["orphan_files"])
        self.assertTrue(orphan.exists(), "reconcile deletes nothing")
        # this test's orphan only (the shared root holds other tests' files): the reclaim re-checks every listed digest
        report_path.write_text(json.dumps(dict(report, orphan_files=[digest])), "utf-8")
        result = self.blobstore.reclaim_cas(self.eraser_login, self.cas, report_path)
        self.assertEqual([r["digest"] for r in result["reclaimed"]], [digest])
        self.assertFalse(orphan.exists())
        receipts = self.su.execute("SELECT body FROM rb_governor.ledger WHERE body->>'action'='reclaim' AND body->>'digest'=%s",
                                   (digest,)).fetchall()
        self.assertEqual([(r[0]["byte_length"], r[0]["operator"]) for r in receipts], [(len(text.encode("utf-8")), ERASURE_LOGIN)])

    def test_each_cycle_scrubs_an_old_legacy_flat_orphan_and_never_a_sharded_one(self):
        w = self.world(generations=False)
        flat_bytes, sharded_bytes = ("flat orphan " + w.nonce).encode(), ("sharded orphan " + w.nonce).encode()
        flat = self.cas / hashlib.sha256(flat_bytes).hexdigest()           # the layout every writer used before DD-1
        flat.write_bytes(flat_bytes)
        sharded = self.blobstore.cas_path(self.cas, hashlib.sha256(sharded_bytes).hexdigest())
        sharded.parent.mkdir(parents=True, exist_ok=True)
        sharded.write_bytes(sharded_bytes)
        core, row = self.core_with_report(w)
        worker = self.worker(w, core, owner="worker-flat")
        worker.cycle()                                              # the default age: a fresh file is not touched
        self.assertTrue(flat.exists(), worker.scrubbed)
        old = time.time() - 3600
        for path in (flat, sharded):
            os.utime(path, (old, old))
        worker.cycle()                                              # an hour later, the next cycle of any worker
        self.assertFalse(flat.exists(), worker.scrubbed)
        self.assertGreaterEqual(worker.scrubbed["removed"], 1)
        self.assertTrue(sharded.exists(), "the scrub removed a sharded orphan (design 6.2: only the governed reclaim does)")
        self.assertEqual(sharded.read_bytes(), sharded_bytes)

    def test_the_scrub_keeps_committed_files_and_skips_a_digest_whose_lock_is_held(self):
        # The scrub's scope is the legacy flat layout `<root>/<h>`: a flat copy of a committed digest is kept, a flat
        # orphan is removed unless its lock is held, and a sharded orphan beside them is never touched.
        w = self.world(generations=False)
        doc = self.document(w)
        self.pipeline(w).publish(doc)
        kept = self.cas / hashlib.sha256(doc.data).hexdigest()
        kept.write_bytes(doc.data)
        orphan_bytes = ("orphan " + w.nonce).encode()
        orphan = self.cas / hashlib.sha256(orphan_bytes).hexdigest()
        orphan.write_bytes(orphan_bytes)
        sharded_bytes = ("sharded " + w.nonce).encode()
        sharded = self.blobstore.cas_path(self.cas, hashlib.sha256(sharded_bytes).hexdigest())
        sharded.parent.mkdir(parents=True, exist_ok=True)
        sharded.write_bytes(sharded_bytes)
        temporary = self.cas / (".tmp-" + w.nonce)
        temporary.write_bytes(b"torn")
        old = time.time() - 3600
        for path in (kept, orphan, sharded):
            os.utime(path, (old, old))
        two_days = time.time() - 2 * 86400
        os.utime(temporary, (two_days, two_days))
        # a temporary file younger than a day may belong to a live writer: kept, even with no age bound on digests
        own = Path(tempfile.mkdtemp(dir=self.dir))
        young = own / (".tmp-" + w.nonce)
        young.write_bytes(b"in flight")
        os.utime(young, (old, old))
        self.assertEqual(self.tx(lambda t: self.blobstore.CasWriter(own).scrub(t, min_age=0))["temporary"], 0)
        self.assertTrue(young.exists(), "a temporary file younger than a day was removed")
        holder = self.db.connect()
        self.addCleanup(holder.close)
        with holder.transaction():                       # a writer in flight on the orphan's digest
            holder.execute("SELECT pg_advisory_xact_lock(%s)", (self.erasure.cas_lock_key(orphan.name),))
            counts = self.tx(lambda t: self.writer.scrub(t))
            self.assertTrue(orphan.exists(), counts)
            self.assertGreaterEqual(counts["busy"], 1)
        counts = self.tx(lambda t: self.writer.scrub(t))
        self.assertFalse(orphan.exists(), counts)
        self.assertFalse(temporary.exists(), counts)
        self.assertTrue(kept.exists(), "a committed file was scrubbed")
        self.assertEqual(kept.read_bytes(), doc.data)
        self.assertTrue(sharded.exists(), "the scrub removed a sharded orphan")
        # handed the sharded orphan's digest, the scrub still unlinks only the flat path
        counts = self.tx(lambda t: self.writer.scrub(t, candidates=[sharded.name]))
        self.assertTrue(sharded.exists(), counts)
        self.assertEqual(counts["removed"], 0, counts)

    def test_v2_board_publication_single_project_private_exclusion_and_fail_closed_withdrawal(self):
        from relaybrain import runtime_pg_ingest

        w = self.world()
        core = CoreStub(CORE_TOKEN)
        core.__enter__()
        self.addCleanup(core.__exit__, None, None, None)

        project_id = w.stable
        private_proj_id = str(uuid.uuid4())
        task_id = str(uuid.uuid4())
        report_id = str(uuid.uuid4())
        private_task_id = str(uuid.uuid4())

        dep = core.configure_v2(w.d, [project_id])
        task_proj = {
            "kind": "task", "id": task_id, "projectId": project_id, "compartmentId": project_id,
            "title": "Pilot v2 task", "description": "taskomega pilot description",
            "status": "todo", "priority": "normal", "tags": [], "subtasks": [],
            "definitionOfDone": ["Verify v2 broker release"],
            "createdAt": "2026-12-14T00:00:00Z", "updatedAt": "2026-12-14T00:00:00Z",
        }
        report_proj = {
            "kind": "report", "id": report_id, "projectId": project_id, "compartmentId": project_id,
            "title": "Pilot v2 report", "summary": "summarypilot", "content": "reportomega body text",
            "tags": [], "createdAt": "2026-12-14T00:00:00Z", "updatedAt": "2026-12-14T00:00:00Z",
        }
        private_proj = {
            "kind": "task", "id": private_task_id, "projectId": private_proj_id, "compartmentId": private_proj_id,
            "title": "Assignment-only item", "description": "secretassignmentomega",
            "status": "todo", "priority": "normal", "tags": [], "subtasks": [], "definitionOfDone": [],
            "createdAt": "2026-12-14T00:00:00Z", "updatedAt": "2026-12-14T00:00:00Z",
        }
        dec_t = core.record_v2_decision(w.d, "task", task_id, "publish", project_id, "rev-t1", task_proj)
        dec_r = core.record_v2_decision(w.d, "report", report_id, "publish", project_id, "rev-r1", report_proj)
        core.record_v2_decision(w.d, "task", private_task_id, "publish", private_proj_id, "rev-p1", private_proj)

        projects = self.rh.ProjectMap([self.rh.Project(project_id, "Pilot", project_id)])
        client = self.rh.RelayHallClient(
            core.base, credential_ref=CORE_REF,
            resolve_secret=lambda r: CORE_TOKEN if r == CORE_REF else None, pause=0,
        )
        source = self.rh.RelayHallSource(
            client, projects, self.rh.Policy(private_markers=("kf:private",)),
            require_publication=True, deployment_id=w.d,
        )
        connection = self.login()
        state = self.ingest_mod.StateFile(Path(tempfile.mkdtemp(dir=self.dir)) / "v2-state.json")
        worker = runtime_pg_ingest.BoardIngestWorker(connection, self.pipeline(w, connection), source, state, owner="v2-worker")
        worker.poll_seconds, worker.batch, worker.resync_seconds = 30.0, 20, 3600
        worker.next_at, worker.next_resync_at = 0.0, 0.0

        # 1) Single-project pilot ingests task + report, acks ledger after durable state, and excludes unapproved project.
        res = runtime_pg_ingest.run_board_ingest(type("H", (), {"board_ingest": worker})(), 100.0)
        self.assertIsNotNone(res)
        self.assertIn(dec_t["id"], dep["acks"])
        self.assertIn(dec_r["id"], dep["acks"])
        self.assertEqual(self.search(w, "taskomega"), ["relayhall/task/" + task_id])
        self.assertEqual(self.search(w, "reportomega"), ["relayhall/report/" + report_id])
        self.assertEqual(self.search(w, "secretassignmentomega"), [])

        # 2) Revocation (ledger withdraw on task) & broker 403 refusal (on report) tombstone both fail-closed via resync.
        core.record_v2_decision(w.d, "task", task_id, "withdraw", project_id, "rev-t2", None, removal_reason="revoked")
        dep["broker_refusals"][("report", report_id)] = (403, "not_authorized")
        worker.next_resync_at = 0.0
        worker.next_at = 200.0
        res2 = runtime_pg_ingest.run_board_ingest(type("H", (), {"board_ingest": worker})(), 200.0)
        self.assertIsNotNone(res2)
        self.assertEqual(self.search(w, "taskomega"), [])
        self.assertEqual(self.search(w, "reportomega"), [])

        # 3) Deployment rollback (enabled=False -> 404 on contract) refuses pass cleanly without clearing tombstones.
        dep["enabled"] = False
        worker.next_at = 300.0
        logs = []
        self.assertIsNone(runtime_pg_ingest.run_board_ingest(type("H", (), {"board_ingest": worker})(), 300.0, logs.append))
        self.assertTrue(any("ConnectorError" in line for line in logs))


if __name__ == "__main__":
    unittest.main()
