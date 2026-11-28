"""Re-embedding over generations on a real, disposable PostgreSQL 16 + pgvector (default store N3a; design section 6.3).

Skipped unless RB_TEST_PG_DSN names a disposable server (tests/support/pg_live.py). The database is built the operator's way
(pg_live.OperatorDatabase); everything runs as relaybrain_ingest, the worker's login, through the adapters' transaction
bridge. The corpus is tests/support/erasure_fixture.py's (the active generation, written by the superuser); the target
generation is created by the code under test from a provider configuration REGISTERED in the database and served by the stub
https server of tests/support/embeddings_stub.py (a CA this test creates). Every expectation is computed by an OUTSIDE ANCHOR:
the superuser reads the tables directly, and the vectors are recomputed here from the exact rendered texts (stub_vector).

Proofs:
- R-e, nothing re-embeds without an operator: `begin` refuses a missing/foreign act and a disclosure that is not exactly the
  provider's (destination and billability), a provider whose egress is disabled, and a second open generation; a source
  census (tests/test_reembedding.py) shows it is the only caller of generations.create; a catch-up of a generation that is active, retired or unknown
  sends nothing;
- the catch-up: chunks are seeded from the active generation only for CURRENT revisions and only for an unchanged chunker
  (RechunkRequired otherwise); batches are bounded; every input is embedded once; the projections equal the vectors of the
  rendered document template; progress is counted from the tables; the dimension of the generation is checked and a wrong
  answer writes nothing; content the reader withholds is never sent and keeps the flip refused;
- crash and resume: a reader that fails mid-run, and a process killed with SIGKILL mid-run, each leave only whole batches and
  release the lock; the resumed run completes with every input embedded once (the batch in flight at the kill apart);
- two catch-ups: one holds the lock, the other is refused CatchUpBusy before it reads any work, and runs after release;
  two concurrent runs end in exactly one provider call per input;
- the alias flip: refused without coverage, without the index, with a stale epoch and for a generation that is already the
  head; one transaction moves the statuses and the pointer, observed by concurrent readers that never see zero or two active
  generations, nor a head that is not active; two flips with one epoch: one wins;
- the flip against the write transactions (the head lock): a flip cannot commit while a write transaction that read the
  targets is open (it would retire the only generation that holds what that transaction writes); once the write commits,
  the catch-up takes it and the flip goes through; `write_targets` waits for a flip in flight and then names only what the
  flip committed;
- unchanged vectors cost no provider call (drill F11): a second generation with the same provider configuration is caught
  up with zero requests; the dual-write hook (`write_targets`, `project`) writes the active and the building generation and is
  idempotent;
- rollback is wired to the verifier of 0015: it moves the pointer back when the generations hold the same current revisions
  and the database refuses it (R9) when new content reached only the new generation.
scripts/embedder_mutation_proof.py removes each guard in turn and requires the named tests to go red.
"""
import json
import os
import random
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
from support.embeddings_stub import Authority, StubEmbeddingServer, stub_vector

DSN = pg_live.dsn()
DIMS = 8


def lock_timeout_seconds():
    """The worker's lock_timeout, read from the SETUP its transactions run (transaction_bridge.SETUP), in seconds."""
    from relaybrain.foundation.postgres.transaction_bridge import SETUP
    found = [s for s in SETUP if "lock_timeout" in s]
    assert len(found) == 1, SETUP
    value = found[0].split("=", 1)[1].strip().strip("'")
    for unit, factor in (("ms", 0.001), ("min", 60.0), ("s", 1.0)):
        if value.endswith(unit):
            return float(value[:-len(unit)]) * factor
    return float(value) * 0.001          # PostgreSQL's unit for a bare lock_timeout number is milliseconds


# How long a test may wait to see a waiter reach the lock: well inside the worker's lock_timeout, so the holder can still
# end its transaction before the waiter gives up.
LOCK_WAIT = 0.8 * lock_timeout_seconds()
SECRET_REF = 'secret-ref:stub/reembed'
ZERO = '00000000-0000-0000-0000-000000000000'


def vector(i, k):
    rnd = random.Random(i * 1000 + k)           # distinct chunks have distinct vectors, hence distinct content hashes
    return ef.f32([rnd.random() + 0.05 for _ in range(DIMS)])


def expected_vector(text):
    """The document-template vector the stub gives `text`, as float32 (normalization none)."""
    return ef.f32(stub_vector('title: none | text: ' + text, DIMS))


class Reader:
    """The ContentReader double: chunk -> text from a dictionary; `withheld` revisions give None; counts every read."""

    def __init__(self, texts):
        self.texts = texts
        self.withheld = set()
        self.reads = 0
        self.fail_after = None

    def read(self, deployment_id, chunk):
        self.reads += 1
        if self.fail_after is not None and self.reads > self.fail_after:
            raise RuntimeError('reader failure injected')
        if chunk.revision_id in self.withheld:
            return None
        return self.texts[(chunk.revision_id, chunk.ordinal)]


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class ReembeddingLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from relaybrain.foundation import embedder
        from relaybrain.foundation.postgres import generations, projections, provider_registry, reembedding
        from relaybrain.foundation.postgres.transaction_bridge import SETUP, _Transaction
        cls.embedder, cls.generations, cls.projections = embedder, generations, projections
        cls.registry, cls.re, cls.SETUP, cls._Transaction = provider_registry, reembedding, SETUP, _Transaction
        cls.psycopg = pg_live.psycopg_module()
        cls.dir = tempfile.mkdtemp(prefix="rb-n3a-live-")
        cls.cas = Path(cls.dir) / "cas"
        cls.blobs_dir = Path(cls.dir) / "blobs"
        cls.cas.mkdir()
        cls.blobs_dir.mkdir()
        cls.authority = Authority(cls.dir, "live")
        cls.context = embedder.tls_context(ca_file=cls.authority.ca_file)
        cls.db = pg_live.OperatorDatabase("rb_reembed_")
        cls.open = []
        try:
            cls.su = cls.db.connect(autocommit=True)
        except BaseException:
            cls.cleanup()
            raise

    @classmethod
    def cleanup(cls):
        for connection in cls.open:
            try:
                connection.close()
            except Exception:
                pass
        su = cls.__dict__.get("su")
        if su is not None:
            su.close()
        cls.db.drop()
        shutil.rmtree(cls.dir, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    # ---- fixtures ---------------------------------------------------------------------------------------------------

    def login(self):
        connection = self.db.login("relaybrain_ingest")
        self.addCleanup(connection.close)
        return connection

    def ingest(self, body, connection=None):
        connection = connection or self.ingest_login
        with connection.transaction():
            cursor = connection.cursor()
            for statement in self.SETUP:
                cursor.execute(statement)
            return body(self._Transaction(cursor))

    def setUp(self):
        self.ingest_login = self.login()
        self.token = secrets.token_hex(12)
        self.servers = []
        from relaybrain.foundation.blobstore import CasWriter
        self.blobs = self.re.CasBlobs(CasWriter(self.cas))       # vector blobs live in the CAS root (both writers require it)

    def serve(self, **options):
        server = StubEmbeddingServer(self.authority, dimensions=options.pop("dimensions", DIMS), **options)
        server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        return server

    def world(self, docs=9, versions=()):
        """A deployment, the active generation A (written by the superuser) and `docs` documents; chunks per document
        1 + i % 3; the documents named in `versions` get a second version (their first revision is no longer current)."""
        c = ef.Corpus(self.su, str(self.cas), secrets.randbits(32))
        a = c.generation(DIMS, "cosine", active=True)
        comp = c.compartment()
        texts = {}
        for i in range(docs):
            for version in (1, 2) if i in versions else (1,):
                n = 1 + i % 3
                body = "doc %d v%d" % (i, version)
                c.publish("doc/%d" % i, comp, body, vectors={a: [vector(i + 40 * version, k) for k in range(n)]})
        for rev, ref in self.su.execute("SELECT id::text, ref FROM rb_content.revisions WHERE deployment_id=%s", (c.deployment,)).fetchall():
            for k in range(3):
                texts[(rev, k)] = "%s chunk %d" % (ref, k)
        reader = Reader(texts)
        return type("World", (), {"c": c, "d": c.deployment, "a": a, "comp": comp, "reader": reader})

    def register(self, w, server, **overrides):
        fields = dict(provider_id="stub-embeddings", endpoint_identity=server.base, model_id="stub-model", model_revision="rev1",
                      dimensions=DIMS, secret_ref=SECRET_REF, tokenizer="stub-tokenizer", tokenizer_version="1",
                      normalization="none", timeout_ms=5000, retry_budget=0, batch_size=4, concurrency=1,
                      egress_policy="explicit-approved", activation="fixture")
        fields.update(overrides)
        config = self.embedder.build_config(self.embedder.EMBEDDINGGEMMA2, **fields)
        ref = self.ingest(lambda t: self.registry.register(t, w.d, config))
        return config, ref

    def spec(self, w, ref, **overrides):
        spec = {"id": str(uuid.UUID(int=secrets.randbits(128))), "parser_spec": "synthetic-parser/1",
                "chunker_spec": "synthetic-chunker/1", "provider_config_id": ref.config_digest,
                "embedding_fingerprint": ref.fingerprint, "dimensions": DIMS, "metric": "cosine"}
        spec.update(overrides)
        return spec

    def act(self, config, operator="operator-a", **overrides):
        from relaybrain.foundation import egress
        disclosure = egress.probe_disclosure(config)
        return self.re.OperatorAct(operator, overrides.get("acknowledged", disclosure))

    def begin(self, w, server, **overrides):
        config, ref = self.register(w, server)
        spec = self.spec(w, ref)
        generation = self.ingest(lambda t: self.re.begin(t, w.d, spec, self.act(config)))
        return config, ref, generation

    def runner(self, w, generation, connection=None, **options):
        options.setdefault("batch_size", 4)
        return self.re.Reembedding(connection or self.login(), w.d, generation, templates=self.embedder.EMBEDDINGGEMMA2,
                                   cas_writer=self.blobs.cas_writer,
                                   resolve_secret=lambda ref: self.token if ref == SECRET_REF else self.unexpected_secret(ref),
                                   reader=w.reader, blobs=self.blobs, context=self.context, sleep=lambda s: None, **options)

    def unexpected_secret(self, ref):
        """The resolver's answer to a reference it does not know (named so it does not shadow unittest's fail)."""
        raise AssertionError("unexpected secret reference")

    def prepared(self, w, server, **options):
        """begin + index + a runner for the new generation."""
        config, ref, generation = self.begin(w, server)
        run = self.runner(w, generation.id, **options)
        run.prepare_index()
        return config, ref, generation, run

    # ---- outside anchors ----------------------------------------------------------------------------------------------

    def current_chunks(self, w, generation):
        """{(revision_id, ordinal)} of the chunks of CURRENT revisions in `generation`, read directly."""
        rows = self.su.execute(
            "SELECT k.revision_id::text, k.ordinal FROM rb_model.chunks k JOIN rb_content.revisions r ON r.id=k.revision_id"
            " JOIN rb_publication.heads h ON h.deployment_id=r.deployment_id AND h.ref=r.ref AND h.publication_version=r.publication_version"
            " AND h.content_sha256=r.content_sha256 WHERE k.deployment_id=%s AND k.generation_id=%s", (w.d, generation)).fetchall()
        return {(r, o) for r, o in rows}

    def projected(self, w, generation):
        rows = self.su.execute("SELECT revision_id::text, ordinal, embedding::text FROM rb_model.projections"
                               " WHERE deployment_id=%s AND generation_id=%s", (w.d, generation)).fetchall()
        return {(r, o): ef.f32(json.loads(v)) for r, o, v in rows}

    def head(self, w):
        return self.su.execute("SELECT generation_id::text, publication_epoch FROM rb_model.generation_heads WHERE deployment_id=%s",
                               (w.d,)).fetchone()

    def statuses(self, w):
        return dict(self.su.execute("SELECT id::text, status FROM rb_model.processing_generations WHERE deployment_id=%s", (w.d,)).fetchall())

    def generations_count(self, w):
        return self.su.execute("SELECT count(*) FROM rb_model.processing_generations WHERE deployment_id=%s", (w.d,)).fetchone()[0]

    def rendered(self, w, key):
        return "title: none | text: " + w.reader.texts[key]

    # ---- R-e: nothing re-embeds without an operator ----------------------------------------------------------------------

    def test_begin_refuses_everything_that_is_not_an_operator_act_and_creates_nothing(self):
        from relaybrain.foundation import egress
        from relaybrain.foundation.postgres.protocols import ProbeDisclosure
        w = self.world(docs=2)
        server = self.serve()
        config, ref = self.register(w, server)
        spec = self.spec(w, ref)
        before = self.generations_count(w)
        good = egress.probe_disclosure(config)
        self.assertEqual(good, ProbeDisclosure(server.base, True, True))
        bad_acts = {
            "none": None, "a dict": {"operator": "x", "acknowledged": good}, "no operator": self.re.OperatorAct("", good),
            "blank operator": self.re.OperatorAct("  ", good), "long operator": self.re.OperatorAct("x" * 200, good),
            "no disclosure": self.re.OperatorAct("op", None),
            "other destination": self.re.OperatorAct("op", ProbeDisclosure("https://elsewhere.example.test/v1", True, True)),
            "cost denied": self.re.OperatorAct("op", ProbeDisclosure(server.base, False, True)),
            "no owner action": self.re.OperatorAct("op", ProbeDisclosure(server.base, True, False)),
        }
        for name, act in bad_acts.items():
            with self.subTest(name), self.assertRaises(self.re.NotAnOperatorAct):
                self.ingest(lambda t: self.re.begin(t, w.d, spec, act))
        self.assertEqual(self.generations_count(w), before)
        self.assertEqual((server.accepted, server.requests), (0, []))

    def test_begin_refuses_a_provider_whose_egress_is_disabled_and_an_unregistered_one(self):
        w = self.world(docs=2)
        server = self.serve()
        config, ref = self.register(w, server, egress_policy="disabled")
        from relaybrain.foundation.postgres.protocols import EgressRefused, ProbeDisclosure
        spec = self.spec(w, ref)
        with self.assertRaises(EgressRefused):
            self.ingest(lambda t: self.re.begin(t, w.d, spec, self.re.OperatorAct("op", ProbeDisclosure(server.base, True, True))))
        unknown = self.spec(w, ref, provider_config_id="b" * 64)
        with self.assertRaises(LookupError):
            self.ingest(lambda t: self.re.begin(t, w.d, unknown, self.re.OperatorAct("op", ProbeDisclosure(server.base, True, True))))
        self.assertEqual(self.generations_count(w), 1)

    def test_begin_is_idempotent_and_one_generation_is_built_at_a_time(self):
        w = self.world(docs=2)
        server = self.serve()
        config, ref, generation = self.begin(w, server)
        self.assertEqual((generation.status, generation.created, generation.embedding_fingerprint), ("building", True, ref.fingerprint))
        spec = self.spec(w, ref, id=generation.id)
        again = self.ingest(lambda t: self.re.begin(t, w.d, spec, self.act(config)))
        self.assertEqual((again.id, again.created), (generation.id, False))
        with self.assertRaises(self.re.ReembeddingBusy):
            self.ingest(lambda t: self.re.begin(t, w.d, self.spec(w, ref), self.act(config)))
        self.assertEqual(self.generations_count(w), 2)

    def test_the_generation_must_agree_with_the_registered_provider(self):
        from relaybrain.foundation.postgres.protocols import IncompatibleGeneration
        w = self.world(docs=1)
        server = self.serve()
        config, ref = self.register(w, server)
        for field, value in (("dimensions", 9), ("metric", "dot"), ("embedding_fingerprint", "c" * 64)):
            with self.subTest(field), self.assertRaises(IncompatibleGeneration):
                self.ingest(lambda t: self.re.begin(t, w.d, self.spec(w, ref, **{field: value}), self.act(config)))
        self.assertEqual(self.generations_count(w), 1)

    def test_a_generation_that_is_not_being_built_is_never_embedded_into(self):
        w = self.world(docs=2)
        server = self.serve()
        config, ref = self.register(w, server)
        for status_generation in (w.a, str(uuid.UUID(int=secrets.randbits(128)))):
            run = self.runner(w, status_generation)
            with self.subTest(generation=status_generation):
                with self.assertRaises((self.re.GenerationNotOpen, LookupError)):
                    run.run()
        self.assertEqual((server.accepted, server.requests), (0, []))

    # ---- the catch-up -----------------------------------------------------------------------------------------------

    def test_catch_up_projects_every_current_chunk_once_in_bounded_batches(self):
        w = self.world(docs=9, versions=(2, 4))
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server, batch_size=4)
        current = self.current_chunks(w, w.a)
        old = {(r, o) for (r, o) in self.su.execute(
            "SELECT revision_id::text, ordinal FROM rb_model.chunks WHERE deployment_id=%s AND generation_id=%s", (w.d, w.a)).fetchall()} - current
        self.assertTrue(old, "the world holds non-current revisions")
        state = run.run()
        self.assertEqual((state.unprojected, state.unseeded, state.complete), (0, 0, True))
        self.assertEqual(state.chunks, len(current))
        got = self.projected(w, generation.id)
        self.assertEqual(set(got), current)
        self.assertFalse(old & set(self.current_chunks(w, generation.id)))
        self.assertFalse(old & {(r, o) for (r, o) in self.su.execute(
            "SELECT revision_id::text, ordinal FROM rb_model.chunks WHERE deployment_id=%s AND generation_id=%s",
            (w.d, generation.id)).fetchall()}, "non-current revisions are not copied")
        for key, vec in got.items():
            self.assertEqual(vec, expected_vector(w.reader.texts[key]), key)
        # every distinct input went to the provider once, as the document template renders it, in batches of at most four
        sent = server.texts()
        self.assertEqual(sorted(sent), sorted(self.rendered(w, k) for k in current))
        self.assertEqual(len(sent), len(set(sent)))
        self.assertTrue(all(len(r["body"]["input"]) <= 4 for r in server.requests))
        self.assertGreater(len(server.requests), 2)
        # artifacts, object commitments and blob files exist for every vector, named by their digest
        artifacts = self.su.execute("SELECT count(*) FROM rb_model.vector_artifacts WHERE deployment_id=%s AND embedding_fingerprint=%s",
                                    (w.d, ref.fingerprint)).fetchone()[0]
        self.assertEqual(artifacts, len({w.reader.texts[k] for k in current}))
        for (digest,) in self.su.execute("SELECT vector_blob_hash FROM rb_model.vector_artifacts WHERE deployment_id=%s AND embedding_fingerprint=%s",
                                         (w.d, ref.fingerprint)).fetchall():
            self.assertEqual(len(self.blobs.get(digest)), 8 + 4 * DIMS)
            self.assertIsNotNone(self.su.execute("SELECT 1 FROM rb_content.objects WHERE digest=%s", (digest,)).fetchone())
        # the run released its lock, and a repeat sends nothing
        before = len(server.requests)
        self.assertTrue(self.runner(w, generation.id).run().complete)
        self.assertEqual(len(server.requests), before)

    def test_progress_is_counted_from_the_tables(self):
        w = self.world(docs=6)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server, batch_size=3)
        total = len(self.current_chunks(w, w.a))
        state = run.progress()
        self.assertEqual((state.chunks, state.unprojected, state.unseeded, state.complete), (0, 0, 6, False))
        run.run(max_batches=2)
        state = run.progress()
        projected = len(self.projected(w, generation.id))
        self.assertEqual(projected, 6)
        self.assertEqual((state.chunks, state.unprojected, state.unseeded), (total, total - projected, 0))
        self.assertFalse(state.complete)
        # a resumed run starts at the first chunk without a projection: its one batch is the NEXT three
        self.runner(w, generation.id, batch_size=3).run(max_batches=1)
        self.assertEqual(len(self.projected(w, generation.id)), 9)
        texts = server.texts()
        self.assertEqual(len(texts), len(set(texts)), "no chunk was embedded twice")

    def test_a_different_chunker_cannot_be_seeded(self):
        w = self.world(docs=3)
        server = self.serve()
        config, ref = self.register(w, server)
        generation = self.ingest(lambda t: self.re.begin(t, w.d, self.spec(w, ref, chunker_spec="synthetic-chunker/2"), self.act(config)))
        with self.assertRaises(self.re.RechunkRequired):
            self.runner(w, generation.id).run()
        self.assertEqual(self.current_chunks(w, generation.id), set())
        self.assertEqual(server.requests, [])

    def test_the_providers_dimension_is_checked_and_a_wrong_answer_writes_nothing(self):
        from relaybrain.foundation.embedder import DimensionMismatch
        w = self.world(docs=4)
        server = self.serve(dimensions=DIMS - 1)
        config, ref, generation, run = self.prepared(w, server)
        before = {p for p in Path(self.blobs.directory).rglob("*") if p.is_file()}     # the CAS root also holds the corpus' files
        with self.assertRaises(DimensionMismatch):
            run.run()
        self.assertEqual(self.projected(w, generation.id), {})
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_model.vector_artifacts WHERE deployment_id=%s AND embedding_fingerprint=%s",
                                         (w.d, ref.fingerprint)).fetchone()[0], 0)
        self.assertEqual(sorted({p for p in Path(self.blobs.directory).rglob("*") if p.is_file()} - before), [])

    def test_withheld_content_is_never_sent_and_keeps_the_flip_refused(self):
        w = self.world(docs=4)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        withheld = self.su.execute("SELECT id::text FROM rb_content.revisions WHERE deployment_id=%s AND ref='doc/1'", (w.d,)).fetchone()[0]
        w.reader.withheld.add(withheld)
        state = run.run()
        blocked = {k for k in self.current_chunks(w, w.a) if k[0] == withheld}
        self.assertEqual((state.unprojected, state.complete), (len(blocked), False))
        self.assertTrue(all("doc/1" not in t for t in server.texts()), server.texts())
        with self.assertRaises(self.re.CoverageIncomplete) as caught:
            run.flip(1)
        self.assertEqual(caught.exception.unprojected, len(blocked))
        self.assertEqual(self.head(w), (w.a, 1))
        w.reader.withheld.clear()                       # the reference is erased or readable again
        self.assertTrue(run.run().complete)
        run.flip(1)
        self.assertEqual(self.head(w)[0], generation.id)

    def test_a_provider_that_is_not_the_generations_is_refused_before_any_work(self):
        from unittest.mock import patch
        w = self.world(docs=3)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        real = self.embedder.Embedder.for_registered

        def other(tx, deployment, digest, **kwargs):
            e = real(tx, deployment, digest, **kwargs)
            e.fingerprint = "d" * 64
            return e
        with patch.object(self.embedder.Embedder, "for_registered", side_effect=other):
            with self.assertRaises(self.re.GenerationNotOpen):
                run.run()
        self.assertEqual((server.requests, self.projected(w, generation.id)), ([], {}))

    def test_a_registry_row_that_changes_mid_run_stops_the_next_batch(self):
        from relaybrain.foundation.embedder import ProviderNotRegistered
        w = self.world(docs=6)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server, batch_size=3)
        run.run(max_batches=1)
        before = (len(server.requests), len(self.projected(w, generation.id)))
        self.su.execute("UPDATE rb_provider.configs SET config=jsonb_set(config,'{model_id}','\"another-model\"') "
                        "WHERE deployment_id=%s AND config_digest=%s", (w.d, ref.config_digest))
        with self.assertRaises(ProviderNotRegistered):
            self.runner(w, generation.id, batch_size=3).run()
        self.assertEqual((len(server.requests), len(self.projected(w, generation.id))), before)

    def test_a_vector_blob_that_is_not_its_artifact_is_not_projected(self):
        from relaybrain.foundation.vector_codec import vector_bytes
        w = self.world(docs=3)
        server = self.serve()
        config, ref, first, run = self.prepared(w, server)
        run.run()
        run.flip(1)
        digest = self.su.execute("SELECT vector_blob_hash FROM rb_model.vector_artifacts WHERE deployment_id=%s AND embedding_fingerprint=%s"
                                 " LIMIT 1", (w.d, ref.fingerprint)).fetchone()[0]

        class Lying:                       # a blob store that serves another valid RBV1 vector under every digest
            def get(self, d):
                return vector_bytes([9.0] * DIMS)

            def put(self, d, payload):
                raise AssertionError("nothing is written on the reuse path")
        second = self.ingest(lambda t: self.re.begin(t, w.d, self.spec(w, ref), self.act(config)))
        again = self.runner(w, second.id)
        again.blobs = Lying()
        with self.assertRaises(self.re.BlobIntegrity):
            again.run()
        self.assertEqual(self.projected(w, second.id), {})
        self.assertIsNotNone(digest)

    # ---- crash and resume -------------------------------------------------------------------------------------------

    def test_a_failure_mid_run_leaves_whole_batches_and_a_released_lock_then_resumes(self):
        w = self.world(docs=9)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server, batch_size=4)
        total = len(self.current_chunks(w, w.a))
        w.reader.fail_after = 9                      # the third batch fails while reading its texts
        with self.assertRaises(RuntimeError):
            run.run()
        done = self.projected(w, generation.id)
        self.assertEqual(len(done), 8, "two whole batches of four; nothing of the failed one")
        for key, vec in done.items():
            self.assertEqual(vec, expected_vector(w.reader.texts[key]))
        w.reader.fail_after = None
        resumed = self.runner(w, generation.id)           # a new connection: the lock was released by the failed run
        self.assertTrue(resumed.run().complete)
        self.assertEqual(len(self.projected(w, generation.id)), total)
        sent = server.texts()
        self.assertEqual(len(sent), len(set(sent)), "no input embedded twice")
        self.assertEqual(len(sent), len({w.reader.texts[k] for k in self.current_chunks(w, w.a)}))

    def test_a_process_killed_mid_run_is_resumed_without_repeating_what_committed(self):
        w = self.world(docs=12)
        server = self.serve(behaviour=lambda r: None)
        config, ref, generation, run = self.prepared(w, server, batch_size=3)
        total = len(self.current_chunks(w, w.a))
        slow = threading.Event()
        server.behaviour = lambda r: (lambda s: s.answer(r["body"]) + (0.8,))(server) if slow.is_set() else None
        descriptor, path = tempfile.mkstemp(dir=self.dir, suffix=".json")
        pidfile = path + ".pid"
        spec = {"dsn": self.db.login_conninfo("relaybrain_ingest"), "deployment": w.d, "generation": generation.id,
                "ca": self.authority.ca_file, "blobs": str(self.blobs.directory), "batch": 3, "token": self.token,
                "pidfile": pidfile, "texts": {"%s/%d" % k: v for k, v in w.reader.texts.items()}}
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(spec, handle)
        os.chmod(path, 0o600)
        slow.set()
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
        script = str(Path(__file__).parent / "support" / "reembed_child.py")
        outcome = {}

        def child():                                    # bounded: the census of tests/test_ci_shards.py wants a timeout
            outcome["done"] = subprocess.run([sys.executable, script, path], stdin=subprocess.DEVNULL, capture_output=True,
                                             text=True, env=env, timeout=120)
        runner = threading.Thread(target=child)
        runner.start()
        deadline = time.monotonic() + 60
        while not (os.path.exists(pidfile) and Path(pidfile).read_text("utf-8")):
            self.assertLess(time.monotonic(), deadline, "the child never started")
            time.sleep(0.02)
        pid = int(Path(pidfile).read_text("utf-8"))

        def reap():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.addCleanup(reap)
        while len(self.projected(w, generation.id)) < 6:
            self.assertLess(time.monotonic(), deadline, "the child never committed two batches")
            self.assertTrue(runner.is_alive(), outcome.get("done") and outcome["done"].stderr)
            time.sleep(0.02)
        os.kill(pid, signal.SIGKILL)
        runner.join(15)
        self.assertFalse(runner.is_alive())
        self.assertEqual(outcome["done"].returncode, -signal.SIGKILL)
        slow.clear()
        committed = self.projected(w, generation.id)
        self.assertEqual(len(committed) % 3, 0, "only whole batches of three")
        self.assertLess(len(committed), total)
        sent_before = len(server.texts())
        resumed = self.runner(w, generation.id, batch_size=3)
        deadline = time.monotonic() + 30
        while True:                                     # the killed backend gives the lock back when its socket closes
            try:
                state = resumed.run()
                break
            except self.re.CatchUpBusy:
                self.assertLess(time.monotonic(), deadline, "the lock of the killed process was never released")
                time.sleep(0.05)
                resumed = self.runner(w, generation.id, batch_size=3)
        self.assertTrue(state.complete)
        self.assertEqual(len(self.projected(w, generation.id)), total)
        again = server.texts()[sent_before:]
        self.assertEqual(len(again), len(set(again)))
        already = {self.rendered(w, k) for k in committed}
        self.assertFalse(already & set(again), "a committed input was embedded again")

    # ---- two catch-ups ----------------------------------------------------------------------------------------------

    def test_a_second_catch_up_is_refused_before_it_reads_any_work(self):
        w = self.world(docs=4)
        server = self.serve()
        config, ref, generation, first = self.prepared(w, server)
        second = self.runner(w, generation.id)
        first.acquire()
        reads = w.reader.reads
        with self.assertRaises(self.re.CatchUpBusy):
            second.run()
        self.assertEqual((w.reader.reads, server.requests), (reads, []))
        first.release()
        self.assertTrue(second.run().complete)

    def test_two_concurrent_runs_embed_each_input_once(self):
        w = self.world(docs=9)
        gate = threading.Event()
        entered = threading.Event()
        server = self.serve()

        def behaviour(request):
            entered.set()
            gate.wait(20)
            return None
        server.behaviour = behaviour
        config, ref, generation, first = self.prepared(w, server)
        second = self.runner(w, generation.id)
        outcome = {}

        def go(name, run):
            try:
                outcome[name] = run.run().complete
            except self.re.CatchUpBusy:
                outcome[name] = "busy"
        t1 = threading.Thread(target=go, args=("first", first))
        t1.start()
        self.assertTrue(entered.wait(20), "the first run reached the provider")
        go("second", second)
        gate.set()
        t1.join(30)
        self.assertEqual(outcome, {"first": True, "second": "busy"})
        sent = server.texts()
        self.assertEqual(len(sent), len(set(sent)))
        self.assertTrue(self.runner(w, generation.id).run().complete)

    # ---- the alias flip ---------------------------------------------------------------------------------------------

    def test_the_flip_needs_coverage_and_the_index_and_a_current_epoch(self):
        w = self.world(docs=5)
        server = self.serve()
        config, ref = self.register(w, server)
        generation = self.ingest(lambda t: self.re.begin(t, w.d, self.spec(w, ref), self.act(config)))
        run = self.runner(w, generation.id)
        with self.assertRaises(self.re.CoverageIncomplete) as caught:          # nothing seeded yet
            run.flip(1)
        self.assertEqual((caught.exception.unseeded, caught.exception.unprojected), (5, 0))
        run.seed_chunks()
        with self.assertRaises(self.re.CoverageIncomplete) as caught:          # seeded, nothing projected
            run.flip(1)
        self.assertGreater(caught.exception.unprojected, 0)
        run.run()
        with self.assertRaises(self.re.IndexMissing):                          # complete, but no index was built
            run.flip(1)
        run.prepare_index()
        from relaybrain.foundation.postgres.protocols import GenerationConflict
        with self.assertRaises(GenerationConflict):
            run.flip(7)
        self.assertEqual((self.head(w), self.statuses(w)[generation.id]), ((w.a, 1), "building"))
        head = run.flip(1)
        self.assertEqual((head.generation_id, head.publication_epoch), (generation.id, 2))
        self.assertEqual(self.head(w), (generation.id, 2))
        self.assertEqual(self.statuses(w), {w.a: "retired", generation.id: "active"})
        with self.assertRaises(self.re.GenerationNotOpen):
            run.flip(2)
        # after the flip the retired generation is no longer a write target
        targets = self.ingest(lambda t: self.re.write_targets(t, w.d))
        self.assertEqual({(g.id, g.status) for g in targets}, {(generation.id, "active")})

    def test_the_flip_is_one_step_for_concurrent_readers(self):
        w = self.world(docs=6)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        run.run()
        sql = ("SELECT (SELECT count(*) FROM rb_model.processing_generations WHERE deployment_id=%(d)s AND status='active') AS actives,"
               " (SELECT g.status FROM rb_model.generation_heads h JOIN rb_model.processing_generations g"
               "   ON g.deployment_id=h.deployment_id AND g.id=h.generation_id WHERE h.deployment_id=%(d)s) AS head_status,"
               " (SELECT generation_id::text FROM rb_model.generation_heads WHERE deployment_id=%(d)s) AS head")
        stop = threading.Event()
        seen, bad = [], []

        def reader():
            connection = self.login()
            connection.autocommit = True
            while not stop.is_set():
                actives, head_status, head = connection.execute(sql, {"d": w.d}).fetchone()
                seen.append(head)
                if actives != 1 or head_status != "active" or head not in (w.a, generation.id):
                    bad.append((actives, head_status, head))
        threads = [threading.Thread(target=reader) for _ in range(4)]
        for t in threads:
            t.start()
        try:
            deadline = time.monotonic() + 20
            while len(seen) < 40:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.005)
            run.flip(1)
            mark = len(seen)
            while len(seen) < mark + 40:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.005)
        finally:
            stop.set()
            for t in threads:
                t.join(10)
        self.assertEqual(bad, [])
        self.assertEqual({seen[0], seen[-1]}, {w.a, generation.id})

    def test_two_flips_with_one_epoch_have_one_winner(self):
        from relaybrain.foundation.postgres.protocols import GenerationConflict
        w = self.world(docs=4)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        run.run()
        other = self.runner(w, generation.id)
        results = []
        barrier = threading.Barrier(2)

        def go(r):
            barrier.wait(10)
            try:
                results.append(r.flip(1).generation_id)
            except (GenerationConflict, self.re.GenerationNotOpen, self.psycopg.errors.LockNotAvailable) as error:
                results.append(type(error).__name__)
        threads = [threading.Thread(target=go, args=(r,)) for r in (run, other)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(sorted(results, key=lambda r: r == generation.id)[-1], generation.id)
        self.assertEqual(sum(1 for r in results if r == generation.id), 1)
        self.assertEqual(self.head(w), (generation.id, 2))

    # ---- the flip against the write transactions of the pipeline (the head lock) -------------------------------------

    def writer(self):
        """A connection for a write transaction the test opens and ends itself (the superuser stands in for the writer)."""
        connection = self.db.connect(autocommit=True)
        self.addCleanup(connection.close)
        return connection

    def flip_outcome(self, run, epoch):
        try:
            return run.flip(epoch).generation_id
        except (self.re.CoverageIncomplete, self.psycopg.errors.LockNotAvailable) as error:
            return type(error).__name__
        except BaseException as error:                  # anything else is reported, not swallowed by the thread
            return "unexpected " + repr(error)

    def test_a_flip_cannot_commit_while_a_write_transaction_that_read_the_targets_is_open(self):
        w = self.world(docs=3)
        server = self.serve()
        writer = self.writer()
        outcome = []
        with writer.transaction():
            # The write transaction asks where new content goes BEFORE the operator creates the new generation, so it
            # writes the active generation only; it stays open while the generation is created, caught up and flipped.
            targets = self.re.write_targets(self._Transaction(writer.cursor()), w.d)
            self.assertEqual({(g.id, g.status) for g in targets}, {(w.a, "active")})
            config, ref, generation, run = self.prepared(w, server)    # the operator act and the index, before any write
            kept, w.c.c = w.c.c, writer                # the corpus writes inside this transaction (a savepoint)
            try:
                w.c.publish("doc/late", w.comp, "late document", vectors={w.a: [vector(91, 0), vector(91, 1)]})
            finally:
                w.c.c = kept
            late = writer.execute("SELECT id::text FROM rb_content.revisions WHERE deployment_id=%s AND ref='doc/late'",
                                  (w.d,)).fetchone()[0]
            for k in range(2):
                w.reader.texts[(late, k)] = "doc/late chunk %d" % k
            self.assertTrue(run.run().complete)         # complete as far as committed rows show
            pid = run.connection.execute("SELECT pg_backend_pid()").fetchone()[0]
            run.connection.rollback()
            flipper = threading.Thread(target=lambda: outcome.append(self.flip_outcome(run, 1)))
            flipper.start()
            # the write commits while the flip waits (inside the worker's lock_timeout)
            deadline = time.monotonic() + LOCK_WAIT
            while time.monotonic() < deadline and flipper.is_alive():
                row = self.su.execute("SELECT wait_event_type FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                if row is not None and row[0] == "Lock":
                    break
                time.sleep(0.01)
        flipper.join(20)
        self.assertFalse(flipper.is_alive())
        late_keys = {(late, 0), (late, 1)}
        if self.head(w)[0] == generation.id:
            self.assertLessEqual(late_keys, set(self.projected(w, generation.id)),
                                 "the flip committed while the write was open, and the new head lacks what it wrote")
        self.assertEqual(outcome, ["CoverageIncomplete"], "the flip waited for the write and then counted it")
        self.assertEqual((self.head(w), self.statuses(w)[generation.id]), ((w.a, 1), "building"))
        # once the write committed, the catch-up sees it and the flip goes through with it
        self.assertTrue(run.run().complete)
        self.assertEqual(run.flip(1).generation_id, generation.id)
        got = self.projected(w, generation.id)
        self.assertLessEqual(late_keys, set(got))
        for key in late_keys:
            self.assertEqual(got[key], expected_vector(w.reader.texts[key]))

    def test_write_targets_waits_for_a_flip_in_flight_and_names_what_it_committed(self):
        w = self.world(docs=3)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        self.assertTrue(run.run().complete)
        login = self.login()
        pid = login.execute("SELECT pg_backend_pid()").fetchone()[0]
        login.rollback()
        flip = self.writer()
        got, waited = [], []

        def targets():
            try:
                got.append({(g.id, g.status) for g in self.ingest(lambda t: self.re.write_targets(t, w.d), login)})
            except BaseException as error:
                got.append("unexpected " + repr(error))
        with flip.transaction():
            # the flip's own steps, held open at the end: status edges and the pointer move under the pointer's lock
            t = self._Transaction(flip.cursor())
            self.generations.advance(t, w.d, generation.id, "building", "validating")
            self.generations.advance(t, w.d, generation.id, "validating", "ready")
            self.generations.activate(t, w.d, generation.id, 1)
            thread = threading.Thread(target=targets)
            thread.start()
            deadline = time.monotonic() + LOCK_WAIT     # inside the worker's lock_timeout
            while time.monotonic() < deadline and thread.is_alive():
                row = self.su.execute("SELECT wait_event_type FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                if row is not None and row[0] == "Lock":
                    waited.append(True)
                    break
                time.sleep(0.01)
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(waited, [True], "write_targets read the targets while a flip held the pointer")
        self.assertEqual(got, [{(generation.id, "active")}])

    # ---- the head lock is enforced at the write, not only documented (the N3a review's probe P1) ----------------------

    def late_document(self, w, generation_ids, ref="doc/late", n=2, seed=91):
        """A document the superuser publishes with chunk rows under `generation_ids` and no projection anywhere: the
        content a write transaction is about to project. Returns (revision, {generation: items}, vectors)."""
        from relaybrain.foundation.postgres import chunks
        w.c.publish(ref, w.comp, ref + " body text", vectors={})
        revision = self.su.execute("SELECT id::text FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s"
                                   " ORDER BY publication_version DESC LIMIT 1", (w.d, ref)).fetchone()[0]
        vectors = {}
        for k in range(n):
            content_hash = ef.h("late-chunk", ref, k)
            vectors[content_hash] = vector(seed, k)
            w.reader.texts[(revision, k)] = "%s chunk %d" % (ref, k)
            for gid in generation_ids:
                self.su.execute("INSERT INTO rb_model.chunks(deployment_id,revision_id,generation_id,ordinal,content_hash,offsets,"
                                "context_hash) VALUES(%s,%s,%s,%s,%s,%s::jsonb,%s)",
                                (w.d, revision, gid, k, content_hash, json.dumps({"end": k + 1, "start": k}),
                                 ef.h("late-context", content_hash)))
        items = {}
        for gid in generation_ids:
            refs = self.ingest(lambda t: chunks.for_revision(t, w.d, revision, gid))
            items[gid] = [self.re.WorkItem(c, w.reader.texts[(revision, c.ordinal)]) for c in refs]
        return revision, items, vectors

    def landed(self, w, generation, revision):
        return {key for key in self.projected(w, generation) if key[0] == revision}

    def flipped_world(self, docs=3):
        """The world after a complete re-embedding: B active, A retired. Returns (w, A's GenerationRef as the write
        transaction saw it BEFORE B existed, B, the runner)."""
        w = self.world(docs=docs)
        server = self.serve()
        planned = self.ingest(lambda t: self.re.write_targets(t, w.d))
        self.assertEqual({(g.id, g.status) for g in planned}, {(w.a, "active")})
        config, ref, generation, run = self.prepared(w, server)
        self.assertTrue(run.run().complete)
        self.assertEqual(run.flip(1).generation_id, generation.id)
        self.assertEqual(self.statuses(w), {w.a: "retired", generation.id: "active"})
        return w, planned, [g for g in planned if g.id == w.a][0], generation, run

    def test_a_write_that_read_its_targets_in_an_earlier_transaction_never_lands_only_in_a_retired_generation(self):
        """Probe P1 of the N3a review, the embed-outside-a-transaction shape of section 8.3: the write reads its targets
        in one transaction (only A exists), embeds with no transaction open, and projects in a later one; meanwhile the
        operator creates B, catches it up and flips, retiring A. Projecting into A must be refused: content that lands only
        in a retired generation is invisible to every coverage check (the flip's and the catch-up's look at B)."""
        w, planned, old, generation, run = self.flipped_world()
        revision, items, vectors = self.late_document(w, [w.a])
        refused = []
        try:
            self.ingest(lambda t: self.re.project(t, old, items[w.a], vectors, self.blobs))
        except self.re.ReembeddingError as error:
            refused.append(type(error).__name__)
        self.assertEqual(self.landed(w, w.a, revision), set(), "the write landed only in the retired generation")
        self.assertEqual(len(refused), 1, "the projection into a generation the transaction never locked was not refused")

    def test_targets_read_in_another_transaction_are_refused(self):
        w, planned, old, generation, run = self.flipped_world()
        revision, items, vectors = self.late_document(w, [w.a])
        with self.assertRaises(self.re.TargetsNotHeld):
            self.ingest(lambda t: self.re.project(t, old, items[w.a], vectors, self.blobs, targets=planned))
        self.assertEqual(self.landed(w, w.a, revision), set())

    def test_a_generation_that_is_not_a_write_target_of_this_transaction_is_refused(self):
        w, planned, old, generation, run = self.flipped_world()
        revision, items, vectors = self.late_document(w, [w.a])

        def body(t):
            targets = self.re.write_targets(t, w.d)
            self.assertEqual({g.id for g in targets}, {generation.id})
            return self.re.project(t, old, items[w.a], vectors, self.blobs, targets=targets)
        with self.assertRaises(self.re.NotAWriteTarget):
            self.ingest(body)
        self.assertEqual(self.landed(w, w.a, revision), set())
        # a generation reference that names a write target but carries other identity fields is refused too
        forged = self.re.GenerationRef(generation.deployment_id, generation.id, generation.provider_config_id, "e" * 64,
                                       generation.dimensions, generation.metric, "active", False)
        with self.assertRaises(self.re.NotAWriteTarget):
            self.ingest(lambda t: self.re.project(t, forged, [], vectors, self.blobs, targets=self.re.write_targets(t, w.d)))

    def test_a_lock_released_by_rollback_to_savepoint_carries_no_targets(self):
        """Review round 1, B1: the token names the top-level transaction, the FOR SHARE lock its subtransaction. A write
        that reads its targets inside a savepoint and rolls back to it keeps the token but not the lock; a flip then
        commits. project must lock again and refuse the generation the flip retired."""
        w = self.world(docs=3)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        self.assertTrue(run.run().complete)
        revision, items, vectors = self.late_document(w, [w.a])
        writer = self.writer()
        refused = []
        with writer.transaction():
            t = self._Transaction(writer.cursor())
            writer.execute("SAVEPOINT before_targets")
            targets = self.re.write_targets(t, w.d)
            self.assertEqual({g.id for g in targets}, {w.a, generation.id})
            writer.execute("ROLLBACK TO SAVEPOINT before_targets")       # releases the FOR SHARE lock, keeps the token
            self.assertEqual(run.flip(1).generation_id, generation.id)   # nothing holds the pointer now
            try:
                self.re.project(t, targets.get(w.a), items[w.a], vectors, self.blobs, targets=targets)
            except self.re.ReembeddingError as error:
                refused.append(type(error).__name__)
        self.assertEqual(refused, ["NotAWriteTarget"])
        self.assertEqual(self.landed(w, w.a, revision), set(), "the write landed only in the retired generation")

    def test_the_re_lock_alone_holds_a_flip_after_a_savepoint_rollback(self):
        """The re-lock is the guard, not the token: after write_targets inside a rolled-back savepoint, project (here with
        no item) locks the pointer again, so a flip started before the first write waits for this transaction."""
        w = self.world(docs=3)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        self.assertTrue(run.run().complete)
        pid = run.connection.execute("SELECT pg_backend_pid()").fetchone()[0]
        run.connection.rollback()
        writer = self.writer()
        outcome, waited = [], []
        with writer.transaction():
            t = self._Transaction(writer.cursor())
            writer.execute("SAVEPOINT before_targets")
            targets = self.re.write_targets(t, w.d)
            writer.execute("ROLLBACK TO SAVEPOINT before_targets")
            self.re.project(t, targets.get(generation.id), [], {}, self.blobs, targets=targets)   # the re-lock, no write
            flipper = threading.Thread(target=lambda: outcome.append(self.flip_outcome(run, 1)))
            flipper.start()
            deadline = time.monotonic() + LOCK_WAIT
            while time.monotonic() < deadline and flipper.is_alive():
                row = self.su.execute("SELECT wait_event_type FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                if row is not None and row[0] == "Lock":
                    waited.append(True)
                    break
                time.sleep(0.01)
        flipper.join(20)
        self.assertEqual(waited, [True], "the flip did not wait: project took no lock of its own")
        self.assertEqual(outcome, [generation.id])

    def test_a_hand_built_token_without_the_lock_is_refused(self):
        w, planned, old, generation, run = self.flipped_world()
        revision, items, vectors = self.late_document(w, [w.a])

        def body(t):
            xact = str(t.execute(self.re.XACT_SQL, ()).fetchone()["xact"])
            forged = self.re.WriteTargets(w.d, (old,), xact)             # this transaction's id, no lock, the retired A
            return self.re.project(t, old, items[w.a], vectors, self.blobs, targets=forged)
        with self.assertRaises(self.re.NotAWriteTarget):
            self.ingest(body)
        self.assertEqual(self.landed(w, w.a, revision), set())

    def test_the_targets_of_this_transaction_project_into_the_head(self):
        w, planned, old, generation, run = self.flipped_world()
        revision, items, vectors = self.late_document(w, [generation.id])
        emb = self.ingest(lambda t: self.embedder.Embedder.for_registered(
            t, w.d, generation.provider_config_id, templates=self.embedder.EMBEDDINGGEMMA2,
            resolve_secret=lambda r: self.token, context=self.context))
        got = items[generation.id]
        vectors = dict(zip([i.chunk.content_hash for i in got], emb.embed_documents([i.text for i in got])))

        def body(t):
            targets = self.re.write_targets(t, w.d)
            head = [g for g in targets if g.id == generation.id][0]
            return self.re.project(t, head, got, vectors, self.blobs, targets=targets)
        result = self.ingest(body)
        self.assertEqual(result.embedded, len(got))
        self.assertEqual(self.landed(w, generation.id, revision), {(revision, i.chunk.ordinal) for i in got})

    def test_a_flip_refused_by_the_lock_timeout_leaves_the_pointer_and_the_statuses(self):
        w = self.world(docs=3)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        self.assertTrue(run.run().complete)
        before = (self.head(w), self.statuses(w))
        writer = self.writer()
        with writer.transaction():
            self.re.write_targets(self._Transaction(writer.cursor()), w.d)
            started = time.monotonic()
            with self.assertRaises(self.psycopg.errors.LockNotAvailable):
                run.flip(1)
            self.assertGreaterEqual(time.monotonic() - started, LOCK_WAIT)
            self.assertEqual((self.head(w), self.statuses(w)), before)
        self.assertEqual((self.head(w), self.statuses(w)), before)
        self.assertEqual(run.flip(1).generation_id, generation.id)      # the same flip goes through once the write ended

    def test_a_rollback_refused_by_the_lock_timeout_leaves_the_pointer_and_the_statuses(self):
        w = self.world(docs=3)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        self.assertTrue(run.run().complete)
        run.flip(1)
        before = (self.head(w), self.statuses(w))
        count = "SELECT count(*) FROM rb_model.%s WHERE deployment_id=%%s"
        writer = self.writer()
        with writer.transaction():
            self.re.write_targets(self._Transaction(writer.cursor()), w.d)
            with self.assertRaises(self.psycopg.errors.LockNotAvailable):
                run.rollback(w.a, 2, 3600)
            self.assertEqual((self.head(w), self.statuses(w)), before)
        self.assertEqual((self.head(w), self.statuses(w)), before)
        for table in ("rollback_preparations", "rollback_verifications"):
            self.assertEqual(self.su.execute(count % table, (w.d,)).fetchone()[0], 0, table)
        self.assertEqual(run.rollback(w.a, 2, 3600).generation_id, w.a)

    def test_a_rollback_waits_for_an_open_write_and_then_refuses_what_it_added_to_the_head_only(self):
        """A write transaction holds the pointer (write_targets) and publishes new content under the head B only; a
        rollback to A started meanwhile waits for it and, once it committed, is refused: A lacks the new content."""
        w = self.world(docs=4)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        self.assertTrue(run.run().complete)
        run.flip(1)
        before = (self.head(w), self.statuses(w))
        pid = run.connection.execute("SELECT pg_backend_pid()").fetchone()[0]
        run.connection.rollback()
        outcome, waited = [], []

        def roll():
            try:
                outcome.append(("moved", run.rollback(w.a, 2, 3600).generation_id))
            except self.psycopg.errors.CheckViolation as error:
                outcome.append(("refused", str(error).split("\n")[0]))
            except BaseException as error:
                outcome.append(("unexpected", repr(error)))
        writer = self.writer()
        with writer.transaction():
            targets = self.re.write_targets(self._Transaction(writer.cursor()), w.d)
            self.assertEqual({g.id for g in targets}, {generation.id})
            kept, w.c.c = w.c.c, writer
            w.c.generations[generation.id] = (ref.fingerprint, DIMS)
            try:
                w.c.publish("doc/late", w.comp, "late document", vectors={generation.id: [vector(77, 0)]})
            finally:
                w.c.c = kept
            thread = threading.Thread(target=roll)
            thread.start()
            deadline = time.monotonic() + LOCK_WAIT
            while time.monotonic() < deadline and thread.is_alive():
                row = self.su.execute("SELECT wait_event_type FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                if row is not None and row[0] == "Lock":
                    waited.append(True)
                    break
                time.sleep(0.01)
        thread.join(20)
        self.assertFalse(thread.is_alive())
        self.assertEqual(waited, [True], "the rollback did not wait for the open write")
        self.assertEqual(len(outcome), 1)
        self.assertEqual(outcome[0][0], "refused", outcome)
        self.assertTrue(outcome[0][1].startswith("rollback refused"), outcome)
        self.assertEqual((self.head(w), self.statuses(w)), before)

    # ---- vector blobs a failed write created are discarded; a committed one is not (E558 review 2) ------------------------

    def test_a_failed_catch_up_batch_discards_the_vector_blobs_it_wrote(self):
        from unittest import mock
        w = self.world(docs=4)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        before = {p.name for p in self.cas.rglob("*") if p.is_file()}
        with mock.patch.object(self.projections, "stage", side_effect=RuntimeError("injected after the blob writes")):
            with self.assertRaises(RuntimeError):
                run.run()
        self.assertTrue(server.requests, "the batch embedded (so it wrote blobs) before it failed")
        self.assertEqual(sorted({p.name for p in self.cas.rglob("*") if p.is_file()} - before), [], "a failed batch left its vector blobs")

    def test_blob_discard_keeps_a_committed_blob_and_removes_an_uncommitted_one(self):
        committed, loose = (ef.f32([0.5 + k / 10.0] * DIMS) for k in (1, 2))
        from relaybrain.foundation.vector_codec import vector_bytes, vector_checksum
        digests = []
        for values in (committed, loose):
            digest = vector_checksum(list(values))
            self.blobs.put(digest, vector_bytes(list(values)))
            digests.append(digest)
        self.su.execute("INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,%s,'application/x-rbv1')"
                        " ON CONFLICT DO NOTHING", (digests[0], len(vector_bytes(list(committed)))))
        self.assertFalse(self.ingest(lambda t: self.blobs.discard(t, digests[0])), "a committed blob was discarded")
        self.assertTrue(self.blobs._path(digests[0]).exists())
        self.assertTrue(self.ingest(lambda t: self.blobs.discard(t, digests[1])))
        self.assertFalse(self.blobs._path(digests[1]).exists())

    def test_the_first_generation_of_a_deployment_flips_from_epoch_zero(self):
        c = ef.Corpus(self.su, str(self.cas), secrets.randbits(32))
        w = type("World", (), {"c": c, "d": c.deployment, "reader": Reader({})})
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        self.assertTrue(run.run().complete)
        head = run.flip(0)
        self.assertEqual((head.generation_id, head.publication_epoch), (generation.id, 1))

    # ---- unchanged vectors, the hook --------------------------------------------------------------------------------

    def test_unchanged_vectors_cost_no_provider_call(self):
        w = self.world(docs=6)
        server = self.serve()
        config, ref, first, run = self.prepared(w, server)
        run.run()
        run.flip(1)
        calls = len(server.requests)
        second = self.ingest(lambda t: self.re.begin(t, w.d, self.spec(w, ref), self.act(config)))      # the same provider configuration
        self.assertEqual(second.embedding_fingerprint, first.embedding_fingerprint)
        again = self.runner(w, second.id)
        again.prepare_index()
        state = again.run()
        self.assertTrue(state.complete)
        self.assertEqual(len(server.requests), calls, "zero provider calls for unchanged vectors")
        self.assertEqual(self.projected(w, second.id), self.projected(w, first.id))
        self.assertEqual(again.flip(2).generation_id, second.id)

    def test_the_dual_write_hook_writes_the_active_and_the_building_generation(self):
        from relaybrain.foundation.postgres import chunks
        w = self.world(docs=3)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        run.run()
        targets = self.ingest(lambda t: self.re.write_targets(t, w.d))
        self.assertEqual({(g.id, g.status) for g in targets}, {(w.a, "active"), (generation.id, "building")})
        # a new document: its chunk rows exist under both generations, its projections only under the active one
        w.c.publish("doc/new", w.comp, "doc new v1", vectors={w.a: [vector(99, 0), vector(99, 1)]})
        revision = self.su.execute("SELECT id::text FROM rb_content.revisions WHERE deployment_id=%s AND ref='doc/new'", (w.d,)).fetchone()[0]
        rows = self.su.execute("SELECT ordinal, content_hash, context_hash, offsets FROM rb_model.chunks WHERE deployment_id=%s"
                               " AND revision_id=%s AND generation_id=%s ORDER BY ordinal", (w.d, revision, w.a)).fetchall()
        staged = [{"ordinal": o, "content_hash": ch, "context_hash": cx, "offsets": off} for o, ch, cx, off in rows]
        self.ingest(lambda t: chunks.stage(t, w.d, revision, generation.id, staged))
        texts = {(revision, 0): "new document part 0", (revision, 1): "new document part 1"}
        w.reader.texts.update(texts)
        emb = self.ingest(lambda t: self.embedder.Embedder.for_registered(
            t, w.d, generation.provider_config_id, templates=self.embedder.EMBEDDINGGEMMA2,
            resolve_secret=lambda r: self.token, context=self.context))
        refs = self.ingest(lambda t: chunks.for_revision(t, w.d, revision, generation.id))
        items = [self.re.WorkItem(c, texts[(revision, c.ordinal)]) for c in refs]
        vectors = dict(zip([i.chunk.content_hash for i in items], emb.embed_documents([i.text for i in items])))
        result = self.ingest(lambda t: self.re.project(t, generation, items, vectors, self.blobs,
                                                    targets=self.re.write_targets(t, w.d)))
        self.assertEqual((result.embedded, result.reused, result.already, result.unavailable), (2, 0, 0, 0))
        got = self.projected(w, generation.id)
        for item in items:
            self.assertEqual(got[(revision, item.chunk.ordinal)], expected_vector(item.text))
        again = self.ingest(lambda t: self.re.project(t, generation, items, vectors, self.blobs,
                                                    targets=self.re.write_targets(t, w.d)))
        self.assertEqual((again.embedded, again.reused, again.already), (0, 0, 2), "a repeat writes nothing")
        self.assertTrue(run.progress().complete)

    # ---- rollback --------------------------------------------------------------------------------------------------

    def test_rollback_is_wired_to_the_verifier(self):
        w = self.world(docs=5)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        run.run()
        run.flip(1)
        head = run.rollback(w.a, 2, 3600)
        self.assertEqual((head.generation_id, head.publication_epoch), (w.a, 3))
        self.assertEqual(self.statuses(w), {w.a: "active", generation.id: "retired"})
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_model.rollback_verifications WHERE deployment_id=%s", (w.d,)).fetchone()[0], 1)

    def test_rollback_is_refused_by_the_database_when_new_content_reached_only_the_new_generation(self):
        w = self.world(docs=5)
        server = self.serve()
        config, ref, generation, run = self.prepared(w, server)
        run.run()
        run.flip(1)
        # content published after the flip is projected under the new generation only (the retired one is not a write target)
        c = w.c
        c.generations[generation.id] = (ref.fingerprint, DIMS)
        c.publish("doc/late", w.comp, "late document", vectors={generation.id: [vector(77, 0)]})
        with self.assertRaises(self.psycopg.errors.CheckViolation) as caught:
            run.rollback(w.a, 2, 3600)
        self.assertIn("target lacks projections", str(caught.exception))
        self.assertEqual((self.head(w), self.statuses(w)[w.a]), ((generation.id, 2), "retired"))


if __name__ == "__main__":
    unittest.main()
