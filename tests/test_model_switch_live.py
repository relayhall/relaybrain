"""A model switch is configuration: profile to generation to flip, on a real disposable PostgreSQL 16 + pgvector (N3).

Skipped unless RB_TEST_PG_DSN names a disposable server. The fixtures are test_reembedding_live's (the operator-built
database, the erasure fixture's corpus, the stub https server with a CA this test creates); only the provider differs:
each generation's provider configuration is built from a runtime PIN of a model profile (embedding_models.config_from_pin)
and registered, so the model, its dimension and its task-prefix template come from configuration and from nothing else.
Proofs (design 6.2 and 6.3):
- the active generation (the fixture's) is switched to bge-m3 (1024-d, plain template) and then to EmbeddingGemma 2
  (768-d, task prefixes): each by an operator-created generation, a catch-up and the alias flip; three generations, three
  fingerprints, each generation's dimension the profile's, each vector the l2-normalised answer to the profile's template;
- the catch-up is resumable (a failure mid-run, then a resume that embeds nothing twice) and single-winner (two runners
  at once: one is refused CatchUpBusy before it reads, each input is embedded once);
- the flip is one step for concurrent readers (never zero or two active generations, never a head that is not active);
- the templates are configuration: a runner given another profile's templates is refused (TemplateMismatch) before any
  request; nothing re-embeds without an operator (begin's act);
- rollback is as designed: only to a compatible generation (F:77, the verifier's R4), so a switch that changed the
  dimension is refused and moves nothing; the way back is a new operator-created generation of the earlier
  configuration, caught up from the stored vectors with no provider call, and flipped.
"""
import random
import secrets
import threading
import time
import unittest
import uuid

import test_reembedding_live as base
from support import erasure_fixture as ef
from support import pg_live
from test_embedding_models import pin_document

DSN = pg_live.dsn()
SECRET_REF = 'secret-ref:stub/model-switch'
BORROWED = ('setUpClass', 'cleanup', 'tearDownClass', 'login', 'ingest', 'setUp', 'serve', 'world', 'act', 'current_chunks',
            'projected', 'head', 'statuses')


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class ModelSwitchLive(unittest.TestCase):
    def register_profile(self, w, server, profile):
        from relaybrain.foundation import embedding_models as models
        pin = models.parse_pin(pin_document(profile))
        config = models.config_from_pin(pin, endpoint_identity=server.base, secret_ref=SECRET_REF,
                                        egress_policy='explicit-approved', activation='fixture', batch_size=4,
                                        retry_budget=0, timeout_ms=5000)
        ref = self.ingest(lambda t: self.registry.register(t, w.d, config))
        return models.PROFILES[profile], config, ref

    def begin_profile(self, w, server, profile):
        model, config, ref = self.register_profile(w, server, profile)
        spec = {"id": str(uuid.UUID(int=secrets.randbits(128))), "parser_spec": "synthetic-parser/1",
                "chunker_spec": "synthetic-chunker/1", "provider_config_id": ref.config_digest,
                "embedding_fingerprint": ref.fingerprint, "dimensions": model.dimensions, "metric": model.metric}
        generation = self.ingest(lambda t: self.re.begin(t, w.d, spec, self.act(config)))
        return model, config, ref, generation

    def runner(self, w, generation, templates, **options):
        options.setdefault("batch_size", 4)
        return self.re.Reembedding(self.login(), w.d, generation, templates=templates, cas_writer=self.blobs.cas_writer,
                                   resolve_secret=lambda ref: self.token, reader=w.reader, blobs=self.blobs,
                                   context=self.context, sleep=lambda s: None, **options)

    def expected(self, model, text):
        rendered = model.templates.render_document(text)
        return self.embedder._l2(self.embedder._float32(base.stub_vector(rendered, model.dimensions)))

    def flip_under_readers(self, w, run, epoch, old, new):
        sql = ("SELECT (SELECT count(*) FROM rb_model.processing_generations WHERE deployment_id=%(d)s AND status='active'),"
               " (SELECT g.status FROM rb_model.generation_heads h JOIN rb_model.processing_generations g"
               "   ON g.deployment_id=h.deployment_id AND g.id=h.generation_id WHERE h.deployment_id=%(d)s),"
               " (SELECT generation_id::text FROM rb_model.generation_heads WHERE deployment_id=%(d)s)")
        stop, seen, bad = threading.Event(), [], []

        def reader():
            connection = self.login()
            connection.autocommit = True
            while not stop.is_set():
                actives, status, head = connection.execute(sql, {"d": w.d}).fetchone()
                seen.append(head)
                if actives != 1 or status != "active" or head not in (old, new):
                    bad.append((actives, status, head))
        threads = [threading.Thread(target=reader) for _ in range(4)]
        for t in threads:
            t.start()
        try:
            deadline = time.monotonic() + 20
            while len(seen) < 40:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.005)
            head = run.flip(epoch)
            mark = len(seen)
            while len(seen) < mark + 40:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.005)
        finally:
            stop.set()
            for t in threads:
                t.join(10)
        self.assertEqual(bad, [])
        self.assertEqual({seen[0], seen[-1]}, {old, new})
        return head

    def test_a_model_switch_is_configuration_through_generations_and_the_flip(self):
        from relaybrain.foundation import embedding_models as models
        from relaybrain.foundation.embedder import TemplateMismatch
        w = self.world(docs=9)
        current = self.current_chunks(w, w.a)
        bge_server = self.serve(dimensions=1024)

        # 1. bge-m3: the operator creates the generation; a catch-up fails mid-run and resumes; the flip
        bge, bge_config, bge_ref, b = self.begin_profile(w, bge_server, models.BGE_M3_1024)
        self.assertEqual((b.status, b.dimensions), ("building", 1024))
        with self.assertRaises(TemplateMismatch):
            self.runner(w, b.id, models.PROFILES[models.EMBEDDINGGEMMA2_768].templates).run()
        self.assertEqual(bge_server.requests, [], "another profile's templates are refused before any request")
        run = self.runner(w, b.id, bge.templates)
        run.prepare_index()
        w.reader.fail_after = w.reader.reads + 6       # the second batch fails while reading its texts
        with self.assertRaises(RuntimeError):
            run.run()
        self.assertEqual(len(self.projected(w, b.id)), 4, "one whole batch of four, nothing of the failed one")
        w.reader.fail_after = None
        self.assertTrue(self.runner(w, b.id, bge.templates).run().complete)
        sent = bge_server.texts()
        self.assertEqual(sorted(sent), sorted({w.reader.texts[k] for k in current}), "the plain template, each input once")
        got = self.projected(w, b.id)
        self.assertEqual(set(got), current)
        for key, vector in got.items():
            self.assertEqual(vector, ef.f32(self.expected(bge, w.reader.texts[key])))
        self.assertEqual(self.flip_under_readers(w, run, 1, w.a, b.id).generation_id, b.id)

        # 2. EmbeddingGemma 2: two runners at once, one wins the lock; the flip
        gemma_server = self.serve(dimensions=768)
        gemma, gemma_config, gemma_ref, c = self.begin_profile(w, gemma_server, models.EMBEDDINGGEMMA2_768)
        self.assertEqual(c.dimensions, 768)
        first, second = self.runner(w, c.id, gemma.templates), self.runner(w, c.id, gemma.templates)
        first.prepare_index()
        first.acquire()
        try:
            reads = w.reader.reads
            with self.assertRaises(self.re.CatchUpBusy):
                second.run()
            self.assertEqual(w.reader.reads, reads, "the loser read no work")
        finally:
            first.release()
        threads = [threading.Thread(target=lambda r=r: self._run_quietly(r)) for r in (first, second)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        self.assertTrue(self.runner(w, c.id, gemma.templates).run().complete)
        sent = gemma_server.texts()
        self.assertEqual(len(sent), len(set(sent)), "each input embedded once")
        self.assertTrue(all(t.startswith("title: none | text: ") for t in sent), "the document task prefix")
        for key, vector in self.projected(w, c.id).items():
            self.assertEqual(vector, ef.f32(self.expected(gemma, w.reader.texts[key])))
        self.assertEqual(self.flip_under_readers(w, first, 2, b.id, c.id).generation_id, c.id)

        # three generations, three fingerprints
        fingerprints = dict(self.su.execute("SELECT id::text, embedding_fingerprint FROM rb_model.processing_generations"
                                            " WHERE deployment_id=%s", (w.d,)).fetchall())
        self.assertEqual(len(set(fingerprints.values())), 3)
        self.assertEqual((fingerprints[b.id], fingerprints[c.id]), (bge_ref.fingerprint, gemma_ref.fingerprint))
        self.assertEqual(self.statuses(w), {w.a: "retired", b.id: "retired", c.id: "active"})
        # A rollback needs a COMPATIBLE generation (F:77; the verifier's R4: equal dimensions and metric), so a switch that
        # changed the dimension is not rolled back: the database-backed preparation refuses it and moves nothing.
        from relaybrain.foundation.postgres.protocols import RollbackRefused
        with self.assertRaises(RollbackRefused):
            first.rollback(b.id, 3, 3600)
        self.assertEqual((self.head(w), self.statuses(w)[b.id]), ((c.id, 3), "retired"))
        # The way back is the operator's act again: a new generation of the bge-m3 configuration, caught up from the stored
        # vectors (no provider call: drill F11's "unchanged vectors cost no provider call") and flipped.
        calls = len(bge_server.requests)
        back = self.ingest(lambda t: self.re.begin(t, w.d, {
            "id": str(uuid.UUID(int=secrets.randbits(128))), "parser_spec": "synthetic-parser/1",
            "chunker_spec": "synthetic-chunker/1", "provider_config_id": bge_ref.config_digest,
            "embedding_fingerprint": bge_ref.fingerprint, "dimensions": 1024, "metric": "cosine"}, self.act(bge_config)))
        again = self.runner(w, back.id, bge.templates)
        again.prepare_index()
        self.assertTrue(again.run().complete)
        self.assertEqual(len(bge_server.requests), calls, "zero provider calls for the way back")
        self.assertEqual(self.projected(w, back.id), self.projected(w, b.id))
        self.assertEqual(again.flip(3).generation_id, back.id)
        self.assertEqual(self.statuses(w)[back.id], "active")

    def _run_quietly(self, run):
        try:
            run.run()
        except self.re.CatchUpBusy:
            pass


for _name in BORROWED:            # the fixtures of test_reembedding_live, not its tests
    setattr(ModelSwitchLive, _name, base.ReembeddingLive.__dict__[_name])


if __name__ == "__main__":
    unittest.main()
