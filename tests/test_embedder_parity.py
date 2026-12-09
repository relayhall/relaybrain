"""Runtime parity and latency evidence (default store N3; design section 6.2 (c)) against the stub https embeddings server.

No PostgreSQL and no model: the registry is test_embedder's recording double, the runtime is tests/support/embeddings_stub.py
(a CA this test creates), and the "reference" is computed here from the exact strings the adapter sends, as
scripts/embedder_reference_vectors.py computes it with a real model. What is proven:
- drill F11 for the harness: only an Embedder that Embedder.for_registered built is measured; any other object, however
  it quacks, is refused before it is called; an unregistered digest opens no socket;
- the eval set and the reference are refused unless they are exactly what was frozen (ids, kinds, a reference of this
  eval set, template and dimension, fp32 or bf16 and never fp16);
- the reference script embeds exactly the rendered inputs and writes a file the harness accepts;
- parity: a runtime that answers the reference passes; one that drifts fails, by its figures; the top-k agreement
  counts per query;
- latency: query embeds at concurrency 1, 2, 4 and 10 after one warm-up, through the adapter; errors are counted and a
  report with errors carries no CPU figure;
- the report is bound to the registered configuration's fingerprint and passes verify_report, and select_default takes it.
"""
import hashlib
import importlib.util
import json
import math
import tempfile
import unittest
from pathlib import Path

from relaybrain.foundation import embedder, embedder_parity as parity, embedding_models as models
from relaybrain.foundation.embedder import Embedder, ProviderNotRegistered, tls_context
from support.embeddings_stub import Authority, StubEmbeddingServer, stub_vector
from test_embedder import DEPLOYMENT, RegistryTx
from test_embedding_models import pin_document

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
SECRET_REF = 'secret-ref:stub/parity'


def script(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def unit(values):
    norm = math.sqrt(sum(x * x for x in values))
    return [x / norm for x in values]


def eval_raw(queries=4, documents=12):
    rows = [{'id': 'q%d' % i, 'kind': 'query', 'text': 'what is item %d about' % i} for i in range(queries)]
    rows += [{'id': 'd%d' % i, 'kind': 'document', 'text': 'item %d is about subject %d' % (i, i % 5),
              **({'title': 'Item %d' % i} if i % 2 else {})} for i in range(documents)]
    return ('\n'.join(json.dumps(r) for r in rows) + '\n').encode('utf-8')


class ParityCase(unittest.TestCase):
    PROFILE = models.EMBEDDINGGEMMA2_768
    EVAL = (4, 12)            # queries, documents: below the harness's floor, for the mechanism tests

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory(prefix='rb-n3-parity-')
        cls.authority = Authority(cls.dir.name, 'parity')
        cls.context = tls_context(ca_file=cls.authority.ca_file)
        cls.reference_script = script('embedder_reference_vectors')

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        self.profile = models.PROFILES[self.PROFILE]
        self.server = StubEmbeddingServer(self.authority, dimensions=self.profile.dimensions)
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.pin = models.parse_pin(pin_document(self.PROFILE))
        self.config = models.config_from_pin(self.pin, endpoint_identity=self.server.base, secret_ref=SECRET_REF,
                                             egress_policy='explicit-approved', activation='fixture', batch_size=8,
                                             retry_budget=0, timeout_ms=5000)
        self.tx = RegistryTx()
        self.digest = self.tx.add(self.config)
        self.raw = eval_raw(*self.EVAL)
        self.eval_set = parity.parse_eval_set(self.raw)

    def adapter(self):
        return Embedder.for_registered(self.tx, DEPLOYMENT, self.digest, templates=self.profile.templates,
                                       resolve_secret=lambda ref: 'token-' + ref[-6:], context=self.context)

    def reference_bytes(self, drift=None, dtype='fp32'):
        """The reference file the script writes, with the stub's vectors of the rendered strings as the 'model'."""
        def encode(texts):
            out = []
            for text in texts:
                vector = stub_vector(text, self.profile.dimensions)
                if drift:
                    vector = drift(text, vector)
                out.append(unit(vector))
            return out
        return self.reference_script.write_reference(
            encode, profile=self.PROFILE, eval_raw=self.raw, model_id='reference-model', model_revision='r1', dtype=dtype,
            library='sentence-transformers', library_version='5.0.0')

    def reference(self, **kw):
        return parity.parse_reference(self.reference_bytes(**kw), self.eval_set)

    def measure(self, reference=None, **kw):
        kw.setdefault('hardware', 'cpu')
        kw.setdefault('levels', (1, 2, 4, 10))
        kw.setdefault('requests', 10)
        return parity.measure(self.adapter(), self.PROFILE, self.eval_set, reference or self.reference(), **kw)


class NoCallWithoutARegisteredProvider(ParityCase):
    def test_only_a_registered_adapter_is_measured(self):
        calls = []

        class Duck:
            fingerprint = 'a' * 64
            dimensions = 768
            templates = models.PROFILES[models.EMBEDDINGGEMMA2_768].templates

            def embed_documents(self, *a, **k):
                calls.append('documents')

            def embed_query(self, *a, **k):
                calls.append('query')
        with self.assertRaises(parity.NotARegisteredEmbedder):
            parity.measure(Duck(), self.PROFILE, self.eval_set, self.reference(), hardware='cpu')
        self.assertEqual(calls, [])
        self.assertEqual(self.server.accepted, 0)

    def test_an_unregistered_digest_opens_no_socket(self):
        with self.assertRaises(ProviderNotRegistered):
            Embedder.for_registered(self.tx, DEPLOYMENT, 'b' * 64, templates=self.profile.templates,
                                    resolve_secret=lambda ref: 'x', context=self.context)
        self.assertEqual(self.server.accepted, 0)

    def test_an_adapter_of_another_profile_is_refused_before_any_call(self):
        bge = models.PROFILES[models.BGE_M3_1024]
        with self.assertRaises(parity.ParityError):
            parity.measure(self.adapter(), models.BGE_M3_1024, self.eval_set, self.reference(), hardware='cpu')
        self.assertEqual(self.server.accepted, 0)
        self.assertNotEqual(bge.templates.version, self.profile.templates.version)


class EvalSetAndReference(ParityCase):
    def test_the_eval_set_is_frozen_and_shaped(self):
        self.assertEqual(self.eval_set.sha256, hashlib.sha256(self.raw).hexdigest())
        self.assertEqual((len(self.eval_set.queries), len(self.eval_set.documents)), (4, 12))
        bad = {
            'duplicate id': [{'id': 'a', 'kind': 'query', 'text': 'x'}, {'id': 'a', 'kind': 'document', 'text': 'y'}],
            'duplicate query text': [{'id': 'q1', 'kind': 'query', 'text': 'same'}, {'id': 'q2', 'kind': 'query', 'text': 'same'}, {'id': 'd1', 'kind': 'document', 'text': 'y'}],
            'duplicate document text': [{'id': 'q1', 'kind': 'query', 'text': 'x'}, {'id': 'd1', 'kind': 'document', 'text': 'dup'}, {'id': 'd2', 'kind': 'document', 'text': 'dup'}],
            'unknown kind': [{'id': 'a', 'kind': 'other', 'text': 'x'}],
            'title on a query': [{'id': 'a', 'kind': 'query', 'text': 'x', 'title': 't'}, {'id': 'b', 'kind': 'document', 'text': 'y'}],
            'unknown field': [{'id': 'a', 'kind': 'query', 'text': 'x', 'extra': 1}],
            'no document': [{'id': 'a', 'kind': 'query', 'text': 'x'}],
            'empty text': [{'id': 'a', 'kind': 'query', 'text': ''}, {'id': 'b', 'kind': 'document', 'text': 'y'}],
            'id with a space': [{'id': 'a b', 'kind': 'query', 'text': 'x'}, {'id': 'b', 'kind': 'document', 'text': 'y'}],
        }
        for name, rows in bad.items():
            with self.subTest(name), self.assertRaises(parity.EvalSetInvalid):
                parity.parse_eval_set(('\n'.join(json.dumps(r) for r in rows)).encode())
        with self.assertRaises(parity.EvalSetInvalid):
            parity.parse_eval_set(b'{not json\n')

    def test_the_reference_script_embeds_exactly_the_rendered_inputs(self):
        seen = []

        def encode(texts):
            seen.extend(texts)
            return [unit(stub_vector(t, 768)) for t in texts]
        raw = self.reference_script.write_reference(encode, profile=self.PROFILE, eval_raw=self.raw, model_id='m',
                                                    model_revision='r', dtype='bf16', library='sentence-transformers',
                                                    library_version='5.0.0')
        self.assertEqual(seen, [text for _, _, text in parity.rendered_inputs(self.eval_set, self.profile.templates)])
        self.assertIn('task: search result | query: what is item 0 about', seen)
        self.assertIn('title: none | text: item 0 is about subject 0', seen)
        self.assertIn('title: Item 1 | text: item 1 is about subject 1', seen)
        reference = parity.parse_reference(raw, self.eval_set)
        self.assertEqual(reference.header['dtype'], 'bf16')
        for dtype in ('fp16', 'float16', 'f16'):
            with self.subTest(dtype), self.assertRaises(parity.ReferenceInvalid):
                self.reference_bytes(dtype=dtype)

    def test_a_reference_that_is_not_of_this_eval_set_template_or_dimension_is_refused(self):
        raw = self.reference_bytes()
        lines = raw.decode().splitlines()
        header = json.loads(lines[0])

        def with_header(**edit):
            return ('\n'.join([json.dumps(dict(header, **edit))] + lines[1:]) + '\n').encode()
        cases = {
            'fp16': with_header(dtype='fp16'), 'another eval set': with_header(eval_set_sha256='0' * 64),
            'unknown header field': with_header(extra=1), 'another schema': with_header(reference_schema=2),
            'an item missing': ('\n'.join(lines[:-1]) + '\n').encode(),
            'an item twice': ('\n'.join(lines + [lines[-1]]) + '\n').encode(),
            'a NaN': ('\n'.join(lines[:-1] + [json.dumps({'id': json.loads(lines[-1])['id'], 'vector': [float('nan')] * 768})])).encode(),
            'another length': ('\n'.join(lines[:-1] + [json.dumps({'id': json.loads(lines[-1])['id'], 'vector': [0.1] * 767})])).encode(),
            'no header': ('\n'.join(lines[1:]) + '\n').encode(),
            'a zero vector': ('\n'.join(lines[:-1] + [json.dumps({'id': json.loads(lines[-1])['id'], 'vector': [0.0] * 768})])).encode(),
        }
        for name, data in cases.items():
            with self.subTest(name), self.assertRaises(parity.ReferenceInvalid):
                parity.parse_reference(data, self.eval_set)
        for name, edit in (('another template', {'input_template_version': 'tpl-' + '0' * 32}), ('another dimension', {'dimensions': 1024})):
            reference = parity.Reference(dict(header, **edit), parity.parse_reference(raw, self.eval_set).vectors, 'x' * 64)
            with self.subTest(name), self.assertRaises(parity.ReferenceInvalid):
                parity.measure(self.adapter(), self.PROFILE, self.eval_set, reference, hardware='cpu')
        self.assertEqual(self.server.accepted, 0, 'refused before any call')


class ParityAndLatency(ParityCase):
    def test_a_report_below_the_evidence_floor_does_not_pass(self):
        report = self.measure()
        self.assertTrue(report['passed'], 'the figures agree')
        problems = parity.verify_report(report)
        self.assertIn('queries-below-floor', problems)
        self.assertIn('documents-below-floor', problems)
        chosen = models.select_default(mm4_slice2_held=True, pin=self.pin, config=self.config, parity_report=report)
        self.assertEqual(chosen.profile, models.BGE_M3_1024)

    def test_a_runtime_that_drifts_fails_by_its_figures(self):
        def drift(text, vector):
            if 'item 3' in text or 'item 7' in text:
                return [v if i % 3 else -v for i, v in enumerate(vector)]      # a different direction for these inputs
            return vector
        report = self.measure(self.reference(drift=drift))
        self.assertFalse(report['passed'])
        self.assertLess(report['parity']['min_cosine'], parity.FLOOR['min_cosine'])
        self.assertTrue({'q3', 'd3'} & set(report['parity']['worst']))
        self.assertIn('parity-failed', parity.verify_report(report))
        chosen = models.select_default(mm4_slice2_held=True, pin=self.pin, config=self.config, parity_report=report)
        self.assertEqual(chosen.profile, models.BGE_M3_1024)
        self.assertIn('parity:parity-failed', chosen.reasons)

    def test_top_k_agreement_counts_per_query(self):
        eval_set = parity.parse_eval_set(eval_raw(queries=2, documents=4))
        ids = [i.id for i in eval_set.items]
        base = {i: unit([1.0 if j == k else 0.01 for j in range(4)]) for k, i in enumerate(ids[:2])}
        docs = {'d0': unit([1, 0, 0, 0]), 'd1': unit([0.9, 0.1, 0, 0]), 'd2': unit([0, 1, 0, 0]), 'd3': unit([0, 0.9, 0.1, 0])}
        reference = dict(base, **docs)
        swapped = dict(base, **{'d0': docs['d2'], 'd1': docs['d3'], 'd2': docs['d0'], 'd3': docs['d1']})
        self.assertEqual(parity.parity(reference, reference, eval_set, 2)['topk_agreement'], 1.0)
        self.assertEqual(parity.parity(swapped, reference, eval_set, 2)['topk_agreement'], 0.0)

    def test_latency_is_measured_per_level_after_a_warm_up(self):
        ticks = iter(range(10 ** 6))
        adapter = self.adapter()
        levels = parity.measure_latency(adapter, ['a query'], levels=(1, 2), requests=3, clock=lambda: next(ticks) / 1000.0)
        self.assertEqual([(e['concurrency'], e['requests'], e['errors']) for e in levels], [(1, 3, 0), (2, 3, 0)])
        self.assertEqual(len(self.server.requests), 1 + 3 + 3)
        self.assertTrue(all(r['body']['input'] == ['task: search result | query: a query'] for r in self.server.requests))
        before = len(self.server.requests)
        for levels in ((0,), (), (1, 65)):
            with self.subTest(levels=levels), self.assertRaises(parity.ParityError):
                parity.measure_latency(adapter, ['q'], levels=levels)
        self.assertEqual(len(self.server.requests), before, 'refused before the warm-up call')

    def test_errors_are_counted_and_leave_no_cpu_figure(self):
        report = self.measure()
        adapter = self.adapter()
        self.server.behaviour = lambda request: (500, {}, b'busy')
        with self.assertRaises(embedder.ProviderServerError):          # the warm-up call fails: nothing is measured
            parity.measure_latency(adapter, ['q'], levels=(1,), requests=2)
        calls = {'n': 0}

        def every_other(request):
            calls['n'] += 1
            return (500, {}, b'busy') if calls['n'] > 1 and calls['n'] % 2 else None
        self.server.behaviour = every_other
        levels = parity.measure_latency(adapter, ['q'], levels=(1,), requests=4)
        self.assertEqual(levels[0]['errors'], 2)
        report['latency'] = {'hardware': 'cpu', 'levels': levels}
        report['report_digest'] = hashlib.sha256(parity._canonical(report)).hexdigest()
        self.assertIn('no-cpu-latency', parity.verify_report(report))

    def test_the_hardware_and_the_thresholds_are_stated(self):
        with self.assertRaises(parity.ParityError):
            self.measure(hardware='tpu')
        for kw in ({'min_cosine': 0.5}, {'mean_cosine': 0.9}, {'topk_agreement': 0.1}, {'top_k': 0}, {'top_k': 9},
                   {'min_cosine': 1}):
            with self.subTest(kw), self.assertRaises(parity.ParityError):
                parity.Thresholds(**kw)
        self.assertEqual(self.server.accepted, 0)


class FullSizeParity(ParityCase):
    """An eval set at the harness's floor (100 queries, 1,000 documents): the only size a passing report may have."""
    EVAL = (parity.MIN_QUERIES, parity.MIN_DOCUMENTS)

    def test_a_runtime_that_answers_the_reference_passes_and_is_chosen(self):
        report = self.measure()
        self.assertEqual(parity.verify_report(report), [])
        self.assertTrue(report['passed'])
        self.assertEqual(report['config_fingerprint'], self.adapter().fingerprint)
        self.assertEqual(report['profile'], self.PROFILE)
        self.assertEqual(report['eval_set'], {'sha256': self.eval_set.sha256, 'queries': 100, 'documents': 1000})
        self.assertGreaterEqual(report['parity']['min_cosine'], 0.999999)
        self.assertEqual(report['parity']['topk_agreement'], 1.0)
        self.assertEqual([e['concurrency'] for e in report['latency']['levels']], [1, 2, 4, 10])
        self.assertTrue(all(e['errors'] == 0 and e['p95_ms'] >= e['p50_ms'] for e in report['latency']['levels']))
        rendered = {text for _, _, text in parity.rendered_inputs(self.eval_set, self.profile.templates)}
        self.assertLessEqual(set(self.server.texts()), rendered, 'only the eval set, as the template renders it, was sent')
        chosen = models.select_default(mm4_slice2_held=True, pin=self.pin, config=self.config, parity_report=report)
        self.assertEqual(chosen.profile, models.EMBEDDINGGEMMA2_768)


if __name__ == '__main__':
    unittest.main()
