"""The default model as configuration (default store N3; design section 6.2 [C3]): profiles, runtime pins, the choice.

No database, no network, no weights. What is proven:
- the two profiles are the design's (EmbeddingGemma 2 768-d with its task prefixes and use-policy terms, bge-m3 1024-d);
- a runtime pin names exactly one runtime the profile may be served by, its version, an image digest where the runtime is
  an image (and the image size for the sentence-transformers fallback), weights by https source and sha256 in the
  runtime's format, a dtype that is not half precision for EmbeddingGemma 2, and exactly the profile's licence terms;
  anything else is PinInvalid;
- the fingerprint of the configuration a pin yields changes on EVERY pin field that can change a vector (a table, one
  field at a time) and on none that cannot (weights source and size, image size, licence, the operational fields);
- the [C3] choice: EmbeddingGemma 2 only when (a), (b) and (c) all hold; each condition failing alone gives bge-m3 and
  names the reason; a parity report is recomputed, not trusted (an edited verdict, a lowered threshold, an fp16
  reference, a missing CPU figure, another configuration's report); the S3 gate stays pending either way;
- a local weights file is accepted only when it is the pinned one (size, digest, a regular file, not a symlink).
"""
import copy
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from relaybrain.foundation import embedder_parity as parity
from relaybrain.foundation import embedding_models as models
from relaybrain.foundation.embedder import BGE_M3, EMBEDDINGGEMMA2
from relaybrain.foundation.provider_config import fingerprint

ENDPOINT = 'https://127.0.0.1:8443/v1'
SECRET_REF = 'secret-ref:env/RUNTIME_KEY'
IMAGE = 'registry.example.test/st-sidecar@sha256:' + 'c' * 64


def pin_document(profile=models.EMBEDDINGGEMMA2_768, runtime='llama.cpp'):
    terms = list(models.PROFILES[profile].licence_terms)
    rt = {'name': runtime, 'version': 'b1234'}
    fmt = 'gguf'
    if runtime == 'sentence-transformers':
        rt.update({'image': IMAGE, 'image_size_bytes': 4_200_000_000})
        fmt = 'safetensors'
    elif runtime == 'text-embeddings-inference':
        rt.update({'image': IMAGE})
        fmt = 'safetensors'
    return {'pin_schema': 1, 'profile': profile, 'model_id': 'model-under-test', 'tokenizer': 'sentencepiece',
            'tokenizer_version': '1', 'runtime': rt,
            'weights': {'source': 'https://weights.example.test/model.bin', 'sha256': 'a' * 64, 'format': fmt,
                        'dtype': 'f32' if runtime == 'llama.cpp' else 'bf16', 'size_bytes': 1_000_000},
            'licence': {'terms': terms}}


def config_of(pin, **kw):
    kw.setdefault('endpoint_identity', ENDPOINT)
    return models.config_from_pin(pin, egress_policy='explicit-approved', activation='fixture', secret_ref=SECRET_REF, **kw)


def report_for(config, profile=models.EMBEDDINGGEMMA2_768, **edits):
    """A report as embedder_parity.measure writes it (no network): figures that pass, a CPU latency figure, the digest."""
    report = {
        'report_schema': parity.REPORT_SCHEMA, 'harness': parity.HARNESS, 'profile': profile,
        'config_fingerprint': fingerprint(config), 'input_template_version': config['input_template_version'],
        'dimensions': config['dimensions'], 'eval_set': {'sha256': 'e' * 64, 'queries': 100, 'documents': 1000},
        'reference': {'sha256': 'f' * 64, 'dtype': 'fp32', 'library': 'sentence-transformers', 'library_version': '5.0.0',
                      'model_id': 'reference-model', 'model_revision': 'r1'},
        'thresholds': parity.Thresholds().as_dict(),
        'parity': {'items': 1100, 'min_cosine': 0.9991, 'mean_cosine': 0.9998, 'p5_cosine': 0.9993, 'topk_agreement': 0.97,
                   'top_k': 10, 'worst': ['d1']},
        'latency': {'hardware': 'cpu', 'levels': [{'concurrency': c, 'requests': 40, 'errors': 0, 'p50_ms': 20.0,
                                                   'p95_ms': 30.0, 'max_ms': 40.0} for c in (1, 2, 4, 10)]},
    }
    for path, value in edits.items():
        target = report
        keys = path.split('.')
        for key in keys[:-1]:
            target = target[key]
        target[keys[-1]] = value
    report['passed'] = parity._verdict(report['thresholds'], report['parity'])
    report['report_digest'] = hashlib.sha256(parity._canonical(report)).hexdigest()
    return report


class Profiles(unittest.TestCase):
    def test_the_two_profiles_are_the_designs(self):
        gemma, bge = models.PROFILES[models.EMBEDDINGGEMMA2_768], models.PROFILES[models.BGE_M3_1024]
        self.assertEqual((gemma.dimensions, gemma.metric, gemma.normalization, gemma.templates), (768, 'cosine', 'l2', EMBEDDINGGEMMA2))
        self.assertEqual(gemma.licence_terms, ('Apache-2.0', 'Gemma Prohibited Use Policy'))
        self.assertEqual(gemma.runtimes, ('llama.cpp', 'sentence-transformers'))
        self.assertTrue({'f16', 'fp16', 'float16'} <= set(gemma.refused_dtypes))
        self.assertEqual((bge.dimensions, bge.templates, bge.licence_terms, bge.refused_dtypes), (1024, BGE_M3, ('MIT',), ()))
        self.assertEqual(set(models.PROFILES), {models.EMBEDDINGGEMMA2_768, models.BGE_M3_1024})


class Pins(unittest.TestCase):
    def test_a_pin_of_each_runtime_parses(self):
        for profile, runtime in ((models.EMBEDDINGGEMMA2_768, 'llama.cpp'), (models.EMBEDDINGGEMMA2_768, 'sentence-transformers'),
                                 (models.BGE_M3_1024, 'llama.cpp'), (models.BGE_M3_1024, 'sentence-transformers'),
                                 (models.BGE_M3_1024, 'text-embeddings-inference')):
            with self.subTest(profile=profile, runtime=runtime):
                pin = models.parse_pin(pin_document(profile, runtime))
                self.assertEqual((pin.profile, pin.runtime), (profile, runtime))

    def test_every_field_is_required_and_no_other(self):
        base = pin_document()
        paths = [(k,) for k in base] + [('runtime', 'name'), ('runtime', 'version')] + \
                [('weights', k) for k in base['weights']] + [('licence', 'terms')]
        for path in paths:
            doc = copy.deepcopy(base)
            target = doc
            for key in path[:-1]:
                target = target[key]
            del target[path[-1]]
            with self.subTest(missing='.'.join(path)), self.assertRaises(models.PinInvalid):
                models.parse_pin(doc)
        for where in ((), ('runtime',), ('weights',), ('licence',)):
            doc = copy.deepcopy(base)
            target = doc
            for key in where:
                target = target[key]
            target['extra'] = 'x'
            with self.subTest(unknown=where), self.assertRaises(models.PinInvalid):
                models.parse_pin(doc)

    def refused(self, doc, name):
        with self.subTest(name), self.assertRaises(models.PinInvalid):
            models.parse_pin(doc)

    def test_the_runtime_must_be_one_the_profile_may_be_served_by(self):
        doc = pin_document(models.EMBEDDINGGEMMA2_768, 'llama.cpp')
        doc['runtime'] = {'name': 'text-embeddings-inference', 'version': '1', 'image': IMAGE}
        doc['weights']['format'] = 'safetensors'
        self.refused(doc, 'tei does not serve EmbeddingGemma 2 (design 6.2: llama.cpp, or the sentence-transformers fallback)')
        doc = pin_document()
        doc['runtime']['name'] = 'ollama'
        self.refused(doc, 'an unknown runtime')
        doc = pin_document()
        doc['profile'] = 'other-model'
        self.refused(doc, 'an unknown profile')
        doc = pin_document()
        doc['pin_schema'] = 2
        self.refused(doc, 'another schema')
        doc = pin_document()
        doc['pin_schema'] = True
        self.refused(doc, 'a boolean schema')

    def test_image_rules(self):
        doc = pin_document(runtime='sentence-transformers')
        del doc['runtime']['image']
        self.refused(doc, 'the sentence-transformers fallback names its image')
        doc = pin_document(runtime='sentence-transformers')
        del doc['runtime']['image_size_bytes']
        self.refused(doc, 'the sentence-transformers fallback states its size (design 6.2 (b))')
        doc = pin_document(runtime='sentence-transformers')
        doc['runtime']['image'] = 'registry.example.test/st-sidecar:latest'
        self.refused(doc, 'an image by tag, not digest')
        doc = pin_document()
        doc['runtime']['image'] = IMAGE
        self.refused(doc, 'llama.cpp has no image field')
        doc = pin_document(models.BGE_M3_1024, 'text-embeddings-inference')
        doc['runtime']['image_size_bytes'] = 10
        self.refused(doc, 'tei has no image size field')

    def test_weights_rules(self):
        for value in ('A' * 64, 'a' * 63, 'g' * 64, None):
            doc = pin_document()
            doc['weights']['sha256'] = value
            self.refused(doc, 'sha256 %r' % (value,))
        doc = pin_document()
        doc['weights']['format'] = 'safetensors'
        self.refused(doc, 'llama.cpp serves gguf')
        for value in ('http://weights.example.test/m.gguf', 'https://user:pw@weights.example.test/m.gguf',
                      'https://weights.example.test/m.gguf?token=x', 'https://weights.example.test/m.gguf#x', 'file:///m.gguf'):
            doc = pin_document()
            doc['weights']['source'] = value
            self.refused(doc, 'source %s' % value)
        for value in (0, -1, '10', True):
            doc = pin_document()
            doc['weights']['size_bytes'] = value
            self.refused(doc, 'size %r' % (value,))

    def test_half_precision_is_refused_for_embeddinggemma_2_only(self):
        for dtype in ('f16', 'fp16', 'float16', 'half'):
            doc = pin_document()
            doc['weights']['dtype'] = dtype
            self.refused(doc, 'EmbeddingGemma 2 in %s' % dtype)
        doc = pin_document(models.BGE_M3_1024)
        doc['weights']['dtype'] = 'f16'
        self.assertEqual(models.parse_pin(doc).weights_dtype, 'f16')

    def test_the_licence_terms_are_exactly_the_profiles(self):
        for terms in (['Apache-2.0'], ['Gemma Prohibited Use Policy', 'Apache-2.0'], ['MIT'], [], 'Apache-2.0'):
            doc = pin_document()
            doc['licence']['terms'] = terms
            self.refused(doc, 'terms %r' % (terms,))

    def test_the_identity_fields_are_bounded_at_parse_time(self):
        doc = pin_document(models.BGE_M3_1024, 'text-embeddings-inference')
        doc['runtime']['version'] = 'v' * 32
        doc['weights']['dtype'] = 'x' * 16
        with self.assertRaises(models.PinInvalid):        # its provider_id would be 147 characters: refused here, not later
            models.parse_pin(doc)
        doc['runtime']['version'] = 'v1'
        self.assertLessEqual(len(models.parse_pin(doc).provider_id), 128)
        longest = pin_document()
        longest['runtime']['version'] = 'v' * 32
        longest['weights']['dtype'] = 'x' * 16
        self.assertEqual(len(models.parse_pin(longest).provider_id), 59)
        for version in ('b1/2', 'v' * 33, '-b1', 'b 1'):
            doc = pin_document()
            doc['runtime']['version'] = version
            self.refused(doc, 'version %r' % version)

    def test_load_pin(self):
        with tempfile.TemporaryDirectory() as d:
            good = Path(d) / 'pin.json'
            good.write_text(json.dumps(pin_document()))
            self.assertEqual(models.load_pin(good).weights_sha256, 'a' * 64)
            big = Path(d) / 'big.json'
            big.write_bytes(b' ' * (models.PIN_BYTES_MAX + 1))
            bad = Path(d) / 'bad.json'
            bad.write_bytes(b'{not json')
            for path in (big, bad):
                with self.subTest(path.name), self.assertRaises(models.PinInvalid):
                    models.load_pin(path)


class FingerprintOfAPin(unittest.TestCase):
    # one pin field at a time: (the field, the profile/runtime its base pin uses, the edit)
    IDENTITY = (
        ('profile', models.BGE_M3_1024, lambda d: d.update(profile=models.EMBEDDINGGEMMA2_768,
                                                             licence={'terms': ['Apache-2.0', 'Gemma Prohibited Use Policy']})),
        ('runtime.name', models.BGE_M3_1024, lambda d: d['runtime'].update(name='sentence-transformers',
                                                                            image_size_bytes=4_200_000_000)),
        ('runtime.version', models.EMBEDDINGGEMMA2_768, lambda d: d['runtime'].update(version='b1235')),
        ('runtime.image', models.BGE_M3_1024, lambda d: d['runtime'].update(image=IMAGE[:-1] + 'd')),
        ('weights.sha256', models.EMBEDDINGGEMMA2_768, lambda d: d['weights'].update(sha256='b' * 64)),
        ('weights.dtype', models.EMBEDDINGGEMMA2_768, lambda d: d['weights'].update(dtype='q8_0')),
        ('model_id', models.EMBEDDINGGEMMA2_768, lambda d: d.update(model_id='another-model')),
        ('tokenizer', models.EMBEDDINGGEMMA2_768, lambda d: d.update(tokenizer='another-tokenizer')),
        ('tokenizer_version', models.EMBEDDINGGEMMA2_768, lambda d: d.update(tokenizer_version='2')),
    )
    NOT_IDENTITY = (
        ('weights.source', lambda d: d['weights'].update(source='https://mirror.example.test/other/path.gguf')),
        ('weights.size_bytes', lambda d: d['weights'].update(size_bytes=2_000_000)),
    )

    def test_the_fingerprint_changes_on_every_identity_field_of_a_pin(self):
        for field, profile, edit in self.IDENTITY:
            image_runtime = field in ('runtime.image', 'runtime.name')    # the same image: only the field under test changes
            doc = pin_document(profile, 'text-embeddings-inference' if image_runtime else 'llama.cpp')
            before = fingerprint(config_of(models.parse_pin(doc)))
            edit(doc)
            after = fingerprint(config_of(models.parse_pin(doc)))
            with self.subTest(field=field):
                self.assertNotEqual(before, after, 'field=%r' % field)

    def test_the_fingerprint_does_not_change_on_a_field_that_cannot_change_a_vector(self):
        for field, edit in self.NOT_IDENTITY:
            doc = pin_document()
            before = fingerprint(config_of(models.parse_pin(doc)))
            edit(doc)
            with self.subTest(field=field):
                self.assertEqual(before, fingerprint(config_of(models.parse_pin(doc))))
        doc = pin_document(runtime='sentence-transformers')
        before = fingerprint(config_of(models.parse_pin(doc)))
        doc['runtime']['image_size_bytes'] += 1
        self.assertEqual(before, fingerprint(config_of(models.parse_pin(doc))))
        pin = models.parse_pin(pin_document())
        self.assertEqual(fingerprint(config_of(pin)), fingerprint(config_of(pin, batch_size=4, concurrency=3, timeout_ms=9,
                                                                           retry_budget=1, max_input_tokens=7)))

    def test_the_configuration_carries_the_pin_and_the_profile(self):
        pin = models.parse_pin(pin_document(runtime='sentence-transformers'))
        config = config_of(pin)
        self.assertEqual(config['provider_id'], 'sentence-transformers/b1234/bf16/sha256:' + 'c' * 64)
        self.assertEqual(config['model_revision'], 'sha256:' + 'a' * 64)
        self.assertEqual((config['dimensions'], config['metric'], config['normalization']), (768, 'cosine', 'l2'))
        self.assertEqual(config['input_template_version'], EMBEDDINGGEMMA2.version)
        self.assertTrue(models.pin_matches_config(pin, config))

    def test_identity_cannot_come_in_through_the_operational_fields(self):
        pin = models.parse_pin(pin_document())
        for field in ('dimensions', 'model_id', 'provider_id', 'normalization', 'tokenizer'):
            with self.subTest(field), self.assertRaises(models.PinInvalid):
                config_of(pin, **{field: 'x'})
        with self.assertRaises(models.PinInvalid):
            models.config_from_pin(pin_document(), endpoint_identity=ENDPOINT, secret_ref=SECRET_REF,
                                   egress_policy='explicit-approved', activation='fixture')

    def test_a_configuration_of_another_pin_does_not_match(self):
        pin = models.parse_pin(pin_document())
        config = config_of(pin)
        for field, value in (('provider_id', 'llama.cpp/b9/f32'), ('model_id', 'x'), ('model_revision', 'sha256:' + 'b' * 64),
                             ('tokenizer', 'x'), ('tokenizer_version', '9')):
            with self.subTest(field=field):
                self.assertFalse(models.pin_matches_config(pin, dict(config, **{field: value})))
        bge = models.parse_pin(pin_document(models.BGE_M3_1024))
        self.assertFalse(models.pin_matches_config(pin, config_of(bge)))
        self.assertTrue(models.pin_matches_config(pin, config_of(pin, endpoint_identity='https://127.0.0.1:9443/v1')))


class Selection(unittest.TestCase):
    def setUp(self):
        self.pin = models.parse_pin(pin_document())
        self.config = config_of(self.pin)
        self.report = report_for(self.config)

    def select(self, **kw):
        args = {'mm4_slice2_held': True, 'pin': self.pin, 'config': self.config, 'parity_report': self.report}
        args.update(kw)
        return models.select_default(**args)

    def test_embeddinggemma_2_when_every_condition_holds(self):
        self.assertEqual(parity.verify_report(self.report), [])
        chosen = self.select()
        self.assertEqual((chosen.profile, chosen.reasons, chosen.s3_gate), (models.EMBEDDINGGEMMA2_768, (), 'pending'))

    def test_each_condition_failing_alone_gives_bge_m3_and_names_why(self):
        other = config_of(models.parse_pin(dict(pin_document(), tokenizer='another')))
        bge_pin = models.parse_pin(pin_document(models.BGE_M3_1024))
        cases = {
            'mm4 not held': ({'mm4_slice2_held': False}, 'mm4-slice2-not-held'),
            'mm4 truthy, not True': ({'mm4_slice2_held': 'yes'}, 'mm4-slice2-not-held'),
            'no pin': ({'pin': None}, 'runtime-not-pinned'),
            'a pin dict, not parsed': ({'pin': pin_document()}, 'runtime-not-pinned'),
            'a bge-m3 pin': ({'pin': bge_pin, 'config': config_of(bge_pin), 'parity_report': report_for(config_of(bge_pin))},
                             'runtime-not-pinned'),
            'config of another pin': ({'config': other, 'parity_report': report_for(other)}, 'config-not-of-pin'),
            'no config': ({'config': None}, 'config-not-of-pin'),
            'no parity': ({'parity_report': None}, 'parity-missing'),
            'parity failed': ({'parity_report': report_for(self.config, **{'parity.min_cosine': 0.95})}, 'parity:parity-failed'),
            'parity of another config': ({'parity_report': report_for(other)}, 'parity-not-of-config'),
            'parity of another profile': ({'parity_report': report_for(self.config, profile=models.BGE_M3_1024)},
                                          'parity-not-of-profile'),
        }
        for name, (kw, reason) in cases.items():
            with self.subTest(name):
                chosen = self.select(**kw)
                self.assertEqual(chosen.profile, models.BGE_M3_1024)
                self.assertIn(reason, chosen.reasons)
                self.assertEqual(chosen.s3_gate, 'pending')

    def test_a_report_that_fails_only_on_the_mean_cosine_does_not_pass(self):
        report = report_for(self.config, **{'parity.min_cosine': 0.991, 'parity.mean_cosine': 0.993})
        self.assertGreaterEqual(report['parity']['min_cosine'], parity.FLOOR['min_cosine'])
        self.assertGreaterEqual(report['parity']['topk_agreement'], parity.FLOOR['topk_agreement'])
        self.assertFalse(report['passed'])
        self.assertEqual(parity.verify_report(report), ['parity-failed'])
        self.assertEqual(self.select(parity_report=report).reasons, ('parity:parity-failed',))

    def test_a_report_is_recomputed_not_trusted(self):
        edited = dict(self.report)
        edited['passed'] = True
        edited['parity'] = dict(edited['parity'], min_cosine=0.5)
        self.assertEqual(parity.verify_report(edited), ['digest'])
        cases = {
            'failing figures': (report_for(self.config, **{'parity.min_cosine': 0.5}), 'parity-failed'),
            'threshold lowered with a new digest': (report_for(self.config, **{'thresholds.min_cosine': 0.5,
                                                                               'parity.min_cosine': 0.6}), 'threshold-below-floor'),
            'mean threshold lowered': (report_for(self.config, **{'thresholds.mean_cosine': 0.9}), 'threshold-below-floor'),
            'top-k threshold lowered': (report_for(self.config, **{'thresholds.topk_agreement': 0.5}), 'threshold-below-floor'),
            'fp16 reference': (report_for(self.config, **{'reference.dtype': 'fp16'}), 'reference-dtype'),
            'gpu latency only': (report_for(self.config, **{'latency.hardware': 'gpu'}), 'no-cpu-latency'),
            'no latency levels': (report_for(self.config, **{'latency.levels': []}), 'no-cpu-latency'),
            'latency with errors': (report_for(self.config, **{'latency.levels': [{'concurrency': 1, 'requests': 4, 'errors': 4}]}),
                                    'no-cpu-latency'),
            'a latency level missing': (report_for(self.config, **{'latency.levels': [
                {'concurrency': c, 'requests': 40, 'errors': 0, 'p50_ms': 2.0, 'p95_ms': 3.0, 'max_ms': 4.0} for c in (1, 2, 4)]}),
                                        'latency-levels-missing'),
            'top-k 1': (report_for(self.config, **{'thresholds.top_k': 1, 'parity.top_k': 1}), 'top-k-below-floor'),
            'top-k 9': (report_for(self.config, **{'thresholds.top_k': 9, 'parity.top_k': 9}), 'top-k-below-floor'),
            'one query, one document': (report_for(self.config, **{'eval_set.queries': 1, 'eval_set.documents': 1,
                                                                   'parity.items': 2}), 'queries-below-floor'),
            'ten documents (every ranking agrees)': (report_for(self.config, **{'eval_set.documents': 10, 'parity.items': 110}),
                                                     'documents-not-above-top-k'),
            'top-k as large as the documents': (report_for(self.config, **{'thresholds.top_k': 1000, 'parity.top_k': 1000}),
                                                'documents-not-above-top-k'),
            'top-k above ceiling': (report_for(self.config, **{'eval_set.documents': 2000, 'parity.items': 2100,
                                                                 'thresholds.top_k': 150, 'parity.top_k': 150}),
                                    'top-k-above-ceiling'),
            'too few queries': (report_for(self.config, **{'eval_set.queries': 99, 'parity.items': 1099}), 'queries-below-floor'),
            'too few documents': (report_for(self.config, **{'eval_set.documents': 999, 'parity.items': 1099}),
                                  'documents-below-floor'),
            'figures of another eval set': (report_for(self.config, **{'parity.items': 24}), 'figures-not-of-eval-set'),
            'figures at another k': (report_for(self.config, **{'parity.top_k': 20}), 'figures-not-of-eval-set'),
            'a boolean count': (report_for(self.config, **{'eval_set.queries': True}), 'figures'),
        }
        for name, (report, problem) in cases.items():
            with self.subTest(name):
                self.assertIn(problem, parity.verify_report(report))
                chosen = self.select(parity_report=report)
                self.assertEqual(chosen.profile, models.BGE_M3_1024)
                self.assertIn('parity:' + problem, chosen.reasons)
        lying = report_for(self.config, **{'parity.min_cosine': 0.5})
        lying['passed'] = True                                   # the verdict edited, with a new digest
        lying['report_digest'] = hashlib.sha256(parity._canonical(lying)).hexdigest()
        self.assertEqual(parity.verify_report(lying), ['verdict-inconsistent', 'parity-failed'])
        self.assertEqual(self.select(parity_report=lying).profile, models.BGE_M3_1024)
        alone = {
            'top-k as large as the documents': report_for(self.config, **{'thresholds.top_k': 1000, 'parity.top_k': 1000}),
            'top-k above ceiling': report_for(self.config, **{'eval_set.documents': 2000, 'parity.items': 2100,
                                                              'thresholds.top_k': 150, 'parity.top_k': 150}),
            'too few queries': report_for(self.config, **{'eval_set.queries': 99, 'parity.items': 1099}),
            'too few documents': report_for(self.config, **{'eval_set.documents': 999, 'parity.items': 1099}),
            'a latency level missing': report_for(self.config, **{'latency.levels': self.report['latency']['levels'][:3]}),
        }
        for name, report in alone.items():          # each fails on its own check and on nothing else
            with self.subTest(alone=name):
                self.assertEqual(len(parity.verify_report(report)), 1, parity.verify_report(report))
        stale = report_for(self.config)
        stale['passed'] = False
        stale['report_digest'] = hashlib.sha256(parity._canonical(stale)).hexdigest()
        self.assertIn('verdict-inconsistent', parity.verify_report(stale))
        for broken in ({}, [], dict(self.report, extra=1), dict(self.report, harness='other')):
            with self.subTest(broken=str(broken)[:30]):
                self.assertTrue(parity.verify_report(broken))


class Weights(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.data = os.urandom(3000)
        self.path = Path(self.dir.name) / 'w.gguf'
        self.path.write_bytes(self.data)
        doc = pin_document()
        doc['weights'].update(sha256=hashlib.sha256(self.data).hexdigest(), size_bytes=len(self.data))
        self.pin = models.parse_pin(doc)

    def test_the_pinned_file_is_accepted(self):
        self.assertEqual(models.verify_weights(self.path, self.pin, chunk=512), hashlib.sha256(self.data).hexdigest())

    def test_anything_else_is_refused(self):
        other = Path(self.dir.name) / 'other.gguf'
        other.write_bytes(bytes(len(self.data)))
        short = Path(self.dir.name) / 'short.gguf'
        short.write_bytes(self.data[:-1])
        link = Path(self.dir.name) / 'link.gguf'
        cases = {'another file of the same size': other, 'another size': short, 'missing': Path(self.dir.name) / 'missing'}
        link.symlink_to(self.path)
        cases['a symlink to the pinned file'] = link
        for name, path in cases.items():
            with self.subTest(name), self.assertRaises(models.WeightsMismatch):
                models.verify_weights(path, self.pin)
        directory = Path(self.dir.name) / 'directory'
        directory.mkdir()
        doc = pin_document()
        doc['weights'].update(sha256=self.pin.weights_sha256, size_bytes=os.stat(directory).st_size)
        with self.assertRaises(models.WeightsMismatch):          # a directory of exactly the pinned size
            models.verify_weights(directory, models.parse_pin(doc))


if __name__ == '__main__':
    unittest.main()
