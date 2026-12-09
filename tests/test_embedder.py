"""The embedder adapter (default store N3a; design section 6.1 [C2]) against a stub https embeddings server.

No PostgreSQL, no model, no real network: the registry is a small recording double that answers the two statements the
adapter issues, and the server is tests/support/embeddings_stub.py on 127.0.0.1 behind a CA this test creates. What is proven:

- the wire form (path, body, bearer) and that vectors come back in input order, normalised as configured;
- the task-prefix templates are applied (EmbeddingGemma 2's two forms, bge-m3's plain one) and are part of the fingerprint:
  the fingerprint changes on EVERY identity field (a table over the eleven) and not on any operational one, and the
  template text changes `input_template_version`;
- drill F11, no call without a registered provider: no constructor takes a configuration; an unknown digest, a row that is
  not its own digest or fingerprint, an invalid stored row, a disabled egress or activation each refuse before any socket;
- https only: a http endpoint cannot be configured or loaded, a plain-http server is never contacted and an https
  endpoint answered by a plain server is refused; a certificate from an untrusted CA, or for another host name, is refused
  and not retried; a redirect is refused, never followed;
- a named error per failure class, each carrying the fingerprint and a fixed reason code and none carrying the provider's
  text, a response body or the credential (also not through __cause__ or __context__); bounded retry for exactly the
  retryable classes, with an injected sleep;
- the dimension is checked against the configuration, batches and concurrency, the explicit probe.
"""
import ast
import hashlib
import http.client
import json
import secrets
import socket
import struct
import tempfile
import threading
import time
import traceback
import unittest
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

from relaybrain.foundation import egress, embedder, provider_config
from relaybrain.foundation.embedder import (BGE_M3, EMBEDDINGGEMMA2, DimensionMismatch, EmbedTimeout, Embedder, EmbedderError,
                                            EndpointUnreachable, InputRefused, InputTemplates, MalformedResponse, ProbeNotAcknowledged,
                                            ProviderAuthRefused, ProviderBusy, ProviderNotRegistered, ProviderRejected,
                                            ProviderServerError, RedirectRefused, ResponseTooLarge, TemplateMismatch,
                                            TlsRefused, ZeroNormVector, build_config, tls_context)
from relaybrain.foundation.postgres import provider_registry
from relaybrain.foundation.postgres.protocols import EgressRefused, ProbeDisclosure, ProviderFailure
from relaybrain.foundation.provider_config import Invalid, fingerprint
from support.embeddings_stub import Authority, StubEmbeddingServer, stub_vector

DEPLOYMENT = '00000000-0000-4000-8000-0000000000e1'
SECRET_REF = 'secret-ref:stub/key-a'
FOUNDATION = Path(str(files('relaybrain.foundation')))


def f32(values):
    return list(struct.unpack('<%df' % len(values), struct.pack('<%df' % len(values), *values)))


class RegistryTx:
    """Answers the two statements Embedder.for_registered issues; counts nothing else because nothing else is issued."""
    fresh = True
    isolation_level = 'read committed'

    def __init__(self):
        self.rows = {}
        self.statements = []

    def add(self, config, deployment=DEPLOYMENT, stored=None):
        digest = provider_registry.config_digest(config)
        self.rows[(deployment, digest)] = {
            'deployment_id': deployment, 'config_digest': digest, 'fingerprint': fingerprint(config),
            'schema_version': 1, 'secret_ref': config['secret_ref'], 'egress_policy': config['egress_policy'],
            'activation': config['activation'], 'config': json.loads(json.dumps(config if stored is None else stored))}
        return digest

    def execute(self, sql, params):
        self.statements.append(sql)
        row = self.rows.get((params[0], params[1]))
        if sql == provider_registry.EXISTING_SQL:
            return Cursor([dict(row)] if row else [])
        if sql == embedder.CONFIG_SQL:
            return Cursor([{'config': row['config']}] if row else [])
        raise AssertionError('unexpected statement: ' + sql)


class Cursor:
    def __init__(self, rows):
        self.rows = rows

    def fetchone(self):
        return self.rows.pop(0) if self.rows else None


def leaks(error, *needles):
    """Every needle that appears anywhere an exception can carry text: str, repr, args, attributes, the chain, a traceback."""
    seen, parts, current = [], [], error
    while current is not None and all(current is not s for s in seen):
        seen.append(current)
        parts += [str(current), repr(current), repr(current.args), repr(sorted(vars(current).items()))]
        current = current.__cause__ or current.__context__
    parts.append(''.join(traceback.format_exception(type(error), error, error.__traceback__)))
    text = '\n'.join(parts)
    return [n for n in needles if n in text]


class EmbedderCase(unittest.TestCase):
    TEMPLATES = EMBEDDINGGEMMA2

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory(prefix='rb-n3a-')
        cls.good = Authority(cls.dir.name, 'good')
        cls.other = Authority(cls.dir.name, 'other')
        cls.good_context = tls_context(ca_file=cls.good.ca_file)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        self.token = secrets.token_hex(12)
        self.sleeps = []
        self.tx = RegistryTx()
        self.exit = []

    def serve(self, **options):
        authority = options.pop('authority', self.good)
        server = StubEmbeddingServer(authority, **options)
        server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        return server

    def config(self, server, **overrides):
        return build_config(self.TEMPLATES, **self._fields(server, overrides))

    def embedder(self, server, templates=None, context=None, config=None, **overrides):
        templates = templates or self.TEMPLATES
        config = config or build_config(templates, **self._fields(server, overrides))
        digest = self.tx.add(config)
        return Embedder.for_registered(self.tx, DEPLOYMENT, digest, templates=templates,
                                       resolve_secret=lambda ref: self.token if ref == SECRET_REF else self.fail(ref),
                                       context=context or self.good_context, sleep=self.sleeps.append)

    def _fields(self, server, overrides):
        fields = dict(provider_id='stub-embeddings', endpoint_identity=server.base, model_id='stub-model', model_revision='rev1',
                      dimensions=server.dimensions, secret_ref=SECRET_REF, tokenizer='stub-tokenizer', tokenizer_version='1',
                      normalization='none', timeout_ms=3000, retry_budget=0, batch_size=8, concurrency=1,
                      egress_policy='explicit-approved', activation='fixture')
        fields.update(overrides)
        return fields

    def fail(self, ref):
        raise AssertionError('unexpected secret reference ' + ref)


class WireAndTemplates(EmbedderCase):
    def test_wire_form_order_and_bearer(self):
        server = self.serve()
        e = self.embedder(server)
        vectors = e.embed_documents(['alpha', 'beta', 'gamma'])
        self.assertEqual(len(server.requests), 1)
        request = server.requests[0]
        self.assertEqual(request['path'], '/v1/embeddings')
        self.assertEqual(request['headers']['Authorization'], 'Bearer ' + self.token)
        self.assertEqual(request['headers']['Content-Type'], 'application/json')
        self.assertEqual(request['body']['model'], 'stub-model')
        self.assertEqual(request['body']['encoding_format'], 'float')
        self.assertEqual(request['body']['input'], ['title: none | text: alpha', 'title: none | text: beta', 'title: none | text: gamma'])
        # OUTSIDE ANCHOR: the vectors the stub computes from the exact rendered texts, recomputed here.
        for text, vector in zip(['alpha', 'beta', 'gamma'], vectors):
            self.assertEqual(list(vector), f32(stub_vector('title: none | text: ' + text, 8)))

    def test_the_task_prefix_templates_of_both_models(self):
        server = self.serve()
        e = self.embedder(server)
        e.embed_query('how do I rotate a key')
        e.embed_documents(['body text', 'other body'], titles=['A title', None])
        self.assertEqual(server.texts(), ['task: search result | query: how do I rotate a key',
                                          'title: A title | text: body text', 'title: none | text: other body'])
        plain = self.serve()
        p = self.embedder(plain, templates=BGE_M3)
        p.embed_query('q text')
        p.embed_documents(['d text'])
        self.assertEqual(plain.texts(), ['q text', 'd text'])

    def test_a_placeholder_in_the_input_is_not_expanded_again(self):
        server = self.serve()
        e = self.embedder(server)
        e.embed_documents(['{title} and {text}'], titles=['{text}'])
        self.assertEqual(server.texts(), ['title: {text} | text: {title} and {text}'])

    def test_template_shapes_are_validated(self):
        for bad in ('', 'no placeholder', '{text}{text}', '{text} {other}', '{text} {', '{{text}}', '{title} only', 'a\nb {text}'):
            with self.subTest(template=bad), self.assertRaises(Invalid):
                InputTemplates(query=bad, document='{text}')
        with self.assertRaises(Invalid):
            InputTemplates(query='{text}', document='{title} {title} {text}')

    def test_l2_normalisation_and_none(self):
        server = self.serve()
        raw = self.embedder(server, normalization='none').embed_query('x')
        unit = self.embedder(server, normalization='l2').embed_query('x')
        self.assertEqual(list(raw), f32(stub_vector('task: search result | query: x', 8)))
        self.assertAlmostEqual(sum(v * v for v in unit), 1.0, places=5)
        norm = sum(v * v for v in raw) ** 0.5
        for a, b in zip(unit, raw):
            self.assertAlmostEqual(a, b / norm, places=6)

    def test_batches_concurrency_and_out_of_order_answers(self):
        server = self.serve(behaviour=None)
        e = self.embedder(server, batch_size=8, concurrency=3)
        texts = ['t%d' % i for i in range(20)]
        vectors = e.embed_documents(texts)
        sizes = sorted(len(r['body']['input']) for r in server.requests)
        self.assertEqual(sizes, [4, 8, 8])
        for text, vector in zip(texts, vectors):
            self.assertEqual(list(vector), f32(stub_vector('title: none | text: ' + text, 8)))
        shuffled = self.serve(behaviour=lambda r: (lambda s: s.answer(r['body'], order=[2, 0, 1]))(shuffled))
        out = self.embedder(shuffled).embed_documents(['a', 'b', 'c'])
        self.assertEqual([list(v) for v in out], [f32(stub_vector('title: none | text: ' + t, 8)) for t in 'abc'])

    def test_input_refusals_send_nothing(self):
        server = self.serve()
        e = self.embedder(server)
        for bad in ([], '', 'a string', [''], [1], ['ok', None], b'bytes'):
            with self.subTest(bad=bad), self.assertRaises(InputRefused):
                e.embed_documents(bad)
        with self.assertRaises(InputRefused):
            e.embed_documents(['a', 'b'], titles=['only one'])
        self.assertEqual(server.requests, [])


class FingerprintFields(EmbedderCase):
    # OUTSIDE ANCHOR: the eleven identity fields written out here, not read from the constant under test.
    IDENTITY = ('provider_id', 'adapter_version', 'endpoint_identity', 'model_id', 'model_revision', 'dimensions', 'metric',
                'tokenizer', 'tokenizer_version', 'normalization', 'input_template_version')

    def base(self):
        return build_config(EMBEDDINGGEMMA2, provider_id='stub-embeddings', endpoint_identity='https://embed.example.test/v1',
                            model_id='stub-model', model_revision='rev1', dimensions=768, secret_ref=SECRET_REF,
                            tokenizer='stub-tokenizer', tokenizer_version='1', egress_policy='explicit-approved', activation='fixture')

    def test_building_a_configuration_never_decides_egress_or_activation_for_the_owner(self):
        fields = dict(provider_id='p', endpoint_identity='https://e.example.test/v1', model_id='m', model_revision='r',
                      dimensions=8, secret_ref=SECRET_REF, tokenizer='t', tokenizer_version='1')
        for missing in ({}, {'egress_policy': 'explicit-approved'}, {'activation': 'fixture'}):
            with self.subTest(given=sorted(missing)), self.assertRaises(TypeError):
                build_config(EMBEDDINGGEMMA2, **fields, **missing)
        config = build_config(EMBEDDINGGEMMA2, **fields, egress_policy='disabled', activation='disabled')
        self.assertEqual((config['egress_policy'], config['activation']), ('disabled', 'disabled'))

    def test_identity_is_exactly_these_fields(self):
        self.assertEqual(tuple(provider_config.IDENTITY), self.IDENTITY)

    def test_the_fingerprint_changes_on_every_identity_field(self):
        base = self.base()
        seen = {fingerprint(base)}
        variants = {
            'provider_id': 'stub-embeddings-2', 'adapter_version': 'openai-embeddings/2',
            'endpoint_identity': 'https://embed.example.test/v2', 'model_id': 'stub-model-2', 'model_revision': 'rev2',
            'dimensions': 512, 'metric': 'dot', 'tokenizer': 'stub-tokenizer-2', 'tokenizer_version': '2',
            'normalization': 'none', 'input_template_version': BGE_M3.version}
        self.assertEqual(set(variants), set(self.IDENTITY))
        for field, value in variants.items():
            changed = {**base, field: value}
            self.assertNotEqual(base[field], value, field)
            with self.subTest(field=field):
                fp = fingerprint(changed)
                self.assertNotIn(fp, seen)
                seen.add(fp)
        self.assertEqual(len(seen), 1 + len(self.IDENTITY))

    def test_no_operational_field_changes_the_fingerprint(self):
        base = self.base()
        for field, value in {'secret_ref': 'secret-ref:stub/key-b', 'max_input_tokens': 512, 'batch_size': 3, 'concurrency': 5,
                             'timeout_ms': 999, 'retry_budget': 1, 'egress_policy': 'disabled', 'activation': 'disabled'}.items():
            with self.subTest(field=field):
                self.assertNotEqual(base[field], value)
                self.assertEqual(fingerprint({**base, field: value}), fingerprint(base))
                self.assertNotEqual(provider_registry.config_digest({**base, field: value}), provider_registry.config_digest(base))

    def test_the_template_text_is_in_the_fingerprint(self):
        keep = dict(provider_id='p', endpoint_identity='https://e.example.test/v1', model_id='m', model_revision='r',
                    dimensions=8, secret_ref=SECRET_REF, tokenizer='t', tokenizer_version='1', egress_policy='explicit-approved',
                    activation='fixture')
        fingerprints = {fingerprint(build_config(t, **keep)) for t in (
            EMBEDDINGGEMMA2, BGE_M3,
            InputTemplates(query=EMBEDDINGGEMMA2.query + '!', document=EMBEDDINGGEMMA2.document),
            InputTemplates(query=EMBEDDINGGEMMA2.query, document=EMBEDDINGGEMMA2.document + '!'),
            InputTemplates(query=EMBEDDINGGEMMA2.query, document='{text}'))}
        self.assertEqual(len(fingerprints), 5)
        # OUTSIDE ANCHOR: the version is the sha256 of the canonical JSON of the two templates.
        canonical = json.dumps({'document': BGE_M3.document, 'query': BGE_M3.query, 'template_schema': 1}, sort_keys=True,
                               separators=(',', ':'))
        self.assertEqual(BGE_M3.version, 'tpl-' + hashlib.sha256(canonical.encode()).hexdigest()[:32])
        self.assertEqual(self.base()['input_template_version'], EMBEDDINGGEMMA2.version)

    def test_a_registered_row_whose_template_is_not_the_given_one_is_refused(self):
        server = self.serve()
        config = build_config(EMBEDDINGGEMMA2, **self._fields(server, {}))
        digest = self.tx.add(config)
        for wrong in (BGE_M3, InputTemplates(query=EMBEDDINGGEMMA2.query, document=EMBEDDINGGEMMA2.document + ' ')):
            with self.subTest(wrong=wrong), self.assertRaises(TemplateMismatch) as caught:
                Embedder.for_registered(self.tx, DEPLOYMENT, digest, templates=wrong, resolve_secret=lambda r: self.token,
                                        context=self.good_context)
            self.assertEqual(caught.exception.fingerprint, fingerprint(config))
        self.assertEqual((server.accepted, server.requests), (0, []))


class NoCallWithoutARegisteredProvider(EmbedderCase):
    """Drill F11: the provider is known to the registry or nothing is sent."""

    def sockets_forbidden(self):
        return (patch.object(socket, 'create_connection', side_effect=AssertionError('connect')),
                patch.object(http.client, 'HTTPSConnection', side_effect=AssertionError('https connection')),
                patch.object(http.client, 'HTTPConnection', side_effect=AssertionError('http connection')))

    def refuse(self, expected, tx, digest, templates=None):
        server_calls = self.sockets_forbidden()
        with server_calls[0], server_calls[1], server_calls[2]:
            with self.assertRaises(expected) as caught:
                Embedder.for_registered(tx, DEPLOYMENT, digest, templates=templates or self.TEMPLATES,
                                        resolve_secret=lambda r: self.token, context=self.good_context)
        return caught.exception

    def test_there_is_no_constructor_for_a_configuration(self):
        server = self.serve()
        config = self.config(server)
        for args in ((), (config,), (object(),)):
            with self.assertRaises(TypeError):
                Embedder(*args, deployment_id=DEPLOYMENT, config_digest='0' * 64, config=config, identity='0' * 64,
                         templates=self.TEMPLATES, resolve_secret=lambda r: 'x', context=self.good_context, sleep=time.sleep,
                         rng=None)
        with self.assertRaises(TypeError):
            Embedder(config)
        self.assertEqual(server.accepted, 0)

    def test_an_unregistered_digest_is_refused_before_any_socket(self):
        error = self.refuse(ProviderNotRegistered, self.tx, 'a' * 64)
        self.assertIsInstance(error, ProviderFailure)
        self.assertEqual(error.reason_code, 'provider-not-registered')

    def test_another_deployments_registration_is_not_a_registration(self):
        server = self.serve()
        digest = self.tx.add(self.config(server), deployment='00000000-0000-4000-8000-0000000000e2')
        self.refuse(ProviderNotRegistered, self.tx, digest)
        self.assertEqual(server.accepted, 0)

    def test_a_row_that_is_not_its_own_digest_is_refused(self):
        server = self.serve()
        config = self.config(server)
        other = {**config, 'model_id': 'another-model'}
        digest = self.tx.add(config, stored=other)               # the stored JSON is not what the digest was taken over
        error = self.refuse(ProviderNotRegistered, self.tx, digest)
        self.assertEqual(error.fingerprint, fingerprint(config))
        self.assertEqual(server.accepted, 0)

    def test_an_invalid_stored_row_is_refused(self):
        server = self.serve()
        config = self.config(server)
        for name, stored in (('http endpoint', {**config, 'endpoint_identity': server.base.replace('https', 'http')}),
                             ('extra field', {**config, 'api_key': 'x'}), ('not a dict', [config])):
            with self.subTest(name):
                tx = RegistryTx()
                digest = tx.add(config, stored=stored)
                self.refuse(ProviderNotRegistered, tx, digest)
        self.assertEqual(server.accepted, 0)

    def test_disabled_egress_or_activation_refuses_before_any_socket(self):
        server = self.serve()
        for overrides, reason in (({'egress_policy': 'disabled'}, 'egress-disabled'), ({'activation': 'disabled'}, 'activation-disabled')):
            with self.subTest(overrides=overrides):
                tx = RegistryTx()
                digest = tx.add(self.config(server, **overrides))
                self.assertRegex(str(self.refuse(EgressRefused, tx, digest)), '^%s$' % reason)
        self.assertEqual(server.accepted, 0)

    def test_every_public_path_to_a_socket_is_behind_the_registry(self):
        source = (FOUNDATION / 'embedder.py').read_text('utf-8')
        tree = ast.parse(source)
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
        names = [ast.unparse(c.func) for c in calls]
        self.assertEqual(names.count('http.client.HTTPSConnection'), 1)
        self.assertEqual(names.count('cls'), 1, 'the one construction site of Embedder')
        for forbidden in ('http.client.HTTPConnection', 'urllib.request.urlopen', 'socket.create_connection', 'ssl.wrap_socket'):
            self.assertNotIn(forbidden, names)
        self.assertNotIn('urllib.request', source)
        klass = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Embedder')
        constructor = next(n for n in klass.body if isinstance(n, ast.FunctionDef) and n.name == '__init__')
        self.assertIn('Embedder._KEY', ast.unparse(constructor))


class HttpsOnly(EmbedderCase):
    def test_a_http_endpoint_cannot_be_configured(self):
        for endpoint in ('http://127.0.0.1:9/v1', 'ftp://example.test/v1', 'https://user:pw@example.test/v1',
                         'https://example.test/v1?x=1', 'https://example.test/v1#f', 'HTTPS://Example.test/v1'):
            with self.subTest(endpoint=endpoint), self.assertRaises(Invalid):
                build_config(self.TEMPLATES, **{**self._fields(type('S', (), {'base': endpoint, 'dimensions': 8}), {})})

    def test_a_plain_http_server_is_never_contacted(self):
        plain = self.serve(plain=True)
        with self.assertRaises(Invalid):
            build_config(self.TEMPLATES, **self._fields(type('S', (), {'base': 'http://127.0.0.1:%d/v1' % plain.port, 'dimensions': 8}), {}))
        config = self.config(plain)       # a valid https configuration, stored with the http spelling behind it
        digest = self.tx.add(config, stored={**config, 'endpoint_identity': 'http://127.0.0.1:%d/v1' % plain.port})
        with self.assertRaises(ProviderNotRegistered):
            Embedder.for_registered(self.tx, DEPLOYMENT, digest, templates=self.TEMPLATES, resolve_secret=lambda r: self.token)
        self.assertEqual((plain.accepted, plain.requests), (0, []))

    def test_an_https_endpoint_answered_in_plain_http_is_refused_and_sends_no_credential(self):
        plain = self.serve(plain=True)
        e = self.embedder(plain, retry_budget=3)
        with self.assertRaises(TlsRefused) as caught:
            e.embed_documents(['secret text'])
        self.assertEqual(caught.exception.attempts, 1, 'a TLS refusal is not retried')
        self.assertEqual(plain.requests, [], 'the plain server never saw a request')
        self.assertEqual(self.sleeps, [])

    def test_a_certificate_from_an_untrusted_authority_is_refused_and_not_retried(self):
        server = self.serve(authority=self.other)
        e = self.embedder(server, retry_budget=3)           # the client trusts `good` only
        with self.assertRaises(TlsRefused) as caught:
            e.embed_documents(['x'])
        self.assertEqual(caught.exception.attempts, 1)
        self.assertEqual(server.requests, [])
        self.assertEqual(leaks(caught.exception, self.token), [])
        with self.assertRaises(TlsRefused):
            self.embedder(server, context=tls_context()).embed_query('x')      # the system store does not know it either

    def test_a_certificate_for_another_host_name_is_refused(self):
        authority = Authority(self.dir.name, 'wronghost', ips=('127.0.0.1',))
        server = self.serve(authority=authority, host='127.0.0.2')
        context = tls_context(ca_file=authority.ca_file)
        with self.assertRaises(TlsRefused):
            self.embedder(server, context=context).embed_query('x')
        self.assertEqual(server.requests, [])

    def test_a_context_that_does_not_verify_is_refused(self):
        server = self.serve()
        import ssl
        weak = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        weak.check_hostname = False
        weak.verify_mode = ssl.CERT_NONE
        config = self.config(server)
        digest = self.tx.add(config)
        with self.assertRaises(ValueError):
            Embedder.for_registered(self.tx, DEPLOYMENT, digest, templates=self.TEMPLATES, resolve_secret=lambda r: self.token,
                                    context=weak)

    def test_a_redirect_is_refused_and_never_followed(self):
        target = self.serve()
        redirect = self.serve(behaviour=lambda r: (302, {'Location': target.base + '/embeddings'}, b''))
        for status in (301, 302, 303, 307, 308):
            redirect.behaviour = lambda r, status=status: (status, {'Location': target.base + '/embeddings'}, b'')
            with self.subTest(status=status), self.assertRaises(RedirectRefused):
                self.embedder(redirect).embed_query('x')
        self.assertEqual((target.accepted, target.requests), (0, []))


class FailureClasses(EmbedderCase):
    MARK = 'LEAKMARK-4f1c9a'

    def refused(self, behaviour, expected, **overrides):
        server = self.serve(behaviour=behaviour)
        e = self.embedder(server, **overrides)
        with self.assertRaises(expected) as caught:
            e.embed_documents(['one', 'two'])
        error = caught.exception
        self.assertIsInstance(error, EmbedderError)
        self.assertIsInstance(error, ProviderFailure)
        self.assertEqual(error.fingerprint, e.fingerprint)
        self.assertEqual(error.reason_code, expected.reason)
        self.assertEqual(leaks(error, self.token, self.MARK, SECRET_REF), [])
        return server, error

    def body(self, text=None):
        return text if text is not None else self.MARK

    def test_status_classes(self):
        table = (
            (401, ProviderAuthRefused), (403, ProviderAuthRefused), (400, ProviderRejected), (404, ProviderRejected),
            (413, ProviderRejected), (422, ProviderRejected), (408, EmbedTimeout), (429, ProviderBusy),
            (500, ProviderServerError), (502, ProviderServerError), (503, ProviderServerError), (504, ProviderServerError))
        for status, expected in table:
            with self.subTest(status=status):
                self.refused(lambda r, s=status: (s, {'Content-Type': 'text/plain'}, self.MARK.encode()), expected)

    def test_response_shape_classes(self):
        good = lambda r: None
        ok = lambda payload: (lambda r: (200, {'Content-Type': 'application/json'}, payload))
        vec = [0.5] * 8
        cases = {
            'not json': ok(self.MARK.encode()),
            'not an object': ok(b'[1,2]'),
            'no data': ok(json.dumps({'object': 'list', 'note': self.MARK}).encode()),
            'wrong count': ok(json.dumps({'data': [{'index': 0, 'embedding': vec}]}).encode()),
            'duplicate index': ok(json.dumps({'data': [{'index': 0, 'embedding': vec}, {'index': 0, 'embedding': vec}]}).encode()),
            'index out of range': ok(json.dumps({'data': [{'index': 0, 'embedding': vec}, {'index': 5, 'embedding': vec}]}).encode()),
            'base64 vector': ok(json.dumps({'data': [{'index': 0, 'embedding': 'AAAA'}, {'index': 1, 'embedding': 'AAAA'}]}).encode()),
            'non-finite': ok(b'{"data":[{"index":0,"embedding":[NaN,1,1,1,1,1,1,1]},{"index":1,"embedding":[1,1,1,1,1,1,1,1]}]}'),
            'infinite': ok(b'{"data":[{"index":0,"embedding":[Infinity,1,1,1,1,1,1,1]},{"index":1,"embedding":[1,1,1,1,1,1,1,1]}]}'),
            'overflow float32': ok(json.dumps({'data': [{'index': 0, 'embedding': [1e300] + [1] * 7},
                                                        {'index': 1, 'embedding': vec}]}).encode()),
            'string component': ok(json.dumps({'data': [{'index': 0, 'embedding': ['x'] * 8}, {'index': 1, 'embedding': vec}]}).encode()),
            'bool component': ok(json.dumps({'data': [{'index': 0, 'embedding': [True] * 8}, {'index': 1, 'embedding': vec}]}).encode()),
        }
        del good
        for name, behaviour in cases.items():
            with self.subTest(name):
                self.refused(behaviour, MalformedResponse)

    def test_wrong_dimension_and_zero_vector(self):
        short = lambda r: (200, {'Content-Type': 'application/json'}, json.dumps(
            {'data': [{'index': i, 'embedding': [0.5] * 7} for i in range(2)]}).encode())
        server, error = self.refused(short, DimensionMismatch, retry_budget=2)
        self.assertEqual(len(server.requests), 1, 'a dimension mismatch is not retried')
        zero = lambda r: (200, {'Content-Type': 'application/json'}, json.dumps(
            {'data': [{'index': i, 'embedding': [0.0] * 8} for i in range(2)]}).encode())
        self.refused(zero, ZeroNormVector, normalization='l2')
        e = self.embedder(self.serve(behaviour=zero), normalization='none')
        self.assertEqual(len(e.embed_documents(['a', 'b'])), 2, 'an unnormalised zero vector is the provider\'s own answer')

    def test_timeout(self):
        slow = lambda r: (200, {'Content-Type': 'application/json'}, b'{}', 1.0)
        server, error = self.refused(slow, EmbedTimeout, timeout_ms=150)
        self.assertEqual(error.attempts, 1)

    def test_nothing_listening(self):
        probe = socket.socket()
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        dead = type('S', (), {'base': 'https://127.0.0.1:%d/v1' % port, 'dimensions': 8})
        e = self.embedder(dead, retry_budget=2)
        with self.assertRaises(EndpointUnreachable) as caught:
            e.embed_query('x')
        self.assertEqual(caught.exception.attempts, 3)
        self.assertEqual(len(self.sleeps), 2)

    def test_an_oversized_response_is_refused(self):
        server = self.serve()
        e = self.embedder(server)
        with patch.object(embedder, 'RESPONSE_BYTES_MAX', 200):
            with self.assertRaises(ResponseTooLarge):
                e.embed_documents(['a', 'b', 'c'])

    def test_the_resolver_failing_or_returning_rubbish(self):
        server = self.serve()
        config = self.config(server)
        digest = self.tx.add(config)

        def build(resolver):
            return Embedder.for_registered(self.tx, DEPLOYMENT, digest, templates=self.TEMPLATES, resolve_secret=resolver,
                                           context=self.good_context)

        def boom(ref):
            raise RuntimeError('resolver says ' + self.token)
        with self.assertRaises(embedder.CredentialUnavailable) as caught:
            build(boom).embed_query('x')
        self.assertEqual(leaks(caught.exception, self.token), [])
        for bad in (None, '', 5, 'has space', 'new\nline', 'x' * 5000, 'café'):
            with self.subTest(bad=bad), self.assertRaises(embedder.CredentialUnavailable):
                build(lambda ref, bad=bad: bad).embed_query('x')
        self.assertEqual(server.requests, [])


class Retry(EmbedderCase):
    def flaky(self, failures, status=503, headers=None):
        state = {'n': 0}

        def behaviour(request):
            state['n'] += 1
            if state['n'] <= failures:
                return status, headers or {}, b'try later'
            return None
        return behaviour

    def test_retryable_classes_recover_within_the_budget(self):
        for status in (500, 502, 503, 504, 429, 408):
            self.sleeps.clear()
            server = self.serve(behaviour=self.flaky(2, status))
            e = self.embedder(server, retry_budget=2)
            with self.subTest(status=status):
                self.assertEqual(len(e.embed_documents(['a'])), 1)
                self.assertEqual(len(server.requests), 3)
                self.assertEqual(len(self.sleeps), 2)
                self.assertTrue(all(0.0 < s <= embedder.BACKOFF_CAP_SECONDS + 0.1 for s in self.sleeps), self.sleeps)
                self.assertLess(self.sleeps[0], self.sleeps[1] + 0.2)

    def test_the_budget_is_a_ceiling(self):
        server = self.serve(behaviour=self.flaky(100, 503))
        e = self.embedder(server, retry_budget=2)
        with self.assertRaises(ProviderServerError) as caught:
            e.embed_documents(['a'])
        self.assertEqual((caught.exception.attempts, len(server.requests)), (3, 3))
        server = self.serve(behaviour=self.flaky(100, 503))
        with self.assertRaises(ProviderServerError):
            self.embedder(server, retry_budget=0).embed_documents(['a'])
        self.assertEqual(len(server.requests), 1)

    def test_non_retryable_classes_are_sent_once(self):
        for status in (400, 401, 403, 404, 422, 302):
            server = self.serve(behaviour=lambda r, s=status: (s, {}, b'no'))
            with self.subTest(status=status), self.assertRaises(EmbedderError):
                self.embedder(server, retry_budget=4).embed_documents(['a'])
            self.assertEqual(len(server.requests), 1)

    def test_retry_after_is_honoured_up_to_a_cap(self):
        server = self.serve(behaviour=self.flaky(1, 429, {'Retry-After': '3'}))
        self.embedder(server, retry_budget=1).embed_documents(['a'])
        self.assertGreaterEqual(self.sleeps[0], 3.0)
        self.sleeps.clear()
        server = self.serve(behaviour=self.flaky(1, 429, {'Retry-After': '99999'}))
        self.embedder(server, retry_budget=1).embed_documents(['a'])
        self.assertLessEqual(self.sleeps[0], embedder.RETRY_AFTER_CAP_SECONDS + 0.1)

    def test_the_credential_is_resolved_again_for_each_call(self):
        server = self.serve()
        tokens = iter(['first' + self.token, 'second' + self.token])
        config = self.config(server)
        digest = self.tx.add(config)
        e = Embedder.for_registered(self.tx, DEPLOYMENT, digest, templates=self.TEMPLATES, resolve_secret=lambda r: next(tokens),
                                    context=self.good_context)
        e.embed_query('a')
        e.embed_query('b')
        self.assertEqual([r['headers']['Authorization'] for r in server.requests],
                         ['Bearer first' + self.token, 'Bearer second' + self.token])


class Probe(EmbedderCase):
    def test_a_probe_needs_the_exact_disclosure(self):
        server = self.serve()
        e = self.embedder(server)
        disclosure = egress.probe_disclosure(provider_config.validate(e._config))
        self.assertEqual(disclosure, ProbeDisclosure(server.base, True, True))
        for wrong in (None, ProbeDisclosure(server.base, False, True), ProbeDisclosure('https://elsewhere.example.test/v1', True, True),
                      ProbeDisclosure(server.base, True, False), 'ack'):
            with self.subTest(wrong=wrong), self.assertRaises(ProbeNotAcknowledged):
                e.probe(wrong)
        self.assertEqual(server.requests, [])
        self.assertEqual(e.probe(disclosure), 8)
        self.assertEqual(len(server.requests), 1)

    def test_a_registered_but_inactive_provider_can_only_be_probed(self):
        server = self.serve()
        config = self.config(server, activation='disabled')
        digest = self.tx.add(config)
        with self.assertRaises(EgressRefused):
            Embedder.for_registered(self.tx, DEPLOYMENT, digest, templates=self.TEMPLATES, resolve_secret=lambda r: self.token,
                                    context=self.good_context)
        e = Embedder.for_registered(self.tx, DEPLOYMENT, digest, templates=self.TEMPLATES, resolve_secret=lambda r: self.token,
                                    context=self.good_context, probe_only=True)
        for call in (lambda: e.embed_documents(['a']), lambda: e.embed_query('a')):
            with self.assertRaisesRegex(EgressRefused, '^activation-disabled$'):
                call()
        self.assertEqual(server.requests, [])
        self.assertEqual(e.probe(egress.probe_disclosure(config)), 8)

    def test_a_disabled_egress_policy_refuses_the_probe_too(self):
        server = self.serve()
        digest = self.tx.add(self.config(server, egress_policy='disabled', activation='disabled'))
        with self.assertRaisesRegex(EgressRefused, '^egress-disabled$'):
            Embedder.for_registered(self.tx, DEPLOYMENT, digest, templates=self.TEMPLATES, resolve_secret=lambda r: self.token,
                                    context=self.good_context, probe_only=True)
        self.assertEqual(server.accepted, 0)

    def test_an_active_provider_with_probe_only_still_refuses_embedding_calls(self):
        server = self.serve()
        config = self.config(server, activation='fixture')
        digest = self.tx.add(config)
        e = Embedder.for_registered(self.tx, DEPLOYMENT, digest, templates=self.TEMPLATES, resolve_secret=lambda r: self.token,
                                    context=self.good_context, probe_only=True)
        for call in (lambda: e.embed_documents(['a']), lambda: e.embed_query('a')):
            with self.assertRaisesRegex(EgressRefused, '^probe-only$'):
                call()
        self.assertEqual(server.requests, [])
        self.assertEqual(e.probe(egress.probe_disclosure(config)), 8)


class Concurrency(EmbedderCase):
    def test_parallel_batches_overlap_but_never_exceed_the_configured_concurrency(self):
        gauge = {'now': 0, 'max': 0}
        lock = threading.Lock()
        pair = threading.Barrier(2)        # two requests must be inside the server together: overlap by construction

        def behaviour(request):
            with lock:
                gauge['now'] += 1
                gauge['max'] = max(gauge['max'], gauge['now'])
            try:
                pair.wait(20)
            finally:
                with lock:
                    gauge['now'] -= 1
            return None
        server = self.serve(behaviour=behaviour)
        e = self.embedder(server, batch_size=2, concurrency=2)
        e.embed_documents(['t%d' % i for i in range(8)])
        self.assertEqual(len(server.requests), 4)
        self.assertEqual(gauge['max'], 2, 'two at once, never three')


if __name__ == '__main__':
    unittest.main()
