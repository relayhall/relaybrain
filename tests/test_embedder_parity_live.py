"""The parity harness end to end on a real, disposable PostgreSQL 16 + pgvector (default store N3; design 6.2 (b), (c)).

Skipped unless RB_TEST_PG_DSN names a disposable server (tests/support/pg_live.py). scripts/measure_embedder_parity.py is
run as the dispatcher runs it, against the stub https server (a CA this test creates) standing in for the runtime: no
model, no weights. Proofs:
- drill F11 for the harness: the configuration a pin yields is REGISTERED in a disposable database the script creates and
  drops, and the adapter is built from that row; without the operator's --approve-egress nothing is registered or called;
  a pin for a plain http endpoint is refused before any database or socket exists;
- the report the script writes passes verify_report and select_default takes it; the runtime's API key is read from the
  environment at call time and appears in no file the script writes and nowhere in its output.
"""
import contextlib
import importlib.util
import io
import json
import secrets
import tempfile
import unittest
from pathlib import Path

from support import pg_live
from support.embeddings_stub import Authority, StubEmbeddingServer, stub_vector
from test_embedder_parity import eval_raw, unit
from test_embedding_models import pin_document

DSN = pg_live.dsn()
SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'


def script(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class ParityHarnessLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory(prefix='rb-n3-harness-')
        cls.authority = Authority(cls.dir.name, 'harness')
        cls.harness = script('measure_embedder_parity')
        cls.reference_script = script('embedder_reference_vectors')

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        from relaybrain.foundation import embedding_models as models
        self.models = models
        self.server = StubEmbeddingServer(self.authority, dimensions=768)
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.work = Path(tempfile.mkdtemp(dir=self.dir.name))
        (self.work / 'pin.json').write_text(json.dumps(pin_document()))
        from relaybrain.foundation import embedder_parity as parity
        raw = eval_raw(parity.MIN_QUERIES, parity.MIN_DOCUMENTS)      # the floor a passing report needs
        (self.work / 'eval.jsonl').write_bytes(raw)
        reference = self.reference_script.write_reference(
            lambda texts: [unit(stub_vector(t, 768)) for t in texts], profile=models.EMBEDDINGGEMMA2_768, eval_raw=raw,
            model_id='reference-model', model_revision='r1', dtype='fp32', library='sentence-transformers',
            library_version='5.0.0')
        (self.work / 'reference.jsonl').write_bytes(reference)
        self.key = secrets.token_hex(16)

    def argv(self, *extra, endpoint=None):
        return ['--pin', str(self.work / 'pin.json'), '--endpoint', endpoint or self.server.base,
                '--ca-file', self.authority.ca_file, '--token-env', 'RB_PARITY_TEST_KEY', '--eval-set', str(self.work / 'eval.jsonl'),
                '--reference', str(self.work / 'reference.jsonl'), '--out', str(self.work / 'report.json'), '--hardware', 'cpu',
                '--levels', '1,2,4,10', '--requests', '8', *extra]

    def databases(self):
        admin = pg_live.admin_connection()
        try:
            return {r[0] for r in admin.execute("SELECT datname FROM pg_database WHERE datname LIKE 'rb_parity_%'").fetchall()}
        finally:
            admin.close()

    def test_the_harness_registers_the_pin_then_measures_through_the_registry(self):
        from relaybrain.foundation import embedder_parity as parity
        before = self.databases()
        output = io.StringIO()
        environ = {'RB_PARITY_TEST_KEY': self.key}
        with contextlib.redirect_stdout(output):
            report, problems = self.harness.run(self.argv('--approve-egress'), environ=environ)
        self.assertEqual(problems, [])
        self.assertEqual(parity.verify_report(json.loads((self.work / 'report.json').read_text())), [])
        self.assertTrue(report['passed'])
        self.assertEqual(self.databases(), before, 'the disposable database is dropped')
        bearers = {r['headers'].get('Authorization') for r in self.server.requests}
        self.assertEqual(bearers, {'Bearer ' + self.key})
        written = (self.work / 'report.json').read_text() + output.getvalue()
        self.assertNotIn(self.key, written)
        pin = self.models.load_pin(self.work / 'pin.json')
        config = self.models.config_from_pin(pin, endpoint_identity=self.server.base, secret_ref='secret-ref:env/RB_PARITY_TEST_KEY',
                                             egress_policy='explicit-approved', activation='fixture', batch_size=16,
                                             concurrency=1, timeout_ms=60000, retry_budget=0)
        from relaybrain.foundation.provider_config import fingerprint
        self.assertEqual(report['config_fingerprint'], fingerprint(config))
        chosen = self.models.select_default(mm4_slice2_held=True, pin=pin, config=config, parity_report=report)
        self.assertEqual(chosen.profile, self.models.EMBEDDINGGEMMA2_768)

    def test_without_the_operators_approval_nothing_is_registered_or_called(self):
        before = self.databases()
        with self.assertRaises(self.harness.Refused):
            self.harness.run(self.argv(), environ={'RB_PARITY_TEST_KEY': self.key})
        self.assertEqual((self.server.accepted, self.databases()), (0, before))
        self.assertFalse((self.work / 'report.json').exists())

    def main(self, argv):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = self.harness.main(argv)
        return code, output.getvalue()

    def test_every_refusal_before_a_call_exits_2(self):
        before = self.databases()
        bad_pin = self.work / 'bad-pin.json'
        doc = pin_document()
        doc['weights']['dtype'] = 'f16'                                  # PinInvalid
        bad_pin.write_text(json.dumps(doc))
        bge_pin = self.work / 'bge-pin.json'
        bge_pin.write_text(json.dumps(pin_document('bge-m3')))           # a 768-d reference for a 1024-d profile
        bad_eval = self.work / 'bad-eval.jsonl'
        bad_eval.write_bytes(b'{not json\n')
        cases = {
            'an invalid pin (PinInvalid)': ['--pin', str(bad_pin)],
            'a plain http endpoint (Invalid)': ['--endpoint', self.server.base.replace('https://', 'http://')],
            'an eval set that is not JSON (ParityError)': ['--eval-set', str(bad_eval)],
            'a reference of another profile (ParityError)': ['--pin', str(bge_pin)],
            'no approval (Refused)': None,
        }
        for name, override in cases.items():
            argv = self.argv('--approve-egress') if override is not None else self.argv()
            for flag, value in zip((override or [])[::2], (override or [])[1::2]):
                argv[argv.index(flag) + 1] = value
            with self.subTest(name):
                code, output = self.main(argv)
                self.assertEqual(code, 2, output)
                self.assertIn('REFUSED (before any call)', output)
        self.assertEqual((self.server.accepted, self.databases()), (0, before))
        self.assertFalse((self.work / 'report.json').exists())

    def test_a_plain_http_endpoint_is_refused_before_any_database_or_socket(self):
        from relaybrain.foundation.provider_config import Invalid
        before = self.databases()
        with self.assertRaises(Invalid):
            self.harness.run(self.argv('--approve-egress', endpoint=self.server.base.replace('https://', 'http://')),
                             environ={'RB_PARITY_TEST_KEY': self.key})
        self.assertEqual((self.server.accepted, self.databases()), (0, before))


if __name__ == '__main__':
    unittest.main()
