"""Deterministic tests for relaybrain.foundation.egress (contract :19, F:54, F:75).

Pure module under test: no network, no database, no provider. What is proven is a source-level
refusal and the structural absence of any second configuration; what is NOT proven is that a
process cannot reach the network (contract :19 air-gap tests remain open, see the doc).
"""
import dataclasses, inspect, os, socket, subprocess, sys, unittest
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch
from relaybrain.foundation import egress, provider_config
from relaybrain.foundation.postgres import provider_registry
from relaybrain.foundation.provider_config import Invalid
from relaybrain.foundation.postgres.protocols import EgressDecision, EgressRefused, ProbeDisclosure, ProviderFailure
from relaybrain.foundation.vector_codec import vector_checksum
from support.provider_fixture import fixture_vector

FIXTURE = dict(schema_version=1, provider_id='deterministic-fixture', adapter_version='1',
               endpoint_identity='https://fixture.invalid/', secret_ref='secret-ref:fixture/key-a',
               model_id='fixture-model', model_revision='rev1', dimensions=8, metric='cosine', tokenizer='fixture',
               tokenizer_version='1', normalization='none', input_template_version='1', max_input_tokens=1024,
               batch_size=8, concurrency=2, timeout_ms=1000, retry_budget=1, egress_policy='disabled', activation='fixture')
APPROVED = {**FIXTURE, 'provider_id': 'qualification-local', 'endpoint_identity': 'https://embed.local.invalid:8443/v1',
            'egress_policy': 'explicit-approved'}
EGRESS_SOURCE = Path(str(files('relaybrain.foundation').joinpath('egress.py')))

class RecordingConfig(dict):
    """A cheaper configuration placed in the test's scope; every read is counted."""
    def __init__(self, *a, **k): super().__init__(*a, **k); self.reads = 0
    def __getitem__(self, key): self.reads += 1; return super().__getitem__(key)
    def get(self, key, default=None): self.reads += 1; return super().get(key, default)
    def keys(self): self.reads += 1; return super().keys()
    def items(self): self.reads += 1; return super().items()
    def __iter__(self): self.reads += 1; return super().__iter__()

def no_network():
    return (patch.object(socket, 'socket', side_effect=AssertionError('network forbidden')),
            patch.object(socket, 'getaddrinfo', side_effect=AssertionError('DNS forbidden')),
            patch.object(socket, 'create_connection', side_effect=AssertionError('connect forbidden')))

class EgressTests(unittest.TestCase):
    def test_disabled_policy_refuses_every_intent(self):  # selection test 6 (M5)
        self.assertEqual(egress.INTENTS, ('embed', 'query-embed', 'probe'))
        self.assertIsInstance(egress.INTENTS, tuple)
        for intent in egress.INTENTS:
            for config in (FIXTURE, {**FIXTURE, 'activation': 'disabled'}, {**APPROVED, 'egress_policy': 'disabled'}):
                with self.subTest(intent=intent, provider=config['provider_id'], activation=config['activation']):
                    with self.assertRaisesRegex(EgressRefused, '^egress-disabled$'): egress.decide(config, intent)
        with self.assertRaisesRegex(EgressRefused, '^egress-disabled$'): egress.probe_disclosure(FIXTURE)
        for intent in ('embed', 'query-embed'):
            with self.assertRaisesRegex(EgressRefused, '^activation-disabled$'): egress.decide({**APPROVED, 'activation': 'disabled'}, intent)
        for intent in ('download', 'probe ', 'EMBED', '', None, 1, ('probe',)):
            with self.assertRaises(ValueError): egress.decide(APPROVED, intent)
        with self.assertRaises(Invalid): egress.decide({**APPROVED, 'egress_policy': 'open'}, 'embed')
        with self.assertRaises(Invalid): egress.decide({**APPROVED, 'api_key': 'x'}, 'embed')
        decision = egress.decide(APPROVED, 'embed')
        self.assertEqual(decision, EgressDecision(True, APPROVED['endpoint_identity'], True, 'explicit-approved'))
        self.assertEqual(egress.decide({**APPROVED, 'activation': 'disabled'}, 'probe').allowed, True)
        self.assertEqual({f.name for f in dataclasses.fields(EgressDecision)}, {'allowed', 'destination', 'billable', 'reason_code'})

    def test_no_fallback_second_config_never_consulted(self):  # selection test 7 (M6, F:54)
        cheaper_plain = {**APPROVED, 'provider_id': 'cheaper-provider', 'endpoint_identity': 'https://cheap.invalid/'}
        cheaper = RecordingConfig(cheaper_plain)
        primary = APPROVED
        with self.assertRaises(ProviderFailure) as raised:
            egress.on_provider_failure(primary, RuntimeError('upstream detail that must not leak'))
        self.assertEqual(raised.exception.fingerprint, provider_config.fingerprint(primary))
        self.assertNotEqual(raised.exception.fingerprint, provider_config.fingerprint(cheaper_plain))
        self.assertEqual(raised.exception.reason_code, 'provider-error')
        self.assertEqual(str(raised.exception), 'provider-error')
        self.assertNotIn('upstream detail', str(raised.exception))
        self.assertIs(raised.exception.__cause__.__class__, RuntimeError)
        self.assertEqual(cheaper.reads, 0, 'the second configuration was never read')
        self.assertEqual(list(inspect.signature(egress.on_provider_failure).parameters), ['config', 'error'])
        self.assertEqual(list(inspect.signature(egress.decide).parameters), ['config', 'intent'])
        self.assertEqual(list(inspect.signature(egress.probe_disclosure).parameters), ['config'])
        for name, parameter in inspect.signature(egress.decide).parameters.items():
            self.assertIs(parameter.default, inspect.Parameter.empty, name)
            self.assertNotIn(parameter.kind, (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD), name)
        source = EGRESS_SOURCE.read_text(encoding='utf-8').lower()
        for word in ('fallback', 'alternate', 'candidates', 'retry', 'default_endpoint', 'next_provider'):
            self.assertNotIn(word, source, word)
        self.assertNotIn('return', inspect.getsource(egress.on_provider_failure).split('"""')[-1])
        with self.assertRaises(ValueError): egress.on_provider_failure(primary, 'not an exception')
        with self.assertRaises(Invalid): egress.on_provider_failure({**primary, 'extra': 1}, RuntimeError())
        self.assertEqual(cheaper.reads, 0)

    def test_probe_discloses_destination_and_billable_and_performs_no_call(self):  # selection test 8 (M7)
        a, b, c = no_network()
        with a, b, c:
            disclosure = egress.probe_disclosure(APPROVED)
            self.assertEqual(disclosure, ProbeDisclosure(APPROVED['endpoint_identity'], True, True))
            self.assertIs(disclosure.billable, True); self.assertIs(disclosure.requires_owner_action, True)
            self.assertEqual(disclosure.destination, 'https://embed.local.invalid:8443/v1')
            self.assertEqual({f.name for f in dataclasses.fields(ProbeDisclosure)}, {'destination', 'billable', 'requires_owner_action'})
            self.assertEqual(ProbeDisclosure.__dataclass_params__.frozen, True)
            with self.assertRaises(dataclasses.FrozenInstanceError): disclosure.billable = False
            fixture_probe = egress.probe_disclosure({**FIXTURE, 'egress_policy': 'explicit-approved', 'activation': 'disabled'})
            self.assertIs(fixture_probe.billable, True, 'a non-fixture activation is billable even for the fixture provider id')
            self.assertIs(egress.billable(FIXTURE), False); self.assertIs(egress.billable(APPROVED), True)
            for intent in egress.INTENTS: egress.decide(APPROVED, intent)
            with self.assertRaises(ProviderFailure): egress.on_provider_failure(APPROVED, RuntimeError())
            self.assertEqual(egress.synthetic_validation(FIXTURE, b'synthetic', generator=fixture_vector),
                             vector_checksum(fixture_vector(FIXTURE, b'synthetic')))

    def test_synthetic_validation_is_fixture_only_and_holds_no_generator(self):
        calls = []
        def spy(config, input_bytes): calls.append(config['provider_id']); return fixture_vector(config, input_bytes)
        self.assertEqual(egress.synthetic_validation(FIXTURE, b'x', generator=spy), vector_checksum(fixture_vector(FIXTURE, b'x')))
        self.assertEqual(calls, ['deterministic-fixture'])
        for config in (APPROVED, {**FIXTURE, 'activation': 'disabled'}, {**FIXTURE, 'egress_policy': 'explicit-approved'},
                       {**FIXTURE, 'provider_id': 'real-provider'}):
            with self.assertRaises(Invalid): egress.synthetic_validation(config, b'x', generator=spy)
        self.assertEqual(calls, ['deterministic-fixture'], 'refused configurations never reach the generator')
        with self.assertRaises(ValueError): egress.synthetic_validation(FIXTURE, b'x', generator=None)
        with self.assertRaises(Invalid): egress.synthetic_validation(FIXTURE, b'x', generator=lambda c, b: (0.5,) * 7)
        with self.assertRaises(Invalid): egress.synthetic_validation(FIXTURE, b'x', generator=lambda c, b: [0.5] * 8)
        with self.assertRaises(TypeError): egress.synthetic_validation(FIXTURE, b'x', spy)
        source = EGRESS_SOURCE.read_text(encoding='utf-8')
        for word in ('import hashlib', 'import struct', 'import math', 'import random', 'sha256', 'float('):
            self.assertNotIn(word, source, 'egress holds no vector generator of its own')

    def test_imports_are_inert(self):  # selection test 9
        for module in (egress, provider_registry):
            for name in ('socket', 'subprocess', 'urllib', 'requests', 'http', 'os', 'time', 'datetime'):
                self.assertNotIn(name, vars(module), name)
        code = """import sys,socket,subprocess
from unittest.mock import patch
with patch.object(socket,'socket',side_effect=RuntimeError('network')),patch.object(socket,'getaddrinfo',side_effect=RuntimeError('DNS')),patch.object(subprocess,'Popen',side_effect=RuntimeError('process')):
 import relaybrain.foundation.egress
 import relaybrain.foundation.postgres.provider_registry
 allowed={'relaybrain','relaybrain.foundation','relaybrain.foundation.egress','relaybrain.foundation.provider_config','relaybrain.foundation.vector_codec','relaybrain.foundation.postgres','relaybrain.foundation.postgres.protocols','relaybrain.foundation.postgres.provider_registry'}
 actual={name for name in sys.modules if name=='relaybrain' or name.startswith('relaybrain.')}
 if actual!=allowed:raise RuntimeError('unexpected RelayBrain imports: '+repr(sorted(actual^allowed)))
 if any(n.startswith(('psycopg','asyncpg','requests','urllib3','httpx','aiohttp')) for n in sys.modules):raise RuntimeError('driver or client imported')
 for m in (relaybrain.foundation.egress,relaybrain.foundation.postgres.provider_registry):
  for n in ('socket','subprocess','urllib','requests','http','os','time','datetime'):
   if n in vars(m):raise RuntimeError(m.__name__+' names '+n)
"""
        result = subprocess.run([sys.executable, '-c', code], stdin=subprocess.DEVNULL, timeout=300, capture_output=True, text=True, env=os.environ.copy())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

if __name__ == '__main__': unittest.main()
