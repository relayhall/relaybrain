"""Deterministic in-process tests for rb_provider.configs, migration 0010 and provider_registry.py.

No live PostgreSQL, no driver, no network, no secret value anywhere: a fake transaction records
('execute', sql) events and returns seeded rows. Statement shape, conditional-write refusal and
reference-only secrets are proven here; nothing about PostgreSQL's execution of 0010 is (see
docs/foundation-provider-registry.md).
"""
import ast, hashlib, json, re, unittest
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch
from relaybrain.foundation import provider_config
from relaybrain.foundation.provider_config import FIELDS, IDENTITY, Invalid
from relaybrain.foundation.postgres import migrations, provider_registry as registry
from relaybrain.foundation.postgres.migrations import REGISTRY, registered_migration
from relaybrain.foundation.postgres.protocols import ProviderConfigConflict, ProviderConfigRef

DEPLOYMENT = '00000000-0000-4000-8000-000000000001'
BASE = dict(schema_version=1, provider_id='deterministic-fixture', adapter_version='1',
            endpoint_identity='https://fixture.invalid/', secret_ref='secret-ref:fixture/key-a',
            model_id='fixture-model', model_revision='rev1', dimensions=8, metric='cosine', tokenizer='fixture',
            tokenizer_version='1', normalization='none', input_template_version='1', max_input_tokens=1024,
            batch_size=8, concurrency=2, timeout_ms=1000, retry_budget=1, egress_policy='disabled', activation='fixture')
SQL_DIR = Path(str(files('relaybrain.foundation.postgres').joinpath('sql')))
PG_DIR = Path(str(files('relaybrain.foundation.postgres')))
FOUNDATION_DIR = Path(str(files('relaybrain.foundation')))
SECRET_REF = re.compile(r'^secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}$')
KEY_SHAPED = re.compile(r'[A-Za-z0-9+/=_-]{32,}')

def stored_row(deployment_id, config):
    """What the database would hold after a successful register: the parameters register itself bound.

    Built from the code under test on purpose: these rows feed the conditional-write, secret-binding
    and lifecycle tests, which measure consistency; the outside anchor for the fingerprint VALUE lives
    in test_fingerprint_is_provider_config_fingerprint alone.
    """
    tx = FakeTx(); registry.register(tx, deployment_id, config); p = tx.params[0]
    return {'deployment_id': p[0], 'config_digest': p[1], 'fingerprint': p[2], 'schema_version': p[3],
            'secret_ref': p[4], 'egress_policy': p[5], 'activation': p[6], 'config': json.loads(p[7])}

class FakeCursor:
    def __init__(self, rows): self.rows = list(rows)
    def fetchone(self): return self.rows.pop(0) if self.rows else None

class FakeTx:
    """Records statements and parameters; lifecycle calls are recorded too, so the D2 test can assert zero of them."""
    fresh = True; isolation_level = 'read committed'
    def __init__(self, existing=None, active=()):
        self.events = []; self.params = []; self.existing = existing; self.active = list(active); self.vanish = False
    def execute(self, sql, params):
        self.events.append(('execute', sql)); self.params.append(tuple(params))
        if sql == registry.REGISTER_SQL:
            return FakeCursor([] if (self.existing is not None or self.vanish) else [{'config_digest': params[1]}])
        if sql == registry.EXISTING_SQL:
            return FakeCursor([dict(self.existing)] if self.existing is not None else [])
        if sql == registry.ACTIVE_SQL:
            return FakeCursor([dict(r) for r in self.active][:params[2]])
        raise AssertionError('unexpected statement: ' + sql)
    def commit(self): self.events.append(('commit', None))
    def rollback(self): self.events.append(('rollback', None))
    def close(self): self.events.append(('close', None))
    def statements(self): return [e[1] for e in self.events if e[0] == 'execute']
    def lifecycle(self): return [e[0] for e in self.events if e[0] != 'execute']

def ddl_block(sql, table):
    start = sql.index('CREATE TABLE ' + table + '(')
    return sql[start:sql.index('\n);', start)]

def ddl_columns(block):
    names = []
    for line in block.splitlines()[1:]:
        word = line.strip().split(' ')[0]
        if word and word not in ('CONSTRAINT', 'CHECK', 'PRIMARY', 'UNIQUE', 'FOREIGN'): names.append(word)
    return names

def bound_values(tx):
    return [value for params in tx.params for value in params]

class RegisterTests(unittest.TestCase):
    def test_register_conditional_write_and_conflict_refusal(self):  # selection test 1 (M1)
        tx = FakeTx()
        ref = registry.register(tx, DEPLOYMENT, BASE)
        self.assertEqual(ref, ProviderConfigRef(DEPLOYMENT, tx.params[0][1], tx.params[0][2], BASE['secret_ref'], 'disabled', 'fixture', True))
        self.assertEqual(ref.config_digest, registry.config_digest(BASE)); self.assertRegex(ref.fingerprint, r'^[0-9a-f]{64}$')
        self.assertEqual(tx.statements(), [registry.REGISTER_SQL])
        self.assertIn('ON CONFLICT (deployment_id, config_digest) DO NOTHING', registry.REGISTER_SQL)
        self.assertNotIn('DO UPDATE', registry.REGISTER_SQL); self.assertNotIn('EXCLUDED', registry.REGISTER_SQL)
        self.assertEqual(registry.REGISTER_SQL.count('INSERT'), 1)
        self.assertNotIn('UPDATE', registry.REGISTER_SQL); self.assertNotIn('DELETE', registry.REGISTER_SQL)
        same = FakeTx(existing=stored_row(DEPLOYMENT, BASE))
        self.assertFalse(registry.register(same, DEPLOYMENT, BASE).created)
        self.assertEqual(same.statements(), [registry.REGISTER_SQL, registry.EXISTING_SQL])
        as_text = FakeTx(existing={**stored_row(DEPLOYMENT, BASE), 'config': registry.canonical_json(BASE)})
        self.assertFalse(registry.register(as_text, DEPLOYMENT, BASE).created)
        for column, value in [('fingerprint', '0' * 64), ('secret_ref', 'secret-ref:fixture/key-b'), ('egress_policy', 'explicit-approved'),
                              ('activation', 'disabled'), ('schema_version', 2), ('config', {**BASE, 'batch_size': 9}),
                              ('config', {k: v for k, v in BASE.items() if k != 'metric'}), ('config', 'not json at all')]:
            other = FakeTx(existing={**stored_row(DEPLOYMENT, BASE), column: value})
            with self.subTest(column=column), self.assertRaises((ProviderConfigConflict, ValueError)):
                registry.register(other, DEPLOYMENT, BASE)
            self.assertEqual(other.statements(), [registry.REGISTER_SQL, registry.EXISTING_SQL])
            self.assertNotIn('UPDATE', ' '.join(other.statements()))
        gone = FakeTx(); gone.vanish = True
        with self.assertRaises(ProviderConfigConflict): registry.register(gone, DEPLOYMENT, BASE)
        self.assertEqual(gone.statements(), [registry.REGISTER_SQL, registry.EXISTING_SQL])

    def test_invalid_config_or_scope_emits_no_statement(self):
        for config in [{**BASE, 'api_key': 'x'}, {**BASE, 'secret_ref': 'inline-value'}, {k: v for k, v in BASE.items() if k != 'metric'},
                       {**BASE, 'egress_policy': 'open'}, 'text', None]:
            tx = FakeTx()
            with self.assertRaises(Invalid): registry.register(tx, DEPLOYMENT, config)
            self.assertEqual(tx.events, [])
        for deployment in ['', 'not-a-uuid', 7, None, DEPLOYMENT + 'x']:
            tx = FakeTx()
            with self.assertRaises(ValueError): registry.register(tx, deployment, BASE)
            self.assertEqual(tx.events, [])
        for args in [(DEPLOYMENT, 'G' * 64), ('bad', '0' * 64), (DEPLOYMENT, '0' * 63), (DEPLOYMENT, 'A' * 64), (DEPLOYMENT, 0)]:
            tx = FakeTx()
            with self.assertRaises(ValueError): registry.get(tx, *args)
            with self.assertRaises(ValueError): registry.active_for_fingerprint(tx, *args)
            self.assertEqual(tx.events, [])
        for limit in [0, 101, '1', True]:
            tx = FakeTx()
            with self.assertRaises(ValueError): registry.active_for_fingerprint(tx, DEPLOYMENT, '0' * 64, limit)
            self.assertEqual(tx.events, [])

    def test_no_secret_value_is_ever_bound_or_stored(self):  # selection test 2 (M3)
        digest = registry.config_digest(BASE)
        tx = FakeTx(active=[stored_row(DEPLOYMENT, BASE)])
        identity = registry.register(tx, DEPLOYMENT, BASE).fingerprint
        registry.register(FakeTx(existing=stored_row(DEPLOYMENT, BASE)), DEPLOYMENT, BASE)
        tx.existing = stored_row(DEPLOYMENT, BASE)
        self.assertEqual(registry.get(tx, DEPLOYMENT, digest).secret_ref, BASE['secret_ref'])
        (active,) = registry.active_for_fingerprint(tx, DEPLOYMENT, identity)
        self.assertEqual(active.secret_ref, BASE['secret_ref'])
        self.assertEqual(tx.statements(), [registry.REGISTER_SQL, registry.EXISTING_SQL, registry.ACTIVE_SQL])
        expected = {DEPLOYMENT, digest, identity}
        standalone_secret_refs = 0; json_payloads = 0
        for value in bound_values(tx):
            self.assertIn(type(value), (str, int))
            if type(value) is int: continue
            if SECRET_REF.fullmatch(value):
                standalone_secret_refs += 1; continue
            if value.startswith('{'):
                loaded = json.loads(value); json_payloads += 1
                self.assertEqual(set(loaded), FIELDS)
                self.assertRegex(loaded['secret_ref'], SECRET_REF)
                for key, inner in loaded.items():
                    if key != 'secret_ref' and type(inner) is str: self.assertIsNone(KEY_SHAPED.search(inner), key)
                continue
            if value in expected or value in ('disabled', 'fixture', 'explicit-approved'): continue
            self.fail('unexpected bound value shape: ' + repr(value))
        self.assertEqual(standalone_secret_refs, 1, 'the reference is bound once by register and nowhere else')
        self.assertEqual(json_payloads, 1)
        self.assertEqual(len(tx.params[0]), 8); self.assertEqual(registry.REGISTER_SQL.count('%s'), 8)
        self.assertEqual(tx.params[0][4], BASE['secret_ref'])
        self.assertEqual(sum(1 for v in tx.params[0] if v == BASE['secret_ref']), 1)
        for sql in (registry.REGISTER_SQL, registry.EXISTING_SQL, registry.ACTIVE_SQL):
            for word in ('resolved', 'secret_value', 'api_key', 'password', 'token'):
                self.assertNotIn(word, sql)
        self.assertEqual(registry.COLUMNS, ('deployment_id', 'config_digest', 'fingerprint', 'schema_version', 'secret_ref',
                                            'egress_policy', 'activation', 'config'))
        for ref in (registry.get(tx, DEPLOYMENT, digest), active):
            self.assertEqual({f for f in ref.__dataclass_fields__}, {'deployment_id', 'config_digest', 'fingerprint', 'secret_ref',
                                                                      'egress_policy', 'activation', 'created'})

    def test_fingerprint_is_provider_config_fingerprint(self):  # selection test 4 (M4)
        for config in (BASE, {**BASE, 'model_id': 'other-model', 'metric': 'dot'}, {**BASE, 'secret_ref': 'secret-ref:fixture/key-b'}):
            tx = FakeTx()
            ref = registry.register(tx, DEPLOYMENT, config)
            independent = provider_config.fingerprint(config)
            self.assertEqual(tx.params[0][2], independent); self.assertEqual(ref.fingerprint, independent)
            self.assertEqual(tx.params[0][1], hashlib.sha256(json.dumps(config, sort_keys=True, separators=(',', ':'),
                                                                        ensure_ascii=True).encode('ascii')).hexdigest())
        tree = ast.parse((PG_DIR / 'provider_registry.py').read_text(encoding='utf-8'))
        imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module == 'provider_config' for a in n.names}
        self.assertIn('fingerprint', imported)
        self.assertNotIn('IDENTITY', imported, 'a registry that reads IDENTITY is re-deriving the fingerprint')
        self.assertEqual(registry.fingerprint, provider_config.fingerprint, 'the registry binds the imported function itself')

    def test_secret_rotation_keeps_fingerprint_changes_digest(self):  # selection test 5 (F:77)
        base_digest = registry.config_digest(BASE); base_identity = registry.register(FakeTx(), DEPLOYMENT, BASE).fingerprint
        changed = dict(provider_id='other-fixture', adapter_version='2', endpoint_identity='https://other.invalid/', model_id='other-model',
                       model_revision='rev2', dimensions=9, metric='dot', tokenizer='other', tokenizer_version='2', normalization='l2',
                       input_template_version='2', secret_ref='secret-ref:fixture/key-b', max_input_tokens=2048, batch_size=16,
                       concurrency=4, timeout_ms=2000, retry_budget=2, egress_policy='explicit-approved', activation='disabled')
        self.assertEqual(set(changed) | {'schema_version'}, FIELDS)
        for key, value in changed.items():
            tx = FakeTx(); ref = registry.register(tx, DEPLOYMENT, {**BASE, key: value})
            self.assertNotEqual(ref.config_digest, base_digest, key)
            self.assertEqual(tx.params[0][1], ref.config_digest)
            if key in IDENTITY: self.assertNotEqual(ref.fingerprint, base_identity, key)
            else: self.assertEqual(ref.fingerprint, base_identity, key)
        self.assertEqual(registry.config_digest(dict(reversed(list(BASE.items())))), base_digest)

class DdlAndRegistryTests(unittest.TestCase):
    def test_configs_ddl_exact_column_set_no_secret_value(self):  # selection test 3 (M2)
        sql = (SQL_DIR / '0010_provider_configs.sql').read_text(encoding='utf-8')
        block = ddl_block(sql, 'rb_provider.configs')
        self.assertEqual(ddl_columns(block), ['deployment_id', 'config_digest', 'fingerprint', 'schema_version', 'secret_ref',
                                              'egress_policy', 'activation', 'config', 'created_at'])
        self.assertEqual(sql.count('CREATE TABLE'), 1)
        self.assertNotIn('bytea', sql); self.assertNotIn('secret_value text', sql)
        self.assertIn(' deployment_id uuid NOT NULL,', block)
        self.assertIn("config_digest text NOT NULL CHECK(config_digest ~ '^[0-9a-f]{64}$')", block)
        self.assertIn("fingerprint text NOT NULL CHECK(fingerprint ~ '^[0-9a-f]{64}$')", block)
        self.assertIn('schema_version integer NOT NULL CHECK(schema_version=1)', block)
        self.assertIn("secret_ref text NOT NULL CHECK(secret_ref ~ '^secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}$')", block)
        self.assertIn("egress_policy text NOT NULL CHECK(egress_policy IN ('disabled','explicit-approved'))", block)
        self.assertIn("activation text NOT NULL CHECK(activation IN ('disabled','fixture'))", block)
        self.assertIn(' config jsonb NOT NULL,', block)
        self.assertIn('created_at timestamptz NOT NULL DEFAULT clock_timestamp()', block)
        self.assertIn('PRIMARY KEY(deployment_id,config_digest)', block)
        self.assertIn("CHECK(NOT (config ?| ARRAY['api_key','secret','secret_value','password','token','authorization','cookie']))", block)
        self.assertIn("CHECK(config->>'secret_ref' = secret_ref)", block)
        self.assertIn('CREATE INDEX configs_by_fingerprint ON rb_provider.configs(deployment_id,fingerprint);', sql)
        self.assertNotIn('UNIQUE', block, 'fingerprint is the F:77 reuse key and must not be unique')
        self.assertNotIn('now()', sql); self.assertNotIn('CURRENT_TIMESTAMP', sql)
        self.assertEqual(sorted(re.findall(r"~ '\^([^']*)\$'", block)), sorted(['[0-9a-f]{64}', '[0-9a-f]{64}',
                                                                              'secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}']))

    def test_registry_round_trip_and_wholesale_json_equality(self):  # selection test 10
        m = registered_migration(10)
        self.assertEqual(m.version, 10); self.assertEqual(REGISTRY[10][0], '0010_provider_configs.sql')
        self.assertEqual(hashlib.sha256(m.sql).hexdigest(), m.sha256); self.assertEqual(m.sha256, REGISTRY[10][1])
        loaded = json.loads((SQL_DIR / 'registry.json').read_text(encoding='utf-8'))
        self.assertEqual({int(k): (v['file'], v['sha256']) for k, v in loaded.items()}, dict(REGISTRY))
        self.assertEqual(sorted(REGISTRY), list(range(1, 41)))  # 0014-0020 registered (erasure, rollback verifier, bound vector search, notes, chunk keyword rows, governor state, note neighbourhood), 0021 proposal byte length (E813), 0022 documents (E817), 0023 documents ingest door (P-2597), 0025-0026 group/public compartments, 0030 provider kinds & digestion settings (ATT-B5), 0039 notes connectivity list (Task 72ed3810), 0040 vector search HNSW stability (Task c9145d64)
        for version, (name, expected) in REGISTRY.items():
            self.assertEqual(hashlib.sha256((SQL_DIR / name).read_bytes()).hexdigest(), expected, name)
        flipped = bytearray(m.sql); flipped[0] ^= 0x01
        class Res:
            def joinpath(self, *parts): return self
            def read_bytes(self): return bytes(flipped)
        with patch.object(migrations, 'files', lambda package: Res()):
            with self.assertRaisesRegex(ValueError, '^migration integrity failure$'): registered_migration(10)
        with self.assertRaises(ValueError): registered_migration(41)

    def test_no_grant_in_0010(self):  # selection test 12 (contract :48)
        sql = (SQL_DIR / '0010_provider_configs.sql').read_text(encoding='utf-8')
        self.assertNotIn('GRANT', sql)
        statements = [line for line in sql.splitlines() if line and not line.startswith(('-', ' ', ')'))]
        verbs = {' '.join(line.split()[:2]) for line in statements}
        self.assertEqual(verbs, {'CREATE SCHEMA', 'CREATE TABLE', 'CREATE INDEX', 'REVOKE ALL'})
        for line in statements:
            if line.startswith('REVOKE'): self.assertRegex(line, r'^REVOKE ALL ON (SCHEMA )?rb_provider(\.\w+)? FROM PUBLIC;$')
        self.assertNotIn('ALTER TABLE', sql); self.assertNotIn('CREATE EXTENSION', sql); self.assertNotIn('DROP', sql)
        for older in ('rb_authority.', 'rb_access.', 'rb_publication.', 'rb_lexical.', 'rb_content.', 'rb_jobs.'):
            self.assertNotIn(older, sql)

class IsolationTests(unittest.TestCase):
    def test_adapter_carries_no_connection_lifecycle_or_io_names(self):  # selection test 11 (M8, D2)
        forbidden = {'connect', 'commit', 'rollback', 'close', 'open', 'requests', 'urllib', 'socket', 'http', 'subprocess',
                     'datetime', 'time', 'now', 'Random', 'SystemRandom', 'urandom', 'os', 'sys', 'psycopg', 'asyncpg', 'getrandbits'}
        for path, imports, froms in ((PG_DIR / 'provider_registry.py', {'hashlib', 'json', 'uuid'}, {(2, 'provider_config'), (1, 'protocols')}),
                                     (FOUNDATION_DIR / 'egress.py', set(), {(1, 'postgres.protocols'), (1, 'provider_config'), (1, 'vector_codec')})):
            tree = ast.parse(path.read_text(encoding='utf-8'))
            names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
            self.assertEqual(names & forbidden, set(), path.name)
            self.assertEqual({a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}, imports, path.name)
            self.assertEqual({(n.level, n.module) for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}, froms, path.name)
        tx = FakeTx(active=[stored_row(DEPLOYMENT, BASE)])
        registry.register(tx, DEPLOYMENT, BASE); tx.existing = stored_row(DEPLOYMENT, BASE)
        registry.register(tx, DEPLOYMENT, BASE); registry.get(tx, DEPLOYMENT, registry.config_digest(BASE))
        registry.active_for_fingerprint(tx, DEPLOYMENT, tx.params[0][2], 5)
        self.assertEqual(tx.lifecycle(), [], 'the caller owns commit/rollback/close (D2)')
        self.assertEqual(tx.params[-1][2], 5); self.assertIn(' LIMIT %s', registry.ACTIVE_SQL)
        self.assertIn("activation<>'disabled'", registry.ACTIVE_SQL)

if __name__ == '__main__': unittest.main()
