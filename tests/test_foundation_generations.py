"""Deterministic in-process tests for rb_model generations, the generation pointer, rollback preparation and migration 0011.

No live PostgreSQL, no driver, no network, no provider: a fake transaction records ('execute', sql)
events and answers from a small in-memory model. Statement shape, refusal ordering and the
source-level one-way property are proven here; nothing about PostgreSQL's execution of 0011 (its
CHECKs, foreign keys or the four triggers) is (see docs/foundation-generations.md).
"""
import ast, hashlib, inspect, json, re, unittest, subprocess, sys, os
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch
from relaybrain.foundation.postgres import generations, migrations, provider_registry
from relaybrain.foundation.postgres.migrations import REGISTRY, registered_migration
from relaybrain.foundation.postgres.protocols import (GenerationConflict, GenerationHead, GenerationRef, GenerationStatusRefused,
                                                      IncompatibleGeneration, ReconciliationUnverified, RollbackPreparation,
                                                      RollbackRefused)

DEPLOYMENT = '00000000-0000-4000-8000-000000000001'
GEN1 = '11111111-1111-4111-8111-111111111111'
GEN2 = '22222222-2222-4222-8222-222222222222'
GEN3 = '33333333-3333-4333-8333-333333333333'
GEN4 = '44444444-4444-4444-8444-444444444444'
CONFIG = 'c' * 64
FP_A = 'a' * 64   # the fingerprint the persisted configuration row carries; deliberately not derived from provider_config
FP_B = 'b' * 64   # what a caller might claim instead
SQL_DIR = Path(str(files('relaybrain.foundation.postgres').joinpath('sql')))
PG_DIR = Path(str(files('relaybrain.foundation.postgres')))
SQL_TEXT = (SQL_DIR / '0011_generations.sql').read_text(encoding='utf-8')
SQL_CODE = '\n'.join(line for line in SQL_TEXT.splitlines() if not line.startswith('--'))  # statements only; comments may cite anything
STATUS_LIST = ['building', 'validating', 'ready', 'active', 'retired', 'failed']

def spec(**over):
    base = dict(id=GEN1, parser_spec='markdown-v1', chunker_spec='paragraph-v1', provider_config_id=CONFIG,
                embedding_fingerprint=FP_A, dimensions=8, metric='cosine')
    return {**base, **over}

def config_row(fingerprint=FP_A, dimensions=8, metric='cosine'):
    return {'deployment_id': DEPLOYMENT, 'config_digest': CONFIG, 'fingerprint': fingerprint, 'secret_ref': 'secret-ref:fixture/key-a',
            'egress_policy': 'disabled', 'activation': 'fixture', 'config': {'dimensions': dimensions, 'metric': metric}}

def gen_row(gid, status, age=0.0, dimensions=8, metric='cosine', fingerprint=FP_A):
    return {'deployment_id': DEPLOYMENT, 'id': gid, 'parser_spec': 'markdown-v1', 'chunker_spec': 'paragraph-v1',
            'provider_config_id': CONFIG, 'embedding_fingerprint': fingerprint, 'dimensions': dimensions, 'metric': metric,
            'status': status, 'age_seconds': age}

class FakeCursor:
    def __init__(self, rows): self.rows = list(rows)
    def fetchone(self): return self.rows.pop(0) if self.rows else None

class FakeTx:
    """Records statements and parameters; models one deployment's configuration, generations, head and preparations."""
    fresh = True; isolation_level = 'read committed'
    def __init__(self, config=None, gens=(), head=None, preparations=()):
        self.events = []; self.params = []; self.config = config; self.vanish = False
        # The database verifier (0015): an exception class (it refuses), 'pass' (it marks the row reconciled) or
        # 'answer-only' (an answer without the persisted flag: a state 0015 cannot produce).
        self.verifier = None
        self.gens = {g['id']: dict(g) for g in gens}; self.head = dict(head) if head else None
        self.preparations = {p['id']: dict(p) for p in preparations}
    def execute(self, sql, params):
        self.events.append(('execute', sql)); self.params.append(tuple(params))
        g = generations
        if sql == provider_registry.EXISTING_SQL:
            return FakeCursor([dict(self.config)] if self.config is not None and params[1] == self.config['config_digest'] else [])
        if sql == g.CONFIG_SQL:
            return FakeCursor([dict(self.config['config'])] if self.config is not None and params[1] == self.config['config_digest'] else [])
        if sql == g.CREATE_SQL:
            if params[1] in self.gens or self.vanish: return FakeCursor([])
            self.gens[params[1]] = {**dict(zip(g.COLUMNS[:-1], params)), 'status': 'building', 'age_seconds': 0.0}
            return FakeCursor([{'id': params[1]}])
        if sql == g.GENERATION_SQL:
            row = self.gens.get(params[1]); return FakeCursor([dict(row)] if row is not None else [])
        if sql == g.ADVANCE_SQL:
            to_status, _, gid, from_status = params; row = self.gens.get(gid)
            if row is None or row['status'] != from_status: return FakeCursor([])
            row['status'] = to_status; return FakeCursor([{k: row[k] for k in g.COLUMNS}])
        if sql == g.HEAD_SQL:
            if self.head is None: return FakeCursor([])
            row = self.gens[self.head['generation_id']]
            return FakeCursor([{'generation_id': self.head['generation_id'], 'publication_epoch': self.head['publication_epoch'],
                                'status': row['status'], 'dimensions': row['dimensions'], 'metric': row['metric']}])
        if sql == g.HEAD_INSERT_SQL:
            if self.head is not None or self.vanish: return FakeCursor([])
            self.head = {'generation_id': params[1], 'publication_epoch': 1}; return FakeCursor([{'publication_epoch': 1}])
        if sql == g.HEAD_REPLACE_SQL:
            if self.head is None or self.vanish or self.head['publication_epoch'] != params[-1]: return FakeCursor([])
            self.head = {'generation_id': params[0], 'publication_epoch': self.head['publication_epoch'] + 1}
            return FakeCursor([{'publication_epoch': self.head['publication_epoch']}])
        if sql == g.PREPARE_SQL:
            if params[1] in self.preparations or self.vanish: return FakeCursor([])
            self.preparations[params[1]] = {'id': params[1], 'generation_id': params[2], 'from_generation_id': params[3],
                                            'expected_epoch': params[4], 'reconciled_through_publication_version': params[5],
                                            'reconciled': False}
            return FakeCursor([{'id': params[1]}])
        if sql == g.PREPARATION_SQL:
            row = self.preparations.get(params[1]); return FakeCursor([dict(row)] if row is not None else [])
        if sql == g.VERIFY_SQL:
            if self.verifier in (None, 'pass', 'answer-only'):
                if self.verifier is None:
                    raise AssertionError('the verifier was not modelled for this case')
                if self.verifier == 'pass':
                    self.preparations[params[1]]['reconciled'] = True
                return FakeCursor([{'verification': {'preparation': params[1]}}])
            raise self.verifier('rollback refused: modelled refusal')
        raise AssertionError('unexpected statement: ' + sql)
    def commit(self): self.events.append(('commit', None))
    def rollback(self): self.events.append(('rollback', None))
    def close(self): self.events.append(('close', None))
    def statements(self): return [e[1] for e in self.events if e[0] == 'execute']
    def lifecycle(self): return [e[0] for e in self.events if e[0] != 'execute']
    def updates(self): return [s for s in self.statements() if s.startswith('UPDATE')]

def ddl_block(sql, table):
    start = sql.index('CREATE TABLE ' + table + '(')
    return sql[start:sql.index('\n);', start)]

def ddl_columns(block):
    names = []
    for line in block.splitlines()[1:]:
        word = line.strip().split(' ')[0]
        if word and word not in ('CONSTRAINT', 'CHECK', 'PRIMARY', 'UNIQUE', 'FOREIGN'): names.append(word)
    return names

def function_body(sql, name):
    start = sql.index('CREATE FUNCTION rb_model.' + name + '()')
    return sql[start:sql.index('$f$;', start)]

def activated_pair():
    """gen1 retired (age 10 s), gen2 active and the head at epoch 2: the state after one activation and one replacement."""
    return FakeTx(config=config_row(), gens=[gen_row(GEN1, 'retired', age=10.0), gen_row(GEN2, 'active')],
                  head={'generation_id': GEN2, 'publication_epoch': 2})

class GenerationDdlTests(unittest.TestCase):
    def test_generation_ddl_exact_column_set(self):  # G1 (M1)
        block = ddl_block(SQL_TEXT, 'rb_model.processing_generations')
        self.assertEqual(ddl_columns(block), ['deployment_id', 'id', 'parser_spec', 'chunker_spec', 'provider_config_id',
                                              'embedding_fingerprint', 'dimensions', 'metric', 'status', 'created_at'])
        self.assertEqual(SQL_TEXT.count('CREATE TABLE'), 4)
        self.assertIn(' deployment_id uuid NOT NULL,', block); self.assertIn(' id uuid NOT NULL,', block)
        self.assertIn("provider_config_id text NOT NULL CHECK(provider_config_id ~ '^[0-9a-f]{64}$')", block)
        self.assertIn("embedding_fingerprint text NOT NULL CHECK(embedding_fingerprint ~ '^[0-9a-f]{64}$')", block)
        self.assertIn('dimensions integer NOT NULL CHECK(dimensions BETWEEN 1 AND 65536)', block)
        self.assertIn("metric text NOT NULL CHECK(metric IN ('cosine','dot','euclidean'))", block)
        self.assertIn("status text NOT NULL DEFAULT 'building' CHECK(status IN ('building','validating','ready','active','retired','failed'))", block)
        self.assertIn('created_at timestamptz NOT NULL DEFAULT clock_timestamp()', block)
        self.assertIn('PRIMARY KEY(deployment_id,id)', block)
        self.assertIn('FOREIGN KEY(deployment_id,provider_config_id) REFERENCES rb_provider.configs(deployment_id,config_digest)', block)
        self.assertNotIn('now()', SQL_TEXT); self.assertNotIn('CURRENT_TIMESTAMP', SQL_TEXT); self.assertNotIn('bytea', SQL_TEXT)
        for word in ('revision', 'chunks', 'projections', 'lexical_chunks'): self.assertNotIn(word, SQL_CODE)
        guard = function_body(SQL_TEXT, 'generation_guard')
        self.assertIn("IF TG_OP='DELETE' THEN RAISE EXCEPTION", guard)
        frozen = re.findall(r'ROW\(((?:NEW\.\w+,?)+)\)\s+IS DISTINCT FROM', guard)
        self.assertEqual(len(frozen), 1)
        self.assertEqual([c[4:] for c in frozen[0].split(',')], [c for c in ddl_columns(block) if c != 'status'],
                         'every column but status is frozen by the immutability trigger')
        self.assertIn('CREATE TRIGGER generation_immutable BEFORE UPDATE OR DELETE ON rb_model.processing_generations', SQL_TEXT)

    def test_pointer_is_one_active_generation_per_deployment(self):  # G7 (M7)
        block = ddl_block(SQL_TEXT, 'rb_model.generation_heads')
        self.assertEqual(ddl_columns(block), ['deployment_id', 'generation_id', 'publication_epoch'])
        self.assertEqual(re.findall(r'PRIMARY KEY\(([^)]*)\)', block), [], 'no composite key: the pointer is one row per deployment')
        self.assertEqual(block.count('PRIMARY KEY'), 1)
        self.assertIn(' deployment_id uuid PRIMARY KEY,', block)
        self.assertIn(' generation_id uuid NOT NULL,', block)
        self.assertIn(' publication_epoch bigint NOT NULL CHECK(publication_epoch>0)', block)
        self.assertIn('FOREIGN KEY(deployment_id,generation_id) REFERENCES rb_model.processing_generations(deployment_id,id)', block)
        self.assertNotIn('UNIQUE', block)
        self.assertEqual(generations.HEAD_REPLACE_SQL.count('UPDATE'), 1)
        self.assertIn('SET generation_id=%s, publication_epoch=publication_epoch+1', generations.HEAD_REPLACE_SQL)

    def test_registry_round_trip_and_wholesale_json_equality(self):  # G9
        m = registered_migration(11)
        self.assertEqual(m.version, 11); self.assertEqual(REGISTRY[11][0], '0011_generations.sql')
        self.assertEqual(hashlib.sha256(m.sql).hexdigest(), m.sha256); self.assertEqual(m.sha256, REGISTRY[11][1])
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
            with self.assertRaisesRegex(ValueError, '^migration integrity failure$'): registered_migration(11)
        with self.assertRaises(ValueError): registered_migration(41)

    def test_no_grant_in_0011(self):  # G10 (contract :48)
        self.assertNotIn('GRANT', SQL_TEXT)
        without_bodies = re.sub(r'\nLANGUAGE plpgsql SET search_path=pg_catalog AS \$f\$.*?\$f\$;', ';', SQL_TEXT, flags=re.S)
        self.assertEqual(without_bodies.count('$f$'), 0, 'every function body is delimited exactly as 0003 does it')
        statements = [line for line in without_bodies.splitlines() if line and not line.startswith(('-', ' ', ')'))]
        verbs = {' '.join(line.split()[:2]) for line in statements}
        self.assertEqual(verbs, {'CREATE SCHEMA', 'CREATE TABLE', 'CREATE FUNCTION', 'CREATE TRIGGER', 'REVOKE ALL'})
        for line in statements:
            if line.startswith('REVOKE'):
                self.assertRegex(line, r'^REVOKE ALL ON (SCHEMA rb_model|ALL TABLES IN SCHEMA rb_model|rb_model\.\w+) FROM PUBLIC;$')
        self.assertEqual(sum(1 for line in statements if line.startswith('REVOKE ALL ON rb_model.')), 4)
        self.assertNotIn('ALTER TABLE', SQL_TEXT); self.assertNotIn('CREATE EXTENSION', SQL_TEXT); self.assertNotIn('DROP', SQL_TEXT)
        self.assertNotIn('SECURITY DEFINER', SQL_TEXT)
        self.assertEqual(SQL_TEXT.count('CREATE FUNCTION'), 4); self.assertEqual(SQL_TEXT.count('SET search_path=pg_catalog'), 4)
        self.assertEqual(SQL_CODE.count('rb_provider.'), 1); self.assertEqual(SQL_CODE.count('rb_content.'), 1)
        for older in ('rb_authority.', 'rb_access.', 'rb_publication.', 'rb_lexical.', 'rb_jobs.'):
            self.assertNotIn(older, SQL_CODE)

class CreateTests(unittest.TestCase):
    def test_fingerprint_comes_from_the_persisted_config(self):  # G2 (M2)
        claims_b = FakeTx(config=config_row(fingerprint=FP_A))
        with self.assertRaises(IncompatibleGeneration): generations.create(claims_b, DEPLOYMENT, spec(embedding_fingerprint=FP_B))
        self.assertEqual(claims_b.statements(), [provider_registry.EXISTING_SQL], 'refused after the persisted read, before any write')
        self.assertEqual(claims_b.gens, {})
        tx = FakeTx(config=config_row(fingerprint=FP_A))
        ref = generations.create(tx, DEPLOYMENT, spec(embedding_fingerprint=FP_A))
        self.assertEqual(tx.statements(), [provider_registry.EXISTING_SQL, generations.CONFIG_SQL, generations.CREATE_SQL])
        insert = tx.params[2]
        self.assertEqual(insert, (DEPLOYMENT, GEN1, 'markdown-v1', 'paragraph-v1', CONFIG, FP_A, 8, 'cosine'))
        self.assertEqual(insert[5], tx.config['fingerprint'], 'the bound value is the seeded row\'s, not a derivation')
        self.assertEqual(ref, GenerationRef(DEPLOYMENT, GEN1, CONFIG, FP_A, 8, 'cosine', 'building', True))
        self.assertEqual(generations.CREATE_SQL.count('%s'), 8); self.assertIn('ON CONFLICT (deployment_id, id) DO NOTHING', generations.CREATE_SQL)
        for bad in (dict(dimensions=9), dict(metric='dot')):
            other = FakeTx(config=config_row())
            with self.subTest(bad=bad), self.assertRaises(IncompatibleGeneration): generations.create(other, DEPLOYMENT, spec(**bad))
            self.assertEqual(other.statements(), [provider_registry.EXISTING_SQL, generations.CONFIG_SQL]); self.assertEqual(other.gens, {})
        missing = FakeTx(config=None)
        with self.assertRaises(LookupError): generations.create(missing, DEPLOYMENT, spec())
        self.assertEqual(missing.statements(), [provider_registry.EXISTING_SQL])
        self.assertIs(generations.provider_registry, provider_registry)
        tree = ast.parse((PG_DIR / 'generations.py').read_text(encoding='utf-8'))
        self.assertIn('provider_registry', {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.level == 1 for a in n.names})
        self.assertEqual({n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
                          and n.value.id == 'provider_registry'}, {'get'})
        same = FakeTx(config=config_row(), gens=[gen_row(GEN1, 'validating')])
        self.assertEqual(generations.create(same, DEPLOYMENT, spec()), GenerationRef(DEPLOYMENT, GEN1, CONFIG, FP_A, 8, 'cosine', 'validating', False))
        self.assertEqual(same.statements()[-2:], [generations.CREATE_SQL, generations.GENERATION_SQL])
        for column, value in (('parser_spec', 'html-v1'), ('chunker_spec', 'sentence-v1'), ('embedding_fingerprint', FP_B), ('dimensions', 9), ('metric', 'dot')):
            differing = FakeTx(config=config_row(), gens=[{**gen_row(GEN1, 'building'), column: value}])
            with self.subTest(column=column), self.assertRaises(GenerationConflict): generations.create(differing, DEPLOYMENT, spec())
            self.assertEqual(differing.updates(), []); self.assertEqual(differing.gens[GEN1][column], value)
        gone = FakeTx(config=config_row()); gone.vanish = True
        with self.assertRaises(GenerationConflict): generations.create(gone, DEPLOYMENT, spec())
        for bad_spec in (spec(status='ready'), {k: v for k, v in spec().items() if k != 'metric'}, spec(id='not-a-uuid'), spec(dimensions=0),
                         spec(dimensions=True), spec(metric='l2'), spec(parser_spec=''), spec(parser_spec='x' * 257), spec(provider_config_id='G' * 64), 'text', None):
            empty = FakeTx(config=config_row())
            with self.subTest(bad_spec=bad_spec), self.assertRaises(ValueError): generations.create(empty, DEPLOYMENT, bad_spec)
            self.assertEqual(empty.events, [])

class StatusAndPointerTests(unittest.TestCase):
    def test_status_edges_allowlist_is_exhaustive_and_matches_the_ddl(self):  # G3 (M3)
        body = function_body(SQL_TEXT, 'status_edge_guard')
        ddl_edges = set(re.findall(r"\('(\w+)','(\w+)'\)", body))
        self.assertEqual(len(ddl_edges), 10); self.assertEqual(ddl_edges, set(generations.STATUS_EDGES))
        self.assertIn("IF NEW.status<>OLD.status AND (OLD.status,NEW.status) NOT IN (", body)
        self.assertIn('CREATE TRIGGER generation_status_edge BEFORE UPDATE ON rb_model.processing_generations', SQL_TEXT)
        self.assertEqual(set(STATUS_LIST), set(generations.STATUSES))
        self.assertTrue(generations.POINTER_EDGES < generations.STATUS_EDGES)
        for a in STATUS_LIST + ['unknown']:
            for b in STATUS_LIST + ['unknown']:
                if (a, b) in generations.STATUS_EDGES - generations.POINTER_EDGES: continue
                tx = FakeTx(gens=[gen_row(GEN1, a if a in STATUS_LIST else 'building')])
                with self.subTest(edge=(a, b)), self.assertRaises(GenerationStatusRefused): generations.advance(tx, DEPLOYMENT, GEN1, a, b)
                self.assertEqual(tx.events, [], 'refused before any statement')
        self.assertIn(' WHERE deployment_id=%s AND id=%s AND status=%s', generations.ADVANCE_SQL)
        for a, b in sorted(generations.STATUS_EDGES - generations.POINTER_EDGES):
            tx = FakeTx(gens=[gen_row(GEN1, a)])
            ref = generations.advance(tx, DEPLOYMENT, GEN1, a, b)
            self.assertEqual(tx.statements(), [generations.ADVANCE_SQL]); self.assertEqual(tx.params, [(b, DEPLOYMENT, GEN1, a)])
            self.assertEqual(ref.status, b); self.assertEqual(tx.gens[GEN1]['status'], b)
        stale = FakeTx(gens=[gen_row(GEN1, 'ready')])
        with self.assertRaises(GenerationConflict): generations.advance(stale, DEPLOYMENT, GEN1, 'building', 'validating')
        self.assertEqual(stale.gens[GEN1]['status'], 'ready')

    def test_activation_requires_ready_and_epoch_cas(self):  # G4 (M4)
        for status in ('building', 'validating', 'active', 'retired', 'failed'):
            tx = FakeTx(gens=[gen_row(GEN1, status)])
            with self.subTest(status=status), self.assertRaises(GenerationStatusRefused): generations.activate(tx, DEPLOYMENT, GEN1, 0)
            self.assertEqual(tx.statements(), [generations.GENERATION_SQL]); self.assertEqual(tx.updates(), []); self.assertIsNone(tx.head)
        tx = FakeTx(gens=[gen_row(GEN1, 'ready'), gen_row(GEN2, 'ready'), gen_row(GEN3, 'ready')])
        self.assertEqual(generations.activate(tx, DEPLOYMENT, GEN1, 0), GenerationHead(DEPLOYMENT, GEN1, 1))
        self.assertEqual(tx.statements(), [generations.GENERATION_SQL, generations.HEAD_INSERT_SQL, generations.ADVANCE_SQL])
        self.assertIn('ON CONFLICT (deployment_id) DO NOTHING', generations.HEAD_INSERT_SQL)
        self.assertEqual(tx.gens[GEN1]['status'], 'active'); self.assertEqual(tx.head, {'generation_id': GEN1, 'publication_epoch': 1})
        with self.assertRaises(GenerationConflict): generations.activate(tx, DEPLOYMENT, GEN2, 0)
        self.assertEqual(tx.head, {'generation_id': GEN1, 'publication_epoch': 1}); self.assertEqual(tx.gens[GEN2]['status'], 'ready')
        before = len(tx.events)
        self.assertEqual(generations.activate(tx, DEPLOYMENT, GEN2, 1), GenerationHead(DEPLOYMENT, GEN2, 2))
        self.assertEqual(tx.statements()[before:], [generations.GENERATION_SQL, generations.HEAD_SQL, generations.HEAD_REPLACE_SQL,
                                                    generations.ADVANCE_SQL, generations.ADVANCE_SQL])
        self.assertIn(' WHERE deployment_id=%s AND publication_epoch=%s', generations.HEAD_REPLACE_SQL)
        self.assertEqual(generations.HEAD_REPLACE_SQL.count('%s'), 3)
        self.assertEqual(tx.params[before + 2], (GEN2, DEPLOYMENT, 1))
        self.assertEqual(tx.params[before + 3], ('active', DEPLOYMENT, GEN2, 'ready')); self.assertEqual(tx.params[before + 4], ('retired', DEPLOYMENT, GEN1, 'active'))
        self.assertEqual(tx.head, {'generation_id': GEN2, 'publication_epoch': 2})
        self.assertEqual((tx.gens[GEN1]['status'], tx.gens[GEN2]['status']), ('retired', 'active'))
        before = len(tx.events)
        with self.assertRaises(GenerationConflict): generations.activate(tx, DEPLOYMENT, GEN3, 1)
        self.assertEqual(tx.statements()[before:], [generations.GENERATION_SQL, generations.HEAD_SQL, generations.HEAD_REPLACE_SQL],
                         'a stale epoch matches zero rows and nothing else is written')
        self.assertEqual(tx.head, {'generation_id': GEN2, 'publication_epoch': 2}); self.assertEqual(tx.gens[GEN3]['status'], 'ready')
        gone = FakeTx(gens=[gen_row(GEN1, 'active'), gen_row(GEN3, 'ready')], head={'generation_id': GEN1, 'publication_epoch': 1}); gone.vanish = True
        with self.assertRaises(GenerationConflict): generations.activate(gone, DEPLOYMENT, GEN3, 1)
        self.assertEqual(gone.updates(), [generations.HEAD_REPLACE_SQL]); self.assertEqual(gone.gens[GEN3]['status'], 'ready')
        for epoch in (-1, '1', True, None, 2 ** 63):
            tx = FakeTx(gens=[gen_row(GEN1, 'ready')])
            with self.subTest(epoch=epoch), self.assertRaises(ValueError): generations.activate(tx, DEPLOYMENT, GEN1, epoch)
            self.assertEqual(tx.events, [])
        self.assertEqual(generations.head(gone, DEPLOYMENT), GenerationHead(DEPLOYMENT, GEN1, 1))
        with self.assertRaises(LookupError): generations.head(FakeTx(), DEPLOYMENT)

class RollbackTests(unittest.TestCase):
    def test_rollback_refuses_unretained_incompatible_or_out_of_window(self):  # G5 (M5)
        cases = {
            'failed target': (FakeTx(config=config_row(), gens=[gen_row(GEN1, 'failed', age=10.0), gen_row(GEN2, 'active')],
                                     head={'generation_id': GEN2, 'publication_epoch': 2}), GEN1, 2, 3600),
            'active target': (activated_pair(), GEN2, 2, 3600),
            'outside window': (activated_pair(), GEN1, 2, 5),
            'dimensions differ': (FakeTx(config=config_row(), gens=[gen_row(GEN3, 'retired', age=10.0, dimensions=9), gen_row(GEN2, 'active')],
                                         head={'generation_id': GEN2, 'publication_epoch': 2}), GEN3, 2, 3600),
            'metric differs': (FakeTx(config=config_row(), gens=[gen_row(GEN4, 'retired', age=10.0, metric='dot'), gen_row(GEN2, 'active')],
                                      head={'generation_id': GEN2, 'publication_epoch': 2}), GEN4, 2, 3600),
            'stale epoch': (activated_pair(), GEN1, 1, 3600),
            'no head': (FakeTx(config=config_row(), gens=[gen_row(GEN1, 'retired', age=10.0)]), GEN1, 1, 3600),
        }
        for name, (tx, target, epoch, window) in cases.items():
            head_before = dict(tx.head) if tx.head else None
            with self.subTest(case=name), self.assertRaises(RollbackRefused):
                generations.prepare_rollback(tx, DEPLOYMENT, target, epoch, 7, window)
            self.assertEqual(tx.updates(), [], name); self.assertEqual(tx.preparations, {}, name)
            self.assertNotIn(generations.PREPARE_SQL, tx.statements(), name); self.assertEqual(tx.head, head_before, name)
        tx = activated_pair()
        prepared = generations.prepare_rollback(tx, DEPLOYMENT, GEN1, 2, 7, 3600)
        self.assertEqual(tx.statements(), [generations.GENERATION_SQL, generations.HEAD_SQL, generations.PREPARE_SQL])
        self.assertEqual(tx.updates(), [], 'preparation changes nothing: no UPDATE at all')
        self.assertEqual(tx.head, {'generation_id': GEN2, 'publication_epoch': 2})
        self.assertEqual((tx.gens[GEN1]['status'], tx.gens[GEN2]['status']), ('retired', 'active'))
        self.assertEqual(prepared, RollbackPreparation(DEPLOYMENT, prepared.id, GEN1, GEN2, 2, 7, False))
        self.assertEqual(tx.params[-1], (DEPLOYMENT, prepared.id, GEN1, GEN2, 2, 7))
        self.assertIn('ON CONFLICT (deployment_id, id) DO NOTHING', generations.PREPARE_SQL)
        self.assertIsNone(re.search(r'\breconciled\b', generations.PREPARE_SQL), 'the verification flag is never bound; the database default is false')
        again = generations.prepare_rollback(tx, DEPLOYMENT, GEN1, 2, 7, 3600)
        self.assertEqual(again, prepared); self.assertEqual(tx.statements()[-2:], [generations.PREPARE_SQL, generations.PREPARATION_SQL])
        self.assertNotEqual(generations.prepare_rollback(tx, DEPLOYMENT, GEN1, 2, 8, 3600).id, prepared.id)
        for bad in (dict(expected_epoch=0), dict(reconciled_through_publication_version=-1), dict(reconciled_through_publication_version='7'),
                    dict(reconciled_through_publication_version=True), dict(retention_window=0), dict(retention_window='3600'), dict(retention_window=float('inf'))):
            args = {**dict(expected_epoch=2, reconciled_through_publication_version=7, retention_window=3600), **bad}
            empty = activated_pair()
            with self.subTest(bad=bad), self.assertRaises(ValueError): generations.prepare_rollback(empty, DEPLOYMENT, GEN1, **args)
            self.assertEqual(empty.events, [])

    def test_rollback_activation_runs_the_database_verifier_and_refuses_without_it(self):  # G12 (M11; 0015 ships the verifier)
        class Refused(Exception):
            pass
        # The verifier refuses: nothing is written whatever the stored flag says, and the pointer stays.
        for flag in (False, None, 0, 1, 'true', 't', True):
            tx = activated_pair(); tx.verifier = Refused
            tx.preparations[GEN3] = {'id': GEN3, 'generation_id': GEN1, 'from_generation_id': GEN2, 'expected_epoch': 2,
                                     'reconciled_through_publication_version': 7, 'reconciled': flag}
            with self.subTest(flag=flag), self.assertRaises(Refused): generations.activate_rollback(tx, DEPLOYMENT, GEN3, 2)
            self.assertEqual(tx.statements(), [generations.PREPARATION_SQL, generations.VERIFY_SQL],
                             'the verifier runs after the preparation read and before any UPDATE')
            self.assertEqual(tx.updates(), []); self.assertEqual(tx.head, {'generation_id': GEN2, 'publication_epoch': 2})
            self.assertEqual((tx.gens[GEN1]['status'], tx.gens[GEN2]['status']), ('retired', 'active'))
        # An answer without the persisted flag (a state 0015 cannot produce) is still refused before any UPDATE.
        tx = activated_pair(); tx.verifier = 'answer-only'; prepared = generations.prepare_rollback(tx, DEPLOYMENT, GEN1, 2, 7, 3600)
        with self.assertRaises(ReconciliationUnverified): generations.activate_rollback(tx, DEPLOYMENT, prepared.id, 2)
        self.assertEqual(tx.updates(), []); self.assertEqual(tx.head, {'generation_id': GEN2, 'publication_epoch': 2})
        # A stale epoch is refused before the verifier runs; an unknown preparation too.
        tx = activated_pair(); tx.verifier = 'pass'; prepared = generations.prepare_rollback(tx, DEPLOYMENT, GEN1, 2, 7, 3600)
        with self.assertRaises(RollbackRefused): generations.activate_rollback(tx, DEPLOYMENT, prepared.id, 3)
        self.assertNotIn(generations.VERIFY_SQL, tx.statements()); self.assertEqual(tx.updates(), [])
        missing = activated_pair(); missing.verifier = 'pass'
        with self.assertRaises(LookupError): generations.activate_rollback(missing, DEPLOYMENT, GEN3, 2)
        self.assertEqual(missing.updates(), [])
        # 0011 is unchanged (its CHECK stands in its text); 0015 relaxes that CHECK by name and replaces it with guards.
        block = ddl_block(SQL_TEXT, 'rb_model.rollback_preparations')
        self.assertEqual(ddl_columns(block), ['deployment_id', 'id', 'generation_id', 'from_generation_id', 'expected_epoch',
                                              'reconciled_through_publication_version', 'reconciled', 'created_at'])
        self.assertIn(' reconciled boolean NOT NULL DEFAULT false,', block)
        self.assertIn('CONSTRAINT rollback_preparations_unverified_at_0011 CHECK(reconciled=false)', block)
        self.assertIn('CREATE TRIGGER preparation_immutable BEFORE UPDATE OR DELETE ON rb_model.rollback_preparations', SQL_TEXT)
        verifier = (SQL_DIR / '0015_rollback_verifier.sql').read_text(encoding='utf-8')
        self.assertIn('ALTER TABLE rb_model.rollback_preparations DROP CONSTRAINT rollback_preparations_unverified_at_0011;', verifier)
        self.assertEqual(generations.VERIFY_SQL, 'SELECT rb_model.verify_rollback(%s,%s) AS verification')
        for name, sql in vars(generations).items():
            if name.endswith('_SQL') and sql.startswith(('INSERT', 'UPDATE')):
                self.assertIsNone(re.search(r'\breconciled\b', sql), name + ' must never write the verification flag')
        # The verifier passes: one epoch CAS and the two status moves, after it.
        tx = activated_pair(); tx.verifier = 'pass'; prepared = generations.prepare_rollback(tx, DEPLOYMENT, GEN1, 2, 7, 3600)
        before = len(tx.statements())
        self.assertEqual(generations.activate_rollback(tx, DEPLOYMENT, prepared.id, 2), GenerationHead(DEPLOYMENT, GEN1, 3))
        self.assertEqual(tx.statements()[before:], [generations.PREPARATION_SQL, generations.VERIFY_SQL, generations.PREPARATION_SQL,
                                                    generations.GENERATION_SQL, generations.HEAD_REPLACE_SQL, generations.ADVANCE_SQL,
                                                    generations.ADVANCE_SQL])
        self.assertEqual(tx.updates(), [generations.HEAD_REPLACE_SQL, generations.ADVANCE_SQL, generations.ADVANCE_SQL])
        self.assertEqual((tx.gens[GEN1]['status'], tx.gens[GEN2]['status']), ('active', 'retired'))

    def test_rollback_is_one_way(self):  # G6 (M6; contract :57, Q2)
        source = (PG_DIR / 'generations.py').read_text(encoding='utf-8')
        for word in ('sqlite', 'restore', 'downgrade', 'reverse_export', 'roll_forward', 'export', 'import_from', 'snapshot'):
            self.assertNotIn(word, source.lower(), word)
        public = {name for name, value in vars(generations).items() if inspect.isfunction(value) and not name.startswith('_')}
        self.assertEqual(public, {'create', 'advance', 'activate', 'prepare_rollback', 'activate_rollback', 'head'})
        for function, expected in ((generations.prepare_rollback, ['tx', 'deployment_id', 'generation_id', 'expected_epoch',
                                                                    'reconciled_through_publication_version', 'retention_window']),
                                   (generations.activate_rollback, ['tx', 'deployment_id', 'preparation_id', 'expected_epoch']),
                                   (generations.activate, ['tx', 'deployment_id', 'generation_id', 'expected_epoch'])):
            params = inspect.signature(function).parameters
            self.assertEqual(list(params), expected, function.__name__)
            for p in params.values():
                self.assertIs(p.default, inspect.Parameter.empty, function.__name__ + ' gives ' + p.name + ' a default')
                self.assertEqual(p.kind, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        for name in public:
            for p in inspect.signature(getattr(generations, name)).parameters:
                for fragment in ('path', 'store', 'export', 'file', 'url', 'source', 'target_db', 'sqlite'):
                    self.assertNotIn(fragment, p, name + '.' + p)
        writes = [sql for name, sql in vars(generations).items() if name.endswith('_SQL') and sql.startswith(('INSERT', 'UPDATE'))]
        self.assertEqual(len(writes), 5)
        for sql in writes:
            self.assertTrue(sql.startswith(('INSERT INTO rb_model.', 'UPDATE rb_model.')), sql)
            self.assertNotIn('DELETE', sql); self.assertNotIn('DO UPDATE', sql)

class IsolationTests(unittest.TestCase):
    def test_adapters_carry_no_connection_lifecycle_or_io_names(self):  # G8 (D2)
        forbidden_names = {'open', 'connect', 'socket', 'urllib', 'requests', 'http', 'subprocess', 'datetime', 'time', 'os', 'sys',
                           'psycopg', 'asyncpg', 'random', 'Random', 'SystemRandom', 'getrandbits', 'uuid4', 'uuid1', 'now', 'input', 'print'}
        forbidden_attrs = {'commit', 'rollback', 'close', 'connect', 'cursor', 'now', 'today', 'utcnow', 'urandom', 'uuid4', 'uuid1',
                           'popen', 'system', 'sleep', 'read', 'write'}
        for path, imports, froms in ((PG_DIR / 'generations.py', {'uuid'}, {(1, None), (1, 'protocols')}),
                                     (PG_DIR / 'vector_artifacts.py', {'uuid'}, {(2, 'vector_codec'), (1, 'protocols')})):
            tree = ast.parse(path.read_text(encoding='utf-8'))
            names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
            self.assertEqual(names & forbidden_names, set(), path.name); self.assertEqual(attrs & forbidden_attrs, set(), path.name)
            self.assertEqual({a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}, imports, path.name)
            self.assertEqual({(n.level, n.module) for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}, froms, path.name)
            self.assertEqual({c.func.id for c in ast.walk(tree) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)} & {'open', 'exec', 'eval', 'compile', '__import__'}, set())
        tx = FakeTx(config=config_row(), gens=[gen_row(GEN2, 'ready')])
        generations.create(tx, DEPLOYMENT, spec())
        for a, b in (('building', 'validating'), ('validating', 'ready')): generations.advance(tx, DEPLOYMENT, GEN1, a, b)
        generations.activate(tx, DEPLOYMENT, GEN1, 0); generations.activate(tx, DEPLOYMENT, GEN2, 1); generations.head(tx, DEPLOYMENT)
        tx.gens[GEN1]['age_seconds'] = 1.0
        prepared = generations.prepare_rollback(tx, DEPLOYMENT, GEN1, 2, 0, 60)
        tx.verifier = 'answer-only'
        try: generations.activate_rollback(tx, DEPLOYMENT, prepared.id, 2)
        except ReconciliationUnverified: pass  # the refusal itself is G12's assertion; this test measures only the lifecycle
        self.assertEqual(tx.lifecycle(), [], 'the caller owns commit/rollback/close (D2)')
        for value in (v for params in tx.params for v in params):
            self.assertIn(type(value), (str, int, float), repr(value))

    def test_imports_are_inert(self):  # G11
        code = """import sys,socket,subprocess
from unittest.mock import patch
with patch.object(socket,'socket',side_effect=RuntimeError('network')),patch.object(socket,'getaddrinfo',side_effect=RuntimeError('dns')),patch.object(subprocess,'Popen',side_effect=RuntimeError('process')):
 import relaybrain.foundation.postgres.generations as g, relaybrain.foundation.postgres.vector_artifacts as v
 allowed={'relaybrain','relaybrain.foundation','relaybrain.foundation.postgres','relaybrain.foundation.postgres.generations',
  'relaybrain.foundation.postgres.vector_artifacts','relaybrain.foundation.postgres.protocols','relaybrain.foundation.postgres.provider_registry',
  'relaybrain.foundation.provider_config','relaybrain.foundation.vector_codec'}
 actual={n for n in sys.modules if n=='relaybrain' or n.startswith('relaybrain.')}
 if actual!=allowed:raise RuntimeError('unexpected relaybrain modules: '+repr(sorted(actual^allowed)))
 if any(n.startswith(('psycopg','asyncpg','requests','urllib3','httpx','aiohttp')) for n in sys.modules):raise RuntimeError('driver or client imported')
 for m in (g,v):
  for n in ('socket','subprocess','urllib','requests','http','os','time','datetime','random'):
   if n in vars(m):raise RuntimeError(m.__name__+' exposes '+n)
"""
        r = subprocess.run([sys.executable, '-c', code], stdin=subprocess.DEVNULL, timeout=300, capture_output=True, text=True, env=os.environ.copy())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

if __name__ == '__main__': unittest.main()
