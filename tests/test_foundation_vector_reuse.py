"""Deterministic in-process tests for rb_model.vector_artifacts and vector_artifacts.py (drill F11, F:37, F:75, F:77, F:112).

No live PostgreSQL, no driver, no network, no provider (real or local): a fake transaction records
('execute', sql) events and answers from an in-memory row set, filtering the reuse SELECT by the
columns its WHERE clause names so a weakened predicate is answered honestly. Statement shape,
exact-tuple reuse and the source-level absence of any provider path are proven here; nothing about
PostgreSQL's execution of 0011 is (see docs/foundation-generations.md).
"""
import ast, hashlib, importlib, re, struct, sys, unittest
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch
from relaybrain.foundation import vector_codec
from relaybrain.foundation.provider_config import Invalid
from relaybrain.foundation.postgres import vector_artifacts as artifacts
from relaybrain.foundation.postgres.protocols import IncompatibleGeneration, VectorArtifactConflict, VectorArtifactRef

DEPLOYMENT = '00000000-0000-4000-8000-000000000001'
OTHER_DEPLOYMENT = '00000000-0000-4000-8000-000000000002'
FP_A = 'a' * 64
FP_B = 'b' * 64
HASH_1 = hashlib.sha256(b'normalized input one').hexdigest()
HASH_2 = hashlib.sha256(b'normalized input two').hexdigest()
VECTOR = [0.5, -0.25, 1.0, 0.0, 2.0, -3.5, 0.125, 8.0]
OTHER_VECTOR = [0.5, -0.25, 1.0, 0.0, 2.0, -3.5, 0.125, 9.0]
SQL_DIR = Path(str(files('relaybrain.foundation.postgres').joinpath('sql')))
PG_DIR = Path(str(files('relaybrain.foundation.postgres')))
SQL_TEXT = (SQL_DIR / '0011_generations.sql').read_text(encoding='utf-8')

class FakeCursor:
    def __init__(self, rows): self.rows = list(rows)
    def fetchone(self): return self.rows.pop(0) if self.rows else None

class FakeTx:
    """Records statements and parameters; rows keyed by (deployment_id, embedding_fingerprint, input_hash)."""
    fresh = True; isolation_level = 'read committed'
    def __init__(self, rows=()):
        self.events = []; self.params = []; self.vanish = False
        self.rows = {(r['deployment_id'], r['embedding_fingerprint'], r['input_hash']): dict(r) for r in rows}
    def execute(self, sql, params):
        self.events.append(('execute', sql)); self.params.append(tuple(params))
        if sql == artifacts.RECORD_SQL:
            key = tuple(params[:3])
            if key in self.rows or self.vanish: return FakeCursor([])
            self.rows[key] = dict(zip(artifacts.COLUMNS, params)); return FakeCursor([{'vector_blob_hash': params[3]}])
        if sql == artifacts.EXISTING_SQL:
            row = self.rows.get(tuple(params[:3])); return FakeCursor([dict(row)] if row is not None else [])
        if sql == artifacts.REUSE_SQL:
            bound = re.findall(r'(\w+)=%s', sql[sql.index(' WHERE '):])
            matches = [dict(r) for r in self.rows.values() if all(r[c] == p for c, p in zip(bound, params))]
            return FakeCursor(matches[:1])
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

def seeded(vector=VECTOR, **over):
    row = {'deployment_id': DEPLOYMENT, 'embedding_fingerprint': FP_A, 'input_hash': HASH_1,
           'vector_blob_hash': vector_codec.vector_checksum(vector), 'dimensions': len(vector)}
    return {**row, **over}

class Poison:
    """Stands in for a provider or egress module: every attribute access raises and is counted."""
    def __init__(self): object.__setattr__(self, 'reads', 0)
    def __getattr__(self, name):
        object.__setattr__(self, 'reads', self.reads + 1)
        raise AssertionError('provider path touched: ' + name)

class ReuseTests(unittest.TestCase):
    def test_reuse_requires_the_exact_tuple(self):  # V1 (M8)
        tx = FakeTx(rows=[seeded()])
        hit = artifacts.reuse_candidate(tx, DEPLOYMENT, FP_A, HASH_1, 8)
        self.assertEqual(hit, VectorArtifactRef(DEPLOYMENT, FP_A, HASH_1, vector_codec.vector_checksum(VECTOR), 8, False))
        self.assertEqual(tx.statements(), [artifacts.REUSE_SQL]); self.assertEqual(tx.params, [(DEPLOYMENT, FP_A, HASH_1, 8)])
        for name, args in (('deployment', (OTHER_DEPLOYMENT, FP_A, HASH_1, 8)), ('fingerprint', (DEPLOYMENT, FP_B, HASH_1, 8)),
                           ('input_hash', (DEPLOYMENT, FP_A, HASH_2, 8)), ('dimensions', (DEPLOYMENT, FP_A, HASH_1, 9))):
            miss = FakeTx(rows=[seeded()])
            with self.subTest(differs=name): self.assertIsNone(artifacts.reuse_candidate(miss, *args))
            self.assertEqual(miss.statements(), [artifacts.REUSE_SQL])
        where = artifacts.REUSE_SQL[artifacts.REUSE_SQL.index(' WHERE '):]
        self.assertEqual(where, ' WHERE deployment_id=%s AND embedding_fingerprint=%s AND input_hash=%s AND dimensions=%s')
        self.assertNotIn(' OR ', artifacts.REUSE_SQL); self.assertNotIn('LIKE', artifacts.REUSE_SQL); self.assertNotIn('<>', artifacts.REUSE_SQL)
        self.assertEqual(artifacts.REUSE_SQL.count('%s'), 4); self.assertEqual(artifacts.REUSE_SQL.count('SELECT'), 1)
        self.assertEqual(sorted(re.findall(r'(\w+)=%s', where)), ['deployment_id', 'dimensions', 'embedding_fingerprint', 'input_hash'])
        same_content = FakeTx(rows=[seeded(), seeded(vector=OTHER_VECTOR, embedding_fingerprint=FP_B)])
        self.assertIsNone(artifacts.reuse_candidate(FakeTx(rows=[seeded()]), DEPLOYMENT, FP_B, HASH_1, 8),
                          'same content under another fingerprint is a miss (F:75)')
        self.assertEqual(artifacts.reuse_candidate(same_content, DEPLOYMENT, FP_B, HASH_1, 8).vector_blob_hash, vector_codec.vector_checksum(OTHER_VECTOR))
        self.assertEqual(artifacts.reuse_candidate(same_content, DEPLOYMENT, FP_A, HASH_1, 8).vector_blob_hash, vector_codec.vector_checksum(VECTOR))
        self.assertIsNone(artifacts.reuse_candidate(FakeTx(rows=[seeded(deployment_id=OTHER_DEPLOYMENT)]), DEPLOYMENT, FP_A, HASH_1, 8),
                          'another deployment\'s artifact is never reused (F:21, Q1)')
        for args in ((DEPLOYMENT, 'G' * 64, HASH_1, 8), ('bad', FP_A, HASH_1, 8), (DEPLOYMENT, FP_A, HASH_1[:63], 8), (DEPLOYMENT, FP_A, HASH_1, 0),
                     (DEPLOYMENT, FP_A, HASH_1, '8'), (DEPLOYMENT, FP_A, HASH_1, True), (DEPLOYMENT, FP_A, HASH_1, 65537)):
            empty = FakeTx()
            with self.subTest(args=args), self.assertRaises(ValueError): artifacts.reuse_candidate(empty, *args)
            self.assertEqual(empty.events, [])

    def test_reuse_performs_zero_provider_calls(self):  # V2 (F11)
        source = (PG_DIR / 'vector_artifacts.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        self.assertEqual({a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}, {'uuid'})
        self.assertEqual({(n.level, n.module) for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}, {(2, 'vector_codec'), (1, 'protocols')})
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        names |= {a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
        for fragment in ('provider', 'egress', 'generator', 'decide', 'synthetic', 'probe', 'fallback', 'embed'):
            self.assertEqual([n for n in names if fragment in n.replace('embedding_fingerprint', '')], [], fragment)
        self.assertEqual([c.func.id for c in ast.walk(tree) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
                          and c.func.id not in ('isinstance', 'len', 'str', 'int', 'type', 'any', 'dict', 'ValueError', 'IncompatibleGeneration',
                                                'VectorArtifactConflict', 'VectorArtifactRef', 'vector_checksum', '_uuid', '_hex64', '_dimensions', '_ref')], [],
                         'every bare call in the module is a validator, a constructor or the imported checksum')
        self.assertEqual([k for k in vars(artifacts) if any(f in k for f in ('provider', 'egress', 'generator'))], [])
        poison = {'relaybrain.foundation.egress': Poison(), 'relaybrain.foundation.postgres.provider_registry': Poison()}
        with patch.dict(sys.modules, poison):
            importlib.reload(artifacts)
            tx = FakeTx()
            artifacts.record(tx, DEPLOYMENT, FP_A, HASH_1, VECTOR, 8)
            self.assertIsNotNone(artifacts.reuse_candidate(tx, DEPLOYMENT, FP_A, HASH_1, 8))
            self.assertIsNone(artifacts.reuse_candidate(tx, DEPLOYMENT, FP_A, HASH_2, 8))
        self.assertEqual([p.reads for p in poison.values()], [0, 0], 'the whole reuse path touched no provider or egress attribute')
        self.assertEqual(tx.lifecycle(), [])
        self.assertIs(artifacts.vector_checksum, vector_codec.vector_checksum)

    def test_incompatible_dimensions_are_refused_not_reused(self):  # V6 (F11)
        for vector, dimensions in ((VECTOR[:7], 8), (VECTOR + [1.0], 8), (VECTOR, 7), ((), 1), ('not a vector', 8), (None, 8)):
            tx = FakeTx()
            with self.subTest(length=len(vector) if vector else vector, dimensions=dimensions), self.assertRaises(IncompatibleGeneration):
                artifacts.record(tx, DEPLOYMENT, FP_A, HASH_1, vector, dimensions)
            self.assertEqual(tx.events, [], 'refused before any statement')
        for dimensions in (0, 65537, '8', True, None):
            tx = FakeTx()
            with self.subTest(dimensions=dimensions), self.assertRaises(ValueError): artifacts.record(tx, DEPLOYMENT, FP_A, HASH_1, VECTOR, dimensions)
            self.assertEqual(tx.events, [])
        tx = FakeTx()
        with self.assertRaises(Invalid): artifacts.record(tx, DEPLOYMENT, FP_A, HASH_1, [float('nan')] + VECTOR[1:], 8)
        self.assertEqual(tx.events, [], 'a non-finite vector is refused by the imported codec before any statement')

class RecordTests(unittest.TestCase):
    def test_artifact_write_is_conditional_and_conflict_refused(self):  # V3 (M10)
        self.assertIn('ON CONFLICT (deployment_id, embedding_fingerprint, input_hash) DO NOTHING', artifacts.RECORD_SQL)
        self.assertNotIn('DO UPDATE', artifacts.RECORD_SQL); self.assertNotIn('EXCLUDED', artifacts.RECORD_SQL)
        self.assertEqual(artifacts.RECORD_SQL.count('INSERT'), 1); self.assertEqual(artifacts.RECORD_SQL.count('%s'), 5)
        for name, sql in vars(artifacts).items():
            if name.endswith('_SQL'):
                self.assertNotIn('UPDATE', sql, name); self.assertNotIn('DELETE', sql, name); self.assertNotIn('TRUNCATE', sql, name)
        tx = FakeTx()
        first = artifacts.record(tx, DEPLOYMENT, FP_A, HASH_1, VECTOR, 8)
        self.assertEqual(first, VectorArtifactRef(DEPLOYMENT, FP_A, HASH_1, tx.params[0][3], 8, True))
        self.assertEqual(tx.statements(), [artifacts.RECORD_SQL])
        repeat = artifacts.record(tx, DEPLOYMENT, FP_A, HASH_1, list(VECTOR), 8)
        self.assertEqual(repeat, VectorArtifactRef(DEPLOYMENT, FP_A, HASH_1, first.vector_blob_hash, 8, False))
        self.assertEqual(tx.statements(), [artifacts.RECORD_SQL, artifacts.RECORD_SQL, artifacts.EXISTING_SQL])
        stored_before = dict(tx.rows[(DEPLOYMENT, FP_A, HASH_1)])
        with self.assertRaises(VectorArtifactConflict): artifacts.record(tx, DEPLOYMENT, FP_A, HASH_1, OTHER_VECTOR, 8)
        self.assertEqual(tx.statements()[-2:], [artifacts.RECORD_SQL, artifacts.EXISTING_SQL])
        self.assertEqual([s for s in tx.statements() if 'UPDATE' in s], [], 'no UPDATE statement is recorded (F:112)')
        self.assertEqual(tx.rows[(DEPLOYMENT, FP_A, HASH_1)], stored_before, 'the committed artifact is untouched')
        dims_differ = FakeTx(rows=[seeded(dimensions=9)])
        with self.assertRaises(VectorArtifactConflict): artifacts.record(dims_differ, DEPLOYMENT, FP_A, HASH_1, VECTOR, 8)
        gone = FakeTx(); gone.vanish = True
        with self.assertRaises(VectorArtifactConflict): artifacts.record(gone, DEPLOYMENT, FP_A, HASH_1, VECTOR, 8)
        self.assertEqual(gone.statements(), [artifacts.RECORD_SQL, artifacts.EXISTING_SQL])
        self.assertEqual(artifacts.COLUMNS, ('deployment_id', 'embedding_fingerprint', 'input_hash', 'vector_blob_hash', 'dimensions'))

    def test_checksum_is_vector_codec_checksum(self):  # V4 (M9)
        for vector in (VECTOR, OTHER_VECTOR, [1.0], [0.0] * 3, [-1.5, 2 ** 20, 3]):
            tx = FakeTx()
            ref = artifacts.record(tx, DEPLOYMENT, FP_A, HASH_1, vector, len(vector))
            independent = hashlib.sha256(b'RBV1' + struct.pack('>I', len(vector)) + struct.pack('>' + 'f' * len(vector), *vector)).hexdigest()
            self.assertEqual(tx.params[0][3], independent, 'bound checksum is sha256 over the RBV1 canonical bytes')
            self.assertEqual(tx.params[0][3], vector_codec.vector_checksum(vector)); self.assertEqual(ref.vector_blob_hash, independent)
            self.assertNotEqual(independent, hashlib.sha256(struct.pack('>' + 'f' * len(vector), *vector)).hexdigest())
            self.assertNotEqual(independent, hashlib.sha256(struct.pack('<' + 'f' * len(vector), *vector)).hexdigest())
        source = (PG_DIR / 'vector_artifacts.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module == 'vector_codec' for a in n.names}
        self.assertEqual(imported, {'vector_checksum'})
        self.assertNotIn('vector_bytes', imported, 'the adapter takes the checksum, never the bytes to re-hash')
        for word in ('hashlib', 'sha256', 'struct', 'pack(', 'digest('):
            self.assertNotIn(word, source, word)
        self.assertIs(artifacts.vector_checksum, vector_codec.vector_checksum, 'the adapter binds the imported function itself')

    def test_artifacts_ddl_exact_column_set_and_cas_fk(self):  # V5
        block = ddl_block(SQL_TEXT, 'rb_model.vector_artifacts')
        self.assertEqual(ddl_columns(block), ['deployment_id', 'embedding_fingerprint', 'input_hash', 'vector_blob_hash', 'dimensions', 'created_at'])
        self.assertIn(' deployment_id uuid NOT NULL,', block)
        self.assertIn("embedding_fingerprint text NOT NULL CHECK(embedding_fingerprint ~ '^[0-9a-f]{64}$')", block)
        self.assertIn("input_hash text NOT NULL CHECK(input_hash ~ '^[0-9a-f]{64}$')", block)
        self.assertIn("vector_blob_hash text NOT NULL CHECK(vector_blob_hash ~ '^[0-9a-f]{64}$')", block)
        self.assertIn('dimensions integer NOT NULL CHECK(dimensions BETWEEN 1 AND 65536)', block)
        self.assertIn('created_at timestamptz NOT NULL DEFAULT clock_timestamp()', block)
        self.assertIn('PRIMARY KEY(deployment_id,embedding_fingerprint,input_hash)', block)
        self.assertIn('FOREIGN KEY(vector_blob_hash) REFERENCES rb_content.objects(digest)', block)
        self.assertNotIn('bytea', block); self.assertNotIn('vector ', block); self.assertNotIn('UNIQUE', block)
        self.assertIn('CREATE TRIGGER artifact_immutable BEFORE UPDATE OR DELETE ON rb_model.vector_artifacts', SQL_TEXT)
        start = SQL_TEXT.index('CREATE FUNCTION rb_model.immutable_artifact()')
        self.assertIn("RAISE EXCEPTION 'vector artifacts are immutable'", SQL_TEXT[start:SQL_TEXT.index('$f$;', start)])
        self.assertIn('REVOKE ALL ON rb_model.vector_artifacts FROM PUBLIC;', SQL_TEXT)
        self.assertEqual(ddl_columns(block)[:-1], list(artifacts.COLUMNS), 'the adapter binds exactly the non-default columns')

if __name__ == '__main__': unittest.main()
