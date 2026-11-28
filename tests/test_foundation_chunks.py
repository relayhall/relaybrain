"""Deterministic in-process tests for rb_model.chunks and chunks.py (F:21, F:36, F:75, F:77; drill F11 seam).

No live PostgreSQL, no driver, no network, no parser, no chunker, no provider: a fake transaction
records ('execute', sql) events and answers from an in-memory model of generations, revisions
(with the CAS byte_length), chunk rows and vector artifacts. The refusal order, offset validation
against the recorded CAS length, conditional writes and the reuse seam are proven here; nothing
about PostgreSQL's execution of 0012 is (see docs/foundation-revisions-chunks.md).
"""
import ast, hashlib, json, os, re, subprocess, sys, unittest
from importlib.resources import files
from pathlib import Path
from relaybrain.foundation.postgres import chunks, revisions, vector_artifacts
from relaybrain.foundation.postgres.protocols import ChunkConflict, ChunkRef, OffsetsRefused, RevisionUnknown, VectorArtifactRef

DEPLOYMENT = '00000000-0000-4000-8000-000000000001'
REV1 = '55555555-5555-4555-8555-555555555555'
REV9 = '99999999-9999-4999-8999-999999999999'
GEN1 = '11111111-1111-4111-8111-111111111111'
DIGEST_A = hashlib.sha256(b'original a').hexdigest()
FP_A = 'a' * 64
FP_B = 'b' * 64
H = [hashlib.sha256(('chunk %d' % i).encode()).hexdigest() for i in range(4)]
CTX = [hashlib.sha256(('context %d' % i).encode()).hexdigest() for i in range(4)]
LENGTH = 100
SQL_DIR = Path(str(files('relaybrain.foundation.postgres').joinpath('sql')))
PG_DIR = Path(str(files('relaybrain.foundation.postgres')))
SQL_TEXT = (SQL_DIR / '0012_revisions_and_chunks.sql').read_text(encoding='utf-8')
SQL_CODE = '\n'.join(line for line in SQL_TEXT.splitlines() if not line.startswith('--'))

def chunk(i, start, end, content=None, context=None):
    return {'ordinal': i, 'content_hash': content or H[i], 'context_hash': context or CTX[i], 'offsets': {'start': start, 'end': end}}

def good():
    return [chunk(0, 0, 40), chunk(1, 40, 70), chunk(2, 75, 100)]

class FakeCursor:
    def __init__(self, rows): self.rows = list(rows)
    def fetchone(self): return self.rows.pop(0) if self.rows else None

class FakeTx:
    """Records statements and parameters; models one generation status, revisions with CAS lengths, chunk rows and artifacts."""
    fresh = True; isolation_level = 'read committed'
    def __init__(self, status='building', revision=True, length=LENGTH, artifacts=()):
        self.events = []; self.params = []; self.vanish = False
        self.gens = {GEN1: status} if status is not None else {}
        self.revisions = {(DEPLOYMENT, REV1): {'deployment_id': DEPLOYMENT, 'id': REV1, 'ref': 'notes/a.md', 'publication_version': 1,
                                                'content_sha256': DIGEST_A, 'byte_length': length}} if revision else {}
        self.rows = {}
        self.artifacts = {(a['deployment_id'], a['embedding_fingerprint'], a['input_hash']): dict(a) for a in artifacts}
    def execute(self, sql, params):
        self.events.append(('execute', sql)); self.params.append(tuple(params))
        if sql == chunks.STATUS_SQL:
            status = self.gens.get(params[1]); return FakeCursor([{'status': status}] if status is not None else [])
        if sql == revisions.GET_SQL:
            row = self.revisions.get(tuple(params[:2])); return FakeCursor([dict(row)] if row is not None else [])
        if sql == chunks.STAGE_SQL:
            key = (params[0], params[1], params[2], params[3])
            if key in self.rows or self.vanish: return FakeCursor([])
            self.rows[key] = dict(zip(chunks.COLUMNS, params)); return FakeCursor([{'ordinal': params[3]}])
        if sql == chunks.EXISTING_SQL:
            row = self.rows.get(tuple(params[:4])); return FakeCursor([dict(row)] if row is not None else [])
        if sql == chunks.FOR_REVISION_SQL:
            rows = sorted((r for k, r in self.rows.items() if k[:3] == tuple(params[:3])), key=lambda r: r['ordinal'])
            return FakeCursor([dict(r) for r in rows])
        if sql == vector_artifacts.REUSE_SQL:
            bound = re.findall(r'(\w+)=%s', sql[sql.index(' WHERE '):])
            matches = [dict(r) for r in self.artifacts.values() if all(r[c] == p for c, p in zip(bound, params))]
            return FakeCursor(matches[:1])
        raise AssertionError('unexpected statement: ' + sql)
    def commit(self): self.events.append(('commit', None))
    def rollback(self): self.events.append(('rollback', None))
    def close(self): self.events.append(('close', None))
    def statements(self): return [e[1] for e in self.events if e[0] == 'execute']
    def lifecycle(self): return [e[0] for e in self.events if e[0] != 'execute']
    def writes(self): return [s for s in self.statements() if s.startswith(('INSERT', 'UPDATE', 'DELETE'))]

def ddl_block(sql, table):
    start = sql.index('CREATE TABLE ' + table + '(')
    return sql[start:sql.index('\n);', start)]

def ddl_columns(block):
    names = []
    for line in block.splitlines()[1:]:
        word = line.strip().split(' ')[0]
        if word and word not in ('CONSTRAINT', 'CHECK', 'PRIMARY', 'UNIQUE', 'FOREIGN'): names.append(word)
    return names

def staged_refs(created=True):
    return tuple(ChunkRef(DEPLOYMENT, REV1, GEN1, c['ordinal'], c['content_hash'], c['context_hash'], c['offsets']['start'], c['offsets']['end'], created) for c in good())

class DdlTests(unittest.TestCase):
    def test_chunk_ddl_exact_column_set_and_composite_pk(self):  # C1
        block = ddl_block(SQL_TEXT, 'rb_model.chunks')
        self.assertEqual(ddl_columns(block), ['deployment_id', 'revision_id', 'generation_id', 'ordinal', 'content_hash', 'offsets', 'context_hash', 'created_at'],
                         'F:36 column set under F:21 scope, in F:36 order')
        constraints = {line.strip() for line in block.splitlines() if line.startswith((' PRIMARY', ' UNIQUE', ' FOREIGN'))}
        self.assertEqual(constraints, {'PRIMARY KEY(deployment_id,revision_id,generation_id,ordinal),',
                                       'FOREIGN KEY(deployment_id,revision_id) REFERENCES rb_content.revisions(deployment_id,id),',
                                       'FOREIGN KEY(deployment_id,generation_id) REFERENCES rb_model.processing_generations(deployment_id,id),'})
        self.assertIn(' ordinal integer NOT NULL CHECK(ordinal>=0),', block)
        self.assertIn(" content_hash text NOT NULL CHECK(content_hash ~ '^[0-9a-f]{64}$'),", block)
        self.assertIn(" context_hash text NOT NULL CHECK(context_hash ~ '^[0-9a-f]{64}$'),", block)
        self.assertIn(' offsets jsonb NOT NULL,', block)
        self.assertIn("CONSTRAINT chunks_offsets_shape CHECK(jsonb_typeof(offsets)='object' AND offsets - 'start' - 'end' = '{}'::jsonb", block)
        self.assertIn("(offsets->>'start')::bigint>=0 AND (offsets->>'end')::bigint>(offsets->>'start')::bigint)", block)
        self.assertIn(' created_at timestamptz NOT NULL DEFAULT clock_timestamp(),', block)
        self.assertIn('CREATE TRIGGER chunk_immutable BEFORE UPDATE OR DELETE ON rb_model.chunks', SQL_CODE)
        self.assertIn("RAISE EXCEPTION 'chunks are immutable' USING ERRCODE='23514'", SQL_CODE)
        self.assertIn('REVOKE ALL ON rb_model.chunks FROM PUBLIC;', SQL_CODE)
        for word in ('body', 'search_vector', 'tsvector', 'engine', 'receipt', 'expected_hash', 'lexical_chunks', 'projections'):
            self.assertNotIn(word, SQL_CODE, word + ' belongs to a deferred surface (F:38/F:39)')
        self.assertEqual(chunks.COLUMNS, tuple(ddl_columns(block)[:-1]), 'the adapter binds exactly the non-default columns')

class RefusalOrderTests(unittest.TestCase):
    def test_offsets_validated_against_the_persisted_object_length(self):  # C2 (M6)
        tx = FakeTx(length=LENGTH)
        with self.assertRaisesRegex(OffsetsRefused, 'exceeds the persisted original length'):
            chunks.stage(tx, DEPLOYMENT, REV1, GEN1, [chunk(0, 0, 40), chunk(1, 40, LENGTH + 1)])
        self.assertEqual(tx.statements(), [chunks.STATUS_SQL, revisions.GET_SQL]); self.assertEqual(tx.writes(), []); self.assertEqual(tx.rows, {})
        exact = FakeTx(length=LENGTH)
        refs = chunks.stage(exact, DEPLOYMENT, REV1, GEN1, [chunk(0, 0, LENGTH)])
        self.assertEqual(refs, (ChunkRef(DEPLOYMENT, REV1, GEN1, 0, H[0], CTX[0], 0, LENGTH, True),), 'end == byte_length is the last legal byte')
        self.assertEqual(exact.params[1], (DEPLOYMENT, REV1)); self.assertIn('o.byte_length', revisions.GET_SQL)
        short = FakeTx(length=50)
        with self.assertRaisesRegex(OffsetsRefused, 'exceeds the persisted original length'):
            chunks.stage(short, DEPLOYMENT, REV1, GEN1, [chunk(0, 0, 40), chunk(1, 40, 80)])
        self.assertEqual(short.writes(), [], 'the persisted CAS byte_length is the only authority for the original length')

    def test_offsets_must_be_ordered_contiguous_and_non_overlapping(self):  # C3 (M7)
        cases = {
            'ordinal gap': ([chunk(0, 0, 40), chunk(2, 40, 70)], 'ordinals must be contiguous'),
            'overlap': ([chunk(0, 0, 40), chunk(1, 39, 70)], 'offsets must not overlap'),
            'descending offsets': ([chunk(0, 40, 70), chunk(1, 0, 40)], 'offsets must not overlap'),
            'ordinal not starting at 0': ([chunk(1, 0, 40), chunk(2, 40, 70)], 'ordinals must start at 0'),
            'ordinal repeated': ([chunk(0, 0, 40), chunk(0, 40, 70)], 'ordinals must be strictly increasing'),
            'ordinal descending': ([chunk(0, 0, 40), chunk(1, 40, 70), chunk(1, 70, 80)], 'ordinals must be strictly increasing'),
            'negative start': ([chunk(0, -1, 40)], 'offset start must be >= 0'),
            'empty span': ([chunk(0, 10, 10)], 'offset end must be > start'),
            'inverted span': ([chunk(0, 20, 10)], 'offset end must be > start'),
        }
        for name, (rows, message) in cases.items():
            tx = FakeTx()
            with self.subTest(case=name), self.assertRaisesRegex(OffsetsRefused, message):
                chunks.stage(tx, DEPLOYMENT, REV1, GEN1, rows)
            self.assertEqual(tx.statements(), [chunks.STATUS_SQL, revisions.GET_SQL], name); self.assertEqual(tx.writes(), [], name)
        tx = FakeTx()
        self.assertEqual(chunks.stage(tx, DEPLOYMENT, REV1, GEN1, good()), staged_refs(), 'a gap between offsets (70..75) is allowed; a gap in ordinals is not')
        self.assertEqual(tx.statements(), [chunks.STATUS_SQL, revisions.GET_SQL] + [chunks.STAGE_SQL] * 3)
        for bad in ([], (), 'text', None, [{'ordinal': 0}], [chunk(0, 0, 1) | {'extra': 1}], [{**chunk(0, 0, 1), 'ordinal': '0'}],
                    [{**chunk(0, 0, 1), 'content_hash': 'G' * 64}]):
            empty = FakeTx()
            with self.subTest(bad=bad), self.assertRaises(ValueError): chunks.stage(empty, DEPLOYMENT, REV1, GEN1, bad)
            self.assertEqual(empty.events, [])
        for bad_offsets in ({'start': 0}, {'start': 0, 'end': 1, 'length': 5}, {'start': '0', 'end': 1}, {'start': 0, 'end': True}, [0, 1], None):
            empty = FakeTx()
            with self.subTest(offsets=bad_offsets), self.assertRaisesRegex(OffsetsRefused, 'offsets shape'):
                chunks.stage(empty, DEPLOYMENT, REV1, GEN1, [{**chunk(0, 0, 1), 'offsets': bad_offsets}])
            self.assertEqual(empty.events, [])

    def test_staging_refused_unless_generation_is_building_or_validating(self):  # C4 (M8)
        self.assertEqual(chunks.STAGEABLE, ('building', 'validating'))
        for status in ('ready', 'active', 'retired', 'failed', None):
            tx = FakeTx(status=status)
            with self.subTest(status=status), self.assertRaisesRegex(ChunkConflict, 'generation is not building or validating'):
                chunks.stage(tx, DEPLOYMENT, REV1, GEN1, good())
            self.assertEqual(tx.statements(), [chunks.STATUS_SQL], 'the status gate is the first statement and the last before refusal')
            self.assertEqual(tx.writes(), []); self.assertEqual(tx.rows, {})
            self.assertEqual(tx.params, [(DEPLOYMENT, GEN1)])
        for status in chunks.STAGEABLE:
            tx = FakeTx(status=status)
            self.assertEqual(len(chunks.stage(tx, DEPLOYMENT, REV1, GEN1, good())), 3, status)
        self.assertEqual(chunks.STATUS_SQL, 'SELECT status FROM rb_model.processing_generations WHERE deployment_id=%s AND id=%s')

    def test_unknown_revision_is_refused_before_any_write(self):  # C5 (M9)
        tx = FakeTx(revision=False)
        with self.assertRaises(RevisionUnknown): chunks.stage(tx, DEPLOYMENT, REV1, GEN1, good())
        self.assertEqual(tx.statements(), [chunks.STATUS_SQL, revisions.GET_SQL], 'status first, revision second, nothing written')
        self.assertEqual(tx.writes(), []); self.assertEqual(tx.rows, {})
        other = FakeTx()
        with self.assertRaises(RevisionUnknown): chunks.stage(other, DEPLOYMENT, REV9, GEN1, good())
        self.assertEqual(other.writes(), []); self.assertEqual(other.params[1], (DEPLOYMENT, REV9))
        self.assertIs(chunks.revisions, revisions, 'the revision lookup is the imported adapter')
        tree = ast.parse((PG_DIR / 'chunks.py').read_text(encoding='utf-8'))
        self.assertEqual({n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == 'revisions'}, {'get'})

class WriteTests(unittest.TestCase):
    def test_chunk_write_is_conditional_and_conflict_refused(self):  # C6 (M10)
        self.assertIn('ON CONFLICT (deployment_id, revision_id, generation_id, ordinal) DO NOTHING RETURNING ordinal', chunks.STAGE_SQL)
        self.assertNotIn('DO UPDATE', chunks.STAGE_SQL); self.assertNotIn('EXCLUDED', chunks.STAGE_SQL)
        self.assertEqual(chunks.STAGE_SQL.count('INSERT'), 1)
        for name, sql in vars(chunks).items():
            if name.endswith('_SQL'):
                self.assertNotIn('UPDATE', sql, name); self.assertNotIn('DELETE', sql, name)
        tx = FakeTx()
        first = chunks.stage(tx, DEPLOYMENT, REV1, GEN1, good())
        self.assertEqual(first, staged_refs())
        self.assertEqual(tx.params[2], (DEPLOYMENT, REV1, GEN1, 0, H[0], '{"end":40,"start":0}', CTX[0]))
        self.assertEqual(json.loads(tx.params[2][5]), {'start': 0, 'end': 40})
        repeat = chunks.stage(tx, DEPLOYMENT, REV1, GEN1, good())
        self.assertEqual(repeat, staged_refs(created=False))
        self.assertEqual(tx.statements()[-6:], [chunks.STAGE_SQL, chunks.EXISTING_SQL] * 3)
        rows_before = {k: dict(v) for k, v in tx.rows.items()}
        for name, rows in (('content_hash', [chunk(0, 0, 40, content=H[3])] + good()[1:]), ('context_hash', [chunk(0, 0, 40, context=CTX[3])] + good()[1:]),
                           ('offsets', [chunk(0, 0, 39), chunk(1, 40, 70), chunk(2, 75, 100)])):
            with self.subTest(differs=name), self.assertRaisesRegex(ChunkConflict, 'different columns at ordinal 0'):
                chunks.stage(tx, DEPLOYMENT, REV1, GEN1, rows)
            self.assertEqual(tx.statements()[-2:], [chunks.STAGE_SQL, chunks.EXISTING_SQL])
        self.assertEqual([s for s in tx.statements() if 'UPDATE' in s], [], 'no UPDATE statement is recorded')
        self.assertEqual(tx.rows, rows_before, 'the persisted rows are untouched')
        gone = FakeTx(); gone.vanish = True
        with self.assertRaises(ChunkConflict): chunks.stage(gone, DEPLOYMENT, REV1, GEN1, good())
        self.assertEqual(gone.statements()[-2:], [chunks.STAGE_SQL, chunks.EXISTING_SQL])
        self.assertEqual(chunks.for_revision(tx, DEPLOYMENT, REV1, GEN1), staged_refs(created=False))
        self.assertIn(' ORDER BY ordinal', chunks.FOR_REVISION_SQL); self.assertEqual(chunks.for_revision(tx, DEPLOYMENT, REV9, GEN1), ())
        self.assertEqual(tx.lifecycle(), [])

    def test_chunk_content_hash_is_the_reuse_input_hash(self):  # C7 (M11; F:75, F:77)
        refs = chunks.stage(FakeTx(), DEPLOYMENT, REV1, GEN1, good())
        inputs = chunks.reuse_inputs(refs)
        self.assertEqual(inputs, (H[0], H[1], H[2])); self.assertNotIn(CTX[0], inputs)
        self.assertEqual(inputs, tuple(r.content_hash for r in refs))
        artifact = {'deployment_id': DEPLOYMENT, 'embedding_fingerprint': FP_A, 'input_hash': H[1], 'vector_blob_hash': 'c' * 64, 'dimensions': 8}
        tx = FakeTx(artifacts=[artifact])
        hit = vector_artifacts.reuse_candidate(tx, DEPLOYMENT, FP_A, inputs[1], 8)
        self.assertEqual(hit, VectorArtifactRef(DEPLOYMENT, FP_A, H[1], 'c' * 64, 8, False), 'the chunk content_hash is the artifact input_hash')
        self.assertIsNone(vector_artifacts.reuse_candidate(tx, DEPLOYMENT, FP_A, inputs[0], 8), 'other chunks miss')
        self.assertIsNone(vector_artifacts.reuse_candidate(tx, DEPLOYMENT, FP_B, inputs[1], 8), 'same content under another fingerprint is a miss (F:75)')
        self.assertIsNone(vector_artifacts.reuse_candidate(tx, DEPLOYMENT, FP_A, inputs[1], 9), 'same content at other dimensions is a miss')
        self.assertIsNone(vector_artifacts.reuse_candidate(tx, DEPLOYMENT, FP_A, refs[1].context_hash, 8), 'context_hash is not a reuse key')
        self.assertEqual([s for s in tx.statements() if s != vector_artifacts.REUSE_SQL], [])
        for bad in (['text'], [dict(content_hash=H[0])], None, refs[0]):
            with self.subTest(bad=bad), self.assertRaises(ValueError): chunks.reuse_inputs(bad)
        self.assertEqual(chunks.reuse_inputs(()), ())
        tree = ast.parse((PG_DIR / 'chunks.py').read_text(encoding='utf-8'))
        (fn,) = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'reuse_inputs']
        self.assertEqual({n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}, {'content_hash'}, 'reuse_inputs reads content_hash and nothing else')
        self.assertEqual([n for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'execute'], [], 'pure: no statement')

class IsolationTests(unittest.TestCase):
    def test_adapters_carry_no_connection_lifecycle_or_io_names(self):  # C8 (M12, D2)
        forbidden_names = {'open', 'connect', 'socket', 'urllib', 'requests', 'http', 'subprocess', 'datetime', 'time', 'os', 'sys',
                           'psycopg', 'asyncpg', 'random', 'Random', 'SystemRandom', 'uuid4', 'uuid1', 'now', 'input', 'print', 'hashlib'}
        forbidden_attrs = {'commit', 'rollback', 'close', 'connect', 'cursor', 'now', 'today', 'utcnow', 'urandom', 'uuid4', 'uuid1',
                           'popen', 'system', 'sleep', 'read', 'write', 'sha256'}
        for path, imports, froms in ((PG_DIR / 'revisions.py', {'re', 'uuid'}, {(1, 'cas'), (1, 'protocols')}),
                                     (PG_DIR / 'chunks.py', {'json', 'uuid'}, {(1, None), (1, 'cas'), (1, 'protocols')})):
            tree = ast.parse(path.read_text(encoding='utf-8'))
            names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
            self.assertEqual(names & forbidden_names, set(), path.name); self.assertEqual(attrs & forbidden_attrs, set(), path.name)
            self.assertEqual({a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}, imports, path.name)
            self.assertEqual({(n.level, n.module) for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}, froms, path.name)
            for fragment in ('provider', 'egress', 'embed', 'tokeniz', 'parse', 'chunker'):
                self.assertEqual([n for n in names | attrs if fragment in n and n not in ('reuse_inputs',)], [], path.name + ' ' + fragment)
        tx = FakeTx()
        revisions.get(tx, DEPLOYMENT, REV1)  # record's lifecycle is measured in test_foundation_revisions (R3)
        refs = chunks.stage(tx, DEPLOYMENT, REV1, GEN1, good()); chunks.stage(tx, DEPLOYMENT, REV1, GEN1, good())
        chunks.for_revision(tx, DEPLOYMENT, REV1, GEN1); chunks.reuse_inputs(refs)
        self.assertEqual(tx.lifecycle(), [], 'the caller owns commit/rollback/close (D2)')
        for value in (v for params in tx.params for v in params):
            self.assertIn(type(value), (str, int), repr(value))
        self.assertEqual(chunks.STAGE_SQL.count('created_at'), 0); self.assertEqual(revisions.RECORD_SQL.count('created_at'), 0)
        self.assertEqual(chunks.STAGE_SQL.count('%s'), 7); self.assertIn('%s::jsonb', chunks.STAGE_SQL)
        self.assertEqual(revisions.RECORD_SQL.count('%s'), 5, 'every timestamp is the database default; no Python-bound column beyond the declared ones')

    def test_imports_are_inert(self):  # C9
        code = """import sys,socket,subprocess,builtins
from unittest.mock import patch
with patch.object(socket,'socket',side_effect=RuntimeError('network')),patch.object(socket,'getaddrinfo',side_effect=RuntimeError('dns')),patch.object(subprocess,'Popen',side_effect=RuntimeError('process')),patch.object(builtins,'open',side_effect=RuntimeError('file')):
 import relaybrain.foundation.postgres.revisions as r, relaybrain.foundation.postgres.chunks as c
 allowed={'relaybrain','relaybrain.foundation','relaybrain.foundation.postgres','relaybrain.foundation.postgres.revisions',
  'relaybrain.foundation.postgres.chunks','relaybrain.foundation.postgres.cas','relaybrain.foundation.postgres.protocols'}
 actual={n for n in sys.modules if n=='relaybrain' or n.startswith('relaybrain.')}
 if actual!=allowed:raise RuntimeError('unexpected relaybrain modules: '+repr(sorted(actual^allowed)))
 if any(n.startswith(('psycopg','asyncpg','requests','urllib3','httpx','aiohttp')) for n in sys.modules):raise RuntimeError('driver or client imported')
 for m in (r,c):
  for n in ('socket','subprocess','urllib','requests','http','os','time','datetime','random','hashlib'):
   if n in vars(m):raise RuntimeError(m.__name__+' exposes '+n)
"""
        result = subprocess.run([sys.executable, '-c', code], stdin=subprocess.DEVNULL, timeout=300, capture_output=True, text=True, env=os.environ.copy())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

if __name__ == '__main__': unittest.main()
