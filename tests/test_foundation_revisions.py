"""Deterministic in-process tests for rb_content.revisions, migration 0012 and revisions.py (F:21, F:36; contract :48).

No live PostgreSQL, no driver, no network: a fake transaction records ('execute', sql) events and
answers from an in-memory row set. Statement shape, conditional-write refusal and the text of the
DDL are proven here; nothing about PostgreSQL's execution of 0012 is (see
docs/foundation-revisions-chunks.md).
"""
import ast, hashlib, json, re, unittest
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch
from relaybrain.foundation.postgres import cas, migrations, revisions
from relaybrain.foundation.postgres.migrations import REGISTRY, registered_migration
from relaybrain.foundation.postgres.protocols import RevisionConflict, RevisionRef

DEPLOYMENT = '00000000-0000-4000-8000-000000000001'
REV1 = '55555555-5555-4555-8555-555555555555'
REV2 = '66666666-6666-4666-8666-666666666666'
DIGEST_A = hashlib.sha256(b'original a').hexdigest()
DIGEST_B = hashlib.sha256(b'original b').hexdigest()
SQL_DIR = Path(str(files('relaybrain.foundation.postgres').joinpath('sql')))
PG_DIR = Path(str(files('relaybrain.foundation.postgres')))
SQL_TEXT = (SQL_DIR / '0012_revisions_and_chunks.sql').read_text(encoding='utf-8')
SQL_CODE = '\n'.join(line for line in SQL_TEXT.splitlines() if not line.startswith('--'))  # statements only; comments may cite anything
SQL_0003 = (SQL_DIR / '0003_access.sql').read_text(encoding='utf-8')

class FakeCursor:
    def __init__(self, rows): self.rows = list(rows)
    def fetchone(self): return self.rows.pop(0) if self.rows else None

class FakeTx:
    """Records statements and parameters; models revisions keyed by (deployment_id, id) and CAS lengths by digest."""
    fresh = True; isolation_level = 'read committed'
    def __init__(self, rows=(), lengths=None, heads=None):
        self.events = []; self.params = []; self.vanish = False
        self.rows = {(r['deployment_id'], r['id']): dict(r) for r in rows}; self.lengths = dict(lengths or {})
        self.heads = heads  # None: every ref has a head at version 1 with DIGEST_A; dict: exactly these (deployment_id, ref) heads
    def execute(self, sql, params):
        self.events.append(('execute', sql)); self.params.append(tuple(params))
        if sql == revisions.HEAD_SQL:
            if self.heads is None: return FakeCursor([{'publication_version': 1, 'content_sha256': DIGEST_A}])
            head = self.heads.get(tuple(params[:2])); return FakeCursor([dict(head)] if head is not None else [])
        if sql == revisions.RECORD_SQL:
            key = tuple(params[:2])
            if key in self.rows or self.vanish: return FakeCursor([])
            self.rows[key] = dict(zip(revisions.COLUMNS, params)); return FakeCursor([{'id': params[1]}])
        if sql == revisions.EXISTING_SQL:
            row = self.rows.get(tuple(params[:2])); return FakeCursor([dict(row)] if row is not None else [])
        if sql == revisions.GET_SQL:
            row = self.rows.get(tuple(params[:2]))
            if row is None or row['content_sha256'] not in self.lengths: return FakeCursor([])
            return FakeCursor([{**row, 'byte_length': self.lengths[row['content_sha256']]}])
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
        word = line.strip().split(' ')[0].split('(')[0]
        if word and word not in ('CONSTRAINT', 'CHECK', 'PRIMARY', 'UNIQUE', 'FOREIGN'): names.append(word)
    return names

def ref_check(block):
    """The whole CHECK(...) clause of the ref column line, as written."""
    (line,) = [l for l in block.splitlines() if l.startswith(' ref text')]
    return line[line.index('CHECK('):]

def seeded(rid=REV1, ref='notes/a.md', version=1, digest=DIGEST_A):
    return {'deployment_id': DEPLOYMENT, 'id': rid, 'ref': ref, 'publication_version': version, 'content_sha256': digest}

class DdlTests(unittest.TestCase):
    def test_revision_ddl_exact_column_set_and_unique_natural_key(self):  # R1 (M1, M2)
        block = ddl_block(SQL_TEXT, 'rb_content.revisions')
        self.assertEqual(ddl_columns(block), ['deployment_id', 'id', 'ref', 'publication_version', 'content_sha256', 'created_at'])
        self.assertEqual(SQL_CODE.count('CREATE TABLE'), 2); self.assertNotIn('CREATE SCHEMA', SQL_CODE)
        constraints = {line.strip() for line in block.splitlines() if line.startswith((' PRIMARY', ' UNIQUE', ' FOREIGN'))}
        self.assertEqual(constraints, {'PRIMARY KEY(deployment_id,id),', 'UNIQUE(deployment_id,ref,publication_version),',
                                       'FOREIGN KEY(content_sha256) REFERENCES rb_content.objects(digest),',
                                       'FOREIGN KEY(deployment_id,ref) REFERENCES rb_publication.heads(deployment_id,ref)'},
                         'wholesale: the surrogate key, the natural unique tuple and both FK edges, nothing else')
        self.assertIn(' deployment_id uuid NOT NULL,', block); self.assertIn(' id uuid NOT NULL,', block)
        self.assertIn(' publication_version bigint NOT NULL CHECK(publication_version>0),', block)
        self.assertIn(" content_sha256 text NOT NULL CHECK(content_sha256 ~ '^[0-9a-f]{64}$'),", block)
        self.assertIn(' created_at timestamptz DEFAULT clock_timestamp(),', block, 'nullable: the importer may record unknown provenance as NULL (F:21, Q4 review C4)')
        self.assertNotIn('created_at timestamptz NOT NULL', block)
        self.assertNotIn('now()', SQL_CODE); self.assertNotIn('CURRENT_TIMESTAMP', SQL_CODE); self.assertNotIn('bytea', SQL_CODE)
        self.assertNotIn('tombstoned', SQL_CODE); self.assertNotIn('compartment', SQL_CODE)
        self.assertEqual(revisions.COLUMNS, tuple(ddl_columns(block)[:-1]), 'the adapter binds exactly the non-default columns')

    def test_ref_check_is_character_identical_to_0003(self):  # R2 (M3)
        mine = ref_check(ddl_block(SQL_TEXT, 'rb_content.revisions'))
        anchor = ref_check(ddl_block(SQL_0003, 'rb_publication.heads'))
        self.assertEqual(mine, anchor, 'the ref CHECK is copied from 0003:6 character for character')
        self.assertEqual(mine, """CHECK(length(ref) BETWEEN 1 AND 512 AND ref COLLATE "C" ~ '^[ -;=?-_a-~]+$'),""")
        (pattern,) = re.findall(r"~ '(\^[^']*\$)'", anchor)
        self.assertEqual(revisions.REF_PATTERN.pattern, pattern, 'the adapter refuses exactly what 0003 refuses')
        self.assertEqual(revisions.REF_MAX, 512)
        for bad in ('', 'x' * 513, 'a<b', 'a>b', 'a`b', 'tab\tx', 'nl\nx', 'é', 'a\x7fb'):
            tx = FakeTx()
            with self.subTest(ref=bad), self.assertRaises(ValueError): revisions.record(tx, DEPLOYMENT, bad, 1, DIGEST_A, REV1)
            self.assertEqual(tx.events, [])
        for good in ('notes/a.md', 'A Z', 'x' * 512, '!"#$%&()*+,-./0:;=?@[\\]^_a{|}~'):
            self.assertTrue(revisions.record(FakeTx(), DEPLOYMENT, good, 1, DIGEST_A, REV1).created, good)

    def test_revision_rows_are_append_only_in_ddl(self):  # R4 (M5)
        self.assertIn('CREATE TRIGGER revision_immutable BEFORE UPDATE OR DELETE ON rb_content.revisions', SQL_CODE)
        self.assertIn(' FOR EACH ROW EXECUTE FUNCTION rb_content.immutable_revision();', SQL_CODE)
        start = SQL_CODE.index('CREATE FUNCTION rb_content.immutable_revision() RETURNS trigger')
        body = SQL_CODE[start:SQL_CODE.index('$f$;', start)]
        self.assertIn("RAISE EXCEPTION 'revisions are append only' USING ERRCODE='23514'", body)
        self.assertIn('SET search_path=pg_catalog', body)
        self.assertEqual(SQL_CODE.count('BEFORE UPDATE OR DELETE ON rb_content.revisions'), 1)
        self.assertEqual(SQL_CODE.count('CREATE TRIGGER'), 2, 'one immutability trigger per new table')
        for name, sql in vars(revisions).items():
            if name.endswith('_SQL'):
                self.assertFalse(sql.startswith(('UPDATE', 'DELETE')), name); self.assertNotIn('DELETE', sql, name)

    def test_record_refuses_when_the_head_version_or_hash_differ(self):  # R7 (M13; Q4 review C3)
        self.assertEqual(revisions.HEAD_SQL, 'SELECT publication_version, content_sha256 FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s')
        head = {(DEPLOYMENT, 'notes/a.md'): {'publication_version': 2, 'content_sha256': DIGEST_A}}
        cases = {'version differs': ('notes/a.md', 1, DIGEST_A), 'hash differs': ('notes/a.md', 2, DIGEST_B), 'both differ': ('notes/a.md', 3, DIGEST_B),
                 'no head for ref': ('notes/other.md', 1, DIGEST_A)}
        for name, (ref, version, digest) in cases.items():
            tx = FakeTx(heads=head)
            with self.subTest(case=name), self.assertRaises(RevisionConflict): revisions.record(tx, DEPLOYMENT, ref, version, digest, REV1)
            self.assertEqual(tx.statements(), [revisions.HEAD_SQL], name + ': refused after the head re-read, before any write')
            self.assertEqual(tx.params, [(DEPLOYMENT, ref)]); self.assertEqual(tx.rows, {})
        tx = FakeTx(heads=head)
        self.assertTrue(revisions.record(tx, DEPLOYMENT, 'notes/a.md', 2, DIGEST_A, REV1).created, 'equal version and hash: recorded')
        self.assertEqual(tx.statements(), [revisions.HEAD_SQL, revisions.RECORD_SQL])
        source = (PG_DIR / 'revisions.py').read_text(encoding='utf-8')
        self.assertLess(source.index('tx.execute(HEAD_SQL'), source.index('tx.execute(RECORD_SQL'), 'the head is read before the insert in source order')
        self.assertNotIn('tombstoned', revisions.HEAD_SQL, 'a tombstoned head still receives its revision row')

    def test_registry_round_trip_and_wholesale_json_equality(self):  # R5
        m = registered_migration(12)
        self.assertEqual(m.version, 12); self.assertEqual(REGISTRY[12][0], '0012_revisions_and_chunks.sql')
        self.assertEqual(hashlib.sha256(m.sql).hexdigest(), m.sha256); self.assertEqual(m.sha256, REGISTRY[12][1])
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
            with self.assertRaisesRegex(ValueError, '^migration integrity failure$'): registered_migration(12)
        with self.assertRaises(ValueError): registered_migration(41)

    def test_no_grant_in_0012(self):  # R6 (contract :48)
        self.assertNotIn('GRANT', SQL_TEXT)
        without_bodies = re.sub(r'\nLANGUAGE plpgsql SET search_path=pg_catalog AS \$f\$.*?\$f\$;', ';', SQL_TEXT, flags=re.S)
        self.assertEqual(without_bodies.count('$f$'), 0)
        statements = [line for line in without_bodies.splitlines() if line and not line.startswith(('-', ' ', ')'))]
        verbs = {' '.join(line.split()[:2]) for line in statements}
        self.assertEqual(verbs, {'CREATE TABLE', 'CREATE FUNCTION', 'CREATE TRIGGER', 'REVOKE ALL'})
        for line in statements:
            if line.startswith('REVOKE'): self.assertRegex(line, r'^REVOKE ALL ON (rb_content\.revisions|rb_model\.chunks) FROM PUBLIC;$')
        self.assertEqual(sum(1 for line in statements if line.startswith('REVOKE')), 2)
        self.assertNotIn('ALTER TABLE', SQL_TEXT); self.assertNotIn('CREATE EXTENSION', SQL_TEXT); self.assertNotIn('DROP', SQL_TEXT)
        self.assertNotIn('SECURITY DEFINER', SQL_TEXT); self.assertNotIn('CREATE INDEX', SQL_CODE)
        for older in ('rb_authority.', 'rb_access.', 'rb_lexical.', 'rb_jobs.', 'rb_provider.'):
            self.assertNotIn(older, SQL_CODE)
        self.assertEqual(SQL_CODE.count('rb_publication.'), 1, 'the heads FK is the only reference into 0003')

class RecordTests(unittest.TestCase):
    def test_record_is_conditional_and_conflict_refused(self):  # R3 (M4)
        self.assertIn('ON CONFLICT (deployment_id, id) DO NOTHING RETURNING id', revisions.RECORD_SQL)
        self.assertNotIn('DO UPDATE', revisions.RECORD_SQL); self.assertNotIn('EXCLUDED', revisions.RECORD_SQL)
        self.assertEqual(revisions.RECORD_SQL.count('INSERT'), 1); self.assertEqual(revisions.RECORD_SQL.count('%s'), 5)
        tx = FakeTx()
        first = revisions.record(tx, DEPLOYMENT, 'notes/a.md', 1, DIGEST_A, REV1)
        self.assertEqual(first, RevisionRef(DEPLOYMENT, REV1, 'notes/a.md', 1, DIGEST_A, None, True))
        # the head re-read is R7's property; this test looks only at the write and its re-read
        writes = lambda t: [s for s in t.statements() if s != revisions.HEAD_SQL]
        self.assertEqual(writes(tx), [revisions.RECORD_SQL]); self.assertEqual(tx.params[tx.statements().index(revisions.RECORD_SQL)], (DEPLOYMENT, REV1, 'notes/a.md', 1, DIGEST_A))
        repeat = revisions.record(tx, DEPLOYMENT, 'notes/a.md', 1, DIGEST_A, REV1)
        self.assertEqual(repeat, RevisionRef(DEPLOYMENT, REV1, 'notes/a.md', 1, DIGEST_A, None, False))
        self.assertEqual(writes(tx), [revisions.RECORD_SQL, revisions.RECORD_SQL, revisions.EXISTING_SQL])
        stored_before = dict(tx.rows[(DEPLOYMENT, REV1)])
        # the head answers version 1 / DIGEST_A for every ref here, so these conflicts come from the stored revision row, not the head
        for column, value in (('ref', 'notes/b.md'),):
            args = {'ref': 'notes/a.md', 'publication_version': 1, 'content_sha256': DIGEST_A, column: value}
            with self.subTest(column=column), self.assertRaises(RevisionConflict):
                revisions.record(tx, DEPLOYMENT, args['ref'], args['publication_version'], args['content_sha256'], REV1)
            self.assertEqual(tx.statements()[-2:], [revisions.RECORD_SQL, revisions.EXISTING_SQL])
        drifted = FakeTx(rows=[seeded(digest=DIGEST_B)], heads={(DEPLOYMENT, 'notes/a.md'): {'publication_version': 1, 'content_sha256': DIGEST_A}})
        with self.assertRaises(RevisionConflict): revisions.record(drifted, DEPLOYMENT, 'notes/a.md', 1, DIGEST_A, REV1)
        self.assertEqual(writes(drifted), [revisions.RECORD_SQL, revisions.EXISTING_SQL], 'stored content_sha256 differs: refused after the re-read')
        self.assertEqual(drifted.rows[(DEPLOYMENT, REV1)]['content_sha256'], DIGEST_B, 'the persisted revision is untouched')
        self.assertEqual([s for s in tx.statements() + drifted.statements() if 'UPDATE' in s], [], 'no UPDATE statement is recorded')
        self.assertEqual(tx.rows[(DEPLOYMENT, REV1)], stored_before, 'the persisted revision is untouched')
        gone = FakeTx(); gone.vanish = True
        with self.assertRaises(RevisionConflict): revisions.record(gone, DEPLOYMENT, 'notes/a.md', 1, DIGEST_A, REV1)
        self.assertEqual(writes(gone), [revisions.RECORD_SQL, revisions.EXISTING_SQL])
        for args in ((DEPLOYMENT, 'notes/a.md', 0, DIGEST_A, REV1), (DEPLOYMENT, 'notes/a.md', '1', DIGEST_A, REV1), (DEPLOYMENT, 'notes/a.md', True, DIGEST_A, REV1),
                     (DEPLOYMENT, 'notes/a.md', 1, 'G' * 64, REV1), (DEPLOYMENT, 'notes/a.md', 1, DIGEST_A[:63], REV1), (DEPLOYMENT, 'notes/a.md', 1, DIGEST_A, 'not-a-uuid'),
                     ('bad', 'notes/a.md', 1, DIGEST_A, REV1), (DEPLOYMENT, 'notes/a.md', 1, DIGEST_A, None)):
            empty = FakeTx()
            with self.subTest(args=args), self.assertRaises(ValueError): revisions.record(empty, *args)
            self.assertEqual(empty.events, [])
        self.assertIs(revisions.DIGEST_PATTERN, cas.DIGEST_PATTERN, 'the digest shape is imported from cas, never re-derived')
        got = FakeTx(rows=[seeded()], lengths={DIGEST_A: 4096})
        self.assertEqual(revisions.get(got, DEPLOYMENT, REV1), RevisionRef(DEPLOYMENT, REV1, 'notes/a.md', 1, DIGEST_A, 4096, False))
        self.assertEqual(got.statements(), [revisions.GET_SQL]); self.assertIn(' JOIN rb_content.objects o ON o.digest=r.content_sha256', revisions.GET_SQL)
        self.assertIn('o.byte_length', revisions.GET_SQL); self.assertEqual(revisions.GET_SQL.count('SELECT'), 1)
        self.assertIsNone(revisions.get(got, DEPLOYMENT, REV2))
        self.assertEqual(got.lifecycle(), [])
        tree = ast.parse((PG_DIR / 'revisions.py').read_text(encoding='utf-8'))
        self.assertEqual({a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module == 'cas' for a in n.names}, {'DIGEST_PATTERN'})

if __name__ == '__main__': unittest.main()
