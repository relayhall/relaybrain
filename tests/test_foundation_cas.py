"""Deterministic in-process tests for rb_content.objects, migration 0009 and cas.py.

No live PostgreSQL, no driver, no network: a fake transaction records ('execute', sql) events and
returns seeded rows. Statement shape and refusal behaviour are proven here; F:114's 100 concurrent
duplicate ensures are drilled live in tests/test_f114_live_drills.py (docs/foundation-cas-jobs.md).
"""
import ast, hashlib, json, unittest, subprocess, sys, os
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch
from relaybrain.foundation.postgres import cas, migrations
from relaybrain.foundation.postgres.migrations import REGISTRY, registered_migration
from relaybrain.foundation.postgres.protocols import ContentConflict, DigestMismatch, ObjectRef

DIGEST = hashlib.sha256(b'payload').hexdigest()
SQL_DIR = Path(str(files('relaybrain.foundation.postgres').joinpath('sql')))
SRC_DIR = Path(str(files('relaybrain.foundation.postgres')))

class FakeCursor:
    def __init__(self, rows): self.rows = list(rows)
    def fetchone(self): return self.rows.pop(0) if self.rows else None

class FakeTx:
    """Only execute exists: any commit/rollback/close attempt by the adapter is an AttributeError."""
    fresh = True; isolation_level = 'read committed'
    def __init__(self, existing=None):
        self.events = []; self.params = []; self.existing = existing; self.fail_at = None; self.vanish = False
    def execute(self, sql, params):
        self.events.append(('execute', sql)); self.params.append(tuple(params))
        if self.fail_at == len(self.events): raise RuntimeError('injected fault')
        if sql == cas.ENSURE_SQL:
            return FakeCursor([] if (self.existing is not None or self.vanish) else [{'digest': params[0]}])
        if sql == cas.EXISTING_SQL:
            return FakeCursor([dict(self.existing)] if self.existing is not None else [])
        raise AssertionError('unexpected statement: ' + sql)

def ddl_block(sql, table):
    start = sql.index('CREATE TABLE ' + table + '(')
    return sql[start:sql.index('\n);', start)]

def ddl_columns(block):
    names = []
    for line in block.splitlines()[1:]:
        word = line.strip().split(' ')[0]
        if word and word not in ('CONSTRAINT', 'CHECK', 'PRIMARY', 'UNIQUE', 'FOREIGN'): names.append(word)
    return names

class ContentTests(unittest.TestCase):
    def test_ensure_object_conditional_write_and_conflict_refusal(self):  # selection test 1 (M4)
        tx = FakeTx()
        ref = cas.ensure_object(tx, DIGEST, 7, 'text/plain')
        self.assertEqual(ref, ObjectRef(DIGEST, 7, 'text/plain', True))
        self.assertEqual([e[1] for e in tx.events], [cas.ENSURE_SQL])
        self.assertIn('ON CONFLICT (digest) DO NOTHING', cas.ENSURE_SQL)
        self.assertNotIn('DO UPDATE', cas.ENSURE_SQL)
        self.assertEqual(cas.ENSURE_SQL.count('INSERT'), 1)
        self.assertNotIn('UPDATE', cas.ENSURE_SQL); self.assertNotIn('DELETE', cas.ENSURE_SQL)
        same = FakeTx(existing={'digest': DIGEST, 'byte_length': 7, 'media_type': 'text/plain'})
        self.assertEqual(cas.ensure_object(same, DIGEST, 7, 'text/plain').created, False)
        self.assertEqual([e[1] for e in same.events], [cas.ENSURE_SQL, cas.EXISTING_SQL])
        for meta in [(8, 'text/plain'), (7, 'text/html'), (7, None)]:
            other = FakeTx(existing={'digest': DIGEST, 'byte_length': 7, 'media_type': 'text/plain'})
            with self.assertRaises(ContentConflict): cas.ensure_object(other, DIGEST, *meta)
            self.assertEqual([e[1] for e in other.events], [cas.ENSURE_SQL, cas.EXISTING_SQL])
            self.assertNotIn('UPDATE', ''.join(e[1] for e in other.events))
        gone = FakeTx(); gone.vanish = True
        with self.assertRaises(ContentConflict): cas.ensure_object(gone, DIGEST, 7, 'x')
        self.assertEqual([e[1] for e in gone.events], [cas.ENSURE_SQL, cas.EXISTING_SQL])

    def test_ensure_object_argument_refusals_emit_nothing(self):
        for args in [('G' * 64, 1, None), (DIGEST[:63], 1, None), (DIGEST, -1, None), (DIGEST, True, None),
                     (DIGEST, 1, ''), (DIGEST, 1, 'x' * 256), (DIGEST, 1, 5), (DIGEST.upper(), 1, None)]:
            tx = FakeTx()
            with self.assertRaises(ContentConflict): cas.ensure_object(tx, *args)
            self.assertEqual(tx.events, [])

    def test_verify_digest_refuses_one_byte_mutation(self):  # selection test 2
        payload = b'the quick brown fox'
        digest = hashlib.sha256(payload).hexdigest()
        self.assertEqual(cas.verify_digest(payload, digest), digest)
        self.assertEqual(cas.verify_digest(memoryview(payload), digest), digest)
        mutated = bytearray(payload); mutated[5] ^= 0x01
        with self.assertRaises(DigestMismatch): cas.verify_digest(bytes(mutated), digest)
        with self.assertRaises(DigestMismatch): cas.verify_digest(payload, digest[:-1] + ('0' if digest[-1] != '0' else '1'))
        with self.assertRaises(DigestMismatch): cas.verify_digest(payload, digest.upper())
        with self.assertRaises(DigestMismatch): cas.verify_digest('text', digest)

    def test_crash_after_ensure_propagates_without_compensation(self):  # selection test 6 (boundary a)
        tx = FakeTx(); tx.fail_at = 1
        with self.assertRaises(RuntimeError): cas.ensure_object(tx, DIGEST, 7, None)
        self.assertEqual([e[1] for e in tx.events], [cas.ENSURE_SQL])
        tx = FakeTx(existing={'digest': DIGEST, 'byte_length': 7, 'media_type': None}); tx.fail_at = 2
        with self.assertRaises(RuntimeError): cas.ensure_object(tx, DIGEST, 7, None)
        self.assertEqual([e[1] for e in tx.events], [cas.ENSURE_SQL, cas.EXISTING_SQL])

class RegistryTests(unittest.TestCase):
    def test_registry_round_trip_and_wholesale_json_equality(self):  # selection test 7 (M6)
        m = registered_migration(9)
        self.assertEqual(m.version, 9); self.assertEqual(REGISTRY[9][0], '0009_content_and_jobs.sql')
        self.assertEqual(hashlib.sha256(m.sql).hexdigest(), m.sha256); self.assertEqual(m.sha256, REGISTRY[9][1])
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
            with self.assertRaisesRegex(ValueError, '^migration integrity failure$'): registered_migration(9)
        with self.assertRaises(ValueError): registered_migration(41)

    def test_objects_ddl_exact_column_set_no_payload(self):  # selection test 8 (M7)
        sql = (SQL_DIR / '0009_content_and_jobs.sql').read_text(encoding='utf-8')
        block = ddl_block(sql, 'rb_content.objects')
        self.assertEqual(ddl_columns(block), ['digest', 'byte_length', 'media_type', 'created_at'])
        self.assertNotIn('bytea', block); self.assertNotIn('json', block.lower())
        self.assertIn("digest text PRIMARY KEY CHECK(digest ~ '^[0-9a-f]{64}$')", block)
        self.assertIn('byte_length bigint NOT NULL CHECK(byte_length>=0)', block)
        self.assertIn('created_at timestamptz NOT NULL DEFAULT clock_timestamp()', block)
        self.assertEqual(sql.count('bytea'), 0)

    def test_0009_grants_nothing_and_matches_revoke_shape(self):  # correction (2)
        sql = (SQL_DIR / '0009_content_and_jobs.sql').read_text(encoding='utf-8')
        self.assertNotIn('GRANT', sql)
        statements = [line for line in sql.splitlines() if line and not line.startswith(('-', ' ', ')'))]
        verbs = {' '.join(line.split()[:2]) for line in statements}
        self.assertEqual(verbs, {'CREATE SCHEMA', 'CREATE TABLE', 'CREATE INDEX', 'REVOKE ALL'})
        for line in statements:
            if line.startswith('REVOKE'): self.assertRegex(line, r'^REVOKE ALL ON (SCHEMA )?rb_\w+(\.\w+)? FROM PUBLIC;$')
        for name in ('0007_native_capabilities.sql', '0008_lexical_capability.sql'):
            self.assertNotIn('GRANT', (SQL_DIR / name).read_text(encoding='utf-8'))
        self.assertNotIn('ALTER TABLE', sql); self.assertNotIn('CREATE EXTENSION', sql)
        for older in ('rb_authority.', 'rb_access.', 'rb_publication.', 'rb_lexical.'):
            self.assertNotIn(older, sql)

    def test_jobs_ddl_defines_max_attempts_before_its_check(self):  # correction (1)
        sql = (SQL_DIR / '0009_content_and_jobs.sql').read_text(encoding='utf-8')
        block = ddl_block(sql, 'rb_jobs.jobs')
        columns = ddl_columns(block)
        self.assertEqual(columns, ['id', 'outbox_id', 'state', 'lease_owner', 'lease_epoch', 'lease_until',
                                   'max_attempts', 'attempts', 'next_attempt_at'])
        self.assertIn(' max_attempts integer NOT NULL DEFAULT 8 ', block)
        self.assertLess(block.index(' max_attempts integer'), block.index('CHECK(attempts>=0 AND attempts<=max_attempts)'))
        self.assertEqual(block.count('clock_timestamp()'), 1)
        self.assertNotIn('now()', sql); self.assertNotIn('CURRENT_TIMESTAMP', sql)
        self.assertEqual(ddl_columns(ddl_block(sql, 'rb_jobs.outbox')), ['id', 'effect_kind', 'created_at'])

class IsolationTests(unittest.TestCase):
    def test_adapters_carry_no_connection_lifecycle_or_io_names(self):  # reviewer criterion 4 (D2)
        forbidden = {'connect', 'commit', 'rollback', 'close', 'open', 'requests', 'urllib', 'socket', 'datetime',
                     'time', 'now', 'SystemRandom', 'urandom', 'os', 'psycopg', 'asyncpg', 'getrandbits'}
        for name, imports in (('cas.py', {'hashlib', 'hmac', 're'}), ('jobs.py', {'random', 'uuid'})):
            tree = ast.parse((SRC_DIR / name).read_text(encoding='utf-8'))
            names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
            self.assertEqual(names & forbidden, set(), name)
            modules = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            self.assertEqual(modules, imports, name)
            froms = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
            self.assertEqual(froms, {'protocols'}, name)

    def test_imports_inert(self):
        code = """import sys,socket,subprocess
from unittest.mock import patch
with patch.object(socket,'socket',side_effect=RuntimeError()),patch.object(socket,'getaddrinfo',side_effect=RuntimeError()),patch.object(subprocess,'Popen',side_effect=RuntimeError()):
 import relaybrain.foundation.postgres.cas, relaybrain.foundation.postgres.jobs
 allowed={'relaybrain','relaybrain.foundation','relaybrain.foundation.postgres','relaybrain.foundation.postgres.cas','relaybrain.foundation.postgres.jobs','relaybrain.foundation.postgres.protocols'}
 if {n for n in sys.modules if n=='relaybrain' or n.startswith('relaybrain.')}!=allowed:raise RuntimeError('runtime import')
 if any(n.startswith(('psycopg','asyncpg')) for n in sys.modules):raise RuntimeError('driver import')
"""
        r = subprocess.run([sys.executable, '-c', code], stdin=subprocess.DEVNULL, timeout=300, capture_output=True, text=True, env=os.environ.copy())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

if __name__ == '__main__': unittest.main()
