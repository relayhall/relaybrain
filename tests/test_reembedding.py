"""Re-embedding, the parts that need no database (default store N3a; design section 6.3).

The database behaviour is tests/test_reembedding_live.py. Here: the vector blob store (the erasure path of 0014 deletes
its files by digest, so the names and the integrity rules are part of the contract), the RBV1 decoder, the lock key, the
shape of the adapters' SQL (reads and conditional inserts only), the adapter discipline of D2 (only `Reembedding` owns a
connection or a transaction), the census of who may create a generation (operator-only, R-e), and agreement with the
chunk staging gate.
"""
import ast
import hashlib
import os
import re
import struct
import tempfile
import unittest
import uuid
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

from relaybrain.foundation.postgres import chunks, reembedding as re_
from relaybrain.foundation.postgres.reembedding import BlobIntegrity, DirectoryBlobs, OperatorAct, decode_vector, lock_key
from relaybrain.foundation.vector_codec import vector_bytes, vector_checksum

SRC = Path(str(files('relaybrain')))
SOURCE = (SRC / 'foundation' / 'postgres' / 'reembedding.py').read_text('utf-8')
TREE = ast.parse(SOURCE)
D = '00000000-0000-4000-8000-0000000000d1'
G = '00000000-0000-4000-8000-0000000000a1'


class Blobs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='rb-n3a-blobs-')
        self.addCleanup(self.tmp.cleanup)
        self.blobs = DirectoryBlobs(self.tmp.name)

    def test_round_trip_under_the_digest_name_and_no_temporary_file_remains(self):
        payload = vector_bytes([0.25, 0.5, 1.0])
        digest = vector_checksum([0.25, 0.5, 1.0])
        self.blobs.put(digest, payload)
        self.blobs.put(digest, payload)                                  # idempotent
        self.assertEqual(sorted(os.listdir(self.tmp.name)), [digest])    # the file name erasure.remove_cas_file deletes by
        self.assertEqual(self.blobs.get(digest), payload)

    def test_a_payload_that_is_not_its_digest_is_refused_and_leaves_nothing(self):
        digest = hashlib.sha256(b'one').hexdigest()
        with self.assertRaises(BlobIntegrity):
            self.blobs.put(digest, b'two')
        self.assertEqual(os.listdir(self.tmp.name), [])

    def test_a_torn_or_replaced_file_is_not_served(self):
        payload = vector_bytes([1.0, 2.0])
        digest = hashlib.sha256(payload).hexdigest()
        self.blobs.put(digest, payload)
        (Path(self.tmp.name) / digest).write_bytes(payload[:-1])
        with self.assertRaises(BlobIntegrity):
            self.blobs.get(digest)

    def test_digest_and_directory_shapes(self):
        for bad in ('', 'abc', '../' + 'a' * 61, 'A' * 64, None, 5):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.blobs.get(bad)
        with self.assertRaises(ValueError):
            DirectoryBlobs(Path(self.tmp.name) / 'missing')

    def test_a_failed_write_removes_its_temporary_file(self):
        payload = b'x' * 10
        digest = hashlib.sha256(payload).hexdigest()
        with patch.object(os, 'replace', side_effect=OSError('disk')):
            with self.assertRaises(OSError):
                self.blobs.put(digest, payload)
        self.assertEqual(os.listdir(self.tmp.name), [])


class Decoder(unittest.TestCase):
    def test_rbv1_round_trip_and_refusals(self):
        vector = [0.5, -1.5, 3.25]
        self.assertEqual(list(decode_vector(vector_bytes(vector), 3)), vector)
        good = vector_bytes(vector)
        for name, payload, dims in (('wrong magic', b'RBV2' + good[4:], 3), ('short', good[:7], 3), ('truncated', good[:-1], 3),
                                    ('longer', good + b'\0\0\0\0', 3), ('dimension differs', good, 4),
                                    ('count lies', good[:4] + struct.pack('>I', 4) + good[8:], 3)):
            with self.subTest(name), self.assertRaises(BlobIntegrity):
                decode_vector(payload, dims)


class LockKey(unittest.TestCase):
    def test_the_key_is_a_signed_64_bit_digest_of_the_deployment_and_generation(self):
        # OUTSIDE ANCHOR: the digest spelled out here
        want = int.from_bytes(hashlib.sha256(('relaybrain/reembedding/%s/%s' % (D, G)).encode()).digest()[:8], 'big', signed=True)
        self.assertEqual(lock_key(D, G), want)
        self.assertTrue(-2 ** 63 <= lock_key(D, G) < 2 ** 63)
        other = str(uuid.UUID(int=7))
        self.assertEqual(len({lock_key(D, G), lock_key(other, G), lock_key(D, other)}), 3)
        with self.assertRaises(ValueError):
            lock_key('nope', G)


class Discipline(unittest.TestCase):
    def functions(self):
        return {n.name: n for n in TREE.body if isinstance(n, ast.FunctionDef)}

    def test_the_adapters_own_no_connection_and_no_transaction(self):
        forbidden = {'commit', 'rollback', 'close', 'connect', 'transaction', 'cursor', 'autocommit', 'sleep', 'open'}
        for name in ('begin', 'write_targets', 'held_target', 'project', 'progress'):
            function = self.functions()[name]
            names = {n.attr for n in ast.walk(function) if isinstance(n, ast.Attribute)} | \
                    {n.id for n in ast.walk(function) if isinstance(n, ast.Name)}
            self.assertEqual(names & forbidden, set(), name)
        owners = [c.name for c in TREE.body if isinstance(c, ast.ClassDef)
                  and any(isinstance(n, ast.Attribute) and n.attr == 'transaction' for n in ast.walk(c))]
        self.assertEqual(owners, ['Reembedding'])

    def test_every_statement_is_a_read_or_a_conditional_insert(self):
        statements = {k: v for k, v in vars(re_).items() if k.endswith('_SQL') and isinstance(v, str)}
        self.assertTrue({'PLAN_SQL', 'SEED_SQL', 'COVERAGE_SQL', 'PROJECTED_SQL', 'WRITE_TARGETS_SQL'} <= set(statements))
        for name, sql in statements.items():
            with self.subTest(name):
                self.assertIsNone(re.search(r'\b(UPDATE|DELETE|TRUNCATE|DROP|ALTER|GRANT|CREATE)\b', sql, re.I), sql)
        self.assertIn('ON CONFLICT (deployment_id, revision_id, generation_id, ordinal) DO NOTHING', statements['SEED_SQL'])
        self.assertIn('NOT EXISTS', statements['PLAN_SQL'])           # resume = the anti-join, not a counter
        self.assertIn('LIMIT', statements['PLAN_SQL'])                # bounded batches
        self.assertIn('LIMIT', statements['SEED_SQL'])

    def test_current_revisions_are_the_verifiers_definition(self):
        for part in ('h.publication_version=r.publication_version', 'h.content_sha256=r.content_sha256', 'h.ref=r.ref'):
            self.assertIn(part, re_.CURRENT)

    def test_no_privileged_column_is_read(self):
        # The ingest login reads four columns of rb_publication.heads (deployment_id, ref, publication_version,
        # content_sha256): this module must not reach for the tombstone flag, the Compartment or the title.
        allowed = {'deployment_id', 'ref', 'publication_version', 'content_sha256'}
        strings = [n.value for n in ast.walk(TREE) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                   and 'rb_publication.heads' in n.value]
        self.assertTrue(strings)
        for text in strings:
            self.assertLessEqual(set(re.findall(r'h\.(\w+)', text)), allowed, text)
        self.assertEqual(re.findall(r'(tombstoned|compartment_id|title)', ' '.join(
            n.value for n in ast.walk(TREE) if isinstance(n, ast.Constant) and isinstance(n.value, str) and 'SELECT' in n.value.upper())), [])

    def test_generations_create_has_one_caller_in_the_source_tree(self):
        callers = []
        for path in sorted(SRC.rglob('*.py')):
            tree = ast.parse(path.read_text('utf-8'))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and node.attr == 'create' and ast.unparse(node.value).split('.')[-1] == 'generations':
                    callers.append((path.name, node.lineno))
        self.assertEqual([c[0] for c in callers], ['reembedding.py'])
        begin = self.functions()['begin']
        self.assertTrue(begin.lineno <= callers[0][1] <= begin.end_lineno, 'the one caller is begin')

    def test_the_write_gate_is_the_chunk_staging_gate(self):
        self.assertEqual(re_.STAGES_OPEN, chunks.STAGEABLE)
        self.assertEqual(set(re_.FLIPPABLE), set(re_.STAGES_OPEN) | {'ready'})
        self.assertIn("g.status IN ('building','validating')", re_.WRITE_TARGETS_SQL)

    def test_an_operator_act_is_a_value(self):
        act = OperatorAct('op', None)
        with self.assertRaises(Exception):
            act.operator = 'other'


if __name__ == '__main__':
    unittest.main()
