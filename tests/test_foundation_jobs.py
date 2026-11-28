"""Deterministic in-process tests for rb_jobs (outbox enqueue, fenced claim/commit/renew/fail).

No live PostgreSQL: a fake transaction records ('execute', sql) events, checks bound parameters and
answers from a one-row model whose clock is a flag the test flips. Statement shape and fence
behaviour are proven; F:114's 100 fenced job races are drilled live in tests/test_f114_live_drills.py.
"""
import random, re, unittest
from datetime import datetime
from relaybrain.foundation.postgres import jobs
from relaybrain.foundation.postgres.protocols import JobLease, LeaseLost

JOB = '11111111-1111-4111-8111-111111111111'
OUTBOX = '22222222-2222-4222-8222-222222222222'

class FakeCursor:
    def __init__(self, rows): self.rows = list(rows)
    def fetchone(self): return self.rows.pop(0) if self.rows else None

class FakeTx:
    """Records statements and parameters; models exactly one job row; only execute exists (D2)."""
    fresh = True; isolation_level = 'read committed'
    def __init__(self, max_attempts=8):
        self.events = []; self.params = []; self.fail_at = None; self.fail_on = None
        self.job = {'id': JOB, 'outbox_id': OUTBOX, 'effect_kind': 'index', 'state': 'ready', 'lease_owner': None,
                    'lease_epoch': 0, 'attempts': 0, 'max_attempts': max_attempts, 'lease_expired': False}
    def execute(self, sql, params):
        self.events.append(('execute', sql)); self.params.append(tuple(params))
        if self.fail_at == len(self.events) or (self.fail_on is not None and sql == self.fail_on):
            raise RuntimeError('injected fault')
        j = self.job
        if sql == jobs.OUTBOX_INSERT_SQL: return FakeCursor([{'id': params[0]}])
        if sql == jobs.JOB_INSERT_SQL: return FakeCursor([{'id': params[0]}])
        if sql == jobs.CLAIM_SQL:
            limit, owner, seconds = params
            claimable = j['state'] == 'ready' or (j['state'] == 'leased' and j['lease_expired'])
            if not claimable or limit < 1: return FakeCursor([])
            j.update(state='leased', lease_owner=owner, lease_epoch=j['lease_epoch'] + 1, lease_expired=False)
            return FakeCursor([{k: j[k] for k in ('id', 'outbox_id', 'lease_epoch', 'attempts', 'max_attempts', 'effect_kind')}])
        if sql in (jobs.COMMIT_STAGE_SQL, jobs.RENEW_SQL, jobs.FAIL_SQL):
            job_id, owner, epoch = params[-3:]
            fenced = (j['state'] == 'leased' and job_id == j['id'] and owner == j['lease_owner']
                      and epoch == j['lease_epoch'] and not j['lease_expired'])
            if not fenced: return FakeCursor([])
            if sql == jobs.COMMIT_STAGE_SQL: j.update(state='done', lease_owner=None); return FakeCursor([{'id': j['id']}])
            if sql == jobs.RENEW_SQL: return FakeCursor([{'id': j['id']}])
            j['attempts'] += 1; j.update(state='dead' if j['attempts'] >= j['max_attempts'] else 'ready', lease_owner=None)
            return FakeCursor([{'id': j['id'], 'attempts': j['attempts'], 'state': j['state']}])
        raise AssertionError('unexpected statement: ' + sql)
    def statements(self): return [e[1] for e in self.events]

def bound_values(tx):
    return [value for params in tx.params for value in params]

class ClaimShapeTests(unittest.TestCase):
    def test_claim_uses_for_update_skip_locked_and_epoch_increment(self):  # selection test 3 (M1)
        self.assertIn('FOR UPDATE SKIP LOCKED', jobs.CLAIM_SQL)
        self.assertIn('lease_epoch = lease_epoch + 1', jobs.CLAIM_SQL)
        self.assertIn("j.state='ready' AND j.next_attempt_at<=clock_timestamp()", jobs.CLAIM_SQL)
        self.assertIn("j.state='leased' AND j.lease_until<=clock_timestamp()", jobs.CLAIM_SQL)
        self.assertIn('LIMIT %s FOR UPDATE SKIP LOCKED', jobs.CLAIM_SQL)
        self.assertEqual(jobs.CLAIM_SQL.count('UPDATE rb_jobs.jobs'), 1)
        self.assertNotIn('NOWAIT', jobs.CLAIM_SQL)

    def test_claim_lease_until_from_database_clock_no_python_timestamp(self):  # selection test 3 clock (M5)
        self.assertRegex(jobs.CLAIM_SQL, r"lease_until = clock_timestamp\(\) \+ make_interval\(secs => %s\)")
        self.assertRegex(jobs.RENEW_SQL, r"lease_until = clock_timestamp\(\) \+ make_interval\(secs => %s\)")
        self.assertRegex(jobs.FAIL_SQL, r"next_attempt_at = clock_timestamp\(\) \+ make_interval\(secs => %s\)")
        tx = FakeTx()
        (lease,) = jobs.claim(tx, 'worker-a', 30, limit=5)
        self.assertEqual(tx.params, [(5, 'worker-a', 30.0)])
        self.assertEqual(lease, JobLease(JOB, OUTBOX, 'index', 'worker-a', 1, 0, 8))
        jobs.renew(tx, JOB, 'worker-a', 1, 10)
        self.assertEqual(tx.params[-1], (10.0, JOB, 'worker-a', 1))
        for value in bound_values(tx):
            self.assertNotIsInstance(value, datetime)
            self.assertIn(type(value), (int, float, str))
        self.assertEqual(jobs.CLAIM_SQL.count('%s'), 3)

    def test_claim_returns_empty_when_nothing_claimable_and_refuses_bad_arguments(self):
        tx = FakeTx(); tx.job['state'] = 'done'
        self.assertEqual(jobs.claim(tx, 'w', 30), ())
        self.assertEqual(tx.statements(), [jobs.CLAIM_SQL])
        for args in [('', 30), ('x' * 257, 30), ('w', 0), ('w', -1), ('w', 3601), ('w', '30'), ('w', True),
                     ('w', 30, 0), ('w', 30, 101), ('w', 30, '1'), (5, 30)]:
            tx = FakeTx()
            with self.assertRaises(ValueError): jobs.claim(tx, *args)
            self.assertEqual(tx.events, [])

class FenceTests(unittest.TestCase):
    def test_commit_stage_binds_all_four_fence_predicates(self):  # selection test 4 predicates (M2)
        for predicate in ('id=%s', 'lease_owner=%s', 'lease_epoch=%s', 'lease_until>clock_timestamp()'):
            self.assertIn(predicate, jobs.FENCE_SQL)
        self.assertEqual(jobs.FENCE_SQL, 'WHERE id=%s AND lease_owner=%s AND lease_epoch=%s AND lease_until>clock_timestamp()')
        for sql in (jobs.COMMIT_STAGE_SQL, jobs.RENEW_SQL, jobs.FAIL_SQL):
            self.assertIn(jobs.FENCE_SQL, sql); self.assertTrue(sql.startswith('UPDATE rb_jobs.jobs SET '))
            self.assertIn(' RETURNING id', sql); self.assertEqual(sql.count('WHERE'), 1)
        tx = FakeTx(); jobs.claim(tx, 'worker-a', 30)
        self.assertEqual(jobs.commit_stage(tx, JOB, 'worker-a', 1), JOB)
        self.assertEqual(tx.params[-1], (JOB, 'worker-a', 1))
        self.assertEqual(tx.statements()[-1], jobs.COMMIT_STAGE_SQL)

    def test_zero_affected_rows_raises_lease_lost_for_every_fenced_write(self):  # selection test 4 zero rows (M3)
        rng = random.Random(1)
        for call in (lambda tx: jobs.commit_stage(tx, JOB, 'worker-a', 1),
                     lambda tx: jobs.renew(tx, JOB, 'worker-a', 1, 10),
                     lambda tx: jobs.fail(tx, JOB, 'worker-a', 1, 0, rng)):
            for wrong in ('owner', 'epoch', 'expired', 'never_leased'):
                tx = FakeTx()
                if wrong != 'never_leased': jobs.claim(tx, 'worker-a', 30)
                if wrong == 'owner': tx.job['lease_owner'] = 'worker-b'
                if wrong == 'epoch': tx.job['lease_epoch'] = 2
                if wrong == 'expired': tx.job['lease_expired'] = True
                before = len(tx.events)
                with self.assertRaises(LeaseLost): call(tx)
                self.assertEqual(len(tx.events), before + 1, 'exactly one fenced statement, no retry')
                self.assertNotEqual(tx.job['state'], 'done')

    def test_stale_worker_drill_epoch_n_loses_to_epoch_n_plus_one(self):  # selection test 5 (M3)
        tx = FakeTx()
        (first,) = jobs.claim(tx, 'worker-a', 30)
        self.assertEqual(first.epoch, 1)
        tx.job['lease_expired'] = True
        (second,) = jobs.claim(tx, 'worker-b', 30)
        self.assertEqual((second.owner, second.epoch), ('worker-b', 2))
        with self.assertRaises(LeaseLost): jobs.commit_stage(tx, JOB, first.owner, first.epoch)
        with self.assertRaises(LeaseLost): jobs.renew(tx, JOB, first.owner, first.epoch, 10)
        with self.assertRaises(LeaseLost): jobs.fail(tx, JOB, first.owner, first.epoch, first.attempts, random.Random(0))
        self.assertEqual(tx.job['state'], 'leased'); self.assertEqual(tx.job['lease_owner'], 'worker-b')
        self.assertEqual(tx.statements(), [jobs.CLAIM_SQL, jobs.CLAIM_SQL, jobs.COMMIT_STAGE_SQL, jobs.RENEW_SQL, jobs.FAIL_SQL])
        self.assertFalse(any('rb_publication' in s or 'heads' in s or 'INSERT' in s or 'DELETE' in s for s in tx.statements()))
        self.assertEqual(jobs.commit_stage(tx, JOB, second.owner, second.epoch), JOB)
        self.assertEqual(tx.job['state'], 'done')

class OutboxAndCrashTests(unittest.TestCase):
    def test_enqueue_inserts_outbox_then_job_in_one_transaction(self):  # correction (3)
        tx = FakeTx()
        self.assertEqual(jobs.Outbox.enqueue(tx, 'index', OUTBOX, JOB), OUTBOX)
        self.assertEqual(tx.statements(), [jobs.OUTBOX_INSERT_SQL, jobs.JOB_INSERT_SQL])
        self.assertEqual(tx.params, [(OUTBOX, 'index'), (JOB, OUTBOX, jobs.DEFAULT_MAX_ATTEMPTS)])
        self.assertIn('INSERT INTO rb_jobs.outbox(id,effect_kind)', jobs.OUTBOX_INSERT_SQL)
        self.assertIn('INSERT INTO rb_jobs.jobs(id,outbox_id,max_attempts)', jobs.JOB_INSERT_SQL)
        self.assertEqual(jobs.DEFAULT_MAX_ATTEMPTS, 8)
        for args in [('', OUTBOX, JOB), ('x' * 129, OUTBOX, JOB), ('index', 'not-a-uuid', JOB), ('index', OUTBOX, 7),
                     ('index', OUTBOX, JOB, 0), ('index', OUTBOX, JOB, 65), ('index', OUTBOX, JOB, True)]:
            tx = FakeTx()
            with self.assertRaises(ValueError): jobs.Outbox.enqueue(tx, *args)
            self.assertEqual(tx.events, [])

    def test_crash_between_outbox_insert_and_job_insert_propagates_without_compensation(self):  # test 6 boundary b
        tx = FakeTx(); tx.fail_on = jobs.JOB_INSERT_SQL
        with self.assertRaises(RuntimeError): jobs.Outbox.enqueue(tx, 'index', OUTBOX, JOB)
        self.assertEqual(tx.statements(), [jobs.OUTBOX_INSERT_SQL, jobs.JOB_INSERT_SQL])
        tx = FakeTx(); tx.fail_on = jobs.OUTBOX_INSERT_SQL
        with self.assertRaises(RuntimeError): jobs.Outbox.enqueue(tx, 'index', OUTBOX, JOB)
        self.assertEqual(tx.statements(), [jobs.OUTBOX_INSERT_SQL])
        self.assertFalse(hasattr(tx, 'rollback')); self.assertFalse(hasattr(tx, 'commit'))

    def test_crash_at_stage_commit_propagates_without_compensation(self):  # test 6 boundary c
        tx = FakeTx(); jobs.claim(tx, 'worker-a', 30); tx.fail_on = jobs.COMMIT_STAGE_SQL
        with self.assertRaises(RuntimeError): jobs.commit_stage(tx, JOB, 'worker-a', 1)
        self.assertEqual(tx.statements(), [jobs.CLAIM_SQL, jobs.COMMIT_STAGE_SQL])
        self.assertEqual(tx.job['state'], 'leased')
        tx.fail_on = jobs.CLAIM_SQL
        with self.assertRaises(RuntimeError): jobs.claim(tx, 'worker-b', 30)
        self.assertEqual(tx.statements()[-1], jobs.CLAIM_SQL)

class BackoffTests(unittest.TestCase):
    def test_backoff_bounded_with_injected_jitter(self):
        rng = random.Random(42); expected = random.Random(42)
        for attempts in (0, 1, 5, 9, 40, 10 ** 6):
            base = min(jobs.BACKOFF_CAP_SECONDS, jobs.BACKOFF_BASE_SECONDS * 2 ** min(attempts, 30))
            self.assertEqual(jobs.backoff_seconds(attempts, rng), base + expected.uniform(0.0, jobs.BACKOFF_JITTER_SECONDS))
        self.assertLessEqual(jobs.backoff_seconds(10 ** 6, rng), jobs.BACKOFF_CAP_SECONDS + jobs.BACKOFF_JITTER_SECONDS)
        for bad in [(-1, rng), ('1', rng), (1, None), (1, random)]:
            with self.assertRaises(ValueError): jobs.backoff_seconds(*bad)

    def test_fail_retries_until_ceiling_then_dead_letters(self):
        self.assertIn("CASE WHEN attempts+1>=max_attempts THEN 'dead' ELSE 'ready' END", jobs.FAIL_SQL)
        self.assertIn('attempts=attempts+1', jobs.FAIL_SQL)
        tx = FakeTx(max_attempts=3); rng = random.Random(7)
        outcomes = []
        for expected_epoch in (1, 2, 3):
            (lease,) = jobs.claim(tx, 'worker-a', 30)
            self.assertEqual(lease.epoch, expected_epoch)
            outcomes.append(jobs.fail(tx, JOB, lease.owner, lease.epoch, lease.attempts, rng))
            self.assertLessEqual(0.0, tx.params[-1][0]); self.assertIsInstance(tx.params[-1][0], float)
        self.assertEqual([o['state'] for o in outcomes], ['ready', 'ready', 'dead'])
        self.assertEqual([o['attempts'] for o in outcomes], [1, 2, 3])
        self.assertEqual(jobs.claim(tx, 'worker-a', 30), (), 'dead-lettered rows are never claimed')
        for value in bound_values(tx): self.assertNotIsInstance(value, datetime)

if __name__ == '__main__': unittest.main()
