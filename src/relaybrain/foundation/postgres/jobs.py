"""Outbox enqueue and fenced worker leases (S1, F:42, F:61, F:63).

Every statement runs inside a caller-supplied FreshPrimaryTransaction; this module never connects,
commits, rolls back, closes or retries (D2). Every timestamp is the PostgreSQL clock: Python binds
durations (seconds) and identities only, never a wall-clock value. Jitter comes from an injected
random.Random; there is no module-global clock or random source.

Row counting uses RETURNING id plus fetchone: id is the primary key, so a returned row means the
fence matched exactly one row and no row means it matched none (F:61 "exactly one affected row").
"""
import random
import uuid
from .protocols import FreshPrimaryTransaction, JobLease, LeaseLost

DEFAULT_MAX_ATTEMPTS = 8
MAX_ATTEMPTS_CEILING = 64
OWNER_MAX = 256
EFFECT_KIND_MAX = 128
LEASE_SECONDS_MAX = 3600
CLAIM_LIMIT_MAX = 100
BACKOFF_BASE_SECONDS = 1.0
BACKOFF_CAP_SECONDS = 300.0
BACKOFF_JITTER_SECONDS = 1.0

STATE_READY = 'ready'
STATE_LEASED = 'leased'
STATE_DONE = 'done'
STATE_DEAD = 'dead'

OUTBOX_INSERT_SQL = "INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,%s) RETURNING id"
JOB_INSERT_SQL = "INSERT INTO rb_jobs.jobs(id,outbox_id,max_attempts) VALUES(%s,%s,%s) RETURNING id"
# Idempotent enqueue (N5): a source that names the same upstream change twice (a re-poll, an overlap window, 100
# duplicates) gets one outbox row and one job; the ids are the caller's, derived from the change.
OUTBOX_ONCE_SQL = "INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,%s) ON CONFLICT (id) DO NOTHING RETURNING id"
OUTBOX_EXISTING_SQL = "SELECT effect_kind FROM rb_jobs.outbox WHERE id=%s"
JOB_ONCE_SQL = "INSERT INTO rb_jobs.jobs(id,outbox_id,max_attempts) VALUES(%s,%s,%s) ON CONFLICT (outbox_id) DO NOTHING RETURNING id"

# F:61: lock ready/expired rows with SKIP LOCKED, then increment the epoch and set owner and
# lease_until from the database clock in the same statement of the same transaction.
CLAIM_SQL = (
    "WITH claimable AS ("
    "SELECT j.id FROM rb_jobs.jobs j"
    " WHERE (j.state='ready' AND j.next_attempt_at<=clock_timestamp())"
    " OR (j.state='leased' AND j.lease_until<=clock_timestamp())"
    " ORDER BY j.next_attempt_at LIMIT %s FOR UPDATE SKIP LOCKED) "
    "UPDATE rb_jobs.jobs j SET state='leased', lease_owner=%s, lease_epoch = lease_epoch + 1,"
    " lease_until = clock_timestamp() + make_interval(secs => %s)"
    " FROM claimable WHERE j.id=claimable.id"
    " RETURNING j.id,j.outbox_id,j.lease_epoch,j.attempts,j.max_attempts,"
    "(SELECT o.effect_kind FROM rb_jobs.outbox o WHERE o.id=j.outbox_id) AS effect_kind"
)

# The same claim restricted to jobs whose outbox effect_kind starts with a prefix (N5: one ingest worker per deployment
# claims only its own deployment's jobs; the prefix is compared as text, never as a pattern).
# Derived from CLAIM_SQL, so the claim's row lock and fence are stated once (the F:114 mutants edit CLAIM_SQL).
_CLAIM_WHERE = " WHERE (j.state='ready'"
_CLAIM_ORDER = " ORDER BY j.next_attempt_at"
assert CLAIM_SQL.count(_CLAIM_WHERE) == 1 and CLAIM_SQL.count(_CLAIM_ORDER) == 1
CLAIM_PREFIX_SQL = CLAIM_SQL.replace(
    _CLAIM_WHERE, " WHERE j.outbox_id IN (SELECT o.id FROM rb_jobs.outbox o WHERE left(o.effect_kind, %s)=%s) AND ((j.state='ready'"
).replace(_CLAIM_ORDER, ")" + _CLAIM_ORDER)

# The four-predicate fence (F:61); every stage write, renewal and failure carries all four.
FENCE_SQL = "WHERE id=%s AND lease_owner=%s AND lease_epoch=%s AND lease_until>clock_timestamp()"
COMMIT_STAGE_SQL = "UPDATE rb_jobs.jobs SET state='done', lease_owner=NULL, lease_until=NULL " + FENCE_SQL + " RETURNING id"
RENEW_SQL = "UPDATE rb_jobs.jobs SET lease_until = clock_timestamp() + make_interval(secs => %s) " + FENCE_SQL + " RETURNING id"
FAIL_SQL = (
    "UPDATE rb_jobs.jobs SET attempts=attempts+1,"
    " state=CASE WHEN attempts+1>=max_attempts THEN 'dead' ELSE 'ready' END,"
    " lease_owner=NULL, lease_until=NULL,"
    " next_attempt_at = clock_timestamp() + make_interval(secs => %s) "
    + FENCE_SQL + " RETURNING id,attempts,state"
)

def _uuid(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(what)
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ValueError(what) from None

def _owner(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= OWNER_MAX:
        raise ValueError('owner shape')
    return value

def _epoch(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError('epoch shape')
    return value

def _seconds(value: object, what: str) -> float:
    if type(value) not in (int, float) or not 0 < value <= LEASE_SECONDS_MAX:
        raise ValueError(what)
    return float(value)

def _fenced(tx: FreshPrimaryTransaction, sql: str, params: tuple) -> dict:
    row = tx.execute(sql, params).fetchone()
    if row is None:
        raise LeaseLost('fence matched no row')
    return dict(row)

class Outbox:
    """Outbox row plus its job row in one caller-owned transaction (F:42 outbox_id UNIQUE FK)."""
    __slots__ = ()

    @staticmethod
    def enqueue(tx: FreshPrimaryTransaction, effect_kind: str, outbox_id: str, job_id: str,
                max_attempts: int = DEFAULT_MAX_ATTEMPTS) -> str:
        if not isinstance(effect_kind, str) or not 1 <= len(effect_kind) <= EFFECT_KIND_MAX:
            raise ValueError('effect_kind shape')
        outbox_id = _uuid(outbox_id, 'outbox_id shape')
        job_id = _uuid(job_id, 'job_id shape')
        if type(max_attempts) is not int or not 1 <= max_attempts <= MAX_ATTEMPTS_CEILING:
            raise ValueError('max_attempts shape')
        if tx.execute(OUTBOX_INSERT_SQL, (outbox_id, effect_kind)).fetchone() is None:
            raise ValueError('outbox insert returned no row')
        if tx.execute(JOB_INSERT_SQL, (job_id, outbox_id, max_attempts)).fetchone() is None:
            raise ValueError('job insert returned no row')
        return outbox_id

def enqueue_once(tx: FreshPrimaryTransaction, effect_kind: str, outbox_id: str, job_id: str,
                 max_attempts: int = DEFAULT_MAX_ATTEMPTS) -> bool:
    """Enqueue once per outbox id: True when this call wrote the rows, False when they already existed (same kind).

    A different effect_kind under an existing outbox id is refused (ValueError): the id names one change."""
    if not isinstance(effect_kind, str) or not 1 <= len(effect_kind) <= EFFECT_KIND_MAX:
        raise ValueError('effect_kind shape')
    outbox_id = _uuid(outbox_id, 'outbox_id shape')
    job_id = _uuid(job_id, 'job_id shape')
    if type(max_attempts) is not int or not 1 <= max_attempts <= MAX_ATTEMPTS_CEILING:
        raise ValueError('max_attempts shape')
    if tx.execute(OUTBOX_ONCE_SQL, (outbox_id, effect_kind)).fetchone() is None:
        existing = tx.execute(OUTBOX_EXISTING_SQL, (outbox_id,)).fetchone()
        if existing is None or str(existing['effect_kind']) != effect_kind:
            raise ValueError('outbox id names another effect')
        return False
    if tx.execute(JOB_ONCE_SQL, (job_id, outbox_id, max_attempts)).fetchone() is None:
        raise ValueError('job insert returned no row')
    return True

def claim(tx: FreshPrimaryTransaction, owner: str, lease_seconds: float, limit: int = 1, *,
          kind_prefix: str | None = None) -> tuple[JobLease, ...]:
    """Claim up to limit ready/expired jobs for owner; returns the fence tokens for each.

    With kind_prefix, only jobs whose effect_kind starts with it (exactly, as text) are claimed."""
    owner = _owner(owner)
    seconds = _seconds(lease_seconds, 'lease_seconds shape')
    if type(limit) is not int or not 1 <= limit <= CLAIM_LIMIT_MAX:
        raise ValueError('limit shape')
    if kind_prefix is None:
        cursor = tx.execute(CLAIM_SQL, (limit, owner, seconds))
    else:
        if not isinstance(kind_prefix, str) or not 1 <= len(kind_prefix) <= EFFECT_KIND_MAX:
            raise ValueError('kind_prefix shape')
        cursor = tx.execute(CLAIM_PREFIX_SQL, (len(kind_prefix), kind_prefix, limit, owner, seconds))
    leases = []
    while True:
        row = cursor.fetchone()
        if row is None:
            break
        leases.append(JobLease(str(row['id']), str(row['outbox_id']), str(row['effect_kind']), owner,
                               int(row['lease_epoch']), int(row['attempts']), int(row['max_attempts'])))
    return tuple(leases)

def commit_stage(tx: FreshPrimaryTransaction, job_id: str, owner: str, epoch: int) -> str:
    """Fenced completion write; raises LeaseLost unless exactly one row matched (F:61)."""
    job_id = _uuid(job_id, 'job_id shape')
    return str(_fenced(tx, COMMIT_STAGE_SQL, (job_id, _owner(owner), _epoch(epoch)))['id'])

def renew(tx: FreshPrimaryTransaction, job_id: str, owner: str, epoch: int, lease_seconds: float) -> str:
    """Fenced heartbeat; the same four predicates as a stage commit (F:61 "Renewals obey the same fence")."""
    job_id = _uuid(job_id, 'job_id shape')
    seconds = _seconds(lease_seconds, 'lease_seconds shape')
    return str(_fenced(tx, RENEW_SQL, (seconds, job_id, _owner(owner), _epoch(epoch)))['id'])

def backoff_seconds(attempts: int, rng: random.Random) -> float:
    """Bounded exponential backoff plus jitter from the injected generator (F:63)."""
    if type(attempts) is not int or attempts < 0:
        raise ValueError('attempts shape')
    if not isinstance(rng, random.Random):
        raise ValueError('rng shape')
    base = min(BACKOFF_CAP_SECONDS, BACKOFF_BASE_SECONDS * (2 ** min(attempts, 30)))
    return base + rng.uniform(0.0, BACKOFF_JITTER_SECONDS)

def fail(tx: FreshPrimaryTransaction, job_id: str, owner: str, epoch: int, attempts: int, rng: random.Random) -> dict:
    """Fenced failure: attempts+1, ready after backoff or dead at the ceiling; LeaseLost if fenced out."""
    job_id = _uuid(job_id, 'job_id shape')
    delay = backoff_seconds(attempts, rng)
    row = _fenced(tx, FAIL_SQL, (delay, job_id, _owner(owner), _epoch(epoch)))
    return {'job_id': str(row['id']), 'attempts': int(row['attempts']), 'state': str(row['state'])}
