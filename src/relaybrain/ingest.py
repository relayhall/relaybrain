"""The ingest worker of the default store (default store N5; design section 8.3, "Worker").

The worker is its own process under its own writer role (relaybrain_ingest), on its own connection, never part of the
lifecycle singleton. One cycle:

1. poll: the source lists its changes since the stored watermarks (connectors/relayhall.py); each change becomes ONE
   outbox row and job (jobs.enqueue_once, ids derived from (kind, id, upstream marker)), so a re-poll, the overlap window
   or a hundred duplicates enqueue it once; the new watermarks are stored only after the enqueue committed;
2. work: claim up to N jobs (fenced leases, FOR UPDATE SKIP LOCKED), fetch each item NOW from the source (the job holds no
   payload: nothing of the content waits in the queue, so an erasure never misses a queued copy), and publish it through
   the S2 path (publication.Pipeline) with the job's fence: the job completes in the same transaction as the write, so
   a crash before the commit leaves the job to be claimed again and a crash after it leaves it done; a worker whose lease
   expired and was taken over writes nothing (LeaseLost). A refusal that will not change on retry (withheld, erased,
   unparseable) completes the job without a write; anything else fails it (fenced, bounded backoff, dead at the ceiling).

Every cycle starts with an orphan scrub of the CAS root's legacy flat layout (blobstore.CasWriter.scrub): a file
`<root>/<h>` with no committed row, which no erasure plan could name, is removed under the per-digest lock once it is
older than any write transaction. The writers now write the sharded layout (`<root>/sha256/..`, document-door design
6.1), and the scrub never lists or removes anything there: a worker killed inside a write transaction leaves an orphan
that `relaybrain cas reconcile` reports and only the governed `relaybrain cas reclaim` removes, with a ledger receipt
(design 6.2).

The watermark state is a small JSON file written atomically (temporary file, fsync, rename): losing it costs a re-poll,
which enqueues nothing new (step 1).
"""
import hashlib
import json
import os
import random
import re
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .foundation import parser
from .foundation.postgres import jobs, publication
from .foundation.postgres.protocols import LeaseLost
from .foundation.postgres.transaction_bridge import SETUP, _Transaction

ID_NAMESPACE = 'relaybrain/ingest/1'
FINAL = (publication.Withheld, publication.ErasedReference, publication.ChunkerMismatch, parser.ParseRefused)


def effect_kind(deployment_id: str, change) -> str:
    """The job's effect: 'ingest/<deployment>/<kind>/<id>' (at most 128 characters), so a worker claims its own only."""
    return 'ingest/%s/%s' % (deployment_id, change.effect_kind)


def change_ids(deployment_id: str, change) -> tuple[str, str]:
    """(outbox id, job id) of one upstream change: the same change always names the same rows."""
    base = '\x00'.join((ID_NAMESPACE, deployment_id, change.kind, change.id, change.marker))
    outbox = hashlib.sha256((base + '\x00outbox').encode('utf-8')).hexdigest()[:32]
    job = hashlib.sha256((base + '\x00job').encode('utf-8')).hexdigest()[:32]
    return str(uuid.UUID(hex=outbox)), str(uuid.UUID(hex=job))


class StateFile:
    """The source's watermarks as one JSON object, replaced atomically."""

    def __init__(self, path):
        self.path = Path(path)

    def read(self) -> dict:
        try:
            value = json.loads(self.path.read_text(encoding='utf-8'))
        except FileNotFoundError:
            return {}
        if not isinstance(value, dict) or not all(isinstance(k, str) and (v is None or isinstance(v, str))
                                                  for k, v in value.items()):
            raise ValueError('ingest state shape')
        return value

    def write(self, state: dict) -> None:
        descriptor, temporary = tempfile.mkstemp(prefix='.state-', dir=self.path.parent)
        try:
            with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
                json.dump(state, handle, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise


@dataclass
class CycleResult:
    enqueued: int = 0
    seen: int = 0
    outcomes: list = field(default_factory=list)       # (effect_kind, action or refusal reason)
    failed: list = field(default_factory=list)         # (effect_kind, error class name)


class IngestWorker:
    """Poll a source, enqueue its changes once, and publish claimed jobs through the S2 path."""

    def __init__(self, connection, pipeline: publication.Pipeline, source, state: StateFile, *, owner: str,
                 lease_seconds: float = 120.0, rng=None, scrub_min_age: float | None = None):
        self.connection = connection
        self.pipeline = pipeline
        self.source = source
        self.state = state
        self.owner = owner
        self.lease_seconds = lease_seconds
        self.rng = rng or random.Random()
        self.scrub_min_age = scrub_min_age
        self.scrubbed = None                 # the counts of the last scrub

    def _tx(self, body):
        with self.connection.transaction():
            cursor = self.connection.cursor()
            for statement in SETUP:
                cursor.execute(statement)
            return body(_Transaction(cursor))

    def enqueue(self, changes) -> int:
        def body(tx):
            count = 0
            for change in changes:
                outbox, job = change_ids(self.pipeline.deployment_id, change)
                count += jobs.enqueue_once(tx, effect_kind(self.pipeline.deployment_id, change), outbox, job)
            return count
        return self._tx(body) if changes else 0

    def poll(self) -> tuple[int, int]:
        """(changes seen, jobs enqueued); the watermarks move only after the enqueue committed."""
        changes, state = self.source.changes(self.state.read())
        enqueued = self.enqueue(changes)
        self.state.write(state)
        return len(changes), enqueued

    def work(self, limit: int = 10) -> CycleResult:
        result = CycleResult()
        prefix = 'ingest/%s/' % self.pipeline.deployment_id
        leases = self._tx(lambda tx: jobs.claim(tx, self.owner, self.lease_seconds, limit, kind_prefix=prefix))
        for lease in leases:
            fence = (lease.job_id, self.owner, lease.epoch)
            try:
                if not lease.effect_kind.startswith(prefix):
                    raise ValueError('a job of another deployment')
                item = self.source.fetch(lease.effect_kind[len(prefix):])
                outcome = self.pipeline.publish(item, fence=fence)
                result.outcomes.append((lease.effect_kind, outcome.action))
            except LeaseLost:
                result.failed.append((lease.effect_kind, 'LeaseLost'))      # another worker owns it now
            except FINAL as refusal:
                try:
                    self._tx(lambda tx: jobs.commit_stage(tx, *fence))
                    result.outcomes.append((lease.effect_kind, 'refused:' + getattr(refusal, 'reason', type(refusal).__name__)))
                except LeaseLost:
                    result.failed.append((lease.effect_kind, 'LeaseLost'))
            except Exception as error:
                result.failed.append((lease.effect_kind, type(error).__name__))
                try:
                    self._tx(lambda tx: jobs.fail(tx, lease.job_id, self.owner, lease.epoch, lease.attempts, self.rng))
                except LeaseLost:
                    pass
        return result

    def scrub(self) -> dict:
        """Remove legacy flat CAS files with no committed row (blobstore.CasWriter.scrub, under the erasure lock). The
        sharded tree is left to reconcile and the governed reclaim."""
        options = {} if self.scrub_min_age is None else {'min_age': self.scrub_min_age}
        writer = self.pipeline.cas_writer
        candidates, temporary = writer.scan(**options)           # listed with no transaction open
        counts = self._tx(lambda tx: writer.scrub(tx, candidates=candidates, **options))
        counts['temporary'] += temporary
        self.scrubbed = counts
        return counts

    def cycle(self, limit: int = 10) -> CycleResult:
        """One cycle: scrub legacy flat orphans, poll, work."""
        self.scrub()
        seen, enqueued = self.poll()
        result = self.work(limit)
        result.seen, result.enqueued = seen, enqueued
        return result


# ---- Slice DD-4: Governed post-commit document digestion (design sections 6.3, 7.5, 9.1) ----------------------------

# A document-digest job names its document: effect_kind 'documents/digest/<deployment>/doc/<32 hex>' (90 of the 128
# characters 0009 allows; 0022's outbox door lets the governor write 'documents/...'). So max_attempts counts per
# document, a failure dead-marks only the job's own document, and a worker claims only its own deployment's jobs.
DOC_DIGEST_KIND_PREFIX = 'documents/digest/'
# The unbound signal an earlier governor wrote (no ref, no deployment): claimed only to fan out into bound jobs.
DOC_OUTBOX_KIND = 'document-digest'
DOC_DEFER_SECONDS = 5.0                              # a job whose document another lease holds waits this long
DOC_LOCK_NAMESPACE = 'relaybrain/document-digest/1'
DOC_MIN_FREE_BYTES_FLOOR = 1024 * 1024 * 1024        # 1 GiB floor (§13)
DOC_MIN_FREE_BYTES_DEFAULT = 2 * 1024 * 1024 * 1024  # 2 GiB default (§13)
DOC_DIGEST_TIMEOUT_SECONDS = 1800.0
DOC_DIGEST_MAX_ATTEMPTS = 3
DOC_MAX_DERIVED_BYTES = 16 * 1024 * 1024             # 16 MiB head ceiling (§2.2)
TEXT_ORIGINAL_MEDIA_TYPES = frozenset(('text/markdown', 'text/plain'))
DOC_ABSENT_REASONS = frozenset((
    'unsupported',
    'parse-error',
    'empty-result',
    'needs-ocr',
    'timeout',
    'structure-limit',
    'active-content',
    'encrypted',
    'parser-unavailable',
    'worker-crash',
    'store-full',
    'retired',
    'dead',
))


def _default_free_bytes(path: str | Path) -> int:
    import shutil
    target = Path(path)
    if not target.exists():
        target = target.parent
    return int(shutil.disk_usage(target).free)


def _fence_result_text(value: str) -> str:
    return value.replace('\x00', '')


def format_search_result_item(
    *,
    ref: str,
    title: str,
    snippet: str,
    kind: str,
    category: str,
    compartment_id: str,
    compartment_label: str,
    score: float,
) -> dict[str, object]:
    """Build a selector-v2 search result item, adding 'original' on derived document-text hits (§9.1)."""
    item: dict[str, object] = {
        'ref': ref,
        'title': _fence_result_text(title[:400]),
        'snippet': _fence_result_text(snippet[:380]),
        'contentKind': kind,
        'category': category,
        'compartment': {'id': compartment_id, 'label': compartment_label[:128]},
        'score': score,
    }
    if category == 'relaybrain:document-text' and ref.endswith('.text'):
        item['original'] = ref[:-5]
    return item


@dataclass(frozen=True)
class DocumentsDigestSettings:
    """Runtime settings for post-commit document digestion (§4, §7.5, §7.6, §13)."""

    ocr: bool = True
    digest_timeout_seconds: float = DOC_DIGEST_TIMEOUT_SECONDS
    min_free_bytes: int = DOC_MIN_FREE_BYTES_DEFAULT
    max_attempts: int = DOC_DIGEST_MAX_ATTEMPTS
    max_derived_bytes: int = DOC_MAX_DERIVED_BYTES

    def __post_init__(self) -> None:
        if type(self.min_free_bytes) is not int or self.min_free_bytes < DOC_MIN_FREE_BYTES_FLOOR:
            raise ValueError('documents.min_free_bytes must be at least 1 GiB')
        if not isinstance(self.ocr, bool):
            raise ValueError('documents.ocr must be a boolean')
        if not isinstance(self.digest_timeout_seconds, (int, float)) or self.digest_timeout_seconds <= 0:
            raise ValueError('documents.digest_timeout_seconds must be > 0')
        if type(self.max_attempts) is not int or not (1 <= self.max_attempts <= 64):
            raise ValueError('documents.max_attempts must be in 1..64')
        if type(self.max_derived_bytes) is not int or not (1 <= self.max_derived_bytes <= DOC_MAX_DERIVED_BYTES):
            raise ValueError('documents.max_derived_bytes must be in 1..16777216')


_DOC_REF_RE = re.compile(r'doc/[0-9a-f]{32}')


def document_digest_kind(deployment_id: str, ref: str) -> str:
    """The effect_kind of one document's digest job: 'documents/digest/<deployment>/<ref>'."""
    dep = str(uuid.UUID(str(deployment_id)))
    if not isinstance(ref, str) or _DOC_REF_RE.fullmatch(ref) is None:
        raise ValueError('not a document reference')
    return '%s%s/%s' % (DOC_DIGEST_KIND_PREFIX, dep, ref)


def document_digest_ref(effect_kind: str, deployment_id: str) -> str | None:
    """The document a bound job names, or None when the kind is not one of this deployment's bound digest jobs."""
    prefix = '%s%s/' % (DOC_DIGEST_KIND_PREFIX, str(uuid.UUID(str(deployment_id))))
    if not isinstance(effect_kind, str) or not effect_kind.startswith(prefix):
        return None
    ref = effect_kind[len(prefix):]
    return ref if _DOC_REF_RE.fullmatch(ref) is not None else None


def document_lock_key(deployment_id: str, ref: str) -> int:
    """The session advisory lock key of one document's digestion (a signed 64-bit integer from a digest)."""
    digest = hashlib.sha256('\x00'.join((DOC_LOCK_NAMESPACE, str(uuid.UUID(str(deployment_id))), ref)).encode('utf-8')).digest()
    return int.from_bytes(digest[:8], 'big', signed=True)


def enqueue_document_digest(tx, deployment_id: str, ref: str, *, effect_id: str | None = None,
                            max_attempts: int = DOC_DIGEST_MAX_ATTEMPTS) -> str:
    """Enqueue one document's digest job (outbox row + job row, max_attempts = 3, §7.5)."""
    oid = str(effect_id or uuid.uuid4())
    jid = str(uuid.uuid5(uuid.NAMESPACE_URL, f'document-digest-job:{oid}'))
    jobs.enqueue_once(tx, document_digest_kind(deployment_id, ref), oid, jid, max_attempts=max_attempts)
    return jid


def adopt_document_digest_outbox(tx, *, max_attempts: int = DOC_DIGEST_MAX_ATTEMPTS) -> int:
    """Adopt the governor's document-digest outbox rows (bound 'documents/digest/...' and the legacy unbound
    'document-digest') that have no job yet into rb_jobs.jobs with max_attempts = 3."""
    if type(max_attempts) is not int or not (1 <= max_attempts <= 64):
        raise ValueError('max_attempts out of bounds')
    cur = tx.execute(
        """SELECT o.id AS id
             FROM rb_jobs.outbox o
             LEFT JOIN rb_jobs.jobs j ON j.outbox_id = o.id
            WHERE (o.effect_kind = %s OR left(o.effect_kind, %s) = %s)
              AND j.id IS NULL
            ORDER BY o.created_at, o.id""",
        (DOC_OUTBOX_KIND, len(DOC_DIGEST_KIND_PREFIX), DOC_DIGEST_KIND_PREFIX),
    )
    oids: list[str] = []
    while True:
        row = cur.fetchone()
        if row is None:
            break
        oids.append(str(row['id']))
    adopted = 0
    for oid in oids:
        jid = str(uuid.uuid5(uuid.NAMESPACE_URL, f'document-digest-job:{oid}'))
        ins = tx.execute(
            """INSERT INTO rb_jobs.jobs (id, outbox_id, max_attempts)
               VALUES (%s, %s, %s)
               ON CONFLICT (outbox_id) DO NOTHING
               RETURNING id""",
            (jid, oid, max_attempts),
        ).fetchone()
        if ins is not None:
            adopted += 1
    return adopted


def _is_retired_admission_refusal(exc: BaseException) -> bool:
    code = getattr(exc, 'sqlstate', None)
    if code in ('42501', '55000', '55006'):
        return True
    cause = getattr(exc, '__cause__', None)
    return bool(cause is not None and getattr(cause, 'sqlstate', None) in ('42501', '55000', '55006'))


class EmbeddingNotConfigured(RuntimeError):
    """A write target (an active or building generation) exists but this worker has no embedding pipeline: the derived
    text would be keyword-indexed and never embedded, so the job fails instead (fail closed; configure `embedding`)."""


class DocumentDigestWorker:
    """Post-commit document digestion worker running as relaybrain_ingest (§6.3, §7.5, §9.1).

    Each document-digest job names its document (effect_kind 'documents/digest/<deployment>/<ref>'). A lease digests
    only that document, under a session advisory lock on it, so two leases (or two processes) never digest one
    document at once: the second job waits (DOC_DEFER_SECONDS, no attempt counted). The document's current state is read
    through rb_documents.ingest_candidates(uuid, text) and the outcome recorded only through
    rb_documents.record_digestion(...) (proposal 0023_documents_ingest_door), which refuses any write to a document that
    is not a digestion candidate. Derived .text heads go through the S2 CAS/head/revision/lexical_chunks path and, under
    every write target, chunk rows and projections (the embedding pipeline).
    """

    def __init__(
        self,
        connection,
        deployment_id: str,
        *,
        cas_root: str | Path | None = None,
        cas_backend=None,
        digester_client,
        pipeline: publication.Pipeline | None = None,
        config: DocumentsDigestSettings | None = None,
        owner: str = 'document-digest-worker',
        free_bytes_fn=None,
        rng=None,
        defer_seconds: float = DOC_DEFER_SECONDS,
    ) -> None:
        self.connection = connection
        self.deployment_id = str(uuid.UUID(str(deployment_id)))
        self.cas_root = Path(cas_root) if cas_root is not None else None
        self.cas_writer = pipeline.cas_writer if pipeline is not None else None
        self.cas_backend = cas_backend if cas_backend is not None else (self.cas_writer.cas_backend if self.cas_writer is not None else None)
        if self.cas_root is None and self.cas_backend is None:
            raise ValueError('cas_root or cas_backend required')
        self.digester_client = digester_client
        self.pipeline = pipeline
        self.config = config or DocumentsDigestSettings()
        self.owner = owner
        self.free_bytes_fn = free_bytes_fn or _default_free_bytes
        self.rng = rng or random.Random()
        self.defer_seconds = float(defer_seconds)

    def _writer(self):
        if self.cas_writer is None:
            from .foundation import blobstore
            self.cas_writer = blobstore.CasWriter(self.cas_root, cas_backend=self.cas_backend)
        return self.cas_writer

    def _tx(self, body):
        with self.connection.transaction():
            cursor = self.connection.cursor()
            for statement in SETUP:
                cursor.execute(statement)
            return body(_Transaction(cursor))

    _CANDIDATE_SQL = (
        'SELECT ref, compartment_id::text AS compartment_id, content_sha256, title, byte_length, media_type, page_count,'
        ' digestion_state, review_paused, quarantine_sha256, released_sha256'
        ' FROM rb_documents.ingest_candidates(%s, %s)'
    )

    def _candidate(self, ref: str) -> dict[str, object] | None:
        """The document as a digestion candidate now, or None (finished, paused, quarantined awaiting release, retired)."""
        def read(tx):
            row = tx.execute(self._CANDIDATE_SQL, (self.deployment_id, ref)).fetchone()
            return dict(row) if row is not None else None

        return self._tx(read)

    def _try_lock(self, ref: str) -> bool:
        key = document_lock_key(self.deployment_id, ref)
        row = self._tx(lambda tx: tx.execute('SELECT pg_try_advisory_lock(%s) AS locked', (key,)).fetchone())
        return bool(row['locked'] if isinstance(row, dict) else row[0])

    def _unlock(self, ref: str) -> None:
        key = document_lock_key(self.deployment_id, ref)
        self._tx(lambda tx: tx.execute('SELECT pg_advisory_unlock(%s) AS unlocked', (key,)).fetchone())

    _DEFER_SQL = (
        "UPDATE rb_jobs.jobs SET state='ready', lease_owner=NULL, lease_until=NULL,"
        " next_attempt_at=clock_timestamp() + make_interval(secs => %s) " + jobs.FENCE_SQL + ' RETURNING id'
    )

    def _defer(self, fence: tuple[str, str, int]) -> None:
        """Give the lease back without counting an attempt: another lease holds this document."""
        job_id, owner, epoch = fence
        row = self._tx(lambda tx: tx.execute(self._DEFER_SQL, (self.defer_seconds, job_id, owner, epoch)).fetchone())
        if row is None:
            raise LeaseLost(job_id)

    def _write_targets(self, tx):
        """The write targets of this transaction (reembedding.write_targets, under the pointer lock). With no embedding
        pipeline and at least one target, refuse: the derived text would never be embedded (EmbeddingNotConfigured)."""
        from .foundation.postgres import reembedding
        targets = reembedding.write_targets(tx, self.deployment_id)
        if self.pipeline is None and len(targets):
            raise EmbeddingNotConfigured('a write target exists and this worker has no embedding pipeline')
        return targets

    def _record_outcome_and_finish(
        self,
        fence: tuple[str, str, int],
        *,
        ref: str,
        digestion_state: str,
        review_paused: bool = False,
        quarantine_sha256: str | None = None,
        quarantine_length: int | None = None,
        derived_ref: str | None = None,
        derived_sha256: str | None = None,
        enriched_by: str | None = None,
        page_count: int | None = None,
    ) -> bool:
        def body(tx):
            jobs.commit_stage(tx, *fence)
            row = tx.execute(
                'SELECT rb_documents.record_digestion(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) AS recorded',
                (
                    self.deployment_id,
                    ref,
                    digestion_state,
                    review_paused,
                    quarantine_sha256,
                    quarantine_length,
                    derived_ref,
                    derived_sha256,
                    enriched_by,
                    page_count,
                ),
            ).fetchone()
            return bool(row['recorded'] if isinstance(row, dict) else row[0])

        return self._tx(body)

    def _fail_lease(self, lease, ref: str) -> str:
        """Fail the job (fenced, bounded backoff); at max_attempts the job's OWN document becomes absent:dead."""
        def body(tx):
            failed_info = jobs.fail(tx, lease.job_id, self.owner, lease.epoch, lease.attempts, self.rng)
            state = str(failed_info['state'])
            # only a document that is still a candidate (so not paused: the door refuses to lift a pause) is marked
            if state == 'dead' and tx.execute(self._CANDIDATE_SQL, (self.deployment_id, ref)).fetchone() is not None:
                tx.execute(
                    'SELECT rb_documents.record_digestion(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) AS recorded',
                    (self.deployment_id, ref, 'absent:dead', False, None, None, None, None, None, None),
                ).fetchone()
            return state

        return self._tx(body)

    _OPEN_JOB_SQL = (
        'SELECT 1 AS open FROM rb_jobs.jobs j JOIN rb_jobs.outbox o ON o.id=j.outbox_id'
        " WHERE o.effect_kind=%s AND j.state IN ('ready','leased') LIMIT 1"
    )

    def _fan_out_legacy(self, fence: tuple[str, str, int]) -> int:
        """A legacy unbound 'document-digest' job: enqueue one bound job per candidate of this deployment that has no
        open bound job, and complete the legacy job in the same transaction."""
        def body(tx):
            jobs.commit_stage(tx, *fence)
            cur = tx.execute(self._CANDIDATE_SQL, (self.deployment_id, None))
            refs = []
            while True:
                row = cur.fetchone()
                if row is None:
                    break
                refs.append(str(row['ref']))
            count = 0
            for ref in refs:
                if tx.execute(self._OPEN_JOB_SQL, (document_digest_kind(self.deployment_id, ref),)).fetchone() is None:
                    enqueue_document_digest(tx, self.deployment_id, ref, max_attempts=self.config.max_attempts)
                    count += 1
            return count

        return self._tx(body)

    def cycle(self, *, limit: int = 10) -> dict[str, object]:
        """Adopt pending document-digest outbox rows, claim up to `limit` of this deployment's jobs, and digest each
        job's own document."""
        from . import digester as digester_mod

        adopted = self._tx(lambda tx: adopt_document_digest_outbox(tx, max_attempts=self.config.max_attempts))
        prefix = '%s%s/' % (DOC_DIGEST_KIND_PREFIX, self.deployment_id)
        leases = list(self._tx(
            lambda tx: jobs.claim(tx, self.owner, self.config.digest_timeout_seconds, limit, kind_prefix=prefix)
        ))
        if len(leases) < limit:
            leases += list(self._tx(
                lambda tx: jobs.claim(tx, self.owner, self.config.digest_timeout_seconds, limit - len(leases),
                                      kind_prefix=DOC_OUTBOX_KIND)
            ))
        completed = 0
        failed = 0
        outcomes: list[tuple[str, str]] = []
        for lease in leases:
            fence = (lease.job_id, self.owner, lease.epoch)
            if lease.effect_kind == DOC_OUTBOX_KIND:
                try:
                    outcomes.append((lease.job_id, 'fanout:%d' % self._fan_out_legacy(fence)))
                    completed += 1
                except LeaseLost:
                    failed += 1
                    outcomes.append((lease.job_id, 'LeaseLost'))
                continue
            doc_ref = document_digest_ref(lease.effect_kind, self.deployment_id)
            if doc_ref is None:
                # claimed by this deployment's prefix but not a document reference: completed, never retried
                self._tx(lambda tx, f=fence: jobs.commit_stage(tx, *f))
                completed += 1
                outcomes.append((lease.job_id, 'refused:kind'))
                continue
            if not self._try_lock(doc_ref):
                try:
                    self._defer(fence)
                    outcomes.append((doc_ref, 'deferred'))
                except LeaseLost:
                    failed += 1
                    outcomes.append((doc_ref, 'LeaseLost'))
                continue
            try:
                candidate = self._candidate(doc_ref)
                if candidate is None:
                    self._tx(lambda tx, f=fence: jobs.commit_stage(tx, *f))
                    completed += 1
                    outcomes.append((doc_ref, 'noop'))
                    continue
                try:
                    outcome = self._process_candidate(candidate, fence=fence)
                    completed += 1
                    outcomes.append((doc_ref, outcome))
                except LeaseLost:
                    failed += 1
                    outcomes.append((doc_ref, 'LeaseLost'))
                except (digester_mod.DigesterBusyError, digester_mod.DigesterProtocolError) as exc:
                    failed += 1
                    state = self._fail_lease(lease, doc_ref)
                    outcomes.append((doc_ref, 'absent:dead' if state == 'dead' else f'retry:{type(exc).__name__}'))
                except Exception as exc:
                    failed += 1
                    state = self._fail_lease(lease, doc_ref)
                    outcomes.append((doc_ref, 'absent:dead' if state == 'dead' else f'retry:{type(exc).__name__}'))
            finally:
                self._unlock(doc_ref)
        return {
            'adopted': adopted,
            'claimed': len(leases),
            'completed': completed,
            'failed': failed,
            'outcomes': outcomes,
        }

    def _process_candidate(self, candidate: dict[str, object], *, fence: tuple[str, str, int]) -> str:
        from . import digest_prescan, digester as digester_mod, parsers as parsers_mod
        from .foundation import chunker
        from .foundation.postgres import cas_files, chunks as chunk_rows, reembedding, revisions

        doc_ref = str(candidate['ref'])
        media_type = str(candidate['media_type'])
        orig_sha = str(candidate['content_sha256'])
        released_sha256 = candidate.get('released_sha256')

        if media_type in TEXT_ORIGINAL_MEDIA_TYPES:
            if self.cas_backend is not None:
                raw_bytes = self.cas_backend.get(orig_sha)[:DOC_MAX_DERIVED_BYTES + 1]
            else:
                with cas_files.open_cas_file(self.cas_root, orig_sha) as handle:
                    raw_bytes = handle.read(DOC_MAX_DERIVED_BYTES + 1)
            if hashlib.sha256(raw_bytes).hexdigest() != orig_sha:
                raise RuntimeError('CAS digest mismatch on text original')
            try:
                text = raw_bytes.decode('utf-8')
            except UnicodeDecodeError:
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:parse-error')
                return 'absent:parse-error'
            if '\x00' in text or not text.strip():
                reason = 'parse-error' if '\x00' in text else 'empty-result'
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state=f'absent:{reason}')
                return f'absent:{reason}'

            # §7.5: a released re-run publishes only the text the owner released; anything else is quarantined again
            # with its new commitment. Not released: the full-text secret pre-scan decides.
            if released_sha256 is not None:
                requarantine = orig_sha != released_sha256
            else:
                requarantine = digest_prescan.secret_rule(text) is not None
            if requarantine:
                self._record_outcome_and_finish(
                    fence,
                    ref=doc_ref,
                    digestion_state='quarantined',
                    review_paused=True,
                    quarantine_sha256=orig_sha,
                    quarantine_length=len(raw_bytes),
                )
                return 'quarantined'

            doc_item = publication.Document(
                ref=doc_ref,
                compartment=str(candidate['compartment_id']),
                title=str(candidate['title']),
                category='relaybrain:document',
                media_type=media_type,
                data=raw_bytes,
            )
            _, pieces = publication.cut(doc_item)
            vectors = self.pipeline.plan(doc_item) if (pieces and self.pipeline is not None) else {}

            def index_text_tx(tx):
                jobs.commit_stage(tx, *fence)
                targets = self._write_targets(tx)
                rec = tx.execute(
                    'SELECT rb_documents.record_digestion(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) AS recorded',
                    (
                        self.deployment_id,
                        doc_ref,
                        'done',
                        False,
                        candidate.get('quarantine_sha256'),
                        len(raw_bytes) if candidate.get('quarantine_sha256') else None,
                        None,
                        None,
                        'native-text@1',
                        None,
                    ),
                ).fetchone()
                if not bool(rec['recorded'] if isinstance(rec, dict) else rec[0]):
                    return 'retired'
                rev_row = tx.execute(
                    'SELECT id, content_sha256 FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s AND publication_version=1',
                    (self.deployment_id, doc_ref),
                ).fetchone()
                rev_id = str(rev_row['id'] if isinstance(rev_row, dict) else rev_row[0])
                for piece in pieces:
                    tx.execute(
                        publication.LEXICAL_SQL,
                        (
                            self.deployment_id,
                            rev_id,
                            piece.ordinal,
                            chunker.CHUNKER_SPEC,
                            piece.content_hash,
                            json.dumps({'end': piece.end, 'start': piece.start}, sort_keys=True),
                            piece.text,
                        ),
                    )
                if pieces and self.pipeline is not None:
                    rows = [piece.row() for piece in pieces]
                    for generation in targets:
                        staged = chunk_rows.stage(tx, self.deployment_id, rev_id, generation.id, rows, allow_active=True)
                        text_by_ord = {piece.ordinal: piece.text for piece in pieces}
                        items = [reembedding.WorkItem(r_it, text_by_ord[r_it.ordinal]) for r_it in staged]
                        reembedding.project(
                            tx,
                            generation,
                            items,
                            vectors.get(generation.embedding_fingerprint, {}),
                            self.pipeline.blobs,
                            targets=targets,
                        )
                return 'done'

            return self._tx(index_text_tx)

        # Binary original: open CAS file O_RDONLY (or fetch verified bytes from CasBackend into unlinked temp fd)
        import tempfile
        if self.cas_backend is not None:
            raw_bin = self.cas_backend.get(orig_sha)
            with tempfile.TemporaryFile() as tmp_orig:
                tmp_orig.write(raw_bin)
                tmp_orig.flush()
                tmp_orig.seek(0)
                fd = os.dup(tmp_orig.fileno())
        else:
            with cas_files.open_cas_file(self.cas_root, orig_sha) as handle:
                fd = os.dup(handle.fileno())
        try:
            try:
                parsed_res = self.digester_client.digest_fd(
                    fd,
                    media_type,
                    ocr=self.config.ocr,
                    timeout=self.config.digest_timeout_seconds,
                )
            except TimeoutError:
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:timeout')
                return 'absent:timeout'
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

        if isinstance(parsed_res, parsers_mod.Absent):
            reason = parsed_res.reason if parsed_res.reason in DOC_ABSENT_REASONS else 'parse-error'
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state=f'absent:{reason}')
            return f'absent:{reason}'
        if not isinstance(parsed_res, parsers_mod.Derived):
            raise digester_mod.DigesterProtocolError('unexpected digester return value')

        raw_text = parsed_res.text
        if not isinstance(raw_text, str) or '\x00' in raw_text:
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:parse-error')
            return 'absent:parse-error'
        if not raw_text.strip():
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:empty-result')
            return 'absent:empty-result'

        derived_text, cut = parsers_mod.truncate_utf8(raw_text, self.config.max_derived_bytes)
        truncated = bool(cut or parsed_res.truncated)
        derived_bytes = derived_text.encode('utf-8')
        derived_sha256 = hashlib.sha256(derived_bytes).hexdigest()
        enriched_base = (parsed_res.enriched_by or 'digester@1.0').strip() or 'digester@1.0'
        enriched_by = f'{enriched_base};truncated=true' if (truncated and 'truncated=true' not in enriched_base) else enriched_base

        # Owner review-release sha256 binding and full-text secret pre-scan (§7.5): a released re-run publishes only
        # the text the owner released (different output, clean or not, is quarantined again with its new commitment);
        # an unreleased document is quarantined on a secret hit.
        if released_sha256 is not None:
            requarantine = derived_sha256 != released_sha256
        else:
            requarantine = digest_prescan.secret_rule(derived_text) is not None
        if requarantine:
            self._record_outcome_and_finish(
                fence,
                ref=doc_ref,
                digestion_state='quarantined',
                review_paused=True,
                quarantine_sha256=derived_sha256,
                quarantine_length=len(derived_bytes),
                page_count=parsed_res.pages,
            )
            return 'quarantined'

        # Free-space floor check before writing derived CAS object (§4, §7.5 N10)
        if self.cas_root is not None or self.free_bytes_fn is not _default_free_bytes:
            free_after_write = int(self.free_bytes_fn(self.cas_root)) - len(derived_bytes)
            if free_after_write < self.config.min_free_bytes:
                self._record_outcome_and_finish(
                    fence,
                    ref=doc_ref,
                    digestion_state='absent:store-full',
                    page_count=parsed_res.pages,
                )
                return 'absent:store-full'

        derived_ref = doc_ref + '.text'
        compartment_id = str(candidate['compartment_id'])
        orig_title = str(candidate['title'])
        doc_item = publication.Document(
            ref=derived_ref,
            compartment=compartment_id,
            title=orig_title,
            category='relaybrain:document-text',
            media_type='text/plain',
            data=derived_bytes,
        )
        parsed_cut, pieces = publication.cut(doc_item)
        vectors = self.pipeline.plan(doc_item) if (pieces and self.pipeline is not None) else {}
        writer = self._writer()
        created_digest: list[str] = []

        def publish_tx(tx):
            jobs.commit_stage(tx, *fence)
            targets = self._write_targets(tx)
            if pieces and self.pipeline is not None:
                publication._check_specs(tx, self.deployment_id, targets, parsed_cut.spec)
                missing = publication._missing_vectors(tx, self.deployment_id, targets, pieces, vectors)
                if missing:
                    raise publication.TargetsChanged('%d chunk(s) of a write target have no vector' % len(missing))

            adm = tx.execute(
                'SELECT rb_documents.admit_derived_head(%s,%s,%s) AS admitted',
                (self.deployment_id, derived_ref, compartment_id),
            ).fetchone()
            admitted = bool(adm['admitted'] if isinstance(adm, dict) else adm[0])
            rec = tx.execute(
                'SELECT rb_documents.record_digestion(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) AS recorded',
                (
                    self.deployment_id,
                    doc_ref,
                    'done',
                    False,
                    candidate.get('quarantine_sha256'),
                    len(derived_bytes) if candidate.get('quarantine_sha256') else None,
                    derived_ref,
                    derived_sha256,
                    enriched_by,
                    parsed_res.pages,
                ),
            ).fetchone()
            recorded = bool(rec['recorded'] if isinstance(rec, dict) else rec[0])
            if not admitted or not recorded:
                raise publication.Withheld('original document retired, paused, or erasing')

            _, created = writer.put(tx, derived_bytes, 'text/plain')
            if created:
                created_digest.append(derived_sha256)

            existing = tx.execute(
                'SELECT publication_version, content_sha256 FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s',
                (self.deployment_id, derived_ref),
            ).fetchone()
            if existing is None:
                tx.execute(
                    """INSERT INTO rb_publication.heads(
                        deployment_id, ref, compartment_id, content_sha256, byte_length,
                        title, kind, category, publication_version, tombstoned
                    ) VALUES (%s, %s, %s, %s, %s, %s, 'docs', 'relaybrain:document-text', 1, false)""",
                    (self.deployment_id, derived_ref, compartment_id, derived_sha256, len(derived_bytes), orig_title),
                )
            rev = revisions.record(
                tx,
                self.deployment_id,
                derived_ref,
                1,
                derived_sha256,
                publication.revision_id(self.deployment_id, derived_ref, 1, derived_sha256),
            )
            for piece in pieces:
                tx.execute(
                    publication.LEXICAL_SQL,
                    (
                        self.deployment_id,
                        rev.id,
                        piece.ordinal,
                        chunker.CHUNKER_SPEC,
                        piece.content_hash,
                        json.dumps({'end': piece.end, 'start': piece.start}, sort_keys=True),
                        piece.text,
                    ),
                )
            if pieces and self.pipeline is not None:
                rows = [piece.row() for piece in pieces]
                for generation in targets:
                    staged = chunk_rows.stage(tx, self.deployment_id, rev.id, generation.id, rows, allow_active=True)
                    text_by_ord = {piece.ordinal: piece.text for piece in pieces}
                    items = [reembedding.WorkItem(r_it, text_by_ord[r_it.ordinal]) for r_it in staged]
                    reembedding.project(
                        tx,
                        generation,
                        items,
                        vectors.get(generation.embedding_fingerprint, {}),
                        self.pipeline.blobs,
                        targets=targets,
                    )
            return 'done'

        try:
            return self._tx(publish_tx)
        except Exception as exc:
            for dg in created_digest:
                writer.discard(dg)
            if isinstance(exc, publication.Withheld) or _is_retired_admission_refusal(exc):
                self._tx(lambda tx: jobs.commit_stage(tx, *fence))
                return 'absent:retired'
            raise
