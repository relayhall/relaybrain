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
        if getattr(self.source, 'require_publication', False) is True:
            self.source.confirm_poll(state)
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
from . import parsers as _parsers_consts

TEXT_ORIGINAL_MEDIA_TYPES = _parsers_consts.TEXT_MEDIA_TYPES
DOC_ABSENT_REASONS = frozenset((
    'unsupported',
    'stored-only',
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


def _is_emulated_sql_unsupported(exc: BaseException) -> bool:
    code = getattr(exc, 'sqlstate', None) or getattr(getattr(exc, '__cause__', None), 'sqlstate', None)
    if code in ('42P01', '42883'):
        return True
    msg = str(exc)
    return 'unsupported SQL' in msg or 'Unhandled SQL' in msg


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
        asr_client_factory=None,
        local_asr_endpoint: str | None = None,
        local_asr_model: str | None = None,
        asr_ca_file: str | None = None,
        resolve_asr_secret=None,
        transcription_quota_state: StateFile | None = None,
        spend_quota_state: StateFile | None = None,
        external_daily_spend_cap_microusd: int | None = None,
        asr_microusd_per_minute: int | None = None,
        embedding_microusd_per_1k_bytes: int | None = None,
        digestion_settings_override: dict | None = None,
        ocr_config=None,
        vision_config=None,
        resolve_ocr_vision_secret=None,
        ocr_vision_client_factory=None,
        ocr_max_pages: int = 8,
        ocr_microusd_per_page: int = 500,
        vision_microusd_per_image: int = 1000,
        ocr_ca_file: str | None = None,
        vision_ca_file: str | None = None,
        vision_prompt: str | None = None,
        vision_max_tokens: int = 512,
    ) -> None:
        from . import asr_client as asr_mod
        from .foundation.postgres import quotas as quotas_mod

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
        self.asr_client_factory = asr_client_factory
        self.local_asr_endpoint = local_asr_endpoint
        self.local_asr_model = local_asr_model
        self.asr_ca_file = asr_ca_file
        self.resolve_asr_secret = resolve_asr_secret
        self._transcription_quota = asr_mod.TranscriptionQuotaTracker(transcription_quota_state)
        self._spend_quota = quotas_mod.SpendQuotaTracker(spend_quota_state)
        self.external_daily_spend_cap_microusd = external_daily_spend_cap_microusd
        self.asr_microusd_per_minute = (
            int(asr_microusd_per_minute)
            if asr_microusd_per_minute is not None
            else quotas_mod.ASR_DEFAULT_MICROUSD_PER_MINUTE
        )
        self.embedding_microusd_per_1k_bytes = (
            int(embedding_microusd_per_1k_bytes)
            if embedding_microusd_per_1k_bytes is not None
            else quotas_mod.EMBEDDING_DEFAULT_MICROUSD_PER_1K_BYTES
        )
        self.digestion_settings_override = digestion_settings_override
        self.ocr_config = ocr_config
        self.vision_config = vision_config
        self.resolve_ocr_vision_secret = resolve_ocr_vision_secret
        self.ocr_vision_client_factory = ocr_vision_client_factory
        self.ocr_max_pages = int(ocr_max_pages)
        self.ocr_microusd_per_page = int(ocr_microusd_per_page)
        self.vision_microusd_per_image = int(vision_microusd_per_image)
        self.ocr_ca_file = ocr_ca_file
        self.vision_ca_file = vision_ca_file
        self.vision_prompt = vision_prompt
        self.vision_max_tokens = int(vision_max_tokens)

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

    def _record_digestion_metadata(
        self,
        *,
        ref: str,
        digest_class: str | None = None,
        stored_only_reason: str | None = None,
        transcript_ref: str | None = None,
        transcript_sha256: str | None = None,
        embedding_profile: str | None = None,
    ) -> None:
        def body(tx):
            tx.execute(
                'SELECT rb_documents.record_digestion_metadata(%s,%s,%s,%s,%s,%s,%s)',
                (
                    self.deployment_id,
                    ref,
                    digest_class,
                    stored_only_reason,
                    transcript_ref,
                    transcript_sha256,
                    embedding_profile,
                ),
            )
        try:
            self._tx(body)
        except Exception as exc:
            code = getattr(exc, 'sqlstate', None) or getattr(getattr(exc, '__cause__', None), 'sqlstate', None)
            if _is_emulated_sql_unsupported(exc) or code == '22023' or 'unknown document' in str(exc):
                return
            raise

    def _current_spend_cap_microusd(self) -> int | None:
        if self.external_daily_spend_cap_microusd is not None:
            return int(self.external_daily_spend_cap_microusd)
        from .foundation.postgres import quotas as quotas_mod
        try:
            return self._tx(lambda tx: quotas_mod.get_policy(tx, self.deployment_id)["externalDailySpendCapMicrousd"])
        except Exception as exc:
            if _is_emulated_sql_unsupported(exc):
                return None
            raise

    def _remaining_account_transcription_seconds(self, doc_ref: str, *, max_minutes_per_day: int) -> float:
        from .foundation.postgres import quotas as quotas_mod
        local_rem = self._transcription_quota.remaining_seconds(max_minutes_per_day=max_minutes_per_day)
        try:
            def tx_fn(tx):
                return quotas_mod.check_and_record_transcription_seconds(
                    tx, self.deployment_id, doc_ref, 0, max_minutes_per_day=max_minutes_per_day
                )
            _ok, used_s, limit_s, _acct = self._tx(tx_fn)
            return min(local_rem, max(0.0, float(limit_s - used_s)))
        except Exception as exc:
            code = getattr(exc, 'sqlstate', None) or getattr(getattr(exc, '__cause__', None), 'sqlstate', None)
            if _is_emulated_sql_unsupported(exc) or code == '22023':
                return local_rem
            raise

    def _record_account_transcription_seconds(self, doc_ref: str, seconds: float, *, max_minutes_per_day: int) -> bool:
        from .foundation.postgres import quotas as quotas_mod
        import math
        sec_int = max(1, int(math.ceil(seconds))) if seconds > 0 else 0
        try:
            def tx_fn(tx):
                return quotas_mod.check_and_record_transcription_seconds(
                    tx, self.deployment_id, doc_ref, sec_int, max_minutes_per_day=max_minutes_per_day
                )
            allowed, _u, _l, _a = self._tx(tx_fn)
            if not allowed:
                return False
        except Exception as exc:
            code = getattr(exc, 'sqlstate', None) or getattr(getattr(exc, '__cause__', None), 'sqlstate', None)
            if not (_is_emulated_sql_unsupported(exc) or code == '22023'):
                raise
        self._transcription_quota.record_seconds(seconds)
        return True

    def _check_and_charge_external_spend(self, doc_ref: str, microusd: int) -> bool:
        from .foundation.postgres import quotas as quotas_mod
        cap = self._current_spend_cap_microusd()
        try:
            def tx_fn(tx):
                acct = doc_ref
                try:
                    trow = quotas_mod.check_and_record_transcription_seconds(tx, self.deployment_id, doc_ref, 0)
                    if trow and trow[3]:
                        acct = trow[3]
                except Exception:
                    pass
                return quotas_mod.check_and_record_external_spend(
                    tx, self.deployment_id, acct, microusd, cap_microusd=cap
                )
            allowed, _used, _cap = self._tx(tx_fn)
            return allowed
        except Exception as exc:
            code = getattr(exc, 'sqlstate', None) or getattr(getattr(exc, '__cause__', None), 'sqlstate', None)
            if _is_emulated_sql_unsupported(exc) or code == '42501':
                ok, _u = self._spend_quota.check_and_record(microusd, cap_microusd=cap)
                return ok
            raise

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
                text, enc = parsers_mod.decode_text_bytes(raw_bytes)
            except ValueError:
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:parse-error')
                return 'absent:parse-error'
            if '\x00' in text or not text.strip():
                reason = 'parse-error' if '\x00' in text else 'empty-result'
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state=f'absent:{reason}')
                return f'absent:{reason}'

            # §7.5: a released re-run publishes only the text the owner released; anything else is quarantined again
            # with its new commitment. Not released: the full-text secret pre-scan decides on full text BEFORE CSV row cap.
            if released_sha256 is not None:
                requarantine = orig_sha != released_sha256
            else:
                requarantine = digest_prescan.secret_rule(text) is not None
            row_capped = False
            if media_type in parsers_mod.CSV_MEDIA_TYPES:
                delim = '\t' if media_type == 'text/tab-separated-values' else ','
                text, row_capped = parsers_mod.cap_csv_rows(text, delimiter=delim)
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

            # foundation.parser accepts only strict UTF-8 text/plain or text/markdown directly on the original revision;
            # UTF-16, CSV/TSV, JSON/code originals publish normalized UTF-8 derived text onto doc_ref + '.text'.
            if media_type in ('text/plain', 'text/markdown') and enc == 'utf-8' and not row_capped:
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

            enriched_base = f'native-text@1;enc={enc}' + (';rows-capped=true' if row_capped else '')
            return self._publish_derived_text(
                fence,
                candidate,
                raw_text=text,
                enriched_base=enriched_base,
                truncated_flag=False,
                page_count=None,
                skip_prescan=True,
            )

        # Binary original: open CAS file O_RDONLY (or fetch verified bytes from CasBackend into unlinked temp fd)
        mt_lower = media_type.lower()
        if mt_lower in parsers_mod.AUDIO_VIDEO_MEDIA_TYPES:
            return self._process_audio_video(candidate, fence=fence)
        eff_ocr, eff_ocr_cfg, eff_vis_cfg, eff_ocr_max_pages = self._effective_ocr_vision_policy()
        if mt_lower in parsers_mod.IMAGE_MEDIA_TYPES and (eff_ocr_cfg is not None or eff_vis_cfg is not None or not eff_ocr):
            if eff_ocr_cfg is not None or eff_vis_cfg is not None:
                return self._process_image_with_endpoints(
                    candidate,
                    fence=fence,
                    ocr_enabled=eff_ocr,
                    ocr_config=eff_ocr_cfg,
                    vision_config=eff_vis_cfg,
                )
        if mt_lower == 'application/pdf' and eff_ocr_cfg is not None and eff_ocr:
            return self._process_pdf_with_remote_ocr(
                candidate,
                fence=fence,
                ocr_config=eff_ocr_cfg,
                ocr_max_pages=eff_ocr_max_pages,
            )

        fd = self._open_cas_rdonly_fd(orig_sha)
        try:
            try:
                parsed_res = self.digester_client.digest_fd(
                    fd,
                    media_type,
                    ocr=eff_ocr,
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
            if parsed_res.reason == 'stored-only':
                so_detail = (parsed_res.detail or 'unsupported-format').strip().lower()
                state = f'absent:stored-only-{so_detail}'[:70]
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state=state)
                return f'stored-only:{so_detail}'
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

        return self._publish_derived_text(
            fence,
            candidate,
            raw_text=raw_text,
            enriched_base=(parsed_res.enriched_by or 'digester@1.0').strip() or 'digester@1.0',
            truncated_flag=bool(parsed_res.truncated),
            page_count=parsed_res.pages,
            skip_prescan=False,
        )

    def _open_cas_rdonly_fd(self, orig_sha: str) -> int:
        import tempfile
        from .foundation.postgres import cas_files

        if self.cas_backend is not None:
            raw_bin = self.cas_backend.get(orig_sha)
            with tempfile.TemporaryFile() as tmp_orig:
                tmp_orig.write(raw_bin)
                tmp_orig.flush()
                tmp_orig.seek(0)
                return os.dup(tmp_orig.fileno())
        with cas_files.open_cas_file(self.cas_root, orig_sha) as handle:
            return os.dup(handle.fileno())

    def _current_digestion_settings_row(self) -> dict | None:
        from .foundation.postgres import digestion_settings

        if self.digestion_settings_override is not None:
            return dict(self.digestion_settings_override)

        def read_tx(tx):
            return digestion_settings.get_settings_row(tx, self.deployment_id)

        try:
            return self._tx(read_tx)
        except Exception as exc:
            # Emulated test connections or pre-0038 fixtures without all columns fall back to startup defaults.
            code = getattr(exc, 'sqlstate', None) or getattr(getattr(exc, '__cause__', None), 'sqlstate', None)
            if _is_emulated_sql_unsupported(exc) or code in ('42501', '42703'):
                return None
            raise

    def _current_digestion_settings(self) -> dict:
        from .foundation.postgres import digestion_settings

        row = self._current_digestion_settings_row()
        if row is None:
            return digestion_settings.default_settings()
        return row

    def _effective_ocr_vision_policy(self):
        from . import ocr_vision_client as ov_mod

        row = self._current_digestion_settings_row()
        if row is None:
            return (bool(self.config.ocr), self.ocr_config, self.vision_config, self.ocr_max_pages)

        ocr_sec = row.get('ocr') if isinstance(row.get('ocr'), dict) else {}
        vis_sec = row.get('vision') if isinstance(row.get('vision'), dict) else None

        eff_ocr = bool(ocr_sec['enabled']) if 'enabled' in ocr_sec else bool(self.config.ocr)
        eff_max_pages = int(ocr_sec['maxPages']) if ocr_sec.get('maxPages') is not None else self.ocr_max_pages
        timeout_s = min(float(self.config.digest_timeout_seconds), ov_mod.OCR_VISION_DEFAULT_TIMEOUT_SECONDS)

        if 'provider' in ocr_sec:
            ocr_prov = str(ocr_sec.get('provider') or 'tesseract')
            if not eff_ocr or ocr_prov == 'tesseract':
                eff_ocr_cfg = None
            elif ocr_prov in ('local', 'external'):
                ep = str(ocr_sec.get('endpoint') or '').strip()
                mdl = str(ocr_sec.get('model') or '').strip()
                eff_ocr_cfg = ov_mod.OcrVisionConfig(
                    provider=ocr_prov,
                    endpoint=ep,
                    model=mdl,
                    mode=str(ocr_sec.get('mode') or 'openai-vision'),
                    egress_rule=ocr_sec.get('egressRule'),
                    secret_ref=ocr_sec.get('secretRef'),
                    ca_file=self.ocr_ca_file,
                    timeout_seconds=timeout_s,
                )
            else:
                eff_ocr_cfg = None
        else:
            eff_ocr_cfg = self.ocr_config if eff_ocr else None

        if vis_sec is not None:
            if not vis_sec.get('enabled') or vis_sec.get('provider') == 'off':
                eff_vis_cfg = None
            else:
                eff_vis_cfg = ov_mod.OcrVisionConfig(
                    provider=str(vis_sec.get('provider')),
                    endpoint=str(vis_sec.get('endpoint') or '').strip(),
                    model=str(vis_sec.get('model') or '').strip(),
                    mode='openai-vision',
                    egress_rule=vis_sec.get('egressRule'),
                    secret_ref=vis_sec.get('secretRef'),
                    ca_file=self.vision_ca_file,
                    timeout_seconds=timeout_s,
                    max_tokens=int(vis_sec.get('maxTokens') or self.vision_max_tokens),
                    prompt=self.vision_prompt,
                )
        else:
            eff_vis_cfg = self.vision_config

        return (eff_ocr, eff_ocr_cfg, eff_vis_cfg, eff_max_pages)

    def _build_ocr_vision_client(self, cfg):
        from . import ocr_vision_client as ov_mod

        if cfg is None:
            return None
        if self.ocr_vision_client_factory is not None:
            return self.ocr_vision_client_factory(cfg)
        return ov_mod.OpenAiVisionOcrClient(cfg, resolve_secret=self.resolve_ocr_vision_secret)

    def _record_absent_from_result(self, fence, doc_ref: str, parsed_res) -> str:
        from . import parsers as parsers_mod

        if isinstance(parsed_res, parsers_mod.Absent):
            if parsed_res.reason == 'stored-only':
                so_detail = (parsed_res.detail or 'unsupported-format').strip().lower()
                state = f'absent:stored-only-{so_detail}'[:70]
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state=state)
                return f'stored-only:{so_detail}'
            reason = parsed_res.reason if parsed_res.reason in DOC_ABSENT_REASONS else 'parse-error'
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state=f'absent:{reason}')
            return f'absent:{reason}'
        self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:parse-error')
        return 'absent:parse-error'

    def _process_image_with_endpoints(
        self,
        candidate: dict[str, object],
        *,
        fence: tuple[str, str, int],
        ocr_enabled: bool | None = None,
        ocr_config=None,
        vision_config=None,
    ) -> str:
        from . import ocr_vision_client as ov_mod, parsers as parsers_mod

        eff_ocr = self.config.ocr if ocr_enabled is None else bool(ocr_enabled)
        eff_ocr_cfg = self.ocr_config if ocr_config is None and ocr_enabled is None else ocr_config
        eff_vis_cfg = self.vision_config if vision_config is None and ocr_enabled is None else vision_config

        doc_ref = str(candidate['ref'])
        media_type = str(candidate['media_type'])
        orig_sha = str(candidate['content_sha256'])
        if not eff_ocr and eff_vis_cfg is None:
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:needs-ocr')
            return 'absent:needs-ocr'

        fd = self._open_cas_rdonly_fd(orig_sha)
        try:
            try:
                extracted = self.digester_client.extract_images_fd(
                    fd,
                    media_type,
                    max_pages=1,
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

        if isinstance(extracted, parsers_mod.Absent):
            return self._record_absent_from_result(fence, doc_ref, extracted)
        png = extracted.pngs[0]

        ocr_text = ''
        tags: list[str] = []
        if eff_ocr:
            if eff_ocr_cfg is not None:
                try:
                    ocr_client = self._build_ocr_vision_client(eff_ocr_cfg)
                    if eff_ocr_cfg.provider == 'external' and not self._check_and_charge_external_spend(
                        doc_ref, self.ocr_microusd_per_page
                    ):
                        if eff_vis_cfg is None:
                            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:stored-only-ocr-daily-cap')
                            return 'stored-only:ocr-daily-cap'
                    else:
                        ocr_text = ocr_client.extract_text_from_png(png).strip()
                        tags.append(f'ocr-{eff_ocr_cfg.provider}@{eff_ocr_cfg.model}')
                except ov_mod.OcrVisionCredentialError:
                    self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:secret-unavailable')
                    return 'absent:secret-unavailable'
                except ov_mod.OcrVisionTimeoutError:
                    self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:timeout')
                    return 'absent:timeout'
                except ov_mod.OcrVisionError:
                    self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:parser-unavailable')
                    return 'absent:parser-unavailable'
            else:
                fd2 = self._open_cas_rdonly_fd(orig_sha)
                try:
                    local_res = self.digester_client.digest_fd(
                        fd2, media_type, ocr=True, timeout=self.config.digest_timeout_seconds
                    )
                finally:
                    try:
                        os.close(fd2)
                    except OSError:
                        pass
                if isinstance(local_res, parsers_mod.Derived):
                    ocr_text = local_res.text.strip()
                    tags.append(local_res.enriched_by or 'tesseract')

        vision_text = ''
        if eff_vis_cfg is not None:
            try:
                vision_client = self._build_ocr_vision_client(eff_vis_cfg)
                if eff_vis_cfg.provider == 'external' and not self._check_and_charge_external_spend(
                    doc_ref, self.vision_microusd_per_image
                ):
                    if not ocr_text:
                        self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:stored-only-vision-daily-cap')
                        return 'stored-only:vision-daily-cap'
                else:
                    vision_text = vision_client.analyze_image_png(png).strip()
                    tags.append(f'vision-{eff_vis_cfg.provider}@{eff_vis_cfg.model}')
            except ov_mod.OcrVisionCredentialError:
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:secret-unavailable')
                return 'absent:secret-unavailable'
            except ov_mod.OcrVisionTimeoutError:
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:timeout')
                return 'absent:timeout'
            except ov_mod.OcrVisionError:
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:parser-unavailable')
                return 'absent:parser-unavailable'

        parts: list[str] = []
        if ocr_text:
            parts.append(ocr_text)
        if vision_text:
            parts.append('[Image analytics]\n' + vision_text)
        combined = '\n\n'.join(parts).strip()
        if not combined:
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:empty-result')
            return 'absent:empty-result'
        enriched = '+'.join(tags) if tags else 'ocr-vision@1'
        return self._publish_derived_text(
            fence,
            candidate,
            raw_text=combined,
            enriched_base=enriched[:128],
            truncated_flag=bool(extracted.truncated),
            page_count=1,
            skip_prescan=False,
        )

    def _process_pdf_with_remote_ocr(
        self,
        candidate: dict[str, object],
        *,
        fence: tuple[str, str, int],
        ocr_config=None,
        ocr_max_pages: int | None = None,
    ) -> str:
        from . import ocr_vision_client as ov_mod, parsers as parsers_mod

        eff_ocr_cfg = self.ocr_config if ocr_config is None else ocr_config
        eff_max_pages = self.ocr_max_pages if ocr_max_pages is None else int(ocr_max_pages)

        doc_ref = str(candidate['ref'])
        media_type = str(candidate['media_type'])
        orig_sha = str(candidate['content_sha256'])

        # Stage 1: extract embedded PDF text layer in networkless sandbox without running tesseract.
        fd = self._open_cas_rdonly_fd(orig_sha)
        try:
            try:
                parsed_res = self.digester_client.digest_fd(
                    fd, media_type, ocr=False, timeout=self.config.digest_timeout_seconds
                )
            except TimeoutError:
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:timeout')
                return 'absent:timeout'
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

        if isinstance(parsed_res, parsers_mod.Derived) and parsed_res.text.strip():
            return self._publish_derived_text(
                fence,
                candidate,
                raw_text=parsed_res.text,
                enriched_base=(parsed_res.enriched_by or 'digester@1.0').strip() or 'digester@1.0',
                truncated_flag=bool(parsed_res.truncated),
                page_count=parsed_res.pages,
                skip_prescan=False,
            )
        if isinstance(parsed_res, parsers_mod.Absent) and parsed_res.reason not in ('needs-ocr', 'empty-result'):
            return self._record_absent_from_result(fence, doc_ref, parsed_res)

        # Stage 2: render scanned PDF pages to sanitized PNGs inside networkless sandbox.
        fd2 = self._open_cas_rdonly_fd(orig_sha)
        try:
            try:
                extracted = self.digester_client.extract_images_fd(
                    fd2,
                    media_type,
                    max_pages=eff_max_pages,
                    only_blank_text=True,
                    timeout=self.config.digest_timeout_seconds,
                )
            except TimeoutError:
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:timeout')
                return 'absent:timeout'
        finally:
            try:
                os.close(fd2)
            except OSError:
                pass

        if isinstance(extracted, parsers_mod.Absent):
            return self._record_absent_from_result(fence, doc_ref, extracted)

        try:
            ocr_client = self._build_ocr_vision_client(eff_ocr_cfg)
            page_texts: list[str] = []
            for idx, png in enumerate(extracted.pngs, start=1):
                if eff_ocr_cfg.provider == 'external' and not self._check_and_charge_external_spend(
                    doc_ref, self.ocr_microusd_per_page
                ):
                    if not page_texts:
                        self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:stored-only-ocr-daily-cap')
                        return 'stored-only:ocr-daily-cap'
                    break
                txt = ocr_client.extract_text_from_png(png).strip()
                if txt:
                    page_texts.append(txt if len(extracted.pngs) == 1 else f'--- Page {idx} ---\n{txt}')
        except ov_mod.OcrVisionCredentialError:
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:secret-unavailable')
            return 'absent:secret-unavailable'
        except ov_mod.OcrVisionTimeoutError:
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:timeout')
            return 'absent:timeout'
        except ov_mod.OcrVisionError:
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:parser-unavailable')
            return 'absent:parser-unavailable'
        joined = '\n\n'.join(page_texts).strip()
        if not joined:
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:empty-result')
            return 'absent:empty-result'
        return self._publish_derived_text(
            fence,
            candidate,
            raw_text=joined,
            enriched_base=f'ocr-{eff_ocr_cfg.provider}@{eff_ocr_cfg.model}'[:128],
            truncated_flag=bool(extracted.truncated),
            page_count=extracted.pages,
            skip_prescan=False,
        )

    def _resolve_asr_client(self, tx_cfg: dict):
        from . import asr_client as asr_mod

        provider = str(tx_cfg.get('provider') or 'off')
        if provider == 'external':
            if not (tx_cfg.get('endpoint') and tx_cfg.get('egressRule') and tx_cfg.get('secretRef')):
                return None
            endpoint = str(tx_cfg['endpoint'])
        elif provider == 'local':
            endpoint = str(tx_cfg.get('endpoint') or self.local_asr_endpoint or '').strip()
            if not endpoint:
                return None
        else:
            return None

        cfg = asr_mod.AsrConfig(
            provider=provider,
            endpoint=endpoint,
            model=(tx_cfg.get('model') or self.local_asr_model or asr_mod.ASR_DEFAULT_LOCAL_MODEL),
            provider_name=tx_cfg.get('providerName'),
            egress_rule=tx_cfg.get('egressRule'),
            secret_ref=tx_cfg.get('secretRef'),
            ca_file=self.asr_ca_file,
            timeout_seconds=min(float(self.config.digest_timeout_seconds), asr_mod.ASR_DEFAULT_TIMEOUT_SECONDS),
        )
        if self.asr_client_factory is not None:
            return self.asr_client_factory(cfg)
        return asr_mod.OpenAiAsrClient(cfg, resolve_secret=self.resolve_asr_secret)

    def _large_media_manifest(self, doc_ref: str) -> dict | None:
        try:
            def _fetch(tx):
                cur = tx.execute(
                    "SELECT is_large_media, manifest_sha256, whole_sha256, chunk_index, chunk_sha256, chunk_byte_length"
                    " FROM rb_documents.large_media_manifest(%s, %s)",
                    (self.deployment_id, doc_ref),
                )
                out = []
                while True:
                    r = cur.fetchone()
                    if r is None:
                        break
                    out.append(r)
                return out

            rows = self._tx(_fetch)
        except Exception as err:
            if getattr(err, "sqlstate", None) == "42883":
                return None
            raise
        if not rows:
            return None
        first = rows[0]
        manifest_sha = first["manifest_sha256"] if isinstance(first, dict) else first[1]
        whole_sha = first["whole_sha256"] if isinstance(first, dict) else first[2]
        chunks = []
        for row in rows:
            c_sha = row["chunk_sha256"] if isinstance(row, dict) else row[4]
            c_len = row["chunk_byte_length"] if isinstance(row, dict) else row[5]
            c_idx = row["chunk_index"] if isinstance(row, dict) else row[3]
            if c_sha is not None and c_len is not None:
                chunks.append({"index": int(c_idx), "sha256": str(c_sha), "length": int(c_len)})
        return {"manifest_sha256": str(manifest_sha), "whole_sha256": str(whole_sha), "chunks": chunks}

    def _open_large_media_rdonly_fd(self, doc_ref: str, expected_manifest_sha: str, lm_manifest: dict) -> int:
        import tempfile
        from .foundation.postgres import cas_files

        if lm_manifest["manifest_sha256"] != expected_manifest_sha:
            raise RuntimeError(f"large-media manifest mismatch for {doc_ref}")
        man_fd = self._open_cas_rdonly_fd(expected_manifest_sha)
        try:
            with os.fdopen(man_fd, "rb") as mf:
                manifest_obj = json.loads(mf.read().decode("utf-8"))
        except Exception as err:
            raise RuntimeError(f"invalid large-media manifest for {doc_ref}") from err
        chunks = lm_manifest["chunks"]
        if not chunks or len(manifest_obj.get("chunks") or []) != len(chunks):
            raise RuntimeError(f"chunk count mismatch for {doc_ref}")
        tmp = tempfile.NamedTemporaryFile(prefix="rb-ingest-lm-", delete=False)
        tmp_path = tmp.name
        try:
            whole_hasher = hashlib.sha256()
            for idx, (row_c, json_c) in enumerate(zip(chunks, manifest_obj["chunks"])):
                if (row_c["index"] != idx or json_c.get("index") != idx
                        or row_c["sha256"] != json_c.get("sha256")
                        or row_c["length"] != json_c.get("length")):
                    raise RuntimeError(f"chunk entry mismatch at {idx} for {doc_ref}")
                ch_sha = row_c["sha256"]
                ch_len = row_c["length"]
                if self.cas_backend is not None:
                    ch_bytes = bytes(self.cas_backend.get(ch_sha))
                else:
                    with cas_files.open_cas_file(self.cas_root, ch_sha) as cf:
                        ch_bytes = cf.read(ch_len + 1)
                if len(ch_bytes) != ch_len or hashlib.sha256(ch_bytes).hexdigest() != ch_sha:
                    raise RuntimeError(f"chunk corrupt at {idx} for {doc_ref}")
                tmp.write(ch_bytes)
                whole_hasher.update(ch_bytes)
            if whole_hasher.hexdigest() != lm_manifest["whole_sha256"]:
                raise RuntimeError(f"whole file digest mismatch for {doc_ref}")
            tmp.flush()
            os.fsync(tmp.fileno())
            tmp.close()
            rdonly_fd = os.open(tmp_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            os.unlink(tmp_path)
            return rdonly_fd
        except BaseException:
            try:
                tmp.close()
            except Exception:
                pass
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def _process_audio_video(self, candidate: dict[str, object], *, fence: tuple[str, str, int]) -> str:
        from . import asr_client as asr_mod, digester as digester_mod, parsers as parsers_mod

        doc_ref = str(candidate['ref'])
        media_type = str(candidate['media_type']).lower()
        orig_sha = str(candidate['content_sha256'])

        settings = self._current_digestion_settings()
        tx_cfg = settings.get('transcription') if isinstance(settings, dict) else None
        if not isinstance(tx_cfg, dict) or not tx_cfg.get('enabled') or tx_cfg.get('provider') == 'off':
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:stored-only-transcription-off')
            return 'stored-only:transcription-off'

        asr_client = self._resolve_asr_client(tx_cfg)
        if asr_client is None:
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:parser-unavailable')
            return 'absent:parser-unavailable'

        max_file_min = int(tx_cfg.get('maxMinutesPerFile', 60))
        max_day_min = int(tx_cfg.get('maxMinutesPerDay', 240))
        max_file_sec = float(max(1, max_file_min) * 60)

        cand_bytes = int(candidate.get("byte_length") or 0)
        lm_manifest = self._large_media_manifest(doc_ref) if cand_bytes > 16 * 1024 * 1024 else None
        if lm_manifest is not None:
            fd = self._open_large_media_rdonly_fd(doc_ref, orig_sha, lm_manifest)
        else:
            fd = self._open_cas_rdonly_fd(orig_sha)
            head_probe = os.read(fd, 16)
            os.lseek(fd, 0, os.SEEK_SET)
            if head_probe.startswith(b'{"chunks":'):
                lm_manifest = self._large_media_manifest(doc_ref)
                if lm_manifest is not None:
                    os.close(fd)
                    fd = self._open_large_media_rdonly_fd(doc_ref, orig_sha, lm_manifest)
        try:
            try:
                probe = self.digester_client.probe_fd(fd, media_type)
            except TimeoutError:
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:timeout')
                return 'absent:timeout'

            if probe.status != 'ok':
                reason = 'unsupported' if probe.code == 'media_type_unsupported' else 'parse-error'
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state=f'absent:{reason}')
                return f'absent:{reason}'
            if probe.has_audio is False:
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:empty-result')
                return 'absent:empty-result'
            if probe.duration_seconds is not None and probe.duration_seconds > max_file_sec:
                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:structure-limit')
                return 'absent:structure-limit'

            if tx_cfg.get('provider') == 'external':
                from .foundation.postgres import quotas as quotas_mod
                est_probe_cost = (
                    quotas_mod.estimate_asr_cost_microusd(probe.duration_seconds, self.asr_microusd_per_minute)
                    if probe.duration_seconds is not None and probe.duration_seconds > 0
                    else 0
                )
                cap_now = self._current_spend_cap_microusd()
                if cap_now is not None and (est_probe_cost > cap_now or not self._check_and_charge_external_spend(doc_ref, 0)):
                    self._record_outcome_and_finish(
                        fence, ref=doc_ref, digestion_state='absent:stored-only-spend-cap'
                    )
                    self._record_digestion_metadata(ref=doc_ref, digest_class='stored-only', stored_only_reason='spend-cap')
                    return 'stored-only:spend-cap'
            remaining_day_sec = self._remaining_account_transcription_seconds(doc_ref, max_minutes_per_day=max_day_min)
            if remaining_day_sec <= 0.0 or (
                probe.duration_seconds is not None and probe.duration_seconds > remaining_day_sec
            ):
                self._record_outcome_and_finish(
                    fence, ref=doc_ref, digestion_state='absent:stored-only-transcription-daily-cap'
                )
                return 'stored-only:transcription-daily-cap'

            offset = 0.0
            total_extracted_sec = 0.0
            transcript_parts: list[str] = []
            while True:
                file_rem = max_file_sec - total_extracted_sec
                day_rem = remaining_day_sec - total_extracted_sec
                if file_rem <= 0.0:
                    self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:structure-limit')
                    return 'absent:structure-limit'
                if day_rem <= 0.0:
                    self._record_outcome_and_finish(
                        fence, ref=doc_ref, digestion_state='absent:stored-only-transcription-daily-cap'
                    )
                    return 'stored-only:transcription-daily-cap'
                seg_req_sec = min(parsers_mod.AUDIO_SEGMENT_MAX_SECONDS, file_rem, day_rem)
                try:
                    seg = self.digester_client.extract_audio_fd(
                        fd,
                        media_type,
                        offset_seconds=offset,
                        duration_seconds=seg_req_sec,
                        timeout=self.config.digest_timeout_seconds,
                    )
                except TimeoutError:
                    self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:timeout')
                    return 'absent:timeout'

                if isinstance(seg, parsers_mod.Absent):
                    reason = seg.reason if seg.reason in DOC_ABSENT_REASONS else 'parse-error'
                    self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state=f'absent:{reason}')
                    return f'absent:{reason}'
                if not isinstance(seg, parsers_mod.ExtractedAudioSegment):
                    raise digester_mod.DigesterProtocolError('unexpected extract_audio return value')

                if seg.pcm:
                    if tx_cfg.get('provider') == 'external':
                        from .foundation.postgres import quotas as quotas_mod
                        seg_cost = quotas_mod.estimate_asr_cost_microusd(seg.duration_seconds, self.asr_microusd_per_minute)
                        if not self._check_and_charge_external_spend(doc_ref, seg_cost):
                            self._record_outcome_and_finish(
                                fence, ref=doc_ref, digestion_state='absent:stored-only-spend-cap'
                            )
                            self._record_digestion_metadata(ref=doc_ref, digest_class='stored-only', stored_only_reason='spend-cap')
                            return 'stored-only:spend-cap'
                    if not self._record_account_transcription_seconds(
                        doc_ref, seg.duration_seconds, max_minutes_per_day=max_day_min
                    ):
                        self._record_outcome_and_finish(
                            fence, ref=doc_ref, digestion_state='absent:stored-only-transcription-daily-cap'
                        )
                        return 'stored-only:transcription-daily-cap'
                    try:
                        seg_text = asr_client.transcribe_pcm(
                            seg.pcm,
                            sample_rate=seg.sample_rate,
                            channels=seg.channels,
                            sample_width_bytes=seg.sample_width_bytes,
                        )
                    except asr_mod.AsrTimeoutError:
                        self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:timeout')
                        return 'absent:timeout'
                    except asr_mod.AsrError:
                        self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:parser-unavailable')
                        return 'absent:parser-unavailable'
                    total_extracted_sec += seg.duration_seconds
                    offset += seg.duration_seconds
                    if seg_text and seg_text.strip():
                        transcript_parts.append(seg_text.strip())
                if seg.eof or not seg.pcm:
                    break
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

        raw_text = '\n\n'.join(transcript_parts).strip()
        if not raw_text:
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:empty-result')
            return 'absent:empty-result'
        if '\x00' in raw_text:
            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:parse-error')
            return 'absent:parse-error'

        provider_label = str(tx_cfg.get('providerName') or tx_cfg.get('provider') or 'asr').strip()
        return self._publish_derived_text(
            fence,
            candidate,
            raw_text=raw_text,
            enriched_base=f'ffmpeg+asr:{provider_label}@1',
            truncated_flag=False,
            page_count=None,
            skip_prescan=False,
        )

    def _publish_derived_text(
        self,
        fence: tuple[str, str, int],
        candidate: dict[str, object],
        *,
        raw_text: str,
        enriched_base: str,
        truncated_flag: bool,
        page_count: int | None,
        skip_prescan: bool,
    ) -> str:
        from . import digest_prescan, parsers as parsers_mod
        from .foundation import chunker
        from .foundation.postgres import chunks as chunk_rows, reembedding, revisions

        doc_ref = str(candidate['ref'])
        released_sha256 = candidate.get('released_sha256')
        derived_text, cut = parsers_mod.truncate_utf8(raw_text, self.config.max_derived_bytes)
        truncated = bool(cut or truncated_flag)
        derived_bytes = derived_text.encode('utf-8')
        derived_sha256 = hashlib.sha256(derived_bytes).hexdigest()
        enriched_by = f'{enriched_base};truncated=true' if (truncated and 'truncated=true' not in enriched_base) else enriched_base

        # Owner review-release sha256 binding and full-text secret pre-scan (§7.5): a released re-run publishes only
        # the text the owner released (different output, clean or not, is quarantined again with its new commitment);
        # an unreleased document is quarantined on a secret hit.
        if not skip_prescan:
            if released_sha256 is not None:
                requarantine = derived_sha256 != released_sha256
            else:
                requarantine = bool(parsers_mod.prescan_text_secrets(derived_text)) or (digest_prescan.secret_rule(derived_text) is not None)
            if requarantine:
                self._record_outcome_and_finish(
                    fence,
                    ref=doc_ref,
                    digestion_state='quarantined',
                    review_paused=True,
                    quarantine_sha256=derived_sha256,
                    quarantine_length=len(derived_bytes),
                    page_count=page_count,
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
                    page_count=page_count,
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
        emb_cfg = None
        if pieces and self.pipeline is not None:
            settings = self._current_digestion_settings()
            emb_cfg = settings.get('embeddings') if isinstance(settings, dict) else None
        if (
            pieces
            and self.pipeline is not None
            and isinstance(emb_cfg, dict)
            and emb_cfg.get('mode') != 'off'
            and emb_cfg.get('provider') == 'external'
        ):
            from .foundation.postgres import quotas as quotas_mod
            emb_cost = quotas_mod.estimate_embedding_cost_microusd(len(derived_bytes), self.embedding_microusd_per_1k_bytes)
            if not self._check_and_charge_external_spend(doc_ref, emb_cost):
                self._record_outcome_and_finish(
                    fence, ref=doc_ref, digestion_state='absent:stored-only-spend-cap', page_count=page_count
                )
                self._record_digestion_metadata(ref=doc_ref, digest_class='stored-only', stored_only_reason='spend-cap')
                return 'stored-only:spend-cap'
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
                    page_count,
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


# ---- E1126: keyword indexing of native notes (the governor's 'notes/index' outbox rows) -----------------------------
#
# governor_native.write_note commits a note's CAS bytes, head, revision, note row and ONE outbox row 'notes/index' in a
# single transaction (no job row, no reference: the governor holds INSERT on rb_jobs.outbox only, 0017's outbox door).
# Before E1126 nothing consumed those rows, so a committed native note never reached rb_lexical.lexical_chunks and keyword
# search never found it (clean-room acceptance: outbox row unconsumed for 8+ minutes, zero keyword hits).
#
# NoteIndexWorker runs in relaybrain-ingest as relaybrain_ingest (SELECT/INSERT on rb_jobs.outbox, rb_jobs.jobs and
# rb_lexical.lexical_chunks; SELECT on the head columns and revisions it reads; provision-store.sql, provision-ingest.sql):
# 1. adopt every 'notes/index' outbox row that has no job yet into rb_jobs.jobs (max_attempts NOTES_INDEX_MAX_ATTEMPTS);
# 2. claim those jobs (fenced leases, kind 'notes/index' exactly);
# 3. reconcile: every live note head of THIS deployment whose current revision has no lexical_chunks row is read from CAS
#    (sha256 verified), cut with the pipeline's parser and chunker (publication.cut) and written through the S2 keyword
#    statement (publication.LEXICAL_SQL, idempotent ON CONFLICT DO NOTHING), one transaction per note;
# 4. complete the claimed jobs (commit_stage; a lost lease is another worker's).
# The outbox row names no reference and no deployment, so the reconcile is by state, not by row: it also runs every
# NOTES_INDEX_SWEEP_SECONDS without a job, which indexes notes committed before this worker existed and the notes of a
# deployment whose job another deployment's worker completed. rb_lexical.entries (0008's per-head projection) has no
# runtime writer by design (migration_equality.EMPTY_TABLES); lexical_chunks (0018) is the keyword index the lexical
# driver and rb_lexical.search_chunk_refs read.
NOTES_INDEX_KIND = 'notes/index'
NOTES_INDEX_MAX_ATTEMPTS = 3
NOTES_INDEX_LEASE_SECONDS = 120.0
NOTES_INDEX_CLAIM_LIMIT = 100
NOTES_INDEX_BATCH = 200
NOTES_INDEX_SWEEP_SECONDS = 60.0
NOTES_INDEX_SKIP_SECONDS = 300.0
NOTE_MEDIA_TYPE = 'text/markdown'
NOTE_REF_RE = re.compile(r'note/[0-9a-f]{32}')

NOTES_UNINDEXED_SQL = (
    "SELECT h.ref AS ref, h.publication_version AS publication_version, h.content_sha256 AS content_sha256,"
    " h.title AS title, h.kind AS kind, h.category AS category, h.compartment_id::text AS compartment_id,"
    " r.id::text AS revision_id"
    " FROM rb_publication.heads h"
    " JOIN rb_content.revisions r ON r.deployment_id=h.deployment_id AND r.ref=h.ref"
    "  AND r.publication_version=h.publication_version AND r.content_sha256=h.content_sha256"
    " WHERE h.deployment_id=%s AND starts_with(h.ref,'note/') AND NOT h.tombstoned"
    "  AND NOT EXISTS(SELECT 1 FROM rb_lexical.lexical_chunks l"
    "   WHERE l.deployment_id=r.deployment_id AND l.revision_id=r.id)"
    " ORDER BY h.ref COLLATE \"C\" LIMIT %s"
)
NOTES_UNPROJECTED_SQL = (
    "SELECT h.ref AS ref, h.publication_version AS publication_version, h.content_sha256 AS content_sha256,"
    " h.title AS title, h.kind AS kind, h.category AS category, h.compartment_id::text AS compartment_id,"
    " r.id::text AS revision_id"
    " FROM rb_publication.heads h"
    " JOIN rb_content.revisions r ON r.deployment_id=h.deployment_id AND r.ref=h.ref"
    "  AND r.publication_version=h.publication_version AND r.content_sha256=h.content_sha256"
    " WHERE h.deployment_id=%s AND starts_with(h.ref,'note/') AND NOT h.tombstoned"
    "  AND EXISTS(SELECT 1 FROM rb_model.processing_generations g"
    "   WHERE g.deployment_id=h.deployment_id"
    "    AND (g.status IN ('building','validating')"
    "         OR g.id=(SELECT gh.generation_id FROM rb_model.generation_heads gh WHERE gh.deployment_id=h.deployment_id))"
    "    AND NOT EXISTS(SELECT 1 FROM rb_model.projections p"
    "     WHERE p.deployment_id=r.deployment_id AND p.generation_id=g.id AND p.revision_id=r.id))"
    " ORDER BY h.ref COLLATE \"C\" LIMIT %s"
)
INDEXED_DOCS_UNPROJECTED_SQL = (
    "SELECT h.ref AS ref, h.publication_version AS publication_version, h.content_sha256 AS content_sha256,"
    " h.title AS title, h.kind AS kind, h.category AS category, h.compartment_id::text AS compartment_id,"
    " r.id::text AS revision_id"
    " FROM rb_publication.heads h"
    " JOIN rb_content.revisions r ON r.deployment_id=h.deployment_id AND r.ref=h.ref"
    "  AND r.publication_version=h.publication_version AND r.content_sha256=h.content_sha256"
    " WHERE h.deployment_id=%s AND starts_with(h.ref,'doc/') AND NOT h.tombstoned"
    "  AND EXISTS(SELECT 1 FROM rb_lexical.lexical_chunks l"
    "   WHERE l.deployment_id=r.deployment_id AND l.revision_id=r.id)"
    "  AND EXISTS(SELECT 1 FROM rb_model.processing_generations g"
    "   WHERE g.deployment_id=h.deployment_id"
    "    AND (g.status IN ('building','validating')"
    "         OR g.id=(SELECT gh.generation_id FROM rb_model.generation_heads gh WHERE gh.deployment_id=h.deployment_id))"
    "    AND NOT EXISTS(SELECT 1 FROM rb_model.projections p"
    "     WHERE p.deployment_id=r.deployment_id AND p.generation_id=g.id AND p.revision_id=r.id))"
    " ORDER BY h.ref COLLATE \"C\" LIMIT %s"
)
NOTES_ADOPT_SELECT_SQL = (
    "SELECT o.id AS id FROM rb_jobs.outbox o LEFT JOIN rb_jobs.jobs j ON j.outbox_id=o.id"
    " WHERE o.effect_kind=%s AND j.id IS NULL ORDER BY o.created_at, o.id LIMIT %s"
)
NOTES_ADOPT_INSERT_SQL = (
    "INSERT INTO rb_jobs.jobs (id, outbox_id, max_attempts) VALUES (%s, %s, %s)"
    " ON CONFLICT (outbox_id) DO NOTHING RETURNING id"
)


def notes_index_job_id(outbox_id: str) -> str:
    """The job id adopting one 'notes/index' outbox row (stable: a re-adoption names the same job)."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, 'notes-index-job:%s' % uuid.UUID(str(outbox_id))))


def adopt_notes_index_outbox(tx, *, max_attempts: int = NOTES_INDEX_MAX_ATTEMPTS, limit: int = 1000) -> int:
    """Adopt up to `limit` of the governor's 'notes/index' outbox rows that have no job yet into rb_jobs.jobs."""
    if type(max_attempts) is not int or not (1 <= max_attempts <= jobs.MAX_ATTEMPTS_CEILING):
        raise ValueError('max_attempts out of bounds')
    cur = tx.execute(NOTES_ADOPT_SELECT_SQL, (NOTES_INDEX_KIND, limit))
    oids: list[str] = []
    while True:
        row = cur.fetchone()
        if row is None:
            break
        oids.append(str(row['id']))
    adopted = 0
    for oid in oids:
        if tx.execute(NOTES_ADOPT_INSERT_SQL, (notes_index_job_id(oid), oid, max_attempts)).fetchone() is not None:
            adopted += 1
    return adopted


def _connection_lost(error: BaseException) -> bool:
    """True only for a lost or closed database connection (readiness.reason_of answers "error" for anything else)."""
    try:
        from .foundation.postgres.readiness import reason_of
    except Exception:   # pragma: no cover - import guard only
        return False
    return reason_of(error) in ("connection", "closed")


class NoteIndexWorker:
    """Consume the governor's 'notes/index' outbox and keyword- + vector-index committed native notes (E1126, Item 13).

    Runs on the ingest worker's connection as relaybrain_ingest; never writes a head, revision, note row or outbox row.
    """

    def __init__(self, connection, deployment_id: str, *, cas_root: str | Path | None = None, cas_backend=None,
                 pipeline: publication.Pipeline | None = None, owner: str = 'notes-index-worker', clock=None,
                 sweep_seconds: float = NOTES_INDEX_SWEEP_SECONDS, batch: int = NOTES_INDEX_BATCH, rng=None) -> None:
        import time as _time
        self.connection = connection
        self.deployment_id = str(uuid.UUID(str(deployment_id)))
        self.cas_root = Path(cas_root) if cas_root is not None else None
        self.cas_backend = cas_backend
        if self.cas_root is None and self.cas_backend is None:
            raise ValueError('cas_root or cas_backend required')
        self.pipeline = pipeline
        self.owner = owner
        self.clock = clock or _time.monotonic
        self.sweep_seconds = float(sweep_seconds)
        if type(batch) is not int or not 1 <= batch <= 10000:
            raise ValueError('batch out of bounds')
        self.batch = batch
        self.rng = rng or random.Random()
        self._last_sweep = None
        self._skip: dict[str, float] = {}       # revision id -> clock value until which it is not retried

    def _tx(self, body):
        with self.connection.transaction():
            cursor = self.connection.cursor()
            for statement in SETUP:
                cursor.execute(statement)
            return body(_Transaction(cursor))

    def _read(self, digest: str) -> bytes:
        if self.cas_backend is not None:
            data = self.cas_backend.get(digest)[:parser.MAX_BYTES + 1]
        else:
            from .foundation.postgres import cas_files
            with cas_files.open_cas_file(self.cas_root, digest) as handle:
                data = handle.read(parser.MAX_BYTES + 1)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError('CAS digest mismatch on a note')
        return data

    def pending(self) -> list[dict]:
        """The live note heads of this deployment missing keyword chunks or active-target projections (bounded)."""
        def read(tx):
            rows = []
            seen: set[str] = set()
            queries = [NOTES_UNINDEXED_SQL]
            if self.pipeline is not None:
                queries.append(NOTES_UNPROJECTED_SQL)
            for sql in queries:
                if len(rows) >= self.batch:
                    break
                cur = tx.execute(sql, (self.deployment_id, self.batch - len(rows)))
                while True:
                    row = cur.fetchone()
                    if row is None:
                        break
                    d = dict(row)
                    rid = str(d['revision_id'])
                    if rid not in seen:
                        seen.add(rid)
                        rows.append(d)
            return rows
        return self._tx(read)

    def _index_revision(self, row: dict, *, media_type: str = NOTE_MEDIA_TYPE) -> int:
        """Write one revision's keyword chunks and (when pipeline is active) vector chunks + projections."""
        from .foundation import chunker
        from .foundation.postgres import chunks as chunk_rows, reembedding
        ref = str(row['ref'])
        data = self._read(str(row['content_sha256']))
        title = str(row.get('title') or ref)[:publication.TITLE_MAX] or ref
        document = publication.Document(ref=ref, compartment=str(row['compartment_id']), title=title,
                                        category=str(row['category']), media_type=media_type, data=data,
                                        kind=str(row.get('kind') or 'docs'))
        parsed, pieces = publication.cut(document)
        if not pieces:
            return 0
        revision = str(uuid.UUID(str(row['revision_id'])))
        rows = [piece.row() for piece in pieces]
        text_by_ord = {piece.ordinal: piece.text for piece in pieces}

        for attempt in range(publication.REPLAN_MAX):
            vectors = self.pipeline.plan(document) if self.pipeline is not None else {}
            created_blobs: list[str] = []

            def write(tx):
                for piece in pieces:
                    tx.execute(publication.LEXICAL_SQL, (
                        self.deployment_id, revision, piece.ordinal, chunker.CHUNKER_SPEC, piece.content_hash,
                        json.dumps({'end': piece.end, 'start': piece.start}, sort_keys=True), piece.text))
                targets = reembedding.write_targets(tx, self.deployment_id)
                if targets:
                    if self.pipeline is None:
                        raise EmbeddingNotConfigured('a write target exists and this worker has no embedding pipeline')
                    publication._check_specs(tx, self.deployment_id, targets, parsed.spec)
                    missing = publication._missing_vectors(tx, self.deployment_id, targets, pieces, vectors)
                    if missing:
                        raise publication.TargetsChanged('%d chunk(s) of a write target have no vector' % len(missing))
                    for generation in targets:
                        staged = chunk_rows.stage(tx, self.deployment_id, revision, generation.id, rows, allow_active=True)
                        items = [reembedding.WorkItem(r_it, text_by_ord[r_it.ordinal]) for r_it in staged]
                        res = reembedding.project(
                            tx,
                            generation,
                            items,
                            vectors.get(generation.embedding_fingerprint, {}),
                            self.pipeline.blobs,
                            targets=targets,
                        )
                        created_blobs.extend(res.created_blobs)
                return len(pieces)

            try:
                return self._tx(write)
            except (publication.TargetsChanged, reembedding.TargetsNotHeld):
                for digest in created_blobs:
                    try:
                        self._tx(lambda tx, d=digest: self.pipeline.blobs.discard(tx, d))
                    except Exception:
                        pass
                if attempt == publication.REPLAN_MAX - 1:
                    raise
            except BaseException:
                for digest in created_blobs:
                    try:
                        self._tx(lambda tx, d=digest: self.pipeline.blobs.discard(tx, d))
                    except Exception:
                        pass
                raise
        raise AssertionError('unreachable')

    def index_note(self, row: dict) -> int:
        """Write one note revision's keyword chunks and projections; returns chunk count (0: nothing to index)."""
        ref = str(row['ref'])
        if NOTE_REF_RE.fullmatch(ref) is None:
            raise ValueError('not a native note reference')
        return self._index_revision(row, media_type=NOTE_MEDIA_TYPE)

    def backfill_indexed_documents(self) -> int:
        """Project any already keyword-indexed document heads missing projections for active/building generations."""
        if self.pipeline is None:
            return 0
        def read(tx):
            cur = tx.execute(INDEXED_DOCS_UNPROJECTED_SQL, (self.deployment_id, self.batch))
            out = []
            while True:
                r = cur.fetchone()
                if r is None:
                    return out
                out.append(dict(r))
        total = 0
        while True:
            rows = self._tx(read)
            if not rows:
                return total
            for row in rows:
                mt = 'text/plain' if str(row['ref']).endswith('.text') else NOTE_MEDIA_TYPE
                total += self._index_revision(row, media_type=mt)
            if len(rows) < self.batch:
                return total

    def reconcile(self) -> dict[str, object]:
        """Index every pending note once (one transaction per note); refusals are skipped for a while, not retried hot."""
        now = self.clock()
        self._skip = {rid: until for rid, until in self._skip.items() if until > now}
        indexed = chunks = 0
        outcomes: list[tuple[str, str]] = []
        for row in self.pending():
            rid = str(row['revision_id'])
            if rid in self._skip:
                continue
            try:
                written = self.index_note(row)
            except Exception as error:
                if _connection_lost(error):
                    raise
                self._skip[rid] = now + NOTES_INDEX_SKIP_SECONDS
                reason = getattr(error, 'reason', None) or getattr(error, 'sqlstate', None) or type(error).__name__
                outcomes.append((str(row['ref']), 'refused:%s' % reason))
                continue
            if written == 0:
                self._skip[rid] = now + NOTES_INDEX_SKIP_SECONDS
                outcomes.append((str(row['ref']), 'empty'))
                continue
            indexed += 1
            chunks += written
            outcomes.append((str(row['ref']), 'indexed:%d' % written))
        self._last_sweep = now
        return {'indexed': indexed, 'chunks': chunks, 'outcomes': outcomes}

    def cycle(self) -> dict[str, object]:
        """Adopt and claim 'notes/index' jobs; reconcile when any was claimed or the sweep is due; complete the jobs."""
        adopted = self._tx(lambda tx: adopt_notes_index_outbox(tx))
        leases = list(self._tx(lambda tx: jobs.claim(tx, self.owner, NOTES_INDEX_LEASE_SECONDS,
                                                      NOTES_INDEX_CLAIM_LIMIT, kind_prefix=NOTES_INDEX_KIND)))
        leases = [lease for lease in leases if lease.effect_kind == NOTES_INDEX_KIND]
        due = self._last_sweep is None or self.clock() - self._last_sweep >= self.sweep_seconds
        result: dict[str, object] = {'adopted': adopted, 'claimed': len(leases), 'completed': 0, 'failed': 0,
                                     'indexed': 0, 'chunks': 0, 'outcomes': []}
        if not leases and not due:
            return result
        try:
            result.update(self.reconcile())
        except Exception:
            for lease in leases:
                try:
                    self._tx(lambda tx, le=lease: jobs.fail(tx, le.job_id, self.owner, le.epoch, le.attempts, self.rng))
                except Exception:
                    pass
            raise
        for lease in leases:
            try:
                self._tx(lambda tx, le=lease: jobs.commit_stage(tx, le.job_id, self.owner, le.epoch))
                result['completed'] += 1
            except LeaseLost:
                result['failed'] += 1
        return result
