"""The journalled erasure executor (default store N2b; design section 13 row N2b, section 2.3 R-d).

Runs the erasure path of registered migration 0014_erasure (sql/0014_erasure.sql, ratified by the owner at its
proposal's exact bytes; design section 13: "an owner-ruled migration replacing the delete-refusing triggers with one
journalled erasure path"), as the erasure login provisioned by deployment/target-roles/provision-erasure.sql. The
live drill (tests/test_erasure_live.py) runs it on a disposable database the migration runner built.

One erasure removes everything the store holds for one TOMBSTONED reference, in this order, each step recorded in
the journal (rb_erasure.steps) before the next may run:

  open        the request row and its plan (every revision, artifact and digest to remove) are written first
  lexical     rb_lexical.entries of the reference, every version
  projections rb_model.projections of every revision, every generation
  chunks      rb_model.chunks of every revision
  artifacts   rb_model.vector_artifacts of the plan that no remaining chunk or projection embeds
  revisions   rb_content.revisions of the reference (and, by the 0018 cascade, its chunk keyword rows)
  objects     rb_content.objects commitments of the plan that no remaining row references
  head        the tombstoned head's title redacted at a new publication version (the tombstone and its hash stay)
  cas         the CAS files of every unreferenced planned digest removed (this module; files are not transactional)
  compact     wait (bounded) until nothing at or before the deletes' xid is left (no running transaction id in any
              database of the cluster, prepared ones included; no snapshot of this database; no replication slot),
              which the database checks and records (rb_erasure.mark_horizon); then
              VACUUM (FULL, ANALYZE) of every affected table as the table owner, verified by the database: every
              relation file that held the deleted rows must have been replaced by a rewrite after that check
  close       the database checks that nothing of the reference is left but its tombstone and writes the receipt

Database steps run inside rb_erasure.run_step, which deletes and records in ONE transaction, so a crash leaves a
step either done and recorded or not done. The cas and compact steps act first and record after: a crash between
the two repeats the action, which is idempotent (a removed file stays removed; a second rewrite is another
rewrite). `run` reads the journal and continues after the last recorded step, so it is the resume path too.

Why VACUUM FULL and not VACUUM (measured on PostgreSQL 16.15 + pgvector 0.8.7, docs/erasure.md): after DELETE and
a plain VACUUM the deleted heap and TOAST tuples' bytes stay in the relation's pages (pruning compacts the page
without overwriting the freed space) and a GIN index keeps the deleted lexemes in its entry tree; pgvector's HNSW
vacuum does overwrite a deleted element's vector. A rewrite copies only the rows that are not dead into new files,
and a deleted row is not dead while any snapshot older than its delete can still see it (a long pg_dump, an idle
transaction, a replication slot, a prepared transaction), nor while any transaction id at or before the delete is
still running in ANY database of the cluster (it is in every new snapshot, the rewrite's own included): the rewrite
would carry it into the new file. Hence the horizon wait before every VACUUM FULL, and the database's own check
(mark_horizon, record_compaction).

Planner statistics: the compaction's ANALYZE replaces the live pg_statistic rows of the affected tables with values
of the remaining rows only. The superseded pg_statistic rows stay in that catalog's pages until a VACUUM (FULL) of
pg_statistic, which PostgreSQL 16 allows only to a superuser or the database owner, neither of which this path is.
`rewrite_statistics` is that operator act (docs/erasure.md section 4), checked and journalled by the database
(mark_statistics, record_statistics: the request's 'statistics' row); the receipt states the residual until then.

Connections: `erasure` is the relaybrain_erasure login (EXECUTE on the path's functions, no table privilege);
`owner` is the table owner (relaybrain_migration_owner), used only for VACUUM FULL, which PostgreSQL 16 allows
only to a table's owner. Neither is a runtime login of the API or the ingest worker.

The note tables (proposed migration 0017_notes, docs/proposals/0017-notes/): where the database carries the extended
path, it says so through rb_erasure.path() (the step order with 'notes' before 'revisions', and the tables to
compact with rb_notes.links and rb_notes.notes), and `run` follows it; a database with 0014 alone has no such
function and the order above applies. Registered migration 0018_lexical_chunks adds the chunk keyword rows
(rb_lexical.lexical_chunks, deleted by the cascade of the revisions step) after 0017's tables, with 0017's step order.
Only the three known paths (0014, 0017, 0018) are accepted.
"""
import argparse
import re
import hashlib
import json
import os
import stat
import sys
import tempfile
import time
import uuid
from pathlib import Path
from .cas_files import cas_locations

from ...security import OrderExpired, OrderRefused, verify_erasure_order
from .deployment_config import ConfigRefused, _load_document, read_public_key_files

DB_STEPS = ('lexical', 'projections', 'chunks', 'artifacts', 'revisions', 'objects', 'head')
STEPS = DB_STEPS + ('cas', 'compact')
# The tables an erasure deletes from or updates (rb_erasure.affected_tables in 0014, same order).
AFFECTED_TABLES = ('rb_lexical.entries', 'rb_model.projections', 'rb_model.chunks', 'rb_model.vector_artifacts',
                   'rb_content.revisions', 'rb_content.objects', 'rb_publication.heads')
# The path as extended to the note tables (0017_notes): the 'notes' step runs before 'revisions' (a link row
# references its revision), and compaction also rewrites the two note tables.
NOTES_DB_STEPS = ('lexical', 'projections', 'chunks', 'artifacts', 'notes', 'revisions', 'objects', 'head')
NOTES_STEPS = NOTES_DB_STEPS + ('cas', 'compact')
NOTES_AFFECTED_TABLES = ('rb_lexical.entries', 'rb_model.projections', 'rb_model.chunks', 'rb_model.vector_artifacts',
                         'rb_notes.links', 'rb_notes.notes', 'rb_content.revisions', 'rb_content.objects', 'rb_publication.heads')
# The path as extended by 0018_lexical_chunks: 0017's steps (the chunk keyword rows cascade from 'revisions'), and
# compaction also rewrites the chunk keyword rows, after 0017's tables.
CHUNKS_AFFECTED_TABLES = NOTES_AFFECTED_TABLES + ('rb_lexical.lexical_chunks',)
# The path as extended by 0022_documents: 'documents' runs after 'notes' and before 'revisions', and compaction
# also rewrites rb_documents.documents.
DOCUMENTS_DB_STEPS = ('lexical', 'projections', 'chunks', 'artifacts', 'notes', 'documents', 'revisions', 'objects', 'head')
DOCUMENTS_STEPS = DOCUMENTS_DB_STEPS + ('cas', 'compact')
DOCUMENTS_AFFECTED_TABLES = CHUNKS_AFFECTED_TABLES + ('rb_documents.documents',)
LARGE_MEDIA_AFFECTED_TABLES = DOCUMENTS_AFFECTED_TABLES + ('rb_documents.large_media_chunks',)
DIGEST_CHARS = frozenset('0123456789abcdef')
MAX_RETENTION_DAYS = 3650
_STEP_NAME_RE = re.compile(r'^[a-z][a-z0-9_]{0,62}$')
_TABLE_REL_RE = re.compile(r'^rb_[a-z0-9_]+\.[a-z0-9_]+$')
CAS_LOCK_PREFIX = b'relaybrain/cas/'
# The catalogs that hold sampled column values (the statistics residual, docs/erasure.md section 4).
STATISTICS_CATALOGS = ('pg_catalog.pg_statistic', 'pg_catalog.pg_statistic_ext_data')

OPEN_SQL = "SELECT rb_erasure.open(%s,%s,%s) AS plan"
STEP_SQL = "SELECT rb_erasure.run_step(%s,%s,%s) AS affected"
CANDIDATES_SQL = "SELECT digest, referenced FROM rb_erasure.cas_candidates(%s,%s)"
RECORD_CAS_SQL = "SELECT rb_erasure.record_cas(%s,%s,%s::text[],%s::text[]) AS affected"
RECORD_COMPACTION_SQL = "SELECT rb_erasure.record_compaction(%s,%s) AS lsn"
HORIZON_SQL = "SELECT rb_erasure.horizon(%s,%s) AS horizon"
MARK_HORIZON_SQL = "SELECT rb_erasure.mark_horizon(%s,%s) AS evidence"
MARK_STATISTICS_SQL = "SELECT rb_erasure.mark_statistics(%s,%s) AS evidence"
RECORD_STATISTICS_SQL = "SELECT rb_erasure.record_statistics(%s,%s) AS addendum"
CLOSE_SQL = "SELECT rb_erasure.close(%s,%s,%s::jsonb) AS receipt"
AFFECTED_SQL = "SELECT unnest(rb_erasure.affected_tables())::text"
STATE_SQL = "SELECT ref, closed, steps, receipt FROM rb_erasure.state(%s,%s)"
OPEN_REQUESTS_SQL = "SELECT id, ref FROM rb_erasure.open_requests(%s)"
LOCK_SQL = "SELECT pg_catalog.pg_advisory_xact_lock(%s)"
PATH_PRESENT_SQL = "SELECT pg_catalog.to_regprocedure('rb_erasure.path()') IS NOT NULL AS present"
PATH_SQL = "SELECT rb_erasure.path() AS path"
HEAD_BY_REF_SQL = "SELECT ref, tombstoned FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s"
HEAD_BY_SHA256_SQL = (
    "SELECT ref, tombstoned FROM rb_publication.heads"
    " WHERE deployment_id=%s AND encode(pg_catalog.sha256(pg_catalog.convert_to(ref,'UTF8')),'hex')=%s"
)
# The document columns the erasure path never changes (0022's 'documents' step clears only original_filename,
# probe_verdicts, page_count and enriched_by and sets erased): the R-d commitments. They are read before the erasure
# runs (the baseline) and compared with the row after it closed.
PRESERVED_DOCUMENT_COMMITMENTS = ('byte_length', 'released_sha256', 'derived_ref', 'derived_sha256', 'digestion_state',
                                  'quarantine_sha256', 'quarantine_length')
DOCUMENT_STATE_BY_REF_SQL = (
    "SELECT tombstoned, byte_length, released_sha256, derived_ref, derived_sha256, digestion_state,"
    " quarantine_sha256, quarantine_length"
    " FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s"
)
DOCUMENT_COMMITMENTS_SQL = (
    "SELECT erased, tombstoned, original_filename, probe_verdicts, page_count, enriched_by,"
    " byte_length, released_sha256, derived_ref, derived_sha256, digestion_state,"
    " quarantine_sha256, quarantine_length"
    " FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s"
)
# Post-erasure verification of a document order (DD-7 review N2). It runs after the erasure closed, so its failure is
# never a refusal: the data is already gone and the receipt is stored. The envelope of a document order carries
# document_verification = {status: 'verified' | 'failed', basis, failures}, and the CLI exits
# EXIT_VERIFICATION_WARNING (the envelope is still printed and written). basis: 'before-erasure' (the baseline was read
# before the journal held a 'documents' step), 'before-resume' (a resumed request whose 'documents' step had already
# run: the baseline is the row as this run found it) or 'none' (a closed request replayed: only the absolute checks
# run; the preserved columns are not compared).
EXIT_VERIFICATION_WARNING = 4
SESSION_USER_SQL = "SELECT session_user"
ERASURE_ROLE = "relaybrain_erasure"
OWNER_ROLE = "relaybrain_migration_owner"
# NM D-4 (design section 1.6): an order file or mapping holds exactly one core-signed compact JWS under this key.
# Plain order fields and inline JSON are refused 'order unsigned'.
ORDER_KEYS = frozenset(("signed_order",))
# The residual the executor states beside the database receipt (design section 4.4, line 3): past titles in the
# Governor's proposal records survive the erasure (E786 Q4 = B); DD-7 adds document proposal records for doc/ refs.
ADDITIONAL_RESIDUALS = ("governor_proposal_titles",)
DOCUMENT_ADDITIONAL_RESIDUALS = ("governor_proposal_titles", "governor_document_proposals")
REQUESTER_RECEIPT_STATEMENT = (
    "The record, its derived text, chunks, lexical rows and projections are erased; "
    "no copy remains reachable through this record."
)
CONFIG_KEYS = frozenset((
    "deployment", "cas_dir", "s3", "order_dir",
    "issuer", "audience", "public_key_files", "guardian_config",
    "erasure_conninfo", "erasure_password_file",
    "owner_conninfo", "owner_password_file",
    "backup_retention_days", "wal_archive_retention_days",
    "compaction_timeout_ms", "horizon_wait_ms", "horizon_poll_ms",
))
# The order trust settings: required, and equal to the same deployment's Guardian config (its API config: deployment
# id, issuer, audience and pinned public keys), so an order for one source cannot run against another deployment.
REQUIRED_CONFIG_KEYS = ("issuer", "audience", "public_key_files", "guardian_config")
# The executor's own pins: the database steps are bounded; compaction gets its own, longer, statement timeout.
STEP_SETTINGS = (("statement_timeout", "30000"), ("lock_timeout", "5000"))


class ErasureRefused(Exception):
    """The erasure cannot proceed as asked (bad input, wrong state, unsafe CAS path, horizon not reached)."""


def _horizon_refusal(horizon, waited_ms):
    """The operator's message when the horizon wait times out: what still holds the horizon, by kind (no query text)."""
    kinds = []
    for blocker in horizon.get('blockers') or []:
        source = blocker.get('source')
        if source == 'running_transactions':
            kinds.append('transaction ids at or before xid %s still running in the cluster (snapshot xmin %s)'
                         % (blocker.get('xid'), blocker.get('snapshot_xmin')))
        elif source == 'session':
            kinds.append('session pid %s (%s, database %s)' % (blocker.get('pid'), blocker.get('backend_type'), blocker.get('database')))
        elif source == 'replication_slot':
            kinds.append('replication slot %s' % blocker.get('slot'))
        else:
            kinds.append('prepared transaction xid %s (database %s)' % (blocker.get('xid'), blocker.get('database')))
    what = 'compaction' if horizon.get('phase') == 'compact' else 'statistics rewrite'
    return ('%s refused: %d snapshot(s) or transaction(s) at or before xid %s still open after %d ms: %s; '
            'the request stays as it is, run it again when they have ended'
            % (what, len(kinds), horizon.get('xid'), waited_ms, ', '.join(kinds)))


def _uuid(value, what):
    if not isinstance(value, str):
        raise ErasureRefused(what + ' shape')
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ErasureRefused(what + ' shape') from None


def _digest(value):
    if not isinstance(value, str) or len(value) != 64 or not set(value) <= DIGEST_CHARS:
        raise ErasureRefused('digest shape')
    return value


def _ref_value(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 512 or not all(32 <= ord(c) < 127 for c in value):
        raise ErasureRefused('ref shape')
    return value


def _reject_traversal(path, what):
    try:
        raw = os.fspath(path)
    except TypeError:
        raise ErasureRefused(f"{what} shape") from None
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise ErasureRefused(f"{what} shape")
    if ".." in raw.replace("\\", "/").split("/") or ".." in Path(raw).parts:
        raise ErasureRefused(f"{what} path traversal refused")
    return raw


def _read_owned_file(path, what, max_bytes=65536):
    raw = _reject_traversal(path, what)
    try:
        fd = os.open(raw, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise ErasureRefused(f"{what} must be a regular file of the caller, mode 0600 or 0400, 1..{max_bytes} bytes") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or not 0 < info.st_size <= max_bytes:
            raise ErasureRefused(f"{what} must be a regular file of the caller, mode 0600 or 0400, 1..{max_bytes} bytes")
        data = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise ErasureRefused(f"{what} must be a regular file of the caller, mode 0600 or 0400, 1..{max_bytes} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ErasureRefused(f"{what} must be valid UTF-8") from None


def _check_order_dir(order_dir):
    raw = _reject_traversal(order_dir, "order_dir")
    try:
        info = os.lstat(raw)
    except OSError:
        raise ErasureRefused("order_dir must be an existing directory (not a symlink)") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ErasureRefused("order_dir must be an existing directory (not a symlink)")
    return Path(raw)


def _unique_pairs(items):
    out = {}
    for key, value in items:
        if key in out:
            raise ValueError('duplicate key')
        out[key] = value
    return out


def _load_signed_order(order):
    """The compact JWS of an order file (path) or mapping holding exactly {"signed_order": "<JWS>"}. Plain order
    fields, wrappers and inline JSON are refused 'order unsigned' (design section 1.6 item 1)."""
    if isinstance(order, dict):
        data = order
    elif isinstance(order, (str, Path)):
        if isinstance(order, str) and order.lstrip().startswith(('{', '[')):
            raise ErasureRefused('order unsigned')
        raw_text = _read_owned_file(order, "order file", 65536)
        try:
            data = json.loads(raw_text, object_pairs_hook=_unique_pairs)
        except Exception:
            raise ErasureRefused('order unsigned') from None
    else:
        raise ErasureRefused('order unsigned')
    if not isinstance(data, dict) or set(data) != ORDER_KEYS or not isinstance(data['signed_order'], str):
        raise ErasureRefused('order unsigned')
    return data['signed_order']


_VERIFIED = object()


class VerifiedOrder:
    """The claims of an order the core signed and this executor verified (made only by parse_order). `expired` means
    every check passed but exp: execute_order then runs it only to resume a request the journal already holds."""

    __slots__ = ('request_id', 'source', 'ref_sha256', 'ref', 'kid', 'jti', 'iat', 'exp', 'expired')

    def __init__(self, seal, kid, claims, *, ref, expired):
        if seal is not _VERIFIED:
            raise ErasureRefused('order unsigned')
        self.request_id = _uuid(claims['rid'], 'order request_id')
        self.source = claims['src']
        self.ref_sha256 = _digest(claims['rsh'])
        self.ref = ref
        self.kid, self.jti, self.iat, self.exp = kid, claims['jti'], claims['iat'], claims['exp']
        self.expired = bool(expired)

    def __setattr__(self, name, value):
        if hasattr(self, 'expired'):
            raise AttributeError('a verified order is read-only')
        object.__setattr__(self, name, value)

    def __repr__(self):
        return 'VerifiedOrder(request_id=%s, kid=%s, expired=%s)' % (self.request_id, self.kid, self.expired)


def parse_order(order, *, keys, issuer, audience, ref=None, now=None):
    """Verify a core-signed erasure order (security.verify_erasure_order: typ, kid pinned, signature, issuer,
    audience, the exact claims, nbf; exp last) and the optional ref against its rsh. Returns a VerifiedOrder. Runs
    before any database connection; an expired order comes back flagged, for the journal check of execute_order."""
    token = _load_signed_order(order)
    try:
        kid, claims = verify_erasure_order(token, keys, issuer, audience, now=now)
        expired = False
    except OrderExpired as lapsed:
        kid, claims, expired = lapsed.kid, lapsed.claims, True
    except OrderRefused as refusal:
        raise ErasureRefused(refusal.code) from None
    if ref is not None:
        ref = _ref_value(ref)
        if hashlib.sha256(ref.encode('utf-8')).hexdigest() != claims['rsh']:
            raise ErasureRefused('order ref_sha256 does not match ref')
    return VerifiedOrder(_VERIFIED, kid, claims, ref=ref, expired=expired)


def _is_document_ref(ref):
    return isinstance(ref, str) and len(ref) == 36 and ref.startswith('doc/') and set(ref[4:]) <= DIGEST_CHARS


def _is_derived_document_ref(ref):
    if not isinstance(ref, str) or not ref.startswith('doc/'):
        return False
    if len(ref) == 41 and ref.endswith('.text'):
        return set(ref[4:36]) <= DIGEST_CHARS
    if len(ref) == 47 and ref.endswith('.transcript'):
        return set(ref[4:36]) <= DIGEST_CHARS
    return False


def receipt_envelope(order, receipt, document_verification=None):
    """The receipt return payload for an executed order, from the VERIFIED order (never a raw order). The envelope
    echoes the order's kid and jti, and states the residual outside the database receipt (design sections 1.6 item 5,
    4.4); the database receipt and its receipt_sha256 are unchanged. A document order's envelope also carries the
    post-erasure document_verification (absent for a note order, whose envelope keeps its NM D-4 shape)."""
    if not isinstance(order, VerifiedOrder):
        raise ErasureRefused('order unsigned')
    if not isinstance(receipt, dict):
        raise ErasureRefused('receipt shape')
    canonical = json.dumps(receipt, sort_keys=True, separators=(',', ':')).encode('utf-8')
    receipt_sha256 = hashlib.sha256(canonical).hexdigest()
    deployment_part = str(receipt.get('deployment') or '')
    receipt_id = str(uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"relaybrain:erasure-receipt:{deployment_part}:{order.request_id}:{receipt_sha256}",
    ))
    residuals = list(DOCUMENT_ADDITIONAL_RESIDUALS if _is_document_ref(receipt.get('ref')) else ADDITIONAL_RESIDUALS)
    envelope = {
        'ok': True,
        'receipt_id': receipt_id,
        'receipt_sha256': receipt_sha256,
        'request_id': order.request_id,
        'source': order.source,
        'ref_sha256': order.ref_sha256,
        'order_kid': order.kid,
        'order_jti': order.jti,
        'additional_residuals': residuals,
        'receipt': receipt,
    }
    if document_verification is not None:
        envelope['document_verification'] = document_verification
    return envelope


def requester_receipt_view(envelope):
    """Non-disclosing receipt view for the requester (document door section 10, NM D-4 section 4.2):
    states that the record, its derived text, chunks, lexical rows and projections are erased and
    'no copy remains reachable through this record', cites the backup and optional WAL-archive retention
    deadlines, and never discloses whether bytes were retained for another record (existence-oracle rule)."""
    if not isinstance(envelope, dict) or not envelope.get('ok') or not isinstance(envelope.get('receipt'), dict):
        raise ErasureRefused('receipt shape')
    rcpt = envelope['receipt']
    backups = rcpt.get('backups') if isinstance(rcpt.get('backups'), dict) else {}
    wal = rcpt.get('wal') if isinstance(rcpt.get('wal'), dict) else {}
    ref_val = rcpt.get('ref')
    kind = 'document' if _is_document_ref(ref_val) else 'note'
    return {
        'ok': True,
        'kind': kind,
        'status': 'erased',
        'receipt_id': envelope['receipt_id'],
        'receipt_sha256': envelope['receipt_sha256'],
        'request_id': envelope['request_id'],
        'source': envelope['source'],
        'ref_sha256': envelope['ref_sha256'],
        'order_kid': envelope['order_kid'],
        'order_jti': envelope['order_jti'],
        'closed_at': rcpt.get('closed_at'),
        'erased_components': ['record', 'derived_text', 'chunks', 'lexical_rows', 'projections'],
        'statement': REQUESTER_RECEIPT_STATEMENT,
        'backup_retention_days': backups.get('retention_days'),
        'backup_deadline': backups.get('deadline'),
        'wal_archive_retention_days': wal.get('archive_retention_days'),
        'wal_archive_deadline': wal.get('archive_deadline'),
        'additional_residuals': list(envelope.get('additional_residuals') or ()),
    }


def admin_order_view(envelope):
    """Administrator / decider order view (document door section 10): records 'bytes retained: referenced elsewhere'
    when any planned object, artifact or CAS digest remains referenced by another record, without naming where."""
    if not isinstance(envelope, dict) or not envelope.get('ok') or not isinstance(envelope.get('receipt'), dict):
        raise ErasureRefused('receipt shape')
    rcpt = envelope['receipt']
    retained_map = rcpt.get('retained_shared') if isinstance(rcpt.get('retained_shared'), dict) else {}
    bytes_retained = any(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in retained_map.values())
    bytes_status = 'bytes retained: referenced elsewhere' if bytes_retained else 'bytes removed'
    base = requester_receipt_view(envelope)
    view = {
        **base,
        'retained_shared': bytes_retained,
        'bytes_status': bytes_status,
    }
    if isinstance(envelope.get('document_verification'), dict):
        view['document_verification'] = envelope['document_verification']
    return view


def cas_lock_key(digest):
    """The per-digest advisory lock key the CAS step holds while it checks and removes a file. The CAS writer
    (ingestion, N5) must take the same key before it writes a file and commits the row that references it."""
    return int.from_bytes(hashlib.sha256(CAS_LOCK_PREFIX + _digest(digest).encode('ascii')).digest()[:8], 'big', signed=True)


def policy(backup_retention_days, wal_archive_retention_days=None):
    """The retention inputs the receipt states its deadlines from (docs/erasure.md, "Retention")."""
    for value, what in ((backup_retention_days, 'backup_retention_days'), (wal_archive_retention_days, 'wal_archive_retention_days')):
        if value is None and what == 'wal_archive_retention_days':
            continue
        if type(value) is not int or not 0 <= value <= MAX_RETENTION_DAYS:
            raise ErasureRefused(what + ' must be an integer 0-%d' % MAX_RETENTION_DAYS)
    return {'backup_retention_days': backup_retention_days, 'wal_archive_retention_days': wal_archive_retention_days}


def path_from(reported):
    """(steps, tables) of the path the database reports (rb_erasure.path()), or the 0014 path for None. Only the 0014
    path, the path extended by 0017_notes and that path with 0018's table are accepted: a database that reports
    anything else is refused."""
    if reported is None:
        return STEPS, AFFECTED_TABLES
    if not isinstance(reported, dict) or set(reported) != {'steps', 'affected_tables'}:
        raise ErasureRefused('erasure path shape')
    steps, tables = reported['steps'], reported['affected_tables']
    if not isinstance(steps, list) or not isinstance(tables, list):
        raise ErasureRefused('erasure path shape')
    if (tuple(steps), tuple(tables)) == (DOCUMENTS_STEPS, LARGE_MEDIA_AFFECTED_TABLES):
        return DOCUMENTS_STEPS, LARGE_MEDIA_AFFECTED_TABLES
    if (tuple(steps), tuple(tables)) == (DOCUMENTS_STEPS, DOCUMENTS_AFFECTED_TABLES):
        return DOCUMENTS_STEPS, DOCUMENTS_AFFECTED_TABLES
    if (tuple(steps), tuple(tables)) == (NOTES_STEPS, CHUNKS_AFFECTED_TABLES):
        return NOTES_STEPS, CHUNKS_AFFECTED_TABLES
    if (tuple(steps), tuple(tables)) == (NOTES_STEPS, NOTES_AFFECTED_TABLES):
        return NOTES_STEPS, NOTES_AFFECTED_TABLES
    if (tuple(steps), tuple(tables)) == (STEPS, AFFECTED_TABLES):
        return STEPS, AFFECTED_TABLES
    base_tables = tuple(t for t in tables if t != 'rb_documents.large_media_chunks')
    lm_valid = (
        'rb_documents.large_media_chunks' not in tables
        or tuple(tables) == LARGE_MEDIA_AFFECTED_TABLES
        or (len(tables) > len(DOCUMENTS_AFFECTED_TABLES) and tables[-1] == 'rb_documents.large_media_chunks')
    )
    if (
        len(steps) >= len(DOCUMENTS_STEPS)
        and len(base_tables) >= len(DOCUMENTS_AFFECTED_TABLES)
        and tuple(steps[-2:]) == ('cas', 'compact')
        and all(isinstance(s, str) and _STEP_NAME_RE.fullmatch(s) for s in steps)
        and len(set(steps)) == len(steps)
        and tuple(base_tables[:len(DOCUMENTS_AFFECTED_TABLES)]) == DOCUMENTS_AFFECTED_TABLES
        and lm_valid
        and all(isinstance(t, str) and _TABLE_REL_RE.fullmatch(t) for t in tables)
        and len(set(tables)) == len(tables)
    ):
        pos = 0
        for req in DOCUMENTS_STEPS:
            try:
                idx = steps.index(req, pos)
            except ValueError:
                raise ErasureRefused('unknown erasure path') from None
            pos = idx + 1
        return tuple(steps), tuple(tables)
    raise ErasureRefused('unknown erasure path')


def remove_cas_file(cas_dir, digest):
    """Remove every location of the digest's file (cas_files.cas_locations: the sharded cas_path and a legacy flat file) if
    present; True when both are absent afterwards. Never follows a link out of the store."""
    root = Path(cas_dir)
    d = _digest(digest)
    sharded, flat = cas_locations(root, d)
    for path in (sharded, flat):
        try:
            if path.is_symlink():
                raise ErasureRefused('CAS entry is a link: ' + digest)
            os.unlink(path)
        except FileNotFoundError:
            pass
        if path.exists() or path.is_symlink():
            raise ErasureRefused('CAS entry still present: ' + digest)
    if sharded.parent.exists():
        _fsync_dir(sharded.parent)
    return True


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Eraser:
    """Open, run (and resume) one erasure. `fault(step, phase)` is a test seam called at 'inside' (the step's work is
    done, its record not yet committed) and 'after' (recorded); it is None in service."""

    def __init__(self, erasure, owner, cas_dir, retention, *, compaction_timeout_ms=600000, horizon_wait_ms=60000,
                 horizon_poll_ms=200, fault=None, clock=time.monotonic, sleep=time.sleep, cas_backend=None):
        self.erasure = erasure
        self.owner = owner
        self.cas_backend = cas_backend
        if cas_backend is not None:
            self.cas_dir = Path(cas_dir) if cas_dir else None
        else:
            self.cas_dir = Path(cas_dir)
            if not self.cas_dir.is_dir():
                raise ErasureRefused('CAS directory')
        self.policy = policy(**retention) if isinstance(retention, dict) else None
        if self.policy is None:
            raise ErasureRefused('retention policy')
        if type(compaction_timeout_ms) is not int or not 1000 <= compaction_timeout_ms <= 86400000:
            raise ErasureRefused('compaction timeout')
        self.compaction_timeout_ms = compaction_timeout_ms
        for value, what in ((horizon_wait_ms, 'horizon wait'), (horizon_poll_ms, 'horizon poll')):
            if type(value) is not int or not 0 <= value <= 86400000:
                raise ErasureRefused(what)
        self.horizon_wait_ms = horizon_wait_ms
        self.horizon_poll_ms = max(horizon_poll_ms, 10)
        self.fault = fault
        self._clock = clock
        self._sleep = sleep

    # ---- journal -------------------------------------------------------------------------------------------------

    def _tx(self):
        return self.erasure.transaction()

    def _pins(self, cursor):
        for name, value in STEP_SETTINGS:
            cursor.execute("SELECT set_config(%s,%s,true)", (name, value))

    def _hook(self, step, phase):
        if self.fault is not None:
            self.fault(step, phase)

    def open(self, deployment, ref, request=None):
        """Write the request and its plan; idempotent for a given request id. Returns (request, plan)."""
        deployment = _uuid(deployment, 'deployment')
        request = _uuid(request, 'request') if request is not None else str(uuid.uuid4())
        if not isinstance(ref, str) or not 1 <= len(ref) <= 512:
            raise ErasureRefused('ref shape')
        with self._tx():
            cursor = self.erasure.cursor()
            self._pins(cursor)
            plan = cursor.execute(OPEN_SQL, (deployment, request, ref)).fetchone()[0]
            self._hook('open', 'inside')
        self._hook('open', 'after')
        return request, plan

    def state(self, deployment, request):
        deployment, request = _uuid(deployment, 'deployment'), _uuid(request, 'request')
        with self._tx():
            row = self.erasure.cursor().execute(STATE_SQL, (deployment, request)).fetchone()
        if row is None:
            raise ErasureRefused('unknown erasure request')
        ref, closed, steps, receipt = row
        return {'ref': ref, 'closed': closed, 'steps': list(steps), 'receipt': receipt}

    def open_requests(self, deployment):
        deployment = _uuid(deployment, 'deployment')
        with self._tx():
            return [(str(i), r) for i, r in self.erasure.cursor().execute(OPEN_REQUESTS_SQL, (deployment,)).fetchall()]

    def path(self):
        """(steps, tables): the order the database's erasure path runs its steps in, and the tables compaction rewrites."""
        with self._tx():
            cursor = self.erasure.cursor()
            reported = None
            if cursor.execute(PATH_PRESENT_SQL).fetchone()[0]:
                reported = cursor.execute(PATH_SQL).fetchone()[0]
        return path_from(reported)

    # ---- steps ---------------------------------------------------------------------------------------------------

    def _db_step(self, deployment, request, step):
        with self._tx():
            cursor = self.erasure.cursor()
            self._pins(cursor)
            affected = cursor.execute(STEP_SQL, (deployment, request, step)).fetchone()[0]
            self._hook(step, 'inside')
        self._hook(step, 'after')
        return affected

    def verify_cas_r_d(self):
        """[C11] Enforce Rule R-d on external CAS backend before physical erasure."""
        if self.cas_backend is None:
            return
        try:
            self.cas_backend.verify_r_d()
        except Exception as exc:
            raise ErasureRefused(f'CAS Rule R-d violated: {exc}') from None

    def _cas_step(self, deployment, request):
        """Hold every planned digest's advisory lock, remove the unreferenced objects, record, release (one transaction)."""
        self.verify_cas_r_d()
        with self._tx():
            cursor = self.erasure.cursor()
            self._pins(cursor)
            candidates = cursor.execute(CANDIDATES_SQL, (deployment, request)).fetchall()
            for digest, _ in candidates:
                cursor.execute(LOCK_SQL, (cas_lock_key(digest),))
            # Re-read under the locks: a reference committed by a CAS writer before we locked is seen now.
            candidates = cursor.execute(CANDIDATES_SQL, (deployment, request)).fetchall()
            erased = sorted(_digest(d) for d, referenced in candidates if not referenced)
            retained = sorted(_digest(d) for d, referenced in candidates if referenced)
            if self.cas_backend is not None:
                for digest in erased:
                    try:
                        self.cas_backend.delete_verified(digest)
                    except Exception as exc:
                        raise ErasureRefused(f'CAS physical erasure incomplete: {exc}') from None
            else:
                for digest in erased:
                    remove_cas_file(self.cas_dir, digest)
                _fsync_dir(self.cas_dir)
            self._hook('cas', 'inside')
            affected = cursor.execute(RECORD_CAS_SQL, (deployment, request, erased, retained)).fetchone()[0]
        self._hook('cas', 'after')
        return affected

    def _horizon(self, deployment, request):
        with self._tx():
            cursor = self.erasure.cursor()
            self._pins(cursor)
            return cursor.execute(HORIZON_SQL, (deployment, request)).fetchone()[0]

    def _await_horizon(self, deployment, request, deadline):
        """Poll rb_erasure.horizon until nothing at or before its xid holds the xmin horizon; refuse at the deadline
        (the request stays open and `run` resumes it)."""
        while True:
            horizon = self._horizon(deployment, request)
            if horizon['clear']:
                return horizon
            if self._clock() >= deadline:
                raise ErasureRefused(_horizon_refusal(horizon, self.horizon_wait_ms))
            self._sleep(self.horizon_poll_ms / 1000.0)

    def _mark_horizon(self, deployment, request, deadline, sql=MARK_HORIZON_SQL, what='compaction'):
        """The database's own check and record (mark_horizon, or mark_statistics for the statistics rewrite); a holder
        that appeared after the poll is waited out."""
        while True:
            self._await_horizon(deployment, request, deadline)
            try:
                with self._tx():
                    cursor = self.erasure.cursor()
                    self._pins(cursor)
                    return cursor.execute(sql, (deployment, request)).fetchone()[0]
            except Exception as error:
                if getattr(error, 'sqlstate', None) != '55000' or what + ' refused' not in str(error):
                    raise
                if self._clock() >= deadline:
                    raise ErasureRefused('%s refused by the database after %d ms' % (what, self.horizon_wait_ms)) from None
                self._sleep(self.horizon_poll_ms / 1000.0)

    def _compact_step(self, deployment, request, tables=AFFECTED_TABLES):
        """Wait for the horizon (the database checks and records it), VACUUM (FULL, ANALYZE) every affected table as
        the owner, each after the horizon is confirmed again, then let the database verify the rewrite."""
        deadline = self._clock() + self.horizon_wait_ms / 1000.0
        self._mark_horizon(deployment, request, deadline)
        self.owner.autocommit = True
        cursor = self.owner.cursor()
        cursor.execute("SELECT set_config('statement_timeout',%s,false), set_config('lock_timeout','30000',false)",
                       (str(self.compaction_timeout_ms),))
        # The database's list, the one record_compaction verifies against, read again as the owner: it must be the
        # list of the path this run follows (rb_erasure.path(), read by run), or nothing is rewritten.
        listed = [row[0] for row in cursor.execute(AFFECTED_SQL).fetchall()]
        if not listed or listed != list(tables):
            raise ErasureRefused('affected tables differ from the executor list: %r' % (listed,))
        for table in tables:
            self._await_horizon(deployment, request, deadline)
            cursor.execute("VACUUM (FULL, ANALYZE) " + table)
            if table == tables[0]:
                self._hook('compact', 'inside')
        with self._tx():
            c = self.erasure.cursor()
            self._pins(c)
            lsn = c.execute(RECORD_COMPACTION_SQL, (deployment, request)).fetchone()[0]
        self._hook('compact', 'after')
        return lsn

    def run(self, deployment, request):
        """Run every step not yet recorded, in order, then close; returns the receipt. Also the resume path."""
        self.verify_cas_r_d()
        deployment, request = _uuid(deployment, 'deployment'), _uuid(request, 'request')
        state = self.state(deployment, request)
        if state['closed']:
            return state['receipt']
        done = set(state['steps'])
        steps, tables = self.path()
        for step in steps:
            if step in done:
                continue
            if step == 'cas':
                self._cas_step(deployment, request)
            elif step == 'compact':
                self._compact_step(deployment, request, tables)
            else:
                self._db_step(deployment, request, step)
        with self._tx():
            cursor = self.erasure.cursor()
            self._pins(cursor)
            receipt = cursor.execute(CLOSE_SQL, (deployment, request, json.dumps(self.policy))).fetchone()[0]
            self._hook('close', 'inside')
        self._hook('close', 'after')
        return receipt

    def erase(self, deployment, ref, request=None):
        request, _ = self.open(deployment, ref, request)
        return request, self.run(deployment, request)

    def erase_repository_compartment(self, deployment, compartment_id, *, refs=(), codemap_eraser=None, tables=None):
        """Compartment-wide CodeMap erasure (E538 R11, CM-2b Q3=A): erases every slice head via 0014, or purges
        rb_codemap.* + VACUUM FULL directly when 0 heads exist, then runs codemap_eraser (/internal/codemap/erasure)."""
        deployment = _uuid(deployment, 'deployment')
        compartment_id = _uuid(compartment_id, 'compartment_id')
        ref_list = list(refs)
        ref_receipts = []
        for ref in ref_list:
            req_id, receipt = self.erase(deployment, ref)
            ref_receipts.append({'ref': ref, 'request': req_id, 'receipt': receipt})
        zero_head_rows = 0
        if not ref_list:
            _, path_tables = self.path()
            compact_tables = tuple(tables) if tables is not None else path_tables
            with self.owner.transaction():
                has_fn = self.owner.execute(
                    "SELECT to_regprocedure('rb_codemap.erasure_step(uuid,text)') IS NOT NULL"
                ).fetchone()[0]
                if has_fn:
                    zero_head_rows = self.owner.execute(
                        "SELECT rb_codemap.erasure_step(%s, %s)",
                        (deployment, f"repo:{compartment_id}"),
                    ).fetchone()[0] or 0
            old_autocommit = self.owner.autocommit
            self.owner.autocommit = True
            try:
                for table in compact_tables:
                    schema_name, _, table_name = table.partition('.')
                    if not _TABLE_REL_RE.fullmatch(table):
                        raise ErasureRefused('unknown erasure path')
                    self.owner.execute(f'VACUUM (FULL, ANALYZE) "{schema_name}"."{table_name}"')
            finally:
                self.owner.autocommit = old_autocommit
        if codemap_eraser is not None:
            codemap_eraser(deployment, compartment_id)
        return {
            'version': 1,
            'deployment': deployment,
            'compartment_id': compartment_id,
            'refs': ref_list,
            'ref_receipts': ref_receipts,
            'zero_head_purged': not ref_list,
            'zero_head_rows': int(zero_head_rows),
        }

    def erase_codemap_repository(
        self,
        deployment,
        repository_id,
        *,
        signed_order,
        keys,
        issuer,
        audience,
        codemap_client=None,
        decision_id=None,
        now=None,
    ):
        """Reviewed ON-path repository erasure (E1188, closes RM-4 C1):
        1) Verify the core-signed 0014 order BEFORE any DB/CAS/UDS action.
        2) Resolve compartment_id from rb_authority.compartments (repo:<repository_id>).
        3) Purge PG slice heads + rb_codemap.* + VACUUM FULL FIRST.
        4) Dial codemap-service /internal/codemap/erasure ONLY after PG purge succeeds."""
        deployment = _uuid(deployment, 'deployment')
        repository_id = _uuid(repository_id, 'repository_id')
        order_jws = _load_signed_order(signed_order)
        verified = parse_order(
            {'signed_order': order_jws},
            keys=keys,
            issuer=issuer,
            audience=audience,
            ref=f'repo:{repository_id}',
            now=now,
        )
        if verified.expired:
            raise ErasureRefused('order expired')
        with self.owner.transaction():
            row = self.owner.execute(
                "SELECT id::text FROM rb_authority.compartments "
                "WHERE deployment_id=%s AND kind='repository' AND stable_id=%s",
                (deployment, f'repo:{repository_id}'),
            ).fetchone()
            if row is None:
                raise ErasureRefused('unknown repository compartment')
            compartment_id = _uuid(row[0], 'compartment_id')
            head_rows = self.owner.execute(
                "SELECT ref FROM rb_publication.heads "
                "WHERE deployment_id=%s AND compartment_id=%s ORDER BY ref",
                (deployment, compartment_id),
            ).fetchall()
        refs = tuple(r[0] for r in head_rows)

        def _codemap_eraser(dep_id, comp_id):
            if codemap_client is None:
                return None
            return codemap_client.call(
                "/internal/codemap/erasure",
                {
                    "repository_id": repository_id,
                    "compartment_id": comp_id,
                    "signed_order": order_jws,
                },
                authorized_compartment_ids=(comp_id,),
                decision_id=decision_id or verified.jti,
                route="/internal/codemap/erasure",
                repository_id=repository_id,
            )

        res = self.erase_repository_compartment(
            deployment,
            compartment_id,
            refs=refs,
            codemap_eraser=_codemap_eraser if codemap_client is not None else None,
        )
        res['repository_id'] = repository_id
        res['order_jti'] = verified.jti
        return res

    def _existing_state(self, deployment, request):
        try:
            return self.state(deployment, request)
        except ErasureRefused as error:
            if str(error) == 'unknown erasure request':
                return None
            raise

    def execute_order(self, deployment, order):
        """Run a VERIFIED order (parse_order: the core's signature and every claim were checked before any connection
        was opened). State first: a request the journal already holds for this rid resumes, or returns its stored
        receipt, even after exp (a half-run erasure is worse than a finished one); for another ref it is refused. An
        expired order the journal does not hold is refused 'order expired' (that check reads the journal and runs no
        step). Otherwise the head must be tombstoned and match rsh (a live note is refused before any step), then the
        journalled path runs. Returns the receipt envelope.

        Every ErasureRefused raised here is raised before the erasure closed: either before any step (nothing was
        erased) or by a step of the journalled path (the request stays open and a rerun of the same order resumes it).
        A document order is verified after it closed (_verify_document_commitments); that outcome is reported in the
        envelope's document_verification, never as a refusal."""
        if not isinstance(order, VerifiedOrder):
            raise ErasureRefused('order unsigned')
        self.verify_cas_r_d()
        deployment = _uuid(deployment, 'deployment')
        existing = self._existing_state(deployment, order.request_id)
        if existing is not None:
            if not isinstance(existing.get('ref'), str) or (
                hashlib.sha256(existing['ref'].encode('utf-8')).hexdigest() != order.ref_sha256
            ):
                raise ErasureRefused('order ref_sha256 does not match existing request')
            document = _is_document_ref(existing['ref'])
            if existing.get('closed') and existing.get('receipt') is not None:
                verification = self._verify_document_commitments(deployment, existing['ref'], None, 'none') if document else None
                return receipt_envelope(order, existing['receipt'], verification)
            baseline = basis = None
            if document:
                baseline = self._document_baseline(deployment, existing['ref'])
                basis = 'before-resume' if 'documents' in existing.get('steps', ()) else 'before-erasure'
            try:
                receipt = self.run(deployment, order.request_id)
            except ErasureRefused:
                raise
            except Exception as error:
                if getattr(error, 'sqlstate', None) in ('22023', '23505', '55000', '55006'):
                    raise ErasureRefused(str(error)) from None
                raise
            verification = self._verify_document_commitments(deployment, existing['ref'], baseline, basis) if document else None
            return receipt_envelope(order, receipt, verification)
        if order.expired:
            raise ErasureRefused('order expired')
        doc_state = None
        with self.owner.transaction():
            cursor = self.owner.cursor()
            if order.ref is not None:
                row = cursor.execute(HEAD_BY_REF_SQL, (deployment, order.ref)).fetchone()
            else:
                row = cursor.execute(HEAD_BY_SHA256_SQL, (deployment, order.ref_sha256)).fetchone()
            if row is not None and _is_document_ref(row[0]):
                doc_state = cursor.execute(DOCUMENT_STATE_BY_REF_SQL, (deployment, row[0])).fetchone()
        if row is None:
            raise ErasureRefused('unknown reference')
        head_ref, tombstoned = row
        if hashlib.sha256(head_ref.encode('utf-8')).hexdigest() != order.ref_sha256:
            raise ErasureRefused('order ref_sha256 does not match ref')
        if _is_derived_document_ref(head_ref):
            raise ErasureRefused('erasure targets the original document, never its derived .text head')
        baseline = None
        if _is_document_ref(head_ref):
            if doc_state is None:
                raise ErasureRefused('unknown document reference')
            if not tombstoned or not doc_state[0]:
                raise ErasureRefused('erasure needs a tombstoned head: retire the live document first')
            # Read in the same transaction as the tombstone check, before the request is opened.
            baseline = dict(zip(PRESERVED_DOCUMENT_COMMITMENTS, doc_state[1:]))
        elif not tombstoned:
            raise ErasureRefused('erasure needs a tombstoned head: retire the live note first')
        try:
            self.open(deployment, head_ref, order.request_id)
            receipt = self.run(deployment, order.request_id)
        except ErasureRefused:
            raise
        except Exception as error:
            if getattr(error, 'sqlstate', None) in ('22023', '23505', '55000', '55006'):
                raise ErasureRefused(str(error)) from None
            raise
        if _is_document_ref(head_ref):
            verification = self._verify_document_commitments(deployment, head_ref, baseline, 'before-erasure')
            return receipt_envelope(order, receipt, verification)
        return receipt_envelope(order, receipt)

    def _document_baseline(self, deployment, doc_ref):
        """The preserved commitment columns of the document row as they are now (PRESERVED_DOCUMENT_COMMITMENTS),
        or None when there is no row."""
        with self.owner.transaction():
            row = self.owner.cursor().execute(DOCUMENT_STATE_BY_REF_SQL, (deployment, doc_ref)).fetchone()
        return None if row is None else dict(zip(PRESERVED_DOCUMENT_COMMITMENTS, row[1:]))

    def _verify_document_commitments(self, deployment, doc_ref, baseline, basis):
        """Verify the R-d commitments of an erased document AFTER its erasure closed, and report, never refuse:
        erased=true and tombstoned, content-derived metadata cleared, byte_length, released_sha256, derived_ref,
        derived_sha256, digestion_state, quarantine_sha256 and quarantine_length equal to the baseline read before the
        run (when there is one), and quarantine commitments present when digestion_state='quarantined'. Returns
        {'status': 'verified' | 'failed', 'basis': basis, 'failures': [...]}."""
        with self.owner.transaction():
            row = self.owner.cursor().execute(DOCUMENT_COMMITMENTS_SQL, (deployment, doc_ref)).fetchone()
        failures = []
        if row is None:
            failures.append('document row missing')
        else:
            erased_flag, doc_tombstoned, original_filename, probe_verdicts, page_count, enriched_by = row[:6]
            after = dict(zip(PRESERVED_DOCUMENT_COMMITMENTS, row[6:]))
            if not erased_flag or not doc_tombstoned:
                failures.append('document row not marked erased')
            if (original_filename is not None or probe_verdicts is not None or page_count is not None
                    or enriched_by is not None):
                failures.append('document metadata not cleared')
            byte_length = after['byte_length']
            if type(byte_length) is not int or byte_length < 0:
                failures.append('byte_length commitment lost')
            if after['digestion_state'] == 'quarantined' and (
                    after['quarantine_sha256'] is None or after['quarantine_length'] is None):
                failures.append('quarantine commitments not preserved')
            if basis != 'none':
                if baseline is None:
                    failures.append('baseline unavailable')
                else:
                    for column in PRESERVED_DOCUMENT_COMMITMENTS:
                        if after[column] != baseline[column]:
                            failures.append(column + ' changed')
        return {'status': 'failed' if failures else 'verified', 'basis': basis, 'failures': failures}

    def rewrite_statistics(self, catalog, deployment, request):
        """The operator act that removes the planner-statistics residual of a CLOSED erasure: wait (bounded) until
        nothing at or before the compaction's statistics_xid holds the horizon, have the database check and record that
        (mark_statistics), VACUUM (FULL) pg_statistic and pg_statistic_ext_data on `catalog`, a connection of the
        database owner or a superuser (PostgreSQL 16 lets no one else vacuum a catalog), then have the database verify
        the rewrite and journal it (record_statistics: the request's 'statistics' row; the receipt itself is final).
        Returns that row's detail (phase, xid, horizon evidence, lsn). Idempotent: a journalled rewrite is returned."""
        deployment, request = _uuid(deployment, 'deployment'), _uuid(request, 'request')
        state = self.state(deployment, request)
        if not state['closed']:
            raise ErasureRefused('statistics rewrite before the erasure is closed')
        if 'statistics' not in state['steps']:
            deadline = self._clock() + self.horizon_wait_ms / 1000.0
            if self._await_horizon(deployment, request, deadline)['phase'] != 'statistics':
                raise ErasureRefused('statistics horizon')
            self._mark_horizon(deployment, request, deadline, MARK_STATISTICS_SQL, 'statistics rewrite')
            catalog.autocommit = True
            cursor = catalog.cursor()
            for relation in STATISTICS_CATALOGS:
                cursor.execute("VACUUM (FULL) " + relation)
        with self._tx():
            cursor = self.erasure.cursor()
            self._pins(cursor)
            return cursor.execute(RECORD_STATISTICS_SQL, (deployment, request)).fetchone()[0]


# ---- command line (D-4: `relaybrain erasure run --order <id>`) -----------------------------------------------

def _password(path):
    """One-line secret from a file the caller owns, mode 0600/0400, no symlink."""
    text = _read_owned_file(path, "password file", 4096).rstrip("\n")
    if not text or "\n" in text:
        raise ErasureRefused("password file must hold one line")
    return text


def _check_conninfo(conninfo):
    if not isinstance(conninfo, str) or not conninfo.strip():
        raise ErasureRefused("conninfo is required")
    try:
        import psycopg  # noqa: PLC0415
        params = psycopg.conninfo.conninfo_to_dict(conninfo)
        if "password" in params:
            raise ErasureRefused("conninfo must not carry a password; use --password-file")
    except ErasureRefused:
        raise
    except Exception:
        if "password=" in conninfo or "://" in conninfo and "@" in conninfo and ":" in conninfo.split("://", 1)[1].split("@", 1)[0]:
            raise ErasureRefused("conninfo must not carry a password; use --password-file") from None


def _connect(conninfo, password_file):
    import psycopg  # noqa: PLC0415 - lazy import so pure tests run without client sockets
    _check_conninfo(conninfo)
    kwargs = {"password": _password(password_file)} if password_file else {}
    return psycopg.connect(conninfo, autocommit=False, **kwargs)


def _load_config(path):
    if path is None:
        raise ErasureRefused("config file required (--config): the order trust settings live only there")
    raw = _read_owned_file(path, "config file", 65536)
    try:
        data = json.loads(raw, object_pairs_hook=_unique_pairs)
    except Exception:
        raise ErasureRefused("config file must be valid JSON") from None
    if not isinstance(data, dict):
        raise ErasureRefused("config file must be a JSON object")
    unknown = set(data) - CONFIG_KEYS
    if unknown:
        raise ErasureRefused("config unknown field: " + sorted(unknown)[0])
    return data


def _trust_text(value, what):
    if not isinstance(value, str) or not 1 <= len(value) <= 256:
        raise ErasureRefused("config " + what + " shape")
    return value


def _public_bytes(key):
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _order_trust(config, deployment):
    """(keys, issuer, audience) the order verifier pins: required in the erasure config, and equal to the same
    deployment's Guardian config (design section 1.6 item 3): deployment.id, deployment.issuer, deployment.audience
    and public_key_files (the same key ids holding the same public keys). Read before any database connection."""
    missing = [key for key in REQUIRED_CONFIG_KEYS if key not in config]
    if missing:
        raise ErasureRefused("config missing " + missing[0])
    issuer = _trust_text(config["issuer"], "issuer")
    audience = _trust_text(config["audience"], "audience")
    try:
        keys = read_public_key_files(config["public_key_files"], "public_key_files")
        guardian = _load_document(config["guardian_config"])
        if not isinstance(guardian, dict) or not isinstance(guardian.get("deployment"), dict):
            raise ErasureRefused("guardian_config deployment shape")
        pinned = read_public_key_files(guardian.get("public_key_files"), "guardian_config public_key_files")
    except ConfigRefused as refusal:
        raise ErasureRefused("config " + str(refusal)) from None
    names = guardian["deployment"]
    for mine, theirs, what in ((deployment, names.get("id"), "deployment"), (issuer, names.get("issuer"), "issuer"),
                               (audience, names.get("audience"), "audience")):
        if mine != theirs:
            raise ErasureRefused("config " + what + " does not match the deployment's Guardian config")
    if set(keys) != set(pinned) or any(_public_bytes(keys[kid]) != _public_bytes(pinned[kid]) for kid in keys):
        raise ErasureRefused("config public_key_files do not match the deployment's Guardian config")
    return keys, issuer, audience


def _require_session_user(connection, expected_role):
    with connection.transaction():
        row = connection.cursor().execute(SESSION_USER_SQL).fetchone()
    actual = row[0] if row else None
    if actual != expected_role:
        raise ErasureRefused(f"connection session_user must be {expected_role}, got {actual!r}")


def _resolve_cli_order(args, config, trust, now=None):
    """Find and VERIFY the signed order before any database connection (design section 1.6 item 4). --order is the
    request id; the order is <order_dir>/<id>.json or --order-file, and its signed rid must be that id."""
    if isinstance(args.order, str) and args.order.lstrip().startswith(('{', '[')):
        raise ErasureRefused("order unsigned")
    order_id = _uuid(args.order, "order request_id")
    order_dir = args.order_dir if args.order_dir is not None else config.get("order_dir")
    if args.order_file is not None:
        candidate = Path(args.order_file)
    elif order_dir is not None:
        candidate = _check_order_dir(order_dir) / f"{order_id}.json"
    else:
        raise ErasureRefused("signed order file (--order-file) or order_dir required")
    keys, issuer, audience = trust
    verified = parse_order(candidate, keys=keys, issuer=issuer, audience=audience, ref=args.ref, now=now)
    if verified.request_id != order_id:
        raise ErasureRefused("order request_id mismatch")
    return verified


def _write_receipt_file(path, payload):
    raw = _reject_traversal(path, "receipt file")
    if os.path.lexists(raw):
        try:
            st = os.lstat(raw)
        except OSError:
            raise ErasureRefused("receipt output path refused") from None
        if stat.S_ISLNK(st.st_mode):
            raise ErasureRefused("receipt file symlink refused")
        if not stat.S_ISREG(st.st_mode):
            raise ErasureRefused("receipt output path refused")
    parent = os.path.dirname(os.path.abspath(raw)) or "."
    encoded = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".rb-receipt-", dir=parent)
    except OSError:
        raise ErasureRefused("receipt output path refused") from None
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(encoded)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.path.lexists(raw) and stat.S_ISLNK(os.lstat(raw).st_mode):
            raise ErasureRefused("receipt file symlink refused")
        os.replace(tmp_path, raw)
        tmp_path = None
        _fsync_dir(parent)
    except ErasureRefused:
        raise
    except OSError:
        raise ErasureRefused("receipt output path refused") from None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def main(argv=None):
    parser = argparse.ArgumentParser(prog="relaybrain erasure",
                                     description="Execute a core-signed RelayBrain erasure order.")
    parser.add_argument("command", choices=("run",))
    parser.add_argument("--order", required=True,
                        help="the request (approval) id of the signed order; the order file is <order_dir>/<id>.json")
    parser.add_argument("--order-file", help="path to the signed order file ({\"signed_order\": ...}, mode 0600)")
    parser.add_argument("--order-dir", help="directory holding <request-id>.json (overrides the config's order_dir)")
    parser.add_argument("--config", default=os.environ.get("RELAYBRAIN_ERASURE_CONFIG"),
                        help="JSON config file (0600, owned by the caller), required: it pins the order issuer, "
                             "audience and public keys, which must match the deployment's Guardian config")
    parser.add_argument("--deployment", help="deployment UUID")
    parser.add_argument("--ref", help="optional target reference to verify against the order's rsh claim")
    parser.add_argument("--cas-dir", help="path to the CAS directory")
    parser.add_argument("--erasure-conninfo", "--conninfo", dest="erasure_conninfo",
                        help="libpq conninfo of relaybrain_erasure, without a password")
    parser.add_argument("--erasure-password-file", "--password-file", dest="erasure_password_file",
                        help="password file for relaybrain_erasure (0600, owned by the caller)")
    parser.add_argument("--owner-conninfo", help="libpq conninfo of relaybrain_migration_owner, without a password")
    parser.add_argument("--owner-password-file", help="password file for relaybrain_migration_owner (0600, owned by the caller)")
    parser.add_argument("--backup-retention-days", type=int, help="backup retention days (0..3650)")
    parser.add_argument("--wal-archive-retention-days", type=int, help="optional WAL archive retention days (0..3650)")
    parser.add_argument("--compaction-timeout-ms", type=int, help="compaction statement timeout in ms")
    parser.add_argument("--horizon-wait-ms", type=int, help="maximum horizon wait in ms")
    parser.add_argument("--horizon-poll-ms", type=int, help="horizon poll interval in ms")
    parser.add_argument("--receipt-out",
                        help="optional path to write the receipt envelope JSON (mode 0600); the order is signed, "
                             "the receipt is a digest (receipt_sha256), not a signature")
    args = parser.parse_args(argv)
    erasure_conn = None
    owner_conn = None
    cas_backend = None
    try:
        config = _load_config(args.config)
        deployment = _uuid(args.deployment if args.deployment is not None else config.get("deployment"), "deployment")
        order = _resolve_cli_order(args, config, _order_trust(config, deployment))
        kwargs = {}
        if config.get("s3") is not None:
            from .deployment_config import ConfigRefused, _s3_config
            from ..cas_backend import S3CasBackend
            try:
                s3_cfg = _s3_config(config["s3"])
            except ConfigRefused as err:
                raise ErasureRefused(str(err)) from None
            cas_backend = S3CasBackend(s3_cfg)
            try:
                cas_backend.verify_r_d()
            except Exception as exc:
                raise ErasureRefused(f"CAS Rule R-d violated: {exc}") from None
            kwargs["cas_backend"] = cas_backend
        cas_dir = args.cas_dir if args.cas_dir is not None else config.get("cas_dir")
        if cas_backend is None and (not isinstance(cas_dir, str) or not cas_dir):
            raise ErasureRefused("CAS directory")
        erasure_conninfo = args.erasure_conninfo if args.erasure_conninfo is not None else config.get("erasure_conninfo")
        erasure_pw = args.erasure_password_file if args.erasure_password_file is not None else config.get("erasure_password_file")
        owner_conninfo = args.owner_conninfo if args.owner_conninfo is not None else config.get("owner_conninfo")
        owner_pw = args.owner_password_file if args.owner_password_file is not None else config.get("owner_password_file")
        _check_conninfo(erasure_conninfo)
        _check_conninfo(owner_conninfo)
        if erasure_pw is not None:
            _password(erasure_pw)
        if owner_pw is not None:
            _password(owner_pw)
        backup_days = args.backup_retention_days if args.backup_retention_days is not None else config.get("backup_retention_days")
        wal_days = args.wal_archive_retention_days if args.wal_archive_retention_days is not None else config.get("wal_archive_retention_days")
        retention = policy(backup_days, wal_days)
        for key in ("compaction_timeout_ms", "horizon_wait_ms", "horizon_poll_ms"):
            val = getattr(args, key) if getattr(args, key) is not None else config.get(key)
            if val is not None:
                kwargs[key] = val
        erasure_conn = _connect(erasure_conninfo, erasure_pw)
        owner_conn = _connect(owner_conninfo, owner_pw)
        _require_session_user(erasure_conn, ERASURE_ROLE)
        _require_session_user(owner_conn, OWNER_ROLE)
        eraser = Eraser(erasure_conn, owner_conn, cas_dir, retention, **kwargs)
        envelope = eraser.execute_order(deployment, order)
        if args.receipt_out is not None:
            _write_receipt_file(args.receipt_out, envelope)
        print(json.dumps(envelope, sort_keys=True))
        # Erased, but the post-erasure document check failed: not a refusal (exit 2), the erasure happened.
        if (envelope.get('document_verification') or {}).get('status') == 'failed':
            return EXIT_VERIFICATION_WARNING
        return 0
    except ErasureRefused as error:
        print(json.dumps({"ok": False, "refused": str(error)}, sort_keys=True))
        return 2
    except Exception as error:
        print(json.dumps({"ok": False, "error": f"{type(error).__name__}: {error}".strip()}, sort_keys=True))
        return 3
    finally:
        if cas_backend is not None:
            try:
                cas_backend.close()
            except Exception:
                pass
        if erasure_conn is not None:
            try:
                erasure_conn.close()
            except Exception:
                pass
        if owner_conn is not None:
            try:
                owner_conn.close()
            except Exception:
                pass


def erase_repository_compartment(
    erasure,
    owner,
    cas_dir,
    retention,
    *,
    deployment,
    repository_id,
    compartment_id,
    signed_order,
    keys,
    issuer,
    audience,
    codemap_client,
    now=None,
):
    """Not available: refused before anything is read, written or dialled.

    The RM-4 draft of this entry point took the compartment id from the caller without tying it to the repository,
    ran the irreversible codemap-service purge before the store erasure, did nothing for a repository with no
    slice heads and could not complete one with heads (RM-4 Verifier review, condition C1). It is kept only as a
    fixed refusal so that nothing can wire it as it was; the reviewed compartment path is
    Eraser.erase_repository_compartment, and repository erasure is built on the CodeMap ON-path card."""
    raise ErasureRefused(
        "REPOSITORY_ERASURE_NOT_AVAILABLE: repository-compartment erasure through this entry point is not available; "
        "nothing was read, written or sent")

if __name__ == "__main__":
    sys.exit(main())
