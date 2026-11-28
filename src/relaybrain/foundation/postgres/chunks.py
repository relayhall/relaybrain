"""Immutable chunk rows of a revision under one generation (S1, F:21, F:36, F:75, F:77; contract :19, :55).

Nothing here parses, chunks, tokenizes or embeds: ordinals, hashes and offsets are caller-supplied
and VALIDATED, never computed. Staging refuses, in this order and before any write: (1) the
generation is not building/validating (F:77 "During a build queries stay on old generation");
(2) the revision is unknown; (3) the offsets do not describe the persisted original — ordinals
contiguous from 0, offsets ordered and non-overlapping, start>=0, end<=byte_length where
byte_length is the CAS object's persisted value read through revisions.get. Only then are rows
written, each as a conditional insert with
re-read equality (F:36 "immutable"). reuse_inputs names the seam to vector_artifacts: a chunk's
content_hash IS the reuse input_hash of F:77, and nothing else is (F:75 "Same content alone is
insufficient to reuse vectors" is enforced by the artifact key, not here).

Every statement runs inside a caller-supplied FreshPrimaryTransaction; nothing here connects,
commits, rolls back, closes, retries, opens files, reads a clock or touches the network (D2).
Timestamps come from the database default (clock_timestamp()).
"""
import json
import uuid
from . import revisions
from .cas import DIGEST_PATTERN
from .protocols import ChunkConflict, ChunkRef, FreshPrimaryTransaction, OffsetsRefused, RevisionUnknown

STAGEABLE = ('building', 'validating')
# The publication path (N5) also writes a NEW revision's chunks under the active generation, so readers of the head see
# new content; it passes allow_active=True and holds the pointer lock (reembedding.write_targets) in the same transaction.
PUBLISHABLE = STAGEABLE + ('active',)
CHUNK_FIELDS = ('ordinal', 'content_hash', 'context_hash', 'offsets')
OFFSET_FIELDS = ('start', 'end')
COLUMNS = ('deployment_id', 'revision_id', 'generation_id', 'ordinal', 'content_hash', 'offsets', 'context_hash')

# The status gate reads the generation row of 0011; nothing is staged for a generation outside STAGEABLE.
STATUS_SQL = "SELECT status FROM rb_model.processing_generations WHERE deployment_id=%s AND id=%s"
# Conditional write per row: a second stage of the same key inserts nothing and returns no row.
STAGE_SQL = ("INSERT INTO rb_model.chunks(" + ",".join(COLUMNS) + ") VALUES(%s,%s,%s,%s,%s,%s::jsonb,%s)"
             " ON CONFLICT (deployment_id, revision_id, generation_id, ordinal) DO NOTHING RETURNING ordinal")
EXISTING_SQL = ("SELECT " + ",".join(COLUMNS) + " FROM rb_model.chunks"
                " WHERE deployment_id=%s AND revision_id=%s AND generation_id=%s AND ordinal=%s")
FOR_REVISION_SQL = ("SELECT " + ",".join(COLUMNS) + " FROM rb_model.chunks"
                    " WHERE deployment_id=%s AND revision_id=%s AND generation_id=%s ORDER BY ordinal")

def _uuid(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(what + ' shape')
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ValueError(what + ' shape') from None

def _digest(value: object, what: str) -> str:
    if not isinstance(value, str) or DIGEST_PATTERN.fullmatch(value) is None:
        raise ValueError(what + ' shape')
    return value

def _int(value: object, lo: int, hi: int, what: str) -> int:
    if type(value) is not int or not lo <= value <= hi:
        raise ValueError(what + ' shape')
    return value

def _offsets_text(start: int, end: int) -> str:
    return json.dumps({'end': end, 'start': start}, sort_keys=True, separators=(',', ':'))

def _offsets(value: object) -> tuple[int, int]:
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, dict) or set(value) != set(OFFSET_FIELDS):
        raise OffsetsRefused('offsets shape: exactly start and end')
    start, end = value['start'], value['end']
    if type(start) is not int or type(end) is not int:
        raise OffsetsRefused('offsets shape: integer start and end')
    return start, end

def _shape(chunks: object) -> list[dict]:
    if not isinstance(chunks, (list, tuple)) or not chunks:
        raise ValueError('chunks shape: a non-empty sequence')
    shaped = []
    for chunk in chunks:
        if not isinstance(chunk, dict) or set(chunk) != set(CHUNK_FIELDS):
            raise ValueError('chunk shape: exactly ' + ', '.join(CHUNK_FIELDS))
        start, end = _offsets(chunk['offsets'])
        shaped.append({'ordinal': _int(chunk['ordinal'], 0, 2147483647, 'ordinal'),
                       'content_hash': _digest(chunk['content_hash'], 'content_hash'),
                       'context_hash': _digest(chunk['context_hash'], 'context_hash'), 'start': start, 'end': end})
    return shaped

def _validate_offsets(chunks: list[dict], byte_length: int) -> None:
    """F:36 "offsets validated against original": each refusal names its own predicate."""
    previous_end = 0
    for position, chunk in enumerate(chunks):
        if chunk['ordinal'] != position:
            if position == 0:
                raise OffsetsRefused('ordinals must start at 0')
            if chunk['ordinal'] < position:
                raise OffsetsRefused('ordinals must be strictly increasing')
            raise OffsetsRefused('ordinals must be contiguous')
        if chunk['start'] < 0:
            raise OffsetsRefused('offset start must be >= 0')
        if chunk['end'] <= chunk['start']:
            raise OffsetsRefused('offset end must be > start')
        if chunk['end'] > byte_length:
            raise OffsetsRefused('offset end exceeds the persisted original length')
        if chunk['start'] < previous_end:
            raise OffsetsRefused('offsets must not overlap')
        previous_end = chunk['end']

def _ref(row: dict, created: bool) -> ChunkRef:
    start, end = _offsets(row['offsets'])
    return ChunkRef(str(row['deployment_id']), str(row['revision_id']), str(row['generation_id']), int(row['ordinal']),
                    str(row['content_hash']), str(row['context_hash']), start, end, created)

def stage(tx: FreshPrimaryTransaction, deployment_id: str, revision_id: str, generation_id: str, chunks, *,
          allow_active: bool = False) -> tuple[ChunkRef, ...]:
    """Stage the chunks of one revision under one generation; refusal order: status, revision, offsets, then writes.

    Offsets are validated against the CAS object's persisted byte_length, read through revisions.get.
    Each row is a conditional insert with re-read equality; a differing existing row raises
    ChunkConflict and nothing is overwritten. Rows written before a refusal stay in the caller's
    transaction, which the caller owns and rolls back (D2).
    """
    deployment_id = _uuid(deployment_id, 'deployment_id')
    revision_id = _uuid(revision_id, 'revision_id')
    generation_id = _uuid(generation_id, 'generation_id')
    shaped = _shape(chunks)
    status = tx.execute(STATUS_SQL, (deployment_id, generation_id)).fetchone()
    if status is None or str(status['status']) not in (PUBLISHABLE if allow_active is True else STAGEABLE):
        raise ChunkConflict('generation is not building or validating')
    revision = revisions.get(tx, deployment_id, revision_id)
    if revision is None:
        raise RevisionUnknown('revision not found')
    _validate_offsets(shaped, revision.byte_length)
    refs = []
    for chunk in shaped:
        offsets = _offsets_text(chunk['start'], chunk['end'])
        params = (deployment_id, revision_id, generation_id, chunk['ordinal'], chunk['content_hash'], offsets, chunk['context_hash'])
        if tx.execute(STAGE_SQL, params).fetchone() is not None:
            refs.append(ChunkRef(deployment_id, revision_id, generation_id, chunk['ordinal'], chunk['content_hash'],
                                 chunk['context_hash'], chunk['start'], chunk['end'], True))
            continue
        existing = tx.execute(EXISTING_SQL, (deployment_id, revision_id, generation_id, chunk['ordinal'])).fetchone()
        if existing is None:
            raise ChunkConflict('chunk not visible')
        stored = _ref(dict(existing), False)
        if (stored.content_hash, stored.context_hash, stored.start, stored.end) != (
                chunk['content_hash'], chunk['context_hash'], chunk['start'], chunk['end']):
            raise ChunkConflict('chunk already persisted with different columns at ordinal ' + str(chunk['ordinal']))
        refs.append(stored)
    return tuple(refs)

def for_revision(tx: FreshPrimaryTransaction, deployment_id: str, revision_id: str, generation_id: str) -> tuple[ChunkRef, ...]:
    """The persisted chunks of one revision under one generation, ordered by ordinal."""
    deployment_id = _uuid(deployment_id, 'deployment_id')
    revision_id = _uuid(revision_id, 'revision_id')
    generation_id = _uuid(generation_id, 'generation_id')
    cursor = tx.execute(FOR_REVISION_SQL, (deployment_id, revision_id, generation_id))
    refs = []
    while True:
        row = cursor.fetchone()
        if row is None:
            break
        refs.append(_ref(dict(row), False))
    return tuple(refs)

def reuse_inputs(chunks) -> tuple[str, ...]:
    """The reuse input_hash of each chunk for vector_artifacts.reuse_candidate: content_hash and nothing else (F:77).

    Pure: no lookup, no provider symbol. The fingerprint, dimensions and deployment scope that
    complete the reuse tuple are the caller's, taken from the active generation, never from here.
    """
    if not isinstance(chunks, (list, tuple)) or any(not isinstance(chunk, ChunkRef) for chunk in chunks):
        raise ValueError('chunks shape: ChunkRef sequence')
    return tuple(chunk.content_hash for chunk in chunks)
