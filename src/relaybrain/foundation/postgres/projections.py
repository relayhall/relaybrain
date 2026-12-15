"""Vector projections of a generation, writer side (default store N2; design section 5 [C1]; F:38).

A projection row is one chunk's vector under one generation: the rebuildable projection of the chunk's
RBV1 artifact (vector_artifacts, 0011) into rb_model.projections (0013), where pgvector can index it. The
generation record is the authority for dimensions, metric and embedding fingerprint; `stage` refuses, before
any write, a vector whose length is not the generation's dimensions, a chunk that does not exist, a missing
artifact, and a vector whose RBV1 checksum is not the artifact's (so the projection can always be rebuilt
from the artifact and never says something the artifact does not). The table's trigger re-checks the
fingerprint, dimensions and chunk input on every insert, whoever inserts.

`ensure_index` creates the generation's one partial HNSW index through rb_model.ensure_projection_index
(SECURITY DEFINER, owned by the migration owner: the writer holds no CREATE). `require_extension` is the
readiness check of the prerequisite: pgvector >= 0.8.0 in schema public (design section 7.2).

Vectors cross into SQL as text parameters (`[x,y,...]`, each element the shortest text of its float32
value), never through a client library: design section 10, "No pgvector client package".

Every statement runs inside a caller-supplied FreshPrimaryTransaction; nothing here connects, commits,
closes, retries, opens files, reads a clock or touches the network (D2).
"""
import hashlib
import math
import struct
import uuid

from ..vector_codec import vector_checksum
from .protocols import (FreshPrimaryTransaction, IncompatibleGeneration, ProjectionConflict, ProjectionRef,
                        ProjectionUnavailable)

MAX_DIMENSIONS = 4000           # halfvec HNSW limit; above it no projection index exists (design section 5)
# vector(D) > 768 dims (e.g. 1024d bge-m3 at 4,100+ B/tuple) exceeds half an 8 KB PostgreSQL page when
# stored in HNSW (1 tuple/page bloat); 769-4,000 dimensions are indexed as halfvec (3 tuples/page).
VECTOR_INDEX_DIMENSIONS = 768
MIN_EXTENSION = (0, 8, 0)       # iterative index scans (design section 7.2)
METRIC_OPERATORS = {'cosine': '<=>', 'dot': '<#>', 'euclidean': '<->'}
INDEX_PREFIX = 'projection_hnsw_'
COLUMNS = ('deployment_id', 'generation_id', 'revision_id', 'ordinal', 'embedding_fingerprint', 'input_hash', 'embedding')

GENERATION_SQL = ("SELECT embedding_fingerprint, dimensions, metric FROM rb_model.processing_generations"
                  " WHERE deployment_id=%s AND id=%s")
CHUNK_SQL = ("SELECT content_hash FROM rb_model.chunks"
             " WHERE deployment_id=%s AND revision_id=%s AND generation_id=%s AND ordinal=%s")
ARTIFACT_SQL = ("SELECT vector_blob_hash, dimensions FROM rb_model.vector_artifacts"
                " WHERE deployment_id=%s AND embedding_fingerprint=%s AND input_hash=%s")
# Conditional write: a second stage of the same key inserts nothing and returns no row.
STAGE_SQL = ("INSERT INTO rb_model.projections(" + ",".join(COLUMNS) + ") VALUES(%s,%s,%s,%s,%s,%s,%s::public.vector)"
             " ON CONFLICT (deployment_id, generation_id, revision_id, ordinal) DO NOTHING RETURNING ordinal")
EXISTING_SQL = ("SELECT embedding_fingerprint, input_hash, embedding=%s::public.vector AS same FROM rb_model.projections"
                " WHERE deployment_id=%s AND generation_id=%s AND revision_id=%s AND ordinal=%s")
ENSURE_INDEX_SQL = "SELECT rb_model.ensure_projection_index(%s,%s) AS name"
EXTENSION_SQL = ("SELECT e.extversion AS version, n.nspname AS schema FROM pg_catalog.pg_extension e"
                 " JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='vector'")


def _uuid(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(what + ' shape')
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ValueError(what + ' shape') from None


def _ordinal(value: object) -> int:
    if type(value) is not int or not 0 <= value <= 2147483647:
        raise ValueError('ordinal shape')
    return value


def float32_values(vector: object, maximum: int = MAX_DIMENSIONS) -> tuple:
    """The vector as finite float32 values (the precision pgvector stores); refuses anything else."""
    if type(vector) not in (tuple, list) or not 1 <= len(vector) <= maximum:
        raise ValueError('vector shape')
    if any(type(x) not in (float, int) or not math.isfinite(x) for x in vector):
        raise ValueError('vector values must be finite numbers')
    try:
        values = struct.unpack('<%df' % len(vector), struct.pack('<%df' % len(vector), *vector))
    except (OverflowError, struct.error):
        raise ValueError('vector values must fit float32') from None
    if any(not math.isfinite(x) for x in values):
        raise ValueError('vector values must fit float32')
    return values


def vector_text(vector: object, maximum: int = MAX_DIMENSIONS) -> str:
    """pgvector's text form; each element is the shortest text that parses back to the same float32."""
    return '[' + ','.join(repr(x) for x in float32_values(vector, maximum)) + ']'


def index_name(deployment_id: str, generation_id: str) -> str:
    """The per-generation index name; mirrors rb_model.ensure_projection_index (a live test compares them)."""
    key = _uuid(deployment_id, 'deployment_id') + '/' + _uuid(generation_id, 'generation_id')
    return INDEX_PREFIX + hashlib.sha256(key.encode('utf-8')).hexdigest()[:32]


def index_type(dimensions: int) -> str:
    if type(dimensions) is not int or not 1 <= dimensions <= MAX_DIMENSIONS:
        raise IncompatibleGeneration('no projection index for %r dimensions' % (dimensions,))
    return 'vector' if dimensions <= VECTOR_INDEX_DIMENSIONS else 'halfvec'


def stage(tx: FreshPrimaryTransaction, deployment_id: str, generation_id: str, revision_id: str, ordinal: int,
          vector) -> ProjectionRef:
    """Write one chunk's projection once; an identical repeat is accepted, a differing one refused.

    Refused before any write: an unknown generation (LookupError), a vector whose length is not the
    generation's dimensions or above MAX_DIMENSIONS (IncompatibleGeneration), an unknown chunk or a missing
    artifact (LookupError), a vector that is not the artifact's RBV1 vector (ProjectionConflict).
    """
    deployment_id = _uuid(deployment_id, 'deployment_id')
    generation_id = _uuid(generation_id, 'generation_id')
    revision_id = _uuid(revision_id, 'revision_id')
    ordinal = _ordinal(ordinal)
    generation = tx.execute(GENERATION_SQL, (deployment_id, generation_id)).fetchone()
    if generation is None:
        raise LookupError('generation not found')
    dimensions = int(generation['dimensions'])
    if type(vector) not in (tuple, list) or len(vector) != dimensions or dimensions > MAX_DIMENSIONS:
        raise IncompatibleGeneration('vector length differs from the generation dimensions')
    text = vector_text(vector)
    fingerprint = str(generation['embedding_fingerprint'])
    chunk = tx.execute(CHUNK_SQL, (deployment_id, revision_id, generation_id, ordinal)).fetchone()
    if chunk is None:
        raise LookupError('chunk not found')
    input_hash = str(chunk['content_hash'])
    artifact = tx.execute(ARTIFACT_SQL, (deployment_id, fingerprint, input_hash)).fetchone()
    if artifact is None:
        raise LookupError('vector artifact not found')
    if int(artifact['dimensions']) != dimensions or str(artifact['vector_blob_hash']) != vector_checksum(list(vector)):
        raise ProjectionConflict('vector differs from its RBV1 artifact')
    params = (deployment_id, generation_id, revision_id, ordinal, fingerprint, input_hash, text)
    if tx.execute(STAGE_SQL, params).fetchone() is not None:
        return ProjectionRef(deployment_id, generation_id, revision_id, ordinal, fingerprint, input_hash, dimensions, True)
    existing = tx.execute(EXISTING_SQL, (text, deployment_id, generation_id, revision_id, ordinal)).fetchone()
    if existing is None:
        raise ProjectionConflict('projection not visible')
    if (str(existing['embedding_fingerprint']), str(existing['input_hash']), existing['same']) != (fingerprint, input_hash, True):
        raise ProjectionConflict('projection already persisted with a different vector')
    return ProjectionRef(deployment_id, generation_id, revision_id, ordinal, fingerprint, input_hash, dimensions, False)


def ensure_index(tx: FreshPrimaryTransaction, deployment_id: str, generation_id: str) -> str:
    """Create (once) and check the generation's partial HNSW index; returns its name."""
    deployment_id = _uuid(deployment_id, 'deployment_id')
    generation_id = _uuid(generation_id, 'generation_id')
    row = tx.execute(ENSURE_INDEX_SQL, (deployment_id, generation_id)).fetchone()
    expected = index_name(deployment_id, generation_id)
    if row is None or str(row['name']) != expected:
        raise ProjectionConflict('projection index name differs from the derived name')
    return expected


def parse_version(text: object) -> tuple:
    if not isinstance(text, str):
        raise ProjectionUnavailable('vector extension version unreadable')
    try:
        return tuple(int(part) for part in text.split('-', 1)[0].split('.'))
    except ValueError:
        raise ProjectionUnavailable('vector extension version unreadable') from None


def require_extension(tx: FreshPrimaryTransaction) -> tuple:
    """Readiness: pgvector >= 0.8.0 installed in schema public; returns its version tuple."""
    row = tx.execute(EXTENSION_SQL, ()).fetchone()
    if row is None:
        raise ProjectionUnavailable('the vector extension is not installed (deployment/target-roles/provision-vector.sql)')
    if str(row['schema']) != 'public':
        raise ProjectionUnavailable('the vector extension is not in schema public')
    version = parse_version(row['version'])
    if version < MIN_EXTENSION:
        raise ProjectionUnavailable('pgvector 0.8.0 or later is required')
    return version
