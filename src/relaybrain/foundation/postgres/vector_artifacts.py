"""Unchanged-vector artifacts: exact-tuple reuse without a provider call (S1, F:21, F:37, F:75, F:77, F:112; contract :19).

A row commits that the vector for (deployment_id, embedding_fingerprint, input_hash) at
`dimensions` is the RBV1 artifact whose checksum is vector_blob_hash, already committed to
rb_content.objects (0009) by the caller. Reuse is the exact tuple and nothing looser (F:77; F:75
"Same content alone is insufficient to reuse vectors"): metric is bound through the fingerprint,
whose identity fields include both metric and dimensions. A miss returns None so the caller embeds;
there is no "close enough" branch. This module imports no provider adapter and no egress symbol,
so nothing here can cause a provider call (drill F11). DECLARED DEVIATION from F:37: the key is
deployment-scoped (F:21); cross-deployment reuse is refused until an owner ruling widens it.

Every statement runs inside a caller-supplied FreshPrimaryTransaction; nothing here connects,
commits, closes, opens files, reads a clock or touches the network (D2). The checksum is imported
from vector_codec, never re-derived.
"""
import uuid
from ..vector_codec import vector_checksum
from .protocols import FreshPrimaryTransaction, IncompatibleGeneration, VectorArtifactConflict, VectorArtifactRef

COLUMNS = ('deployment_id', 'embedding_fingerprint', 'input_hash', 'vector_blob_hash', 'dimensions')
# Conditional write: a second record of the same key inserts nothing and returns no row (F:112).
RECORD_SQL = ("INSERT INTO rb_model.vector_artifacts(" + ",".join(COLUMNS) + ") VALUES(%s,%s,%s,%s,%s)"
              " ON CONFLICT (deployment_id, embedding_fingerprint, input_hash) DO NOTHING RETURNING vector_blob_hash")
EXISTING_SQL = ("SELECT " + ",".join(COLUMNS) + " FROM rb_model.vector_artifacts"
                " WHERE deployment_id=%s AND embedding_fingerprint=%s AND input_hash=%s")
# The reuse predicate binds the whole tuple; a partial match is a miss (F:77).
REUSE_SQL = ("SELECT " + ",".join(COLUMNS) + " FROM rb_model.vector_artifacts"
             " WHERE deployment_id=%s AND embedding_fingerprint=%s AND input_hash=%s AND dimensions=%s")

def _uuid(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(what + ' shape')
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ValueError(what + ' shape') from None

def _hex64(value: object, what: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
        raise ValueError(what + ' shape')
    return value

def _dimensions(value: object) -> int:
    if type(value) is not int or not 1 <= value <= 65536:
        raise ValueError('dimensions shape')
    return value

def _ref(row: dict, created: bool) -> VectorArtifactRef:
    return VectorArtifactRef(str(row['deployment_id']), str(row['embedding_fingerprint']), str(row['input_hash']),
                             str(row['vector_blob_hash']), int(row['dimensions']), created)

def record(tx: FreshPrimaryTransaction, deployment_id: str, embedding_fingerprint: str, input_hash: str,
           vector, dimensions: int) -> VectorArtifactRef:
    """Commit the artifact for one reuse key once; a differing checksum for the same key is refused, never overwritten.

    The checksum is vector_codec.vector_checksum over the RBV1 canonical bytes. A vector whose length
    disagrees with dimensions is refused with IncompatibleGeneration before any statement (F11).
    """
    deployment_id = _uuid(deployment_id, 'deployment_id')
    embedding_fingerprint = _hex64(embedding_fingerprint, 'embedding_fingerprint')
    input_hash = _hex64(input_hash, 'input_hash')
    dimensions = _dimensions(dimensions)
    if type(vector) not in (tuple, list) or len(vector) != dimensions:
        raise IncompatibleGeneration('vector length differs from dimensions')
    checksum = vector_checksum(vector)
    params = (deployment_id, embedding_fingerprint, input_hash, checksum, dimensions)
    if tx.execute(RECORD_SQL, params).fetchone() is not None:
        return VectorArtifactRef(deployment_id, embedding_fingerprint, input_hash, checksum, dimensions, True)
    existing = tx.execute(EXISTING_SQL, (deployment_id, embedding_fingerprint, input_hash)).fetchone()
    if existing is None:
        raise VectorArtifactConflict('artifact not visible')
    stored = dict(existing)
    if str(stored['vector_blob_hash']) != checksum or int(stored['dimensions']) != dimensions:
        raise VectorArtifactConflict('reuse key already persisted with a different checksum or dimensions')
    return _ref(stored, False)

def reuse_candidate(tx: FreshPrimaryTransaction, deployment_id: str, embedding_fingerprint: str, input_hash: str,
                    dimensions: int) -> VectorArtifactRef | None:
    """The artifact for exactly this (deployment_id, embedding_fingerprint, input_hash, dimensions), or None so the caller embeds."""
    deployment_id = _uuid(deployment_id, 'deployment_id')
    embedding_fingerprint = _hex64(embedding_fingerprint, 'embedding_fingerprint')
    input_hash = _hex64(input_hash, 'input_hash')
    dimensions = _dimensions(dimensions)
    row = tx.execute(REUSE_SQL, (deployment_id, embedding_fingerprint, input_hash, dimensions)).fetchone()
    if row is None:
        return None
    found = _ref(dict(row), False)
    if (found.deployment_id, found.embedding_fingerprint, found.input_hash, found.dimensions) != (
            deployment_id, embedding_fingerprint, input_hash, dimensions):
        return None
    return found
