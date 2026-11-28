"""Revision identity: an append-only history of published content (S1, F:21, F:36; contract :17, :55).

A row is a durable identity for one (deployment_id, ref, publication_version) with the CAS digest
of its original. It is the referent F:36's revision_id needs and rb_publication.heads cannot be,
because heads mutates in place. DECLARED DEVIATIONS (fail-closed defaults, owner rulings open):
Q3 the pinned design names revision_id but defines no revisions table, so rb_content.revisions is
a surrogate minted here, one-to-one with the natural tuple through UNIQUE(deployment_id, ref,
publication_version); Q4 a revision may exist only for a ref publication already knows (FK to
rb_publication.heads), so the head is written first and an unknown ref is refused by the database.
Tombstone and compartment state are not propagated through that edge here.

Identity shapes are imported, never re-derived: the digest pattern is cas.DIGEST_PATTERN and the
ref pattern is the 0003 CHECK character-for-character (a test anchors it to the 0003 text). Every
statement runs inside a caller-supplied FreshPrimaryTransaction; nothing here connects, commits,
rolls back, closes, retries, opens files, reads a clock or touches the network (D2). Timestamps
come from the database default (clock_timestamp()).
"""
import re
import uuid
from .cas import DIGEST_PATTERN
from .protocols import FreshPrimaryTransaction, RevisionConflict, RevisionRef

REF_MAX = 512
REF_PATTERN = re.compile(r'^[ -;=?-_a-~]+$')  # 0003:6, rb_publication.heads.ref, byte-for-byte
VERSION_MAX = 9223372036854775807
COLUMNS = ('deployment_id', 'id', 'ref', 'publication_version', 'content_sha256')

# The FK to rb_publication.heads binds (deployment_id, ref) only; version and hash are re-read here
# in the same transaction and must equal the row being inserted (Q4 review condition C3).
HEAD_SQL = "SELECT publication_version, content_sha256 FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s"
# Conditional write: a second record of the same (deployment_id, id) inserts nothing and returns no row.
RECORD_SQL = ("INSERT INTO rb_content.revisions(" + ",".join(COLUMNS) + ") VALUES(%s,%s,%s,%s,%s)"
              " ON CONFLICT (deployment_id, id) DO NOTHING RETURNING id")
# Re-read after a conflict: every stored column must equal the offered one.
EXISTING_SQL = "SELECT " + ",".join(COLUMNS) + " FROM rb_content.revisions WHERE deployment_id=%s AND id=%s"
# One statement, explicit JOIN: the persisted CAS byte_length is the only authority for the original's length.
GET_SQL = ("SELECT r.deployment_id,r.id,r.ref,r.publication_version,r.content_sha256,o.byte_length"
           " FROM rb_content.revisions r JOIN rb_content.objects o ON o.digest=r.content_sha256"
           " WHERE r.deployment_id=%s AND r.id=%s")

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

def _ref_name(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= REF_MAX or REF_PATTERN.fullmatch(value) is None:
        raise ValueError('ref shape')
    return value

def _version(value: object) -> int:
    if type(value) is not int or not 1 <= value <= VERSION_MAX:
        raise ValueError('publication_version shape')
    return value

def _ref(row: dict, byte_length: int | None, created: bool) -> RevisionRef:
    return RevisionRef(str(row['deployment_id']), str(row['id']), str(row['ref']), int(row['publication_version']),
                       str(row['content_sha256']), byte_length, created)

def record(tx: FreshPrimaryTransaction, deployment_id: str, ref: str, publication_version: int,
           content_sha256: str, revision_id: str) -> RevisionRef:
    """Persist a revision once per (deployment_id, id); identical repeats are accepted, differing rows refused.

    First the published head of (deployment_id, ref) is re-read in the same transaction: a missing
    head, or one whose publication_version or content_sha256 differ from the row offered, raises
    RevisionConflict before any write (the FK cannot bind those two columns). Then INSERT ... ON
    CONFLICT (deployment_id, id) DO NOTHING; when no row comes back the stored row is re-read and
    every column compared. A difference raises RevisionConflict without touching the existing row.
    Never updates. A tombstoned head still receives its revision row. The returned reference
    carries no byte_length (not read here).
    """
    deployment_id = _uuid(deployment_id, 'deployment_id')
    revision_id = _uuid(revision_id, 'revision_id')
    ref = _ref_name(ref)
    publication_version = _version(publication_version)
    content_sha256 = _digest(content_sha256, 'content_sha256')
    head = tx.execute(HEAD_SQL, (deployment_id, ref)).fetchone()
    if head is None:
        raise RevisionConflict('no published head for ref')
    if int(head['publication_version']) != publication_version or str(head['content_sha256']) != content_sha256:
        raise RevisionConflict('head publication_version or content_sha256 differ from the offered revision')
    params = (deployment_id, revision_id, ref, publication_version, content_sha256)
    if tx.execute(RECORD_SQL, params).fetchone() is not None:
        return RevisionRef(deployment_id, revision_id, ref, publication_version, content_sha256, None, True)
    existing = tx.execute(EXISTING_SQL, (deployment_id, revision_id)).fetchone()
    if existing is None:
        raise RevisionConflict('revision not visible')
    stored = dict(existing)
    if (str(stored['ref']), int(stored['publication_version']), str(stored['content_sha256'])) != params[2:]:
        raise RevisionConflict('revision already persisted with different columns')
    return _ref(stored, None, False)

def get(tx: FreshPrimaryTransaction, deployment_id: str, revision_id: str) -> RevisionRef | None:
    """The revision joined with its CAS object's byte_length, or None when no such revision exists."""
    deployment_id = _uuid(deployment_id, 'deployment_id')
    revision_id = _uuid(revision_id, 'revision_id')
    row = tx.execute(GET_SQL, (deployment_id, revision_id)).fetchone()
    if row is None:
        return None
    return _ref(dict(row), int(row['byte_length']), False)
