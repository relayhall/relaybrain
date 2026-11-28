"""Content-addressed object commitments (S1, F:106, contract :15/:17).

The row is a commitment to a digest, never the bytes: the payload lives in the object store and
this module performs no file, network or driver I/O. Where the payload lives (cas_files.cas_path, document-door design
6.1) and how readers open it (cas_files.open_cas_file) is cas_files. The caller supplies a FreshPrimaryTransaction
and owns commit/rollback/close (D2); nothing here connects, commits, rolls back or retries.
"""
import hashlib
import hmac
import re
from .protocols import ContentConflict, DigestMismatch, FreshPrimaryTransaction, ObjectRef

DIGEST_PATTERN = re.compile(r'^[0-9a-f]{64}$')
MEDIA_TYPE_MAX = 255
MAX_OBJECT_BYTES = 16777216

# Conditional write: a second ensure of the same digest inserts nothing and returns no row.
ENSURE_SQL = (
    "INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,%s,%s) "
    "ON CONFLICT (digest) DO NOTHING RETURNING digest"
)
# Checksum re-assert after a conflict: the existing commitment must carry identical metadata.
EXISTING_SQL = "SELECT digest,byte_length,media_type FROM rb_content.objects WHERE digest=%s"

def verify_digest(payload: bytes, digest: str) -> str:
    """Return the sha256 hex of payload if it equals digest; refuse otherwise."""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise DigestMismatch('payload type')
    if not isinstance(digest, str) or DIGEST_PATTERN.fullmatch(digest) is None:
        raise DigestMismatch('digest shape')
    actual = hashlib.sha256(bytes(payload)).hexdigest()
    if not hmac.compare_digest(actual, digest):
        raise DigestMismatch('digest mismatch')
    return actual

def _check_arguments(digest: object, byte_length: object, media_type: object) -> None:
    if not isinstance(digest, str) or DIGEST_PATTERN.fullmatch(digest) is None:
        raise ContentConflict('digest shape')
    if type(byte_length) is not int or byte_length < 0 or byte_length > MAX_OBJECT_BYTES:
        raise ContentConflict('byte_length shape')
    if media_type is not None and (not isinstance(media_type, str) or not 1 <= len(media_type) <= MEDIA_TYPE_MAX):
        raise ContentConflict('media_type shape')

def ensure_object(tx: FreshPrimaryTransaction, digest: str, byte_length: int, media_type: str | None) -> ObjectRef:
    """Commit digest once; identical repeats are accepted, divergent metadata is refused.

    Emits INSERT ... ON CONFLICT (digest) DO NOTHING. When no row comes back the digest already
    exists and its stored metadata is re-read and compared; a different byte_length or media_type
    raises ContentConflict without touching the existing row.
    """
    _check_arguments(digest, byte_length, media_type)
    inserted = tx.execute(ENSURE_SQL, (digest, byte_length, media_type)).fetchone()
    if inserted is not None:
        return ObjectRef(digest, byte_length, media_type, True)
    existing = tx.execute(EXISTING_SQL, (digest,)).fetchone()
    if existing is None:
        raise ContentConflict('commitment not visible')
    if existing['byte_length'] != byte_length or existing['media_type'] != media_type:
        raise ContentConflict('digest already committed with different metadata')
    return ObjectRef(digest, byte_length, media_type, False)
