"""Where a CAS file lives and how every reader opens it (document-door design 6.1).

cas_path is THE location function: MM-2 C.1's sharded `<root>/sha256/<h[0:2]>/<h[2:4]>/<h>`, used by every writer.
open_cas_file is the one opener for every reader (native.hydrate, lexical.cas_text, the Governor's read-back of a note,
the vector-blob store, the CAS writer's read-back): the sharded path, and when that does not exist a legacy flat
`<root>/<digest>` written before the sharded layout (the notes door and the ingest worker shipped with it; nothing
writes there now). It never follows a symbolic link. Verification (length, sha256) stays with each caller.
"""
import os
from pathlib import Path

from .cas import DIGEST_PATTERN
from .protocols import ContentConflict


def _cas_root(cas_root: object) -> Path:
    if isinstance(cas_root, Path) or (isinstance(cas_root, str) and cas_root):
        return Path(cas_root)
    raise ContentConflict('cas_root shape')


def cas_path(cas_root: object, digest: str) -> Path:
    """THE CAS location of a digest (document-door design 6.1, MM-2 C.1): `<cas_root>/sha256/<h[0:2]>/<h[2:4]>/<h>`.

    Every writer (blobstore.CasWriter, reembedding.CasBlobs) writes here and nowhere else."""
    if not isinstance(digest, str) or DIGEST_PATTERN.fullmatch(digest) is None:
        raise ContentConflict('digest shape')
    return _cas_root(cas_root) / 'sha256' / digest[:2] / digest[2:4] / digest


def legacy_flat_path(cas_root: object, digest: str) -> Path:
    """`<cas_root>/<h>`: where the writers of the base before the sharded layout put a file. Read and removed, never
    written: the notes door and the ingest worker shipped with this layout, so a deployment can hold such files."""
    if not isinstance(digest, str) or DIGEST_PATTERN.fullmatch(digest) is None:
        raise ContentConflict('digest shape')
    return _cas_root(cas_root) / digest


def cas_locations(cas_root: object, digest: str) -> tuple:
    """Every place a digest's file can be, in read order: the sharded path, then the legacy flat path. Readers open the
    first that exists; removers (erasure, discard, reclaim) remove both."""
    return cas_path(cas_root, digest), legacy_flat_path(cas_root, digest)


def open_cas_file(cas_root, digest):
    """A binary file object for the digest's CAS file: the sharded path, else the legacy flat one. Raises OSError
    (FileNotFoundError when neither exists; ELOOP for a link) or ContentConflict for a bad digest or root."""
    missing = None
    for path in cas_locations(cas_root, digest):
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError as error:
            missing = error
            continue
        return os.fdopen(descriptor, 'rb')
    raise missing
