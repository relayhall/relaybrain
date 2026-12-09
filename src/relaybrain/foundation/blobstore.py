"""The CAS writer of the default store: original bytes as files named by their sha256 (default store N5, DD-1).

The store's one writer of CAS files (document-door design section 6.1: "whichever slice lands first builds
foundation/blobstore.py; the others extend it"). It honours the erasure path's CAS condition (docs/erasure.md, "CAS
writer condition (for N5)"): before it writes or links a file it takes the per-digest advisory lock
`erasure.cas_lock_key(digest)` that the erasure executor holds while it re-checks references and removes files, and the
commitment row (rb_content.objects) is written while that lock is held, so an erasure either sees the new reference and
keeps the file or removed the file before this writer looked and the writer writes it again.

Layout: `cas_files.cas_path` = `<root>/sha256/<h[0:2]>/<h[2:4]>/<h>` (MM-2 C.1, carried over by the default store design
8.4): files 0400, shard directories 0700. Readers open through `cas_files.open_cas_file`, which also finds a legacy flat
`<root>/<h>` written before this layout (the notes door and the ingest worker shipped with it); nothing writes there.

Two writers share the layout and the lock key:
- `put` (the ingest worker's publication path and the notes door): the caller owns the transaction and takes the
  transaction-level lock through this call; a caller whose transaction fails removes a file it created with `discard`.
- `commit_staged` (the document door, design 6.1): a staged upload is hard-linked into the CAS under a SESSION-level
  lock that is held from before the link until after the database COMMIT, so the rollback unlink of a file this commit
  created runs while the lock is still held even when the failure is the COMMIT itself (a deferred constraint).

Orphans (a file with no committed rb_content.objects row) in the sharded layout are reported by `reconcile_cas`
(report-only), integrity is re-checked by `scrub_cas_integrity` (report-only) and such an orphan is removed only by
`reclaim_cas`, the governed act run as the erasure login, which commits a receipt to the ledger before it removes the
file (design 6.2). That holds for every writer's orphan: a commit killed after its link, a `put` or a vector-blob write
killed inside its transaction. `CasWriter.scrub` (the ingest worker's per-cycle scrub, default store N5) keeps its
pre-DD-1 scope, the legacy flat layout `<root>/<h>`: it never lists, and never removes, anything under `<root>/sha256/`.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import uuid

from .postgres import cas, cas_files
from .postgres.cas import DIGEST_PATTERN, MAX_OBJECT_BYTES
from .postgres.cas_files import cas_locations, open_cas_file  # noqa: F401 (the Governor's read-back opens through it)
from .postgres.erasure import cas_lock_key
from .postgres.native import hydrate

LARGE_MEDIA_CHUNK_BYTES = 4 * 1024 * 1024
LARGE_MEDIA_MAX_BYTES = 256 * 1024 * 1024
LARGE_MEDIA_READ_CHUNK = 262144


def canonical_large_media_manifest(*, whole_sha256: str, total_bytes: int, media_type: str, chunks) -> tuple[bytes, str]:
    """Build deterministic canonical JSON manifest for <= 4 MiB CAS chunked large media."""
    if not isinstance(whole_sha256, str) or DIGEST_PATTERN.fullmatch(whole_sha256) is None:
        raise BlobRefused("manifest whole_sha256 shape")
    if type(total_bytes) is not int or not 1 <= total_bytes <= LARGE_MEDIA_MAX_BYTES:
        raise BlobRefused("manifest total_bytes bounds")
    if not isinstance(media_type, str) or not media_type.strip():
        raise BlobRefused("manifest media_type shape")
    norm_chunks = []
    cursor = 0
    for expected_idx, item in enumerate(chunks):
        if not isinstance(item, dict):
            raise BlobRefused("manifest chunk shape")
        idx = item.get("index")
        ch_sha = item.get("sha256")
        ch_off = item.get("offset")
        ch_len = item.get("length")
        if (type(idx) is not int or idx != expected_idx
                or not isinstance(ch_sha, str) or DIGEST_PATTERN.fullmatch(ch_sha) is None
                or type(ch_off) is not int or ch_off != cursor
                or type(ch_len) is not int or not 1 <= ch_len <= LARGE_MEDIA_CHUNK_BYTES):
            raise BlobRefused("manifest chunk continuity")
        norm_chunks.append({"index": idx, "sha256": ch_sha, "offset": ch_off, "length": ch_len})
        cursor += ch_len
    if cursor != total_bytes or not norm_chunks:
        raise BlobRefused("manifest total_bytes mismatch")
    raw = json.dumps(
        {
            "version": 1,
            "whole_sha256": whole_sha256,
            "total_bytes": total_bytes,
            "media_type": media_type,
            "chunks": norm_chunks,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    if len(raw) > MAX_OBJECT_BYTES:
        raise BlobRefused("manifest exceeds CAS object limit")
    return raw, hashlib.sha256(raw).hexdigest()

LOCK_SQL = "SELECT pg_advisory_xact_lock(%s)"
# The document door's lock: session level, so it survives the COMMIT (design 6.1 steps 3-7). Session and transaction
# advisory locks on one key conflict, so the erasure executor, `put`, the scrub and the reclaim all wait on it.
SESSION_LOCK_SQL = "SELECT pg_catalog.pg_advisory_lock(%s)"
SESSION_UNLOCK_SQL = "SELECT pg_catalog.pg_advisory_unlock(%s)"
COMMITTED_SQL = "SELECT 1 AS present FROM rb_content.objects WHERE digest=%s"
TRY_LOCK_SQL = "SELECT pg_try_advisory_xact_lock(%s) AS locked"
# An orphan is older than any write transaction the ingest worker's SETUP allows (statements 3 s, idle 5 s) by far.
SCRUB_MIN_AGE = 300.0
SCRUB_MAX = 1000                     # unreferenced files removed per call (committed ones never count)
SCRUB_BATCH = 1000                   # digests per committed-row query
TEMPORARY_MIN_AGE = 86400.0          # a temporary file older than a day belongs to no live writer
COMMITTED_BATCH_SQL = "SELECT digest FROM rb_content.objects WHERE digest = ANY(%s::text[])"
RECONCILE_MIN_AGE = 600.0            # MM-2 C.1's 10-minute in-flight skip (design 6.2)
ALL_OBJECTS_SQL = "SELECT rb_documents.committed_digests() AS digest"
ORPHAN_REFERENCED_SQL = "SELECT rb_documents.orphan_referenced(%s) AS referenced"
RECORD_CAS_EVENT_SQL = "SELECT rb_documents.record_cas_event(%s,%s,%s,%s,%s::jsonb) AS hash"
SESSION_USER_SQL = "SELECT session_user AS login"
RECLAIM_LOGIN = "relaybrain_erasure"   # design 6.2: the operator runs the reclaim as the erasure login
REPORT_KIND = "relaybrain-cas-reconcile"
READ_CHUNK = 1048576


_scandir = os.scandir                # the listing (a seam for the vanished-file test)


def _rows(cursor):
    while True:
        row = cursor.fetchone()
        if row is None:
            return
        yield row


class BlobRefused(ValueError):
    """The CAS root, a digest or a staged file is not usable; nothing was written."""


class CasAnomaly(BlobRefused):
    """An existing CAS file's contents do not match its digest name (500 anomaly, design 6.1 step 4). The file is left
    for the operator."""
    status = 500
    code = "anomaly"


class CommitUnverified(BlobRefused):
    """The commit happened but the read-back through the get path failed or mismatched (RB-11 C.8 step 6)."""
    status = 500
    code = "commit_unverified"


@dataclass(frozen=True)
class CommitResult:
    digest: str
    byte_length: int
    media_type: str | None
    created: bool
    object_ref: object


def cas_path(cas_root, digest: str) -> Path:
    """cas_files.cas_path (the one location function, design 6.1), refusing with BlobRefused."""
    try:
        return cas_files.cas_path(cas_root, digest)
    except cas.ContentConflict as error:
        raise BlobRefused(str(error)) from None


def _fsync_dir(directory) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_shard_dirs(root, digest: str) -> Path:
    """Create `<root>/sha256/<h[0:2]>/<h[2:4]>` as needed, each 0700 and a real directory (never a link); fsync each
    parent of a directory it created. Returns the leaf directory."""
    root = Path(root)
    path = cas_path(root, digest)
    parent = root
    for directory in (root / 'sha256', path.parent.parent, path.parent):
        try:
            os.mkdir(directory, 0o700)
            os.chmod(directory, 0o700)              # the umask may have narrowed it; never wider than 0700
            _fsync_dir(parent)
        except FileExistsError:
            pass
        info = os.lstat(directory)
        if not stat.S_ISDIR(info.st_mode):
            raise BlobRefused('CAS shard directory is not a regular directory')
        parent = directory
    return path.parent


def _hash_file(path: Path) -> tuple:
    """(sha256 hex, byte length) of a regular file, read without following a link."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise BlobRefused('not a regular file')
        digest, length = hashlib.sha256(), 0
        while True:
            block = handle.read(READ_CHUNK)
            if not block:
                return digest.hexdigest(), length
            digest.update(block)
            length += len(block)


def _iter_cas_entries(root: Path):
    """Every directory entry a digest file can be: `<root>/<name>` (legacy flat) and `<root>/sha256/<aa>/<bb>/<name>`.
    Directories reached through a link are never entered; an entry that vanishes while it is listed is skipped."""
    for entry in _scandir(root):
        if entry.name == 'sha256':
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            try:
                first = list(_scandir(entry.path))
            except FileNotFoundError:
                continue
            for level1 in first:
                if level1.is_symlink() or not level1.is_dir(follow_symlinks=False):
                    continue
                try:
                    second = list(_scandir(level1.path))
                except FileNotFoundError:
                    continue
                for level2 in second:
                    if level2.is_symlink() or not level2.is_dir(follow_symlinks=False):
                        continue
                    try:
                        yield from list(_scandir(level2.path))
                    except FileNotFoundError:
                        continue
        else:
            yield entry


def _digest_file_entries(root: Path):
    """(digest, path, stat) of every regular file named by a digest, in either layout."""
    for entry in _iter_cas_entries(root):
        if DIGEST_PATTERN.fullmatch(entry.name) is None:
            continue
        try:
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            info = entry.stat(follow_symlinks=False)
        except FileNotFoundError:
            continue
        yield entry.name, Path(entry.path), info


def _changed(info) -> float:
    """The last time the file's content or inode changed. A link of an older staged upload keeps that upload's mtime
    but sets ctime (the link count changed), so the in-flight skip and the reclaim's age check use the later of both."""
    return max(info.st_mtime, info.st_ctime)


def _value(row, key):
    if row is None:
        return None
    return row[key] if isinstance(row, dict) else row[0]


def _connection_alive(conn) -> bool:
    return not conn.closed and not getattr(conn, 'broken', False)


def _session_lock(conn, key: int) -> None:
    """Take the session-level advisory lock `key` (it outlives the transactions that follow on this connection)."""
    with conn.transaction():
        conn.execute(SESSION_LOCK_SQL, (key,)).fetchone()


def _session_unlock(conn, key: int) -> None:
    if not _connection_alive(conn):
        return                                             # the session ended: its locks are gone
    if int(conn.info.transaction_status) != 0:
        conn.rollback()
    with conn.transaction():
        conn.execute(SESSION_UNLOCK_SQL, (key,)).fetchone()


class CasWriter:
    """Writes original bytes into the CAS root (or an explicit CasBackend) under the erasure path's per-digest lock."""

    def __init__(self, root, *, cas_backend=None):
        self.cas_backend = cas_backend
        if cas_backend is not None:
            self.root = Path(root) if root is not None else Path(".")
        else:
            self.root = Path(root)
            if not self.root.is_dir() or self.root.is_symlink():
                raise BlobRefused('CAS root')

    def cas_path(self, digest: str) -> Path:
        return cas_path(self.root, digest)

    def _intact(self, path: Path, digest: str) -> bool:
        try:
            return _hash_file(path)[0] == digest
        except (FileNotFoundError, BlobRefused):
            return False
        except OSError:                                # a link (O_NOFOLLOW) or unreadable: not intact
            return False

    def _write(self, path: Path, payload: bytes) -> None:
        shard_dir = ensure_shard_dirs(self.root, path.name)
        descriptor, temporary = tempfile.mkstemp(prefix='.tmp-', dir=shard_dir)
        try:
            with os.fdopen(descriptor, 'wb') as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o400)
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        _fsync_dir(shard_dir)

    def put(self, tx, payload: bytes, media_type: str | None):
        """Commit `payload` (file and rb_content.objects row) in the caller's transaction, under the digest's lock.

        Returns (ObjectRef, created_file): created_file is True when this call wrote the file (it did not exist intact)."""
        if not isinstance(payload, (bytes, bytearray)):
            raise BlobRefused('payload type')
        payload = bytes(payload)
        if len(payload) > MAX_OBJECT_BYTES:
            raise BlobRefused('byte_length exceeds the 16 MiB object limit')
        digest = hashlib.sha256(payload).hexdigest()
        path = self.cas_path(digest)
        tx.execute(LOCK_SQL, (cas_lock_key(digest),)).fetchone()
        created = False
        if self.cas_backend is not None:
            if not self.cas_backend.exists(digest):
                self.cas_backend.put(digest, payload)
                created = True
        elif not self._intact(path, digest):
            if path.is_symlink():
                raise BlobRefused('CAS entry is a link')
            self._write(path, payload)
            created = True
        ref = cas.ensure_object(tx, digest, len(payload), media_type)
        return ref, created

    # -- the document door's commit (design 6.1) ------------------------------------------------------------------------

    def commit_staged(self, conn, staging_path, *, digest: str, byte_length: int, media_type: str | None,
                      db_work=None, anomaly_sink=None, max_bytes: int = MAX_OBJECT_BYTES) -> CommitResult:
        """Commit a staged upload: link it into the CAS and run the database work in ONE transaction, under the digest's
        lock held from before the link until after the COMMIT (design 6.1 steps 1-7).

        `conn` is a psycopg connection with no transaction open (the call opens its own); `db_work(conn, object_ref)`
        writes the head, revision, document row, outbox row, ledger event and proposal state in that transaction.
        1. The staged file must be a regular file of exactly `byte_length` (<= `max_bytes` <= 16 MiB) bytes whose
           sha256 is `digest`; it is fsynced (an fsync error fails the call) before anything else.
        2-3. The session-level advisory lock cas_lock_key(digest) is taken.
        4. The staged inode is hard-linked to cas_path(digest) (shard directories 0700, the file 0400) and the shard
           directory fsynced. An existing file is re-hashed: equal = dedupe (created False); different = CasAnomaly,
           the file is left for the operator.
        5-6. One transaction: ensure_object and db_work, then COMMIT. When anything before or at the COMMIT fails and
           this call created the file, it is unlinked and the directory fsynced while the lock is still held. A file
           this call did not create is never unlinked. If the connection is lost the outcome is unknown and the file
           stays (reconcile reports it if nothing references it).
        7. The lock is released, the staged name unlinked, and the file read back through the get path (hydrate):
           a mismatch is CommitUnverified (the commit happened)."""
        if not isinstance(digest, str) or DIGEST_PATTERN.fullmatch(digest) is None:
            raise BlobRefused('digest shape')
        if type(max_bytes) is not int or not 0 <= max_bytes <= MAX_OBJECT_BYTES:
            raise BlobRefused('max_bytes shape')
        if type(byte_length) is not int or not 0 <= byte_length <= max_bytes:
            raise BlobRefused('byte_length exceeds the limit')
        if int(conn.info.transaction_status) != 0:   # psycopg.pq.TransactionStatus.IDLE
            raise BlobRefused('commit_staged needs a connection with no open transaction')
        staging = Path(staging_path)
        try:
            descriptor = os.open(staging, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            raise BlobRefused('staging file must be a regular file') from None
        with os.fdopen(descriptor, 'rb') as handle:
            staged = os.fstat(handle.fileno())
            if not stat.S_ISREG(staged.st_mode):
                raise BlobRefused('staging file must be a regular file')
            hasher, length = hashlib.sha256(), 0
            while True:
                block = handle.read(READ_CHUNK)
                if not block:
                    break
                hasher.update(block)
                length += len(block)
            if length != byte_length or hasher.hexdigest() != digest:
                raise BlobRefused('staging file does not match digest or byte_length')
            os.fchmod(handle.fileno(), 0o400)
            os.fsync(handle.fileno())
        target = self.cas_path(digest)
        key = cas_lock_key(digest)
        with conn.transaction():
            conn.execute(SESSION_LOCK_SQL, (key,)).fetchone()
        created, linked = False, None
        try:
            if self.cas_backend is not None:
                payload = staging.read_bytes()
                if len(payload) != byte_length or hashlib.sha256(payload).hexdigest() != digest:
                    raise BlobRefused('staging file changed while it was committed')
                try:
                    with conn.transaction():
                        if not self.cas_backend.exists(digest):
                            self.cas_backend.put(digest, payload)
                            created = True
                        from psycopg.rows import dict_row
                        ref = cas.ensure_object(conn.cursor(row_factory=dict_row), digest, byte_length, media_type)
                        if db_work is not None:
                            db_work(conn, ref)
                except BaseException:
                    if created and self._connection_alive(conn):
                        try:
                            self.cas_backend.delete_verified(digest)
                        except Exception:
                            pass
                    raise
            else:
                shard_dir = ensure_shard_dirs(self.root, digest)
                try:
                    with conn.transaction():
                        try:
                            os.link(staging, target, follow_symlinks=False)
                        except FileExistsError:
                            self._dedupe(target, digest, anomaly_sink)
                        else:
                            created = True
                            linked = os.lstat(target).st_ino         # the inode THIS link made: the one a rollback may unlink
                            if linked != staged.st_ino:                # the name was swapped after it was hashed
                                raise BlobRefused('staging file changed while it was committed')
                            _fsync_dir(shard_dir)
                        from psycopg.rows import dict_row                     # cas.ensure_object reads rows by name
                        ref = cas.ensure_object(conn.cursor(row_factory=dict_row), digest, byte_length, media_type)
                        if db_work is not None:
                            db_work(conn, ref)
                except BaseException:
                    if created and linked is not None:
                        self._rollback_unlink(conn, target, linked, shard_dir)
                    raise
        finally:
            self._unlock(conn, key)
        try:
            os.unlink(staging)
            _fsync_dir(staging.parent)
        except FileNotFoundError:
            pass
        try:
            readback = self.cas_backend.get(digest) if self.cas_backend is not None else hydrate(self.root, digest)
        except Exception as error:
            raise CommitUnverified('post-commit read-back failed') from error
        if len(readback) != byte_length or hashlib.sha256(readback).hexdigest() != digest:
            raise CommitUnverified('post-commit read-back sha256 mismatch')
        return CommitResult(digest=digest, byte_length=byte_length, media_type=media_type, created=created,
                            object_ref=ref)

    def _store_cas_bytes(self, conn, digest: str, payload: bytes, media_type: str, anomaly_sink,
                         created_targets: list, created_backend: list) -> dict:
        """Write one <=16 MiB CAS payload under an already-held session lock and ensure rb_content.objects."""
        from psycopg.rows import dict_row
        if self.cas_backend is not None:
            if not self.cas_backend.exists(digest):
                self.cas_backend.put(digest, payload)
                created_backend.append(digest)
        else:
            target = self.cas_path(digest)
            shard_dir = ensure_shard_dirs(self.root, digest)
            if target.exists():
                self._dedupe(target, digest, anomaly_sink)
            else:
                tmp_fd, tmp_name = tempfile.mkstemp(prefix=".chunk-", dir=str(shard_dir))
                tmp_path = Path(tmp_name)
                try:
                    with os.fdopen(tmp_fd, "wb") as tfh:
                        tfh.write(payload)
                        tfh.flush()
                        os.fchmod(tfh.fileno(), 0o400)
                        os.fsync(tfh.fileno())
                    try:
                        os.link(tmp_path, target, follow_symlinks=False)
                    except FileExistsError:
                        self._dedupe(target, digest, anomaly_sink)
                    else:
                        linked_ino = os.lstat(target).st_ino
                        _fsync_dir(shard_dir)
                        created_targets.append((target, linked_ino, shard_dir))
                finally:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
        return cas.ensure_object(conn.cursor(row_factory=dict_row), digest, len(payload), media_type)

    def commit_staged_chunked(
        self,
        conn,
        staging_path,
        *,
        whole_digest: str,
        whole_length: int,
        manifest_digest: str,
        manifest_bytes: bytes,
        chunks: list[dict],
        media_type: str,
        db_work=None,
        anomaly_sink=None,
    ) -> CommitResult:
        """Commit a <=256 MiB staged media file as <=4 MiB deduplicated CAS chunks plus a manifest CAS object."""
        if not isinstance(whole_digest, str) or DIGEST_PATTERN.fullmatch(whole_digest) is None:
            raise BlobRefused("whole_digest shape")
        if not isinstance(manifest_digest, str) or DIGEST_PATTERN.fullmatch(manifest_digest) is None:
            raise BlobRefused("manifest_digest shape")
        if type(whole_length) is not int or not 1 <= whole_length <= LARGE_MEDIA_MAX_BYTES:
            raise BlobRefused("whole_length exceeds large media limit")
        if not isinstance(manifest_bytes, bytes) or len(manifest_bytes) > MAX_OBJECT_BYTES:
            raise BlobRefused("manifest exceeds CAS object limit")
        if hashlib.sha256(manifest_bytes).hexdigest() != manifest_digest:
            raise BlobRefused("manifest bytes do not match manifest_digest")
        if int(conn.info.transaction_status) != 0:
            raise BlobRefused("commit_staged_chunked needs a connection with no open transaction")
        staging = Path(staging_path)
        try:
            descriptor = os.open(staging, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            raise BlobRefused("staging file must be a regular file") from None
        unique_chunks: dict[str, tuple[int, int]] = {}
        with os.fdopen(descriptor, "rb") as handle:
            staged = os.fstat(handle.fileno())
            if not stat.S_ISREG(staged.st_mode):
                raise BlobRefused("staging file must be a regular file")
            whole_hasher = hashlib.sha256()
            cursor = 0
            for idx, item in enumerate(chunks):
                if (not isinstance(item, dict) or item.get("index") != idx
                        or item.get("offset") != cursor
                        or type(item.get("length")) is not int
                        or not 1 <= item["length"] <= LARGE_MEDIA_CHUNK_BYTES
                        or not isinstance(item.get("sha256"), str)
                        or DIGEST_PATTERN.fullmatch(item["sha256"]) is None):
                    raise BlobRefused("chunk metadata shape")
                ch_len = item["length"]
                ch_sha = item["sha256"]
                ch_hasher = hashlib.sha256()
                remaining = ch_len
                while remaining > 0:
                    buf = handle.read(min(LARGE_MEDIA_READ_CHUNK, remaining))
                    if not buf:
                        raise BlobRefused("staging file truncated")
                    whole_hasher.update(buf)
                    ch_hasher.update(buf)
                    remaining -= len(buf)
                if ch_hasher.hexdigest() != ch_sha:
                    raise BlobRefused("staging chunk sha256 mismatch")
                unique_chunks.setdefault(ch_sha, (cursor, ch_len))
                cursor += ch_len
            if handle.read(1) or cursor != whole_length or whole_hasher.hexdigest() != whole_digest:
                raise BlobRefused("staging file does not match whole digest or length")
            os.fsync(handle.fileno())

        lock_keys = sorted({cas_lock_key(d) for d in (*unique_chunks.keys(), manifest_digest)})
        with conn.transaction():
            for key in lock_keys:
                conn.execute(SESSION_LOCK_SQL, (key,)).fetchone()
        created_targets: list[tuple[Path, int, Path]] = []
        created_backend: list[str] = []
        manifest_created = False
        try:
            try:
                with conn.transaction():
                    with open(staging, "rb") as s_fh:
                        for ch_sha, (ch_off, ch_len) in sorted(unique_chunks.items()):
                            s_fh.seek(ch_off)
                            chunk_bytes = s_fh.read(ch_len)
                            if len(chunk_bytes) != ch_len or hashlib.sha256(chunk_bytes).hexdigest() != ch_sha:
                                raise BlobRefused("staging chunk changed while committing")
                            self._store_cas_bytes(conn, ch_sha, chunk_bytes, "application/octet-stream",
                                                  anomaly_sink, created_targets, created_backend)
                    before_len = len(created_targets) + len(created_backend)
                    manifest_ref = self._store_cas_bytes(conn, manifest_digest, manifest_bytes, "application/json",
                                                         anomaly_sink, created_targets, created_backend)
                    manifest_created = (len(created_targets) + len(created_backend)) > before_len
                    if db_work is not None:
                        db_work(conn, manifest_ref)
            except BaseException:
                if self._connection_alive(conn):
                    for target, linked_ino, shard_dir in reversed(created_targets):
                        self._rollback_unlink(conn, target, linked_ino, shard_dir)
                    for dig in reversed(created_backend):
                        try:
                            self.cas_backend.delete_verified(dig)
                        except Exception:
                            pass
                raise
        finally:
            for key in reversed(lock_keys):
                self._unlock(conn, key)
        try:
            os.unlink(staging)
            _fsync_dir(staging.parent)
        except FileNotFoundError:
            pass
        try:
            readback = self.cas_backend.get(manifest_digest) if self.cas_backend is not None else hydrate(self.root, manifest_digest)
            if len(readback) != len(manifest_bytes) or hashlib.sha256(readback).hexdigest() != manifest_digest:
                raise CommitUnverified("post-commit manifest read-back mismatch")
            for ch_sha, (_off, ch_len) in unique_chunks.items():
                ch_rb = self.cas_backend.get(ch_sha) if self.cas_backend is not None else hydrate(self.root, ch_sha)
                if len(ch_rb) != ch_len or hashlib.sha256(ch_rb).hexdigest() != ch_sha:
                    raise CommitUnverified("post-commit chunk read-back mismatch")
        except CommitUnverified:
            raise
        except Exception as error:
            raise CommitUnverified("post-commit read-back failed") from error
        return CommitResult(digest=manifest_digest, byte_length=whole_length, media_type=media_type,
                            created=manifest_created, object_ref=manifest_ref)

    @staticmethod
    def _dedupe(target: Path, digest: str, anomaly_sink) -> None:
        try:
            observed = _hash_file(target)[0]
        except (OSError, BlobRefused):
            observed = None                                # a link or a non-file under the digest's name
        if observed != digest:
            if anomaly_sink is not None:
                anomaly_sink({'event': 'anomaly', 'digest': digest, 'observed_sha256': observed})
            raise CasAnomaly('existing CAS file does not match its digest')

    @staticmethod
    def _connection_alive(conn) -> bool:
        return _connection_alive(conn)

    def _rollback_unlink(self, conn, target: Path, inode: int, shard_dir: Path) -> None:
        """Unlink the file this commit linked, still under the session lock. Only when the connection is alive: then
        the transaction certainly did not commit and the lock is still ours. A dead connection leaves the file (the
        COMMIT's outcome is unknown and the lock went with the session)."""
        if not self._connection_alive(conn):
            return
        try:
            if os.lstat(target).st_ino != inode:
                return                                     # not the file this commit linked
            os.unlink(target)
            _fsync_dir(shard_dir)
        except FileNotFoundError:
            pass

    def _unlock(self, conn, key: int) -> None:
        _session_unlock(conn, key)

    # -- the ingest worker's scrub (default store N5) -------------------------------------------------------------------

    def scan(self, *, min_age: float = SCRUB_MIN_AGE, temporary_age: float = TEMPORARY_MIN_AGE, clock=time.time):
        """List the scrub's candidates with NO transaction open (a large root must not hold one idle): every digest file
        of the legacy flat layout (`<root>/<h>`) older than `min_age`, sorted. Stray temporary files there older than
        `temporary_age` (a day: no write transaction lives that long) are removed here. A file that vanishes while it is
        listed is skipped. Returns (candidates, removed temporary files).

        The sharded tree `<root>/sha256/` is never listed: an orphan there (a document commit killed after its link, a
        `put` or a vector-blob write killed inside its transaction) is reported by `reconcile_cas` and removed only by the
        governed `reclaim_cas`, with a receipt (design 6.2)."""
        if not all(isinstance(v, (int, float)) and v >= 0 for v in (min_age, temporary_age)):
            raise BlobRefused('scrub bounds')
        if self.cas_backend is not None:
            return [], 0
        now = clock()
        candidates, temporary = [], 0
        for entry in _scandir(self.root):          # the flat root only: `sha256` is a directory, never a candidate
            name = entry.name
            digest_name = DIGEST_PATTERN.fullmatch(name) is not None
            try:
                if entry.is_symlink() or not entry.is_file(follow_symlinks=False) or not (digest_name or name.startswith('.tmp-')):
                    continue
                age = now - entry.stat(follow_symlinks=False).st_mtime
            except FileNotFoundError:
                continue                               # removed between the listing and the stat (a discard, an erasure)
            if not digest_name:
                if age >= temporary_age:
                    try:
                        os.unlink(entry.path)          # a writer's temporary file left by a crash before its rename
                        temporary += 1
                    except FileNotFoundError:
                        pass
                continue
            if age >= min_age:
                candidates.append(name)
        candidates.sort()
        return candidates, temporary

    def scrub(self, tx, *, min_age: float = SCRUB_MIN_AGE, limit: int = SCRUB_MAX, temporary_age: float = TEMPORARY_MIN_AGE,
              clock=time.time, candidates=None, between=None) -> dict:
        """Remove orphans of the legacy flat layout: files `<root>/<h>` (originals and RBV1 vector blobs) that no
        committed rb_content.objects row references. Only that flat path is ever unlinked, never `cas_path(h)` in the
        sharded tree, even when the caller passes the digest of a sharded file (see `scan`)."""
        if type(limit) is not int or limit < 1:
            raise BlobRefused('scrub bounds')
        if self.cas_backend is not None:
            return {'removed': 0, 'kept': 0, 'busy': 0, 'temporary': 0, 'candidates': 0}
        temporary = 0
        if candidates is None:
            candidates, temporary = self.scan(min_age=min_age, temporary_age=temporary_age, clock=clock)
        candidates = sorted(c for c in candidates if isinstance(c, str) and DIGEST_PATTERN.fullmatch(c) is not None)
        counts = {'removed': 0, 'kept': 0, 'busy': 0, 'temporary': temporary, 'candidates': len(candidates)}
        unreferenced = []
        for start in range(0, len(candidates), SCRUB_BATCH):
            batch = candidates[start:start + SCRUB_BATCH]
            committed = {str(r['digest']) for r in _rows(tx.execute(COMMITTED_BATCH_SQL, (batch,)))}
            counts['kept'] += len(committed)
            unreferenced.extend(d for d in batch if d not in committed)
        if between is not None:
            between(unreferenced)
        for name in unreferenced[:limit]:
            if tx.execute(TRY_LOCK_SQL, (cas_lock_key(name),)).fetchone()['locked'] is not True:
                counts['busy'] += 1
                continue
            if tx.execute(COMMITTED_SQL, (name,)).fetchone() is not None:     # committed since the batch read
                counts['kept'] += 1
                continue
            try:
                os.unlink(self.root / name)
            except FileNotFoundError:
                continue                                   # no flat file of that name: nothing removed
            counts['removed'] += 1
        return counts

    def discard(self, tx, digest: str) -> bool:
        """After a failed write transaction: remove a file this writer created when no committed row references it."""
        tx.execute(LOCK_SQL, (cas_lock_key(digest),)).fetchone()
        if tx.execute(COMMITTED_SQL, (digest,)).fetchone() is not None:
            return False
        locations = cas_locations(self.root, digest)
        for candidate in locations:
            try:
                os.unlink(candidate)
            except FileNotFoundError:
                pass
        return not any(p.exists() for p in locations)


# -- reconcile, integrity scrub and governed reclaim (design 6.2) ----------------------------------------------------------

def _check_root(cas_root) -> Path:
    root = Path(cas_root)
    if not root.is_dir() or root.is_symlink():
        raise BlobRefused('CAS root')
    return root


def _check_report_out(cas_root: Path, report_out) -> Path:
    resolved_cas = cas_root.resolve()
    resolved_out = Path(report_out).resolve()
    if resolved_out == resolved_cas or resolved_cas in resolved_out.parents:
        raise BlobRefused('the report is written outside the CAS directory')
    return resolved_out


def _write_report(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix='.report-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
            handle.write(json.dumps(report, sort_keys=True, indent=2))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def reconcile_cas(conn, cas_root, *, report_out=None, min_age_seconds: float = RECONCILE_MIN_AGE, clock=time.time) -> dict:
    """Report-only reconciliation of CAS files against rb_content.objects (design 6.2): files with no objects row
    (`orphan_files`; a file changed less than `min_age_seconds` ago is listed in `skipped_in_flight` instead) and rows
    with no file (`missing_files`). The disk is listed before the rows are read, so a commit that lands in between is
    never reported as an orphan. It deletes nothing; the report is written outside the CAS directory."""
    root = _check_root(cas_root)
    out_path = _check_report_out(root, report_out) if report_out is not None else None
    if not isinstance(min_age_seconds, (int, float)) or min_age_seconds < 0:
        raise BlobRefused('reconcile bounds')
    now = float(clock())
    on_disk, flat = {}, set()
    for digest, path, info in _digest_file_entries(root):
        on_disk.setdefault(digest, info)
        if path.parent == root:
            flat.add(digest)
    committed = {str(_value(row, 'digest')) for row in conn.execute(ALL_OBJECTS_SQL).fetchall()}
    if int(conn.info.transaction_status) != 0:
        conn.rollback()
    orphan_files, skipped_in_flight = [], []
    for digest in sorted(on_disk):
        if digest in committed:
            continue
        (skipped_in_flight if now - _changed(on_disk[digest]) < min_age_seconds else orphan_files).append(digest)
    report = {
        'kind': REPORT_KIND,
        'report_id': str(uuid.uuid4()),
        'timestamp': now,
        'cas_root': str(root.resolve()),
        'orphan_files': orphan_files,
        'skipped_in_flight': skipped_in_flight,
        'missing_files': sorted(committed - set(on_disk)),
        'legacy_flat_files': len(flat),
        'cas_orphan_files_total': len(orphan_files),
        'cas_missing_files_total': len(committed - set(on_disk)),
    }
    if out_path is not None:
        _write_report(out_path, report)
    return report


def scrub_cas_integrity(conn, cas_root, *, report_out=None, anomaly_sink=None) -> dict:
    """Report-only integrity scrub (design 6.2, weekly): re-hash every CAS file against its name. A mismatch is an
    anomaly: the sink is called and an 'anomaly' event is appended to the ledger (rb_documents.record_cas_event, the
    erasure login). Nothing is deleted. A ledger write that fails is counted in `ledger_failures` (the CLI then exits
    1), never swallowed."""
    root = _check_root(cas_root)
    out_path = _check_report_out(root, report_out) if report_out is not None else None
    verified, corrupt, ledger_failures = 0, [], 0
    for digest, path, info in sorted(_digest_file_entries(root), key=lambda item: str(item[1])):
        try:
            observed, length = _hash_file(path)
        except FileNotFoundError:
            continue
        if observed == digest:
            verified += 1
            continue
        item = {'digest': digest, 'observed_sha256': observed, 'byte_length': length,
                'layout': 'flat' if path.parent == root else 'sharded'}
        corrupt.append(item)
        if anomaly_sink is not None:
            anomaly_sink({'event': 'anomaly', **item})
        try:
            with conn.transaction():
                conn.execute(RECORD_CAS_EVENT_SQL, ('anomaly', digest, length, RECLAIM_LOGIN, json.dumps(item))).fetchone()
        except Exception:
            ledger_failures += 1
    report = {'kind': 'relaybrain-cas-scrub', 'timestamp': time.time(), 'cas_root': str(root.resolve()),
              'verified_count': verified, 'corrupt_files': corrupt, 'cas_corrupt_files_total': len(corrupt),
              'ledger_failures': ledger_failures}
    if out_path is not None:
        _write_report(out_path, report)
    return report


def _load_report(root: Path, report_file) -> dict:
    path = Path(report_file)
    if path.is_symlink() or not path.is_file():
        raise BlobRefused('the reconcile report must be a regular file')
    try:
        report = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        raise BlobRefused('the reconcile report is not JSON') from None
    if (not isinstance(report, dict) or report.get('kind') != REPORT_KIND
            or not isinstance(report.get('timestamp'), (int, float)) or isinstance(report.get('timestamp'), bool)
            or not isinstance(report.get('orphan_files'), list) or not isinstance(report.get('report_id'), str)):
        raise BlobRefused('reconcile report shape')
    if report.get('cas_root') != str(root.resolve()):
        raise BlobRefused('the reconcile report was made for another CAS root')
    for digest in report['orphan_files']:
        if not isinstance(digest, str) or DIGEST_PATTERN.fullmatch(digest) is None:
            raise BlobRefused('reconcile report digest shape')
    return report


def reclaim_cas(conn, cas_root, report_file) -> dict:
    """The governed removal of orphans (design 6.2), run by the operator as the erasure login. For each digest the
    reconcile report lists as an orphan: take the SESSION-level lock cas_lock_key(digest) (so no commit, `put` or
    erasure of it is in flight until the file is gone); in one transaction re-check that nothing references it
    (rb_documents.orphan_referenced: an objects row, a revision, a vector artifact, a live document's commitment or an
    open document proposal; an orphan a later commit adopted is skipped) and that every location's file last changed
    before the report, append a receipt (digest, length, time, operator) to the ledger and COMMIT it; only then, still
    under the lock, unlink the file; release the lock. The receipt is durable before the removal: a receipt that cannot
    be committed stops the call before that digest's file is touched, and a connection lost after the receipt's COMMIT
    leaves the file (the lock went with the session) for the next reconcile."""
    root = _check_root(cas_root)
    report = _load_report(root, report_file)
    login = _value(conn.execute(SESSION_USER_SQL).fetchone(), 'login')
    if int(conn.info.transaction_status) != 0:
        conn.rollback()
    if login != RECLAIM_LOGIN:
        raise BlobRefused('the reclaim runs as the erasure login')
    result = {'report_id': report['report_id'], 'reclaimed': [], 'skipped_referenced': [], 'skipped_newer': [],
              'skipped_missing': []}
    for digest in sorted(set(report['orphan_files'])):
        key = cas_lock_key(digest)
        _session_lock(conn, key)
        try:
            with conn.transaction():
                if _value(conn.execute(ORPHAN_REFERENCED_SQL, (digest,)).fetchone(), 'referenced'):
                    result['skipped_referenced'].append(digest)
                    continue
                present = []
                for path in cas_locations(root, digest):
                    try:
                        info = os.lstat(path)
                    except FileNotFoundError:
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        raise BlobRefused('a CAS entry is not a regular file')
                    present.append((path, info))
                if not present:
                    result['skipped_missing'].append(digest)
                    continue
                if any(_changed(info) >= report['timestamp'] for _, info in present):
                    result['skipped_newer'].append(digest)
                    continue
                byte_length = present[0][1].st_size
                receipt = {'digest': digest, 'byte_length': byte_length, 'timestamp': time.time(), 'operator': login,
                           'report_id': report['report_id']}
                conn.execute(RECORD_CAS_EVENT_SQL, ('reclaim', digest, byte_length, login, json.dumps(receipt))).fetchone()
            # The receipt is committed. The file goes only while this session still holds the lock.
            if not _connection_alive(conn):
                raise BlobRefused('the connection was lost after the receipt; the file stays for the next reconcile')
            for path, _ in present:
                os.unlink(path)
                _fsync_dir(path.parent)
            result['reclaimed'].append(receipt)
        finally:
            _session_unlock(conn, key)
    return result


def _conninfo(path) -> str:
    """The libpq connection string from a file (never from the command line, where every process could read it)."""
    with open(path, 'rb') as handle:
        raw = handle.read(4097)
    value = raw.strip()
    if not value or len(raw) > 4096:
        raise BlobRefused('connection file')
    return value.decode('utf-8')


def main(argv=None) -> int:
    """`relaybrain cas reconcile|scrub|reclaim`: the operator's CAS maintenance (design 6.2). Exit 0 on success; 1 when
    the scrub found corruption or could not write an anomaly to the ledger; 2 on a refusal."""
    parser = argparse.ArgumentParser(prog='relaybrain cas', description='CAS reconcile, integrity scrub and governed reclaim')
    sub = parser.add_subparsers(dest='command', required=True)
    for name, text in (('reconcile', 'report CAS files without a commitment and commitments without a file; deletes nothing'),
                       ('scrub', 're-hash every CAS file against its name; deletes nothing'),
                       ('reclaim', 'remove the orphans of a reconcile report, with a ledger receipt each (erasure login)')):
        command = sub.add_parser(name, help=text)
        command.add_argument('--cas-dir', required=True)
        command.add_argument('--conninfo-file', required=True, help='file holding the libpq connection string')
        if name == 'reclaim':
            command.add_argument('--report', required=True)
        else:
            command.add_argument('--report-out')
    args = parser.parse_args(argv)
    import psycopg
    from psycopg.rows import dict_row
    try:
        with psycopg.connect(_conninfo(args.conninfo_file), row_factory=dict_row) as conn:
            if args.command == 'reconcile':
                result = reconcile_cas(conn, args.cas_dir, report_out=args.report_out)
            elif args.command == 'scrub':
                result = scrub_cas_integrity(conn, args.cas_dir, report_out=args.report_out)
            else:
                result = reclaim_cas(conn, args.cas_dir, args.report)
    except BlobRefused as refusal:
        sys.stderr.write('refused: %s\n' % refusal)
        return 2
    sys.stdout.write(json.dumps(result, sort_keys=True) + '\n')
    if args.command == 'scrub' and (result['cas_corrupt_files_total'] or result['ledger_failures']):
        return 1
    return 0
