"""Re-embedding over model generations: begin, dual-write, catch-up, flip, rollback (default store N3a; design section 6.3).

The sequence is the generations of migration 0011: an operator creates a generation (`begin`), new content is written to it
next to the active one (`write_targets` + `project`, the hook the ingest pipeline calls), the existing content is caught up
(`Reembedding.run`), and the alias flip (`Reembedding.flip`) moves the pointer. Rollback is wired to the verifier of
migration 0015 (`Reembedding.rollback`): the database refuses it unless the tombstone and ACL reconciliation holds.

What the design requires, and where it is enforced:
- Nothing re-embeds without an operator (R-e). `begin` is the only caller of `generations.create` in the source tree (a
  test censuses the callers); it takes an `OperatorAct` that must carry the EXACT disclosure `egress.probe_disclosure`
  builds for the generation's registered provider (destination and billability), so an operator who was shown something
  else cannot create it. The catch-up and the dual-write work only on a generation that exists, in status building,
  validating or ready, and only through an embedder built from that generation's registered provider configuration whose
  fingerprint is the generation's own. One generation is being built at a time (ReembeddingBusy).
- The catch-up is resumable, bounded and fenced. Its progress is the rows it committed: a batch is one transaction
  (artifacts, object commitments and projections together), and the work still to do is the anti-join "chunks of current
  revisions without a projection", so a crash loses at most the batch in flight and a resume repeats nothing that
  committed. `progress` counts from the tables; no counter exists that could drift from the rows. One catch-up holds a
  session advisory lock for its generation: a second one is refused (CatchUpBusy) before it reads any work, and a crashed
  one releases the lock with its connection.
- The flip is one transaction under the pointer's row lock: the coverage check (every chunk of every current revision of
  the target has a projection; every current revision the active generation projects has chunks in the target), the
  index check, the status edges and `generations.activate` with the expected epoch. Readers see the old generation or the
  new one, never neither or both. A write transaction holds the same row FOR SHARE from `write_targets` to its commit, so
  the flip never commits while a write that read the old targets is open (it waits, then its coverage counts the write).
  `project` enforces it: it takes only the WriteTargets token of its own transaction and only a generation that token
  names, so a write that planned its targets in an earlier transaction (embedding with none open, section 8.3) cannot
  land in a generation a flip retired meanwhile (TargetsNotHeld, NotAWriteTarget). The catch-up's batch write reads
  its targets in its own write transaction too.
- Unchanged vectors cost no provider call (drill F11): a chunk whose (fingerprint, input hash, dimensions) artifact exists
  is projected from the stored RBV1 vector.
- The embedder is rebuilt from the registry for every batch, so an operator who disables the provider's egress or
  activation stops the next batch (EgressRefused), not the one after the run.

What it does not do (N5 and later): parse or chunk. The target generation's chunk rows are copied from the active
generation when the two generations have the same parser and chunker specs (`seed_chunks`); a different chunker raises
RechunkRequired. The text of a chunk comes from an injected `ContentReader` (the object store and the offsets belong to N5);
a chunk whose content it cannot give (tombstoned, erased, missing) is counted as unavailable, is never sent anywhere, and
keeps the flip refused: erase the tombstoned reference first (0014), as the rollback verifier's R8 also requires.

Statements run inside a caller-supplied FreshPrimaryTransaction (D2) in the adapters (`begin`, `write_targets`, `project`,
`plan_batch`, `write_batch`, `coverage`, `progress`); only `Reembedding` owns a connection, a transaction per step and the
advisory lock.
"""
import hashlib
import json
import os
import struct
import tempfile
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from .. import egress
from ..embedder import CONFIG_SQL, Embedder, InputTemplates
from ..vector_codec import vector_bytes, vector_checksum
from . import cas, cas_files, generations, projections, vector_artifacts
from .cas import DIGEST_PATTERN
from .erasure import cas_lock_key
from .protocols import (ChunkRef, FreshPrimaryTransaction, GenerationHead, GenerationRef, ProbeDisclosure)
from .transaction_bridge import SETUP, _Transaction

STAGES_OPEN = ('building', 'validating')      # where chunks can still be staged (chunks.STAGEABLE)
FLIPPABLE = ('building', 'validating', 'ready')
BATCH_MAX = 256
SEED_REVISIONS_MAX = 500
LOCK_NAMESPACE = 'relaybrain/reembedding'
BLOB_MEDIA_TYPE = 'application/x-rbv1'
BLOB_LOCK_SQL = "SELECT pg_advisory_xact_lock(%s)"
BLOB_COMMITTED_SQL = "SELECT 1 AS present FROM rb_content.objects WHERE digest=%s"
OPERATOR_MAX = 128


# ---- named refusals ----------------------------------------------------------------------------------------------------

class ReembeddingError(Exception):
    """Base of every re-embedding refusal; nothing was written or sent when one is raised, except where noted."""


class NotAnOperatorAct(ReembeddingError):
    """The generation was not created by an operator who was shown this provider's destination and cost (R-e)."""


class ReembeddingBusy(ReembeddingError):
    """Another generation of this deployment is already being built (building, validating or ready)."""


class CatchUpBusy(ReembeddingError):
    """Another catch-up holds the lock of this generation."""


class GenerationNotOpen(ReembeddingError):
    """The generation is not building, validating or ready: nothing is written to it."""


class RechunkRequired(ReembeddingError):
    """The generations differ in parser or chunker: their chunks cannot be copied; the chunker (N5) must rebuild them."""


class CoverageIncomplete(ReembeddingError):
    """The target does not yet cover what the active generation serves; the pointer was not changed."""

    def __init__(self, message: str, unprojected: int = 0, unseeded: int = 0):
        super().__init__(message)
        self.unprojected = unprojected
        self.unseeded = unseeded


class IndexMissing(ReembeddingError):
    """The target generation's partial HNSW index does not exist; the pointer was not changed."""


class BlobIntegrity(ReembeddingError):
    """A stored vector blob is not the RBV1 artifact its digest names; nothing was projected from it."""


class TargetsNotHeld(ReembeddingError):
    """No write targets of THIS transaction were given (none, or ones read in another transaction): nothing was written.

    The targets are valid only in the transaction that read them under the pointer lock; a write that planned in an
    earlier transaction calls write_targets again in its write transaction (publication.publish does)."""


class NotAWriteTarget(ReembeddingError):
    """The generation is not one of this transaction's write targets (retired by a flip, or not the same generation):
    nothing was written."""


# ---- the injected object store and content reader ----------------------------------------------------------------------

class DirectoryBlobs:
    """Vector blobs as files named by their digest under one directory: the convention the erasure path (0014) deletes by.

    A write goes to a temporary file in the same directory, is fsynced and renamed, and the digest is checked on both
    write and read, so a torn or foreign file is never served as an artifact."""

    def __init__(self, directory):
        self.directory = Path(directory)
        if not self.directory.is_dir():
            raise ValueError('blob directory')

    def _path(self, digest: str) -> Path:
        if not isinstance(digest, str) or DIGEST_PATTERN.fullmatch(digest) is None:
            raise ValueError('digest shape')
        return self.directory / digest

    def put(self, digest: str, payload: bytes) -> bool:
        """Store the blob; True when this call wrote the file (the caller discards it if its transaction fails).

        The caller holds the digest's lock (erasure.cas_lock_key, as reembedding.project takes it) from before this call
        to its COMMIT, so the CAS scrub and the erasure executor never act on the digest meanwhile."""
        if hashlib.sha256(payload).hexdigest() != digest:
            raise BlobIntegrity('payload differs from its digest')
        path = self._path(digest)
        if path.exists():
            return False
        descriptor, temporary = tempfile.mkstemp(prefix='.tmp-', dir=path.parent)      # the same directory as the file
        try:
            with os.fdopen(descriptor, 'wb') as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        return True

    def discard(self, tx, digest: str) -> bool:
        """After a failed write: remove a blob this process wrote when no committed row references it (under its lock,
        in a NEW transaction). True when the file is gone."""
        path = self._path(digest)
        tx.execute(BLOB_LOCK_SQL, (cas_lock_key(digest),)).fetchone()
        if tx.execute(BLOB_COMMITTED_SQL, (digest,)).fetchone() is not None:
            return False
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        return not path.exists()

    def get(self, digest: str) -> bytes:
        payload = self._path(digest).read_bytes()
        if hashlib.sha256(payload).hexdigest() != digest:
            raise BlobIntegrity('stored blob differs from its digest')
        return payload


class CasBlobs(DirectoryBlobs):
    """The one vector-blob store both writers must use (the pipeline and the catch-up): DirectoryBlobs over the CAS root
    of a blobstore.CasWriter. There the erasure executor removes a plan's vector blob digests (0014 plan_of lists them)
    and the CAS scrub covers them; a blob anywhere else would survive an erasure (E558 review 2)."""

    def __init__(self, cas_writer):
        from ..blobstore import CasWriter
        if type(cas_writer) is not CasWriter:
            raise ValueError('vector blobs are stored in the CAS root of a CasWriter')
        self.cas_writer = cas_writer
        self._cas_backend = cas_writer.cas_backend
        if self._cas_backend is not None:
            self.directory = Path(cas_writer.root)
            self._root = Path(cas_writer.root).resolve()
        else:
            super().__init__(cas_writer.root)
            self._root = Path(cas_writer.root).resolve()

    def _path(self, digest: str) -> Path:
        """The sharded cas_files.cas_path: where a blob is written (document-door design 6.1, MM-2 C.1)."""
        if not isinstance(digest, str) or DIGEST_PATTERN.fullmatch(digest) is None:
            raise ValueError('digest shape')
        return cas_files.cas_path(self._root, digest)

    def put(self, digest: str, payload: bytes) -> bool:
        if not isinstance(digest, str) or DIGEST_PATTERN.fullmatch(digest) is None:
            raise ValueError('digest shape')
        if self._cas_backend is not None:
            if hashlib.sha256(payload).hexdigest() != digest:
                raise BlobIntegrity('payload differs from its digest')
            if self._cas_backend.exists(digest):
                return False
            self._cas_backend.put(digest, payload)
            return True
        from ..blobstore import ensure_shard_dirs
        ensure_shard_dirs(self._root, digest)           # 0700 at every level, never through a link
        return super().put(digest, payload)

    def get(self, digest: str) -> bytes:
        """The sharded file, else a legacy flat one (or remote CasBackend), verified."""
        if not isinstance(digest, str) or DIGEST_PATTERN.fullmatch(digest) is None:
            raise ValueError('digest shape')
        if self._cas_backend is not None:
            payload = self._cas_backend.get(digest)
        else:
            with cas_files.open_cas_file(self._root, digest) as handle:
                payload = handle.read()
        if hashlib.sha256(payload).hexdigest() != digest:
            raise BlobIntegrity('stored blob differs from its digest')
        return payload

    def discard(self, tx, digest: str) -> bool:
        """DirectoryBlobs.discard for the sharded file, then a legacy flat file of the same digest (same lock)."""
        if self._cas_backend is not None:
            tx.execute(BLOB_LOCK_SQL, (cas_lock_key(digest),)).fetchone()
            if tx.execute(BLOB_COMMITTED_SQL, (digest,)).fetchone() is not None:
                return False
            self._cas_backend.delete_verified(digest)
            return not self._cas_backend.exists(digest)
        if not super().discard(tx, digest):
            return False
        flat = cas_files.legacy_flat_path(self._root, digest)
        try:
            os.unlink(flat)
        except FileNotFoundError:
            pass
        return not flat.exists()


def require_cas_blobs(blobs, cas_writer) -> None:
    """Refuse unless `blobs` is a CasBlobs over exactly this CasWriter's (resolved) root: the root the deployment's
    erasure executor and CAS scrub are given. Pipeline and Reembedding both call it (E573: a CasBlobs over another
    CasWriter, or one built without __init__, is refused)."""
    from ..blobstore import CasWriter
    if type(cas_writer) is not CasWriter:
        raise ValueError('a CasWriter (the deployment\'s CAS root) is required')
    root = Path(cas_writer.root).resolve()
    if type(blobs) is not CasBlobs or blobs.__dict__.get('_root') != root or Path(blobs.directory).resolve() != root:
        raise ValueError('vector blobs must be stored in the CAS root (the erasure executor and the scrub act there)')


def decode_vector(payload: bytes, dimensions: int) -> tuple:
    """The vector of an RBV1 artifact ('RBV1' || big-endian uint32 length || big-endian float32 values)."""
    if len(payload) < 8 or payload[:4] != b'RBV1':
        raise BlobIntegrity('not an RBV1 artifact')
    (count,) = struct.unpack('>I', payload[4:8])
    if count != dimensions or len(payload) != 8 + 4 * count:
        raise BlobIntegrity('RBV1 length differs from the generation dimensions')
    return struct.unpack('>%df' % count, payload[8:])


# ---- the operator act --------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class OperatorAct:
    """The operator's explicit act: who, and the disclosure (destination, billable) they were shown and accepted."""
    operator: str
    acknowledged: ProbeDisclosure


OPEN_OTHERS_SQL = ("SELECT id FROM rb_model.processing_generations WHERE deployment_id=%s AND id<>%s"
                   " AND status IN ('building','validating','ready') LIMIT 1")


def _uuid(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(what + ' shape')
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ValueError(what + ' shape') from None


def begin(tx: FreshPrimaryTransaction, deployment_id: str, spec: dict, act: OperatorAct) -> GenerationRef:
    """Create the new generation: the operator act that every re-embedding starts with (R-e).

    Refused before any write: an act that is not an OperatorAct or names no operator; a registered provider whose egress
    is disabled (EgressRefused); a disclosure that is not exactly the one the provider's configuration yields
    (NotAnOperatorAct); another generation still being built (ReembeddingBusy). Idempotent for the same spec."""
    deployment_id = _uuid(deployment_id, 'deployment_id')
    if type(act) is not OperatorAct or type(act.operator) is not str or not 1 <= len(act.operator) <= OPERATOR_MAX \
            or not act.operator.isprintable() or act.operator != act.operator.strip():
        raise NotAnOperatorAct('an operator act names the operator')
    provider = generations._hex64(spec.get('provider_config_id') if isinstance(spec, dict) else None, 'provider_config_id')
    row = tx.execute(CONFIG_SQL, (deployment_id, provider)).fetchone()
    if row is None:
        raise LookupError('provider configuration not found')
    config = row['config']
    if isinstance(config, str):
        config = json.loads(config)
    disclosure = egress.probe_disclosure(config)
    if act.acknowledged != disclosure:
        raise NotAnOperatorAct('the acknowledged destination or cost is not the provider\'s')
    spec_id = generations._spec(spec)['id']
    if tx.execute(OPEN_OTHERS_SQL, (deployment_id, spec_id)).fetchone() is not None:
        raise ReembeddingBusy('another generation is being built')
    return generations.create(tx, deployment_id, spec)


# ---- the write targets of the pipeline (dual-write) --------------------------------------------------------------------

# The head lock of a write transaction: held from write_targets to the commit. The flip takes the same row FOR UPDATE as its
# first statement, so the two never interleave (docs/embedder-adapter.md, "Locking order").
HEAD_SHARE_SQL = "SELECT generation_id FROM rb_model.generation_heads WHERE deployment_id=%s FOR SHARE"
# The transaction a set of write targets belongs to (xid8: never reused, so a token cannot match a later transaction).
XACT_SQL = "SELECT pg_current_xact_id()::text AS xact"
WRITE_TARGETS_SQL = (
    "SELECT g.id, g.provider_config_id, g.embedding_fingerprint, g.dimensions, g.metric, g.status"
    " FROM rb_model.processing_generations g WHERE g.deployment_id=%s AND (g.status IN ('building','validating')"
    " OR g.id=(SELECT h.generation_id FROM rb_model.generation_heads h WHERE h.deployment_id=%s))"
    " ORDER BY g.created_at, g.id")


@dataclass(frozen=True)
class WriteTargets:
    """The write targets of ONE transaction, read under its pointer lock: the token `project` requires.

    Iterating it yields the GenerationRefs (as the tuple write_targets returned before). `xact` is the
    transaction's xid8; `project` refuses a token whose transaction is not the one it runs in (TargetsNotHeld), and a
    generation the token does not name with the same identity (NotAWriteTarget)."""
    deployment_id: str
    generations: tuple
    xact: str

    def __iter__(self):
        return iter(self.generations)

    def __len__(self):
        return len(self.generations)

    def get(self, generation_id: str):
        for generation in self.generations:
            if generation.id == generation_id:
                return generation
        return None


def write_targets(tx: FreshPrimaryTransaction, deployment_id: str) -> WriteTargets:
    """The generations new content is embedded into: the active one, and every operator-created one not yet flipped.

    Retired generations get nothing (they only exist because an operator created and later replaced them), so a rollback is
    possible only while the retired generation still holds exactly the current revisions (the verifier's R9).

    Call it inside the write transaction, before its first write: it takes the pointer row FOR SHARE, and the lock holds to
    the commit, so a flip (which takes the row FOR UPDATE first) waits for the write and then counts it in its coverage, and a
    write that comes during a flip waits for the flip and reads the targets it committed. The targets are read by a second
    statement, after the lock is granted, so under read committed they are never older than the pointer. The result is
    a token bound to this transaction: `project` accepts nothing else, so a write cannot use targets it read earlier."""
    deployment_id = _uuid(deployment_id, 'deployment_id')
    tx.execute(HEAD_SHARE_SQL, (deployment_id,)).fetchone()
    xact = str(tx.execute(XACT_SQL, ()).fetchone()['xact'])
    return WriteTargets(deployment_id, _read_targets(tx, deployment_id), xact)


def _read_targets(tx: FreshPrimaryTransaction, deployment_id: str) -> tuple:
    """The write targets as the database holds them now (the caller has taken the pointer lock first)."""
    rows = tx.execute(WRITE_TARGETS_SQL, (deployment_id, deployment_id))
    found = []
    while True:
        row = rows.fetchone()
        if row is None:
            break
        found.append(GenerationRef(deployment_id, str(row['id']), str(row['provider_config_id']),
                                   str(row['embedding_fingerprint']), int(row['dimensions']), str(row['metric']),
                                   str(row['status']), False))
    return tuple(found)


def held_target(tx: FreshPrimaryTransaction, targets, generation: GenerationRef) -> GenerationRef:
    """The generation as this transaction's targets name it; refused unless `targets` was read in this transaction under
    the pointer lock (TargetsNotHeld) and names this generation with the same identity (NotAWriteTarget).

    The lock is the guard, the token only names the transaction: the pointer row is locked FOR SHARE again HERE, in the
    current (sub)transaction, and the targets are read again after it, so a lock released by ROLLBACK TO SAVEPOINT or a
    token built by hand gains nothing: the generation must be among the targets the database holds under this lock
    (the N3a review round 1, B1). The lock then holds to the commit, as write_targets' does."""
    if type(targets) is not WriteTargets:
        raise TargetsNotHeld('a write projects only under the write targets of its own transaction')
    if str(tx.execute(XACT_SQL, ()).fetchone()['xact']) != targets.xact:
        raise TargetsNotHeld('the write targets were read in another transaction')
    tx.execute(HEAD_SHARE_SQL, (targets.deployment_id,)).fetchone()        # re-lock in the current (sub)transaction
    now = WriteTargets(targets.deployment_id, _read_targets(tx, targets.deployment_id), targets.xact)
    held = now.get(getattr(generation, 'id', None))
    if held is None or generation.deployment_id != targets.deployment_id or \
            (held.embedding_fingerprint, held.dimensions, held.metric, held.provider_config_id) != \
            (generation.embedding_fingerprint, generation.dimensions, generation.metric, generation.provider_config_id):
        raise NotAWriteTarget('the generation is not a write target of this transaction')
    return held


# ---- the projection step: shared by the pipeline hook and the catch-up -------------------------------------------------

@dataclass(frozen=True)
class WorkItem:
    """One chunk to project under one generation, with its text (None when the content cannot be given)."""
    chunk: ChunkRef
    text: str | None


@dataclass(frozen=True)
class BatchResult:
    selected: int = 0          # chunks without a projection that this batch looked at
    unavailable: int = 0       # content the reader could not give; nothing was sent for them
    reused: int = 0            # projected from an existing artifact: no provider call (F11)
    embedded: int = 0          # projected from a vector the provider returned
    provider_inputs: int = 0   # distinct inputs sent to the provider
    already: int = 0           # projected by someone else between plan and write
    created_blobs: tuple = ()  # digests of vector blob files this batch wrote (discarded if its transaction fails)


def _offsets(value: object) -> tuple[int, int]:
    if isinstance(value, str):
        value = json.loads(value)
    return int(value['start']), int(value['end'])


def _chunk(deployment_id: str, generation_id: str, row: dict) -> ChunkRef:
    start, end = _offsets(row['offsets'])
    return ChunkRef(deployment_id, str(row['revision_id']), generation_id, int(row['ordinal']), str(row['content_hash']),
                    str(row['context_hash']), start, end, False)


def project(tx: FreshPrimaryTransaction, generation: GenerationRef, items: Sequence[WorkItem], vectors: dict,
            blobs, *, targets: WriteTargets | None = None) -> BatchResult:
    """Write the projections of `items` under `generation`; `vectors` maps input_hash to the provider's vector.

    `targets` is required: the WriteTargets this transaction read (write_targets) before its first write. A token from
    another transaction is refused (TargetsNotHeld), and so is a generation it does not name (NotAWriteTarget), before
    anything is written: the head lock is enforced here, not only documented (the N3a review's probe P1).

    The caller embeds first (outside any transaction) and passes the vectors. For each item with content: an artifact that
    already exists is projected from its stored RBV1 vector (no provider vector needed); otherwise the given vector's blob
    is stored, committed, recorded as the artifact and projected. A chunk already projected is left alone. Every write is
    the conditional insert of its adapter, so a repeat of a committed batch writes nothing."""
    generation = held_target(tx, targets, generation)
    dimensions = generation.dimensions
    seen = set()
    created = []
    try:
        return _project(tx, generation, items, vectors, blobs, dimensions, seen, created)
    except BaseException as error:
        if created:
            error.relaybrain_created_blobs = tuple(created)
        raise


def _project(tx, generation, items, vectors, blobs, dimensions, seen, created):
    reused = embedded = already = unavailable = 0
    for item in items:
        chunk = item.chunk
        if item.text is None:
            unavailable += 1
            continue
        if tx.execute(PROJECTED_SQL, (generation.deployment_id, generation.id, chunk.revision_id, chunk.ordinal)).fetchone():
            already += 1
            continue
        artifact = vector_artifacts.reuse_candidate(tx, generation.deployment_id, generation.embedding_fingerprint,
                                                    chunk.content_hash, dimensions)
        if artifact is not None:
            vector = decode_vector(blobs.get(artifact.vector_blob_hash), dimensions)
            if vector_checksum(list(vector)) != artifact.vector_blob_hash:
                raise BlobIntegrity('stored vector differs from its artifact')
            reused += 1
        else:
            vector = vectors.get(chunk.content_hash)
            if vector is None:
                raise ReembeddingError('no vector for an input that has no artifact')
            digest = vector_checksum(list(vector))
            if digest not in seen:
                payload = vector_bytes(list(vector))
                # the erasure path's per-digest lock, held to the COMMIT: the scrub and the erasure executor wait for it
                tx.execute(BLOB_LOCK_SQL, (cas_lock_key(digest),)).fetchone()
                if blobs.put(digest, payload):
                    created.append(digest)
                cas.ensure_object(tx, digest, len(payload), BLOB_MEDIA_TYPE)
                seen.add(digest)
            vector_artifacts.record(tx, generation.deployment_id, generation.embedding_fingerprint, chunk.content_hash,
                                    list(vector), dimensions)
            embedded += 1
        projections.stage(tx, generation.deployment_id, generation.id, chunk.revision_id, chunk.ordinal, list(vector))
    return BatchResult(len(items), unavailable, reused, embedded, 0, already, tuple(created))


PROJECTED_SQL = ("SELECT 1 AS present FROM rb_model.projections WHERE deployment_id=%s AND generation_id=%s"
                 " AND revision_id=%s AND ordinal=%s")

# The current revisions of a deployment: the revision a head points at (the verifier's definition, 0015 R9).
CURRENT = ("rb_content.revisions r JOIN rb_publication.heads h ON h.deployment_id=r.deployment_id AND h.ref=r.ref"
           " AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256")

GENERATION_SQL = ("SELECT id, parser_spec, chunker_spec, provider_config_id, embedding_fingerprint, dimensions, metric, status"
                  " FROM rb_model.processing_generations WHERE deployment_id=%s AND id=%s")
HEAD_SQL = "SELECT generation_id, publication_epoch FROM rb_model.generation_heads WHERE deployment_id=%s"

# Chunks of current revisions in the target without a projection, after the in-run cursor, in primary-key order.
PLAN_SQL = ("SELECT k.revision_id, k.ordinal, k.content_hash, k.context_hash, k.offsets FROM rb_model.chunks k"
            " JOIN " + CURRENT + " ON r.deployment_id=k.deployment_id AND r.id=k.revision_id"
            " WHERE k.deployment_id=%(d)s AND k.generation_id=%(t)s"
            " AND (k.revision_id, k.ordinal) > (%(rev)s::uuid, %(ord)s::integer)"
            " AND NOT EXISTS (SELECT 1 FROM rb_model.projections p WHERE p.deployment_id=k.deployment_id"
            " AND p.generation_id=k.generation_id AND p.revision_id=k.revision_id AND p.ordinal=k.ordinal)"
            " ORDER BY k.revision_id, k.ordinal LIMIT %(n)s")

# Copy the chunk rows of up to N current revisions that the source generation holds and the target does not.
SEED_SQL = ("WITH pick AS (SELECT DISTINCT r.id FROM rb_model.chunks s JOIN " + CURRENT +
            " ON r.deployment_id=s.deployment_id AND r.id=s.revision_id"
            " WHERE s.deployment_id=%(d)s AND s.generation_id=%(s)s"
            " AND NOT EXISTS (SELECT 1 FROM rb_model.chunks t WHERE t.deployment_id=s.deployment_id AND t.generation_id=%(t)s"
            " AND t.revision_id=s.revision_id) ORDER BY r.id LIMIT %(n)s)"
            " INSERT INTO rb_model.chunks(deployment_id,revision_id,generation_id,ordinal,content_hash,offsets,context_hash)"
            " SELECT s.deployment_id, s.revision_id, %(t)s::uuid, s.ordinal, s.content_hash, s.offsets, s.context_hash"
            " FROM rb_model.chunks s JOIN pick ON pick.id=s.revision_id WHERE s.deployment_id=%(d)s AND s.generation_id=%(s)s"
            " ON CONFLICT (deployment_id, revision_id, generation_id, ordinal) DO NOTHING RETURNING revision_id")

# What the flip and progress count, all from the tables.
COVERAGE_SQL = (
    "WITH cur AS (SELECT r.id FROM " + CURRENT + " WHERE r.deployment_id=%(d)s)"
    " SELECT"
    " (SELECT count(*) FROM rb_model.chunks k JOIN cur ON cur.id=k.revision_id WHERE k.deployment_id=%(d)s"
    "   AND k.generation_id=%(t)s) AS chunks,"
    " (SELECT count(*) FROM rb_model.chunks k JOIN cur ON cur.id=k.revision_id WHERE k.deployment_id=%(d)s"
    "   AND k.generation_id=%(t)s AND NOT EXISTS (SELECT 1 FROM rb_model.projections p WHERE p.deployment_id=k.deployment_id"
    "   AND p.generation_id=k.generation_id AND p.revision_id=k.revision_id AND p.ordinal=k.ordinal)) AS unprojected,"
    " (SELECT count(*) FROM cur WHERE EXISTS (SELECT 1 FROM rb_model.projections p WHERE p.deployment_id=%(d)s"
    "   AND p.generation_id=%(s)s AND p.revision_id=cur.id)"
    "   AND NOT EXISTS (SELECT 1 FROM rb_model.chunks t WHERE t.deployment_id=%(d)s AND t.generation_id=%(t)s"
    "   AND t.revision_id=cur.id)) AS unseeded")
INDEX_SQL = "SELECT to_regclass(%s) IS NOT NULL AS present"


@dataclass(frozen=True)
class Progress:
    """Counted from the tables at the moment of the call (current revisions only)."""
    chunks: int         # chunk rows of current revisions the target holds
    unprojected: int    # of those, without a projection
    unseeded: int       # current revisions the active generation projects that the target has no chunk of
    complete: bool


def progress(tx: FreshPrimaryTransaction, deployment_id: str, target: str, source: str | None) -> Progress:
    deployment_id, target = _uuid(deployment_id, 'deployment_id'), _uuid(target, 'generation_id')
    source = target if source is None else _uuid(source, 'source generation')   # no source: nothing to be unseeded
    row = tx.execute(COVERAGE_SQL, {'d': deployment_id, 't': target, 's': source}).fetchone()
    chunks, unprojected, unseeded = int(row['chunks']), int(row['unprojected']), int(row['unseeded'])
    if source == target:
        unseeded = 0
    return Progress(chunks, unprojected, unseeded, unprojected == 0 and unseeded == 0)


# ---- the runner ---------------------------------------------------------------------------------------------------------

def lock_key(deployment_id: str, generation_id: str) -> int:
    """The session advisory lock key of one generation's catch-up (a signed 64-bit integer from a digest)."""
    digest = hashlib.sha256('/'.join((LOCK_NAMESPACE, _uuid(deployment_id, 'deployment_id'),
                                      _uuid(generation_id, 'generation_id'))).encode('utf-8')).digest()
    return int.from_bytes(digest[:8], 'big', signed=True)


class Reembedding:
    """The catch-up and the flip of one target generation, on one caller-owned psycopg connection (autocommit off).

    `reader.read(deployment_id, chunk)` returns the text to embed or None; `blobs` has put/get (DirectoryBlobs);
    `templates` and `resolve_secret` are the embedder's. The connection is the ingest worker's (relaybrain_ingest)."""

    def __init__(self, connection, deployment_id: str, generation_id: str, *, templates: InputTemplates,
                 resolve_secret: Callable[[str], str], reader, blobs, cas_writer, context=None, batch_size: int = 64,
                 sleep=None, rng=None):
        require_cas_blobs(blobs, cas_writer)  # the same CAS root as the pipeline's: where erasure and the scrub act
        if type(batch_size) is not int or not 1 <= batch_size <= BATCH_MAX:
            raise ValueError('batch_size shape')
        self.connection = connection
        self.deployment_id = _uuid(deployment_id, 'deployment_id')
        self.generation_id = _uuid(generation_id, 'generation_id')
        self.templates = templates
        self.resolve_secret = resolve_secret
        self.reader = reader
        self.blobs = blobs
        self.context = context
        self.batch_size = batch_size
        self._embedder_options = {k: v for k, v in (('sleep', sleep), ('rng', rng)) if v is not None}
        self._locked = False

    # ---- plumbing ----

    def _tx(self, body, timeout_ms: int | None = None):
        """One transaction with the worker's SETUP (read committed, short timeouts); the body gets a FreshPrimaryTransaction."""
        with self.connection.transaction():
            cursor = self.connection.cursor()
            for statement in SETUP:
                cursor.execute(statement)
            if timeout_ms is not None:
                cursor.execute('SET LOCAL statement_timeout=%d' % timeout_ms)
            return body(_Transaction(cursor))

    def _generation(self, tx) -> dict:
        row = tx.execute(GENERATION_SQL, (self.deployment_id, self.generation_id)).fetchone()
        if row is None:
            raise LookupError('generation not found')
        return dict(row)

    def _source(self, tx) -> str | None:
        row = tx.execute(HEAD_SQL, (self.deployment_id,)).fetchone()
        if row is None:
            return None
        head = str(row['generation_id'])
        return None if head == self.generation_id else head

    # ---- lock ----

    def acquire(self) -> None:
        """Take this generation's catch-up lock for the life of the connection; a second holder gets CatchUpBusy."""
        key = lock_key(self.deployment_id, self.generation_id)
        row = self._tx(lambda tx: tx.execute('SELECT pg_try_advisory_lock(%s) AS locked', (key,)).fetchone())
        if row['locked'] is not True:
            raise CatchUpBusy('another catch-up holds this generation')
        self._locked = True

    def release(self) -> None:
        if self._locked:
            key = lock_key(self.deployment_id, self.generation_id)
            self._tx(lambda tx: tx.execute('SELECT pg_advisory_unlock(%s) AS released', (key,)).fetchone())
            self._locked = False

    # ---- steps ----

    def prepare_index(self, timeout_ms: int = 600000) -> str:
        """Create the generation's partial HNSW index, once, in its own transaction with a timeout sized for the build."""
        return self._tx(lambda tx: projections.ensure_index(tx, self.deployment_id, self.generation_id), timeout_ms)

    def seed_chunks(self) -> int:
        """Copy the active generation's chunk rows of current revisions into the target, one transaction per bounded step.

        Only when the chunking is the same (RechunkRequired otherwise). A revision is copied whole in one statement, a step
        commits before the next, and the revisions still to copy are those the target holds no chunk of, so a crash loses at
        most the step in flight. Returns the number of revisions copied by this call."""
        def check(tx):
            target = self._generation(tx)
            if target['status'] not in STAGES_OPEN:
                raise GenerationNotOpen(target['status'])
            source = self._source(tx)
            if source is None:
                return None
            origin = tx.execute(GENERATION_SQL, (self.deployment_id, source)).fetchone()
            if (origin['parser_spec'], origin['chunker_spec']) != (target['parser_spec'], target['chunker_spec']):
                raise RechunkRequired('parser or chunker differs from the active generation')
            return source

        def step(tx, source):
            rows = tx.execute(SEED_SQL, {'d': self.deployment_id, 's': source, 't': self.generation_id, 'n': SEED_REVISIONS_MAX})
            got = set()
            while True:
                row = rows.fetchone()
                if row is None:
                    return len(got)
                got.add(str(row['revision_id']))
        source = self._tx(check)
        copied = 0
        while source is not None:
            copied_now = self._tx(lambda tx: step(tx, source), 30000)
            if not copied_now:
                break
            copied += copied_now
        return copied

    def batch(self, after: tuple[str, int] = ('00000000-0000-0000-0000-000000000000', -1)) -> tuple[BatchResult, tuple | None]:
        """One batch: plan (transaction), embed (none open), write (transaction). Returns the result and the next cursor.

        The cursor only moves past chunks this run looked at, so a chunk whose content was unavailable is not asked for
        again within the run; a resumed run starts from the beginning and the anti-join skips what is projected."""
        def plan(tx):
            target = self._generation(tx)
            if target['status'] not in STAGES_OPEN:
                raise GenerationNotOpen(target['status'])
            embedder = Embedder.for_registered(tx, self.deployment_id, target['provider_config_id'], templates=self.templates,
                                               resolve_secret=self.resolve_secret, context=self.context,
                                               **self._embedder_options)
            if embedder.fingerprint != target['embedding_fingerprint'] or embedder.dimensions != int(target['dimensions']):
                raise GenerationNotOpen('the registered provider is not the generation\'s')
            rows = tx.execute(PLAN_SQL, {'d': self.deployment_id, 't': self.generation_id, 'rev': after[0], 'ord': after[1],
                                         'n': self.batch_size})
            chunks = []
            while True:
                row = rows.fetchone()
                if row is None:
                    break
                chunks.append(_chunk(self.deployment_id, self.generation_id, dict(row)))
            generation = GenerationRef(self.deployment_id, self.generation_id, str(target['provider_config_id']),
                                       str(target['embedding_fingerprint']), int(target['dimensions']), str(target['metric']),
                                       str(target['status']), False)
            return embedder, generation, chunks
        embedder, generation, chunks = self._tx(plan)
        if not chunks:
            return BatchResult(), None
        items = [WorkItem(chunk, self._text(chunk)) for chunk in chunks]
        known = self._tx(lambda tx: {item.chunk.content_hash for item in items if item.text is not None and
                                     vector_artifacts.reuse_candidate(tx, self.deployment_id, generation.embedding_fingerprint,
                                                                      item.chunk.content_hash, generation.dimensions)})
        wanted = {}
        for item in items:
            if item.text is not None and item.chunk.content_hash not in known:
                wanted.setdefault(item.chunk.content_hash, item.text)
        vectors = {}
        if wanted:
            hashes = list(wanted)
            for content_hash, vector in zip(hashes, embedder.embed_documents([wanted[h] for h in hashes])):
                vectors[content_hash] = vector
        try:
            result = self._tx(lambda tx: project(tx, generation, items, vectors, self.blobs,
                                                 targets=write_targets(tx, self.deployment_id)))
        except BaseException as error:
            for digest in getattr(error, 'relaybrain_created_blobs', ()):
                try:
                    self._tx(lambda tx: self.blobs.discard(tx, digest))
                except Exception:
                    pass          # left to the CAS scrub when the blobs live in the CAS root
            raise
        last = chunks[-1]
        return (BatchResult(result.selected, result.unavailable, result.reused, result.embedded, len(wanted), result.already),
                (last.revision_id, last.ordinal))

    def _text(self, chunk: ChunkRef):
        text = self.reader.read(self.deployment_id, chunk)
        if text is not None and (type(text) is not str or not text.strip()):
            return None       # empty content has nothing to embed; it is counted as unavailable, never sent
        return text

    def run(self, max_batches: int | None = None) -> Progress:
        """Seed the chunks, then project batch after batch until nothing is left (or max_batches); returns the progress.

        Takes the generation's catch-up lock first and releases it at the end; a crash releases it with the connection."""
        self.acquire()
        try:
            self.seed_chunks()
            after, done = ('00000000-0000-0000-0000-000000000000', -1), 0
            while max_batches is None or done < max_batches:
                result, after_next = self.batch(after)
                if after_next is None:
                    break
                after, done = after_next, done + 1
            return self.progress()
        finally:
            self.release()

    def progress(self) -> Progress:
        def body(tx):
            return progress(tx, self.deployment_id, self.generation_id, self._source(tx))
        return self._tx(body, 30000)

    # ---- the flip and the rollback ----

    def flip(self, expected_epoch: int) -> GenerationHead:
        """The alias flip: coverage, index, status edges and the pointer move, in one transaction under the pointer's lock.

        The pointer row is locked FOR UPDATE before anything is read: an open write transaction holds it FOR SHARE
        (write_targets), so the flip waits for that write (or is refused LockNotAvailable after the worker's lock_timeout,
        pointer unchanged) and its coverage check, a later statement, sees what the write committed."""
        def body(tx):
            row = tx.execute(HEAD_SQL + ' FOR UPDATE', (self.deployment_id,)).fetchone()
            target = self._generation(tx)
            if target['status'] not in FLIPPABLE:
                raise GenerationNotOpen(target['status'])
            source = None if row is None else str(row['generation_id'])
            if source == self.generation_id:
                raise GenerationNotOpen('the generation is already the head')
            state = progress(tx, self.deployment_id, self.generation_id, source)
            if not state.complete:
                raise CoverageIncomplete('the target does not cover the active generation', state.unprojected, state.unseeded)
            name = 'rb_model.' + projections.index_name(self.deployment_id, self.generation_id)
            if tx.execute(INDEX_SQL, (name,)).fetchone()['present'] is not True:
                raise IndexMissing(name)
            if target['status'] == 'building':
                generations.advance(tx, self.deployment_id, self.generation_id, 'building', 'validating')
                target['status'] = 'validating'
            if target['status'] == 'validating':
                generations.advance(tx, self.deployment_id, self.generation_id, 'validating', 'ready')
            # (a generation that is already 'ready' only needs the pointer)
            return generations.activate(tx, self.deployment_id, self.generation_id, expected_epoch)
        return self._tx(body, 30000)

    def rollback(self, target_generation: str, expected_epoch: int, retention_window: float) -> GenerationHead:
        """Roll the pointer back to a retired generation through the verifier of 0015, in one transaction.

        The claim is the highest publication version of the deployment's heads at this moment; the database verifies it
        together with the tombstones and ACLs and refuses (RollbackRefused / the verifier's error) unless all hold."""
        target_generation = _uuid(target_generation, 'generation_id')

        def body(tx):
            claim = int(tx.execute('SELECT coalesce(max(publication_version),0) AS v FROM rb_publication.heads'
                                   ' WHERE deployment_id=%s', (self.deployment_id,)).fetchone()['v'])
            prepared = generations.prepare_rollback(tx, self.deployment_id, target_generation, expected_epoch, claim,
                                                    retention_window)
            return generations.activate_rollback(tx, self.deployment_id, prepared.id, expected_epoch)
        return self._tx(body, 30000)
