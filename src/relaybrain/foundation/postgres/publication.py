"""The S2 publication path of the ingest pipeline (default store N5; design section 8.3, section 13 row N5).

Stages (8.3): parse -> chunk -> keyword index -> embed -> publish. `publish` is the one write transaction of a document:
head, revision, CAS bytes and commitment, the chunk keyword rows (0018, F:39) and, for every write target generation, the
chunk rows and projections; `tombstone` is the versioned tombstone of a reference (R-i: deletion is a tombstone, never a
caller verb). Both run inside a caller-supplied FreshPrimaryTransaction (D2); `Pipeline` (below) owns the connection.

Order of the write transaction, every lock taken in the same order everywhere:
1. the job's fence, when the write runs for a claimed job (jobs.commit_stage: a worker whose lease was lost or taken over
   writes nothing, LeaseLost);
2. the generation pointer FOR SHARE and the write targets of THIS transaction (reembedding.write_targets): the head lock
   is enforced, not documented. The vectors the plan computed earlier (with no transaction open, so a slow provider never
   holds a lock) are checked against these targets: a current target without a vector for a chunk that has no reusable
   artifact refuses the write (TargetsChanged, nothing written) and the caller plans again;
3. the reference's head row FOR UPDATE (a first publication inserts it; a concurrent first publication waits and then
   compares); an erased reference is refused (ErasedReference) and an identical head is a no-op ('unchanged'): a
   replay or a duplicate job writes nothing;
4. the CAS file and its commitment under the erasure path's per-digest lock (blobstore.CasWriter);
5. head, revision, keyword rows, chunk rows and projections, each a conditional insert of its adapter.

Authority: the Compartment comes from the source's mapping by stable_id and must be an active project Compartment of the
deployment (Withheld otherwise: nothing written); the writer is relaybrain_ingest with exactly the rights of
deployment/target-roles/provision-ingest.sql. A target generation whose parser or chunker is not the pipeline's is
refused (ChunkerMismatch): its chunk rows would not describe what this chunker cut.
"""
import hashlib
import json
import uuid
from collections.abc import Callable
from pathlib import Path
from dataclasses import dataclass, field

from .. import chunker as chunker_module
from .. import parser as parser_module
from . import chunks as chunk_rows
from . import jobs, reembedding, revisions, vector_artifacts
from .protocols import ChunkRef
from .revisions import REF_PATTERN, REF_MAX
from .transaction_bridge import SETUP, _Transaction

KINDS = ('code', 'docs', 'data')
TITLE_MAX = 1024
CATEGORY_MAX = 128
REVISION_NAMESPACE = 'relaybrain/revision/1'
REPLAN_MAX = 3


class PublicationRefused(Exception):
    """Nothing was written; `reason` names why."""
    reason = 'refused'


class Withheld(PublicationRefused):
    """The document maps to no active project Compartment of the deployment."""
    reason = 'compartment'


class ErasedReference(PublicationRefused):
    """The reference was erased (its tombstone's title is redacted): an erasure is never undone by a later ingest."""
    reason = 'erased'


class ChunkerMismatch(PublicationRefused):
    """A write target generation records another parser or chunker than the pipeline's."""
    reason = 'chunker'


class TargetsChanged(reembedding.ReembeddingError):
    """A write target of this transaction lacks a vector the plan did not compute (a generation was created or flipped
    since the plan): nothing was written; plan again."""


@dataclass(frozen=True)
class Document:
    """One document of a source: `compartment` is the stable_id of its project Compartment."""
    ref: str
    compartment: str
    title: str
    category: str
    media_type: str
    data: bytes
    kind: str = 'docs'


@dataclass(frozen=True)
class Tombstone:
    """The source no longer shares the reference (archived, deleted, absent, withdrawn)."""
    ref: str
    reason: str


@dataclass(frozen=True)
class Outcome:
    ref: str
    action: str                        # published | unchanged | tombstoned | absent
    publication_version: int | None = None
    revision_id: str | None = None
    chunks: int = 0
    projected: dict = field(default_factory=dict)
    created_file: str | None = None      # the digest of a CAS file this call wrote (for a discard after a rollback)
    created_blobs: tuple = ()            # the digests of vector blob files this call wrote (likewise)


def _uuid(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(what + ' shape')
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ValueError(what + ' shape') from None


def check_document(document: object) -> Document:
    if type(document) is not Document:
        raise ValueError('a Document is required')
    if not isinstance(document.ref, str) or not 1 <= len(document.ref) <= REF_MAX or REF_PATTERN.fullmatch(document.ref) is None:
        raise ValueError('ref shape')
    if not isinstance(document.compartment, str) or not 1 <= len(document.compartment) <= 256:
        raise ValueError('compartment shape')
    # never empty: an empty title on a tombstone is the erasure path's redaction (ErasedReference relies on it)
    if not isinstance(document.title, str) or not 1 <= len(document.title) <= TITLE_MAX:
        raise ValueError('title shape')
    if not isinstance(document.category, str) or not 1 <= len(document.category) <= CATEGORY_MAX:
        raise ValueError('category shape')
    if document.kind not in KINDS:
        raise ValueError('kind shape')
    return document


def cut(document: Document) -> tuple:
    """Parse and chunk (pure): (Parsed, chunks). ParseRefused names a payload the pipeline does not index."""
    parsed = parser_module.parse(document.media_type, document.data)
    return parsed, chunker_module.chunk(parsed)


def revision_id(deployment_id: str, ref: str, version: int, content_sha256: str) -> str:
    """The revision's id, derived from its natural key: a replay of the same publication names the same revision."""
    digest = hashlib.sha256('\x00'.join((REVISION_NAMESPACE, deployment_id, ref, str(version), content_sha256)).encode('utf-8'))
    return str(uuid.UUID(hex=digest.hexdigest()[:32]))


# ---- statements ---------------------------------------------------------------------------------------------------------

# The writer reads no authority table: 0018's definer function answers the active project Compartment or NULL.
COMPARTMENT_SQL = "SELECT rb_publication.ingest_compartment(%s,%s) AS id"
HEAD_COLUMNS = "compartment_id, content_sha256, byte_length, title, kind, category, publication_version, tombstoned"
HEAD_SQL = "SELECT " + HEAD_COLUMNS + " FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s FOR UPDATE"
INSERT_HEAD_SQL = (
    "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,"
    "publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,1,false)"
    " ON CONFLICT (deployment_id, ref) DO NOTHING RETURNING publication_version")
UPDATE_HEAD_SQL = (
    "UPDATE rb_publication.heads SET compartment_id=%s, content_sha256=%s, byte_length=%s, title=%s, kind=%s, category=%s,"
    " publication_version=publication_version+1, tombstoned=%s WHERE deployment_id=%s AND ref=%s RETURNING publication_version")
LEXICAL_SQL = (
    "INSERT INTO rb_lexical.lexical_chunks(deployment_id,revision_id,ordinal,chunker_spec,content_hash,offsets,search_config,"
    "projection_version,lexemes) VALUES(%s,%s,%s,%s,%s,%s::jsonb,'simple',1,to_tsvector('simple'::regconfig,%s))"
    " ON CONFLICT (deployment_id, revision_id, ordinal) DO NOTHING")
SPECS_SQL = "SELECT parser_spec, chunker_spec FROM rb_model.processing_generations WHERE deployment_id=%s AND id=%s"


def _compartment(tx, deployment_id: str, stable_id: str) -> str:
    row = tx.execute(COMPARTMENT_SQL, (deployment_id, stable_id)).fetchone()
    if row is None or row['id'] is None:
        raise Withheld('no active project Compartment for the document')
    return str(row['id'])


def _head(tx, deployment_id: str, ref: str):
    row = tx.execute(HEAD_SQL, (deployment_id, ref)).fetchone()
    return None if row is None else dict(row)


def _missing_vectors(tx, deployment_id: str, targets, pieces, vectors: dict) -> list:
    """(generation, content_hash) of every chunk a target can neither reuse nor take from `vectors` (by fingerprint)."""
    missing = []
    for generation in targets:
        given = vectors.get(generation.embedding_fingerprint, {})
        for piece in pieces:
            if piece.content_hash in given:
                continue
            if vector_artifacts.reuse_candidate(tx, deployment_id, generation.embedding_fingerprint, piece.content_hash,
                                                generation.dimensions) is None:
                missing.append((generation.id, piece.content_hash))
    return missing


def _check_specs(tx, deployment_id: str, targets, parser_spec: str) -> None:
    for generation in targets:
        row = tx.execute(SPECS_SQL, (deployment_id, generation.id)).fetchone()
        if row is None or (str(row['parser_spec']), str(row['chunker_spec'])) != (parser_spec, chunker_module.CHUNKER_SPEC):
            raise ChunkerMismatch('a write target records another parser or chunker')


def publish(tx, deployment_id: str, document: Document, *, vectors: dict, cas_writer, blobs, fence=None) -> Outcome:
    """Publish one document in the caller's transaction (see the module docstring for the order).

    `vectors` maps an embedding fingerprint to {content_hash: vector} (Pipeline.plan computes it). `fence` is
    (job_id, owner, epoch) when the write runs for a claimed job. An exception raised after this call wrote a new CAS file
    carries `relaybrain_created_digest`, so the caller can discard the file once the transaction rolled back."""
    deployment_id = _uuid(deployment_id, 'deployment_id')
    document = check_document(document)
    parsed, pieces = cut(document)
    if fence is not None:
        jobs.commit_stage(tx, *fence)
    targets = reembedding.write_targets(tx, deployment_id)
    compartment_id = _compartment(tx, deployment_id, document.compartment)
    digest = hashlib.sha256(parsed.data).hexdigest()
    head = _head(tx, deployment_id, document.ref)
    inserted = False
    if head is None:
        row = tx.execute(INSERT_HEAD_SQL, (deployment_id, document.ref, compartment_id, digest, len(parsed.data),
                                           document.title, document.kind, document.category)).fetchone()
        if row is not None:
            inserted = True
        else:
            head = _head(tx, deployment_id, document.ref)      # a concurrent first publication committed it
    if head is not None:
        if head['tombstoned'] and head['title'] == '':
            raise ErasedReference(document.ref)
        if not head['tombstoned'] and (str(head['compartment_id']), head['content_sha256'], head['title'], head['kind'],
                                        head['category']) == (compartment_id, digest, document.title, document.kind,
                                                              document.category):
            return Outcome(document.ref, 'unchanged', int(head['publication_version']))
    if pieces:
        _check_specs(tx, deployment_id, targets, parsed.spec)
        missing = _missing_vectors(tx, deployment_id, targets, pieces, vectors)
        if missing:
            raise TargetsChanged('%d chunk(s) of a write target have no vector' % len(missing))
    created = False
    blobs_created = []
    try:
        _, created = cas_writer.put(tx, parsed.data, parsed.media_type)
        if inserted:
            version = 1
        else:
            version = int(tx.execute(UPDATE_HEAD_SQL, (compartment_id, digest, len(parsed.data), document.title, document.kind,
                                                       document.category, False, deployment_id,
                                                       document.ref)).fetchone()['publication_version'])
        revision = revisions.record(tx, deployment_id, document.ref, version, digest,
                                    revision_id(deployment_id, document.ref, version, digest))
        for piece in pieces:
            tx.execute(LEXICAL_SQL, (deployment_id, revision.id, piece.ordinal, chunker_module.CHUNKER_SPEC, piece.content_hash,
                                     json.dumps({'end': piece.end, 'start': piece.start}, sort_keys=True), piece.text))
        projected = {}
        if pieces:
            rows = [piece.row() for piece in pieces]
            for generation in targets:
                staged = chunk_rows.stage(tx, deployment_id, revision.id, generation.id, rows, allow_active=True)
                text = {piece.ordinal: piece.text for piece in pieces}
                items = [reembedding.WorkItem(ref, text[ref.ordinal]) for ref in staged]
                try:
                    result = reembedding.project(tx, generation, items, vectors.get(generation.embedding_fingerprint, {}),
                                                 blobs, targets=targets)
                except BaseException as error:
                    blobs_created.extend(getattr(error, 'relaybrain_created_blobs', ()))
                    raise
                blobs_created.extend(result.created_blobs)
                projected[generation.id] = result.embedded + result.reused + result.already
        return Outcome(document.ref, 'published', version, revision.id, len(pieces), projected, digest if created else None,
                       tuple(blobs_created))
    except BaseException as error:
        if created:
            error.relaybrain_created_digest = digest
        error.relaybrain_created_blobs = tuple(blobs_created)
        raise


def tombstone(tx, deployment_id: str, item: Tombstone, *, fence=None) -> Outcome:
    """The versioned tombstone of a reference: same content and Compartment at the next version, tombstoned, with its
    revision (as revisions.record does for a tombstoned head). Absent or already tombstoned: nothing written."""
    deployment_id = _uuid(deployment_id, 'deployment_id')
    if type(item) is not Tombstone or not isinstance(item.ref, str) or REF_PATTERN.fullmatch(item.ref) is None \
            or len(item.ref) > REF_MAX:
        raise ValueError('a Tombstone is required')
    if fence is not None:
        jobs.commit_stage(tx, *fence)
    reembedding.write_targets(tx, deployment_id)         # the same lock order as publish (pointer, then head)
    head = _head(tx, deployment_id, item.ref)
    if head is None:
        return Outcome(item.ref, 'absent')
    if head['tombstoned']:
        return Outcome(item.ref, 'unchanged', int(head['publication_version']))
    version = int(tx.execute(UPDATE_HEAD_SQL, (head['compartment_id'], head['content_sha256'], head['byte_length'], head['title'],
                                               head['kind'], head['category'], True, deployment_id,
                                               item.ref)).fetchone()['publication_version'])
    revision = revisions.record(tx, deployment_id, item.ref, version, head['content_sha256'],
                                revision_id(deployment_id, item.ref, version, head['content_sha256']))
    return Outcome(item.ref, 'tombstoned', version, revision.id)


# ---- the pipeline: plan (transaction), embed (none open), publish (transaction) ---------------------------------------

class Pipeline:
    """The ingest worker's pipeline on one caller-owned psycopg connection (autocommit off), as relaybrain_ingest.

    `templates`, `resolve_secret`, `context` are the embedder's (foundation/embedder.py); `cas_writer` is a
    blobstore.CasWriter over the CAS root the readers open; `blobs` stores RBV1 vector blobs (reembedding.DirectoryBlobs)."""

    def __init__(self, connection, deployment_id: str, *, cas_writer, blobs, templates, resolve_secret: Callable[[str], str],
                 context=None, embedder_options=None, fault=None):
        # Vector blobs live in the CAS root: the erasure executor removes a plan's digests (originals AND vector blobs)
        # only there, and the CAS scrub covers only there (E558 review 1, V1).
        reembedding.require_cas_blobs(blobs, cas_writer)
        self.connection = connection
        self.deployment_id = _uuid(deployment_id, 'deployment_id')
        self.cas_writer = cas_writer
        self.blobs = blobs
        self.templates = templates
        self.resolve_secret = resolve_secret
        self.context = context
        self.embedder_options = dict(embedder_options or {})
        self.fault = fault                 # test seam: called inside the write transaction after every write

    def _tx(self, body):
        with self.connection.transaction():
            cursor = self.connection.cursor()
            for statement in SETUP:
                cursor.execute(statement)
            return body(_Transaction(cursor))

    def plan(self, document: Document) -> dict:
        """The vectors the write will need, computed with no transaction open while the provider answers.

        One transaction reads the write targets and builds an embedder per distinct fingerprint from the registry (the
        egress decision included); the inputs with no reusable artifact are then embedded outside any transaction."""
        from ..embedder import Embedder
        parsed, pieces = cut(check_document(document))
        if not pieces:
            return {}

        def read(tx):
            targets = reembedding.write_targets(tx, self.deployment_id)
            wanted = {}
            for generation in targets:
                if generation.embedding_fingerprint in wanted:
                    continue
                need = {}
                for piece in pieces:
                    if vector_artifacts.reuse_candidate(tx, self.deployment_id, generation.embedding_fingerprint,
                                                        piece.content_hash, generation.dimensions) is None:
                        need.setdefault(piece.content_hash, piece.text)
                if need:
                    embedder = Embedder.for_registered(tx, self.deployment_id, generation.provider_config_id,
                                                       templates=self.templates, resolve_secret=self.resolve_secret,
                                                       context=self.context, **self.embedder_options)
                    if embedder.fingerprint != generation.embedding_fingerprint or embedder.dimensions != generation.dimensions:
                        raise reembedding.GenerationNotOpen('the registered provider is not the generation\'s')
                    wanted[generation.embedding_fingerprint] = (embedder, need)
            return wanted
        vectors = {}
        for fingerprint, (embedder, need) in self._tx(read).items():
            hashes = list(need)
            vectors[fingerprint] = dict(zip(hashes, embedder.embed_documents([need[h] for h in hashes])))
        return vectors

    def publish(self, item, fence=None) -> Outcome:
        """Publish a Document (plan, embed, write; planned again when the targets changed) or apply a Tombstone."""
        if type(item) is Tombstone:
            return self._tx(lambda tx: tombstone(tx, self.deployment_id, item, fence=fence))
        for attempt in range(REPLAN_MAX):
            vectors = self.plan(item)

            def write(tx):
                outcome = publish(tx, self.deployment_id, item, vectors=vectors, cas_writer=self.cas_writer, blobs=self.blobs,
                                  fence=fence)
                if self.fault is not None:
                    try:
                        self.fault(outcome)
                    except BaseException as error:
                        if outcome.created_file is not None:
                            error.relaybrain_created_digest = outcome.created_file
                        error.relaybrain_created_blobs = outcome.created_blobs
                        raise
                return outcome
            try:
                return self._tx(write)
            except TargetsChanged:
                if attempt == REPLAN_MAX - 1:
                    raise
            except BaseException as error:
                digest = getattr(error, 'relaybrain_created_digest', None)
                for created in ((digest,) if digest is not None else ()) + tuple(getattr(error, 'relaybrain_created_blobs', ())):
                    try:
                        self._tx(lambda tx: self.cas_writer.discard(tx, created))
                    except Exception:
                        pass          # an orphan with no row, for the CAS scrub; the original error is what the caller needs
                raise
        raise AssertionError('unreachable')
