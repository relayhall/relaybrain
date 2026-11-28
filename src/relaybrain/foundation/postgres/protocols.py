"""Caller-owned transaction boundary; this module performs no authentication."""
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Mapping, Protocol, Sequence

class AuthorityDenied(Exception):
    """Unaudited refusal; caller must not label it an audited Guardian decision."""

class AuthorityUnavailable(Exception):
    """Storage/readiness/context failure; no usable scope is returned."""

@dataclass(frozen=True)
class VerifiedClaims:
    """Already authenticated assertion fields; construction does not verify a token."""
    issuer: str
    audience: str
    subject: str
    groups: tuple[str, ...]

@dataclass(frozen=True)
class Deployment:
    id: str
    issuer: str
    audience: str

@dataclass(frozen=True)
class PrefilterScope:
    deployment_id: str
    principal_id: str
    compartment_ids: tuple[str, ...]
    mapping_epoch: int
    binding_version: int
    acl_epoch: int
    generation: int
    checked_at: datetime
    operation: Literal["read", "write"]
    phase: Literal["prefilter"] = "prefilter"
    owned_compartment_ids: tuple[str, ...] = ()

    def __iter__(self):
        return iter(self.compartment_ids)

    def __len__(self):
        return len(self.compartment_ids)

    def __bool__(self):
        return True

    def __contains__(self, cid):
        return cid in self.compartment_ids

    @property
    def owned(self):
        return frozenset(self.owned_compartment_ids)

class Cursor(Protocol):
    def fetchone(self) -> Mapping[str, object] | None: ...

class FreshPrimaryTransaction(Protocol):
    """Trusted caller opens a new READ COMMITTED transaction per call.

    Markers are adapter preconditions, not proof supplied by an untrusted client.
    Concrete driver bridge must establish them from actual transaction state.
    execute returns named columns. Caller owns commit/rollback/close and deadlines.
    No held snapshot, replica fallback, autoconnect, or final release is provided.
    """
    fresh: bool
    isolation_level: str
    def execute(self, sql: str, params: Sequence[object]) -> Cursor: ...

# --- S1 content storage and job coordination (card 635af901 [2]); additive, caller-owned transaction ---

class ContentConflict(Exception):
    """Same digest already committed with different byte_length/media_type; nothing was overwritten."""

class DigestMismatch(Exception):
    """Payload sha256 differs from the claimed digest; the content is refused, never released."""

class LeaseLost(Exception):
    """A fenced write matched zero rows; the caller no longer holds the lease and must stop."""

@dataclass(frozen=True)
class ObjectRef:
    """Reference to a content commitment; carries no payload (contract :17, F:106)."""
    digest: str
    byte_length: int
    media_type: str | None
    created: bool

@dataclass(frozen=True)
class JobLease:
    """A claim outcome; epoch and owner are the fence tokens for every later stage write (F:61)."""
    job_id: str
    outbox_id: str
    effect_kind: str
    owner: str
    epoch: int
    attempts: int
    max_attempts: int

# --- S1 provider configuration registry and egress decision (card 635af901 [3]); additive, caller-owned transaction ---

class ProviderConfigConflict(Exception):
    """Same (deployment_id, config_digest) already persisted with different stored columns; nothing was overwritten."""

class EgressRefused(Exception):
    """The configuration's egress policy or activation does not permit the intent; no destination was contacted."""

class ProviderFailure(Exception):
    """A provider error re-raised with the failing configuration's fingerprint (F:54).

    It offers no other provider, endpoint or model: the caller sees the same fingerprint it approved.
    """
    def __init__(self, fingerprint: str, reason_code: str):
        super().__init__(reason_code)
        self.fingerprint = fingerprint
        self.reason_code = reason_code

@dataclass(frozen=True)
class ProviderConfigRef:
    """Reference to a persisted configuration; secret_ref is the reference string, never a value (F:75)."""
    deployment_id: str
    config_digest: str
    fingerprint: str
    secret_ref: str
    egress_policy: str
    activation: str
    created: bool

@dataclass(frozen=True)
class EgressDecision:
    """Outcome of one egress decision for exactly one configuration and one intent (contract :19)."""
    allowed: bool
    destination: str
    billable: bool
    reason_code: str

@dataclass(frozen=True)
class ProbeDisclosure:
    """What an owner must see before a probe: destination and billability (F:75). Constructing it performs no call."""
    destination: str
    billable: bool
    requires_owner_action: bool = True

# --- S1 model generations, vector-artifact reuse and one-way rollback (card 635af901 [4]); additive, caller-owned transaction ---

class GenerationConflict(Exception):
    """An expected-state conditional write matched zero rows, or the same (deployment_id, id) is persisted with different columns; nothing was overwritten."""

class GenerationStatusRefused(Exception):
    """The requested status edge is outside the 0011 allowlist or is pointer-bound; no statement was emitted."""

class RollbackRefused(Exception):
    """The rollback target is not a retired, in-window, compatible generation or the epoch is stale; the pointer was not changed (F:77, F:135)."""

class ReconciliationUnverified(Exception):
    """F:77's tombstone/ACL reconciliation is not verified for this preparation; activation is refused and the pointer is unchanged (contract :57)."""

class VectorArtifactConflict(Exception):
    """The same reuse key is already persisted with a different checksum or dimensions; nothing was overwritten (F:112)."""

class IncompatibleGeneration(Exception):
    """A caller's fingerprint, dimensions or metric disagree with the persisted configuration or the vector; refused before any write (drill F11)."""

@dataclass(frozen=True)
class GenerationRef:
    """Reference to a persisted generation (F:35); embedding_fingerprint is the persisted configuration's, not the caller's."""
    deployment_id: str
    id: str
    provider_config_id: str
    embedding_fingerprint: str
    dimensions: int
    metric: str
    status: str
    created: bool

@dataclass(frozen=True)
class GenerationHead:
    """The one active query generation of a deployment and the epoch that guards its replacement (F:43)."""
    deployment_id: str
    generation_id: str
    publication_epoch: int

@dataclass(frozen=True)
class RollbackPreparation:
    """A recorded rollback intent; reconciled is the persisted verification flag and is False at migration 0011 (F:77, contract :57)."""
    deployment_id: str
    id: str
    generation_id: str
    from_generation_id: str
    expected_epoch: int
    reconciled_through_publication_version: int
    reconciled: bool

@dataclass(frozen=True)
class VectorArtifactRef:
    """Reference to a committed vector artifact; vector_blob_hash is the RBV1 checksum in rb_content.objects (F:37, F:112)."""
    deployment_id: str
    embedding_fingerprint: str
    input_hash: str
    vector_blob_hash: str
    dimensions: int
    created: bool

# --- S1 revision identity and immutable chunk rows (card 635af901 [0], reduced); additive, caller-owned transaction ---

class RevisionConflict(Exception):
    """The same (deployment_id, id) is already persisted with different columns; nothing was overwritten."""

class ChunkConflict(Exception):
    """Staging refused: the generation is not building/validating, or a chunk row already exists with different columns; nothing was overwritten (F:36, F:77)."""

class OffsetsRefused(Exception):
    """The chunk offsets or ordinals do not describe the persisted original (F:36 "offsets validated against original"); nothing was written."""

class RevisionUnknown(Exception):
    """No revision row exists for (deployment_id, revision_id); nothing was written."""

@dataclass(frozen=True)
class RevisionRef:
    """Reference to a persisted revision; byte_length is the CAS object's, joined on read, and None when not read."""
    deployment_id: str
    id: str
    ref: str
    publication_version: int
    content_sha256: str
    byte_length: int | None
    created: bool

@dataclass(frozen=True)
class ChunkRef:
    """Reference to an immutable chunk row (F:36); content_hash is the reuse input_hash of F:77."""
    deployment_id: str
    revision_id: str
    generation_id: str
    ordinal: int
    content_hash: str
    context_hash: str
    start: int
    end: int
    created: bool

# --- default store N2: vector projections of a generation (design section 5 [C1], F:38); caller-owned transaction ---

class ProjectionConflict(Exception):
    """The projection, its artifact or its index disagrees with what is persisted; nothing was overwritten."""

class ProjectionUnavailable(Exception):
    """The vector prerequisite (pgvector >= 0.8.0 in schema public) is missing; nothing was written."""

@dataclass(frozen=True)
class ProjectionRef:
    """Reference to an immutable projection row: one chunk's vector under one generation."""
    deployment_id: str
    generation_id: str
    revision_id: str
    ordinal: int
    embedding_fingerprint: str
    input_hash: str
    dimensions: int
    created: bool
