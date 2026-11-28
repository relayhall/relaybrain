"""RB-2 driver contract v1.0 frozen as code. Isolated prototype: nothing here is wired to a live path.

Authority: RB-2 driver/connector contracts v0.3 (RelayHall report `b65b154b`) sections 1 and 2, and D1
(`relaybrain-contract-v0.3.1-final.md`, sha256
11cf00ce776902997b626bdc73c9ad08c03bf1aeb4490e5a333fb653b39227f8) lines 21, 31 and 51.

Three properties this module is built to hold, because each was a finding rather than a preference:

1. A DECLARATION IS NOT EVIDENCE. `capabilities()` is a claim. Admission verifies every claim it can
   against something that can fail: a declared operation must be present and callable, and the
   envelope tier is computed from what the driver ACTUALLY EMITTED through the real query path, never
   from what it said. Enum membership alone never establishes emission support.
2. UNSET IS NOT A ROUTE TO ADMISSION. A field with no producer stays `UNSET` and is reported as unset;
   it is never filled with a plausible value. A driver with unset mandatory fields is admissible only
   as `Tier.PROVISIONAL`, and `admit_for_production` refuses it. The distinction is enforced, not
   labelled.
3. ABSENCE OF A NEGATIVE IS NOT A POSITIVE RESULT. A probe that returns no hits cannot demonstrate that
   hit-level mandatory fields are supplied, so it can never reach `Tier.CONFORMANT`. Reaching
   `CONFORMANT` requires positive evidence: an emitted hit carrying every mandatory field.

Scope limit, stated because it cannot be checked here: this is SPECIFICATION CONFORMANCE, NOT
BEHAVIOURAL ACCEPTANCE. Admitting a driver proves the shape it emits. It does not prove the obligation
in `b65b154b` section 2 that a driver "MUST apply predicate in database before candidate retrieval" —
no protocol admission can check that, and its oracle (`D02`) is a behavioural fixture.

D1's model is untouched by this module: fusion and reranking stay inside the satellite's authorized
group and core grouping is unaffected. Nothing here ranks, fuses, normalizes or deduplicates across
sources.
"""
import enum
from dataclasses import dataclass, field, replace

CONTRACT_VERSION = "1.0"

# The seven declarable operations, in the order b65b154b section 2 lists them. `capabilities` is
# excluded because it is the declaration itself, not a declared operation: eight methods, seven
# declarable.
OPERATIONS = ("query", "ingest", "rebuild", "retract", "apply_acl", "health", "decommission")
ACL_MODES = ("container-mapped", "source-mirrored")

# b65b154b section 2: hits are {urn, rank, score_rationale_code, optional engine_score}. Only
# engine_score is marked optional, so the other three are mandatory.
MANDATORY_HIT_FIELDS = ("urn", "rank", "score_rationale_code")
OPTIONAL_HIT_FIELDS = ("engine_score",)
MANDATORY_ENVELOPE_FIELDS = ("truncated", "checkpoint", "coverage")
# Per-response fields required by section 2 on every operation response.
MANDATORY_RESPONSE_FIELDS = ("contract_version", "driver_instance_id", "elapsed_ms", "status")


class _Unset:
    """The absence of a producer, distinct from None and from any value a driver could mean.

    `__bool__` raises deliberately: `if envelope.checkpoint:` must not silently treat an unsupplied
    field as false. Unset is tested with `is UNSET`, never for truthiness.
    """
    __slots__ = ()

    def __repr__(self):
        return "UNSET"

    def __bool__(self):
        raise TypeError("UNSET has no truth value; compare with 'is UNSET'")


UNSET = _Unset()

DRIVER_VERSION_UNSUPPORTED = "DRIVER_VERSION_UNSUPPORTED"
UNKNOWN_OPERATION = "UNKNOWN_OPERATION"
DECLARED_OPERATION_ABSENT = "DECLARED_OPERATION_ABSENT"
UNKNOWN_ACL_MODE = "UNKNOWN_ACL_MODE"
PROBE_CONTRACT_VIOLATION = "PROBE_CONTRACT_VIOLATION"
NOT_FULLY_CONFORMANT = "NOT_FULLY_CONFORMANT"
QUERY_UNSUPPORTED = "QUERY_UNSUPPORTED"


class DriverRefused(Exception):
    """Fail-closed admission refusal; the driver is not loaded and no query is issued."""

    def __init__(self, code, detail=""):
        self.code, self.detail = code, detail
        super().__init__(code + (": " + detail if detail else ""))


class Tier(enum.Enum):
    """Admission outcome. Refusal is an exception, not a tier, so it cannot be ignored by a caller."""
    CONFORMANT = "conformant"
    PROVISIONAL = "provisional"


@dataclass(frozen=True)
class Capabilities:
    """What a driver CLAIMS. Every claim admission can falsify, it does."""
    contract_version: str
    operations: tuple = ()
    record_kinds: tuple = ()
    acl_modes: tuple = ()
    exact_revision_index: bool = False
    erasure_attestation: bool = False
    snapshot_formats: tuple = ()


@dataclass(frozen=True)
class Hit:
    """One reference. Hits are REFERENCES ONLY (b65b154b section 2): no title, snippet, path or bytes.

    `local_ref` is an additive non-authoritative field, which section 1 permits readers to ignore. It
    carries a driver-local reference for adapters that have one. It is NOT a URN and never satisfies
    the `urn` requirement: `ref` is a distinct sealed concept (80ffd828 section 4), and putting a ref
    in `urn` would be a false value in the field this module exists to freeze.
    """
    urn: object = UNSET
    rank: object = UNSET
    score_rationale_code: object = UNSET
    engine_score: object = UNSET
    local_ref: object = UNSET


@dataclass(frozen=True)
class QueryEnvelope:
    """The query response shape of b65b154b section 2, with every unsupplied member explicitly UNSET."""
    hits: tuple = ()
    truncated: object = UNSET
    checkpoint: object = UNSET
    coverage: object = UNSET
    contract_version: object = UNSET
    driver_instance_id: object = UNSET
    elapsed_ms: object = UNSET
    status: object = UNSET


@dataclass(frozen=True)
class Admission:
    """The outcome of admitting one driver, with every basis recorded rather than summarised."""
    tier: Tier
    operations: tuple
    unset_envelope_fields: tuple = ()
    unset_response_fields: tuple = ()
    unset_hit_fields: tuple = ()
    hit_fields_unverified: bool = False
    reasons: tuple = ()


def _major(version):
    return str(version).split(".")[0]


def _check_version(caps):
    """Section 1 and conformance row D01: major mismatch refuses loading, and issues zero queries.

    Called before any probe, so the zero-queries half is a property of ordering, not of intent.
    """
    if not isinstance(caps.contract_version, str) or _major(caps.contract_version) != _major(CONTRACT_VERSION):
        raise DriverRefused(DRIVER_VERSION_UNSUPPORTED,
                            "driver declares " + repr(caps.contract_version) + ", this contract is " + CONTRACT_VERSION)


def _check_truthful_operations(driver, caps):
    """Truthful supported operations only: a declared operation must exist and be callable.

    This is the falsifiable backing for the capabilities enum. Membership in OPERATIONS is necessary
    and not sufficient; a driver that names an operation it does not implement is refused.
    """
    for op in caps.operations:
        if op not in OPERATIONS:
            raise DriverRefused(UNKNOWN_OPERATION, str(op))
        if not callable(getattr(driver, op, None)):
            raise DriverRefused(DECLARED_OPERATION_ABSENT, str(op))
    for mode in caps.acl_modes:
        if mode not in ACL_MODES:
            raise DriverRefused(UNKNOWN_ACL_MODE, str(mode))


def _unset_fields(obj, names):
    return tuple(n for n in names if getattr(obj, n, UNSET) is UNSET)


def admit(driver, *, probe_scope=frozenset(), probe_query="", probe_limit=1, probe_deadline=None):
    """Admit one driver against contract v1.0, returning its tier, or refuse fail-closed.

    The probe runs with an EMPTY effective scope by default, which section 2 requires to perform zero
    engine calls and yield an authorized empty result. That makes it safe to run at admission while
    still exercising the driver's real emission path, so the envelope tier is observed rather than
    declared. A driver that returns hits for an empty scope is refused: that is a contract violation
    this check can actually catch.
    """
    caps = driver.capabilities()
    _check_version(caps)                       # first, so a mismatch issues zero queries
    _check_truthful_operations(driver, caps)

    # Admission probes `query`, so a driver that does not offer it cannot be admitted by this
    # route. A truthful capability set MAY omit `query` (section 2 declares what is supported),
    # which passes the truthfulness check above and would then have died on the probe with an
    # uncoded AttributeError: fail-closed in effect but not in form, and uncatchable by a caller
    # handling DriverRefused. Refuse with a code instead. Admitting a query-less driver, if it is
    # ever wanted, is a separate entry point and not a silent fall-through here.
    if "query" not in caps.operations or not callable(getattr(driver, "query", None)):
        raise DriverRefused(QUERY_UNSUPPORTED, "admission probes query; this driver neither declares nor implements it")
    envelope = driver.query(scope=probe_scope, q=probe_query, limit=probe_limit, deadline=probe_deadline)
    if not isinstance(envelope, QueryEnvelope):
        raise DriverRefused(PROBE_CONTRACT_VIOLATION, "query did not return a QueryEnvelope")
    if not probe_scope and envelope.hits:
        raise DriverRefused(PROBE_CONTRACT_VIOLATION, "empty effective scope returned hits")

    unset_envelope = _unset_fields(envelope, MANDATORY_ENVELOPE_FIELDS)
    unset_response = _unset_fields(envelope, MANDATORY_RESPONSE_FIELDS)
    if envelope.hits:
        unset_hit = tuple(sorted({n for hit in envelope.hits for n in _unset_fields(hit, MANDATORY_HIT_FIELDS)}))
        unverified = False
    else:
        # No emitted hit, so nothing demonstrates that hit-level mandatory fields are supplied.
        # Absence of a negative signal is not a positive result: this cannot reach CONFORMANT.
        unset_hit, unverified = (), True

    reasons = []
    if unset_envelope:
        reasons.append("unset mandatory envelope fields: " + ", ".join(unset_envelope))
    if unset_response:
        reasons.append("unset mandatory response fields: " + ", ".join(unset_response))
    if unset_hit:
        reasons.append("unset mandatory hit fields: " + ", ".join(unset_hit))
    if unverified:
        reasons.append("hit-level fields unverified: the probe emitted no hit to observe")

    tier = Tier.CONFORMANT if not reasons else Tier.PROVISIONAL
    return Admission(tier=tier, operations=tuple(caps.operations), unset_envelope_fields=unset_envelope,
                     unset_response_fields=unset_response, unset_hit_fields=unset_hit,
                     hit_fields_unverified=unverified, reasons=tuple(reasons))


def admit_for_production(driver, **kwargs):
    """Admit only a fully conformant driver. PROVISIONAL is refused here, not merely labelled.

    This is what makes the tier real: an explicit-unset representation is an honest description of a
    driver, and never a route by which one reaches a production path.
    """
    admission = admit(driver, **kwargs)
    if admission.tier is not Tier.CONFORMANT:
        raise DriverRefused(NOT_FULLY_CONFORMANT, "; ".join(admission.reasons))
    return admission
