"""Egress decision and probe disclosure for exactly one provider configuration (contract :19, F:54, F:75).

Pure: no I/O, no networking import, no clock, no driver. `decide` takes one configuration and one
intent; there is no second configuration, no default destination and no second-destination parameter,
so the "no widening egress, no automatic cloud switch" property of contract :19 is structural.
A provider error is re-raised as ProviderFailure carrying the same fingerprint (F:54); a probe is
disclosed (destination, billable) and never performed here (F:75, "separate owner action").
"""
from .postgres.protocols import EgressDecision, EgressRefused, ProbeDisclosure, ProviderFailure
from .provider_config import Invalid, fingerprint, validate
from .vector_codec import vector_checksum

# Exhaustive intent set: adding an intent means adding it here and in the refusal test.
INTENTS = ('embed', 'query-embed', 'probe')
POLICY_DISABLED = 'disabled'
POLICY_EXPLICIT = 'explicit-approved'
FIXTURE_PROVIDER = 'deterministic-fixture'
REASON_DISABLED = 'egress-disabled'
REASON_INACTIVE = 'activation-disabled'
REASON_APPROVED = 'explicit-approved'
REASON_PROVIDER_ERROR = 'provider-error'

def is_fixture(config: dict) -> bool:
    """The deterministic fixture is the only configuration this layer knows to be free of charge."""
    return config['provider_id'] == FIXTURE_PROVIDER and config['activation'] == 'fixture'

def billable(config: dict) -> bool:
    """Fail closed: every non-fixture destination is declared billable; no field can claim otherwise (F:79)."""
    return not is_fixture(config)

def decide(config: dict, intent: str) -> EgressDecision:
    """Decide egress for exactly one configuration and one intent.

    egress_policy 'disabled' refuses every intent, including 'probe'. An activation of 'disabled'
    refuses embedding intents (F:54: only approved configuration runs). 'explicit-approved' yields
    an allowed decision naming the destination and its billability; nothing is contacted here.
    """
    config = validate(config)
    if type(intent) is not str or intent not in INTENTS:
        raise ValueError('unknown intent')
    if config['egress_policy'] == POLICY_DISABLED:
        raise EgressRefused(REASON_DISABLED)
    if intent != 'probe' and config['activation'] == 'disabled':
        raise EgressRefused(REASON_INACTIVE)
    return EgressDecision(True, config['endpoint_identity'], billable(config), REASON_APPROVED)

def on_provider_failure(config: dict, error: BaseException) -> None:
    """Re-raise a provider error as ProviderFailure with the failing fingerprint; nothing else is offered (F:54).

    The error text is not forwarded: the reason code is fixed, so provider output cannot reach a
    caller surface through this exception.
    """
    config = validate(config)
    if not isinstance(error, BaseException):
        raise ValueError('error shape')
    raise ProviderFailure(fingerprint(config), REASON_PROVIDER_ERROR) from error

def probe_disclosure(config: dict) -> ProbeDisclosure:
    """Construct what the owner must see before a probe; performs no call (F:75, contract :19)."""
    decision = decide(config, 'probe')
    return ProbeDisclosure(decision.destination, decision.billable, True)

def synthetic_validation(config: dict, input_bytes: bytes, *, generator) -> str:
    """Structural validation with the injected fixture generator only; returns the artifact checksum.

    Accepts activation 'fixture' with egress 'disabled' and the fixture provider; any other
    configuration is refused before the generator is consulted. This module holds no vector
    generator of its own: `generator` is the reviewed fixture, supplied by the caller.
    """
    config = validate(config)
    if not is_fixture(config) or config['egress_policy'] != POLICY_DISABLED:
        raise Invalid('fixture-only')
    if not callable(generator):
        raise ValueError('generator shape')
    vector = generator(config, input_bytes)
    if type(vector) is not tuple or len(vector) != config['dimensions']:
        raise Invalid('fixture artifact shape')
    return vector_checksum(vector)
