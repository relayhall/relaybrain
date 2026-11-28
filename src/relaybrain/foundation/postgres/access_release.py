"""Inactive logical release only; ordinary scheduling is not a physical send SLA."""
from dataclasses import dataclass
from threading import Lock
from .access_encoding import sha, digest, uuid, integer, require, MAX_INT

class ReleaseUnavailable(Exception):
    """Content must be suppressed; a committed decision may still exist."""

@dataclass(frozen=True)
class Receipt:
    deployment: str
    chain: str
    decision_id: str
    sequence: int
    event_hash: str
    request_hash: str
    result_hash: str
    response_hash: str
    response_length: int

    def validate(self):
        uuid(self.deployment); uuid(self.chain); uuid(self.decision_id)
        integer(self.sequence); require(self.sequence>0,"receipt sequence")
        for v in (self.event_hash,self.request_hash,self.result_hash,self.response_hash): digest(v)
        integer(self.response_length)

@dataclass(frozen=True)
class ClockBounds:
    primary_uncertainty_ns: int
    verifier_uncertainty_ns: int
    rate_ppm: int
    margin_ns: int
    guard_age_ns: int

    def validate(self):
        for v in (self.primary_uncertainty_ns,self.verifier_uncertainty_ns,
                  self.rate_ppm,self.margin_ns,self.guard_age_ns): integer(v)
        require(self.rate_ppm<=1000000 and 0<self.margin_ns<self.guard_age_ns<=1000000000,"clock bounds")

@dataclass(frozen=True)
class Confirmation:
    """Trusted primary adapter observation; construction is NOT clock qualification."""
    dispatch_ns: int
    received_ns: int
    primary_ns: int
    source_expiry_ns: int
    tokens: tuple

@dataclass(frozen=True)
class AssertionClock:
    """Same assertion reverified by the existing Guardian, not an alternate verifier."""
    captured_monotonic_ns: int
    wall_ns: int
    signed_expiry_ns: int
    assertion_hash: str

def deadline(bounds, confirmation, assertion):
    bounds.validate()
    require(type(confirmation) is Confirmation and type(assertion) is AssertionClock,"clock observations")
    for value in (confirmation.dispatch_ns,confirmation.received_ns,confirmation.primary_ns,
                  confirmation.source_expiry_ns,assertion.captured_monotonic_ns,assertion.wall_ns,
                  assertion.signed_expiry_ns): integer(value)
    require(0<=confirmation.received_ns-confirmation.dispatch_ns<bounds.guard_age_ns,"primary bracket")
    r=1000000+bounds.rate_ppm
    source=confirmation.source_expiry_ns-confirmation.primary_ns-bounds.primary_uncertainty_ns
    caller=assertion.signed_expiry_ns+10000000000-assertion.wall_ns-bounds.verifier_uncertainty_ns
    require(source>0 and caller>0,"expired authority")
    dp=confirmation.dispatch_ns+source*1000000//r
    da=assertion.captured_monotonic_ns+caller*1000000//r
    age=confirmation.received_ns+bounds.guard_age_ns
    require(max(dp,da,age)<=MAX_INT,"deadline overflow")
    return min(dp,da,age)-bounds.margin_ns

class _Use:
    def __init__(self):
        self.lock=Lock()
        self.used=False

@dataclass(frozen=True)
class Envelope:
    """Private byte envelope. Python object construction is not a security boundary.

    Only an acknowledged internal finalizer may construct an activated envelope.
    No transport is activated by this foundation library.
    """
    body: bytes
    receipt: Receipt
    tokens: tuple
    assertion_hash: str
    _use: _Use

    @classmethod
    def _committed(cls, body, receipt, tokens, assertion_hash):
        require(type(body) is bytes and type(receipt) is Receipt and type(tokens) is tuple,"envelope")
        receipt.validate(); digest(assertion_hash)
        require(sha(body)==receipt.response_hash and len(body)==receipt.response_length,"receipt bytes")
        return cls(body,receipt,tokens,assertion_hash,_Use())

    def release(self, *, bounds, confirm, reverify, monitor_ready, monotonic_ns):
        """Run trusted local adapters; no untrusted callback or replacement bytes.

        confirm brackets a fresh primary query; reverify uses existing Guardian.
        Returns (exact immutable bytes, logical decision time). Post-return OS
        delay is possible: this does not guarantee physical emission by expiry.
        Every attempt, including failed confirmation, exhausts this envelope.
        """
        with self._use.lock:
            if self._use.used: raise ReleaseUnavailable("exhausted decision")
            self._use.used=True
            try:
                require(monitor_ready() is True,"clock monitor")
                c=confirm()
                require(type(c) is Confirmation and c.tokens==self.tokens,"authority changed")
                a=reverify()
                require(type(a) is AssertionClock and a.assertion_hash==self.assertion_hash,"assertion changed")
                d=deadline(bounds,c,a)
                self.receipt.validate()
                require(type(self.body) is bytes and sha(self.body)==self.receipt.response_hash
                        and len(self.body)==self.receipt.response_length,"immutable response")
                require(monitor_ready() is True,"clock monitor")
                now=monotonic_ns(); integer(now)
                require(now<d,"logical deadline")
                return self.body,now
            except Exception:
                raise ReleaseUnavailable("logical release unavailable") from None
