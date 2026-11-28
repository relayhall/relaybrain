"""Inactive trusted-evidence consumer; this is NOT a discipline collector.

Observations must originate from separately qualified host/primary collectors,
never requests or JSON configuration. Missing evidence denies readiness.
"""
from dataclasses import dataclass
from threading import Lock
from time import monotonic_ns
from .access_release import ClockBounds

@dataclass(frozen=True)
class Observation:
    identity: str
    captured_ns: int
    valid_until_ns: int
    error_ns: int
    drift_ppm: int
    synchronized: bool

class DisciplineMonitor:
    def __init__(self,bounds,host_identity,primary_identity,*,clock=monotonic_ns):
        if type(bounds) is not ClockBounds:raise ValueError("clock bounds")
        bounds.validate()
        if not host_identity or not primary_identity:raise ValueError("clock identities")
        self.bounds=bounds;self.identities=(host_identity,primary_identity)
        self.clock=clock;self.lock=Lock();self.observations=None
    def invalidate(self):
        with self.lock:self.observations=None
    def repin_primary(self,new_primary_identity):
        if not isinstance(new_primary_identity,str) or not new_primary_identity:
            raise ValueError("clock identity")
        with self.lock:
            self.observations=None
            self.identities=(self.identities[0],new_primary_identity)
    def update(self,host,primary):
        # Captures use this process monotonic domain. Remote collection must
        # conservatively translate its observation age before supplying it.
        with self.lock:
            self.observations=None
            pair=(host,primary)
            for item,identity in zip(pair,self.identities):
                if type(item) is not Observation or item.identity!=identity:raise ValueError("clock identity")
                if any(type(x) is not int or x<0 for x in
                       (item.captured_ns,item.valid_until_ns,item.error_ns,item.drift_ppm)):
                    raise ValueError("clock observation")
                if item.valid_until_ns<=item.captured_ns or item.drift_ppm>self.bounds.rate_ppm:
                    raise ValueError("clock observation interval")
                if type(item.synchronized) is not bool:raise ValueError("clock synchronization")
            self.observations=pair
    def __call__(self):
        now=self.clock()
        with self.lock:pair=self.observations
        if pair is None:return False
        budgets=(self.bounds.verifier_uncertainty_ns,self.bounds.primary_uncertainty_ns)
        for item,budget in zip(pair,budgets):
            if not item.synchronized or not item.captured_ns<=now<item.valid_until_ns:return False
            drift=((now-item.captured_ns)*item.drift_ppm+999999)//1000000
            if item.error_ns+drift>budget:return False
        return True
