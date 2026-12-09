"""Fixed capability calls; no SQL text proxy or runtime connection creation."""
import time
from .authority import validate_claims,scope_from_row
from .lifecycle import _one,_transaction,transient_sqlstate
from .transaction_bridge import _require_idle
from .access_encoding import require

NATIVE_RETRY_DELAYS = (0.05, 0.1, 0.2, 0.4)


def run_transient_retried(connection, step, *, transaction=_transaction, delays=NATIVE_RETRY_DELAYS,
                          deadline=None, clock=None, sleep=None, before=None, after=None):
    """Run `step(cursor)` inside `transaction(connection)`, retrying boundedly only on rolled-back
    transient SQLSTATEs (55P03, 57014, 40001, 40P01). Genuine denials and hard errors fail closed at once.

    Search drivers supply an explicit `deadline`. Callers without a per-request deadline (`finalize`,
    `confirm_current`, `deny_request`, `lookup_custody`, `prefilter`, `hydrate`, `neighbourhood`) are bounded
    by `len(delays)` (default 4 retries: at most 4 extra 1 s `lock_timeout` waits plus 0.75 s total backoff
    before failing closed)."""
    if clock is None:
        clock = time.monotonic
    if sleep is None:
        sleep = time.sleep
    attempt = 0
    while True:
        try:
            if before is not None:
                before()
            with transaction(connection) as cursor:
                result = step(cursor)
            if after is not None:
                after()
            return result
        except Exception as error:
            if transient_sqlstate(error) is None:
                raise
            if hasattr(connection, "info"):
                _require_idle(connection)
            if attempt >= len(delays):
                raise
            delay = delays[attempt]
            if deadline is not None and clock() + delay >= deadline:
                raise
            attempt += 1
        sleep(delay)


class NativeRepository:
    def __init__(self, deployment, chain):
        self.deployment, self.chain = deployment, chain

    def _args(self, *extra):
        return (self.deployment, self.chain, *extra)

    def parent(self,c):
        return _one(c,"SELECT * FROM rb_access.native_parent(%s,%s)",self._args())

    def scope(self,c,claims,deployment):
        validate_claims(claims,deployment)
        require(deployment.id==self.deployment,"repository deployment")
        row=_one(c,"SELECT * FROM rb_access.native_scope_v2(%s,%s,%s,%s,%s,%s)",
            self._args(claims.subject,list(claims.groups),claims.issuer,claims.audience))
        return scope_from_row(row,deployment)

    def codemap_scope(self,c,claims,deployment):
        validate_claims(claims,deployment)
        require(deployment.id==self.deployment,"repository deployment")
        row=_one(c,"SELECT * FROM rb_access.codemap_scope(%s,%s,%s,%s,%s,%s)",
            self._args(claims.subject,list(claims.groups),claims.issuer,claims.audience))
        return scope_from_row(row,deployment)

    def catalog(self,c):
        return c.execute("SELECT id::text AS id, kind, stable_id, label, state FROM rb_access.native_compartment_catalog(%s,%s)",
            self._args()).fetchall()

    def ensure_kf_bases(self,c):
        return c.execute("SELECT stable_id, compartment_id::text FROM rb_access.native_ensure_kf_bases(%s,%s)",
            self._args()).fetchall()

    def head(self,c,reference):
        return _one(c,"SELECT * FROM rb_access.native_head(%s,%s,%s)",self._args(reference))

    def existing(self,c,decision):
        return _one(c,"SELECT * FROM rb_access.native_existing(%s,%s,%s)",self._args(decision))

    def chain_head(self,c):
        return _one(c,"SELECT * FROM rb_access.native_chain(%s,%s)",self._args())

    def observation(self,c,subject):
        return _one(c,"SELECT * FROM rb_access.native_observation(%s,%s,%s)",self._args(subject))

    def fresh(self,c):
        return _one(c,"SELECT * FROM rb_access.native_fresh(%s,%s)",self._args())

    def append(self,c,*fields):
        require(len(fields)==13,"append field arity")
        row=_one(c,"SELECT rb_access.native_append(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) AS appended",
            self._args(*fields))
        require(row=={"appended":True} and type(row["appended"]) is bool,"append acknowledgement")
