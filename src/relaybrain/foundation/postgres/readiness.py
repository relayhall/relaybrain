"""Bounded scheduling readiness; never authorization or content release.

One check is the readiness conjunction of the default-store design (roles, schema, lifecycle checkpoint, CAS,
clock; D1 §3.6): the CAS directory is a directory this process can read and search; the store answers as the
configured login (session_user and current_user, the roles) with pgvector at least 0.8.0; the objects readiness
reads exist and are granted (an undefined function, table or schema answers `schema`, a missing privilege `role`);
the lifecycle checkpoint is initialized, undenied and unexpired; the clock evidence is current. The store part is
read in one transaction under the reviewed bounds: statement_timeout 100 ms and lock_timeout 25 ms per read, the
whole check within CHECK_BUDGET. Every answer is a Verdict that names its reason, from a closed set (REASONS). A
VERDICT reason (cas, role, schema, vector_extension, no_deployment, not_initialized, denied, expired, closed, error)
is what the store or the process says. A TRANSIENT
reason only says "not yet": lock_timeout (the deployment row held past 25 ms), statement_timeout, pool_timeout,
connection (the read's connection was lost), slow (the check outran its budget), clock_evidence (no current
evidence at that instant), busy (another check in flight).

The parent and observation reads take FOR SHARE on the deployment row (rb_access.native_parent and
native_observation, migration 0007) and a lifecycle apply holds that row FOR UPDATE (0005) while it writes, so a read
can time out on the row lock (K1 DEV finding F-DEV46-1: applies held it 27-182 ms). Inside one check such a read is
repeated, each time in a fresh transaction with the same bounds, while the check's budget lasts; nothing waits
longer than 25 ms on the lock and nothing extends the budget. A check that still meets the lock answers not-ready
with reason lock_timeout: never an exception and never a lasting state, since the next check reads again.
"""
import asyncio,datetime,os,time
from collections import namedtuple
from threading import Lock,BoundedSemaphore
from concurrent.futures import ThreadPoolExecutor
from .lifecycle import _transaction

CHECK_BUDGET=.25        # seconds for one whole check (the reviewed bound, unchanged)
LOCK_RETRY_MARGIN=.05   # seconds of the budget that must remain to read again after a lock timeout
LOCK_RETRY_PAUSE=.005   # short pause before re-reading inside CHECK_BUDGET after a transient contention abort
TRANSIENT=frozenset(("lock_timeout","statement_timeout","pool_timeout","connection","slow","clock_evidence","busy"))
VERDICTS=frozenset(("cas","role","schema","vector_extension","no_deployment","not_initialized","denied","expired",
                    "closed","error"))
# Start-up only (D1 amendment A2, E611): the checkpoint found at start was expired, and no checkpoint issued after the
# start began has arrived yet. Neither a "not yet" bounded by ready_wait nor a verdict: the entrypoint waits for it up
# to its start-up window (runtime_pg_service.startup_window) and parks only then.
STARTUP=frozenset(("awaiting-checkpoint",))
REASONS=TRANSIENT|VERDICTS|STARTUP  # every reason a not-ready Verdict may name (and /healthz answers)
# The lifecycle contract's longest checkpoint lifetime (verify_snapshot: exp - iat <= 60 s). A checkpoint whose expiry
# minus this lies after a moment was therefore issued after that moment, whatever its own lifetime.
CHECKPOINT_LIFETIME=datetime.timedelta(seconds=60)
VECTOR_MINIMUM=(0,8,0)      # the default-store design: readiness refuses pgvector below 0.8.0
# The roles and pgvector part, one statement in the readiness transaction (pg_extension is readable by every login).
STORE_SQL=("SELECT session_user::text,current_user::text,"
           "(SELECT extversion FROM pg_catalog.pg_extension WHERE extname='vector')")
# SQLSTATEs of a store whose registered objects are missing (undefined function, table, schema) and of a missing grant.
SCHEMA_STATES=frozenset(("42883","42P01","3F000"))
ROLE_STATES=frozenset(("42501",))

class Verdict(namedtuple("Verdict","ready reason")):
    """ready is True only with reason None; a not-ready verdict always names its reason."""
    __slots__=()
    @property
    def transient(self):
        return self.reason in TRANSIENT

READY=Verdict(True,None)

def _kind(error,*names):
    """True when the error's class or one of its bases has one of these names (psycopg is not imported here)."""
    return any(kind.__name__ in names for kind in type(error).__mro__)

def reason_of(error):
    """The reason for an error of one read: by SQLSTATE (psycopg errors carry .sqlstate), else by kind."""
    state=getattr(error,"sqlstate",None)
    if state=="55P03":return "lock_timeout"       # lock_not_available under lock_timeout
    if state in ("40001","40P01"):return "lock_timeout"  # serialization or deadlock abort on concurrent apply
    if state in SCHEMA_STATES:return "schema"     # a registered object readiness reads is missing
    if state in ROLE_STATES:return "role"         # the login lacks a grant readiness needs
    if state=="57014":return "statement_timeout"  # query_canceled: statement_timeout, or an operator's cancel
    if isinstance(state,str) and (state.startswith("08") or state in ("57P01","57P02","57P03")):
        return "connection"                       # connection exception, or the server ended the session
    # psycopg_pool's errors are OperationalError subclasses too: named first. A closed pool is a verdict.
    if _kind(error,"PoolTimeout","TooManyRequests") or isinstance(error,TimeoutError):return "pool_timeout"
    if _kind(error,"PoolClosed"):return "closed"
    # libpq: the connection is lost or could not be made; every OperationalError subclass without a SQLSTATE
    # (psycopg.errors.ConnectionTimeout, ...), not only the exact type (K1 review of 461edf7a, N3)
    if state is None and _kind(error,"OperationalError"):return "connection"
    return "error"

def vector_version(text):
    """pgvector's extversion as a tuple of ints, or None when it is absent or not of that shape."""
    if type(text) is not str:return None
    parts=text.split(".")
    if not 1<=len(parts)<=4 or not all(part.isdigit() and len(part)<=6 for part in parts):return None
    return tuple(int(part) for part in parts)

def cas_usable(path):
    """The CAS directory is a directory (not a symbolic link) this process can read and search."""
    try:
        if os.path.islink(path) or not os.path.isdir(path):return False
        return os.access(path,os.R_OK|os.X_OK)
    except (OSError,TypeError,ValueError):return False

class Readiness:
    def __init__(self,pools,repository,monitor,*,login=None,cas=None,cas_backend=None):
        """login: the configured store login (the roles part reads session_user and current_user against it, and
        pgvector's version); cas: the CAS directory; cas_backend: optional CasBackend enforcing Rule R-d."""
        self.pools=pools;self.repository=repository;self.monitor=monitor;self.login=login;self.cas=cas
        self.cas_backend=cas_backend
        # Start-up mode (A2): off unless the entrypoint turns it on before its first check and off once it serves.
        self.starting=False;self.mark=None
        self.lock=Lock();self.slot=BoundedSemaphore(1);self.closed=False
        self.executor=ThreadPoolExecutor(max_workers=1,thread_name_prefix="rb-ready")
    def _read(self):
        with self.pools.content.connection(timeout=.1) as connection:
            with _transaction(connection) as cursor:
                cursor.execute("SET LOCAL statement_timeout='100ms'")
                cursor.execute("SET LOCAL lock_timeout='25ms'")
                store=None
                if self.login is not None:
                    cursor.execute(STORE_SQL);store=cursor.fetchone()
                parent=self.repository.parent(cursor)
                row=self.repository.observation(cursor,None)
        return parent,row,store
    def _store_reason(self,store):
        """None when the store answers as the configured login with pgvector >= 0.8.0, else the verdict's reason."""
        if self.login is None:return None
        if store is None or len(store)!=3:return "error"
        session,current,vector=store
        if session!=self.login or current!=self.login:return "role"
        version=vector_version(vector)
        if version is None or version<VECTOR_MINIMUM:return "vector_extension"
        return None
    def begin_startup(self):
        """A2: from now until end_startup, an expired checkpoint answers `awaiting-checkpoint` (not `expired`), and the
        start is ready only on a checkpoint issued after the first expired observation: a newer authority generation,
        unexpired, whose expiry minus CHECKPOINT_LIFETIME is after that observation's database time."""
        with self.lock:self.starting=True;self.mark=None
    def end_startup(self):
        """The API serves: N3 applies unchanged from here on (an expiry answers `expired`)."""
        with self.lock:self.starting=False;self.mark=None
    def _checkpoint(self,row):
        """None when the checkpoint is usable, else the reason: `expired`, or in start-up mode `awaiting-checkpoint`."""
        expired=not row["checked_at"]<row["authority_expires_at"]
        if not self.starting:return "expired" if expired else None
        if expired:
            if self.mark is None:self.mark=(row["checked_at"],row["authority_generation"])
            return "awaiting-checkpoint"
        if self.mark is None:return None  # unexpired at the first look: as before A2
        since,generation=self.mark
        if row["authority_generation"]>generation and row["authority_expires_at"]-CHECKPOINT_LIFETIME>since:return None
        return "awaiting-checkpoint"  # unexpired, but not provably issued after the start: stale or pre-start
    def _check(self):
        started=time.monotonic()
        try:
            if self.closed or self.pools.closed:return Verdict(False,"closed")
            if not self.monitor():return Verdict(False,"clock_evidence")
            if self.cas_backend is not None:
                try:
                    self.cas_backend.verify_r_d()
                except Exception:
                    return Verdict(False,"cas")
            elif self.cas is not None and not cas_usable(self.cas):return Verdict(False,"cas")
            while True:
                try:
                    parent,row,store=self._read();break
                except Exception as error:
                    reason=reason_of(error)
                    if (reason!="lock_timeout" or self.closed or self.pools.closed
                            or time.monotonic()-started>CHECK_BUDGET-LOCK_RETRY_MARGIN):
                        return Verdict(False,reason)
                    time.sleep(LOCK_RETRY_PAUSE)
            reason=self._store_reason(store)
            if reason is not None:return Verdict(False,reason)
            if parent is None or row is None:return Verdict(False,"no_deployment")
            if parent["initialized"] is not True:return Verdict(False,"not_initialized")
            if row["denied"] is not False:return Verdict(False,"denied")
            reason=self._checkpoint(row)
            if reason is not None:return Verdict(False,reason)
            if self.closed or self.pools.closed:return Verdict(False,"closed")
            if not self.monitor():return Verdict(False,"clock_evidence")
            if time.monotonic()-started>CHECK_BUDGET:return Verdict(False,"slow")
            return READY
        except Exception:return Verdict(False,"error")
    async def check(self):
        """One bounded check, the public path of startup and /healthz: always a Verdict, never an exception."""
        with self.lock:
            if self.closed:return Verdict(False,"closed")
            if not self.slot.acquire(False):return Verdict(False,"busy")
            try:future=self.executor.submit(self._check)
            except BaseException:
                self.slot.release();raise
            future.add_done_callback(lambda _:self.slot.release())
        return await asyncio.shield(asyncio.wrap_future(future))
    async def __call__(self):
        return (await self.check()).ready is True
    def close(self):
        with self.lock:self.closed=True
        self.executor.shutdown(wait=True,cancel_futures=False)
