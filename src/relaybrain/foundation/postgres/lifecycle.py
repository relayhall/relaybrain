"""Inactive PostgreSQL lifecycle reconciliation; trusted single-consumer control path."""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import logging
import math
import re
import threading
import time
import uuid

from ...lifecycle import verify_snapshot
from .protocols import AuthorityUnavailable
from .transaction_bridge import _require_idle, _NamedCursor, SETUP, READINESS_SQL

_LOG = logging.getLogger("relaybrain.pg_lifecycle")

# A TRANSIENT database refusal of one apply attempt: the server gave up waiting (55P03 lock_not_available under the
# transaction's lock_timeout, 57014 query_canceled under its statement_timeout) or chose this transaction as the one
# to abort (40001 serialization_failure, 40P01 deadlock_detected). Only these are retried, and only within the
# snapshot's own lifetime; every other error denies at once. A transient error that outlasts the retries (or meets
# the snapshot's margin) is NOT a denial: the snapshot is not applied, receive() answers {"deferred": <SQLSTATE>},
# the deployment keeps the authority it last applied (which expires on its own, so nothing is served as fresh past
# it) and the caller delivers again later. Contention for a lock says nothing about the snapshot, so it never becomes
# a lasting verdict (DEV: five 55P03 in a row on the grants DELETE once stopped the singleton with exit 3).
TRANSIENT_SQLSTATES = frozenset(("55P03", "57014", "40001", "40P01"))
# Pause before retry 1, 2, 3, 4 (bounded: at most len(...) retries, 3.7 s of pauses in all).
TRANSIENT_RETRY_DELAYS = (0.2, 0.5, 1.0, 2.0)


def transient_sqlstate(error):
    """The SQLSTATE of a transient database error, or None for anything else (our own refusals carry none)."""
    state = getattr(error, "sqlstate", None)
    return state if type(state) is str and state in TRANSIENT_SQLSTATES else None

class SnapshotRefused(ValueError):
    pass

def _require(ok, reason):
    if not ok:
        raise SnapshotRefused(reason)

def config_revision(value):
    _require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value, re.ASCII) is not None,
             "config revision admission")
    return value

@dataclass(frozen=True)
class Admission:
    minimum_lifetime: int
    measured_renewal_seconds: float
    measured_apply_seconds: float
    skew_bound_seconds: float
    safety_margin_seconds: float
    sample_duration_seconds: float

    def validate(self):
        _require(type(self.minimum_lifetime) is int and 1 <= self.minimum_lifetime <= 60, "minimum lifetime")
        values = (self.measured_renewal_seconds, self.measured_apply_seconds, self.skew_bound_seconds,
                  self.safety_margin_seconds, self.sample_duration_seconds)
        _require(all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in values), "timing measurement")
        _require(self.safety_margin_seconds > 0 and self.sample_duration_seconds > 120, "timing qualification")
        _require(sum(values[:4]) < self.minimum_lifetime, "insufficient headroom")

def admit(payload, expected_revision, admission):
    config_revision(expected_revision)
    _require(config_revision(payload["source_config_version"]) == expected_revision, "config mismatch")
    admission.validate()
    _require(admission.minimum_lifetime <= payload["exp"] - payload["iat"] <= 60, "snapshot lifetime")
    # Datetime conversion also refuses out-of-range timestamp values.
    return datetime.fromtimestamp(payload["iat"], timezone.utc), datetime.fromtimestamp(payload["exp"], timezone.utc)

@contextmanager
def _transaction(connection):
    _require_idle(connection)
    try:
        with connection.transaction():
            cursor = connection.cursor()
            try:
                for statement in SETUP:
                    cursor.execute(statement)
                cursor.execute(READINESS_SQL)
                ready = _NamedCursor(cursor).fetchone()
                if ready != {"in_recovery": False, "read_only": "off", "isolation": "read committed",
                             "statement_ms": 3000, "lock_ms": 1000, "idle_ms": 5000} or type(ready["in_recovery"]) is not bool:
                    raise AuthorityUnavailable("lifecycle primary unavailable")
                yield cursor
            finally:
                cursor.close()
        _require_idle(connection)
    except BaseException:
        _require_idle(connection)
        raise

def _one(cursor, sql, args=()):
    cursor.execute(sql, args)
    return _NamedCursor(cursor).fetchone()

def bootstrap(connection, deployment_id, issuer, audience):
    """Explicit owner bootstrap only. Never called by the delivery consumer."""
    deployment_id = str(uuid.UUID(str(deployment_id)))
    _require(type(issuer) is str and bool(issuer) and type(audience) is str and bool(audience), "deployment identity")
    with _transaction(connection) as c:
        c.execute("""INSERT INTO rb_authority.deployments
          (id,issuer,audience,authority_generation,mapping_epoch,acl_epoch,authority_expires_at,denied)
          VALUES(%s,%s,%s,0,0,0,to_timestamp(0),true)""", (deployment_id, issuer, audience))
        c.execute("INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)", (deployment_id,))

def _deny(connection, deployment):
    with _transaction(connection) as c:
        row = _one(c, "SELECT id FROM rb_authority.deployments WHERE id=%s FOR UPDATE", (deployment,))
        if row is None:
            raise AuthorityUnavailable("missing bootstrapped deployment")
        c.execute("""UPDATE rb_authority.deployments SET
          acl_epoch=acl_epoch+CASE WHEN denied THEN 0 ELSE 1 END,denied=true WHERE id=%s""", (deployment,))

def _reconcile(c, deployment, issuer, audience, expected_revision, admission, payload, digest):
    old = _one(c, """SELECT d.issuer,d.audience,d.authority_generation,d.mapping_epoch,d.acl_epoch,d.denied,
      cp.snapshot_digest,cp.last_iat,cp.source_config_version,cp.initialized
      FROM rb_authority.deployments d JOIN rb_authority.lifecycle_checkpoints cp ON cp.deployment_id=d.id
      WHERE d.id=%s FOR UPDATE OF d,cp""", (deployment,))
    _require(old is not None, "missing explicit bootstrap")
    _require(old["issuer"] == issuer and old["audience"] == audience, "configured identity changed")
    iat, expiry = admit(payload, expected_revision, admission)
    _require(not old["initialized"] or old["source_config_version"] == expected_revision, "checkpoint config changed")
    now = _one(c, "SELECT clock_timestamp() AS now")["now"]
    _require(expiry > now, "authority expired")
    generation = payload["generation"]
    _require(generation >= old["authority_generation"], "generation rollback")
    _require(old["last_iat"] is None or (iat - old["last_iat"]).total_seconds() >= -10, "iat rollback")
    if generation == old["authority_generation"]:
        _require(old["initialized"] and digest == old["snapshot_digest"], "generation equivocation")
        c.execute("UPDATE rb_authority.deployments SET denied=false WHERE id=%s", (deployment,))
        return {"generation": generation, "replayed": True}

    # Identity collisions are checked before updates; DB uniqueness and immutable triggers are additional safeguards.
    for item in payload["accounts"]:
        row = _one(c, """SELECT count(*) AS conflicts FROM rb_authority.principal_bindings
          WHERE deployment_id=%s AND ((principal_id=%s AND assertion_subject<>%s)
          OR (assertion_subject=%s AND principal_id<>%s))""",
          (deployment, item["id"], item["assertion_sub"], item["assertion_sub"], item["id"]))
        _require(row["conflicts"] == 0, "principal rebind")
    for item in payload["groups"]:
        row = _one(c, """SELECT count(*) AS conflicts FROM rb_authority.group_bindings
          WHERE deployment_id=%s AND ((group_id=%s AND assertion_group<>%s)
          OR (assertion_group=%s AND group_id<>%s))""",
          (deployment, item["id"], item["assertion_grp"], item["assertion_grp"], item["id"]))
        _require(row["conflicts"] == 0, "group rebind")
    epoch = old["mapping_epoch"] + 1
    c.execute("UPDATE rb_authority.principal_bindings SET active=false,mapping_version=%s WHERE deployment_id=%s",
              (epoch, deployment))
    c.execute("UPDATE rb_authority.group_bindings SET active=false WHERE deployment_id=%s", (deployment,))
    c.execute("""UPDATE rb_authority.compartments c SET state='disabled'
      WHERE c.deployment_id=%s AND EXISTS(SELECT 1 FROM rb_authority.managed_compartments m
      WHERE m.deployment_id=c.deployment_id AND m.compartment_id=c.id)""", (deployment,))
    c.execute("DELETE FROM rb_authority.compartment_grants WHERE deployment_id=%s AND provenance='lifecycle'", (deployment,))
    for item in payload["accounts"]:
        c.execute("""INSERT INTO rb_authority.principal_bindings VALUES(%s,%s,%s,%s,%s)
          ON CONFLICT(deployment_id,assertion_subject) DO UPDATE SET active=excluded.active,mapping_version=excluded.mapping_version""",
          (deployment,item["assertion_sub"],item["id"],item["active"],epoch))
    for item in payload["groups"]:
        c.execute("""INSERT INTO rb_authority.group_bindings VALUES(%s,%s,%s,%s)
          ON CONFLICT(deployment_id,group_id) DO UPDATE SET active=excluded.active""",
          (deployment,item["id"],item["assertion_grp"],item["active"]))

    def ensure(kind, item):
        row = _one(c, """SELECT c.id,EXISTS(SELECT 1 FROM rb_authority.managed_compartments m
          WHERE m.deployment_id=c.deployment_id AND m.compartment_id=c.id) AS managed
          FROM rb_authority.compartments c WHERE deployment_id=%s AND kind=%s AND stable_id=%s""",
          (deployment,kind,item["id"]))
        if row:
            _require(row["managed"] is True, "unmanaged compartment adoption refused")
            cid = row["id"]
        else:
            cid = str(uuid.uuid4())
            c.execute("INSERT INTO rb_authority.compartments VALUES(%s,%s,%s,%s,%s,'pending')",
                      (cid,deployment,kind,item["id"],item["label"]))
            c.execute("INSERT INTO rb_authority.managed_compartments VALUES(%s,%s)", (deployment,cid))
        c.execute("UPDATE rb_authority.compartments SET label=%s,state=%s WHERE id=%s AND deployment_id=%s",
                  (item["label"],"active" if item["active"] else "disabled",cid,deployment))
        return cid

    def grant(cid, typ, subject, operation, consent):
        c.execute("""INSERT INTO rb_authority.compartment_grants
          (deployment_id,compartment_id,subject_type,subject_id,operation,provenance,consent_ref,managed_generation,user_id,group_id)
          VALUES(%s,%s,%s,%s,%s,'lifecycle',%s,%s,%s,%s)
          ON CONFLICT(compartment_id,subject_type,subject_id,operation) DO NOTHING""",
          (deployment,cid,typ,subject,operation,consent,generation,subject if typ=="user" else None,subject if typ=="group" else None))
    personal = {}
    for item in payload["accounts"]:
        cid = ensure("personal",item); personal[item["id"]] = cid
        for operation in ("read","write"):
            grant(cid,"user",item["id"],operation,"owner")
    for item in payload["projects"]:
        cid = ensure("project",item)
        for g in item["grants"]:
            grant(cid,g["subject_type"],g["subject_id"],g["operation"],g["consent_ref"])
    for item in payload.get("group_spaces", ()):
        cid = ensure("group",item)
        for g in item["grants"]:
            grant(cid,g["subject_type"],g["subject_id"],g["operation"],g["consent_ref"])
    for item in payload["personal_consents"]:
        grant(personal[item["owner_id"]],"user",item["reader_id"],"read",item["consent_ref"])
    # Recheck expiry after bounded reconciliation; a slow transaction must not enable expired data.
    _require(expiry > _one(c, "SELECT clock_timestamp() AS now")["now"], "expired during apply")
    c.execute("""UPDATE rb_authority.deployments SET authority_generation=%s,mapping_epoch=%s,
      acl_epoch=acl_epoch+1,authority_expires_at=%s,denied=false WHERE id=%s""",
      (generation,epoch,expiry,deployment))
    c.execute("""UPDATE rb_authority.lifecycle_checkpoints SET snapshot_digest=%s,last_iat=%s,
      source_config_version=%s,initialized=true WHERE deployment_id=%s""", (digest,iat,expected_revision,deployment))
    return {"generation":generation,"replayed":False}

class SerialLifecycleConsumer:
    """One dedicated connection and session lease per deployment, bounded FIFO intake.

    No runtime constructs this class. All authorized lifecycle writers must use
    this entry; privileged direct SQL is not prevented by an advisory lock.
    """
    def __init__(self, connection, deployment_id, keys, issuer, audience, config_version, admission, *,
                 clock=time.time, sleep=time.sleep):
        self.connection = connection
        self._clock, self._sleep = clock, sleep
        self.deployment = str(uuid.UUID(str(deployment_id)))
        self.keys,self.issuer,self.audience = dict(keys),issuer,audience
        self.config = config_revision(config_version)
        admission.validate(); self.admission = admission
        self._condition = threading.Condition()
        self._next = self._serving = 0
        self._cancelled = set()
        self._active = False
        self._stopped = False
        unsigned = int.from_bytes(hashlib.sha256(("relaybrain-lifecycle:"+self.deployment).encode()).digest()[:8],"big")
        self._key = unsigned if unsigned < 2**63 else unsigned - 2**64
        self._high,self._low = unsigned >> 32,unsigned & 0xffffffff

    def __enter__(self):
        with self._condition:
            if self._active or self._stopped:
                raise AuthorityUnavailable("consumer already used")
            acquired = False
            try:
                with _transaction(self.connection) as c:
                    own = _one(c, """SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory'
                      AND pid=pg_backend_pid() AND classid=%s::oid AND objid=%s::oid AND objsubid=1) AS held""",
                      (self._high,self._low))
                    if own["held"]:
                        raise AuthorityUnavailable("connection already owns lifecycle lease")
                    acquired = _one(c,"SELECT pg_try_advisory_lock(%s) AS acquired",(self._key,))["acquired"]
                    if acquired is not True:
                        raise AuthorityUnavailable("lifecycle consumer already active")
                self._active = True
                return self
            except BaseException:
                self._stopped = True
                if acquired:
                    self._unlock()
                raise

    def _unlock(self):
        with _transaction(self.connection) as c:
            if _one(c,"SELECT pg_advisory_unlock(%s) AS released",(self._key,))["released"] is not True:
                raise AuthorityUnavailable("lifecycle lease lost")

    def __exit__(self, *exc):
        with self._condition:
            self._stopped = True
            while self._next != self._serving:
                self._condition.wait()
            self._active = False
        self._unlock()

    def _apply_verified(self, cursor, payload, digest):
        return _reconcile(cursor,self.deployment,self.issuer,self.audience,self.config,self.admission,payload,digest)

    def _apply_bounded(self, payload, digest):
        """Apply one VERIFIED snapshot, each attempt in its own transaction; retry only a transient SQLSTATE.

        A failed attempt is rolled back by its transaction before anything else happens, and the connection must be
        idle again before a retry. A retry starts only while the pause plus the measured apply time still ends
        before the snapshot's margin (exp - skew bound - safety margin), the same edge the singleton never delivers
        inside, so no attempt runs on an expiring snapshot (lifecycle_apply refuses an expired one on its own clock
        too). Any error, a transient one past the last retry or with no time left included, is raised unchanged:
        receive() then records the durable denial for every error EXCEPT a transient one, which it answers as
        deferred (not applied, not denied)."""
        admission = self.admission
        deadline = payload["exp"] - (admission.skew_bound_seconds + admission.safety_margin_seconds
                                     + admission.measured_apply_seconds)
        attempt = 0
        while True:
            try:
                with _transaction(self.connection) as c:
                    return self._apply_verified(c, payload, digest)
            except Exception as error:
                state = transient_sqlstate(error)
                if state is None:
                    raise
                _require_idle(self.connection)  # the failed attempt is rolled back, or there is no retry
                if attempt >= len(TRANSIENT_RETRY_DELAYS):
                    _LOG.warning("relaybrain-pg-lifecycle: apply refused by transient SQLSTATE %s on attempt %d; "
                                 "retries exhausted; not applied and not denied (deferred)", state, attempt + 1)
                    raise
                delay = TRANSIENT_RETRY_DELAYS[attempt]
                if self._clock() + delay >= deadline:
                    _LOG.warning("relaybrain-pg-lifecycle: apply refused by transient SQLSTATE %s on attempt %d; "
                                 "no time left before the snapshot's margin; not applied and not denied (deferred)",
                                 state, attempt + 1)
                    raise
                attempt += 1
                _LOG.warning("relaybrain-pg-lifecycle: apply refused by transient SQLSTATE %s on attempt %d; "
                             "rolled back, retry %d of %d in %.1f s", state, attempt, attempt,
                             len(TRANSIENT_RETRY_DELAYS), delay)
            self._sleep(delay)

    def _durable_deny(self):
        _deny(self.connection,self.deployment)

    def receive(self, raw):
        with self._condition:
            if not self._active or self._stopped or self._next-self._serving >= 100:
                raise AuthorityUnavailable("lifecycle intake unavailable")
            ticket = self._next; self._next += 1
            try:
                while ticket != self._serving:
                    self._condition.wait()
            except BaseException:
                # A cancelled waiter must not strand the FIFO or allow later intake.
                self._stopped = True
                self._cancelled.add(ticket)
                while self._serving in self._cancelled:
                    self._cancelled.remove(self._serving)
                    self._serving += 1
                while self._serving in self._cancelled:
                    self._cancelled.remove(self._serving)
                    self._serving += 1
                self._condition.notify_all()
                raise
        try:
            if self._stopped:
                raise AuthorityUnavailable("lifecycle intake stopped")
            try:
                payload,digest = verify_snapshot(raw,self.keys,self.issuer,self.audience,self.config)
                return self._apply_bounded(payload,digest)
            except BaseException as error:
                state = transient_sqlstate(error) if isinstance(error, Exception) else None
                if state is not None:
                    # Lock contention (or a timeout, a serialization or deadlock abort) that outlasted the bounded
                    # retries: rolled back, nothing applied, and NOT a denial. The deployment keeps its last applied
                    # authority until that expires; the caller delivers again (runtime_pg_lifecycle backs off).
                    return {"deferred": state}
                try:
                    self._durable_deny()
                except BaseException:
                    self._stopped = True
                    raise AuthorityUnavailable("durable lifecycle denial failed; intake stopped") from None
                if not isinstance(error,Exception):
                    raise
                return {"denied":True}
        finally:
            with self._condition:
                self._serving += 1
                while self._serving in self._cancelled:
                    self._cancelled.remove(self._serving)
                    self._serving += 1
                self._condition.notify_all()
