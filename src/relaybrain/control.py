"""Persistent authority and governed control events; no content ingestion API.

RelayBrain stores no note content. The RB-11 Governor v0 write path (governor.py) relays note writes to
the Knowledge Fabric through one write credential; this module adds only its authority (write_scope) and
its hash-chained ledger kind `write` (write_event), never content.
"""
import collections, contextlib, hashlib, json, sqlite3, uuid, time

# RB-11 write ledger (C.15): closed enums, separate from the read access audit's enums.
WRITE_EVENT_OPS = ("propose", "preview", "commit")
WRITE_EVENT_PHASES = ("decision", "write-intent", "write-commit", "write-anomaly")
WRITE_EVENT_REASONS = ("allowed", "assertion_invalid", "unavailable", "target_not_writable", "no_private_scope",
                       "audience_exceeds_basis", "basis_unreadable", "not_own_note", "content_invalid",
                       "content_secret_suspect", "audience_changed", "preview_mismatch", "revision_conflict",
                       "proposal_expired", "egress_blocked", "daily_cap", "commit_unverified", "internal_error",
                       "authority_refused", "snapshot_refused", "store_unavailable", "open_ceiling", "reserved_name",
                       "link_not_readable", "link_revision_required", "link_revision_invalid", "unsupported_on_target",
                       "media_type_unsupported", "media_mismatch", "length_mismatch", "digest_mismatch",
                       "too_large", "active_content", "encrypted", "structure_limit", "inspection_failed",
                       "staging_full", "daily_bytes", "lifetime_quota", "project_quota", "store_full",
                       "target_mismatch", "not_released_by_owner", "task_context_shared_target_forbidden")
WRITE_EVENT_KF_CODES = ("relay_headers_invalid", "relay_read_refused", "writes_disabled", "scope_denied",
                        "project_unmapped", "content_invalid", "content_has_frontmatter", "not_found",
                        "not_own_note", "cas_conflict", "preview_cap", "preview_unknown", "preview_expired",
                        "daily_cap", "egress_blocked", "path_escape", "reserved_name", "unexpected")
# The implicit basis a write was decided on (amendment E854, card 001b6888): `task` (task context: the task's project),
# `project_write` (no task context, a named project the caller already writes), `shared` (no task context, kf:shared;
# RB-11 A1), `group_write` (group compartment write), `public_write` (public base compartment write) or `personal`
# (no task context otherwise). Stored on the proposal row (basis_kind) and carried by every
# write ledger event of schema 2 (`basis`; None before a verb has decided it).
BASIS_KINDS = ("task", "project_write", "personal", "shared", "group_write", "public_write")
# Write ledger events are schema 2 since E854 (schema 1 plus `basis`); schema-1 rows stay in the chain unchanged and
# verify as before (the hash covers each row's stored body, whatever its schema).
WRITE_EVENT_SCHEMA = 2

# 549cc51f: the organisation-wide shared area's writer-list scope in the lifecycle snapshot (lifecycle.py).
ORGANISATION_SCOPE = "organisation"

# The applied snapshot's shared-area writer list, as write_scope read it: `generation` is the applied lifecycle
# generation (None without lifecycle management); `accounts` is None when that snapshot carries no
# `shared_writers` element, else the frozenset of organisation-scope writers (possibly empty = nobody).
SharedWriterList = collections.namedtuple("SharedWriterList", "generation accounts")

class Denied(Exception):
    def __init__(self, reason="refused", *, audited=False):
        super().__init__(reason)
        self.audited=audited

class AuditUnavailable(Exception):
    """The required ledger append could not complete within its storage budget."""

class StoreUnavailable(Exception):
    """An external store could not answer (transport, rate limit, malformed reply); never a refusal."""

class Scope(frozenset):
    """Current Guardian scope: readable compartment ids.

    `owned` holds the caller's OWN active personal compartments (stable_id == bound principal).
    An owner-only row (external private content) is released only from `owned`; consent grants on
    a personal compartment never extend to it. Set operations return plain frozensets.
    """
    def __new__(cls,ids=(),owned=()):
        self=super().__new__(cls,ids)
        self.owned=frozenset(owned)&frozenset(self)
        return self
    def __init__(self,*args,**kwargs):pass

class Control:
    def __init__(self, path):
        self.path = str(path)
        with self.connect() as c:
            c.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS principals(subject TEXT PRIMARY KEY, principal TEXT UNIQUE, version INTEGER, active INTEGER);
            CREATE TABLE IF NOT EXISTS compartments(id TEXT PRIMARY KEY, deployment TEXT, kind TEXT, stable_id TEXT, label TEXT, state TEXT, UNIQUE(deployment,kind,stable_id));
            CREATE TABLE IF NOT EXISTS grants(compartment TEXT, type TEXT, subject TEXT, operation TEXT, consent TEXT, UNIQUE(compartment,type,subject,operation));
            CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY,value INTEGER);
            INSERT OR IGNORE INTO state VALUES('version',1),('acl_fresh',1),('mapping_version',1),('acl_version',1);
            CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, body TEXT, previous TEXT, digest TEXT);
            CREATE TABLE IF NOT EXISTS revisions(ref TEXT PRIMARY KEY, compartment TEXT, hash TEXT, title TEXT, kind TEXT, category TEXT, deleted INTEGER DEFAULT 0);
            CREATE VIRTUAL TABLE IF NOT EXISTS lexical USING fts5(ref UNINDEXED, compartment UNINDEXED, kind UNINDEXED, category UNINDEXED, text);
            """)
    @contextlib.contextmanager
    def connect(self, *, busy_ms=5000):
        c=sqlite3.connect(self.path, timeout=busy_ms/1000)
        c.execute(f"PRAGMA busy_timeout={busy_ms}")
        try:
            with c: yield c
        finally: c.close()
    def event(self,c,event):
        # Serialize standalone audit writers; existing mutation transactions already hold this lock.
        if not c.in_transaction:c.execute("BEGIN IMMEDIATE")
        previous=c.execute("SELECT digest,body FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        previous_digest=previous[0] if previous else ""
        last=json.loads(previous[1]).get("ts",0) if previous else 0
        if type(last)is not int:last=0
        event={**event,"ts":max(time.time_ns()//1000,last+1)}
        if event.get("kind")=="control":
            action=event.get("action")
            if action in ("bind","snapshot"):c.execute("UPDATE state SET value=value+1 WHERE key='mapping_version'")
            if action in ("ensure","grant","revoke","disable","snapshot","snapshot-deny"):c.execute("UPDATE state SET value=value+1 WHERE key='acl_version'")
        body=json.dumps(event,sort_keys=True,separators=(",",":"))
        digest=hashlib.sha256((previous_digest+body).encode()).hexdigest()
        c.execute("INSERT INTO events(body,previous,digest) VALUES(?,?,?)",(body,previous_digest,digest))
        return digest
    def audit(self,tool,decision,reason,claims=None,query=None,refs=(),context=None,*,channel_count=None):
        try:
            return self._audit(tool,decision,reason,claims,query,refs,context,channel_count=channel_count)
        except (sqlite3.Error,OSError):
            raise AuditUnavailable("audit unavailable") from None
    def _audit(self,tool,decision,reason,claims=None,query=None,refs=(),context=None,*,channel_count=None):
        # Callers pass only locally verified claims; never an unverified JWT body.
        assert tool in ("channel","verify","authorize","search","explain","get","request")
        assert decision in ("allow","deny")
        assert reason in ("allowed","empty_scope","no_entitled_store","not_modified","channel_refused","assertion_invalid","authority_refused","content_refused","content_changed","invalid_request","store_unavailable","internal_error")
        claims=claims or {}
        def bounded(name):
            value=claims.get(name)
            return value if isinstance(value,str) and len(value)<=256 else None
        with self.connect(busy_ms=0 if channel_count is not None else 5000) as c:
            c.execute("BEGIN IMMEDIATE")
            state=dict(c.execute("SELECT key,value FROM state"))
            basis=context or {"mapping_version":state["mapping_version"],"acl_version":state["acl_version"]}
            event={"kind":"access","schema_version":2,"decision_id":str(uuid.uuid4()),"sub":bounded("sub"),"jti":bounded("jti"),"issuer":bounded("iss"),"audience":bounded("aud"),"act":bounded("act"),"principal_class":None,
                   "tool":tool,"query_hash":hashlib.sha256(query.encode()).hexdigest() if isinstance(query,str) else None,
                   "refs":list(refs),"decision":decision,"reason_code":reason,"acl_basis":"container-mapped",
                   "mapping_version":basis["mapping_version"],"acl_version":basis["acl_version"],
                   "observed_mapping_version":state["mapping_version"],"observed_acl_version":state["acl_version"]}
            assert len(event["refs"])<=25 and all(isinstance(ref,str) and len(ref)<=2048 for ref in event["refs"])
            if channel_count is not None:
                if tool!="channel" or reason!="channel_refused" or type(channel_count)is not int or not 1<=channel_count<=2**63-1:raise ValueError("invalid channel aggregate")
                event["aggregation"]={"count":channel_count,"minimum_interval_seconds":60,"scope":"process"}
            return self.event(c,event)
    def bind(self,subject,principal,actor):
        if not actor: raise Denied()
        with self.connect() as c:
            version=c.execute("SELECT value FROM state WHERE key='version'").fetchone()[0]
            old=c.execute("SELECT principal FROM principals WHERE subject=?",(subject,)).fetchone()
            if old and old[0]!=principal: raise Denied("binding conflict")
            c.execute("INSERT INTO principals VALUES(?,?,?,1) ON CONFLICT(subject) DO UPDATE SET version=excluded.version,active=1",(subject,principal,version))
            self.event(c,{"kind":"control","schema_version":1,"action":"bind","subject":subject,"principal":principal,"actor":actor})
    def ensure(self,deployment,kind,stable_id,label,actor,owner=None,grants=()):
        if kind not in ("personal","project") or not actor or (kind=="personal" and owner!=stable_id): raise Denied()
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            found=c.execute("SELECT id FROM compartments WHERE deployment=? AND kind=? AND stable_id=?",(deployment,kind,stable_id)).fetchone()
            cid=found[0] if found else str(uuid.uuid4())
            c.execute("INSERT OR IGNORE INTO compartments VALUES(?,?,?,?,?,'pending')",(cid,deployment,kind,stable_id,label))
            c.execute("UPDATE compartments SET label=? WHERE id=?",(label,cid))
            if kind=="personal":
                for op in ("read","write"): c.execute("INSERT OR IGNORE INTO grants VALUES(?,'user',?,?,?)",(cid,owner,op,"owner"))
            for typ,subject,op,consent in grants:
                if typ not in ("user","group") or op not in ("read","write") or not consent: raise Denied()
                c.execute("INSERT OR IGNORE INTO grants VALUES(?,?,?,?,?)",(cid,typ,subject,op,consent))
            c.execute("UPDATE compartments SET state='active' WHERE id=? AND state='pending'",(cid,))
            receipt=self.event(c,{"kind":"control","schema_version":1,"action":"ensure","compartment":cid,"actor":actor})
            return {"id":cid,"audit_ref":receipt}
    def ensure_base(self,deployment,stable_id,label,actor):
        """Idempotently create a base compartment: readable by every principal the Guardian admits.

        Base compartments carry no grants and are never lifecycle-managed, so snapshot
        reconciliation cannot disable or re-grant them. An operator disable (deactivate) persists
        across restarts: an existing row keeps its state and only its label is refreshed.
        """
        if not actor or not isinstance(stable_id,str) or not 0<len(stable_id)<=128 or not isinstance(label,str) or not 0<len(label)<=128: raise Denied()
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            found=c.execute("SELECT id,label FROM compartments WHERE deployment=? AND kind='base' AND stable_id=?",(deployment,stable_id)).fetchone()
            if found and found[1]==label: return found[0]
            cid=found[0] if found else str(uuid.uuid4())
            if found: c.execute("UPDATE compartments SET label=? WHERE id=?",(label,cid))
            else: c.execute("INSERT INTO compartments VALUES(?,?,'base',?,?,'active')",(cid,deployment,stable_id,label))
            self.event(c,{"kind":"control","schema_version":1,"action":"ensure","compartment":cid,"actor":actor})
            return cid
    def grant(self,cid,typ,subject,op,consent,actor):
        if typ not in ("user","group") or op not in ("read","write") or not consent or not actor: raise Denied()
        with self.connect() as c:
            if not c.execute("SELECT 1 FROM compartments WHERE id=?",(cid,)).fetchone(): raise Denied()
            c.execute("INSERT OR REPLACE INTO grants VALUES(?,?,?,?,?)",(cid,typ,subject,op,consent))
            if c.execute("SELECT 1 FROM sqlite_master WHERE name='managed_grants'").fetchone():
                c.execute("DELETE FROM managed_grants WHERE compartment=? AND type=? AND subject=? AND operation=?",(cid,typ,subject,op))
            self.event(c,{"kind":"control","schema_version":1,"action":"grant","compartment":cid,"subject":subject,"type":typ,"op":op,"consent":consent,"actor":actor})
    def revoke(self,cid,typ,subject,op,actor):
        if not actor: raise Denied()
        with self.connect() as c:
            c.execute("DELETE FROM grants WHERE compartment=? AND type=? AND subject=? AND operation=?",(cid,typ,subject,op))
            self.event(c,{"kind":"control","schema_version":1,"action":"revoke","compartment":cid,"actor":actor})
    def deactivate(self,cid,actor):
        if not actor: raise Denied()
        with self.connect() as c:
            c.execute("UPDATE compartments SET state='disabled' WHERE id=?",(cid,))
            self.event(c,{"kind":"control","schema_version":1,"action":"disable","compartment":cid,"actor":actor})
    def authority(self,claims,with_context=False):
        with self.connect() as c:
            p=c.execute("SELECT principal,version,active FROM principals WHERE subject=?",(claims["sub"],)).fetchone()
            state=dict(c.execute("SELECT key,value FROM state"))
            if not p or not p[2] or p[1]!=state["version"] or not state["acl_fresh"]: raise Denied()
            groups=claims["grp"]
            if state.get("lifecycle_enabled"):
                live=c.execute("SELECT expiry,denied FROM lifecycle").fetchone()
                if not live or live[1] or time.time()>live[0]+10: raise Denied()
                groups=[r[0] for r in c.execute("SELECT id FROM group_bindings WHERE active=1 AND assertion_grp IN ("+(",".join("?" for _ in groups) or "NULL")+")",groups)]
            rows=c.execute("SELECT g.compartment FROM grants g JOIN compartments c ON c.id=g.compartment WHERE c.state='active' AND g.operation='read' AND ((g.type='user' AND g.subject=?) OR (g.type='group' AND g.subject IN ("+(",".join("?" for _ in groups) or "NULL")+")))",[p[0],*groups])
            granted=frozenset(x[0] for x in rows)
            # Every admitted principal (active, current binding, fresh ACL, live snapshot) reads the
            # active base compartments; owner-only release is bounded to the caller's own personal ones.
            base=[x[0] for x in c.execute("SELECT id FROM compartments WHERE kind='base' AND state='active'")]
            owned=[x[0] for x in c.execute("SELECT id FROM compartments WHERE kind='personal' AND state='active' AND stable_id=?",(p[0],))]
            scope=Scope(granted|frozenset(base),owned=granted&frozenset(owned))
            basis={"mapping_version":state["mapping_version"],"acl_version":state["acl_version"],"binding_version":p[1]}
            return (scope,basis) if with_context else scope
    def write_scope(self,claims):
        """RB-11 Governor v0 C.4: the write set W(account), mirroring authority() with operation='write'.

        Returns (W, read Scope, basis, account, groups, SharedWriterList). Refuses (Denied "authority" or
        "snapshot") exactly where authority() refuses: unknown or inactive principal, stale binding, stale ACL,
        a denied or expired lifecycle snapshot. W holds the active personal and project compartments the
        account (or a group bound to one of its grp claims) has a WRITE grant on, intersected with those it has
        a READ grant on (N2: the commit read-back runs under the read scope), and a personal compartment only
        when it is the caller's OWN. Base compartments carry no grants and are never in W here.

        The sixth item is the applied snapshot's shared-area writer list (549cc51f), read in the same
        connection as W so the two describe one generation. The Governor applies the precedence rule and adds
        the shared base compartment (Governor._authority); this method never grants a base compartment.
        """
        with self.connect() as c:
            p=c.execute("SELECT principal,version,active FROM principals WHERE subject=?",(claims["sub"],)).fetchone()
            state=dict(c.execute("SELECT key,value FROM state"))
            if not p or not p[2] or p[1]!=state["version"] or not state["acl_fresh"]: raise Denied("authority")
            groups=claims["grp"]
            shared=SharedWriterList(None,None)
            if state.get("lifecycle_enabled"):
                live=c.execute("SELECT expiry,denied,generation FROM lifecycle").fetchone()
                if not live or live[1] or time.time()>live[0]+10: raise Denied("snapshot")
                groups=[r[0] for r in c.execute("SELECT id FROM group_bindings WHERE active=1 AND assertion_grp IN ("+(",".join("?" for _ in groups) or "NULL")+")",groups)]
                shared=self._shared_writer_list(c,live[2])
            def granted(op):
                return frozenset(x[0] for x in c.execute("SELECT g.compartment FROM grants g JOIN compartments c ON c.id=g.compartment WHERE c.state='active' AND g.operation=? AND ((g.type='user' AND g.subject=?) OR (g.type='group' AND g.subject IN ("+(",".join("?" for _ in groups) or "NULL")+")))",[op,p[0],*groups]))
            read,write=granted("read"),granted("write")
            base=frozenset(x[0] for x in c.execute("SELECT id FROM compartments WHERE kind='base' AND state='active'"))
            owned=frozenset(x[0] for x in c.execute("SELECT id FROM compartments WHERE kind='personal' AND state='active' AND stable_id=?",(p[0],)))
            projects=frozenset(x[0] for x in c.execute("SELECT id FROM compartments WHERE kind='project' AND state='active'"))
            group_cids=frozenset(x[0] for x in c.execute("SELECT id FROM compartments WHERE kind='group' AND state='active'"))
            scope=Scope(read|base,owned=read&owned)
            W=frozenset(write&read&(owned|projects|group_cids))
            basis={"mapping_version":state["mapping_version"],"acl_version":state["acl_version"],"binding_version":p[1]}
            return W,scope,basis,p[0],tuple(groups),shared
    @staticmethod
    def _shared_writer_list(c,generation):
        """The applied generation's `shared_writers` element: accounts None when the snapshot carries none.

        Rows count only while their marker names the applied generation, so rows that a different generation
        left behind (an older build applied later generations without resetting them) are never honoured.
        """
        if not c.execute("SELECT 1 FROM sqlite_master WHERE name='snapshot_elements'").fetchone():
            return SharedWriterList(generation,None)
        marker=c.execute("SELECT generation FROM snapshot_elements WHERE name='shared_writers'").fetchone()
        if not marker or marker[0]!=generation:
            return SharedWriterList(generation,None)
        return SharedWriterList(generation,frozenset(r[0] for r in c.execute("SELECT account FROM shared_writers WHERE scope=?",(ORGANISATION_SCOPE,))))
    WRITE_EVENT_FIELDS=("decision_id","op","phase","decision","reason","kf_code","jti","sub","account","proposal_id",
                        "target_compartment","audience_digest","content_sha256","kf_path_sha256","task","project","basis")
    @classmethod
    def check_write_event(cls,event):
        """The write ledger's closed enums and bounded fields (one check for both ledgers: this hash chain and the
        native target's rb_governor.ledger, governor_native.PgState)."""
        if set(event)-set(cls.WRITE_EVENT_FIELDS):raise ValueError("unknown write event field")
        if event.get("op") not in WRITE_EVENT_OPS or event.get("phase") not in WRITE_EVENT_PHASES or event.get("decision") not in ("allow","deny") or event.get("reason") not in WRITE_EVENT_REASONS:raise ValueError("write event outside its closed enums")
        if event.get("kf_code") is not None and event["kf_code"] not in WRITE_EVENT_KF_CODES:raise ValueError("unknown kf code")
        if event.get("basis") is not None and event["basis"] not in BASIS_KINDS:raise ValueError("unknown write basis")
        for k,v in event.items():
            if v is not None and not (isinstance(v,str) and len(v)<=256):raise ValueError("write event field "+k)
    def ledger_context(self):
        """The relay-side authority's acl_version and applied lifecycle generation, as a write ledger event records
        them (the native target's ledger records the same two values this chain does)."""
        try:
            with self.connect() as c:
                state=dict(c.execute("SELECT key,value FROM state"))
                has_lifecycle=c.execute("SELECT 1 FROM sqlite_master WHERE name='lifecycle'").fetchone()
                generation=c.execute("SELECT generation FROM lifecycle").fetchone()[0] if has_lifecycle else None
        except (sqlite3.Error,OSError):
            raise AuditUnavailable("write ledger unavailable") from None
        return {"acl_version":state["acl_version"],"generation":generation}
    def write_event(self,event,c=None):
        """Append one RB-11 write ledger event (kind `write`, schema 2: schema 1 plus `basis`) to the hash chain;
        fail closed.

        Closed enums for op, phase, decision, reason, kf_code and basis; every other field is a bounded string or
        None. A storage failure raises AuditUnavailable: the caller answers `unavailable` and, for the
        write-intent phase, never calls the Knowledge Fabric. Never touches mapping_version or acl_version.
        Rows written as schema 1 before E854 keep their bytes: the chain hashes each stored body as it is.
        """
        self.check_write_event(event)
        def append(conn):
            if not conn.in_transaction:conn.execute("BEGIN IMMEDIATE")
            state=dict(conn.execute("SELECT key,value FROM state"))
            has_lifecycle=conn.execute("SELECT 1 FROM sqlite_master WHERE name='lifecycle'").fetchone()
            generation=conn.execute("SELECT generation FROM lifecycle").fetchone()[0] if has_lifecycle else None
            body={"kind":"write","schema_version":WRITE_EVENT_SCHEMA,**{k:event.get(k) for k in self.WRITE_EVENT_FIELDS},
                  "acl_version":state["acl_version"],"generation":generation}
            return self.event(conn,body)
        try:
            if c is not None:return append(c)
            with self.connect() as conn:return append(conn)
        except (sqlite3.Error,OSError):
            raise AuditUnavailable("write ledger unavailable") from None
