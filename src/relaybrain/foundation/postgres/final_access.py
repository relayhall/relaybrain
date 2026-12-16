"""Inactive trusted-fixture finalizer; no Guardian, transport or privileged role API.

Prepared bytes and verified identity are INTERNAL trusted adapter inputs. This
module does not authenticate them. Runtime integration and role admission remain
blocked; no caller may expose these constructors as an authorization endpoint.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import uuid4
import re as _re
from .access_encoding import (Head, access_body, event_digest, genesis, sha, digest,
    uuid, integer, require, result_fingerprint)
from .access_release import Envelope, Receipt
from .authority import resolve_current
from .protocols import Deployment, VerifiedClaims, AuthorityDenied, AuthorityUnavailable
from .lifecycle import _transaction, _one
from .native_repository import run_transient_retried
from .transaction_bridge import _Transaction
from . import owner_only

class AuditUnavailable(AuthorityUnavailable):
    """No content; audit outcome may be ambiguous, never recursively append."""

class CustodyOnly(AuthorityUnavailable):
    """Existing committed attempt is exhausted; never replay content."""
    def __init__(self, mismatch=False):
        self.mismatch=mismatch
        super().__init__("existing decision mismatch" if mismatch else "existing decision custody only")

class AuditedDenied(AuthorityDenied):
    audited=True
    def __init__(self, reason, decision_id):
        self.reason=reason; self.decision_id=decision_id
        super().__init__(reason)

@dataclass(frozen=True)
class Attempt:
    """Fixture preparation AFTER trusted existing Guardian verification/normalization."""
    decision_id: str
    request_hash: str
    tool: str
    assertion_hash: str
    claims: VerifiedClaims
    verified: tuple
    query_hash: str | None = None
    compartments: tuple = ()
    kinds: tuple = ()
    categories: tuple = ()
    expected_content_hash: str | None = None

    @classmethod
    def new(cls, **kwargs):
        return cls(decision_id=str(uuid4()), **kwargs)

    def validate(self):
        uuid(self.decision_id); digest(self.request_hash); digest(self.assertion_hash)
        require(self.tool in ("search","explain","get","request"),"final tool")
        require(type(self.claims) is VerifiedClaims,"verified claims seam")
        require(type(self.verified) is tuple and len(self.verified)==5,"verified identity")
        require(self.verified[0]==self.claims.subject and self.verified[2]==self.claims.issuer
            and self.verified[3]==self.claims.audience and self.verified[4]=="relayhall-core","identity binding")
        if self.query_hash is not None: digest(self.query_hash)
        if self.expected_content_hash is not None: digest(self.expected_content_hash)
        for values in (self.compartments,self.kinds,self.categories):
            require(type(values) is tuple and len(values)<=256 and len(set(values))==len(values),"narrowing")
        for value in self.compartments: uuid(value)
        require(all(k in ("code","docs","data") for k in self.kinds),"kind narrowing")
        require(all(type(k) is str and len(k)<=128 for k in self.categories),"category narrowing")

@dataclass(frozen=True)
class ExternalCandidateHead:
    """Trusted in-memory head metadata hydrated from external governed driver (e.g. KnowledgeFabricDriver)."""
    reference: str
    compartment: str
    content_hash: str
    total_bytes: int
    title: str
    label: str
    kind: str
    category: str
    owner_only: bool = False
    version: int = 1

    def to_head(self):
        return Head(
            self.reference, self.compartment, self.version, self.content_hash,
            self.total_bytes, self.title, self.label, self.kind, self.category,
        )


@dataclass(frozen=True)
class Prepared:
    """Single immutable response from trusted synthetic CAS/response preparation."""
    outcome: str
    heads: tuple
    body: bytes
    offset: int | None = None
    window: bytes | None = None
    status: str = "complete"
    reasons: tuple = ()
    external_heads: tuple = ()

    def __post_init__(self):
        require(
            type(self.external_heads) is tuple
            and all(type(h) is ExternalCandidateHead for h in self.external_heads)
            and len({h.reference for h in self.external_heads}) == len(self.external_heads),
            "external heads",
        )

    def fingerprint(self):
        return result_fingerprint(self.outcome,self.heads,self.body,offset=self.offset,
            window=self.window,status=self.status,reasons=self.reasons)

def _micros(value):
    require(isinstance(value,datetime) and value.tzinfo is not None,"primary timestamp")
    delta=value.astimezone(timezone.utc)-datetime(1970,1,1,tzinfo=timezone.utc)
    result=(delta.days*86400+delta.seconds)*1000000+delta.microseconds
    integer(result); return result

def _basis(scope, checked):
    return (scope.mapping_epoch,scope.binding_version,scope.acl_epoch,scope.generation,checked,"final")

def _tokens(scope, expiry, heads):
    return (scope.mapping_epoch,scope.binding_version,scope.acl_epoch,scope.generation,
        _micros(expiry),tuple(tuple(h.entry()) for h in heads))

def _existing(c, deployment, decision_id, repository=None):
    if repository is not None: return repository.existing(c,decision_id)
    return _one(c,"""SELECT request_fingerprint,decision,result_fingerprint FROM rb_access.decisions
        WHERE deployment_id=%s AND decision_id=%s""",(deployment,decision_id))

def _check_retry(row, request_hash, decision=None, result_hash=None):
    if row is not None:
        raise CustodyOnly(row["request_fingerprint"]!=request_hash
            or (decision is not None and (row["decision"]!=decision or row["result_fingerprint"]!=result_hash)))

_DOC_HEAD_REF = _re.compile(r"^doc/[0-9a-f]{32}(?:\.(?:text|transcript))?\Z")
CODEMAP_REF_PREFIXES = ("codemap/", "codemap:")
_DOC_CATEGORIES = ("relaybrain:document","relaybrain:document-text","relaybrain:document-transcript","relaybrain:large-media")

def _head(c,deployment,reference,repository=None):
    if repository is not None:
        row=repository.head(c,reference)
        if row is not None:
            # capability mode applies the direct-mode gate below by the same two keys (RB batch 2 leftover L3):
            # a governed document reference is served only while its original is live, not paused, not erased
            # (DD-4; document door 9.1), whatever category its head carries; a head with a document category is
            # served only under a governed document reference.
            governed=isinstance(reference,str) and _DOC_HEAD_REF.match(reference) is not None
            if row["category"] in _DOC_CATEGORIES and not governed:return None
            if governed:
                from .document_reads import readable_refs
                if not readable_refs(c,repository.deployment,repository.chain,[reference]):return None
    elif isinstance(reference,str) and _DOC_HEAD_REF.match(reference) is not None:
        row=_one(c,"""SELECT h.ref,h.compartment_id::text,h.publication_version,h.content_sha256,
            h.byte_length,h.title,c.label,h.kind,h.category,h.tombstoned,c.state
            FROM rb_publication.heads h JOIN rb_authority.compartments c
            ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
            JOIN rb_documents.documents d_orig
            ON d_orig.deployment_id=h.deployment_id
            AND d_orig.ref=CASE WHEN h.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\\.(text|transcript)$'
                THEN substring(h.ref from 1 for 36) ELSE h.ref END
            JOIN rb_publication.heads h_orig
            ON h_orig.deployment_id=d_orig.deployment_id AND h_orig.ref=d_orig.ref
            WHERE h.deployment_id=%s AND h.ref=%s
              AND NOT d_orig.tombstoned AND NOT d_orig.review_paused AND NOT d_orig.erased
              AND d_orig.compartment_id=h.compartment_id
              AND NOT h_orig.tombstoned AND h_orig.compartment_id=h.compartment_id
            FOR SHARE OF h, h_orig""",(deployment,reference))
    else:
        row=_one(c,"""SELECT h.ref,h.compartment_id::text,h.publication_version,h.content_sha256,
            h.byte_length,h.title,c.label,h.kind,h.category,h.tombstoned,c.state
            FROM rb_publication.heads h JOIN rb_authority.compartments c
            ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
            WHERE h.deployment_id=%s AND h.ref=%s FOR SHARE OF h""",(deployment,reference))
        if row is not None and row["category"] in _DOC_CATEGORIES:
            return None
    if row is None or row["tombstoned"] or row["state"]!="active": return None
    return Head(row["ref"],row["compartment_id"],row["publication_version"],row["content_sha256"],
        row["byte_length"],row["title"],row["label"],row["kind"],row["category"])

def register_synthetic_segment(connection,deployment,chain,manifest):
    """Owner fixture ONLY; caller supplies explicit custody manifest, no adoption."""
    previous=genesis(deployment,chain,manifest)
    with _transaction(connection) as c:
        c.execute("""INSERT INTO rb_access.chain_heads
            (deployment_id,chain_id,sequence,digest,segment_manifest_sha256)
            VALUES(%s,%s,0,%s,%s)""",(deployment,chain,bytes.fromhex(previous),bytes.fromhex(manifest)))

def publish_synthetic_head(connection,deployment,head,*,tombstoned=False):
    """Owner fixture entrypoint, not Write Governor or runtime capability."""
    uuid(deployment); require(type(head) is Head and type(tombstoned) is bool,"head")
    head.entry()
    with _transaction(connection) as c:
        require(_one(c,"SELECT id FROM rb_authority.deployments WHERE id=%s FOR UPDATE",(deployment,)) is not None,"deployment")
        old=_one(c,"SELECT publication_version FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
            (deployment,head.reference))
        if old is None:
            require(head.version==1,"initial publication")
            c.execute("""INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,publication_version,
                content_sha256,byte_length,title,kind,category,tombstoned)
                VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (deployment,head.reference,head.compartment,head.version,head.content_hash,head.total_bytes,
                 head.title,head.kind,head.category,tombstoned))
        else:
            require(head.version==old["publication_version"]+1,"publication increment")
            c.execute("""UPDATE rb_publication.heads SET compartment_id=%s,publication_version=%s,
                content_sha256=%s,byte_length=%s,title=%s,kind=%s,category=%s,tombstoned=%s
                WHERE deployment_id=%s AND ref=%s""",(head.compartment,head.version,head.content_hash,
                head.total_bytes,head.title,head.kind,head.category,tombstoned,deployment,head.reference))

def _insert(c, deployment_id, chain, sequence, decision_id, request_hash, tool,
            decision, reason, checked, result_hash, response_hash, response_length,
            body, previous, evhash, repository=None):
    if repository is not None:
        require(deployment_id==repository.deployment and chain==repository.chain,"repository binding")
        return repository.append(c,sequence,decision_id,request_hash,tool,decision,reason,checked,
            result_hash,response_hash,response_length,body,bytes.fromhex(previous),bytes.fromhex(evhash))
    c.execute("""INSERT INTO rb_access.decisions(deployment_id,chain_id,sequence,decision_id,
        request_fingerprint,tool,decision,reason,checked_at_us,result_fingerprint,response_sha256,
        response_length,body,previous_digest,digest)
        VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (deployment_id,chain,sequence,decision_id,request_hash,tool,decision,reason,checked,
         result_hash,response_hash,response_length,body,bytes.fromhex(previous),bytes.fromhex(evhash)))

def finalize(connection, deployment, chain, attempt, prepared, *, assertion_current, repository=None):
    """Acknowledge one owner-fixture transaction; never return bytes before commit.

    assertion_current is a trusted integration seam for same-token Guardian
    revalidation, NOT a client-supplied capability. Missing integration stays
    inactive. Any changed candidate conservatively refuses the whole result,
    avoiding post-hydration replacement or leaking hidden candidate counts.
    """
    require(type(deployment) is Deployment and type(attempt) is Attempt and type(prepared) is Prepared,"internal context")
    uuid(deployment.id); uuid(chain); attempt.validate()
    if repository is not None: require(repository.deployment==deployment.id and repository.chain==chain,"repository binding")
    result_hash=prepared.fingerprint()
    require((attempt.tool=="get") == (prepared.outcome in ("content","notModified","neighbourhood")),"outcome tool")
    require((attempt.tool=="request") == (prepared.outcome=="door"),"outcome tool")
    try:
        def _finalize_once(c):
            decision="allow"; reason="not_modified" if prepared.outcome=="notModified" else "allowed"
            receipt=None; tokens=None; checked=None; basis=None
            # Parent first, even before retries. Missing parent is a denial.
            parent=(repository.parent(c) if repository is not None else _one(c,"SELECT id FROM rb_authority.deployments WHERE id=%s FOR SHARE",(deployment.id,)))
            _check_retry(_existing(c,deployment.id,attempt.decision_id,repository),attempt.request_hash,decision,result_hash)
            scope=None
            if parent is None:
                decision="deny"; reason="authority_refused"
            else:
                initialized=(repository.parent(c) if repository is not None else _one(c,"SELECT initialized FROM rb_authority.lifecycle_checkpoints WHERE deployment_id=%s",(deployment.id,)))
                try:
                    if initialized is None or not initialized["initialized"]: raise AuthorityDenied()
                    scope=(repository.scope(c,attempt.claims,deployment) if repository is not None else resolve_current(attempt.claims,deployment,_Transaction(c)))
                    codemap_scope=None
                    if any(h.reference.startswith(CODEMAP_REF_PREFIXES) for h in prepared.heads):
                        from types import SimpleNamespace
                        codemap_scope=(repository.codemap_scope(c,attempt.claims,deployment) if repository is not None else SimpleNamespace(compartment_ids=(), owned_compartment_ids=()))
                    ext_map={h.reference:h for h in prepared.external_heads}
                    native_heads={}
                    for candidate in sorted(prepared.heads,key=lambda h:h.reference):
                        is_codemap = candidate.reference.startswith(CODEMAP_REF_PREFIXES)
                        active_scope = codemap_scope if is_codemap else scope
                        if not (is_codemap or candidate.reference.startswith("kf:") or candidate.reference in ext_map):
                            native_heads[candidate.reference]=_head(c,deployment.id,candidate.reference,repository)
                    # E1439 (1): batch imported private object check across all native candidates in one query.
                    hidden_native=owner_only.hidden_heads(
                        c,deployment.id,chain if repository is not None else None,
                        [h for h in native_heads.values() if h is not None],scope)
                    by_ref={}
                    for candidate in sorted(prepared.heads,key=lambda h:h.reference):
                        is_codemap = candidate.reference.startswith(CODEMAP_REF_PREFIXES)
                        active_scope = codemap_scope if is_codemap else scope
                        if is_codemap or candidate.reference.startswith("kf:") or candidate.reference in ext_map:
                            ext=ext_map.get(candidate.reference)
                            owned=getattr(active_scope,"owned_compartment_ids",())
                            if ext is None or (ext.owner_only and candidate.compartment not in owned):
                                current=None
                            else:
                                current=ext.to_head()
                        else:
                            current=native_heads[candidate.reference]
                            if current is not None and current.reference in hidden_native:
                                current=None
                        # Missing, erased, unreadable and filtered refs share one refusal.
                        # Check CURRENT scope/labels before exposing an authorized mismatch.
                        if (current is None or current.compartment not in active_scope.compartment_ids
                            or candidate.compartment not in active_scope.compartment_ids
                            or (attempt.compartments and current.compartment not in attempt.compartments)
                            or (attempt.kinds and current.kind not in attempt.kinds)
                            or (attempt.categories and current.category not in attempt.categories)):
                            decision="deny"; reason="content_refused"; break
                        if current!=candidate or (attempt.expected_content_hash is not None
                            and current.content_hash!=attempt.expected_content_hash):
                            decision="deny"; reason="content_changed"; break
                        by_ref[candidate.reference]=current
                except AuthorityDenied:
                    decision="deny"; reason="authority_refused"
            # Chain last; all late checks occur after any wait here.
            chainrow=repository.chain_head(c) if repository is not None else _one(c,"SELECT sequence,encode(digest,'hex') AS digest FROM rb_access.chain_heads WHERE deployment_id=%s AND chain_id=%s FOR UPDATE",(deployment.id,chain))
            if chainrow is None: raise AuditUnavailable("missing configured access segment")
            _check_retry(_existing(c,deployment.id,attempt.decision_id,repository),attempt.request_hash,decision,
                result_hash if decision=="allow" else None)
            if parent is not None:
                observation=repository.observation(c,attempt.claims.subject) if repository is not None else _one(c,"""SELECT d.mapping_epoch,d.acl_epoch,d.authority_generation,d.denied,
                    d.authority_expires_at,p.mapping_version,clock_timestamp() AS checked_at
                    FROM rb_authority.deployments d LEFT JOIN rb_authority.principal_bindings p
                    ON p.deployment_id=d.id AND p.assertion_subject=%s WHERE d.id=%s""",
                    (attempt.claims.subject,deployment.id))
                checked=_micros(observation["checked_at"])
                basis=(observation["mapping_epoch"],observation["mapping_version"],observation["acl_epoch"],
                    observation["authority_generation"],checked,"denial")
                if decision=="allow":
                    if observation["denied"] or observation["checked_at"]>=observation["authority_expires_at"]:
                        decision="deny"; reason="authority_refused"
                    elif assertion_current() is not True:
                        decision="deny"; reason="assertion_invalid"
                    else:
                        basis=_basis(scope,checked)
                        tokens=_tokens(scope,observation["authority_expires_at"],prepared.heads)
            sequence=chainrow["sequence"]+1
            allowed=tuple(h.reference for h in prepared.heads) if decision=="allow" else ()
            body=access_body(deployment.id,chain,sequence,attempt.decision_id,attempt.request_hash,
                attempt.tool,decision,reason,checked,attempt.verified,attempt.query_hash,allowed,basis,
                result_hash if decision=="allow" else None,sha(prepared.body) if decision=="allow" else None,
                len(prepared.body) if decision=="allow" else None)
            evhash=event_digest(deployment.id,chain,sequence,chainrow["digest"],body)
            _insert(c,deployment.id,chain,sequence,attempt.decision_id,attempt.request_hash,
                attempt.tool,decision,reason,checked,result_hash if decision=="allow" else None,
                sha(prepared.body) if decision=="allow" else None,len(prepared.body) if decision=="allow" else None,
                body,chainrow["digest"],evhash,repository=repository)
            if decision=="allow":
                last=(repository.fresh(c) if repository is not None else _one(c,"SELECT clock_timestamp()<authority_expires_at AS fresh FROM rb_authority.deployments WHERE id=%s",(deployment.id,)))
                if last is None or last["fresh"] is not True:
                    raise AuditUnavailable("expired after append; rollback decision")
                receipt=Receipt(deployment.id,chain,attempt.decision_id,sequence,evhash,
                    attempt.request_hash,result_hash,sha(prepared.body),len(prepared.body))
            return decision,reason,receipt,tokens
        decision,reason,receipt,tokens=run_transient_retried(connection,_finalize_once,transaction=_transaction)
        # Only reached following unequivocally successful transaction exit.
    except CustodyOnly:
        raise
    except Exception:
        raise AuditUnavailable("final transaction unavailable; suppress content") from None
    if decision=="deny": raise AuditedDenied(reason,attempt.decision_id)
    return Envelope._committed(prepared.body,receipt,tokens,attempt.assertion_hash)

def lookup_custody(connection,deployment,decision_id, *, repository=None):
    """Read-only reconciliation; this result never authorizes release."""
    if repository is not None: require(repository.deployment==deployment,"repository binding")
    uuid(deployment); uuid(decision_id)
    return run_transient_retried(connection,lambda c:_existing(c,deployment,decision_id,repository),transaction=_transaction)


def confirm_current(connection, deployment, attempt, prepared, envelope, *, monotonic_ns, repository=None):
    """Bounded fresh-primary post-ack confirmation, no new authorization event."""
    from .access_release import Confirmation
    require(type(envelope) is Envelope and type(attempt) is Attempt and type(prepared) is Prepared,"confirmation seam")
    attempt.validate()
    if repository is not None: require(repository.deployment==deployment.id and repository.chain==envelope.receipt.chain,"repository binding")
    require(envelope.receipt.deployment==deployment.id and envelope.receipt.decision_id==attempt.decision_id
        and envelope.receipt.request_hash==attempt.request_hash
        and envelope.receipt.result_hash==prepared.fingerprint(),"confirmation binding")
    marks=[0,0]
    def _mark_before():marks[0]=monotonic_ns()
    def _mark_after():marks[1]=monotonic_ns()
    def _confirm_once(c):
        if (repository.parent(c) if repository is not None else _one(c,"SELECT id FROM rb_authority.deployments WHERE id=%s FOR SHARE",(deployment.id,))) is None:
            raise AuthorityUnavailable("confirmation missing deployment")
        checkpoint=(repository.parent(c) if repository is not None else _one(c,"SELECT initialized FROM rb_authority.lifecycle_checkpoints WHERE deployment_id=%s",(deployment.id,)))
        if checkpoint is None or not checkpoint["initialized"]:
            raise AuthorityUnavailable("confirmation lifecycle unavailable")
        scope=(repository.scope(c,attempt.claims,deployment) if repository is not None else resolve_current(attempt.claims,deployment,_Transaction(c)))
        codemap_scope=None
        if any(h.reference.startswith(CODEMAP_REF_PREFIXES) for h in prepared.heads):
            from types import SimpleNamespace
            codemap_scope=(repository.codemap_scope(c,attempt.claims,deployment) if repository is not None else SimpleNamespace(compartment_ids=(), owned_compartment_ids=()))
        ext_map={h.reference:h for h in prepared.external_heads}
        native_confirm=[]
        for head in sorted(prepared.heads,key=lambda h:h.reference):
            is_codemap=head.reference.startswith(CODEMAP_REF_PREFIXES)
            active_scope=codemap_scope if is_codemap else scope
            owned=getattr(active_scope,"owned_compartment_ids",())
            if head.compartment not in active_scope.compartment_ids:
                raise AuthorityUnavailable("confirmation publication changed")
            if is_codemap or head.reference.startswith("kf:") or head.reference in ext_map:
                ext=ext_map.get(head.reference)
                if ext is None or ext.to_head()!=head or (ext.owner_only and head.compartment not in owned):
                    raise AuthorityUnavailable("confirmation publication changed")
            else:
                if _head(c,deployment.id,head.reference,repository)!=head:
                    raise AuthorityUnavailable("confirmation publication changed")
                native_confirm.append(head)
        if native_confirm and owner_only.hidden_heads(
                c,deployment.id,repository.chain if repository is not None else None,native_confirm,scope):
            raise AuthorityUnavailable("confirmation publication changed")
        row=(repository.observation(c,attempt.claims.subject) if repository is not None else _one(c,"SELECT authority_expires_at,clock_timestamp() AS checked_at FROM rb_authority.deployments WHERE id=%s",(deployment.id,)))
        if row["checked_at"]>=row["authority_expires_at"]: raise AuthorityUnavailable("confirmation expired")
        p=_micros(row["checked_at"])*1000
        expiry=_micros(row["authority_expires_at"])*1000
        tokens=_tokens(scope,row["authority_expires_at"],prepared.heads)
        return p,expiry,tokens
    p,expiry,tokens=run_transient_retried(connection,_confirm_once,transaction=_transaction,
        before=_mark_before,after=_mark_after)
    return Confirmation(marks[0],marks[1],p,expiry,tokens)


def deny_request(connection, deployment, chain, decision_id, request_hash, tool, reason,
                 *, verified=(None,)*5, query_hash=None, evaluate=False, repository=None):
    """Private request-owner denial seam. No arbitrary event or verified-input API."""
    if repository is not None: require(repository.deployment==deployment.id and repository.chain==chain,"repository binding")
    uuid(deployment.id);uuid(chain);uuid(decision_id);digest(request_hash)
    try:
        def _deny_once(c):
            checked=None;basis=None
            # Only evaluate current authority when verified adapter admission succeeded.
            if evaluate:
                row=repository.observation(c,verified[0]) if repository is not None else _one(c,"""SELECT d.mapping_epoch,d.acl_epoch,d.authority_generation,
                    p.mapping_version,clock_timestamp() AS checked_at FROM rb_authority.deployments d
                    LEFT JOIN rb_authority.principal_bindings p
                    ON p.deployment_id=d.id AND p.assertion_subject=%s
                    WHERE d.id=%s FOR SHARE OF d""",(verified[0],deployment.id))
                if row is not None:
                    checked=_micros(row["checked_at"])
                    basis=(row["mapping_epoch"],row["mapping_version"],row["acl_epoch"],
                        row["authority_generation"],checked,"unavailable" if reason=="store_unavailable" else "denial")
            h=repository.chain_head(c) if repository is not None else _one(c,"SELECT sequence,encode(digest,'hex') AS digest FROM rb_access.chain_heads WHERE deployment_id=%s AND chain_id=%s FOR UPDATE",(deployment.id,chain))
            if h is None:raise AuditUnavailable("missing configured segment")
            _check_retry(_existing(c,deployment.id,decision_id,repository),request_hash,"deny",None)
            seq=h["sequence"]+1
            body=access_body(deployment.id,chain,seq,decision_id,request_hash,tool,"deny",reason,
                checked,verified,query_hash,(),basis)
            evhash=event_digest(deployment.id,chain,seq,h["digest"],body)
            _insert(c,deployment.id,chain,seq,decision_id,request_hash,tool,"deny",reason,
                checked,None,None,None,body,h["digest"],evhash,repository=repository)
            return {"decision_id":decision_id,"sequence":seq,"digest":evhash,"decision":"deny"}
        return run_transient_retried(connection,_deny_once,transaction=_transaction)
    except CustodyOnly:raise
    except Exception:raise AuditUnavailable("denial unavailable; no recursive append") from None
