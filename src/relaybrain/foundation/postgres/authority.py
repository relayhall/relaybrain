"""One-statement predispatch scope only; never a content-release authorization."""
from datetime import datetime
from collections.abc import Mapping
from uuid import UUID
from .protocols import AuthorityDenied, AuthorityUnavailable, Deployment, VerifiedClaims, PrefilterScope, FreshPrimaryTransaction

RESOLVE_SQL = """WITH tick AS MATERIALIZED (
 SELECT clock_timestamp() AS checked_at,
        NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off' AS ready
), ctx AS (
 SELECT d.*, p.principal_id, p.active AS principal_active, p.mapping_version AS binding_version
 FROM rb_authority.deployments d
 LEFT JOIN rb_authority.principal_bindings p ON p.deployment_id=d.id AND p.assertion_subject=%s
 WHERE d.id=%s::uuid AND d.issuer=%s AND d.audience=%s
), eligible AS (
 SELECT ctx.*, tick.checked_at FROM ctx CROSS JOIN tick
 WHERE tick.ready AND NOT ctx.denied AND ctx.authority_generation>0
 AND ctx.principal_active AND ctx.binding_version=ctx.mapping_epoch
 AND tick.checked_at<ctx.authority_expires_at
), op AS MATERIALIZED (
 SELECT %s::text AS val
), ids AS (
 SELECT DISTINCT c.id
 FROM eligible e CROSS JOIN op
 JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.state='active' AND c.kind<>'repository'
 JOIN rb_authority.compartment_grants g ON g.deployment_id=e.id AND g.compartment_id=c.id AND g.operation=op.val
 WHERE (g.subject_type='user' AND g.subject_id=e.principal_id)
 OR (g.subject_type='group' AND EXISTS (
  SELECT 1 FROM rb_authority.group_bindings gb
  WHERE gb.deployment_id=e.id AND gb.active AND gb.group_id=g.subject_id AND gb.assertion_group=ANY(%s::text[])
 ))
 UNION
 SELECT c.id
 FROM eligible e CROSS JOIN op
 JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.kind='base' AND c.state='active'
 WHERE op.val='read'
)
SELECT tick.ready, tick.checked_at, e.principal_id, e.mapping_epoch, e.binding_version,
 e.acl_epoch, e.authority_generation,
 ARRAY(SELECT id::text FROM ids ORDER BY id) AS compartment_ids,
 ARRAY(
  SELECT c.id::text
  FROM eligible e
  JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.kind='personal' AND c.state='active' AND c.stable_id=e.principal_id
  JOIN ids i ON i.id=c.id
  ORDER BY c.id
 ) AS owned_compartment_ids
FROM tick LEFT JOIN eligible e ON true
"""

def resolve_current(claims: VerifiedClaims, deployment: Deployment, transaction: FreshPrimaryTransaction, operation: str = "read") -> PrefilterScope:
    """Return immutable unaudited prefilter scope; missing mappings deny.

    Known eligible principal without grants returns empty IDs (or active base IDs on read).
    Write is only a structural schema operation, never native ingestion permission.
    This does not bridge legacy audit mapping counters or implement final authorization.
    """
    validate_claims(claims,deployment,operation)
    if getattr(transaction, "fresh", None) is not True or getattr(transaction, "isolation_level", None)!="read committed":
        raise AuthorityUnavailable("fresh primary transaction required")
    try:
        row=transaction.execute(RESOLVE_SQL, (claims.subject, deployment.id, deployment.issuer, deployment.audience, operation, list(claims.groups))).fetchone()
    except Exception:
        raise AuthorityUnavailable("authority query failed") from None
    return scope_from_row(row,deployment,operation)


def validate_claims(claims,deployment,operation="read"):
    if type(claims) is not VerifiedClaims or type(deployment) is not Deployment:
        raise AuthorityDenied("invalid identity context")
    if operation not in ("read", "write") or type(operation) is not str:
        raise AuthorityDenied("invalid operation")
    if any(type(v) is not str or not v for v in (claims.issuer, claims.audience, claims.subject, deployment.issuer, deployment.audience)):
        raise AuthorityDenied("invalid claims")
    if len(claims.subject)>256 or type(claims.groups) is not tuple or len(claims.groups)>256 or any(type(g) is not str or len(g)>256 for g in claims.groups):
        raise AuthorityDenied("invalid claims bounds")
    if claims.issuer!=deployment.issuer or claims.audience!=deployment.audience:
        raise AuthorityDenied("deployment binding")
    try:
        if type(deployment.id) is not str: raise ValueError()
        UUID(deployment.id)
    except ValueError:
        raise AuthorityDenied("deployment identity") from None


def scope_from_row(row,deployment,operation="read"):
    if not isinstance(row, Mapping) or row.get("ready") is not True:
        raise AuthorityUnavailable("primary unavailable")
    if row.get("principal_id") is None:
        raise AuthorityDenied("authority refused")
    try:
        epochs=[row[k] for k in ("mapping_epoch","binding_version","acl_epoch","authority_generation")]
        if any(type(v) is not int or v<0 for v in epochs) or epochs[3]==0 or epochs[0]!=epochs[1]: raise ValueError()
        principal=row["principal_id"]; checked=row["checked_at"]; ids=row["compartment_ids"]
        if type(principal) is not str or not principal or len(principal)>256: raise ValueError()
        if not isinstance(checked,datetime) or checked.tzinfo is None: raise ValueError()
        if not isinstance(ids,(list,tuple)) or any(type(i) is not str for i in ids): raise ValueError()
        normalized=tuple(str(UUID(i)) for i in ids)
        if len(normalized)!=len(set(normalized)): raise ValueError()
        raw_owned=row.get("owned_compartment_ids")
        if raw_owned is None:
            owned=()
        else:
            if not isinstance(raw_owned,(list,tuple)) or any(type(i) is not str for i in raw_owned): raise ValueError()
            owned=tuple(str(UUID(i)) for i in raw_owned)
            if len(owned)!=len(set(owned)) or not set(owned)<=set(normalized): raise ValueError()
    except (KeyError,TypeError,ValueError):
        raise AuthorityUnavailable("invalid authority result") from None
    return PrefilterScope(deployment.id,principal,normalized,epochs[0],epochs[1],epochs[2],epochs[3],checked,operation,owned_compartment_ids=owned)
