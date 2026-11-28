"""Source channel and caller attestation are separate boundaries."""
import hashlib, json, re, secrets, time, threading
import jwt
from .control import Denied

# RB-11 Governor v0 (C.3): writes carry their OWN assertion type. A read assertion never authorises a
# write (this verifier requires WRITE_TYP) and a write assertion never authorises a read (the read
# verifier below requires the read typ).
WRITE_TYP = "rh-knowledge-write-assertion+jwt"
WRITE_OPS = ("propose", "preview", "commit")
WRITE_KINDS = ("note", "document")
_WRITE_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_WRITE_HEX64 = re.compile(r"[0-9a-f]{64}")

class VerifiedClaims(dict):
    def __init__(self,claims):
        super().__init__(claims)
        self.authority_context=None
        self.audit_query=None

class AssertionRefused(ValueError):
    """Pure verification refusal; audit ownership belongs to the caller."""

def _verify_assertion(assertion, keys, issuer, audience):
    try:
        h=jwt.get_unverified_header(assertion)
        if h.get("alg")!="EdDSA" or h.get("typ")!="rh-knowledge-assertion+jwt" or h.get("kid") not in keys: raise ValueError()
        a=jwt.decode(assertion,keys[h["kid"]],algorithms=["EdDSA"],issuer=issuer,audience=audience,leeway=10,options={"require":["sub","iat","nbf","exp","jti","iss","aud"]})
        if a.get("act")!="relayhall-core" or not isinstance(a["sub"],str) or not a["sub"] or not isinstance(a.get("grp"),list) or len(a["grp"])>256 or any(not isinstance(g,str) or len(g)>256 for g in a["grp"]): raise ValueError()
        if any(type(a[k]) is not int for k in ("iat","nbf","exp")) or not 0<a["exp"]-a["iat"]<=60 or a["nbf"]!=a["iat"]-10: raise ValueError()
        if "adm" in a and type(a["adm"]) is not bool: raise ValueError()
        return a
    except Exception:
        raise AssertionRefused() from None

def _verify_write_assertion(assertion, keys, issuer, audience, op):
    """Every check of _verify_assertion with the write typ, plus the write claims (C.3 + DD-2 §3.3, §7.5):
    op equals the endpoint's verb; tsk and prj both present or both absent, lowercase UUIDs, never null;
    jti a non-empty string of at most 256 characters (the write-side replay set keys on it);
    knd in {'note', 'document'} (absent defaults to 'note');
    dsh (64-hex) and dln (int >= 1) both present or both absent, only on document propose;
    rel (bool) only on document propose."""
    try:
        h=jwt.get_unverified_header(assertion)
        if h.get("alg")!="EdDSA" or h.get("kid") not in keys: raise ValueError()
        if h.get("typ")!=WRITE_TYP: raise ValueError()
        a=jwt.decode(assertion,keys[h["kid"]],algorithms=["EdDSA"],issuer=issuer,audience=audience,leeway=10,options={"require":["sub","iat","nbf","exp","jti","iss","aud"]})
        if a.get("act")!="relayhall-core" or not isinstance(a["sub"],str) or not a["sub"] or not isinstance(a.get("grp"),list) or len(a["grp"])>256 or any(not isinstance(g,str) or len(g)>256 for g in a["grp"]): raise ValueError()
        if any(type(a[k]) is not int for k in ("iat","nbf","exp")) or not 0<a["exp"]-a["iat"]<=60 or a["nbf"]!=a["iat"]-10: raise ValueError()
        if not isinstance(a["jti"],str) or not 0<len(a["jti"])<=256: raise ValueError()
        if op not in WRITE_OPS: raise ValueError()
        if a.get("op")!=op: raise ValueError()
        if ("tsk" in a)!=("prj" in a): raise ValueError()
        if "tsk" in a and not all(isinstance(a[k],str) and _WRITE_UUID.fullmatch(a[k]) for k in ("tsk","prj")): raise ValueError()
        if "via" in a and not isinstance(a["via"],str): raise ValueError()
        knd_explicit = "knd" in a
        knd = a.get("knd", "note")
        if type(knd) is not str or knd not in WRITE_KINDS: raise ValueError()
        a["knd"] = knd
        a["_knd_explicit"] = knd_explicit
        if ("dsh" in a) != ("dln" in a): raise ValueError()
        if "dsh" in a:
            if knd != "document" or op != "propose": raise ValueError()
            if not isinstance(a["dsh"], str) or not _WRITE_HEX64.fullmatch(a["dsh"]): raise ValueError()
            if type(a["dln"]) is not int or a["dln"] < 1: raise ValueError()
        if "rel" in a:
            if knd != "document" or op != "propose" or type(a["rel"]) is not bool: raise ValueError()
        return a
    except Exception:
        raise AssertionRefused() from None

# NM D-4 (E785 Q2 = B, E794): a signed erasure order is the core's third use of the knowledge assertion keyset,
# under its OWN type. The read and write verifiers above pin their own typ, so an order never passes as an
# assertion; this verifier pins the order typ, so an assertion never passes as an order.
ERASURE_ORDER_TYP = "rh-knowledge-erasure-order+jwt"
ORDER_LEEWAY_SECONDS = 10
# New Question 1 = A (E794): an order is valid for 7 days after the decision. A replaced key id stays pinned at
# RelayBrain for the lifetime plus the leeway, so every order it signed still verifies until it has expired.
ORDER_LIFETIME_SECONDS = 7 * 24 * 3600
ORDER_KEY_PIN_SECONDS = ORDER_LIFETIME_SECONDS + ORDER_LEEWAY_SECONDS
ORDER_CLAIMS = frozenset(("iss", "act", "aud", "rid", "src", "rsh", "iat", "nbf", "exp", "jti"))
# The closed list of verification refusals (design section 1.6, "Verification failures").
ORDER_REFUSALS = ("order unsigned", "order type", "order key unknown", "order signature", "order issuer",
                  "order audience", "order claims", "order source mismatch", "order not yet valid", "order expired")
_ORDER_JWS = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_ORDER_HEX64 = re.compile(r"[0-9a-f]{64}")
_ORDER_JTI = re.compile(r"[A-Za-z0-9_-]{24}")     # 18 random bytes, base64url without padding
_ORDER_MAX_BYTES = 8192

class OrderRefused(ValueError):
    """One code of ORDER_REFUSALS; never carries the token or a claim value."""
    def __init__(self, code):
        if code not in ORDER_REFUSALS: raise ValueError("unknown order refusal")
        super().__init__(code)
        self.code = code

class OrderExpired(OrderRefused):
    """Every other check passed and the order is past exp (with the leeway). The caller may still resume a run the
    erasure journal already holds for this rid; it carries the verified kid and claims for that."""
    def __init__(self, kid, claims):
        super().__init__("order expired")
        self.kid, self.claims = kid, claims

def verify_erasure_order(token, keys, issuer, audience, *, now=None):
    """Verify a core-signed erasure order (compact JWS) against the pinned keys. Returns (kid, claims) or raises
    OrderRefused. Expiry is checked LAST, so OrderExpired means every other check passed."""
    if not isinstance(token, str) or len(token) > _ORDER_MAX_BYTES or not _ORDER_JWS.fullmatch(token):
        raise OrderRefused("order unsigned")
    try:
        h = jwt.get_unverified_header(token)
    except Exception:
        raise OrderRefused("order unsigned") from None
    if h.get("typ") != ERASURE_ORDER_TYP: raise OrderRefused("order type")
    if h.get("alg") != "EdDSA": raise OrderRefused("order signature")
    kid = h.get("kid")
    if not isinstance(kid, str) or kid not in keys: raise OrderRefused("order key unknown")
    try:
        a = jwt.decode(token, keys[kid], algorithms=["EdDSA"], issuer=issuer, audience=audience,
                       leeway=ORDER_LEEWAY_SECONDS,
                       options={"require": sorted(ORDER_CLAIMS), "verify_exp": False, "verify_nbf": False,
                                "verify_iat": False})
    except jwt.InvalidSignatureError:
        raise OrderRefused("order signature") from None
    except jwt.InvalidIssuerError:
        raise OrderRefused("order issuer") from None
    except jwt.InvalidAudienceError:
        raise OrderRefused("order audience") from None
    except (jwt.MissingRequiredClaimError, jwt.DecodeError):
        raise OrderRefused("order claims") from None
    except Exception:
        raise OrderRefused("order signature") from None
    if not isinstance(a, dict) or set(a) != ORDER_CLAIMS: raise OrderRefused("order claims")
    if a["act"] != "relayhall-core" or type(a["iss"]) is not str or type(a["aud"]) is not str:
        raise OrderRefused("order claims")
    if type(a["src"]) is not str: raise OrderRefused("order claims")
    if a["src"] != a["aud"]: raise OrderRefused("order source mismatch")
    if type(a["rid"]) is not str or not _WRITE_UUID.fullmatch(a["rid"]): raise OrderRefused("order claims")
    if type(a["rsh"]) is not str or not _ORDER_HEX64.fullmatch(a["rsh"]): raise OrderRefused("order claims")
    if type(a["jti"]) is not str or not _ORDER_JTI.fullmatch(a["jti"]): raise OrderRefused("order claims")
    if any(type(a[k]) is not int for k in ("iat", "nbf", "exp")): raise OrderRefused("order claims")
    if a["nbf"] != a["iat"] - ORDER_LEEWAY_SECONDS: raise OrderRefused("order claims")
    if not 0 < a["exp"] - a["iat"] <= ORDER_LIFETIME_SECONDS: raise OrderRefused("order claims")
    now = time.time() if now is None else now
    if a["nbf"] > now + ORDER_LEEWAY_SECONDS: raise OrderRefused("order not yet valid")
    if a["exp"] <= now - ORDER_LEEWAY_SECONDS: raise OrderExpired(kid, dict(a))
    return kid, dict(a)

class Guardian:
    def __init__(self, control, public_keys, issuer, audience, channel_secret, *, channel_sink=None):
        if not channel_secret or not public_keys: raise ValueError("pinned channel and keys required")
        self.control,self.keys,self.issuer,self.audience,self.secret=control,public_keys,issuer,audience,channel_secret
        self._channel_sink=channel_sink
        self._channel_lock=threading.Lock()
        self._channel_next=0.0
        self._channel_pending=0
    def audit(self,tool,decision,reason,claims=None,query=None,refs=()):
        verified=claims if isinstance(claims,VerifiedClaims) else None
        return self.control.audit(tool,decision,reason,verified,query if query is not None else (verified.audit_query if verified else None),refs,verified.authority_context if verified else None)
    def channel(self,value):
        raw=value.encode("utf-8") if isinstance(value,str) else value
        if not isinstance(raw,bytes) or not secrets.compare_digest(raw, ("Bearer "+self.secret).encode("utf-8")):
            if self._channel_sink is not None:
                try:self._channel_sink.reject()
                except Exception:pass  # Sink outage cannot permit the channel.
                raise Denied(audited=False)
            # A fixed global budget has no attacker-controlled key/cardinality.
            # Never wait for the authority DB lock on the pre-authentication path.
            with self._channel_lock:
                self._channel_pending=min(2**63-1,self._channel_pending+1)
                now=time.monotonic()
                if now>=self._channel_next:
                    self._channel_next=now+60
                    try:
                        self.control.audit("channel","deny","channel_refused",channel_count=self._channel_pending)
                    except Exception:
                        pass # Still refuse; retain the bounded pending count for the next sample.
                    else:
                        self._channel_pending=0
            raise Denied(audited=True)
    def verify(self,assertion,tool="verify"):
        try:
            return VerifiedClaims(_verify_assertion(assertion,self.keys,self.issuer,self.audience))
        except Exception:
            self.audit(tool,"deny","assertion_invalid")
            raise Denied(audited=True) from None
    def verify_write(self,assertion,op):
        """Pure write-assertion verification (raises AssertionRefused). The Governor owns the write ledger
        event for a refusal, so nothing is appended to the read audit here."""
        return VerifiedClaims(_verify_write_assertion(assertion,self.keys,self.issuer,self.audience,op))
    def scope(self,a,tool="authorize"):
        try:
            scope,basis=self.control.authority(a,with_context=True)
            if isinstance(a,VerifiedClaims):a.authority_context=basis
            return scope
        except Denied:
            self.audit(tool,"deny","authority_refused",a)
            raise Denied(audited=True) from None

def admits(scope,row):
    """The one release predicate for every store path (CAS revisions and external stores).

    row[0] is the compartment the row belongs to. A row marked owner_only (external private
    content) is released only from the caller's own personal compartment (scope.owned); for every
    other row this is exactly the historical `row[0] in scope` check.
    """
    if row is None or row[0] not in scope:return False
    return not getattr(row,"owner_only",False) or row[0] in getattr(scope,"owned",frozenset())

def filter_normalize(f):
    if not isinstance(f,dict) or f.get("version")!=2 or "kinds" not in f: raise ValueError("invalid filter")
    out={"version":2}
    for field,allowed,cap in [("kinds",{"code","docs","data"},3),("categories",None,32)]:
        if field not in f: continue
        v=f[field]
        if not isinstance(v,list) or not 1<=len(v)<=256 or any(not isinstance(x,str) or not x or len(x)>128 for x in v): raise ValueError("invalid filter")
        if allowed and any(x not in allowed for x in v): raise ValueError("invalid filter")
        v=sorted(set(v))
        if len(v)>cap: raise ValueError("invalid filter")
        out[field]=v
    return out

def fence(text):
    sentinel="rb_"+secrets.token_hex(12)
    return "BEGIN_UNTRUSTED_"+sentinel+"\n"+text+"\nEND_UNTRUSTED_"+sentinel
