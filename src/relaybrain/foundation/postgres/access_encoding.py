"""Inactive access-v3 canonical custody encoding. Never authenticates a caller."""
from dataclasses import dataclass
import hashlib
import json
import re
from uuid import UUID

MAX_INT = 2**63-1
TOOLS = frozenset(("channel","verify","authorize","search","explain","get","request"))
REASONS = frozenset(("allowed","empty_scope","no_entitled_store","not_modified",
    "channel_refused","assertion_invalid","authority_refused","content_refused",
    "content_changed","invalid_request","store_unavailable","internal_error"))

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def integer(value):
    require(type(value) is int and 0 <= value <= MAX_INT, "integer bounds")
    return str(value)

def scalar(value, maximum=None):
    require(type(value) is str and not any(0xd800 <= ord(c) <= 0xdfff for c in value), "Unicode scalar")
    require(maximum is None or len(value) <= maximum, "string bounds")
    return value

def uuid(value):
    require(type(value) is str and str(UUID(value)) == value, "canonical UUID")
    return value

def digest(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None, "SHA256")
    return value

def ref(value):
    require(type(value) is str and 1 <= len(value) <= 512 and re.fullmatch(r"[ -;=?-_a-~]+", value, re.ASCII), "wire ref")
    return value

def sha(value):
    require(type(value) is bytes, "immutable bytes")
    return hashlib.sha256(value).hexdigest()

def canonical(value):
    def check(v):
        if type(v) is list:
            for item in v: check(item)
        elif type(v) is str: scalar(v)
        elif v is None or type(v) is bool: pass
        elif type(v) is int: require(v in (1,2,3), "only protocol constants are JSON integers")
        else: raise ValueError("canonical primitive")
    require(type(value) is list, "canonical array")
    check(value)
    return json.dumps(value, ensure_ascii=False, separators=(",",":"), allow_nan=False).encode("utf-8")

def fingerprint(domain, value):
    return sha(domain + b"\0" + canonical(value))

def genesis(deployment, chain, manifest):
    return sha(b"RBACCESS3-GENESIS\0" + UUID(uuid(deployment)).bytes + UUID(uuid(chain)).bytes + bytes.fromhex(digest(manifest)))

def event_digest(deployment, chain, sequence, previous, body):
    integer(sequence); require(sequence > 0, "sequence")
    require(type(body) is bytes and len(body) <= 65536, "body bytes")
    return sha(b"RBACCESS3\0" + UUID(uuid(deployment)).bytes + UUID(uuid(chain)).bytes
        + sequence.to_bytes(8,"big") + bytes.fromhex(digest(previous)) + len(body).to_bytes(8,"big") + body)

def invalid_request(deployment, tool, captured, truncated):
    require(tool in TOOLS and type(captured) is bytes and len(captured) <= 65537 and type(truncated) is bool, "bounded capture")
    return fingerprint(b"RBINVALIDREQUEST1", [uuid(deployment),tool,sha(captured),integer(len(captured)),truncated])

def request_fingerprint(deployment, tool, assertion, filter_hash, *, query=None, limit=8,
                        reference=None, compartment=None, limit_bytes=None, offset=0,
                        content_hash=None, if_none_match=None):
    """Trusted seam AFTER existing source-schema and filter normalization."""
    require(tool in ("search","explain","get"), "source tool")
    scalar(assertion); require(bool(assertion), "assertion")
    if tool == "get":
        ref(reference); uuid(compartment)
        require(query is None and type(limit_bytes) is int and 1 <= limit_bytes <= 262144, "GET fields")
        require(type(offset) is int and 0 <= offset <= 9007199254740991, "offset")
        require(not offset or content_hash is not None, "continuation hash")
        require(not (offset and if_none_match is not None), "conditional continuation")
        for h in (content_hash, if_none_match):
            if h is not None: digest(h)
        fields=[None,None,reference,compartment,integer(limit_bytes),integer(offset),content_hash,if_none_match]
    else:
        scalar(query); require(type(limit) is int and 1 <= limit <= 25, "search limit")
        require(all(v is None for v in (reference,compartment,limit_bytes,content_hash,if_none_match)) and offset == 0, "search fields")
        fields=[sha(query.encode()),integer(limit),None,None,None,None,None,None]
    return fingerprint(b"RBREQUEST1",[uuid(deployment),tool,2,sha(assertion.encode()),digest(filter_hash),*fields])

def neighbourhood_fingerprint(deployment, assertion, filter_hash, *, reference, compartment, depth, after=None):
    """The request fingerprint of a note neighbourhood read (notes design v1.2 section 6). Its own domain, so it can
    never equal a get's; the decision is audited as tool 'get' (section 6: no access-audit change)."""
    scalar(assertion); require(bool(assertion), "assertion")
    ref(reference); uuid(compartment)
    require(type(depth) is int and 1 <= depth <= 2, "depth")
    if after is not None:
        require(type(after) is tuple and len(after) == 2 and type(after[0]) is int and 1 <= after[0] <= depth, "cursor")
        ref(after[1])
    cursor = None if after is None else [integer(after[0]), after[1]]
    return fingerprint(b"RBNEIGHBOURHOOD1", [uuid(deployment), "get", 2, sha(assertion.encode()), digest(filter_hash),
        reference, compartment, integer(depth), cursor])

@dataclass(frozen=True)
class Head:
    reference: str
    compartment: str
    version: int
    content_hash: str
    total_bytes: int
    title: str
    label: str
    kind: str
    category: str

    def entry(self):
        ref(self.reference); uuid(self.compartment); integer(self.version)
        require(self.version > 0, "publication version")
        # ATTACHMENT_MAX_BYTES (64 MiB) for governed kf:attachment external objects; CAS/publication heads remain capped at 16 MiB.
        max_bytes = 268435456 if self.category == "relaybrain:large-media" else (67108864 if self.category == "kf:attachment" else 16777216)
        integer(self.total_bytes); require(self.total_bytes <= max_bytes, "document cap")
        scalar(self.title, 1024); scalar(self.label,256); scalar(self.category,128)
        require(self.kind in ("code","docs","data"), "kind")
        return [self.reference,self.compartment,integer(self.version),digest(self.content_hash),
            integer(self.total_bytes),sha(self.title.encode()),sha(self.label.encode()),self.kind,self.category]

def result_fingerprint(outcome, heads, body, *, offset=None, window=None, status="complete", reasons=()):
    require(type(heads) is tuple and all(type(h) is Head for h in heads), "immutable heads")
    require(outcome in ("results","content","notModified","neighbourhood","door"), "outcome")
    require(len(heads) <= 25 and len({h.reference for h in heads}) == len(heads), "result refs")
    require(type(body) is bytes and len(body) <= (393216 if outcome in ("content","notModified","neighbourhood") else 262144), "response cap")
    require(status in ("complete","partial") and type(reasons) is tuple and len(reasons)<=4 and len(set(reasons))==len(reasons)
        and all(r in ("store-unavailable","deadline","acl-stale","ingest-stale") for r in reasons), "retrieval")
    require((status=="complete" and not reasons) or (status=="partial" and bool(reasons)), "retrieval reasons")
    if outcome=="content":
        require(len(heads)==1 and type(window) is bytes and len(window)<=262144, "content window")
        integer(offset); require(offset+len(window)<=heads[0].total_bytes, "window bounds")
        fields=[integer(offset),integer(len(window)),sha(window)]
    else:
        require(offset is None and window is None, "no window")
        require(outcome!="notModified" or (len(heads)==1 and status=="complete" and not reasons), "notModified")
        # A neighbourhood page releases its start note and its nodes (1..25 heads), always complete.
        require(outcome!="neighbourhood" or (len(heads)>=1 and status=="complete" and not reasons), "neighbourhood")
        fields=[None,None,None]
    return fingerprint(b"RBRESULT1",[outcome,[h.entry() for h in heads],*fields,status,list(reasons),sha(body),integer(len(body))])

def access_body(deployment, chain, sequence, decision_id, request_hash, tool, decision, reason,
                checked_at=None, verified=(None,)*5, query_hash=None, refs=(), basis=None,
                result_hash=None, response_hash=None, response_length=None):
    require(tool in TOOLS and decision in ("allow","deny") and reason in REASONS, "decision enums")
    require(type(verified) is tuple and len(verified)==5, "verified fields")
    identities=[]
    for value in verified:
        if value is None or (type(value) is str and len(value)>256): identities.append(None)
        else: identities.append(scalar(value,256))
    require(type(refs) is tuple and len(refs)<=25 and len(set(refs))==len(refs), "refs")
    for value in refs: ref(value)
    if query_hash is not None: digest(query_hash)
    checked = None if checked_at is None else integer(checked_at)
    if basis is not None:
        require(type(basis) is tuple and len(basis)==6 and basis[-1] in ("final","denial","unavailable"), "basis")
        require(basis[4]==checked_at, "basis checked time")
        encoded_basis=["postgresql",1,uuid(deployment),*[None if v is None else integer(v) for v in basis[:5]],basis[-1]]
    else: encoded_basis=None
    if decision=="allow":
        require(reason in ("allowed","empty_scope","no_entitled_store","not_modified"), "allow reason")
        require(basis is not None and basis[-1]=="final" and all(v is not None for v in basis[:5]), "final basis")
        digest(result_hash); digest(response_hash); integer(response_length)
        require(response_length <= (393216 if tool=="get" else 262144), "response length")
    else:
        require(reason not in ("allowed","empty_scope","no_entitled_store","not_modified") and not refs
            and all(v is None for v in (result_hash,response_hash,response_length)), "denial disclosure")
        require(basis is None or basis[-1]!="final", "denial phase")
    body=canonical(["access",3,uuid(deployment),uuid(chain),integer(sequence),uuid(decision_id),digest(request_hash),
        tool,decision,reason,checked,*identities,query_hash,list(refs),encoded_basis,result_hash,response_hash,
        None if response_length is None else integer(response_length)])
    require(0 < sequence and len(body)<=65536, "access body cap")
    return body

def door_fingerprint(deployment: str, assertion: str, verb: str, canonical_params: bytes) -> str:
    scalar(assertion); require(bool(assertion), "assertion")
    require(isinstance(verb, str) and bool(verb) and len(verb) <= 64, "verb")
    require(type(canonical_params) is bytes, "canonical_params")
    return fingerprint(b"RBDOOR1", [uuid(deployment), verb, 2, sha(assertion.encode("utf-8")), digest(sha(canonical_params))])
