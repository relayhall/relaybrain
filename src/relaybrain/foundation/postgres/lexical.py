"""Inactive bounded PostgreSQL lexical driver and synthetic owner maintenance."""
import math,re,time
from pathlib import Path
from . import access_encoding as enc
from ...bm25 import MIN_TOKEN_CHARS, STOPWORDS
from .cas_files import open_cas_file
from .lifecycle import _transaction,_one
from .native_repository import run_transient_retried
from .protocols import AuthorityUnavailable
from ...security import filter_normalize
from ...service import validate

MAX_SCOPE=1024
MAX_BODY=1048576
QUERY=r"""SELECT e.ref
 FROM rb_lexical.entries e
 JOIN rb_publication.heads h ON h.deployment_id=e.deployment_id AND h.ref=e.ref
  AND h.publication_version=e.publication_version AND h.content_sha256=e.content_sha256
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 LEFT JOIN rb_documents.documents d_orig ON d_orig.deployment_id=h.deployment_id
  AND d_orig.ref=regexp_replace(h.ref,'\.text$','')
 LEFT JOIN rb_publication.heads h_orig ON h_orig.deployment_id=d_orig.deployment_id AND h_orig.ref=d_orig.ref
 CROSS JOIN websearch_to_tsquery('simple'::regconfig,%s) query
 WHERE e.deployment_id=%s AND NOT h.tombstoned AND c.state='active'
  AND h.compartment_id=ANY(%s::uuid[]) AND h.kind=ANY(%s::text[])
  AND (%s::text[] IS NULL OR h.category=ANY(%s::text[]))
  AND (NOT (starts_with(h.ref,'doc/') AND char_length(regexp_replace(h.ref,'\.text$',''))=36 AND substring(regexp_replace(h.ref,'\.text$','') from 5) COLLATE "C" !~ '[^0-9a-f]') AND h.category NOT IN ('relaybrain:document','relaybrain:document-text')
   OR (d_orig.ref IS NOT NULL AND h_orig.ref IS NOT NULL
    AND NOT d_orig.tombstoned AND NOT d_orig.review_paused AND NOT d_orig.erased
    AND d_orig.compartment_id=h.compartment_id
    AND NOT h_orig.tombstoned AND h_orig.compartment_id=h.compartment_id))
  AND e.search_config='simple' AND e.projection_version=1 AND e.lexemes @@ query
 ORDER BY ts_rank_cd(e.lexemes,query) DESC,e.ref COLLATE "C" ASC LIMIT %s"""
# The chunk keyword rows of 0018 (F:39) in direct mode: the admission of QUERY over the chunks of CURRENT revisions, one
# row per reference with its best chunk's rank; capability mode calls rb_lexical.search_chunk_refs (the same statement).
QUERY_CHUNKS=r"""SELECT m.ref FROM (
 SELECT h.ref AS ref,max(ts_rank_cd(l.lexemes,query)) AS rank
 FROM rb_lexical.lexical_chunks l
 JOIN rb_content.revisions r ON r.deployment_id=l.deployment_id AND r.id=l.revision_id
 JOIN rb_publication.heads h ON h.deployment_id=r.deployment_id AND h.ref=r.ref
  AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 LEFT JOIN rb_documents.documents d_orig ON d_orig.deployment_id=h.deployment_id
  AND d_orig.ref=regexp_replace(h.ref,'\.text$','')
 LEFT JOIN rb_publication.heads h_orig ON h_orig.deployment_id=d_orig.deployment_id AND h_orig.ref=d_orig.ref
 CROSS JOIN websearch_to_tsquery('simple'::regconfig,%s) query
 WHERE l.deployment_id=%s AND NOT h.tombstoned AND c.state='active'
  AND h.compartment_id = ANY(%s::uuid[]) AND h.kind = ANY(%s::text[])
  AND (%s::text[] IS NULL OR h.category=ANY(%s::text[]))
  AND (NOT (starts_with(h.ref,'doc/') AND char_length(regexp_replace(h.ref,'\.text$',''))=36 AND substring(regexp_replace(h.ref,'\.text$','') from 5) COLLATE "C" !~ '[^0-9a-f]') AND h.category NOT IN ('relaybrain:document','relaybrain:document-text')
   OR (d_orig.ref IS NOT NULL AND h_orig.ref IS NOT NULL
    AND NOT d_orig.tombstoned AND NOT d_orig.review_paused AND NOT d_orig.erased
    AND d_orig.compartment_id=h.compartment_id
    AND NOT h_orig.tombstoned AND h_orig.compartment_id=h.compartment_id))
  AND l.search_config='simple' AND l.projection_version=1 AND l.lexemes @@ query
 GROUP BY h.ref) m
 ORDER BY m.rank DESC,m.ref COLLATE "C" ASC LIMIT %s"""

def merge(entries,chunk_refs,limit):
    """The per-head entries' references first (0008's order), then the chunk rows' (0018) not already listed, to limit.
    Ranking across the two sets is the deferred search-sorting design (default store design section 12)."""
    out=[]
    for ref in list(entries)+list(chunk_refs):
        if ref not in out:out.append(ref)
    return out[:limit]

def remaining(deadline,clock=time.monotonic):
    enc.require(type(deadline) in (int,float) and math.isfinite(deadline),"deadline")
    value=deadline-clock()
    if value<.001:raise AuthorityUnavailable("lexical deadline")
    return value

def inputs(q,ids,f,limit):
    enc.require(type(q) is str and 1<=len(q)<=1024,"query");enc.scalar(q,1024)
    enc.require(type(limit) is int and 1<=limit<=25,"limit")
    enc.require(type(ids) in (set,frozenset,list,tuple),"scope")
    if len(ids)>MAX_SCOPE:raise AuthorityUnavailable("lexical scope bound")
    scope=sorted({enc.uuid(v) for v in ids})
    enc.require(type(f) is dict and type(f.get("version")) is int and f==filter_normalize(f),"normalized filter")
    validate("filter",f)
    return scope,list(f["kinds"]),f.get("categories")

_EXPLICIT_WEBSEARCH_RE = re.compile(r'"|\bOR\b|(?:^|\s)-\S')
_WORD_RE = re.compile(r"[^\W_]+")

def _selective_natural_query(q):
    """Extract up to 3 longest non-stopword tokens for natural-language fallback when raw AND returns 0."""
    if _EXPLICIT_WEBSEARCH_RE.search(q):
        return None
    toks, seen = [], set()
    for tok in _WORD_RE.findall(q.lower()):
        if len(tok) < MIN_TOKEN_CHARS or tok in STOPWORDS or tok in seen:
            continue
        seen.add(tok)
        toks.append(tok)
    if not toks:
        return None
    chosen = [tok for _, tok in sorted(sorted(enumerate(toks), key=lambda item: (-len(item[1]), item[0]))[:3])]
    sel = " ".join(chosen)
    if not sel or sel == q.strip().lower() or len(sel) > 1024:
        return None
    return sel

class LexicalDriver:
    """Only the qualified psycopg pool supplies genuinely bounded acquisition."""
    compartments=None
    leg="lexical"  # S9: this store's ranking is the lexical leg of the fused search
    def __init__(self,deployment,pool,*,chain=None):
        from psycopg_pool import ConnectionPool
        enc.require(type(pool) is ConnectionPool,"qualified ConnectionPool required")
        self.deployment=enc.uuid(deployment);self.pool=pool
        self.chain=None if chain is None else enc.uuid(chain)
    def query(self,q,ids,f,limit,deadline):
        scope,kinds,categories=inputs(q,ids,f,limit)
        left=remaining(deadline)
        if not scope:return []
        try:
            with self.pool.connection(timeout=min(2.0,left)) as connection:
                def _exec_search(c, query_text):
                    if self.chain is None:
                        c.execute(QUERY,(query_text,self.deployment,scope,kinds,categories,categories,limit))
                        r_rows=c.fetchall()
                        c.execute(QUERY_CHUNKS,(query_text,self.deployment,scope,kinds,categories,categories,limit))
                        c_rows=c.fetchall()
                    else:
                        c.execute("SELECT ref FROM rb_lexical.search_refs(%s,%s,%s,%s,%s,%s,%s)",
                            (self.deployment,self.chain,query_text,scope,kinds,categories,limit))
                        r_rows=c.fetchall()
                        c.execute("SELECT ref FROM rb_lexical.search_chunk_refs(%s,%s,%s,%s,%s,%s,%s)",
                            (self.deployment,self.chain,query_text,scope,kinds,categories,limit))
                        c_rows=c.fetchall()
                    return r_rows, c_rows

                def _query_once(c):
                    ms=min(3000,int(remaining(deadline)*1000))
                    c.execute("SELECT set_config('statement_timeout',%s,true),set_config('lock_timeout',%s,true)",(str(ms),str(min(1000,ms))))
                    rows,chunk_rows=_exec_search(c,q)
                    if not rows and not chunk_rows:
                        sel_q=_selective_natural_query(q)
                        if sel_q is not None and remaining(deadline) > 0.05:
                            rows,chunk_rows=_exec_search(c,sel_q)
                    remaining(deadline)
                    enc.require(len(rows)<=limit and len(chunk_rows)<=limit,"row bound")
                    refs=merge([enc.ref(row[0]) for row in rows],[enc.ref(row[0]) for row in chunk_rows],limit)
                    if self.chain is not None:
                        # capability mode: drop hits of retired, paused or erased documents (DD-4; design 9.1)
                        from .document_reads import readable_refs
                        refs=readable_refs(c,self.deployment,self.chain,refs)
                    return refs
                refs=run_transient_retried(connection,_query_once,transaction=_transaction,
                    deadline=deadline,before=lambda:remaining(deadline))
            remaining(deadline)
            return refs
        except Exception:
            raise AuthorityUnavailable("lexical unavailable") from None

def cas_text(cas,head):
    enc.require(type(head) is enc.Head,"head");head.entry()
    enc.require(head.total_bytes<=MAX_BODY,"lexical body bound")
    try:
        # cas_files.open_cas_file: the sharded cas_path (document-door design 6.1), then a legacy flat file.
        with open_cas_file(Path(cas),head.content_hash) as file:data=file.read(MAX_BODY+1)
        enc.require(len(data)==head.total_bytes and enc.sha(data)==head.content_hash,"CAS integrity")
        text=data.decode("utf-8")
        enc.require("\x00" not in text,"text NUL")
        return text
    except (OSError,UnicodeError):
        raise ValueError("lexical CAS refused") from None

def stage_synthetic(connection,deployment,head,cas):
    """Disposable owner fixture only; never publishes or changes grants."""
    deployment=enc.uuid(deployment);text=cas_text(cas,head)
    with _transaction(connection) as c:
        enc.require(_one(c,"SELECT id FROM rb_authority.deployments WHERE id=%s FOR UPDATE",(deployment,)) is not None,"deployment")
        c.execute("""INSERT INTO rb_lexical.entries
          (deployment_id,ref,publication_version,content_sha256,search_config,projection_version,lexemes)
          VALUES(%s,%s,%s,%s,'simple',1,to_tsvector('simple'::regconfig,%s))
          ON CONFLICT(deployment_id,ref,publication_version,content_sha256) DO NOTHING""",
          (deployment,head.reference,head.version,head.content_hash,text))
        row=_one(c,"""SELECT search_config='simple' AND projection_version=1
          AND lexemes=to_tsvector('simple'::regconfig,%s) AS identical FROM rb_lexical.entries
          WHERE deployment_id=%s AND ref=%s AND publication_version=%s AND content_sha256=%s""",
          (text,deployment,head.reference,head.version,head.content_hash))
        enc.require(row=={"identical":True},"projection conflict")

def remove_stale_synthetic(connection,deployment,head):
    """Explicit named noncurrent projection only; no bulk cleanup or erasure claim."""
    deployment=enc.uuid(deployment);enc.require(type(head) is enc.Head,"head");head.entry()
    with _transaction(connection) as c:
        enc.require(_one(c,"SELECT id FROM rb_authority.deployments WHERE id=%s FOR UPDATE",(deployment,)) is not None,"deployment")
        c.execute("""DELETE FROM rb_lexical.entries e WHERE e.deployment_id=%s AND e.ref=%s
          AND e.publication_version=%s AND e.content_sha256=%s
          AND NOT EXISTS(SELECT 1 FROM rb_publication.heads h WHERE h.deployment_id=e.deployment_id
           AND h.ref=e.ref AND h.publication_version=e.publication_version AND h.content_sha256=e.content_sha256)""",
          (deployment,head.reference,head.version,head.content_hash))
        return c.rowcount==1
