"""Bounded native v2 search/get with one current-authority hydration path.

Hydration has two backends behind the same Guardian checks: hash-verified CAS revisions, and
external stores (a driver declaring `ref_prefix` and `hydrate`). An external store maps a ref to
exactly one compartment and returns bytes with their sha256; release still requires
security.admits(current scope,row), the filter, and a recomputed hash.
"""
import base64,collections,hashlib,json,threading,time,concurrent.futures,pathlib
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
SCHEMA=json.loads((pathlib.Path(__file__).parent/"contracts/selector-v2.schema.json").read_text())
def validate(name,value):
    Draft202012Validator({"$ref":"#/$defs/"+name,"$defs":SCHEMA["$defs"]}).validate(value)
from .control import Denied,AuditUnavailable,StoreUnavailable
from . import compartment_fields as cf
from .security import filter_normalize,fence,admits
from .budget import search_deadline,deadline_fired
from .bm25 import TOKENIZER_VERSION,fold,tokenize,word_match_share
from .query_rules import analyze_query,read_query,_fold_title
from .drivers.fabric import ref_path,split_frontmatter

COMPLETE={"status":"complete","reasons":[]}
# Positional layout matches the CAS revision row: (compartment,hash,title,kind,category,label).
Row=collections.namedtuple("Row","compartment hash title kind category label owner_only snippet")
def rrf(rankings,k=60):
    scores={}
    for ranking in rankings:
        unique=list(dict.fromkeys(ranking))
        for rank,ref in enumerate(unique,1):scores[ref]=scores.get(ref,0.0)+1.0/(k+rank)
    return sorted(scores.items(),key=lambda item:(-item[1],item[0]))

# S9 (knowledge views design, search ratings). Additive per-hit fields; `score` keeps its meaning (this
# service's own RRF). A store that reports its own ratings (the kf driver: the broker's score, retrievers,
# authority class and superseded marker) is carried as it said; otherwise a hit carries the legs this
# service fused. Its RRF is shown against its best possible, first in every leg that ran, and labelled
# "rank-agreement" (it measures agreement between rankings, not quality). One ranking alone has no bar.
RANK_AGREEMENT_K=60
def store_notes(rankings):
    """What the stores said per ref (first store wins; refs of different stores never collide)."""
    notes={}
    for ranking in rankings:
        for ref,note in (getattr(ranking,"explain",None) or {}).items():
            if isinstance(note,dict):notes.setdefault(ref,note)
    return notes
def ratings(ref,score,rankings,legs,note=None):
    """The S9 fields of one released hit: explain and authorityClass (superseded is decided by the caller)."""
    if note is not None:
        out={"explain":dict(note["explain"])}
        if note.get("authorityClass"):out["authorityClass"]=note["authorityClass"]
        return out
    named={}
    for ranking,leg in zip(rankings,legs):
        if leg not in ("lexical","semantic"):continue
        for rank,candidate in enumerate(dict.fromkeys(ranking),1):
            if candidate==ref:
                named[leg]=min(rank,named.get(leg,rank));break
    explain={"retrievers":sorted(named)}
    if named:explain["legs"]=dict(sorted(named.items()))
    ran=len(rankings)  # the rankings fused (stores that answered), each one RRF leg
    if ran>=2:explain.update(sourceScore=score,sourceScoreMax=ran/(RANK_AGREEMENT_K+1),scoreKind="rank-agreement")
    return {"explain":explain} if named or ran>=2 else {}

class Unavailable(Exception):pass
class Service:
    def __init__(self,guardian,cas,drivers,categories,max_document=16*1024*1024):
        if not 0<=len(drivers)<=8:raise ValueError("driver bound")
        self.guardian,self.control,self.cas,self.drivers,self.categories=guardian,guardian.control,pathlib.Path(cas),drivers,frozenset(categories)
        self.max_document=max_document
        self._hydration=threading.local()
        from .foundation.postgres.native import ByteReadGate
        self.byte_read_gate=ByteReadGate(per_account=2,global_limit=4)
    def descriptor(self):
        # No knowledgeSource.erasure here, on purpose: this service reads through the Knowledge Fabric or the SQLite index and
        # has no native erasure executor, and the core refuses to file an erasure against such a source.
        out={"protocol_version":2,"compartment_mode":"dynamic-opaque","classes":[{"key":"documents","content":"mixed"}],"categories":sorted(self.categories)}
        # Vault notes door (knowledge views design v5 section 2.3, slice V1; amendment v6 item j): the reads a kf driver
        # with `notes` serves. links and list answer not_available_yet until the link index carries the K1 fields.
        # backlinks, neighbourhood and edges are served by the door (backlinks and graph design, slice G2) and answer
        # not_available_yet until the index carries each note's complete wikilink list (vault_notes.VaultIndex.complete),
        # but they are NOT declared here yet: the core refuses unknown notes flags until it ships `backlinks` and
        # `edges`, and the declaration goes out only with the descriptor publish the design leaves to a production act.
        if any(getattr(d,"notes",None) is not None for d in self.drivers):
            out["notes"]={"protocol_version":1,"links":True,"list":True,"connectivityFilter":True}
        return out
    def _request(self,r,op):
        if r.get("protocol_version")!=2:raise ValueError("unsupported protocol")
        return self.guardian.verify(r.get("assertion",""),tool=op)
    def _store_for(self,ref):
        if not isinstance(ref,str):return None
        for d in self.drivers:
            prefix=getattr(d,"ref_prefix",None)
            if isinstance(prefix,str) and prefix and ref.startswith(prefix) and callable(getattr(d,"hydrate",None)):return d
        return None
    def _external_row(self,store,ref,scope,f):
        deadline=getattr(self._hydration,"deadline",None)
        if deadline is None:deadline=time.monotonic()+store.deadline_seconds
        # The store receives the caller's current scope so it can refuse before reading (never reads to refuse).
        item=store.hydrate(ref,scope,deadline)
        try:
            row=Row(item["compartment"],item["sha256"],item["title"],item["kind"],item["category"],item["label"],item["owner_only"] is True,item["snippet"])
            data=item["data"]
        except (KeyError,TypeError):raise Denied() from None
        if not admits(scope,row) or row.kind not in f["kinds"] or ("categories" in f and row.category not in f["categories"]):raise Denied()
        from .drivers.fabric import ATTACHMENT_CATEGORY, ATTACHMENT_MAX_BYTES
        max_len = ATTACHMENT_MAX_BYTES if row.category == ATTACHMENT_CATEGORY else self.max_document
        if not isinstance(data,bytes) or len(data)>max_len or hashlib.sha256(data).hexdigest()!=row.hash:raise Denied()
        if row.category == ATTACHMENT_CATEGORY:
            self._hydration.original_ref = item.get("original") if isinstance(item.get("original"), str) else None
        else:
            self._hydration.original_ref = None
        return row,data
    def _row(self,ref,scope,f):
        store=self._store_for(ref)
        if store is not None:return self._external_row(store,ref,scope,f)
        with self.control.connect() as c:
            r=c.execute("SELECT r.compartment,r.hash,r.title,r.kind,r.category,c.label FROM revisions r JOIN compartments c ON c.id=r.compartment WHERE r.ref=? AND r.deleted=0 AND c.state='active'",(ref,)).fetchone()
        if not r or r[0] not in scope or r[3] not in f["kinds"] or ("categories" in f and r[4] not in f["categories"]):raise Denied()
        path=self.cas/r[1]
        if not path.exists():
            sharded=self.cas/"sha256"/r[1][:2]/r[1][2:4]/r[1]
            if sharded.exists():path=sharded
        try: data=path.read_bytes()
        except OSError:raise Denied() from None
        if len(data)>self.max_document or hashlib.sha256(data).hexdigest()!=r[1]:raise Denied()
        return r,data
    def _audit(self,a,op,q,refs,decision,reason="allowed"):
        return self.guardian.audit(op,decision,reason,a,q,refs)
    def _execute(self,op,r,handler):
        a=None
        try:
            a=self._request(r,op)
            f=filter_normalize(r.get("filter"))
            if "categories" in f and not set(f["categories"])<=self.categories:raise ValueError("unsupported category")
            r={**r,"filter":f}
            validate("sourceSearchRequest" if op in ("search","explain") else "sourceGetRequest",r)
            a.audit_query=r.get("q") if op in ("search","explain") else None
            return handler(r,a,f)
        except AuditUnavailable:
            # A failed required append cannot be repaired by recursively auditing it.
            raise
        except Denied as error:
            if not error.audited:self._audit(a,op,None,[],"deny","content_refused")
            raise
        except (ValueError,TypeError,KeyError,ValidationError):
            self._audit(a,op,None,[],"deny","invalid_request")
            raise
        except Unavailable:
            self._audit(a,op,None,[],"deny","store_unavailable")
            raise
        except Exception:
            self._audit(a,op,None,[],"deny","internal_error")
            raise
    def search(self,r):
        return self._execute("search",r,self._search)
    def _search(self,r,a,f,op="search"):
        scope=self.guardian.scope(a,op)
        q=r.get("q");limit=r.get("limit",8)
        if not isinstance(q,str) or not 1<=len(q)<=1024 or type(limit)is not int or not 1<=limit<=25:raise ValueError("invalid query")
        if not scope:
            self._audit(a,op,q,[],"allow","empty_scope")
            return {"protocol_version":2,"results":[],"retrieval":COMPLETE}
        entitled=[(d,scope if d.compartments is None else scope&d.compartments) for d in self.drivers if d.compartments is None or scope&d.compartments]
        if not entitled:
            self._audit(a,op,q,[],"allow","no_entitled_store")
            return {"protocol_version":2,"results":[],"retrieval":COMPLETE}
        qr_mode=self._driver_setting(None,"query_rules","label")
        # The caller's budget_ms, when named, is the whole search's deadline (store queries and
        # hydration); otherwise RelayBrain's own default. budget.py states the rule.
        budget=r.get("budget_ms")
        deadline=search_deadline(time.monotonic(),budget);hits=[];failures=[];success=0
        # One bounded lookahead preserves the public 25-result limit while
        # letting the Guardian, not raw index cardinality, establish overflow.
        candidate_limit=limit+1
        # S9: older versions are asked for only on the caller's opt-in, and only of a store that has them.
        older=r.get("include_superseded") is True
        legs=[]
        pool=concurrent.futures.ThreadPoolExecutor(max_workers=4)
        futures={pool.submit(d.query,q,s,f,candidate_limit,deadline,**({"include_superseded":True} if older and getattr(d,"supports_superseded",False) else {})):i for i,(d,s) in enumerate(entitled)}
        try:
            done,pending=concurrent.futures.wait(futures,timeout=max(0,deadline-time.monotonic()))
            for future in sorted(done,key=lambda x:futures[x]):
                try:hits.append(future.result());legs.append(getattr(entitled[futures[future]][0],"leg",None));success+=1
                # A store that stopped at its own (earlier) deadline reports the deadline, not an outage.
                except TimeoutError:failures.append("deadline")
                except Exception:failures.append("store-unavailable")
            if pending:failures.append("deadline")
            for future in pending:future.cancel()
        finally:pool.shutdown(wait=False,cancel_futures=True)
        if not success:raise Unavailable()
        # Hydrate references through the single Guardian before assigning public
        # ranks. Keep only bounded snippets, never a batch of full CAS documents.
        hydrated={}
        # External stores bound their reads by the same shared budget (thread-local: no extra clock read).
        self._hydration.deadline=deadline
        try:
            for ref,_ in rrf(hits):
                if time.monotonic()>=deadline:
                    failures.append("deadline")
                    break
                try:
                    scope=self.guardian.scope(a,op)
                    if time.monotonic()>=deadline:
                        failures.append("deadline")
                        break
                    self._hydration.original_ref=None
                    row,data=self._row(ref,scope,f)
                    if time.monotonic()>=deadline:
                        failures.append("deadline")
                        break
                    scope=self.guardian.scope(a,op)
                    if time.monotonic()>=deadline:
                        failures.append("deadline")
                        break
                    if not admits(scope,row):
                        self._audit(a,op,None,[],"deny","content_refused")
                    else:
                        snippet=getattr(row,"snippet",None)
                        text=data.decode("utf-8","replace")
                        orig_ref=getattr(self._hydration,"original_ref",None)
                        hydrated[ref]=(row,snippet[:380] if isinstance(snippet,str) else text[:380],text,orig_ref)
                except Denied as error:
                    if not error.audited:self._audit(a,op,None,[],"deny","content_refused")
                except TimeoutError:
                    failures.append("deadline")
                    break
                except StoreUnavailable:
                    # One unreadable external candidate is dropped; the rest stay eligible.
                    failures.append("store-unavailable")
                # Refusals and their required audit also consume the shared budget.
                if time.monotonic()>=deadline:
                    failures.append("deadline")
                    break
        finally:self._hydration.deadline=None
        # Recheck after hydration so revoked compartments cannot affect scores.
        scope=self.guardian.scope(a,op)
        allowed={ref for ref,(row,_,_,_) in hydrated.items() if admits(scope,row)}
        rankings=[[ref for ref in ranking if ref in allowed] for ranking in hits]
        noted=store_notes(hits)
        out=[]
        released_meta=[]
        for ref,score in rrf(rankings):
            row,snippet,text,orig_ref=hydrated[ref]
            current_scope=self.guardian.scope(a,op)
            # Preserve the existing fresh authority check immediately before release.
            if not admits(current_scope,row):
                self._audit(a,op,None,[],"deny","content_refused")
                continue
            store=self._store_for(ref)
            note=noted.get(ref)
            if note is not None and store is not None and callable(getattr(store,"full_reader",None)):
                if not store.full_reader(current_scope):
                    note={k:v for k,v in note.items() if k!="wordScoreRaw"}
                    if "explain" in note:
                        note["explain"]={k:v for k,v in note["explain"].items() if k not in ("sourceScore","sourceScoreMax","scoreKind")}
            item={"ref":ref,"title":fence(row[2][:400]),"snippet":fence(snippet),"contentKind":row[3],"category":row[4],"compartment":{"id":row[0],"label":row[5][:128]},"score":score}
            if row[4]=="relaybrain:document-text" and ref.endswith(".text"):item["original"]=ref[:-5]
            elif row[4]=="kf:attachment" and orig_ref:item["original"]=orig_ref
            item.update(ratings(ref,score,rankings,legs,note))
            out.append(item)
            _,body_text=split_frontmatter(text[:262144])
            released_meta.append((ref_path(ref) or ref,row[2],body_text,note,store))
            if len(out)>limit:break
        released=out[:limit]
        released_meta=released_meta[:limit]
        self._populate_released_ratings(q,released,released_meta)
        retrieval={"status":"partial","reasons":sorted(set(failures))} if failures else COMPLETE
        result={"protocol_version":2,"results":released,"retrieval":retrieval,"truncated":len(out)>limit}
        if qr_mode in ("label","on"):
            analysis=analyze_query(q,[(p,t,b) for p,t,b,_,_ in released_meta])
            if qr_mode=="on" and len(released)>1:
                self._apply_s2_order(released,released_meta,analysis)
            result["reading"]=analysis["reading"]
        linked=self._superseded(result["results"],noted,a,op,f,deadline)
        if "deadline" in retrieval["reasons"]:result["deadline_fired"]=deadline_fired(budget)
        # S0b: compartment.kind / compartment.project from the control's catalog (compartment_fields.py).
        self._annotate(result)
        if len(json.dumps(result).encode())>262144:raise Unavailable()
        validate("sourceSearchResponse",result)
        self._audit(a,op,q,[x["ref"] for x in result["results"]],"allow")
        # A newer version's ref is released only to a caller who may read it; that release is audited too.
        if linked:self._audit(a,op,q,linked,"allow")
        return result
    def _driver_setting(self,store,name,default):
        if hasattr(self,name):
            val=getattr(self,name)
            if val is not None:return val
        if store is not None and hasattr(store,name):
            return getattr(store,name)
        for d in self.drivers:
            if hasattr(d,name):
                return getattr(d,name)
        return default
    def _populate_released_ratings(self,q,released,released_meta):
        # S1 §4 item 3b: explain.legs for store-noted (kf) hits is recomputed over released hits only,
        # never the broker's global rank across hidden notes.
        for leg_name,score_key in (("lexical","bm25"),("semantic","dense")):
            indices=[i for i,item in enumerate(released)
                     if released_meta[i][3] is not None and leg_name in item.get("explain",{}).get("retrievers",())]
            indices.sort(key=lambda i:(
                0 if (released_meta[i][3].get("legScores") or {}).get(score_key) is not None else 1,
                -((released_meta[i][3].get("legScores") or {}).get(score_key) or 0.0),
                i))
            for rank,i in enumerate(indices,1):
                released[i]["explain"].setdefault("legs",{})[leg_name]=rank
        for i,item in enumerate(released):
            path,raw_title,body_text,note,store=released_meta[i]
            if note is not None and "legs" in item.get("explain",{}):
                item["explain"]["legs"]=dict(sorted(item["explain"]["legs"].items()))
            if not self._driver_setting(store,"match",True):
                continue
            words=word_match_share(q,raw_title,body_text)
            match_obj={"words":words}
            if note is not None:
                leg_scores=note.get("legScores") or {}
                if "dense" in leg_scores:
                    match_obj["meaning"]=round(min(1.0,max(0.0,float(leg_scores["dense"]))),2)
                if "wordScoreRaw" in note:
                    match_obj["wordScoreRaw"]=note["wordScoreRaw"]
            thresholds=self._driver_setting(store,"rating_thresholds",None)
            if thresholds is not None:
                tm,tw=thresholds["meaning"],thresholds["words"]
                meaning_val=match_obj.get("meaning")
                is_weak=(meaning_val is None or meaning_val<tm) and (words<tw)
                match_obj["strength"]="weak" if is_weak else "strong"
            item["match"]=match_obj
    @staticmethod
    def _apply_s2_order(released,released_meta,analysis):
        rules_active=set(analysis["reading"]["rules"])
        exact_tokens=set(analysis["r1_tokens"])|set(analysis["r2_tokens"])|set(analysis["r3_tokens"])
        folded_title=analysis["folded_title"]
        scored_order=[]
        for idx,(item,(path,raw_title,body_text,_note,_store)) in enumerate(zip(released,released_meta)):
            legs=item.get("explain",{}).get("legs") or {}
            lex_r=legs.get("lexical")
            sem_r=legs.get("semantic")
            if rules_active&{"R1","R2","R3"} and (lex_r is not None or sem_r is not None):
                w_rrf=(2.0/(RANK_AGREEMENT_K+lex_r) if lex_r is not None else 0.0)+(1.0/(RANK_AGREEMENT_K+sem_r) if sem_r is not None else 0.0)
            else:
                w_rrf=item["score"]
            title_hit="R7" in rules_active and bool(folded_title and _fold_title(raw_title)==folded_title)
            haystack=f"{path}\n{raw_title}".casefold()
            token_hit=bool(exact_tokens and any(tok in haystack for tok in exact_tokens))
            applied=[]
            if title_hit:applied.append("R7")
            for r_code,toks in (("R1",analysis["r1_tokens"]),("R2",analysis["r2_tokens"]),("R3",analysis["r3_tokens"])):
                if r_code in rules_active and any(tok in haystack for tok in toks):
                    applied.append(r_code)
            scored_order.append((0 if (title_hit or token_hit) else 1,-w_rrf,idx,item,(path,raw_title,body_text,_note,_store),applied))
        scored_order.sort(key=lambda entry:(entry[0],entry[1],entry[2]))
        for new_idx,(_tier,_neg,old_idx,item,_meta,applied) in enumerate(scored_order):
            if new_idx<old_idx and applied and "match" in item:
                item["match"]["rules"]=applied
        released[:]=[entry[3] for entry in scored_order]
        released_meta[:]=[entry[4] for entry in scored_order]
    def _superseded(self,results,noted,a,op,f,deadline):
        """S9: mark each superseded hit; link the newer version only when this caller may read it.

        The newer version is read through the same Guardian path as any hit (_row: the store's own
        refusal, admits(current scope,row), the filter, the recomputed hash), within the search's own
        budget. Anything short of a release (refused, unreadable, out of budget) leaves the word only:
        the answer never says why, so an unreadable newer version is not disclosed."""
        linked=[]
        self._hydration.deadline=deadline
        try:
            for item in results:
                path=(noted.get(item["ref"]) or {}).get("supersededPath")
                if path is None:continue
                item["superseded"]={}
                store=self._store_for(item["ref"])
                ref=store.ref_for(path) if store is not None and callable(getattr(store,"ref_for",None)) else None
                if ref is None or time.monotonic()>=deadline:continue
                try:
                    row,_=self._row(ref,self.guardian.scope(a,op),f)
                    if not admits(self.guardian.scope(a,op),row) or time.monotonic()>=deadline:continue
                except Exception:
                    continue
                item["superseded"]={"by":{"ref":ref,"compartment":{"id":row[0],"label":row[5][:128]}}}
                if ref not in linked:linked.append(ref)
        finally:self._hydration.deadline=None
        return linked
    def explain(self,r):
        result=self._execute("explain",r,lambda r,a,f:self._search(r,a,f,"explain"))
        external=sum(1 for x in result["results"] if self._store_for(x["ref"]) is not None)
        cited=len(result["results"])-external
        # The label names what was released: CAS rows cite a revision, external rows are verified store reads.
        provenance="cited-CAS-revision" if not external else ("external-store" if not cited else "cited-CAS-revision+external-store")
        result["explanation"]={"acl_basis":"container-mapped","ranking":"reciprocal-rank-fusion","rrf_k":60,"authority":"current-Guardian-grants","provenance":provenance}
        if external:
            result["explanation"]["external_provenance"]="store-read-sha256-verified"
        return result
    def get(self,r):
        # notes_door.checked is the one choke point for the retrieval and refusal of every notes answer, get's too:
        # an answer outside the selector-v2 contract is never sent (fail closed, 503).
        from .notes_door import checked,AnswerContract
        answer=self._execute("get",r,self._get)
        try:return checked(answer)
        except AnswerContract:raise Unavailable() from None
    def _get(self,r,a,f):
        refused={"protocol_version":2,"status":"refused","code":"refused"}
        with self.byte_read_gate.acquire(a.get("acc") or a["sub"]):
            try:
                row,data=self._row(r.get("ref"),self.guardian.scope(a,"get"),f)
                if row[0]!=r.get("compartment_id"):raise Denied()
                if not admits(self.guardian.scope(a,"get"),row):raise Denied()
            except Denied as error:
                if not error.audited:self._audit(a,"get",None,[],"deny","content_refused")
                return refused
            except (StoreUnavailable,TimeoutError):
                # The external store could not answer in budget: unavailable (503), never a refusal or content.
                raise Unavailable() from None
            limit=r.get("limitBytes");offset=r.get("continueFrom",0)
            if type(limit)is not int or not 1<=limit<=262144 or type(offset)is not int or offset<0:raise ValueError("invalid byte window")
            if ("continueFrom" in r)!=("contentHash" in r) or ("ifNoneMatch" in r and "continueFrom" in r):raise ValueError("invalid continuation")
            if "contentHash" in r and r["contentHash"]!=row[1]:
                self._audit(a,"get",None,[],"deny","content_changed")
                return {"protocol_version":2,"status":"refused","code":"content_changed"}
            if r.get("ifNoneMatch")==row[1]:
                self._audit(a,"get",None,[r["ref"]],"allow","not_modified")
                return {"protocol_version":2,"status":"notModified"}
            if offset>len(data):
                self._audit(a,"get",None,[],"deny","content_refused")
                return refused
            b=data[offset:offset+limit]
            if offset==len(data) and len(data)>0:
                self._audit(a,"get",None,[],"deny","content_refused")
                return refused
            answer={"protocol_version":2,"status":"content","content_base64":base64.b64encode(b).decode(),"sha256":row[1],"compartment":{"id":row[0],"label":row[5][:128]},"contentKind":row[3],"category":row[4],"offset":offset,"byteLength":len(b),"totalBytes":len(data),"truncated":offset+len(b)<len(data),"retrieval":COMPLETE}
            self._annotate(answer)
            self._audit(a,"get",None,[r["ref"]],"allow")
            return answer
    def _annotate(self,answer):
        """S0b: compartment.kind / compartment.project on every released compartment (compartment_fields.py).
        A catalog that cannot be read answers unavailable, never an answer that cannot state its compartments."""
        try:return cf.annotate_from_control(answer,self.control)
        except Exception:raise Unavailable() from None
