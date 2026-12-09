"""Read-only drivers return references, never hydrated content."""
import json, sqlite3, urllib.request, time

class FTSDriver:
    leg="lexical"  # S9: this store's ranking is the lexical leg of the fused search
    def __init__(self,control,compartments):
        self.control,self.compartments=control,(None if compartments is None else frozenset(compartments))
    def query(self,q,scope,f,limit,deadline):
        if not scope: return []
        if time.monotonic()>=deadline: raise TimeoutError()
        # The progress handler aborts the statement at the deadline, and sqlite reports that abort as an
        # OperationalError. The handler records that it fired, so only its own abort becomes the deadline;
        # any other sqlite fault (missing table, lock, corruption) stays an outage.
        fired=[False]
        def interrupt():
            if time.monotonic()>=deadline:
                fired[0]=True
                return 1
            return 0
        with self.control.connect() as c:
            c.set_progress_handler(interrupt,1000)
            # Bound term parsing; user input is an FTS phrase, not raw FTS syntax.
            phrase='"'+q.replace('"','""')+'"'
            sql="SELECT ref FROM lexical WHERE lexical MATCH ? AND compartment IN ("+",".join("?" for _ in scope)+") AND kind IN ("+",".join("?" for _ in f["kinds"])+")"
            args=[phrase,*sorted(scope),*f["kinds"]]
            if "categories" in f:
                sql+=" AND category IN ("+",".join("?" for _ in f["categories"])+")";args+=f["categories"]
            sql+=" ORDER BY rank LIMIT ?";args+=[limit]
            try:
                return [r[0] for r in c.execute(sql,args)]
            except sqlite3.OperationalError:
                if fired[0]:raise TimeoutError() from None
                raise

class QdrantDriver:
    leg="semantic"  # S9: this store's ranking is the semantic leg of the fused search
    def __init__(self,url,collection,compartments,query_vector):
        self.url,self.collection,self.compartments,self.vector=url.rstrip("/"),collection,(None if compartments is None else frozenset(compartments)),query_vector
        self.calls=0
    def query(self,q,scope,f,limit,deadline):
        if not scope:return []
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError()
        must=[{"key":"compartment_id","match":{"any":sorted(scope)}},{"key":"contentKind","match":{"any":f["kinds"]}}]
        if "categories" in f:must.append({"key":"category","match":{"any":f["categories"]}})
        vector=self.vector(q)
        # None means the provider has no vector for this query text (the finite synthetic fixture map): there is
        # nothing to search, so no candidates, no store request and no failure. A provider that cannot answer raises.
        if vector is None:return []
        # Vector generation shares the same deadline as the store request.
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError()
        body={"query":vector,"limit":limit,"filter":{"must":must},"with_payload":["ref"]}
        self.calls+=1
        req=urllib.request.Request(self.url+"/collections/"+self.collection+"/points/query",data=json.dumps(body).encode(),headers={"Content-Type":"application/json"})
        with urllib.request.urlopen(req,timeout=min(remaining,3)) as response:
            raw=response.read(262145)
            if len(raw)>262144:raise ValueError("oversize")
            rows=json.loads(raw)["result"]["points"]
        return [r["payload"]["ref"] for r in rows[:limit]]
