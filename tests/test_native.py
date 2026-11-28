import base64,hashlib,json,os,pathlib,secrets,tempfile,time,unittest,urllib.request
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient
from relaybrain.control import Control,Denied
from relaybrain.security import Guardian
from relaybrain.service import Service
from relaybrain.drivers.read import FTSDriver,QdrantDriver
from relaybrain.http import application

class NativeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.tmp.name)
        self.c=Control(self.root/"control.db");self.key=Ed25519PrivateKey.generate();self.secret=secrets.token_urlsafe(32)
        self.ids={}
        for user in ("A","B","C","admin"):
            self.c.bind(user,user,"fixture")
            if user!="admin":self.ids[user]=self.c.ensure("synthetic","personal",user,user,"fixture",owner=user)["id"]
        self.c.grant(self.ids["A"],"user","B","read","consent-A","fixture")
        self.c.grant(self.ids["B"],"user","A","read","consent-B","fixture")
        self.ids["P"]=self.c.ensure("synthetic","project","P","Project","fixture",grants=[("user","C","read","project"),("group","writers","write","project")])["id"]
        self.cas=self.root/"cas";self.cas.mkdir();self.refs={}
        for n in ("A","B","C","P"):
            b=("needle "+n+"\n").encode();h=hashlib.sha256(b).hexdigest();ref="rb://synthetic/"+n+"@"+h
            self.refs[n]=ref;(self.cas/h).write_bytes(b)
            with self.c.connect() as c:
                c.execute("INSERT INTO revisions VALUES(?,?,?,?,?,?,0)",(ref,self.ids[n],h,"Title "+n,"docs","relaybrain:note"))
                c.execute("INSERT INTO lexical VALUES(?,?,?,?,?)",(ref,self.ids[n],"docs","relaybrain:note",b.decode()))
        self.g=Guardian(self.c,{"test":self.key.public_key()},"synthetic-core","synthetic-source",self.secret)
        self.d=FTSDriver(self.c,self.ids.values());self.s=Service(self.g,self.cas,[self.d],["relaybrain:note"])
        self.client=TestClient(application(self.s));self.client.__enter__()
    def tearDown(self):self.client.__exit__(None,None,None);self.tmp.cleanup()
    def assertion(self,sub="A",**changes):
        now=int(time.time());a={"iss":"synthetic-core","aud":"synthetic-source","act":"relayhall-core","sub":sub,"grp":[],"iat":now,"nbf":now-10,"exp":now+30,"jti":secrets.token_hex(12),**changes}
        return jwt.encode(a,self.key,algorithm="EdDSA",headers={"kid":"test","typ":"rh-knowledge-assertion+jwt"})
    def query(self,sub="A",**changes):
        return {"protocol_version":2,"q":"needle","limit":8,"assertion":self.assertion(sub),"filter":{"version":2,"kinds":["docs"]},**changes}
    def post(self,body,path="search",auth=True):
        return self.client.post("/knowledge/"+path,json=body,headers={"Authorization":"Bearer "+self.secret} if auth else {})
    def get(self,n,sub="A",**changes):
        return {"protocol_version":2,"ref":self.refs[n],"compartment_id":self.ids[n],"filter":{"version":2,"kinds":["docs"]},"limitBytes":262144,"assertion":self.assertion(sub),**changes}
    def test_channel_crypto_and_mcp_no_bypass(self):
        self.assertEqual(self.post(self.query(assertion="broken"),auth=False).status_code,401)
        self.assertEqual(self.client.post("/mcp/",json={},headers={}).status_code,401)
        for a in ("broken",self.assertion(aud="other"),self.assertion(exp=int(time.time())-60),self.assertion(sub="unknown")):
            self.assertIn(self.post(self.query(assertion=a)).status_code,(401,403))
    def test_authority_and_filter(self):
        for sub,want in [("A",{"A","B"}),("B",{"A","B"}),("C",{"C","P"}),("admin",set())]:
            r=self.post(self.query(sub));self.assertEqual(r.status_code,200,r.text)
            self.assertEqual({x["ref"] for x in r.json()["results"]},{self.refs[n] for n in want})
        self.assertEqual(self.post(self.query(filter={"version":2,"kinds":["code"]})).json()["results"],[])
        self.assertEqual(self.post(self.query(filter={"version":2,"kinds":["docs"],"categories":[]})).status_code,400)
    def test_rejected_candidates_cannot_change_truncation(self):
        # A stale/malicious index may return refs outside its requested scope.
        # The Guardian must cover boolean cardinality hints as well as content.
        for allowed in ([], [self.refs["A"]]):
            self.d.query=lambda *args: allowed
            baseline=self.post(self.query(limit=2)).json()
            for hidden in ([self.refs["C"], self.refs["P"]],
                           ["rb://synthetic/missing-"+str(i) for i in range(9)]):
                self.d.query=lambda *args: allowed+hidden
                response=self.post(self.query(limit=2))
                self.assertEqual(response.status_code,200,response.text)
                body=response.json()
                self.assertEqual([x["ref"] for x in body["results"]],allowed)
                self.assertEqual(body["truncated"],baseline["truncated"])
                self.assertFalse(body["truncated"])

    def test_authorized_lookahead_preserves_true_truncation_and_public_limit(self):
        # Actual FTS returns both consent-authorized refs; only one is released.
        response=self.post(self.query(limit=1))
        self.assertEqual(response.status_code,200,response.text)
        self.assertEqual(len(response.json()["results"]),1)
        self.assertTrue(response.json()["truncated"])
        response=self.post(self.query(limit=2))
        self.assertEqual(response.status_code,200,response.text)
        self.assertEqual(len(response.json()["results"]),2)
        self.assertFalse(response.json()["truncated"])

    def test_maximum_limit_lookahead_never_releases_or_audits_the_extra_ref(self):
        refs=[]
        for index in range(26):
            data=("needle authorized "+str(index)).encode()
            digest=hashlib.sha256(data).hexdigest()
            ref="rb://synthetic/overflow-"+str(index)+"@"+digest
            refs.append(ref);(self.cas/digest).write_bytes(data)
            with self.c.connect() as c:
                c.execute("INSERT INTO revisions VALUES(?,?,?,?,?,?,0)",
                          (ref,self.ids["A"],digest,"Authorized","docs","relaybrain:note"))
        requested=[]
        def bounded(q,scope,f,limit,deadline):
            requested.append(limit)
            return refs[:limit]
        self.d.query=bounded
        response=self.post(self.query(limit=25))
        self.assertEqual(response.status_code,200,response.text)
        body=response.json()
        self.assertEqual(requested,[26])
        self.assertEqual(len(body["results"]),25)
        self.assertTrue(body["truncated"])
        with self.c.connect() as c:
            event=json.loads(c.execute("SELECT body FROM events ORDER BY rowid DESC LIMIT 1").fetchone()[0])
        self.assertEqual(event["refs"],[x["ref"] for x in body["results"]])
        self.assertEqual(len(event["refs"]),25)

    def test_hydration_stops_at_shared_deadline_and_audits_only_timely_results(self):
        from types import SimpleNamespace
        from unittest import mock
        for timely in (0,1):
            with self.subTest(timely=timely):
                self.d.query=lambda *args:[self.refs["A"],self.refs["B"],self.refs["C"]]
                clock=[100.0];calls=[];original=Service._row.__get__(self.s,Service)
                def hydrate(ref,scope,f):
                    calls.append(ref)
                    row,data=original(ref,scope,f)
                    if len(calls)>timely:clock[0]=104.0
                    return row,data
                self.s._row=hydrate
                request=self.query(limit=1)
                # Replace only the service clock binding: JWT/HTTP/control clocks
                # remain real, while Guardian and CAS reads are call-through.
                with mock.patch("relaybrain.service.time",SimpleNamespace(monotonic=lambda:clock[0])):
                    response=self.post(request)
                self.assertEqual(response.status_code,200,response.text)
                body=response.json()
                self.assertEqual(body["retrieval"],{"status":"partial","reasons":["deadline"]})
                self.assertEqual(calls,[self.refs["A"],self.refs["B"]][:timely+1])
                self.assertEqual([row["ref"] for row in body["results"]],[self.refs["A"]][:timely])
                self.assertFalse(body["truncated"])
                with self.c.connect() as c:
                    event=json.loads(c.execute("SELECT body FROM events ORDER BY rowid DESC LIMIT 1").fetchone()[0])
                self.assertEqual(event["refs"],[row["ref"] for row in body["results"]])

    def test_driver_success_at_deadline_does_not_start_hydration(self):
        from types import SimpleNamespace
        from unittest import mock
        clock=[100.0]
        def query(*args):
            clock[0]=103.0
            return [self.refs["A"]]
        self.d.query=query
        request=self.query()
        with mock.patch("relaybrain.service.time",SimpleNamespace(monotonic=lambda:clock[0])),mock.patch.object(self.s,"_row",wraps=self.s._row) as hydrate:
            response=self.post(request)
        self.assertEqual(response.status_code,200,response.text)
        body=response.json()
        self.assertEqual(body["results"],[])
        self.assertEqual(body["retrieval"],{"status":"partial","reasons":["deadline"]})
        hydrate.assert_not_called()

    def test_hydration_scope_checks_share_the_deadline(self):
        from types import SimpleNamespace
        from unittest import mock
        original=self.g.scope
        for late_call in (2,3):
            with self.subTest(late_call=late_call):
                clock=[100.0];calls=[]
                self.d.query=lambda *args:[self.refs["A"],self.refs["B"]]
                def scope(*args):
                    result=original(*args)
                    calls.append(1)
                    if len(calls)==late_call:clock[0]=104.0
                    return result
                request=self.query()
                with mock.patch("relaybrain.service.time",SimpleNamespace(monotonic=lambda:clock[0])),mock.patch.object(self.g,"scope",side_effect=scope),mock.patch.object(self.s,"_row",wraps=self.s._row) as hydrate:
                    response=self.post(request)
                self.assertEqual(response.status_code,200,response.text)
                self.assertEqual(response.json()["results"],[])
                self.assertEqual(response.json()["retrieval"],{"status":"partial","reasons":["deadline"]})
                self.assertEqual(hydrate.call_count,late_call-2)

    def test_refusal_audit_deadline_is_reported_even_for_last_candidate(self):
        from types import SimpleNamespace
        from unittest import mock
        original_row=self.s._row;original_audit=self.s._audit
        for revoked in (False,True):
            with self.subTest(revoked=revoked):
                clock=[100.0]
                self.d.query=lambda *args:[self.refs["B"] if revoked else self.refs["C"]]
                def hydrate(ref,scope,f):
                    result=original_row(ref,scope,f)
                    if revoked:self.c.revoke(self.ids["B"],"user","A","read","fixture")
                    return result
                def audit(a,op,q,refs,decision,reason="allowed"):
                    result=original_audit(a,op,q,refs,decision,reason)
                    if decision=="deny":clock[0]=104.0
                    return result
                request=self.query()
                with mock.patch("relaybrain.service.time",SimpleNamespace(monotonic=lambda:clock[0])),mock.patch.object(self.s,"_row",side_effect=hydrate),mock.patch.object(self.s,"_audit",side_effect=audit):
                    body=self.s.explain(request)
                self.assertEqual(body["results"],[])
                self.assertEqual(body["retrieval"],{"status":"partial","reasons":["deadline"]})

    def test_rejected_references_cannot_shift_visible_rrf_scores(self):
        self.d.query=lambda *args: [self.refs["A"]]
        baseline=self.post(self.query()).json()["results"][0]
        for rejected in ([self.refs["C"]], ["rb://synthetic/missing"]):
            self.d.query=lambda *args: rejected+[self.refs["A"]]
            response=self.post(self.query())
            self.assertEqual(response.status_code,200,response.text)
            visible=response.json()["results"][0]
            self.assertEqual(visible["ref"],baseline["ref"])
            self.assertEqual(visible["score"],baseline["score"])

    def test_authorized_multi_store_rrf_preserves_ranks_and_ref_tie_break(self):
        from types import SimpleNamespace
        self.d.query=lambda *args: [self.refs["A"],self.refs["B"]]
        self.s.drivers.append(SimpleNamespace(compartments=self.d.compartments,
            query=lambda *args:[self.refs["B"],self.refs["A"]]))
        response=self.post(self.query())
        self.assertEqual(response.status_code,200,response.text)
        rows=response.json()["results"]
        self.assertEqual([row["ref"] for row in rows],sorted([self.refs["A"],self.refs["B"]]))
        for row in rows:self.assertAlmostEqual(row["score"],1/61+1/62)
        self.assertFalse(response.json()["truncated"])

    def test_revocation_after_hydration_cannot_survive_in_public_ranking(self):
        self.d.query=lambda *args:[self.refs["B"],self.refs["A"]]
        original=self.s._row
        def revoke_after_read(ref,scope,f):
            row,data=original(ref,scope,f)
            if ref==self.refs["B"]:
                self.c.revoke(self.ids["B"],"user","A","read","fixture")
            return row,data
        self.s._row=revoke_after_read
        response=self.post(self.query())
        self.assertEqual(response.status_code,200,response.text)
        rows=response.json()["results"]
        self.assertEqual([row["ref"] for row in rows],[self.refs["A"]])
        self.assertAlmostEqual(rows[0]["score"],1/61)

    def test_get_cited_rev_revoke_etag_and_restart(self):
        r=self.post(self.get("B"),"get").json();self.assertEqual(r["status"],"content")
        self.assertEqual(base64.b64decode(r["content_base64"]),b"needle B\n")
        self.c.revoke(self.ids["B"],"user","A","read","fixture")
        self.assertEqual(self.post(self.get("B",ifNoneMatch=r["sha256"]),"get").json()["status"],"refused")
        self.c=Control(self.root/"control.db")
        self.g.control=self.c
        self.assertEqual(self.post(self.get("B"),"get").json()["status"],"refused")
        self.assertEqual(self.post(self.get("A"),"get").json()["status"],"content")
    def test_continuation_byte_exact(self):
        a=self.post(self.get("A",limitBytes=3),"get").json()
        b=self.post(self.get("A",continueFrom=3,contentHash=a["sha256"]),"get").json()
        self.assertEqual(base64.b64decode(a["content_base64"])+base64.b64decode(b["content_base64"]),b"needle A\n")
        self.assertEqual(self.post(self.get("A",continueFrom=3,contentHash="0"*64),"get").json()["code"],"content_changed")
    def test_race_before_hydration(self):
        original=self.d.query
        def race(*args):
            refs=original(*args);self.c.revoke(self.ids["B"],"user","A","read","fixture");return refs
        self.d.query=race
        response=self.post(self.query())
        self.assertEqual(response.status_code,200,response.text)
        self.assertEqual({x["ref"] for x in response.json()["results"]},{self.refs["A"]})
    def test_driver_deadline_is_unavailable_without_content(self):
        import threading
        done=threading.Event()
        def delayed(*args):
            self.c.revoke(self.ids["B"],"user","A","read","fixture")
            time.sleep(3.2);done.set();return [self.refs["A"]]
        self.d.query=delayed
        response=self.post(self.query())
        self.assertEqual(response.status_code,503,response.text)
        self.assertEqual(response.json(),{"error":"unavailable"})
        self.assertTrue(done.wait(5))
        self.assertEqual(self.post(self.get("B"),"get").json()["status"],"refused")
        self.assertEqual(self.post(self.get("A"),"get").json()["status"],"content")
    def test_stale_and_pending_denied(self):
        with self.c.connect() as c:c.execute("UPDATE state SET value=0 WHERE key='acl_fresh'")
        self.assertEqual(self.post(self.query()).status_code,403)
    def test_idempotent_grants_and_disable(self):
        again=self.c.ensure("synthetic","personal","A","Renamed","fixture",owner="A")["id"]
        self.assertEqual(again,self.ids["A"])
        self.c.deactivate(again,"fixture")
        self.assertNotIn(again,self.g.scope(self.g.verify(self.assertion())))
    def test_http_mcp_same_guardian(self):
        import asyncio,socket,threading,uvicorn
        from fastmcp import Client
        sock=socket.socket();sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        server=uvicorn.Server(uvicorn.Config(application(self.s),log_level="critical",access_log=False))
        thread=threading.Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True);thread.start()
        for _ in range(100):
            if server.started:break
            time.sleep(.02)
        async def run():
            async with Client("http://127.0.0.1:"+str(port)+"/mcp/",auth=self.secret) as client:
                result=await client.call_tool("source_search",{"request":self.query()})
                data=result.data
                self.assertEqual({r["ref"] for r in data["results"]},{self.refs["A"],self.refs["B"]})
                tools=await client.list_tools()
                self.assertEqual({tool.name for tool in tools},{"source_search","source_get","source_explain"})
                result=await client.call_tool("source_explain",{"request":self.query()})
                explained=result.data
                native=self.post(self.query()).json()
                def content_rows(rows):
                    out=[]
                    for row in rows:
                        row=dict(row)
                        for field in ("title","snippet"):
                            begin,sep,rest=row[field].partition("\n")
                            body,end=rest.rsplit("\n",1)
                            self.assertEqual(sep,"\n")
                            self.assertTrue(begin.startswith("BEGIN_UNTRUSTED_rb_"))
                            self.assertEqual(end,begin.replace("BEGIN_","END_",1))
                            row[field]=body
                        out.append(row)
                    return out
                self.assertEqual(content_rows(explained["results"]),content_rows(native["results"]))
                self.assertEqual(explained["retrieval"],native["retrieval"])
                self.assertEqual(explained["truncated"],native["truncated"])
                self.assertEqual(explained["explanation"],{
                    "acl_basis":"container-mapped","ranking":"reciprocal-rank-fusion",
                    "rrf_k":60,"authority":"current-Guardian-grants",
                    "provenance":"cited-CAS-revision"})
                with self.c.connect() as c:
                    event=json.loads(c.execute("SELECT body FROM events WHERE json_extract(body,'$.tool')='explain' ORDER BY rowid DESC LIMIT 1").fetchone()[0])
                self.assertEqual(set(event["refs"]),{self.refs["A"],self.refs["B"]})
                result=await client.call_tool("source_explain",{"request":self.query(sub="admin")})
                empty=result.data
                self.assertEqual(empty["results"],[])
                for hidden in (self.refs["A"],self.refs["B"],self.refs["C"],self.refs["P"]):
                    self.assertNotIn(hidden,json.dumps(empty))
                self.c.revoke(self.ids["B"],"user","A","read","fixture")
                result=await client.call_tool("source_explain",{"request":self.query()})
                self.assertEqual([row["ref"] for row in result.data["results"]],[self.refs["A"]])
                self.assertAlmostEqual(result.data["results"][0]["score"],1/61)
                with self.c.connect() as c:
                    event=json.loads(c.execute("SELECT body FROM events ORDER BY rowid DESC LIMIT 1").fetchone()[0])
                self.assertEqual(event["refs"],[self.refs["A"]])
                result=await client.call_tool("source_get",{"request":self.get("B")})
                self.assertEqual(result.data["status"],"refused")
        try:asyncio.run(run())
        finally:server.should_exit=True;thread.join(5);sock.close()
    def qdrant_fixture(self):
        url=os.environ["RB_TEST_QDRANT"]
        # Only the disposable loopback harness or this job's named CI service.
        self.assertIn(url,("http://127.0.0.1:6333","http://qdrant:6333"))
        col="fixture_"+secrets.token_hex(8)
        def req(path,body,method="POST"):
            r=urllib.request.Request(url+path,data=json.dumps(body).encode(),method=method,headers={"Content-Type":"application/json"})
            # Collection provisioning/cleanup is test administration, not search.
            # Driver calls below retain the contract's three-second deadline.
            with urllib.request.urlopen(r,timeout=30) as response:return json.load(response)
        req("/collections/"+col,{"vectors":{"size":2,"distance":"Dot"}},"PUT")
        self.addCleanup(req,"/collections/"+col,{},"DELETE")
        points=[{"id":i,"vector":[float(i),0.],"payload":{"ref":self.refs[n],"compartment_id":self.ids[n],"contentKind":"docs","category":"relaybrain:note"}} for i,n in enumerate(("A","B","C","P"),1)]
        req("/collections/"+col+"/points?wait=true",{"points":points},"PUT")
        return QdrantDriver(url,col,self.ids.values(),lambda q:[1.,0.])

    @unittest.skipUnless(os.environ.get("RB_TEST_QDRANT"),"isolated Qdrant harness only")
    def test_actual_qdrant_filter_and_fts_conformance(self):
        driver=self.qdrant_fixture()
        f={"version":2,"kinds":["docs"]}
        a=self.g.scope(self.g.verify(self.assertion()))
        self.assertEqual(set(driver.query("needle",a,f,25,time.monotonic()+3)),set(self.d.query("needle",a,f,25,time.monotonic()+3)))
        for narrowed in ({"version":2,"kinds":["code"]},
                         {"version":2,"kinds":["docs"],"categories":["relaybrain:foreign"]}):
            self.assertEqual(driver.query("needle",a,narrowed,25,time.monotonic()+3),[])
        before=driver.calls;self.assertEqual(driver.query("needle",frozenset(),f,25,time.monotonic()+3),[]);self.assertEqual(driver.calls,before)

    @unittest.skipUnless(os.environ.get("RB_TEST_QDRANT"),"isolated Qdrant harness only")
    def test_actual_two_store_http_fusion_revocation_and_partial_coverage(self):
        driver=self.qdrant_fixture();self.s.drivers=[self.d,driver]
        response=self.post(self.query())
        self.assertEqual(response.status_code,200,response.text)
        body=response.json()
        self.assertEqual([row["ref"] for row in body["results"]],sorted([self.refs["A"],self.refs["B"]]))
        self.assertEqual(body["retrieval"],{"status":"complete","reasons":[]})
        for row in body["results"]:self.assertAlmostEqual(row["score"],1/61+1/62)
        self.c.revoke(self.ids["B"],"user","A","read","fixture")
        response=self.post(self.query())
        self.assertEqual(response.status_code,200,response.text)
        self.assertEqual([row["ref"] for row in response.json()["results"]],[self.refs["A"]])
        self.assertAlmostEqual(response.json()["results"][0]["score"],2/61)
        self.assertEqual(self.post(self.get("B"),"get").json()["status"],"refused")
        # A real Qdrant missing-collection refusal leaves the actual FTS store usable.
        missing=QdrantDriver(driver.url,"missing_"+secrets.token_hex(8),self.ids.values(),lambda q:[1.,0.])
        self.s.drivers=[self.d,missing]
        response=self.post(self.query())
        self.assertEqual(response.status_code,200,response.text)
        body=response.json()
        self.assertEqual([row["ref"] for row in body["results"]],[self.refs["A"]])
        self.assertAlmostEqual(body["results"][0]["score"],1/61)
        self.assertEqual(body["retrieval"],{"status":"partial","reasons":["store-unavailable"]})
        with self.c.connect() as c:
            event=json.loads(c.execute("SELECT body FROM events ORDER BY rowid DESC LIMIT 1").fetchone()[0])
        self.assertEqual(event["refs"],[self.refs["A"]])

class RuntimeBoundaryTests(unittest.TestCase):
    def test_default_requires_lifecycle_before_state_creation(self):
        from relaybrain.runtime import build
        with tempfile.TemporaryDirectory() as t:
            path=pathlib.Path(t)/"config.json";path.write_text(json.dumps({"control_db":str(pathlib.Path(t)/"control.db")}))
            with self.assertRaisesRegex(ValueError,"lifecycle"):build(path)
            self.assertFalse((pathlib.Path(t)/"control.db").exists())
    def test_rrf_consensus_and_duplicate_control(self):
        from relaybrain.service import rrf
        result=rrf([["one","consensus"],["two","consensus"]])
        self.assertEqual(result[0][0],"consensus")
        self.assertEqual(rrf([["one","one"]]),rrf([["one"]]))
