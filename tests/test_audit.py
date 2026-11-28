import concurrent.futures,hashlib,json,pathlib,sqlite3,tempfile,unittest,time,asyncio
from unittest.mock import patch,Mock
import test_native
from relaybrain.control import Control,Denied,AuditUnavailable
from relaybrain.drivers.read import FTSDriver

class AuditTests(unittest.TestCase):
    setUp=test_native.NativeTests.setUp
    tearDown=test_native.NativeTests.tearDown
    assertion=test_native.NativeTests.assertion
    query=test_native.NativeTests.query
    get=test_native.NativeTests.get
    post=test_native.NativeTests.post
    def events(self):
        with self.c.connect() as db:return [json.loads(r[0]) for r in db.execute("SELECT body FROM events ORDER BY seq")]
    def access(self):return [e for e in self.events() if e["kind"]=="access"]
    def test_unserved_authorized_scope_is_complete_empty_without_driver_calls(self):
        driver=FTSDriver(self.c,{"unserved"});driver.query=Mock(side_effect=AssertionError("must not dispatch"));self.s.drivers=[driver]
        response=self.post(self.query())
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json(),{"protocol_version":2,"results":[],"retrieval":{"status":"complete","reasons":[]}})
        driver.query.assert_not_called()
        self.assertEqual(self.access()[-1]["reason_code"],"no_entitled_store")
        response=self.post(self.query("admin"));self.assertEqual(response.status_code,200)
        driver.query.assert_not_called();self.assertEqual(self.access()[-1]["reason_code"],"empty_scope")
    def test_empty_entitlement_is_identical_with_zero_or_hidden_stores(self):
        from relaybrain.service import Service
        from relaybrain.http import application
        from starlette.testclient import TestClient
        responses=[]
        healthy=FTSDriver(self.c,{self.ids["A"]})
        healthy.query=Mock(return_value=[self.refs["A"]])
        failed=FTSDriver(self.c,{self.ids["A"]})
        failed.query=Mock(side_effect=RuntimeError("private-hidden-store-error"))
        for drivers in ([],[healthy],[failed]):
            service=Service(self.g,self.cas,drivers,["relaybrain:note"])
            with TestClient(application(service)) as client:
                response=client.post("/knowledge/search",json=self.query("admin"),
                    headers={"Authorization":"Bearer "+self.secret})
            self.assertEqual(response.status_code,200)
            responses.append(response.content)
            self.assertEqual(response.json(),{"protocol_version":2,"results":[],
                "retrieval":{"status":"complete","reasons":[]}})
            self.assertEqual(self.access()[-1]["reason_code"],"empty_scope")
            self.assertEqual(self.access()[-1]["refs"],[])
        self.assertEqual(responses[0],responses[1])
        self.assertEqual(responses[0],responses[2])
        healthy.query.assert_not_called()
        failed.query.assert_not_called()
        with self.assertRaisesRegex(ValueError,"driver bound"):
            Service(self.g,self.cas,[healthy]*9,["relaybrain:note"])

    def test_nonempty_entitled_attempt_all_failed_is_still_503(self):
        def failed(*args):raise RuntimeError("private-driver-error")
        self.d.query=failed
        response=self.post(self.query())
        self.assertEqual(response.status_code,503)
        self.assertEqual(response.json(),{"error":"unavailable"})
        self.assertEqual(self.access()[-1]["decision"],"deny")
        self.assertEqual(self.access()[-1]["reason_code"],"store_unavailable")
        self.assertEqual(self.access()[-1]["query_hash"],hashlib.sha256(b"needle").hexdigest())
        self.assertNotIn("private-driver-error",json.dumps(self.events()))
    def test_channel_assertion_and_mapping_denials_are_private_and_timestamped(self):
        canary="private-claim-canary"
        before=len(self.access())
        self.assertEqual(self.post(self.query(assertion=canary),auth=False).status_code,401)
        for token in [canary,self.assertion(sub=canary,aud="wrong"),self.assertion(exp=1)]:
            self.assertEqual(self.post(self.query(assertion=token)).status_code,403)
        with self.assertRaises(Denied):self.g.channel("Bearer nonascii-ñ")
        self.assertEqual(self.post(self.query("unmapped")).status_code,403)
        events=self.access()[before:]
        self.assertEqual(len(events),5)
        for event in events:
            self.assertEqual(event["decision"],"deny");self.assertIsInstance(event["ts"],int)
            self.assertTrue(event["decision_id"]);self.assertEqual(event["acl_basis"],"container-mapped")
            self.assertIsInstance(event["mapping_version"],int);self.assertIsInstance(event["acl_version"],int)
        for event in events[:-1]:self.assertIsNone(event["sub"]);self.assertIsNone(event["jti"])
        self.assertEqual(events[-1]["sub"],"unmapped")
        encoded=json.dumps(events)
        self.assertNotIn(canary,encoded);self.assertNotIn(self.secret,encoded)
        self.assertNotIn("Bearer",encoded)
    def test_get_refusals_etag_and_invalid_request_have_explicit_decisions(self):
        allowed=self.post(self.get("A"),"get").json()
        self.assertIsNone(self.access()[-1]["query_hash"])
        self.assertEqual(self.post(self.get("A",ifNoneMatch=allowed["sha256"]),"get").json()["status"],"notModified")
        self.assertEqual(self.access()[-1]["decision"],"allow");self.assertEqual(self.access()[-1]["reason_code"],"not_modified")
        self.c.revoke(self.ids["B"],"user","A","read","fixture")
        self.assertEqual(self.post(self.get("B"),"get").json()["status"],"refused")
        self.assertEqual(self.access()[-1]["reason_code"],"content_refused");self.assertEqual(self.access()[-1]["refs"],[])
        self.assertEqual(self.post(self.get("A",continueFrom=1,contentHash="0"*64),"get").json()["code"],"content_changed")
        self.assertEqual(self.access()[-1]["reason_code"],"content_changed")
        self.assertEqual(self.post(self.query(filter={"version":2,"kinds":[]})).status_code,400)
        self.assertEqual(self.access()[-1]["reason_code"],"invalid_request")
        self.assertEqual(self.access()[-1]["sub"],"A")
        self.assertEqual(self.client.post("/knowledge/search",content=b"{private-body-canary",headers={"Authorization":"Bearer "+self.secret}).status_code,400)
        self.assertNotIn("private-body-canary",json.dumps(self.events()))
    def test_row_denial_and_empty_final_window_are_audited_without_denied_reference(self):
        self.d.query=lambda *args:["rb://private-denied-reference"]
        self.assertEqual(self.post(self.query()).status_code,200)
        self.assertIn("content_refused",[e["reason_code"] for e in self.access()])
        self.assertNotIn("private-denied-reference",json.dumps(self.events()))
        full=self.post(self.get("A"),"get").json()
        self.assertEqual(self.post(self.get("A",continueFrom=full["totalBytes"],contentHash=full["sha256"]),"get").json()["status"],"refused")
        self.assertEqual(self.access()[-1]["reason_code"],"content_refused")
    def test_channel_flood_is_globally_aggregated_and_does_not_block_authority(self):
        def deny(_):
            with self.assertRaises(Denied):self.g.channel(b"Bearer attacker-canary")
        with patch("relaybrain.security.time.monotonic",return_value=1000):
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(deny,range(5000)))
        events=[e for e in self.access() if e["reason_code"]=="channel_refused"]
        self.assertEqual(len(events),1)
        self.assertEqual(events[0]["aggregation"]["count"],1)
        self.assertEqual(self.g._channel_pending,4999)
        with patch("relaybrain.security.time.monotonic",return_value=1060):deny(0)
        events=[e for e in self.access() if e["reason_code"]=="channel_refused"]
        self.assertEqual(len(events),2)
        self.assertEqual(events[-1]["aggregation"]["count"],5000)
        self.assertNotIn("attacker-canary",json.dumps(events))
        self.assertEqual(self.post(self.query()).status_code,200)
        self.g._channel_next=0
        with self.c.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            start=time.perf_counter()
            self.assertEqual(self.client.get("/healthz").status_code,401)
            self.assertLess(time.perf_counter()-start,1)
        self.assertEqual(self.g._channel_pending,1)
        self.g._channel_next=0
        with patch.object(self.c,"audit",side_effect=OSError("unavailable")):
            self.assertEqual(self.client.get("/healthz").status_code,401)
        self.assertEqual(self.post(self.query()).status_code,200)
    def test_channel_raw_utf8_and_explain_audit_are_truthful(self):
        self.g.secret="sécRet-ñ"
        # TestClient normalizes header encodings; exercise actual ASGI bytes.
        from relaybrain.http import ChannelMiddleware
        async def status(raw):
            messages=[]
            async def send(message):messages.append(message)
            async def receive():return {"type":"http.request","body":b""}
            async def accepted(scope,receive,send):
                await send({"type":"http.response.start","status":200,"headers":[]})
            await ChannelMiddleware(accepted,self.g)({"type":"http","method":"GET","headers":[(b"authorization",raw)]},receive,send)
            return messages[0]["status"]
        self.assertEqual(asyncio.run(status("Bearer sécRet-ñ".encode())),200)
        self.assertEqual(asyncio.run(status("Bearer sécRet-ñ".encode("latin-1"))),401)
        result=self.s.explain(self.query())
        self.assertIn("explanation",result)
        self.assertEqual(self.access()[-1]["tool"],"explain")
        self.assertEqual(self.access()[-1]["query_hash"],hashlib.sha256(b"needle").hexdigest())
        with self.assertRaises(Denied):self.s.explain(self.query(assertion="invalid"))
        self.assertEqual(self.access()[-1]["tool"],"explain")
    def test_concurrent_append_is_monotone_hash_chained_and_audit_failure_releases_nothing(self):
        def append(_):
            try:return self.c.audit("request","deny","invalid_request")
            except AuditUnavailable:return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            receipts=list(pool.map(append,range(24)))
        self.assertGreater(sum(receipt is not None for receipt in receipts),0)
        with patch("relaybrain.control.time.time_ns",return_value=0):self.c.audit("request","deny","invalid_request")
        with self.c.connect() as db:rows=list(db.execute("SELECT body,previous,digest FROM events ORDER BY seq"))
        previous="";times=[]
        for body,prior,digest in rows:
            self.assertEqual(prior,previous);self.assertEqual(digest,hashlib.sha256((previous+body).encode()).hexdigest())
            previous=digest;times.append(json.loads(body)["ts"])
        self.assertEqual(times,sorted(set(times)))
        with patch.object(self.c,"event",side_effect=OSError("ledger-unavailable")) as event:
            response=self.post(self.query())
            self.assertEqual(response.status_code,503)
            self.assertEqual(response.json(),{"error":"unavailable"})
            self.assertEqual(event.call_count,1)
            with self.assertRaises(AuditUnavailable):self.s.search(self.query())
    def test_locked_ledger_is_bounded_503_without_content_and_recovers(self):
        with self.c.connect() as lock:
            lock.execute("BEGIN IMMEDIATE")
            with patch.object(self.c,"_audit",wraps=self.c._audit) as append:
                start=time.monotonic()
                response=self.post(self.query())
                self.assertEqual(response.status_code,503)
                self.assertEqual(response.json(),{"error":"unavailable"})
                self.assertEqual(append.call_count,1)
                self.assertLess(time.monotonic()-start,8)
        self.assertEqual(self.post(self.query()).status_code,200)
        with patch.object(self.c,"event",side_effect=sqlite3.OperationalError("database is locked")):
            for response in [
                self.post(self.get("A"),"get"),
                self.client.post("/knowledge/search",content=b"{",headers={"Authorization":"Bearer "+self.secret}),
                self.client.post("/knowledge/search",content=b"x"*65537,headers={"Authorization":"Bearer "+self.secret}),
            ]:
                self.assertEqual(response.status_code,503)
                self.assertEqual(response.json(),{"error":"unavailable"})

class OldLedgerTests(unittest.TestCase):
    def test_opening_old_database_preserves_every_legacy_byte_and_chain(self):
        with tempfile.TemporaryDirectory() as temp:
            file=pathlib.Path(temp)/"old.db"
            body='{"kind":"control","schema_version":1,"action":"legacy"}'
            digest=hashlib.sha256(body.encode()).hexdigest()
            with sqlite3.connect(file) as db:
                db.execute("CREATE TABLE events(seq INTEGER PRIMARY KEY,body TEXT,previous TEXT,digest TEXT)")
                db.execute("INSERT INTO events VALUES(1,?,?,?)",(body,"",digest))
            control=Control(file)
            with control.connect() as db:self.assertEqual(db.execute("SELECT body,previous,digest FROM events").fetchall(),[(body,"",digest)])
            control.audit("request","deny","invalid_request")
            with control.connect() as db:
                rows=db.execute("SELECT body,previous,digest FROM events ORDER BY seq").fetchall()
                versions=dict(db.execute("SELECT key,value FROM state"))
            self.assertEqual(rows[0],(body,"",digest));self.assertNotIn("ts",json.loads(rows[0][0]))
            self.assertEqual(rows[1][1],digest)
            self.assertEqual(rows[1][2],hashlib.sha256((digest+rows[1][0]).encode()).hexdigest())
            self.assertGreater(json.loads(rows[1][0])["ts"],0)
            self.assertEqual(versions["mapping_version"],1);self.assertEqual(versions["acl_version"],1)
