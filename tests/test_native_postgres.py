"""Pure/native adapter tests. Actual PG/source SQL require separate harness review."""
import unittest.mock as _s0b_mock
from relaybrain.foundation.postgres import native as _s0b_native
import asyncio,hashlib,json,tempfile,time,threading,unittest
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient
from relaybrain.security import Guardian,_verify_assertion,AssertionRefused
from relaybrain.control import Denied,AuditUnavailable
from relaybrain.foundation.postgres import native as n, final_access as fa, access_release as rel, access_encoding as enc
from relaybrain.foundation.postgres.channel_samples import ChannelSamples
from relaybrain.foundation.postgres.protocols import Deployment,PrefilterScope
from datetime import datetime,timezone

DEP="00000000-0000-0000-0000-000000000001"
CHAIN="00000000-0000-0000-0000-000000000002"
COMP="00000000-0000-0000-0000-000000000003"
class Driver:
 compartments=None
 def query(self,*args):return ["fixture.md"]
@contextmanager
def checkout():yield object()

class Tests(unittest.TestCase):
 def setUp(self):
  _s0b = _s0b_mock.patch.object(_s0b_native, "wire_catalog", lambda _source, _ids: {}); _s0b.start(); self.addCleanup(_s0b.stop)  # S0b: this fake checkout serves no compartment catalog read
  self.key=Ed25519PrivateKey.generate();self.samples=ChannelSamples(DEP,CHAIN,lambda:None)
  self.g=Guardian(None,{"k":self.key.public_key()},"iss","aud","secret",channel_sink=self.samples)
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.s=n.Source(self.g,Deployment(DEP,"iss","aud"),CHAIN,checkout,self.tmp.name,[Driver()],["relaybrain:note"],
   rel.ClockBounds(0,0,0,1000,500000000),lambda:True)
  self.addCleanup(self.s.dispatch.close)
 def token(self,**changes):
  now=int(time.time());data={"iss":"iss","aud":"aud","sub":"A","jti":"j","act":"relayhall-core",
    "grp":[],"iat":now,"nbf":now-10,"exp":now+30,**changes}
  return jwt.encode(data,self.key,algorithm="EdDSA",headers={"kid":"k","typ":"rh-knowledge-assertion+jwt"})
 def request(self,**changes):
  return {"protocol_version":2,"assertion":self.token(),"ref":"fixture.md","compartment_id":COMP,
   "filter":{"version":2,"kinds":["docs"]},"limitBytes":3,**changes}
 def owner(self,r=None):
  return n.RequestOwner(self.s,"get",json.dumps(r or self.request()).encode(),False)
 def envelope(self,body=b'{"x":1}'):
  receipt=rel.Receipt(DEP,CHAIN,COMP,1,"a"*64,"b"*64,"c"*64,enc.sha(body),len(body))
  return rel.Envelope._committed(body,receipt,("tokens",),"d"*64)
 def test_crypto_legacy_effects_and_separate_audience_admission(self):
  class Sink:
   def __init__(self):self.calls=[]
   def audit(self,*a,**k):self.calls.append((a,k))
  sink=Sink();legacy=Guardian(sink,{"k":self.key.public_key()},"iss","aud","secret")
  for changes in ({},{"aud":["other","aud"]},{"sub":"s"*257},{"jti":"j"*257},{"jti":""},{"grp":[""]}):
   token=self.token(**changes);self.assertEqual(dict(legacy.verify(token)),_verify_assertion(token,legacy.keys,"iss","aud"))
  self.assertEqual(sink.calls,[])
  for token in ("broken",self.token(aud="other"),self.token(exp=1),self.token(grp=["g"*257])):
   with self.assertRaises(Denied) as caught:legacy.verify(token,tool="get")
   self.assertTrue(caught.exception.audited)
  self.assertEqual(len(sink.calls),4)
  with patch.object(sink,"audit",side_effect=AuditUnavailable):
   with self.assertRaises(AuditUnavailable):legacy.verify("bad")
  admitted=n.admit_claims(self.g,self.token(aud=["other","aud","aud"]))
  self.assertEqual(admitted.audiences,("other","aud","aud"));self.assertEqual(admitted.verified[3],"aud")
  for changes in ({"aud":["aud"]*17},{"sub":"s"*257},{"jti":"j"*257},{"aud":["aud","x"*257]}):
   with self.assertRaises(AssertionRefused):n.admit_claims(self.g,self.token(**changes))
 def test_fixed_filter_jcs_golden_subset(self):
  f={"version":2,"kinds":["docs"],"categories":["é","\n"]}
  expected=b'{"categories":["\xc3\xa9","\\n"],"kinds":["docs"],"version":2}'
  self.assertEqual(n.filter_hash(f),hashlib.sha256(expected).hexdigest())
  for f in ({"version":2,"kinds":["\ud800"]},{"version":2,"kinds":[],"arbitrary":1},{"version":2.0,"kinds":[]}):
   with self.assertRaises(ValueError):n.filter_hash(f)
 def test_channel_no_legacy_audit_and_unknown_snapshot_retention(self):
  with patch.object(self.g,"audit",side_effect=AssertionError("legacy")):
   with self.assertRaises(Denied) as c:self.g.channel(b"wrong")
   self.assertFalse(c.exception.audited)
  snapshot=self.samples.sample;self.assertEqual(snapshot.count,1)
  self.samples.reject();self.assertEqual(self.samples.sample,snapshot);self.assertEqual(self.samples.pending,1)
  with patch("relaybrain.foundation.postgres.channel_samples.store_sample",return_value=True):
   self.samples.checkout=checkout;self.samples.next=0;self.samples.reject()
  self.assertIsNone(self.samples.sample);self.assertEqual(self.samples.pending,2)
 def test_channel_concurrent_arrivals_not_lost_after_ack(self):
  started=threading.Event();go=threading.Event()
  def store(*args):
   started.set();self.assertTrue(go.wait(2));return True
  self.samples.checkout=checkout
  with patch("relaybrain.foundation.postgres.channel_samples.store_sample",side_effect=store):
   t=threading.Thread(target=self.samples.reject);t.start();self.assertTrue(started.wait(2))
   for _ in range(10):self.samples.reject()
   go.set();t.join(3)
  self.assertEqual(self.samples.pending,10);self.assertIsNone(self.samples.sample)
  self.samples.pending=enc.MAX_INT;self.samples.next=time.monotonic()+60;self.samples.reject()
  self.assertEqual(self.samples.pending,enc.MAX_INT)
 # K1 DEV finding F-DEV46-1 / the stage-2 check's NH1: a /healthz probe that meets the lifecycle apply's row lock.
 def test_healthz_names_the_reason_of_not_ready_and_never_fails(self):
  from relaybrain.foundation.postgres.readiness import Verdict
  class Ready:
   def __init__(self,answers):self.answers=list(answers)
   async def check(self):
    answer=self.answers.pop(0)
    if isinstance(answer,BaseException):raise answer
    return answer
  self.s.ready=Ready([Verdict(False,"lock_timeout"),Verdict(True,None),Verdict(False,"expired"),RuntimeError("fixture")])
  with TestClient(n.application(self.s),raise_server_exceptions=False) as client:
   get=lambda:client.get("/healthz",headers={"authorization":"Bearer secret"})
   for status,body in ((503,{"ready":False,"reason":"lock_timeout"}),(200,{"ready":True}),
                       (503,{"ready":False,"reason":"expired"}),(503,{"ready":False,"reason":"error"})):
    response=get();self.assertEqual((response.status_code,response.json()),(status,body))
   self.s.ready=None
   response=get();self.assertEqual((response.status_code,response.json()),(503,{"ready":False,"reason":"not_configured"}))
   self.assertEqual(client.get("/healthz").status_code,401)
 def test_malformed_overflow_and_claim_overflow_one_private_denial(self):
  records=[]
  def deny(*args,**kw):records.append((args,kw));return {}
  with patch.object(fa,"deny_request",side_effect=deny),patch.object(self.g,"audit",side_effect=AssertionError("legacy")):
   with TestClient(n.application(self.s)) as client:
    for body,status in ((b"{private",400),(b"x"*1000000,413),(json.dumps(self.request(assertion=self.token(sub="SECRET"*100))).encode(),403)):
     response=client.post("/knowledge/get",content=body,headers={"authorization":"Bearer secret"})
     self.assertEqual(response.status_code,status)
    self.assertEqual(client.post("/mcp/",json={},headers={"authorization":"Bearer secret"}).status_code,404)
  self.assertEqual(len(records),3)
  self.assertEqual(records[1][0][4],enc.invalid_request(DEP,"request",b"x"*65537,True))
  self.assertEqual([r[0][5] for r in records],["request","request","get"])
  self.assertTrue(all(r[1]["verified"]==(None,)*5 for r in records))
  self.assertNotIn("SECRET",repr(records));self.assertNotIn("private",repr(records))
 def test_real_CAS_preparation_and_finalizer_receives_exact_protocol_bytes(self):
  data=b"abcdef";h=enc.sha(data);Path(self.tmp.name,h).write_bytes(data)
  head=enc.Head("fixture.md",COMP,1,h,len(data),"Title","Label","docs","relaybrain:note")
  scope=PrefilterScope(DEP,"A",(COMP,),1,1,1,1,datetime.now(timezone.utc),"read")
  captured=[]
  def final(c,d,chain,a,p,**kw):
   captured.append(p);self.assertTrue(kw["assertion_current"]())
   receipt=rel.Receipt(DEP,CHAIN,a.decision_id,1,"a"*64,a.request_hash,p.fingerprint(),enc.sha(p.body),len(p.body))
   return rel.Envelope._committed(p.body,receipt,("tokens",),a.assertion_hash)
  with patch.object(self.s,"prefilter",return_value=scope),patch.object(n,"_transaction",checkout),\
       patch.object(fa,"_head",return_value=head),patch.object(fa,"finalize",side_effect=final):
   # transaction stub accepts connection argument separately.
   with patch.object(n,"_transaction",lambda c:checkout()):
    owner=self.owner();e=owner.run()
    self.assertIsInstance(e,rel.Envelope)
    self.assertEqual(json.loads(e.body)["content_base64"],"YWJj")
    self.assertEqual(captured[0].window,b"abc")
    Path(self.tmp.name,h).write_bytes(b"CORRUPT")
    with patch.object(fa,"deny_request",return_value={}) as denial:
     error=self.owner().run();self.assertEqual(error.status,200);self.assertEqual(denial.call_count,1)
 def test_exact_asgi_body_and_send_failures_no_retry(self):
  async def run(fail_at=None):
   owner=self.owner();owner.assertion=self.token();owner.admitted=n.admit_claims(self.g,owner.assertion)
   body=b'{"content":"exact"}';a_hash=enc.sha(owner.assertion.encode())
   r=rel.Receipt(DEP,CHAIN,COMP,1,"a"*64,"b"*64,"c"*64,enc.sha(body),len(body))
   e=rel.Envelope._committed(body,r,("tokens",),a_hash)
   m=time.monotonic_ns();w=time.time_ns();conf=rel.Confirmation(m,m,w,w+10000000000,("tokens",))
   messages=[]
   async def send(message):
    messages.append(message)
    if len(messages)==fail_at:raise OSError("disconnect")
   async def receive():return {"type":"http.disconnect"}
   await n.ExactResponse(self.s,owner,e,conf)({"type":"http","method":"POST"},receive,send)
   return messages,body
  messages,body=asyncio.run(run());self.assertEqual(messages[1]["body"],body)
  self.assertEqual(len(asyncio.run(run(1))[0]),1)
  self.assertEqual(len(asyncio.run(run(2))[0]),2)
 def test_partial_disconnect_sends_nothing(self):
  async def run():
   messages=[];inputs=iter([{"type":"http.request","body":b'{"partial":',"more_body":True},{"type":"http.disconnect"}])
   async def receive():return next(inputs)
   async def send(message):messages.append(message)
   await n.application(self.s)({"type":"http","method":"POST","path":"/knowledge/get","raw_path":b"/knowledge/get",
    "query_string":b"","headers":[(b"authorization",b"Bearer secret")],"http_version":"1.1","server":("test",80),"client":("test",1),"scheme":"http"},receive,send)
   return messages
  with patch.object(fa,"deny_request",side_effect=AssertionError("no worker")):
   self.assertEqual(asyncio.run(run()),[])
 def test_cancel_inflight_worker_never_reaudits_or_sends(self):
  async def run():
   started=threading.Event();go=threading.Event();done=threading.Event();calls=[];messages=[]
   def worker(owner):
    started.set();go.wait(2);calls.append(owner.id);owner.state="committed";done.set();return self.envelope()
   raw=json.dumps(self.request()).encode();sent=False
   async def receive():
    nonlocal sent
    if not sent:sent=True;return {"type":"http.request","body":raw,"more_body":False}
    await asyncio.Event().wait()
   async def send(message):messages.append(message)
   scope={"type":"http","method":"POST","path":"/knowledge/get","raw_path":b"/knowledge/get","query_string":b"",
    "headers":[(b"authorization",b"Bearer secret")],"http_version":"1.1","server":("test",80),"client":("test",1),"scheme":"http"}
   with patch.object(n.RequestOwner,"run",worker),patch.object(fa,"deny_request",side_effect=AssertionError("duplicate")):
    task=asyncio.create_task(n.application(self.s)(scope,receive,send))
    for _ in range(100):
     if started.is_set():break
     await asyncio.sleep(.005)
    self.assertTrue(started.is_set());task.cancel()
    try:await task
    except asyncio.CancelledError:pass
    go.set()
    for _ in range(100):
     if done.is_set():break
     await asyncio.sleep(.005)
    self.assertTrue(done.is_set())
   self.assertEqual(len(calls),1);self.assertEqual(messages,[])
  asyncio.run(run())


 def test_cancel_confirmation_never_sends_or_appends_again(self):
  async def run():
   started=threading.Event();go=threading.Event();done=threading.Event();messages=[]
   def confirmation(*args):
    started.set();go.wait(2);done.set();return None
   raw=json.dumps(self.request()).encode()
   async def receive():return {"type":"http.request","body":raw,"more_body":False}
   async def send(message):messages.append(message)
   scope={"type":"http","method":"POST","path":"/knowledge/get","raw_path":b"/knowledge/get","query_string":b"",
    "headers":[(b"authorization",b"Bearer secret")],"http_version":"1.1","server":("test",80),"client":("test",1),"scheme":"http"}
   with patch.object(n.RequestOwner,"run",return_value=self.envelope()),patch.object(self.s,"confirmation",side_effect=confirmation),\
        patch.object(fa,"deny_request",side_effect=AssertionError("second event")):
    task=asyncio.create_task(n.application(self.s)(scope,receive,send))
    for _ in range(100):
     if started.is_set():break
     await asyncio.sleep(.005)
    self.assertTrue(started.is_set());task.cancel()
    try:await task
    except asyncio.CancelledError:pass
    go.set()
    for _ in range(100):
     if done.is_set():break
     await asyncio.sleep(.005)
    self.assertTrue(done.is_set());self.assertEqual(messages,[])
  asyncio.run(run())
 def test_unknown_channel_commit_reuses_sample_id(self):
  self.samples.checkout=checkout
  seen=[]
  def ambiguous(c,sample):seen.append(sample);raise OSError("ack lost")
  with patch("relaybrain.foundation.postgres.channel_samples.store_sample",side_effect=ambiguous):
   self.samples.reject();self.samples.next=0;self.samples.reject()
  self.assertEqual(seen[0],seen[1]);self.assertEqual(self.samples.pending,1)
  self.assertEqual(self.samples.sample.id,seen[0].id)
 def test_search_preparation_returns_bounded_fenced_protocol(self):
  data=b"synthetic";h=enc.sha(data);Path(self.tmp.name,h).write_bytes(data)
  head=enc.Head("fixture.md",COMP,1,h,len(data),"Title","Label","docs","relaybrain:note")
  scope=PrefilterScope(DEP,"A",(COMP,),1,1,1,1,datetime.now(timezone.utc),"read")
  r={"protocol_version":2,"assertion":self.token(),"q":"synthetic","filter":{"version":2,"kinds":["docs"]}}
  o=n.RequestOwner(self.s,"search",json.dumps(r).encode(),False);o.assertion=r["assertion"];o.admitted=n.admit_claims(self.g,o.assertion)
  with patch.object(self.s,"prefilter",return_value=scope),patch.object(n,"_transaction",lambda c:checkout()),patch.object(fa,"_head",return_value=head):
   prepared=self.s.prepare(o,r,r["filter"])
  result=json.loads(prepared.body);self.assertEqual(len(result["results"]),1)
  self.assertIn("BEGIN_UNTRUSTED_",result["results"][0]["snippet"])
  self.assertEqual(prepared.heads,(head,));prepared.fingerprint()


 def test_cancel_before_worker_dispatch_releases_slot_once(self):
  semaphore=threading.BoundedSemaphore(1);self.assertTrue(semaphore.acquire(False))
  reservation=n.Reservation(semaphore);reservation.cancel()
  self.assertFalse(reservation.start());reservation.finish();reservation.cancel()
  self.assertTrue(semaphore.acquire(False));self.assertFalse(semaphore.acquire(False))
  semaphore.release()

 def test_filter_unicode_and_control_scalar_vectors(self):
  f={'version': 2, 'kinds': ['"', '\\', '\t', '\x00', '😀', 'é', 'é']}
  expected=bytes.fromhex("7b226b696e6473223a5b225c22222c225c5c222c225c74222c225c7530303030222c22f09f9880222c22c3a9222c2265cc81225d2c2276657273696f6e223a327d")
  self.assertEqual(n.filter_hash(f),enc.sha(expected))
  with self.assertRaises(ValueError):n.filter_hash({"version":2.0,"kinds":[]})
  self.assertNotEqual(n.filter_hash({'version': 2, 'kinds': ['é']}),n.filter_hash({'version': 2, 'kinds': ['é']}))

 def test_confirmation_saturation_and_cancelled_inflight_stay_bounded(self):
  async def run():
   go=threading.Event();lock=threading.Lock();started=[];done=[]
   def confirmation(*args):
    with lock:started.append(1)
    go.wait(5)
    with lock:done.append(1)
    return None
   scope={"type":"http","method":"POST","path":"/knowledge/get","raw_path":b"/knowledge/get","query_string":b"",
    "headers":[(b"authorization",b"Bearer secret")],"http_version":"1.1","server":("test",80),"client":("test",1),"scheme":"http"}
   raw=json.dumps(self.request()).encode()
   bounded_s=n.Source(self.g,Deployment(DEP,"iss","aud"),CHAIN,checkout,self.tmp.name,[Driver()],["relaybrain:note"],
    rel.ClockBounds(0,0,0,1000,500000000),lambda:True,max_concurrency=4)
   self.addCleanup(bounded_s.dispatch.close)
   app=n.application(bounded_s)
   async def request():
    messages=[]
    async def receive():return {"type":"http.request","body":raw,"more_body":False}
    async def send(m):messages.append(m)
    await app(scope,receive,send)
    return messages
   with patch.object(n.RequestOwner,"run",return_value=self.envelope()) as workers,patch.object(bounded_s,"confirmation",side_effect=confirmation):
    tasks=[asyncio.create_task(request()) for _ in range(4)]
    try:
     for _ in range(200):
      if len(started)==4:break
      await asyncio.sleep(.005)
     self.assertEqual(len(started),4)
     for _ in range(20):self.assertEqual((await request())[0]["status"],503)
     self.assertEqual(workers.call_count,4)
     for task in tasks:task.cancel()
     await asyncio.gather(*tasks,return_exceptions=True)
     # Cancellation cannot make room while abandoned thread calls still run.
     for _ in range(20):self.assertEqual((await request())[0]["status"],503)
     self.assertEqual(workers.call_count,4);self.assertEqual(len(started),4)
    finally:
     go.set()
     await asyncio.gather(*tasks,return_exceptions=True)
     for _ in range(200):
      if len(done)==4:break
      await asyncio.sleep(.005)
    self.assertEqual(len(done),4)
    for _ in range(4):self.assertTrue(bounded_s.capacity.acquire(False))
    self.assertFalse(bounded_s.capacity.acquire(False))
    for _ in range(4):bounded_s.capacity.release()
  asyncio.run(run())

 def test_response_send_retains_slot_until_terminal_cancellation(self):
  async def run():
   semaphore=threading.BoundedSemaphore(1);semaphore.acquire()
   reservation=n.Reservation(semaphore);entered=asyncio.Event();block=asyncio.Event()
   async def response(*args):entered.set();await block.wait()
   owner=self.owner()
   task=asyncio.create_task(n.ReservedResponse(response,reservation,owner)({},None,None))
   await entered.wait();self.assertFalse(semaphore.acquire(False))
   task.cancel()
   with self.assertRaises(asyncio.CancelledError):await task
   self.assertTrue(semaphore.acquire(False));self.assertFalse(semaphore.acquire(False));self.assertFalse(owner.wanted())
   semaphore.release()
  asyncio.run(run())

 def test_native_search_collapses_snapshots_filters_moc_and_applies_authority_weights(self):
  bodies = {
   "moc.md": b"---\ncategory: relaybrain:note-moc\n---\nMOC index",
   "snap1.md": b"---\ncategory: relaybrain:note-relayhall-report-snapshot\nrelayhall-report-id: rpt-1\n---\nSnap 1",
   "snap2.md": b"---\ncategory: relaybrain:note-relayhall-report-snapshot\nrelayhall-report-id: rpt-1\n---\nSnap 2",
   "canon.md": b"---\ncategory: relaybrain:note-canonical\n---\nCanonical decision",
   "plain.md": b"Plain note",
  }
  cats = {
   "moc.md": "relaybrain:note-moc",
   "snap1.md": "relaybrain:note-relayhall-report-snapshot",
   "snap2.md": "relaybrain:note-relayhall-report-snapshot",
   "canon.md": "relaybrain:note-canonical",
   "plain.md": "relaybrain:note",
  }
  heads = {}
  for ref, body in bodies.items():
   h = enc.sha(body)
   Path(self.tmp.name, h).write_bytes(body)
   heads[ref] = enc.Head(ref, COMP, 1, h, len(body), ref, "Label", "docs", cats[ref])

  seen_limits = []
  class SemDriver:
   leg = "semantic"
   ref_prefix = None
   compartments = None
   def query(self, q, scope_ids, f, limit, deadline):
    seen_limits.append(limit)
    return ["moc.md", "snap1.md", "snap2.md", "canon.md", "plain.md"]
  class LexDriver:
   leg = "lexical"
   ref_prefix = None
   compartments = None
   def query(self, q, scope_ids, f, limit, deadline):
    seen_limits.append(limit)
    return ["canon.md"]

  src = n.Source(
   self.g, Deployment(DEP, "iss", "aud"), CHAIN, checkout, self.tmp.name,
   [SemDriver(), LexDriver()], list(set(cats.values())),
   rel.ClockBounds(0, 0, 0, 1000, 500000000), lambda: True,
  )
  self.addCleanup(src.dispatch.close)
  scope = PrefilterScope(DEP, "A", (COMP,), 1, 1, 1, 1, datetime.now(timezone.utc), "read")

  r = {"protocol_version": 2, "assertion": self.token(), "q": "decision", "limit": 5, "filter": {"version": 2, "kinds": ["docs"]}}
  o = n.RequestOwner(src, "search", json.dumps(r).encode(), False)
  o.assertion = r["assertion"]; o.admitted = n.admit_claims(self.g, o.assertion)
  with patch.object(src, "prefilter", return_value=scope), patch.object(n, "_transaction", lambda c: checkout()), patch.object(fa, "_head", side_effect=lambda cur, dep, ref, cid: heads[ref]):
   prepared = src.prepare(o, r, r["filter"])
  refs = [item["ref"] for item in json.loads(prepared.body)["results"]]
  self.assertEqual(seen_limits, [25, 25])
  self.assertEqual(refs, ["canon.md", "plain.md", "snap1.md"])

  # Explicitly requesting relaybrain:note-moc preserves MOC notes.
  r_moc = {"protocol_version": 2, "assertion": self.token(), "q": "decision", "limit": 5, "filter": {"version": 2, "kinds": ["docs"], "categories": ["relaybrain:note-moc"]}}
  o_moc = n.RequestOwner(src, "search", json.dumps(r_moc).encode(), False)
  o_moc.assertion = r_moc["assertion"]; o_moc.admitted = n.admit_claims(self.g, o_moc.assertion)
  with patch.object(src, "prefilter", return_value=scope), patch.object(n, "_transaction", lambda c: checkout()), patch.object(fa, "_head", side_effect=lambda cur, dep, ref, cid: heads[ref]):
   prepared_moc = src.prepare(o_moc, r_moc, r_moc["filter"])
  refs_moc = [item["ref"] for item in json.loads(prepared_moc.body)["results"]]
  self.assertIn("moc.md", refs_moc)

 def test_pending_semantic_leg_preserves_scoped_keyword_hits_on_the_first_search(self):
  body = b"local synthetic keyword match"
  digest = enc.sha(body)
  Path(self.tmp.name, digest).write_bytes(body)
  head = enc.Head("fixture.md", COMP, 1, digest, len(body), "Fixture", "Fixture scope", "docs", "relaybrain:note")
  allowed_scope = PrefilterScope(DEP, "A", (COMP,), 1, 1, 1, 1, datetime.now(timezone.utc), "read")
  empty_scope = replace(allowed_scope, compartment_ids=())
  budget_ms = 600

  class Lexical:
   leg = "lexical"
   def query(self, q, scope, filters, limit, deadline):
    return [head.reference] if q == "keyword match" else []

  class Semantic:
   leg = "semantic"
   calls = 0
   def query(self, q, scope, filters, limit, deadline):
    self.calls += 1
    if self.calls == 1:
     # A slow leg that ends at its absolute cutoff. The lexical leg has had
     # a hit available throughout, and the scope and CAS checks still apply.
     paused.wait(max(0, deadline-time.monotonic()))
     raise TimeoutError()
    if q == "offline":
     raise n.SemanticFallback("store-unavailable", "embedder_unavailable")
    return []

  paused = threading.Event()
  semantic = Semantic()
  self.s.drivers = [Lexical(), semantic]

  def search(q, scope=allowed_scope):
   request = {"protocol_version":2, "q":q, "budget_ms":budget_ms, "filter":{"version":2,"kinds":["docs"]}}
   owner = n.RequestOwner(self.s, "search", json.dumps(request).encode(), False)
   started = time.monotonic()
   with patch.object(self.s, "prefilter", return_value=scope), patch.object(n, "_transaction", lambda _c: checkout()), patch.object(fa, "_head", return_value=head) as read_head, patch.object(n.owner_only, "is_hidden", return_value=False):
    response = json.loads(self.s.prepare(owner, request, request["filter"]).body)
   return response, time.monotonic()-started, read_head.call_count

  first, elapsed, _ = search("keyword match")
  self.assertLess(elapsed, budget_ms/1000+0.15)
  self.assertEqual([hit["ref"] for hit in first["results"]], [head.reference])
  self.assertEqual(first["retrieval"], {"status":"partial","reasons":["deadline"]})
  self.assertEqual(first["deadline_fired"], "caller_deadline")

  repeated, _, _ = search("keyword match")
  self.assertEqual([hit["ref"] for hit in repeated["results"]], [head.reference])
  self.assertEqual(repeated["retrieval"], {"status":"complete","reasons":[]})
  self.assertNotIn("deadline_fired", repeated)

  miss, _, _ = search("genuine miss")
  self.assertEqual(miss["results"], [])
  self.assertEqual(miss["retrieval"], {"status":"complete","reasons":[]})
  offline, _, _ = search("offline")
  self.assertEqual(offline["retrieval"], {"status":"partial","reasons":["store-unavailable"]})
  calls = semantic.calls
  denied, _, reads = search("keyword match", empty_scope)
  self.assertEqual(denied["results"], [])
  self.assertEqual(denied["retrieval"], {"status":"complete","reasons":[]})
  self.assertEqual(semantic.calls, calls)
  self.assertEqual(reads, 0)


 def test_ready_ranking_hydrates_while_other_driver_waits_in_either_order(self):
  first_body = b"synthetic early match"
  late_body = b"synthetic second match"
  heads = {}
  for reference, body in (("early.md", first_body), ("late.md", late_body)):
   digest = enc.sha(body)
   Path(self.tmp.name, digest).write_bytes(body)
   heads[reference] = enc.Head(reference, COMP, 1, digest, len(body), reference, "Scope", "docs", "relaybrain:note")
  scope = PrefilterScope(DEP, "A", (COMP,), 1, 1, 1, 1, datetime.now(timezone.utc), "read")

  for fast_leg, order in (("lexical", "fast-first"), ("semantic", "slow-first")):
   with self.subTest(fast_leg=fast_leg, order=order):
    head_started = threading.Event()
    reads = []

    class Ready:
     leg = fast_leg
     def query(self, q, ids, filters, limit, deadline):
      return ["early.md"]

    class Waiting:
     leg = "lexical" if fast_leg == "semantic" else "semantic"
     def query(self, q, ids, filters, limit, deadline):
      if not head_started.wait(max(0, deadline-time.monotonic())):
       raise TimeoutError()
      return ["early.md", "late.md"]

    def read_head(_c, _dep, reference, _repo):
     reads.append(reference)
     head_started.set()
     return heads[reference]

    ready, waiting = Ready(), Waiting()
    self.s.drivers = [ready, waiting] if order == "fast-first" else [waiting, ready]
    request = {"protocol_version": 2, "q": "synthetic match", "budget_ms": 600,
               "filter": {"version": 2, "kinds": ["docs"]}}
    owner = n.RequestOwner(self.s, "search", json.dumps(request).encode(), False)
    with patch.object(self.s, "prefilter", return_value=scope), patch.object(n, "_transaction", lambda _c: checkout()), patch.object(fa, "_head", side_effect=read_head), patch.object(n.owner_only, "is_hidden", return_value=False):
     answer = json.loads(self.s.prepare(owner, request, request["filter"]).body)
    self.assertEqual(answer["retrieval"], {"status": "complete", "reasons": []})
    self.assertEqual([hit["ref"] for hit in answer["results"]], ["early.md", "late.md"])
    self.assertEqual(reads, ["early.md", "late.md"])


 def test_all_ready_rankings_read_each_candidate_once_when_every_object_is_denied(self):
  scope = PrefilterScope(DEP, "A", (COMP,), 1, 1, 1, 1, datetime.now(timezone.utc), "read")

  class Fast:
   def __init__(self, leg, refs):
    self.leg = leg
    self.refs = refs
   def query(self, q, ids, filters, limit, deadline):
    return self.refs

  self.s.drivers = [Fast("lexical", ["one.md", "two.md"]), Fast("semantic", ["two.md", "one.md"])]
  request = {"protocol_version": 2, "q": "synthetic", "budget_ms": 600,
             "filter": {"version": 2, "kinds": ["docs"]}}
  owner = n.RequestOwner(self.s, "search", json.dumps(request).encode(), False)
  with patch.object(self.s, "prefilter", return_value=scope), patch.object(n, "_transaction", lambda _c: checkout()), patch.object(fa, "_head", return_value=None) as read_head:
   answer = json.loads(self.s.prepare(owner, request, request["filter"]).body)
  self.assertEqual(answer["results"], [])
  self.assertEqual(answer["retrieval"], {"status": "complete", "reasons": []})
  self.assertCountEqual([call.args[2] for call in read_head.call_args_list], ["one.md", "two.md"])


 def test_stalled_first_or_later_hydration_leaves_time_for_current_release(self):
  scope = PrefilterScope(DEP, "A", (COMP,), 1, 1, 1, 1, datetime.now(timezone.utc), "read")
  data = b"synthetic scoped result"
  digest = enc.sha(data)
  Path(self.tmp.name, digest).write_bytes(data)
  refs = ["first.md", "second.md", "third.md"]
  heads = {ref: enc.Head(ref, COMP, 1, digest, len(data), ref, "Scope", "docs", "relaybrain:note") for ref in refs}

  class Lexical:
   leg = "lexical"
   def query(self, q, ids, filters, limit, deadline):
    return refs

  self.s.drivers = [Lexical()]
  for blocked, expected in (("first.md", []), ("second.md", ["first.md"])):
   with self.subTest(blocked=blocked):
    gate = threading.Event()
    reads = []
    scheduled = []
    submit = self.s.dispatch.submit_work
    request = {"protocol_version": 2, "q": "synthetic authorized result", "budget_ms": 650,
               "filter": {"version": 2, "kinds": ["docs"]}}
    owner = n.RequestOwner(self.s, "search", json.dumps(request).encode(), False)

    def read_head(_c, _dep, reference, _repo):
     reads.append(reference)
     if reference == blocked:
      gate.wait(3)
     return heads[reference]

    def record_submission(*args):
     future = submit(*args)
     if future is not None:
      scheduled.append(future)
     return future

    def finalizer(_c, _deployment, _chain, _attempt, prepared, **_options):
     self.assertEqual([head.reference for head in prepared.heads], expected)
     self.assertTrue(owner.release_window_open())
     return envelope

    envelope = self.envelope()
    with patch.object(self.s, "prefilter", return_value=scope), patch.object(n, "_transaction", lambda _c: checkout()), patch.object(fa, "_head", side_effect=read_head), patch.object(n.owner_only, "is_hidden", return_value=False), patch.object(self.s.dispatch, "submit_work", side_effect=record_submission), patch.object(n, "hydrate", wraps=n.hydrate) as read_cas, patch.object(fa, "finalize", side_effect=finalizer) as seal:
     try:
      owner.prepared = self.s.prepare(owner, request, request["filter"])
      answer = json.loads(owner.prepared.body)
      self.assertEqual([hit["ref"] for hit in answer["results"]], expected)
      self.assertEqual(answer["retrieval"], {"status": "partial", "reasons": ["deadline"]})
      self.assertEqual(answer["deadline_fired"], "caller_deadline")
      self.assertIs(owner.finish(), envelope)
      seal.assert_called_once()
     finally:
      gate.set()
      for future in scheduled:
       future.exception(timeout=2)
     self.assertEqual(reads, expected + [blocked])
     self.assertEqual(read_cas.call_count, len(expected))

 def test_stalled_work_uses_existing_dispatcher_capacity_until_terminal(self):
  dispatch = n.Dispatcher()
  self.addCleanup(dispatch.close)
  gate = threading.Event()
  all_workers_started = threading.Event()
  lock = threading.Lock()
  starts = 0

  def blocked_work():
   nonlocal starts
   with lock:
    starts += 1
    if starts == 8:
     all_workers_started.set()
   gate.wait(3)

  deadline = time.monotonic() + 0.7
  admitted = []
  try:
   for _ in range(32):
    admitted.append(dispatch.submit_work(blocked_work, (), deadline))
   self.assertTrue(all_workers_started.wait(1))
   self.assertTrue(all(future is not None for future in admitted))
   self.assertTrue(all(dispatch.submit_work(blocked_work, (), deadline) is None for _ in range(20)))
   threading.Event().wait(max(0, deadline - time.monotonic()) + 0.01)
   self.assertIsNone(dispatch.submit_work(blocked_work, (), time.monotonic()+1))
  finally:
   gate.set()
   for future in admitted:
    if future is not None:
     future.exception(timeout=2)
  self.assertEqual(starts, 8)
  self.assertEqual(dispatch.submit_work(lambda: 1, (), time.monotonic()+1).result(timeout=2), 1)

 def test_search_budget_suppresses_wire_body_that_became_late_after_confirmation(self):
  for stage in ("confirmation", "headers"):
   with self.subTest(stage=stage):
    owner = n.RequestOwner(self.s, "search", b"{}", False)
    owner.release_deadline = time.monotonic() + 10
    sent = []

    class Envelope:
     def release(self, **_kwargs):
      if stage == "confirmation":
       owner.release_deadline = time.monotonic() - 1
      return b"synthetic late content", None

    async def receive():
     return {"type": "http.request", "body": b""}

    async def send(message):
     sent.append(message)
     if stage == "headers" and message["type"] == "http.response.start":
      owner.release_deadline = time.monotonic() - 1

    asyncio.run(n.ExactResponse(self.s, owner, Envelope(), object())({"type": "http", "method": "POST"}, receive, send))
    if stage == "confirmation":
     self.assertEqual(sent[0]["status"], 503)
     self.assertEqual(sent[1]["body"], b'{"error":"unavailable"}')
    else:
     self.assertEqual([message["type"] for message in sent], ["http.response.start"])

 def test_expired_search_before_finalization_records_the_standard_denial(self):
  owner = n.RequestOwner(self.s, "search", b"{}", False)
  owner.release_deadline = time.monotonic() - 1
  with patch.object(owner, "_deny", wraps=owner._deny) as deny, patch.object(fa, "deny_request"), patch.object(fa, "finalize") as seal:
   self.assertEqual(owner.finish().status, 503)
  deny.assert_called_once_with("store_unavailable", 503, "unavailable", evaluate=True)
  seal.assert_not_called()

 def test_native_snippet_strips_frontmatter_comments_links_and_prefers_matching_chunk(self):
  note_body = (
   "---\n"
   "title: Long Metadata Note\n"
   "date: 2026-12-08\n"
   "type: report-snapshot\n"
   "tags: [alpha, beta, gamma, delta, epsilon, zeta, eta, theta, iota, kappa]\n"
   "captured-by: system-worker\n"
   "report-id: rpt-1234567890-extra-padding-to-exceed-380-bytes-easily-" + ("x" * 240) + "\n"
   "---\n"
   "<!-- hidden HTML generator note -->\n\n"
   "# Executive Summary\n\n"
   "Initial intro mentioning [20260710T205230--c4c4f3c1|WireGuard Mesh](rb:link/" + "a" * 32 + ") and [[beta|Alias [Bracket]].\n\n"
   "Deep operational root cause: selective lexical fallback recovers lost questions cleanly.\n"
  ).encode("utf-8")
  h = enc.sha(note_body)
  Path(self.tmp.name, h).write_bytes(note_body)
  head = enc.Head("note/" + "a" * 32, COMP, 1, h, len(note_body), "Long Metadata Note", "Label", "docs", "relaybrain:note-relayhall-report-snapshot")
  scope = PrefilterScope(DEP, "A", (COMP,), 1, 1, 1, 1, datetime.now(timezone.utc), "read")

  class OneDriver:
   leg = "semantic"
   ref_prefix = None
   compartments = None
   def query(self, q, scope_ids, f, limit, deadline):
    return [head.reference]

  src = n.Source(
   self.g, Deployment(DEP, "iss", "aud"), CHAIN, checkout, self.tmp.name,
   [OneDriver()], ["relaybrain:note-relayhall-report-snapshot"],
   rel.ClockBounds(0, 0, 0, 1000, 500000000), lambda: True,
  )
  self.addCleanup(src.dispatch.close)
  r = {"protocol_version": 2, "assertion": self.token(), "q": "selective lexical fallback", "filter": {"version": 2, "kinds": ["docs"]}}
  o = n.RequestOwner(src, "search", json.dumps(r).encode(), False)
  o.assertion = r["assertion"]; o.admitted = n.admit_claims(self.g, o.assertion)
  with patch.object(src, "prefilter", return_value=scope), patch.object(n, "_transaction", lambda c: checkout()), patch.object(fa, "_head", return_value=head), patch.object(n.owner_only, "is_hidden", return_value=False):
   prepared = src.prepare(o, r, r["filter"])
  snip = json.loads(prepared.body)["results"][0]["snippet"]
  self.assertNotIn("captured-by:", snip)
  self.assertNotIn("hidden HTML", snip)
  self.assertIn("selective lexical fallback recovers lost questions cleanly", snip)

  cleaned_intro = n._native_snippet(note_body.decode("utf-8"), query="WireGuard")
  self.assertIn("WireGuard Mesh", cleaned_intro)
  self.assertIn("Alias [Bracket", cleaned_intro)
  self.assertNotIn("rb:link/", cleaned_intro)
  self.assertNotIn("20260710T205230--c4c4f3c1|", cleaned_intro)

 def test_search_batches_owner_only_candidate_checks_instead_of_one_at_a_time(self):
  note_a = "note/" + "1" * 32
  note_b = "note/" + "2" * 32
  body_a = b"shared batch search visible note"
  body_b = b"imported private hidden note"
  digest_a = enc.sha(body_a)
  Path(self.tmp.name, digest_a).write_bytes(body_a)
  head_a = enc.Head(note_a, COMP, 1, digest_a, len(body_a), "Visible", "Label", "docs", "relaybrain:note")
  scope = PrefilterScope(DEP, "A", (COMP,), 1, 1, 1, 1, datetime.now(timezone.utc), "read")

  class OneDriver:
   leg = "lexical"
   def query(self, q, ids, filters, limit, deadline):
    return [note_b, note_a]

  seen_refs = []

  class BatchCur:
   def execute(self, sql, params=None):
    return self
   def fetchall(self):
    return []

  @contextmanager
  def tx(_c):
   yield BatchCur()

  def batch_hidden(cur, dep, chain, refs, _scope):
   seen_refs.append(list(refs))
   return frozenset({note_b})

  self.s.drivers = [OneDriver()]
  req = {"protocol_version": 2, "q": "batch", "budget_ms": 500, "filter": {"version": 2, "kinds": ["docs"]}}
  owner = n.RequestOwner(self.s, "search", json.dumps(req).encode(), False)
  with (patch.object(self.s, "prefilter", return_value=scope),
        patch.object(n, "_transaction", tx),
        patch.object(fa, "_head", side_effect=lambda _c, _d, r, _repo: head_a if r == note_a else None) as read_head,
        patch.object(n.owner_only, "hidden_candidate_refs", side_effect=batch_hidden) as batch_spy,
        patch.object(n.owner_only, "is_hidden") as per_item_spy):
   prepared = self.s.prepare(owner, req, req["filter"])

  body = json.loads(prepared.body)
  self.assertEqual([hit["ref"] for hit in body["results"]], [note_a])
  batch_spy.assert_called_once()
  self.assertEqual(seen_refs, [[note_b, note_a]])
  per_item_spy.assert_not_called()
  # Hidden note_b was pruned before hydration, so _head was only fetched for visible note_a.
  self.assertEqual(read_head.call_count, 1)

if __name__=="__main__":unittest.main()
