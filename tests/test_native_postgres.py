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

if __name__=="__main__":unittest.main()
