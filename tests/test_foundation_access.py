"""Pure checks; database ordering requires the separately reviewed PG harness."""
import hashlib,json,unittest
from dataclasses import replace,FrozenInstanceError
from relaybrain.foundation.postgres.access_encoding import *
from relaybrain.foundation.postgres.access_release import *
from relaybrain.foundation.postgres.final_access import _check_retry,CustodyOnly
DEP="00000000-0000-0000-0000-000000000001"
CHAIN="00000000-0000-0000-0000-000000000002"
ID="00000000-0000-0000-0000-000000000003"
H="a"*64
HEAD=Head("note.md",ID,1,H,4,"Tést","Project","docs","canonical")
class EncodingTests(unittest.TestCase):
 def test_exact_unicode_null_integer_encoding(self):
  self.assertEqual(canonical(["é","\b\f\n\r\t",None,integer(2**63-1),1,True]),b'["\xc3\xa9","\\b\\f\\n\\r\\t",null,"9223372036854775807",1,true]')
  self.assertNotEqual(canonical(["é"]),canonical(["e\u0301"]))
  self.assertEqual(canonical(["\x00/"]),b'["\\u0000/"]')
  for value in ([{}],[1.0],[float("nan")],["\ud800"],[4]):
   with self.assertRaises(ValueError):canonical(value)
  for value in (True,-1,2**63,1.0):
   with self.assertRaises(ValueError):integer(value)
 def test_independent_binary_framing(self):
  body=b'["access",3]';dep=bytes(15)+b"\1";chain=bytes(15)+b"\2"
  g=hashlib.sha256(b"RBACCESS3-GENESIS\0"+dep+chain+bytes.fromhex(H)).hexdigest()
  self.assertEqual(genesis(DEP,CHAIN,H),g)
  expected=hashlib.sha256(b"RBACCESS3\0"+dep+chain+b"\0"*7+b"\1"+bytes.fromhex(g)+len(body).to_bytes(8,"big")+body).hexdigest()
  self.assertEqual(event_digest(DEP,CHAIN,1,g,body),expected)
  self.assertNotEqual(event_digest(DEP,CHAIN,2,g,body),expected)
 def test_request_normalized_default_but_exact_query_token(self):
  a=request_fingerprint(DEP,"search"," token ",H,query="A")
  self.assertEqual(a,request_fingerprint(DEP,"search"," token ",H,query="A",limit=8))
  self.assertNotEqual(a,request_fingerprint(DEP,"search","token",H,query="A"))
  self.assertNotEqual(a,request_fingerprint(DEP,"search"," token ",H,query="a"))
  with self.assertRaises(ValueError):request_fingerprint(DEP,"get","t",H,reference="n",compartment=ID,limit_bytes=1,offset=1)
  self.assertNotEqual(invalid_request(DEP,"request",b"x",False),invalid_request(DEP,"request",b"x",True))
  with self.assertRaises(ValueError):invalid_request(DEP,"request",b"x"*65538,False)
 def test_every_serialized_field_binding_with_unchanged_heads(self):
  body=b'{"snippet":"old","score":1.0,"fence":"x"}';base=result_fingerprint("results",(HEAD,),body)
  for changed in (body.replace(b"old",b"new"),body.replace(b"1.0",b"0.9"),body.replace(b'"x"',b'"y"')):
   self.assertNotEqual(result_fingerprint("results",(HEAD,),changed),base)
  for head in (replace(HEAD,title="new"),replace(HEAD,label="new"),replace(HEAD,version=2)):
   self.assertNotEqual(result_fingerprint("results",(head,),body),base)
 def test_separate_caps_and_refs(self):
  result_fingerprint("content",(HEAD,),b"x"*393216,offset=0,window=b"note")
  with self.assertRaises(ValueError):result_fingerprint("results",(HEAD,),b"x"*262145)
  with self.assertRaises(ValueError):result_fingerprint("content",(HEAD,),b"x"*393217,offset=0,window=b"note")
  for bad in ("<",">",chr(96),"é","n"*513,""):
   with self.assertRaises(ValueError):ref(bad)
  ref("n"*512)
  with self.assertRaises(ValueError):result_fingerprint("results",(HEAD,HEAD),b"{}")
  with self.assertRaises(ValueError):result_fingerprint("content",(HEAD,),b"{}",offset=1,window=b"note")
 def test_audit_null_zero_and_denied_disclosure(self):
  args=(DEP,CHAIN,1,ID,H,"get","deny","authority_refused")
  v=json.loads(access_body(*args,checked_at=0,basis=(0,None,0,1,0,"denial"),verified=("s"*257,None,None,None,None)))
  self.assertEqual(len(v),22);self.assertEqual(v[10],"0");self.assertIsNone(v[11]);self.assertEqual(v[17],[])
  self.assertEqual(v[18],["postgresql",1,DEP,"0",None,"0","1","0","denial"])
  with self.assertRaises(ValueError):access_body(*args,refs=("secret.md",))
  with self.assertRaises(ValueError):access_body(DEP,CHAIN,1,ID,H,"get","allow","allowed",checked_at=1,basis=(1,None,1,1,1,"final"),result_hash=H,response_hash=H,response_length=3)
  with self.assertRaises(ValueError):access_body(*args,checked_at=1,basis=(1,None,1,1,2,"denial"))
 def test_identical_retry_is_always_custody_only(self):
  row={"request_fingerprint":H,"decision":"allow","result_fingerprint":H}
  with self.assertRaises(CustodyOnly) as c:_check_retry(row,H,"allow",H)
  self.assertFalse(c.exception.mismatch)
  for req,decision,result in (("b"*64,"allow",H),(H,"deny",None)):
   with self.assertRaises(CustodyOnly) as c:_check_retry(row,req,decision,result)
   self.assertTrue(c.exception.mismatch)
  _check_retry(None,H)
class RegisteredAccessTests(unittest.TestCase):
 def test_preserved_resources_and_registered_access(self):
  from relaybrain.foundation.postgres.migrations import registered_migration
  self.assertEqual(registered_migration(1).sha256,"580634960107effee71bee155f2ef3ef68a752360de0cf3a49966f1205d4d70a")
  self.assertEqual(registered_migration(2).sha256,"f94144c679e5e1568c25528f1ecedc06b0f07bcd3cb327fd4867e08689db0ca9")
  m=registered_migration(3)
  self.assertEqual(hashlib.sha256(m.sql).hexdigest(),m.sha256)
  self.assertNotIn(b"SECURITY DEFINER",m.sql.split(b"-- No SECURITY DEFINER")[0])
class LogicalGuardTests(unittest.TestCase):
 def setUp(self):
  self.b=ClockBounds(0,0,0,10,1000);self.c=Confirmation(100,110,10000,11000,("tokens",))
  self.a=AssertionClock(110,20000,20000,H);self.body=b'{"snippet":"old"}'
  self.r=Receipt(DEP,CHAIN,ID,1,H,H,H,sha(self.body),len(self.body))
 def envelope(self):return Envelope._committed(self.body,self.r,("tokens",),H)
 def release(self,e,now=200,**kw):
  args=dict(bounds=self.b,confirm=lambda:self.c,reverify=lambda:self.a,monitor_ready=lambda:True,monotonic_ns=lambda:now)
  args.update(kw);return e.release(**args)
 def test_no_source_leeway(self):
  self.assertEqual(deadline(self.b,self.c,self.a),1090)
  with self.assertRaises(ValueError):deadline(self.b,replace(self.c,source_expiry_ns=10000),self.a)
  self.assertEqual(deadline(self.b,self.c,replace(self.a,signed_expiry_ns=10000)),1090)
  with self.assertRaises(ValueError):deadline(self.b,self.c,replace(self.a,wall_ns=10000020000))
 def test_pause_before_check_suppresses_exhausts(self):
  e=self.envelope()
  with self.assertRaises(ReleaseUnavailable):self.release(e,1090)
  with self.assertRaises(ReleaseUnavailable):self.release(e,200)
 def test_pause_after_check_truthful_physical_limit(self):
  e=self.envelope();body,logical=self.release(e,1089)
  actual_handoff=2000
  self.assertEqual(body,self.body);self.assertLess(logical,1090);self.assertGreater(actual_handoff,1090)
  with self.assertRaises(ReleaseUnavailable):self.release(e,1089)
 def test_late_ack_clock_monitor_tokens_assertion_and_rtt(self):
  for kw in ({"confirm":lambda:replace(self.c,primary_ns=11001)},{"monitor_ready":lambda:False},
    {"confirm":lambda:replace(self.c,tokens=("changed",))},{"reverify":lambda:replace(self.a,assertion_hash="b"*64)},
    {"confirm":lambda:replace(self.c,received_ns=1100)}):
   e=self.envelope()
   with self.assertRaises(ReleaseUnavailable):self.release(e,**kw)
   with self.assertRaises(ReleaseUnavailable):self.release(e)
 def test_tamper_and_no_mutable_replacement(self):
  e=self.envelope()
  with self.assertRaises(FrozenInstanceError):e.body=b"other"
  object.__setattr__(e,"body",b'{"snippet":"new"}')
  with self.assertRaises(ReleaseUnavailable):self.release(e)
  with self.assertRaises(ValueError):Envelope._committed(bytearray(self.body),self.r,("tokens",),H)
  with self.assertRaises(TypeError):self.release(self.envelope(),replacement=b"evil")
 def test_invalid_bounds_and_callback_failure(self):
  for b in (ClockBounds(-1,0,0,10,1000),ClockBounds(0,0,0,1000,1000),ClockBounds(0,0,1000001,10,1000)):
   with self.assertRaises(ValueError):deadline(b,self.c,self.a)
  with self.assertRaises(ValueError):deadline(self.b,replace(self.c,dispatch_ns=MAX_INT-10,received_ns=MAX_INT-1),self.a)
  def fail():raise RuntimeError("private detail")
  with self.assertRaisesRegex(ReleaseUnavailable,"^logical release unavailable$"):self.release(self.envelope(),confirm=fail)

class FinalizerPathTests(unittest.TestCase):
 """Exercise actual finalize, not only helper comparisons; SQL is a pure fake."""
 def setUp(self):
  from relaybrain.foundation.postgres import final_access as fa
  from relaybrain.foundation.postgres.protocols import Deployment,VerifiedClaims,PrefilterScope
  from datetime import datetime,timezone,timedelta
  self.fa=fa;self.now=datetime(2026,1,1,tzinfo=timezone.utc)
  self.deployment=Deployment(DEP,"issuer","audience")
  self.attempt=fa.Attempt(ID,H,"get",H,VerifiedClaims("issuer","audience","s",()),
    ("s","jti","issuer","audience","relayhall-core"))
  self.prepared=fa.Prepared("content",(HEAD,),b'{"content":"note"}',0,b"note")
  self.scope=PrefilterScope(DEP,"s",(ID,),1,1,1,1,self.now,"read")
  self.observation=dict(mapping_epoch=1,mapping_version=1,acl_epoch=1,authority_generation=1,
    denied=False,authority_expires_at=self.now+timedelta(seconds=60),checked_at=self.now)
 def run_finalizer(self,*,current=HEAD,attempt=None,scope=None,existing=None,prepared=None):
  from contextlib import contextmanager
  from unittest.mock import patch
  class Cursor:
   def __init__(self):self.inserts=[]
   def execute(self,sql,args):self.inserts.append((sql,args))
  cursor=Cursor();self.cursor=cursor
  @contextmanager
  def transaction(connection):yield cursor
  def one(c,sql,args=()):
   if "FOR SHARE" in sql:return {"id":DEP}
   if "SELECT initialized" in sql:return {"initialized":True}
   if "encode(digest" in sql:return {"sequence":0,"digest":H}
   if "SELECT d.mapping_epoch" in sql:return self.observation
   if " AS fresh" in sql:return {"fresh":True}
   raise AssertionError("unexpected SQL")
  with patch.object(self.fa,"_transaction",transaction),patch.object(self.fa,"_one",one),\
       patch.object(self.fa,"_existing",return_value=existing),\
       patch.object(self.fa,"resolve_current",return_value=scope or self.scope),\
       patch.object(self.fa,"_head",return_value=current):
   return self.fa.finalize(object(),self.deployment,CHAIN,attempt or self.attempt,
    prepared or self.prepared,assertion_current=lambda:True)
 def test_actual_finalizer_changed_body_retry_flags_mismatch(self):
  existing={"request_fingerprint":H,"decision":"allow","result_fingerprint":self.prepared.fingerprint()}
  changed=replace(self.prepared,body=b'{"content":"altered"}')
  with self.assertRaises(CustodyOnly) as c:self.run_finalizer(existing=existing,prepared=changed)
  self.assertTrue(c.exception.mismatch)
  self.assertEqual(self.cursor.inserts,[])
  with self.assertRaises(CustodyOnly) as c:self.run_finalizer(existing=existing)
  self.assertFalse(c.exception.mismatch);self.assertEqual(self.cursor.inserts,[])
 def test_actual_finalizer_generic_refusal_is_indistinguishable(self):
  cases=(
    {"current":None}, # _head maps missing, tombstoned and disabled to None
    {"scope":replace(self.scope,compartment_ids=())},
    {"attempt":replace(self.attempt,compartments=(DEP,))},
    {"attempt":replace(self.attempt,kinds=("code",))},
    {"attempt":replace(self.attempt,categories=("other",))},
    {"current":replace(HEAD,compartment=DEP)},
    {"current":replace(HEAD,category="other"),"attempt":replace(self.attempt,categories=("canonical",))},
  )
  for case in cases:
   with self.subTest(case=case):
    with self.assertRaises(self.fa.AuditedDenied) as c:self.run_finalizer(**case)
    self.assertEqual(c.exception.reason,"content_refused");self.assertTrue(c.exception.audited)
    self.assertEqual(len(self.cursor.inserts),1)
    value=json.loads(self.cursor.inserts[0][1][12])
    self.assertEqual(value[9],"content_refused");self.assertEqual(value[17],[])
    self.assertEqual(value[19:],[None,None,None])
 def test_actual_finalizer_authorized_version_mismatch(self):
  with self.assertRaises(self.fa.AuditedDenied) as c:self.run_finalizer(current=replace(HEAD,version=2))
  self.assertEqual(c.exception.reason,"content_changed")
  self.assertEqual(len(self.cursor.inserts),1)


 def test_authorized_continuation_hash_is_checked_under_final_authority(self):
  a=replace(self.attempt,expected_content_hash="0"*64)
  with self.assertRaises(self.fa.AuditedDenied) as c:self.run_finalizer(attempt=a)
  self.assertEqual(c.exception.reason,"content_changed")
  with self.assertRaises(self.fa.AuditedDenied) as c:self.run_finalizer(attempt=a,scope=replace(self.scope,compartment_ids=()))
  self.assertEqual(c.exception.reason,"content_refused")

if __name__=="__main__":unittest.main()
