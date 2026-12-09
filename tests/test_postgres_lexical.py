"""Pure adapter boundaries; fake pool never constitutes actual pool/SQL qualification."""
import tempfile,time,unittest
from pathlib import Path
from contextlib import contextmanager
from dataclasses import replace
from unittest.mock import patch
from relaybrain.foundation.postgres import lexical as l,access_encoding as enc
from relaybrain.foundation.postgres.protocols import AuthorityUnavailable
D='00000000-0000-0000-0000-000000000001'
C='00000000-0000-0000-0000-000000000002'
F={'version':2,'kinds':['docs']}
class Pool:
 def __init__(self):self.timeouts=[]
 @contextmanager
 def connection(self,*,timeout):self.timeouts.append(timeout);yield object()
class Cursor:
 def __init__(self):self.calls=[]
 def execute(self,s,args=()):self.calls.append((s,args))
 def fetchall(self):return [('a.md',),('b.md',)]
class Tests(unittest.TestCase):
 def setUp(self):
  self.pool=Pool();self.driver=l.LexicalDriver.__new__(l.LexicalDriver)
  self.driver.pool=self.pool;self.driver.deployment=D;self.driver.chain=None
 def test_empty_and_invalid_inputs_never_checkout(self):
  self.assertEqual(self.driver.query('q',set(),F,2,time.monotonic()+1),[])
  for ids,f,limit,deadline in [({'bad'},F,1,time.monotonic()+1),({C},{'version':2.0,'kinds':['docs']},1,time.monotonic()+1),
   ({C},F,True,time.monotonic()+1),({C},F,26,time.monotonic()+1),({C},F,1,float('inf')),({C},F,1,time.monotonic()-1)]:
   with self.assertRaises((ValueError,AuthorityUnavailable)):self.driver.query('q',ids,f,limit,deadline)
  self.assertEqual(self.pool.timeouts,[])
 def test_scope_overflow_unavailable_not_truncated(self):
  ids={f'00000000-0000-0000-0000-{v:012x}' for v in range(1025)}
  with self.assertRaises(AuthorityUnavailable):self.driver.query('q',ids,F,1,time.monotonic()+1)
  self.assertEqual(self.pool.timeouts,[])
 def test_parameterized_query_and_real_pool_timeout_argument(self):
  cur=Cursor()
  @contextmanager
  def transaction(c):yield cur
  q="' OR true; DROP TABLE anything --"
  with patch.object(l,'_transaction',transaction):rows=self.driver.query(q,{C},F,2,time.monotonic()+10)
  self.assertEqual(rows,['a.md','b.md']);self.assertEqual(self.pool.timeouts,[2.0])
  self.assertEqual(cur.calls[1][0],l.QUERY);self.assertNotIn(q,l.QUERY)
  self.assertEqual(cur.calls[1][1],(q,D,[C],['docs'],None,None,2))
  self.assertEqual(cur.calls[0][1],('3000','1000'))
 def test_checkout_failure_has_no_candidate_or_raw_error(self):
  @contextmanager
  def refused(**kw):raise RuntimeError('synthetic secret');yield
  self.pool.connection=refused
  with self.assertRaises(AuthorityUnavailable) as caught:self.driver.query('q',{C},F,1,time.monotonic()+1)
  self.assertNotIn('secret',str(caught.exception))
 def test_late_results_are_unavailable(self):
  cur=Cursor()
  @contextmanager
  def transaction(c):yield cur
  with patch.object(l,'_transaction',transaction),patch.object(l,'remaining',side_effect=[1,1,1,AuthorityUnavailable('late')]):
   with self.assertRaises(AuthorityUnavailable):self.driver.query('q',{C},F,2,time.monotonic()+1)
 def test_result_row_bound_not_silent_truncation(self):
  cur=Cursor()
  @contextmanager
  def transaction(c):yield cur
  with patch.object(l,'_transaction',transaction):
   with self.assertRaises(AuthorityUnavailable):self.driver.query('q',{C},F,1,time.monotonic()+1)
 def test_CAS_failures_before_transaction(self):
  with tempfile.TemporaryDirectory() as tmp:
   good=b'synthetic lexical';h=enc.sha(good)
   head=enc.Head('a.md',C,1,h,len(good),'Title','Label','docs','relaybrain:note')
   Path(tmp,h).write_bytes(good);self.assertEqual(l.cas_text(tmp,head),good.decode())
   cases=[(b'changed',head),(b'\xff',replace(head,content_hash=enc.sha(b'\xff'),total_bytes=1)),
    (b'a\x00b',replace(head,content_hash=enc.sha(b'a\x00b'),total_bytes=3))]
   with patch.object(l,'_transaction',side_effect=AssertionError('must not touch SQL')):
    for data,candidate in cases:
     Path(tmp,candidate.content_hash).write_bytes(data)
     with self.assertRaises(ValueError):l.stage_synthetic(object(),D,candidate,tmp)
    with self.assertRaises(ValueError):l.stage_synthetic(object(),D,replace(head,total_bytes=l.MAX_BODY+1),tmp)
 def test_remaining_is_finite_and_positive(self):
  self.assertEqual(l.remaining(2,lambda:1),1)
  for deadline in [True,float('nan'),float('inf')]:
   with self.assertRaises(ValueError):l.remaining(deadline,lambda:1)
  with self.assertRaises(AuthorityUnavailable):l.remaining(1.0001,lambda:1)
 def test_capability_query_has_no_relation_sql(self):
  self.driver.chain=C
  cur=Cursor()
  @contextmanager
  def transaction(c):yield cur
  with patch.object(l,'_transaction',transaction):
   self.assertEqual(self.driver.query('q',{C},F,2,time.monotonic()+10),['a.md','b.md'])
  self.assertEqual(cur.calls[1],('SELECT ref FROM rb_lexical.search_refs(%s,%s,%s,%s,%s,%s,%s)',(D,C,'q',[C],['docs'],None,2)))

 def test_natural_language_empty_falls_back_to_selective_keywords_only_when_empty(self):
  self.driver.chain=C
  calls=[]
  class FallbackCursor:
   def execute(self,s,args=()):calls.append((s,args))
   def fetchall(self):
    if len(calls)>=4 and calls[-1][1][2]=='choose alpha gamma':return [('a.md',)]
    return []
  cur=FallbackCursor()
  @contextmanager
  def transaction(c):yield cur
  with patch.object(l,'_transaction',transaction):
   rows=self.driver.query('Why did we choose alpha and beta over gamma?',{C},F,5,time.monotonic()+10)
  self.assertEqual(rows,['a.md'])
  self.assertEqual(calls[1][1][2],'Why did we choose alpha and beta over gamma?')
  self.assertEqual(calls[3][1][2],'choose alpha gamma')

 def test_explicit_websearch_syntax_never_rewritten_on_empty(self):
  self.driver.chain=C
  calls=[]
  class EmptyCursor:
   def execute(self,s,args=()):calls.append((s,args))
   def fetchall(self):return []
  cur=EmptyCursor()
  @contextmanager
  def transaction(c):yield cur
  for q in ('"exact phrase" alpha','alpha OR beta','alpha -excluded'):
   calls.clear()
   with patch.object(l,'_transaction',transaction):
    self.assertEqual(self.driver.query(q,{C},F,5,time.monotonic()+10),[])
   self.assertEqual(len(calls),3)

if __name__=='__main__':unittest.main()
