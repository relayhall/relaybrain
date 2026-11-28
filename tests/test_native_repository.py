import unittest
from unittest.mock import patch
from relaybrain.foundation.postgres.native_repository import NativeRepository
from relaybrain.foundation.postgres.final_access import _existing,_head

class RepositoryTests(unittest.TestCase):
 def test_named_calls_parameterize_untrusted_ref(self):
  repo=NativeRepository('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002')
  with patch('relaybrain.foundation.postgres.native_repository._one',return_value=None) as query:
   self.assertIsNone(_head(object(),repo.deployment,"x'; SELECT 1",repo))
   self.assertEqual(query.call_args.args[1],"SELECT * FROM rb_access.native_head(%s,%s,%s)")
   self.assertEqual(query.call_args.args[2][-1],"x'; SELECT 1")
 def test_existing_uses_bound_repository(self):
  repo=NativeRepository('d','c')
  with patch('relaybrain.foundation.postgres.native_repository._one',return_value={'decision':'deny'}) as query:
   self.assertEqual(_existing(object(),'d','id',repo),{'decision':'deny'})
   self.assertEqual(query.call_args.args[2],('d','c','id'))
 def test_append_arity_and_boolean(self):
  repo=NativeRepository('d','c')
  with self.assertRaises(ValueError):repo.append(object(),1)
  with patch('relaybrain.foundation.postgres.native_repository._one',return_value={'appended':1}):
   with self.assertRaises(ValueError):repo.append(object(),*range(13))

class FinalizerRoutingTests(unittest.TestCase):
 def test_finalize_and_deny_never_issue_relation_sql(self):
  from contextlib import contextmanager
  from types import SimpleNamespace
  from relaybrain.foundation.postgres import final_access as f
  from relaybrain.foundation.postgres.protocols import Deployment,VerifiedClaims
  d='00000000-0000-0000-0000-000000000001'
  ch='00000000-0000-0000-0000-000000000002'
  decision='00000000-0000-0000-0000-000000000003'
  calls=[]
  class Cursor:
   def execute(self,*args): raise AssertionError('direct SQL forbidden')
  @contextmanager
  def tx(connection):
   yield Cursor()
   calls.append('commit')
  repo=SimpleNamespace(deployment=d,chain=ch,parent=lambda c:None,
    existing=lambda c,i:None,chain_head=lambda c:{'sequence':0,'digest':'0'*64},
    append=lambda c,*args:calls.append(('append',args)))
  attempt=f.Attempt(decision,'1'*64,'search','2'*64,
    VerifiedClaims('issuer','audience','subject',()),('subject','session', 'issuer','audience','relayhall-core'))
  prepared=f.Prepared('results',(),b'{}')
  with patch.object(f,'_transaction',tx):
   with self.assertRaises(f.AuditedDenied):
    f.finalize(None,Deployment(d,'issuer','audience'),ch,attempt,prepared,
      assertion_current=lambda:True,repository=repo)
   result=f.deny_request(None,Deployment(d,'issuer','audience'),ch,decision,
      '1'*64,'request','invalid_request',repository=repo)
  self.assertEqual(result['decision'],'deny')
  self.assertEqual([x for x in calls if x=='commit'],['commit','commit'])
  self.assertEqual(sum(isinstance(x,tuple) for x in calls),2)

 def test_append_bounds_precede_lock_and_insert(self):
  from pathlib import Path
  sql=(Path(__file__).parents[1]/'src/relaybrain/foundation/postgres/sql/0007_native_capabilities.sql').read_text()
  body=sql.split('CREATE FUNCTION rb_access.native_append',1)[1]
  guard=body.index("RAISE EXCEPTION 'native append bounds'")
  self.assertLess(guard,body.index('PERFORM d.id'))
  self.assertLess(guard,body.index('INSERT INTO rb_access.decisions'))
  self.assertIn('octet_length(p_body) NOT BETWEEN 1 AND 65536',body[:guard])
  self.assertIn('octet_length(p_digest)<>32',body[:guard])
