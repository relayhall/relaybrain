from pathlib import Path
import unittest,json,hashlib,subprocess,sys,os
from datetime import datetime,timezone
from dataclasses import replace,FrozenInstanceError
from unittest.mock import patch
from relaybrain.foundation.postgres.protocols import *
from relaybrain.foundation.postgres.authority import resolve_current,RESOLVE_SQL
from relaybrain.foundation.postgres.migrations import registered_migration,REGISTRY
D=Deployment('00000000-0000-0000-0000-000000000001','issuer','audience')
C=VerifiedClaims('issuer','audience','subject',('group',))
ROW={'ready':True,'checked_at':datetime(2026,1,1,tzinfo=timezone.utc),'principal_id':'stable','mapping_epoch':3,'binding_version':3,'acl_epoch':9,'authority_generation':1,'compartment_ids':['00000000-0000-0000-0000-000000000002']}
class Tx:
 fresh=True
 isolation_level='read committed'
 def __init__(self,row=None):self.row=ROW.copy() if row is None else row;self.calls=[]
 def execute(self,sql,params):self.calls.append((sql,params));return self
 def fetchone(self):return self.row
class AuthorityTests(unittest.TestCase):
 def test_single_parameterized_statement_scope(self):
  t=Tx();s=resolve_current(C,D,t);self.assertEqual(s.phase,'prefilter');self.assertEqual(s.compartment_ids,tuple(ROW['compartment_ids']));self.assertEqual(len(t.calls),1);self.assertEqual(t.calls[0][0],RESOLVE_SQL);self.assertEqual(t.calls[0][1],('subject',D.id,'issuer','audience','read',['group']))
  with self.assertRaises(FrozenInstanceError):s.phase='final'
 def test_empty_scope_and_write_independent(self):
  t=Tx({**ROW,'compartment_ids':[]});self.assertEqual(resolve_current(C,D,t,'write').compartment_ids,());self.assertEqual(t.calls[0][1][4],'write')
 def test_invalid_claims_zero_sql(self):
  for c in [replace(C,subject=''),replace(C,subject='x'*257),replace(C,groups=['group']),replace(C,groups=('x'*257,)),replace(C,groups=tuple('g' for _ in range(257))),replace(C,issuer='wrong'),replace(C,audience='wrong')]:
   t=Tx()
   with self.assertRaises(AuthorityDenied):resolve_current(c,D,t)
   self.assertEqual(t.calls,[])
 def test_upstream_empty_group_ignored_by_mapping_not_rejected(self):
  t=Tx();resolve_current(replace(C,groups=('',)),D,t);self.assertEqual(t.calls[0][1][-1],[''])
 def test_hostile_identity_is_parameter(self):
  text="'; DROP TABLE deployments;--";t=Tx();resolve_current(replace(C,subject=text,groups=(text,)),D,t);self.assertNotIn(text,t.calls[0][0]);self.assertEqual(t.calls[0][1][0],text)
 def test_no_held_snapshot(self):
  for attr,value in [('fresh',False),('isolation_level','repeatable read')]:
   t=Tx();setattr(t,attr,value)
   with self.assertRaises(AuthorityUnavailable):resolve_current(C,D,t)
   self.assertEqual(t.calls,[])
 def test_denied_and_storage_readiness_distinct(self):
  with self.assertRaises(AuthorityDenied):resolve_current(C,D,Tx({**ROW,'principal_id':None}))
  for row in [{**ROW,'ready':False},[],{'ready':True,'principal_id':'x'}]:
   with self.assertRaises(AuthorityUnavailable):resolve_current(C,D,Tx(row))
  t=Tx()
  with patch.object(t,'execute',side_effect=RuntimeError('private SQL detail')):
   with self.assertRaisesRegex(AuthorityUnavailable,'^authority query failed$'):resolve_current(C,D,t)
 def test_malformed_storage_result(self):
  for row in [{**ROW,'mapping_epoch':True},{**ROW,'binding_version':4},{**ROW,'checked_at':datetime(2026,1,1)},{**ROW,'compartment_ids':['bad']},{**ROW,'compartment_ids':ROW['compartment_ids']*2}]:
   with self.assertRaises(AuthorityUnavailable):resolve_current(C,D,Tx(row))
 def test_sql_snapshot_structure(self):
  self.assertEqual(RESOLVE_SQL.count('clock_timestamp()'),1);self.assertIn('AS MATERIALIZED',RESOLVE_SQL);self.assertNotIn('FOR SHARE',RESOLVE_SQL);self.assertIn("g.operation=op.val",RESOLVE_SQL);self.assertIn("owned_compartment_ids",RESOLVE_SQL);self.assertIn('gb.active',RESOLVE_SQL)
 def test_fixed_resource_registry(self):
  m=registered_migration(1);self.assertEqual(hashlib.sha256(m.sql).hexdigest(),m.sha256);self.assertEqual(m.sha256,'580634960107effee71bee155f2ef3ef68a752360de0cf3a49966f1205d4d70a')
  self.assertEqual(registered_migration(5).sql,(Path(__file__).resolve().parents[1]/'deployment/lifecycle-capabilities/capabilities.sql').read_bytes())
  for invalid in [True,0,38,'1']:  # 14-26 are registered (0014 erasure, 0015 rollback verifier, 0016 bound vector search, 0017 notes, 0018 chunk keyword rows, 0019 governor state, 0020 note neighbourhood, 0021 proposal byte length, 0022 documents, 0023 documents ingest door, 0024 governor basis kind, 0025-0026 group/public compartments)
   with self.assertRaises(ValueError):registered_migration(invalid)
  with self.assertRaises(TypeError):REGISTRY[2]=('bad','bad')
 def test_import_isolation(self):
  code="""import sys,socket,subprocess
from unittest.mock import patch
with patch.object(socket,'socket',side_effect=RuntimeError('network')),patch.object(socket,'getaddrinfo',side_effect=RuntimeError('dns')),patch.object(subprocess,'Popen',side_effect=RuntimeError('process')):
 import relaybrain.foundation.postgres.authority
 import relaybrain.foundation.postgres.migrations
 allowed={'relaybrain','relaybrain.foundation','relaybrain.foundation.postgres','relaybrain.foundation.postgres.protocols','relaybrain.foundation.postgres.authority','relaybrain.foundation.postgres.migrations'}
 actual={n for n in sys.modules if n=='relaybrain' or n.startswith('relaybrain.')}
 if actual!=allowed:raise RuntimeError(repr(actual^allowed))
 if any(n.startswith(('psycopg','asyncpg')) for n in sys.modules):raise RuntimeError('driver imported')
"""
  r=subprocess.run([sys.executable,'-c',code],stdin=subprocess.DEVNULL, timeout=300, capture_output=True,text=True,env=os.environ.copy());self.assertEqual(r.returncode,0,r.stdout+r.stderr)
if __name__=='__main__':unittest.main()
