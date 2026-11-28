import unittest,subprocess,sys,os
from enum import Enum
from types import SimpleNamespace
from datetime import datetime,timezone
from unittest.mock import patch
from relaybrain.foundation.postgres import transaction_bridge as bridge
from relaybrain.foundation.postgres.protocols import *
from relaybrain.foundation.postgres.authority import RESOLVE_SQL
class State(Enum):IDLE=0;INTRANS=2;INERROR=3;UNKNOWN=4
READY={'in_recovery':False,'read_only':'off','isolation':'read committed','statement_ms':3000,'lock_ms':1000,'idle_ms':5000}
ROW={'ready':True,'checked_at':datetime(2026,1,1,tzinfo=timezone.utc),'principal_id':'a','mapping_epoch':1,'binding_version':1,'acl_epoch':1,'authority_generation':1,'compartment_ids':[]}
C=VerifiedClaims('i','a','s',());D=Deployment('00000000-0000-0000-0000-000000000001','i','a')
class Cursor:
 def __init__(self,c):self.c=c;self.row=None;self.description=None
 def execute(self,sql,params=None):
  self.c.events.append(('execute',sql))
  if self.c.execute_error:raise self.c.execute_error
  data=self.c.ready if sql==bridge.READINESS_SQL else self.c.row
  self.description=[SimpleNamespace(name=k) for k in data]
  self.row=data if self.c.named else tuple(data.values())
 def fetchone(self):return self.row
 def close(self):
  self.c.events.append(('cursor-close',))
  if self.c.close_error:raise self.c.close_error
class Context:
 def __init__(self,c):self.c=c
 def __enter__(self):self.c.events.append(('begin',));self.c.info.transaction_status=State.INTRANS;return self
 def __exit__(self,kind,error,tb):
  self.c.events.append(('rollback' if kind else 'commit',))
  if self.c.exit_error:raise self.c.exit_error
  self.c.info.transaction_status=self.c.end_status;return False
class Connection:
 def __init__(self):
  self.closed=False;self.autocommit=False;self.info=SimpleNamespace(transaction_status=State.IDLE);self.events=[];self.ready=dict(READY);self.row=dict(ROW);self.named=False;self.execute_error=None;self.close_error=None;self.exit_error=None;self.end_status=State.IDLE
  self.row_factory=object();self.isolation_level='caller-default';self.read_only=None;self.deferrable=None;self.application_name='caller'
 def transaction(self):return Context(self)
 def cursor(self):return Cursor(self)
class Tests(unittest.TestCase):
 def test_success_transaction_order_and_no_setting_mutations(self):
  c=Connection();before={k:getattr(c,k) for k in ['autocommit','row_factory','isolation_level','read_only','deferrable','application_name']};s=bridge.resolve_in_fresh_transaction(c,C,D)
  self.assertEqual(s.phase,'prefilter');self.assertEqual(c.events[0],('begin',));self.assertEqual(c.events[-2:],[('cursor-close',),('commit',)]);self.assertEqual([e[1] for e in c.events if e[0]=='execute'][:4],list(bridge.SETUP));self.assertEqual(sum(e==('execute',RESOLVE_SQL) for e in c.events),1);self.assertEqual(before,{k:getattr(c,k) for k in before})
 def test_mapping_rows(self):
  c=Connection();c.named=True;self.assertEqual(bridge.resolve_in_fresh_transaction(c,C,D).compartment_ids,())
 def test_entry_refusals_do_not_touch_transaction(self):
  for name,value in [('closed',True),('autocommit',True),('status',State.INTRANS),('status',State.INERROR),('status',State.UNKNOWN),('status',0)]:
   c=Connection()
   if name=='status':c.info.transaction_status=value
   else:setattr(c,name,value)
   with self.assertRaises(AuthorityUnavailable):bridge.resolve_in_fresh_transaction(c,C,D)
   self.assertEqual(c.events,[])
 def test_failed_status_getter_no_rollback(self):
  c=Connection()
  class Bad:
   @property
   def transaction_status(self):raise RuntimeError('private')
  c.info=Bad()
  with self.assertRaises(AuthorityUnavailable):bridge.resolve_in_fresh_transaction(c,C,D)
  self.assertEqual(c.events,[])
 def test_denial_rollback_preserves_unaudited_exception(self):
  c=Connection();c.row['principal_id']=None
  with self.assertRaises(AuthorityDenied) as caught:bridge.resolve_in_fresh_transaction(c,C,D)
  self.assertFalse(hasattr(caught.exception,'audited'));self.assertEqual(c.events[-1],('rollback',));self.assertEqual(c.info.transaction_status,State.IDLE)
 def test_readiness_refuses_before_repository(self):
  for key,value in [('in_recovery',True),('read_only','on'),('statement_ms',0),('isolation','repeatable read')]:
   c=Connection();c.ready[key]=value
   with self.assertRaises(AuthorityUnavailable):bridge.resolve_in_fresh_transaction(c,C,D)
   self.assertNotIn(('execute',RESOLVE_SQL),c.events);self.assertEqual(c.events[-1],('rollback',))
 def test_sql_failure_sanitized_rollback(self):
  c=Connection();c.execute_error=RuntimeError('private DSN')
  with self.assertRaises(AuthorityUnavailable) as caught:bridge.resolve_in_fresh_transaction(c,C,D)
  self.assertNotIn('private',str(caught.exception));self.assertEqual(c.events[-1],('rollback',))
 def test_commit_failure_returns_no_scope(self):
  c=Connection();c.exit_error=RuntimeError('commit failure')
  with self.assertRaises(AuthorityUnavailable):bridge.resolve_in_fresh_transaction(c,C,D)
 def test_cursor_close_failure_dominates_denial(self):
  c=Connection();c.row['principal_id']=None;c.close_error=RuntimeError('close failure')
  with self.assertRaises(AuthorityUnavailable):bridge.resolve_in_fresh_transaction(c,C,D)
  self.assertEqual(c.events[-1],('rollback',))
 def test_rollback_failure_dominates_denial(self):
  c=Connection();c.row['principal_id']=None;c.exit_error=RuntimeError('rollback failure')
  with self.assertRaises(AuthorityUnavailable):bridge.resolve_in_fresh_transaction(c,C,D)
 def test_cancellation_reraised_only_idle(self):
  for final in [State.IDLE,State.INERROR]:
   c=Connection();c.execute_error=KeyboardInterrupt();c.end_status=final
   with self.assertRaises(KeyboardInterrupt if final is State.IDLE else AuthorityUnavailable):bridge.resolve_in_fresh_transaction(c,C,D)
   self.assertEqual(c.events[-1],('rollback',))
 def test_cleanup_baseexception_dominates_original_cancellation(self):
  for cleanup in ['close_error','exit_error']:
   c=Connection();c.execute_error=KeyboardInterrupt('original');setattr(c,cleanup,KeyboardInterrupt('cleanup'))
   with self.assertRaises(AuthorityUnavailable):bridge.resolve_in_fresh_transaction(c,C,D)
 def test_failed_getter_baseexception_is_unavailable(self):
  c=Connection()
  class Bad:
   @property
   def transaction_status(self):raise KeyboardInterrupt()
  c.info=Bad()
  with self.assertRaises(AuthorityUnavailable):bridge.resolve_in_fresh_transaction(c,C,D)
  self.assertEqual(c.events,[])
 def test_postcleanup_nonidle_refusal(self):
  c=Connection();c.end_status=State.INTRANS
  with self.assertRaises(AuthorityUnavailable):bridge.resolve_in_fresh_transaction(c,C,D)
 def test_bad_row_shapes(self):
  for row,columns in [({'x':1},['other']),((1,2),['x']),((1,2),['x','x']),('bad',['x'])]:
   fake=SimpleNamespace(fetchone=lambda:row,description=[SimpleNamespace(name=n) for n in columns])
   with self.assertRaises(AuthorityUnavailable):bridge._NamedCursor(fake).fetchone()
 def test_imports_inert(self):
  code="""import sys,socket,subprocess
from unittest.mock import patch
with patch.object(socket,'socket',side_effect=RuntimeError()),patch.object(socket,'getaddrinfo',side_effect=RuntimeError()),patch.object(subprocess,'Popen',side_effect=RuntimeError()):
 import relaybrain.foundation.postgres.transaction_bridge
 allowed={'relaybrain','relaybrain.foundation','relaybrain.foundation.postgres','relaybrain.foundation.postgres.transaction_bridge','relaybrain.foundation.postgres.authority','relaybrain.foundation.postgres.protocols'}
 if {n for n in sys.modules if n=='relaybrain' or n.startswith('relaybrain.')}!=allowed:raise RuntimeError('runtime import')
 if any(n.startswith(('psycopg','asyncpg')) for n in sys.modules):raise RuntimeError('driver import')
"""
  r=subprocess.run([sys.executable,'-c',code],stdin=subprocess.DEVNULL, timeout=300, capture_output=True,text=True,env=os.environ.copy());self.assertEqual(r.returncode,0,r.stdout+r.stderr)
if __name__=='__main__':unittest.main()
