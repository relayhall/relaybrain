import asyncio,time,unittest
from threading import Event
from types import SimpleNamespace
from contextlib import contextmanager
from unittest.mock import patch
from relaybrain.foundation.postgres import readiness as readiness_module
from relaybrain.foundation.postgres.readiness import Readiness

class LockNotAvailable(Exception):
 """What psycopg raises for SQLSTATE 55P03 (psycopg.errors.LockNotAvailable carries .sqlstate)."""
 sqlstate="55P03"

class QueryCanceled(Exception):
 sqlstate="57014"

class OperationalError(Exception):
 """libpq's lost connection: psycopg.OperationalError with no SQLSTATE."""
 sqlstate=None

class AdminShutdown(Exception):
 sqlstate="57P01"

@contextmanager
def connection(**kw):yield object()
@contextmanager
def transaction(c):yield SimpleNamespace(execute=lambda *a:None)

def fixture(parent=lambda c:{"initialized":True},observation=None):
 pools=SimpleNamespace(closed=False,content=SimpleNamespace(connection=connection))
 repo=SimpleNamespace(parent=parent,observation=observation or (lambda c,s:{"denied":False,"checked_at":1,"authority_expires_at":2}))
 return pools,repo

class Locked:
 """native_parent as the server answers it while another transaction holds the deployment row: 55P03 until released."""
 def __init__(self,until=None,times=None):self.until=until;self.times=times;self.calls=0
 def __call__(self,c):
  self.calls+=1
  if (self.until is not None and time.monotonic()<self.until) or (self.times is not None and self.calls<=self.times):
   raise LockNotAvailable("canceling statement due to lock timeout")
  return {"initialized":True}

class Tests(unittest.TestCase):
 def setUp(self):
  self.patch=patch('relaybrain.foundation.postgres.readiness._transaction',transaction);self.patch.start();self.addCleanup(self.patch.stop)
 def test_conjunction_and_close(self):
  pools,repo=fixture()
  ready=Readiness(pools,repo,lambda:True)
  try:
    self.assertTrue(asyncio.run(ready()))
    repo.observation=lambda c,s:{"denied":True,"checked_at":1,"authority_expires_at":2}
    self.assertFalse(asyncio.run(ready()))
    ready.monitor=lambda:False
    self.assertFalse(asyncio.run(ready()))
  finally:ready.close()
  self.assertFalse(asyncio.run(ready()))
 def test_cancel_does_not_free_worker_slot(self):
  ready=Readiness(None,None,None);entered=Event();release=Event()
  def work():entered.set();release.wait(2);return readiness_module.READY
  ready._check=work
  async def scenario():
   task=asyncio.create_task(ready())
   while not entered.is_set():await asyncio.sleep(.001)
   task.cancel()
   with self.assertRaises(asyncio.CancelledError):await task
   self.assertFalse(await ready())
   self.assertEqual(await ready.check(),(False,"busy"))
   release.set()
  try:asyncio.run(scenario())
  finally:release.set();ready.close()
 # K1 DEV finding F-DEV46-1: a lifecycle apply holds the deployment row (FOR UPDATE) past the 25 ms lock budget.
 def test_a_lock_held_briefly_is_ridden_out_inside_one_check(self):
  locked=Locked(times=3);pools,repo=fixture(parent=locked)
  ready=Readiness(pools,repo,lambda:True)
  try:
   self.assertEqual(asyncio.run(ready.check()),(True,None))
   self.assertEqual(locked.calls,4,"three lock timeouts, then the read that got the row")
  finally:ready.close()
 def test_a_lock_held_past_the_budget_is_a_named_transient_not_ready_never_an_exception(self):
  locked=Locked(until=time.monotonic()+60);pools,repo=fixture(parent=locked)
  ready=Readiness(pools,repo,lambda:True)
  try:
   started=time.monotonic();verdict=asyncio.run(ready.check());took=time.monotonic()-started
   self.assertEqual(verdict,(False,"lock_timeout"));self.assertTrue(verdict.transient)
   self.assertLessEqual(took,readiness_module.CHECK_BUDGET+.2,"bounded by the check budget")
   self.assertGreater(locked.calls,1,"the read is repeated while the budget lasts")
   self.assertFalse(asyncio.run(ready()))
   locked.until=None  # the apply committed
   self.assertEqual(asyncio.run(ready.check()),(True,None),"not a lasting state: the next check reads again")
  finally:ready.close()
 def test_verdict_reasons_are_named_and_not_transient(self):
  cases=(({"initialized":False},{"denied":False,"checked_at":1,"authority_expires_at":2},"not_initialized"),
         ({"initialized":True},{"denied":True,"checked_at":1,"authority_expires_at":2},"denied"),
         ({"initialized":True},{"denied":False,"checked_at":2,"authority_expires_at":2},"expired"),
         (None,{"denied":False,"checked_at":1,"authority_expires_at":2},"no_deployment"),
         ({"initialized":True},None,"no_deployment"))
  for parent,row,reason in cases:
   with self.subTest(reason=reason):
    pools,repo=fixture(parent=lambda c,p=parent:p,observation=lambda c,s,r=row:r)
    ready=Readiness(pools,repo,lambda:True)
    try:
     verdict=asyncio.run(ready.check())
     self.assertEqual(verdict,(False,reason));self.assertFalse(verdict.transient)
    finally:ready.close()
 def test_other_errors_are_classified_and_never_repeated_inside_a_check(self):
  for error,reason,transient in ((QueryCanceled("statement timeout"),"statement_timeout",True),
                                 (TimeoutError("pool"),"pool_timeout",True),
                                 (OperationalError("server closed the connection unexpectedly"),"connection",True),
                                 (AdminShutdown("terminating connection due to administrator command"),"connection",True),
                                 (PermissionError("native login binding refused"),"error",False)):
   with self.subTest(reason=reason):
    calls=[]
    def parent(c,error=error):calls.append(1);raise error
    pools,repo=fixture(parent=parent);ready=Readiness(pools,repo,lambda:True)
    try:
     verdict=asyncio.run(ready.check())
     self.assertEqual(verdict,(False,reason));self.assertIs(verdict.transient,transient);self.assertEqual(len(calls),1)
    finally:ready.close()
 def test_operational_error_subclasses_without_a_sqlstate_are_a_lost_connection(self):
  # Round-1 review N3 of 461edf7a: libpq/psycopg raise SUBCLASSES of OperationalError without a SQLSTATE too (a
  # connect or cancel timeout); matching the exact type name made them the verdict `error` (startup refused at once).
  class ConnectionTimeout(OperationalError):sqlstate=None
  class Deeper(ConnectionTimeout):pass
  cases=[(ConnectionTimeout("connection timeout expired"),"connection"),(Deeper("x"),"connection"),
         (OperationalError("server closed the connection unexpectedly"),"connection")]
  try:
   import psycopg,psycopg_pool
  except ImportError:  # the pg extra; CI installs it, so these cases run there
   psycopg=psycopg_pool=None
  if psycopg is not None:
   cases+=[(psycopg.OperationalError("server closed the connection unexpectedly"),"connection"),
           (psycopg.errors.ConnectionTimeout("connection timeout expired"),"connection"),
           (psycopg_pool.PoolTimeout("couldn't get a connection after 0.10 sec"),"pool_timeout"),  # an OperationalError too
           (psycopg_pool.TooManyRequests("the pool has already 8 requests waiting"),"pool_timeout"),
           (psycopg_pool.PoolClosed("the pool is already closed"),"closed"),
           (psycopg.errors.lookup("55P03")("canceling statement due to lock timeout"),"lock_timeout"),
           (psycopg.errors.lookup("57P01")("terminating connection due to administrator command"),"connection"),
           (psycopg.errors.lookup("53300")("sorry, too many clients already"),"error"),  # a SQLSTATE: unchanged
           (psycopg.ProgrammingError("syntax error"),"error")]
   self.assertIsNone(psycopg.errors.ConnectionTimeout.sqlstate)
   self.assertTrue(issubclass(psycopg_pool.PoolTimeout,psycopg.OperationalError))
  for error,reason in cases:
   with self.subTest(error=type(error).__name__):
    self.assertEqual(readiness_module.reason_of(error),reason)
    self.assertIs(readiness_module.Verdict(False,reason).transient,reason in ("connection","pool_timeout","lock_timeout"))
 def test_clock_evidence_and_closed_and_slow(self):
  pools,repo=fixture();ready=Readiness(pools,repo,lambda:False)
  try:self.assertEqual(asyncio.run(ready.check()),(False,"clock_evidence"))
  finally:ready.close()
  self.assertEqual(asyncio.run(ready.check()),(False,"closed"))
  def slow(c):time.sleep(readiness_module.CHECK_BUDGET+.05);return {"initialized":True}
  pools,repo=fixture(parent=slow);ready=Readiness(pools,repo,lambda:True)
  try:self.assertEqual(asyncio.run(ready.check()),(False,"slow"))
  finally:ready.close()
 def test_the_reviewed_bounds_are_unchanged(self):
  statements=[]
  @contextmanager
  def recording(c):yield SimpleNamespace(execute=lambda sql,*a:statements.append(sql))
  pools,repo=fixture();ready=Readiness(pools,repo,lambda:True)
  try:
   with patch('relaybrain.foundation.postgres.readiness._transaction',recording):self.assertTrue(asyncio.run(ready()))
  finally:ready.close()
  self.assertEqual(statements,["SET LOCAL statement_timeout='100ms'","SET LOCAL lock_timeout='25ms'"])
  self.assertEqual(readiness_module.CHECK_BUDGET,.25)

 def test_transient_serialization_and_deadlock_sqlstates_classify_as_lock_timeout_and_retry_inside_check(self):
  class SerializationFailure(Exception):sqlstate="40001"
  class DeadlockDetected(Exception):sqlstate="40P01"
  class InsufficientPrivilege(Exception):sqlstate="42501"
  for cls in (SerializationFailure,DeadlockDetected):
   with self.subTest(cls=cls.__name__):
    self.assertEqual(readiness_module.reason_of(cls("transient contention")),"lock_timeout")
    self.assertTrue(readiness_module.Verdict(False,"lock_timeout").transient)
    calls=[];pauses=[]
    def flaky_parent(c,cls=cls,calls=calls):
     calls.append(1)
     if len(calls)<3:raise cls("transient contention")
     return {"initialized":True}
    pools,repo=fixture(parent=flaky_parent)
    ready=Readiness(pools,repo,lambda:True)
    try:
     with patch.object(readiness_module.time,"sleep",side_effect=lambda d:pauses.append(d)):
      verdict=asyncio.run(ready.check())
     self.assertEqual(verdict,(True,None))
     self.assertEqual(len(calls),3)
     self.assertEqual(len(pauses),2)
    finally:ready.close()
  # Genuine privilege/schema/denial errors never retry inside _check and are non-transient.
  calls=[]
  def denied_privilege(c):calls.append(1);raise InsufficientPrivilege("permission denied")
  pools,repo=fixture(parent=denied_privilege);ready=Readiness(pools,repo,lambda:True)
  try:
   verdict=asyncio.run(ready.check())
   self.assertEqual(verdict,(False,"role"));self.assertFalse(verdict.transient);self.assertEqual(len(calls),1)
  finally:ready.close()

if __name__=="__main__":unittest.main()
