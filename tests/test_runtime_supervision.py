import threading,time,unittest
from relaybrain.foundation.postgres import supervision as s
from relaybrain.foundation.postgres.clock_collector import TTL_NS
from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor,Observation
from relaybrain.foundation.postgres.access_release import ClockBounds

BOUNDS=ClockBounds(2000000000,2000000000,500,1000000,500000000)
HOST="boot-id|time:[4026531834]"
ASSOC=s.PrimaryAssociation("a"*64,"b"*64,"10.0.0.2","2026-09-11 00:00:00+00")
PROMPT=.02  # far inside the 250 ms observation validity: only invalidation can act this fast

class FakeCollector:
    """Pure fake: the real HostCollector reads /proc and runs the helper."""
    identity=HOST
    def __init__(self):
        self.lock=threading.Lock();self.calls=0;self.fail=False;self.synchronized=True;self.reset_calls=0
        self.failed=threading.Event()  # set the instant a failing collect() raises
    def collect(self):
        with self.lock:
            self.calls+=1
            if self.fail:self.failed.set();raise RuntimeError("collector fixture")
            now=time.monotonic_ns()
            return Observation(HOST,now,now+TTL_NS,87000000,500,self.synchronized)
    def reset(self):self.reset_calls+=1

class Associate:
    def __init__(self,identity=ASSOC.identity):
        self.identity=identity;self.calls=[];self.fail=False;self.lock=threading.Lock();self.failed=threading.Event()
    def __call__(self,container,network,address,postmaster,connection,host):
        with self.lock:self.calls.append((container,network,address,postmaster,connection))
        if self.fail:self.failed.set();raise RuntimeError("association fixture")
        return Observation(self.identity,host.captured_ns,host.valid_until_ns,host.error_ns,host.drift_ppm,host.synchronized)

def until(predicate,timeout=2):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if predicate():return True
        time.sleep(.002)
    return predicate()

class SupervisorTests(unittest.TestCase):
    def make(self,**kw):
        collector=FakeCollector();associate=Associate();connection=object()
        monitor=DisciplineMonitor(BOUNDS,HOST,ASSOC.identity)
        sup=s.ClockSupervisor(monitor,collector,ASSOC,connection,associate=associate,**kw)
        self.addCleanup(sup.stop)
        return sup,monitor,collector,associate,connection
    def test_success_publishes_pairs_with_exact_identity(self):
        sup,monitor,collector,associate,connection=self.make()
        self.assertFalse(monitor())
        sup.start();self.assertTrue(sup.wait_ready(2))
        self.assertTrue(monitor());self.assertGreater(sup.snapshot()["publications"],0)
        self.assertEqual(associate.calls[0],("a"*64,"b"*64,"10.0.0.2",ASSOC.postmaster,connection))
        self.assertEqual(len(sup.errors),0)
    def test_collector_failure_invalidates_immediately(self):
        sup,monitor,collector,associate,_=self.make()
        sup.start();self.assertTrue(sup.wait_ready(2))
        generation=sup.snapshot()["generation"];collector.failed.clear();collector.fail=True
        self.assertTrue(collector.failed.wait(1))
        # The observation published just before is still valid for ~200 ms; only the
        # handler's invalidation can advance the generation and clear evidence now.
        self.assertTrue(until(lambda:sup.snapshot()["generation"]>generation,PROMPT))
        self.assertFalse(monitor());self.assertFalse(sup.snapshot()["has_host"])
        self.assertIn(("host","RuntimeError"),sup.errors)
        time.sleep(.1);self.assertFalse(monitor())
        collector.fail=False
        self.assertTrue(until(monitor,2))  # recovery needs fresh evidence, never retained state
    def test_association_failure_invalidates_immediately(self):
        sup,monitor,collector,associate,_=self.make()
        sup.start();self.assertTrue(sup.wait_ready(2))
        generation=sup.snapshot()["generation"];associate.failed.clear();associate.fail=True
        self.assertTrue(associate.failed.wait(1))
        self.assertTrue(until(lambda:sup.snapshot()["generation"]>generation,PROMPT))
        self.assertFalse(monitor());self.assertIn(("primary","RuntimeError"),sup.errors)
        time.sleep(.1);self.assertFalse(monitor())
        associate.fail=False;self.assertTrue(until(monitor,2))
    def test_identity_change_invalidates_immediately(self):
        sup,monitor,collector,associate,_=self.make()
        sup.start();self.assertTrue(sup.wait_ready(2))
        generation=sup.snapshot()["generation"];before=len(associate.calls)
        associate.identity="c"*64+":"+ASSOC.postmaster  # primary restarted or replaced
        self.assertTrue(until(lambda:len(associate.calls)>before,1))
        self.assertTrue(until(lambda:sup.snapshot()["generation"]>generation,PROMPT))
        self.assertFalse(monitor());self.assertFalse(sup.snapshot()["has_host"])
        self.assertIn(("primary","ValueError"),sup.errors)
        time.sleep(.1);self.assertFalse(monitor())
    def test_unsynchronized_host_never_publishes(self):
        sup,monitor,collector,associate,_=self.make()
        collector.synchronized=False;sup.start()
        self.assertFalse(sup.wait_ready(.3));self.assertFalse(monitor())
        self.assertEqual(associate.calls,[]);self.assertEqual(sup.snapshot()["publications"],0)
    def test_stop_drains_and_refuses_reuse(self):
        sup,monitor,collector,associate,_=self.make()
        sup.start();self.assertTrue(sup.wait_ready(2))
        started=time.monotonic();self.assertTrue(sup.stop());self.assertLess(time.monotonic()-started,2.5)
        self.assertFalse(sup.alive());self.assertFalse(monitor())
        publications=sup.snapshot()["publications"];time.sleep(.05)
        self.assertEqual(sup.snapshot()["publications"],publications)
        with self.assertRaises(s.SupervisionRefused):sup.start()
        self.assertFalse(sup.wait_ready(.05))
    def test_stop_reports_a_worker_that_outlives_its_join(self):
        sup,monitor,collector,associate,_=self.make(join_timeout=.05)
        gate=threading.Event()
        def blocking_collect():gate.wait(1);raise RuntimeError("late")
        collector.collect=blocking_collect;sup.start();time.sleep(.02)
        self.assertFalse(sup.stop());self.assertTrue(sup.alive());self.assertFalse(monitor())
        gate.set();self.assertTrue(until(lambda:not sup.alive(),2))
    def test_pause_lets_evidence_expire_without_grace(self):
        sup,monitor,collector,associate,_=self.make()
        sup.start();self.assertTrue(sup.wait_ready(2))
        sup.pause();publications=sup.snapshot()["publications"]
        time.sleep(TTL_NS/1e9+.05)
        self.assertFalse(monitor());self.assertEqual(sup.snapshot()["publications"],publications)
        sup.resume();self.assertTrue(until(monitor,2))
    def test_deadline_bounds(self):
        sup,monitor,collector,associate,_=self.make()
        collector.fail=True;sup.start()
        started=time.monotonic();self.assertFalse(sup.wait_ready(.2))
        self.assertLess(time.monotonic()-started,.6)
        with self.assertRaises(s.SupervisionRefused):sup.wait_ready(0)
        with self.assertRaises(s.SupervisionRefused):sup.wait_ready(31)
    def test_construction_refusals(self):
        collector=FakeCollector();monitor=DisciplineMonitor(BOUNDS,HOST,ASSOC.identity)
        wrong=DisciplineMonitor(BOUNDS,"other|time:[1]",ASSOC.identity)
        with self.assertRaises(s.SupervisionRefused):s.ClockSupervisor(wrong,collector,ASSOC,object())
        with self.assertRaises(s.SupervisionRefused):s.ClockSupervisor(object(),collector,ASSOC,object())
        with self.assertRaises(s.SupervisionRefused):s.ClockSupervisor(monitor,collector,ASSOC,object(),host_interval=1)
        with self.assertRaises(s.SupervisionRefused):s.ClockSupervisor(monitor,collector,ASSOC,object(),join_timeout=0)
        for bad in (dict(container_id="A"*64),dict(network_id="b"*63),dict(address="db host"),dict(postmaster="")):
            with self.assertRaises(s.SupervisionRefused):
                s.PrimaryAssociation(**{**ASSOC.__dict__,**bad}).validate()
        self.assertEqual(ASSOC.identity,"a"*64+":"+ASSOC.postmaster)
    def test_default_associate_is_reviewed_local_primary(self):
        from relaybrain.foundation.postgres.clock_collector import local_primary
        sup=s.ClockSupervisor(DisciplineMonitor(BOUNDS,HOST,ASSOC.identity),FakeCollector(),ASSOC,object())
        self.assertIs(sup.associate,local_primary)

# ---- association recovery (K1 production finding F-PROD-5) -------------------------------------------------------
# The link is the real AssociationLink over the psycopg stand-in of tests/support/psycopg_fake.py (its nesting
# counter, refusals and server answers pinned to real psycopg 3.3.6); the associate fixture runs one sample's
# transaction block on the connection it is handed, with the planned fault scheduled on it, the way the real
# failures reach the primary loop. The real-server drill is tests/test_association_recovery_live.py.
from test_association_link import Harness as LinkHarness,PINS as LINK_PINS,sample as link_sample  # noqa: E402

class LinkAssociate(Associate):
    """Associate that schedules a planned fault on its connection, then runs one sample's block; or blocks."""
    def __init__(self):
        super().__init__();self.plan=[];self.block=None;self.used=[];self.kinds=None
    def __call__(self,container,network,address,postmaster,connection,host):
        self.used.append(connection)
        if self.block is not None:self.block.wait(5)
        if self.kinds:raise self.kinds.pop(0)("fixture")
        action=self.plan.pop(0) if self.plan else None
        if action=="terminate":connection.terminate()
        elif action is not None:connection.fault({"cancel-begin":"BEGIN","cancel-commit":"COMMIT","cancel-statement":"STATEMENT"}[action],"cancel")
        link_sample(connection)
        return super().__call__(container,network,address,postmaster,connection,host)

class SupervisorRecoveryTests(unittest.TestCase):
    def make(self,deadline=2.0,**kw):
        h=LinkHarness(self);connection=h.link.open()
        collector=FakeCollector();associate=LinkAssociate();fatal=[]
        monitor=DisciplineMonitor(BOUNDS,HOST,ASSOC.identity)
        sup=s.ClockSupervisor(monitor,collector,ASSOC,connection,associate=associate,link=h.link,
                              evidence_deadline=deadline,on_fatal=fatal.append,log=h.lines.append,**kw)
        h.clock=time.monotonic;h.link.clock=time.monotonic
        self.addCleanup(sup.stop)
        return sup,monitor,collector,associate,h,fatal
    def test_a_cancelled_begin_is_dropped_re_opened_and_evidence_returns(self):
        # Review round 1, B1: kept as it was (IDLE, nesting 1) every later sample fails until the deadline.
        sup,monitor,collector,associate,h,fatal=self.make(deadline=60)
        sup.start();self.assertTrue(sup.wait_ready(2))
        first=h.made[0];associate.plan=["cancel-begin"]
        self.assertTrue(until(lambda:h.link.counts["reopened"]==1,2),h.lines)
        self.assertTrue(until(lambda:associate.used[-1] is h.made[1] and monitor(),2))
        self.assertTrue(first.closed);self.assertEqual(fatal,[])
        text="\n".join(h.lines)
        self.assertIn("clock association sample failed (QueryCanceled)",text)
        self.assertIn("association connection dropped (state IDLE, nesting 1 after QueryCanceled",text)
        self.assertTrue(until(lambda:"clock association recovered after 1 failed sample(s)" in "\n".join(h.lines),2))
    def test_a_cancelled_commit_is_dropped_re_opened_and_evidence_returns(self):
        # The PROD signature: the aborted session is not used again and not rolled back in place.
        sup,monitor,collector,associate,h,fatal=self.make(deadline=60)
        sup.start();self.assertTrue(sup.wait_ready(2))
        first=h.made[0];associate.plan=["cancel-commit"]
        self.assertTrue(until(lambda:h.link.counts["reopened"]==1,2),h.lines)
        self.assertTrue(until(lambda:associate.used[-1] is h.made[1] and monitor(),2))
        self.assertEqual(first.sent[-1],"COMMIT");self.assertEqual(first.rollback_calls,0);self.assertEqual(fatal,[])
        self.assertIn("association connection dropped (state INERROR after QueryCanceled","\n".join(h.lines))
    def test_a_statement_cancelled_in_its_block_is_kept_after_a_probe(self):
        sup,monitor,collector,associate,h,fatal=self.make()
        sup.start();self.assertTrue(sup.wait_ready(2))
        first=h.made[0];associate.plan=["cancel-statement"]
        self.assertTrue(until(lambda:h.link.counts["probed"]==1,2))
        self.assertTrue(until(monitor,2))
        self.assertEqual(len(h.made),1,"no re-open was needed");self.assertIs(associate.used[-1],first)
        self.assertEqual(h.link.counts["dropped"],0);self.assertEqual(fatal,[])
    def test_a_terminated_session_is_dropped_re_opened_and_evidence_returns(self):
        sup,monitor,collector,associate,h,fatal=self.make()
        sup.start();self.assertTrue(sup.wait_ready(2))
        associate.plan=["terminate"]
        self.assertTrue(until(lambda:h.link.counts["reopened"]==1,2))
        self.assertTrue(until(monitor,2))
        self.assertTrue(h.made[0].closed);self.assertIs(associate.used[-1],h.made[1])
        self.assertEqual(fatal,[])
    def test_no_transaction_is_left_open_between_samples(self):
        sup,monitor,collector,associate,h,fatal=self.make(deadline=60)
        sup.start();self.assertTrue(sup.wait_ready(2))
        associate.plan=["cancel-commit","cancel-begin","cancel-statement","terminate","cancel-commit"]
        self.assertTrue(until(lambda:not associate.plan and monitor(),3))
        self.assertTrue(until(lambda:h.link.counts["dropped"]==4,2),h.link.counts)
        sup.stop()
        for connection in h.made[:-1]:self.assertTrue(connection.closed)
        self.assertEqual(pf_snapshot(h.made[-1])[:2],["IDLE",0])
    def test_a_re_opened_session_with_changed_pins_ends_the_supervisor_at_once(self):
        sup,monitor,collector,associate,h,fatal=self.make(deadline=60)
        sup.start();self.assertTrue(sup.wait_ready(2))
        h.outcomes=[dict(LINK_PINS,search_path="pg_catalog")];started=time.monotonic()
        associate.plan=["terminate"]
        self.assertTrue(until(lambda:fatal,2));self.assertLess(time.monotonic()-started,2,"no deadline wait")
        self.assertEqual(len(fatal),1);self.assertIn("identity pins (search_path)",fatal[0])
        self.assertTrue(h.made[1].closed);self.assertIsNone(h.link.connection)
        self.assertFalse(monitor());self.assertTrue(until(lambda:not sup.alive(),3))
        self.assertEqual(sup.snapshot()["fatal"],fatal[0]);self.assertNotIn(h.made[1],associate.used)
        time.sleep(.05);self.assertFalse(monitor());self.assertEqual(len(fatal),1)
    def test_re_open_impossible_ends_the_supervisor_after_the_deadline_and_not_before(self):
        sup,monitor,collector,associate,h,fatal=self.make(deadline=.6)
        sup.start();self.assertTrue(sup.wait_ready(2))
        h.outcomes=[OSError("refused")]*1000;started=time.monotonic()
        associate.plan=["terminate"]
        self.assertTrue(until(lambda:fatal,5));elapsed=time.monotonic()-started
        self.assertGreaterEqual(elapsed,.6);self.assertLess(elapsed,3)
        self.assertIn("no primary association completed for",fatal[0])
        self.assertIn("(bound 0.6 s; last failure AssociationUnavailable)",fatal[0],"the last failure's type is named")
        self.assertGreater(h.link.counts["reopen_failed"],1);self.assertFalse(monitor())
        self.assertTrue(until(lambda:not sup.alive(),3))
        text="\n".join(h.lines)
        self.assertIn("clock evidence producer lost: no primary association completed",text)
        self.assertIn("clock association sample failed (AdminShutdown)",text)
        self.assertIn("clock association samples now fail with AssociationUnavailable (after 2 failed sample(s) in this run,"
                      " types AdminShutdown,AssociationUnavailable)",text)
    def test_a_stalled_association_ends_the_supervisor_after_the_deadline(self):
        sup,monitor,collector,associate,h,fatal=self.make(deadline=.4,join_timeout=.2)
        sup.start();self.assertTrue(sup.wait_ready(2))
        gate=threading.Event();self.addCleanup(gate.set);associate.block=gate
        self.assertTrue(until(lambda:fatal,5),"the watchdog does not depend on the stuck primary thread")
        self.assertIn("no sample failed: one is still running",fatal[0])
        self.assertFalse(monitor())
    def test_missing_host_evidence_or_a_pause_never_ends_the_supervisor(self):
        sup,monitor,collector,associate,h,fatal=self.make(deadline=.3)
        collector.synchronized=False;sup.start()
        time.sleep(.9);self.assertEqual(fatal,[]);self.assertTrue(sup.alive())
        collector.synchronized=True;self.assertTrue(sup.wait_ready(2))
        sup.pause();time.sleep(.9);self.assertEqual(fatal,[]);sup.resume();self.assertTrue(until(monitor,2))
    def test_one_line_per_failure_run_not_per_sample(self):
        sup,monitor,collector,associate,h,fatal=self.make(deadline=30)
        sup.start();self.assertTrue(sup.wait_ready(2))
        before=len(associate.calls);associate.failed.clear();associate.fail=True
        self.assertTrue(until(lambda:len(associate.calls)>before+10,5))
        associate.fail=False;self.assertTrue(until(monitor,2))
        self.assertTrue(until(lambda:any("recovered after" in line for line in h.lines),2))
        self.assertEqual(sum("sample failed" in line for line in h.lines),1)
        self.assertEqual(sum("now fail with" in line for line in h.lines),0)
        self.assertEqual(sum("recovered after" in line for line in h.lines),1)
    def test_a_run_logs_each_new_failure_type_once_and_the_fatal_reason_names_the_last(self):
        # Review round 1, N4: B1 showed only the first type (QueryCanceled) while every later sample raised AssertionError.
        sup,monitor,collector,associate,h,fatal=self.make(deadline=.8)
        sup.start();self.assertTrue(sup.wait_ready(2))
        associate.kinds=[KeyError,ValueError,KeyError,ValueError,KeyError]+[TypeError]*100000
        self.assertTrue(until(lambda:fatal,5))
        lines=[line for line in h.lines if "clock association" in line]
        self.assertEqual(lines[0],"relaybrain-pg-source: clock association sample failed (KeyError); evidence invalid until a sample succeeds")
        self.assertEqual(lines[1:3],["relaybrain-pg-source: clock association samples now fail with ValueError (after 2 failed"
                                     " sample(s) in this run, types KeyError,ValueError)",
                                     "relaybrain-pg-source: clock association samples now fail with TypeError (after 6 failed"
                                     " sample(s) in this run, types KeyError,ValueError,TypeError)"])
        self.assertEqual(sum("now fail with" in line for line in h.lines),2,"alternating types are not one line per sample")
        self.assertIn("last failure TypeError",fatal[0])
    def test_without_a_fatal_callback_the_end_is_still_recorded(self):
        h=LinkHarness(self);connection=h.link.open()
        sup=s.ClockSupervisor(DisciplineMonitor(BOUNDS,HOST,ASSOC.identity),FakeCollector(),ASSOC,connection,
                              associate=LinkAssociate(),link=h.link,evidence_deadline=.2)
        self.addCleanup(sup.stop);h.link.clock=time.monotonic
        gate=threading.Event();self.addCleanup(gate.set);sup.associate.block=gate
        sup.start();self.assertTrue(until(lambda:sup.fatal is not None,3))
    def test_construction_refusals(self):
        h=LinkHarness(self);connection=h.link.open();monitor=DisciplineMonitor(BOUNDS,HOST,ASSOC.identity)
        for kwargs in ({"link":h.link,"connection":object()},{"link":object()},{"evidence_deadline":0},
                       {"evidence_deadline":601},{"evidence_deadline":True},{"on_fatal":"exit"}):
            with self.subTest(kwargs=kwargs):
                options={"connection":connection,"link":h.link};options.update(kwargs)
                with self.assertRaises(s.SupervisionRefused):
                    s.ClockSupervisor(monitor,FakeCollector(),ASSOC,options.pop("connection"),**options)
        self.assertEqual(s.EVIDENCE_DEADLINE,90.0)

from support.psycopg_fake import snapshot as pf_snapshot  # noqa: E402

if __name__=="__main__":unittest.main()
