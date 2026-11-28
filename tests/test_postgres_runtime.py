import unittest
from contextlib import contextmanager
from relaybrain.runtime_pg import Pools,PinnedChannels,Unavailable
from relaybrain.foundation.postgres.runtime_config import Resources
from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor,Observation
from relaybrain.foundation.postgres.access_release import ClockBounds

class FakePool:
    made=[];fail_open=0
    def __init__(self,conninfo,**kwargs):
        self.index=len(self.made)+1;self.made.append(self);self.kwargs=kwargs
        self.closed=False;self.available=[object() for _ in range(kwargs["max_size"])]
        self.checked=[];self.calls=0
    def open(self,**kwargs):
        if self.index==self.fail_open:raise TimeoutError("fixture open")
    def getconn(self,**kwargs):
        self.calls+=1
        if not self.available:raise TimeoutError()
        c=self.available.pop();self.checked.append(c);return c
    def putconn(self,c):self.checked.remove(c);self.available.append(c)
    def close(self):self.closed=True
    @contextmanager
    def connection(self,**kwargs):
        c=self.getconn(**kwargs)
        try:yield c
        finally:self.putconn(c)

class RuntimeTests(unittest.TestCase):
    def setUp(self):FakePool.made=[];FakePool.fail_open=0
    def test_budget_singleton_is_not_multiplied(self):
        # 8 content + 2 channel + 1 association per replica; singleton, migration, reserve once.
        self.assertEqual(Resources().validate().required,21)
        self.assertEqual(Resources(replicas=2,database_budget=32).validate().required,32)
        with self.assertRaises(ValueError):Resources(replicas=2,database_budget=31).validate()
        self.assertEqual(Resources(singleton=4,database_budget=32).validate().required,24)
        with self.assertRaises(ValueError):Resources(singleton=5).validate()
        with self.assertRaises(ValueError):Resources(association=2).validate()
        with self.assertRaises(ValueError):Resources(replicas=3).validate()  # 43 > default budget 32
        with self.assertRaises(ValueError):Resources(replicas=True).validate()
    def test_real_pool_constructor_bounds(self):
        p=Pools("fixture","fixture",factory=FakePool)
        self.assertGreaterEqual(p.content.kwargs["max_waiting"],32)
        self.assertEqual(p.content.kwargs["timeout"],5.0)
        self.assertEqual(len(p.channel.checked),2)
        p.close();self.assertTrue(all(x.closed for x in FakePool.made))
    def test_channel_checkout_never_calls_pool_or_waits(self):
        p=Pools("fixture","fixture",factory=FakePool)
        before=p.channel.calls
        with p.pinned.try_checkout(),p.pinned.try_checkout():
            with self.assertRaises(Unavailable):
                with p.pinned.try_checkout():pass
        self.assertEqual(p.channel.calls,before)
        p.pinned.lock.acquire()
        try:
            with self.assertRaises(Unavailable):
                with p.pinned.try_checkout():pass
        finally:p.pinned.lock.release()
        p.close()
    def test_discarded_context_has_no_lease_and_delayed_enter_denies_after_close(self):
        p=Pools("fixture","fixture",factory=FakePool)
        delayed=p.pinned.try_checkout()
        for _ in range(100):p.pinned.try_checkout()
        self.assertEqual(p.pinned.borrowed,0)
        self.assertEqual(len(p.pinned.available),2)
        p.close()
        with self.assertRaises(Unavailable):
            with delayed:pass
    def test_actual_builder_composes_uuid_driver(self):
        import sys,types,tempfile
        from unittest.mock import patch
        from relaybrain.runtime_pg import build_native
        from relaybrain.foundation.postgres.protocols import Deployment
        dep=Deployment("00000000-0000-0000-0000-000000000001","iss","aud")
        p=Pools("fixture","fixture",factory=FakePool)
        bounds=ClockBounds(1000,1000,100,1,100000000)
        monitor=DisciplineMonitor(bounds,"host","primary")
        # Replace only optional pool dependency; run real Guardian, lexical,
        # native Source and ASGI constructor bodies.
        with tempfile.TemporaryDirectory() as cas,patch.dict(sys.modules,{"psycopg_pool":types.SimpleNamespace(ConnectionPool=FakePool)}):
            app=build_native(pools=p,deployment=dep,chain="00000000-0000-0000-0000-000000000002",
                public_keys={"fixture":object()},channel_secret="fixture",cas=cas,
                categories=["relaybrain:note"],bounds=bounds,monitor=monitor)
            self.assertEqual(app.source.drivers[0].deployment,dep.id)
            self.assertFalse(app.source.monitor())
            # Notes design v1.2 section 2.2 (slice D-1): the native source declares the six note categories, and the
            # document-door design (2.1, slice DD-1) the two document categories.
            from relaybrain.foundation.postgres.notes import DOCUMENT_CATEGORIES, NOTE_CATEGORIES
            self.assertEqual(app.source.categories,frozenset(("relaybrain:note",)+NOTE_CATEGORIES+DOCUMENT_CATEGORIES))
            app.close()
        self.assertTrue(p.content.closed)
    def test_close_does_not_dispose_borrowed_channel(self):
        p=Pools("fixture","fixture",factory=FakePool);lease=p.pinned.try_checkout()
        with lease:
            with self.assertRaises(Unavailable):p.close()
            self.assertFalse(p.channel.closed)
            with self.assertRaises(Unavailable):
                with p.pinned.try_checkout():pass
        p.close();self.assertTrue(p.channel.closed)
        with self.assertRaises(Unavailable):p.checkout()
    def test_partial_startup_closes_both_created_pools(self):
        FakePool.fail_open=2
        with self.assertRaises(TimeoutError):Pools("fixture","fixture",factory=FakePool)
        self.assertTrue(all(x.closed for x in FakePool.made))
    def test_pinned_partial_acquisition_returns_prior_lease(self):
        p=FakePool("fixture",max_size=1)
        with self.assertRaises(TimeoutError):PinnedChannels(p,2,1)
        self.assertEqual(p.checked,[])

class ClockTests(unittest.TestCase):
    def make(self):
        self.now=1000
        bounds=ClockBounds(1000,1000,100,1,100000000)
        return DisciplineMonitor(bounds,"hostboot","primaryboot",clock=lambda:self.now)
    def obs(self,identity,**kw):
        args=dict(identity=identity,captured_ns=1000,valid_until_ns=10000000,error_ns=500,drift_ppm=100,synchronized=True)
        args.update(kw);return Observation(**args)
    def test_missing_stale_unsynchronized_and_drift_denied(self):
        m=self.make();self.assertFalse(m())
        m.update(self.obs("hostboot"),self.obs("primaryboot"));self.assertTrue(m())
        self.now=6001000;self.assertFalse(m()) # drift exceeds configured uncertainty
        self.now=10000000;self.assertFalse(m())
        self.now=1000;m.update(self.obs("hostboot",synchronized=False),self.obs("primaryboot"))
        self.assertFalse(m())
        m.invalidate();self.assertFalse(m())
    def test_identity_future_and_integer_bounds(self):
        m=self.make()
        m.update(self.obs("hostboot"),self.obs("primaryboot"));self.assertTrue(m())
        with self.assertRaises(ValueError):m.update(self.obs("otherboot"),self.obs("primaryboot"))
        self.assertFalse(m())
        with self.assertRaises(ValueError):m.update(self.obs("hostboot",error_ns=True),self.obs("primaryboot"))
        m.update(self.obs("hostboot",captured_ns=2000),self.obs("primaryboot"))
        self.assertFalse(m())
    def test_failed_update_serializes_with_ready_reads(self):
        import threading
        m=self.make();m.update(self.obs("hostboot"),self.obs("primaryboot"))
        finished=threading.Event()
        def invalidate():
            try:m.update(self.obs("wrongboot"),self.obs("primaryboot"))
            except ValueError:pass
            finally:finished.set()
        worker=threading.Thread(target=invalidate);worker.start();finished.wait(1);worker.join()
        self.assertFalse(m())
        for _ in range(100):self.assertFalse(m())
if __name__=="__main__":unittest.main()
