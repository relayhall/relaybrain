import enum,sys,tempfile,time,types,unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch
from relaybrain import runtime_pg_service as svc
from relaybrain.foundation.postgres.access_release import ClockBounds
from relaybrain.foundation.postgres.association import PIN_FIELDS,PIN_SQL
from relaybrain.foundation.postgres.clock_collector import TTL_NS,ClockUnavailable,PrimarySqlReceipt
from relaybrain.foundation.postgres.clock_monitor import Observation
from relaybrain.foundation.postgres.deployment_config import ApiConfig,Database
from relaybrain.foundation.postgres.protocols import Deployment
from relaybrain.foundation.postgres.runtime_config import Resources
from relaybrain.foundation.postgres.supervision import ClockSupervisor

BOUNDS=ClockBounds(2000000000,2000000000,500,1000000,500000000)
HOST="boot-fixture|time:[1]"
class Status(enum.Enum):IDLE=0
# One association pin row as a real PostgreSQL 16 session of the native login answers it (names and Python types as
# psycopg returns them; tests/test_association_recovery_live.py reads the real row), with this fixture's identity.
PIN_ROW=(("session_user","relaybrain_native"),("current_user","relaybrain_native"),("application_name","relaybrain-pg-source"),
    ("server_address","10.0.0.2"),("server_port",5432),("postmaster","stamp-1"),("ssl",True),("ssl_version","TLSv1.3"),
    ("search_path",'"$user", public'),("statement_timeout","0"),("lock_timeout","0"),
    ("idle_in_transaction_session_timeout","60000"),("idle_session_timeout","0"),("default_transaction_read_only","off"),
    ("default_transaction_isolation","read committed"),("default_transaction_deferrable","off"),("backend_pid",4242))
assert tuple(k for k,_ in PIN_ROW)==PIN_FIELDS+("backend_pid",)
READY_ROW=(("in_recovery",False),("read_only","off"),("isolation","read committed"),("statement_ms",3000),("lock_ms",1000),("idle_ms",5000))

class LockNotAvailable(Exception):
    """psycopg.errors.LockNotAvailable as the real server answers native_parent while a lifecycle apply holds the row."""
    sqlstate="55P03"

class FakeCursor:
    """Answers the exact statements the real Readiness/_transaction/NativeRepository issue."""
    def __init__(self,connection):self.connection=connection;self.rows=[];self.description=None
    def __enter__(self):return self
    def __exit__(self,*exc):pass
    def _set(self,pairs):
        self.description=[SimpleNamespace(name=k) for k,_ in pairs];self.rows=[tuple(v for _,v in pairs)]
    def execute(self,sql,args=()):
        state=self.connection.state
        if sql==PIN_SQL:self._set(self.connection.pin_row)
        elif "pg_extension" in sql:
            # readiness.STORE_SQL (the roles and pgvector part): the login as session_user and current_user
            self._set((("session_user",state.get("session_user",self.connection.user)),
                       ("current_user",state.get("current_user",self.connection.user)),("extversion",state.get("vector","0.8.7"))))
        elif "session_user" in sql:self._set((("session_user",self.connection.user),))
        elif "pg_is_in_recovery()" in sql:self._set(READY_ROW)
        elif "native_parent" in sql:
            state["parent_calls"]=state.get("parent_calls",0)+1
            hold=state.get("lock_for")  # the deployment row is held for this long from the first readiness read
            if hold is not None:
                first=state.setdefault("lock_from",time.monotonic())
                if time.monotonic()<first+hold:raise LockNotAvailable("canceling statement due to lock timeout")
            self._set((("initialized",state["initialized"]),))
        elif "native_observation" in sql:
            observe=state.get("observe")  # A2 tests: a callable returning (checked_at, expires_at, generation)
            checked,expires,generation=observe() if observe else (1,state.get("expires_at",2),state.get("generation",1))
            self._set((("denied",state["denied"]),("checked_at",checked),("authority_expires_at",expires),
                       ("authority_generation",generation)))
        else:self.description=None;self.rows=[]
    def fetchone(self):return self.rows.pop(0) if self.rows else None
    def close(self):pass

class FakeConnection:
    state={"initialized":True,"denied":False};pin_row=PIN_ROW
    def __init__(self,user):
        self.user=user;self.rollbacks=0;self.closed=False;self.autocommit=False;self.info=SimpleNamespace(transaction_status=Status.IDLE)
        self._num_transactions=0  # psycopg's transaction-block nesting counter (tests/support/psycopg_fake.py)
    def cursor(self):return FakeCursor(self)
    @contextmanager
    def transaction(self):yield
    def rollback(self):self.rollbacks+=1
    def close(self):self.closed=True

class FakePool:
    def __init__(self,conninfo,**kwargs):
        user=conninfo.split("user='")[1].split("'")[0]
        self.conninfo=conninfo;self.kwargs=kwargs;self.closed=False;self.available=[FakeConnection(user) for _ in range(kwargs["max_size"])];self.checked=[]
    def open(self,**kwargs):pass
    def getconn(self,**kwargs):
        if not self.available:raise TimeoutError()
        c=self.available.pop();self.checked.append(c);return c
    def putconn(self,c):self.checked.remove(c);self.available.append(c)
    def close(self):self.closed=True
    @contextmanager
    def connection(self,**kwargs):
        c=self.getconn(**kwargs)
        try:yield c
        finally:self.putconn(c)

class FakeCollector:
    # unavailable: the next n samples raise ClockUnavailable as HostCollector.collect does when a sample outruns its
    # 250 ms TTL deadline under load or the time service is between two states (K1 review of 461edf7a, B1).
    identity=HOST;fail=False;unavailable=0;calls=0;created=[]
    def __init__(self,helper,sha,boot_id):self.args=(helper,sha,boot_id);FakeCollector.created.append(self)
    def collect(self):
        FakeCollector.calls+=1
        if FakeCollector.fail:raise RuntimeError("collector fixture")
        if FakeCollector.unavailable:
            FakeCollector.unavailable-=1;raise ClockUnavailable("clock evidence unavailable")
        now=time.monotonic_ns();return Observation(HOST,now,now+TTL_NS,1000,100,True)
    def reset(self):pass

def associate(container,network,address,postmaster,connection,host):
    return Observation(container+":"+postmaster,host.captured_ns,host.valid_until_ns,host.error_ns,host.drift_ppm,True)

def until(predicate,timeout):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if predicate():return True
        time.sleep(.005)
    return bool(predicate())

class ServiceTests(unittest.TestCase):
    def setUp(self):
        FakeCollector.fail=False;FakeCollector.unavailable=0;FakeCollector.calls=0;FakeCollector.created=[]
        FakeConnection.state={"initialized":True,"denied":False}
        FakeConnection.pin_row=PIN_ROW;self.refuse=False
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        boot=self.tmp.name+"/boot_id";self.boot=boot
        with open(boot,"w") as handle:handle.write("0f0f0f0f-0000-0000-0000-000000000000\n")
        self.config=ApiConfig(Deployment("00000000-0000-0000-0000-000000000001","iss","aud"),"00000000-0000-0000-0000-000000000002",
            Database("db.fixture.invalid","10.0.0.2",5432,"relaybrain",self.tmp.name+"/ca.pem",3),
            "relaybrain_native","pw","relaybrain_channel","pw2","channel-secret",{"caller":object()},self.tmp.name,("relaybrain:note",),
            Resources().validate(),BOUNDS,"/usr/local/bin/clock-probe","0"*64,"a"*64,"b"*64,"10.0.0.2",None,"127.0.0.1",8765,5,.5)
        self.connections=[];self.receipts=[];self.conninfos=[]
        self.modules=patch.dict(sys.modules,{"psycopg_pool":types.SimpleNamespace(ConnectionPool=FakePool)});self.modules.start();self.addCleanup(self.modules.stop)
    def connect(self,conninfo):
        self.assertIn("user='relaybrain_native'",conninfo);self.conninfos.append(conninfo)
        if self.refuse:raise OSError("connection refused")
        c=FakeConnection("relaybrain_native");self.connections.append(c);return c
    def receipt(self,connection):
        self.receipts.append(connection);return PrimarySqlReceipt(time.monotonic_ns(),"10.0.0.2",5432,"stamp-1")
    def service(self,config=None,**kwargs):
        s=svc.Service(config or self.config,connect=self.connect,pool_factory=FakePool,collector_factory=FakeCollector,
            associate=associate,receipt=self.receipt,boot_id_file=self.boot,**kwargs)
        self.addCleanup(s.close);return s
    def test_build_serves_only_after_the_real_readiness_conjunction_and_closes_in_order(self):
        s=self.service();app=s.build()  # Readiness.__call__ ran against the fake primary: no patching
        self.assertIsNotNone(app)
        self.assertEqual(FakeCollector.created[0].args,("/usr/local/bin/clock-probe","0"*64,"0f0f0f0f-0000-0000-0000-000000000000"))
        self.assertEqual(s.monitor.identities,(HOST,"a"*64+":stamp-1"));self.assertTrue(s.monitor())
        self.assertEqual(self.receipts,[self.connections[0]]);self.assertTrue(s.supervisor.alive())
        self.assertEqual(s.pools.content.kwargs["max_size"],8);self.assertEqual(len(s.pools.pinned.available),2)
        self.assertEqual(s.config.resources.required,21)
        self.assertIs(s.supervisor.link,s.link);self.assertIs(s.link.connection,self.connections[0])
        self.assertEqual(s.link.pinned,dict(PIN_ROW[:-1]));self.assertIsNone(s.fatal)
        self.assertTrue(s.close())
        self.assertFalse(s.supervisor.alive());self.assertFalse(s.monitor());self.assertTrue(s.pools.closed)
        self.assertTrue(self.connections[0].closed);self.assertTrue(s.close())

    def test_k8s_remote_service_build_and_governor_pool_identity(self):
        """B1+B3 regression: Service.build() with clock_profile='k8s-remote' & governor_user initializes ClockSupervisor and verifies governor login."""
        k8s_cfg=ApiConfig(
            self.config.deployment,self.config.chain,self.config.database,
            self.config.native_user,self.config.native_password,
            self.config.channel_user,self.config.channel_password,
            self.config.channel_secret,self.config.public_keys,self.config.cas,
            self.config.categories,self.config.resources,self.config.bounds,
            None,None,None,None,None,None,
            self.config.server_host,self.config.server_port,self.config.startup_timeout,self.config.ready_wait,
            clock_profile="k8s-remote",k8s_remote={"host_identity":"k8s-pod","require_ssl":False},
            governor_user="relaybrain_governor",governor_password="gpw",
        )
        class _K8sProv:
            def __init__(self, hid, **kw):
                self.identity=hid;self.pinned_postmaster=None;self.monitor=None
            def attach_monitor(self, m): self.monitor=m
            def collect(self):
                n=time.monotonic_ns();return Observation(self.identity,n,n+TTL_NS,1000,10,True)
            def read_host_discipline(self): return self.collect()
            def sample(self, c, n, a, pm, conn):
                h=self.collect();p=Observation(c+":"+pm,h.captured_ns,h.valid_until_ns,h.error_ns,h.drift_ppm,True);return h,p
        import hashlib
        s=self.service(config=k8s_cfg, k8s_clock_factory=_K8sProv)
        app=s.build()
        self.assertIsNotNone(app)
        self.assertIsNotNone(s.governor_pool)
        self.assertIn("user='relaybrain_governor'", s.governor_pool.conninfo)
        self.assertTrue(hasattr(svc.K8sRemotePgClockProvider, "collect"))
        self.assertEqual(FakeCollector.created, [])
        self.assertEqual(s.collector.pinned_postmaster, "stamp-1")
        self.assertIs(s.collector.monitor, s.monitor)
        exp_c=hashlib.sha256(("k8s-pg:"+k8s_cfg.deployment.id+":"+k8s_cfg.database.dbname).encode()).hexdigest()
        self.assertEqual(s.monitor.identities,("k8s-pod:0f0f0f0f-0000-0000-0000-000000000000",exp_c+":stamp-1"))
        self.assertTrue(s.monitor())
        self.assertEqual(self.receipts,[self.connections[0]]);self.assertTrue(s.supervisor.alive())
        self.assertIs(s.supervisor.link,s.link);self.assertIs(s.link.connection,self.connections[0])
        self.assertEqual(s.link.pinned,dict(PIN_ROW[:-1]));self.assertIsNone(s.fatal)
        self.assertTrue(s.close())
        self.assertFalse(s.supervisor.alive());self.assertFalse(s.monitor());self.assertTrue(s.pools.closed)
        self.assertTrue(s.governor_pool.closed)
        self.assertTrue(self.connections[0].closed);self.assertTrue(s.close())
    def test_uninitialized_or_denied_lifecycle_refuses_through_the_public_readiness_path(self):
        for state in ({"initialized":False,"denied":False},{"initialized":True,"denied":True}):
            with self.subTest(state=state):
                FakeConnection.state=state;self.connections=[];s=self.service()
                with self.assertRaises(svc.StartupRefused) as refused:s.build()
                self.assertIn("lifecycle/readiness prerequisite",str(refused.exception))
                self.assertFalse(s.supervisor.alive());self.assertTrue(s.pools.closed);self.assertFalse(s.monitor())
                self.assertTrue(self.connections[0].closed)
    def test_a_verdict_refuses_at_once_with_its_reason(self):
        # An expired checkpoint at start is no longer one of these (D1 amendment A2): A2StartupTests.
        for state,reason in (({"initialized":False,"denied":False},"not_initialized"),({"initialized":True,"denied":True},"denied")):
            with self.subTest(reason=reason):
                FakeConnection.state=dict(state);self.connections=[];s=self.service()
                with self.assertRaises(svc.StartupRefused) as refused:s.build()
                self.assertEqual(str(refused.exception),"lifecycle/readiness prerequisite ("+reason+")")
                self.assertNotIsInstance(refused.exception,svc.StartupNotReady,"a verdict exits 3, never restarted")
                self.assertEqual(FakeConnection.state["parent_calls"],1,"a verdict is not re-checked")
    # K1 DEV finding F-DEV46-1: the startup readiness read lost a 25 ms lock race against a lifecycle apply.
    def test_startup_rides_out_a_held_deployment_row_within_ready_wait(self):
        FakeConnection.state={"initialized":True,"denied":False,"lock_for":.3};lines=[]
        s=self.service(log=lines.append);app=s.build()
        self.assertIsNotNone(app);self.assertGreater(FakeConnection.state["parent_calls"],2)
        text=chr(10).join(lines)
        self.assertIn("relaybrain-pg-source: startup readiness not yet (lock_timeout); re-checking for up to 0.5 s",text)
        self.assertRegex(text,r"relaybrain-pg-source: startup readiness passed after [0-9]+ checks in [0-9.]+ s")
        self.assertTrue(s.close())
    def test_a_row_held_for_the_whole_ready_wait_refuses_with_the_transient_reason(self):
        FakeConnection.state={"initialized":True,"denied":False,"lock_for":60};lines=[]
        s=self.service(log=lines.append)
        with self.assertRaises(svc.StartupRefused) as refused:s.build()
        self.assertEqual(str(refused.exception),"lifecycle/readiness prerequisite (lock_timeout for 0.5 s)")
        self.assertIsInstance(refused.exception,svc.StartupNotReady,"a transient that outlasts ready_wait is restartable (exit 5)")
        self.assertGreater(FakeConnection.state["parent_calls"],2)
        waited=time.monotonic()-FakeConnection.state["lock_from"]
        self.assertGreaterEqual(waited,.5);self.assertLess(waited,3,"bounded by ready_wait")
        self.assertFalse(s.supervisor.alive());self.assertTrue(s.pools.closed);self.assertTrue(self.connections[0].closed)
    def test_wrong_login_identity_refuses_and_releases(self):
        with patch.object(FakeCursor,"fetchone",lambda self:("someone_else",)):
            s=self.service()
            with self.assertRaises(svc.StartupRefused) as refused:s.build()
        self.assertIn("native login identity",str(refused.exception))
        self.assertTrue(s.pools.closed);self.assertEqual(self.connections,[]);self.assertIsNone(s.supervisor)
    def test_incarnation_mismatch_refuses(self):
        config=ApiConfig(**{**self.config.__dict__,"postmaster_start":"stamp-0"})
        s=self.service(config)
        with self.assertRaises(svc.StartupRefused) as refused:s.build()
        self.assertIn("incarnation",str(refused.exception));self.assertTrue(self.connections[0].closed);self.assertTrue(s.pools.closed)
    def test_an_association_session_of_another_identity_refuses_and_releases(self):
        for name,value in (("application_name","psql"),("session_user","relaybrain_channel")):
            with self.subTest(pin=name):
                FakeConnection.pin_row=tuple((k,value if k==name else v) for k,v in PIN_ROW);self.connections=[]
                s=self.service()
                with self.assertRaises(svc.StartupRefused) as refused:s.build()
                self.assertEqual(str(refused.exception),"association identity (AssociationPinsRefused)")
                self.assertNotIsInstance(refused.exception,svc.StartupNotReady)
                self.assertTrue(self.connections[0].closed);self.assertTrue(s.pools.closed);self.assertIsNone(s.supervisor)
    def test_pinned_and_receipt_incarnations_must_agree(self):
        FakeConnection.pin_row=tuple((k,"stamp-2" if k=="postmaster" else v) for k,v in PIN_ROW)
        s=self.service()
        with self.assertRaises(svc.StartupRefused) as refused:s.build()
        self.assertIn("incarnation",str(refused.exception));self.assertTrue(self.connections[0].closed)
    def test_the_association_conninfo_adds_tcp_liveness_and_the_pools_keep_theirs(self):
        from relaybrain.foundation.postgres.deployment_config import ASSOCIATION_TCP
        s=self.service();s.build();first=self.connections[0];first.closed=True
        self.assertTrue(until(lambda:len(self.conninfos)==2,3),"a re-open uses the same conninfo")
        suffix=" keepalives='1' keepalives_idle='10' keepalives_interval='5' keepalives_count='3' tcp_user_timeout='30000'"
        self.assertEqual(ASSOCIATION_TCP,(("keepalives","1"),("keepalives_idle","10"),("keepalives_interval","5"),
                                          ("keepalives_count","3"),("tcp_user_timeout","30000")))
        self.assertEqual(self.conninfos,[self.config.native_conninfo+suffix]*2)
        self.assertEqual(s.pools.content.conninfo,self.config.native_conninfo,"the pools keep the plain conninfo")
        self.assertEqual(s.pools.pinned.pool.conninfo,self.config.channel_conninfo)
    def test_a_terminated_association_is_re_opened_while_serving(self):
        lines=[];s=self.service(log=lines.append);s.build()
        first=self.connections[0];first.closed=True
        self.assertTrue(until(lambda:len(self.connections)==2 and s.link.connection is self.connections[1],3))
        self.assertTrue(until(s.monitor,3));self.assertIsNone(s.fatal)
        self.assertTrue(any("re-opened on attempt 1" in line for line in lines),lines)
    def test_lost_evidence_stops_the_server_exits_4_and_bounds_the_shutdown(self):
        lines=[];exits=[]
        s=self.service(log=lines.append,hard_exit=exits.append,fatal_grace=.3,supervision={"evidence_deadline":.4})
        s.build();server=SimpleNamespace(should_exit=False);s.attach(server)
        self.refuse=True;self.connections[0].closed=True
        self.assertTrue(until(lambda:server.should_exit,5))
        # The bound runs from the supervisor's last completed association, which comes BEFORE any instant this test can
        # sample, so a wall clock started here could read a hair under the deadline. Read the supervisor's own progress
        # stamp instead: the watchdog declared the loss only after more than the deadline since that stamp, the stamp
        # cannot move once associations are refused, and this reading is taken after the declaration.
        with s.supervisor.lock:progress=s.supervisor.state["progress_ns"]
        self.assertGreater(time.monotonic_ns()-progress,int(.4*1e9),"the loss was declared before the evidence deadline")
        self.assertTrue(s.fatal.startswith("no primary association completed for"))
        self.assertFalse(s.monitor())
        self.assertTrue(until(lambda:exits==[4],3),"the server never returned: the bounded exit fires")
        text=chr(10).join(lines)
        self.assertIn("relaybrain-pg-source: clock evidence producer lost: no primary association completed",text)
        self.assertIn("relaybrain-pg-source: exiting with code 4 so that the service manager restarts it",text)
        self.assertIn("took longer than 0 s; exiting 4 now",text)
        for secret in ("'pw'","pw2","channel-secret"):self.assertNotIn(secret,text)
    def test_a_fatal_end_before_the_server_exists_stops_it_when_attached(self):
        s=self.service(hard_exit=lambda code:None,fatal_grace=30,log=lambda line:None);s._fatal("fixture")
        server=SimpleNamespace(should_exit=False);s.attach(server);self.assertTrue(server.should_exit)
        s._fatal("second");self.assertEqual(s.fatal,"fixture")
    def test_serve_keeps_the_server_with_the_reviewed_keywords(self):
        calls=[]
        outcome={"started":True,"raise":None}
        class Config:
            def __init__(self,app,**kwargs):calls.append(("config",app,kwargs))
            def load_app(self):calls.append(("load_app",))
        class Server:
            def __init__(self,config):self.config=config;self.should_exit=False;self.started=False;calls.append(("server",))
            def run(self):
                calls.append(("run",self.should_exit));self.started=outcome["started"]
                if outcome["raise"]:raise outcome["raise"]
        class Owner:
            fatal=None
            def attach(self,server):calls.append(("attach",type(server).__name__))
        app=object()
        with patch.dict(sys.modules,{"uvicorn":types.SimpleNamespace(Config=Config,Server=Server)}):
            svc.serve(app,"127.0.0.1",8765,Owner())
            self.assertEqual(calls,[("config",app,{"host":"127.0.0.1","port":8765,"log_level":"warning","access_log":False}),
                                    ("load_app",),("server",),("attach","Server"),("run",False)])
            outcome["raise"]=KeyboardInterrupt();svc.serve(app,"127.0.0.1",8765,Owner())  # swallowed, as uvicorn.run does
            outcome.update({"started":False,"raise":None})
            with self.assertRaises(SystemExit) as stopped:svc.serve(app,"127.0.0.1",8765,Owner())
            self.assertEqual(stopped.exception.code,3,"never started: uvicorn.run's STARTUP_FAILURE")
            lost=Owner();lost.fatal="lost";svc.serve(app,"127.0.0.1",8765,lost)  # main turns a fatal end into 4
    def test_clock_evidence_unavailable_refuses_within_bound(self):
        # Any warm-up error other than ClockUnavailable (a helper that cannot be opened, a wrong boot id) is a verdict.
        FakeCollector.fail=True;s=self.service();started=time.monotonic()
        with self.assertRaises(svc.StartupRefused) as refused:s.build()
        self.assertLess(time.monotonic()-started,3)
        self.assertEqual(str(refused.exception),"RuntimeError");self.assertNotIsInstance(refused.exception,svc.StartupNotReady)
        self.assertEqual(FakeCollector.calls,1,"refused at once, not sampled again")
        self.assertTrue(s.pools is None or s.pools.closed);self.assertEqual(self.connections,[])
    # Round-1 review B1 of 461edf7a: ONE warm-up sample decided; a ClockUnavailable there (under load: 1 of 7 source
    # starts in the reviewer's soak, at the restart overlap) refused with exit 3, which systemd never restarts.
    def test_a_transient_clock_failure_at_the_warm_up_is_sampled_again_within_ready_wait(self):
        FakeCollector.unavailable=3;lines=[]
        s=self.service(log=lines.append);app=s.build()
        self.assertIsNotNone(app);self.assertGreaterEqual(FakeCollector.calls,4)
        text=chr(10).join(lines)
        self.assertIn("relaybrain-pg-source: startup clock sample not yet (ClockUnavailable); sampling again for up to 0.5 s",text)
        self.assertRegex(text,r"relaybrain-pg-source: startup clock sample passed after 4 samples in [0-9.]+ s")
        self.assertEqual(text.count("startup clock sample not yet"),1,"one line per run of failures, not one per sample")
        self.assertIsNone(s.fatal);self.assertTrue(s.monitor());self.assertTrue(s.close())
    def test_a_clock_unavailable_for_the_whole_ready_wait_is_not_ready_never_a_verdict(self):
        FakeCollector.unavailable=10**9;s=self.service(log=lambda line:None);started=time.monotonic()
        with self.assertRaises(svc.StartupNotReady) as refused:s.build()
        waited=time.monotonic()-started
        self.assertEqual(str(refused.exception),"clock warm-up sample (ClockUnavailable for 0.5 s)")
        self.assertGreaterEqual(waited,.5);self.assertLess(waited,3,"bounded by ready_wait")
        self.assertGreater(FakeCollector.calls,2);self.assertIsNone(s.pools);self.assertEqual(self.connections,[])
    def test_clock_never_ready_refuses_after_bounded_wait(self):
        def unsynchronized(*args):
            now=time.monotonic_ns();return Observation(HOST,now,now+TTL_NS,1000,100,False)
        with patch.object(FakeCollector,"collect",unsynchronized):
            s=self.service();started=time.monotonic()
            with self.assertRaises(svc.StartupRefused) as refused:s.build()
        self.assertEqual(str(refused.exception),"clock evidence unavailable (for 0.5 s)");self.assertLess(time.monotonic()-started,3)
        self.assertIsInstance(refused.exception,svc.StartupNotReady,"no evidence within ready_wait is a transient: restartable")
        self.assertFalse(s.supervisor.alive());self.assertTrue(s.pools.closed);self.assertTrue(self.connections[0].closed)
    def test_a_producer_lost_before_serving_is_a_verdict(self):
        # A re-opened association session whose identity pins changed ends the supervisor (fatal) before it is ready:
        # an identity verdict, exit 3, never the restartable not-ready exit.
        def lost(supervisor,timeout):
            supervisor._fatal("a re-opened association session failed its identity pins (fixture)");return False
        with patch.object(ClockSupervisor,"wait_ready",lost):
            s=self.service(hard_exit=lambda code:None,fatal_grace=30,log=lambda line:None)
            with self.assertRaises(svc.StartupRefused) as refused:s.build()
        self.assertEqual(str(refused.exception),"clock evidence producer lost");self.assertNotIsInstance(refused.exception,svc.StartupNotReady)
        self.assertTrue(s.pools.closed);self.assertTrue(self.connections[0].closed)
    def test_keyboard_interrupt_and_system_exit_are_not_wrapped(self):
        for error in (KeyboardInterrupt,SystemExit):
            with self.subTest(error=error.__name__):
                def raising(*args):raise error()
                with patch.object(FakeCollector,"collect",raising):
                    s=self.service()
                    with self.assertRaises(error):s.build()
                self.assertTrue(s.closed)
    def test_live_producer_after_join_leaves_connections_open_and_reports_false(self):
        s=self.service();s.build()
        with patch.object(ClockSupervisor,"stop",return_value=False):
            self.assertFalse(s.close())
        self.assertTrue(s.unresolved);self.assertFalse(self.connections[0].closed);self.assertFalse(s.pools.closed)
        self.assertFalse(s.close())  # idempotent: still unresolved, still nothing closed
        self.assertTrue(ClockSupervisor.stop(s.supervisor));s.built.close();self.connections[0].close()
    def test_main_exit_codes_are_explicit(self):
        import io
        from relaybrain.foundation.postgres.deployment_config import ConfigRefused
        class FakeService:
            def __init__(self,config,build_error=None,close_result=True,lost=None):
                self.build_error=build_error;self.close_result=close_result;self.closes=0;self.fatal=None;self.lost=lost
            def build(self):
                if self.build_error:raise self.build_error
                return object()
            def close(self):self.closes+=1;return self.close_result
        cases=((None,True,None,None,"clean"),(svc.StartupRefused("clock evidence unavailable"),True,None,3,"refused"),
               (svc.StartupRefused("native login identity"),False,None,3,"refused, unresolved close keeps 3"),
               (None,False,None,2,"served, producer outlived join"),
               (None,True,"lost",4,"served, evidence lost"),(None,False,"lost",4,"evidence lost wins over an unresolved close"),
               (svc.StartupNotReady("lifecycle/readiness prerequisite (lock_timeout for 3 s)"),True,None,5,"not ready within ready_wait: restartable"),
               (svc.StartupNotReady("clock warm-up sample (ClockUnavailable for 3 s)"),False,None,5,"not ready, unresolved close keeps 5"))
        lines={3:"relaybrain-pg-source refused to start: %s\n",
               5:"relaybrain-pg-source refused to start: not ready within ready_wait: %s; exiting with code 5 so that the service manager restarts it\n"}
        def serve(app,host,port,service):
            self.assertEqual((host,port),("127.0.0.1",8765));service.fatal=service.lost
        for build_error,close_result,lost,code,label in cases:
            with self.subTest(label=label):
                made=[]
                def factory(config):
                    made.append(FakeService(config,build_error,close_result,lost));return made[-1]
                err=io.StringIO()
                with patch.object(svc,"load_api_config",return_value=self.config),patch.object(svc,"Service",factory),\
                     patch.object(svc,"serve",serve),patch("sys.stderr",err):
                    if code is None:self.assertIsNone(svc.main(["--config","/fixture/api.json"]))
                    else:
                        with self.assertRaises(SystemExit) as stopped:svc.main(["--config","/fixture/api.json"])
                        self.assertEqual(stopped.exception.code,code)
                self.assertEqual(made[0].closes,1);self.assertNotIn("Traceback",err.getvalue())
                if build_error:self.assertIn(lines[code]%build_error,err.getvalue())
                if not close_result:self.assertIn("outlived",err.getvalue())
        err=io.StringIO()
        with patch.object(svc,"load_api_config",side_effect=ConfigRefused("cas directory")),patch("sys.stderr",err):
            with self.assertRaises(SystemExit) as stopped:svc.main(["--config","/fixture/api.json"])
        self.assertEqual(stopped.exception.code,3);self.assertIn("refused configuration",err.getvalue())
    def test_no_ready_switch_private_gate_or_sqlite_in_entrypoint(self):
        import inspect
        source=inspect.getsource(svc)
        self.assertNotIn("sqlite3",source);self.assertNotIn("ready=True",source);self.assertNotIn("Control(",source)
        self.assertNotIn("_check(",source);self.assertNotIn("runtime import",source)
        self.assertIn('log_level="warning",access_log=False',source)

    def test_startup_rides_out_transient_55P03_40001_40P01_and_57014_without_exiting_5_or_3(self):
        class SerializationFailure(Exception):sqlstate="40001"
        class DeadlockDetected(Exception):sqlstate="40P01"
        class QueryCanceled(Exception):sqlstate="57014"
        class InsufficientPrivilege(Exception):sqlstate="42501"
        real_execute=FakeCursor.execute
        for err_cls in (LockNotAvailable,SerializationFailure,DeadlockDetected,QueryCanceled):
            with self.subTest(sqlstate=err_cls.sqlstate):
                FakeConnection.state={"initialized":True,"denied":False}
                attempts={"n":0}
                def transient_parent(cursor,sql,args=(),err_cls=err_cls,attempts=attempts):
                    if "native_parent" in sql:
                        attempts["n"]+=1
                        if attempts["n"]<=3:raise err_cls("transient contention")
                    return real_execute(cursor,sql,args)
                with patch.object(FakeCursor,"execute",transient_parent):
                    s=self.service()
                    app=s.build()
                    self.assertIsNotNone(app)
                    self.assertGreaterEqual(attempts["n"],4)
                    s.close()
        # Persistent 40001/40P01 past ready_wait exits 5 (StartupNotReady), never 3 (StartupRefused).
        for err_cls in (SerializationFailure,DeadlockDetected):
            with self.subTest(persistent=err_cls.sqlstate):
                FakeConnection.state={"initialized":True,"denied":False}
                def always_contended(cursor,sql,args=(),err_cls=err_cls):
                    if "native_parent" in sql:raise err_cls("persistent contention")
                    return real_execute(cursor,sql,args)
                with patch.object(FakeCursor,"execute",always_contended):
                    s=self.service()
                    with self.assertRaises(svc.StartupNotReady):s.build()
        # Genuine denial (denied=True or 42501 role refusal) fails closed immediately with StartupRefused (exit 3) on check 1.
        FakeConnection.state={"initialized":True,"denied":True}
        s=self.service()
        with self.assertRaises(svc.StartupRefused):s.build()
        self.assertEqual(FakeConnection.state["parent_calls"],1)
        FakeConnection.state={"initialized":True,"denied":False}
        calls={"n":0}
        def role_denied(cursor,sql,args=()):
            if "native_parent" in sql:calls["n"]+=1;raise InsufficientPrivilege("permission denied")
            return real_execute(cursor,sql,args)
        with patch.object(FakeCursor,"execute",role_denied):
            s=self.service()
            with self.assertRaises(svc.StartupRefused):s.build()
        self.assertEqual(calls["n"],1)

if __name__=="__main__":unittest.main()
