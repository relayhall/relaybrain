import os,tempfile,threading,time,unittest
from types import SimpleNamespace
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from relaybrain import runtime_pg_lifecycle as rl
from relaybrain.foundation.postgres.lifecycle import Admission
from relaybrain.foundation.postgres.protocols import Deployment

D=Deployment("00000000-0000-0000-0000-000000000001","synthetic-core","synthetic-brain")
KEY=Ed25519PrivateKey.generate()
ADMISSION=Admission(60,15,1,2,1,150)  # skew 2 + margin 1: margin window starts at exp-3

def snapshot(generation,now,lifetime=60):
    payload={"schema_version":1,"iss":D.issuer,"aud":D.audience,"iat":now,"exp":now+lifetime,"generation":generation,
        "complete":True,"source_config_version":"v1","actor_ref":"synthetic",
        "accounts":[{"id":"A","assertion_sub":"pair-A","label":"A","active":True}],"groups":[],"projects":[],"personal_consents":[]}
    return jwt.encode(payload,KEY,algorithm="EdDSA",headers={"kid":"control","typ":"rb-lifecycle-snapshot+jwt"}).encode()

class FakeConnection:
    def __init__(self):self.closed=False
    def close(self):self.closed=True

class FakeIntake:
    """Records deliveries; denies empty bytes like the real consumer would durably."""
    instances=[]
    def __init__(self,connection,deployment,keys,issuer,audience,config,admission):
        self.args=(connection,deployment,keys,issuer,audience,config,admission);self.received=[];self.entered=0;self.exited=0
        FakeIntake.instances.append(self)
    def __enter__(self):self.entered+=1;return self
    def __exit__(self,*exc):self.exited+=1
    def receive(self,raw):
        self.received.append(raw)
        if not raw:return {"denied":True}
        return {"generation":len(self.received),"replayed":False}

class FakeStop:
    """Deterministic cadence: returns False (timeout) n times, then behaves as set."""
    def __init__(self,timeouts):self.remaining=timeouts;self.waits=[];self.flag=False
    def wait(self,timeout):
        self.waits.append(timeout)
        if self.remaining>0:self.remaining-=1;return False
        self.flag=True;return True
    def set(self):self.flag=True
    def is_set(self):return self.flag

class VerifyingIntake(FakeIntake):
    """Accepts exactly what the real consumer's verifier accepts and denies the rest (the durable denial)."""
    def receive(self,raw):
        self.received.append(raw)
        from relaybrain.lifecycle import verify_snapshot
        try:verify_snapshot(raw,self.args[2],self.args[3],self.args[4],self.args[5])
        except Exception:return {"denied":True}
        return {"generation":len(self.received),"replayed":False}

class SimTime:
    """Simulated time for the singleton's clock and stop event: wait(t) moves the clock on by t, runs every scripted
    action whose time has come (in order), and reports set once the clock reaches `end`. The snapshots' own iat/exp
    stay within the real verifier's leeway of the real clock, so verify_snapshot runs unpatched."""
    def __init__(self,start,end,actions=()):
        self.now=start;self.end=end;self.actions=sorted(actions,key=lambda a:a[0]);self.waits=[];self.flag=False
    def clock(self):return self.now
    def wait(self,timeout):
        self.waits.append(timeout);self.now+=timeout
        if len(self.waits)>5000:raise AssertionError("the loop does not advance (%d waits)"%len(self.waits))
        while self.actions and self.actions[0][0]<=self.now:self.actions.pop(0)[1]()
        if self.now>=self.end:self.flag=True
        return self.flag
    def set(self):self.flag=True
    def is_set(self):return self.flag

class SingletonTests(unittest.TestCase):
    def setUp(self):
        FakeIntake.instances=[];self.now=int(time.time());self.raw=snapshot(1,self.now)
        self.config=SimpleNamespace(deployment=D,public_keys={"control":KEY.public_key()},config_version="v1",
            admission=ADMISSION,snapshot_file="/fixture/snapshot.jwt",renewal_seconds=10,conninfo="fixture")
        self.connections=[]
    def connect(self,conninfo):
        self.assertEqual(conninfo,"fixture");c=FakeConnection();self.connections.append(c);return c
    def make(self,stop,**kw):
        return rl.Singleton(self.config,connect=self.connect,consumer_factory=FakeIntake,clock=lambda:self.now,
            read=lambda path:self.raw,stop_event=stop,**kw)
    def test_single_lease_startup_delivery_renewal_and_signal_stop(self):
        stop=FakeStop(3);single=self.make(stop)
        self.assertEqual(single.run(),"stopped")
        intake,=FakeIntake.instances
        self.assertEqual(intake.args[1:],(D.id,self.config.public_keys,D.issuer,D.audience,"v1",ADMISSION))
        self.assertEqual((intake.entered,intake.exited),(1,1))
        self.assertEqual(len(intake.received),4);self.assertEqual(stop.waits,[10,10,10,10])  # renewal wins while exp is far
        self.assertEqual(single.authority_until,self.now+60)
        self.assertTrue(all(c.closed for c in self.connections));self.assertEqual(len(self.connections),1)
    def test_wake_is_bounded_by_exp_minus_skew_and_margin(self):
        self.raw=snapshot(1,self.now,lifetime=8);stop=FakeStop(0)
        self.assertEqual(self.make(stop).run(),"stopped")
        self.assertEqual(stop.waits,[5])  # min(10, (now+8) - 2 - 1 - now)
    def test_denial_stops_and_releases_lease(self):
        stop=FakeStop(5);single=self.make(stop)
        original=FakeIntake.receive
        def receive(intake,raw):
            result=original(intake,raw)
            if len(intake.received)==2:return {"denied":True}
            return result
        FakeIntake.receive=receive
        try:self.assertEqual(single.run(),"denied")
        finally:FakeIntake.receive=original
        intake,=FakeIntake.instances;self.assertEqual(len(intake.received),2);self.assertEqual(intake.exited,1)
        self.assertTrue(self.connections[0].closed)
    def test_unreadable_snapshot_is_delivered_as_empty_and_denied(self):
        self.raw=b"";stop=FakeStop(5)
        self.assertEqual(self.make(stop).run(),"denied")
        intake,=FakeIntake.instances;self.assertEqual(intake.received,[b""]);self.assertEqual(stop.waits,[])
    def test_unchanged_snapshot_is_never_delivered_inside_the_margin(self):
        # K1 DEV finding F-LC-1: the margin without a changed snapshot is a LAPSE, never a stop (it used to return
        # "expired", exit 3, never restarted). Nothing is delivered inside the margin; the file is read again every
        # LAPSE_POLL_SECONDS while the lease is held, until the stop.
        stop=FakeStop(5);single=self.make(stop)
        def clock():
            return self.now+57 if stop.waits else self.now  # exactly at exp-skew-margin: inside the window
        single.clock=clock
        with self.assertLogs("relaybrain.pg_lifecycle","WARNING"):
            self.assertEqual(single.run(),"stopped")
        intake,=FakeIntake.instances;self.assertEqual(len(intake.received),1)
        self.assertEqual(stop.waits,[10]+[rl.LAPSE_POLL_SECONDS]*5)
        self.assertEqual((single.lapses,single.resumes),(1,0))
    def test_new_snapshot_inside_the_margin_is_delivered(self):
        # A NEW snapshot inside the OLD one's margin is delivered. (Until F-LC-1 this fixture was snapshot(2, now-5):
        # exp now+55, already past its own exp at the clock now+58, a delivery the real consumer refuses as expired, a
        # durable denial. A changed snapshot already past its own margin is now never delivered: the next test.)
        stop=FakeStop(1);single=self.make(stop);later=snapshot(2,self.now+5)
        def clock():
            if stop.waits:self.raw=later;return self.now+58
            return self.now
        single.clock=clock
        self.assertEqual(single.run(),"stopped")
        intake,=FakeIntake.instances;self.assertEqual(intake.received,[snapshot(1,self.now),later])
        self.assertEqual(single.authority_until,self.now+65)
    def test_a_changed_snapshot_already_past_its_own_margin_at_the_margin_is_not_delivered_and_lapses(self):
        first=snapshot(1,self.now,lifetime=8);self.raw=first;stale=snapshot(2,self.now-4,lifetime=8)  # exp now+4: margin now+1
        sim=SimTime(self.now,self.now+9,[(self.now+4.5,lambda:setattr(self,"raw",stale))])
        single=self.make(sim);single.clock=sim.clock
        with self.assertLogs("relaybrain.pg_lifecycle","WARNING") as logs:
            self.assertEqual(single.run(),"stopped")
        intake,=FakeIntake.instances;self.assertEqual(intake.received,[first])
        self.assertEqual(single.lapses,1);self.assertIn("authority lapsed (expired)","\n".join(logs.output))
    # ---- K1 DEV finding F-LC-1: an expiry is a lapse that a fresher snapshot ends, never a permanent stop
    def test_an_unchanged_snapshot_at_the_margin_lapses_holds_the_lease_and_a_fresher_one_resumes(self):
        first=snapshot(1,self.now,lifetime=8);self.raw=first  # margin now+5
        fresh=snapshot(2,self.now+6,lifetime=8)              # margin now+11
        seen={}
        def during_lapse():
            intake,=FakeIntake.instances
            seen.update(exited=intake.exited,closed=self.connections[0].closed,lapsed=single.lapsed_since,
                        received=len(intake.received),lease=rl._PROCESS_LEASE.locked())
            with self.assertRaises(rl.SingletonStopped):self.make(FakeStop(0)).run()  # never a second applier
            self.raw=fresh
        sim=SimTime(self.now,self.now+9,[(self.now+6.5,during_lapse)])
        single=self.make(sim);single.clock=sim.clock
        with self.assertLogs("relaybrain.pg_lifecycle","WARNING") as logs:
            self.assertEqual(single.run(),"stopped")
        self.assertEqual(seen,{"exited":0,"closed":False,"lapsed":self.now+5,"received":1,"lease":True},
                         "while lapsed: the consumer (and its database lease) and the connection are kept, nothing delivered")
        intake,=FakeIntake.instances;self.assertEqual(intake.received,[first,fresh])
        self.assertEqual(len(FakeIntake.instances),1,"the second run was refused before it built a consumer")
        self.assertEqual((single.lapses,single.resumes,single.lapsed_since),(1,1,None))
        self.assertEqual(single.authority_until,self.now+14)
        self.assertEqual(sim.waits,[5,1.0,1.0,4],"margin wake, two lapse polls (the second reads the fresh one), next margin")
        text="\n".join(logs.output)
        self.assertIn("relaybrain-pg-lifecycle: authority lapsed (expired): no newer snapshot reached the file by the margin",text)
        self.assertIn("nothing is served as fresh; holding the lease",text)
        self.assertRegex(text,r"relaybrain-pg-lifecycle: resumed: a fresher signed snapshot was applied after 2\.0 s lapsed")
        self.assertTrue(self.connections[0].closed);self.assertFalse(rl._PROCESS_LEASE.locked())
    def test_a_tampered_or_invalid_snapshot_after_the_lapse_is_delivered_and_the_denial_stops_the_loop(self):
        import base64,json
        other=Ed25519PrivateKey.generate()
        def resigned(raw):
            return jwt.encode(jwt.decode(raw,options={"verify_signature":False}),other,algorithm="EdDSA",
                              headers={"kid":"control","typ":"rb-lifecycle-snapshot+jwt"}).encode()
        def altered(raw):
            head,body,sig=raw.split(b".")
            claims=json.loads(base64.urlsafe_b64decode(body+b"="*(-len(body)%4)));claims["generation"]+=1
            return head+b"."+base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=")+b"."+sig
        fresh=snapshot(2,self.now+6,lifetime=8)
        for label,bad in (("signed by another key",resigned(fresh)),("payload altered",altered(fresh)),
                          ("unreadable (delivered as empty bytes)",b""),("not a JWT",b"not.a.jwt"),
                          # the signature is checked before the expiry: a forged expired one is a refusal, not "late"
                          ("expired and signed by another key",resigned(snapshot(2,self.now-40,lifetime=8)))):
            with self.subTest(label):
                FakeIntake.instances=[];self.connections=[]
                first=snapshot(1,self.now,lifetime=8);self.raw=first
                sim=SimTime(self.now,self.now+30,[(self.now+6.5,lambda bad=bad:setattr(self,"raw",bad))])
                single=rl.Singleton(self.config,connect=self.connect,consumer_factory=VerifyingIntake,clock=sim.clock,
                                    read=lambda path:self.raw,stop_event=sim)
                with self.assertLogs("relaybrain.pg_lifecycle","WARNING"):
                    self.assertEqual(single.run(),"denied")
                intake,=FakeIntake.instances;self.assertEqual(intake.received,[first,bad])
                self.assertEqual(intake.exited,1);self.assertTrue(self.connections[0].closed)
    def test_a_changed_snapshot_past_its_own_margin_is_not_delivered_while_lapsed(self):
        first=snapshot(1,self.now,lifetime=8);self.raw=first
        late=snapshot(2,self.now-4,lifetime=8)          # verifies, but its margin (now+1) has passed
        expired=snapshot(3,self.now-40,lifetime=8)      # exp now-32: the verifier itself refuses it as expired
        fresh=snapshot(4,self.now+8,lifetime=8)
        sim=SimTime(self.now,self.now+11,[(self.now+6.5,lambda:setattr(self,"raw",late)),
                                          (self.now+8.5,lambda:setattr(self,"raw",expired)),
                                          (self.now+9.5,lambda:setattr(self,"raw",fresh))])
        single=rl.Singleton(self.config,connect=self.connect,consumer_factory=VerifyingIntake,clock=sim.clock,
                            read=lambda path:self.raw,stop_event=sim)
        with self.assertLogs("relaybrain.pg_lifecycle","WARNING") as logs:
            self.assertEqual(single.run(),"stopped")
        intake,=FakeIntake.instances;self.assertEqual(intake.received,[first,fresh])
        self.assertEqual((single.lapses,single.resumes),(1,1))
        self.assertEqual("\n".join(logs.output).count("a changed snapshot is already past its own margin; not delivered"),2)
    def test_at_startup_a_snapshot_past_its_margin_is_not_delivered_and_the_singleton_starts_lapsed(self):
        for label,old in (("expired for the verifier",snapshot(1,self.now-40,lifetime=8)),
                          ("verifies but past its margin",snapshot(1,self.now-6,lifetime=8))):
            with self.subTest(label):
                FakeIntake.instances=[];self.connections=[];self.raw=old
                fresh=snapshot(2,self.now+2,lifetime=8)
                sim=SimTime(self.now,self.now+4,[(self.now+2.5,lambda fresh=fresh:setattr(self,"raw",fresh))])
                single=rl.Singleton(self.config,connect=self.connect,consumer_factory=VerifyingIntake,clock=sim.clock,
                                    read=lambda path:self.raw,stop_event=sim)
                with self.assertLogs("relaybrain.pg_lifecycle","WARNING") as logs:
                    self.assertEqual(single.run(),"stopped")
                intake,=FakeIntake.instances;self.assertEqual(intake.received,[fresh])
                self.assertEqual((single.lapses,single.resumes),(1,1))
                self.assertIn("authority lapsed (expired): the snapshot on disk at startup is already past its margin",
                              "\n".join(logs.output))
    def test_a_long_lapse_says_so_again_and_never_stops_by_itself(self):
        self.raw=snapshot(1,self.now,lifetime=8)
        sim=SimTime(self.now,self.now+5+3*rl.LAPSE_REMINDER_SECONDS+1)
        single=self.make(sim);single.clock=sim.clock
        with self.assertLogs("relaybrain.pg_lifecycle","WARNING") as logs:
            self.assertEqual(single.run(),"stopped")
        intake,=FakeIntake.instances;self.assertEqual(len(intake.received),1);self.assertEqual(intake.exited,1)
        self.assertEqual("\n".join(logs.output).count("relaybrain-pg-lifecycle: still lapsed (expired) after"),3)
    def test_unverifiable_bytes_accepted_by_consumer_stop_without_exception(self):
        self.raw=b"not.a.jwt";stop=FakeStop(5);single=self.make(stop)
        self.assertEqual(single.run(),"unverified")
        intake,=FakeIntake.instances;self.assertEqual(intake.received,[b"not.a.jwt"]);self.assertEqual(intake.exited,1)
        self.assertTrue(self.connections[0].closed)
    def test_second_consumer_in_process_refused_while_active(self):
        entered=threading.Event();release=threading.Event()
        class Blocking(FakeStop):
            def wait(self,timeout):
                entered.set();release.wait(2);return True
        first=self.make(Blocking(0));result=[]
        worker=threading.Thread(target=lambda:result.append(first.run()));worker.start()
        try:
            self.assertTrue(entered.wait(2))
            with self.assertRaises(rl.SingletonStopped):self.make(FakeStop(0)).run()
            self.assertEqual(len(FakeIntake.instances),1)
        finally:release.set();worker.join(2)
        self.assertEqual(result,["stopped"])
        self.assertEqual(self.make(FakeStop(0)).run(),"stopped")  # lease released after the first run
    def test_connection_failure_is_unavailable_and_closes_nothing_twice(self):
        def connect(conninfo):raise OSError("fixture")
        single=rl.Singleton(self.config,connect=connect,consumer_factory=FakeIntake,stop_event=FakeStop(0))
        with self.assertRaises(rl.SingletonStopped):single.run()
        self.assertEqual(single.reason,"unavailable");self.assertEqual(FakeIntake.instances,[])
    def test_main_exit_codes_without_tracebacks(self):
        import io
        from unittest.mock import patch
        from relaybrain.foundation.postgres.deployment_config import ConfigRefused
        cases=(("stopped",None,0),("denied",None,3),("expired",None,3),("unverified",None,3),
               (None,rl.SingletonStopped("consumer already active in this process"),3),
               (None,rl.SingletonStopped("unavailable: OperationalError"),3))
        for reason,raised,code in cases:
            with self.subTest(reason=reason,raised=type(raised).__name__ if raised else None):
                def run(single):
                    if raised:raise raised
                    return reason
                err=io.StringIO()
                with patch.object(rl,"load_lifecycle_config",return_value=self.config),patch.object(rl.Singleton,"run",run),\
                     patch.object(rl.signal,"signal"),patch("sys.stderr",err):
                    with self.assertRaises(SystemExit) as stopped:rl.main(["--config","/fixture/lifecycle.json"])
                self.assertEqual(stopped.exception.code,code);self.assertNotIn("Traceback",err.getvalue())
                if code:self.assertIn("relaybrain-pg-lifecycle",err.getvalue())
        err=io.StringIO()
        with patch.object(rl,"load_lifecycle_config",side_effect=ConfigRefused("login.password_file permissions")),patch("sys.stderr",err):
            with self.assertRaises(SystemExit) as stopped:rl.main(["--config","/fixture/lifecycle.json"])
        self.assertEqual(stopped.exception.code,3);self.assertIn("refused configuration",err.getvalue())
    def test_default_snapshot_reader_applies_secret_policy(self):
        with tempfile.TemporaryDirectory() as d:
            path=os.path.join(d,"s.jwt")
            with open(path,"wb") as handle:handle.write(b"abc")
            os.chmod(path,0o600);self.assertEqual(rl.read_snapshot(path),b"abc")
            os.chmod(path,0o640);self.assertEqual(rl.read_snapshot(path),b"")
            link=os.path.join(d,"link.jwt");os.chmod(path,0o600);os.symlink(path,link)
            self.assertEqual(rl.read_snapshot(link),b"");self.assertEqual(rl.read_snapshot(os.path.join(d,"absent")),b"")

if __name__=="__main__":unittest.main()
