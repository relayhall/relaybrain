import hashlib,json,pathlib,tempfile,time,unittest
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from relaybrain.control import Control,Denied
from relaybrain.lifecycle import Lifecycle
from relaybrain.security import Guardian
from relaybrain.service import Service
from relaybrain.drivers.read import FTSDriver

class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.c=Control(pathlib.Path(self.t.name)/"c.db");self.key=Ed25519PrivateKey.generate()
        self.l=Lifecycle(self.c,{"control":self.key.public_key()},"core","source","v1")
    def tearDown(self):self.t.cleanup()
    def data(self,g=1):
        now=int(time.time())
        return {"schema_version":1,"iss":"core","aud":"source","iat":now,"exp":now+60,"generation":g,"complete":True,"source_config_version":"v1","actor_ref":"fixture","accounts":[{"id":n,"assertion_sub":"pair-"+n,"label":n,"active":True} for n in ("A","B","C")],"groups":[{"id":"group","assertion_grp":"stable-group","active":True}],"projects":[{"id":"P","label":"P","active":True,"grants":[{"subject_type":"group","subject_id":"group","operation":"read","consent_ref":"project"}]}],"personal_consents":[{"owner_id":"A","reader_id":"B","consent_ref":"A"},{"owner_id":"B","reader_id":"A","consent_ref":"B"}]}
    def token(self,d,key=None):
        return jwt.encode(d,key or self.key,algorithm="EdDSA",headers={"kid":"control","typ":"rb-lifecycle-snapshot+jwt"}).encode()
    def scope(self,n,grp=()):return self.c.authority({"sub":"pair-"+n,"grp":list(grp)})
    def ids(self):
        with self.c.connect() as c:return {(k,s):i for i,k,s in c.execute("SELECT id,kind,stable_id FROM compartments")}
    def test_automatic_owner_peer_project_and_group_mapping(self):
        self.assertTrue(self.l.apply(self.token(self.data())))
        ids=self.ids();self.assertEqual(self.scope("A"),{ids[("personal","A")],ids[("personal","B")]})
        self.assertEqual(self.scope("C"),{ids[("personal","C")]})
        self.assertIn(ids[("project","P")],self.scope("C",["stable-group"]))
        self.assertNotIn(ids[("project","P")],self.scope("C",["group"]))
    def test_replay_conflict_and_immediate_deny(self):
        d=self.data();raw=self.token(d);self.assertTrue(self.l.apply(raw));self.assertTrue(self.l.apply(raw))
        d["accounts"][0]["label"]="changed";self.assertFalse(self.l.apply(self.token(d)))
        with self.assertRaises(Denied):self.scope("A")
        self.assertTrue(self.l.apply(raw));self.assertTrue(self.scope("A"))
    def test_invalid_boundaries_zero_grant_changes(self):
        self.assertTrue(self.l.apply(self.token(self.data())))
        for field,value in [("aud","bad"),("iss","bad"),("generation",True),("generation",0),("complete",False),("source_config_version","bad"),("exp",1)]:
            d=self.data(2);d[field]=value
            with self.c.connect() as c:before=c.execute("SELECT count(*) FROM grants").fetchone()
            self.assertFalse(self.l.apply(self.token(d)),field)
            with self.c.connect() as c:self.assertEqual(c.execute("SELECT count(*) FROM grants").fetchone(),before)
        self.assertFalse(self.l.apply(self.token(self.data(2),Ed25519PrivateKey.generate())))
        self.assertFalse(self.l.apply(b"x"*(12*1024*1024+1)))
    def test_duplicate_group_or_identity_denies(self):
        for field in ("accounts","groups"):
            d=self.data();d[field].append(d[field][0]);self.assertFalse(self.l.apply(self.token(d)))
    def test_disappear_reactivate_same_id_local_grant_no_bypass(self):
        self.assertTrue(self.l.apply(self.token(self.data())));before=self.ids()
        self.c.grant(before[("personal","B")],"user","A","read","local","operator")
        d=self.data(2);d["accounts"][0]["active"]=False
        self.assertTrue(self.l.apply(self.token(d)))
        with self.assertRaises(Denied):self.scope("A")
        d=self.data(3);d["personal_consents"]=[]
        self.assertTrue(self.l.apply(self.token(d)));self.assertEqual(self.ids(),before)
        # A separately authorized local grant is retained; principal reactivation is explicit.
        self.assertIn(before[("personal","B")],self.scope("A"))
    def test_group_deactivation_dominates_old_assertion(self):
        self.assertTrue(self.l.apply(self.token(self.data())));p=self.ids()[("project","P")]
        d=self.data(2);d["groups"][0]["active"]=False;self.assertTrue(self.l.apply(self.token(d)))
        self.assertNotIn(p,self.scope("C",["stable-group"]))
    def test_restart_expiry_and_generation(self):
        d=self.data();raw=self.token(d);self.assertTrue(self.l.apply(raw));ids=self.ids()
        self.l=Lifecycle(Control(pathlib.Path(self.t.name)/"c.db"),{"control":self.key.public_key()},"core","source","v1")
        self.assertTrue(self.l.apply(raw));self.assertEqual(self.ids(),ids)
        with self.c.connect() as c:c.execute("UPDATE lifecycle SET expiry=1")
        with self.assertRaises(Denied):self.scope("A")
        self.assertTrue(self.l.apply(self.token(self.data(2))));self.assertTrue(self.scope("A"))
        self.assertFalse(self.l.apply(raw))
    def test_missing_partial_file_deny(self):
        d=self.data();self.assertTrue(self.l.apply(self.token(d)))
        self.assertFalse(self.l.apply_file(pathlib.Path(self.t.name)/"absent"))
        with self.assertRaises(Denied):self.scope("A")
    def test_10000_atomic_constant_descriptor(self):
        g=Guardian(self.c,{"k":self.key.public_key()},"core","source","secret")
        service=Service(g,self.t.name,[FTSDriver(self.c,[])],["relaybrain:note"]);before=json.dumps(service.descriptor())
        start=time.monotonic()
        for generation,total in enumerate((65,1000,10000),1):
            d=self.data(generation);d["groups"]=[];d["projects"]=[];d["personal_consents"]=[]
            d["accounts"]=[{"id":str(n),"assertion_sub":"pair-"+str(n),"label":"Synthetic","active":True} for n in range(total)]
            self.assertTrue(self.l.apply(self.token(d)));self.assertEqual(json.dumps(service.descriptor()),before)
            self.assertEqual(len(self.scope("0")),1)
        print("lifecycle_10000_seconds="+str(round(time.monotonic()-start,3)))
        with self.c.connect() as c:self.assertEqual(c.execute("SELECT count(*) FROM compartments").fetchone()[0],10000)

    def test_renewal_fakeclock_150_seconds(self):
        from datetime import datetime,timezone
        from unittest.mock import patch
        base=int(time.time())
        for n in range(11):
            instant=base+n*15
            class Clock(datetime):
                @classmethod
                def now(cls,tz=None):return datetime.fromtimestamp(instant,timezone.utc)
            with patch("jwt.api_jwt.datetime",Clock),patch("relaybrain.control.time.time",return_value=instant):
                self.assertTrue(self.l.apply(self.token(self.data(n+1))))
                self.assertTrue(self.scope("A"))
    def test_real_subprocess_persisted_authority(self):
        import subprocess,sys,os
        self.assertTrue(self.l.apply(self.token(self.data())))
        script="from relaybrain.control import Control;import sys;print(len(Control(sys.argv[1]).authority({'sub':'pair-A','grp':[]})))"
        result=subprocess.check_output([sys.executable,"-c",script,str(pathlib.Path(self.t.name)/"c.db")],stdin=subprocess.DEVNULL,timeout=300,text=True)
        self.assertEqual(result.strip(),"2")
    def test_typ_duplicate_json_and_bool_version(self):
        d=self.data();d["schema_version"]=True;self.assertFalse(self.l.apply(self.token(d)))
        d=self.data();raw=jwt.encode(d,self.key,algorithm="EdDSA",headers={"kid":"control","typ":"wrong"}).encode();self.assertFalse(self.l.apply(raw))
        import base64
        header=base64.urlsafe_b64encode(b'{"alg":"EdDSA","alg":"none"}').rstrip(b'=')
        self.assertFalse(self.l.apply(header+b'.e30.signature'))

    def test_schema_v2_group_spaces_validation_reconciliation_and_write_scope(self):
        # 1. schema_version=1 with group_spaces is refused; schema_version=2 without group_spaces is refused; schema_version=3 is refused
        d1=self.data(1);d1["group_spaces"]=[]
        self.assertFalse(self.l.apply(self.token(d1)))
        d2_missing=self.data(1);d2_missing["schema_version"]=2
        self.assertFalse(self.l.apply(self.token(d2_missing)))
        d3=self.data(1);d3["schema_version"]=3;d3["group_spaces"]=[]
        self.assertFalse(self.l.apply(self.token(d3)))

        # 2. Duplicate group_spaces id, extra keys, or invalid grant fields are refused
        base_v2=self.data(1);base_v2["schema_version"]=2
        dup=dict(base_v2,group_spaces=[
            {"id":"G1","label":"Group 1","active":True,"grants":[]},
            {"id":"G1","label":"Group 1 dup","active":True,"grants":[]},
        ])
        self.assertFalse(self.l.apply(self.token(dup)))
        extra_key=dict(base_v2,group_spaces=[{"id":"G1","label":"Group 1","active":True,"grants":[],"extra":1}])
        self.assertFalse(self.l.apply(self.token(extra_key)))
        bad_grant=dict(base_v2,group_spaces=[{"id":"G1","label":"Group 1","active":True,"grants":[
            {"subject_type":"user","subject_id":"NO_SUCH","operation":"read","consent_ref":"g"}
        ]}])
        self.assertFalse(self.l.apply(self.token(bad_grant)))

        # 3. Valid schema_version=2 reconciles group compartments and user read/write grants into W and scope
        valid=self.data(1);valid["schema_version"]=2
        valid["group_spaces"]=[
            {"id":"GW","label":"Group W","active":True,"grants":[
                {"subject_type":"user","subject_id":"A","operation":"read","consent_ref":"gw-r"},
                {"subject_type":"user","subject_id":"A","operation":"write","consent_ref":"gw-w"},
            ]},
            {"id":"GR","label":"Group R","active":True,"grants":[
                {"subject_type":"user","subject_id":"A","operation":"read","consent_ref":"gr-r"},
            ]},
        ]
        self.assertTrue(self.l.apply(self.token(valid)))
        ids=self.ids()
        gw_cid=ids[("group","GW")]
        gr_cid=ids[("group","GR")]
        W,scope,_basis,acct,_groups,_shared=self.c.write_scope({"sub":"pair-A","grp":[]})
        self.assertEqual(acct,"A")
        self.assertIn(gw_cid,scope)
        self.assertIn(gr_cid,scope)
        self.assertIn(gw_cid,W)
        self.assertNotIn(gr_cid,W)

        # 4. Deactivating GW removes it from W and scope
        deact=self.data(2);deact["schema_version"]=2
        deact["group_spaces"]=[
            {"id":"GW","label":"Group W","active":False,"grants":[
                {"subject_type":"user","subject_id":"A","operation":"read","consent_ref":"gw-r"},
                {"subject_type":"user","subject_id":"A","operation":"write","consent_ref":"gw-w"},
            ]},
        ]
        self.assertTrue(self.l.apply(self.token(deact)))
        W2,scope2,*_=self.c.write_scope({"sub":"pair-A","grp":[]})
        self.assertNotIn(gw_cid,scope2)
        self.assertNotIn(gw_cid,W2)
        self.assertNotIn(gr_cid,scope2)
