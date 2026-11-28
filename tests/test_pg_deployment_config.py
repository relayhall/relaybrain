import json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from relaybrain.foundation.postgres import deployment_config as dc

DEP="00000000-0000-0000-0000-000000000001";CHAIN="00000000-0000-0000-0000-000000000002"

class Fixture:
    def __init__(self,root):
        self.root=Path(root)
        self.native=self.secret("native.pw","n@tive'pass\\word")
        self.channel=self.secret("channel.pw","channel-pass")
        self.channel_secret=self.secret("channel.secret","synthetic-channel")
        self.ca=self.root/"ca.pem";self.ca.write_text("synthetic")
        self.cas=self.root/"cas";self.cas.mkdir()
        pem=Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo)
        self.key=self.root/"caller.pem";self.key.write_bytes(pem);self.key.chmod(0o644)
        self.helper=self.root/"clock-probe";self.helper.write_bytes(b"fixture")
        self.snapshot=self.secret("snapshot.jwt","x")
    def secret(self,name,value,mode=0o600):
        path=self.root/name;path.write_text(value+"\n");path.chmod(mode);return path
    def api(self,**changes):
        d={"schema_version":1,
           "deployment":{"id":DEP,"issuer":"synthetic-core","audience":"synthetic-brain","chain":CHAIN},
           "database":{"host":"db.fixture.invalid","hostaddr":"10.0.0.2","dbname":"relaybrain","sslrootcert_file":str(self.ca)},
           "logins":{"native":{"user":"relaybrain_native","password_file":str(self.native)},
                     "channel":{"user":"relaybrain_channel","password_file":str(self.channel)}},
           "channel_secret_file":str(self.channel_secret),
           "public_key_files":{"caller":str(self.key)},
           "cas":str(self.cas),"categories":["relaybrain:note"],
           "clock":{"helper":str(self.helper),"helper_sha256":"0"*64,
                    "bounds":{"primary_uncertainty_ns":2000000000,"verifier_uncertainty_ns":2000000000,"rate_ppm":500,"margin_ns":1000000,"guard_age_ns":500000000},
                    "primary":{"container_id":"a"*64,"network_id":"b"*64,"address":"10.0.0.2"}},
           "server":{"host":"127.0.0.1","port":8765}}
        d.update(changes);return d
    def lifecycle(self,**changes):
        d={"schema_version":1,
           "deployment":{"id":DEP,"issuer":"synthetic-core","audience":"synthetic-brain"},
           "database":{"host":"db.fixture.invalid","hostaddr":"10.0.0.2","dbname":"relaybrain","sslrootcert_file":str(self.ca)},
           "login":{"user":"relaybrain_lifecycle","password_file":str(self.native)},
           "public_key_files":{"control":str(self.key)},"config_version":"v1",
           "admission":{"minimum_lifetime":60,"measured_renewal_seconds":15,"measured_apply_seconds":1,
                        "skew_bound_seconds":2,"safety_margin_seconds":1,"sample_duration_seconds":150},
           "snapshot_file":str(self.snapshot),"renewal_seconds":10}
        d.update(changes);return d
    def write(self,document,name="config.json"):
        path=self.root/name;path.write_text(json.dumps(document));return str(path)

class ApiConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.f=Fixture(self.tmp.name)
    def test_loads_paths_and_reads_secret_files(self):
        c=dc.load_api_config(self.f.write(self.f.api()))
        self.assertEqual(c.deployment.id,DEP);self.assertEqual(c.chain,CHAIN)
        self.assertEqual(c.native_password,"n@tive'pass\\word");self.assertEqual(c.channel_secret,"synthetic-channel")
        self.assertEqual(c.resources.required,21);self.assertEqual(c.resources.association,1);self.assertIsNone(c.postmaster_start)
        self.assertEqual(set(c.public_keys),{"caller"});self.assertEqual(c.categories,("relaybrain:note",))
        self.assertIn("sslmode='verify-full'",c.native_conninfo);self.assertIn("gssencmode='disable'",c.native_conninfo)
        self.assertIn("password='n@tive\\'pass\\\\word'",c.native_conninfo)
        self.assertIn("user='relaybrain_channel'",c.channel_conninfo)
        self.assertNotIn("pass",repr(c));self.assertNotIn("synthetic-channel",repr(c))
    def test_inline_secret_and_readiness_keys_refused(self):
        for change in ({"logins":{"native":{"user":"x","password":"inline"},"channel":{"user":"y","password_file":str(self.f.channel)}}},
                       {"channel_secret":"inline"},{"ready":True},{"control_db":"/tmp/x.sqlite"},
                       {"clock":{"helper":str(self.f.helper),"helper_sha256":"0"*64,"bounds":{},"primary":{},"token":"x"}}):
            with self.subTest(change=change):
                with self.assertRaises(dc.ConfigRefused):dc.load_api_config(self.f.write(self.f.api(**change)))
    def test_secret_file_policy_owner_mode_symlink(self):
        with self.assertRaises(dc.ConfigRefused):
            dc.load_api_config(self.f.write(self.f.api(channel_secret_file=str(self.f.root/"absent"))))
        for mode in (0o644,0o640,0o604,0o660):
            os.chmod(self.f.native,mode)
            with self.subTest(mode=oct(mode)),self.assertRaises(dc.ConfigRefused) as refused:dc.load_api_config(self.f.write(self.f.api()))
            self.assertIn("permissions",str(refused.exception))
        os.chmod(self.f.native,0o400);dc.load_api_config(self.f.write(self.f.api()))
        os.chmod(self.f.native,0o600)
        link=self.f.root/"link.pw";os.symlink(self.f.native,link)
        with self.assertRaises(dc.ConfigRefused) as refused:dc.read_password_file(str(link),"link")
        self.assertIn("unreadable",str(refused.exception))
        with patch.object(dc.os,"geteuid",return_value=os.geteuid()+1):
            with self.assertRaises(dc.ConfigRefused) as refused:dc.read_password_file(str(self.f.native),"foreign")
        self.assertIn("owner",str(refused.exception))
        with self.assertRaises(dc.ConfigRefused):dc.read_password_file(str(self.f.root/".."/self.f.root.name/"native.pw"),"traversal")
    def test_public_key_policy(self):
        os.chmod(self.f.key,0o644);dc.load_api_config(self.f.write(self.f.api()))  # public: readable is fine
        os.chmod(self.f.key,0o666)
        with self.assertRaises(dc.ConfigRefused):dc.load_api_config(self.f.write(self.f.api()))  # writable by others is not
        os.chmod(self.f.key,0o644)
        link=self.f.root/"key-link.pem";os.symlink(self.f.key,link)
        with self.assertRaises(dc.ConfigRefused):dc.load_api_config(self.f.write(self.f.api(public_key_files={"caller":str(link)})))
        with self.assertRaises(dc.ConfigRefused):
            dc.load_api_config(self.f.write(self.f.api(public_key_files={"caller":str(self.f.ca)})))
        with patch.object(dc.os,"geteuid",return_value=os.geteuid()+1):
            with self.assertRaises(dc.ConfigRefused):dc.load_api_config(self.f.write(self.f.api()))
    def test_bad_topology_and_bounds_refused(self):
        for change in ({"resources":{"replicas":0}},{"resources":{"replicas":2,"database_budget":31}},
                       {"resources":{"replicas":3}},{"resources":{"association":1}},
                       {"resources":{"content":8}},{"database":{**self.f.api()["database"],"port":5433}},
                       {"clock":{**self.f.api()["clock"],"bounds":{**self.f.api()["clock"]["bounds"],"margin_ns":0}}},
                       {"clock":{**self.f.api()["clock"],"primary":{"container_id":"a"*64,"network_id":"b"*64,"address":"10.0.0.3"}}},
                       {"startup_timeout":31},{"ready_wait":0},{"unknown":1},{"schema_version":2},
                       {"logins":{"native":{"user":"same","password_file":str(self.f.native)},"channel":{"user":"same","password_file":str(self.f.channel)}}},
                       {"categories":[]},{"cas":"relative/path"}):
            with self.subTest(change=change):
                with self.assertRaises(dc.ConfigRefused):dc.load_api_config(self.f.write(self.f.api(**change)))
        c=dc.load_api_config(self.f.write(self.f.api(resources={"replicas":2,"database_budget":32})))
        self.assertEqual(c.resources.required,32)  # 2*(8+2+1)+1+1+8: association counted, reserve intact
    def test_governor_login_and_s3_https_enforcement(self):
        ak=self.f.secret("s3_ak","AKIATEST");sk=self.f.secret("s3_sk","S3SECRET")
        gov=self.f.secret("gov.pw","gov-pass")
        s3_bad={"endpoint":"http://s3.example.test","bucket":"rb-cas","region":"us-east-1","access_id_file":str(ak),"secret_access_file":str(sk)}
        with self.assertRaisesRegex(dc.ConfigRefused,"https"):
            dc.load_api_config(self.f.write(self.f.api(s3=s3_bad)))
        s3_loop={**s3_bad,"endpoint":"http://127.0.0.1:9000"}
        c_loop=dc.load_api_config(self.f.write(self.f.api(s3=s3_loop)))
        self.assertEqual(c_loop.s3.endpoint,"http://127.0.0.1:9000")
        with self.assertRaisesRegex(dc.ConfigRefused,"governor"):
            dc.load_api_config(self.f.write(self.f.api(governor={"target":"kf"})))
        logins_dup={**self.f.api()["logins"],"governor":{"user":"relaybrain_native","password_file":str(gov)}}
        with self.assertRaisesRegex(dc.ConfigRefused,"distinct governor"):
            dc.load_api_config(self.f.write(self.f.api(logins=logins_dup,governor={"target":"kf"})))
        logins_ok={**self.f.api()["logins"],"governor":{"user":"relaybrain_governor","password_file":str(gov)}}
        c_gov=dc.load_api_config(self.f.write(self.f.api(logins=logins_ok,governor={"target":"kf"})))
        self.assertEqual(c_gov.governor_user,"relaybrain_governor")
        self.assertIn("user='relaybrain_governor'",c_gov.governor_conninfo)

    def test_duplicate_key_and_size_refused(self):
        path=self.f.root/"dup.json";path.write_text('{"schema_version":1,"schema_version":1}')
        with self.assertRaises(dc.ConfigRefused):dc.load_api_config(str(path))
        with self.assertRaises(dc.ConfigRefused):dc.load_api_config(str(self.f.root/"missing.json"))
        big=self.f.secret("big.pw","x"*5000)
        with self.assertRaises(dc.ConfigRefused):dc.read_password_file(str(big),"big")
        empty=self.f.root/"empty.pw";empty.write_text("\n");empty.chmod(0o600)
        with self.assertRaises(dc.ConfigRefused):dc.read_password_file(str(empty),"empty")
    def test_snapshot_read_policy_returns_empty_on_refusal(self):
        self.assertEqual(dc.read_snapshot_file(str(self.f.snapshot)),b"x\n")
        os.chmod(self.f.snapshot,0o640);self.assertEqual(dc.read_snapshot_file(str(self.f.snapshot)),b"")
        os.chmod(self.f.snapshot,0o600)
        link=self.f.root/"snapshot-link.jwt";os.symlink(self.f.snapshot,link)
        self.assertEqual(dc.read_snapshot_file(str(link)),b"")
        self.assertEqual(dc.read_snapshot_file(str(self.f.root/"absent.jwt")),b"")
        with patch.object(dc.os,"geteuid",return_value=os.geteuid()+1):self.assertEqual(dc.read_snapshot_file(str(self.f.snapshot)),b"")

class LifecycleConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.f=Fixture(self.tmp.name)
    def test_loads_admission_and_cadence(self):
        c=dc.load_lifecycle_config(self.f.write(self.f.lifecycle()))
        self.assertEqual(c.admission.minimum_lifetime,60);self.assertEqual(c.renewal_seconds,10)
        self.assertEqual(c.config_version,"v1");self.assertIn("application_name='relaybrain-pg-lifecycle'",c.conninfo)
        self.assertNotIn("pass",repr(c))
    def test_cadence_bound_to_admission(self):
        base=self.f.lifecycle()
        # renewal must not exceed the measured renewal; with that bound the headroom rule
        # (renewal+apply+skew+margin < minimum_lifetime) follows from Admission.validate,
        # which the loader enforces first, so the loader's headroom refusal is a second belt.
        for change in ({"renewal_seconds":16},{"renewal_seconds":15,"admission":{**base["admission"],"measured_renewal_seconds":14}}):
            with self.subTest(change=change):
                with self.assertRaises(dc.ConfigRefused) as refused:dc.load_lifecycle_config(self.f.write(self.f.lifecycle(**change)))
                self.assertIn("renewal_seconds",str(refused.exception))
        with self.assertRaises(dc.ConfigRefused) as refused:
            dc.load_lifecycle_config(self.f.write(self.f.lifecycle(renewal_seconds=15,admission={**base["admission"],"minimum_lifetime":19})))
        self.assertIn("admission",str(refused.exception))  # Admission itself refuses first
        ok=dc.load_lifecycle_config(self.f.write(self.f.lifecycle(renewal_seconds=15,admission={**base["admission"],"minimum_lifetime":20})))
        self.assertEqual(ok.renewal_seconds,15)  # boundary: 15+1+2+1 = 19 < 20
    def test_refusals(self):
        base=self.f.lifecycle()
        for change in ({"admission":{**base["admission"],"measured_renewal_seconds":58}},
                       {"admission":{**base["admission"],"sample_duration_seconds":100}},
                       {"renewal_seconds":0},{"renewal_seconds":3601},{"config_version":"bad version!"},
                       {"login":{"user":"relaybrain_lifecycle","password":"inline"}},{"snapshot_file":"snapshot.jwt"},
                       {"deployment":{"id":DEP[:-1]+"A","issuer":"a","audience":"b"}}):
            with self.subTest(change=change):
                with self.assertRaises(dc.ConfigRefused):dc.load_lifecycle_config(self.f.write(self.f.lifecycle(**change)))

if __name__=="__main__":unittest.main()
