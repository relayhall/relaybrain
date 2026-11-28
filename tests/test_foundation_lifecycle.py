"""Source-level tests; actual SQL/driver/lease tests have a separate review gate."""
import base64
from contextlib import contextmanager
import hashlib
import json
import threading
import time
import unittest
from unittest.mock import patch
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from relaybrain.lifecycle import verify_snapshot, strict_json
from relaybrain.foundation.postgres import lifecycle as pg
from relaybrain.foundation.postgres.migrations import registered_migration

class LifecycleSourceTests(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        now=int(time.time())
        self.data={"schema_version":1,"iss":"synthetic-core","aud":"synthetic-brain","iat":now,"exp":now+60,
          "generation":1,"complete":True,"source_config_version":"v1","actor_ref":"synthetic",
          "accounts":[{"id":"A","assertion_sub":"pair-A","label":"A","active":True}],
          "groups":[],"projects":[],"personal_consents":[]}
        self.admission=pg.Admission(60,15,1,2,1,150)
    def token(self, data=None, key=None):
        return jwt.encode(data or self.data,key or self.key,algorithm="EdDSA",
                          headers={"kid":"control","typ":"rb-lifecycle-snapshot+jwt"}).encode()
    def verify(self, raw):
        return verify_snapshot(raw,{"control":self.key.public_key()},"synthetic-core","synthetic-brain","v1")
    def consumer(self):
        c=pg.SerialLifecycleConsumer(object(),str(uuid.uuid4()),{"control":self.key.public_key()},
          "synthetic-core","synthetic-brain","v1",self.admission)
        c._active=True # Dispatch-only proof: DB lease admission deliberately excluded.
        return c
    def test_shared_verifier_and_trimmed_digest(self):
        raw=self.token()
        result,digest=self.verify(b" \n"+raw+b"\t")
        self.assertEqual(result,self.data)
        self.assertEqual(digest,hashlib.sha256(raw).hexdigest())
    def test_signature_issuer_audience_and_types(self):
        with self.assertRaises(Exception):self.verify(self.token(key=Ed25519PrivateKey.generate()))
        for field,value in (("iss","other"),("aud","other"),("generation",True),("iat",True),
                            ("exp",True),("schema_version",True),("complete",False)):
            d=dict(self.data);d[field]=value
            with self.subTest(field=field),self.assertRaises(Exception):self.verify(self.token(d))
    def test_duplicate_json_and_encoded_cap(self):
        with self.assertRaises(ValueError):strict_json(b'{"a":1,"a":2}')
        with self.assertRaises(ValueError):self.verify(b" "* (12*1024*1024+1))
        h=base64.urlsafe_b64encode(b'{"alg":"EdDSA","alg":"none"}').rstrip(b"=")
        with self.assertRaises(Exception):self.verify(h+b".e30.x")
    def test_config_exact_ascii_and_no_alias(self):
        for value in (True,1,"", "v1 "," v1","é","a"*129,"v1\n"):
            with self.subTest(value=value),self.assertRaises(pg.SnapshotRefused):pg.config_revision(value)
        self.assertEqual(pg.config_revision("A-1._:x"),"A-1._:x")
        d=dict(self.data);d["source_config_version"]="V1"
        with self.assertRaises(pg.SnapshotRefused):pg.admit(d,"v1",self.admission)
    def test_timing_admission_requires_measured_positive_headroom(self):
        self.admission.validate()
        for args in ((60,59,0,0,1,150),(60,15,1,2,0,150),(60,15,1,2,1,120),
                     (True,15,1,2,1,150),(60,15,float("nan"),2,1,150),(60,15,1,-1,1,150)):
            with self.subTest(args=args),self.assertRaises(pg.SnapshotRefused):pg.Admission(*args).validate()
        d=dict(self.data);d["exp"]=d["iat"]+59
        with self.assertRaises(pg.SnapshotRefused):pg.admit(d,"v1",self.admission)
    def test_migration_one_unchanged_and_two_registered(self):
        self.assertEqual(registered_migration(1).sha256,"580634960107effee71bee155f2ef3ef68a752360de0cf3a49966f1205d4d70a")
        m=registered_migration(2);self.assertEqual(hashlib.sha256(m.sql).hexdigest(),m.sha256)
    def test_dispatch_invalid_input_durably_denies_before_next(self):
        consumer=self.consumer();events=[]
        @contextmanager
        def tx(_):yield object()
        def apply(*args):events.append("apply");return {"ok":True}
        with patch.object(pg,"_transaction",tx),patch.object(pg,"_reconcile",side_effect=apply),patch.object(pg,"_deny",side_effect=lambda *a:events.append("deny")):
            self.assertEqual(consumer.receive(b"invalid"),{"denied":True})
            self.assertEqual(consumer.receive(self.token()),{"ok":True})
        self.assertEqual(events,["deny","apply"])
    def test_failed_durable_deny_stops_further_intake(self):
        consumer=self.consumer()
        with patch.object(pg,"_deny",side_effect=RuntimeError("unavailable")):
            with self.assertRaises(pg.AuthorityUnavailable):consumer.receive(b"invalid")
        with self.assertRaises(pg.AuthorityUnavailable):consumer.receive(self.token())
    def test_serial_dispatch_keeps_one_validation_active(self):
        consumer=self.consumer();entered=threading.Event();release=threading.Event();events=[]
        @contextmanager
        def tx(_):yield object()
        def verify(raw,*args):
            events.append(raw)
            if raw==b"first":entered.set();release.wait(2)
            return self.data,"digest"
        results=[]
        def run(raw):results.append(consumer.receive(raw))
        with patch.object(pg,"verify_snapshot",side_effect=verify),patch.object(pg,"_transaction",tx),patch.object(pg,"_reconcile",return_value={"ok":True}):
            first=threading.Thread(target=run,args=(b"first",));first.start();self.assertTrue(entered.wait(2))
            second=threading.Thread(target=run,args=(b"second",));second.start()
            # First validator is held; second must remain queued, no simultaneous validation.
            with consumer._condition:
                self.assertEqual(events,[b"first"])
            release.set();first.join(3);second.join(3)
            self.assertFalse(first.is_alive() or second.is_alive())
        self.assertEqual(events,[b"first",b"second"]);self.assertEqual(len(results),2)
    def test_reconcile_stale_equivocated_or_expired_has_no_mutation(self):
        from datetime import datetime,timezone,timedelta
        now=datetime.now(timezone.utc)
        old={"issuer":"synthetic-core","audience":"synthetic-brain","authority_generation":2,
             "mapping_epoch":3,"acl_epoch":4,"denied":False,"snapshot_digest":"same",
             "last_iat":datetime.fromtimestamp(self.data["iat"],timezone.utc),
             "source_config_version":"v1","initialized":True}
        for mode in ("stale","equivocated","expired"):
            payload=dict(self.data);payload["generation"]=1 if mode=="stale" else 2
            class Cursor:
                def __init__(self):self.commands=[]
                def execute(self,*a):self.commands.append(a)
            cursor=Cursor()
            observed_now=now+timedelta(seconds=70) if mode=="expired" else now
            with self.subTest(mode=mode),patch.object(pg,"_one",side_effect=[old,{"now":observed_now}]):
                with self.assertRaises(pg.SnapshotRefused):
                    pg._reconcile(cursor,"deployment","synthetic-core","synthetic-brain","v1",
                                  self.admission,payload,"different")
            self.assertEqual(cursor.commands,[])

    def test_queue_bound_refuses_before_validation(self):
        consumer=self.consumer();consumer._next=100
        with patch.object(pg,"verify_snapshot") as verify:
            with self.assertRaises(pg.AuthorityUnavailable):consumer.receive(self.token())
            verify.assert_not_called()

if __name__=="__main__":unittest.main()
