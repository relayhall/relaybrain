import json,sys,time,unittest
from unittest.mock import patch
from relaybrain.foundation.postgres import clock_collector as c
from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor,Observation
from relaybrain.foundation.postgres.access_release import ClockBounds

def sample(m=1000,**changes):
 return dict(version=1,modes=0,state=0,status=8193,maxerror_us=87000,esterror_us=0,
  precision_us=1,tolerance_scaled_ppm=32768000,m0=m,m1=m+10,boot_ns=m+100,
  real_ns=m+100000,**changes)

class ClockCollectorTests(unittest.TestCase):
 def test_maximum_error_units_ceil_and_warmup(self):
  a=sample();o=c.observation(a,"boot",None)
  self.assertEqual(o.error_ns,87001010);self.assertEqual(o.drift_ppm,500)
  self.assertFalse(o.synchronized)
  b=sample(2000);self.assertTrue(c.observation(b,"boot",a).synchronized)
  b["tolerance_scaled_ppm"]+=1
  self.assertEqual(c.observation(b,"boot",a).drift_ppm,501)
 def test_invalid_states_modes_duplicates_and_overflow(self):
  for key,value in (("modes",1),("state",5),("status",0x40),("status",0x1000),
                    ("status",0x10),("maxerror_us",-1),("m1",2**64),("version",True)):
   d=sample();d[key]=value
   with self.assertRaises(c.ClockUnavailable):c.parse(json.dumps(d).encode(),0,100000)
  raw=json.dumps(sample()).replace('"version": 1','"version": 1, "version": 1')
  with self.assertRaises(c.ClockUnavailable):c.parse(raw.encode(),0,100000)
 def test_stale_and_future_brackets(self):
  with self.assertRaises(c.ClockUnavailable):c.parse(json.dumps(sample()).encode(),2000,3000)
  with self.assertRaises(c.ClockUnavailable):c.parse(json.dumps(sample()).encode(),0,c.TTL_NS+1000)
 def test_suspend_step_and_collection_gap(self):
  a=sample()
  for key,amount in (("boot_ns",100000),("real_ns",10000000)):
   b=sample(2000);b[key]+=amount
   with self.assertRaises(c.ClockUnavailable):c.observation(b,"boot",a)
  with self.assertRaises(c.ClockUnavailable):c.observation(sample(c.TTL_NS+1000),"boot",a)
 def test_streaming_output_cap_and_timeout(self):
  with self.assertRaises(c.ClockUnavailable):
   c.bounded([sys.executable,"-c","import sys;sys.stdout.write('x'*100000);sys.stdout.flush()"],time.monotonic()+1,limit=100)
  start=time.monotonic()
  with self.assertRaises(c.ClockUnavailable):
   c.bounded([sys.executable,"-c","import time;time.sleep(5)"],time.monotonic()+.05)
  self.assertLess(time.monotonic()-start,1)
 def test_refresh_failure_clears_previously_ready_evidence(self):
  now=1000;bounds=ClockBounds(100000000,100000000,500,1,100000000)
  monitor=DisciplineMonitor(bounds,"host","primary",clock=lambda:now)
  monitor.update(Observation("host",0,10000,0,0,True),Observation("primary",0,10000,0,0,True))
  self.assertTrue(monitor())
  class Failed:
   reset_called=False
   def collect(self):raise c.ClockUnavailable()
   def reset(self):self.reset_called=True
  collector=Failed()
  self.assertFalse(c.refresh(monitor,collector,lambda h:None))
  self.assertFalse(monitor());self.assertTrue(collector.reset_called)
 def test_missing_primary_never_makes_ready(self):
  now=1000;bounds=ClockBounds(100000000,100000000,500,1,100000000)
  monitor=DisciplineMonitor(bounds,"host","primary",clock=lambda:now)
  class Host:
   def collect(self):return Observation("host",0,10000,0,0,True)
   def reset(self):pass
  self.assertFalse(c.refresh(monitor,Host(),lambda h:None));self.assertFalse(monitor())
 def test_primary_sql_bracket_and_distinct_stable_namespace(self):
  now=time.monotonic_ns()
  obs=Observation("boot|time:[1]",now,now+c.TTL_NS,0,0,True)
  def doc(start):
   return json.dumps({"Id":"a"*64,"State":{"Running":True,"Pid":123,"StartedAt":start},
    "NetworkSettings":{"Networks":{"fixture":{"NetworkID":"b"*64,"IPAddress":"10.0.0.2"}}}}).encode()
  def text(path):
   if str(path).endswith("/stat"):return "123 (postgres) "+" ".join(["S"]+["0"]*18+["500"])
   return "boot"
  def links(path):return "time:[2]" if path=="/proc/123/ns/time" else "time:[1]"
  events=[]
  def inspect(*a,**kw):events.append("inspect");return doc("one")
  def sql(connection):
   events.append("sql");return c.PrimarySqlReceipt(time.monotonic_ns(),"10.0.0.2",5432,"stamp")
  with patch.object(c.Path,"read_text",text),patch.object(c.os,"readlink",side_effect=links):
   with patch.object(c,"inspect_local",side_effect=inspect),patch.object(c,"primary_sql_receipt",side_effect=sql):
    value=c.local_primary("a"*64,"b"*64,"10.0.0.2","stamp",object(),obs)
    self.assertEqual(events,["inspect","sql","inspect"]);self.assertEqual(value.identity,"a"*64+":stamp")
   with patch.object(c,"inspect_local",side_effect=[doc("one"),doc("two")]),patch.object(c,"primary_sql_receipt",side_effect=sql):
    with self.assertRaises(c.ClockUnavailable):
     c.local_primary("a"*64,"b"*64,"10.0.0.2","stamp",object(),obs)
   for address,stamp in (("10.0.0.2","newstamp"),("10.0.0.3","stamp")):
    with patch.object(c,"inspect_local",return_value=doc("two")),patch.object(c,"primary_sql_receipt",
      return_value=c.PrimarySqlReceipt(now,address,5432,stamp)):
     with self.assertRaises(c.ClockUnavailable):
      c.local_primary("a"*64,"b"*64,"10.0.0.2","stamp",object(),obs)
   target_reads=[]
   def changed_link(path):
    if path=="/proc/123/ns/time":
     target_reads.append(path);return "time:[2]" if len(target_reads)==1 else "time:[3]"
    return "time:[1]"
   with patch.object(c,"inspect_local",return_value=doc("one")),patch.object(c,"primary_sql_receipt",side_effect=sql),patch.object(c.os,"readlink",side_effect=changed_link):
    with self.assertRaises(c.ClockUnavailable):
     c.local_primary("a"*64,"b"*64,"10.0.0.2","stamp",object(),obs)
    self.assertEqual(len(target_reads),2)
   wrong=Observation("boot|time:[99]",now,now+c.TTL_NS,0,0,True)
   with patch.object(c.time,"monotonic_ns",side_effect=AssertionError("age before domain check")):
    with self.assertRaises(c.ClockUnavailable):
     c.local_primary("a"*64,"b"*64,"10.0.0.2","stamp",object(),wrong)
 def test_primary_receipt_uses_host_address_without_inet_prefix(self):
  from enum import Enum
  from types import SimpleNamespace
  from contextlib import contextmanager
  class State(Enum):IDLE=0
  class Cursor:
   query=""
   def __enter__(self):return self
   def __exit__(self,*a):pass
   def execute(self,query):self.query=query
   def fetchone(self):
    # Actual PG fixture showed ::text adds /32. Match those two SQL semantics.
    address="10.0.0.2" if "host(inet_server_addr())" in self.query else "10.0.0.2/32"
    return (True,address,5432,"fixture-start")
  class Connection:
   closed=False;autocommit=False
   info=SimpleNamespace(transaction_status=State.IDLE)
   @contextmanager
   def transaction(self):yield
   def cursor(self):return Cursor()
  value=c.primary_sql_receipt(Connection())
  self.assertEqual(value.address,"10.0.0.2");self.assertEqual(value.postmaster,"fixture-start")
 def test_collector_and_helper_child_domains_are_pinned(self):
  with patch.object(c.os,"readlink",side_effect=["time:[1]","time:[2]"]):
   with self.assertRaises(c.ClockUnavailable):
    c.HostCollector("/fixture/probe","a"*64,"a"*36)
  with patch.object(c.os,"readlink",return_value="time:[1]"):
   collector=c.HostCollector("/fixture/probe","a"*64,"a"*36)
  collector.previous=sample();collector.invocation="a"*32
  with patch.object(c.os,"readlink",side_effect=["time:[1]","time:[2]"]),patch.object(c,"bounded",side_effect=AssertionError("must not execute")):
   with self.assertRaises(c.ClockUnavailable):collector.collect()
  self.assertIsNone(collector.previous);self.assertIsNone(collector.invocation)
 def test_service_active_restart_requires_two_new_samples(self):
  import tempfile,hashlib,os
  boot="a"*8+"-"+"b"*4+"-"+"c"*4+"-"+"d"*4+"-"+"e"*12
  with tempfile.NamedTemporaryFile() as helper:
   helper.write(b"fixture");helper.flush();os.chmod(helper.name,0o700)
   collector=c.HostCollector(helper.name,hashlib.sha256(b"fixture").hexdigest(),boot)
   # systemctl show of the three accepted units (D1 C3), in the form recorded on a systemd 255 host.
   def service(inv):return ("Id=systemd-timesyncd.service\nActiveState=active\nInvocationID="+inv*32+"\n\n"
     "Id=chrony.service\nActiveState=inactive\nInvocationID=\n\nId=chronyd.service\nActiveState=inactive\nInvocationID=\n").encode()
   def run(m,before,after):
    raw=json.dumps(sample(m)).encode()
    with patch.object(c.Path,"read_text",return_value=boot),patch.object(c.time,"monotonic_ns",side_effect=[m-100,m+100]):
     with patch.object(c,"bounded",side_effect=[service(before),raw,service(after)]):
      return collector.collect()
   self.assertFalse(run(1000,"a","a").synchronized)
   self.assertTrue(run(2000,"a","a").synchronized)
   self.assertFalse(run(3000,"b","b").synchronized)
   self.assertTrue(run(4000,"b","b").synchronized)
   with self.assertRaises(c.ClockUnavailable):run(5000,"b","c")
   self.assertIsNone(collector.previous);self.assertIsNone(collector.invocation)
   self.assertFalse(run(6000,"c","c").synchronized)
if __name__=="__main__":unittest.main()
