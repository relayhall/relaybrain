import copy,math,socket,unittest,unittest.mock
from relaybrain.foundation.provider_config import validate,fingerprint,Invalid,IDENTITY
from relaybrain.foundation.vector_codec import vector_bytes,vector_checksum
from support.provider_fixture import fixture_vector
BASE=dict(schema_version=1,provider_id='deterministic-fixture',adapter_version='1',endpoint_identity='https://fixture.invalid/',secret_ref='secret-ref:fixture/key-a',model_id='fixture-model',model_revision='rev1',dimensions=8,metric='cosine',tokenizer='fixture',tokenizer_version='1',normalization='none',input_template_version='1',max_input_tokens=1024,batch_size=8,concurrency=2,timeout_ms=1000,retry_budget=1,egress_policy='disabled',activation='fixture')
class ProviderTests(unittest.TestCase):
 def test_secret_rotation_and_operations_preserve_identity(self):
  for key,value in [('secret_ref','secret-ref:fixture/key-b'),('batch_size',16),('concurrency',4),('timeout_ms',2000),('retry_budget',2),('max_input_tokens',2048),('activation','disabled'),('egress_policy','explicit-approved')]:
   c={**BASE,key:value};self.assertEqual(fingerprint(c),fingerprint(BASE),key)
 def test_every_embedding_identity_field_changes_fingerprint(self):
  values=dict(provider_id='other-fixture',adapter_version='2',endpoint_identity='https://other.invalid/',model_id='other-model',model_revision='rev2',dimensions=9,metric='dot',tokenizer='other',tokenizer_version='2',normalization='l2',input_template_version='2')
  self.assertEqual(set(values),set(IDENTITY))
  for key,value in values.items():self.assertNotEqual(fingerprint({**BASE,key:value}),fingerprint(BASE),key)
 def test_deterministic_bytes_and_key_order(self):
  self.assertEqual(fingerprint(dict(reversed(list(BASE.items())))),fingerprint(BASE))
  self.assertEqual(fixture_vector(BASE,b'synthetic'),fixture_vector(BASE,b'synthetic'))
  self.assertNotEqual(fixture_vector(BASE,b'synthetic'),fixture_vector(BASE,b'changed'))
 def test_invalid(self):
  cases=[{**BASE,'unknown':'x'},{k:v for k,v in BASE.items() if k!='model_revision'},{**BASE,'secret_ref':'inline-password'},{**BASE,'api_key':'hidden'}]
  for key in ['schema_version','dimensions','max_input_tokens','batch_size','concurrency','timeout_ms','retry_budget']:
   for v in [True,False,None,'8',float('nan'),float('inf'),-1,10**30]:cases.append({**BASE,key:v})
  for endpoint in ['https://u:p@fixture.invalid/','https://fixture.invalid/?key=secret','https://fixture.invalid/#secret','http://fixture.invalid/','https://FIXTURE.invalid/','https://fixture.invalid:99999/','https://fixture.invalid/%40secret']:
   cases.append({**BASE,'endpoint_identity':endpoint})
  for key in ['provider_id','model_id','model_revision','secret_ref']:
   for v in ['',None,{},'x'*1025,'bad value','x\nsecret']:cases.append({**BASE,key:v})
  for c in cases:
   with self.subTest(config_field_changes=[k for k in c if c[k]!=BASE.get(k)]),self.assertRaises(Invalid):validate(c)
 def test_byte_token_budget_is_reject_only(self):
  small={**BASE,'max_input_tokens':2}
  self.assertEqual(fingerprint(small),fingerprint(BASE))
  with self.assertRaises(Invalid):fixture_vector(small,b'abc')
  self.assertEqual(fixture_vector(small,b'ab'),fixture_vector(BASE,b'ab'))
 def test_vector_shape_finite_and_normalization(self):
  for dimensions in [1,8,33]:
   v=fixture_vector({**BASE,'dimensions':dimensions,'normalization':'l2'},b'synthetic')
   self.assertEqual(len(v),dimensions)
   self.assertTrue(all(math.isfinite(x) for x in v))
   self.assertAlmostEqual(math.sqrt(sum(x*x for x in v)),1.0,places=12)
 def test_canonical_vector_bytes(self):
  self.assertEqual(vector_bytes((1.0,-2.0)),bytes.fromhex('52425631000000023f800000c0000000'))
  self.assertEqual(vector_checksum((1.0,-2.0)),__import__('hashlib').sha256(vector_bytes((1.0,-2.0))).hexdigest())
  for v in [(float('nan'),),(float('inf'),),(True,),(1e100,),()]:
   with self.assertRaises(Invalid):vector_bytes(v)
 def test_exact_bounds_and_enums(self):
  for key,lo,hi in [('dimensions',1,65536),('max_input_tokens',1,1048576),('batch_size',1,1024),('concurrency',1,64),('timeout_ms',1,300000),('retry_budget',0,8)]:
   for v in [lo,hi]:validate({**BASE,key:v})
   for v in [lo-1,hi+1]:
    with self.assertRaises(Invalid):validate({**BASE,key:v})
  for key in ['metric','normalization','activation','egress_policy']:
   for v in ['unknown',None,1]:
    with self.assertRaises(Invalid):validate({**BASE,key:v})
  for key in ['adapter_version','tokenizer','tokenizer_version','input_template_version','endpoint_identity']:
   for v in [None,1,{},'']:
    with self.assertRaises(Invalid):validate({**BASE,key:v})
 def test_generated_vector_artifact_composition(self):
  for dimensions in [8,65536]:
   c={**BASE,'dimensions':dimensions}
   a=vector_checksum(fixture_vector(c,b'synthetic-a'))
   self.assertEqual(a,vector_checksum(fixture_vector(c,b'synthetic-a')))
   self.assertNotEqual(a,vector_checksum(fixture_vector(c,b'synthetic-b')))
   self.assertEqual(len(vector_bytes(fixture_vector(c,b'synthetic-a'))),8+4*dimensions)
 def test_signed_zero_encoding(self):
  self.assertNotEqual(vector_bytes((-0.0,)),vector_bytes((0.0,)))
  self.assertNotEqual(vector_checksum((-0.0,)),vector_checksum((0.0,)))
 def test_zero_network(self):
  with unittest.mock.patch.object(socket,'socket',side_effect=AssertionError('network forbidden')),unittest.mock.patch.object(socket,'getaddrinfo',side_effect=AssertionError('DNS forbidden')):
   validate(BASE);fingerprint(BASE);fixture_vector(BASE,b'synthetic')
 def test_fixture_never_activates_real_provider(self):
  for c in [{**BASE,'provider_id':'real-provider'},{**BASE,'activation':'disabled'},{**BASE,'egress_policy':'explicit-approved'}]:
   with self.assertRaises(Invalid):fixture_vector(c,b'synthetic')
class ImportIsolationTests(unittest.TestCase):
 def test_imports_are_inert(self):
  import subprocess,sys,os
  code="""import socket,subprocess,sys
from unittest.mock import patch
with patch.object(socket,'socket',side_effect=RuntimeError('network')),patch.object(socket,'getaddrinfo',side_effect=RuntimeError('DNS')),patch.object(subprocess,'Popen',side_effect=RuntimeError('process')):
 import relaybrain.foundation.provider_config
 import relaybrain.foundation.vector_codec
 allowed={'relaybrain','relaybrain.foundation','relaybrain.foundation.provider_config','relaybrain.foundation.vector_codec'}
 actual={name for name in sys.modules if name=='relaybrain' or name.startswith('relaybrain.')}
 if actual != allowed:raise RuntimeError('unexpected RelayBrain imports: '+repr(sorted(actual ^ allowed)))
"""
  result=subprocess.run([sys.executable,'-c',code],stdin=subprocess.DEVNULL, timeout=300, capture_output=True,text=True,env=os.environ.copy())
  self.assertEqual(result.returncode,0,result.stdout+result.stderr)
if __name__=='__main__':unittest.main()
