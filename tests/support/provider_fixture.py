"""Synthetic byte-tokenizer/vector generator; never a runtime provider."""
import hashlib,math
from relaybrain.foundation.provider_config import validate,fingerprint,Invalid

def fixture_vector(c,input_bytes):
 c=validate(c)
 if c['activation']!='fixture' or c['provider_id']!='deterministic-fixture' or c['egress_policy']!='disabled':raise Invalid('fixture-only')
 if type(input_bytes)is not bytes or len(input_bytes)>1048576:raise Invalid('invalid fixture input')
 # Synthetic tokenizer: exactly one token per input byte; reject, never truncate.
 if len(input_bytes)>c['max_input_tokens']:raise Invalid('fixture token budget exceeded')
 seed=hashlib.sha256((fingerprint(c)+hashlib.sha256(input_bytes).hexdigest()).encode()).digest()
 vector=tuple(seed[i%len(seed)]/255 for i in range(c['dimensions']))
 if c['normalization']=='l2':
  norm=math.sqrt(sum(x*x for x in vector))
  if norm==0:raise Invalid('zero norm')
  vector=tuple(x/norm for x in vector)
 return vector

