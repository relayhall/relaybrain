"""Offline proposed fixture schema only. No I/O, secret resolution or provider SDK."""
import hashlib,json,re,urllib.parse
class Invalid(ValueError):pass
IDENTITY=('provider_id','adapter_version','endpoint_identity','model_id','model_revision','dimensions','metric','tokenizer','tokenizer_version','normalization','input_template_version')
KINDS=('embedding','asr','ocr','vision')
FIELDS=set(IDENTITY)|{'schema_version','secret_ref','max_input_tokens','batch_size','concurrency','timeout_ms','retry_budget','egress_policy','activation'}
def validate_kind(kind):
 if type(kind)is not str or kind not in KINDS:raise Invalid('invalid provider kind')
 return kind
def integer(v,lo,hi):
 if type(v)is not int or not lo<=v<=hi:raise Invalid('invalid integer')
def text(v,limit=128):
 if type(v)is not str or not 1<=len(v)<=limit or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]*',v):raise Invalid('invalid identifier')
def validate(c):
 if type(c)is not dict or set(c)!=FIELDS:raise Invalid('missing or unknown field')
 integer(c['schema_version'],1,1)
 for k in ('provider_id','adapter_version','model_id','model_revision','tokenizer','tokenizer_version','input_template_version'):text(c[k])
 endpoint=c['endpoint_identity'];text(endpoint,512)
 u=urllib.parse.urlsplit(endpoint)
 if u.scheme!='https' or not u.hostname or u.username is not None or u.password is not None or u.query or u.fragment:raise Invalid('invalid endpoint identity')
 try:port=u.port
 except ValueError:raise Invalid('invalid endpoint port') from None
 if port is not None and not 1<=port<=65535:raise Invalid('invalid endpoint port')
 # Require canonical spelling rather than silently merging distinct destinations.
 canonical=urllib.parse.urlunsplit(('https',u.hostname+(':'+str(port) if port not in (None,443) else ''),u.path or '/', '', ''))
 if endpoint!=canonical:raise Invalid('noncanonical endpoint')
 text(c['secret_ref'],256)
 if not re.fullmatch(r'secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}',c['secret_ref']):raise Invalid('secret reference required')
 for k,lo,hi in [('dimensions',1,65536),('max_input_tokens',1,1048576),('batch_size',1,1024),('concurrency',1,64),('timeout_ms',1,300000),('retry_budget',0,8)]:integer(c[k],lo,hi)
 for k,allowed in [('metric',('cosine','dot','euclidean')),('normalization',('none','l2')),('egress_policy',('disabled','explicit-approved')),('activation',('disabled','fixture'))]:
  if type(c[k])is not str or c[k] not in allowed:raise Invalid('invalid enum')
 return dict(c)
def fingerprint(c):
 c=validate(c)
 canonical=json.dumps({'fingerprint_schema':1,**{k:c[k] for k in IDENTITY}},sort_keys=True,separators=(',',':'),ensure_ascii=True)
 return hashlib.sha256(canonical.encode('ascii')).hexdigest()
