"""Canonical RBV1 finite binary32 artifacts; no provider or storage access."""
import hashlib,math,struct
from .provider_config import Invalid

def vector_bytes(vector):
 if type(vector) not in (tuple,list) or not 1<=len(vector)<=65536:raise Invalid('invalid vector')
 if any(type(x) not in (float,int) or not math.isfinite(x) for x in vector):raise Invalid('nonfinite vector')
 try:raw=struct.pack('>'+'f'*len(vector),*vector)
 except (OverflowError,struct.error):raise Invalid('invalid float32') from None
 if any(not math.isfinite(x) for x in struct.unpack('>'+'f'*len(vector),raw)):raise Invalid('nonfinite float32')
 return b'RBV1'+struct.pack('>I',len(vector))+raw
def vector_checksum(vector):return hashlib.sha256(vector_bytes(vector)).hexdigest()
