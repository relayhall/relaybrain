import unittest
from unittest.mock import patch
from relaybrain.foundation.postgres import clock_collector as c
class Socket:
 def __init__(self,chunks,clock,step=0):self.chunks=list(chunks);self.clock=clock;self.step=step;self.closed=False;self.sent=b""
 def settimeout(self,t):assert t>0
 def connect(self,p):assert p=="/var/run/docker.sock"
 def send(self,b):self.sent+=b;return len(b)
 def recv(self,n):
  self.clock[0]+=self.step
  if not self.chunks:return b""
  b=self.chunks.pop(0);self.chunks.insert(0,b[n:]) if len(b)>n else None
  return b[:n]
 def close(self):self.closed=True
class Tests(unittest.TestCase):
 def invoke(self,chunks,step=0):
  clock=[0];sock=Socket(chunks,clock,step)
  with patch('socket.socket',return_value=sock),patch.object(c.time,'monotonic',side_effect=lambda:clock[0]):
   try:return c.inspect_local('a'*64,.25)
   finally:
    self.assertTrue(sock.closed)
    self.assertEqual(sock.sent,("GET /containers/"+'a'*64+"/json HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n").encode())
 def test_fixed_request_and_json(self):
  self.assertEqual(self.invoke([b'HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}']),b'{}')
 def test_trickle_headers_and_body_deadline(self):
  for chunks in [[b'HTTP/',b'1.0 ',b'200 ',b'OK\r\n\r\n'],[b'HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\n',b'a',b'b',b'c',b'd']]:
   with self.assertRaises(c.ClockUnavailable):self.invoke(chunks,.08)
 def test_bad_framing_and_bounds(self):
  for payload in [b'HTTP/1.0 302 Found\r\n\r\n',b'HTTP/1.0 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n',b'HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n',b'HTTP/1.0 200 OK\r\nContent-Length: 65537\r\n\r\n',b'x'*8193,b'HTTP/1.0 200 OK\r\n\r\n'+b'x'*65537]:
   with self.assertRaises(c.ClockUnavailable):self.invoke([payload])

 def test_bare_and_control_header_refused(self):
  for line in [b'X: a\nb',b'X: a\rb',b' X: folded',b'X: a\x00b',b'X: a\tb']:
   with self.assertRaises(c.ClockUnavailable):self.invoke([b'HTTP/1.0 200 OK\r\n'+line+b'\r\nContent-Length: 2\r\n\r\n{}'])
  with self.assertRaises(c.ClockUnavailable):self.invoke([b'HTTP/1.0 200 O\nK\r\nContent-Length: 2\r\n\r\n{}'])
