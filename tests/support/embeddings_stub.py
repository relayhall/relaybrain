"""A stub https embeddings server and the certificate authorities it needs (default store N3a tests only).

The tests create their own CA in a temporary directory with `cryptography` (already a runtime dependency): a trusted CA, a
server certificate for 127.0.0.1 and localhost signed by it, and a second CA the client never trusts. The server speaks the
published OpenAI embeddings wire form: POST <base>/embeddings with {"model", "input": [...], "encoding_format"} answers
{"object": "list", "data": [{"object": "embedding", "index": i, "embedding": [...]}], "model": ..., "usage": {...}}. No real
runtime answers here (no weights are used or downloaded in this slice): this shape is the documented one, and the adapter
reads only `data[].index` and `data[].embedding`. The vectors are derived from a hash of the exact input text, so a test can
tell which template produced a vector and recompute it outside the adapter (`stub_vector`).
"""
import datetime
import hashlib
import ipaddress
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def stub_vector(text: str, dimensions: int) -> list:
    """The deterministic vector the stub answers for one input text (non-zero components in (0, 1])."""
    out = []
    block = 0
    while len(out) < dimensions:
        digest = hashlib.sha256(('%d/%s' % (block, text)).encode('utf-8')).digest()
        out.extend((b + 1) / 256.0 for b in digest)
        block += 1
    return out[:dimensions]


def _name(common):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])


def _write(path: Path, data: bytes) -> str:
    path.write_bytes(data)
    return str(path)


class Authority:
    """One CA and one server certificate (127.0.0.1, ::1, localhost) it signed, as PEM files under `directory`."""

    def __init__(self, directory, label, ips=('127.0.0.1', '::1')):
        directory = Path(directory)
        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_cert = (x509.CertificateBuilder().subject_name(_name('stub-ca-' + label)).issuer_name(_name('stub-ca-' + label))
                   .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=2))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                   .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                                key_encipherment=False, data_encipherment=False, key_agreement=False,
                                                encipher_only=False, decipher_only=False), critical=True)
                   .sign(ca_key, hashes.SHA256()))
        key = ec.generate_private_key(ec.SECP256R1())
        san = x509.SubjectAlternativeName([x509.DNSName('localhost')] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips])
        cert = (x509.CertificateBuilder().subject_name(_name('stub-server-' + label)).issuer_name(ca_cert.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=2))
                .add_extension(san, critical=False).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(ca_key, hashes.SHA256()))
        pem = serialization.Encoding.PEM
        self.ca_file = _write(directory / (label + '-ca.pem'), ca_cert.public_bytes(pem))
        self.cert_file = _write(directory / (label + '-server.pem'), cert.public_bytes(pem))
        self.key_file = _write(directory / (label + '-server.key'), key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def get_request(self):
        request, address = super().get_request()
        self.owner.accepted += 1
        return request, address

    def process_request_thread(self, request, client_address):
        if self.context is not None:
            try:
                request = self.context.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError):
                self.owner.handshakes_failed += 1
                self.shutdown_request(request)
                return
        super().process_request_thread(request, client_address)

    def handle_error(self, request, client_address):   # a client that goes away mid-response is not a test failure
        pass


class StubEmbeddingServer:
    """Serves https on 127.0.0.1 (a free port); `behaviour` decides each request.

    behaviour(request) -> None for the default answer, or (status, headers, body_bytes[, delay_seconds]).
    `requests` records each request that reached the handler: path, headers (the Authorization value is recorded as given,
    so a test can assert on the bearer it sent), and the decoded JSON body."""

    def __init__(self, authority: Authority, dimensions: int = 8, model: str = 'stub-model', behaviour=None, plain=False,
                 host: str = '127.0.0.1'):
        self.dimensions = dimensions
        self.model = model
        self.behaviour = behaviour
        self.requests = []
        self.accepted = 0
        self.handshakes_failed = 0
        self.lock = threading.Lock()
        owner = self
        context = None
        if not plain:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(authority.cert_file, authority.key_file)

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = None
                record = {'path': self.path, 'headers': dict(self.headers), 'body': body}
                with owner.lock:
                    owner.requests.append(record)
                outcome = owner.behaviour(record) if owner.behaviour else None
                if outcome is None:
                    outcome = owner.answer(body)
                status, headers, payload = outcome[:3]
                if len(outcome) > 3 and outcome[3]:
                    threading.Event().wait(outcome[3])
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.host = host
        self.server = _Server((host, 0), Handler)
        self.server.owner = self
        self.server.context = context
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)

    def answer(self, body, order=None, extra=None):
        texts = body['input']
        data = [{'object': 'embedding', 'index': i, 'embedding': stub_vector(t, self.dimensions)} for i, t in enumerate(texts)]
        if order:
            data = [data[i] for i in order]
        document = {'object': 'list', 'data': data, 'model': body.get('model', self.model),
                    'usage': {'prompt_tokens': sum(len(t.split()) for t in texts), 'total_tokens': sum(len(t.split()) for t in texts)}}
        document.update(extra or {})
        return 200, {'Content-Type': 'application/json'}, json.dumps(document).encode('utf-8')

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    @property
    def base(self):
        return 'https://%s:%d/v1' % (self.host, self.port)

    def texts(self):
        """Every input text the stub received, in arrival order."""
        with self.lock:
            return [t for r in self.requests if isinstance(r['body'], dict) for t in r['body'].get('input', [])]
