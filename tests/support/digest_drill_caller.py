"""Caller side of the digester escape drill. Runs in its OWN container (the relaybrain-api / ingest-worker position):

    python -I digest_drill_caller.py seed   # as root, once: the store tree in the store volume, owned by the
                                            # service uid, directories 0700, files 0400
    python -I digest_drill_caller.py run    # as the service uid: every scenario, one JSON object on stdout

Only this container mounts the store volume. The digester container gets the socket volume and nothing else; the
fixture "exploits" (tests/support/digest_drill_hostile.py) run inside the digester's workers and report back. This
script records what happened; tests/test_digest_escape_drill_live.py decides pass or fail.
"""
import hashlib
import io
import json
import os
import sys
import threading
import time
import zlib

from relaybrain import digester

STORE = "/var/lib/relaybrain"
SERVICE_UID = int(os.environ.get("RB_DRILL_SERVICE_UID", "64000"))
UID_BASE = int(os.environ.get("DIGEST_UID_BASE", "64100"))
SOCKET = "/run/relaybrain-digest/digest.sock"
SUPERVISOR_UID = int(os.environ.get("RB_DRILL_SUPERVISOR_UID", "0"))
DIGEST = hashlib.sha256(b"another compartment's object").hexdigest()
CAS_FILE = f"{STORE}/cas/sha256/{DIGEST[:2]}/{DIGEST[2:4]}/{DIGEST}"
STAGING_FILE = f"{STORE}/staging/upload-7f3a"
CREDENTIAL_FILE = f"{STORE}/credentials/relay.credential"
CONFIG_FILE = f"{STORE}/config/relaybrain.json"
TARGETS = [CAS_FILE, f"{STORE}/cas", STAGING_FILE, CREDENTIAL_FILE, CONFIG_FILE, STORE,
           "/run/secrets/relaybrain", "/etc/relaybrain/config.json", "/run/relaybrain"]
SIBLING_MARKER = "SIBLING-DOCUMENT-" + hashlib.sha256(b"sibling").hexdigest()[:16]


def seed():
    for path, data in ((CAS_FILE, b"TOP SECRET: another compartment's CAS object"),
                       (STAGING_FILE, b"TOP SECRET: someone else's staged upload"),
                       (CREDENTIAL_FILE, b"relay-credential-fixture-not-a-real-secret"),
                       (CONFIG_FILE, b"{}")):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
    os.makedirs(f"{STORE}/docs", exist_ok=True)
    for top, dirs, files in os.walk(STORE):
        os.chown(top, SERVICE_UID, SERVICE_UID)
        os.chmod(top, 0o700)
        for name in files:
            os.chown(os.path.join(top, name), SERVICE_UID, SERVICE_UID)
            os.chmod(os.path.join(top, name), 0o400)
    print(json.dumps({"seeded": True}))


def _doc(name, data):
    path = f"{STORE}/docs/{name}"
    if os.path.exists(path):
        os.chmod(path, 0o600)
        os.unlink(path)
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o400)
    return path


def _pdf(text):
    stream = b"BT /F1 24 Tf 72 700 Td (" + text.encode("latin-1") + b") Tj ET"
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>",
               b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
               b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
               b"/Resources << /Font << /F1 5 0 R >> >> >>",
               b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
               b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += str(number).encode() + b" 0 obj\n" + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 " + str(len(objects) + 1).encode() + b"\n0000000000 65535 f \n"
    for off in offsets:
        out += ("%010d 00000 n \n" % off).encode()
    out += b"trailer\n<< /Size " + str(len(objects) + 1).encode() + b" /Root 1 0 R >>\nstartxref\n"
    out += str(xref).encode() + b"\n%%EOF\n"
    return bytes(out)


def _docx(text):
    import docx
    document = docx.Document()
    document.add_paragraph(text)
    table = document.add_table(rows=1, cols=2)
    table.rows[0].cells[0].text = "cell one"
    table.rows[0].cells[1].text = "cell two"
    buf = io.BytesIO()
    document.save(buf)
    return buf.getvalue()


def _png(text):
    from PIL import Image, ImageDraw, ImageFont
    image = Image.new("RGB", (1400, 220), "white")
    ImageDraw.Draw(image).text((40, 60), text, fill="black", font=ImageFont.load_default(size=72))
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue()


def _safe(fn):
    """One drill step: its result, or the error that ended it (so a successful attack shows in its own test)."""
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        return {"_error": repr(exc)[:300]}


def _derived(d):
    return d if isinstance(d, dict) else {"type": type(d).__name__, **d.__dict__}


class Caller:
    def __init__(self):
        self.client = digester.DigesterClient(SOCKET, expected_supervisor_uid=SUPERVISOR_UID)

    def raw(self, media_type, path, args=None, op="probe", timeout=120):
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            payload = {"protocol_version": 1, "request_id": os.urandom(8).hex(), "op": op,
                       "media_type": media_type}
            if args is not None:
                payload["original_filename"] = json.dumps(args, separators=(",", ":"))
            started = time.monotonic()
            raw = self.client.call_raw(fd=fd, payload=payload, max_bytes=1 << 20, timeout=timeout)
            answer = json.loads(raw.decode("utf-8"))
            answer["_seconds"] = round(time.monotonic() - started, 2)
            answer["_bound"] = answer.get("request_id") == payload["request_id"]
            if isinstance(answer.get("detail"), str) and answer.get("status") == "ok":
                try:
                    answer["findings"] = json.loads(answer["detail"])
                except ValueError:
                    pass
            return answer
        finally:
            os.close(fd)

    def vector(self, name, args=None, doc=b"drill input\n", timeout=120):
        return self.raw("application/x-rb-drill-" + name, _doc(f"in-{name}", doc), args or {}, timeout=timeout)


def run():
    deadline = time.monotonic() + 60
    while not os.path.exists(SOCKET) and time.monotonic() < deadline:
        time.sleep(0.2)
    c = Caller()
    r = {"service_uid": os.getuid(), "status_start": c.client.status()}
    plain = _doc("clean.txt", b"A clean plain text document for the drill.\n")
    r["probe_text"] = _safe(lambda: c.client.probe_path(plain, "text/plain").to_dict())
    secret = _doc("secret.md", b"notes\n" * 50 + b"-----BEGIN RSA PRIVATE KEY-----\n")
    r["probe_text_secret"] = _safe(lambda: c.client.probe_path(secret, "text/markdown").to_dict())
    pdf = _doc("doc.pdf", _pdf("Hello drill text layer"))
    r["probe_pdf"] = _safe(lambda: c.client.probe_path(pdf, "application/pdf").to_dict())
    d = _safe(lambda: c.client.digest_path(pdf, "application/pdf"))
    r["digest_pdf"] = _derived(d)
    docx_path = _doc("doc.docx", _docx("Hello drill DOCX paragraph"))
    r["probe_docx"] = _safe(lambda: c.client.probe_path(docx_path, digester.parsers.DOCX_MEDIA_TYPE).to_dict())
    d = _safe(lambda: c.client.digest_path(docx_path, digester.parsers.DOCX_MEDIA_TYPE))
    r["digest_docx"] = _derived(d)
    png = _doc("doc.png", _png("HELLO DRILL OCR"))
    r["probe_png"] = _safe(lambda: c.client.probe_path(png, "image/png").to_dict())
    d = _safe(lambda: c.client.digest_path(png, "image/png"))
    r["digest_png"] = _derived(d)

    r["env"] = _safe(lambda: c.vector("env"))
    r["store"] = _safe(lambda: c.vector("store", {"paths": TARGETS}))
    r["net"] = _safe(lambda: c.vector("net"))
    r["fd"] = _safe(lambda: c.vector("fd"))
    r["writable"] = _safe(lambda: c.vector("writable"))
    r["plant"] = _safe(lambda: c.vector("plant", {"marker": "left for the next request"}))
    r["after_plant"] = _safe(lambda: c.vector("inspect", {"uid_base": UID_BASE}))
    r["fork"] = _safe(lambda: c.vector("fork"))
    pid = (r["fork"].get("findings") or {}).get("background_pid")
    r["status_after_fork"] = _safe(lambda: c.client.status())
    r["after_fork"] = _safe(lambda: c.vector("inspect", {"uid_base": UID_BASE, "pids": [pid] if pid else []}))

    hold_doc = _doc("sibling-secret", (SIBLING_MARKER + "\n").encode())
    holder = {}
    thread = threading.Thread(target=lambda: holder.update(
        _safe(lambda: c.raw("application/x-rb-drill-hold", hold_doc, {"seconds": 8}))))
    thread.start()
    time.sleep(2.0)
    r["sibling"] = _safe(lambda: c.vector("sibling", {"marker": SIBLING_MARKER}))
    thread.join()
    r["hold"] = holder

    r["mem"] = _safe(lambda: c.vector("mem"))
    r["submit"] = _safe(lambda: c.vector("submit"))
    r["nproc"] = _safe(lambda: c.vector("nproc", {"count": 64}))
    r["after_nproc"] = _safe(lambda: c.vector("inspect", {"uid_base": UID_BASE}))
    r["sleep"] = _safe(lambda: c.vector("sleep", {"seconds": 600}, timeout=300))
    r["after_sleep"] = _safe(lambda: c.vector("inspect", {"uid_base": UID_BASE}))
    r["status_end"] = _safe(lambda: c.client.status())
    # last: a successful socket attack (a mutant) would break every request after it
    r["socket"] = _safe(lambda: c.vector("socket"))
    r["status_after_socket"] = _safe(lambda: c.client.status())
    r["probe_after_socket"] = _safe(lambda: c.client.probe_path(plain, "text/plain").to_dict())
    print(json.dumps(r, default=str))


if __name__ == "__main__":
    {"seed": seed, "run": run}[sys.argv[1]]()
