"""Synthetic clockd answers and /proc trees for the client and server tests (D1-a, amendment A1). The fake server runs
on a real Unix socket in a temporary directory. The suite also runs as root in CI, where the kernel's SO_PEERCRED
reads uid 0, which the client refuses by construction: the tests pin TEST_UID and patch the uid read
(clockd_protocol.peer_uid) to answer it; one test reads the real SO_PEERCRED."""
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time

from relaybrain.foundation.postgres import clockd_protocol as p
from relaybrain.foundation.postgres.clock_collector import PrimarySqlReceipt

BOOT = "0f0f0f0f-0000-4000-8000-000000000001"
CONTAINER = "c" * 64
NETWORK = "d" * 64
ADDRESS = "172.31.250.10"
STAMP = "2026-10-26 10:00:00.000001+00"
INVOCATION = "e" * 32
TEST_UID = 4242
HOST_NS = "time:[4026531834]"


def offsets_bytes(monotonic=0, boottime=0, mono_ns=0, boot_ns=0):
    """/proc/<pid>/timens_offsets exactly as the kernel prints it: `%-10s %10lld %9ld` per line (padded)."""
    return ("%-10s %10d %9d\n%-10s %10d %9d\n" % ("monotonic", monotonic, mono_ns, "boottime", boottime,
                                                  boot_ns)).encode("ascii")


def stat_line(pid, starttime):
    return "%d (python3) S %s %d\n" % (pid, " ".join(["0"] * 18), starttime)


def make_proc(directory, ns=HOST_NS, children=None, offsets=None, starttime=None, pid=None):
    """A /proc/<pid>-shaped directory: ns/time and ns/time_for_children as symlinks whose targets are the links'
    text (readlink answers it), timens_offsets, and stat when a starttime is given. Returns its path."""
    directory = Path(directory)
    (directory / "ns").mkdir(parents=True, exist_ok=True)
    for name, target in (("time", ns), ("time_for_children", ns if children is None else children)):
        link = directory / "ns" / name
        if link.is_symlink():
            link.unlink()
        link.symlink_to(target)
    (directory / "timens_offsets").write_bytes(offsets_bytes() if offsets is None else offsets)
    if starttime is not None:
        (directory / "stat").write_text(stat_line(pid or 1, starttime))
    return str(directory)


def helper_sample(m0, **changes):
    """A helper sample whose monotonic captures are in this process's clock domain."""
    value = dict(version=1, modes=0, state=0, status=8193, maxerror_us=87000, esterror_us=0, precision_us=1,
                 tolerance_scaled_ppm=32768000, m0=m0, m1=m0 + 10_000, boot_ns=m0 + 5_000_000,
                 real_ns=m0 + 1_700_000_000_000_000_000)
    value.update(changes)
    return value


def host_part(now=None, previous=True):
    now = time.monotonic_ns() if now is None else now
    data = helper_sample(now - 2_000_000)
    before = helper_sample(now - 52_000_000) if previous else None
    return {"daemon": "systemd-timesyncd.service", "invocation": INVOCATION, "previous": before, "sample": data}


def inspection(**changes):
    value = {"captured_ns": time.monotonic_ns(), "id": CONTAINER, "networks": [[NETWORK, ADDRESS]], "pid": 4242,
             "starttime": "123456", "started_at": "2026-10-26T10:00:00.000000001Z", "time_ns": "time:[4026531834]"}
    value.update(changes)
    return value


class FakeClockd:
    """Answers one exchange per connection. Override begin/end/resolve (callables returning the answer object, or
    raw bytes to send as they are, or None to close without an answer)."""
    def __init__(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.directory.name, p.SOCKET_NAME)
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path)
        self.server.listen(16)
        self.server.settimeout(.1)
        self.stop = threading.Event()
        self.requests = []
        self.connections = 0
        self.begin = self.default_begin
        self.end = self.default_end
        self.resolve = self.default_resolve
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def default_begin(self, request):
        return {"v": 1, "ok": True, "op": "begin", "boot_id": BOOT, "domain": "host", "peer_domain": "host",
                "host": host_part(), "inspection": inspection()}

    def default_end(self, request):
        return {"v": 1, "ok": True, "op": "end", "domain": "host", "peer_domain": "host", "inspection": inspection()}

    def default_resolve(self, request):
        return {"v": 1, "ok": True, "op": "resolve", "container": CONTAINER, "network": NETWORK, "address": ADDRESS}

    def _send(self, connection, value):
        if value is None:
            return False
        if type(value) is bytes:
            connection.sendall(value)
        else:
            connection.sendall((json.dumps(value) + "\n").encode())
        return True

    def run(self):
        while not self.stop.is_set():
            try:
                connection, _ = self.server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.connections += 1
            try:
                buffer = bytearray()
                deadline = time.monotonic() + 2
                request = p.receive(connection, deadline, buffer)
                self.requests.append(request)
                if request.get("op") == "resolve":
                    self._send(connection, self.resolve(request))
                    continue
                if not self._send(connection, self.begin(request)):
                    continue
                request = p.receive(connection, deadline, buffer)
                self.requests.append(request)
                self._send(connection, self.end(request))
            except Exception:
                pass
            finally:
                connection.close()

    def close(self):
        self.stop.set()
        self.server.close()
        self.thread.join(2)
        self.directory.cleanup()


def receipt_factory(address=ADDRESS, postmaster=STAMP, port=5432, delay=0.0, calls=None):
    def receipt(connection):
        if calls is not None:
            calls.append(connection)
        captured = time.monotonic_ns()
        if delay:
            time.sleep(delay)
        return PrimarySqlReceipt(captured, address, port, postmaster)
    return receipt
