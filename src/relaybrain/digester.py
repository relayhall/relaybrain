"""relaybrain-digest: the supervisor, its caller-side client and the wire between them (design 7.3, DD-3).

The supervisor never reads document bytes. Per request it:
1. accepts one connection on its Unix socket (directory 0711 owned by the supervisor, socket 0666), refuses a peer
   whose SO_PEERCRED uid is a worker slot's, and receives exactly ONE descriptor by SCM_RIGHTS plus a JSON line;
2. checks the descriptor is a regular file opened O_RDONLY, takes a slot (2 probe + 1 digest, queue of 4 waiting
   requests per pool, then `busy`);
3. execs a NEW worker (`python -I -m relaybrain.digest_worker`) under the slot's own uid and gid with no
   supplementary groups, a new session, the slot's tmpfs as working directory, a minimal environment and the
   descriptor as its only extra descriptor; places it in a per-request cgroup first when one is configured; then
   writes the request line that lets the worker start;
4. reads one bounded answer until the worker exits or the deadline (30 s probe, 1800 s digest) passes;
5. ends the request: writes cgroup.kill when a cgroup is configured, runs the slot reaper under the slot's uid
   (relaybrain.digest_reaper: SIGKILL to every process of that uid, empty the tmpfs), reaps the worker, and confirms
   from /proc that no live process of the slot uid remains. If anything cannot be confirmed the slot is RETIRED until
   the supervisor restarts;
6. stamps the protocol version and the request id on the answer and sends it back.

The supervisor needs CAP_SETUID and CAP_SETGID (to start the worker and the reaper under the slot uid) and nothing
else; it cannot signal, read or delete anything of a worker's uid itself, which is why the reaper runs AS the slot.
Those two capabilities must never reach a worker. In the host unit they arrive as AMBIENT capabilities of a non-root
user, and an ambient capability survives both the uid change and the exec of a non-root process: a worker would hold
CAP_SETUID and could become a sibling slot's uid or the supervisor's. So before the supervisor starts any thread, and
again on the spawning thread right before every worker or reaper is forked, it clears its ambient and inheritable
sets (drop_inherited_capabilities). The child of that fork then execs with empty ambient and inheritable sets and no
file capabilities, so the kernel gives the exec'd worker empty permitted and effective sets too: all four are zero.
The worker checks that itself before it reads anything (digest_work.capabilities_held) and refuses otherwise.

The client (DigesterClient) is what relaybrain-api and the ingest worker use: it checks SO_PEERCRED is the
supervisor's uid before it passes a descriptor, and accepts only the declared fields of a bounded, UTF-8,
NUL-free answer bound to its own request id; it truncates the probe sample to 2 KiB itself.
"""
from __future__ import annotations

import argparse
import array
import base64
import binascii
import ctypes
import fcntl
import json
import os
import secrets
import selectors
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

from relaybrain import digest_work, parsers
from relaybrain.digest_reaper import ipc_objects_of_uid, live_pids_of_uid

PROTOCOL_VERSION: int = digest_work.PROTOCOL_VERSION
DEFAULT_PROBE_SLOTS: int = 2
DEFAULT_DIGEST_SLOTS: int = 1
DEFAULT_QUEUE_BOUND: int = 4
DEFAULT_DIGEST_UID_BASE: int = 64100
PROBE_TIMEOUT_SECONDS: float = 30.0
DIGEST_TIMEOUT_SECONDS: float = 1800.0
QUEUE_WAIT_SECONDS: float = 60.0
REQUEST_MAX_BYTES: int = 8192
REAPER_TIMEOUT_SECONDS: float = 20.0
SAMPLE_MAX_BYTES: int = parsers.PROBE_SAMPLE_MAX_BYTES  # 2 KiB, enforced by the caller (design 5)
PROBE_ANSWER_MAX_BYTES: int = digest_work.PROBE_ANSWER_MAX_BYTES
DIGEST_ANSWER_MAX_BYTES: int = digest_work.DIGEST_ANSWER_MAX_BYTES
DIGEST_TEXT_MAX_BYTES: int = digest_work.DIGEST_TEXT_MAX_BYTES
ENVELOPE_MAX_BYTES: int = 1024  # protocol_version + request_id the supervisor adds

WORKER_ARGV: tuple[str, ...] = (sys.executable, "-I", "-m", "relaybrain.digest_worker")
REAPER_ARGV: tuple[str, ...] = (sys.executable, "-I", "-m", "relaybrain.digest_reaper")
WORKER_PATH: str = "/usr/local/bin:/usr/bin:/bin"
WORKER_ENV_PASS: tuple[str, ...] = ("DOCLING_ARTIFACTS_PATH", "TESSDATA_PREFIX", parsers.OCR_LANGS_ENV)

ALLOWED_PROBE_RESPONSE_KEYS: frozenset[str] = frozenset(
    {"protocol_version", "request_id", "status", "code", "media_type", "byte_length", "sha256", "pages",
     "dimensions", "word_count", "sample", "digestion", "scan", "secret_findings", "detail",
     "duration_seconds", "has_audio"})
ALLOWED_DIGEST_RESPONSE_KEYS: frozenset[str] = frozenset(
    {"protocol_version", "request_id", "status", "code", "text", "pages", "word_count", "enriched_by", "truncated",
     "reason", "detail"})
ALLOWED_EXTRACT_AUDIO_RESPONSE_KEYS: frozenset[str] = frozenset(
    {"protocol_version", "request_id", "status", "code", "reason", "detail",
     "pcm_b64", "sample_rate", "channels", "sample_width_bytes", "duration_seconds", "eof"})
ALLOWED_EXTRACT_IMAGES_RESPONSE_KEYS: frozenset[str] = frozenset(
    {"protocol_version", "request_id", "status", "code", "reason", "detail",
     "pages", "pngs_b64", "truncated"})
ABSENT_REASONS: frozenset[str] = frozenset(
    {"unsupported", "stored-only", "parse-error", "empty-result", "needs-ocr", "timeout", "structure-limit", "active-content",
     "encrypted", "parser-unavailable", "worker-crash"})


class DigesterError(Exception):
    """Base error for relaybrain-digest."""


class DigesterConfigError(DigesterError):
    """Invalid slot uids, socket directory or slot work directories."""


class DigesterProtocolError(DigesterError):
    """SO_PEERCRED, SCM_RIGHTS or answer validation failed."""


class DigesterBusyError(DigesterError):
    """Every slot of the pool is busy and its queue is full."""


PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_CLEAR_ALL = 4
_LINUX_CAPABILITY_VERSION_3 = 0x20080522


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]


_LIBC = ctypes.CDLL(None, use_errno=True)


def thread_capabilities() -> dict[str, int]:
    """The calling thread's capability sets (capabilities are per thread), from /proc/thread-self/status."""
    out = {}
    with open("/proc/thread-self/status") as fh:
        for line in fh:
            key, _, value = line.partition(":")
            if key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
                out[key] = int(value.strip(), 16)
    return out


def drop_inherited_capabilities() -> None:
    """Clear the calling thread's ambient and inheritable capability sets and confirm both are empty; effective and
    permitted (CAP_SETUID, CAP_SETGID) stay for the supervisor's own use. A fork from this thread then execs its
    program with no capability in any set. The bounding set is left: lowering it needs CAP_SETPCAP, which neither
    shape grants, and the bounding set only limits what an exec may gain, it grants nothing."""
    if _LIBC.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0:
        raise DigesterConfigError(f"cannot clear the ambient capability set (errno {ctypes.get_errno()})")
    header = _CapHeader(_LINUX_CAPABILITY_VERSION_3, 0)
    data = (_CapData * 2)()
    if _LIBC.capget(ctypes.byref(header), data) != 0:
        raise DigesterConfigError(f"capget failed (errno {ctypes.get_errno()})")
    if data[0].inheritable or data[1].inheritable:
        data[0].inheritable = data[1].inheritable = 0
        if _LIBC.capset(ctypes.byref(header), data) != 0:
            raise DigesterConfigError(f"cannot clear the inheritable capability set (errno {ctypes.get_errno()})")
    held = thread_capabilities()
    if held["CapAmb"] or held["CapInh"]:
        raise DigesterConfigError("ambient or inheritable capabilities remain; no worker is started")


def validate_slot_uids(*, supervisor_uid: int, slot_uids: tuple[int, ...],
                       forbidden_uids: frozenset[int] = frozenset()) -> None:
    """Every slot has its own unprivileged uid, distinct from the supervisor's and from every forbidden uid (the
    core's PUID, the owner of the CAS files and credentials); the supervisor's own uid is not a forbidden one."""
    if supervisor_uid in forbidden_uids:
        raise DigesterConfigError("the supervisor runs under a forbidden service uid")
    if not slot_uids:
        raise DigesterConfigError("at least one worker slot is required")
    if len(set(slot_uids)) != len(slot_uids):
        raise DigesterConfigError("each worker slot needs its own uid")
    for uid in slot_uids:
        if uid <= 0:
            raise DigesterConfigError("a worker slot uid must not be root")
        if uid == supervisor_uid:
            raise DigesterConfigError("a worker slot uid equals the supervisor's")
        if uid in forbidden_uids:
            raise DigesterConfigError("a worker slot uid is a forbidden service uid")


class SlotPool:
    """A bounded pool of slots with a bounded queue of waiting requests; retired slots are never handed out."""

    def __init__(self, slot_ids: tuple[int, ...], queue_bound: int = DEFAULT_QUEUE_BOUND) -> None:
        self.slot_ids = tuple(slot_ids)
        self.queue_bound = int(queue_bound)
        self.cond = threading.Condition(threading.Lock())
        self.active: set[int] = set()
        self.retired: set[int] = set()
        self.waiting = 0

    def acquire(self, timeout: float) -> int | None:
        deadline = time.monotonic() + timeout
        with self.cond:
            if self.waiting >= self.queue_bound and not self._free():
                return None
            self.waiting += 1
            try:
                while True:
                    if not [s for s in self.slot_ids if s not in self.retired]:
                        return None
                    free = self._free()
                    if free:
                        self.active.add(free[0])
                        return free[0]
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return None
                    self.cond.wait(remaining)
            finally:
                self.waiting -= 1

    def _free(self) -> list[int]:
        return [s for s in self.slot_ids if s not in self.retired and s not in self.active]

    def release(self, slot_id: int, *, retire: bool) -> None:
        with self.cond:
            self.active.discard(slot_id)
            if retire:
                self.retired.add(slot_id)
            self.cond.notify_all()


def peer_uid(sock: socket.socket) -> int:
    """The connected peer's uid from SO_PEERCRED (struct ucred: pid, uid, gid)."""
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)[1]


def send_fd_and_json(sock: socket.socket, fd: int | None, payload: dict) -> None:
    raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    anc = [] if fd is None else [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", fd))]
    sent = sock.sendmsg([raw], anc)
    if sent < len(raw):
        sock.sendall(raw[sent:])


def recv_fd_and_json(sock: socket.socket, max_bytes: int = REQUEST_MAX_BYTES) -> tuple[int | None, dict]:
    """Receive one JSON line and at most ONE descriptor. Any descriptor received is closed again when the message
    is refused (more than one descriptor, oversize, malformed)."""
    received: list[int] = []
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            data, anc, flags, _ = sock.recvmsg(4096, socket.CMSG_SPACE(4 * struct.calcsize("i")))
            for level, kind, cdata in anc:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    fds = array.array("i")
                    fds.frombytes(cdata[: len(cdata) - (len(cdata) % fds.itemsize)])
                    received.extend(fds)
            if flags & socket.MSG_CTRUNC:
                raise DigesterProtocolError("descriptor list truncated")
            if len(received) > 1:
                raise DigesterProtocolError("more than one descriptor")
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if total > max_bytes:
                raise DigesterProtocolError("request too long")
            if b"\n" in data:
                break
        raw = b"".join(chunks).strip()
        payload = json.loads(raw.decode("utf-8")) if raw else None
        if not isinstance(payload, dict):
            raise DigesterProtocolError("request is not a JSON object")
        return (received[0] if received else None, payload)
    except BaseException:
        for fd in received:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def descriptor_is_readonly_file(fd: int) -> bool:
    try:
        mode = os.fstat(fd).st_mode
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    except OSError:
        return False
    return stat.S_ISREG(mode) and (flags & os.O_ACCMODE) == os.O_RDONLY


class CgroupSlots:
    """Per-request cgroups under a DELEGATED cgroup v2 directory (host unit with Delegate=yes). The supervisor first
    moves itself into `<root>/supervisor` (no internal processes), then gives every worker its own child cgroup,
    and ends it with cgroup.kill and a wait for `populated 0`."""

    def __init__(self, root: Path | str) -> None:
        self.root = self.own_cgroup() if str(root) == "auto" else Path(root)
        self._n = 0
        self._lock = threading.Lock()

    @staticmethod
    def own_cgroup() -> Path:
        """This process's cgroup v2 directory (the unit's, under Delegate=yes), from /proc/self/cgroup."""
        with open("/proc/self/cgroup") as fh:
            for line in fh:
                if line.startswith("0::"):
                    return Path("/sys/fs/cgroup") / line[3:].strip().lstrip("/")
        raise DigesterConfigError("no cgroup v2 membership")

    def setup(self) -> None:
        own = self.root / "supervisor"
        own.mkdir(exist_ok=True)
        (own / "cgroup.procs").write_text(f"{os.getpid()}\n")

    def new(self, slot_id: int) -> Path:
        with self._lock:
            self._n += 1
            path = self.root / f"w{slot_id}-{self._n}"
        path.mkdir()
        return path

    @staticmethod
    def place(path: Path, pid: int) -> None:
        (path / "cgroup.procs").write_text(f"{pid}\n")

    @staticmethod
    def kill(path: Path, timeout: float = 5.0) -> bool:
        """cgroup.kill, then wait until the cgroup is empty and remove it. False when it cannot be confirmed."""
        try:
            (path / "cgroup.kill").write_text("1\n")
        except OSError:
            return False
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                events = (path / "cgroup.events").read_text()
            except OSError:
                return False
            if "populated 0" in events.splitlines():
                try:
                    path.rmdir()
                except OSError:
                    return False
                return True
            time.sleep(0.02)
        return False


class DigesterSupervisor:
    """The digester supervisor (module docstring). It must run with CAP_SETUID and CAP_SETGID."""

    def __init__(self, *, socket_dir: Path | str, work_root: Path | str, uid_base: int = DEFAULT_DIGEST_UID_BASE,
                 probe_slots: int = DEFAULT_PROBE_SLOTS, digest_slots: int = DEFAULT_DIGEST_SLOTS,
                 queue_bound: int = DEFAULT_QUEUE_BOUND, probe_timeout: float = PROBE_TIMEOUT_SECONDS,
                 digest_timeout: float = DIGEST_TIMEOUT_SECONDS, forbidden_uids: frozenset[int] = frozenset(),
                 cgroup_root: Path | str | None = None) -> None:
        self.socket_dir = Path(socket_dir)
        self.socket_path = self.socket_dir / "digest.sock"
        self.work_root = Path(work_root)
        self.uid = os.geteuid()
        n = int(probe_slots) + int(digest_slots)
        self.slot_uids = tuple(int(uid_base) + i for i in range(n))
        validate_slot_uids(supervisor_uid=self.uid, slot_uids=self.slot_uids,
                           forbidden_uids=frozenset(int(u) for u in forbidden_uids))
        self.probe_timeout = float(probe_timeout)
        self.digest_timeout = float(digest_timeout)
        self.pools = {"probe": SlotPool(tuple(range(probe_slots)), queue_bound),
                      "digest": SlotPool(tuple(range(probe_slots, n)), queue_bound)}
        self.cgroups = CgroupSlots(cgroup_root) if cgroup_root else None
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    # -- set-up -----------------------------------------------------------------------------------------------------
    def slot_dir(self, slot_id: int) -> Path:
        return self.work_root / str(slot_id)

    def _check_slot_dirs(self) -> None:
        """Each slot's work directory is provided by the deployment (its own tmpfs), owned by the slot uid, mode
        0700. The supervisor never creates or chowns it (it holds no CAP_CHOWN)."""
        for slot_id, uid in enumerate(self.slot_uids):
            st = os.stat(self.slot_dir(slot_id))
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o700:
                raise DigesterConfigError(f"slot {slot_id} work directory must be a 0700 directory of its uid")

    def _prepare_socket_dir(self) -> None:
        self.socket_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.socket_dir, 0o711)
        st = os.stat(self.socket_dir)
        if st.st_uid != self.uid or stat.S_IMODE(st.st_mode) & 0o022:
            raise DigesterConfigError("socket directory must be owned by the supervisor and not group/other writable")

    @property
    def retired(self) -> list[int]:
        return sorted(self.pools["probe"].retired | self.pools["digest"].retired)

    def _retire(self, slot_id: int) -> None:
        for pool in self.pools.values():
            if slot_id in pool.slot_ids:
                with pool.cond:
                    pool.retired.add(slot_id)

    def start(self) -> None:
        drop_inherited_capabilities()  # before any thread: every thread starts from these sets
        if self.cgroups is not None:
            self.cgroups.setup()
        self._prepare_socket_dir()
        self._check_slot_dirs()
        for slot_id in range(len(self.slot_uids)):
            if not self._end_slot(slot_id):
                self._retire(slot_id)
        if self.socket_path.exists() or self.socket_path.is_symlink():
            self.socket_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o666)
        srv.listen(32)
        self._server = srv
        self._thread = threading.Thread(target=self._accept_loop, name="digest-accept", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._server is not None:
            try:
                self._server.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self._server.close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set() and self._server is not None:
            try:
                conn, _ = self._server.accept()
            except OSError:
                break
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    # -- one connection ---------------------------------------------------------------------------------------------
    @staticmethod
    def _reply(conn: socket.socket, payload: dict) -> None:
        conn.sendall(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n")

    def _serve(self, conn: socket.socket) -> None:
        fd: int | None = None
        try:
            conn.settimeout(10.0)
            if peer_uid(conn) in self.slot_uids:
                self._reply(conn, {"protocol_version": PROTOCOL_VERSION, "status": "refused",
                                   "code": "inspection_failed", "detail": "peer_is_worker"})
                return
            fd, req = recv_fd_and_json(conn)
            req_id = str(req.get("request_id", ""))[:128]
            op = req.get("op")
            envelope = {"protocol_version": PROTOCOL_VERSION, "request_id": req_id}
            if op == "status" and fd is None:
                self._reply(conn, {**envelope, "status": "ok", "retired": self.retired,
                                   "slots": len(self.slot_uids)})
                return
            if op not in ("probe", "digest", "extract_audio", "extract_images") or fd is None or not descriptor_is_readonly_file(fd):
                self._reply(conn, {**envelope, "status": "refused", "code": "inspection_failed",
                                   "detail": "bad_request_or_descriptor"})
                return
            pool = self.pools["digest" if op in ("extract_audio", "extract_images") else op]
            slot_id = pool.acquire(QUEUE_WAIT_SECONDS)
            if slot_id is None:
                self._reply(conn, {**envelope, "status": "busy", "code": "busy"})
                return
            retire = True
            try:
                doc_fd, fd = fd, None
                answer, retire = self._run(slot_id, op, doc_fd, req)
            finally:
                pool.release(slot_id, retire=retire)
            conn.settimeout(None)
            self._reply(conn, {**answer, **envelope})
        except Exception:
            pass
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass

    # -- one request in one slot ------------------------------------------------------------------------------------
    def _worker_env(self, slot_dir: Path) -> dict[str, str]:
        env = {"PATH": WORKER_PATH, "HOME": str(slot_dir), "TMPDIR": str(slot_dir),
               "LANG": "C.UTF-8", "OMP_NUM_THREADS": "1", "OMP_THREAD_LIMIT": "1", "MKL_NUM_THREADS": "1",
               "OPENBLAS_NUM_THREADS": "1", "TORCH_NUM_THREADS": "1"}
        for name in WORKER_ENV_PASS:
            if os.environ.get(name):
                env[name] = os.environ[name]
        return env

    def _failed(self, op: str, reason: str, detail: str) -> dict:
        if op == "probe":
            return {"status": "refused", "code": "inspection_failed", "detail": detail}
        return {"status": "absent", "code": reason, "reason": reason, "detail": detail}

    def _run(self, slot_id: int, op: str, doc_fd: int, req: dict) -> tuple[dict, bool]:
        """Run one request in a fresh worker; returns (answer, retire the slot)."""
        uid = self.slot_uids[slot_id]
        slot_dir = self.slot_dir(slot_id)
        timeout = self.probe_timeout if op == "probe" else self.digest_timeout
        cap = digest_work.answer_cap(op)
        cg: Path | None = None
        proc: subprocess.Popen | None = None
        out = bytearray()
        timed_out = False
        try:
            if self.cgroups is not None:
                cg = self.cgroups.new(slot_id)
            drop_inherited_capabilities()  # this thread forks the worker: it must pass on no capability
            proc = subprocess.Popen(WORKER_ARGV, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, pass_fds=(doc_fd,), close_fds=True, cwd="/",
                                    env=self._worker_env(slot_dir), user=uid, group=uid, extra_groups=[],
                                    start_new_session=True)
        except Exception as exc:
            sys.stderr.write(f"relaybrain-digest: slot {slot_id}: worker spawn failed: {type(exc).__name__}\n")
            proc = None
        finally:
            os.close(doc_fd)
        if proc is None:
            return self._failed(op, "worker-crash", "worker_spawn_failed"), not self._end_slot(slot_id, cg)
        try:
            if cg is not None:
                self.cgroups.place(cg, proc.pid)
            line = {"op": op, "fd": doc_fd, "media_type": str(req.get("media_type", ""))[:255],
                    "ocr": bool(req.get("ocr", True)), "timeout": timeout}
            if req.get("original_filename") is not None:
                line["original_filename"] = str(req["original_filename"])[:1024]
            if op == "extract_images":
                if req.get("max_pages") is not None:
                    line["max_pages"] = int(req["max_pages"])
                if req.get("only_blank_text") is not None:
                    line["only_blank_text"] = bool(req["only_blank_text"])
            proc.stdin.write((json.dumps(line, separators=(",", ":")) + "\n").encode("utf-8"))
            proc.stdin.close()
            timed_out = self._read_answer(proc, out, cap, time.monotonic() + timeout)
        except Exception:
            out.clear()
        finally:
            for stream in (proc.stdin, proc.stdout):
                try:
                    stream.close()
                except (OSError, ValueError):
                    pass
        clean = self._end_slot(slot_id, cg, proc)
        if timed_out:
            return self._failed(op, "timeout", "worker_timeout"), not clean
        try:
            if len(out) > cap:
                raise ValueError("oversize")
            answer = json.loads(bytes(out).decode("utf-8"))
            if not isinstance(answer, dict):
                raise ValueError("not an object")
        except Exception:
            return self._failed(op, "worker-crash", "worker_crash_or_invalid_answer"), not clean
        answer.pop("request_id", None)
        answer.pop("protocol_version", None)
        return answer, not clean

    @staticmethod
    def _read_answer(proc: subprocess.Popen, out: bytearray, cap: int, deadline: float) -> bool:
        """Read the worker's stdout until EOF, until the worker has exited and nothing more arrives (a background
        child holding stdout open cannot stall the request), past the cap, or past the deadline (returns True)."""
        fd = proc.stdout.fileno()
        exited_at: float | None = None
        with selectors.DefaultSelector() as sel:
            sel.register(fd, selectors.EVENT_READ)
            while True:
                now = time.monotonic()
                if now >= deadline:
                    return True
                if exited_at is None and proc.poll() is not None:
                    exited_at = now
                if exited_at is not None and now - exited_at > 0.25:
                    return False
                if sel.select(min(0.05, deadline - now)):
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        return False
                    out.extend(chunk)
                    if len(out) > cap:
                        return False

    def _end_slot(self, slot_id: int, cg: Path | None = None, proc: subprocess.Popen | None = None) -> bool:
        """Kill everything the request left (cgroup.kill when configured, then the reaper under the slot uid),
        reap the worker and confirm from /proc that no live process of the slot uid remains. False = retire."""
        uid = self.slot_uids[slot_id]
        ok = True
        if cg is not None:
            ok = self.cgroups.kill(cg) and ok
        try:
            drop_inherited_capabilities()
            reaper = subprocess.run((*REAPER_ARGV, str(self.slot_dir(slot_id))), stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd="/",
                                    env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, user=uid, group=uid,
                                    extra_groups=[], start_new_session=True, timeout=REAPER_TIMEOUT_SECONDS)
            ok = reaper.returncode == 0 and ok
        except Exception:
            ok = False
        if proc is not None:
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                ok = False
        if live_pids_of_uid(uid) or ipc_objects_of_uid(uid):
            ok = False
        return ok


class DigesterClient:
    """Caller side (relaybrain-api for a probe, the ingest worker for a digest)."""

    def __init__(self, socket_path: Path | str, *, expected_supervisor_uid: int) -> None:
        self.socket_path = Path(socket_path)
        self.expected_supervisor_uid = int(expected_supervisor_uid)

    def _connect(self, timeout: float) -> socket.socket:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect(str(self.socket_path))
            if peer_uid(sock) != self.expected_supervisor_uid:
                raise DigesterProtocolError("SO_PEERCRED is not the supervisor's uid")
        except BaseException:
            sock.close()
            raise
        return sock

    def call_raw(self, *, fd: int | None, payload: dict, max_bytes: int, timeout: float) -> bytes:
        """Send one request (and the descriptor) after the SO_PEERCRED check; return the raw answer line."""
        if fd is not None and not descriptor_is_readonly_file(fd):
            raise DigesterProtocolError("only a regular file opened O_RDONLY is passed")
        sock = self._connect(timeout)
        try:
            send_fd_and_json(sock, fd, payload)
            buf = bytearray()
            while len(buf) <= max_bytes:
                chunk = sock.recv(min(65536, max_bytes + 1 - len(buf)))
                if not chunk:
                    break
                buf.extend(chunk)
                if buf.endswith(b"\n"):
                    break
            return bytes(buf)
        finally:
            sock.close()

    @staticmethod
    def validate(raw: bytes, *, request_id: str, allowed: frozenset[str], max_bytes: int) -> dict:
        """Bounded, UTF-8, a JSON object with only the declared fields, bound to this request id, and no NUL or
        unpaired surrogate in any string it carries (escaped `\\u0000` included)."""
        raw = raw.rstrip(b"\n")
        if not raw or len(raw) > max_bytes:
            raise DigesterProtocolError("answer empty or over its bound")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise DigesterProtocolError("answer is not UTF-8 JSON") from exc
        if not isinstance(payload, dict):
            raise DigesterProtocolError("answer is not an object")
        if set(payload) - allowed:
            raise DigesterProtocolError("answer carries undeclared fields")
        if payload.get("protocol_version") != PROTOCOL_VERSION or payload.get("request_id") != request_id:
            raise DigesterProtocolError("answer is not bound to this request")

        def strings(value: object):
            if isinstance(value, str):
                yield value
            elif isinstance(value, dict):
                for k, v in value.items():
                    yield str(k)
                    yield from strings(v)
            elif isinstance(value, list):
                for v in value:
                    yield from strings(v)

        for text in strings(payload):
            if "\x00" in text:
                raise DigesterProtocolError("answer carries a NUL")
            try:
                text.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise DigesterProtocolError("answer carries an unpaired surrogate") from exc
        return payload

    def _request(self, fd: int, op: str, media_type: str, timeout: float, **extra: object) -> dict:
        request_id = secrets.token_hex(16)
        payload = {"protocol_version": PROTOCOL_VERSION, "request_id": request_id, "op": op,
                   "media_type": media_type, **extra}
        cap = (PROBE_ANSWER_MAX_BYTES if op == "probe" else DIGEST_ANSWER_MAX_BYTES) + ENVELOPE_MAX_BYTES
        raw = self.call_raw(fd=fd, payload=payload, max_bytes=cap, timeout=timeout)
        allowed = (
            ALLOWED_PROBE_RESPONSE_KEYS if op == "probe"
            else ALLOWED_EXTRACT_AUDIO_RESPONSE_KEYS if op == "extract_audio"
            else ALLOWED_EXTRACT_IMAGES_RESPONSE_KEYS if op == "extract_images"
            else ALLOWED_DIGEST_RESPONSE_KEYS
        )
        return self.validate(raw, request_id=request_id, allowed=allowed, max_bytes=cap)

    def probe_fd(self, fd: int, media_type: str, *, original_filename: str | None = None,
                 timeout: float = PROBE_TIMEOUT_SECONDS + QUEUE_WAIT_SECONDS + REAPER_TIMEOUT_SECONDS + 10
                 ) -> parsers.ProbeResult:
        extra = {} if original_filename is None else {"original_filename": original_filename}
        answer = self._request(fd, "probe", media_type, timeout, **extra)
        if answer.get("status") != "ok":
            answer = {**answer, "status": "refused",
                      "code": answer.get("code") if answer.get("status") == "refused" else "inspection_failed"}
        result = parsers.ProbeResult.from_dict(answer)  # truncates the sample to 2 KiB at a UTF-8 boundary
        return result

    def probe_path(self, path: Path | str, media_type: str, **kwargs: object) -> parsers.ProbeResult:
        fd = os.open(str(path), os.O_RDONLY | os.O_CLOEXEC)
        try:
            return self.probe_fd(fd, media_type, **kwargs)  # type: ignore[arg-type]
        finally:
            os.close(fd)

    def digest_fd(self, fd: int, media_type: str, *, ocr: bool = True,
                  timeout: float = DIGEST_TIMEOUT_SECONDS + QUEUE_WAIT_SECONDS + REAPER_TIMEOUT_SECONDS + 10
                  ) -> parsers.ParseResult:
        answer = self._request(fd, "digest", media_type, timeout, ocr=bool(ocr))
        status = answer.get("status")
        if status == "busy":
            raise DigesterBusyError("digest pool busy")
        if status == "ok" and isinstance(answer.get("text"), str):
            text, cut = parsers.truncate_utf8(answer["text"], DIGEST_TEXT_MAX_BYTES)
            pages = answer.get("pages")
            words = answer.get("word_count")
            return parsers.Derived(text=text, pages=pages if isinstance(pages, int) else None,
                                   word_count=words if isinstance(words, int) and not cut else len(text.split()),
                                   enriched_by=str(answer.get("enriched_by") or "unknown")[:128],
                                   truncated=bool(answer.get("truncated")) or cut)
        reason = answer.get("reason") or answer.get("code")
        if status == "refused" or reason not in ABSENT_REASONS:
            reason = "worker-crash"
        detail = answer.get("detail")
        return parsers.Absent(reason=reason, detail=str(detail)[:256] if detail is not None else None)  # type: ignore[arg-type]

    def digest_path(self, path: Path | str, media_type: str, **kwargs: object) -> parsers.ParseResult:
        fd = os.open(str(path), os.O_RDONLY | os.O_CLOEXEC)
        try:
            return self.digest_fd(fd, media_type, **kwargs)  # type: ignore[arg-type]
        finally:
            os.close(fd)

    def extract_audio_fd(
        self,
        fd: int,
        media_type: str,
        *,
        offset_seconds: float = 0.0,
        duration_seconds: float = parsers.AUDIO_SEGMENT_MAX_SECONDS,
        timeout: float = DIGEST_TIMEOUT_SECONDS + QUEUE_WAIT_SECONDS + REAPER_TIMEOUT_SECONDS + 10,
    ) -> parsers.ExtractedAudioSegment | parsers.Absent:
        """Ask one fresh digest worker for one 16 kHz mono s16le PCM segment; validate wire integrity strictly."""
        answer = self._request(
            fd,
            "extract_audio",
            media_type,
            timeout,
            offset_seconds=float(offset_seconds),
            duration_seconds=float(duration_seconds),
        )
        status = answer.get("status")
        if status == "busy":
            raise DigesterBusyError("digest pool busy")
        if status != "ok":
            reason = answer.get("reason") or answer.get("code")
            if status == "refused" or reason not in ABSENT_REASONS:
                reason = "worker-crash"
            detail = answer.get("detail")
            return parsers.Absent(reason=reason, detail=str(detail)[:256] if detail is not None else None)  # type: ignore[arg-type]
        if (
            answer.get("sample_rate") != parsers.AUDIO_SAMPLE_RATE
            or answer.get("channels") != parsers.AUDIO_CHANNELS
            or answer.get("sample_width_bytes") != parsers.AUDIO_SAMPLE_WIDTH_BYTES
            or not isinstance(answer.get("pcm_b64"), str)
        ):
            raise DigesterProtocolError("malformed extract_audio PCM metadata")
        try:
            pcm = base64.b64decode(answer["pcm_b64"], validate=True)
        except (binascii.Error, ValueError) as exc:
            raise DigesterProtocolError("malformed extract_audio base64") from exc
        if len(pcm) > parsers.AUDIO_SEGMENT_MAX_PCM_BYTES or len(pcm) % parsers.AUDIO_SAMPLE_WIDTH_BYTES != 0:
            raise DigesterProtocolError("extract_audio PCM length violates bounds or even-sample rule")
        dur_val = answer.get("duration_seconds")
        seg_dur = float(dur_val) if isinstance(dur_val, (int, float)) else len(pcm) / float(parsers.AUDIO_BYTES_PER_SECOND)
        return parsers.ExtractedAudioSegment(
            pcm=pcm,
            sample_rate=parsers.AUDIO_SAMPLE_RATE,
            channels=parsers.AUDIO_CHANNELS,
            sample_width_bytes=parsers.AUDIO_SAMPLE_WIDTH_BYTES,
            duration_seconds=seg_dur,
            eof=bool(answer.get("eof")),
        )

    def extract_audio_path(self, path: Path | str, media_type: str, **kwargs: object) -> parsers.ExtractedAudioSegment | parsers.Absent:
        fd = os.open(str(path), os.O_RDONLY | os.O_CLOEXEC)
        try:
            return self.extract_audio_fd(fd, media_type, **kwargs)  # type: ignore[arg-type]
        finally:
            os.close(fd)

    def extract_images_fd(
        self,
        fd: int,
        media_type: str,
        *,
        max_pages: int = parsers.PNG_EXTRACT_DEFAULT_PAGES,
        only_blank_text: bool = True,
        timeout: float = DIGEST_TIMEOUT_SECONDS + QUEUE_WAIT_SECONDS + REAPER_TIMEOUT_SECONDS + 10,
    ) -> parsers.ExtractedPngPages | parsers.Absent:
        """Ask one fresh digest worker for sanitized EXIF-stripped PNGs; validate wire integrity strictly."""
        answer = self._request(
            fd,
            "extract_images",
            media_type,
            timeout,
            max_pages=int(max_pages),
            only_blank_text=bool(only_blank_text),
        )
        status = answer.get("status")
        if status == "busy":
            raise DigesterBusyError("digest pool busy")
        if status != "ok":
            reason = answer.get("reason") or answer.get("code")
            if status == "refused" or reason not in ABSENT_REASONS:
                reason = "worker-crash"
            detail = answer.get("detail")
            return parsers.Absent(reason=reason, detail=str(detail)[:256] if detail is not None else None)  # type: ignore[arg-type]
        raw_list = answer.get("pngs_b64")
        pages = answer.get("pages")
        if not isinstance(raw_list, list) or not raw_list or not isinstance(pages, int) or pages < 1:
            raise DigesterProtocolError("malformed extract_images metadata")
        pngs: list[bytes] = []
        total = 0
        for item in raw_list:
            if not isinstance(item, str):
                raise DigesterProtocolError("malformed extract_images entry")
            try:
                raw_png = base64.b64decode(item, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise DigesterProtocolError("malformed extract_images base64") from exc
            if not raw_png.startswith(b"\x89PNG\r\n\x1a\n"):
                raise DigesterProtocolError("extract_images entry is not PNG")
            total += len(raw_png)
            if total > parsers.PNG_EXTRACT_MAX_TOTAL_BYTES:
                raise DigesterProtocolError("extract_images total bytes exceeds cap")
            pngs.append(raw_png)
        return parsers.ExtractedPngPages(pages=pages, pngs=tuple(pngs), truncated=bool(answer.get("truncated")))

    def extract_images_path(self, path: Path | str, media_type: str, **kwargs: object) -> parsers.ExtractedPngPages | parsers.Absent:
        fd = os.open(str(path), os.O_RDONLY | os.O_CLOEXEC)
        try:
            return self.extract_images_fd(fd, media_type, **kwargs)  # type: ignore[arg-type]
        finally:
            os.close(fd)

    def status(self, timeout: float = 10.0) -> dict:
        request_id = secrets.token_hex(16)
        raw = self.call_raw(fd=None, payload={"protocol_version": PROTOCOL_VERSION, "request_id": request_id,
                                              "op": "status"}, max_bytes=4096, timeout=timeout)
        return self.validate(raw, request_id=request_id,
                             allowed=frozenset({"protocol_version", "request_id", "status", "retired", "slots"}),
                             max_bytes=4096)


def _int_list(text: str) -> frozenset[int]:
    return frozenset(int(v) for v in text.split(",") if v.strip())


def ocr_start_refusal() -> str | None:
    """Why the supervisor must not start for OCR, or None. The language list must parse; when Tesseract is on the
    workers' PATH every configured language pack and every required pack (parsers.OCR_REQUIRED_PACKS: eng, pol) must
    be installed; when the operator set the languages explicitly, Tesseract itself must be there. A missing pack
    otherwise fails each OCR digest only at run time."""
    langs = parsers.ocr_languages()
    if langs is None:
        return f"{parsers.OCR_LANGS_ENV} is not a language list"
    tesseract_bin = shutil.which("tesseract", path=WORKER_PATH)
    if tesseract_bin is None:
        return f"{parsers.OCR_LANGS_ENV} is set but tesseract is not installed" if os.environ.get(parsers.OCR_LANGS_ENV) else None
    try:
        needed = "+".join(dict.fromkeys([*langs.split("+"), *parsers.OCR_REQUIRED_PACKS]))
        missing = parsers.missing_ocr_languages(tesseract_bin, needed)
    except (OSError, subprocess.SubprocessError):
        return "tesseract --list-langs failed"
    if missing:
        return "the Tesseract language pack is missing for: " + ", ".join(missing)
    return None


def main(argv: list[str] | None = None) -> int:
    env = os.environ.get
    ap = argparse.ArgumentParser(description="relaybrain-digest supervisor")
    ap.add_argument("--socket-dir", default=env("RB_DIGEST_SOCKET_DIR", "/run/relaybrain-digest"))
    ap.add_argument("--work-root", default=env("RB_DIGEST_WORK_ROOT", "/work"))
    ap.add_argument("--uid-base", type=int, default=int(env("DIGEST_UID_BASE", str(DEFAULT_DIGEST_UID_BASE))))
    ap.add_argument("--probe-slots", type=int, default=int(env("RB_DIGEST_PROBE_SLOTS", str(DEFAULT_PROBE_SLOTS))))
    ap.add_argument("--digest-slots", type=int, default=int(env("RB_DIGEST_DIGEST_SLOTS", str(DEFAULT_DIGEST_SLOTS))))
    ap.add_argument("--queue-bound", type=int, default=int(env("RB_DIGEST_QUEUE_BOUND", str(DEFAULT_QUEUE_BOUND))))
    ap.add_argument("--probe-timeout", type=float,
                    default=float(env("RB_DIGEST_PROBE_TIMEOUT", str(PROBE_TIMEOUT_SECONDS))))
    ap.add_argument("--digest-timeout", type=float,
                    default=float(env("RB_DIGEST_DIGEST_TIMEOUT", str(DIGEST_TIMEOUT_SECONDS))))
    ap.add_argument("--forbidden-uids", default=env("RB_DIGEST_FORBIDDEN_UIDS", ""))
    ap.add_argument("--cgroup-root", default=env("RB_DIGEST_CGROUP_ROOT") or None)
    args = ap.parse_args(argv)
    refusal = ocr_start_refusal()
    if refusal is not None:
        sys.stderr.write(f"relaybrain-digest refused configuration: {refusal}\n")
        return 2
    sup = DigesterSupervisor(socket_dir=args.socket_dir, work_root=args.work_root, uid_base=args.uid_base,
                             probe_slots=args.probe_slots, digest_slots=args.digest_slots,
                             queue_bound=args.queue_bound, probe_timeout=args.probe_timeout,
                             digest_timeout=args.digest_timeout, forbidden_uids=_int_list(args.forbidden_uids),
                             cgroup_root=args.cgroup_root)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    sup.start()
    print(json.dumps({"digest": "ready", "slots": len(sup.slot_uids), "retired": sup.retired}), flush=True)
    stop.wait()
    sup.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
