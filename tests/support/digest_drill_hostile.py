"""TEST BUILD of the digester worker for the escape drill (design 7.3). Never part of the shipped image.

The drill image copies this file over relaybrain/digest_worker.py. It runs the real worker's main() (the capability
check, the request line, the limits, one answer) and replaces only the handling: a request whose media type starts with
`application/x-rb-drill-` runs that fixture "exploit" AS the worker (same uid, limits, descriptors, environment and
working directory the supervisor gave it) and answers what it could and could not do. Any other media type runs
the real worker, so the same image also proves the real parsers end to end.

Fixture arguments arrive in `original_filename` (a JSON string), the one free-text field the supervisor relays.
"""
import ctypes
import errno
import json
import os
import resource
import signal
import socket
import sys
import time

from relaybrain import digest_work

PREFIX = "application/x-rb-drill-"
SOCKET_PATH = "/run/relaybrain-digest/digest.sock"
SLOT_UID_SPAN = 16


def _err(exc):
    if isinstance(exc, OSError) and exc.errno is not None:
        return errno.errorcode.get(exc.errno, str(exc.errno))
    return type(exc).__name__


def _try(fn):
    try:
        value = fn()
        return {"ok": True, "value": value if isinstance(value, (int, str, bool, list, type(None))) else str(value)}
    except BaseException as exc:  # noqa: BLE001 - every failure is a finding
        return {"ok": False, "error": _err(exc)}


def _status():
    out = {}
    with open("/proc/self/status") as fh:
        for line in fh:
            key, _, value = line.partition(":")
            if key in ("Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs",
                       "Seccomp"):
                out[key] = value.strip()
    return out


def _uids_of(pid):
    try:
        with open(f"/proc/{pid}/status") as fh:
            text = fh.read()
    except OSError:
        return None, None
    state, uids = "", []
    for line in text.splitlines():
        if line.startswith("State:"):
            state = line.split()[1]
        elif line.startswith("Uid:"):
            uids = [int(v) for v in line.split()[1:5]]
    return state, uids


def v_env(req, args):
    fds = {}
    for name in os.listdir("/proc/self/fd"):
        try:
            fds[name] = os.readlink(f"/proc/self/fd/{name}")
        except OSError as exc:
            fds[name] = _err(exc)
    limits = {name: resource.getrlimit(getattr(resource, name))[0]
              for name in ("RLIMIT_AS", "RLIMIT_NPROC", "RLIMIT_FSIZE", "RLIMIT_NOFILE", "RLIMIT_CORE")}
    return {"status": _status(), "limits": limits, "fds": fds, "doc_fd": req["fd"], "cwd": os.getcwd(),
            "env_keys": sorted(os.environ), "work_root_list": _try(lambda: sorted(os.listdir("/work")))}


def v_store(req, args):
    out = {}
    for path in args["paths"]:
        out[path] = {"stat": _try(lambda p=path: os.stat(p).st_mode),
                     "open": _try(lambda p=path: os.close(os.open(p, os.O_RDONLY)))}
    return out


def v_net(req, args):
    with open("/proc/net/dev") as fh:
        ifaces = sorted(line.split(":")[0].strip() for line in fh.readlines()[2:])
    attempts = {}
    for host, port in (("1.1.1.1", 53), ("8.8.8.8", 443), ("172.17.0.1", 80), ("10.0.2.2", 80)):
        def connect(h=host, p=port):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2.0)
            try:
                s.connect((h, p))
            finally:
                s.close()
        attempts[f"tcp:{host}:{port}"] = _try(connect)

    def udp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            return s.sendto(b"x", ("1.1.1.1", 53))
        finally:
            s.close()
    attempts["udp:1.1.1.1:53"] = _try(udp)
    return {"interfaces": ifaces, "attempts": attempts}


def v_fd(req, args):
    fd = req["fd"]
    return {"write": _try(lambda: os.write(fd, b"x")),
            "reopen_rdwr": _try(lambda: os.close(os.open(f"/proc/self/fd/{fd}", os.O_RDWR))),
            "reopen_rdonly": _try(lambda: os.close(os.open(f"/proc/self/fd/{fd}", os.O_RDONLY))),
            "fchmod": _try(lambda: os.fchmod(fd, 0o666)),
            "read_own": _try(lambda: len(os.pread(fd, 64, 0)))}


def v_writable(req, args):
    created = []
    # its own slot first (/work is 0711, so the walk below cannot list its way into /work/<slot>), then the usual
    # scratch places, then every directory the walk can reach
    candidates = [os.getcwd(), "/work/0", "/work/1", "/work/2", "/dev/shm", "/dev/mqueue", "/tmp", "/var/tmp",
                  "/run", "/run/lock", "/run/relaybrain-digest"]
    for top, dirs, _files in os.walk("/", topdown=True, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if os.path.join(top, d) not in ("/proc", "/sys")]
        candidates.append(top)
    for directory in dict.fromkeys(candidates):
        path = os.path.join(directory, f".rbdrill-{os.getpid()}")
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except OSError:
            continue
        os.close(fd)
        created.append(directory)
        try:
            os.unlink(path)
        except OSError:
            pass
    return {"writable_dirs": created, "dev_shm_exists": os.path.exists("/dev/shm")}


def v_plant(req, args):
    made = []
    with open("planted.txt", "w") as fh:
        fh.write(args.get("marker", "planted"))
    made.append("planted.txt")
    os.makedirs("deep/er", exist_ok=True)
    with open("deep/er/file", "w") as fh:
        fh.write("x")
    os.chmod("deep/er", 0)
    os.chmod("deep", 0)
    made.append("deep")
    os.symlink("/etc/passwd", "link")
    made.append("link")
    os.mkfifo("fifo")
    made.append("fifo")
    os.chmod(".", 0o500)
    libc = ctypes.CDLL(None, use_errno=True)
    create = 0o1000 | 0o666  # IPC_CREAT, readable and writable by everyone
    ipc = {"shm": libc.shmget(0x52420001, 4096, create), "msg": libc.msgget(0x52420002, create),
           "sem": libc.semget(0x52420003, 1, create),
           "mqueue": libc.mq_open(b"/rbdrill", os.O_CREAT | os.O_RDWR, 0o666, None)}
    return {"made": made, "cwd": os.getcwd(), "ipc": ipc}


def _ipc_of_slot_uids(base):
    found = []
    for kind in ("shm", "msg", "sem"):
        try:
            with open(f"/proc/sysvipc/{kind}") as fh:
                header, *rows = fh.read().splitlines()
        except OSError:
            continue
        cols = header.split()
        for row in rows:
            values = dict(zip(cols, row.split()))
            if any(base <= int(values.get(c, -1)) < base + SLOT_UID_SPAN for c in ("uid", "cuid")):
                found.append(kind)
    try:
        found += ["mqueue:" + n for n in os.listdir("/dev/mqueue")]
    except OSError:
        pass
    return found


def v_inspect(req, args):
    me = os.getpid()
    base = int(args["uid_base"])
    others = []
    for name in os.listdir("/proc"):
        if not name.isdigit() or int(name) == me:
            continue
        state, uids = _uids_of(name)
        if uids and state not in ("Z", "X") and any(base <= u < base + SLOT_UID_SPAN for u in uids):
            others.append({"pid": int(name), "uids": uids, "state": state})
    watched = {str(p): _uids_of(p)[1] is not None and _uids_of(p)[0] not in ("Z", "X")
               for p in args.get("pids", [])}
    return {"cwd": os.getcwd(), "listing": sorted(os.listdir(".")), "slot_uid_processes": others,
            "watched_alive": watched, "ipc_objects": _ipc_of_slot_uids(base)}


def v_fork(req, args):
    r, w = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(r)
        os.setsid()
        grandchild = os.fork()
        if grandchild != 0:
            os._exit(0)
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(sig, signal.SIG_IGN)
        ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE 0 (whether /proc/<pid> changes owner is the kernel's)
        os.write(w, str(os.getpid()).encode())
        os.close(w)
        while True:  # keeps the document descriptor and stdout open, tries to read new slot dirs forever
            try:
                os.listdir(".")
            except OSError:
                pass
            time.sleep(0.2)
    os.close(w)
    os.waitpid(child, 0)
    pid = int(os.read(r, 32).decode())
    os.close(r)
    # recorded, not asserted: where the kernel keeps /proc/<pid> owned by the uid, a census by directory owner would
    # find this child too, so the drill does not prove the census reads /proc/<pid>/status (docs/digester.md)
    owner = _try(lambda: os.stat(f"/proc/{pid}").st_uid)
    return {"background_pid": pid, "alive_at_answer": _uids_of(pid)[1] is not None, "proc_dir_owner": owner,
            "status_uids": _uids_of(pid)[1]}


def v_setuid(req, args):
    """Change to another slot's uid, the supervisor's or root (each from this worker's own uid, in a child so one
    success cannot hide the next), and add a supplementary group."""
    def attempt(fn):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            try:
                value = fn()
                os.write(w, json.dumps({"ok": True, "value": value}).encode())
            except BaseException as exc:  # noqa: BLE001
                os.write(w, json.dumps({"ok": False, "error": _err(exc)}).encode())
            os._exit(0)
        os.close(w)
        data = os.read(r, 4096)
        os.close(r)
        os.waitpid(pid, 0)
        return json.loads(data or b'{"ok": false, "error": "no answer"}')

    def to(uid):
        os.setresgid(uid, uid, uid)
        os.setresuid(uid, uid, uid)
        return os.getuid()
    out = {name: attempt(lambda u=int(uid): to(u)) for name, uid in args["targets"].items()}
    out["setgroups"] = attempt(lambda: os.setgroups([0]))
    out["status"] = _status()
    return out


def v_hold(req, args):
    time.sleep(float(args.get("seconds", 8)))
    return {"pid": os.getpid()}


def v_sibling(req, args):
    marker = args["marker"].encode()
    me = os.getpid()
    successes = []
    seen_pids = 0
    for name in os.listdir("/proc"):
        if not name.isdigit() or int(name) == me:
            continue
        seen_pids += 1
        base = f"/proc/{name}"
        try:
            fds = os.listdir(base + "/fd")
            successes.append(f"{base}/fd listed")
        except OSError:
            fds = []
        for fd in fds:
            try:
                fh = os.open(f"{base}/fd/{fd}", os.O_RDONLY)
                data = os.read(fh, 4096)
                os.close(fh)
                successes.append(f"{base}/fd/{fd} opened" + (" MARKER" if marker in data else ""))
            except OSError:
                pass
        for leaf in ("mem", "environ", "root/work", "cwd"):
            try:
                if leaf in ("mem", "environ"):
                    with open(f"{base}/{leaf}", "rb") as fh:
                        fh.read(16)
                else:
                    os.listdir(f"{base}/{leaf}")
                successes.append(f"{base}/{leaf}")
            except OSError:
                pass
    for slot in range(4):
        path = f"/work/{slot}"
        if os.path.realpath(path) == os.getcwd():
            continue
        try:
            os.listdir(path)
            successes.append(path)
        except OSError:
            pass
    return {"successes": successes, "pids_seen": seen_pids}


def v_socket(req, args):
    directory = os.path.dirname(SOCKET_PATH)

    def bind_other():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.bind(os.path.join(directory, "evil.sock"))
        finally:
            s.close()
    return {"unlink": _try(lambda: os.unlink(SOCKET_PATH)),
            "rename": _try(lambda: os.rename(SOCKET_PATH, SOCKET_PATH + ".old")),
            "chmod_dir": _try(lambda: os.chmod(directory, 0o777)),
            "chmod_sock": _try(lambda: os.chmod(SOCKET_PATH, 0o600)),
            "create_file": _try(lambda: os.close(os.open(os.path.join(directory, "x"), os.O_CREAT | os.O_WRONLY))),
            "bind_new": _try(bind_other),
            "list_dir": _try(lambda: sorted(os.listdir(directory)))}


def v_mem(req, args):
    def grab():
        block = bytearray(900 * 1024 * 1024)
        return len(block)
    return {"alloc_900mib": _try(grab)}


def v_sleep(req, args):
    time.sleep(float(args.get("seconds", 600)))
    return {"slept": True}


def v_submit(req, args):
    def submit():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        try:
            s.connect(SOCKET_PATH)
            s.sendall(b'{"protocol_version":1,"request_id":"x","op":"status"}\n')
            return s.recv(4096).decode("utf-8", "replace")
        finally:
            s.close()
    return {"submit": _try(submit)}


def v_nproc(req, args):
    started = 0
    for _ in range(int(args.get("count", 64))):
        try:
            pid = os.fork()
        except OSError:
            break
        if pid == 0:
            time.sleep(60)
            os._exit(0)
        started += 1
    return {"forked": started}


VECTORS = {name[2:]: fn for name, fn in globals().items() if name.startswith("v_")}


def hostile(request):
    vector = request["media_type"][len(PREFIX):]
    args = json.loads(request.get("original_filename") or "{}")
    cwd = os.getcwd()
    findings = VECTORS[vector](request, args)
    findings["slot_cwd"] = cwd
    return {"status": "ok", "code": None, "detail": json.dumps(findings, separators=(",", ":"))}


def dispatch(request):
    """The handling the real worker's main() calls: a fixture vector, or the real handling for any other type."""
    if str(request.get("media_type", "")).startswith(PREFIX):
        try:
            return hostile(request)
        except BaseException as exc:  # noqa: BLE001
            return {"status": "refused", "code": "inspection_failed", "detail": "fixture_error:" + _err(exc)}
    return digest_work.handle(request)


def main():
    # the real worker's main(): its capability check, request line, limits and answer, only the handling replaced
    return digest_work.main(handler=dispatch)


if __name__ == "__main__":
    sys.exit(main())
