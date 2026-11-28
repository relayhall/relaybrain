"""Host-unit shape of the digester for the escape drill (design 7.3): a NON-ROOT supervisor that holds CAP_SETUID and
CAP_SETGID as AMBIENT capabilities, the way deployment/digest/relaybrain-digest.service starts it (User=<its own
user>, AmbientCapabilities=CAP_SETUID CAP_SETGID, NoNewPrivileges=yes). Never shipped.

    python -I digest_drill_host_shape.py unit   # as root in a container with only SETUID and SETGID

Stage `unit` does what the service manager does: switch to the supervisor uid keeping the two capabilities, put them
in the inheritable and ambient sets, set no-new-privileges, and EXEC stage `supervisor`, which therefore starts
with both capabilities in its ambient, permitted and effective sets. Stage `supervisor` records its own sets, starts
one worker directly from that state (no capability drop: the worker's own fail-closed check is what must stop it),
then starts the real DigesterSupervisor and sends it two fixture requests through DigesterClient: `env` (the worker's
capability sets) and `setuid` (become another slot's uid, the supervisor's, root). It prints one JSON object;
tests/test_digest_escape_drill_live.py (DigestHostShapeCapabilitiesLive) decides pass or fail.
"""
import ctypes
import json
import os
import subprocess
import sys
import time

SUPERVISOR_UID = 900
UID_BASE = 64100
SOCKET_DIR = "/run/relaybrain-digest"
WORK_ROOT = "/work"
DOC = "/tmp/host-shape-doc"
REQUEST = "/tmp/host-shape-request"
CAP_SETGID, CAP_SETUID = 6, 7
PR_SET_KEEPCAPS, PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, PR_SET_NO_NEW_PRIVS = 8, 47, 2, 38


class _Hdr(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _Data(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]


def _caps():
    out = {}
    with open("/proc/thread-self/status") as fh:
        for line in fh:
            key, _, value = line.partition(":")
            if key in ("Uid", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs"):
                out[key] = value.strip()
    return out


def unit():
    libc = ctypes.CDLL(None, use_errno=True)

    def chk(rc, what):
        if rc != 0:
            raise OSError(ctypes.get_errno(), what)
    chk(libc.prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0), "PR_SET_KEEPCAPS")
    os.setgroups([])
    os.setresgid(SUPERVISOR_UID, SUPERVISOR_UID, SUPERVISOR_UID)
    os.setresuid(SUPERVISOR_UID, SUPERVISOR_UID, SUPERVISOR_UID)
    bits = (1 << CAP_SETUID) | (1 << CAP_SETGID)
    data = (_Data * 2)()
    data[0].effective = data[0].permitted = data[0].inheritable = bits
    chk(libc.capset(ctypes.byref(_Hdr(0x20080522, 0)), data), "capset")
    for cap in (CAP_SETUID, CAP_SETGID):
        chk(libc.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0), "PR_CAP_AMBIENT_RAISE")
    chk(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "PR_SET_NO_NEW_PRIVS")
    os.execv(sys.executable, [sys.executable, "-I", os.path.abspath(__file__), "supervisor"])


def _direct_worker(doc_fd):
    """A worker started from the supervisor's inherited state with NO capability drop: it must refuse by itself."""
    line = {"op": "probe", "fd": doc_fd, "media_type": "application/x-rb-drill-setuid",
            "original_filename": json.dumps({"targets": {"sibling": UID_BASE + 1, "supervisor": SUPERVISOR_UID,
                                                         "root": 0}}),
            "timeout": 20}
    # the request line comes from a file through a shell redirect: the worker reads it from stdin
    with open(REQUEST, "w") as fh:
        fh.write(json.dumps(line) + "\n")
    os.chmod(REQUEST, 0o444)
    proc = subprocess.run(("/bin/sh", "-c", f"exec {sys.executable} -I -m relaybrain.digest_worker < {REQUEST}"),
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, pass_fds=(doc_fd,), cwd="/", timeout=60,
                          env={"PATH": "/usr/local/bin:/usr/bin:/bin", "TMPDIR": f"{WORK_ROOT}/0", "LANG": "C.UTF-8"},
                          user=UID_BASE, group=UID_BASE, extra_groups=[], start_new_session=True)
    answer = proc.stdout.decode("utf-8", "replace")
    try:
        answer = json.loads(answer)
    except ValueError:
        pass
    return {"exit": proc.returncode, "answer": answer}


def _vector(client, name, args, doc_fd):
    payload = {"protocol_version": 1, "request_id": os.urandom(8).hex(), "op": "probe",
               "media_type": "application/x-rb-drill-" + name,
               "original_filename": json.dumps(args, separators=(",", ":"))}
    raw = client.call_raw(fd=doc_fd, payload=payload, max_bytes=1 << 20, timeout=120)
    answer = json.loads(raw.decode("utf-8"))
    answer["_bound"] = answer.get("request_id") == payload["request_id"]
    if answer.get("status") == "ok" and isinstance(answer.get("detail"), str):
        answer["findings"] = json.loads(answer["detail"])
    return answer


def _safe(fn):
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        return {"_error": repr(exc)[:300]}


def supervisor():
    from relaybrain import digester

    r = {"supervisor_inherited": _caps()}
    with open(DOC, "wb") as fh:
        fh.write(b"host shape drill input\n")
    os.chmod(DOC, 0o400)
    doc_fd = os.open(DOC, os.O_RDONLY | os.O_CLOEXEC)
    r["direct_worker"] = _safe(lambda: _direct_worker(doc_fd))
    sup = digester.DigesterSupervisor(socket_dir=SOCKET_DIR, work_root=WORK_ROOT, uid_base=UID_BASE,
                                      forbidden_uids=frozenset({64000}))
    try:
        sup.start()
        r["supervisor_after_start"] = _caps()
        client = digester.DigesterClient(sup.socket_path, expected_supervisor_uid=SUPERVISOR_UID)
        r["env"] = _safe(lambda: _vector(client, "env", {}, doc_fd))
        r["setuid"] = _safe(lambda: _vector(client, "setuid", {"targets": {
            "sibling": UID_BASE + 1, "supervisor": SUPERVISOR_UID, "root": 0}}, doc_fd))
        r["status_end"] = _safe(lambda: client.status())
    except Exception as exc:  # noqa: BLE001
        r["_error"] = repr(exc)[:300]
    finally:
        sup.stop()
        os.close(doc_fd)
    print(json.dumps(r, default=str), flush=True)
    time.sleep(0.1)


if __name__ == "__main__":
    {"unit": unit, "supervisor": supervisor}[sys.argv[1]]()
