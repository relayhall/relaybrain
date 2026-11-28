"""The API side of the rootful clockd drill (tests/test_clockd_rootful_live.py), run in an API-shaped container (or a
process the drill places in its own time namespace). Prints one JSON object on stdout; never a password or the DSN.
Every answer records this process's own clock-domain facts (both links and the raw offsets text).

    python clockd_live_client.py resolve
    python clockd_live_client.py sample <seconds> <interval> [<container> <network> <address>]
    python clockd_live_client.py raw-begin <container>
        the raw protocol: one begin, the answer printed. It bypasses the API-side domain check ON PURPOSE, so that
        clockd's own peer read is what refuses (drill c-peer). This seam exists only in this test client, never as a
        switch in ClockdEvidence.
    python clockd_live_client.py children-differ <seconds> <interval> <container> <network> <address>
        (root with CAP_SYS_ADMIN and CAP_SYS_TIME) unshare a time namespace for children and write `monotonic 3600`
        into it without forking, then sample: its own namespace now differs from its for-children one.
    python clockd_live_client.py trap <mode> <args...>
        (root, inside a `monotonic 3600` namespace) unshare a new for-children namespace and write zero offsets into
        it, so the offsets file reads zero while this process's own clock is +3600 s; then run <mode> (sample or
        raw-begin) as the drill uid, kept dumpable so that clockd may read it.
    python clockd_live_client.py exec-launch <uid> <gid> <seconds> <interval> <container> <network> <address>
        (root) unshare, write `monotonic 500`, then exec setpriv into a plain `sample` client: after execve the
        client's own namespace is the offset one (D1 amendment A1, F2a).

Environment: RB_CLOCKD_SOCKET, RB_CLOCKD_UID, RB_CLOCKD_ADDRESS, RB_CLOCKD_SRC (the relaybrain source to import),
RB_CLOCKD_DSN (a libpq keyword string for the disposable test primary; only for the sampling modes),
RB_CLOCKD_DROP (uid:gid the trap mode drops to).
"""
import ctypes
import json
import os
import socket
import sys
import time

sys.path.insert(0, os.environ.get("RB_CLOCKD_SRC", "/app/src"))

from relaybrain.foundation.postgres import clockd_protocol as p  # noqa: E402
from relaybrain.foundation.postgres.clock_collector import primary_sql_receipt  # noqa: E402
from relaybrain.foundation.postgres.clockd_client import ClockdEvidence  # noqa: E402

BOOT_ID = "/proc/sys/kernel/random/boot_id"
CLONE_NEWTIME = 0x80
PR_SET_DUMPABLE = 4
LIBC = ctypes.CDLL(None, use_errno=True)


def own_domain_facts():
    facts = {}
    for key, path in (("time", "/proc/self/ns/time"), ("time_for_children", "/proc/self/ns/time_for_children")):
        try:
            facts[key] = os.readlink(path)
        except OSError as error:
            facts[key] = "unreadable:" + type(error).__name__
    try:
        facts["offsets"] = open("/proc/self/timens_offsets", "rb").read().decode("ascii", "replace")
    except OSError as error:
        facts["offsets"] = "unreadable:" + type(error).__name__
    facts["monotonic_s"] = int(time.monotonic())
    return facts


def unshare_time_for_children(monotonic, boottime):
    if LIBC.unshare(CLONE_NEWTIME) != 0:
        raise OSError(ctypes.get_errno(), "unshare(CLONE_NEWTIME)")
    fd = os.open("/proc/self/timens_offsets", os.O_WRONLY)
    try:
        # unbuffered: a refused write raises here instead of vanishing in a buffered close
        os.write(fd, ("monotonic %d 0\nboottime %d 0\n" % (monotonic, boottime)).encode("ascii"))
    finally:
        os.close(fd)


def drop_to(uid, gid):
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    # a uid change without exec leaves the process non-dumpable, which would deny clockd's /proc read
    LIBC.prctl(PR_SET_DUMPABLE, 1, 0, 0, 0)


def evidence():
    boot = open(BOOT_ID).read().strip()
    return ClockdEvidence(os.environ["RB_CLOCKD_SOCKET"], int(os.environ["RB_CLOCKD_UID"]), boot,
                          os.environ["RB_CLOCKD_ADDRESS"])


def error_name(error):
    return type(error).__name__ + (":" + error.reason if hasattr(error, "reason") else "")


def resolve():
    try:
        e = evidence()
        primary = e.collect()
        return {"ok": True, "primary": list(primary), "domain": e.identity.split("|", 1)[1]}
    except Exception as error:
        return {"ok": False, "error": error_name(error)}


def raw_begin(container):
    """One begin on the raw protocol, the answer as clockd sent it (no API-side check)."""
    deadline = time.monotonic() + 2
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.settimeout(2)
        connection.connect(os.environ["RB_CLOCKD_SOCKET"])
        p.send(connection, {"v": p.VERSION, "op": "begin", "container": container}, deadline)
        answer = p.receive(connection, deadline, bytearray())
        if answer.get("ok") is True:
            p.send(connection, {"v": p.VERSION, "op": "end"}, deadline)
            answer = {"v": answer["v"], "ok": True, "op": answer["op"], "domain": answer.get("domain"),
                      "peer_domain": answer.get("peer_domain")}
        return {"answer": answer}
    except Exception as error:
        return {"answer": None, "error": error_name(error)}
    finally:
        connection.close()


def percentile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(q * len(ordered)))]


def sample(seconds, interval, pinned):
    import psycopg
    out = {"ok": 0, "failures": {}, "attempts": 0, "ok_times": [], "latency_ms": [], "begins_answered": 0}
    try:
        e = evidence()
        out["domain"] = e.identity.split("|", 1)[1]
        if pinned:
            e.primary = tuple(pinned)
        else:
            e.collect()
        out["primary"] = list(e.primary)
    except Exception as error:
        out["setup_error"] = error_name(error)
        return out
    dsn = os.environ["RB_CLOCKD_DSN"]
    connection = None
    postmaster = None
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        started = time.monotonic()
        out["attempts"] += 1
        try:
            if connection is None or connection.closed or connection.broken:
                connection = psycopg.connect(dsn, autocommit=False, connect_timeout=2)
                if postmaster is None:
                    postmaster = primary_sql_receipt(connection).postmaster  # pinned once, as the entrypoint does
            host, primary = e.sample(*e.primary, postmaster, connection)
            out["begins_answered"] += 1
            if host.synchronized and primary.synchronized:
                out["ok"] += 1
                out["ok_times"].append(time.time())
                out["latency_ms"].append((time.monotonic() - started) * 1000)
            else:
                out["failures"]["unsynchronized"] = out["failures"].get("unsynchronized", 0) + 1
        except Exception as error:
            if hasattr(error, "clock_host"):
                out["begins_answered"] += 1
                # The host part was valid and only the primary failed: say whether the primary reachable now is
                # another incarnation than the pinned one (the receipt pin, D1 §3.3), once.
                if "postmaster_differs" not in out and connection is not None and not connection.closed:
                    try:
                        out["postmaster_differs"] = primary_sql_receipt(connection).postmaster != postmaster
                    except Exception:
                        pass
            name = error_name(error)
            out["failures"][name] = out["failures"].get(name, 0) + 1
            if isinstance(error, psycopg.Error) and connection is not None:
                try:
                    connection.close()
                except Exception:
                    pass
                connection = None
                time.sleep(.05)
        time.sleep(max(0, interval - (time.monotonic() - started)))
    out["postmaster_pinned"] = postmaster is not None
    latency = out.pop("latency_ms")
    out["latency_ms_p50"] = percentile(latency, .5)
    out["latency_ms_p99"] = percentile(latency, .99)
    out["latency_ms_max"] = max(latency) if latency else None
    times = out["ok_times"]
    out["max_ok_gap_s"] = max((b - a for a, b in zip(times, times[1:])), default=None)
    out["first_ok"] = times[0] if times else None
    out["last_ok"] = times[-1] if times else None
    del out["ok_times"]
    return out


def run(argv):
    mode = argv[0]
    if mode == "resolve":
        return resolve()
    if mode == "raw-begin":
        return raw_begin(argv[1])
    if mode == "sample":
        return sample(float(argv[1]), float(argv[2]), argv[3:6] if len(argv) >= 6 else None)
    if mode == "children-differ":
        unshare_time_for_children(3600, 0)
        return sample(float(argv[1]), float(argv[2]), argv[3:6])
    if mode == "trap":
        unshare_time_for_children(0, 0)
        uid, gid = (int(x) for x in os.environ["RB_CLOCKD_DROP"].split(":"))
        drop_to(uid, gid)
        return run(argv[1:])
    if mode == "exec-launch":
        unshare_time_for_children(500, 0)
        uid, gid = argv[1], argv[2]
        os.execv("/usr/bin/setpriv", ["setpriv", "--reuid", uid, "--regid", gid, "--clear-groups", sys.executable,
                                      "-I", os.path.abspath(__file__), "sample", *argv[3:]])
    raise SystemExit("unknown mode " + mode)


def main(argv):
    result = run(argv)
    result["self_domain"] = own_domain_facts()
    sys.stdout.write(json.dumps(result) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
