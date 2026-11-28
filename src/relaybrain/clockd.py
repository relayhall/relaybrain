"""relaybrain-clockd: the one host service of the Solo-Compose profile (D1 §3.1, §3.3).

It takes over the host-side half of what the API unit does in the host-unit profile: the read-only clock helper
(adjtimex modes 0, through the pinned helper), the discipline daemon's state, the boot id and time namespaces, and
the PostgreSQL container's identity through the local Docker socket. It serves them on a Unix socket in a host
directory it owns (mode 0755), bind-mounted read-only into the API container only. The protocol is
foundation/postgres/clockd_protocol.py; the API's side is foundation/postgres/clockd_client.py.

It runs as the core's PUID:PGID with the docker group as its only supplementary group and an empty capability
bounding set (deployment/clockd/relaybrain-clockd.service), never as root. It has no network listener. It refuses
to start, and refuses a resolve, when its uid is a host login account or when a process of its uid runs outside a
container of the allowed compose projects (§3.1): such a process could replace the socket and pass SO_PEERCRED.

Nothing it serves is cached except the newest host sample (refreshed every HOST_INTERVAL by one loop). Every
container inspection is a fresh Docker read plus a live read of /proc/<pid>/stat and /proc/<pid>/ns/time.

    relaybrain-clockd --config /etc/relaybrain-clockd/config.json

Exit codes: 0 after SIGTERM/SIGINT; 3 when the configuration, the socket directory or the account is refused (the
unit does not restart it); anything else is a crash, restarted by the unit.
"""
import argparse
import json
import os
import re
import signal
import socket
import stat
import struct
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from .foundation.postgres import clock_collector as cc
from .foundation.postgres import clockd_protocol as p
from .foundation.postgres.clock_domain import ClockDomainRefused, read_domain

BOOT_ID_FILE = "/proc/sys/kernel/random/boot_id"
HOST_INTERVAL = .05
MAX_CLIENTS = 16
EXCHANGE_SECONDS = 1.0      # a begin/end exchange: end must arrive within this after accept
RESOLVE_SECONDS = 2.0
MAX_CONFIG_BYTES = 16384
NOLOGIN_SHELLS = frozenset(("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"))
PROJECT = re.compile("[a-z0-9][a-z0-9_-]{0,62}")
NAME = re.compile("[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
CONTAINER_IN_CGROUP = re.compile(r"(?:docker-|/docker/)([0-9a-f]{64})(?:\.scope)?(?:/|$)")
LABEL_PROJECT = "com.docker.compose.project"
LABEL_SERVICE = "com.docker.compose.service"
LABEL_NETWORK = "com.docker.compose.network"


class Refused(RuntimeError):
    """Start refused (exit 3): configuration, socket directory or account."""


def log(line):
    try:
        sys.stderr.write("relaybrain-clockd: " + line + "\n")
        sys.stderr.flush()
    except Exception:
        pass


# ---------------------------------------------------------------------------------------------------- configuration

class Config:
    def __init__(self, socket_dir, helper, helper_sha256, project, service, network, projects):
        self.socket_dir = socket_dir
        self.helper = helper
        self.helper_sha256 = helper_sha256
        self.project = project
        self.service = service
        self.network = network
        self.projects = projects

    @property
    def socket_path(self):
        return os.path.join(self.socket_dir, p.SOCKET_NAME)


def load_config(path):
    def need(condition, reason):
        if not condition:
            raise Refused("configuration: " + reason)
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError:
        raise Refused("configuration unreadable") from None
    need(0 < len(raw) <= MAX_CONFIG_BYTES, "size")

    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "duplicate key")
            out[key] = value
        return out
    try:
        d = json.loads(raw, object_pairs_hook=pairs)
    except ValueError:
        raise Refused("configuration JSON") from None
    need(type(d) is dict and set(d) == {"schema_version", "socket_dir", "helper", "helper_sha256", "compose"},
         "keys")
    need(d["schema_version"] == 1 and type(d["schema_version"]) is int, "schema_version")
    for key in ("socket_dir", "helper"):
        value = d[key]
        need(type(value) is str and os.path.isabs(value) and ".." not in value.split("/") and "\0" not in value
             and len(value) <= 1024, key)
    need(type(d["helper_sha256"]) is str and re.fullmatch("[0-9a-f]{64}", d["helper_sha256"]) is not None,
         "helper_sha256")
    compose = d["compose"]
    need(type(compose) is dict and {"project", "service", "network"} <= set(compose)
         <= {"project", "service", "network", "projects"}, "compose keys")
    need(type(compose["project"]) is str and PROJECT.fullmatch(compose["project"]) is not None, "compose.project")
    need(type(compose["service"]) is str and NAME.fullmatch(compose["service"]) is not None, "compose.service")
    need(type(compose["network"]) is str and NAME.fullmatch(compose["network"]) is not None, "compose.network")
    projects = compose.get("projects", [compose["project"]])
    need(type(projects) is list and 1 <= len(projects) <= 8 and compose["project"] in projects
         and all(type(x) is str and PROJECT.fullmatch(x) is not None for x in projects)
         and len(set(projects)) == len(projects), "compose.projects")
    return Config(d["socket_dir"], d["helper"], d["helper_sha256"], compose["project"], compose["service"],
                  compose["network"], tuple(projects))


# ---------------------------------------------------------------------------------------------------- Docker reads

def _docker_json(path, deadline):
    raw = cc.docker_get(path, deadline)
    try:
        return json.loads(raw)
    except ValueError:
        raise cc.ClockUnavailable("docker answer") from None


def _filters(**values):
    return urllib.parse.quote(json.dumps(values, separators=(",", ":"), sort_keys=True), safe="")


def container_labels(container_id, deadline):
    d = _docker_json("/containers/" + container_id + "/json", deadline)
    cc.require(type(d) is dict and d.get("Id") == container_id)
    labels = (d.get("Config") or {}).get("Labels") or {}
    cc.require(type(labels) is dict)
    return labels


def resolve(config, deadline):
    """The one running container with the installer's compose labels, on the installer's compose network:
    (container id, network id, address), or a refusal reason from clockd_protocol.REASONS."""
    try:
        networks = _docker_json("/networks?filters=" + _filters(label=[
            LABEL_PROJECT + "=" + config.project, LABEL_NETWORK + "=" + config.network]), deadline)
        listed = _docker_json("/containers/json?filters=" + _filters(label=[
            LABEL_PROJECT + "=" + config.project, LABEL_SERVICE + "=" + config.service], status=["running"]),
            deadline)
        cc.require(type(networks) is list and type(listed) is list)
        if len(networks) != 1:
            return "network_unresolved"
        network_id = networks[0].get("Id")
        cc.require(type(network_id) is str and p.HEX64.fullmatch(network_id) is not None)
        if not listed:
            return "no_match"
        if len(listed) > 1:
            return "several_matches"
        container_id = listed[0].get("Id")
        cc.require(type(container_id) is str and p.HEX64.fullmatch(container_id) is not None)
        d = _docker_json("/containers/" + container_id + "/json", deadline)
        cc.require(type(d) is dict and d.get("Id") == container_id and d["State"]["Running"] is True)
        labels = d["Config"]["Labels"]
        cc.require(labels.get(LABEL_PROJECT) == config.project and labels.get(LABEL_SERVICE) == config.service)
        attached = [(n.get("NetworkID"), n.get("IPAddress")) for n in d["NetworkSettings"]["Networks"].values()]
        # The primary sits on the installer's internal network only (D1 §3, N11).
        if len(attached) != 1 or attached[0][0] != network_id:
            return "outside_network"
        address = attached[0][1]
        cc.require(type(address) is str and p.ADDRESS.fullmatch(address) is not None)
        return container_id, network_id, address
    except (cc.ClockUnavailable, KeyError, TypeError, AttributeError):
        return "docker_unavailable"


# ---------------------------------------------------------------------------------------------------- the account

def _passwd_entry(uid, passwd):
    for line in Path(passwd).read_text(errors="replace").splitlines():
        fields = line.split(":")
        if len(fields) == 7 and fields[2] == str(uid):
            return fields
    return None


def _uids(status_text):
    for line in status_text.splitlines():
        if line.startswith("Uid:"):
            return set(int(x) for x in line.split()[1:5])
    return set()


def _ppid(status_text):
    for line in status_text.splitlines():
        if line.startswith("PPid:"):
            return int(line.split()[1])
    return 0


def account_refusal(uid, own_pid, container_project, *, passwd="/etc/passwd", shadow="/etc/shadow", proc="/proc"):
    """None when `uid` may run clockd, else a short reason (names and numbers only).

    Refused: a passwd entry with a login shell or a password in it; a readable shadow entry that is not locked; any
    process of that uid (real, effective, saved or filesystem) outside clockd's own process tree that does not run in
    a container whose compose project `container_project(container id)` names as allowed (True)."""
    entry = _passwd_entry(uid, passwd)
    if entry is not None:
        if entry[6] not in NOLOGIN_SHELLS:
            return "login shell"
        if entry[1] not in ("x", "*", "!", "!!", "") and not entry[1].startswith(("!", "*")):
            return "password in passwd"
        try:
            for line in Path(shadow).read_text(errors="replace").splitlines():
                fields = line.split(":")
                if len(fields) >= 2 and fields[0] == entry[0]:
                    if not fields[1].startswith(("!", "*")) and fields[1] != "":
                        return "password set"
        except OSError:
            pass  # unreadable without root: the installer (root) checks it
    statuses = {}
    for name in os.listdir(proc):
        if not name.isdigit():
            continue
        try:
            statuses[int(name)] = Path(proc, name, "status").read_text()
        except OSError:
            continue
    mine = {own_pid}
    changed = True
    while changed:
        changed = False
        for pid, text in statuses.items():
            if pid not in mine and _ppid(text) in mine:
                mine.add(pid)
                changed = True
    for pid, text in sorted(statuses.items()):
        if pid in mine or uid not in _uids(text):
            continue
        try:
            cgroup = Path(proc, str(pid), "cgroup").read_text()
        except OSError:
            continue  # gone
        found = set(CONTAINER_IN_CGROUP.findall(cgroup))
        if len(found) != 1:
            return "process %d of uid %d outside a container" % (pid, uid)
        if container_project(found.pop()) is not True:
            return "process %d of uid %d in a container outside the allowed compose projects" % (pid, uid)
    return None


# ---------------------------------------------------------------------------------------------------- the peer

# SO_PEERPIDFD (Linux 6.5 and later): a pidfd the kernel takes for the connecting process at connect(2). Python 3.12
# has no constant for it; 77 is its value in asm-generic/socket.h. Absent, the accept-time starttime rule binds alone.
SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)
CLK_TCK = os.sysconf("SC_CLK_TCK")


def peer_pid(connection):
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)[0]


def peer_pidfd(connection):
    try:
        raw = connection.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD, struct.calcsize("i"))
    except OSError:
        return None
    fd = struct.unpack("i", raw)[0]
    return fd if fd >= 0 else None


def pidfd_pid(pidfd, fdinfo="/proc/self/fdinfo"):
    for line in Path(fdinfo, str(pidfd)).read_text().splitlines():
        if line.startswith("Pid:"):
            return int(line.split()[1])
    raise cc.ClockUnavailable("pidfd without a pid")


def starttime(proc_root, pid):
    """Field 22 of /proc/<pid>/stat: the process start in clock ticks since boot (the reader's boot clock)."""
    text = Path(proc_root, str(pid), "stat").read_text()
    return int(text[text.rindex(")") + 2:].split()[19])


def accept_ticks(accept_ns, hz=None):
    """CLOCK_BOOTTIME at accept in clock ticks, truncated as the kernel truncates starttime (nsec_to_clock_t):
    rounding up would widen the pid-reuse window to two ticks."""
    return accept_ns * (hz or CLK_TCK) // 1_000_000_000


def peer_domain(pid, accept_ns, *, proc_root="/proc", fdinfo="/proc/self/fdinfo", pidfd=None, hz=None, alive=None):
    """The connecting process is bound to this connection and runs in the host's clock domain, or this raises.

    Bound: its starttime is no later than clockd's accept of the connection (a pid reused after the accept starts
    later) and unchanged after the reads; and, where the kernel gave one, the connector's SO_PEERPIDFD names this
    pid and is still alive after the reads. Domain: clock_domain.read_domain on /proc/<pid> (links equal, zero
    offsets). A second observer next to the API's own check: it can only add refusals."""
    cc.require(type(pid) is int and pid > 0)
    if pidfd is not None:
        cc.require(pidfd_pid(pidfd, fdinfo) == pid)
    before = starttime(proc_root, pid)
    cc.require(before <= accept_ticks(accept_ns, hz))
    read_domain(os.path.join(proc_root, str(pid)))
    cc.require(starttime(proc_root, pid) == before)
    if pidfd is not None:
        (alive or signal.pidfd_send_signal)(pidfd, 0)  # ProcessLookupError once the connector has exited


# ---------------------------------------------------------------------------------------------------- the service

class Clockd:
    def __init__(self, config, *, boot_id_file=BOOT_ID_FILE, collector=None, proc_root="/proc",
                 proc_self="/proc/self"):
        self.config = config
        self.uid = os.geteuid()
        self.boot_id_file = boot_id_file
        self.boot = Path(boot_id_file).read_text().strip()
        self.proc_root = proc_root
        self.proc_self = proc_self
        # clockd's own domain is the host's; its for-children half covers the helper it forks (A1-C1 rule 2).
        try:
            self.namespace, _ = read_domain(proc_self)
        except ClockDomainRefused as refused:
            raise Refused("own clock domain is not the host's (" + refused.reason + ")") from None
        self.collector = collector or cc.HostCollector(config.helper, config.helper_sha256, self.boot)
        self.latest = None
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.slots = threading.BoundedSemaphore(MAX_CLIENTS)
        self.server = None
        self.threads = []

    # host part
    def host_loop(self):
        while not self.stop_event.is_set():
            started = time.monotonic()
            try:
                self.collector.collect()
                last = self.collector.last
                with self.lock:
                    self.latest = last
            except Exception:
                with self.lock:
                    self.latest = None
            self.stop_event.wait(max(0, HOST_INTERVAL - (time.monotonic() - started)))

    def host_part(self):
        with self.lock:
            last = self.latest
        if last is None or time.monotonic_ns() >= last[3]["m0"] + cc.TTL_NS:
            return "host_unavailable"
        unit, invocation, previous, data = last
        return {"daemon": unit, "invocation": invocation, "previous": previous, "sample": data}

    def domain(self):
        """clockd's own domain, re-read: the host's (links equal, zero offsets), its start namespace, same boot."""
        own, _ = read_domain(self.proc_self)
        cc.require(own == self.namespace)
        boot = Path(self.boot_id_file).read_text().strip()
        cc.require(boot == self.boot)
        return boot

    def peer_ok(self, connection, accept_ns):
        """None when the connecting process is bound and in the host's domain, else a short reason code."""
        pidfd = None
        try:
            pidfd = peer_pidfd(connection)
            peer_domain(peer_pid(connection), accept_ns, proc_root=self.proc_root, pidfd=pidfd)
            return None
        except ClockDomainRefused as refused:
            return refused.reason
        except Exception:
            return "unbound"
        finally:
            if pidfd is not None:
                os.close(pidfd)

    def checks(self, connection, accept_ns):
        """(boot id, None) when clockd's own and the peer's domains are the host's, else (None, refusal code)."""
        try:
            boot = self.domain()
        except Exception:
            log("begin refused: own_domain")
            return None, "own_domain"
        why = self.peer_ok(connection, accept_ns)
        if why is not None:
            log("begin refused: peer_domain (" + why + ")")
            return None, "peer_domain"
        return boot, None

    def inspect(self, container_id):
        """A fresh Docker read of the container plus live /proc reads of its main process."""
        try:
            captured = time.monotonic_ns()
            deadline = time.monotonic() + cc.TTL_NS / 1e9
            d = json.loads(cc.inspect_local(container_id, deadline))
            cc.require(type(d) is dict and d["Id"] == container_id and d["State"]["Running"] is True)
            # Only the installer's primary: clockd is no Docker read oracle for whatever id a client names.
            labels = d["Config"]["Labels"]
            cc.require(labels.get(LABEL_PROJECT) == self.config.project
                       and labels.get(LABEL_SERVICE) == self.config.service)
            pid = d["State"]["Pid"]
            cc.require(type(pid) is int and pid > 0)
            networks = sorted([n["NetworkID"], n["IPAddress"]] for n in d["NetworkSettings"]["Networks"].values())
            ns = os.readlink("/proc/" + str(pid) + "/ns/time")
            text = Path("/proc/" + str(pid) + "/stat").read_text()
            starttime = text[text.rindex(")") + 2:].split()[19]
            self.domain()
            return p.check_inspection({"captured_ns": captured, "id": container_id, "networks": networks,
                                       "pid": pid, "starttime": starttime, "started_at": d["State"]["StartedAt"],
                                       "time_ns": ns})
        except Exception:
            return "inspection_failed"

    def container_project(self, container_id):
        try:
            labels = container_labels(container_id, time.monotonic() + RESOLVE_SECONDS)
        except Exception:
            return False
        return labels.get(LABEL_PROJECT) in self.config.projects

    def account(self):
        return account_refusal(self.uid, os.getpid(), self.container_project)

    # one connection
    def handle(self, connection, accept_ns=None):
        deadline = time.monotonic() + EXCHANGE_SECONDS
        buffer = bytearray()
        try:
            if p.peer_uid(connection) != self.uid:
                p.send(connection, p.refusal("peer_refused"), deadline)
                return
            request = p.receive(connection, deadline, buffer)
            cc.require(not buffer)
            op = request.get("op")
            if op == "resolve" and set(request) == {"v", "op"}:
                deadline = time.monotonic() + RESOLVE_SECONDS
                refused = self.account()
                if refused is not None:
                    log("resolve refused: account (" + refused + ")")
                    p.send(connection, p.refusal("account_refused"), deadline)
                    return
                found = resolve(self.config, deadline)
                if type(found) is str:
                    log("resolve refused: " + found)
                    p.send(connection, p.refusal(found), deadline)
                    return
                container, network, address = found
                p.send(connection, {"v": p.VERSION, "ok": True, "op": "resolve", "container": container,
                                    "network": network, "address": address}, deadline)
                return
            if op != "begin" or set(request) != {"v", "op", "container"} or type(request["container"]) is not str \
                    or p.HEX64.fullmatch(request["container"]) is None:
                p.send(connection, p.refusal("bad_request"), deadline)
                return
            container = request["container"]
            boot, refused = self.checks(connection, accept_ns)
            if refused is not None:
                p.send(connection, p.refusal(refused), deadline)
                return
            p.send(connection, {"v": p.VERSION, "ok": True, "op": "begin", "boot_id": boot, "domain": "host",
                                "peer_domain": "host", "host": self.host_part(),
                                "inspection": self.inspect(container)}, deadline)
            request = p.receive(connection, deadline, buffer)
            cc.require(not buffer and set(request) == {"v", "op"} and request["op"] == "end")
            boot, refused = self.checks(connection, accept_ns)
            if refused is not None:
                p.send(connection, p.refusal(refused), deadline)
                return
            p.send(connection, {"v": p.VERSION, "ok": True, "op": "end", "domain": "host", "peer_domain": "host",
                                "inspection": self.inspect(container)}, deadline)
        except Exception:
            pass  # the client sees a closed socket: its sample fails
        finally:
            try:
                connection.close()
            except OSError:
                pass

    def _run_one(self, connection, accept_ns):
        try:
            self.handle(connection, accept_ns)
        finally:
            self.slots.release()

    def bind(self):
        directory = self.config.socket_dir
        try:
            info = os.lstat(directory)
        except OSError:
            raise Refused("socket directory missing") from None
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.uid or stat.S_IMODE(info.st_mode) != 0o755:
            raise Refused("socket directory must be a directory owned by this uid, mode 0755")
        path = self.config.socket_path
        try:
            existing = os.lstat(path)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if not stat.S_ISSOCK(existing.st_mode) or existing.st_uid != self.uid:
                raise Refused("socket path is taken")
            os.unlink(path)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            server.bind(path)
        finally:
            os.umask(old)
        server.listen(64)
        server.settimeout(.2)
        self.server = server
        return server

    def serve(self):
        thread = threading.Thread(target=self.host_loop, name="clockd-host", daemon=True)
        thread.start()
        self.threads.append(thread)
        server = self.server or self.bind()
        while not self.stop_event.is_set():
            try:
                connection, _ = server.accept()
                accept_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            except socket.timeout:
                continue
            except OSError:
                if self.stop_event.is_set():
                    break
                raise
            if not self.slots.acquire(blocking=False):
                try:
                    p.send(connection, p.refusal("busy"), time.monotonic() + .05)
                except Exception:
                    pass
                connection.close()
                continue
            threading.Thread(target=self._run_one, args=(connection, accept_ns), name="clockd-client",
                             daemon=True).start()

    def stop(self):
        self.stop_event.set()
        if self.server is not None:
            try:
                self.server.close()
            finally:
                try:
                    os.unlink(self.config.socket_path)
                except OSError:
                    pass


def main(argv=None):
    parser = argparse.ArgumentParser(description="RelayBrain host clock evidence service (Solo-Compose profile)")
    parser.add_argument("--config", required=True)
    args = parser.parse_args(argv)
    try:
        if os.geteuid() == 0:
            raise Refused("runs as root: run it as the core's PUID:PGID with the docker group")
        config = load_config(args.config)
        service = Clockd(config)
        refused = service.account()
        if refused is not None:
            raise Refused("account: " + refused)
        service.bind()
    except Refused as error:
        log("refused to start: " + str(error))
        sys.exit(3)
    except cc.ClockUnavailable:
        log("refused to start: clock helper or time namespace unusable")
        sys.exit(3)

    def stop(_signum, _frame):
        service.stop_event.set()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log("serving on " + config.socket_path)
    try:
        service.serve()
    finally:
        service.stop()
    sys.exit(0)


if __name__ == "__main__":
    main()
