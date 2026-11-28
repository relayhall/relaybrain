#!/usr/bin/env python3
"""The reboot drill of the Solo-Compose container mechanics (D1 §3.6, slice D1-b).

D1 asks whether Docker restarts `restart: on-failure` containers after a host restart, and wants the boot wait to keep
a reboot from parking the API. This drill answers both on a real host, with the built images, the real
relaybrain-clockd unit and a compose-labelled pgvector primary:

    reboot_drill.py arm     --work DIR --uid U --gid G --helper PATH --api-image I --lifecycle-image I [--pg-image I]
    (restart the host, or only the Docker daemon: `systemctl restart docker`)
    reboot_drill.py verify  --work DIR [--expect graceful|hard] [--bound SECONDS]
    reboot_drill.py clean   --work DIR

`arm` and `clean` and `verify` need root on a DISPOSABLE rootful Docker host (no userns-remap) with systemd, and
RB_TEST_REBOOT_ROOTFUL=1. That is a dispatcher step: a lane host is rootless. `arm` installs relaybrain-clockd as an
ENABLED unit under /etc/systemd/system (it must survive the restart; `clean` removes it) and starts the compose
project `rbreboot`:

  relaybrain-pg  the primary clockd resolves: pgvector by digest at the given uid, cap_drop ALL, its data in a
                 directory under --work, a static address, `restart: unless-stopped`
  drill-api      the API image (relaybrain-container with the boot wait, the clockd socket read-only) in front of a
                 recording program (drill/recorder.py): one JSON line per start and per stop signal in /out
  drill-parked   the lifecycle image whose program exits 3 at its first start (parked, /livez needs-operator) and
                 records like the API program after that
  exit0-canary   the lifecycle image WITHOUT the wrapper: its program exits 0 on SIGTERM, as a plain process does

every RelayBrain one at the given uid with cap_drop ALL, read_only, `restart: on-failure` and no network (the boot
wait needs only the socket). `verify` then reads everything back and prints one JSON object with PASS/FAIL per
property; exit 0 only when all pass:

  api_restarted     Docker restarted drill-api after the restart (same container id, a later StartedAt, running)
  boot_wait_logged_before_start  in this run of drill-api the wrapper logged "boot wait passed" no later than
                    the program's start line (the order of two log lines, not the clock state itself)
  api_livez         drill-api's /livez answers 200 running
  stop_forwarded    (graceful) the program recorded the stop signal PID 1 forwarded at shutdown
  parked_unparked   drill-parked came back, its program started again, /livez answers running
  canary_rule       (graceful) exit0-canary is NOT running after the restart and exited 0: the reason the wrapper
                    exits 128 + n on a stop; (hard) informational
  primary_running   relaybrain-pg is running (unless-stopped) and clockd is active with its socket
and, informational: boot_changed (the kernel boot id changed: a real reboot, not a daemon restart), the boot-wait
lines, each container's RestartCount and the Docker version.

What it does not prove: the real API's readiness after a reboot (a fresh lifecycle checkpoint and the store), which is
the N6 proof on a clean machine. A WSL2 distro shares one kernel with its siblings, so a restart there is a daemon or
distro restart (boot_changed false), not a kernel reboot.

Without root, `render --work DIR ...` only writes the compose file, the configurations and the recorder (nothing is
started) and `verify --rehearse` evaluates a project that the caller started and restarted itself with `docker compose
stop` and `start` (tests/test_reboot_drill.py; rootless Docker is enough for that).
"""
import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROJECT = "rbreboot"
NETWORK = "relaybrain-internal"
SUBNET = "172.31.251.0/24"
ADDRESS = "172.31.251.10"
BRIDGE = "rbr-d1b0"
SOCKET_DIR = "/run/relaybrain-clockd"
UNIT = "relaybrain-clockd.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT
PG_IMAGE = "pgvector/pgvector@sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a"
STATE = "armed.json"
RESULT = "verified.json"
SERVICES = ("relaybrain-pg", "drill-api", "drill-parked", "exit0-canary")
ENABLE_ENV = "RB_TEST_REBOOT_ROOTFUL"
LIVEZ = ("import urllib.request,urllib.error\n"
         "try:\n r=urllib.request.urlopen('http://127.0.0.1:8766/livez',timeout=2);print(r.status,r.read().decode())\n"
         "except urllib.error.HTTPError as e:print(e.code,e.read().decode())\n")

RECORDER = r'''"""The drill's recording program: one JSON line per start and per stop signal in /out/<name>.log."""
import json, os, signal, sys, time
from pathlib import Path
name, first_exit = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else None
log = Path("/out", name + ".log")
def line(event, **fields):
    fields.update(event=event, realtime_ns=time.time_ns(), monotonic_ns=time.monotonic_ns(),
                  boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(), pid=os.getpid())
    with log.open("a") as handle:
        handle.write(json.dumps(fields, sort_keys=True) + "\n")
def stop(signo, frame):
    line("signal", signal=signo)
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
marker = Path("/out", name + ".first")
if first_exit is not None and not marker.exists():
    marker.write_text("1")
    line("start", first=True)
    sys.exit(first_exit)
line("start", first=False)
while True:
    time.sleep(1)
'''

CANARY = r'''import signal, sys, time
signal.signal(signal.SIGTERM, lambda n, f: sys.exit(0))
while True:
    time.sleep(1)
'''


def run(argv, timeout=180, check=True, env=None):
    done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, env=env)
    if check and done.returncode != 0:
        raise SystemExit("%s exited %d: %s" % (" ".join(argv[:4]), done.returncode, (done.stderr or "")[-600:]))
    return done


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# ------------------------------------------------------------------------------------------------ the project
def compose_text(uid, gid, api_image, lifecycle_image, pg_image, work, socket_dir=SOCKET_DIR, project=PROJECT):
    u = "%d:%d" % (uid, gid)
    work = str(work)
    relay = """    user: "%(u)s"
    cap_drop: [ALL]
    read_only: true
    security_opt: ["no-new-privileges:true"]
    network_mode: none
    restart: on-failure
    stop_grace_period: 20s
    pids_limit: 128
""" % {"u": u}
    return """name: %(project)s
services:
  relaybrain-pg:
    image: %(pg)s
    user: "%(u)s"
    cap_drop: [ALL]
    restart: unless-stopped
    environment:
      POSTGRES_HOST_AUTH_METHOD: trust
      PGDATA: /var/lib/postgresql/data/pgdata
    volumes:
      - %(work)s/pgdata:/var/lib/postgresql/data
    tmpfs:
      - /var/run/postgresql:uid=%(uid)d,gid=%(gid)d
    networks:
      %(network)s:
        ipv4_address: %(address)s
  drill-api:
    image: %(api)s
%(relay)s    volumes:
      - %(socket_dir)s:%(socket)s:ro
      - %(work)s/config:/run/relaybrain:ro
      - %(work)s/drill:/drill:ro
      - %(work)s/out:/out
    command: ["python", "-I", "/drill/recorder.py", "drill-api"]
  drill-parked:
    image: %(lifecycle)s
%(relay)s    volumes:
      - %(work)s/drill:/drill:ro
      - %(work)s/out:/out
    command: ["python", "-I", "/drill/recorder.py", "drill-parked", "3"]
  exit0-canary:
    image: %(lifecycle)s
%(relay)s    volumes:
      - %(work)s/drill:/drill:ro
    entrypoint: ["python", "-I", "/drill/canary.py"]
    command: []
networks:
  %(network)s:
    driver_opts:
      com.docker.network.bridge.name: %(bridge)s
    ipam:
      config:
        - subnet: %(subnet)s
""" % {"project": project, "socket_dir": socket_dir, "pg": pg_image, "u": u, "uid": uid, "gid": gid, "work": work, "network": NETWORK,
       "address": ADDRESS, "api": api_image, "lifecycle": lifecycle_image, "relay": relay, "socket": SOCKET_DIR,
       "bridge": BRIDGE, "subnet": SUBNET}


def api_config(uid):
    """Only what the wrapper's boot wait reads (the drill's program is the recorder, not relaybrain-pg-source)."""
    return {"clock": {"clockd": {"socket": SOCKET_DIR + "/clockd.sock", "uid": uid}}, "database": {"hostaddr": ADDRESS}}


def render(work, uid, gid, api_image, lifecycle_image, pg_image, socket_dir=SOCKET_DIR, project=PROJECT):
    work = Path(work)
    for sub, mode in (("config", 0o755), ("drill", 0o755), ("out", 0o770), ("pgdata", 0o700)):
        (work / sub).mkdir(parents=True, exist_ok=True)
        os.chmod(work / sub, mode)
    os.chmod(work, 0o755)
    (work / "compose.yml").write_text(compose_text(uid, gid, api_image, lifecycle_image, pg_image, work, socket_dir,
                                                   project))
    (work / "config" / "config.json").write_text(json.dumps(api_config(uid)))
    (work / "drill" / "recorder.py").write_text(RECORDER)
    (work / "drill" / "canary.py").write_text(CANARY)
    for path in ((work / "config" / "config.json"), (work / "drill" / "recorder.py"), (work / "drill" / "canary.py")):
        os.chmod(path, 0o644)
    return work / "compose.yml"


def compose(work, *args, timeout=300, check=True):
    # The project name is the one written in compose.yml (`name:`).
    return run(["docker", "compose", "-f", str(Path(work) / "compose.yml"), *args], timeout=timeout, check=check)


def container_id(work, service):
    return compose(work, "ps", "-a", "-q", service).stdout.strip()


def inspect(cid):
    return json.loads(run(["docker", "inspect", cid]).stdout)[0]


def logs(cid, since=None):
    argv = ["docker", "logs", "-t"]
    if since:
        argv += ["--since", since]
    done = run(argv + [cid], check=False)
    return (done.stdout + done.stderr).splitlines()


def livez(cid):
    return run(["docker", "exec", cid, "python", "-I", "-c", LIVEZ], check=False).stdout.strip()


def events(work, name):
    path = Path(work) / "out" / (name + ".log")
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def host_boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def snapshot(work):
    out = {}
    for service in SERVICES:
        cid = container_id(work, service)
        if not cid:
            out[service] = None
            continue
        d = inspect(cid)
        out[service] = {"id": d["Id"], "started_at": d["State"]["StartedAt"], "running": d["State"]["Running"],
                        "exit_code": d["State"]["ExitCode"], "restart_count": d["RestartCount"]}
    return out


# ------------------------------------------------------------------------------------------------ evaluation
def _wrapper_lines(lines):
    return [line for line in lines if "relaybrain-container:" in line]


def _ts(line):
    """The RFC 3339 timestamp `docker logs -t` puts first, in ns since the epoch (to the microsecond)."""
    stamp = line.split(" ", 1)[0]
    main, _, frac = stamp.rstrip("Z").partition(".")
    seconds = datetime.datetime.strptime(main, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()
    return int(seconds) * 10**9 + int((frac + "000000000")[:9])


def evaluate(armed, observed, expect):
    """PASS/FAIL per property from the armed record and the observation after the restart (pure; unit-tested)."""
    result = {}
    before, after = armed["containers"], observed["containers"]

    def restarted(service):
        a, b = before.get(service), after.get(service)
        return bool(a and b and a["id"] == b["id"] and b["running"] and b["started_at"] > a["started_at"])
    result["api_restarted"] = restarted("drill-api")
    api_starts = [e for e in observed["events"].get("drill-api", []) if e["event"] == "start"
                  and e["realtime_ns"] > armed["armed_realtime_ns"]]
    passed = [line for line in observed["api_lines"] if "boot wait passed" in line]
    result["boot_wait_logged_before_start"] = bool(api_starts and passed and _ts(passed[-1]) <= api_starts[-1]["realtime_ns"] + 10**6)
    result["api_livez"] = observed["api_livez"] == '200 {"live":true,"state":"running"}'
    signals = [e for e in observed["events"].get("drill-api", []) if e["event"] == "signal"
               and e["realtime_ns"] > armed["armed_realtime_ns"]]
    if expect == "graceful":
        result["stop_forwarded"] = bool(signals) and signals[0].get("signal") == 15
    parked_starts = [e for e in observed["events"].get("drill-parked", []) if e["event"] == "start" and not e["first"]]
    result["parked_unparked"] = (restarted("drill-parked") and bool(parked_starts)
                                 and observed["parked_livez"] == '200 {"live":true,"state":"running"}')
    canary = after.get("exit0-canary") or {}
    if expect == "graceful":
        result["canary_rule"] = canary.get("running") is False and canary.get("exit_code") == 0
    elif expect == "rehearse":
        result["canary_rule"] = restarted("exit0-canary")  # an explicit start starts it whatever its code
    pg = after.get("relaybrain-pg") or {}
    result["primary_running"] = pg.get("running") is True and observed["clockd_active"] and observed["socket"]
    verdict = {key: ("PASS" if value else "FAIL") for key, value in result.items()}
    info = {"boot_changed": observed["boot_id"] != armed["boot_id"],
            "boot_wait_lines": [line for line in observed["api_lines"] if "boot wait" in line][-5:],
            "restart_counts": {k: (v or {}).get("restart_count") for k, v in after.items()},
            "canary": canary, "docker": observed.get("docker"), "expect": expect}
    return {"properties": verdict, "passed": all(result.values()), "info": info}


def observe(work, armed, *, rehearse=False):
    out = {"containers": snapshot(work), "events": {n: events(work, n) for n in ("drill-api", "drill-parked")},
           "boot_id": host_boot()}
    api = container_id(work, "drill-api")
    since = armed["armed_at"]
    out["api_lines"] = _wrapper_lines(logs(api, since)) if api else []
    out["api_livez"] = livez(api) if api else ""
    parked = container_id(work, "drill-parked")
    out["parked_livez"] = livez(parked) if parked else ""
    if rehearse:
        out["clockd_active"] = True
    else:
        out["clockd_active"] = run(["systemctl", "is-active", UNIT], check=False).stdout.strip() == "active"
    out["socket"] = os.path.exists(armed["socket"])
    out["docker"] = run(["docker", "version", "--format", "{{.Server.Version}}"], check=False).stdout.strip()
    return out


# ------------------------------------------------------------------------------------------------ phases
def require_rootful(args):
    if os.environ.get(ENABLE_ENV) != "1" or os.geteuid() != 0:
        raise SystemExit("refused: root on a disposable rootful Docker host and %s=1" % ENABLE_ENV)
    info = run(["docker", "info", "--format", "{{json .SecurityOptions}}"]).stdout
    if "rootless" in info or "userns" in info:
        raise SystemExit("refused: rootful Docker without userns-remap only")
    if not args.own_host:
        # A host that shares its kernel network namespace with other work (every WSL2 distro does) must not let this
        # dockerd manage iptables or create docker0: it would reset the other engines' chains.
        daemon = json.loads(Path("/etc/docker/daemon.json").read_text())
        if not (daemon.get("iptables") is False and daemon.get("ip6tables") is False and daemon.get("bridge") == "none"):
            raise SystemExit("refused: /etc/docker/daemon.json must set iptables false, ip6tables false and bridge none"
                             " (or pass --own-host on a host that shares nothing)")


UNIT_MARKER = "clockd-unit-installed"


def refuse_existing_unit(unit_path=None):
    """arm never replaces a relaybrain-clockd unit it did not write (a real installation on the host)."""
    unit_path = UNIT_PATH if unit_path is None else unit_path
    if Path(unit_path).exists() or Path(unit_path).is_symlink():
        raise SystemExit("refused: %s already exists; this drill installs its own clockd unit only on a host"
                         " without one (run clean for a previous drill)" % unit_path)


def check_drill_work(work):
    """clean removes --work only when it is this drill's directory: its armed.json, or a compose.yml named rbreboot."""
    work = Path(work)
    if work.is_symlink() or not work.is_dir():
        raise SystemExit("refused: --work is not a directory")
    if (work / STATE).is_file():
        return
    compose_file = work / "compose.yml"
    if compose_file.is_file() and "name: %s" % PROJECT in compose_file.read_text().splitlines():
        return
    raise SystemExit("refused: --work holds neither this drill's %s nor a compose.yml named %s" % (STATE, PROJECT))


def refuse_any_clockd_unit(runner=None):
    """arm refuses when systemd knows a relaybrain-clockd unit anywhere (/etc, /run, /usr/lib, a drop-in):
    `systemctl cat` answers 0 only when it found one."""
    runner = runner or (lambda argv: run(argv, check=False))
    if runner(["systemctl", "cat", UNIT]).returncode == 0:
        raise SystemExit("refused: systemd already knows %s (systemctl cat found it); this drill installs its own"
                         " clockd unit only on a host without one" % UNIT)


def refuse_shared_namespace(runner=None):
    """arm refuses unless the drill's subnet and bridge are unused in the (shared) network namespace and no docker0
    exists (the same refusals as the D1-a rootful run: a dockerd that owns a default bridge, or another user of
    172.31.251.0/24, would mean this drill touches someone else's network)."""
    runner = runner or (lambda argv: run(argv, check=False))
    if runner(["ip", "-br", "link", "show", "docker0"]).returncode == 0:
        raise SystemExit("refused: docker0 exists in this network namespace")
    if runner(["ip", "-br", "link", "show", BRIDGE]).returncode == 0:
        raise SystemExit("refused: the bridge %s already exists" % BRIDGE)
    addresses = runner(["ip", "-br", "addr"])
    if addresses.returncode != 0:
        raise SystemExit("refused: `ip -br addr` failed")
    prefix = SUBNET.rsplit(".", 1)[0] + "."  # "172.31.251."
    if any(prefix in line.split(None, 2)[-1] for line in addresses.stdout.splitlines() if line.strip()):
        raise SystemExit("refused: %s is in use in this network namespace" % SUBNET)


def install_clockd(work, uid, gid, helper):
    refuse_existing_unit()
    src = Path(work) / "src"
    if src.exists():
        shutil.rmtree(src)
    shutil.copytree(ROOT / "src", src)
    for path in [src] + list(src.rglob("*")):
        os.chmod(path, 0o755 if path.is_dir() else 0o644)
    digest = hashlib.sha256(Path(helper).read_bytes()).hexdigest()
    config = {"schema_version": 1, "socket_dir": SOCKET_DIR, "helper": str(helper), "helper_sha256": digest,
              "compose": {"project": PROJECT, "service": "relaybrain-pg", "network": NETWORK}}
    (Path(work) / "clockd.json").write_text(json.dumps(config))
    os.chmod(Path(work) / "clockd.json", 0o644)
    launcher = Path(work) / "relaybrain-clockd"
    launcher.write_text("#!/bin/sh\nexec /usr/bin/python3 -I -c 'import sys;sys.path.insert(0,\"%s\");"
                        "from relaybrain.clockd import main;main()' \"$@\"\n" % src)
    os.chmod(launcher, 0o755)
    unit = (ROOT / "deployment" / "clockd" / UNIT).read_text()
    for token, value in (("RELAYBRAIN_PUID", str(uid)), ("RELAYBRAIN_PGID", str(gid)),
                         ("RELAYBRAIN_CLOCKD_EXEC", str(launcher)),
                         ("RELAYBRAIN_CLOCKD_CONFIG", str(Path(work) / "clockd.json"))):
        unit = unit.replace(token, value)
    if "RELAYBRAIN_" in unit.split("[Unit]", 1)[1]:
        raise SystemExit("unit template placeholder left")
    UNIT_PATH.write_text(unit)
    (Path(work) / UNIT_MARKER).write_text(str(UNIT_PATH))
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", "--now", UNIT])


def wait_for(predicate, bound, what):
    end = time.monotonic() + bound
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(1)
    raise SystemExit("not within %d s: %s" % (bound, what))


def arm(args, *, rehearse=False):
    work = Path(args.work)
    if not rehearse:
        require_rootful(args)
        refuse_any_clockd_unit()
        refuse_shared_namespace()
        work.mkdir(parents=True, exist_ok=True)
        render(work, args.uid, args.gid, args.api_image, args.lifecycle_image, args.pg_image)
        os.chown(work / "out", args.uid, args.gid)
        os.chown(work / "pgdata", args.uid, args.gid)
        install_clockd(work, args.uid, args.gid, args.helper)
        wait_for(lambda: os.path.exists(SOCKET_DIR + "/clockd.sock"), 30, "the clockd socket")
    compose(work, "up", "-d")
    wait_for(lambda: any(e["event"] == "start" for e in events(work, "drill-api")), 180,
             "drill-api's program started (the boot wait passed)")
    wait_for(lambda: "needs-operator" in livez(container_id(work, "drill-parked")), 60, "drill-parked parked")
    time.sleep(2)
    armed = {"armed_at": now_utc(), "armed_realtime_ns": time.time_ns(), "boot_id": host_boot(),
             "containers": snapshot(work), "socket": SOCKET_DIR + "/clockd.sock" if not rehearse else args.socket,
             "parked_livez": livez(container_id(work, "drill-parked"))}
    (work / STATE).write_text(json.dumps(armed, indent=1, sort_keys=True))
    print(json.dumps({"armed": True, "state": str(work / STATE), "boot_id": armed["boot_id"],
                      "parked_livez": armed["parked_livez"],
                      "next": "restart the host (or `systemctl restart docker`), then run verify"}))


def verify(args, *, rehearse=False):
    work = Path(args.work)
    if not rehearse:
        require_rootful(args)
    armed = json.loads((work / STATE).read_text())
    expect = "rehearse" if rehearse else args.expect
    end = time.monotonic() + args.bound
    while True:
        observed = observe(work, armed, rehearse=rehearse)
        result = evaluate(armed, observed, expect)
        if result["passed"] or time.monotonic() >= end:
            break
        time.sleep(3)
    (work / RESULT).write_text(json.dumps(result, indent=1, sort_keys=True))
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


def clean(args):
    require_rootful(args)
    work = Path(args.work)
    check_drill_work(work)
    if (work / "compose.yml").exists():
        compose(work, "down", "-v", "--remove-orphans", check=False)
    # Only the unit this drill wrote: its marker in --work, and the unit's ExecStart under --work.
    if (work / UNIT_MARKER).is_file() and UNIT_PATH.is_file() and str(work) in UNIT_PATH.read_text():
        run(["systemctl", "disable", "--now", UNIT], check=False)
        UNIT_PATH.unlink()
        run(["systemctl", "daemon-reload"], check=False)
    shutil.rmtree(work, ignore_errors=True)
    print(json.dumps({"cleaned": True}))


def main(argv=None):
    parser = argparse.ArgumentParser(description="RelayBrain Solo-Compose reboot drill (root, rootful Docker)")
    parser.add_argument("phase", choices=("render", "arm", "verify", "clean"))
    parser.add_argument("--work", required=True)
    parser.add_argument("--uid", type=int)
    parser.add_argument("--gid", type=int)
    parser.add_argument("--helper")
    parser.add_argument("--api-image")
    parser.add_argument("--lifecycle-image")
    parser.add_argument("--pg-image", default=PG_IMAGE)
    parser.add_argument("--expect", choices=("graceful", "hard"), default="graceful")
    parser.add_argument("--bound", type=int, default=600)
    parser.add_argument("--own-host", action="store_true")
    parser.add_argument("--rehearse", action="store_true", help="no root: a project the caller runs (tests only)")
    parser.add_argument("--socket", default=SOCKET_DIR + "/clockd.sock")
    args = parser.parse_args(argv)
    # A root act on a path: only an absolute --work, resolved once (no relative path, no `..` left to interpret).
    if not os.path.isabs(args.work):
        parser.error("--work must be an absolute path")
    args.work = str(Path(args.work).resolve())
    if args.phase in ("render", "arm") and not args.rehearse:
        missing = [n for n in ("uid", "gid", "api_image", "lifecycle_image") + (("helper",) if args.phase == "arm" else ())
                   if getattr(args, n) in (None, "")]
        if missing or (args.uid is not None and args.uid <= 0):
            parser.error("needs --uid (not 0), --gid, --api-image, --lifecycle-image" + (" and --helper" if args.phase == "arm" else ""))
    if args.phase == "render":
        print(render(args.work, args.uid, args.gid, args.api_image, args.lifecycle_image, args.pg_image))
        return 0
    if args.phase == "arm":
        arm(args, rehearse=args.rehearse)
        return 0
    if args.phase == "verify":
        return verify(args, rehearse=args.rehearse)
    clean(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
