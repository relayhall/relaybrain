"""clockd on a rootful Docker host (D1-a): the shipped unit, a compose-labelled PostgreSQL at the core's uid with
cap_drop ALL, and the API client in an API-shaped container. Each scenario here is a property the unit tests can
only model: the kernel's SO_PEERCRED and time namespaces across the container boundary, the same-credential
/proc read of the primary, the account census against real containers, compose labels, a restart and a re-create
of the primary, and the begin/end exchange under CPU load.

Runs only as root on a DISPOSABLE rootful Docker Engine (no userns-remap) with systemd, and only when
RB_TEST_CLOCKD_ROOTFUL=1. It creates the compose project `rbtest`, the unit relaybrain-clockd.service (under
/run/systemd/system, so it is gone at reboot) and containers named rbtest-*, and removes them at the end.

    RB_TEST_CLOCKD_ROOTFUL=1 RB_TEST_CLOCKD_UID=<uid> RB_TEST_CLOCKD_GID=<gid> \
    RB_TEST_CLOCKD_HELPER=<root-owned static clock_probe> RB_TEST_CLOCKD_API_IMAGE=<python image with psycopg> \
    RB_TEST_CLOCKD_PG_IMAGE=pgvector/pgvector:0.8.7-pg16 [RB_TEST_CLOCKD_LOAD_SECONDS=60] \
    [RB_TEST_CLOCKD_RECORD=<file for the measured numbers>] python -m unittest -v test_clockd_rootful_live

The uid must be a non-login account with no other host process (the census refuses otherwise, by design).
"""
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENABLED = os.environ.get("RB_TEST_CLOCKD_ROOTFUL") == "1" and hasattr(os, "geteuid") and os.geteuid() == 0
PROJECT = "rbtest"
NETWORK = PROJECT + "_relaybrain-internal"
SUBNET = "172.31.250.0/24"
ADDRESS = "172.31.250.10"
SOCKET_DIR = "/run/relaybrain-clockd"
UNIT = "relaybrain-clockd.service"
UNIT_PATH = Path("/run/systemd/system") / UNIT
LABELS = ["--label", "com.docker.compose.project=" + PROJECT]


def run(argv, timeout=120, check=True, env=None, capture=True):
    proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=capture, text=True, timeout=timeout,
                          env=env)
    if check and proc.returncode != 0:
        raise AssertionError("%s exited %d: %s" % (argv[:3], proc.returncode, (proc.stderr or "")[-600:]))
    return proc


@unittest.skipUnless(ENABLED, "needs root on a disposable rootful Docker host and RB_TEST_CLOCKD_ROOTFUL=1")
class ClockdRootful(unittest.TestCase):
    record = {}

    @classmethod
    def setUpClass(cls):
        cls.uid = int(os.environ["RB_TEST_CLOCKD_UID"])
        cls.gid = int(os.environ["RB_TEST_CLOCKD_GID"])
        cls.helper = os.environ["RB_TEST_CLOCKD_HELPER"]
        cls.api_image = os.environ["RB_TEST_CLOCKD_API_IMAGE"]
        cls.pg_image = os.environ.get("RB_TEST_CLOCKD_PG_IMAGE", "pgvector/pgvector:0.8.7-pg16")
        # A test host that shares its kernel network namespace with other work (all WSL2 distros do) must not let
        # this dockerd manage iptables or create docker0: it would reset the other engines' chains.
        daemon = json.loads(Path("/etc/docker/daemon.json").read_text())
        assert daemon.get("iptables") is False and daemon.get("ip6tables") is False and daemon.get("bridge") == "none", \
            "/etc/docker/daemon.json must set iptables false, ip6tables false and bridge none"
        info = run(["docker", "info", "--format", "{{json .SecurityOptions}}"]).stdout
        assert "rootless" not in info and "userns" not in info, "rootful Docker without userns-remap only"
        # Not under /tmp: the unit's PrivateTmp would hide it from clockd.
        cls.work = Path(tempfile.mkdtemp(prefix="rbtest-clockd-", dir="/srv"))
        os.chmod(cls.work, 0o755)
        # The source the unit and the containers import, readable by the test uid.
        cls.src = cls.work / "src"
        shutil.copytree(ROOT / "src", cls.src)
        shutil.copytree(ROOT / "tests" / "support", cls.work / "support")
        for path in [cls.work] + list(cls.work.rglob("*")):
            os.chmod(path, 0o755 if path.is_dir() else 0o644)
        cls.password = secrets.token_hex(16)
        (cls.work / "compose.yml").write_text(cls.compose())
        cls.compose_env = dict(os.environ, RBTEST_PG_PASSWORD=cls.password)
        cls.up()
        digest = hashlib.sha256(Path(cls.helper).read_bytes()).hexdigest()
        config = {"schema_version": 1, "socket_dir": SOCKET_DIR, "helper": cls.helper, "helper_sha256": digest,
                  "compose": {"project": PROJECT, "service": "relaybrain-pg", "network": "relaybrain-internal"}}
        (cls.work / "clockd.json").write_text(json.dumps(config))
        launcher = cls.work / "relaybrain-clockd"
        launcher.write_text("#!/bin/sh\nexec /usr/bin/python3 -I -c 'import sys;sys.path.insert(0,\"%s\");"
                            "from relaybrain.clockd import main;main()' \"$@\"\n" % cls.src)
        os.chmod(launcher, 0o755)
        unit = (ROOT / "deployment" / "clockd" / UNIT).read_text()
        for token, value in (("RELAYBRAIN_PUID", str(cls.uid)), ("RELAYBRAIN_PGID", str(cls.gid)),
                             ("RELAYBRAIN_CLOCKD_EXEC", str(launcher)),
                             ("RELAYBRAIN_CLOCKD_CONFIG", str(cls.work / "clockd.json"))):
            unit = unit.replace(token, value)
        assert "RELAYBRAIN_" not in unit.split("[Unit]", 1)[1]
        UNIT_PATH.write_text(unit)
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "start", UNIT])
        deadline = time.monotonic() + 20
        while not os.path.exists(SOCKET_DIR + "/clockd.sock") and time.monotonic() < deadline:
            time.sleep(.1)
        assert os.path.exists(SOCKET_DIR + "/clockd.sock"), run(["journalctl", "-u", UNIT, "-n", "20", "--no-pager"],
                                                                check=False).stdout

    @classmethod
    def compose(cls):
        u = "%d:%d" % (cls.uid, cls.gid)
        return """name: %s
services:
  relaybrain-pg:
    image: %s
    user: "%s"
    cap_drop: [ALL]
    read_only: true
    tmpfs:
      - /var/lib/postgresql/data:uid=%d,gid=%d,mode=0700
      - /var/run/postgresql:uid=%d,gid=%d
      - /tmp
    environment:
      POSTGRES_PASSWORD: ${RBTEST_PG_PASSWORD}
    networks:
      relaybrain-internal:
        ipv4_address: %s
networks:
  relaybrain-internal:
    driver_opts:
      com.docker.network.bridge.name: rbt-d1a0
    ipam:
      config:
        - subnet: %s
""" % (PROJECT, cls.pg_image, u, cls.uid, cls.gid, cls.uid, cls.gid, ADDRESS, SUBNET)

    @classmethod
    def compose_cmd(cls, *args, timeout=180):
        return run(["docker", "compose", "-p", PROJECT, "-f", str(cls.work / "compose.yml"), *args], timeout=timeout,
                   env=cls.compose_env)

    @classmethod
    def up(cls, *extra):
        cls.compose_cmd("up", "-d", *extra)
        cls.wait_pg()

    @classmethod
    def wait_pg(cls):
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            ready = run(["docker", "compose", "-p", PROJECT, "-f", str(cls.work / "compose.yml"), "exec", "-T",
                         "relaybrain-pg", "pg_isready", "-h", ADDRESS, "-U", "postgres"], check=False,
                        env=cls.compose_env)
            if ready.returncode == 0:
                time.sleep(1)
                return
            time.sleep(.5)
        raise AssertionError("the test primary did not become ready")

    @classmethod
    def pg_id(cls):
        return cls.compose_cmd("ps", "-q", "relaybrain-pg").stdout.strip()

    @classmethod
    def tearDownClass(cls):
        if cls.record and os.environ.get("RB_TEST_CLOCKD_RECORD"):
            Path(os.environ["RB_TEST_CLOCKD_RECORD"]).write_text(json.dumps(cls.record, indent=1, sort_keys=True))
        run(["systemctl", "stop", UNIT], check=False)
        if UNIT_PATH.exists():
            UNIT_PATH.unlink()
        run(["systemctl", "daemon-reload"], check=False)
        names = run(["docker", "ps", "-aq", "--filter", "name=rbtest-"], check=False).stdout.split()
        if names:
            run(["docker", "rm", "-f", *names], check=False)
        cls.compose_cmd("down", "-v", "--remove-orphans")
        run(["docker", "network", "rm", "rbtest-other"], check=False)
        shutil.rmtree(cls.work, ignore_errors=True)

    # ---------------------------------------------------------------------------------------------- helpers
    def client_argv(self, args, *, name=None, uid=None, socket_dir=SOCKET_DIR, pinned_uid=None, detach=False,
                    prefix=(), user=True, extra=()):
        argv = ["docker", "run", "--rm" if not detach else "-d", *LABELS, "--cap-drop", "ALL"]
        if name:
            argv += ["--name", name]
        if user:
            argv += ["--user", "%d:%d" % (uid or self.uid, self.gid)]
        dsn = "host=%s port=5432 user=postgres dbname=postgres password=%s" % (ADDRESS, self.password)
        # The sampling client runs in the host's network namespace and reaches the primary at its bridge address: on
        # a test host whose kernel filters bridged container-to-container traffic through a FORWARD chain another
        # engine owns (br_netfilter, as on WSL2), that path needs iptables rules this drill must not write, while
        # host-to-bridge traffic passes OUTPUT/INPUT only. It also outlives a restart or re-create of the primary, so
        # g and h reach the pins (the receipt's postmaster, the container id). Container-to-container over the
        # compose bridge is the N6 proof (A1-C3). A resolve needs only the socket (and may run while PG is stopped).
        network = "none" if args[0] == "resolve" else "host"
        argv += ["--network", network, "-v", socket_dir + ":" + SOCKET_DIR + ":ro",
                 "-v", "%s:/app/src:ro" % self.src, "-v", "%s:/app/support:ro" % (self.work / "support"),
                 "-e", "RB_CLOCKD_SOCKET=" + SOCKET_DIR + "/clockd.sock",
                 "-e", "RB_CLOCKD_UID=%d" % (pinned_uid or self.uid), "-e", "RB_CLOCKD_ADDRESS=" + ADDRESS,
                 "-e", "RB_CLOCKD_SRC=/app/src", "-e", "RB_CLOCKD_DSN=" + dsn, *extra, self.api_image,
                 *prefix, "python", "-I", "/app/support/clockd_live_client.py", *args]
        return argv

    def client(self, *args, timeout=180, **kw):
        out = run(self.client_argv(list(args), **kw), timeout=timeout).stdout.strip().splitlines()
        return json.loads(out[-1])

    def background(self, name, *args):
        run(self.client_argv(list(args), name=name, detach=True))
        return name

    def collect(self, name, timeout=120):
        run(["docker", "wait", name], timeout=timeout)
        out = run(["docker", "logs", name]).stdout.strip().splitlines()
        run(["docker", "rm", "-f", name], check=False)
        return json.loads(out[-1])

    # ---------------------------------------------------------------------------------------------- scenarios
    def test_a_the_unit_runs_at_the_core_uid_without_capabilities_and_a_container_samples(self):
        pid = run(["systemctl", "show", UNIT, "--property=MainPID", "--value"]).stdout.strip()
        status = Path("/proc/%s/status" % pid).read_text()
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        self.assertEqual(fields["Uid"].split(), [str(self.uid)] * 4)
        self.assertEqual(fields["Gid"].split(), [str(self.gid)] * 4)
        docker_gid = run(["getent", "group", "docker"]).stdout.split(":")[2]
        # systemd lists the unit's own gid with its supplementary groups: docker is the only other one
        self.assertEqual(set(fields["Groups"].split()) - {str(self.gid)}, {docker_gid})
        for cap in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
            self.assertEqual(int(fields[cap].strip(), 16), 0, cap)
        self.assertEqual(oct(os.stat(SOCKET_DIR).st_mode & 0o7777), "0o755")
        self.assertEqual(os.stat(SOCKET_DIR).st_uid, self.uid)
        self.assertEqual(os.stat(SOCKET_DIR + "/clockd.sock").st_mode & 0o777, 0o600)
        inspect = json.loads(run(["docker", "inspect", self.pg_id()]).stdout)[0]
        self.assertEqual(inspect["HostConfig"]["CapDrop"], ["ALL"])
        self.assertEqual(inspect["Config"]["User"], "%d:%d" % (self.uid, self.gid))
        result = self.client("sample", "5", "0.005")
        self.record["steady"] = result
        self.assertNotIn("setup_error", result)
        self.assertEqual(result["primary"], [self.pg_id(), result["primary"][1], ADDRESS])
        self.assertTrue(result["postmaster_pinned"])
        self.assertGreater(result["ok"], 100)
        self.assertGreaterEqual(result["ok"] / result["attempts"], .95, result["failures"])
        # A1: the inodes are not compared; the container proves its own domain (links equal, zero offsets)
        facts = result["self_domain"]
        self.record["steady_domains"] = {"clockd": os.readlink("/proc/%s/ns/time" % pid),
                                         "clockd_offsets": Path("/proc/%s/timens_offsets" % pid).read_text(),
                                         "container": facts}
        self.assertEqual(facts["time"], facts["time_for_children"])
        self.assertEqual(facts["offsets"].split(), ["monotonic", "0", "0", "boottime", "0", "0"])

    def test_b_a_socket_served_by_another_uid_is_refused_by_so_peercred(self):
        other = self.work / "impostor"
        other.mkdir()
        os.chown(other, 65534, 65534)
        os.chmod(other, 0o755)
        script = ("import sys,time;sys.path.insert(0,'/app/src');sys.path.insert(0,'/app');"
                  "from support import clockd_fixture as f;s=f.FakeClockd.__new__(f.FakeClockd);"
                  "import socket,threading;s.path='/run/relaybrain-clockd/clockd.sock';"
                  "s.server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.server.bind(s.path);"
                  "import os;os.chmod(s.path,0o666);s.server.listen(4);s.server.settimeout(.1);"
                  "s.stop=threading.Event();s.requests=[];s.connections=0;s.begin=s.default_begin;"
                  "s.end=s.default_end;s.resolve=s.default_resolve;s.run()")
        run(["docker", "run", "-d", "--name", "rbtest-impostor", "--network", "none", *LABELS, "--user", "65534:65534", "-v",
             "%s:%s" % (other, SOCKET_DIR), "-v", "%s:/app/src:ro" % self.src, "-v",
             "%s:/app/support:ro" % (self.work / "support"), self.api_image, "python", "-c", script])
        try:
            deadline = time.monotonic() + 20
            while not (other / "clockd.sock").exists() and time.monotonic() < deadline:
                time.sleep(.1)
            refused = self.client("resolve", socket_dir=str(other))
            control = self.client("resolve", socket_dir=str(other), pinned_uid=65534)
        finally:
            run(["docker", "rm", "-f", "rbtest-impostor"], check=False)
        self.assertEqual((refused["ok"], refused["error"]), (False, "ClockUnavailable"))
        self.assertTrue(control["ok"], control)  # the same answer is accepted only from the pinned uid

    def test_c_the_clock_domain_check_of_amendment_a1(self):
        # A1 §4 drill c: each case's refusal REASON is asserted, and each process records its own links and raw
        # offsets (R6). Root cases carry CAP_SYS_ADMIN and CAP_SYS_TIME (writing the offsets of a namespace owned by
        # the init user namespace needs CAP_SYS_TIME there) and drop to the drill uid where the case allows.
        # (A comment, not a docstring: a docstring replaces the test id on unittest's verbose line.)
        pinned = self.client("resolve")["primary"]
        uid, gid = str(self.uid), str(self.gid)
        drop = ["setpriv", "--reuid", uid, "--regid", gid, "--clear-groups"]
        offset_ns = ["unshare", "--time", "--fork", "--monotonic", "3600", "--boottime", "3600"]
        caps = ("--cap-drop", "ALL", "--cap-add", "SYS_ADMIN", "--cap-add", "SYS_TIME", "--cap-add", "SETUID",
                "--cap-add", "SETGID", "-e", "RB_CLOCKD_DROP=%s:%s" % (uid, gid))
        sample = ["sample", "2", "0.01", *pinned]
        cases = {
            "control": (drop, sample),
            "zero-own": (["unshare", "--time", "--fork"] + drop, sample),
            "offset": (offset_ns + drop, sample),
            "children-differ": ((), ["children-differ", "2", "0.01", *pinned]),
            "trap": (offset_ns, ["trap", *sample]),
            "exec": ((), ["exec-launch", uid, gid, "2", "0.01", *pinned]),
            "c-peer-control": (drop, ["raw-begin", pinned[0]]),
            "c-peer": (offset_ns + drop, ["raw-begin", pinned[0]]),
            "c-peer-trap": (offset_ns, ["trap", "raw-begin", pinned[0]]),
        }
        since = run(["date", "+%Y-%m-%d %H:%M:%S"]).stdout.strip()
        results = {name: self.client(*args, user=False, prefix=prefix, extra=caps)
                   for name, (prefix, args) in cases.items()}
        journal = run(["journalctl", "-u", UNIT, "--since", since, "--no-pager", "-o", "cat"]).stdout
        self.record["time_namespace"] = {**results, "clockd_journal": journal.splitlines()[-20:]}
        for name in ("control", "zero-own"):
            self.assertNotIn("setup_error", results[name], results[name])
            self.assertGreater(results[name]["ok"], 10, results[name])
            self.assertEqual(results[name]["self_domain"]["time"], results[name]["self_domain"]["time_for_children"])
        self.assertNotEqual(results["zero-own"]["domain"], results["control"]["domain"],
                            "a private zero-offset namespace is accepted although its inode differs")
        expected = {"offset": "ClockDomainRefused:offsets_nonzero", "children-differ": "ClockDomainRefused:links_differ",
                    "trap": "ClockDomainRefused:links_differ", "exec": "ClockDomainRefused:offsets_nonzero"}
        for name, error in expected.items():
            self.assertEqual(results[name].get("setup_error"), error, results[name])
            self.assertEqual(results[name]["begins_answered"], 0)
        # the trap's own facts: links differ, and the offsets file (for-children) reads zero
        trap = results["trap"]["self_domain"]
        self.assertNotEqual(trap["time"], trap["time_for_children"])
        self.assertEqual(trap["offsets"].split(), ["monotonic", "0", "0", "boottime", "0", "0"])
        # exec: after execve the own namespace is the offset one (links equal, monotonic 500)
        exec_facts = results["exec"]["self_domain"]
        self.assertEqual(exec_facts["time"], exec_facts["time_for_children"])
        self.assertEqual(exec_facts["offsets"].split()[:2], ["monotonic", "500"])
        self.assertTrue(results["c-peer-control"]["answer"]["ok"], results["c-peer-control"])
        for name in ("c-peer", "c-peer-trap"):
            self.assertEqual(results[name]["answer"], {"v": 1, "ok": False, "reason": "peer_domain"}, results[name])
        self.assertIn("begin refused: peer_domain (offsets_nonzero)", journal)
        self.assertIn("begin refused: peer_domain (links_differ)", journal)

    def test_d_a_host_process_of_the_uid_makes_resolve_refuse(self):
        # A host service of the uid, outside every container (its cgroup is system.slice/rbtest-sleeper.service).
        run(["systemd-run", "--unit", "rbtest-sleeper", "--uid", str(self.uid), "--gid", str(self.gid),
             "sleep", "60"])
        try:
            time.sleep(.5)
            refused = self.client("resolve")
        finally:
            run(["systemctl", "stop", "rbtest-sleeper"], check=False)
        self.assertEqual((refused["ok"], refused["error"]), (False, "PrimaryIdentityRefused:account_refused"))
        self.assertTrue(self.client("resolve")["ok"])

    def test_e_two_labelled_containers_are_refused(self):
        run(["docker", "run", "-d", "--name", "rbtest-twin", *LABELS, "--label",
             "com.docker.compose.service=relaybrain-pg", "--network", NETWORK, "--user", "%d:%d" % (self.uid, self.gid),
             "--cap-drop", "ALL", "--entrypoint", "sleep", self.pg_image, "300"])
        try:
            refused = self.client("resolve")
        finally:
            run(["docker", "rm", "-f", "rbtest-twin"], check=False)
        self.assertEqual((refused["ok"], refused["error"]), (False, "PrimaryIdentityRefused:several_matches"))
        self.assertTrue(self.client("resolve")["ok"])

    def test_f_a_labelled_container_outside_the_installer_network_is_refused(self):
        run(["docker", "network", "create", "--subnet", "172.31.251.0/24", "-o",
             "com.docker.network.bridge.name=rbt-d1a1", "rbtest-other"])
        self.compose_cmd("stop", "relaybrain-pg")
        try:
            run(["docker", "run", "-d", "--name", "rbtest-outside", *LABELS, "--label",
                 "com.docker.compose.service=relaybrain-pg", "--network", "rbtest-other", "--user",
                 "%d:%d" % (self.uid, self.gid), "--cap-drop", "ALL", "--entrypoint", "sleep", self.pg_image, "300"])
            refused = self.client("resolve")
            run(["docker", "rm", "-f", "rbtest-outside"])
            none = self.client("resolve")
        finally:
            run(["docker", "rm", "-f", "rbtest-outside"], check=False)
            run(["docker", "network", "rm", "rbtest-other"], check=False)
            self.compose_cmd("start", "relaybrain-pg")
            self.wait_pg()
        self.assertEqual((refused["ok"], refused["error"]), (False, "PrimaryIdentityRefused:outside_network"))
        self.assertEqual((none["ok"], none["error"]), (False, "ClockdRefused:no_match"))
        self.assertTrue(self.client("resolve")["ok"])

    def _identity_change(self, act):
        before = self.pg_id()
        self.background("rbtest-pinned", "sample", "12", "0.005")
        time.sleep(4)
        # The boundary is when the act RETURNS: until then the old primary is still shutting down and its samples
        # are valid. After it, the old incarnation is gone and the pinned process must have no evidence.
        act()
        changed_at = time.time()
        self.wait_pg()
        pinned = self.collect("rbtest-pinned")
        fresh = self.client("sample", "3", "0.005")
        return before, changed_at, pinned, fresh

    def test_g_a_restarted_primary_fails_the_pinned_process_and_a_new_one_samples(self):
        before, changed_at, pinned, fresh = self._identity_change(lambda: self.compose_cmd("restart", "relaybrain-pg"))
        self.record["restart"] = {"pinned": pinned, "fresh": fresh}
        self.assertGreater(pinned["ok"], 100)
        self.assertLess(pinned["last_ok"], changed_at, "no evidence for the old incarnation after the restart")
        # The pinned process reached the restarted primary (valid host, fresh inspection of the same container) and
        # its receipt's postmaster start differed from the pinned one: the pin is what refused it (D1 §3.3).
        self.assertIs(pinned.get("postmaster_differs"), True, pinned)
        self.assertEqual(fresh["primary"][0], before, "a restart keeps the container id")
        self.assertGreater(fresh["ok"], 50, fresh)

    def test_h_a_re_created_primary_fails_the_pinned_process_and_a_new_one_takes_the_new_identity(self):
        before, changed_at, pinned, fresh = self._identity_change(
            lambda: self.compose_cmd("up", "-d", "--force-recreate", "relaybrain-pg"))
        self.record["re_create"] = {"pinned": pinned, "fresh": fresh}
        self.assertGreater(pinned["ok"], 100)
        self.assertLess(pinned["last_ok"], changed_at)
        # The pinned container id is gone: clockd's fresh inspection of it fails next to a valid host part.
        self.assertIn("PrimaryUnavailable", pinned["failures"], pinned["failures"])
        self.assertNotEqual(fresh["primary"][0], before)
        self.assertEqual(fresh["primary"][0], self.pg_id())
        self.assertGreater(fresh["ok"], 50, fresh)

    def test_i_the_exchange_under_cpu_load(self):
        seconds = float(os.environ.get("RB_TEST_CLOCKD_LOAD_SECONDS", "60"))
        # Half the CPUs by default: a WSL2 test host shares its VM with other work. RB_TEST_CLOCKD_LOAD_CPUS overrides.
        cpus = int(os.environ.get("RB_TEST_CLOCKD_LOAD_CPUS", max(1, (os.cpu_count() or 2) // 2)))
        burn = "import multiprocessing as m,time\ndef b():\n  while True: pass\n" \
               "[m.Process(target=b,daemon=True).start() for _ in range(%d)]\ntime.sleep(%d)\n" % (cpus, seconds + 30)
        run(["docker", "run", "-d", "--name", "rbtest-load", "--network", "none", self.api_image, "python", "-c", burn])
        try:
            time.sleep(2)
            result = self.client("sample", str(seconds), "0.005", timeout=seconds + 120)
        finally:
            run(["docker", "rm", "-f", "rbtest-load"], check=False)
        rate = result["begins_answered"] * 2 / seconds
        result["docker_inspect_calls_per_s"] = round(rate, 1)
        result["seconds"] = seconds
        result["cpus_burnt"] = cpus
        self.record["load"] = result
        self.assertNotIn("setup_error", result)
        self.assertGreater(result["ok"], seconds * 20, result)
        self.assertLess(result["max_ok_gap_s"], 2.0, result)


if __name__ == "__main__":
    unittest.main()
