"""The Solo-Compose images on a real Docker engine (D1 §3.6, slice D1-b): relaybrain-container as PID 1 of the built
images, in the compose posture (a non-root uid, cap_drop ALL, a read-only root).

Runs only when both images are named (built from deployment/solo-compose/Dockerfile at this commit) and a docker CLI
answers; rootless Docker is enough (nothing here needs host privileges, the reboot is scripts/reboot_drill.py):

    RB_TEST_CONTAINER_API_IMAGE=relaybrain-api:<sha> RB_TEST_CONTAINER_LIFECYCLE_IMAGE=relaybrain-lifecycle:<sha> \
    [RB_TEST_CONTAINER_PREFIX=<name prefix>] python -m unittest -v test_container_images_live

Every container, network and directory it creates carries the prefix and is removed at the end.
"""
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

API = os.environ.get("RB_TEST_CONTAINER_API_IMAGE") or ""
LIFECYCLE = os.environ.get("RB_TEST_CONTAINER_LIFECYCLE_IMAGE") or ""
PREFIX = os.environ.get("RB_TEST_CONTAINER_PREFIX") or "rbtest-d1b"
TESTS = Path(__file__).resolve().parent
UID = "4242:4242"
POSTURE = ["--user", UID, "--cap-drop", "ALL", "--read-only", "--security-opt", "no-new-privileges"]
LIVEZ = ("import urllib.request,urllib.error,sys\n"
         "try:\n r=urllib.request.urlopen('http://127.0.0.1:8766/livez',timeout=2);print(r.status,r.read().decode())\n"
         "except urllib.error.HTTPError as e:print(e.code,e.read().decode())\n")


def docker_ok():
    if not (API and LIFECYCLE) or shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "version"], stdin=subprocess.DEVNULL, capture_output=True, timeout=60).returncode == 0


ENABLED = docker_ok()


def run(argv, timeout=120, check=True):
    done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    if check and done.returncode != 0:
        raise AssertionError("%s exited %d: %s" % (argv[:4], done.returncode, (done.stderr or "")[-800:]))
    return done


def until(predicate, bound=60.0, interval=.25):
    end = time.monotonic() + bound
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


@unittest.skipUnless(ENABLED, "needs RB_TEST_CONTAINER_API_IMAGE, RB_TEST_CONTAINER_LIFECYCLE_IMAGE and a docker engine")
class Images(unittest.TestCase):
    serial = 0

    def setUp(self):
        self.names = []
        self.networks = []
        self.dirs = []

    def tearDown(self):
        if self.names:
            run(["docker", "rm", "-f", *self.names], check=False)
        for network in self.networks:
            run(["docker", "network", "rm", network], check=False)
        for directory in self.dirs:
            shutil.rmtree(directory, ignore_errors=True)

    def name(self, label):
        Images.serial += 1
        name = "%s-%s-%d" % (PREFIX, label, Images.serial)
        self.names.append(name)
        return name

    def directory(self):
        d = tempfile.mkdtemp(prefix=PREFIX + "-")
        os.chmod(d, 0o777)  # the containers run as another uid (under rootless Docker, a subordinate one)
        self.dirs.append(d)
        return d

    def start(self, image, program, *, label="c", extra=(), posture=True):
        name = self.name(label)
        argv = ["docker", "run", "-d", "--name", name, *(POSTURE if posture else ()), *extra, image]
        if program is not None:
            argv += ["python", "-c", program]
        run(argv)
        return name

    def wait(self, name, bound=60):
        return int(run(["docker", "wait", name], timeout=bound).stdout.strip())

    def state(self, name):
        return json.loads(run(["docker", "inspect", name]).stdout)[0]["State"]

    def logs(self, name):
        done = run(["docker", "logs", name], check=False)
        return done.stdout + done.stderr

    def livez(self, name):
        done = run(["docker", "exec", name, "python", "-I", "-c", LIVEZ], check=False)
        return done.stdout.strip()

    # ------------------------------------------------------------------------------------------------- tests
    def test_a_the_images_declare_the_wrapper_the_healthcheck_and_a_non_root_user(self):
        for image, program in ((API, "relaybrain-pg-source"), (LIFECYCLE, "relaybrain-pg-lifecycle")):
            with self.subTest(image=image):
                config = json.loads(run(["docker", "image", "inspect", image]).stdout)[0]["Config"]
                self.assertEqual(config["Entrypoint"][0], "relaybrain-container")
                self.assertEqual(config["Cmd"][0], program)
                self.assertEqual(config["User"], "10001:10001")
                self.assertEqual(config["StopSignal"], "SIGTERM")
                self.assertIn("/livez", " ".join(config["Healthcheck"]["Test"]))
                self.assertIn("127.0.0.1", " ".join(config["Healthcheck"]["Test"]))
                self.assertEqual("--boot-wait-config" in config["Entrypoint"], image == API)

    def test_b_the_wrapper_is_pid_1_and_the_program_its_child(self):
        name = self.start(LIFECYCLE, "import time; time.sleep(120)")
        until(lambda: self.state(name)["Running"])
        cmdline = run(["docker", "exec", name, "cat", "/proc/1/cmdline"]).stdout.replace("\0", " ")
        self.assertIn("relaybrain-container", cmdline)
        parents = run(["docker", "exec", name, "python", "-I", "-c",
                       "import os\nfor p in os.listdir('/proc'):\n if p.isdigit():\n"
                       "  t=open('/proc/%s/stat'%p).read();c=open('/proc/%s/cmdline'%p).read()\n"
                       "  print(p,t[t.rindex(')')+2:].split()[1],'sleep' in c)"]).stdout.split("\n")
        rows = [line.split() for line in parents if line.strip()]
        self.assertTrue(any(row[2] == "True" and row[1] == "1" for row in rows), rows)

    def test_c_each_exit_code_of_the_program(self):
        for code in (0, 2, 4, 5):
            with self.subTest(code=code):
                name = self.start(LIFECYCLE, "import sys; sys.exit(%d)" % code, label="exit%d" % code)
                self.assertEqual(self.wait(name), code)
        name = self.start(LIFECYCLE, "import os,signal; os.kill(os.getpid(), signal.SIGKILL)", label="kill")
        self.assertEqual(self.wait(name), 137)

    def test_d_exit_3_parks_the_container_unhealthy_and_a_stop_ends_it(self):
        name = self.start(LIFECYCLE, "import sys; sys.exit(3)", label="park",
                          extra=("--health-interval", "1s", "--health-retries", "1", "--health-start-period", "0s",
                                 "--health-timeout", "3s"))
        self.assertTrue(until(lambda: "needs-operator" in self.livez(name)), self.logs(name))
        self.assertEqual(self.livez(name), '503 {"live":false,"state":"needs-operator"}')
        self.assertTrue(until(lambda: self.state(name).get("Health", {}).get("Status") == "unhealthy"))
        self.assertTrue(self.state(name)["Running"])
        run(["docker", "stop", "-t", "20", name], timeout=60)
        self.assertEqual(self.state(name)["ExitCode"], 143)
        self.assertIn("parked (the program exited 3)", self.logs(name))

    def test_e_restart_on_failure_restarts_4_and_never_3(self):
        four = self.start(LIFECYCLE, "import sys,time; time.sleep(.5); sys.exit(4)", label="r4",
                          extra=("--restart", "on-failure"))
        three = self.start(LIFECYCLE, "import sys; sys.exit(3)", label="r3", extra=("--restart", "on-failure"))
        self.assertTrue(until(lambda: json.loads(run(["docker", "inspect", four]).stdout)[0]["RestartCount"] >= 2))
        self.assertTrue(until(lambda: "needs-operator" in self.livez(three)))
        time.sleep(3)
        self.assertEqual(json.loads(run(["docker", "inspect", three]).stdout)[0]["RestartCount"], 0)
        self.assertTrue(self.state(three)["Running"])

    def test_f_docker_stop_is_forwarded_and_the_exit_is_143(self):
        program = ("import signal,sys,time\n"
                   "def stop(n,f):\n print('got',n,flush=True);sys.exit(0)\n"
                   "signal.signal(signal.SIGTERM,stop)\nprint('up',flush=True)\n"
                   "while True:time.sleep(.05)\n")
        name = self.start(LIFECYCLE, program, label="stop")
        self.assertTrue(until(lambda: "up" in self.logs(name)))
        started = time.monotonic()
        run(["docker", "stop", "-t", "30", name], timeout=60)
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(self.state(name)["ExitCode"], 143)
        self.assertIn("got 15", self.logs(name))

    def test_g_orphans_are_reaped_by_pid_1(self):
        program = ("import os,time\nfor _ in range(16):\n if os.fork()==0:\n  if os.fork()==0:\n"
                   "   time.sleep(.3);os._exit(0)\n  os._exit(0)\nprint('forked',flush=True)\ntime.sleep(120)\n")
        name = self.start(LIFECYCLE, program, label="reap")
        self.assertTrue(until(lambda: "forked" in self.logs(name)))
        time.sleep(2)
        zombies = run(["docker", "exec", name, "python", "-I", "-c",
                       "import os\nn=0\nfor p in os.listdir('/proc'):\n if p.isdigit():\n"
                       "  try:t=open('/proc/%s/stat'%p).read()\n  except OSError:continue\n"
                       "  s,pp=t[t.rindex(')')+2:].split()[:2]\n  n+=s=='Z' and pp=='1'\nprint(n)"]).stdout.strip()
        self.assertEqual(zombies, "0")

    def test_h_livez_is_on_the_loopback_only(self):
        network = PREFIX + "-net-%d" % os.getpid()
        run(["docker", "network", "create", network])
        self.networks.append(network)
        target = self.start(LIFECYCLE, "import time; time.sleep(120)", label="lz", extra=("--network", network))
        self.assertTrue(until(lambda: self.livez(target).startswith("200")))
        self.assertEqual(self.livez(target), '200 {"live":true,"state":"running"}')
        address = json.loads(run(["docker", "inspect", target]).stdout)[0]["NetworkSettings"]["Networks"][network]["IPAddress"]
        probe = ("import socket,sys\ns=socket.socket();s.settimeout(3)\n"
                 "try:s.connect((sys.argv[1],8766));print('open')\nexcept OSError as e:print('closed',type(e).__name__)\n")
        other = run(["docker", "run", "--rm", "--network", network, *POSTURE, LIFECYCLE, "python", "-c", probe,
                     address], timeout=120).stdout
        self.assertIn("closed", other)
        self.assertNotIn("open", other.replace("closed", ""))
        listening = run(["docker", "exec", target, "python", "-I", "-c",
                         "for l in open('/proc/net/tcp').read().splitlines()[1:]:\n f=l.split()\n"
                         " if f[3]=='0A':print(f[1])\n"
                         "for l in open('/proc/net/tcp6').read().splitlines()[1:]:\n f=l.split()\n"
                         " if f[3]=='0A':print(f[1])\n"]).stdout.split()
        self.assertIn("0100007F:%04X" % 8766, listening)
        self.assertEqual([entry for entry in listening if entry.endswith(":%04X" % 8766)], ["0100007F:%04X" % 8766])

    def test_i_the_boot_wait_holds_the_program_until_clockd_answers_synchronized(self):
        sockets, config, out = self.directory(), self.directory(), self.directory()
        Path(config, "config.json").write_text(json.dumps({
            "clock": {"clockd": {"socket": "/run/relaybrain-clockd/clockd.sock", "uid": 4242}},
            "database": {"hostaddr": "172.31.250.10"}}))
        os.chmod(Path(config, "config.json"), 0o644)
        clockd = self.name("clockd")
        run(["docker", "run", "-d", "--name", clockd, *POSTURE, "-v", "%s:/run/relaybrain-clockd" % sockets,
             "-v", "%s:/tests:ro" % TESTS, LIFECYCLE, "python", "-I", "/tests/support/clockd_fake_server.py",
             "/run/relaybrain-clockd/clockd.sock", "6"])
        self.assertTrue(until(lambda: Path(sockets, "clockd.sock").exists()), self.logs(clockd))
        api = self.name("api")
        program = ("import pathlib,time\npathlib.Path('/out/started').write_text(str(time.monotonic_ns()))\n"
                   "time.sleep(120)\n")
        run(["docker", "run", "-d", "--name", api, *POSTURE, "-v", "%s:/run/relaybrain-clockd:ro" % sockets,
             "-v", "%s:/run/relaybrain:ro" % config, "-v", "%s:/out" % out, API, "python", "-c", program])
        self.assertTrue(until(lambda: "boot_wait" in self.livez(api), bound=20), self.logs(api))
        self.assertEqual(self.livez(api), '200 {"live":true,"state":"boot_wait"}')
        self.assertFalse(Path(out, "started").exists())
        self.assertTrue(until(lambda: Path(out, "started").exists(), bound=60), self.logs(api) + self.logs(clockd))
        synchronized_from = int(Path(sockets, "synchronized-from").read_text())
        started = int(Path(out, "started").read_text())
        self.assertGreaterEqual(started, synchronized_from)
        logs = self.logs(api)
        self.assertIn("boot wait: clockd not synchronized yet (host_unavailable)", logs)
        self.assertIn("boot wait passed: clockd answered synchronized", logs)
        self.assertTrue(until(lambda: "running" in self.livez(api)))

    def test_j_the_real_entrypoints_park_on_a_refused_configuration(self):
        for image, program in ((API, "relaybrain-pg-source"), (LIFECYCLE, "relaybrain-pg-lifecycle")):
            with self.subTest(image=image):
                name = self.start(image, None, label="real")
                self.assertTrue(until(lambda: "needs-operator" in self.livez(name)), self.logs(name))
                logs = self.logs(name)
                self.assertIn(program + " refused configuration", logs)
                self.assertIn("parked (the program exited 3)", logs)
                if image == API:
                    self.assertIn("boot wait skipped", logs)
                self.assertNotIn("Traceback", logs)


if __name__ == "__main__":
    unittest.main()
