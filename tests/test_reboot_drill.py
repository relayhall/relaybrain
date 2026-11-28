"""scripts/reboot_drill.py without root (D1-b): the evaluation of a restart (pure), the rendered compose project, and,
when the built images are named and a docker engine answers, a rehearsal of the drill on rootless Docker: the project
comes up (the boot wait passes against a synthetic clockd in a sidecar, the parked container parks), is stopped and
started again by `docker compose`, and verify --rehearse reads it back. The restart policy across a real daemon or
host restart, and the real clockd unit, are the rootful drill (a dispatcher step)."""
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("reboot_drill", ROOT / "scripts" / "reboot_drill.py")
drill = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(drill)

API = os.environ.get("RB_TEST_CONTAINER_API_IMAGE") or ""
LIFECYCLE = os.environ.get("RB_TEST_CONTAINER_LIFECYCLE_IMAGE") or ""
PREFIX = os.environ.get("RB_TEST_CONTAINER_PREFIX") or "rbtest-d1b"


def docker_ok():
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "version"], stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=60).returncode == 0


DOCKER = docker_ok()
T0 = 1_800_000_000 * 10**9


def stamp(ns):
    seconds, frac = divmod(ns, 10**9)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) + ".%09dZ" % frac


def container(cid, started, running=True, exit_code=0, restarts=0):
    return {"id": cid, "started_at": started, "running": running, "exit_code": exit_code, "restart_count": restarts}


def armed():
    return {"armed_at": stamp(T0), "armed_realtime_ns": T0, "boot_id": "a" * 36, "socket": "/run/x/clockd.sock",
            "containers": {"relaybrain-pg": container("p", stamp(T0 - 50 * 10**9)),
                           "drill-api": container("a", stamp(T0 - 40 * 10**9)),
                           "drill-parked": container("k", stamp(T0 - 40 * 10**9)),
                           "exit0-canary": container("c", stamp(T0 - 40 * 10**9))}}


def observed(**changes):
    after = T0 + 120 * 10**9
    value = {"containers": {"relaybrain-pg": container("p", stamp(after)),
                            "drill-api": container("a", stamp(after)),
                            "drill-parked": container("k", stamp(after)),
                            "exit0-canary": container("c", stamp(T0 - 40 * 10**9), running=False, exit_code=0)},
             "events": {"drill-api": [{"event": "start", "first": False, "realtime_ns": T0 - 30 * 10**9},
                                      {"event": "signal", "signal": 15, "realtime_ns": T0 + 10 * 10**9},
                                      {"event": "start", "first": False, "realtime_ns": after + 5 * 10**9}],
                        "drill-parked": [{"event": "start", "first": True, "realtime_ns": T0 - 30 * 10**9},
                                         {"event": "start", "first": False, "realtime_ns": after + 1}]},
             "boot_id": "b" * 36,
             "api_lines": [stamp(after + 10**9) + " relaybrain-container: boot wait: clockd not synchronized yet"
                           " (host_unavailable) after 0 s; waiting",
                           stamp(after + 4 * 10**9) + " relaybrain-container: boot wait passed: clockd answered"
                           " synchronized after 3.0 s"],
             "api_livez": '200 {"live":true,"state":"running"}',
             "parked_livez": '200 {"live":true,"state":"running"}',
             "clockd_active": True, "socket": True, "docker": "29.9.2"}
    value.update(changes)
    return value


class Evaluate(unittest.TestCase):
    def test_a_graceful_restart_that_kept_every_property_passes(self):
        result = drill.evaluate(armed(), observed(), "graceful")
        self.assertTrue(result["passed"], result)
        self.assertEqual(set(result["properties"]), {"api_restarted", "boot_wait_logged_before_start", "api_livez", "stop_forwarded",
                                                     "parked_unparked", "canary_rule", "primary_running"})
        self.assertTrue(result["info"]["boot_changed"])

    def fails(self, prop, expect="graceful", **changes):
        result = drill.evaluate(armed(), observed(**changes), expect)
        self.assertFalse(result["passed"])
        self.assertEqual(result["properties"][prop], "FAIL", result)
        return result

    def test_each_property_fails_on_its_own(self):
        o = observed()
        not_restarted = dict(o["containers"], **{"drill-api": container("a", stamp(T0 - 40 * 10**9), running=False,
                                                                         exit_code=143)})
        self.fails("api_restarted", containers=not_restarted)
        kept_running = dict(o["containers"], **{"drill-api": container("a", stamp(T0 - 40 * 10**9))})
        self.fails("api_restarted", containers=kept_running)
        recreated = dict(o["containers"], **{"drill-api": container("other", stamp(T0 + 200 * 10**9))})
        self.fails("api_restarted", containers=recreated)
        self.fails("boot_wait_logged_before_start", api_lines=o["api_lines"][:1])
        late = [o["api_lines"][0], stamp(T0 + 200 * 10**9) + " relaybrain-container: boot wait passed: x"]
        self.fails("boot_wait_logged_before_start", api_lines=late)
        self.fails("api_livez", api_livez='503 {"live":false,"state":"needs-operator"}')
        no_signal = dict(o["events"], **{"drill-api": [e for e in o["events"]["drill-api"] if e["event"] != "signal"]})
        self.fails("stop_forwarded", events=no_signal)
        still_parked = dict(o["events"], **{"drill-parked": o["events"]["drill-parked"][:1]})
        self.fails("parked_unparked", events=still_parked)
        self.fails("parked_unparked", parked_livez='503 {"live":false,"state":"needs-operator"}')
        restarted_canary = dict(o["containers"], **{"exit0-canary": container("c", stamp(T0 + 200 * 10**9))})
        self.fails("canary_rule", containers=restarted_canary)
        self.fails("primary_running", clockd_active=False)
        self.fails("primary_running", socket=False)
        pg_down = dict(o["containers"], **{"relaybrain-pg": container("p", stamp(T0), running=False)})
        self.fails("primary_running", containers=pg_down)

    def test_a_hard_restart_does_not_ask_for_a_forwarded_stop_or_the_canary_rule(self):
        o = observed()
        no_signal = dict(o["events"], **{"drill-api": [e for e in o["events"]["drill-api"] if e["event"] != "signal"]})
        result = drill.evaluate(armed(), observed(events=no_signal), "hard")
        self.assertTrue(result["passed"], result)
        self.assertNotIn("stop_forwarded", result["properties"])
        self.assertNotIn("canary_rule", result["properties"])

    def test_a_rehearsal_expects_the_canary_started_again(self):
        o = observed()
        started = dict(o["containers"], **{"exit0-canary": container("c", stamp(T0 + 200 * 10**9))})
        self.assertTrue(drill.evaluate(armed(), observed(containers=started), "rehearse")["passed"])
        self.assertFalse(drill.evaluate(armed(), observed(), "rehearse")["passed"])

    def test_docker_log_timestamps(self):
        self.assertEqual(drill._ts("2026-10-29T06:00:00.123456789Z text"), 1793253600123456789)
        self.assertEqual(drill._ts("2026-10-29T06:00:00.5Z text"), 1793253600500000000)


class Guards(unittest.TestCase):
    def test_clean_refuses_a_directory_that_is_not_this_drill_s(self):
        with tempfile.TemporaryDirectory() as root:
            work = Path(root)
            with self.assertRaises(SystemExit):
                drill.check_drill_work(work)
            (work / "compose.yml").write_text("name: someone-else\nservices: {}\n")
            with self.assertRaises(SystemExit):
                drill.check_drill_work(work)
            (work / "compose.yml").write_text("services: {}\n# name: rbreboot\n")
            with self.assertRaises(SystemExit):
                drill.check_drill_work(work)
            with self.assertRaises(SystemExit):
                drill.check_drill_work(work / "missing")
            (work / "compose.yml").write_text("name: rbreboot\nservices: {}\n")
            self.assertIsNone(drill.check_drill_work(work))
            (work / "compose.yml").unlink()
            (work / drill.STATE).write_text("{}")
            self.assertIsNone(drill.check_drill_work(work))

    def test_arm_refuses_an_existing_clockd_unit(self):
        with tempfile.TemporaryDirectory() as root:
            unit = Path(root) / drill.UNIT
            self.assertIsNone(drill.refuse_existing_unit(unit))
            unit.write_text("[Unit]\n")
            with self.assertRaises(SystemExit):
                drill.refuse_existing_unit(unit)
            unit.unlink()
            unit.symlink_to(Path(root) / "elsewhere")
            with self.assertRaises(SystemExit):
                drill.refuse_existing_unit(unit)
        source = (ROOT / "scripts" / "reboot_drill.py").read_text()
        body = source.split("def install_clockd(")[1].split("\ndef ")[0]
        first = body.split("\n")[1].strip()
        self.assertEqual(first, "refuse_existing_unit()", "install_clockd refuses first, before it writes anything")


class Answer:
    def __init__(self, returncode=1, stdout=""):
        self.returncode, self.stdout = returncode, stdout


class RootfulGuards(unittest.TestCase):
    def test_arm_refuses_a_clockd_unit_systemd_knows_anywhere(self):
        seen = []

        def runner(argv):
            seen.append(argv)
            return Answer(0)
        with self.assertRaises(SystemExit):
            drill.refuse_any_clockd_unit(runner)
        self.assertEqual(seen, [["systemctl", "cat", drill.UNIT]])
        self.assertIsNone(drill.refuse_any_clockd_unit(lambda argv: Answer(1)))

    def namespace(self, docker0=False, bridge=False, addr="lo UNKNOWN 127.0.0.1/8 ::1/128\neth0 UP 10.0.0.5/24\n",
                  addr_rc=0):
        def runner(argv):
            if argv[:4] == ["ip", "-br", "link", "show"]:
                return Answer(0 if {"docker0": docker0, drill.BRIDGE: bridge}[argv[4]] else 1)
            if argv == ["ip", "-br", "addr"]:
                return Answer(addr_rc, addr)
            raise AssertionError(argv)
        return runner

    def test_arm_refuses_a_shared_namespace_in_use(self):
        self.assertIsNone(drill.refuse_shared_namespace(self.namespace()))
        for label, runner in (("docker0", self.namespace(docker0=True)), ("bridge", self.namespace(bridge=True)),
                              ("subnet", self.namespace(addr="lo UNKNOWN 127.0.0.1/8\nbr-x UP 172.31.251.1/24\n")),
                              ("ip failed", self.namespace(addr_rc=1))):
            with self.subTest(label=label):
                with self.assertRaises(SystemExit):
                    drill.refuse_shared_namespace(runner)
        # another drill's subnet (D1-a's 172.31.250.0/24) is not this one
        self.assertIsNone(drill.refuse_shared_namespace(self.namespace(addr="br-y UP 172.31.250.1/24\n")))

    def test_arm_runs_the_refusals_before_it_writes_anything(self):
        source = (ROOT / "scripts" / "reboot_drill.py").read_text()
        body = source.split("def arm(")[1].split("\ndef ")[0]
        order = [body.index(name) for name in ("require_rootful(args)", "refuse_any_clockd_unit()",
                                               "refuse_shared_namespace()", "work.mkdir(")]
        self.assertEqual(order, sorted(order))

    def test_work_must_be_absolute_and_is_resolved(self):
        seen = []
        original = drill.verify

        def capture(args, rehearse=False):  # stands in for the phase: no root act runs here
            seen.append(args.work)
            return 0
        drill.verify = capture
        try:
            with self.assertRaises(SystemExit) as refused:
                drill.main(["verify", "--work", "relative/dir"])
            self.assertEqual(refused.exception.code, 2, "the command line is refused (argparse)")
            self.assertEqual(seen, [], "the phase never ran with a relative --work")
            with tempfile.TemporaryDirectory() as root:
                drill.main(["verify", "--work", root + "/a/../b"])
                self.assertEqual(seen, [str(Path(root).resolve() / "b")])
        finally:
            drill.verify = original


class Render(unittest.TestCase):
    def test_the_project_has_the_compose_posture(self):
        with tempfile.TemporaryDirectory() as work:
            path = drill.render(work, 4242, 4242, "api:x", "lifecycle:x", drill.PG_IMAGE)
            import yaml  # noqa: PLC0415 - in the locked set
            spec = yaml.safe_load(path.read_text())
            self.assertEqual(spec["name"], "rbreboot")
            for service in ("drill-api", "drill-parked", "exit0-canary"):
                s = spec["services"][service]
                with self.subTest(service=service):
                    self.assertEqual((s["user"], s["cap_drop"], s["read_only"], s["network_mode"], s["restart"]),
                                     ("4242:4242", ["ALL"], True, "none", "on-failure"))
                    self.assertEqual(s["security_opt"], ["no-new-privileges:true"])
            self.assertEqual(spec["services"]["drill-api"]["image"], "api:x")
            self.assertEqual(spec["services"]["exit0-canary"]["entrypoint"][-1], "/drill/canary.py")
            self.assertIn("/run/relaybrain-clockd:/run/relaybrain-clockd:ro", spec["services"]["drill-api"]["volumes"])
            pg = spec["services"]["relaybrain-pg"]
            self.assertEqual((pg["restart"], pg["user"], pg["cap_drop"]), ("unless-stopped", "4242:4242", ["ALL"]))
            self.assertEqual(pg["networks"][drill.NETWORK]["ipv4_address"], drill.ADDRESS)
            self.assertEqual(json.loads((Path(work) / "config" / "config.json").read_text()),
                             {"clock": {"clockd": {"socket": "/run/relaybrain-clockd/clockd.sock", "uid": 4242}},
                              "database": {"hostaddr": drill.ADDRESS}})
            self.assertIn("first_exit", (Path(work) / "drill" / "recorder.py").read_text())
            if DOCKER:
                done = subprocess.run(["docker", "compose", "-f", str(path), "config", "--quiet"],
                                      stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
                self.assertEqual(done.returncode, 0, done.stderr)

    def test_the_rootful_phases_refuse_without_root_and_the_switch(self):
        with tempfile.TemporaryDirectory() as work:
            for phase in ("arm", "verify", "clean"):
                with self.subTest(phase=phase):
                    argv = [phase, "--work", work]
                    if phase == "arm":
                        argv += ["--uid", "4242", "--gid", "4242", "--helper", "/x", "--api-image", "a",
                                 "--lifecycle-image", "b"]
                    env = dict(os.environ)
                    env.pop(drill.ENABLE_ENV, None)
                    done = subprocess.run(["python3" if shutil.which("python3") else "python",
                                           str(ROOT / "scripts" / "reboot_drill.py"), *argv], env=env,
                                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
                    self.assertNotEqual(done.returncode, 0)
                    self.assertIn("refused", done.stderr)


@unittest.skipUnless(API and LIFECYCLE and DOCKER, "needs the built images (RB_TEST_CONTAINER_*_IMAGE) and docker")
class Rehearsal(unittest.TestCase):
    def test_the_drill_runs_end_to_end_on_rootless_docker(self):
        project = (PREFIX + "-rbreboot").lower()
        work = Path(tempfile.mkdtemp(prefix=PREFIX + "-drill-"))
        sockets = Path(tempfile.mkdtemp(prefix=PREFIX + "-sock-"))
        os.chmod(sockets, 0o777)
        clockd = PREFIX + "-drill-clockd"
        compose = ["docker", "compose", "-f", str(work / "compose.yml")]
        try:
            drill.render(work, 4242, 4242, API, LIFECYCLE, drill.PG_IMAGE, socket_dir=str(sockets), project=project)
            for sub in ("out", "pgdata"):
                os.chmod(work / sub, 0o777)
            subprocess.run(["docker", "run", "-d", "--name", clockd, "--user", "4242:4242", "--cap-drop", "ALL",
                            "-v", "%s:/run/relaybrain-clockd" % sockets, "-v", "%s:/tests:ro" % (ROOT / "tests"),
                            LIFECYCLE, "python", "-I", "/tests/support/clockd_fake_server.py",
                            "/run/relaybrain-clockd/clockd.sock", "3", drill.ADDRESS], check=True, capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
            self.assertEqual(drill.main(["arm", "--work", str(work), "--rehearse",
                                         "--socket", str(sockets / "clockd.sock")]), 0)
            state = json.loads((work / drill.STATE).read_text())
            self.assertEqual(state["parked_livez"], '503 {"live":false,"state":"needs-operator"}')
            time.sleep(2)
            subprocess.run(compose + ["stop"], check=True, capture_output=True, timeout=300, stdin=subprocess.DEVNULL)
            time.sleep(1)
            subprocess.run(compose + ["start"], check=True, capture_output=True, timeout=300, stdin=subprocess.DEVNULL)
            code = drill.main(["verify", "--work", str(work), "--rehearse", "--bound", "120"])
            result = json.loads((work / drill.RESULT).read_text())
            self.assertEqual(code, 0, result)
            self.assertEqual(set(result["properties"].values()), {"PASS"})
        finally:
            subprocess.run(compose + ["down", "-v", "--remove-orphans"], capture_output=True, timeout=300, stdin=subprocess.DEVNULL)
            subprocess.run(["docker", "rm", "-f", clockd], capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
            # the primary's data directory belongs to a subordinate uid under rootless Docker
            subprocess.run(["docker", "run", "--rm", "--user", "0", "--entrypoint", "rm", "-v", "%s:/w" % work, LIFECYCLE,
                            "-rf", "/w/pgdata", "/w/out"], capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
            shutil.rmtree(work, ignore_errors=True)
            shutil.rmtree(sockets, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
