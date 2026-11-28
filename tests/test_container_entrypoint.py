"""relaybrain-container, the Solo-Compose entrypoint wrapper (D1 §3.6, slice D1-b): the exit-code mapping, /livez on
the loopback, signal forwarding and reaping, and the boot wait on relaybrain-clockd.

The wrapper runs here as a real process (`python -m relaybrain.container`) around real programs; it is not PID 1, so
it makes itself the child subreaper and reaps the program's orphans as PID 1 would. The same behaviour as PID 1 of a
real container is tests/test_container_images_live.py. The boot-wait check runs against the synthetic clockd of the
D1-a suites (tests/support/clockd_fixture.py) on a real Unix socket, with the uid read patched as there."""
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from relaybrain import container as c
from relaybrain.foundation.postgres import clockd_protocol as p
from support import clockd_fixture as cf

PY = sys.executable
BOUND = 30.0
# Every signal a program can name, as a SigIgn bit mask (SIGKILL and SIGSTOP can never be ignored).
NAMEABLE = sum(1 << (s - 1) for s in signal.valid_signals() if s not in (signal.SIGKILL, signal.SIGSTOP))
PYTHON_IGNORES = (1 << (signal.SIGPIPE - 1)) | (1 << (signal.SIGXFSZ - 1))  # what a Python program sets itself


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def status_exit(code):
    return code << 8


def status_signal(signo):
    return signo


def livez(port, path="/livez", method="GET", timeout=2.0):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request(method, path)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


class Wrapped:
    """The wrapper as its own process, started by subprocess.run (closed stdin, a timeout) in a thread so the test can
    signal it while it runs; its pid is found by its unique /livez port on its command line."""

    def __init__(self, argv, port):
        self.result = None
        self.thread = threading.Thread(target=self._run, args=(argv,), daemon=True)
        self.thread.start()
        self.pid = until(lambda: self._find(port), bound=BOUND)
        if not self.pid:
            self.thread.join(BOUND)
            raise AssertionError("the wrapper did not start: %r" % (self.result,))

    def _run(self, argv):
        self.result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=BOUND)

    @staticmethod
    def _find(port):
        needle = "\0--livez-port\0%d\0" % port
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                cmdline = (entry / "cmdline").read_text()
            except OSError:
                continue
            if needle in cmdline and "relaybrain.container" in cmdline:
                return int(entry.name)
        return None

    def poll(self):
        return None if self.thread.is_alive() else self.result.returncode

    def send_signal(self, signo):
        os.kill(self.pid, signo)

    def finish(self):
        self.thread.join(BOUND + 5)
        if self.thread.is_alive():
            raise AssertionError("the wrapper did not end")
        return self.result.returncode, self.result.stdout, self.result.stderr


def until(predicate, bound=BOUND, interval=.05):
    end = time.monotonic() + bound
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


class Decide(unittest.TestCase):
    def test_exit_codes_without_a_stop(self):
        self.assertEqual(c.decide(status_exit(3), None), ("park", None))
        for code in (0, 1, 2, 4, 5, 70, 255):
            with self.subTest(code=code):
                self.assertEqual(c.decide(status_exit(code), None), ("exit", code))
        self.assertEqual(c.decide(status_signal(signal.SIGKILL), None), ("exit", 137))
        self.assertEqual(c.decide(status_signal(signal.SIGSEGV), None), ("exit", 128 + signal.SIGSEGV))

    def test_a_stop_is_never_parked_and_never_exits_0(self):
        self.assertEqual(c.decide(status_exit(0), signal.SIGTERM), ("exit", 143))
        self.assertEqual(c.decide(status_exit(0), signal.SIGINT), ("exit", 130))
        self.assertEqual(c.decide(status_exit(3), signal.SIGTERM), ("exit", 3))
        self.assertEqual(c.decide(status_exit(4), signal.SIGTERM), ("exit", 4))
        self.assertEqual(c.decide(status_signal(signal.SIGKILL), signal.SIGTERM), ("exit", 137))


class Livez(unittest.TestCase):
    def test_answers_by_state_and_heartbeat(self):
        now = [100.0]
        live = c.Liveness(clock=lambda: now[0])
        self.assertEqual(live.answer(), (200, b'{"live":true,"state":"running"}'))
        live.set("boot_wait")
        self.assertEqual(live.answer(), (200, b'{"live":true,"state":"boot_wait"}'))
        live.set("stopping")
        self.assertEqual(live.answer()[0], 200)
        now[0] += c.LOOP_STALL + 1
        self.assertEqual(live.answer(), (503, b'{"live":false,"state":"stalled"}'))
        live.heartbeat()
        self.assertEqual(live.answer()[0], 200)
        live.set("needs-operator")
        self.assertEqual(live.answer(), (503, b'{"live":false,"state":"needs-operator"}'))

    def test_the_listener_is_loopback_only_and_answers_livez_only(self):
        live = c.Liveness()
        port = free_port()
        server = c.livez_server(live, port)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            self.assertEqual(server.server_address, ("127.0.0.1", port))
            self.assertEqual(livez(port), (200, b'{"live":true,"state":"running"}'))
            for path in ("/", "/healthz", "/livez/", "/livez?x=1", "/knowledge/search"):
                with self.subTest(path=path):
                    self.assertEqual(livez(port, path), (404, b""))
            for method in ("POST", "PUT", "DELETE"):
                with self.subTest(method=method):
                    self.assertEqual(livez(port, method=method), (404, b""))
            live.set("needs-operator")
            self.assertEqual(livez(port), (503, b'{"live":false,"state":"needs-operator"}'))
        finally:
            server.shutdown()
            server.server_close()

    def test_the_bind_address_is_not_configurable(self):
        self.assertEqual(c.LIVEZ_HOST, "127.0.0.1")
        with patch.object(c, "ThreadingHTTPServer") as made:
            c.livez_server(c.Liveness(), 8766)
        self.assertEqual(made.call_args[0][0], ("127.0.0.1", 8766))


class Running(unittest.TestCase):
    """The wrapper as its own process around a real program."""

    def start(self, program, *extra, ignore=()):
        """ignore: signals the wrapper inherits as SIG_IGN from its launcher (set there, then exec into the wrapper)."""
        self.port = free_port()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        script = Path(self.tmp.name) / "program.py"
        script.write_text(textwrap.dedent(program))
        if ignore:
            numbers = tuple(int(n) for n in ignore)
            launcher = [PY, "-c", "import os,signal,sys\nfor n in %r:signal.signal(n,signal.SIG_IGN)\n"
                        "os.execv(sys.executable,[sys.executable]+sys.argv[1:])" % (numbers,),
                        "-m", "relaybrain.container"]
        else:
            launcher = [PY, "-m", "relaybrain.container"]
        proc = Wrapped([*launcher, "--livez-port", str(self.port), *extra, "--", PY, str(script), self.tmp.name],
                       self.port)
        self.addCleanup(self._kill, proc)
        return proc

    def _kill(self, proc):
        if proc.poll() is None:
            proc.send_signal(signal.SIGKILL)
        proc.thread.join(BOUND)

    def finish(self, proc):
        return proc.finish()

    def ready(self):
        def answered():
            try:
                return livez(self.port)
            except OSError:
                return None
        return until(answered)

    def test_restartable_codes_end_the_wrapper_with_that_code(self):
        for code in (0, 2, 4, 5):
            with self.subTest(code=code):
                proc = self.start("import sys; sys.exit(%d)\n" % code)
                returncode, _, err = self.finish(proc)
                self.assertEqual(returncode, code, err)
                self.assertNotIn("Traceback", err)

    def test_a_program_killed_by_a_signal_ends_the_wrapper_with_128_plus_it(self):
        proc = self.start("import os, signal; os.kill(os.getpid(), signal.SIGKILL)\n")
        self.assertEqual(self.finish(proc)[0], 137)

    def test_exit_3_parks_livez_needs_operator_and_a_stop_ends_it(self):
        proc = self.start("import sys; sys.exit(3)\n")
        self.assertTrue(until(lambda: self.ready() == (503, b'{"live":false,"state":"needs-operator"}')))
        time.sleep(1.5)
        self.assertIsNone(proc.poll(), "a parked wrapper stays up")
        proc.send_signal(signal.SIGTERM)
        returncode, _, err = self.finish(proc)
        self.assertEqual(returncode, 143)
        self.assertIn("parked (the program exited 3)", err)
        self.assertIn("stopped by signal 15 while parked", err)

    def test_a_stop_is_forwarded_and_a_clean_exit_after_it_is_not_0(self):
        proc = self.start("""
            import pathlib, signal, sys, time
            def stop(signo, frame):
                pathlib.Path(sys.argv[1], "got").write_text(str(signo)); sys.exit(0)
            signal.signal(signal.SIGTERM, stop)
            pathlib.Path(sys.argv[1], "up").write_text("1")
            while True: time.sleep(.05)
        """)
        self.assertTrue(until(lambda: (Path(self.tmp.name) / "up").exists()))
        self.assertEqual(self.ready()[0], 200)
        proc.send_signal(signal.SIGTERM)
        returncode, _, err = self.finish(proc)
        self.assertEqual(returncode, 143, err)
        self.assertEqual((Path(self.tmp.name) / "got").read_text(), str(int(signal.SIGTERM)))

    def test_a_non_stop_signal_is_forwarded_and_the_program_keeps_its_exit(self):
        proc = self.start("""
            import pathlib, signal, sys, time
            def hup(signo, frame):
                pathlib.Path(sys.argv[1], "hup").write_text("1"); sys.exit(4)
            signal.signal(signal.SIGHUP, hup)
            pathlib.Path(sys.argv[1], "up").write_text("1")
            while True: time.sleep(.05)
        """)
        self.assertTrue(until(lambda: (Path(self.tmp.name) / "up").exists()))
        proc.send_signal(signal.SIGHUP)
        self.assertEqual(self.finish(proc)[0], 4)
        self.assertTrue((Path(self.tmp.name) / "hup").exists())

    def test_the_program_starts_with_an_empty_mask_and_default_dispositions(self):
        proc = self.start("""
            import pathlib, signal, sys
            blocked = signal.pthread_sigmask(signal.SIG_BLOCK, [])
            names = ("SIGTERM", "SIGINT", "SIGHUP", "SIGCHLD", "SIGPIPE")
            status = open("/proc/self/status").read()
            fields = dict(line.split(":\\t", 1) for line in status.splitlines() if ":\\t" in line)
            pathlib.Path(sys.argv[1], "mask").write_text(repr(sorted(int(s) for s in blocked)) + " " + fields["SigIgn"].strip())
        """)
        self.assertEqual(self.finish(proc)[0], 0)
        blocked, ignored = (Path(self.tmp.name) / "mask").read_text().split()
        self.assertEqual(blocked, "[]")
        # The program's Python ignores SIGPIPE and SIGXFSZ itself after it starts; no other signal a program can name
        # is ignored. The C library's internal signals (glibc's 32 and 33, outside signal.valid_signals()) are not
        # compared: no program can name them, the C library installs its own handlers for them, and a runner's
        # ancestry may hand them down ignored (fast CI 6849).
        self.assertEqual(int(ignored, 16) & NAMEABLE & ~PYTHON_IGNORES, 0)

    def test_signals_ignored_by_the_wrapper_s_launcher_reach_the_program_at_default(self):
        # Positive control: the wrapper itself inherits SIG_IGN on SIGALRM and SIGTSTP (as from a runner or a shell);
        # the program must see both at default, because the wrapper resets every nameable signal at spawn.
        proc = self.start("""
            import os, pathlib, sys
            def ignored(pid):
                fields = dict(line.split(":\\t", 1) for line in open("/proc/%s/status" % pid).read().splitlines()
                              if ":\\t" in line)
                return fields["SigIgn"].strip()
            pathlib.Path(sys.argv[1], "mask").write_text(ignored(os.getppid()) + " " + ignored("self"))
        """, ignore=(signal.SIGALRM, signal.SIGTSTP))
        self.assertEqual(self.finish(proc)[0], 0)
        wrapper, program = (int(v, 16) for v in (Path(self.tmp.name) / "mask").read_text().split())
        for signo in (signal.SIGALRM, signal.SIGTSTP):
            with self.subTest(signal=signo.name):
                self.assertTrue(wrapper & (1 << (signo - 1)), "the control: the wrapper really ignores it")
                self.assertFalse(program & (1 << (signo - 1)), "the program sees it at default")
        self.assertEqual(program & NAMEABLE & ~PYTHON_IGNORES, 0)

    def test_orphans_of_the_program_are_reaped(self):
        proc = self.start("""
            import os, pathlib, sys, time
            for n in range(12):
                if os.fork() == 0:
                    if os.fork() == 0:
                        time.sleep(.3)
                        pathlib.Path(sys.argv[1], "ppid-%d" % n).write_text(str(os.getppid()))
                        os._exit(0)
                    os._exit(0)
            pathlib.Path(sys.argv[1], "up").write_text("1")
            time.sleep(60)
        """)
        self.assertTrue(until(lambda: (Path(self.tmp.name) / "up").exists()))

        def zombies():
            found = []
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    text = (entry / "stat").read_text()
                except OSError:
                    continue
                state, ppid = text[text.rindex(")") + 2:].split()[:2]
                if state == "Z" and int(ppid) == proc.pid:
                    found.append(entry.name)
            return found
        self.assertTrue(until(lambda: len(list(Path(self.tmp.name).glob("ppid-*"))) == 12, bound=10))
        time.sleep(.3)
        # Re-parented to the wrapper (the child subreaper here, PID 1 in a container), not to another ancestor ...
        parents = {p.read_text() for p in Path(self.tmp.name).glob("ppid-*")}
        self.assertEqual(parents, {str(proc.pid)})
        # ... and reaped by it.
        self.assertEqual(until(lambda: not zombies(), bound=5) and zombies(), [])
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(self.finish(proc)[0], 143)

    def test_a_program_that_cannot_start_is_parked(self):
        port = free_port()
        proc = Wrapped([PY, "-m", "relaybrain.container", "--livez-port", str(port), "--",
                        "/nonexistent/relaybrain-program"], port)
        self.addCleanup(lambda: proc.poll() is None and proc.send_signal(signal.SIGKILL))

        def answer():
            try:
                return livez(port)
            except OSError:
                return None
        self.assertEqual(until(answer)[0], 503)
        proc.send_signal(signal.SIGTERM)
        returncode, _, err = proc.finish()
        self.assertEqual(returncode, 143)
        self.assertIn("could not be started: FileNotFoundError", err)

    def test_a_refused_command_line_exits_2(self):
        for argv in ([], ["--"], ["--livez-port", "0", "--", PY, "-c", "pass"]):
            with self.subTest(argv=argv):
                done = subprocess.run([PY, "-m", "relaybrain.container", *argv], stdin=subprocess.DEVNULL,
                                      capture_output=True, text=True, timeout=BOUND)
                self.assertEqual(done.returncode, 2)

    def test_a_livez_port_in_use_exits_2(self):
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen(1)
            done = subprocess.run([PY, "-m", "relaybrain.container", "--livez-port", str(taken.getsockname()[1]), "--",
                                   PY, "-c", "pass"], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  timeout=BOUND)
        self.assertEqual(done.returncode, 2)
        self.assertIn("/livez cannot listen", done.stderr)


class BootWaitLoop(unittest.TestCase):
    """Wrapper._wait_for_clock with a scripted check (the clockd exchange itself is ClockdAnswer below)."""

    def wrapper(self, answers, config=True):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        path = Path(self.tmp.name) / "config.json"
        if config:
            path.write_text(json.dumps({"clock": {"clockd": {"socket": "/run/x/clockd.sock", "uid": 4242}},
                                        "database": {"hostaddr": cf.ADDRESS}}))
        calls, lines = [], []

        def check(*target):
            calls.append(target)
            if len(calls) > 400:  # a wait that never ends fails the test instead of hanging it
                raise AssertionError("the boot wait did not end")
            return answers[min(len(calls), len(answers)) - 1]
        w = c.Wrapper(["true"], boot_wait=str(path), check=check, boot_poll=.01, log=lines.append)
        signal.pthread_sigmask(signal.SIG_BLOCK, c.WAITED)
        self.addCleanup(signal.pthread_sigmask, signal.SIG_UNBLOCK, c.WAITED)
        return w, calls, lines

    def test_waits_until_synchronized(self):
        w, calls, lines = self.wrapper(["clockd_socket", "host_unavailable", "not_synchronized", "synchronized"])
        self.assertIsNone(w._wait_for_clock())
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[0], ("/run/x/clockd.sock", 4242, cf.ADDRESS))
        self.assertTrue(any("boot wait passed" in line for line in lines))
        self.assertTrue(any("(not_synchronized)" in line for line in lines))
        self.assertEqual(w.liveness.state, "boot_wait")

    def test_a_verdict_ends_the_wait_and_the_program_decides(self):
        self.assertEqual(c.VERDICTS, {"identity", "configuration", "own_domain"})
        for verdict in ("identity", "configuration", "own_domain"):
            with self.subTest(verdict=verdict):
                w, calls, lines = self.wrapper(["clockd_socket", verdict, "synchronized"])
                self.assertIsNone(w._wait_for_clock())
                self.assertEqual(len(calls), 2)
                self.assertTrue(any("the program decides" in line for line in lines))

    def test_no_clockd_block_skips_the_wait(self):
        w, calls, lines = self.wrapper(["synchronized"], config=False)
        self.assertIsNone(w._wait_for_clock())
        self.assertEqual(calls, [])
        self.assertTrue(any("boot wait skipped" in line for line in lines))

    def test_a_stop_during_the_wait_ends_it_with_the_signal(self):
        w, calls, lines = self.wrapper(["not_synchronized"])
        timer = threading.Timer(.3, os.kill, (os.getpid(), signal.SIGTERM))
        timer.start()
        self.addCleanup(timer.cancel)
        self.assertEqual(w._wait_for_clock(), signal.SIGTERM)
        self.assertGreater(len(calls), 3)

    def test_run_starts_the_program_only_after_the_boot_wait(self):
        w, calls, lines = self.wrapper(["clockd_socket", "not_synchronized", "synchronized"])
        order = []

        def spawn():
            order.append(len(calls))
            return os.posix_spawnp("true", ["true"], os.environ, setsigmask=())
        w.spawn = spawn
        w.livez_port = free_port()
        with patch.object(c, "subreaper", lambda: False):  # this test process must not become a subreaper
            self.assertEqual(w.run(), 0)
        self.assertEqual(order, [3], "spawned once, after the third check answered synchronized")

    def test_a_stop_during_the_boot_wait_ends_run_with_128_plus_the_signal(self):
        w, calls, lines = self.wrapper(["not_synchronized"])
        spawned = []
        w.spawn = lambda: spawned.append(1)
        w.livez_port = free_port()
        timer = threading.Timer(.3, os.kill, (os.getpid(), signal.SIGTERM))
        timer.start()
        self.addCleanup(timer.cancel)
        with patch.object(c, "subreaper", lambda: False):
            self.assertEqual(w.run(), 128 + signal.SIGTERM)
        self.assertEqual(spawned, [], "the program never started")
        self.assertTrue(any("stopped by signal 15 during the boot wait" in line for line in lines))

    def test_boot_wait_target(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "c.json"
            good = {"clock": {"clockd": {"socket": "/s", "uid": 7}}, "database": {"hostaddr": "10.0.0.2"}}
            path.write_text(json.dumps(good))
            self.assertEqual(c.boot_wait_target(str(path)), ("/s", 7, "10.0.0.2"))
            for bad in ({"clock": {"helper": "/x"}, "database": {"hostaddr": "10.0.0.2"}},
                        {"clock": {"clockd": {"socket": 1, "uid": 7}}, "database": {"hostaddr": "10.0.0.2"}},
                        {"clock": {"clockd": {"socket": "/s", "uid": "7"}}, "database": {"hostaddr": "10.0.0.2"}},
                        {"clock": {"clockd": {"socket": "/s", "uid": 7}}}):
                with self.subTest(bad=bad):
                    path.write_text(json.dumps(bad))
                    self.assertIsNone(c.boot_wait_target(str(path)))
            path.write_text("{not json")
            self.assertIsNone(c.boot_wait_target(str(path)))
            self.assertIsNone(c.boot_wait_target(str(Path(d) / "missing.json")))


class ClockdAnswer(unittest.TestCase):
    """clockd_answer against the synthetic clockd on a real socket (uid read patched to the fixture's TEST_UID)."""

    def setUp(self):
        self.fake = cf.FakeClockd()
        self.addCleanup(self.fake.close)
        self.uid = patch.object(p, "peer_uid", lambda connection: cf.TEST_UID)
        self.uid.start()
        self.addCleanup(self.uid.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.boot = Path(self.tmp.name) / "boot_id"
        self.boot.write_text(cf.BOOT + "\n")
        self.proc = cf.make_proc(Path(self.tmp.name) / "self")

    def answer(self, address=cf.ADDRESS, socket_path=None):
        return c.clockd_answer(socket_path or self.fake.path, cf.TEST_UID, address, boot_id_file=str(self.boot),
                               proc_self=self.proc)

    def test_synchronized(self):
        self.assertEqual(self.answer(), "synchronized")
        ops = [request["op"] for request in self.fake.requests]
        self.assertEqual(ops, ["resolve", "begin"], "the exchange stops after begin")

    def test_not_synchronized_without_a_consistent_previous_sample(self):
        self.fake.begin = lambda request: dict(self.fake.default_begin(request), host=cf.host_part(previous=False))
        self.assertEqual(self.answer(), "not_synchronized")

    def test_host_unavailable(self):
        self.fake.begin = lambda request: dict(self.fake.default_begin(request), host="host_unavailable")
        self.assertEqual(self.answer(), "host_unavailable")

    def test_inspection_failed_is_not_yet(self):
        self.fake.begin = lambda request: dict(self.fake.default_begin(request), inspection="inspection_failed")
        self.assertEqual(self.answer(), "inspection")

    def test_another_boot_or_domain_is_not_yet(self):
        self.fake.begin = lambda request: dict(self.fake.default_begin(request), boot_id="0" * 8 + cf.BOOT[8:])
        self.assertEqual(self.answer(), "domain")
        self.fake.begin = lambda request: dict(self.fake.default_begin(request), peer_domain="other")
        self.assertEqual(self.answer(), "domain")

    def test_refusals(self):
        for reason, expected in (("several_matches", "identity"), ("outside_network", "identity"),
                                 ("account_refused", "identity"), ("no_match", "no_match"),
                                 ("docker_unavailable", "docker_unavailable"), ("busy", "busy")):
            with self.subTest(reason=reason):
                self.fake.resolve = lambda request, reason=reason: p.refusal(reason)
                self.assertEqual(self.answer(), expected)
        self.fake.resolve = self.fake.default_resolve
        self.assertEqual(self.answer(address="10.9.9.9"), "identity")

    def test_no_socket_and_another_uid(self):
        self.assertEqual(self.answer(socket_path=str(Path(self.tmp.name) / "none.sock")), "clockd_socket")
        self.uid.stop()
        with patch.object(p, "peer_uid", lambda connection: cf.TEST_UID + 1):
            self.assertEqual(self.answer(), "clockd_socket")
        self.uid.start()

    def test_an_offset_domain_of_this_process_is_a_verdict(self):
        offset = cf.make_proc(Path(self.tmp.name) / "offset", offsets=cf.offsets_bytes(monotonic=3600))
        self.assertEqual(c.clockd_answer(self.fake.path, cf.TEST_UID, cf.ADDRESS, boot_id_file=str(self.boot),
                                         proc_self=offset), "own_domain")
        self.assertIn("own_domain", c.VERDICTS)

    def test_a_refused_client_configuration_is_a_verdict(self):
        self.assertEqual(c.clockd_answer(self.fake.path, 0, cf.ADDRESS, boot_id_file=str(self.boot),
                                         proc_self=self.proc), "configuration")


if __name__ == "__main__":
    unittest.main()
