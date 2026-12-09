"""relaybrain-digest without the container (document door design 7.3): slot uids and pools, the SCM_RIGHTS wire, the
caller's answer validation, the worker process and its limits, the reaper's census and wipe, the import isolation the
image depends on, and the shipped deployment files.

What needs per-slot uids, CAP_SETUID and the shipped hardening runs in the escape drill
(tests/test_digest_escape_drill_live.py). Nothing here calls kill(-1): the reaper's kill runs only inside the drill's
container, as a slot uid.
"""
import ctypes
import json
import os
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

import yaml

from relaybrain import digest_reaper, digest_work, digester

ROOT = Path(__file__).resolve().parent.parent
MiB = 1024 * 1024


def _open_fds() -> set[int]:
    return {int(n) for n in os.listdir("/proc/self/fd")}


def spawn(argv, env, stdin_data=None, keep_fd=None):
    """posix_spawn a child whose stdin is /dev/null or a pipe closed right after `stdin_data`, and whose stdout is
    a pipe (the worker reads its request from stdin, which subprocess.run cannot give it beside stdin=DEVNULL)."""
    r_out, w_out = os.pipe()
    actions = [(os.POSIX_SPAWN_DUP2, w_out, 1), (os.POSIX_SPAWN_OPEN, 2, "/dev/null", os.O_WRONLY, 0)]
    r_in = w_in = None
    if stdin_data is None:
        actions.append((os.POSIX_SPAWN_OPEN, 0, "/dev/null", os.O_RDONLY, 0))
    else:
        r_in, w_in = os.pipe()
        actions.append((os.POSIX_SPAWN_DUP2, r_in, 0))
    if keep_fd is not None:
        os.set_inheritable(keep_fd, True)
    try:
        pid = os.posix_spawn(argv[0], argv, env, file_actions=actions)
    finally:
        os.close(w_out)
        if r_in is not None:
            os.close(r_in)
        if keep_fd is not None:
            os.set_inheritable(keep_fd, False)
    if w_in is not None:
        os.write(w_in, stdin_data)
        os.close(w_in)
    return pid, r_out


# Runs the worker with no capability in any set even when the test process holds some (a root CI container): drop
# the bounding set, the ambient and the inheritable set, then exec. Root execs with empty permitted and effective sets
# only when the bounding and inheritable sets are empty.
CAPLESS = ("import ctypes, os, sys\n"
           "libc = ctypes.CDLL(None, use_errno=True)\n"
           "[libc.prctl(24, c, 0, 0, 0) for c in range(64)]\n"
           "libc.prctl(47, 4, 0, 0, 0)\n"
           "libc.capset((ctypes.c_uint32 * 2)(0x20080522, 0), (ctypes.c_uint32 * 6)())\n"
           "os.execv(sys.argv[1], sys.argv[1:])\n")
WORKER = (sys.executable, "-I", "-m", "relaybrain.digest_worker")


def worker_argv():
    """The worker's argv, behind CAPLESS when this process holds capabilities (the worker refuses otherwise)."""
    if digest_work.capabilities_held():
        return [sys.executable, "-I", "-c", CAPLESS, *WORKER]
    return list(WORKER)


def finish(pid, r_out, timeout=60.0):
    """Read the child's stdout to EOF and reap it; kill it past the timeout."""
    out = bytearray()
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([r_out], [], [], 0.1)
            if ready:
                chunk = os.read(r_out, 65536)
                if not chunk:
                    break
                out.extend(chunk)
        else:
            os.kill(pid, signal.SIGKILL)
    finally:
        os.close(r_out)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), bytes(out)


class SlotUids(unittest.TestCase):
    def test_each_slot_needs_its_own_unprivileged_uid_apart_from_the_supervisor_and_the_service(self):
        ok = dict(supervisor_uid=0, slot_uids=(64100, 64101, 64102), forbidden_uids=frozenset({1000}))
        digester.validate_slot_uids(**ok)
        for bad in ({"slot_uids": (64100, 64100, 64102)}, {"slot_uids": (0, 64101, 64102)},
                    {"slot_uids": (64100, 64101, 1000)}, {"supervisor_uid": 64101}, {"slot_uids": ()},
                    {"supervisor_uid": 1000}):
            with self.subTest(bad=bad), self.assertRaises(digester.DigesterConfigError):
                digester.validate_slot_uids(**{**ok, **bad})

    def test_the_supervisor_derives_one_uid_per_slot_from_the_base(self):
        with tempfile.TemporaryDirectory() as tmp:
            sup = digester.DigesterSupervisor(socket_dir=tmp, work_root=tmp, uid_base=os.geteuid() + 100)
        self.assertEqual(sup.slot_uids, tuple(os.geteuid() + 100 + i for i in range(3)))
        self.assertEqual(sup.pools["probe"].slot_ids, (0, 1))
        self.assertEqual(sup.pools["digest"].slot_ids, (2,))
        with self.assertRaises(digester.DigesterConfigError):
            digester.DigesterSupervisor(socket_dir="/x", work_root="/x", uid_base=os.geteuid() - 1)


class Capabilities(unittest.TestCase):
    def test_the_spawning_thread_passes_on_no_ambient_or_inheritable_capability(self):
        """drop_inherited_capabilities on a thread of its own (capabilities are per thread): afterwards that thread's
        ambient and inheritable sets are empty and a child it starts holds no capability in any set. The live proof
        with a non-root supervisor holding ambient CAP_SETUID is DigestHostShapeCapabilitiesLive."""
        result = {}

        def run():
            digester.drop_inherited_capabilities()
            result["thread"] = digester.thread_capabilities()
            out = subprocess.run([sys.executable, "-I", "-c", "from relaybrain import digest_work as w; "
                                  "print(sorted(w.capabilities_held()))"], capture_output=True, text=True,
                                 stdin=subprocess.DEVNULL, timeout=60)
            result["child"] = out.stdout.strip()
        thread = threading.Thread(target=run)
        thread.start()
        thread.join(60)
        self.assertEqual((result["thread"]["CapAmb"], result["thread"]["CapInh"]), (0, 0))
        if os.geteuid() != 0:  # root keeps a full permitted set across exec unless its bounding set is empty
            self.assertEqual(result["child"], "[]")

    def test_every_worker_and_reaper_spawn_follows_the_capability_drop(self):
        source = (ROOT / "src" / "relaybrain" / "digester.py").read_text(encoding="utf-8")
        # split so that tests/test_ci_shards.py's subprocess census does not read these anchors as call sites
        for spawn_call in ("proc = subprocess." + "Popen(WORKER_ARGV", "reaper = subprocess." + "run((*REAPER_ARGV"):
            before = source[:source.index(spawn_call)].rstrip().splitlines()[-1].strip()
            self.assertTrue(before.startswith("drop_inherited_capabilities()"), spawn_call)
        start = source[source.index("    def start(self)"):]
        self.assertTrue(start.splitlines()[1].strip().startswith("drop_inherited_capabilities()"))


class Pools(unittest.TestCase):
    def test_a_full_pool_with_a_full_queue_answers_busy(self):
        pool = digester.SlotPool((0,), queue_bound=1)
        self.assertEqual(pool.acquire(0.1), 0)
        waiter = threading.Thread(target=pool.acquire, args=(2.0,))
        waiter.start()
        time.sleep(0.2)
        self.assertIsNone(pool.acquire(0.1))  # one waiting already: queue full
        pool.release(0, retire=False)
        waiter.join()

    def test_a_retired_slot_is_never_handed_out(self):
        pool = digester.SlotPool((0, 1), queue_bound=4)
        slot = pool.acquire(0.1)
        pool.release(slot, retire=True)
        self.assertEqual(pool.acquire(0.1), 1)
        pool.release(1, retire=True)
        self.assertIsNone(pool.acquire(0.1))


class Wire(unittest.TestCase):
    def setUp(self):
        self.a, self.b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)
        tmp = tempfile.NamedTemporaryFile(delete=False)
        tmp.write(b"document")
        tmp.close()
        self.path = tmp.name
        self.addCleanup(os.unlink, self.path)

    def test_one_descriptor_and_one_line(self):
        fd = os.open(self.path, os.O_RDONLY)
        digester.send_fd_and_json(self.a, fd, {"op": "probe"})
        os.close(fd)
        got, payload = digester.recv_fd_and_json(self.b)
        self.assertEqual(payload, {"op": "probe"})
        self.assertEqual(os.pread(got, 8, 0), b"document")
        os.close(got)

    def test_two_descriptors_are_refused_and_both_closed(self):
        fds = [os.open(self.path, os.O_RDONLY), os.open(self.path, os.O_RDONLY)]
        raw = b'{"op":"probe"}\n'
        self.a.sendmsg([raw], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, bytes(ctypes.c_int(fds[0])) +
                                bytes(ctypes.c_int(fds[1])))])
        for fd in fds:
            os.close(fd)
        before = _open_fds()
        with self.assertRaises(digester.DigesterProtocolError):
            digester.recv_fd_and_json(self.b)
        self.assertEqual(_open_fds(), before)

    def test_oversize_or_malformed_requests_are_refused_and_the_descriptor_closed(self):
        for raw in (b"x" * 9000 + b"\n", b"[1,2]\n", b"{not json\n"):
            with self.subTest(raw=raw[:10]):
                a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                fd = os.open(self.path, os.O_RDONLY)
                a.sendmsg([raw], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, bytes(ctypes.c_int(fd)))])
                os.close(fd)
                before = _open_fds()
                with self.assertRaises(Exception):
                    digester.recv_fd_and_json(b)
                self.assertEqual(_open_fds(), before)
                a.close()
                b.close()

    def test_only_a_regular_file_opened_read_only_is_a_document(self):
        fd = os.open(self.path, os.O_RDONLY)
        self.assertTrue(digester.descriptor_is_readonly_file(fd))
        os.close(fd)
        fd = os.open(self.path, os.O_RDWR)
        self.assertFalse(digester.descriptor_is_readonly_file(fd))
        os.close(fd)
        r, w = os.pipe()
        self.assertFalse(digester.descriptor_is_readonly_file(r))
        os.close(r)
        os.close(w)


class FakeSupervisor:
    """A socket that answers like a supervisor, to test the CALLER's checks."""

    def __init__(self, answer):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "digest.sock")
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        self.srv.listen(4)
        self.answer = answer
        self.received_fd = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            try:
                fd, req = digester.recv_fd_and_json(conn)
            except Exception:
                conn.close()
                continue
            self.received_fd.append(fd is not None)
            if fd is not None:
                os.close(fd)
            body = self.answer(req)
            conn.sendall(body if isinstance(body, bytes) else json.dumps(body).encode() + b"\n")
            conn.close()

    def close(self):
        self.srv.close()
        self.dir.cleanup()


class Caller(unittest.TestCase):
    def doc(self, data=b"plain text"):
        tmp = tempfile.NamedTemporaryFile(delete=False)
        tmp.write(data)
        tmp.close()
        self.addCleanup(os.unlink, tmp.name)
        return tmp.name

    def fake(self, answer):
        fake = FakeSupervisor(answer)
        self.addCleanup(fake.close)
        return fake

    @staticmethod
    def probe_answer(req, **over):
        return {"protocol_version": 1, "request_id": req["request_id"], "status": "ok", "code": None,
                "media_type": "text/plain", "byte_length": 3, "sha256": "0" * 64, "pages": None,
                "dimensions": None, "word_count": 1, "sample": "abc", "digestion": "none", "scan": [],
                "secret_findings": [], "detail": None, **over}

    def test_peer_credentials_are_checked_before_the_descriptor_is_sent(self):
        fake = self.fake(self.probe_answer)
        client = digester.DigesterClient(fake.path, expected_supervisor_uid=os.geteuid() + 1)
        with self.assertRaises(digester.DigesterProtocolError):
            client.probe_path(self.doc(), "text/plain")
        time.sleep(0.1)
        self.assertEqual(fake.received_fd, [])

    def test_the_sample_is_cut_to_2_kib_by_the_caller(self):
        fake = self.fake(lambda req: self.probe_answer(req, sample="é" * 1500))
        result = digester.DigesterClient(fake.path, expected_supervisor_uid=os.geteuid()).probe_path(
            self.doc(), "text/plain")
        self.assertLessEqual(len(result.sample.encode("utf-8")), 2048)
        self.assertEqual(fake.received_fd, [True])

    def test_answers_that_are_not_bound_declared_or_clean_are_refused(self):
        cases = {
            "other request id": lambda req: self.probe_answer(req, request_id="f" * 32),
            "undeclared field": lambda req: self.probe_answer(req, extra="x"),
            "escaped NUL": lambda req: self.probe_answer(req, sample="a\x00b"),
            "unpaired surrogate": lambda req: json.dumps(self.probe_answer(req, sample="SURR")).replace(
                "SURR", "\\ud800").encode() + b"\n",
            "not JSON": lambda req: b"garbage\n",
            "over the bound": lambda req: self.probe_answer(req, detail="x" * (20 * 1024)),
            "wrong protocol": lambda req: self.probe_answer(req, protocol_version=2),
        }
        for name, answer in cases.items():
            with self.subTest(name):
                fake = self.fake(answer)
                client = digester.DigesterClient(fake.path, expected_supervisor_uid=os.geteuid())
                with self.assertRaises(digester.DigesterProtocolError):
                    client.probe_path(self.doc(), "text/plain")

    def test_a_writable_descriptor_is_never_passed(self):
        fake = self.fake(self.probe_answer)
        client = digester.DigesterClient(fake.path, expected_supervisor_uid=os.geteuid())
        fd = os.open(self.doc(), os.O_RDWR)
        self.addCleanup(os.close, fd)
        with self.assertRaises(digester.DigesterProtocolError):
            client.probe_fd(fd, "text/plain")
        self.assertEqual(fake.received_fd, [])

    def test_digest_answers_map_to_derived_or_a_known_absent_reason(self):
        def answer(text=None, **over):
            def make(req):
                base = {"protocol_version": 1, "request_id": req["request_id"]}
                return {**base, **({"status": "ok", "text": text, "pages": 1, "word_count": 2,
                                    "enriched_by": "pypdfium2@5.14.0", "truncated": False} if text else over)}
            return make
        client = lambda f: digester.DigesterClient(f.path, expected_supervisor_uid=os.geteuid())  # noqa: E731
        derived = client(self.fake(answer("two words"))).digest_path(self.doc(), "application/pdf")
        self.assertEqual(derived.text, "two words")
        absent = client(self.fake(answer(status="absent", reason="timeout", code="timeout"))).digest_path(
            self.doc(), "application/pdf")
        self.assertEqual(absent.reason, "timeout")
        odd = client(self.fake(answer(status="absent", reason="made-up"))).digest_path(self.doc(), "application/pdf")
        self.assertEqual(odd.reason, "worker-crash")
        with self.assertRaises(digester.DigesterBusyError):
            client(self.fake(answer(status="busy", code="busy"))).digest_path(self.doc(), "application/pdf")


class Worker(unittest.TestCase):
    """The worker as a real process (python -I -m relaybrain.digest_worker), without the uid switch."""

    def run_worker(self, request, data=b"Hello plain text.\n", flags=os.O_RDONLY, argv=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        doc = os.path.join(tmp.name, "doc")
        with open(doc, "wb") as fh:
            fh.write(data)
        fd = os.open(doc, flags)
        self.addCleanup(os.close, fd)
        work = os.path.join(tmp.name, "slot")
        os.mkdir(work, 0o700)
        line = json.dumps({**request, "fd": fd}).encode() + b"\n"
        code, out = finish(*spawn(argv or worker_argv(), {"TMPDIR": work, "PATH": "/usr/bin:/bin"},
                                  stdin_data=line, keep_fd=fd))
        return code, (json.loads(out) if out else None)

    def test_a_probe_answers_without_a_request_id(self):
        code, answer = self.run_worker({"op": "probe", "media_type": "text/plain"})
        self.assertEqual(code, 0)
        self.assertEqual(answer["status"], "ok")
        self.assertNotIn("request_id", answer)
        self.assertEqual(answer["sample"], "Hello plain text.")

    def test_a_writable_descriptor_is_refused(self):
        code, answer = self.run_worker({"op": "probe", "media_type": "text/plain"}, flags=os.O_RDWR)
        self.assertEqual((answer["status"], answer["detail"]), ("refused", "descriptor_not_rdonly"))

    def test_a_bad_request_line_gets_no_answer(self):
        result = finish(*spawn(worker_argv(), {"TMPDIR": "/"}, stdin_data=b"[]\n"))
        self.assertEqual(result, (2, b""))

    def test_the_worker_reads_all_four_capability_sets_and_counts_an_unreadable_one_as_held(self):
        status = {}
        with open("/proc/self/status") as fh:
            for line in fh:
                key, _, value = line.partition(":")
                status[key] = value.strip()
        expected = {k: status[k] for k in ("CapEff", "CapPrm", "CapInh", "CapAmb") if int(status[k], 16)}
        self.assertEqual(digest_work.capabilities_held(), expected)
        with unittest.mock.patch("builtins.open", side_effect=OSError("no proc")):
            self.assertEqual(set(digest_work.capabilities_held()), {"CapEff", "CapPrm", "CapInh", "CapAmb"})

    def test_a_worker_holding_capabilities_refuses_before_it_reads_the_request(self):
        """Its FIRST act: with any capability it answers worker_holds_capabilities and exits 4 without reading the
        request line or the descriptor. The real proof (a non-root supervisor with ambient CAP_SETUID) is the live
        DigestHostShapeCapabilitiesLive; here the test process's own capabilities stand in when it has any."""
        source = (ROOT / "src" / "relaybrain" / "digest_work.py").read_text(encoding="utf-8")
        main = source[source.index("def main("):]
        self.assertLess(main.index("capabilities_held()"), main.index("read_request()"))
        if not digest_work.capabilities_held():
            self.skipTest("needs a test process that holds capabilities (root); the live drill covers it")
        code, answer = self.run_worker({"op": "probe", "media_type": "text/plain"}, argv=list(WORKER))
        self.assertEqual((code, answer["status"], answer["detail"]), (4, "refused", "worker_holds_capabilities"))

    def test_limits_are_set_before_the_document_is_read(self):
        probe = ("import resource, json; from relaybrain import digest_work as w; w.apply_limits('{op}');"
                 "s = open('/proc/self/status').read();"
                 "print(json.dumps([resource.getrlimit(getattr(resource, n))[0] for n in "
                 "('RLIMIT_AS','RLIMIT_CORE','RLIMIT_FSIZE','RLIMIT_NPROC','RLIMIT_NOFILE')] + "
                 "['NoNewPrivs:\\t1' in s]))")
        for op, as_limit in (("probe", 512 * MiB), ("digest", 1536 * MiB)):
            out = subprocess.run([sys.executable, "-I", "-c", probe.format(op=op)], capture_output=True, text=True,
                                 stdin=subprocess.DEVNULL, timeout=60)
            limits = json.loads(out.stdout)
            self.assertEqual(limits[0], as_limit, op)
            self.assertEqual(limits[1:5], [0, 256 * MiB, 32, 64])
            self.assertTrue(limits[5])
        order = (ROOT / "src" / "relaybrain" / "digest_work.py").read_text(encoding="utf-8")
        main = order[order.index("def main("):]
        self.assertLess(main.index("apply_limits(op)"), main.index("(handler or handle)(request)"))

    def test_answers_are_bounded(self):
        too_big = digest_work.encode_answer("probe", {"status": "ok", "sample": "x" * (20 * 1024)})
        self.assertEqual(json.loads(too_big)["detail"], "answer_too_large")
        text = "a" * (digest_work.DIGEST_ANSWER_MAX_BYTES + 10)
        cut = json.loads(digest_work.encode_answer("digest", {"status": "ok", "text": text, "truncated": False}))
        self.assertTrue(cut["truncated"])
        self.assertLessEqual(len(json.dumps(cut).encode()), digest_work.DIGEST_ANSWER_MAX_BYTES)


class Reaper(unittest.TestCase):
    def test_the_census_reads_every_uid_field_and_skips_zombies(self):
        child, r_child = spawn([sys.executable, "-c", "import time; time.sleep(30)"], dict(os.environ))
        self.addCleanup(lambda: finish(child, r_child, timeout=0.0))
        self.assertIn(child, digest_reaper.live_pids_of_uid(os.getuid()))
        zombie, r_zombie = spawn([sys.executable, "-c", "pass"], dict(os.environ))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with open(f"/proc/{zombie}/status") as fh:
                if "State:\tZ" in fh.read():
                    break
            time.sleep(0.02)
        self.assertNotIn(zombie, digest_reaper.live_pids_of_uid(os.getuid()))
        finish(zombie, r_zombie)
        self.assertNotIn(os.getpid(), digest_reaper.live_pids_of_uid(os.getuid(), frozenset({os.getpid()})))

    def test_the_census_does_not_use_the_owner_of_the_proc_directory(self):
        source = (ROOT / "src" / "relaybrain" / "digest_reaper.py").read_text(encoding="utf-8")
        self.assertIn('f"/proc/{pid}/status"', source)
        self.assertNotIn("st_uid", source[source.index("def live_pids_of_uid"):source.index("def kill_all")])

    def test_the_wipe_empties_everything_a_worker_can_leave_and_follows_no_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            outside = os.path.join(tmp, "outside")
            os.mkdir(outside)
            Path(outside, "keep").write_text("x")
            slot = os.path.join(tmp, "slot")
            os.mkdir(slot, 0o700)
            os.makedirs(os.path.join(slot, "a", "b"))
            Path(slot, "a", "b", "f").write_text("x")
            os.chmod(os.path.join(slot, "a", "b"), 0)
            os.chmod(os.path.join(slot, "a"), 0)
            os.symlink(outside, os.path.join(slot, "link"))
            os.mkfifo(os.path.join(slot, "fifo"))
            Path(slot, "file").write_text("x")
            os.chmod(slot, 0o500)
            self.assertEqual(digest_reaper.wipe(slot), [])
            self.assertEqual(os.listdir(outside), ["keep"])
            self.assertEqual(stat.S_IMODE(os.stat(slot).st_mode), 0o700)

    def test_ipc_objects_of_a_uid_are_found_and_removed(self):
        libc = ctypes.CDLL(None, use_errno=True)
        shmid = libc.shmget(0, 4096, 0o1600)  # IPC_PRIVATE, IPC_CREAT
        if shmid < 0:
            self.skipTest("System V shared memory unavailable")
        self.addCleanup(libc.shmctl, shmid, 0, None)
        self.assertIn(f"shm:{shmid}", digest_reaper.ipc_objects_of_uid(os.getuid()))
        digest_reaper.remove_ipc_objects()
        self.assertNotIn(f"shm:{shmid}", digest_reaper.ipc_objects_of_uid(os.getuid()))

    def test_the_reaper_refuses_root(self):
        if os.getuid() != 0:
            self.skipTest("only meaningful as root")
        self.assertEqual(digest_reaper.main(["/nonexistent"]), 2)


class ImportIsolation(unittest.TestCase):
    def test_the_digester_modules_import_nothing_outside_their_lock(self):
        """The image installs the relaybrain wheel WITHOUT its dependencies: importing the digester must not reach
        governor.py (PyJWT), the fabric driver or any third-party module outside requirements-digest.txt."""
        code = ("import sys\n"
                "for name in ('jwt', 'cryptography', 'fastmcp', 'uvicorn', 'jsonschema', 'psycopg', 'httpx'):\n"
                "    sys.modules[name] = None\n"
                "import relaybrain.digester, relaybrain.digest_worker, relaybrain.digest_reaper, relaybrain.parsers\n"
                "bad = sorted(m for m in sys.modules if m.startswith('relaybrain.') and m not in "
                "{'relaybrain.digester','relaybrain.digest_work','relaybrain.digest_worker','relaybrain.digest_reaper',"
                "'relaybrain.digest_prescan','relaybrain.parsers'})\n"
                "print(bad)\n")
        out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                             stdin=subprocess.DEVNULL, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), "[]")


def tasks_needed(slots: int) -> int:
    """Tasks the digester may need at once: every slot's worker uid up to RLIMIT_NPROC, plus the supervisor's own
    threads (main, accept, one per connection: the active slots and each pool's full queue), one reaper per slot and
    the init process."""
    supervisor = 2 + slots + 2 * digester.DEFAULT_QUEUE_BOUND
    return slots * digest_work.WORKER_NPROC + supervisor + slots + 1


class Deployment(unittest.TestCase):
    def test_compose_overlay_has_the_designed_hardening_and_no_store_mount(self):
        doc = yaml.safe_load((ROOT / "deployment/digest/compose.digest.overlay.yml").read_text(encoding="utf-8"))
        svc = doc["services"]["relaybrain-digest"]
        self.assertEqual(svc["volumes"], ["relaybrain-digest-sock:/run/relaybrain-digest"])
        self.assertEqual((svc["network_mode"], svc["ipc"], svc["read_only"], svc["init"], svc["user"]),
                         ("none", "none", True, True, "0:0"))
        self.assertEqual(svc["cap_drop"], ["ALL"])
        self.assertEqual(sorted(svc["cap_add"]), ["SETGID", "SETUID"])
        self.assertIn("no-new-privileges:true", svc["security_opt"])
        self.assertNotIn("privileged", svc)
        base = int(svc["environment"]["DIGEST_UID_BASE"])
        slots = int(svc["environment"]["RB_DIGEST_PROBE_SLOTS"]) + int(svc["environment"]["RB_DIGEST_DIGEST_SLOTS"])
        self.assertEqual(slots, 3)
        self.assertGreaterEqual(svc["pids_limit"], tasks_needed(slots))
        self.assertLessEqual(svc["pids_limit"], 2 * tasks_needed(slots))  # still a bound, not a formality
        # the core's PUID and the owner of the CAS files and credentials, from the deployment's own settings
        self.assertEqual(svc["environment"]["RB_DIGEST_FORBIDDEN_UIDS"],
                         "${RELAYBRAIN_PUID:?set RELAYBRAIN_PUID},"
                         "${RELAYBRAIN_CAS_OWNER_UID:?set RELAYBRAIN_CAS_OWNER_UID}")
        tmpfs = {entry.split(":", 1)[0]: dict(o.split("=", 1) if "=" in o else (o, True)
                                              for o in entry.split(":", 1)[1].split(",")) for entry in svc["tmpfs"]}
        self.assertEqual(sorted(tmpfs), [f"/work/{i}" for i in range(slots)])
        for i in range(slots):
            opts = tmpfs[f"/work/{i}"]
            self.assertEqual((opts["uid"], opts["gid"], opts["mode"], opts["size"]),
                             (str(base + i), str(base + i), "0700", "256m"))
            self.assertTrue(opts.get("noexec"))

    def test_host_unit_has_the_designed_hardening(self):
        unit = {}
        for line in (ROOT / "deployment/digest/relaybrain-digest.service").read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.startswith("#"):
                key, _, value = line.partition("=")
                unit.setdefault(key, []).append(value)
        self.assertNotIn(unit["User"][0], ("root", "0", "relaybrain"))
        for key, value in (("PrivateNetwork", "yes"), ("ProtectProc", "invisible"), ("ProtectSystem", "strict"),
                           ("ProtectHome", "yes"), ("PrivateTmp", "yes"), ("NoNewPrivileges", "yes"),
                           ("CapabilityBoundingSet", "CAP_SETUID CAP_SETGID"), ("PrivateIPC", "yes"),
                           ("Delegate", "yes")):
            self.assertEqual(unit[key], [value], key)
        inaccessible = " ".join(unit["InaccessiblePaths"]).split()
        for path in ("/var/lib/relaybrain", "/etc/relaybrain", "/run/relaybrain", "/run/secrets"):
            self.assertIn(path, inaccessible)
        self.assertIn("RB_DIGEST_CGROUP_ROOT=auto", unit["Environment"])
        self.assertIn("RB_DIGEST_FORBIDDEN_UIDS=RELAYBRAIN_PUID,RELAYBRAIN_CAS_OWNER_UID", unit["Environment"])
        slots = digester.DEFAULT_PROBE_SLOTS + digester.DEFAULT_DIGEST_SLOTS
        self.assertGreaterEqual(int(unit["TasksMax"][0]), tasks_needed(slots))
        # the unit hands its ambient capabilities to the supervisor; the supervisor must clear them before a worker
        self.assertEqual(unit["AmbientCapabilities"], ["CAP_SETUID CAP_SETGID"])

    def test_dockerfile_pins_its_base_lock_and_ocr_packages(self):
        text = (ROOT / "Dockerfile.digest").read_text(encoding="utf-8")
        self.assertRegex(text, r"FROM python:3\.12-slim-bookworm@sha256:[0-9a-f]{64}")
        self.assertIn("--require-hashes -r requirements-digest.txt", text)
        self.assertIn("--no-deps .", text)
        self.assertRegex(text, r"ARG TESSERACT_VERSION=\S+")
        self.assertRegex(text, r"ARG FFMPEG_VERSION=\S+")
        self.assertIn("audit_licenses.py --policy dependency-policy.digest.json", text)
        self.assertIn("--dpkg-status /var/lib/dpkg/status", text)

    def test_lock_and_policy_name_the_same_distributions_and_keep_the_core_allowlist(self):
        lock = {}
        for line in (ROOT / "requirements-digest.txt").read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                name, _, rest = line.partition("==")
                lock[name.strip()] = rest.split()[0]
                self.assertIn("--hash=sha256:", line)
        policy = json.loads((ROOT / "dependency-policy.digest.json").read_text(encoding="utf-8"))
        core = json.loads((ROOT / "dependency-policy.json").read_text(encoding="utf-8"))
        self.assertEqual({k: v for k, v in policy["distributions"].items() if k != "relaybrain"}, lock)
        self.assertEqual(policy["allowed_licenses"], core["allowed_licenses"])
        for name, entry in policy["licence_exceptions"].items():
            self.assertEqual(entry["version"], lock[name])
            self.assertTrue(entry["files"] and entry["basis"])
        for refused in ("pymupdf", "fitz", "ghostscript", "poppler", "python-poppler"):
            self.assertNotIn(refused, lock)

    def test_the_weights_record_names_a_revision_digest_and_licence(self):
        text = (ROOT / "docs/digester-licences.md").read_text(encoding="utf-8")
        section = text[text.index("## 3."):text.index("## 4.")]
        self.assertRegex(section, r"[0-9a-f]{40}")
        self.assertNotIn("`main`", section)
        rows = {}
        for line in section.splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if line.startswith("|") and len(cells) == 4 and not set(cells[0]) <= {"-"} and cells[0] != "Weights":
                rows[cells[0]] = cells
        self.assertEqual(set(rows), {"Layout \"heron\"", "TableFormer accurate", "TableFormer fast"})
        self.assertEqual(rows["Layout \"heron\""][3], "`apache-2.0`")
        for name in ("TableFormer accurate", "TableFormer fast"):
            self.assertEqual(rows[name][3], "`cdla-permissive-2.0`", name)
        self.assertRegex(rows["TableFormer accurate"][1], r"`v2\.3\.0` = `[0-9a-f]{40}`")


if __name__ == "__main__":
    unittest.main()
