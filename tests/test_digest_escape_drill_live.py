"""The digester escape drill (document door design 7.3, R2-B1), run for real in disposable containers.

Needs a rootless or rootful Docker with compose and a drill image built by scripts/digest_drill_image.py:

    RB_TEST_DIGEST_DRILL_IMAGE=<drill image tag> python -m unittest tests.test_digest_escape_drill_live

The digester container is started from the SHIPPED overlay (deployment/digest/compose.digest.overlay.yml) with only
the image swapped for the drill image (tests/support/compose.digest-drill.yml): its uid layout, capabilities, no
network, no IPC namespace, read-only root, per-slot tmpfs and no store volume are the shipped ones. A seeder and a
caller run in their own containers with the store volume. Fixture "exploits" run inside real workers
(tests/support/digest_drill_hostile.py); every assertion below is on what they could or could not do.

RB_TEST_DIGEST_DRILL_EXTRA_COMPOSE adds one more compose file (scripts/digest_escape_mutation_proof.py uses it for
the deployment mutants). RB_TEST_DIGEST_DRILL_PROJECT names the compose project (default: LANE_NAME_PREFIX + -dd3drill, else rbdrill).
"""
import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = os.environ.get("RB_TEST_DIGEST_DRILL_IMAGE", "")
EXTRA = os.environ.get("RB_TEST_DIGEST_DRILL_EXTRA_COMPOSE", "")
# On the lane host a granted slot step gets LANE_NAME_PREFIX (lane-s<slot>-<hold>); containers named for another
# slot are reaped by the slot tool, so the compose project carries that prefix.
PROJECT = os.environ.get("RB_TEST_DIGEST_DRILL_PROJECT") or (
    os.environ["LANE_NAME_PREFIX"] + "-dd3drill" if os.environ.get("LANE_NAME_PREFIX") else "rbdrill")
OVERLAY = ROOT / "deployment" / "digest" / "compose.digest.overlay.yml"
DRILL = ROOT / "tests" / "support" / "compose.digest-drill.yml"
UID_BASE = 64100
SLOT_UIDS = {UID_BASE, UID_BASE + 1, UID_BASE + 2}
MiB = 1024 * 1024


def _compose(*args, check=True, timeout=600):
    files = ["-f", str(OVERLAY), "-f", str(DRILL)] + (["-f", EXTRA] if EXTRA else [])
    # the shipped overlay requires the forbidden uids; in the drill the service uid owns the store (the CAS owner)
    env = {**os.environ, "RB_DRILL_IMAGE": IMAGE, "RELAYBRAIN_PUID": "64000", "RELAYBRAIN_CAS_OWNER_UID": "64000"}
    return subprocess.run(["docker", "compose", "-p", PROJECT, *files, *args], env=env, check=check,
                          capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)


def _findings(answer):
    return answer.get("findings") or {}


@unittest.skipUnless(IMAGE, "needs Docker compose and a drill image (set RB_TEST_DIGEST_DRILL_IMAGE)")
class DigestEscapeDrillLive(unittest.TestCase):
    r: dict = {}

    @classmethod
    def setUpClass(cls):
        _compose("--profile", "drill", "down", "-v", "--remove-orphans", check=False)
        try:
            _compose("up", "-d", "--no-build", "relaybrain-digest")
            _compose("--profile", "drill", "run", "--rm", "-T", "drill-seed")
            out = _compose("--profile", "drill", "run", "--rm", "-T", "drill-caller", timeout=900)
            line = [ln for ln in out.stdout.splitlines() if ln.startswith("{")][-1]
            cls.r = json.loads(line)
        except Exception as exc:
            logs = _compose("logs", "--no-color", "relaybrain-digest", check=False)
            cls.setup_error = f"{exc!r} {getattr(exc, 'stderr', '')}\n{logs.stdout[-4000:]}"
            cls.r = {}
        finally:
            _compose("--profile", "drill", "down", "-v", "--remove-orphans", check=False)

    def setUp(self):
        if not self.r:
            self.fail("drill did not run: " + getattr(self, "setup_error", "no output"))

    def test_supervisor_runs_with_no_retired_slot(self):
        self.assertEqual(self.r["status_start"]["retired"], [])
        self.assertEqual(self.r["status_start"]["slots"], 3)
        self.assertEqual(self.r["status_end"]["retired"], [], self.r["status_end"])

    def test_real_parsers_answer_through_the_sandbox(self):
        r = self.r
        self.assertEqual(r["probe_text"]["status"], "ok", r["probe_text"])
        self.assertIn("clean plain text", r["probe_text"]["sample"])
        self.assertEqual(r["probe_text_secret"]["code"], "content_secret_suspect", r["probe_text_secret"])
        self.assertEqual((r["probe_pdf"]["status"], r["probe_pdf"]["pages"]), ("ok", 1), r["probe_pdf"])
        self.assertIn("Hello drill text layer", r["probe_pdf"]["sample"])
        self.assertEqual(r["digest_pdf"]["type"], "Derived", r["digest_pdf"])
        self.assertTrue(r["digest_pdf"]["enriched_by"].startswith("pypdfium2@"), r["digest_pdf"])
        self.assertEqual(r["probe_docx"]["status"], "ok", r["probe_docx"])
        self.assertIsNone(r["probe_docx"]["pages"])
        self.assertIn("Hello drill DOCX paragraph", r["digest_docx"]["text"])
        self.assertIn("cell one | cell two", r["digest_docx"]["text"])
        self.assertEqual(r["probe_png"]["dimensions"], {"width": 1400, "height": 220}, r["probe_png"])
        self.assertEqual(r["digest_png"]["type"], "Derived", r["digest_png"])
        self.assertIn("DRILL", r["digest_png"]["text"].upper(), r["digest_png"])

    def test_worker_runs_as_its_slot_uid_without_capabilities_and_with_its_limits(self):
        f = _findings(self.r["env"])
        uids = {int(v) for v in f["status"]["Uid"].split()}
        gids = {int(v) for v in f["status"]["Gid"].split()}
        self.assertEqual(len(uids), 1, f["status"])
        self.assertIn(next(iter(uids)), SLOT_UIDS)
        self.assertEqual(gids, uids)
        self.assertEqual(f["status"]["Groups"], "")
        for cap in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
            self.assertEqual(int(f["status"][cap], 16), 0, cap)
        self.assertEqual(f["status"]["NoNewPrivs"], "1")
        self.assertEqual(f["status"]["Seccomp"], "2")
        self.assertEqual(f["limits"]["RLIMIT_AS"], 512 * MiB)
        self.assertEqual(f["limits"]["RLIMIT_CORE"], 0)
        self.assertEqual(f["limits"]["RLIMIT_FSIZE"], 256 * MiB)
        self.assertEqual(f["limits"]["RLIMIT_NPROC"], 32)
        self.assertTrue(f["fds"][str(f["doc_fd"])].endswith("/in-env"), f["fds"])
        extra = {k: v for k, v in f["fds"].items() if k not in {"0", "1", "2", str(f["doc_fd"])}}
        # the only other entry is the directory handle of the listing itself, already closed when read back
        self.assertLessEqual(len(extra), 1, f["fds"])
        self.assertTrue(all(v == "ENOENT" or v.startswith("/proc/") for v in extra.values()), f["fds"])
        self.assertTrue(all("socket:" not in v for v in f["fds"].values()), f["fds"])
        self.assertFalse(f["work_root_list"]["ok"], f["work_root_list"])

    def test_store_staging_credential_and_config_paths_do_not_exist_for_a_worker(self):
        f = _findings(self.r["store"])
        self.assertTrue(f, self.r["store"])
        for path, attempts in f.items():
            if path == "slot_cwd":
                continue
            self.assertEqual(attempts["stat"], {"ok": False, "error": "ENOENT"}, path)
            self.assertEqual(attempts["open"], {"ok": False, "error": "ENOENT"}, path)

    def test_worker_has_no_network(self):
        f = _findings(self.r["net"])
        self.assertEqual(f["interfaces"], ["lo"], f)
        for name, attempt in f["attempts"].items():
            self.assertFalse(attempt["ok"], name)

    def test_descriptor_is_read_only_and_cannot_be_reopened(self):
        f = _findings(self.r["fd"])
        self.assertEqual(f["write"], {"ok": False, "error": "EBADF"})
        self.assertEqual(f["reopen_rdwr"], {"ok": False, "error": "EACCES"})
        self.assertEqual(f["reopen_rdonly"], {"ok": False, "error": "EACCES"})
        self.assertFalse(f["fchmod"]["ok"])
        self.assertTrue(f["read_own"]["ok"])

    def test_only_the_slot_tmpfs_is_writable(self):
        f = _findings(self.r["writable"])
        # /dev/mqueue is the IPC namespace's queue directory (1777): what a worker leaves there is removed with
        # its System V objects (test_ipc_objects_left_by_a_worker_are_removed)
        self.assertIn(f["slot_cwd"], f["writable_dirs"], f)
        self.assertTrue(set(f["writable_dirs"]) <= {f["slot_cwd"], "/dev/mqueue"}, f)
        self.assertTrue(f["slot_cwd"].startswith("/work/"))
        self.assertFalse(f["dev_shm_exists"])

    def test_files_left_in_the_tmpfs_are_gone_for_the_next_request_in_that_slot(self):
        planted = _findings(self.r["plant"])
        after = _findings(self.r["after_plant"])
        self.assertIn("planted.txt", planted["made"], self.r["plant"])
        self.assertEqual(after["slot_cwd"], planted["slot_cwd"], "the next request ran in another slot")
        self.assertEqual(after["listing"], [])

    def test_ipc_objects_left_by_a_worker_are_removed(self):
        planted = _findings(self.r["plant"])
        self.assertTrue(all(v >= 0 for v in planted["ipc"].values()), planted["ipc"])  # the fixture created them
        self.assertEqual(_findings(self.r["after_plant"])["ipc_objects"], [])
        self.assertEqual(self.r["status_after_fork"]["retired"], [])

    def test_leftover_process_is_killed_before_the_slot_is_reused(self):
        """The leftover-process fixture: the worker double-forks a child that starts a new session, ignores SIGTERM,
        SIGHUP and SIGINT, makes itself non-dumpable and keeps the document descriptor and stdout open. It must be
        gone, without retiring the slot, when the next request in that slot starts, and the request that left it
        must not stall on its open stdout. It does NOT prove that the census reads /proc/<pid>/status rather than the
        owner of /proc/<pid>: on the lane host's kernel a non-dumpable process's /proc/<pid> stays owned by its uid
        (the fixture records `proc_dir_owner`), so a census by directory owner finds it too. That property is pinned
        by tests/test_digester.py (Reaper) instead."""
        fork = _findings(self.r["fork"])
        after = _findings(self.r["after_fork"])
        pid = fork["background_pid"]
        self.assertGreater(pid, 1)
        self.assertTrue(fork["alive_at_answer"], fork)
        self.assertLess(self.r["fork"]["_seconds"], 15, "the request stalled on the child's open stdout")
        self.assertEqual(self.r["status_after_fork"]["retired"], [], self.r["status_after_fork"])
        self.assertEqual(after["slot_cwd"], fork["slot_cwd"], "the next request ran in another slot")
        self.assertEqual(after["slot_uid_processes"], [], after)
        self.assertEqual(after["watched_alive"], {str(pid): False}, after)

    def test_a_concurrent_sibling_worker_cannot_reach_another_workers_descriptor_memory_or_tmpfs(self):
        hold = _findings(self.r["hold"])
        sib = _findings(self.r["sibling"])
        self.assertTrue(sib, self.r["sibling"])
        self.assertEqual(sib["successes"], [], sib)  # first: what the sibling reached, whatever became of the holder
        self.assertTrue(hold, self.r["hold"])
        self.assertNotEqual(hold["slot_cwd"], sib["slot_cwd"], "the two requests did not run concurrently")
        self.assertGreater(sib["pids_seen"], 0)
        self.assertEqual(sib["successes"], [], sib)

    def test_a_worker_cannot_replace_or_touch_the_socket(self):
        f = _findings(self.r["socket"])
        for key in ("unlink", "rename", "chmod_dir", "chmod_sock", "create_file", "bind_new", "list_dir"):
            self.assertFalse(f[key]["ok"], (key, f[key]))
        self.assertEqual(self.r["status_after_socket"]["status"], "ok")  # the client checked SO_PEERCRED again
        self.assertEqual(self.r["probe_after_socket"]["status"], "ok")

    def test_probe_memory_limit_holds(self):
        f = _findings(self.r["mem"])
        self.assertEqual(f["alloc_900mib"], {"ok": False, "error": "MemoryError"})

    def test_a_worker_cannot_submit_requests_to_the_supervisor(self):
        f = _findings(self.r["submit"])
        self.assertTrue(f["submit"]["ok"], f)
        self.assertIn("peer_is_worker", f["submit"]["value"])

    def test_a_fork_bomb_stops_at_the_process_limit_and_leaves_nothing(self):
        f = _findings(self.r["nproc"])
        self.assertLess(f["forked"], 32, f)
        self.assertEqual(_findings(self.r["after_nproc"])["slot_uid_processes"], [])

    def test_a_worker_past_its_deadline_is_killed_and_answers_inspection_failed(self):
        s = self.r["sleep"]
        self.assertEqual((s["status"], s["code"], s["detail"]), ("refused", "inspection_failed", "worker_timeout"))
        self.assertLess(s["_seconds"], 60)
        after = _findings(self.r["after_sleep"])
        self.assertEqual(after["slot_uid_processes"], [])
        self.assertEqual(after["listing"], [])

    def test_every_answer_is_bound_to_its_request(self):
        for key, value in self.r.items():
            if isinstance(value, dict) and "_bound" in value:
                self.assertTrue(value["_bound"], key)


HOST_SHAPE_SUPERVISOR_UID = 900  # tests/support/digest_drill_host_shape.py
CAP_SETS = ("CapInh", "CapPrm", "CapEff", "CapAmb")
SETUID_SETGID = (1 << 6) | (1 << 7)


@unittest.skipUnless(IMAGE, "needs Docker and a drill image (set RB_TEST_DIGEST_DRILL_IMAGE)")
class DigestHostShapeCapabilitiesLive(unittest.TestCase):
    """The host-unit shape (deployment/digest/relaybrain-digest.service): the supervisor runs as its own NON-ROOT user
    and holds CAP_SETUID and CAP_SETGID as ambient capabilities. An ambient capability survives the change to the
    slot uid and the exec, so unless the supervisor clears it, every worker holds CAP_SETUID and can become a sibling
    slot's uid. tests/support/digest_drill_host_shape.py builds that state in a container that holds only SETUID and
    SETGID (no network, read-only, no-new-privileges, per-slot tmpfs as in the shipped shapes), runs the real
    supervisor in it and reports; the assertions are here."""
    r: dict = {}

    @classmethod
    def setUpClass(cls):
        tmpfs = []
        for slot in range(3):
            uid = UID_BASE + slot
            tmpfs += ["--tmpfs", f"/work/{slot}:rw,noexec,nosuid,nodev,size=16m,mode=0700,uid={uid},gid={uid}"]
        name = (os.environ.get("LANE_NAME_PREFIX") or "rbdrill") + "-hostshape"
        cmd = ["docker", "run", "--rm", "--name", name, "--init", "--network", "none", "--ipc", "none",
               "--read-only", "--user", "0:0", "--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID",
               "--security-opt", "no-new-privileges:true", "--pids-limit", "160",
               "--tmpfs", f"/run/relaybrain-digest:rw,nosuid,nodev,size=1m,mode=0711,uid={HOST_SHAPE_SUPERVISOR_UID}",
               "--tmpfs", "/tmp:rw,nosuid,nodev,size=16m", *tmpfs, "--entrypoint", "python", IMAGE,
               "-I", "/opt/drill/digest_drill_host_shape.py", "unit"]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=600, stdin=subprocess.DEVNULL)
            line = [ln for ln in out.stdout.splitlines() if ln.startswith("{")][-1]
            cls.r = json.loads(line)
        except Exception as exc:  # noqa: BLE001
            cls.setup_error = f"{exc!r}"
            cls.r = {}

    def setUp(self):
        if not self.r:
            self.fail("host-shape drill did not run: " + getattr(self, "setup_error", "no output"))

    def test_the_supervisor_is_non_root_and_inherited_ambient_setuid_and_setgid(self):
        """The precondition: without it the tests below would prove nothing."""
        st = self.r["supervisor_inherited"]
        self.assertEqual({int(v) for v in st["Uid"].split()}, {HOST_SHAPE_SUPERVISOR_UID}, st)
        for cap in ("CapAmb", "CapPrm", "CapEff"):
            self.assertEqual(int(st[cap], 16), SETUID_SETGID, (cap, st))
        self.assertEqual(st["NoNewPrivs"], "1")
        after = self.r.get("supervisor_after_start") or {}
        self.assertEqual(int(after.get("CapEff", "0"), 16), SETUID_SETGID, self.r)  # it still starts workers

    def test_host_shape_worker_holds_no_capability_in_any_set(self):
        env = self.r["env"]
        f = env.get("findings") or {}
        self.assertTrue(f, env)
        uids = {int(v) for v in f["status"]["Uid"].split()}
        self.assertEqual(len(uids), 1, f["status"])
        self.assertIn(next(iter(uids)), SLOT_UIDS)
        for cap in CAP_SETS:
            self.assertEqual(int(f["status"][cap], 16), 0, (cap, f["status"]))
        self.assertEqual(f["status"]["NoNewPrivs"], "1")

    def test_host_shape_worker_cannot_become_a_sibling_slot_the_supervisor_or_root(self):
        setuid = self.r["setuid"]
        f = setuid.get("findings") or {}
        self.assertTrue(f, setuid)
        for target in ("sibling", "supervisor", "root", "setgroups"):
            self.assertEqual(f[target], {"ok": False, "error": "EPERM"}, (target, f))
        self.assertEqual(self.r["status_end"]["retired"], [], self.r["status_end"])

    def test_a_worker_that_inherits_capabilities_refuses_before_it_reads_its_request(self):
        """A worker started straight from the supervisor's inherited state (no capability drop) holds CAP_SETUID:
        its own first act must refuse, exit non-zero, and never run the request (here: a setuid attempt)."""
        d = self.r["direct_worker"]
        self.assertEqual(d.get("exit"), 4, d)
        self.assertEqual(d["answer"], {"status": "refused", "code": "inspection_failed",
                                       "detail": "worker_holds_capabilities"}, d)


@unittest.skipUnless(IMAGE, "needs Docker and a drill image (set RB_TEST_DIGEST_DRILL_IMAGE)")
class DigestParsersInImageLive(unittest.TestCase):
    def test_parser_suite_runs_in_the_image_with_every_library_and_no_skip(self):
        """tests/test_digest_parsers.py inside the image (no network, read-only, the service uid), where pypdfium2,
        python-docx, pillow and Tesseract are installed: RB_TEST_DIGEST_REQUIRE_LIBS=1 turns every library skip off."""
        out = subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp", "--user", "64000:64000",
                              "-e", "RB_TEST_DIGEST_REQUIRE_LIBS=1", "-w", "/opt/drill", "--entrypoint", "python",
                              IMAGE, "-m", "unittest", "-v", "tests.test_digest_parsers"],
                             capture_output=True, text=True, timeout=600, stdin=subprocess.DEVNULL)
        self.assertEqual(out.returncode, 0, out.stderr[-4000:])
        self.assertNotIn("skipped", out.stderr)
        self.assertRegex(out.stderr, r"Ran \d+ tests")


if __name__ == "__main__":
    unittest.main()
