"""The digester's per-request cgroup kill (design 7.3, R2-B1), on a real delegated cgroup v2 directory.

The container shape cannot have one (an unprivileged container's /sys/fs/cgroup is read-only), so the escape drill
proves the slot reaper there; the host-unit shape runs with Delegate=yes and RB_DIGEST_CGROUP_ROOT=auto. This test
proves the CgroupSlots code path itself, in a delegated scope the test runner creates:

    RB_TEST_DIGEST_CGROUP=1 systemd-run --user --scope -p Delegate=yes \\
        python -m unittest tests.test_digest_cgroup_live

It moves THIS process into `<scope>/supervisor`, so run it on its own, never inside another suite.
"""
import os
import sys
import time
import unittest

from relaybrain import digester

ENABLED = os.environ.get("RB_TEST_DIGEST_CGROUP") == "1"

# A "worker": waits for the go line (it is placed in its cgroup first), double-forks a background child that ignores
# SIGTERM and starts a new session, prints the child's pid, and exits.
WORKER = r"""
import os, signal, sys, time
sys.stdin.readline()
r, w = os.pipe()
if os.fork() == 0:
    os.setsid()
    if os.fork() != 0:
        os._exit(0)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    os.write(w, str(os.getpid()).encode())
    while True:
        time.sleep(1)
os.close(w)
print(os.read(r, 32).decode(), flush=True)
"""


def _alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/status") as fh:
            state = [ln for ln in fh if ln.startswith("State:")][0].split()[1]
        return state not in ("Z", "X")
    except (OSError, IndexError):
        return False


@unittest.skipUnless(ENABLED, "needs a delegated cgroup v2 scope (set RB_TEST_DIGEST_CGROUP=1, see the docstring)")
class CgroupKillLive(unittest.TestCase):
    def test_cgroup_kill_ends_a_background_fork_and_the_cgroup_is_removed(self):
        slots = digester.CgroupSlots("auto")
        self.assertTrue((slots.root / "cgroup.procs").exists(), slots.root)
        slots.setup()
        cg = slots.new(0)
        # posix_spawn, not subprocess: the worker needs a stdin pipe for its go line (the suite's subprocess census)
        r_in, w_in = os.pipe()
        r_out, w_out = os.pipe()
        pid = os.posix_spawn(sys.executable, [sys.executable, "-c", WORKER], dict(os.environ), setsid=True,
                             file_actions=[(os.POSIX_SPAWN_DUP2, r_in, 0), (os.POSIX_SPAWN_DUP2, w_out, 1)])
        os.close(r_in)
        os.close(w_out)
        slots.place(cg, pid)
        os.write(w_in, b"go\n")
        os.close(w_in)
        line = b""
        deadline = time.monotonic() + 10
        while not line.endswith(b"\n") and time.monotonic() < deadline:
            line += os.read(r_out, 64)
        os.close(r_out)
        background = int(line)
        os.waitpid(pid, 0)
        self.assertTrue(_alive(background), "the fixture's background child did not start")
        procs = (cg / "cgroup.procs").read_text().split()
        self.assertIn(str(background), procs, "the background child is not in the request's cgroup")
        self.assertTrue(slots.kill(cg))
        deadline = time.monotonic() + 5
        while _alive(background) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(_alive(background))
        self.assertFalse(cg.exists())

    def test_kill_reports_failure_when_the_cgroup_cannot_be_killed(self):
        slots = digester.CgroupSlots("auto")
        slots.setup()
        missing = slots.root / "never-created"
        self.assertFalse(slots.kill(missing))


if __name__ == "__main__":
    unittest.main()
