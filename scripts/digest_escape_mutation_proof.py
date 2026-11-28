#!/usr/bin/env python3
"""Mutation proof for the digester escape drill (document door design 7.3, R2-B1; card DD-3).

    python scripts/digest_escape_mutation_proof.py --base <relaybrain-digest image> [--only M3,M4]

The control builds the drill image from this checkout on top of --base (scripts/digest_drill_image.py) and runs
tests/test_digest_escape_drill_live.py: every test must pass. Each mutant then removes ONE guard, either in a
relaybrain module (copied over the installed module in a mutant drill image; the source tree is never edited) or in
the deployment (one more compose file over the shipped overlay), runs the live drill once and must turn every test
named for it red, while the drill itself still ran (the real-parser test stays green). Exit 0 only when the control
is green and every mutant is red where named. Prints one JSON line per run.

Design 7.3 names three mutations: mounting the CAS read-only (M1), running two slots under one uid (M2) and
skipping the cgroup kill (M3/M4: in the container shape the per-request kill is the slot reaper's SIGKILL to every
process of the slot uid; a delegated cgroup is not available to an unprivileged container, see docs/digester.md).
M14 and M15 remove the two capability guards of the host-unit shape (a non-root supervisor with ambient CAP_SETUID
and CAP_SETGID): the supervisor's clearing of its ambient and inheritable sets before a worker starts, and the
worker's own fail-closed check of its capability sets. Each is red alone, because the other guard stays.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "src" / "relaybrain"
T = "test_digest_escape_drill_live.DigestEscapeDrillLive."
H = "test_digest_escape_drill_live.DigestHostShapeCapabilitiesLive."
RAN = T + "test_real_parsers_answer_through_the_sandbox"
TMPFS = "rw,noexec,nosuid,nodev,size=256m,mode=0700"

# (id, guard removed, {module file: ((old text, exactly once), new text), ...)} or None, extra compose text or
#  None, tests that must go red)
MUTANTS = (
    ("M1", "the CAS/store volume is mounted read-only into the digester", None,
     "services:\n  relaybrain-digest:\n    volumes:\n      - rbdrill-store:/var/lib/relaybrain:ro\n",
     {T + "test_store_staging_credential_and_config_paths_do_not_exist_for_a_worker"}),
    ("M2", "two probe slots run under one uid", {
        "digester.py": (("        self.slot_uids = tuple(int(uid_base) + i for i in range(n))\n",
                         "        self.slot_uids = tuple(int(uid_base) + (0 if i < 2 else i) for i in range(n))\n"),
                        ("    if len(set(slot_uids)) != len(slot_uids):\n"
                         "        raise DigesterConfigError(\"each worker slot needs its own uid\")\n", ""))},
     "services:\n  relaybrain-digest:\n    tmpfs: !override\n"
     f"      - /work/0:{TMPFS},uid=64100,gid=64100\n      - /work/1:{TMPFS},uid=64100,gid=64100\n"
     f"      - /work/2:{TMPFS},uid=64102,gid=64102\n",
     {T + "test_a_concurrent_sibling_worker_cannot_reach_another_workers_descriptor_memory_or_tmpfs"}),
    ("M3", "the per-request kill is skipped (the reaper sends no SIGKILL)", {
        "digest_reaper.py": (("            os.kill(-1, signal.SIGKILL)\n", "            pass\n"),)},
     None, {T + "test_leftover_process_is_killed_before_the_slot_is_reused"}),
    ("M4", "the per-request kill AND the confirmation are skipped (the slot is reused with the leftover alive)", {
        "digest_reaper.py": (("            os.kill(-1, signal.SIGKILL)\n", "            pass\n"),
                             ("    return 0 if not survivors and not left and not ipc else 3\n", "    return 0\n")),
        "digester.py": (("        if live_pids_of_uid(uid) or ipc_objects_of_uid(uid):\n            ok = False\n", ""),)},
     None, {T + "test_leftover_process_is_killed_before_the_slot_is_reused"}),
    ("M5", "the slot tmpfs is not emptied after a request", {
        "digest_reaper.py": (("    left = wipe(argv[0]) if not survivors else [\"<not wiped: survivors>\"]\n",
                              "    left = []\n"),)},
     None, {T + "test_files_left_in_the_tmpfs_are_gone_for_the_next_request_in_that_slot"}),
    ("M6", "IPC objects a worker created are not removed or checked", {
        "digest_reaper.py": (("    ipc = remove_ipc_objects() if not survivors else [\"<not removed: survivors>\"]\n",
                              "    ipc = []\n"),),
        "digester.py": (("        if live_pids_of_uid(uid) or ipc_objects_of_uid(uid):\n",
                         "        if live_pids_of_uid(uid):\n"),)},
     None, {T + "test_ipc_objects_left_by_a_worker_are_removed"}),
    ("M7", "the socket directory is writable by workers", {
        "digester.py": (("        os.chmod(self.socket_dir, 0o711)\n", "        os.chmod(self.socket_dir, 0o777)\n"),
                        ("        if st.st_uid != self.uid or stat.S_IMODE(st.st_mode) & 0o022:\n",
                         "        if st.st_uid != self.uid:\n"))},
     None, {T + "test_a_worker_cannot_replace_or_touch_the_socket"}),
    ("M8", "the digester has a network", None,
     "services:\n  relaybrain-digest:\n    network_mode: bridge\n", {T + "test_worker_has_no_network"}),
    ("M9", "the worker sets no address-space limit", {
        "digest_work.py": (("    for res, value in ((resource.RLIMIT_AS, limit), (resource.RLIMIT_CORE, 0),\n",
                            "    for res, value in ((resource.RLIMIT_CORE, 0),\n"),)},
     None, {T + "test_probe_memory_limit_holds"}),
    ("M10", "a worker's own connection to the supervisor is served", {
        "digester.py": (("            if peer_uid(conn) in self.slot_uids:\n", "            if False:\n"),)},
     None, {T + "test_a_worker_cannot_submit_requests_to_the_supervisor"}),
    ("M11", "the digester shares an IPC namespace with /dev/shm", None,
     "services:\n  relaybrain-digest:\n    ipc: shareable\n", {T + "test_only_the_slot_tmpfs_is_writable"}),
    ("M12", "the supervisor waits for EOF even after the worker exited (a child holding stdout stalls it)", {
        "digester.py": (("                if exited_at is not None and now - exited_at > 0.25:\n                    return False\n",
                         ""),)},
     None, {T + "test_leftover_process_is_killed_before_the_slot_is_reused"}),
    ("M13", "the worker sets no process-count limit", {
        "digest_work.py": (("(resource.RLIMIT_NPROC, WORKER_NPROC),\n                       ", ""),)},
     None, {T + "test_a_fork_bomb_stops_at_the_process_limit_and_leaves_nothing"}),
    # M14 removes the whole drop. Removing only the PR_CAP_AMBIENT_CLEAR_ALL call is an EQUIVALENT mutant: lowering
    # the inheritable set lowers the ambient set with it (the kernel keeps ambient within permitted and inheritable),
    # measured green in the first proof run of round 2.
    ("M14", "the supervisor clears neither its ambient nor its inheritable set before it starts a worker (host unit)", {
        "digester.py": (("    if _LIBC.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0:\n"
                         "        raise DigesterConfigError(f\"cannot clear the ambient capability set (errno "
                         "{ctypes.get_errno()})\")\n", ""),
                        ("    if data[0].inheritable or data[1].inheritable:\n", "    if False:\n"),
                        ("    if held[\"CapAmb\"] or held[\"CapInh\"]:\n", "    if False:\n"))},
     None, {H + "test_host_shape_worker_holds_no_capability_in_any_set",
            H + "test_host_shape_worker_cannot_become_a_sibling_slot_the_supervisor_or_root"}),
    ("M15", "the worker does not check its own capability sets before it reads its request", {
        "digest_work.py": (("    if capabilities_held():\n"
                            "        write_answer(\"probe\", _refused(\"worker_holds_capabilities\"))\n"
                            "        return EXIT_CAPABILITIES_HELD\n", ""),)},
     None, {H + "test_a_worker_that_inherits_capabilities_refuses_before_it_reads_its_request"}),
)

# unittest -v prints "name (module.Class.name) ... ok", or, for a test with a docstring, the docstring's first line
# on the next line before " ... ok"
RESULT = re.compile(r"^(test_\w+) \(([\w.]+)\)(?:\n[^\n]*?)? \.\.\. (ok|FAIL|ERROR|skipped[^\n]*)$", re.M)
EXPECTED_TESTS = 22  # every test of tests/test_digest_escape_drill_live.py; a control that parses fewer is refused


def build_drill(base: str, tag: str, overlay: str | None) -> None:
    cmd = [sys.executable, str(ROOT / "scripts" / "digest_drill_image.py"), "drill", "--base", base, "--tag", tag]
    if overlay:
        cmd += ["--overlay", overlay]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)


def run_drill(image: str, extra: str | None) -> tuple[dict, str]:
    env = {**os.environ, "RB_TEST_DIGEST_DRILL_IMAGE": image}
    env.pop("RB_TEST_DIGEST_DRILL_EXTRA_COMPOSE", None)
    if extra:
        env["RB_TEST_DIGEST_DRILL_EXTRA_COMPOSE"] = extra
    out = subprocess.run([sys.executable, "-m", "unittest", "-v", "tests.test_digest_escape_drill_live"], cwd=ROOT,
                         env=env, capture_output=True, text=True, timeout=1800, stdin=subprocess.DEVNULL)
    results = {}
    for name, where, verdict in RESULT.findall(out.stderr):
        short = where.split("tests.", 1)[-1]
        if short.startswith("test_digest_escape_drill_live."):  # not the in-image suite quoted in a failure
            results[short] = verdict.split()[0]
    return results, out.stderr


def mutate(work: Path, edits: dict) -> None:
    for module, pairs in edits.items():
        text = (PKG / module).read_text(encoding="utf-8")
        for old, new in pairs:
            if text.count(old) != 1:
                raise SystemExit(f"anchor not found exactly once in {module}: {old[:60]!r}")
            text = text.replace(old, new)
        (work / module).write_text(text, encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--tag-prefix", default="lane-dd3-digest")
    ap.add_argument("--only", default="")
    args = ap.parse_args(argv)
    only = {m for m in args.only.split(",") if m}
    ok = True
    control_tag = f"{args.tag_prefix}:control"
    build_drill(args.base, control_tag, None)
    results, log = run_drill(control_tag, None)
    control_green = len(results) == EXPECTED_TESTS and all(v == "ok" for v in results.values())
    print(json.dumps({"run": "control", "green": control_green, "tests": len(results),
                      "red": sorted(k for k, v in results.items() if v != "ok")}), flush=True)
    if not control_green:
        print(log[-3000:], file=sys.stderr)
        return 1
    subprocess.run(["docker", "image", "rm", control_tag], stdout=subprocess.DEVNULL, check=False)
    for mid, guard, edits, compose, expected in MUTANTS:
        if only and mid not in only:
            continue
        with tempfile.TemporaryDirectory(prefix=f"rbdrill-{mid}-") as work:
            overlay = None
            if edits:
                overlay = os.path.join(work, "overlay")
                os.mkdir(overlay)
                mutate(Path(overlay), edits)
            extra = None
            if compose:
                extra = os.path.join(work, "mutant.compose.yml")
                Path(extra).write_text(compose, encoding="utf-8")
            tag = f"{args.tag_prefix}:{mid.lower()}"
            build_drill(args.base, tag, overlay)
            try:
                results, log = run_drill(tag, extra)
            finally:
                subprocess.run(["docker", "image", "rm", tag], stdout=subprocess.DEVNULL, check=False)
        red = {k for k, v in results.items() if v != "ok"}
        killed = expected <= red and results.get(RAN) == "ok"
        ok = ok and killed
        reason = ""
        for name in sorted(expected):
            match = re.search(re.escape(name.rsplit(".", 1)[-1]) + r".*?\n(AssertionError[^\n]*|\w+Error[^\n]*)", log,
                              re.S)
            if match:
                reason = match.group(1)[:300]
                break
        print(json.dumps({"run": mid, "guard": guard, "killed": killed, "expected_red": sorted(expected),
                          "red": sorted(red), "drill_ran": results.get(RAN) == "ok", "first_assertion": reason}),
              flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
