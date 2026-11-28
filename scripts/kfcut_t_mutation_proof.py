#!/usr/bin/env python3
"""Mutation drill for KF-CUT-T: the Governor's two named write targets ({"kind":"shared"}, {"kind":"project","id"}).

Run from the repository root (no database, no network):

    python scripts/kfcut_t_mutation_proof.py

The control run must be green with nothing skipped: tests/test_governor_named_targets.py and
tests/test_governor_nonproject.py. Each mutant then edits ONE anchor in src/relaybrain/governor.py (found exactly
once), runs the same two suites, and must make every declared test FAIL at an assertion (an ERROR is not a verdict).
The file is restored byte for byte (sha256 checked, in a finally block) before the next mutant. Exit 0 only when the
control is green, every mutant is red on its declared tests and the file is back to its original bytes.
"""
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GOVERNOR = ROOT / "src" / "relaybrain" / "governor.py"
MODULES = ["test_governor_named_targets", "test_governor_nonproject"]
N = "test_governor_named_targets."
SHARED_OK = N + "NamedSharedTarget.test_shared_by_a_listed_writer_resolves_to_the_shared_base_compartment"
SHARED_TASK = N + "NamedSharedTarget.test_shared_in_task_context_is_refused"
S2 = "test_governor_nonproject.E258Refusals.test_task_context_cannot_write_the_shared_area_s2"
PROJECT_OK = N + "NamedProjectTarget.test_a_granted_project_resolves_to_exactly_that_projects_compartment"
OTHER_TASK = N + "NamedProjectTarget.test_a_named_project_in_another_tasks_context_is_not_the_task_project"
MALFORMED = N + "NamedProjectTarget.test_malformed_named_targets_are_content_invalid"
GRID = N + "NamedTargetEquivalence.test_named_and_opaque_targets_agree_for_every_account_task_and_project"

# (id, name, anchor, replacement, tests that must FAIL)
MUTANTS = [
    ("T1", "shared resolves to the caller's personal compartment",
     'row = self._compartment(c, self.shared_cid)', 'row = self._by_stable(c, "personal", account)',
     {SHARED_OK, GRID}),
    ("T2", "a named project resolves to the task's project (the wrong project)",
     'row = self._by_stable(c, "project", target["id"])',
     'row = self._by_stable(c, "project", claims.get("prj", target["id"]))',
     {OTHER_TASK}),
    ("T3", "a named project resolves to any active project, whatever its id",
     'row = self._by_stable(c, "project", target["id"])',
     'row = c.execute("SELECT id,kind,stable_id,label,state FROM compartments WHERE kind=\'project\' AND state=\'active\' '
     'ORDER BY stable_id").fetchone()',
     {PROJECT_OK, GRID}),
    ("T4", "shared accepted with a taskId (task context no longer binds a shared target)",
     # E854: task context is decided once, in _basis_kind (task first); the mutant lets a shared target escape it
     '        if task_project:\n            return "task"',
     '        if task_project and target.kind != "base":\n            return "task"',
     {SHARED_TASK, S2}),
    ("T5", "a project id that is not a lowercase canonical UUID accepted",
     'isinstance(target["id"], str) and _ACCOUNT_ID.fullmatch(target["id"])',
     'isinstance(target["id"], str) and _ACCOUNT_ID.fullmatch(target["id"].lower())',
     {MALFORMED}),
]

LINE = re.compile(r"^(\w+) \(([\w.]+)\) \.\.\. (ok|FAIL|ERROR|skipped.*|expected failure|unexpected success)$", re.M)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run():
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(ROOT / "src"), str(ROOT / "tests")]))
    proc = subprocess.run([sys.executable, "-m", "unittest", "-v", *MODULES], cwd=ROOT / "tests", env=env,
                          capture_output=True, text=True, timeout=1800)
    results = {}
    for name, dotted, status in LINE.findall(proc.stderr):
        results[dotted if dotted.endswith("." + name) else dotted + "." + name] = status
    return proc.returncode, results, proc.stderr


def main():
    original = GOVERNOR.read_bytes()
    digest = sha(GOVERNOR)
    for mid, _, anchor, _, _ in MUTANTS:
        count = original.decode().count(anchor)
        if count != 1:
            sys.exit(f"{mid}: anchor found {count} times, expected 1")
    code, control, err = run()
    if code != 0 or not control or any(s != "ok" for s in control.values()):
        print(err[-4000:])
        sys.exit("control is not green (or something was skipped)")
    print(f"control: {len(control)} tests ok")
    for mid, _, _, _, must in MUTANTS:
        missing = must - set(control)
        if missing:
            sys.exit(f"{mid}: declared tests absent from the control run: {sorted(missing)}")
    failures = 0
    for mid, name, anchor, replacement, must in MUTANTS:
        GOVERNOR.write_bytes(original.decode().replace(anchor, replacement, 1).encode())
        try:
            _, results, _ = run()
        finally:
            GOVERNOR.write_bytes(original)
            if sha(GOVERNOR) != digest:
                sys.exit("governor.py was not restored")
        failed = {t for t, s in results.items() if s == "FAIL"}
        errored = {t for t, s in results.items() if s == "ERROR"}
        red = must <= failed and not (must & errored) and set(results) == set(control)
        failures += not red
        print(f"{mid} {'RED ' if red else 'MISS'} {name}: {len(failed)} failed, {len(errored)} errored"
              + ("" if red else f"; not failing: {sorted(must - failed)}"))
    if failures:
        sys.exit(f"{failures} mutant(s) not red")
    print(f"all {len(MUTANTS)} mutants red; governor.py restored (sha256 {digest[:12]})")


if __name__ == "__main__":
    main()
