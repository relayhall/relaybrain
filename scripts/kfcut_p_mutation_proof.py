#!/usr/bin/env python3
"""Mutation drill for KF-CUT-P (amendment E854): a project knowledge write without a Task.

Run from the repository root (no database, no network):

    python scripts/kfcut_p_mutation_proof.py

The control run must be green with nothing skipped: tests/test_governor_project_write.py, tests/test_governor.py,
tests/test_governor_named_targets.py and tests/test_governor_nonproject.py. Each mutant then edits one or more anchors
in src/relaybrain/governor.py (each found exactly once), runs the same suites, and must make every declared test FAIL at
an assertion (an ERROR is not a verdict). The file is restored byte for byte (sha256 checked, in a finally block) before
the next mutant. Exit 0 only when the control is green, every mutant is red on its declared tests and the file is back
to its original bytes. The four mutants are the amendment's own (section 6).
"""
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GOVERNOR = ROOT / "src" / "relaybrain" / "governor.py"
MODULES = ["test_governor_project_write", "test_governor", "test_governor_named_targets", "test_governor_nonproject"]
W = "test_governor_project_write."
T1 = W + "T1T2ProjectWriteWithoutTask.test_t1_a_named_project_in_w_without_a_task_is_proposed_previewed_committed_and_read_back"
T3 = W + "T3T4T6Refusals.test_t3_one_code_for_every_project_the_caller_cannot_write"
T6 = W + "T3T4T6Refusals.test_t6_a_project_outside_w_is_target_not_writable_before_any_audience_check"
T7 = W + "T7T8UnchangedBases.test_t7_default_without_a_task_stays_personal"
T8 = W + "T7T8UnchangedBases.test_t8_with_a_task_the_task_project_stays_the_basis"
T9 = W + "T9OwnProjectNoteUpdates.test_t9_an_update_of_ones_own_project_note_without_a_task_is_a_project_write"

PROPOSE_W = ('        if target.cid not in W:                           # C.5: one code for every target outside W(account)\n'
             '            raise Refusal("target_not_writable")\n'
             '        ev["target_compartment"] = target.cid\n')
AFTER_RULE = ('                                                         writers, link_cids, retire)\n'
              '        now = int(time.time())\n        req_fp = None\n')

# (id, name, [(anchor, replacement), ...], tests that must FAIL)
MUTANTS = [
    ("P1", "the implicit basis is the target for ANY target kind in W (not only a project)",
     [('        if target.kind == "project" and target.cid in W:\n            return "project_write"',
       '        if target.cid in W:\n            return "project_write"'),
      ('            elif basis_kind == "project_write" and target.kind == "project" and target.cid in W:',
       '            elif basis_kind == "project_write" and target.cid in W:')],
     {T7}),
    ("P2", "the W check moved after the audience check",
     [(PROPOSE_W, '        ev["target_compartment"] = target.cid\n'),
      (AFTER_RULE, AFTER_RULE.replace("        now = int(time.time())\n",
                                      '        if target.cid not in W:\n            raise Refusal("target_not_writable")\n'
                                      "        now = int(time.time())\n"))],
     {T3, T6}),
    ("P3", "_reresolve infers the basis from the stored project instead of reading basis_kind",
     [('        basis_kind = p.get("basis_kind")\n',
       '        basis_kind = "task" if p["project"] else ("shared" if p["target_kind"] == "base" else "personal")\n')],
     {T1, T9}),
    ("P4", "project_write applied when task context is present (checked before the task)",
     [('        if task_project:\n            return "task"\n        if target.kind == "project" and target.cid in W:\n'
       '            return "project_write"',
       '        if target.kind == "project" and target.cid in W:\n            return "project_write"\n'
       '        if task_project:\n            return "task"')],
     {T8}),
]

LINE = re.compile(r"^(\w+) \(([\w.]+)\) \.\.\. (ok|FAIL|ERROR|skipped.*|expected failure|unexpected success)$", re.M)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run():
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(ROOT / "src"), str(ROOT / "tests")]))
    proc = subprocess.run([sys.executable, "-m", "unittest", "-v", *MODULES], cwd=ROOT / "tests", env=env,
                          capture_output=True, text=True, timeout=3600)
    results = {}
    for name, dotted, status in LINE.findall(proc.stderr):
        results[dotted if dotted.endswith("." + name) else dotted + "." + name] = status
    return proc.returncode, results, proc.stderr


def mutate(text, edits):
    for anchor, replacement in edits:
        text = text.replace(anchor, replacement, 1)
    return text


def main():
    original = GOVERNOR.read_bytes()
    digest = sha(GOVERNOR)
    text = original.decode()
    for mid, _, edits, _ in MUTANTS:
        for anchor, _ in edits:
            count = text.count(anchor)
            if count != 1:
                sys.exit(f"{mid}: anchor found {count} times, expected 1")
    code, control, err = run()
    if code != 0 or not control or any(s != "ok" for s in control.values()):
        print(err[-4000:])
        sys.exit("control is not green (or something was skipped)")
    print(f"control: {len(control)} tests ok")
    for mid, _, _, must in MUTANTS:
        missing = must - set(control)
        if missing:
            sys.exit(f"{mid}: declared tests absent from the control run: {sorted(missing)}")
    failures = 0
    for mid, name, edits, must in MUTANTS:
        GOVERNOR.write_bytes(mutate(text, edits).encode())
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
