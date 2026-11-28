#!/usr/bin/env python3
"""Mutation proof for the PG lifecycle consumer's 13-key projection (owner ruling E438(4)).

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 with pgvector (the tests build their own databases
and roles and drop them). Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/lifecycle_projection_mutation_proof.py

The unmutated live tests (tests/test_lifecycle_projection_live.py) must be green first (control). Each mutant
then removes the projection from src/relaybrain/foundation/postgres/lifecycle_capabilities.py in one place, the
live tests run once and every expected test must be FAIL or ERROR, and the file is restored byte-for-byte (sha256
checked, in a finally block) before the next mutant. Exit 0 only when the control is green, every mutant is red on
its expected tests and the file is back to its original bytes.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "lifecycle_capabilities.py"
SUITE = "test_lifecycle_projection_live.py"
T = "test_lifecycle_projection_live.LifecycleProjectionLive."
FOURTEEN = T + "test_a_real_fourteen_key_signed_snapshot_applies_and_the_deployment_stays_undenied"
CONTROL_TESTS = 3

# (id, exact old text (must occur once), new text, guard removed, tests that must go red)
MUTANTS = (
    ("P1", "(json.dumps(project_for_apply(payload), separators", "(json.dumps(payload, separators",
     "the apply call sends the projection, not the whole verified payload", {FOURTEEN}),
    ("P2", "    return {key: payload[key] for key in LIFECYCLE_APPLY_KEYS if key in payload}\n",
     "    return dict(payload)\n", "the projection keeps only the 13 keys 0005 admits", {FOURTEEN}),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def run_suite():
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", SUITE, "-v"],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=1800)
    outcomes = {}
    for name, where, status in RESULT_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    for status, name, where in SUMMARY_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status
    return proc.returncode, outcomes, proc.stderr


def main():
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is not set: refusing (the live tests would skip and prove nothing)")
        return 2
    report = {"control": None, "mutants": []}
    code, outcomes, log = run_suite()
    ran = {k: v for k, v in outcomes.items() if v != "skipped"}
    report["control"] = {"exit": code, "outcomes": outcomes}
    if code != 0 or len(ran) != CONTROL_TESTS or set(ran.values()) != {"ok"}:
        print(log)
        print(json.dumps(report, indent=1))
        print("CONTROL NOT GREEN: refusing to run mutants")
        return 1
    passed = True
    original = TARGET.read_bytes()
    before = hashlib.sha256(original).hexdigest()
    for mid, old, new, guard, expected in MUTANTS:
        text = original.decode("utf-8")
        if text.count(old) != 1:
            report["mutants"].append({"id": mid, "error": "anchor not found exactly once"})
            passed = False
            continue
        try:
            TARGET.write_bytes(text.replace(old, new).encode("utf-8"))
            compiled = subprocess.run([sys.executable, "-c", f"import ast; ast.parse(open({str(TARGET)!r}).read())"],
                                      capture_output=True)
            code, outcomes, log = run_suite()
        finally:
            TARGET.write_bytes(original)
        restored = hashlib.sha256(TARGET.read_bytes()).hexdigest() == before
        red = sorted(k for k, v in outcomes.items() if v in ("FAIL", "ERROR"))
        missing = sorted(t for t in expected if outcomes.get(t) not in ("FAIL", "ERROR"))
        ok = compiled.returncode == 0 and code != 0 and not missing and restored
        passed &= ok
        report["mutants"].append({"id": mid, "guard": guard, "compiles": compiled.returncode == 0, "exit": code,
                                  "red": [r.rsplit(".", 1)[-1] for r in red], "expected_red_missing": missing,
                                  "restored_sha256": before if restored else "MISMATCH",
                                  "verdict": "red" if ok else "NOT RED"})
    print(json.dumps(report, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
