#!/usr/bin/env python3
"""Mutation proof for the F:114 live drills (tests/test_f114_live_drills.py).

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 (the drill creates and drops its own
database there) and a Python that can import psycopg. Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/f114_mutation_proof.py

First the unmutated drill must be green (control). Then each mutant removes one guarding statement
from the store source, the drill is run once and must report every expected test as FAIL or ERROR,
and the file is restored byte-for-byte (sha256 checked) before the next mutant. The source is
restored in a finally block even when the run is interrupted. Exit 0 only when the control is green,
every mutant is red on its expected tests, and every file is back to its original bytes.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "src" / "relaybrain" / "foundation" / "postgres"
DRILL = "test_f114_live_drills.py"
T = "test_f114_live_drills.F114LiveDrills."
ENSURE = {T + "test_ensure_100_concurrent_attempts_produce_one_identity",
          T + "test_ensure_100_concurrent_divergent_attempts_never_overwrite"}
RECLAIM = T + "test_100_reclaim_races_other_owner_zero_stale_publication"
RESTART = T + "test_100_restart_races_same_owner_zero_stale_publication"
EXPIRED = T + "test_100_expired_lease_races_against_reclaim_zero_stale_publication"
IMPOSTOR = T + "test_100_impostor_races_with_live_epoch_zero_stale_publication"

# (id, file, exact old text (must occur once), new text, guard removed, tests that must go red)
MUTANTS = (
    ("E1", "cas.py", "ON CONFLICT (digest) DO NOTHING RETURNING digest", "RETURNING digest",
     "ensure: the unique-constraint conflict clause", ENSURE),
    ("E2", "cas.py", "ON CONFLICT (digest) DO NOTHING RETURNING digest",
     "ON CONFLICT (digest) DO UPDATE SET media_type=EXCLUDED.media_type RETURNING digest",
     "ensure: conflict becomes an overwrite", ENSURE),
    ("J1", "jobs.py", "AND lease_epoch=%s AND", "AND %s::bigint IS NOT NULL AND",
     "fence: epoch comparison", {RESTART}),
    ("J2", "jobs.py", "WHERE id=%s AND lease_owner=%s AND", "WHERE id=%s AND %s::text IS NOT NULL AND",
     "fence: owner comparison", {IMPOSTOR}),
    ("J3", "jobs.py", " AND lease_until>clock_timestamp()\"", "\"",
     "fence: lease expiry comparison", {EXPIRED}),
    ("J4", "jobs.py", " FOR UPDATE SKIP LOCKED)", ")",
     "claim: row lock with SKIP LOCKED", {RECLAIM, RESTART, IMPOSTOR}),
    ("J5", "jobs.py", "        raise LeaseLost('fence matched no row')\n", "        return {'id': params[0]}\n",
     "fence: zero matched rows raises LeaseLost", {RECLAIM, RESTART, EXPIRED, IMPOSTOR}),
)

# Six drills plus the identity-oracle negative control (N1); all must be green before any mutant runs.
CONTROL_TESTS = 7

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)


def run_drill():
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", DRILL, "-v"],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=1800)
    outcomes = {}
    for name, where, status in RESULT_LINE.findall(proc.stderr):
        # Python 3.11+ prints "name (module.Class.name)"; older versions print "name (module.Class)".
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    return proc.returncode, outcomes, proc.stderr


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is not set: refusing (the drill would skip and prove nothing)")
        return 2
    report = {"control": None, "mutants": []}
    code, outcomes, log = run_drill()
    ran = {k: v for k, v in outcomes.items() if v != "skipped"}
    report["control"] = {"exit": code, "outcomes": outcomes}
    if code != 0 or len(ran) != CONTROL_TESTS or set(ran.values()) != {"ok"}:
        print(log)
        print(json.dumps(report, indent=1))
        print("CONTROL NOT GREEN: refusing to run mutants")
        return 1
    passed = True
    for mid, fname, old, new, guard, expected in MUTANTS:
        path = PKG / fname
        original = path.read_bytes()
        before = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        if text.count(old) != 1:
            report["mutants"].append({"id": mid, "error": "anchor not found exactly once"})
            passed = False
            continue
        try:
            path.write_bytes(text.replace(old, new).encode("utf-8"))
            compiled = subprocess.run([sys.executable, "-c", f"import ast,sys; ast.parse(open({str(path)!r}).read())"],
                                      capture_output=True)
            code, outcomes, log = run_drill()
        finally:
            path.write_bytes(original)
        restored = sha(path) == before
        red = sorted(k for k, v in outcomes.items() if v in ("FAIL", "ERROR"))
        missing = sorted(t for t in expected if outcomes.get(t) not in ("FAIL", "ERROR"))
        ok = compiled.returncode == 0 and code != 0 and not missing and restored
        passed &= ok
        report["mutants"].append({"id": mid, "file": fname, "guard": guard, "compiles": compiled.returncode == 0,
                                  "exit": code, "red": red, "expected_red_missing": missing,
                                  "restored_sha256": before if restored else "MISMATCH", "verdict": "red" if ok else "NOT RED"})
    print(json.dumps(report, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
