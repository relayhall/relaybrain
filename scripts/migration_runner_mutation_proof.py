#!/usr/bin/env python3
"""Mutation proof for the migration runner's live tests (tests/test_migration_runner_live.py).

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 (the tests create and drop their own
databases). Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/migration_runner_mutation_proof.py

The unmutated live tests must be green first (control). Each mutant then removes one guard from
src/relaybrain/foundation/postgres/migration_runner.py, the live tests run once and every expected test
must be FAIL or ERROR, and the file is restored byte-for-byte (sha256 checked, in a finally block)
before the next mutant. Exit 0 only when the control is green, every mutant is red on its expected
tests and the file is back to its original bytes.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "migration_runner.py"
SUITE = "test_migration_runner_live.py"
T = "test_migration_runner_live.MigrationRunnerLive."
RACE = T + "test_two_runners_race_one_applies_the_other_waits_and_does_nothing"
SLOW_RACE = T + "test_runners_racing_over_a_slow_migration_apply_it_exactly_once"
BLOCK = T + "test_a_second_runner_blocks_on_the_lock_and_proceeds_after_release"
TIMEOUT = T + "test_lock_timeout_refuses_without_applying"
EDITED = T + "test_refuses_an_edited_applied_migration_by_name"
UNKNOWN = T + "test_refuses_an_unknown_applied_migration_by_name"
DRIFTED = T + "test_upgrade_refuses_to_build_on_a_drifted_installed_base"
ADOPT = T + "test_adopt_refuses_a_drifted_base_and_names_the_section"
UPGRADE_PATH = T + "test_upgrade_path_from_a_base_migrated_without_the_runner"
DECLARED = T + "test_a_migration_whose_result_is_not_the_declared_schema_is_rolled_back"
OWNER = T + "test_runs_only_as_the_owner_of_the_registered_schemas"
FIX_EQUAL = T + "test_adopt_retires_an_equal_fixture_ledger_in_the_same_transaction"
FIX_ROW = T + "test_adopt_refuses_a_fixture_ledger_with_one_row_different_and_leaves_it_untouched"
FIX_EXTRA = T + "test_adopt_refuses_a_fixture_ledger_with_an_extra_row_and_leaves_it_untouched"
FIX_MISSING = T + "test_adopt_refuses_a_fixture_ledger_with_a_missing_row_and_leaves_it_untouched"
FIX_SHAPE = T + "test_adopt_refuses_a_fixture_ledger_of_another_shape_and_leaves_it_untouched"
FIX_OWNER = T + "test_adopt_refuses_a_fixture_ledger_owned_by_another_role_and_leaves_it_untouched"
FIX_DRIFT = T + "test_adopt_with_an_equal_fixture_ledger_on_a_drifted_base_rolls_the_retirement_back"
FIX_VIEW = T + "test_adopt_refuses_a_fixture_ledger_that_is_a_view_with_equal_rows_and_leaves_it_untouched"
HOLD = T + "test_a_registered_version_above_a_reserved_unregistered_one_is_held_until_it_is_registered"
CONTROL_TESTS = 25

# (id, exact old text (must occur once), new text, guard removed, tests that must go red); a tuple of
# (old, new) pairs as the old text replaces several anchors at once.
MUTANTS = (
    ("L1", (('cursor.execute("SELECT pg_advisory_lock(%s)", (LOCK_KEY,))',
             'cursor.execute("SELECT pg_advisory_lock(%s + pg_backend_pid())", (LOCK_KEY,))'),
            ('cursor.execute("SELECT pg_advisory_unlock(%s)", (LOCK_KEY,))',
             'cursor.execute("SELECT pg_advisory_unlock(%s + pg_backend_pid())", (LOCK_KEY,))')),
     None, "one lock for every runner (each session locks a key of its own instead)", {RACE, SLOW_RACE, BLOCK, TIMEOUT}),
    ("H1", "        if digest != expected:\n", "        if False:\n",
     "ledger sha256 comparison", {EDITED}),
    ("N1", "        if filename != name:\n", "        if False:\n",
     "ledger filename comparison", {UNKNOWN}),
    ("B1", '                    _compare(self._live(cursor), snapshots, current, "installed base")\n',
     "                    pass\n", "installed-base schema check", {DRIFTED}),
    ("A1", '                _compare(self._live(cursor), snapshots, through, "adopt")\n', "",
     "adoption schema check", {ADOPT, UPGRADE_PATH}),
    ("P1", "                        _compare(self._live(cursor), snapshots, version, name)\n", "",
     "per-migration declared-schema check", {DECLARED}),
    ("O1", "        if owners and owners != [current]:\n", "        if False:\n",
     "one-owner check", {OWNER}),
    ("E1", '                        raise MigrationRefused("registered schemas exist but the ledger is empty: adopt the installed version first")\n',
     "                        pass\n", "unledgered installed base refused", {UPGRADE_PATH}),
    # The pre-runner fixture ledger (DEV stage stop S-B): one mutant per guard.
    ("F1", "        if seen[version] != expected[version]:\n", "        if False:\n",
     "fixture ledger: each row's sha256 equals the registry's", {FIX_ROW}),
    ("F2", "    for version in sorted(set(seen) - set(expected), key=_order):\n", "    for version in ():\n",
     "fixture ledger: no row outside 1..N", {FIX_EXTRA}),
    ("F3", "    for version in sorted(set(expected) - set(seen)):\n", "    for version in ():\n",
     "fixture ledger: every version 1..N present", {FIX_MISSING}),
    ("F4", "        if columns != FIXTURE_COLUMNS:\n", "        if False:\n",
     "fixture ledger: exactly the columns version integer, sha256 text", {FIX_SHAPE}),
    ("F5", "        if owner != current:\n", "        if False:\n",
     "fixture ledger: owned by the runner's role", {FIX_OWNER}),
    ("F6", "                fixture = self._fixture_ledger(cursor, through)\n", "                fixture = False\n",
     "fixture ledger recognised and retired at all", {FIX_EQUAL}),
    ("F7", (('        cursor.execute(f"ALTER TABLE {FIXTURE_LEDGER} RENAME TO {retired}")\n',
             '        cursor.execute(f"DROP TABLE {FIXTURE_LEDGER}")\n'),
            ('        cursor.execute(f"ALTER TABLE public.{retired} SET SCHEMA {LEDGER_SCHEMA}")\n', "")),
     None, "fixture ledger retired by rename, never dropped", {FIX_EQUAL}),
    ("F8", "                retired = self._retire_fixture_ledger(cursor) if fixture else None\n",
     "                retired = self._retire_fixture_ledger(cursor) if fixture else None\n"
     '                cursor.execute("COMMIT"); cursor.execute("BEGIN")\n',
     "fixture ledger retired in the same transaction as the schema check and the ledger rows", {FIX_DRIFT}),
    ("MX1", '        if kind != "r":\n', "        if False:\n",
     "fixture ledger: a plain table (relkind r), never a view of equal rows", {FIX_VIEW}),
    # A reserved, unregistered version holds every registered version above it (DD-1 round 2, B2).
    ("R1", "    return held[0] if held else None\n", "    return None\n",
     "a reserved, unregistered version holds the registered versions above it", {HOLD}),
    ("R2", "        if hold is not None and target is not None and target > hold:\n", "        if False:\n",
     "an explicit upgrade target above the reserved version is refused by name", {HOLD}),
    ("R3", "            target = max((v for v in versions if hold is None or v < hold), default=0)\n",
     "            target = versions[-1]\n",
     "the default upgrade stops below the reserved version", {HOLD}),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
# A test whose subTest fails prints its own line with no status and the failing subtest indented on the next
# line, which RESULT_LINE cannot see; the failure summary names every failed test, subtests included.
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
        pairs = old if isinstance(old, tuple) else ((old, new),)
        if any(text.count(a) != 1 for a, _ in pairs):
            report["mutants"].append({"id": mid, "error": "anchor not found exactly once"})
            passed = False
            continue
        for a, b in pairs:
            text = text.replace(a, b)
        try:
            TARGET.write_bytes(text.encode("utf-8"))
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
