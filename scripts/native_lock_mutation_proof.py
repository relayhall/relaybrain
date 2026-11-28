#!/usr/bin/env python3
"""Mutation proof for native & startup readiness transient lock-timeout tolerance and L-2 0440 config checks.

    RB_TEST_PG_DSN=... python scripts/native_lock_mutation_proof.py

Runs the unit and disposable-PostgreSQL live suites unmutated first (all tests must run and pass, zero skips),
then applies 14 single-guard mutants across native_repository.py, final_access.py, native.py, readiness.py,
runtime_pg_service.py, and timing_harness.py, requiring every expected test (and each mutant's `alone` test)
to turn FAIL or ERROR, and verifies byte-for-byte restoration (sha256) in a finally block.
"""
import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "relaybrain"
PG = SRC / "foundation" / "postgres"

NATIVE_REPO = PG / "native_repository.py"
FINAL_ACCESS = PG / "final_access.py"
NATIVE = PG / "native.py"
READINESS = PG / "readiness.py"
PG_SERVICE = SRC / "runtime_pg_service.py"
HARNESS = SRC / "timing_harness.py"

CONTROL_MODULES = (
    "test_native_lock_tolerance",
    "test_postgres_readiness",
    "test_pg_service",
    "test_timing_harness",
    "test_native_lock_tolerance_live",
)
LIVE_PREFIX = "test_native_lock_tolerance_live."
LIVE_EXPECTED = 5

U = "test_native_lock_tolerance."
L = "test_native_lock_tolerance_live.NativeLockToleranceLive."
R = "test_postgres_readiness.Tests."
S = "test_pg_service.ServiceTests."
H = "test_timing_harness.AcceptFlowAndDoctorTests."

MUTANTS = (
    (
        "NL1",
        NATIVE_REPO,
        (("            if attempt >= len(delays):\n                raise\n", "            raise\n"),),
        "native transient lock-timeout retry disabled (first 55P03/57014/40001/40P01 aborts immediately)",
        {
            U + "RunTransientRetriedTests.test_retries_all_four_transient_sqlstates_and_succeeds_after_rollback",
            L + "test_live_native_get_search_and_neighbourhood_ride_out_real_deployment_row_lock_55P03",
        },
        U + "RunTransientRetriedTests.test_retries_all_four_transient_sqlstates_and_succeeds_after_rollback",
    ),
    (
        "NL2",
        NATIVE_REPO,
        (("            if transient_sqlstate(error) is None:\n                raise\n", ""),),
        "native retry loop retries genuine denials and hard SQL errors instead of failing closed at once",
        {
            U + "RunTransientRetriedTests.test_hard_sql_errors_and_genuine_denials_never_retry",
            U + "FinalAccessLockToleranceTests.test_finalize_and_confirm_fail_closed_immediately_on_genuine_denials_and_exhausted_locks",
        },
        U + "RunTransientRetriedTests.test_hard_sql_errors_and_genuine_denials_never_retry",
    ),
    (
        "NL3",
        NATIVE_REPO,
        (('            if hasattr(connection, "info"):\n                _require_idle(connection)\n', ""),),
        "native retry loop re-enters a dirty non-IDLE connection without verifying rollback",
        {U + "RunTransientRetriedTests.test_exhausted_retries_and_deadline_and_dirty_connection_fail_closed"},
        U + "RunTransientRetriedTests.test_exhausted_retries_and_deadline_and_dirty_connection_fail_closed",
    ),
    (
        "NL4",
        NATIVE_REPO,
        (("            if deadline is not None and clock() + delay >= deadline:\n                raise\n", ""),),
        "native retry loop sleeps past the caller's deadline",
        {U + "RunTransientRetriedTests.test_exhausted_retries_and_deadline_and_dirty_connection_fail_closed"},
        U + "RunTransientRetriedTests.test_exhausted_retries_and_deadline_and_dirty_connection_fail_closed",
    ),
    (
        "NL5",
        FINAL_ACCESS,
        ((
            "        decision,reason,receipt,tokens=run_transient_retried(connection,_finalize_once,transaction=_transaction)\n",
            "        with _transaction(connection) as _cur: decision,reason,receipt,tokens=_finalize_once(_cur)\n",
        ),),
        "finalize bypasses transient lock-timeout retry and drops concurrent native reads under lock contention",
        {
            U + "FinalAccessLockToleranceTests.test_finalize_confirm_deny_and_custody_tolerate_transient_55P03_to_40P01",
            L + "test_live_finalize_rides_out_real_chain_head_lock_55P03",
        },
        L + "test_live_finalize_rides_out_real_chain_head_lock_55P03",
    ),
    (
        "NL6",
        FINAL_ACCESS,
        ((
            "    p,expiry,tokens=run_transient_retried(connection,_confirm_once,transaction=_transaction,\n"
            "        before=_mark_before,after=_mark_after)\n",
            "    _mark_before()\n"
            "    p,expiry,tokens=run_transient_retried(connection,_confirm_once,transaction=_transaction,\n"
            "        after=_mark_after)\n",
        ),),
        "confirm_current retry sleep inflates primary confirmation bracket past guard_age_ns",
        {U + "FinalAccessLockToleranceTests.test_finalize_confirm_deny_and_custody_tolerate_transient_55P03_to_40P01"},
        U + "FinalAccessLockToleranceTests.test_finalize_confirm_deny_and_custody_tolerate_transient_55P03_to_40P01",
    ),
    (
        "NL7",
        NATIVE,
        ((
            "            head=run_transient_retried(c,_head_once,transaction=_transaction)\n",
            "            with _transaction(c) as _cur: head=_head_once(_cur)\n",
        ),),
        "Source.hydrate bypasses transient lock-timeout retry on rb_access.native_head (FOR SHARE OF d)",
        {
            U + "NativeHttpAndDriversLockToleranceTests.test_http_get_search_and_neighbourhood_ride_out_55P03_and_fail_closed_when_exhausted_or_denied",
            L + "test_live_native_get_search_and_neighbourhood_ride_out_real_deployment_row_lock_55P03",
        },
        L + "test_live_native_get_search_and_neighbourhood_ride_out_real_deployment_row_lock_55P03",
    ),
    (
        "NL8",
        NATIVE,
        ((
            "            return run_transient_retried(c,_scope_once,transaction=_transaction)\n",
            "            with _transaction(c) as _cur: return _scope_once(_cur)\n",
        ),),
        "Source.prefilter bypasses transient lock-timeout retry on rb_access.native_scope",
        {
            U + "NativeHttpAndDriversLockToleranceTests.test_http_get_search_and_neighbourhood_ride_out_55P03_and_fail_closed_when_exhausted_or_denied",
        },
        U + "NativeHttpAndDriversLockToleranceTests.test_http_get_search_and_neighbourhood_ride_out_55P03_and_fail_closed_when_exhausted_or_denied",
    ),
    (
        "NL9",
        READINESS,
        ((
            '    if state in ("40001","40P01"):return "lock_timeout"  # serialization or deadlock abort on concurrent apply\n',
            "",
        ),),
        "readiness classifies 40001/40P01 contention as permanent error (immediate startup exit 3)",
        {
            R + "test_transient_serialization_and_deadlock_sqlstates_classify_as_lock_timeout_and_retry_inside_check",
            S + "test_startup_rides_out_transient_55P03_40001_40P01_and_57014_without_exiting_5_or_3",
        },
        R + "test_transient_serialization_and_deadlock_sqlstates_classify_as_lock_timeout_and_retry_inside_check",
    ),
    (
        "NL10",
        PG_SERVICE,
        ((
            "            if time.monotonic()-started>=wait:\n"
            '                raise StartupNotReady("lifecycle/readiness prerequisite (%s for %s s)"%(verdict.reason,_seconds(wait)))\n',
            "            if True:\n"
            '                raise StartupNotReady("lifecycle/readiness prerequisite (%s for %s s)"%(verdict.reason,_seconds(wait)))\n',
        ),),
        "startup readiness exits 5 immediately on first lock_timeout instead of tolerating bounded contention",
        {
            S + "test_startup_rides_out_transient_55P03_40001_40P01_and_57014_without_exiting_5_or_3",
            L + "test_live_startup_readiness_rides_out_real_55P03_and_refuses_genuine_denial_immediately",
        },
        L + "test_live_startup_readiness_rides_out_real_55P03_and_refuses_genuine_denial_immediately",
    ),
    (
        "NL11",
        HARNESS,
        (("CONFIG_WORLD_MASK = 0o007\n", "CONFIG_WORLD_MASK = 0o002\n"),),
        "doctor and accept allow world-readable 0644 / 0444 configuration files",
        {H + "test_unsafe_modes_and_mismatched_group_or_owner_strictly_refused"},
        H + "test_unsafe_modes_and_mismatched_group_or_owner_strictly_refused",
    ),
    (
        "NL12",
        HARNESS,
        (("CONFIG_GROUP_WRITE_MASK = 0o020\n", "CONFIG_GROUP_WRITE_MASK = 0o000\n"),),
        "doctor and accept allow group-writable 0660 configuration files",
        {H + "test_unsafe_modes_and_mismatched_group_or_owner_strictly_refused"},
        H + "test_unsafe_modes_and_mismatched_group_or_owner_strictly_refused",
    ),
    (
        "NL13",
        HARNESS,
        ((
            '        _require(info.st_uid in (expected_uid, 0), name + " owner")\n',
            '        _require(info.st_uid == expected_uid, name + " owner")\n',
        ),),
        "doctor and accept refuse 0440 root/group-owned host configs when read by service user",
        {H + "test_0440_host_configs_and_root_group_owned_configs_accepted_by_doctor_and_accept"},
        H + "test_0440_host_configs_and_root_group_owned_configs_accepted_by_doctor_and_accept",
    ),
    (
        "NL14",
        HARNESS,
        ((
            '    _require(info.st_uid in (0, expected_uid), name + " owner")\n',
            "    pass\n",
        ),),
        "euid==0 accepts a foreign user's config in root-owned /tmp without authoritative service_uid",
        {H + "test_root_never_trusts_document_password_file_or_uid_gid_coincidence"},
        H + "test_root_never_trusts_document_password_file_or_uid_gid_coincidence",
    ),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def environment():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + str(ROOT / "tests")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def parse(stderr, outcomes):
    for name, where, status in RESULT_LINE.findall(stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    for status, name, where in SUMMARY_LINE.findall(stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status


def run_tests(names, timeout=600):
    outcomes = {}
    done = subprocess.run(
        [sys.executable, "-m", "unittest", "-v", *names],
        cwd=ROOT / "tests",
        env=environment(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    parse(done.stderr, outcomes)
    return outcomes, done.returncode, done.stderr[-4000:]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is not set: refusing (the live suite would skip and prove nothing)", file=sys.stderr)
        return 2
    for cache in (ROOT / "src").rglob("__pycache__"):
        shutil.rmtree(cache, ignore_errors=True)

    report = {"control": None, "mutants": [], "restored": True}
    outcomes, code, tail = run_tests(CONTROL_MODULES)
    bad = sorted(k for k, v in outcomes.items() if v != "ok")
    live = sorted(k for k in outcomes if k.startswith(LIVE_PREFIX))
    report["control"] = {
        "tests": len(outcomes),
        "live": len(live),
        "live_expected": LIVE_EXPECTED,
        "not_ok": bad,
        "exit": code,
    }
    if bad or code != 0 or len(live) != LIVE_EXPECTED:
        report["control"]["tail"] = tail
        print(json.dumps(report, indent=1))
        return 1

    failed = False
    for ident, path, edits, guard, expected, alone in MUTANTS:
        original = path.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        entry = {"id": ident, "file": str(path.relative_to(ROOT)), "guard": guard}
        try:
            text = original.decode("utf-8")
            for old, new in edits:
                if text.count(old) != 1:
                    raise RuntimeError("anchor occurs %d times: %r" % (text.count(old), old[:80]))
                text = text.replace(old, new, 1)
            ast.parse(text)
            path.write_bytes(text.encode("utf-8"))
            wanted = set(expected)
            modules = sorted({name.split(".")[0] for name in wanted})
            m_outcomes, _, _ = run_tests(modules)
            missing = sorted(t for t in wanted if m_outcomes.get(t) not in ("FAIL", "ERROR"))
            entry["red"] = sorted(t for t in wanted if t not in missing)
            entry["not_red"] = missing
            if alone is not None:
                alone_outcomes, alone_rc, _ = run_tests([alone])
                entry["alone_red"] = alone_rc != 0 and alone_outcomes.get(alone) in ("FAIL", "ERROR")
            else:
                entry["alone_red"] = None
            entry["ok"] = not missing and entry["alone_red"] is not False
        except Exception as error:
            entry["ok"] = False
            entry["error"] = str(error)
        finally:
            path.write_bytes(original)
            if sha(path) != digest:
                report["restored"] = False
        failed = failed or not entry["ok"]
        report["mutants"].append(entry)

    report["summary"] = {
        "mutants": len(MUTANTS),
        "red": sum(1 for m in report["mutants"] if m["ok"]),
        "restored": report["restored"],
    }
    print(json.dumps(report, indent=1))
    return 0 if not failed and report["restored"] else 1


if __name__ == "__main__":
    sys.exit(main())
