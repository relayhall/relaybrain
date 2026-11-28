#!/usr/bin/env python3
"""Mutation proof for slice D1-c (D1 §3.7, §4, §6): the two-part timing harness, operator accept flow, and doctor.

    python scripts/timing_harness_mutation_proof.py

The control runs the unit suites unmutated (tests/test_timing_harness.py, tests/test_bootstrap.py); every test must
pass. Each mutant then removes ONE guard, the suites run once, every expected test must be FAIL or ERROR, the `alone`
test must also be red when ONLY it runs, and the file is restored byte for byte (sha256 checked, in a finally block)
before the next mutant. Exit 0 only when the control is green, every mutant is red on its expected tests (and alone)
and every file is back to its original bytes.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "src" / "relaybrain" / "timing_harness.py"
MAIN = ROOT / "src" / "relaybrain" / "__main__.py"
UNIT = ("test_timing_harness.py", "test_bootstrap.py")
T = "test_timing_harness."

MUTANTS = (
    (
        "T1",
        HARNESS,
        (("DEFAULT_TIMESYNCD_MAX_POLL_SECONDS = 2048\n", "DEFAULT_TIMESYNCD_MAX_POLL_SECONDS = 1024\n"),),
        "timesyncd default PollIntervalMaxSec is 1024 s instead of 2048 s",
        {T + "DaemonPollIntervalTests.test_timesyncd_default_is_2048_and_requires_4096_second_soak"},
        T + "DaemonPollIntervalTests.test_timesyncd_default_is_2048_and_requires_4096_second_soak",
    ),
    (
        "T2",
        HARNESS,
        (("    return max(MIN_CLOCK_SOAK_SECONDS, 2 * max_poll_seconds)\n",
          "    return max(MIN_CLOCK_SOAK_SECONDS, max_poll_seconds)\n"),),
        "required clock soak is 1x max_poll_seconds instead of 2x max_poll_seconds",
        {T + "DaemonPollIntervalTests.test_timesyncd_default_is_2048_and_requires_4096_second_soak",
         T + "DaemonPollIntervalTests.test_detect_daemon_max_poll_uses_active_discipline_daemon"},
        T + "DaemonPollIntervalTests.test_timesyncd_default_is_2048_and_requires_4096_second_soak",
    ),
    (
        "T3",
        HARNESS,
        (('        _require(min_sec <= max_sec, "timesyncd PollIntervalMinSec exceeds PollIntervalMaxSec")\n',
          "        pass\n"),),
        "timesyncd PollIntervalMinSec > PollIntervalMaxSec is not refused",
        {T + "DaemonPollIntervalTests.test_timesyncd_refuses_min_above_max_bad_values_or_symlinks"},
        T + "DaemonPollIntervalTests.test_timesyncd_refuses_min_above_max_bad_values_or_symlinks",
    ),
    (
        "T4",
        HARNESS,
        (('    _require(has_rtcsync, "chrony configuration lacks rtcsync")\n', ""),),
        "chrony configuration without rtcsync is not refused",
        {T + "DaemonPollIntervalTests.test_chrony_requires_rtcsync_and_reads_max_source_poll"},
        T + "DaemonPollIntervalTests.test_chrony_requires_rtcsync_and_reads_max_source_poll",
    ),
    (
        "T5",
        HARNESS,
        (('                _require(minpoll <= maxpoll, "chrony minpoll exceeds maxpoll")\n',
          "                pass\n"),),
        "chrony source with minpoll > maxpoll is not refused",
        {T + "DaemonPollIntervalTests.test_chrony_refuses_missing_sources_or_invalid_poll_bounds"},
        T + "DaemonPollIntervalTests.test_chrony_refuses_missing_sources_or_invalid_poll_bounds",
    ),
    (
        "T6",
        HARNESS,
        (
            (
                '        _require(\n'
                '            _is_num(self.duration_seconds) and self.duration_seconds >= self.required_duration_seconds,\n'
                '            "clock soak duration shorter than required_duration_seconds",\n'
                '        )\n',
                "",
            ),
            (
                '    _require(\n'
                '        _is_num(target_duration) and target_duration >= required_seconds,\n'
                '        "clock soak duration shorter than required %d s" % required_seconds,\n'
                '    )\n',
                "",
            ),
        ),
        "clock soak does not enforce duration_seconds >= required_duration_seconds",
        {T + "ClockHarnessAndBoundsTests.test_run_clock_soak_records_maxima_and_enforces_required_duration",
         T + "ClockHarnessAndBoundsTests.test_compute_clock_bounds_refuses_when_verifier_or_primary_budgets_violated"},
        T + "ClockHarnessAndBoundsTests.test_run_clock_soak_records_maxima_and_enforces_required_duration",
    ),
    (
        "T7",
        HARNESS,
        ((
            '            _require(type(sample) is dict and sample.get("synchronized") is True, "clock sample not synchronized")\n',
            '            _require(type(sample) is dict, "clock sample not synchronized")\n',
        ),),
        "an unsynchronized clock sample during the soak is not refused",
        {T + "ClockHarnessAndBoundsTests.test_run_clock_soak_records_maxima_and_enforces_required_duration"},
        T + "ClockHarnessAndBoundsTests.test_run_clock_soak_records_maxima_and_enforces_required_duration",
    ),
    (
        "T8",
        HARNESS,
        ((
            '        _require(\n'
            '            _is_int(self.load_transactions) and self.load_transactions > 0\n'
            '            and _is_int(self.load_cpu_rounds) and self.load_cpu_rounds > 0,\n'
            '            "unloaded clock measurement refused",\n'
            '        )\n',
            "",
        ),),
        "an unloaded clock measurement (0 SQL transactions or 0 CPU rounds) is accepted",
        {T + "ClockHarnessAndBoundsTests.test_compute_clock_bounds_refuses_when_verifier_or_primary_budgets_violated"},
        T + "ClockHarnessAndBoundsTests.test_compute_clock_bounds_refuses_when_verifier_or_primary_budgets_violated",
    ),
    (
        "T9",
        HARNESS,
        ((
            '    _require(\n'
            '        measurement.max_association_ns < cc.TTL_NS,\n'
            '        "observed association latency reaches or exceeds 250 ms sample TTL",\n'
            '    )\n',
            "",
        ),),
        "compute_clock_bounds allows max_association_ns >= 250 ms sample TTL",
        {T + "ClockHarnessAndBoundsTests.test_compute_clock_bounds_refuses_when_verifier_or_primary_budgets_violated"},
        T + "ClockHarnessAndBoundsTests.test_compute_clock_bounds_refuses_when_verifier_or_primary_budgets_violated",
    ),
    (
        "T10",
        HARNESS,
        (("    uncertainty_ns = 2 * measurement.max_error_ns + ttl_drift_ns\n",
          "    uncertainty_ns = measurement.max_error_ns + ttl_drift_ns\n"),),
        "compute_clock_bounds omits the 2x factor on max_error_ns",
        {T + "ClockHarnessAndBoundsTests.test_compute_clock_bounds_follows_documented_rule_with_no_defaults"},
        T + "ClockHarnessAndBoundsTests.test_compute_clock_bounds_follows_documented_rule_with_no_defaults",
    ),
    (
        "T11",
        HARNESS,
        ((
            "                trailing = end_now - last_delivery_at\n"
            "                if trailing > max_renewal:\n"
            "                    max_renewal = trailing\n",
            "",
        ),),
        "run_lifecycle_soak ignores trailing exporter silence at the end of the soak",
        {T + "LifecycleHarnessAndBudgetsTests.test_run_lifecycle_soak_refuses_short_soak_stalled_exporter_or_rollback"},
        T + "LifecycleHarnessAndBudgetsTests.test_run_lifecycle_soak_refuses_short_soak_stalled_exporter_or_rollback",
    ),
    (
        "T12",
        HARNESS,
        ((
            '                if last_generation is not None:\n'
            '                    _require(gen > last_generation, "lifecycle generation did not advance on changed snapshot")\n',
            "",
        ),),
        "run_lifecycle_soak allows a changed snapshot whose generation does not advance",
        {T + "LifecycleHarnessAndBudgetsTests.test_run_lifecycle_soak_refuses_short_soak_stalled_exporter_or_rollback"},
        T + "LifecycleHarnessAndBudgetsTests.test_run_lifecycle_soak_refuses_short_soak_stalled_exporter_or_rollback",
    ),
    (
        "T13",
        HARNESS,
        ((
            "    safety_margin_seconds = _ceil_ms(2.0 * measurement.max_apply_seconds)\n",
            "    safety_margin_seconds = _ceil_ms(measurement.max_apply_seconds)\n",
        ),),
        "compute_lifecycle_budgets omits the 2x factor on safety_margin_seconds",
        {T + "LifecycleHarnessAndBudgetsTests.test_compute_lifecycle_budgets_follows_documented_rule_and_enforces_loader_inequality"},
        T + "LifecycleHarnessAndBudgetsTests.test_compute_lifecycle_budgets_follows_documented_rule_and_enforces_loader_inequality",
    ),
    (
        "T14",
        HARNESS,
        ((
            '    _require(\n'
            '        type(answer) is str and answer.strip().lower() in ("yes", "accept"),\n'
            '        "operator did not accept budgets",\n'
            '    )\n',
            "",
        ),),
        "accept flow writes configuration files even when the operator answers 'no'",
        {T + "AcceptFlowAndDoctorTests.test_accept_clock_bounds_writes_only_on_explicit_operator_acceptance",
         T + "AcceptFlowAndDoctorTests.test_accept_lifecycle_budgets_requires_accepted_clock_bounds_and_operator_acceptance"},
        T + "AcceptFlowAndDoctorTests.test_accept_clock_bounds_writes_only_on_explicit_operator_acceptance",
    ),
    (
        "T15",
        HARNESS,
        (("            sys.exit(0 if rep[\"within_accepted_budgets\"] else 1)\n",
          "            sys.exit(0)\n"),),
        "relaybrain doctor exits 0 even when recomputed budgets exceed accepted budgets",
        {T + "AcceptFlowAndDoctorTests.test_cli_accept_and_relaybrain_doctor_subcommands"},
        T + "AcceptFlowAndDoctorTests.test_cli_accept_and_relaybrain_doctor_subcommands",
    ),
    (
        "T16",
        HARNESS,
        (("CONFIG_WORLD_MASK = 0o007\n", "CONFIG_WORLD_MASK = 0o002\n"),),
        "world-readable configuration files (0644 / 0444) are accepted instead of refused",
        {T + "AcceptFlowAndDoctorTests.test_unsafe_modes_and_mismatched_group_or_owner_strictly_refused"},
        T + "AcceptFlowAndDoctorTests.test_unsafe_modes_and_mismatched_group_or_owner_strictly_refused",
    ),
    (
        "T17",
        HARNESS,
        (("CONFIG_GROUP_WRITE_MASK = 0o020\n", "CONFIG_GROUP_WRITE_MASK = 0o000\n"),),
        "group-writable configuration files (0660 / 0460) are accepted instead of refused",
        {T + "AcceptFlowAndDoctorTests.test_unsafe_modes_and_mismatched_group_or_owner_strictly_refused"},
        T + "AcceptFlowAndDoctorTests.test_unsafe_modes_and_mismatched_group_or_owner_strictly_refused",
    ),
    (
        "T18",
        HARNESS,
        (('        if group_readable or info.st_uid != expected_uid:\n'
          '            _require(info.st_gid == expected_gid, name + " group must match service group")\n',
          "        pass\n"),),
        "0440 group-readable config with st_gid != service_gid is accepted instead of refused",
        {T + "AcceptFlowAndDoctorTests.test_unsafe_modes_and_mismatched_group_or_owner_strictly_refused"},
        T + "AcceptFlowAndDoctorTests.test_unsafe_modes_and_mismatched_group_or_owner_strictly_refused",
    ),
    (
        "T19",
        HARNESS,
        (('        _require(info.st_uid in (expected_uid, 0), name + " owner")\n',
          '        _require(info.st_uid == expected_uid, name + " owner")\n'),),
        "root/group-owned 0440 host config is refused when read by the service user",
        {T + "AcceptFlowAndDoctorTests.test_0440_host_configs_and_root_group_owned_configs_accepted_by_doctor_and_accept"},
        T + "AcceptFlowAndDoctorTests.test_0440_host_configs_and_root_group_owned_configs_accepted_by_doctor_and_accept",
    ),
    (
        "T20",
        HARNESS,
        (("        target_mode = existing_mode\n", "        target_mode = 0o600\n"),),
        "atomic config rewrite clobbers 0440 mode back to 0600 on accept",
        {T + "AcceptFlowAndDoctorTests.test_0440_host_configs_and_root_group_owned_configs_accepted_by_doctor_and_accept"},
        T + "AcceptFlowAndDoctorTests.test_0440_host_configs_and_root_group_owned_configs_accepted_by_doctor_and_accept",
    ),
    (
        "T21",
        HARNESS,
        (('    _require(info.st_uid in (0, expected_uid), name + " owner")\n',
          "    pass\n"),),
        "euid==0 accepts a non-root user's config in root-owned /tmp (B1 document-derived owner regression)",
        {T + "AcceptFlowAndDoctorTests.test_root_never_trusts_document_password_file_or_uid_gid_coincidence"},
        T + "AcceptFlowAndDoctorTests.test_root_never_trusts_document_password_file_or_uid_gid_coincidence",
    ),
    (
        "T22",
        HARNESS,
        (("    expected_uid = (0 if parent_untrusted else parent.st_uid) if service_uid is None else service_uid\n",
          "    expected_uid = (0 if parent_untrusted else (parent.st_gid or parent.st_uid)) if service_uid is None else service_uid\n"),),
        "euid==0 admits a file by numeric st_uid == expected_gid coincidence without explicit service_uid (N1)",
        {T + "AcceptFlowAndDoctorTests.test_root_never_trusts_document_password_file_or_uid_gid_coincidence"},
        T + "AcceptFlowAndDoctorTests.test_root_never_trusts_document_password_file_or_uid_gid_coincidence",
    ),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def environment():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def parse(stderr, outcomes):
    for name, where, status in RESULT_LINE.findall(stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    for status, name, where in SUMMARY_LINE.findall(stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status


def run_tests(names, timeout=300):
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
    return outcomes, done.returncode, done.stderr[-3000:]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    import shutil  # noqa: PLC0415
    for cache in (ROOT / "src").rglob("__pycache__"):
        shutil.rmtree(cache, ignore_errors=True)
    report = {"control": None, "mutants": [], "restored": True}
    modules = [m[:-3] for m in UNIT]
    outcomes, code, tail = run_tests(modules)
    bad = sorted(k for k, v in outcomes.items() if v not in ("ok", "skipped"))
    skipped = sorted(k for k, v in outcomes.items() if v == "skipped")
    report["control"] = {"tests": len(outcomes), "red": bad, "skipped": len(skipped), "exit": code}
    if bad or code != 0 or not outcomes:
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
                    raise RuntimeError("anchor occurs %d times: %r" % (text.count(old), old[:60]))
                text = text.replace(old, new)
            path.write_bytes(text.encode("utf-8"))
            wanted = set(expected)
            outcomes, _, tail = run_tests(sorted({name.split(".")[0] for name in wanted}))
            missing = sorted(t for t in wanted if outcomes.get(t) not in ("FAIL", "ERROR"))
            entry["red"] = sorted(t for t in wanted if t not in missing)
            entry["not_red"] = missing
            if alone is not None:
                alone_outcomes, _, _ = run_tests([alone])
                entry["alone_red"] = alone_outcomes.get(alone) in ("FAIL", "ERROR")
            else:
                entry["alone_red"] = None
            entry["ok"] = not missing and entry["alone_red"] is not False
        except Exception as error:
            entry["ok"] = False
            entry["anchor_error"] = str(error)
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
