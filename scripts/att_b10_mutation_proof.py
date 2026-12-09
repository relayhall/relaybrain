"""ATT-B10 single-guard mutation proof for optional ClamAV scanner (E1261, §7)."""
from __future__ import annotations

import os
import py_compile
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MUTATIONS = [
    (
        "M1_skip_malware_scan_when_enabled",
        ROOT / "src/relaybrain/governor.py",
        '        if self.malware_scanner is None:',
        '        if True or self.malware_scanner is None:',
        ["tests.test_att_b10_clamav.ClamAvProbeTests.test_infected_document_refuses_before_commit_and_removes_staging"],
    ),
    (
        "M2_fail_open_on_unreachable_scanner",
        ROOT / "src/relaybrain/governor.py",
        '        except ClamAvUnavailable:\n            raise Refusal("unavailable", reason="unavailable") from None',
        '        except ClamAvUnavailable:\n            return self._with_malware_result(scan_list, "not scanned")',
        ["tests.test_att_b10_clamav.ClamAvProbeTests.test_unreachable_or_uid_mismatch_or_malformed_refuses_fail_closed"],
    ),
    (
        "M3_skip_so_peercred_uid_check",
        ROOT / "src/relaybrain/clamav.py",
        '            if self.expected_uid is not None:\n                uid = _peer_uid(sock)\n                if uid != self.expected_uid:\n                    raise ClamAvUnavailable(f"clamd peer uid mismatch: got {uid}, expected {self.expected_uid}")',
        '            if False and self.expected_uid is not None:\n                uid = _peer_uid(sock)\n                if uid != self.expected_uid:\n                    raise ClamAvUnavailable(f"clamd peer uid mismatch: got {uid}, expected {self.expected_uid}")',
        ["tests.test_att_b10_clamav.ClamAvProbeTests.test_unreachable_or_uid_mismatch_or_malformed_refuses_fail_closed"],
    ),
    (
        "M4_skip_infected_hit_refusal",
        ROOT / "src/relaybrain/clamav.py",
        '        if match:\n            raise ClamAvHit(match.group(1))',
        '        if False and match:\n            raise ClamAvHit(match.group(1))',
        ["tests.test_att_b10_clamav.ClamAvProbeTests.test_infected_document_refuses_before_commit_and_removes_staging"],
    ),
    (
        "M5_ignore_stream_max_bytes_limit",
        ROOT / "src/relaybrain/clamav.py",
        '    def _exceeds_stream_limit(self, size: int | None) -> bool:\n        return size is not None and int(size) > self.stream_max_bytes',
        '    def _exceeds_stream_limit(self, size: int | None) -> bool:\n        return False',
        ["tests.test_att_b10_clamav.ClamAvProbeTests.test_stream_limit_exceeded_records_not_scanned_too_large"],
    ),
]


def _run_tests(tests: list[str]) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{ROOT / 'src'}:{ROOT / 'tests'}"
    return subprocess.run(
        [sys.executable, "-m", "unittest", *tests],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def main() -> int:
    if "--describe" in sys.argv:
        for mid, path, target, _rep, tests in MUTATIONS:
            cnt = path.read_text(encoding="utf-8").count(target)
            assert cnt == 1, f"{mid}: expected count 1 in {path}, got {cnt}"
            print(f"{mid}: OK ({tests[0]})")
        return 0

    base = _run_tests(["tests.test_att_b10_clamav"])
    if base.returncode != 0:
        sys.stderr.write(base.stdout + base.stderr)
        return 1
    print("baseline: PASS")

    for mid, path, target, replacement, tests in MUTATIONS:
        orig = path.read_text(encoding="utf-8")
        assert orig.count(target) == 1, f"anchor mismatch for {mid}"
        try:
            path.write_text(orig.replace(target, replacement, 1), encoding="utf-8")
            py_compile.compile(str(path), doraise=True)
            res = _run_tests(tests)
            if res.returncode == 0:
                print(f"SURVIVED: {mid}", file=sys.stderr)
                return 1
            print(f"KILLED: {mid}")
        finally:
            path.write_text(orig, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
