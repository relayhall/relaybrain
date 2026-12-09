#!/usr/bin/env python3
"""Single-guard mutation proof for the N8 Licence, Images, SBOM, Source Offer & Residue/Terminology pack.

Runs the control suites (test_n8_publication_pack, test_license_gate, test_client_lock, test_dev_pg_candidate) unmutated first
and requires 0 failures and 0 skipped tests. Then applies each single-guard mutation one at a time,
verifies the mutated file compiles, runs the targeted tests with an isolated PYTHONPYCACHEPREFIX,
verifies every expected test fails/errors (alone_red: True), and restores the file byte-for-byte
(verified by sha256 in a finally block, restored: True) before the next mutant.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERIFIER = ROOT / "scripts" / "verify_n8_publication_pack.py"
PATTERNS = ROOT / "scripts" / "residue_patterns.py"
VALIDATOR = ROOT / "scripts" / "validate_dev_pg_candidate.py"

UNIT_SUITES = ("test_n8_publication_pack", "test_license_gate", "test_client_lock", "test_dev_pg_candidate")

TN_GPL = "test_n8_publication_pack.TestGplAgplSsplRefusal."
TN_OFFER = "test_n8_publication_pack.TestNoticeAndSourceOffer."
TN_IMG = "test_n8_publication_pack.TestPerImageSbomsAndPgvectorPin."
TN_WHEEL = "test_n8_publication_pack.TestWheelAndNativeLibraryLicences."
TN_GATE = "test_n8_publication_pack.TestThreatNotesAndResidueTerminologyGates."
TN_SHIP = "test_n8_publication_pack.TestShippedImagesAreAllInThePack."
TN_DEVPG = "test_dev_pg_candidate.MutationTests."

MUTANTS = (
    (
        "M1_GPL_PACKAGE_IN_SBOM_REFUSED",
        VERIFIER,
        (
            (
                '        if upper.startswith(("GPL", "AGPL", "SSPL")) or "-GPL" in upper or "AGPL" in upper or "SSPL" in upper:\n            return True\n',
                '        if upper.startswith(("GPL", "AGPL", "SSPL")) or "-GPL" in upper or "AGPL" in upper or "SSPL" in upper:\n            return False\n',
            ),
        ),
        "Copyleft GPL/AGPL/SSPL refusal in SBOM verifier disabled",
        {TN_GPL + "test_any_gpl_agpl_or_sspl_component_in_any_sbom_is_refused"},
    ),
    (
        "M2_MISSING_LGPL_SOURCE_OFFER_REFUSED",
        VERIFIER,
        (
            (
                '            if needle not in notice_text:\n                raise ValueError(f"NOTICE is missing LGPL-3.0-only source offer token: {needle}")\n',
                '            if False:\n                raise ValueError(f"NOTICE is missing LGPL-3.0-only source offer token: {needle}")\n',
            ),
        ),
        "LGPL-3.0-only written source offer check in NOTICE disabled",
        {TN_OFFER + "test_missing_lgpl_or_mpl_source_offer_is_refused"},
    ),
    (
        "M3_MISSING_MPL_SOURCE_POINTER_REFUSED",
        VERIFIER,
        (
            (
                '            if needle not in notice_text:\n                raise ValueError(f"NOTICE is missing MPL-2.0 source pointer token for {pkg}: {needle}")\n',
                '            if False:\n                raise ValueError(f"NOTICE is missing MPL-2.0 source pointer token for {pkg}: {needle}")\n',
            ),
        ),
        "MPL-2.0 source pointer check in NOTICE disabled",
        {TN_OFFER + "test_missing_lgpl_or_mpl_source_offer_is_refused"},
    ),
    (
        "M4_UNPINNED_PGVECTOR_IMAGE_REFUSED",
        VERIFIER,
        (
            (
                '    if not match:\n        raise ValueError(f"pgvector image pin is not digest-pinned: {pin_value!r}")\n',
                '    if not match:\n        return {"version": "0.8.7", "digest": "0" * 64, "pin": pin_value.strip()}\n',
            ),
        ),
        "Digest-pinned pgvector image verification bypassed for unpinned tags",
        {TN_IMG + "test_pgvector_image_is_digest_pinned_and_unpinned_is_refused"},
    ),
    (
        "M5_BUNDLED_NATIVE_LIB_UNREVIEWED_REFUSED",
        VERIFIER,
        (
            (
                '            if bundled_file not in libraries:\n                raise ValueError(f"unreviewed bundled native library {lib_name} ({bundled_file})")\n',
                '            if False:\n                raise ValueError(f"unreviewed bundled native library {lib_name} ({bundled_file})")\n',
            ),
        ),
        "Bundled native library licence review completeness check disabled",
        {TN_WHEEL + "test_unreviewed_or_hash_mismatched_bundled_native_library_is_refused"},
    ),
    (
        "M6_RESIDUE_DETECTOR_DISABLED_REFUSED",
        VERIFIER,
        (
            (
                "            if any(addr in net for net in RFC1918_NETWORKS) and literal not in allowed_ips:\n",
                "            if False:\n",
            ),
        ),
        "RFC1918 private IPv4 residue detector disabled",
        {TN_GATE + "test_residue_and_terminology_detector_refuses_injected_violations"},
    ),
    (
        "M7_STALE_PRIVATE_ADDRESS_ALLOWANCE_REFUSED",
        VERIFIER,
        (
            (
                '    "tests/test_n8_publication_pack.py": {"10.99.88.' '77"},\n',
                '    "tests/test_n8_publication_pack.py": {"10.99.88.' '77", "10.99.88.' '76"},\n',
            ),
        ),
        "a private address the file does not hold is allowed for it (a stale or re-added allowance)",
        {TN_GATE + "test_every_allowed_private_literal_occurs_in_its_file"},
    ),
    (
        "M8_REAL_DOMAIN_CLASS_DISABLED_REFUSED",
        VERIFIER,
        (
            (
                "        for _name in residue_patterns.disallowed_domains(line):\n",
                "        for _name in []:\n",
            ),
        ),
        "real-domain residue class disabled",
        {
            TN_GATE + "test_residue_and_terminology_detector_refuses_injected_violations",
            TN_GATE + "test_planted_value_of_each_class_turns_the_whole_tree_gate_red",
        },
    ),
    (
        "M9_HOME_ESTATE_PATH_CLASS_DISABLED_REFUSED",
        VERIFIER,
        (
            (
                "        for label, _token in residue_patterns.disallowed_paths(line):\n",
                "        for label, _token in []:\n",
            ),
        ),
        "home/estate/user-drive path residue class disabled",
        {
            TN_GATE + "test_residue_and_terminology_detector_refuses_injected_violations",
            TN_GATE + "test_planted_value_of_each_class_turns_the_whole_tree_gate_red",
        },
    ),
    (
        "M10_DEPLOYMENT_SET_IGNORED_REFUSED",
        VERIFIER,
        (
            (
                "        for pattern, label in deployment_patterns:\n",
                "        for pattern, label in ():\n",
            ),
        ),
        "the deployment pattern set loaded from outside the tree is not applied",
        {
            TN_GATE + "test_deployment_pattern_set_comes_from_outside_the_tree_and_is_applied",
            TN_GATE + "test_planted_value_of_each_class_turns_the_whole_tree_gate_red",
        },
    ),
    (
        "M11_MALFORMED_DEPLOYMENT_SET_FAILS_OPEN_REFUSED",
        PATTERNS,
        (
            (
                '        raise DeploymentPatternsRefused("deployment pattern set must be a non-empty JSON list of [pattern, label] pairs")\n',
                "        return [], NOT_LOADED\n",
            ),
        ),
        "a malformed deployment pattern set is silently treated as absent (fail open)",
        {TN_GATE + "test_deployment_pattern_set_comes_from_outside_the_tree_and_is_applied"},
    ),
    (
        "M12_ADDRESS_ECHOED_IN_FAILURE_REFUSED",
        VERIFIER,
        (
            (
                'violations.append(f"{rel_path}:{lineno}: private IPv4 literal (use 192.0.2.x, 198.51.100.x or 203.0.113.x)")\n',
                'violations.append(f"{rel_path}:{lineno}: private IPv4 literal {literal}")\n',
            ),
        ),
        "the address class prints the literal it found",
        {
            TN_GATE + "test_residue_and_terminology_detector_refuses_injected_violations",
            TN_GATE + "test_planted_value_of_each_class_turns_the_whole_tree_gate_red",
        },
    ),
    (
        "M13_ADDRESS_AT_SENTENCE_END_MISSED_REFUSED",
        VERIFIER,
        (
            (
                r'IP_PATTERN = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9]|\.[0-9])")' + "\n",
                r'IP_PATTERN = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")' + "\n",
            ),
        ),
        "a private address that ends a sentence is not seen",
        {TN_GATE + "test_residue_and_terminology_detector_refuses_injected_violations"},
    ),
    (
        "M14_DOMAIN_AFTER_UNDERSCORE_MISSED_REFUSED",
        PATTERNS,
        (
            (
                r'    r"(?<![A-Za-z0-9.-])((?:[A-Za-z0-9]',
                r'    r"(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9]',
            ),
        ),
        "a domain preceded by an underscore is not seen",
        {TN_GATE + "test_residue_and_terminology_detector_refuses_injected_violations"},
    ),
    (
        "M15_DOMAIN_BEFORE_DASH_OR_PAREN_MISSED_REFUSED",
        PATTERNS,
        (
            (
                '    r"(?![A-Za-z0-9_]|\\.[A-Za-z0-9]|-[A-Za-z0-9-]*\\.[A-Za-z0-9])",\n',
                '    r"(?![A-Za-z0-9_-]|\\.[A-Za-z0-9])(?!\\()",\n',
            ),
        ),
        "a domain followed by a dash or a parenthesis is not seen",
        {TN_GATE + "test_residue_and_terminology_detector_refuses_injected_violations"},
    ),
    (
        "M16_VALIDATOR_HOSTNAME_CONTEXTS_MISSED_REFUSED",
        VALIDATOR,
        (
            (
                '    ("private hostname", re.compile(r"(?i)(?<![A-Za-z0-9.-])((?:',
                '    ("private hostname", re.compile(r"(?i)(?<![A-Za-z0-9_.-])((?:',
            ),
            (
                '+ "|".join(HOSTNAME_TLDS) + r"))(?![A-Za-z0-9_]|\\.[A-Za-z0-9]|-[A-Za-z0-9-]*\\.[A-Za-z0-9])")),\n',
                '+ "|".join(HOSTNAME_TLDS) + r"))(?![A-Za-z0-9_-]|\\.[A-Za-z0-9])")),\n',
            ),
        ),
        "the DEV validator misses a hostname after an underscore or before a dash",
        {TN_DEVPG + "test_private_hostname_after_underscore_or_before_dash_or_paren_is_red"},
    ),
    (
        "M17_GATE_FILES_EXEMPT_AGAIN_REFUSED",
        VERIFIER,
        (
            (
                "    violations: list[str] = []\n    allowed_ips = RFC1918_FIXTURE_VALUES.get(rel_path, set())\n",
                "    violations: list[str] = []\n    if rel_path in SCANNER_SELF_PATHS:\n        return violations\n"
                "    allowed_ips = RFC1918_FIXTURE_VALUES.get(rel_path, set())\n",
            ),
        ),
        "the scanner files are exempt from every residue class again",
        {TN_GATE + "test_the_gate_files_are_scanned_like_any_other_file"},
    ),
    (
        "M18_VENDOR_ALLOWANCE_BARE_SUFFIX_REFUSED",
        PATTERNS,
        (
            (
                '    return any(lowered == vendor or lowered.endswith("." + vendor) for vendor in VENDOR_DOMAINS)\n',
                '    return any(lowered == vendor or lowered.endswith(vendor) for vendor in VENDOR_DOMAINS)\n',
            ),
        ),
        "the vendor allowance accepts any name that merely ends in a vendor's letters",
        {TN_GATE + "test_vendor_and_placeholder_allowances_are_exact_dot_suffix_matches"},
    ),
    (
        "M19_REQUIRED_SWITCH_IGNORED_REFUSED",
        PATTERNS,
        (
            (
                "    if raw is None:\n        if required:\n",
                "    if raw is None:\n        if False:\n",
            ),
        ),
        "REQUIRED=1 with an absent or empty set still passes as NOT LOADED",
        {
            TN_GATE + "test_required_switch_makes_an_absent_or_empty_set_a_failure",
            TN_GATE + "test_gate_report_says_whether_the_deployment_set_was_loaded",
        },
    ),
    (
        "M20_LOADED_STATUS_LINE_DROPPED_REFUSED",
        VERIFIER,
        (
            (
                'print("residue gate: deployment pattern set loaded ("',
                'print("residue gate: ("',
            ),
        ),
        "the CLI no longer states that the deployment set was loaded",
        {TN_GATE + "test_gate_report_says_whether_the_deployment_set_was_loaded"},
    ),
    (
        "M21_INSTALLER_IMAGE_WITHOUT_MANIFEST_ENTRY_ACCEPTED",
        VERIFIER,
        (
            (
                "        if pin not in manifest_pins:\n            raise ValueError(",
                "        if False:\n            raise ValueError(",
            ),
        ),
        "an installer image constant with no images-manifest.json entry is no longer refused",
        {
            TN_SHIP + "test_removing_any_manifest_image_entry_fails_the_check",
            TN_SHIP + "test_a_new_installer_image_constant_without_an_entry_fails_the_tree_check",
        },
    ),
    (
        "M22_NOTICE_DIGEST_DIFFERING_FROM_INSTALLER_PIN_ACCEPTED",
        VERIFIER,
        (
            (
                '            if expected is not None and "sha256:" + digest != expected:\n',
                "            if False:\n",
            ),
        ),
        "a NOTICE or source-offer digest that differs from the installer pin is no longer refused",
        {TN_SHIP + "test_notice_or_manifest_digest_that_differs_from_the_installer_pin_fails"},
    ),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)(?:\n[^\n]+)? \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
STARTED_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)(?:\n[^\n]+)? \.\.\. ", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def run_tests(names: list[str] | tuple[str, ...], timeout: int = 240) -> tuple[int, dict[str, str], str]:
    cache = tempfile.mkdtemp(prefix="n8-proof-pyc-")
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONPYCACHEPREFIX=cache)
    try:
        proc = subprocess.run(
            [sys.executable, "-W", "ignore::DeprecationWarning", "-m", "unittest", "-v", *names],
            cwd=ROOT / "tests",
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
    finally:
        shutil.rmtree(cache, ignore_errors=True)

    outcomes: dict[str, str] = {}
    for name, where in STARTED_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = "ok"
    for name, where, status in RESULT_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    for status, name, where in SUMMARY_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status
    return proc.returncode, outcomes, proc.stderr


def main() -> int:
    expected_all = set().union(*(m[4] for m in MUTANTS))
    code, outcomes, log = run_tests(UNIT_SUITES)
    control_ok = (
        code == 0
        and bool(outcomes)
        and set(outcomes.values()) == {"ok"}
        and expected_all <= set(outcomes)
    )
    report: dict[str, object] = {
        "control": {
            "exit": code,
            "tests": len(outcomes),
            "missing": sorted(expected_all - set(outcomes)),
        },
        "mutants": [],
    }
    if not control_ok:
        print(log[-6000:])
        print(json.dumps(report, indent=2))
        print("CONTROL NOT GREEN: refusing to run mutants")
        return 1

    passed = True
    originals: dict[Path, bytes] = {}
    mutant_reports: list[dict[str, object]] = []

    for mid, target, pairs, guard, expected_red in MUTANTS:
        original = originals.setdefault(target, target.read_bytes())
        before_sha = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        if any(text.count(old) != 1 for old, _new in pairs):
            mutant_reports.append(
                {
                    "id": mid,
                    "error": "anchor not found exactly once",
                    "alone_red": False,
                    "restored": True,
                }
            )
            passed = False
            continue

        for old, new in pairs:
            text = text.replace(old, new, 1)

        names = sorted(expected_red)
        try:
            target.write_bytes(text.encode("utf-8"))
            import ast
            try:
                ast.parse(target.read_text(encoding="utf-8"))
                compiles_ok = True
            except SyntaxError:
                compiles_ok = False
            m_code, m_outcomes, _m_log = run_tests(names)
        finally:
            target.write_bytes(original)

        restored = hashlib.sha256(target.read_bytes()).hexdigest() == before_sha
        missing = sorted(t for t in names if m_outcomes.get(t) not in ("FAIL", "ERROR"))
        alone_red = compiles_ok and m_code != 0 and not missing
        ok = alone_red and restored
        passed &= ok
        mutant_reports.append(
            {
                "id": mid,
                "file": str(target.relative_to(ROOT)),
                "guard": guard,
                "compiles": compiles_ok,
                "alone_red": alone_red,
                "restored": restored,
                "red": len(names) - len(missing),
                "named": len(names),
                "expected_red_missing": missing,
                "restored_sha256": before_sha[:12] if restored else "MISMATCH",
                "verdict": "red" if ok else "NOT RED",
            }
        )

    report["mutants"] = mutant_reports
    print(json.dumps(report, indent=2))
    red_count = sum(1 for m in mutant_reports if m.get("verdict") == "red")
    print(f"MUTANTS {len(MUTANTS)}, RED {red_count}")
    print("MUTATION PROOF " + ("PASSED" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
