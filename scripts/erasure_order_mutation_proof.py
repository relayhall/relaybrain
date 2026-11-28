#!/usr/bin/env python3
"""Mutation proof for the signed erasure order (NM D-4, design section 1.6; the order verifier in security.py and the
executor's order path and command line in foundation/postgres/erasure.py).

    python scripts/erasure_order_mutation_proof.py [MUTANT_ID ...]

Pure: no database (the executor's connections are the recording double of tests/test_erasure.py). The control runs
tests/test_erasure.py unmutated and must be green with nothing skipped. Each mutant then removes one guard (exact
text that must occur once), the suite runs once, every expected test must be FAIL or ERROR, and the file is restored
byte for byte (sha256 checked, in a finally block) before the next mutant. Exit 0 only when the control is green,
every mutant is red on each expected test and every file is back to its original bytes. A failing subTest is seen:
the parser reads the failure summary as well as the per-test lines.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECURITY = ROOT / "src" / "relaybrain" / "security.py"
ERASURE = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "erasure.py"
NATIVE = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "native.py"
SERVICE = ROOT / "src" / "relaybrain" / "service.py"
SUITE = "test_erasure.py"
V = "test_erasure.SignedOrderVerification."
X = "test_erasure.NoCrossTypeConfusion."
EN = "test_erasure.SignedOrderEnvelope."
EX = "test_erasure.SignedOrderExecution."
C = "test_erasure.SignedOrderCli."
K = "test_erasure.OrderKeyRotation."
D = "test_erasure.NativeErasureDescriptor."

# (id, guard removed, file, ((exact old text, new text), ...), tests that must go red)
MUTANTS = (
    ("O1", "verifier: the order typ is pinned", SECURITY,
     (('    if h.get("typ") != ERASURE_ORDER_TYP: raise OrderRefused("order type")\n', ""),),
     {V + "test_an_assertion_typ_is_refused_order_type",
      X + "test_the_order_verifier_refuses_a_read_and_a_write_assertion"}),
    ("O2", "verifier: the kid must be pinned (unknown key refused as such)", SECURITY,
     (('    if not isinstance(kid, str) or kid not in keys: raise OrderRefused("order key unknown")\n',
       '    if not isinstance(kid, str): raise OrderRefused("order key unknown")\n'),),
     {V + "test_an_unknown_key_id_is_refused", K + "test_an_order_of_a_replaced_key_runs_while_that_key_stays_pinned_and_is_refused_once_unpinned"}),
    ("O3", "verifier: the signature is verified", SECURITY,
     (('options={"require": sorted(ORDER_CLAIMS), "verify_exp": False',
       'options={"verify_signature": False, "require": sorted(ORDER_CLAIMS), "verify_exp": False'),),
     {V + "test_a_tampered_order_is_refused_signature"}),
    ("O4", "verifier: the issuer is checked", SECURITY,
     (('"verify_iat": False})', '"verify_iat": False, "verify_iss": False})'),),
     {V + "test_another_issuer_is_refused"}),
    ("O5", "verifier: the audience is checked", SECURITY,
     (('"verify_iat": False})', '"verify_iat": False, "verify_aud": False})'),),
     {V + "test_another_sources_audience_is_refused"}),
    ("O6", "verifier: exactly the claims of the table (an extra claim refused)", SECURITY,
     (('    if not isinstance(a, dict) or set(a) != ORDER_CLAIMS: raise OrderRefused("order claims")\n',
       '    if not isinstance(a, dict): raise OrderRefused("order claims")\n'),),
     {V + "test_an_extra_claim_is_refused"}),
    ("O7", "verifier: src must equal aud", SECURITY,
     (('    if a["src"] != a["aud"]: raise OrderRefused("order source mismatch")\n', ""),),
     {V + "test_src_other_than_aud_is_refused"}),
    ("O8", "verifier: nbf is iat minus the leeway", SECURITY,
     (('    if a["nbf"] != a["iat"] - ORDER_LEEWAY_SECONDS: raise OrderRefused("order claims")\n', ""),),
     {V + "test_nbf_must_be_iat_minus_the_leeway"}),
    ("O9", "verifier: the lifetime is at most the ruled 7 days", SECURITY,
     (("    if not 0 < a[\"exp\"] - a[\"iat\"] <= ORDER_LIFETIME_SECONDS: raise",
       "    if not 0 < a[\"exp\"] - a[\"iat\"] <= 10 * ORDER_LIFETIME_SECONDS: raise"),),
     {V + "test_a_lifetime_longer_than_the_ruled_one_is_refused"}),
    ("O10", "verifier: an order before nbf is refused", SECURITY,
     (('    if a["nbf"] > now + ORDER_LEEWAY_SECONDS: raise OrderRefused("order not yet valid")\n', ""),),
     {V + "test_an_order_before_nbf_is_refused"}),
    ("O11", "verifier: an order past exp is expired", SECURITY,
     (('    if a["exp"] <= now - ORDER_LEEWAY_SECONDS: raise OrderExpired(kid, dict(a))\n', ""),),
     {V + "test_an_expired_order_verifies_flagged_and_the_verifier_raises_expired",
      EX + "test_an_expired_order_without_a_journal_row_is_refused_after_only_the_state_read",
      C + "test_an_expired_order_is_refused_after_only_the_journal_read",
      K + "test_the_pin_window_covers_every_order_a_key_signed"}),
    ("O12", "verifier: expiry has exactly the 10 s leeway", SECURITY,
     (('    if a["exp"] <= now - ORDER_LEEWAY_SECONDS: raise', '    if a["exp"] <= now: raise'),),
     {V + "test_expiry_has_a_ten_second_leeway", K + "test_the_pin_window_covers_every_order_a_key_signed"}),
    ("A1", "verifier: the header alg must be EdDSA (refused before any signature check)", SECURITY,
     (('    if h.get("alg") != "EdDSA": raise OrderRefused("order signature")\n', ""),),
     {V + "test_the_alg_is_refused_on_the_header_alone_before_any_signature_check"}),
    ("A2", "verifier: the signature check allows only EdDSA (algorithms list)", SECURITY,
     (('jwt.decode(token, keys[kid], algorithms=["EdDSA"], issuer=issuer',
       'jwt.decode(token, keys[kid], algorithms=["EdDSA", "HS256", "none"], issuer=issuer'),),
     {V + "test_the_signature_check_itself_only_allows_eddsa"}),
    ("E1", "order file: exactly one signed_order key (plain or extra fields refused)", ERASURE,
     (("    if not isinstance(data, dict) or set(data) != ORDER_KEYS or not isinstance(data['signed_order'], str):",
       "    if not isinstance(data, dict) or 'signed_order' not in data or not isinstance(data['signed_order'], str):"),),
     {V + "test_a_plain_or_wrapped_order_is_refused_unsigned"}),
    ("E2", "command line: an inline JSON order is refused unsigned", ERASURE,
     (("    if isinstance(args.order, str) and args.order.lstrip().startswith(('{', '[')):\n        raise ErasureRefused(\"order unsigned\")\n", ""),),
     {C + "test_an_inline_order_is_refused_unsigned_before_any_connection"}),
    ("E3", "parse_order: the ref must match rsh", ERASURE,
     (("        if hashlib.sha256(ref.encode('utf-8')).hexdigest() != claims['rsh']:", "        if False:"),),
     {V + "test_the_ref_must_match_rsh"}),
    ("E4", "receipt_envelope: takes only a verified order", ERASURE,
     (("    if not isinstance(order, VerifiedOrder):\n        raise ErasureRefused('order unsigned')\n    if not isinstance(receipt, dict):",
       "    if not isinstance(receipt, dict):"),),
     {EN + "test_the_envelope_takes_only_a_verified_order"}),
    ("E5", "receipt_envelope: echoes the order kid", ERASURE,
     (("        'order_kid': order.kid,\n", ""),),
     {EN + "test_the_envelope_echoes_kid_and_jti_and_lists_the_residual",
      C + "test_a_signed_order_runs_and_the_receipt_file_is_the_envelope"}),
    ("E6", "receipt_envelope: echoes the order jti", ERASURE,
     (("        'order_jti': order.jti,\n", ""),),
     {EN + "test_the_envelope_echoes_kid_and_jti_and_lists_the_residual",
      C + "test_a_signed_order_runs_and_the_receipt_file_is_the_envelope"}),
    ("E7", "receipt_envelope: lists the proposal-title residual", ERASURE,
     (("        'additional_residuals': residuals,\n", ""),),
     {EN + "test_the_envelope_echoes_kid_and_jti_and_lists_the_residual",
      C + "test_a_signed_order_runs_and_the_receipt_file_is_the_envelope"}),
    ("E8", "execute_order: takes only a verified order", ERASURE,
     (("        if not isinstance(order, VerifiedOrder):\n            raise ErasureRefused('order unsigned')\n        deployment = _uuid(deployment, 'deployment')\n",
       "        deployment = _uuid(deployment, 'deployment')\n"),),
     {EX + "test_execute_order_takes_only_a_verified_order"}),
    ("E9", "execute_order: an expired order the journal does not hold is refused", ERASURE,
     (("        if order.expired:\n            raise ErasureRefused('order expired')\n", ""),),
     {EX + "test_an_expired_order_without_a_journal_row_is_refused_after_only_the_state_read",
      C + "test_an_expired_order_is_refused_after_only_the_journal_read"}),
    ("E10", "execute_order: a journalled rid resumes after exp (the expiry rule reads the journal first)", ERASURE,
     (("        deployment = _uuid(deployment, 'deployment')\n        existing = self._existing_state(deployment, order.request_id)\n",
       "        deployment = _uuid(deployment, 'deployment')\n        if order.expired:\n            raise ErasureRefused('order expired')\n        existing = self._existing_state(deployment, order.request_id)\n"),),
     {EX + "test_an_expired_order_whose_rid_is_journalled_resumes",
      C + "test_an_expired_order_whose_rid_is_journalled_resumes"}),
    ("E11", "command line: the order is verified before any database connection", ERASURE,
     (("        order = _resolve_cli_order(args, config, _order_trust(config, deployment))\n",
       "        trust = _order_trust(config, deployment)\n"),
      ("        eraser = Eraser(erasure_conn, owner_conn, cas_dir, retention, **kwargs)\n",
       "        order = _resolve_cli_order(args, config, trust)\n        eraser = Eraser(erasure_conn, owner_conn, cas_dir, retention, **kwargs)\n")),
     {C + "test_every_verification_refusal_comes_before_any_connection",
      C + "test_the_signed_rid_must_be_the_requested_id"}),
    ("E12", "command line: the signed rid is the requested id", ERASURE,
     (("    if verified.request_id != order_id:", "    if False:"),),
     {C + "test_the_signed_rid_must_be_the_requested_id"}),
    ("E13", "config: issuer, audience, public_key_files and guardian_config are required", ERASURE,
     (('    if missing:\n        raise ErasureRefused("config missing " + missing[0])\n', ""),),
     {C + "test_the_trust_settings_are_required"}),
    ("E14", "config: deployment, issuer and audience match the deployment's Guardian config", ERASURE,
     (("        if mine != theirs:", "        if False:"),),
     {C + "test_the_trust_settings_must_match_the_deployments_guardian_config"}),
    ("E15", "config: the pinned keys match the deployment's Guardian config", ERASURE,
     (("    if set(keys) != set(pinned) or any(_public_bytes(keys[kid]) != _public_bytes(pinned[kid]) for kid in keys):",
       "    if False:"),),
     {C + "test_the_trust_settings_must_match_the_deployments_guardian_config"}),
    ("E16", "config: a config file is required", ERASURE,
     (('    if path is None:\n        raise ErasureRefused("config file required', '    if path is None:\n        return {}\n        raise ErasureRefused("config file required'),),
     {C + "test_the_trust_settings_are_required"}),
    ("D1", "descriptor: erasure is declared only by the capability-mode store", NATIVE,
     (("        if self.repository is not None:\n            block[\"erasure\"]", "        if True:\n            block[\"erasure\"]"),),
     {D + "test_a_source_without_the_capability_store_does_not_declare_erasure"}),
    ("D2", "descriptor: the native store declares the block", NATIVE,
     (('        if self.repository is not None:\n            block["erasure"]=json.loads(json.dumps(DOCUMENT_ERASURE_DECLARATION if self.document_erasure else ERASURE_DECLARATION))\n',
       '        pass\n'),),
     {D + "test_the_native_store_declares_exactly_the_block_the_core_parser_accepts"}),
    ("D3", "descriptor: the default kinds are note only (no attachment)", NATIVE,
     (('ERASURE_DECLARATION = {"protocol_version": 1, "kinds": ["note"]}', 'ERASURE_DECLARATION = {"protocol_version": 1, "kinds": ["note", "attachment"]}'),),
     {D + "test_the_native_store_declares_exactly_the_block_the_core_parser_accepts", D + "test_the_declaration_constant_is_the_core_block",
      D + "test_by_default_the_native_store_declares_note_only_which_the_shipped_core_accepts"}),
    ("D7", "descriptor: the opt-in kinds include document (DD-7)", NATIVE,
     (('DOCUMENT_ERASURE_DECLARATION = {"protocol_version": 1, "kinds": ["note", "document"]}', 'DOCUMENT_ERASURE_DECLARATION = {"protocol_version": 1, "kinds": ["note"]}'),),
     {D + "test_the_document_kind_is_declared_only_on_opt_in", D + "test_the_declaration_constant_is_the_core_block"}),
    ("D8", "descriptor: document is declared only on opt-in (DD-7 review B1)", NATIVE,
     (('json.dumps(DOCUMENT_ERASURE_DECLARATION if self.document_erasure else ERASURE_DECLARATION)', 'json.dumps(DOCUMENT_ERASURE_DECLARATION)'),),
     {D + "test_by_default_the_native_store_declares_note_only_which_the_shipped_core_accepts",
      D + "test_the_native_store_declares_exactly_the_block_the_core_parser_accepts"}),
    ("D9", "descriptor: the default kinds are exactly note (no document by default)", NATIVE,
     (('ERASURE_DECLARATION = {"protocol_version": 1, "kinds": ["note"]}', 'ERASURE_DECLARATION = {"protocol_version": 1, "kinds": ["note", "document"]}'),),
     {D + "test_by_default_the_native_store_declares_note_only_which_the_shipped_core_accepts",
      D + "test_the_native_store_declares_exactly_the_block_the_core_parser_accepts", D + "test_the_declaration_constant_is_the_core_block"}),
    ("D10", "descriptor: the switch must be a boolean", NATIVE,
     (('        enc.require(type(document_erasure) is bool,"document erasure switch")\n', ''),),
     {D + "test_the_document_erasure_switch_must_be_a_boolean"}),
    ("D4", "descriptor: the declared protocol_version is 1", NATIVE,
     (('\nERASURE_DECLARATION = {"protocol_version": 1,', '\nERASURE_DECLARATION = {"protocol_version": 2,'),),
     {D + "test_the_native_store_declares_exactly_the_block_the_core_parser_accepts", D + "test_the_declaration_constant_is_the_core_block"}),
    ("D5", "descriptor: the declaration is a fresh copy each call", NATIVE,
     (('block["erasure"]=json.loads(json.dumps(DOCUMENT_ERASURE_DECLARATION if self.document_erasure else ERASURE_DECLARATION))',
       'block["erasure"]=DOCUMENT_ERASURE_DECLARATION if self.document_erasure else ERASURE_DECLARATION'),),
     {D + "test_the_declared_block_is_a_fresh_copy_each_time"}),
    ("D6", "descriptor: the KF-only service never declares erasure", SERVICE,
     (('"categories":sorted(self.categories)}\n        # Vault notes door',
       '"categories":sorted(self.categories),"erasure":{"protocol_version":1,"kinds":["note"]}}\n        # Vault notes door'),),
     {D + "test_the_knowledge_fabric_only_service_does_not_declare_erasure"}),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def run_suite():
    # No bytecode is written: two mutants of the same length written within one second would otherwise share a
    # stale cached .pyc (its check is mtime and size), and the second would run the first one's code.
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", SUITE, "-v"],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=900, stdin=subprocess.DEVNULL)
    outcomes = {}
    for name, where, status in RESULT_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    for status, name, where in SUMMARY_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status
    return proc.returncode, outcomes, proc.stderr + proc.stdout


def main():
    only = set(sys.argv[1:])
    report = {"control": {}, "mutants": []}
    code, outcomes, log = run_suite()
    expected_all = set().union(*(m[4] for m in MUTANTS))
    report["control"] = {"exit": code, "tests": len(outcomes), "outcomes": sorted(set(outcomes.values())),
                         "named_tests_missing": sorted(expected_all - set(outcomes))}
    if code != 0 or set(outcomes.values()) != {"ok"} or expected_all - set(outcomes):
        print(log)
        print(json.dumps(report, indent=1))
        print("CONTROL NOT GREEN: refusing to run mutants")
        return 1
    passed = True
    for mid, guard, path, edits, expected in MUTANTS:
        if only and mid not in only:
            continue
        original = path.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        if any(text.count(old) != 1 for old, _ in edits):
            report["mutants"].append({"id": mid, "error": "anchor not found exactly once"})
            passed = False
            continue
        mutated = text
        for old, new in edits:
            mutated = mutated.replace(old, new)
        try:
            path.write_bytes(mutated.encode("utf-8"))
            code, outcomes, log = run_suite()
        finally:
            path.write_bytes(original)
        restored = hashlib.sha256(path.read_bytes()).hexdigest() == digest
        red = sorted(k for k, v in outcomes.items() if v in ("FAIL", "ERROR"))
        missing = sorted(t for t in expected if outcomes.get(t) not in ("FAIL", "ERROR"))
        ok = code != 0 and not missing and restored
        passed &= ok
        report["mutants"].append({"id": mid, "guard": guard, "file": path.name, "exit": code,
                                  "red": [r.split(".", 1)[-1] for r in red], "expected_red_missing": missing,
                                  "restored": restored, "verdict": "red" if ok else "NOT RED"})
    print(json.dumps(report, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed and not only else "PASSED (subset)" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
