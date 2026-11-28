#!/usr/bin/env python3
"""Mutation proof for the default model as configuration and the runtime parity harness (default store N3).

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 + pgvector (the live modules create and drop their own
databases and roles there; the server must hold no relaybrain_* role). Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/embedding_models_mutation_proof.py [--only ID,ID] [--list]

As scripts/embedder_mutation_proof.py: first the unmutated modules (tests/test_embedding_models.py,
tests/test_embedder_parity.py, tests/test_embedder_parity_live.py, tests/test_model_switch_live.py) must be green with no
test skipped (control). Then each mutant removes ONE guard, the modules run once, the mutant must be red on every test
named for it (and, for a fingerprint mutant, the table test must name the pin field that failed), and the file is restored
byte-for-byte (sha256 checked) in a finally block before the next mutant. Exit 0 only when the control is green, every
mutant is red on its named tests, every anchor was found exactly once, every mutant compiled and every file is back.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULES = ("tests.test_embedding_models", "tests.test_embedder_parity", "tests.test_embedder_parity_live",
           "tests.test_model_switch_live")
EM, EP, EL = "test_embedding_models.", "test_embedder_parity.", "test_embedder_parity_live."
MODELS = "src/relaybrain/foundation/embedding_models.py"
PARITY = "src/relaybrain/foundation/embedder_parity.py"
HARNESS = "scripts/measure_embedder_parity.py"
FP = EM + "FingerprintOfAPin.test_the_fingerprint_changes_on_every_identity_field_of_a_pin"
PINS, SEL, REC = EM + "Pins.", EM + "Selection.test_each_condition_failing_alone_gives_bge_m3_and_names_why", \
    EM + "Selection.test_a_report_is_recomputed_not_trusted"


def mutants():
    """(id, file, [(old, new)], guard, [tests that must go red], needle the log must hold or None)."""
    return [
        ("M1", MODELS, [("if rules is None or name not in profile.runtimes:", "if rules is None:")],
         "pin: the runtime is one the profile may be served by", [PINS + "test_the_runtime_must_be_one_the_profile_may_be_served_by"], None),
        ("M2", MODELS, [("        if type(image) is not str or IMAGE.fullmatch(image) is None:\n            raise PinInvalid('runtime image: name@sha256:<digest> required')\n",
                         "        pass\n")], "pin: an image runtime names its image by digest", [PINS + "test_image_rules"], None),
        ("M3", MODELS, [("        _size(image_size, 'runtime image size')\n", "        pass\n")],
         "pin: the sentence-transformers fallback states its image size", [PINS + "test_image_rules"], None),
        ("M4", MODELS, [("    if type(weights['sha256']) is not str or SHA256.fullmatch(weights['sha256']) is None:", "    if False:")],
         "pin: weights by sha256", [PINS + "test_weights_rules"], None),
        ("M5", MODELS, [("    if weights['format'] != rules['format']:", "    if False:")],
         "pin: the weights are in the runtime's format", [PINS + "test_weights_rules"], None),
        ("M6", MODELS, [("    if dtype in profile.refused_dtypes:", "    if False:")],
         "pin: half precision refused for EmbeddingGemma 2", [PINS + "test_half_precision_is_refused_for_embeddinggemma_2_only"], None),
        ("M7", MODELS, [("    if type(licence['terms']) is not list or tuple(licence['terms']) != profile.licence_terms:", "    if False:")],
         "pin: exactly the profile's licence terms", [PINS + "test_the_licence_terms_are_exactly_the_profiles"], None),
        ("M8", MODELS, [("    if parts.scheme != 'https' or not parts.hostname", "    if not parts.hostname")],
         "pin: the weights source is https", [PINS + "test_weights_rules"], None),
        ("F1", MODELS, [("        parts = [self.runtime, self.runtime_version, self.weights_dtype]", "        parts = ['runtime', self.runtime_version, self.weights_dtype]")],
         "fingerprint: the runtime name", [FP], "field='runtime.name'"),
        ("F2", MODELS, [("        parts = [self.runtime, self.runtime_version, self.weights_dtype]", "        parts = [self.runtime, self.weights_dtype]")],
         "fingerprint: the runtime version", [FP], "field='runtime.version'"),
        ("F3", MODELS, [("        parts = [self.runtime, self.runtime_version, self.weights_dtype]", "        parts = [self.runtime, self.runtime_version]")],
         "fingerprint: the weights dtype", [FP], "field='weights.dtype'"),
        ("F4", MODELS, [("        if self.image is not None:\n            parts.append", "        if False:\n            parts.append")],
         "fingerprint: the runtime image digest", [FP], "field='runtime.image'"),
        ("F5", MODELS, [("        return 'sha256:' + self.weights_sha256", "        return 'sha256:pinned'")],
         "fingerprint: the weights digest", [FP], "field='weights.sha256'"),
        ("F6", MODELS, [("                        model_id=pin.model_id, model_revision", "                        model_id='model-under-test', model_revision")],
         "fingerprint: the model id", [FP], "field='model_id'"),
        ("F7", MODELS, [("secret_ref=secret_ref, metric=profile.metric, tokenizer=pin.tokenizer,", "secret_ref=secret_ref, metric=profile.metric, tokenizer='sentencepiece',")],
         "fingerprint: the tokenizer", [FP], "field='tokenizer'"),
        ("F8", MODELS, [("                        tokenizer_version=pin.tokenizer_version, normalization", "                        tokenizer_version='1', normalization")],
         "fingerprint: the tokenizer version", [FP], "field='tokenizer_version'"),
        ("F9", MODELS, [("    unknown = set(operational) - OPERATIONAL\n", "    unknown = set()\n")],
         "identity never comes in through the operational fields",
         [EM + "FingerprintOfAPin.test_identity_cannot_come_in_through_the_operational_fields"], None),
        ("F10", MODELS, [("config['tokenizer'], config['tokenizer_version'], config['input_template_version']) == (",
                          "config['tokenizer'], pin.tokenizer_version, config['input_template_version']) == (")],
         "a configuration of another pin does not match", [EM + "FingerprintOfAPin.test_a_configuration_of_another_pin_does_not_match"], None),
        ("S1", MODELS, [("    if mm4_slice2_held is not True:", "    if not mm4_slice2_held:")], "C3 (a): exactly True", [SEL], None),
        ("S2", MODELS, [("    gemma_pin = type(pin) is RuntimePin and pin.profile == EMBEDDINGGEMMA2_768\n", "    gemma_pin = type(pin) is RuntimePin\n")],
         "C3 (b): a pin of the EmbeddingGemma 2 profile", [SEL], None),
        ("S3", MODELS, [("    if gemma_pin and (identity is None or not pin_matches_config(pin, config)):", "    if False:")],
         "C3 (b): the configuration is the pin's", [SEL], None),
        ("S4", MODELS, [("        elif identity is None or parity_report['config_fingerprint'] != identity:", "        elif identity is None:")],
         "C3 (c): the report is of this configuration", [SEL], None),
        ("S5", MODELS, [("        elif parity_report['profile'] != EMBEDDINGGEMMA2_768:\n            reasons.append('parity-not-of-profile')\n", "")],
         "C3 (c): the report is of this profile", [SEL], None),
        ("S6", MODELS, [("        problems = verify_report(parity_report)\n", "        problems = []\n")],
         "C3 (c): the report is verified", [SEL, REC], None),
        ("W1", MODELS, [("    if value != pin.weights_sha256:", "    if False:")], "weights: the pinned digest",
         [EM + "Weights.test_anything_else_is_refused"], None),
        ("W2", MODELS, [("        if not stat.S_ISREG(info.st_mode):", "        if False:")], "weights: a regular file",
         [EM + "Weights.test_anything_else_is_refused"], None),
        ("W3", MODELS, [("os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))", "os.open(path, os.O_RDONLY)")],
         "weights: never through a symlink", [EM + "Weights.test_anything_else_is_refused"], None),
        ("Q1", PARITY, [("    if type(embedder) is not Embedder:", "    if False:")], "F11: only a registered adapter is measured",
         [EP + "NoCallWithoutARegisteredProvider.test_only_a_registered_adapter_is_measured"], None),
        ("Q2", PARITY, [("    if embedder.templates.version != model.templates.version or embedder.dimensions != model.dimensions:", "    if False:")],
         "the adapter is of the profile measured", [EP + "NoCallWithoutARegisteredProvider.test_an_adapter_of_another_profile_is_refused_before_any_call"], None),
        ("Q3", PARITY, [("    if header['input_template_version'] != embedder.templates.version:", "    if False:")],
         "the reference was rendered with the adapter's template",
         [EP + "EvalSetAndReference.test_a_reference_that_is_not_of_this_eval_set_template_or_dimension_is_refused"], None),
        ("Q4", PARITY, [("    if header['dtype'] not in REFERENCE_DTYPES:", "    if False:")], "the reference is fp32 or bf16, never fp16",
         [EP + "EvalSetAndReference.test_a_reference_that_is_not_of_this_eval_set_template_or_dimension_is_refused"], None),
        ("Q5", PARITY, [("    if set(vectors) != {i.id for i in eval_set.items}:", "    if False:")], "the reference covers exactly the eval set",
         [EP + "EvalSetAndReference.test_a_reference_that_is_not_of_this_eval_set_template_or_dimension_is_refused"], None),
        ("Q6", PARITY, [("    if header['eval_set_sha256'] != eval_set.sha256:\n        raise ReferenceInvalid('reference: of another eval set')\n    dims",
                         "    dims")], "the reference is of this eval set",
         [EP + "EvalSetAndReference.test_a_reference_that_is_not_of_this_eval_set_template_or_dimension_is_refused"], None),
        ("Q7", PARITY, [("        if hashlib.sha256(_canonical(report)).hexdigest() != report['report_digest']:\n            return ['digest']\n", "")],
         "verify: the digest", [REC], None),
        ("Q8", PARITY, [("thresholds[name] < floor for name, floor", "thresholds[name] < 0 for name, floor")], "verify: the floor", [REC], None),
        ("Q9", PARITY, [("        verdict = _verdict(thresholds, figures)\n", "        verdict = report['passed']\n")],
         "verify: the verdict is recomputed", [REC], None),
        ("Q10", PARITY, [("        if latency.get('hardware') != 'cpu' or not levels or", "        if not levels or")],
         "verify: a CPU latency figure", [REC], None),
        ("Q11", PARITY, [("any(entry.get('errors') != 0 or not _number", "any(not _number")],
         "verify: a latency figure without errors", [EP + "ParityAndLatency.test_errors_are_counted_and_leave_no_cpu_figure"], None),
        ("Q12", PARITY, [("            if type(value) is not float or not floor <= value <= 1.0:", "            if type(value) is not float or not 0.0 <= value <= 1.0:")],
         "thresholds: never below the floor", [EP + "ParityAndLatency.test_the_hardware_and_the_thresholds_are_stated"], None),
        ("Q13", PARITY, [("ID.fullmatch(ident) is None or ident in seen:", "ID.fullmatch(ident) is None:")],
         "eval set: unique ids", [EP + "EvalSetAndReference.test_the_eval_set_is_frozen_and_shaped"], None),
        ("Q14", PARITY, [("& _top(run[q.id], run_docs, k)) / k", "& _top(ref[q.id], ref_docs, k)) / k")],
         "parity: the runtime's own ranking", [EP + "ParityAndLatency.test_top_k_agreement_counts_per_query"], None),
        ("V1", PARITY, [("        if top_k < MIN_TOP_K:", "        if False:")], "verify: top-k at the floor (k >= 10)", [REC], None),
        ("V2", PARITY, [("        if documents <= top_k:", "        if False:")], "verify: more documents than k", [REC], None),
        ("V3", PARITY, [("        if queries < MIN_QUERIES:", "        if False:")], "verify: at least MIN_QUERIES queries", [REC], None),
        ("V4", PARITY, [("        if documents < MIN_DOCUMENTS:", "        if False:")], "verify: at least MIN_DOCUMENTS documents", [REC], None),
        ("V5", PARITY, [("        if figures['top_k'] != top_k or figures['items'] != queries + documents:", "        if False:")],
         "verify: the figures are of the eval set and the k stated", [REC], None),
        ("V6", PARITY, [("        elif not set(LEVELS) <= {entry.get('concurrency') for entry in levels}:\n            problems.append('latency-levels-missing')\n", "")],
         "verify: every latency level of LEVELS", [REC], None),
        ("R3", PARITY, [("            and figures['mean_cosine'] >= thresholds['mean_cosine']\n", "")],
         "verdict: the mean cosine", [EM + "Selection.test_a_report_that_fails_only_on_the_mean_cosine_does_not_pass"], None),
        ("T1", PARITY, [("not MIN_TOP_K <= self.top_k <= 100", "not 1 <= self.top_k <= 100")], "thresholds: k never below the floor",
         [EP + "ParityAndLatency.test_the_hardware_and_the_thresholds_are_stated"], None),
        ("L1", PARITY, [("    if not levels or any(type(level) is not int or not 1 <= level <= 64 for level in levels):\n        raise ParityError('latency level: 1..64')\n", "")],
         "latency: the levels are checked before the warm-up call", [EP + "ParityAndLatency.test_latency_is_measured_per_level_after_a_warm_up"], None),
        ("Z1", PARITY, [("        if not any(values):", "        if False:")], "reference: a zero vector is refused before any call",
         [EP + "EvalSetAndReference.test_a_reference_that_is_not_of_this_eval_set_template_or_dimension_is_refused"], None),
        ("P1", MODELS, [("    _identifier(parsed.provider_id, ", "    (parsed.provider_id, ")],
         "pin: the provider_id it yields is bounded at parse time", [PINS + "test_the_identity_fields_are_bounded_at_parse_time"], None),
        ("P2", MODELS, [("    if type(runtime['version']) is not str or VERSION.fullmatch(runtime['version']) is None:", "    if False:")],
         "pin: the runtime version is one provider_id segment", [PINS + "test_the_identity_fields_are_bounded_at_parse_time"], None),
        ("H2", HARNESS, [("    except (Refused, ParityError, Invalid) as refused:", "    except Refused as refused:")],
         "harness: every refusal before a call exits 2", [EL + "ParityHarnessLive.test_every_refusal_before_a_call_exits_2"], None),
        ("H1", HARNESS, [("    if not args.approve_egress:", "    if False:")], "harness: the operator's explicit egress act",
         [EL + "ParityHarnessLive.test_without_the_operators_approval_nothing_is_registered_or_called"], None),
    ]


RESULT = re.compile(r"^(?:FAIL|ERROR): (\w+) \(([\w.]+)\)", re.M)


def run_modules():
    env = dict(os.environ, PYTHONPATH=os.pathsep.join((str(ROOT / "src"), str(ROOT / "tests"))))
    proc = subprocess.run([sys.executable, "-m", "unittest", "-v", *MODULES], cwd=ROOT, env=env, capture_output=True, text=True,
                          timeout=1800, stdin=subprocess.DEVNULL)
    red = set()
    for name, where in RESULT.findall(proc.stderr):
        dotted = where if where.endswith("." + name) else where + "." + name
        red.add(dotted[len("tests."):] if dotted.startswith("tests.") else dotted)
    skipped = len(re.findall(r"\.\.\. skipped", proc.stderr))
    return proc.returncode, red, skipped, proc.stderr


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--only")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    allm = mutants()
    if args.list:
        for m in allm:
            print(m[0], m[1], m[3])
        return 0
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is not set: refusing (the live tests would skip and prove nothing)")
        return 2
    chosen = [m for m in allm if not args.only or m[0] in args.only.split(",")]
    report = {"control": None, "mutants": []}
    code, red, skipped, log = run_modules()
    report["control"] = {"exit": code, "red": sorted(red), "skipped": skipped}
    if code != 0 or red or skipped:
        print(log[-4000:])
        print(json.dumps(report, indent=1))
        print("CONTROL NOT GREEN (or a test skipped): refusing to run mutants")
        return 1
    passed = True
    for mid, fname, edits, guard, expected, needle in chosen:
        path = ROOT / fname
        original = path.read_bytes()
        before = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        entry = {"id": mid, "file": fname, "guard": guard, "edits": len(edits)}
        if any(text.count(old) != 1 for old, _ in edits):
            entry["error"] = "anchor not found exactly once"
            entry["verdict"] = "NOT RED"
            report["mutants"].append(entry)
            print(json.dumps(entry), flush=True)
            passed = False
            continue
        mutated = text
        for old, new in edits:
            mutated = mutated.replace(old, new)
        try:
            path.write_bytes(mutated.encode("utf-8"))
            compiled = subprocess.run([sys.executable, "-c", "import ast,sys; ast.parse(open(sys.argv[1], encoding='utf-8').read())",
                                       str(path)], capture_output=True).returncode == 0
            code, red, skipped, log = run_modules()
        finally:
            path.write_bytes(original)
        restored = hashlib.sha256(path.read_bytes()).hexdigest() == before
        missing = [t for t in expected if t not in red]
        ok = compiled and code != 0 and not missing and restored and (needle is None or needle in log)
        passed &= ok
        entry.update({"compiles": compiled, "exit": code, "red": len(red), "expected_red_missing": missing,
                      "needle": needle, "needle_found": None if needle is None else needle in log,
                      "also_red": sorted(red - set(expected)), "restored_sha256": before if restored else "MISMATCH",
                      "verdict": "red" if ok else "NOT RED"})
        report["mutants"].append(entry)
        print(json.dumps(entry), flush=True)
    print(json.dumps({"control": report["control"], "mutants": len(report["mutants"]),
                      "red": sum(1 for m in report["mutants"] if m.get("verdict") == "red")}, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
