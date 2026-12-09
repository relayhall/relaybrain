"""Mutation proof for the digester under the split store and its OCR rules: every new branch and every kept refusal,
changed alone, turns the tests named for it red.

Each mutant replaces one exact anchor (it must occur once) in a COPY of the tree's src/ and runs the named tests
against that copy. The tracked files are never edited. A control run first: every named test passes unmutated, with
no skip. The live test (test_t12f, RB_TEST_PG_DSN) is not named here: it is the seam check, run by CI's live shard.

Usage: PYTHONPATH=src python scripts/split_digester_mutation_proof.py [--only ID[,ID...]]
Exit 0 only when the control is green and every mutant is red on every test named for it.
"""
import argparse
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GOV, PARSERS, DIGESTER = "src/relaybrain/governor.py", "src/relaybrain/parsers.py", "src/relaybrain/digester.py"
SPLIT = "test_governor_split.GovernorSplitUnitTests."
OCR = "test_digest_parsers.OcrLanguageSettingTests."
PACK = "test_digest_parsers.OcrPackAndFailureTests."

MUTANTS = [
    # the refusal this lane removed, restored: the split no longer starts with a digester
    ("D1", GOV, '        self._same_database_probe(control, doc_store)\n',
     '        if "digester" in settings:\n            raise ValueError("invalid governor digester under split")\n'
     '        self._same_database_probe(control, doc_store)\n',
     [SPLIT + "test_t12a_split_starts_with_a_digester_and_declares_its_layout",
      SPLIT + "test_t12c_a_binary_document_commits_to_a_personal_target_and_queues_its_digest"]),
    # the kept refusal of the documents.* overrides, dropped
    ("D2", GOV, '        if SPLIT_FORBIDDEN_DOC_KEYS & set(doc_cfg):\n', '        if False:\n',
     [SPLIT + "test_t7_fail_closed_configs_and_pairwise_collisions"]),
    # binary documents personal-only: the propose guard, then the commit guard, then the predicate itself
    ("D3", GOV, '            self._doc_binary_admitted(target, media_type)\n', '',
     [SPLIT + "test_t12d_a_binary_document_to_a_non_personal_target_is_refused_under_the_split"]),
    ("D4", GOV, '                self._doc_binary_admitted(target, p.get("media_type"))\n', '                pass\n',
     [SPLIT + "test_t12d_a_binary_document_to_a_non_personal_target_is_refused_under_the_split"]),
    ("D5", GOV, '        if self.doc_store is not None and media_type not in DOC_TEXT_MEDIA_TYPES and target.kind != "personal":\n',
     '        if self.doc_store is not None and media_type not in DOC_TEXT_MEDIA_TYPES and target.kind == "base":\n',
     [SPLIT + "test_t12d_a_binary_document_to_a_non_personal_target_is_refused_under_the_split"]),
    # the binary rule is keyed on the document store since S2 (stand-alone design v0.2 G1), so D6 is t12a's alone
    ("D6", GOV, '        self.split = True\n', '', [SPLIT + "test_t12a_split_starts_with_a_digester_and_declares_its_layout"]),
    # the declared layout: hard-coded again, and its validation dropped
    ("D7", GOV, '                    "digestion": descriptor_digestion(cfg, layout=getattr(self, "doc_layout", "docling")),',
     '                    "digestion": descriptor_digestion(cfg, layout="docling"),',
     [SPLIT + "test_t12a_split_starts_with_a_digester_and_declares_its_layout"]),
    ("D8", GOV, '            if dig_cfg.get("layout", "docling") not in DOC_LAYOUTS:\n', '            if False:\n',
     [SPLIT + "test_t12b_bad_digester_blocks_are_refused_under_the_split"]),
    # OCR languages: the command line, the validation, the worker environment and the supervisor's start-up check
    ("D9", PARSERS, '[tesseract_bin, "stdin", "stdout", "-l", langs,', '[tesseract_bin, "stdin", "stdout", "-l", "eng",',
     [OCR + "test_the_setting_reaches_the_tesseract_command_line"]),
    ("D10", PARSERS, '    return raw if _OCR_LANGS_RE.fullmatch(raw) else None\n', '    return raw\n',
     [OCR + "test_the_language_list_is_validated", OCR + "test_the_setting_reaches_the_tesseract_command_line"]),
    ("D11", DIGESTER, '("DOCLING_ARTIFACTS_PATH", "TESSDATA_PREFIX", parsers.OCR_LANGS_ENV)',
     '("DOCLING_ARTIFACTS_PATH", "TESSDATA_PREFIX")',
     [OCR + "test_the_supervisor_passes_the_setting_and_refuses_a_malformed_one"]),
    ("D12", DIGESTER, '    if langs is None:\n        return f"{parsers.OCR_LANGS_ENV} is not a language list"\n', '',
     [OCR + "test_the_supervisor_passes_the_setting_and_refuses_a_malformed_one"]),
    # the personal-only rule: a group target admitted, one binary media type left out
    ("D13", GOV, '        if self.doc_store is not None and media_type not in DOC_TEXT_MEDIA_TYPES and target.kind != "personal":\n',
     '        if self.doc_store is not None and media_type not in DOC_TEXT_MEDIA_TYPES and target.kind not in ("personal", "group"):\n',
     [SPLIT + "test_t12g_the_personal_only_rule_covers_every_binary_type_and_every_non_personal_kind",
      SPLIT + "test_t12h_binary_documents_to_group_and_shared_targets_are_refused_at_the_door"]),
    ("D14", GOV, '        if self.doc_store is not None and media_type not in DOC_TEXT_MEDIA_TYPES and target.kind != "personal":\n',
     '        if self.doc_store is not None and media_type not in DOC_TEXT_MEDIA_TYPES | {"image/webp"} and target.kind != "personal":\n',
     [SPLIT + "test_t12g_the_personal_only_rule_covers_every_binary_type_and_every_non_personal_kind",
      SPLIT + "test_t12h_binary_documents_to_group_and_shared_targets_are_refused_at_the_door"]),
    # an OCR failure swallowed as empty text again, or not mapped to a parser failure; the start-up checks off
    ("D15", PARSERS, '        raise OcrFailed(f"tesseract exit {proc.returncode}")\n', '        return ""\n',
     [PACK + "test_an_ocr_error_on_an_image_is_a_parser_failure"]),
    ("D16", PARSERS, '    except OcrFailed:\n        return Absent("parse-error", detail="ocr_failed")\n', '',
     [PACK + "test_an_ocr_error_on_an_image_is_a_parser_failure"]),
    ("D17", DIGESTER, '    if missing:\n', '    if False:\n',
     [PACK + "test_a_missing_language_pack_refuses_start_up_and_names_it"]),
    ("D18", DIGESTER,
     '        return f"{parsers.OCR_LANGS_ENV} is set but tesseract is not installed" if os.environ.get(parsers.OCR_LANGS_ENV) else None\n',
     '        return None\n',
     [PACK + "test_installed_packs_or_no_explicit_setting_let_the_supervisor_start"]),
    # the Polish pack required whatever the setting names: pol dropped from the required packs, then the required
    # packs no longer added to the configured languages
    ("D19", PARSERS, 'OCR_REQUIRED_PACKS: tuple[str, ...] = ("eng", "pol")\n', 'OCR_REQUIRED_PACKS: tuple[str, ...] = ("eng",)\n',
     [PACK + "test_the_polish_pack_is_required_whatever_the_setting_names"]),
    ("D20", DIGESTER, '        needed = "+".join(dict.fromkeys([*langs.split("+"), *parsers.OCR_REQUIRED_PACKS]))\n',
     '        needed = langs\n',
     [PACK + "test_the_polish_pack_is_required_whatever_the_setting_names"]),
]


def run(tree, tests):
    env = {**os.environ, "PYTHONPATH": f"{tree / 'src'}{os.pathsep}{ROOT / 'tests'}", "TMPDIR": os.environ.get("TMPDIR", "/tmp")}
    proc = subprocess.run([sys.executable, "-m", "unittest", "-v", *tests], cwd=ROOT / "tests", env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=1800)
    lines = proc.stderr.splitlines()
    verdict = {}
    for test in tests:
        name = test.rsplit(".", 1)[1]
        hits = [ln for ln in lines if ln.startswith(name + " ")]
        # No result line (an import or setUpClass failure) is never counted as red: such a mutant proves nothing.
        verdict[test] = hits[-1].rsplit(" ... ", 1)[-1].strip() if hits else "missing"
        # a failing subTest prints its verdict apart from the result line: its FAIL/ERROR header names the test
        for kind in ("FAIL", "ERROR"):
            if any(ln.startswith(f"{kind}: {name} ") for ln in lines):
                verdict[test] = kind
    return proc.returncode, verdict, proc.stderr[-2000:]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    a = ap.parse_args()
    chosen = [m for m in MUTANTS if not a.only or m[0] in a.only.split(",")]
    named = sorted({t for m in chosen for t in m[4]})
    code, verdict, tail = run(ROOT, named)
    bad = {t: v for t, v in verdict.items() if v != "ok"}
    print(f"control: {len(named)} tests, {'green' if code == 0 and not bad else 'NOT GREEN'}")
    if code or bad:
        print(bad, tail)
        return 2
    red = 0
    for ident, path, anchor, replacement, tests in chosen:
        with tempfile.TemporaryDirectory(prefix="rb-split-dig-mut-") as tmp:
            tree = Path(tmp)
            shutil.copytree(ROOT / "src", tree / "src")
            target = tree / path
            text = target.read_text("utf-8")
            if text.count(anchor) != 1:
                print(f"{ident}: ANCHOR ERROR ({text.count(anchor)} matches)")
                return 3
            target.write_text(text.replace(anchor, replacement), "utf-8")
            try:
                py_compile.compile(str(target), doraise=True)
            except py_compile.PyCompileError:
                print(f"{ident}: MUTANT DOES NOT COMPILE")
                return 3
            code, verdict, _tail = run(tree, tests)
        reds = [t for t, v in verdict.items() if v in ("FAIL", "ERROR")]
        ok = len(reds) == len(tests)
        red += ok
        print(f"{ident}: {'RED' if ok else 'SURVIVED'} {verdict}")
    print(f"mutants: {len(chosen)}, red: {red}")
    return 0 if red == len(chosen) else 1


if __name__ == "__main__":
    sys.exit(main())
