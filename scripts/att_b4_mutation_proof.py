#!/usr/bin/env python3
"""ATT-B4 targeted mutation proof: verifies refuse-list, OOXML active/values-only, CSV cap+secret,
and stored-only archive safeguards each kill their dedicated mutant."""
from __future__ import annotations

import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PARSERS = "src/relaybrain/parsers.py"
TEST = "tests.test_att_b4_digester_classes"

MUTANTS = [
    (
        "B4-M1_elf_exec_refusal_dropped",
        PARSERS,
        '    if data.startswith(b"\\x7fELF"):\n        return ("media_type_unsupported", "refused_executable:elf")\n',
        '    if False and data.startswith(b"\\x7fELF"):\n        return ("media_type_unsupported", "refused_executable:elf")\n',
        f"{TEST}.RefuseListAndStoredOnlyTests.test_refuse_list_by_magic_bytes_catches_disguised_files",
    ),
    (
        "B4-M2_pe_mz_refusal_dropped",
        PARSERS,
        '    if _is_pe_mz(data) or (data.startswith(b"MZ") and fname.endswith((".exe", ".dll", ".sys", ".scr", ".com"))):\n        return ("media_type_unsupported", "refused_executable:pe_mz")\n',
        '    if False:\n        return ("media_type_unsupported", "refused_executable:pe_mz")\n',
        f"{TEST}.RefuseListAndStoredOnlyTests.test_refuse_list_by_magic_bytes_catches_disguised_files",
    ),
    (
        "B4-M3_msi_clsid_refusal_dropped",
        PARSERS,
        '    if data.startswith(_CFBF_MAGIC) and (_MSI_CLSID_LE in data or fname.endswith(".msi")):\n        return ("media_type_unsupported", "refused_installer:msi")\n',
        '    if False:\n        return ("media_type_unsupported", "refused_installer:msi")\n',
        f"{TEST}.RefuseListAndStoredOnlyTests.test_refuse_list_by_magic_bytes_catches_disguised_files",
    ),
    (
        "B4-M4_iso_disk_image_refusal_dropped",
        PARSERS,
        '    if _is_iso_or_udf(data):\n        return ("media_type_unsupported", "refused_disk_image:iso")\n',
        '    if False:\n        return ("media_type_unsupported", "refused_disk_image:iso")\n',
        f"{TEST}.RefuseListAndStoredOnlyTests.test_refuse_list_by_magic_bytes_catches_disguised_files",
    ),
    (
        "B4-M5_zip_bomb_entry_cap_dropped",
        PARSERS,
        '    if len(infos) > DOCX_MAX_ZIP_ENTRIES:\n        zf.close()\n        return (None, "structure_limit")\n',
        '    if False and len(infos) > DOCX_MAX_ZIP_ENTRIES:\n        zf.close()\n        return (None, "structure_limit")\n',
        f"{TEST}.RefuseListAndStoredOnlyTests.test_zip_bomb_on_archive_or_ooxml_refused_without_unpacking",
    ),
    (
        "B4-M6_csv_prescan_after_row_cap",
        PARSERS,
        '        text, _encoding = decode_text_bytes(data)\n        findings = prescan_text_secrets(text, original_filename=original_filename)\n        preview_source = (\n            cap_csv_rows(text, delimiter="\\t" if media_type == "text/tab-separated-values" else ",")[0]\n            if media_type in CSV_MEDIA_TYPES\n            else text\n        )\n',
        '        text, _encoding = decode_text_bytes(data)\n        preview_source = (\n            cap_csv_rows(text, delimiter="\\t" if media_type == "text/tab-separated-values" else ",")[0]\n            if media_type in CSV_MEDIA_TYPES\n            else text\n        )\n        findings = prescan_text_secrets(preview_source, original_filename=original_filename)\n',
        f"{TEST}.TextLikeAndCsvTests.test_csv_row_cap_truncates_output_while_prescan_checks_all_rows",
    ),
    (
        "B4-M7_xlsx_data_only_false",
        PARSERS,
        '    wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)\n',
        '    wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=False)\n',
        f"{TEST}.XlsxPptxTiffTests.test_xlsx_values_only_formulas_never_evaluated_and_wrong_ooxml_rejected",
    ),
    (
        "B4-M8_archive_notice_omitted",
        PARSERS,
        '        archive_msg = "archive: contents not inspected"\n',
        '        archive_msg = "stored only"\n',
        f"{TEST}.RefuseListAndStoredOnlyTests.test_archives_stored_only_never_unpacked_and_legacy_office_admitted",
    ),
]


def _run_test(tree: Path, test_id: str) -> bool:
    env = {
        **os.environ,
        "PYTHONPATH": f"{tree / 'src'}{os.pathsep}{ROOT / 'tests'}",
        "RB_TEST_DIGEST_REQUIRE_LIBS": "1",
    }
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", test_id],
        cwd=ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc.returncode == 0


def main() -> int:
    for name, rel, anchor, _rep, _test in MUTANTS:
        content = (ROOT / rel).read_text("utf-8")
        cnt = content.count(anchor)
        if cnt != 1:
            print(f"ANCHOR ERROR {name}: count={cnt} in {rel}")
            return 2
    print(f"att_b4_mutation_proof: {len(MUTANTS)} anchors unique")
    if "--describe" in sys.argv:
        return 0

    for name, _rel, _anchor, _rep, test_id in MUTANTS:
        if not _run_test(ROOT, test_id):
            print(f"CONTROL FAILED for {name}: {test_id}")
            return 1

    killed = 0
    for name, rel, anchor, rep, test_id in MUTANTS:
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "repo"
            shutil.copytree(ROOT / "src", tree / "src")
            target = tree / rel
            target.write_text(target.read_text("utf-8").replace(anchor, rep, 1), "utf-8")
            py_compile.compile(str(target), doraise=True)
            if _run_test(tree, test_id):
                print(f"SURVIVED: {name}")
                return 1
            killed += 1
            print(f"KILLED: {name}")
    print(f"{killed}/{len(MUTANTS)} mutants killed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
