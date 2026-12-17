"""The digester's secret pre-scan is the governor's, byte for byte (document door design 5: the scanner module is
copied into the digester image, which cannot import governor.py)."""
import ast
import unittest
from pathlib import Path

from relaybrain import digest_prescan

SRC = Path(__file__).resolve().parent.parent / "src" / "relaybrain"
BEGIN = "# ---- BEGIN governor copy ----\n"
END = "# ---- END governor copy ----\n"


def governor_block() -> str:
    text = (SRC / "governor.py").read_text(encoding="utf-8")
    start = text.index("# ---- the secret pre-scan")
    end = text.index("    return None\n", text.index("def secret_rule(text):")) + len("    return None\n")
    return text[start:end]


def copied_block() -> str:
    text = (SRC / "digest_prescan.py").read_text(encoding="utf-8")
    return text[text.index(BEGIN) + len(BEGIN):text.index(END)]


class PrescanCopy(unittest.TestCase):
    def test_the_copy_is_the_governors_block_byte_for_byte(self):
        self.assertEqual(copied_block(), governor_block())

    def test_the_copy_imports_only_the_standard_library(self):
        tree = ast.parse((SRC / "digest_prescan.py").read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                names.add("." if node.level else node.module.split(".")[0])
        self.assertEqual(names, {"collections", "functools", "math", "re"})

    def test_the_parsers_use_the_copy_not_the_governor(self):
        tree = ast.parse((SRC / "parsers.py").read_text(encoding="utf-8"))
        modules = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        self.assertIn("relaybrain.digest_prescan", modules)
        self.assertNotIn("relaybrain.governor", modules)

    def test_the_same_rule_trips_on_both(self):
        from relaybrain import governor
        samples = ("-----BEGIN RSA PRIVATE KEY-----", "Bearer abcdefghijklmnopqrstuvwxyz123456",
                   "rh_live_abcdef.ABCDEFGHIJKLMNOPQRSTUVWXYZ", "AKIAIOSFODNN7EXAMPLE",
                   "ghp_" + "a" * 36, "nothing secret here", "x" * 40,
                   "token = " + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ3lN6qS9u")
        for text in samples:
            self.assertEqual(digest_prescan.secret_rule(text), governor.secret_rule(text), text)
        self.assertEqual(digest_prescan.secret_rule("AKIAIOSFODNN7EXAMPLE"), "aws_access_key")
        self.assertEqual(digest_prescan.secret_rule("ghp_" + "a" * 36), "github_token")

    def test_calibrate_b4_json_emits_counts_only_and_no_planted_tokens(self):
        import contextlib, importlib.util, io, json
        from unittest import mock

        script_path = Path(__file__).resolve().parent.parent / "scripts" / "calibrate_extracted_prescan.py"
        spec = importlib.util.spec_from_file_location("calibrate_extracted_prescan", script_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        stdout = io.StringIO()
        # Allow running even in CI venvs where optional openpyxl is absent by falling back to CSV bytes for xlsx.
        orig_xlsx = mod._xlsx_bytes
        def safe_xlsx(lines):
            try:
                return orig_xlsx(lines)
            except ImportError:
                return mod._csv_bytes(lines)

        with mock.patch.object(mod, "_xlsx_bytes", side_effect=safe_xlsx):
            with mock.patch.object(mod, "extract", side_effect=lambda _t, _n, mt, data: (data.decode("utf-8", errors="replace"), f"mock@{mt}")):
                with contextlib.redirect_stdout(stdout):
                    rc = mod.main(["--b4"])
        self.assertEqual(rc, 0)
        raw = stdout.getvalue()
        report = json.loads(raw)
        self.assertEqual(set(report["classes"].keys()), {"csv", "xlsx", "code"})
        self.assertEqual(report["classes"]["code"]["misses"], [])
        for forbidden in ("rh_live_abcd1234", "API_SECRET=", "Authorization: Bearer", "BEGIN RSA PRIVATE KEY", "AKIA"):
            self.assertNotIn(forbidden, raw)


if __name__ == "__main__":
    unittest.main()
