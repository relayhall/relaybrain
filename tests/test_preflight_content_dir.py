"""The content directory preflight (owner ruling E584): deployment/content-store/preflight_content_dir.py.

The deployment starts the ingest pipeline, the re-embedding catch-up and the erasure clean-up only when the three are
given the same content (vector blob) directory. Proofs, on real directories in a temporary tree:
- the same directory passes, also when it is spelled differently (a trailing slash, `..`, a symbolic link to it);
- each of the three diverging fails by name (negative controls: a sibling directory, a symbolic link to another
  directory), and so do a missing path and a file;
- with `-- COMMAND` the command starts only after a pass: on a refusal it never runs.
"""
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deployment" / "content-store" / "preflight_content_dir.py"
_spec = importlib.util.spec_from_file_location("preflight_content_dir", SCRIPT)
preflight = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(preflight)

ROLES = ("pipeline", "catch-up", "erasure")
AGREED = "pipeline, catch-up and erasure resolve to the same content directory"


class ContentDirectoryPreflight(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rb-preflight-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.cas = self.base / "cas"
        self.cas.mkdir()
        self.other = self.base / "other"
        self.other.mkdir()

    def run_main(self, paths, command=()):
        argv = ["--pipeline", str(paths["pipeline"]), "--catch-up", str(paths["catch-up"]), "--erasure", str(paths["erasure"])]
        if command:
            argv += ["--"] + list(command)
        out = io.StringIO()
        with redirect_stdout(out):
            code = preflight.main(argv)
        return code, out.getvalue()

    def same(self, path=None):
        return {role: (path or self.cas) for role in ROLES}

    def verdicts(self, paths):
        return {name: verdict for verdict, name, _ in preflight.check({r: str(p) for r, p in paths.items()})}

    def test_the_same_directory_passes(self):
        code, out = self.run_main(self.same())
        self.assertEqual(code, 0, out)
        self.assertIn("PASS     " + AGREED, out)
        self.assertNotIn("FAIL", out)
        self.assertEqual(set(self.verdicts(self.same()).values()), {"PASS"})

    def test_another_spelling_of_the_same_directory_passes(self):
        link = self.base / "cas-link"
        link.symlink_to(self.cas, target_is_directory=True)
        spelled = {"pipeline": str(self.cas) + os.sep, "catch-up": str(self.other / ".." / "cas"), "erasure": str(link)}
        code, out = self.run_main(spelled)
        self.assertEqual(code, 0, out)
        self.assertEqual(set(self.verdicts(spelled).values()), {"PASS"})

    def test_each_of_the_three_diverging_is_refused_by_name(self):
        # Negative controls: the same tree with exactly one role given another directory.
        self.assertEqual(self.run_main(self.same())[0], 0, "positive control")
        for role in ROLES:
            with self.subTest(role=role):
                paths = dict(self.same(), **{role: self.other})
                code, out = self.run_main(paths)
                self.assertEqual(code, 1, out)
                self.assertIn("FAIL     " + AGREED, out)
                self.assertIn("REFUSED", out)
                failing = {name for name, verdict in self.verdicts(paths).items() if verdict == "FAIL"}
                expected = {AGREED} | ({"%s resolves to the pipeline's content directory" % r for r in ROLES[1:]}
                                       if role == "pipeline" else {"%s resolves to the pipeline's content directory" % role})
                self.assertEqual(failing, expected)

    def test_a_symbolic_link_to_another_directory_is_resolved_and_refused(self):
        link = self.base / "looks-like-cas"
        link.symlink_to(self.other, target_is_directory=True)
        for role in ROLES:
            with self.subTest(role=role):
                code, out = self.run_main(dict(self.same(), **{role: link}))
                self.assertEqual(code, 1, out)
                self.assertIn("FAIL     " + AGREED, out)

    def test_a_missing_path_or_a_file_is_refused(self):
        missing, plain = self.base / "missing", self.base / "plain"
        plain.write_text("x")
        for role in ROLES:
            for bad, line in ((missing, "%s: the directory exists"), (plain, "%s: the path is a directory")):
                with self.subTest(role=role, bad=bad.name):
                    paths = dict(self.same(), **{role: bad})
                    code, out = self.run_main(paths)
                    self.assertEqual(code, 1, out)
                    self.assertEqual(self.verdicts(paths)[line % role], "FAIL")
                    self.assertIn("FAIL     " + AGREED, out)
        self.assertEqual(preflight.check({"pipeline": str(self.cas), "catch-up": "", "erasure": str(self.cas)})[1][0], "FAIL")

    def test_the_command_starts_only_after_a_pass(self):
        marker = self.base / "started"
        command = [sys.executable, "-c", "import sys; open(sys.argv[1], 'w').write('started')", str(marker)]
        args = ["--pipeline", str(self.cas), "--catch-up", str(self.cas), "--erasure", str(self.other), "--"] + command
        refused = subprocess.run([sys.executable, "-I", str(SCRIPT)] + args, capture_output=True, text=True, timeout=60,
                                 stdin=subprocess.DEVNULL)
        self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
        self.assertIn("REFUSED: not started", refused.stdout)
        self.assertFalse(marker.exists(), "a refused preflight must not start the command")
        args[5] = str(self.cas)            # the erasure directory, now the same
        started = subprocess.run([sys.executable, "-I", str(SCRIPT)] + args, capture_output=True, text=True, timeout=60,
                                 stdin=subprocess.DEVNULL)
        self.assertEqual(started.returncode, 0, started.stdout + started.stderr)
        self.assertEqual(marker.read_text(), "started")

    def test_a_missing_argument_is_a_usage_error(self):
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as caught:
            with open(os.devnull, "w") as sink:
                old, sys.stderr = sys.stderr, sink
                try:
                    preflight.main(["--pipeline", str(self.cas), "--erasure", str(self.cas)])
                finally:
                    sys.stderr = old
        self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
