"""The fast CI's sharded suite step (scripts/ci_test_shard.py, .gitea/workflows/ci.yml).

Run 6520 (job 18235) failed with no exit line: the runner gives every job a fixed lifetime of 899 s (the job
container's entrypoint is `/bin/sleep 899`), whatever `timeout-minutes` says, and the whole suite plus the
install no longer fits in it. These tests pin the repair:
- the shards partition the discovered suite exactly (each test in one shard, each module whole);
- a module that fails to import still runs in one shard;
- every test's start line reaches the log with its newline before the test runs;
- the per-test watchdog dumps the stacks;
- the workflow runs every shard, from closed stdin, with a job budget inside the runner's lifetime.
- every child process the suite starts reads closed stdin and has a timeout.
"""
import importlib.util
import io
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "ci_test_shard.py"
WORKFLOWS = tuple(p for p in (ROOT / ".github" / "workflows" / "ci.yml", ROOT / ".gitea" / "workflows" / "ci.yml") if p.is_file())
# The runner's job lifetime, as run 6520's job log prints it: entrypoint ["/bin/sleep" "899"].
RUNNER_JOB_LIFETIME_SECONDS = 899


def load_script():
    spec = importlib.util.spec_from_file_location("ci_test_shard_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_script(*args, cwd):
    return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=cwd, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=120)


def workflow_shard_count(text):
    match = re.search(r"^\s+shard:\s*\[([0-9,\s]+)\]\s*$", text, re.M)
    if not match:
        return None, None
    return [int(x) for x in match.group(1).split(",")], match


class PartitionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shard = load_script()
        cls.tests = cls.shard.discover(str(ROOT / "tests"))
        cls.ids = [t.id() for t in cls.tests]

    def test_the_real_suite_is_discovered_and_holds_this_module(self):
        self.assertGreater(len(self.ids), 800)
        self.assertEqual(len(self.ids), len(set(self.ids)))
        self.assertIn("test_ci_shards", {self.shard.module_of(t) for t in self.tests})

    def test_every_test_is_in_exactly_one_shard_for_one_to_four_shards(self):
        for shards in range(1, 5):
            with self.subTest(shards=shards):
                seen = []
                for index in range(1, shards + 1):
                    seen.extend(t.id() for t in self.shard.shard_tests(self.tests, index, shards))
                self.assertEqual(sorted(seen), sorted(self.ids))
                self.assertEqual(len(seen), len(set(seen)))

    def test_a_module_never_straddles_two_shards(self):
        # The module is read from the test id itself (every test module is top level: `module.Class.method`), not
        # through the script's module_of, so a module_of that splits a module cannot agree with this test.
        for test in self.tests:
            if not test.id().startswith("unittest.loader."):  # an import failure has its own test below
                self.assertEqual(self.shard.module_of(test), test.id().split(".")[0], test.id())
        for shards in range(2, 5):
            owner = {}
            for index in range(1, shards + 1):
                for test in self.shard.shard_tests(self.tests, index, shards):
                    owner.setdefault(test.id().split(".")[0], set()).add(index)
            self.assertEqual({m: s for m, s in owner.items() if len(s) != 1}, {})

    def test_a_shard_keeps_discovery_order(self):
        position = {test_id: i for i, test_id in enumerate(self.ids)}
        for index in range(1, 5):
            order = [position[t.id()] for t in self.shard.shard_tests(self.tests, index, 4)]
            self.assertEqual(order, sorted(order))

    def test_the_ci_shard_count_leaves_no_shard_empty(self):
        self.assertTrue(WORKFLOWS, "no CI workflow file present")
        for wf in WORKFLOWS:
            with self.subTest(workflow=str(wf.relative_to(ROOT))):
                count, _ = workflow_shard_count(wf.read_text(encoding="utf-8"))
                self.assertIsNotNone(count)
                for index in count:
                    self.assertTrue(self.shard.shard_tests(self.tests, index, len(count)), index)

    def test_an_unknown_module_still_gets_a_shard(self):
        owner = self.shard.assignment(["test_" + "x" * 40, "test_ci_shards"], 3)
        self.assertEqual(set(owner), {"test_" + "x" * 40, "test_ci_shards"})
        self.assertTrue(all(1 <= v <= 3 for v in owner.values()))

    def test_out_of_range_shards_are_refused(self):
        with self.assertRaises(ValueError):
            self.shard.assignment(["test_a"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            for args in (["--shard", "0", "--of", "3"], ["--shard", "4", "--of", "3"]):
                result = run_script(*args, "--list", "--start", tmp, cwd=tmp)
                self.assertEqual(result.returncode, 2, result.stderr)


class ProbeSuiteTests(unittest.TestCase):
    """The script against a small synthetic suite, in a child process (its own sys.path and sys.modules)."""

    def write(self, directory, name, body):
        (Path(directory) / name).write_text(textwrap.dedent(body), encoding="utf-8")

    def test_a_module_that_fails_to_import_runs_in_exactly_one_shard(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "test_probe_good.py", """
                import unittest
                class Good(unittest.TestCase):
                    def test_one(self):
                        pass
                """)
            self.write(tmp, "test_probe_broken.py", "import this_module_does_not_exist_anywhere\n")
            hits, failures = 0, 0
            for index in (1, 2, 3):
                listed = run_script("--shard", str(index), "--of", "3", "--start", tmp, "--list", cwd=tmp)
                self.assertEqual(listed.returncode, 0, listed.stderr)
                if "test_probe_broken" in listed.stdout.split(":")[-1].split():
                    hits += 1
                    ran = run_script("--shard", str(index), "--of", "3", "--start", tmp, cwd=tmp)
                    self.assertEqual(ran.returncode, 1, ran.stdout + ran.stderr)
                    self.assertIn("this_module_does_not_exist_anywhere", ran.stderr)
                    failures += 1
            self.assertEqual((hits, failures), (1, 1))

    def test_the_start_line_is_complete_before_the_test_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            # The probe prints a marker line while it runs. The CI log only shows complete lines, so its start
            # line must come first and already be complete (the marker starts a line of its own).
            self.write(tmp, "test_probe_line.py", """
                import sys, unittest
                class Line(unittest.TestCase):
                    def test_my_start_line_is_already_a_complete_line(self):
                        sys.stderr.write("PROBE BODY RUNNING\\n")
                        sys.stderr.flush()
                """)
            ran = run_script("--shard", "1", "--of", "1", "--start", tmp, cwd=tmp)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            lines = ran.stderr.splitlines()
            start = [l for l in lines if l.startswith("[1/1] start ")]
            self.assertEqual(len(start), 1, ran.stderr)
            self.assertTrue(start[0].endswith("test_probe_line.Line.test_my_start_line_is_already_a_complete_line"))
            self.assertEqual(lines[lines.index(start[0]) + 1], "PROBE BODY RUNNING")
            self.assertIn("... ok", ran.stderr)

    def test_a_start_line_reaches_the_stream_with_its_newline_before_the_body(self):
        shard = load_script()
        stream = io.StringIO()
        seen = []

        class Probe(unittest.TestCase):
            def test_probe(self):
                seen.append(stream.getvalue())

        shard.LineResult.total = 1
        shard.LineResult.watchdog = 0
        runner = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=shard.LineResult)
        result = runner.run(unittest.TestSuite([Probe("test_probe")]))
        self.assertTrue(result.wasSuccessful())
        self.assertEqual(len(seen), 1)
        self.assertRegex(seen[0], r"^\[1/1\] start \S+Probe\.test_probe\n$")

    def test_the_watchdog_dumps_the_stacks_of_a_test_that_runs_too_long_without_failing_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "test_probe_slow.py", """
                import time, unittest
                class Slow(unittest.TestCase):
                    def test_sleeps_past_the_watchdog(self):
                        time.sleep(2.5)
                """)
            ran = run_script("--shard", "1", "--of", "1", "--start", tmp, "--watchdog", "1", cwd=tmp)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("most recent call first", ran.stderr)
            self.assertIn("test_sleeps_past_the_watchdog", ran.stderr)
            quiet = run_script("--shard", "1", "--of", "1", "--start", tmp, "--watchdog", "30", cwd=tmp)
            self.assertEqual(quiet.returncode, 0, quiet.stdout + quiet.stderr)
            self.assertNotIn("most recent call first", quiet.stderr)


SPAWN = re.compile(r"\bsubprocess\.(run|Popen|call|check_call|check_output)\(")


def call_text(source, start):
    """The text of one call, from its opening parenthesis to the matching close (strings are not special-cased)."""
    depth = 0
    for index in range(start, len(source)):
        if source[index] == "(":
            depth += 1
        elif source[index] == ")":
            depth -= 1
            if depth == 0:
                return source[start:index + 1]
    raise AssertionError("unbalanced call at %d" % start)


class SubprocessCensusTests(unittest.TestCase):
    """Every child the suite starts reads closed stdin and has a bound: the CI runner keeps its own stdin open, so
    a child that reads stdin would wait forever, and the log would show nothing once the job's lifetime ends."""

    def test_every_subprocess_call_in_the_suite_closes_stdin_and_has_a_timeout(self):
        sites = []
        for path in sorted((ROOT / "tests").rglob("*.py")):
            source = path.read_text(encoding="utf-8")
            for match in SPAWN.finditer(source):
                text = call_text(source, match.end() - 1)
                line = source.count("\n", 0, match.start()) + 1
                sites.append(("%s:%d" % (path.relative_to(ROOT), line), text))
        self.assertGreaterEqual(len(sites), 11)
        missing = [where for where, text in sites
                   if "stdin=subprocess.DEVNULL" not in text or "timeout=" not in text]
        self.assertEqual(missing, [])

    def test_the_census_sees_a_call_without_them(self):
        source = "subprocess." + 'run([sys.executable, "-c", "pass"], capture_output=True)\n'  # split: not a site
        match = SPAWN.search(source)
        self.assertNotIn("stdin=subprocess.DEVNULL", call_text(source, match.end() - 1))


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert WORKFLOWS, "no CI workflow file present (.github/workflows/ci.yml or .gitea/workflows/ci.yml)"
        cls.texts = [(p, p.read_text(encoding="utf-8")) for p in WORKFLOWS]

    def test_the_job_budget_ends_inside_the_runners_job_lifetime(self):
        for path, text in self.texts:
            with self.subTest(workflow=str(path.relative_to(ROOT))):
                budgets = [int(x) for x in re.findall(r"^\s+timeout-minutes:\s*(\d+)\s*$", text, re.M)]
                self.assertTrue(budgets)
                for minutes in budgets:
                    self.assertLess(minutes * 60, RUNNER_JOB_LIFETIME_SECONDS, minutes)

    def test_the_matrix_runs_every_shard_through_the_script_from_closed_stdin(self):
        for path, text in self.texts:
            with self.subTest(workflow=str(path.relative_to(ROOT))):
                count, _ = workflow_shard_count(text)
                self.assertIsNotNone(count, "no shard matrix")
                self.assertEqual(count, list(range(1, len(count) + 1)))
                self.assertGreaterEqual(len(count), 2)
                runs = re.findall(r"^\s+run:\s*(.*ci_test_shard\.py.*)$", text, re.M)
                self.assertEqual(runs, [".venv/bin/python scripts/ci_test_shard.py --shard ${{ matrix.shard }} --of %d"
                                        " < /dev/null" % len(count)])
                self.assertIn("fail-fast: false", text)

    def test_no_step_runs_the_whole_suite_unsharded(self):
        for path, text in self.texts:
            with self.subTest(workflow=str(path.relative_to(ROOT))):
                found = re.search(r"unittest\s+discover.*", text)
                self.assertIsNone(found, found and found.group(0))


class WeightBalanceTests(unittest.TestCase):
    """Pin 2086791: heavyweight modules carry real weights and 4-shard LPT stays tightly balanced."""

    def test_heavyweight_modules_have_explicit_non_trivial_weights(self):
        shard = load_script()
        for mod in (
            "test_vault_notes",
            "test_installer",
            "test_installer_live",
            "test_a2_boot_checkpoint",
            "test_stats_door",
            "test_erasure",
            "test_search_ratings",
            "test_kf_legacy_areas",
            "test_graph_neighbourhood_curators",
        ):
            with self.subTest(module=mod):
                self.assertGreater(shard.WEIGHTS.get(mod, 0.0), 5.0)

    def test_four_shard_weight_balance_spread_is_small(self):
        shard = load_script()
        mods = sorted(shard.WEIGHTS)
        owner = shard.assignment(mods, 4)
        loads = [sum(shard.WEIGHTS[m] for m in mods if owner[m] == s) for s in range(1, 5)]
        self.assertLessEqual(max(loads) - min(loads), 5.0, loads)


if __name__ == "__main__":
    unittest.main()
