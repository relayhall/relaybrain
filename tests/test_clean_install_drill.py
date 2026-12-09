"""Slice S6 (stand-alone design v0.2 section 9): the clean-install drill's plan is bound to docs/installer.md, and
the recorder writes a redacted, checksummed receipt that stops at the first failure or finding."""
import hashlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "deployment" / "clean-install" / "drill-plan.json"
DOC = ROOT / "docs" / "installer.md"


def _load():
    spec = importlib.util.spec_from_file_location("clean_install_drill", ROOT / "scripts" / "clean_install_drill.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


d = _load()

# Design section 9, in order: core, check -> init -> soak-clock -> register -> (core) -> apply-return -> soak-lifecycle
# -> verify, embedder (not keyword-only), digester, doctor x2, the core proof, backup -> note -> restore -> resume ->
# proof, uninstall --purge, host destroyed.
DESIGN_ORDER = ["core-up", "check", "init", "soak-clock", "register", "core-service", "apply-return", "soak-lifecycle",
                "verify", "embedder", "digester", "doctor", "doctor-budgets", "core-proof", "backup", "extra-note",
                "restore", "resume", "restore-proof", "uninstall", "destroy-host"]
FAKE_FACTS = {"os": "test", "cpus": 1, "mem_kib": 1, "uid": 0, "systemd": True}


class ShippedPlan(unittest.TestCase):
    def test_plan_follows_the_design_order_and_quotes_the_doc(self):
        plan = d.load_plan(PLAN)
        self.assertEqual([s["id"] for s in plan["steps"]], DESIGN_ORDER)
        self.assertEqual(d.check_plan(plan, DOC.read_text(encoding="utf-8")), [])
        rb = [s for s in plan["steps"] if s["kind"] == "command"]
        self.assertTrue(all(s["source"] == "relaybrain-doc" for s in rb))
        embedder = next(s for s in plan["steps"] if s["id"] == "embedder")
        self.assertIn("--download", embedder["doc_command"])
        self.assertFalse(any("--keyword-only" in s["doc_command"] for s in rb))
        self.assertIn("--purge", next(s for s in plan["steps"] if s["id"] == "uninstall")["doc_command"])

    def test_every_replacement_is_declared_and_every_var_is_described(self):
        plan = d.load_plan(PLAN)
        used = {v for s in plan["steps"] for v in s.get("substitute", {}).values()}
        self.assertEqual(used, set(plan["vars"]))
        values = {name: "/x/" + name.lower() for name in plan["vars"]}
        for step in plan["steps"]:
            if step["kind"] == "command":
                command, _ = d.render(step, values)
                self.assertNotIn("/var/lib/relaybrain", command, step["id"])
                self.assertNotIn("<sha256-from-SHA256SUMS>", command)

    def test_a_doc_edit_breaks_the_plan(self):
        doc = DOC.read_text(encoding="utf-8").replace("--weight-free\n", "--weight-free --fast\n", 1)
        problems = d.check_plan(d.load_plan(PLAN), doc)
        self.assertEqual(problems, ["step digester: its command is not in the doc verbatim"])
        doc = DOC.read_text(encoding="utf-8").replace("  --accept-docker-group\n", "  --accept-group\n", 1)
        self.assertEqual(d.check_plan(d.load_plan(PLAN), doc), ["step init: its command is not in the doc verbatim"])

    def test_doc_commands_join_continuations(self):
        cmds = d.doc_commands("x\n```\na \\\n  b\nc\n```\nd\n```\ne\n```\n")
        self.assertEqual(cmds, ["a \\\n  b", "c", "e"])


class Redaction(unittest.TestCase):
    def test_secrets_are_redacted(self):
        text = ("token rh_live_k1.Abc-def_123 and Authorization: Bearer abcdefgh12345 password=hunter22 "
                "SECRET: 'x y' -----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY----- ok")
        out = d.redact(text)
        for secret in ("Abc-def_123", "abcdefgh12345", "hunter22", "'x y'", "AAA"):
            self.assertNotIn(secret, out)
        self.assertTrue(out.endswith(" ok"))
        self.assertEqual(d.redact("--token-file /run/x  sha256 deadbeef"), "--token-file /run/x  sha256 deadbeef")


TOY_DOC = """# toy
```
step-one --estate /var/lib/relaybrain
printf 'leak rh_live_k9.TopSecretValue1\\n' --estate /var/lib/relaybrain
false --estate /var/lib/relaybrain
```
"""


def toy_plan(path, commands, manual_at=None):
    steps = []
    for i, cmd in enumerate(commands):
        if manual_at == i:
            steps.append({"id": "m%d" % i, "title": "manual", "kind": "manual", "source": "core-doc",
                          "instructions": "do it"})
        steps.append({"id": "s%d" % i, "title": "step %d" % i, "kind": "command", "source": "relaybrain-doc",
                      "doc_command": cmd, "substitute": {"/var/lib/relaybrain": "ESTATE"}})
    Path(path).write_text(json.dumps({"format": d.PLAN_FORMAT, "design": "test", "doc": "toy.md", "vars": {},
                                      "steps": steps}), encoding="utf-8")


class Recorder(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.doc = self.dir / "toy.md"
        self.doc.write_text(TOY_DOC.replace("step-one", "echo one"), encoding="utf-8")
        self.plan = self.dir / "plan.json"
        self.receipts = self.dir / "receipt"

    def run_drill(self, **kw):
        kw.setdefault("echo", io.BytesIO())
        kw.setdefault("stdin", open(os.devnull, "rb"))
        self.addCleanup(kw["stdin"].close)
        return d.run_drill(self.plan, self.doc, self.receipts, kw.pop("values", {"ESTATE": "/tmp/est"}),
                           facts=lambda: FAKE_FACTS, **kw)

    def test_complete_run_writes_a_checksummed_redacted_receipt(self):
        toy_plan(self.plan, ["echo one --estate /var/lib/relaybrain",
                             "printf 'leak rh_live_k9.TopSecretValue1\\n' --estate /var/lib/relaybrain"],
                 manual_at=1)
        receipt = self.run_drill(answers={"m1": "done"})
        self.assertEqual(receipt["result"], "COMPLETE")
        self.assertEqual([s["id"] for s in receipt["steps"]], ["s0", "m1", "s1"])
        self.assertEqual(receipt["steps"][0]["command"], "echo one --estate /tmp/est")
        self.assertEqual(receipt["replacements"], [{"doc": "/var/lib/relaybrain", "var": "ESTATE",
                                                    "value": "/tmp/est"}])
        for line in (self.receipts / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((self.receipts / name).read_bytes()).hexdigest(), digest)
        for path in self.receipts.iterdir():
            self.assertNotIn("TopSecretValue1", path.read_text(encoding="utf-8"), path.name)
        self.assertIn("one", (self.receipts / "01-s0.log").read_text(encoding="utf-8"))
        self.assertIn("COMPLETE", (self.receipts / "RECEIPT.md").read_text(encoding="utf-8"))

    def test_first_failure_stops_the_drill(self):
        toy_plan(self.plan, ["false --estate /var/lib/relaybrain", "echo one --estate /var/lib/relaybrain"])
        receipt = self.run_drill()
        self.assertEqual(receipt["result"], "STOPPED")
        self.assertEqual([s["id"] for s in receipt["steps"]], ["s0"])
        self.assertEqual(receipt["steps"][0]["exit_status"], 1)
        self.assertIn("s0", receipt["finding"])

    def test_a_finding_stops_the_drill_and_from_continues_after_the_fix(self):
        toy_plan(self.plan, ["echo one --estate /var/lib/relaybrain", "echo one --estate /var/lib/relaybrain"],
                 manual_at=1)
        receipt = self.run_drill(answers={"m1": "finding: the screen named no fingerprint"})
        self.assertEqual((receipt["result"], receipt["finding"]), ("STOPPED", "the screen named no fingerprint"))
        receipt = self.run_drill(answers={"m1": "done"}, start_from="m1")
        self.assertEqual(receipt["result"], "COMPLETE")
        self.assertEqual([s["id"] for s in receipt["steps"]], ["s0", "m1", "s1"])
        with self.assertRaises(d.DrillError):
            self.run_drill(answers={"m1": "done"}, start_from="s1")  # s1 is already done: not the next step

    def test_refusals_before_anything_runs(self):
        toy_plan(self.plan, ["echo one --estate /var/lib/relaybrain"], manual_at=0)
        with self.assertRaises(d.DrillError):  # a manual step without a terminal or an answer
            self.run_drill()
        with self.assertRaises(d.DrillError):  # an answer that is neither done nor a finding
            self.run_drill(answers={"m0": "ok"})
        with self.assertRaises(d.DrillError):  # missing --var
            self.run_drill(values={}, answers={"m0": "done"})
        self.assertFalse(self.receipts.exists())
        self.receipts.mkdir()
        (self.receipts / "old.log").write_text("x", encoding="utf-8")
        with self.assertRaises(d.DrillError):  # the receipt directory is not empty
            self.run_drill(answers={"m0": "done"})
        self.receipts = self.dir / "receipt3"
        toy_plan(self.plan, ["echo changed --estate /var/lib/relaybrain"])
        with self.assertRaises(d.DrillError):  # the plan no longer quotes the doc
            self.run_drill()
        self.assertFalse(self.receipts.exists())

    def test_a_var_value_cannot_add_a_command(self):
        toy_plan(self.plan, ["echo one --estate /var/lib/relaybrain"])
        sentinel = self.dir / "pwned"
        for value in ("/tmp/x; touch %s" % sentinel, "$(touch %s)" % sentinel, "`touch %s`" % sentinel,
                      "/tmp/x' && touch '%s" % sentinel, '/tmp/x" && touch "%s' % sentinel,
                      "/tmp/x\ntouch %s" % sentinel, "/tmp/x\n", "/tmp/a b", "/tmp/x|tee", "/tmp/x>f", "/tmp/*",
                      "/tmp/x&", "/tmp/../etc", "-rf", ""):
            with self.assertRaises(d.DrillError, msg=repr(value)):
                self.run_drill(values={"ESTATE": value})
            self.assertFalse(sentinel.exists(), value)
            self.assertFalse(self.receipts.exists(), value)
        receipt = self.run_drill(values={"ESTATE": "/var/lib/rb-1.0_x:y@z%2B+a=b,c"})
        self.assertEqual(receipt["result"], "COMPLETE")

    def test_plan_shape_refusals(self):
        bad = self.dir / "bad.json"
        for plan in ({"format": "x", "steps": []},
                     {"format": d.PLAN_FORMAT, "steps": [{"id": "a", "title": "t", "kind": "shell",
                                                          "source": "relaybrain-doc"}]},
                     {"format": d.PLAN_FORMAT, "steps": [{"id": "a", "title": "t", "kind": "command",
                                                          "source": "relaybrain-doc", "doc_command": "x",
                                                          "substitute": {"y": "ESTATE"}}]},
                     {"format": d.PLAN_FORMAT, "steps": [{"id": "a", "title": "t", "kind": "manual",
                                                          "source": "none"}]},
                     {"format": d.PLAN_FORMAT, "steps": [{"id": "a", "title": "t", "kind": "manual",
                                                          "source": "none", "instructions": "i"}] * 2}):
            bad.write_text(json.dumps(plan), encoding="utf-8")
            with self.assertRaises(d.DrillError, msg=json.dumps(plan)):
                d.load_plan(bad)


if __name__ == "__main__":
    unittest.main()
