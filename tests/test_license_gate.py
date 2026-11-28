import importlib.util
import unittest
from email.message import Message
from pathlib import Path
from types import SimpleNamespace

spec = importlib.util.spec_from_file_location("gate", Path(__file__).parents[1] / "scripts/audit_licenses.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def dist(name="example", version="1", license="MIT"):
    meta = Message()
    meta["Name"] = name
    if license is not None:
        meta["License-Expression"] = license
    return SimpleNamespace(metadata=meta, version=version)


class LicenseGate(unittest.TestCase):
    policy = {"allowed_licenses": ["MIT"], "distributions": {"example": "1"}}

    def test_reviewed_inventory_passes(self):
        self.assertEqual(gate.audit([dist()], self.policy)[0]["license"], "MIT")

    def test_unreviewed_transitive_fails(self):
        with self.assertRaises(ValueError):
            gate.audit([dist(), dist("injected")], self.policy)

    def test_missing_and_disallowed_metadata_fail(self):
        for value in [None, "", "GPL-3.0-only", "UNKNOWN"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                gate.audit([dist(license=value)], self.policy)

    def test_version_missing_and_duplicate_fail(self):
        for ds in [[], [dist(version="2")], [dist(), dist()]]:
            with self.subTest(ds=ds), self.assertRaises(ValueError):
                gate.audit(ds, self.policy)

    def test_contradictory_classifier_or_expression_fails(self):
        for expression in [None, "MIT"]:
            for explicit in ["GPL-3.0-only", "UNKNOWN"]:
                item = dist(license=expression)
                item.metadata["License"] = explicit
                item.metadata["Classifier"] = "License :: OSI Approved :: MIT License"
                with self.subTest(expression=expression, explicit=explicit), self.assertRaises(ValueError):
                    gate.audit([item], self.policy)


class _Located(SimpleNamespace):
    def locate_file(self, path):
        return self.root / path


def excepted_dist(root, name="lgpl-lib", version="1.0", expression="LGPL-3.0-only", text=b"LGPL text"):
    meta = Message()
    meta["Name"] = name
    if expression is not None:
        meta["License-Expression"] = expression
    (root / "LICENSE.txt").write_bytes(text)
    return _Located(metadata=meta, version=version, root=root)


class LicenceExceptions(unittest.TestCase):
    """Design C4: a named distribution at a named version may carry one licence outside allowed_licenses."""

    def setUp(self):
        import hashlib
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.licence_sha = hashlib.sha256(b"LGPL text").hexdigest()
        self.policy = {"allowed_licenses": ["MIT"], "distributions": {"example": "1", "lgpl-lib": "1.0"},
                       "licence_exceptions": {"lgpl-lib": {"version": "1.0", "license": "LGPL-3.0-only", "basis": "test",
                                                           "files": [{"path": "LICENSE.txt", "sha256": self.licence_sha}]}}}

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_named_distribution_passes_and_is_marked(self):
        records = gate.audit([dist(), excepted_dist(self.root)], self.policy)
        self.assertEqual(records[1], {"name": "lgpl-lib", "version": "1.0", "license": "LGPL-3.0-only", "licence_exception": True})

    def test_the_same_licence_on_any_other_distribution_still_fails(self):
        policy = dict(self.policy, distributions={"example": "1", "lgpl-lib": "1.0", "other": "2"})
        with self.assertRaisesRegex(ValueError, "unreviewed or missing licence: other"):
            gate.audit([dist(), excepted_dist(self.root), dist("other", "2", "LGPL-3.0-only")], policy)

    def test_another_version_changed_licence_file_or_metadata_fails(self):
        for reason, kwargs in (("another version", dict(version="1.1")), ("changed licence file", dict(text=b"edited")),
                               ("other licence declared", dict(expression="LGPL-2.1-only")), ("no licence declared", dict(expression=None))):
            with self.subTest(reason=reason):
                with self.assertRaises(ValueError):
                    gate.audit([dist(), excepted_dist(self.root, **kwargs)], self.policy)
        relocked = dict(self.policy, distributions={"example": "1", "lgpl-lib": "1.1"})
        with self.assertRaisesRegex(ValueError, "unlocked distribution/version: lgpl-lib"):
            gate.audit([dist(), excepted_dist(self.root, version="1.1")], relocked)

    def test_malformed_or_widening_exceptions_are_refused(self):
        entry = self.policy["licence_exceptions"]["lgpl-lib"]
        bad = (
            ("allowed licence", dict(entry, license="MIT")),
            ("unlocked", dict(entry, version="9")),
            ("evidence", dict(entry, files=[])),
            ("shape", dict(entry, extra=True)),
        )
        for reason, broken in bad:
            with self.subTest(reason=reason):
                with self.assertRaises(ValueError):
                    gate.audit([dist(), excepted_dist(self.root)], dict(self.policy, licence_exceptions={"lgpl-lib": broken}))
        with self.assertRaisesRegex(ValueError, "metadata override"):
            gate.audit([dist(), excepted_dist(self.root)], dict(self.policy, metadata_overrides={"lgpl-lib": {}}))

    def test_the_repository_policy_admits_exactly_the_three_c4_distributions(self):
        import json
        policy = json.loads((Path(__file__).parents[1] / "dependency-policy.json").read_text())
        exceptions = policy["licence_exceptions"]
        self.assertEqual(set(exceptions), {"psycopg", "psycopg-binary", "psycopg-pool"})
        self.assertEqual({e["license"] for e in exceptions.values()}, {"LGPL-3.0-only"})
        self.assertFalse(any("GPL" in licence for licence in policy["allowed_licenses"]))
        for name, entry in exceptions.items():
            self.assertEqual(policy["distributions"][name], entry["version"])
        requirements = (Path(__file__).parents[1] / "requirements-ci.txt").read_text()
        for name, entry in exceptions.items():
            line = next(l for l in requirements.splitlines() if l.startswith(name + "=="))
            self.assertTrue(line.startswith(f"{name}=={entry['version']} --hash=sha256:"), name)
        gate._check_exceptions(policy)
