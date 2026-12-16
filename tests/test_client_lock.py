"""Design C4 client lock: the SBOM lists the native libraries a wheel bundles, NOTICE carries the source
offer, the licence texts ship, and check_venv_lock compares an environment with the lock exactly.
Pure: synthetic distributions only, no network, no database."""
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from email.message import Message
from importlib.resources import files
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(ROOT / "scripts"))
    return module


sbom = load("build_sbom")
lock = load("check_venv_lock")


class FakeDist(SimpleNamespace):
    def locate_file(self, path):
        return self.root / str(path)


def fake(root, name, version, expression, extra_files=()):
    meta = Message()
    meta["Name"] = name
    meta["License-Expression"] = expression
    for path, data in extra_files:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return FakeDist(metadata=meta, version=version, root=root, files=[p for p, _ in extra_files])


class BundledLibraries(unittest.TestCase):
    def test_bundled_native_libraries_are_listed_with_hashes_and_no_licence_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            licence = b"LGPL text"
            binary = fake(root, "psycopg-binary", "3.3.6", "LGPL-3.0-only", (
                ("psycopg_binary-3.3.6.dist-info/licenses/LICENSE.txt", licence),
                ("psycopg_binary.libs/libpq-0123abcd.so.5.18", b"\x7fELF libpq"),
                ("psycopg_binary.libs/libssl-89ab.so.3", b"\x7fELF ssl"),
                ("psycopg_binary/pq.so", b"\x7fELF ext"),
            ))
            relaybrain = fake(root, "relaybrain", "0.1.0b1", "MIT")
            policy = {"allowed_licenses": ["MIT"], "distributions": {"psycopg-binary": "3.3.6", "relaybrain": "0.1.0b1"},
                      "licence_exceptions": {"psycopg-binary": {
                          "version": "3.3.6", "license": "LGPL-3.0-only", "basis": "test",
                          "files": [{"path": "psycopg_binary-3.3.6.dist-info/licenses/LICENSE.txt",
                                     "sha256": hashlib.sha256(licence).hexdigest()}]}}}
            bom = sbom.build([binary, relaybrain], policy)
        bundled = [c for c in bom["components"] if "hashes" in c]
        self.assertEqual([c["name"] for c in bundled], ["libpq", "libssl"])
        self.assertEqual(bundled[0]["hashes"], [{"alg": "SHA-256", "content": hashlib.sha256(b"\x7fELF libpq").hexdigest()}])
        self.assertTrue(all("licenses" not in c for c in bundled), "no licence is asserted for a bundled library")
        props = {p["name"]: p["value"] for p in bundled[0]["properties"]}
        self.assertEqual(props["relaybrain:bundled-in"], "pkg:pypi/psycopg-binary@3.3.6")
        wheel = next(c for c in bom["components"] if c["name"] == "psycopg-binary")
        self.assertIn("relaybrain:licence-exception", {p["name"] for p in wheel["properties"]})
        self.assertEqual(wheel["licenses"], [{"license": {"id": "LGPL-3.0-only"}}])


class NoticeAndTexts(unittest.TestCase):
    def test_notice_names_the_exception_and_the_source_offer(self):
        notice = (ROOT / "NOTICE").read_text()
        for needle in ("psycopg 3.3.6", "psycopg-binary 3.3.6", "psycopg-pool 3.3.3", "LGPL-3.0-only", "licence_exceptions",
                       "psycopg-3.3.6.tar.gz", "psycopg_pool-3.3.3.tar.gz", "psycopg_c-3.3.6.tar.gz"):
            self.assertIn(needle, notice)

    def test_lgpl_and_gpl_texts_ship_in_the_package(self):
        licences = files("relaybrain").joinpath("licenses")
        lgpl = licences.joinpath("LGPL-3.0.txt").read_bytes()
        gpl = licences.joinpath("GPL-3.0.txt").read_bytes()
        self.assertIn(b"GNU LESSER GENERAL PUBLIC LICENSE", lgpl)
        self.assertIn(b"Version 3, 29 June 2007", lgpl)
        self.assertIn(b"GNU GENERAL PUBLIC LICENSE", gpl)
        policy = json.loads((ROOT / "dependency-policy.json").read_text())
        excepted = {f["sha256"] for e in policy["licence_exceptions"].values() for f in e["files"]}
        self.assertEqual(excepted, {hashlib.sha256(lgpl).hexdigest()}, "the shipped LGPL text is the one each wheel carries")


class VenvLock(unittest.TestCase):
    LOCK = ("aiofile==3.9.0 --hash=sha256:aa\npy-key-value-aio[filetree,keyring]==0.4.5 --hash=sha256:bb\n"
            "jaraco.classes==3.4.0 --hash=sha256:cc\n")

    def present(self, **versions):
        return {lock.normalise(k): v for k, v in versions.items()}

    def test_equal_ignores_extras_normalises_names_and_admits_only_relaybrain_beyond_the_lock(self):
        locked = lock.locked(self.LOCK)
        self.assertEqual(locked, {"aiofile": "3.9.0", "py-key-value-aio": "0.4.5", "jaraco-classes": "3.4.0"})
        report = lock.compare(locked, {"aiofile": "3.9.0", "py-key-value-aio": "0.4.5", "jaraco-classes": "3.4.0", "relaybrain": "0.1.0b1"})
        self.assertTrue(report["equal"], report)
        self.assertEqual(report["self"], "0.1.0b1")

    def test_missing_extra_and_mismatched_are_named(self):
        locked = lock.locked(self.LOCK)
        report = lock.compare(locked, {"aiofile": "3.9.1", "jaraco-classes": "3.4.0", "psycopg": "3.3.5"})
        self.assertFalse(report["equal"])
        self.assertEqual(report["missing"], ["py-key-value-aio"])
        self.assertEqual(report["mismatched"], ["aiofile: locked 3.9.0, installed 3.9.1"])
        self.assertEqual(report["extra"], ["psycopg==3.3.5"])

    def test_the_repository_lock_parses_and_holds_the_c4_set(self):
        locked = lock.locked((ROOT / "requirements-ci.txt").read_text())
        self.assertEqual({k: locked[k] for k in ("psycopg", "psycopg-binary", "psycopg-pool")},
                         {"psycopg": "3.3.6", "psycopg-binary": "3.3.6", "psycopg-pool": "3.3.3"})
        policy = json.loads((ROOT / "dependency-policy.json").read_text())
        expected = {lock.normalise(k): v for k, v in policy["distributions"].items() if k != "relaybrain"}
        self.assertEqual(locked, expected, "the lock and the policy name the same distributions at the same versions")

    def test_self_version_assertion(self):
        locked = lock.locked(self.LOCK)
        base = {"aiofile": "3.9.0", "py-key-value-aio": "0.4.5", "jaraco-classes": "3.4.0"}
        ok = lock.compare(locked, dict(base, relaybrain="0.2.0"), self_version="0.2.0")
        self.assertTrue(ok["equal"])
        self.assertTrue(ok["self_matches"])
        mismatch = lock.compare(locked, dict(base, relaybrain="0.1.9"), self_version="0.2.0")
        self.assertFalse(mismatch["equal"])
        self.assertFalse(mismatch["self_matches"])
        missing = lock.compare(locked, base, self_version="0.2.0")
        self.assertFalse(missing["equal"])
        self.assertFalse(missing["self_matches"])

    def test_ci_and_digest_dockerfile_assert_self_version(self):
        import tomllib
        version = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["version"]
        workflows = [".github/workflows/ci.yml"]
        if (ROOT / ".gitea").exists():
            workflows.insert(0, ".gitea/workflows/ci.yml")
        for rel in workflows:
            text = (ROOT / rel).read_text("utf-8")
            self.assertIn(f"scripts/check_venv_lock.py requirements-ci.txt --self-version {version}", text, rel)
        digest_df = (ROOT / "Dockerfile.digest").read_text("utf-8")
        self.assertIn(f"scripts/check_venv_lock.py requirements-digest.txt --self-version {version}", digest_df)


if __name__ == "__main__":
    unittest.main()
