"""Pure tests of the migration runner (no database): ledger refusals by name, the registry and snapshot
files, the lock key, the password-file rule and the command line's conninfo refusal. The live behaviour
is in tests/test_migration_runner_live.py."""
import hashlib
import inspect
import json
import os
import tempfile
import unittest
from importlib.resources import files
from pathlib import Path

from relaybrain.foundation.postgres import migration_runner as mr
from relaybrain.foundation.postgres import migrations, schema_snapshot


def rows(*versions, edit=None, rename=None):
    out = []
    for v in versions:
        name, digest = migrations.REGISTRY[v]
        out.append({"version": v, "filename": rename if v == edit and rename else name,
                    "sha256": "0" * 64 if v == edit and not rename else digest, "method": "applied"})
    return out


class LedgerChecks(unittest.TestCase):
    def test_a_clean_ledger_returns_its_version(self):
        self.assertEqual(mr.check_ledger([]), 0)
        self.assertEqual(mr.check_ledger(rows(1, 2, 3)), 3)
        self.assertEqual(mr.check_ledger(rows(*migrations.REGISTRY)), max(migrations.REGISTRY))

    def test_an_edited_applied_migration_is_refused_by_name(self):
        with self.assertRaisesRegex(mr.MigrationRefused, "edited applied migration: 0002_lifecycle.sql"):
            mr.check_ledger(rows(1, 2, 3, edit=2))

    def test_an_unknown_or_renamed_applied_migration_is_refused_by_name(self):
        foreign = rows(1) + [{"version": 99, "filename": "0099_foreign.sql", "sha256": "a" * 64, "method": "applied"}]
        with self.assertRaisesRegex(mr.MigrationRefused, "unknown applied migration: 0099_foreign.sql"):
            mr.check_ledger(foreign)
        with self.assertRaisesRegex(mr.MigrationRefused, "unknown applied migration: 0002_other.sql .version 2 is registered as 0002_lifecycle.sql"):
            mr.check_ledger(rows(1, 2, edit=2, rename="0002_other.sql"))

    def test_a_ledger_gap_is_refused(self):
        with self.assertRaisesRegex(mr.MigrationRefused, "ledger gap"):
            mr.check_ledger(rows(1, 3))

    def test_the_registry_must_be_contiguous(self):
        self.assertEqual(mr.registry_versions(), sorted(migrations.REGISTRY))
        gapped = {1: migrations.REGISTRY[1], 3: migrations.REGISTRY[3]}
        with self.assertRaisesRegex(mr.MigrationRefused, "not contiguous"):
            mr.registry_versions(gapped)

    def test_a_gap_is_allowed_only_at_a_reserved_version(self):
        # 0017_notes was reserved until it was registered at its ruled bytes; 21 (the note door's proposal byte_length
        # migration) was reserved below 0022_documents until it was registered; 24 (0024_governor_basis_kind, E854) was
        # reserved until it was registered at its approved bytes (P-2718): nothing is reserved now.
        self.assertEqual(dict(migrations.RESERVED), {})
        self.assertIn(17, migrations.REGISTRY)
        gapped = {1: migrations.REGISTRY[1], 3: migrations.REGISTRY[3]}
        self.assertEqual(mr.registry_versions(gapped, reserved={2: "0002_x.sql"}), [1, 3])
        with self.assertRaisesRegex(mr.MigrationRefused, "not contiguous"):
            mr.registry_versions(gapped, reserved={})
        both = {1: migrations.REGISTRY[1], 2: migrations.REGISTRY[2]}
        with self.assertRaisesRegex(mr.MigrationRefused, "reserved version is registered"):
            mr.registry_versions(both, reserved={2: "0002_x.sql"})
        # the ledger may skip the reserved version only while it is not registered (the registry as it was while 17 was
        # reserved, then as it is since 17 was registered below the applied 18)
        before = {v: m for v, m in migrations.REGISTRY.items() if v != 17}
        self.assertEqual(mr.check_ledger(rows(*before), before), max(migrations.REGISTRY))
        with self.assertRaisesRegex(mr.MigrationRefused, "ledger gap"):
            mr.check_ledger(rows(*before), migrations.REGISTRY)

    def test_a_reserved_unregistered_version_holds_every_registered_version_above_it(self):
        # A base that applied a registered version above a reserved one first would strand the reserved one as a ledger
        # gap once it is registered (the rule above), so the runner holds everything above the lowest such gap.
        entry = migrations.REGISTRY[1]
        self.assertEqual(mr.reserved_hold({1: entry, 2: entry, 4: entry}, {3: "0003_x.sql"}), 3)
        self.assertEqual(mr.reserved_hold({1: entry, 2: entry, 5: entry}, {4: "0004_x.sql", 3: "0003_x.sql"}), 3)
        self.assertIsNone(mr.reserved_hold({1: entry, 2: entry}, {3: "0003_x.sql"}), "a reservation above the top holds nothing")
        self.assertIsNone(mr.reserved_hold({1: entry, 2: entry, 3: entry}, {}))
        # the registry as it ships: the lowest reserved version below a registered one, derived from both constants
        expected = min((v for v in migrations.RESERVED if v not in migrations.REGISTRY and v < max(migrations.REGISTRY)), default=None)
        self.assertEqual(mr.reserved_hold(), expected)
        self.assertIsNone(expected, "21 is registered below 0022_documents: the shipped registry holds nothing")

    def test_only_a_test_database_lifts_the_reserved_hold(self):
        # the command line never passes past_reserved, and no module of the package does
        self.assertNotIn("past_reserved", inspect.getsource(mr.main))
        runner = Path(inspect.getsourcefile(mr)).resolve()
        package = runner.parents[2]
        users = sorted(str(p.relative_to(package)) for p in package.rglob("*.py")
                       if "past_reserved" in p.read_text("utf-8") and p.resolve() != runner)
        self.assertEqual(users, [])
        self.assertEqual(inspect.signature(mr.Runner).parameters["past_reserved"].default, False)


class SnapshotFile(unittest.TestCase):
    def test_every_registered_version_has_a_declared_schema(self):
        data = mr.expected_snapshots()
        self.assertEqual(data["format"], schema_snapshot.FORMAT)
        self.assertEqual(data["server_major"], 16)
        self.assertEqual(sorted(map(int, data["versions"])), sorted(migrations.REGISTRY))
        for version, entry in data["versions"].items():
            self.assertEqual(entry["file"], migrations.REGISTRY[int(version)][0])
            self.assertEqual(set(entry["section_digests"]), set(schema_snapshot.SECTIONS))
            self.assertEqual(entry["digest"], schema_snapshot.digest_of(entry["section_digests"]))
        digests = [data["versions"][str(v)]["digest"] for v in sorted(migrations.REGISTRY)]
        self.assertEqual(len(set(digests)), len(digests), "every migration changes the declared schema")

    def test_the_snapshot_file_ships_in_the_package(self):
        self.assertTrue(files("relaybrain.foundation.postgres").joinpath("sql", mr.SNAPSHOTS_FILE).is_file())

    def test_ownership_and_privileges_are_not_part_of_the_structure(self):
        text = " ".join(schema_snapshot.QUERIES.values())
        for column in ("relowner", "relacl", "proowner", "proacl", "nspowner", "nspacl", "attacl"):
            self.assertNotIn(column, text)
        self.assertEqual(schema_snapshot.LEDGER_SCHEMA, "rb_migrations")

    def test_a_section_difference_is_named(self):
        a = {"section_digests": {name: "x" for name in schema_snapshot.SECTIONS}}
        b = {"section_digests": dict(a["section_digests"], columns="y", indexes="z")}
        self.assertEqual(schema_snapshot.differing_sections(a, b), ["columns", "indexes"])


class FixtureLedgerRows(unittest.TestCase):
    """The pre-runner fixture ledger is recognised only when its rows ARE registered migrations 1..N (DEV, S-B)."""

    def rows(self, through=8):
        return [(v, migrations.REGISTRY[v][1]) for v in range(1, through + 1)]

    def test_equal_rows_have_no_problem_in_any_order(self):
        self.assertEqual(mr.fixture_problems(self.rows(), 8), [])
        self.assertEqual(mr.fixture_problems(list(reversed(self.rows())), 8), [])

    def test_every_difference_is_named(self):
        rows = self.rows()
        cases = (
            (rows[:2] + [(3, "0" * 64)] + rows[3:], ["version 3 (0003_access.sql) has sha256 '" + "0" * 64 + "', the registry has "
                                                      + migrations.REGISTRY[3][1]]),
            (rows + [(9, migrations.REGISTRY[9][1])], ["version 9 is not one of 1..8"]),
            (rows[:7], ["version 8 is missing"]),
            (rows + [(1, rows[0][1])], ["version 1 is recorded twice"]),
            (rows + [(None, "a" * 64)], ["version None is not one of 1..8"]),
            (rows[:7] + [(8, None)], ["version 8 (" + migrations.REGISTRY[8][0] + ") has sha256 None, the registry has "
                                      + migrations.REGISTRY[8][1]]),
            ([], ["version %d is missing" % v for v in range(1, 9)]),
        )
        for given, expected in cases:
            with self.subTest(expected=expected[0]):
                self.assertEqual(mr.fixture_problems(given, 8), expected)

    def test_the_rows_are_compared_with_the_version_adopted_not_the_registry_top(self):
        self.assertEqual(mr.fixture_problems(self.rows(8), 7), ["version 8 is not one of 1..7"])
        self.assertEqual(mr.fixture_problems(self.rows(7), 7), [])

    def test_the_retired_name_is_fixed_and_outside_the_registered_snapshot(self):
        self.assertRegex("rb_fixture_migrations_retired_20261024t120000z", mr.RETIRED_FIXTURE)
        for bad in ("rb_fixture_migrations", "rb_fixture_migrations_retired_x; DROP", "rb_fixture_migrations_retired_20261024T120000Z"):
            self.assertIsNone(mr.RETIRED_FIXTURE.fullmatch(bad), bad)
        self.assertEqual(mr.LEDGER_SCHEMA, schema_snapshot.LEDGER_SCHEMA)
        self.assertNotIn("DROP", mr.RETIRED_STAMP_SQL.upper() + mr.FIXTURE_ROWS_SQL.upper())
        import re
        executed = re.findall(r'cursor\.execute\(f?"([^"]*)"', inspect.getsource(mr.Runner._retire_fixture_ledger))
        self.assertEqual(executed, ["ALTER TABLE {FIXTURE_LEDGER} RENAME TO {retired}",
                                    "ALTER TABLE public.{retired} SET SCHEMA {LEDGER_SCHEMA}"])
        self.assertEqual(mr.FIXTURE_LEDGER, "public.rb_fixture_migrations")


class RunnerSurface(unittest.TestCase):
    def test_the_lock_key_is_the_documented_derivation(self):
        derived = int.from_bytes(hashlib.sha256(b"relaybrain/migration-runner/v1").digest()[:8], "big", signed=True)
        self.assertEqual(mr.LOCK_KEY, derived)

    def test_no_api_accepts_caller_sql(self):
        for name, member in inspect.getmembers(mr.Runner, inspect.isfunction):
            if not name.startswith("_"):
                self.assertNotIn("sql", inspect.signature(member).parameters, name)
        self.assertEqual({n for n, _ in inspect.getmembers(mr.Runner, inspect.isfunction) if not n.startswith("_")},
                         {"status", "verify", "adopt", "upgrade"})

    def test_a_conninfo_carrying_a_password_is_refused_before_connecting(self):
        import contextlib
        import io
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = mr.main(["status", "--conninfo", "host=127.0.0.1 password=inline dbname=x"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(buffer.getvalue())["refused"], "conninfo must not carry a password; use --password-file")
        self.assertNotIn("inline", buffer.getvalue())

    def test_status_as_version_rejects_unregistered_or_non_status(self):
        from types import SimpleNamespace  # noqa: PLC0415
        runner = mr.Runner(SimpleNamespace(closed=False, autocommit=False, info=SimpleNamespace(transaction_status=SimpleNamespace(name="IDLE"))))
        with self.assertRaisesRegex(mr.MigrationRefused, "unregistered --as-version"):
            runner.status(as_version=999999)
        with self.assertRaisesRegex(mr.MigrationRefused, "unregistered --as-version"):
            runner.status(as_version=True)

    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX ownership rules")
    def test_password_file_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "pw")
            with open(path, "w") as handle:
                handle.write("s3cret\n")
            os.chmod(path, 0o600)
            self.assertEqual(mr._password(path), "s3cret")
            os.chmod(path, 0o640)
            with self.assertRaisesRegex(mr.MigrationRefused, "mode 0600"):
                mr._password(path)
            os.chmod(path, 0o600)
            link = os.path.join(tmp, "link")
            os.symlink(path, link)
            with self.assertRaises(OSError):
                mr._password(link)
            with open(path, "w") as handle:
                handle.write("one\ntwo\n")
            with self.assertRaisesRegex(mr.MigrationRefused, "one line"):
                mr._password(path)


if __name__ == "__main__":
    unittest.main()
