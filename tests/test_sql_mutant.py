"""Function-level mutants are built from the definition the built database runs (scripts/sql_mutant.py).

A later registered migration can replace a function an earlier one defined (0017_notes replaces three functions of
0014's erasure path). A mutant built from the replaced definition puts back an old function, and its suite then goes
red for that reason instead of the guard the mutant removed: the proof passes while proving nothing about the code
that runs. These pure tests (no database) hold the rule for every SQL mutant of scripts/erasure_mutation_proof.py and
show the refusal on a synthetic later migration, so a migration that replaces a function again cannot leave a proof
building from the old one unnoticed.
"""
import importlib.util
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def load(name):
    sys.path.insert(0, str(SCRIPTS))
    try:
        spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + ".py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(SCRIPTS))


sql_mutant = load("sql_mutant")
proof = load("erasure_mutation_proof")


def last_file_defining(name):
    """Independent of sql_mutant: the last registered file, by version, that creates or replaces <name>."""
    registry = json.loads((sql_mutant.SQL_DIR / "registry.json").read_text("utf-8"))
    pattern = re.compile(r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+" + re.escape(name) + r"\s*\(", re.I)
    found = None
    for key in sorted(registry, key=int):
        if pattern.search((sql_mutant.SQL_DIR / registry[key]["file"]).read_text("utf-8")):
            found = registry[key]["file"]
    return found


class ErasureProofSources(unittest.TestCase):
    def test_every_sql_mutant_is_built_from_the_last_registered_definition_of_its_function(self):
        seen = 0
        for mid, _, edits, _, _ in proof.MUTANTS:
            with self.subTest(mutant=mid):
                mutated, sources = proof.build(edits)    # raises if an anchor is gone or a source is replaced
                for name, source in sources.items():
                    self.assertEqual(source, last_file_defining(name), name)
                    seen += 1
                sql = "".join(out for key, out in mutated.items() if key in proof.SQL_KEYS)
                for name in re.findall(r"CREATE OR REPLACE FUNCTION ([a-z_]+\.[a-z_]+)\(", sql):
                    self.assertIn(name, sources)
        self.assertGreater(seen, 30)

    def test_every_registered_migration_is_hashed_around_every_mutant(self):
        registry = json.loads((sql_mutant.SQL_DIR / "registry.json").read_text("utf-8"))
        self.assertEqual([p.name for p in proof.SQL_FILES], [registry[k]["file"] for k in sorted(registry, key=int)])


class OtherProofSources(unittest.TestCase):
    """The rollback and vector proofs name their migration; it must be the last one defining each mutated function."""

    def test_the_rollback_verifier_proof_mutates_the_last_registered_definitions(self):
        rollback = load("rollback_verifier_mutation_proof")
        functions = {function for _, _, function, _, _ in rollback.MUTANTS}
        self.assertTrue(functions)
        for function in sorted(functions):
            self.assertEqual(rollback.MIGRATION.name, last_file_defining(function), function)

    def test_the_vector_proof_mutates_the_last_registered_definition(self):
        # Read, not imported: that script puts src/ on sys.path, which would shadow the installed wheel here.
        text = (SCRIPTS / "vector_mutation_proof.py").read_text("utf-8")
        function = re.search(r'^FUNCTION = "([a-z_.]+)"', text, re.M).group(1)
        migration = re.search(r'^MIGRATION = .*"(\d{4}_[a-z_]+\.sql)"', text, re.M).group(1)
        self.assertEqual(migration, last_file_defining(function))
        self.assertIn("sql_mutant.require_latest(MIGRATION, FUNCTION)", text)


class LaterMigrationReplacesAFunction(unittest.TestCase):
    """The negative control: a synthetic registry whose second migration replaces the first's function."""

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.dir = Path(self.scratch.name)
        (self.dir / "0001_a.sql").write_text(
            "CREATE FUNCTION rb_x.f() RETURNS int LANGUAGE plpgsql AS $f$\nBEGIN\n IF old_guard THEN RAISE; END IF;\n"
            " RETURN 1;\nEND $f$;\nCREATE FUNCTION rb_x.g() RETURNS int LANGUAGE sql AS $f$ SELECT 2 $f$;\n", "utf-8")
        (self.dir / "0002_b.sql").write_text(
            "CREATE OR REPLACE FUNCTION rb_x.f() RETURNS int LANGUAGE plpgsql AS $f$\nBEGIN\n IF new_guard THEN RAISE; END IF;\n"
            " RETURN 1;\nEND $f$;\n", "utf-8")
        (self.dir / "registry.json").write_text(json.dumps({"1": {"file": "0001_a.sql"}, "2": {"file": "0002_b.sql"}}), "utf-8")
        self.migrations = sql_mutant.registered(self.dir)
        self.addCleanup(self.scratch.cleanup)

    def test_the_last_definer_is_the_later_migration(self):
        self.assertEqual(sql_mutant.latest_definer("rb_x.f", self.migrations).name, "0002_b.sql")
        self.assertEqual(sql_mutant.latest_definer("rb_x.g", self.migrations).name, "0001_a.sql")

    def test_a_mutant_from_the_replaced_definition_is_refused(self):
        with self.assertRaisesRegex(ValueError, "rb_x.f is replaced by 0002_b.sql"):
            sql_mutant.mutate(self.dir / "0001_a.sql", "rb_x.f", ((" IF old_guard", " IF false"),), self.migrations)
        with self.assertRaisesRegex(ValueError, "replaced by 0002_b.sql"):
            sql_mutant.require_latest(self.dir / "0001_a.sql", "rb_x.f", self.migrations)

    def test_an_anchor_left_only_in_the_replaced_definition_is_refused(self):
        with self.assertRaisesRegex(ValueError, r"latest registered definitions \(none; in the files: 0001_a.sql\)"):
            sql_mutant.mutate_latest(((" IF old_guard", " IF false"),), self.migrations)

    def test_an_anchor_of_the_latest_definition_mutates_it(self):
        sql, sources = sql_mutant.mutate_latest(((" IF new_guard", " IF false"),), self.migrations)
        self.assertEqual({k: v.name for k, v in sources.items()}, {"rb_x.f": "0002_b.sql"})
        self.assertTrue(sql.startswith("CREATE OR REPLACE FUNCTION rb_x.f()"))
        self.assertIn(" IF false THEN", sql)
        self.assertNotIn("old_guard", sql)

    def test_a_function_no_later_migration_replaces_still_mutates_from_its_own(self):
        sql, sources = sql_mutant.mutate_latest((("SELECT 2", "SELECT 3"),), self.migrations)
        self.assertEqual(sources["rb_x.g"].name, "0001_a.sql")
        self.assertIn("SELECT 3", sql)


if __name__ == "__main__":
    unittest.main()
