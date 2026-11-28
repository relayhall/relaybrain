"""Pure checks of migration 0015, the rollback reconciliation verifier (no database; live: test_rollback_verifier_live.py).

0011 is never edited: 0015 relaxes its CHECK by name and replaces it with three guards; the verifier is the only writer of
reconciled=true and of the verification journal; every function pins its search_path; nothing is granted in the
migration; the checks of docs/rollback-verifier.md appear in the order the document gives.
"""
import re
import unittest
from pathlib import Path

from relaybrain.foundation.postgres import migrations

SQL = Path(__file__).resolve().parent.parent / "src" / "relaybrain" / "foundation" / "postgres" / "sql"
TEXT = (SQL / "0015_rollback_verifier.sql").read_text("utf-8")
CODE = re.sub(r"--[^\n]*", "", TEXT)


def body(name):
    start = TEXT.index("FUNCTION " + name + "(")
    return TEXT[start:TEXT.index("$f$;", TEXT.index("AS $f$", start) + 6)]


class Migration0015(unittest.TestCase):
    def test_registered_after_0014_and_0011_unchanged(self):
        self.assertEqual(migrations.REGISTRY[15][0], "0015_rollback_verifier.sql")
        self.assertEqual(migrations.registered_migration(15).sql, (SQL / "0015_rollback_verifier.sql").read_bytes())
        self.assertEqual(migrations.registered_migration(11).sha256, migrations.REGISTRY[11][1])
        self.assertIn("CONSTRAINT rollback_preparations_unverified_at_0011 CHECK(reconciled=false)",
                      (SQL / "0011_generations.sql").read_text("utf-8"))

    def test_the_0011_check_is_relaxed_by_name_and_its_guards_take_its_place(self):
        self.assertEqual(re.findall(r"ALTER TABLE [^;]*;", CODE),
                         ["ALTER TABLE rb_model.rollback_preparations DROP CONSTRAINT rollback_preparations_unverified_at_0011;"])
        self.assertIn("CREATE TRIGGER rollback_preparation_insert_guard BEFORE INSERT ON rb_model.rollback_preparations", CODE)
        self.assertIn("IF NEW.reconciled IS DISTINCT FROM false THEN", body("rb_model.preparation_insert_guard"))
        update = body("rb_model.immutable_preparation")
        self.assertIn("CREATE OR REPLACE FUNCTION rb_model.immutable_preparation()", TEXT)
        self.assertIn("OLD.reconciled=false AND NEW.reconciled=true", update)
        self.assertIn("v.verified_xid=pg_current_xact_id()", update)
        self.assertIn("RAISE EXCEPTION 'rollback preparations are append only'", update)   # the 0011 message
        self.assertIn("CREATE TRIGGER rollback_activation_guard BEFORE UPDATE OF status ON rb_model.processing_generations", CODE)
        activation = body("rb_model.rollback_activation_guard")
        self.assertIn("OLD.status='retired' AND NEW.status='active'", activation)
        self.assertIn("v.verified_xid=pg_current_xact_id()", activation)

    def test_only_the_verifier_writes_the_flag_and_the_journal(self):
        writes = re.findall(r"\b(INSERT INTO|UPDATE) (rb_[a-z_]+\.[a-z_]+)", CODE)
        self.assertEqual(writes, [("INSERT INTO", "rb_model.rollback_verifications"), ("UPDATE", "rb_model.rollback_preparations")])
        verifier = body("rb_model.verify_rollback")
        for write in ("INSERT INTO rb_model.rollback_verifications", "UPDATE rb_model.rollback_preparations SET reconciled=true"):
            self.assertIn(write, verifier)
        self.assertNotRegex(CODE, r"(?i)\bGRANT\b")
        self.assertNotRegex(CODE, r"(?i)\bDELETE FROM\b")

    def test_every_function_pins_its_search_path_and_loses_public_execute(self):
        functions = re.findall(r"CREATE (?:OR REPLACE )?FUNCTION (rb_model\.[a-z_]+)\(", TEXT)
        self.assertEqual(sorted(functions), sorted(["rb_model.immutable_verification", "rb_model.preparation_insert_guard",
                                                    "rb_model.immutable_preparation", "rb_model.rollback_activation_guard",
                                                    "rb_model.verify_rollback"]))
        for name in functions:
            self.assertIn("SET search_path=pg_catalog AS $f$", body(name), name)
        revoke = [s for s in CODE.split(";") if "REVOKE ALL ON FUNCTION" in s][0]
        for name in functions:
            self.assertIn(name + "(", revoke)
        self.assertIn("LANGUAGE plpgsql SECURITY DEFINER", body("rb_model.verify_rollback"))
        self.assertIn("LANGUAGE plpgsql SECURITY DEFINER", body("rb_model.rollback_activation_guard"))

    def test_the_checks_run_in_the_documented_order_under_row_locks(self):
        verifier = body("rb_model.verify_rollback")
        order = ["-- R1", "FROM rb_model.rollback_preparations WHERE deployment_id=p_deployment AND id=p_preparation FOR UPDATE",
                 "-- R2", "FROM rb_model.generation_heads WHERE deployment_id=p_deployment FOR UPDATE", "-- R3", "-- R4", "-- R5",
                 "-- R6", "-- R7", "-- R8", "-- R9", "INSERT INTO rb_model.rollback_verifications"]
        positions = [verifier.index(marker) for marker in order]
        self.assertEqual(positions, sorted(positions))
        docs = (Path(__file__).resolve().parent.parent / "docs" / "rollback-verifier.md").read_text("utf-8")
        for check in ("R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9"):
            self.assertIn("| " + check + " |", docs)


if __name__ == "__main__":
    unittest.main()
