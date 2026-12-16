"""Migration runner and upgrade path on a real, disposable PostgreSQL 16 (default store N1).

Skipped unless RB_TEST_PG_DSN names a disposable server (tests/support/pg_live.py guards the parsed
target). Every test makes its own database and drops it.

migration_equality, as N1 reads it: the schema the runner leaves equals the schema the registry declares.
That is checked three ways here, each against a real database: the runner's own per-migration check
against `sql/schema-snapshots.json`; the committed snapshot file against a fresh derivation (registered
migrations applied directly, no runner); and a runner-built database against a directly-built one,
catalog section by catalog section, so the committed file is not the only oracle.

Every runner here except the reserved-hold test's passes past_reserved=True: these databases are disposable and never
receive the reserved migration, and they check the whole registry. The reserved-hold test runs the runner as the
command line does.
"""
import re
import threading
import time
import unittest
from types import MappingProxyType

from support import pg_live
from relaybrain.foundation.postgres import migration_runner as mr
from relaybrain.foundation.postgres import migrations, schema_snapshot

DSN = pg_live.dsn()
TOP = max(migrations.REGISTRY)
# The registered versions: 1..TOP except a version RESERVED for a migration not registered yet (migrations.RESERVED).
REGISTERED = sorted(migrations.REGISTRY)
COUNT = len(REGISTERED)
# A synthetic next version a drill registers for itself: above every registered AND reserved version (E854 reserves
# 24 for the proposed 0024_governor_basis_kind; a drill registering a reserved number is refused by the registry).
NEXT = max(set(migrations.REGISTRY) | set(migrations.RESERVED)) + 1


def raw_apply(connection, through, start=1):
    for version in [v for v in REGISTERED if start <= v <= through]:
        with connection.transaction():
            connection.execute(migrations.registered_migration(version).sql.decode("utf-8"))


def live_snapshot(connection):
    with connection.transaction():
        return schema_snapshot.snapshot(connection.cursor())


def ledger(connection):
    with connection.transaction():
        return connection.execute("SELECT version, filename, sha256, method, applied_at FROM rb_migrations.applied ORDER BY version").fetchall()


# The September hand-applied fixture ledger as the DEV base carries it (DEV stage receipt, stop S-B): versions
# 1..8 at the registry's sha256, nothing else.
FIXTURE_DDL = ("CREATE TABLE public.rb_fixture_migrations(version integer PRIMARY KEY,"
               " sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'))")
FIXTURE_ROWS = [(v, migrations.REGISTRY[v][1]) for v in range(1, 9)]
RETIRED = r"^rb_migrations\.rb_fixture_migrations_retired_[0-9]{8}t[0-9]{6}z$"


def fixture_state(connection):
    """(fixture still in public?, its rows, retired copies in rb_migrations, ledger table present?)."""
    with connection.transaction():
        public = connection.execute("SELECT to_regclass('public.rb_fixture_migrations') IS NOT NULL").fetchone()[0]
        rows = connection.execute("SELECT version, sha256 FROM public.rb_fixture_migrations ORDER BY version").fetchall() if public else None
        retired = [r[0] for r in connection.execute(
            "SELECT n.nspname::text||'.'||c.relname::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace"
            " WHERE c.relkind='r' AND c.relname::text LIKE 'rb\\_fixture\\_migrations\\_retired\\_%' ORDER BY 1").fetchall()]
        present = connection.execute("SELECT to_regclass('rb_migrations.applied') IS NOT NULL").fetchone()[0]
    return public, rows, retired, present


@unittest.skipUnless(DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class MigrationRunnerLive(unittest.TestCase):
    def setUp(self):
        self.dbs = []

    def tearDown(self):
        for db in self.dbs:
            db.drop()

    def database(self):
        db = pg_live.DisposableDatabase("rb_runner_")
        self.dbs.append(db)
        return db

    # ---- equality ----------------------------------------------------------------------------------

    def test_fresh_install_applies_every_registered_migration_and_equals_the_registry(self):
        db = self.database()
        with db.connect() as connection:
            result = mr.Runner(connection, past_reserved=True).upgrade()
            self.assertEqual(result["applied"], [migrations.REGISTRY[v][0] for v in sorted(migrations.REGISTRY)])
            self.assertEqual((result["previous"], result["version"]), (0, TOP))
            rows = ledger(connection)
            self.assertEqual([(r[0], r[1], r[2], r[3]) for r in rows],
                             [(v, *migrations.REGISTRY[v], "applied") for v in sorted(migrations.REGISTRY)])
            live = live_snapshot(connection)
            self.assertEqual(live["digest"], mr.expected_snapshots()["versions"][str(TOP)]["digest"])
            self.assertEqual(mr.Runner(connection, past_reserved=True).verify(), {"version": TOP, "verified": True})

    def test_committed_snapshots_equal_a_fresh_derivation_for_every_version(self):
        expected = mr.expected_snapshots()
        db = self.database()
        with db.connect() as connection:
            self.assertEqual(live_snapshot(connection)["server_major"], expected["server_major"])
            for version in REGISTERED:
                raw_apply(connection, version, start=version)
                live = live_snapshot(connection)
                entry = expected["versions"][str(version)]
                self.assertEqual(entry["file"], migrations.REGISTRY[version][0])
                self.assertEqual(live["section_digests"], entry["section_digests"], f"version {version}")
                self.assertEqual(live["digest"], entry["digest"])

    def test_runner_built_schema_equals_a_directly_built_schema_section_by_section(self):
        by_runner, direct = self.database(), self.database()
        with by_runner.connect() as a, direct.connect() as b:
            mr.Runner(a, past_reserved=True).upgrade()
            raw_apply(b, TOP)
            left, right = live_snapshot(a), live_snapshot(b)
            for name in schema_snapshot.SECTIONS:
                self.assertEqual(left["sections"][name], right["sections"][name], name)
            self.assertGreater(len(left["sections"]["relations"]), 20)
            # Negative control: the comparison sees a one-column difference and names its section.
            with b.transaction():
                b.execute("ALTER TABLE rb_jobs.outbox ADD COLUMN drift integer")
            drifted = live_snapshot(b)
            self.assertEqual(schema_snapshot.differing_sections(left, drifted), ["columns"])

    # ---- upgrade path ------------------------------------------------------------------------------

    def test_upgrade_path_from_a_base_migrated_without_the_runner(self):
        db = self.database()
        with db.connect() as connection:
            raw_apply(connection, 8)  # the shape of a base migrated by hand through the registry (1-8)
            with self.assertRaisesRegex(mr.MigrationRefused, "adopt the installed version first"):
                mr.Runner(connection, past_reserved=True).upgrade()
            with self.assertRaisesRegex(mr.SchemaMismatch, "registered version 7"):
                mr.Runner(connection, past_reserved=True).adopt(7)
            adopted = mr.Runner(connection, past_reserved=True).adopt(8)
            self.assertEqual(adopted["version"], 8)
            self.assertEqual([r[3] for r in ledger(connection)], ["adopted"] * 8)
            result = mr.Runner(connection, past_reserved=True).upgrade()
            self.assertEqual(result["applied"], [migrations.REGISTRY[v][0] for v in REGISTERED if v >= 9])
            self.assertEqual([r[3] for r in ledger(connection)], ["adopted"] * 8 + ["applied"] * (COUNT - 8))
            fresh = self.database()
            with fresh.connect() as other:
                mr.Runner(other, past_reserved=True).upgrade()
                self.assertEqual(live_snapshot(connection)["sections"], live_snapshot(other)["sections"])
            with self.assertRaisesRegex(mr.MigrationRefused, "already records applied migrations"):
                mr.Runner(connection, past_reserved=True).adopt(8)

    def test_adopt_refuses_a_drifted_base_and_names_the_section(self):
        db = self.database()
        with db.connect() as connection:
            raw_apply(connection, 8)
            with connection.transaction():
                connection.execute("DROP INDEX rb_lexical.lexical_entries_terms")
            with self.assertRaisesRegex(mr.SchemaMismatch, "indexes"):
                mr.Runner(connection, past_reserved=True).adopt(8)
            with connection.transaction():
                present = connection.execute("SELECT to_regclass('rb_migrations.applied')").fetchone()[0]
            self.assertIsNone(present, "a refused adoption leaves no ledger behind")

    # ---- the pre-runner fixture ledger (DEV stage stop S-B) -------------------------------------------

    def fixture_base(self, rows=None):
        """A base migrated 1..8 by hand that carries the fixture ledger (default: equal to the registry)."""
        db = self.database()
        connection = db.connect()
        self.addCleanup(connection.close)
        raw_apply(connection, 8)
        with connection.transaction():
            connection.execute(FIXTURE_DDL)
            for version, digest in (FIXTURE_ROWS if rows is None else rows):
                connection.execute("INSERT INTO public.rb_fixture_migrations VALUES(%s,%s)", (version, digest))
        return db, connection

    def test_status_as_version_checks_unledgered_base_read_only(self):
        db = self.database()
        with db.connect() as clean_conn:
            raw_apply(clean_conn, 8)
            clean_pre = mr.Runner(clean_conn, past_reserved=True).status(as_version=8)
            self.assertEqual((clean_pre["ledger"], clean_pre["as_version"], clean_pre["schema_matches"], clean_pre["fixture_ledger"]),
                             (False, 8, True, False))
        db2, connection = self.fixture_base()
        pre = mr.Runner(connection, past_reserved=True).status(as_version=8)
        self.assertEqual((pre["ledger"], pre["as_version"], pre["schema_matches"], pre["fixture_ledger"], pre["fixture_matches"]),
                         (False, 8, True, True, True))
        self.assertEqual(pre["pending"][0], migrations.REGISTRY[9][0])
        with connection.transaction():
            self.assertIsNone(connection.execute("SELECT to_regclass('rb_migrations.applied')").fetchone()[0])
            connection.execute("DROP INDEX rb_lexical.lexical_entries_terms")
        drifted = mr.Runner(connection, past_reserved=True).status(as_version=8)
        self.assertEqual((drifted["as_version"], drifted["schema_matches"]), (8, False))
        self.assertIn("indexes", drifted["mismatch"])

    def test_adopt_retires_an_equal_fixture_ledger_in_the_same_transaction(self):
        db, connection = self.fixture_base()
        self.assertTrue(mr.Runner(connection, past_reserved=True).status()["fixture_ledger"])
        result = mr.Runner(connection, past_reserved=True).adopt(8)
        retired = result["retired_fixture_ledger"]
        self.assertRegex(retired, RETIRED)
        public, rows, copies, present = fixture_state(connection)
        self.assertEqual((public, copies, present), (False, [retired], True))
        with connection.transaction():
            kept = connection.execute(f"SELECT version, sha256 FROM {retired} ORDER BY version").fetchall()
        self.assertEqual(kept, FIXTURE_ROWS, "retired by rename, never dropped or emptied")
        self.assertEqual([(r[0], r[1], r[2], r[3]) for r in ledger(connection)],
                         [(v, *migrations.REGISTRY[v], "adopted") for v in range(1, 9)])
        self.assertEqual(mr.Runner(connection, past_reserved=True).verify(), {"version": 8, "verified": True})
        upgraded = mr.Runner(connection, past_reserved=True).upgrade()
        self.assertEqual(upgraded["applied"], [migrations.REGISTRY[v][0] for v in REGISTERED if v >= 9])
        self.assertEqual(mr.Runner(connection, past_reserved=True).verify(), {"version": TOP, "verified": True})
        self.assertFalse(mr.Runner(connection, past_reserved=True).status()["fixture_ledger"])
        with connection.transaction():
            self.assertEqual(connection.execute(f"SELECT count(*) FROM {retired}").fetchone()[0], 8)

    def test_adopt_refuses_a_fixture_ledger_with_one_row_different_and_leaves_it_untouched(self):
        rows = list(FIXTURE_ROWS)
        rows[2] = (3, "0" * 64)
        db, connection = self.fixture_base(rows)
        with self.assertRaisesRegex(mr.MigrationRefused, r"fixture ledger public\.rb_fixture_migrations does not equal "
                                    r"registered migrations 1\.\.8: version 3 \(0003_access\.sql\) has sha256"):
            mr.Runner(connection, past_reserved=True).adopt(8)
        self.assertEqual(fixture_state(connection), (True, rows, [], False))

    def test_adopt_refuses_a_fixture_ledger_with_an_extra_row_and_leaves_it_untouched(self):
        rows = FIXTURE_ROWS + [(9, migrations.REGISTRY[9][1])]
        db, connection = self.fixture_base(rows)
        with self.assertRaisesRegex(mr.MigrationRefused, r"rb_fixture_migrations does not equal registered migrations "
                                    r"1\.\.8: version 9 is not one of 1\.\.8$"):
            mr.Runner(connection, past_reserved=True).adopt(8)
        self.assertEqual(fixture_state(connection), (True, rows, [], False))

    def test_adopt_refuses_a_fixture_ledger_with_a_missing_row_and_leaves_it_untouched(self):
        rows = FIXTURE_ROWS[:7]
        db, connection = self.fixture_base(rows)
        with self.assertRaisesRegex(mr.MigrationRefused, r"rb_fixture_migrations does not equal registered migrations "
                                    r"1\.\.8: version 8 is missing$"):
            mr.Runner(connection, past_reserved=True).adopt(8)
        self.assertEqual(fixture_state(connection), (True, rows, [], False))

    def test_adopt_refuses_a_fixture_ledger_of_another_shape_and_leaves_it_untouched(self):
        db, connection = self.fixture_base()
        with connection.transaction():
            connection.execute("ALTER TABLE public.rb_fixture_migrations ADD COLUMN note text")
        with self.assertRaisesRegex(mr.MigrationRefused, r"rb_fixture_migrations has columns version integer, sha256 text, "
                                    r"note text, not exactly version integer, sha256 text"):
            mr.Runner(connection, past_reserved=True).adopt(8)
        self.assertEqual(fixture_state(connection), (True, FIXTURE_ROWS, [], False))

    def test_adopt_refuses_a_fixture_ledger_owned_by_another_role_and_leaves_it_untouched(self):
        db, connection = self.fixture_base()
        other = "rb_fixture_other_" + db.name[-12:]
        with connection.transaction():
            connection.execute(f"CREATE ROLE {other} NOLOGIN")
            connection.execute(f"ALTER TABLE public.rb_fixture_migrations OWNER TO {other}")
        try:
            with self.assertRaisesRegex(mr.MigrationRefused, f"rb_fixture_migrations is owned by {other}, not by "):
                mr.Runner(connection, past_reserved=True).adopt(8)
            self.assertEqual(fixture_state(connection), (True, FIXTURE_ROWS, [], False))
        finally:
            with connection.transaction():
                connection.execute("ALTER TABLE public.rb_fixture_migrations OWNER TO CURRENT_USER")
                connection.execute(f"DROP ROLE {other}")

    def test_adopt_refuses_a_fixture_ledger_that_is_a_view_with_equal_rows_and_leaves_it_untouched(self):
        # DEV stage 2 review: the relkind guard. A VIEW of that name with exactly the registry's rows and the right
        # columns, owned by the runner's role, passes every other check; only "a plain table" refuses it.
        db = self.database()
        connection = db.connect()
        self.addCleanup(connection.close)
        raw_apply(connection, 8)
        values = ", ".join(f"({v}, '{d}')" for v, d in FIXTURE_ROWS)
        with connection.transaction():
            connection.execute("CREATE VIEW public.rb_fixture_migrations AS SELECT v::integer AS version, s::text AS sha256"
                               f" FROM (VALUES {values}) AS t(v, s)")
        with self.assertRaisesRegex(mr.MigrationRefused, r"^adopt: the pre-runner fixture ledger public\.rb_fixture_migrations "
                                    r"is not a plain table \(relkind v\)$"):
            mr.Runner(connection, past_reserved=True).adopt(8)
        public, rows, copies, present = fixture_state(connection)
        self.assertEqual((public, rows, copies, present), (True, FIXTURE_ROWS, [], False))
        with connection.transaction():
            kind = connection.execute("SELECT relkind::text FROM pg_catalog.pg_class"
                                      " WHERE oid=to_regclass('public.rb_fixture_migrations')").fetchone()[0]
            moved = connection.execute("SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n"
                                       " ON n.oid=c.relnamespace WHERE n.nspname='rb_migrations'"
                                       " AND c.relname::text LIKE 'rb\\_fixture\\_migrations\\_retired\\_%'").fetchone()[0]
        self.assertEqual((kind, moved), ("v", 0), "the view is still the view, in public, under its own name")

    def test_adopt_with_an_equal_fixture_ledger_on_a_drifted_base_rolls_the_retirement_back(self):
        db, connection = self.fixture_base()
        with connection.transaction():
            connection.execute("DROP INDEX rb_lexical.lexical_entries_terms")
        with self.assertRaisesRegex(mr.SchemaMismatch, "adopt: live schema differs from registered version 8 in: indexes$"):
            mr.Runner(connection, past_reserved=True).adopt(8)
        self.assertEqual(fixture_state(connection), (True, FIXTURE_ROWS, [], False),
                         "the retirement commits only together with the schema check and the ledger")

    def test_incremental_upgrades_and_a_second_run_is_a_no_op(self):
        db = self.database()
        with db.connect() as connection:
            self.assertEqual(len(mr.Runner(connection, past_reserved=True).upgrade(5)["applied"]), 5)
            self.assertEqual(len(mr.Runner(connection, past_reserved=True).upgrade(8)["applied"]), 3)
            self.assertEqual(len(mr.Runner(connection, past_reserved=True).upgrade()["applied"]), COUNT - 8)
            before = ledger(connection)
            again = mr.Runner(connection, past_reserved=True).upgrade()
            self.assertEqual((again["applied"], again["previous"], again["version"]), ([], TOP, TOP))
            self.assertEqual(ledger(connection), before, "a no-op run writes nothing")
            with self.assertRaisesRegex(mr.MigrationRefused, "below the applied version"):
                mr.Runner(connection, past_reserved=True).upgrade(3)

    def test_upgrade_refuses_to_build_on_a_drifted_installed_base(self):
        db = self.database()
        with db.connect() as connection:
            mr.Runner(connection, past_reserved=True).upgrade(8)
            with connection.transaction():
                connection.execute("ALTER TABLE rb_authority.deployments ALTER COLUMN issuer DROP NOT NULL")
            with self.assertRaisesRegex(mr.SchemaMismatch, "installed base: .*registered version 8 in: columns"):
                mr.Runner(connection, past_reserved=True).upgrade()
            self.assertEqual(len(ledger(connection)), 8, "nothing applied on a drifted base")

    # ---- a reserved gap holds what is above it ---------------------------------------------------------

    def test_a_registered_version_above_a_reserved_unregistered_one_is_held_until_it_is_registered(self):
        # A base at the version below the reserved one: an explicit target above it is refused by name and the default
        # run applies nothing above it, so registering the reserved migration later leaves no ledger gap (whose rule is
        # unchanged). The DD-1 review's probe 5. The shipped registry reserves nothing (0021 is registered below
        # 0022_documents), so this drill registers its own gap: TOP + 1 reserved, a test-registered TOP + 2 above it.
        self.assertIsNone(mr.reserved_hold(), "the shipped registry holds nothing")
        hold = TOP + 1
        reserved_name = f"{hold:04d}_reserved_probe.sql"
        name = f"{TOP + 2:04d}_above_reserved_probe.sql"
        sql = b"CREATE TABLE rb_jobs.above_reserved_probe(id integer);"
        registry = dict(migrations.REGISTRY)
        registry[TOP + 2] = (name, "e" * 64)

        def load(version):
            if version == TOP + 2:
                return migrations.RegisteredMigration(version, sql, "e" * 64)
            return migrations.registered_migration(version)
        scratch = self.database()  # the declared schema of the extra version, derived, not written down
        with scratch.connect() as connection:
            raw_apply(connection, TOP)
            with connection.transaction():
                connection.execute(sql.decode("utf-8"))
            probe = live_snapshot(connection)
        declared = mr.expected_snapshots()
        snapshots = dict(declared, versions=dict(declared["versions"], **{str(TOP + 2): {
            "file": name, "digest": probe["digest"], "section_digests": probe["section_digests"]}}))

        def runner(connection, **kwargs):
            return mr.Runner(connection, registry=registry, load=load, snapshots=snapshots, **kwargs)
        shipped = migrations.RESERVED
        migrations.RESERVED = MappingProxyType({hold: reserved_name})
        try:
            self.assertEqual(mr.reserved_hold(registry), hold)
            below = TOP
            before = max(v for v in REGISTERED if v < below)
            above = [name]
            db = self.database()
            with db.connect() as connection:
                runner(connection).upgrade(before)
                first = runner(connection).upgrade()            # stops at the gap: applies what is below it, nothing above
                self.assertEqual((first["applied"], first["version"]), ([migrations.REGISTRY[below][0]], below))
                self.assertEqual((first["held"], first["held_by_reserved"]), (above, reserved_name))
                for target in [v for v in sorted(registry) if v > hold]:
                    with self.assertRaisesRegex(mr.MigrationRefused, rf"^upgrade: version {hold} \({re.escape(reserved_name)}\) is reserved"
                                                rf" and not registered; no registered version above it is applied before it \(target {target}\)$"):
                        runner(connection).upgrade(target)
                again = runner(connection).upgrade()
                self.assertEqual((again["applied"], again["version"], again["held"]), ([], below, above))
                status = runner(connection).status()
                self.assertEqual((status["version"], status["pending"], status["held"], status["held_by_reserved"]),
                                 (below, [], above, reserved_name))
                rows = [{"version": r[0], "filename": r[1], "sha256": r[2]} for r in ledger(connection)]
                self.assertEqual([r["version"] for r in rows], [v for v in REGISTERED if v <= below])
                with connection.transaction():
                    self.assertIsNone(connection.execute("SELECT to_regclass('rb_jobs.above_reserved_probe')").fetchone()[0])
            registered_later = dict(registry)
            registered_later[hold] = (reserved_name, "0" * 64)
            self.assertEqual(mr.check_ledger(rows, registered_later), below, "the reserved migration is not stranded")
            # a base already past the gap (built here with the hold lifted) is left as it is: nothing applied, no error
            past = self.database()
            with past.connect() as connection:
                runner(connection, past_reserved=True).upgrade()
                result = runner(connection).upgrade()
                self.assertEqual((result["applied"], result["version"], "held" in result), ([], TOP + 2, False))
        finally:
            migrations.RESERVED = shipped

    # ---- refusals by name ------------------------------------------------------------------------------

    def test_refuses_an_edited_applied_migration_by_name(self):
        db = self.database()
        with db.connect() as connection:
            mr.Runner(connection, past_reserved=True).upgrade(8)
            with connection.transaction():
                connection.execute("UPDATE rb_migrations.applied SET sha256=repeat('0',64) WHERE version=3")
            for call in (lambda: mr.Runner(connection, past_reserved=True).upgrade(), lambda: mr.Runner(connection, past_reserved=True).verify(),
                         lambda: mr.Runner(connection, past_reserved=True).status()):
                with self.assertRaisesRegex(mr.MigrationRefused, "edited applied migration: 0003_access.sql"):
                    call()
            self.assertEqual(len(ledger(connection)), 8)

    def test_refuses_an_unknown_applied_migration_by_name(self):
        db = self.database()
        with db.connect() as connection:
            mr.Runner(connection, past_reserved=True).upgrade()
            with connection.transaction():
                connection.execute("INSERT INTO rb_migrations.applied(version,filename,sha256,method) VALUES(%s,%s,%s,'applied')",
                                   (TOP + 1, f"{TOP + 1:04d}_foreign.sql", "a" * 64))
            with self.assertRaisesRegex(mr.MigrationRefused, f"unknown applied migration: {TOP + 1:04d}_foreign.sql"):
                mr.Runner(connection, past_reserved=True).upgrade()
            with connection.transaction():
                connection.execute("DELETE FROM rb_migrations.applied WHERE version=%s", (TOP + 1,))
                connection.execute("UPDATE rb_migrations.applied SET filename='0002_renamed.sql' WHERE version=2")
            with self.assertRaisesRegex(mr.MigrationRefused, "unknown applied migration: 0002_renamed.sql"):
                mr.Runner(connection, past_reserved=True).upgrade()

    def test_a_failing_migration_rolls_back_whole_and_is_named(self):
        db = self.database()
        broken = dict(migrations.REGISTRY)
        broken[NEXT] = (f"{NEXT:04d}_broken.sql", "b" * 64)

        def load(version):
            if version == NEXT:
                sql = b"CREATE TABLE rb_jobs.half_done(id integer); SELECT 1/0;"
                return migrations.RegisteredMigration(version, sql, "b" * 64)
            return migrations.registered_migration(version)
        with db.connect() as connection:
            mr.Runner(connection, past_reserved=True).upgrade()
            with self.assertRaisesRegex(mr.MigrationFailed, f"{NEXT:04d}_broken.sql: DivisionByZero"):
                mr.Runner(connection, past_reserved=True, registry=broken, load=load).upgrade()
            with connection.transaction():
                self.assertIsNone(connection.execute("SELECT to_regclass('rb_jobs.half_done')").fetchone()[0])
            self.assertEqual(len(ledger(connection)), COUNT)

    def test_a_migration_whose_result_is_not_the_declared_schema_is_rolled_back(self):
        db = self.database()
        extended = dict(migrations.REGISTRY)
        extended[NEXT] = (f"{NEXT:04d}_undeclared.sql", "c" * 64)
        sql = b"CREATE TABLE rb_jobs.undeclared(id integer PRIMARY KEY);"

        def load(version):
            if version == NEXT:
                return migrations.RegisteredMigration(version, sql, "c" * 64)
            return migrations.registered_migration(version)
        declared = mr.expected_snapshots()
        wrong = dict(declared, versions=dict(declared["versions"], **{str(NEXT): declared["versions"][str(TOP)]}))
        with db.connect() as connection:
            mr.Runner(connection, past_reserved=True).upgrade()
            with self.assertRaisesRegex(mr.SchemaMismatch, f"no registered schema snapshot for version {NEXT}"):
                mr.Runner(connection, past_reserved=True, registry=extended, load=load).upgrade()
            with self.assertRaisesRegex(mr.SchemaMismatch, f"{NEXT:04d}_undeclared.sql: live schema differs from registered version {NEXT} in: .*relations"):
                mr.Runner(connection, past_reserved=True, registry=extended, load=load, snapshots=wrong).upgrade()
            with connection.transaction():
                self.assertIsNone(connection.execute("SELECT to_regclass('rb_jobs.undeclared')").fetchone()[0])
            self.assertEqual(len(ledger(connection)), COUNT)

    def test_runs_only_as_the_owner_of_the_registered_schemas(self):
        db = self.database()
        with db.connect() as connection:
            mr.Runner(connection, past_reserved=True).upgrade(3)
            with connection.transaction():
                connection.execute("CREATE ROLE rb_runner_other_" + db.name[-12:] + " NOLOGIN")
                connection.execute("ALTER SCHEMA rb_access OWNER TO rb_runner_other_" + db.name[-12:])
            try:
                with self.assertRaisesRegex(mr.MigrationRefused, "registered schemas are owned by"):
                    mr.Runner(connection, past_reserved=True).upgrade()
            finally:
                with connection.transaction():
                    connection.execute("ALTER SCHEMA rb_access OWNER TO CURRENT_USER")
                    connection.execute("DROP ROLE rb_runner_other_" + db.name[-12:])

    # ---- concurrency -------------------------------------------------------------------------------

    def race(self, db, runners, make=None):
        make = make or (lambda connection: mr.Runner(connection, lock_timeout=120, past_reserved=True))
        connections = [db.connect() for _ in range(runners)]
        barrier = threading.Barrier(runners, timeout=60)
        results = [None] * runners

        def run(index):
            try:
                barrier.wait()
                results[index] = ("ok", make(connections[index]).upgrade())
            except BaseException as error:  # recorded and asserted on
                results[index] = ("err", error)
        threads = [threading.Thread(target=run, args=(i,), daemon=True) for i in range(runners)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(300)
        for connection in connections:
            connection.close()
        self.assertTrue(all(r is not None for r in results), "a runner did not finish")
        return results

    def test_two_runners_race_one_applies_the_other_waits_and_does_nothing(self):
        for runners in (2, 8):
            with self.subTest(runners=runners):
                db = self.database()
                results = self.race(db, runners)
                self.assertEqual([r for r in results if r[0] == "err"], [])
                applied = [r[1]["applied"] for r in results]
                self.assertEqual(sorted(len(a) for a in applied), [0] * (runners - 1) + [COUNT])
                with db.connect() as connection:
                    self.assertEqual([r[0] for r in ledger(connection)], REGISTERED)
                    self.assertEqual(live_snapshot(connection)["digest"], mr.expected_snapshots()["versions"][str(TOP)]["digest"])

    def test_runners_racing_over_a_slow_migration_apply_it_exactly_once(self):
        # The race above starts on a fresh database, where nothing guarantees how long the runners overlap.
        # Here the overlap is forced: an installed base at the top version and one more (test-registered)
        # migration that sleeps one second before a non-idempotent CREATE TABLE. Without the lock every runner reads the same ledger version and
        # applies it, and all but one fail; with the lock one applies and the others wait on the lock, then no-op.
        sql = b"SELECT pg_sleep(1); CREATE TABLE rb_jobs.slow_probe(id integer);"
        name = f"{NEXT:04d}_slow_probe.sql"
        slow = dict(migrations.REGISTRY)
        slow[NEXT] = (name, "d" * 64)

        def load(version):
            if version == NEXT:
                return migrations.RegisteredMigration(version, sql, "d" * 64)
            return migrations.registered_migration(version)
        scratch = self.database()  # the declared schema of the extra version, derived, not written down
        with scratch.connect() as connection:
            raw_apply(connection, TOP)
            with connection.transaction():
                connection.execute(sql.decode("utf-8"))
            probe = live_snapshot(connection)
        declared = mr.expected_snapshots()
        snapshots = dict(declared, versions=dict(declared["versions"], **{str(NEXT): {
            "file": name, "digest": probe["digest"], "section_digests": probe["section_digests"]}}))
        for runners in (2, 4):
            with self.subTest(runners=runners):
                db = self.database()
                with db.connect() as connection:
                    mr.Runner(connection, past_reserved=True).upgrade()
                results = self.race(db, runners, lambda c: mr.Runner(c, lock_timeout=120, past_reserved=True, registry=slow, load=load, snapshots=snapshots))
                self.assertEqual([r[1] for r in results if r[0] == "err"], [])
                outcomes = sorted((r[1]["applied"] for r in results), key=len)
                self.assertEqual(outcomes, [[]] * (runners - 1) + [[name]])
                waited = [r[1]["lock_wait_seconds"] for r in results if not r[1]["applied"]]
                self.assertTrue(all(w > 0.5 for w in waited), f"the no-op runners waited on the lock: {waited}")
                with db.connect() as connection:
                    self.assertEqual([r[0] for r in ledger(connection)], REGISTERED + [NEXT])

    def test_a_second_runner_blocks_on_the_lock_and_proceeds_after_release(self):
        db = self.database()
        with db.connect(autocommit=True) as holder, db.connect() as connection:
            holder.execute("SELECT pg_advisory_lock(%s)", (mr.LOCK_KEY,))
            outcome = {}
            thread = threading.Thread(target=lambda: outcome.setdefault("r", mr.Runner(connection, lock_timeout=60, past_reserved=True).upgrade()), daemon=True)
            thread.start()
            deadline = time.monotonic() + 10
            waiting = 0
            key_hi, key_lo = (mr.LOCK_KEY >> 32) & 0xFFFFFFFF, mr.LOCK_KEY & 0xFFFFFFFF
            while time.monotonic() < deadline and not waiting:
                waiting = holder.execute(
                    "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND classid=%s::bigint::oid AND objid=%s::bigint::oid",
                    (key_hi, key_lo)).fetchone()[0]
                time.sleep(0.05)
            self.assertEqual(waiting, 1, "the runner must wait on the migration lock")
            with db.connect() as probe, probe.transaction():
                self.assertIsNone(probe.execute("SELECT to_regclass('rb_migrations.applied')").fetchone()[0], "nothing ran while blocked")
            holder.execute("SELECT pg_advisory_unlock(%s)", (mr.LOCK_KEY,))
            thread.join(120)
            self.assertEqual(len(outcome["r"]["applied"]), COUNT)
            self.assertGreater(outcome["r"]["lock_wait_seconds"], 0.05)

    def test_lock_timeout_refuses_without_applying(self):
        db = self.database()
        with db.connect(autocommit=True) as holder, db.connect() as connection:
            holder.execute("SELECT pg_advisory_lock(%s)", (mr.LOCK_KEY,))
            with self.assertRaises(mr.MigrationLockTimeout):
                mr.Runner(connection, lock_timeout=0.5).upgrade()
            holder.execute("SELECT pg_advisory_unlock(%s)", (mr.LOCK_KEY,))
            with connection.transaction():
                self.assertIsNone(connection.execute("SELECT to_regclass('rb_migrations.applied')").fetchone()[0])

    def test_optional_codemap_extension_allows_upgrade_while_blocking_other_drift(self):
        db = self.database()
        with db.connect() as connection:
            upgraded_base = mr.Runner(connection, past_reserved=True).upgrade(target=37)
            self.assertEqual(upgraded_base["version"], 37)
            with connection.transaction():
                connection.execute(
                    """
                    CREATE SCHEMA rb_codemap;
                    CREATE TYPE rb_codemap.sync_state AS ENUM ('pending', 'ready');
                    CREATE TABLE rb_codemap.repositories (
                        id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        slug text NOT NULL CHECK (length(slug) > 0),
                        state rb_codemap.sync_state NOT NULL DEFAULT 'pending'
                    );
                    CREATE INDEX codemap_repos_slug_idx ON rb_codemap.repositories (slug);
                    ALTER TABLE rb_codemap.repositories ENABLE ROW LEVEL SECURITY;
                    CREATE POLICY codemap_repo_read ON rb_codemap.repositories FOR SELECT USING (true);
                    CREATE FUNCTION rb_codemap.slice_head_guard() RETURNS trigger
                    LANGUAGE plpgsql SET search_path = pg_catalog AS $f$
                    BEGIN
                        RETURN NEW;
                    END
                    $f$;
                    CREATE TRIGGER codemap_slice_head_guard
                        BEFORE INSERT OR UPDATE ON rb_publication.heads
                        FOR EACH ROW EXECUTE FUNCTION rb_codemap.slice_head_guard();
                    """
                )
            status = mr.Runner(connection, past_reserved=True).status()
            self.assertEqual(status["version"], 37)
            self.assertTrue(status["schema_matches"])
            upgraded_top = mr.Runner(connection, past_reserved=True).upgrade()
            self.assertEqual(upgraded_top["previous"], 37)
            self.assertEqual(upgraded_top["version"], TOP)
            self.assertEqual(
                upgraded_top["applied"],
                [migrations.REGISTRY[v][0] for v in REGISTERED if v > 37],
            )
            self.assertEqual(mr.Runner(connection, past_reserved=True).verify(), {"version": TOP, "verified": True})

            # Negative control 1: non-codemap trigger on rb_publication.heads still fails closed.
            with connection.transaction():
                connection.execute(
                    """
                    CREATE TRIGGER rogue_head_guard
                        BEFORE INSERT ON rb_publication.heads
                        FOR EACH ROW EXECUTE FUNCTION rb_publication.codemap_head_reserve();
                    """
                )
            with self.assertRaisesRegex(mr.SchemaMismatch, "triggers"):
                mr.Runner(connection, past_reserved=True).verify()
            with connection.transaction():
                connection.execute("DROP TRIGGER rogue_head_guard ON rb_publication.heads;")

            # Negative control 2: same trigger name bound to a non-codemap function still fails closed.
            with connection.transaction():
                connection.execute(
                    """
                    DROP TRIGGER codemap_slice_head_guard ON rb_publication.heads;
                    CREATE TRIGGER codemap_slice_head_guard
                        BEFORE INSERT ON rb_publication.heads
                        FOR EACH ROW EXECUTE FUNCTION rb_publication.codemap_head_reserve();
                    """
                )
            with self.assertRaisesRegex(mr.SchemaMismatch, "triggers"):
                mr.Runner(connection, past_reserved=True).verify()
            with connection.transaction():
                connection.execute("DROP TRIGGER codemap_slice_head_guard ON rb_publication.heads;")

            # Negative control 3: unrelated schema drift still fails closed.
            with connection.transaction():
                connection.execute("CREATE SCHEMA rb_rogue;")
            with self.assertRaisesRegex(mr.SchemaMismatch, "schemas"):
                mr.Runner(connection, past_reserved=True).verify()


if __name__ == "__main__":
    unittest.main()
