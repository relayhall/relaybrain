"""Fixed-registry migration runner and upgrade path (default store N1, design section 7.3).

Only the registered migrations run: `migrations.registered_migration` supplies the exact, hash-verified
bytes for each version of `migrations.REGISTRY`, in version order. There is no API for arbitrary SQL.

- **One runner at a time.** The runner holds a session advisory lock (`LOCK_KEY`) for its whole run. A
  second runner waits for it (bounded by `lock_timeout`), then re-reads the ledger and finds nothing left
  to do. The lock is the guard; the migration owner's `CONNECTION LIMIT 1` is an additional brake, not
  the mechanism.
- **Applied-version ledger** `rb_migrations.applied`, keyed by version and by filename, carrying the
  sha256 the registry had when the row was written. Before doing anything the runner refuses, by name:
  a ledger row whose version or filename the registry does not know ("unknown applied migration"), a row
  whose sha256 differs from the registry ("edited applied migration"), and a ledger with a gap.
- **Each migration is one transaction**: the migration bytes, then the schema check, then the ledger
  row; a failure rolls all three back and names the file.
- **Schema equality.** `sql/schema-snapshots.json` records the catalog digest of a fresh database after
  registered migrations 1..N, for every N (`schema_snapshot`). The runner refuses to build on an
  installed base whose live schema differs from the snapshot of its ledger version, and refuses to commit
  a migration whose result differs from the snapshot of that version.
- **Upgrade path.** On an installed base, `upgrade` applies every registered version above the ledger's
  highest, in order. A base migrated before the runner existed (no ledger, schema at version N) is first
  `adopt`ed: the live schema must equal the snapshot of version N exactly, and the ledger then records
  1..N with method 'adopted'. A new migration `00NN_*.sql` ships with its registry entry, its snapshot
  digest and its role provisioning (docs/migration-runner.md).
- **A reserved gap holds what is above it.** A version RESERVED for a migration that is not registered yet
  (`migrations.RESERVED`) must be applied before any registered version above it: a base that applied the
  later one first would strand the reserved one as a ledger gap once it is registered. So `upgrade` stops
  at the lowest such gap (it applies every version below it and reports the ones it holds back), an
  explicit `--target` above it is refused naming the reserved version, and `status` plans only what is
  below it. `past_reserved=True` lifts the hold for a disposable test database only; the command line
  never sets it.
- **The pre-runner fixture ledger.** A base built by hand before the runner existed may carry the table
  `public.rb_fixture_migrations(version integer, sha256 text)` that recorded those hand applications.
  `adopt` recognises it ONLY when it is a plain table owned by the runner's role, has exactly those two
  columns, and its rows are exactly versions 1..N at the registry's sha256 (no other row). Then, in the
  same transaction as the schema check and the ledger rows, it is retired: renamed to
  `rb_fixture_migrations_retired_<UTC>` and moved into the ledger schema `rb_migrations` (outside the
  registered schema snapshot), never dropped and its rows never deleted. Anything else about it refuses
  by name and leaves it untouched.
- **One owner.** The runner refuses to run as a role other than the owner of the registered schemas that
  already exist, so a later migration never creates objects under a second owner.

The caller supplies an open psycopg connection (not autocommit, idle); the runner owns its transactions
on it and releases the lock before returning. Nothing here reads a password, a file outside the package,
or the network beyond that connection.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import sys
import time
from importlib.resources import files

from . import migrations, schema_snapshot

LOCK_KEY = int.from_bytes(hashlib.sha256(b"relaybrain/migration-runner/v1").digest()[:8], "big", signed=True)
LEDGER_SCHEMA = schema_snapshot.LEDGER_SCHEMA
LEDGER_TABLE = LEDGER_SCHEMA + ".applied"
SNAPSHOTS_FILE = "schema-snapshots.json"
DEFAULT_LOCK_TIMEOUT = 60.0
DEFAULT_STATEMENT_LOCK_TIMEOUT = 5.0

LEDGER_DDL = (
    "CREATE SCHEMA IF NOT EXISTS rb_migrations",
    "REVOKE ALL ON SCHEMA rb_migrations FROM PUBLIC",
    "CREATE TABLE IF NOT EXISTS rb_migrations.applied("
    " version integer PRIMARY KEY CHECK(version>0),"
    " filename text NOT NULL UNIQUE CHECK(filename ~ '^[0-9]{4}_[a-z0-9_]+[.]sql$'),"
    " sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),"
    " method text NOT NULL CHECK(method IN ('applied','adopted')),"
    " applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),"
    " applied_by name NOT NULL DEFAULT session_user)",
    "REVOKE ALL ON rb_migrations.applied FROM PUBLIC",
)
LEDGER_EXISTS_SQL = "SELECT to_regclass('rb_migrations.applied') IS NOT NULL AS present"
LEDGER_READ_SQL = "SELECT version, filename, sha256, method FROM rb_migrations.applied ORDER BY version"
LEDGER_INSERT_SQL = "INSERT INTO rb_migrations.applied(version, filename, sha256, method) VALUES(%s, %s, %s, %s)"
OWNERS_SQL = ("SELECT DISTINCT pg_catalog.pg_get_userbyid(nspowner) AS owner FROM pg_catalog.pg_namespace"
              " WHERE nspname LIKE 'rb\\_%' AND nspname <> 'rb_migrations'")
# The September hand-applied fixture ledger (a DEV base migrated 1..8 before the runner existed).
FIXTURE_LEDGER = "public.rb_fixture_migrations"
FIXTURE_COLUMNS = [("version", "integer"), ("sha256", "text")]
RETIRED_FIXTURE = re.compile(r"^rb_fixture_migrations_retired_[0-9]{8}t[0-9]{6}z$")
FIXTURE_SQL = ("SELECT c.relkind::text AS kind, pg_catalog.pg_get_userbyid(c.relowner) AS owner FROM pg_catalog.pg_class c"
               " WHERE c.oid=pg_catalog.to_regclass('public.rb_fixture_migrations')")
FIXTURE_COLUMNS_SQL = ("SELECT a.attname::text, pg_catalog.format_type(a.atttypid, a.atttypmod) FROM pg_catalog.pg_attribute a"
                       " WHERE a.attrelid=pg_catalog.to_regclass('public.rb_fixture_migrations') AND a.attnum>0"
                       " AND NOT a.attisdropped ORDER BY a.attnum")
FIXTURE_ROWS_SQL = "SELECT version, sha256 FROM public.rb_fixture_migrations"
RETIRED_STAMP_SQL = ("SELECT 'rb_fixture_migrations_retired_'"
                     " || pg_catalog.to_char(pg_catalog.clock_timestamp() AT TIME ZONE 'UTC', 'YYYYMMDD\"t\"HH24MISS\"z\"')")


class MigrationRefused(ValueError):
    """The runner refused before changing anything; the message names what it refused."""


class SchemaMismatch(MigrationRefused):
    """The live schema is not the schema the registry declares for the version in question."""


class MigrationFailed(RuntimeError):
    """A registered migration raised; its transaction (migration, check and ledger row) was rolled back."""


class MigrationLockTimeout(RuntimeError):
    """Another runner held the migration lock for longer than lock_timeout."""


def expected_versions(top, reserved=None):
    """The versions 1..top a registry must hold: every one except those RESERVED for a migration not registered yet."""
    reserved = migrations.RESERVED if reserved is None else reserved
    return [v for v in range(1, top + 1) if v not in reserved]


def registry_versions(registry=None, reserved=None):
    """The registered versions, refused unless contiguous from 1 except at a reserved version (migrations.RESERVED)."""
    registry = migrations.REGISTRY if registry is None else registry
    reserved = migrations.RESERVED if reserved is None else reserved
    versions = sorted(registry)
    if set(versions) & set(reserved):
        raise MigrationRefused("a reserved version is registered: release its reservation in the same change")
    if versions != expected_versions(max(versions, default=0), reserved):
        raise MigrationRefused("registry is not contiguous from version 1")
    return versions


def reserved_hold(registry=None, reserved=None):
    """The lowest RESERVED version that is not registered and has a registered version above it, or None. Nothing
    above it may be applied (or planned) until it is registered: a base that applied a later version first would
    strand it as a ledger gap (check_ledger) the moment it is registered."""
    registry = migrations.REGISTRY if registry is None else registry
    reserved = migrations.RESERVED if reserved is None else reserved
    top = max(registry, default=0)
    held = sorted(v for v in reserved if v not in registry and v < top)
    return held[0] if held else None


def check_ledger(rows, registry=None):
    """Refuse unknown, edited or gapped ledger rows by name; return the highest applied version (0 if none)."""
    registry = migrations.REGISTRY if registry is None else registry
    versions = []
    for row in rows:
        version, filename, digest = row["version"], row["filename"], row["sha256"]
        if version not in registry:
            raise MigrationRefused(f"unknown applied migration: {filename} (version {version} is not registered)")
        name, expected = registry[version]
        if filename != name:
            raise MigrationRefused(f"unknown applied migration: {filename} (version {version} is registered as {name})")
        if digest != expected:
            raise MigrationRefused(f"edited applied migration: {name} (ledger sha256 {digest}, registry sha256 {expected})")
        versions.append(version)
    # Every REGISTERED version up to the highest applied one: a reserved version that has since been registered below an
    # applied one is a gap too (the base applied a later version first), and is refused by name.
    if sorted(versions) != [v for v in sorted(registry) if v <= max(versions, default=0)]:
        raise MigrationRefused("ledger gap: applied versions " + ",".join(map(str, sorted(versions))))
    return max(versions, default=0)


def _order(value):
    return (not isinstance(value, int), value if isinstance(value, int) else 0, repr(value))


def fixture_problems(rows, through, registry=None):
    """Every way the fixture ledger's (version, sha256) rows differ from registered migrations 1..through.

    Empty means equal: each version 1..through exactly once at the registry's sha256 and no other row."""
    registry = migrations.REGISTRY if registry is None else registry
    expected = {version: registry[version][1] for version in sorted(registry) if version <= through}
    problems, seen = [], {}
    for version, digest in rows:
        if version in seen:
            problems.append(f"version {version!r} is recorded twice")
            continue
        seen[version] = digest
    for version in sorted(set(seen) - set(expected), key=_order):
        problems.append(f"version {version!r} is not one of 1..{through}")
    for version in sorted(set(expected) - set(seen)):
        problems.append(f"version {version} is missing")
    for version in sorted(set(expected) & set(seen)):
        if seen[version] != expected[version]:
            problems.append(f"version {version} ({registry[version][0]}) has sha256 {seen[version]!r},"
                            f" the registry has {expected[version]}")
    return problems


def expected_snapshots():
    """The registry's declared schema per version (sql/schema-snapshots.json, packaged beside the SQL)."""
    data = json.loads(files(__package__).joinpath("sql", SNAPSHOTS_FILE).read_text("utf-8"))
    if data.get("format") != schema_snapshot.FORMAT:
        raise MigrationRefused("schema snapshot format")
    return data


def _expected(snapshots, version):
    entry = snapshots["versions"].get(str(version))
    if entry is None:
        raise SchemaMismatch(f"no registered schema snapshot for version {version}")
    return entry


def _compare(live, snapshots, version, what):
    if live["server_major"] != snapshots["server_major"]:
        raise SchemaMismatch(f"schema snapshots are for PostgreSQL {snapshots['server_major']}, server is {live['server_major']}")
    entry = _expected(snapshots, version)
    if live["digest"] != entry["digest"]:
        sections = schema_snapshot.differing_sections(live, entry)
        raise SchemaMismatch(f"{what}: live schema differs from registered version {version} in: " + ", ".join(sections))
    faults = live.get("runtime_index_faults")
    if faults is None:
        raise SchemaMismatch(f"{what}: the runtime indexes left out of the snapshot were not checked")
    if faults:
        raise SchemaMismatch(f"{what}: runtime index differs from the shape its generation derives: "
                             + "; ".join(f"rb_model.{name} ({fault})" for name, fault in faults))


def _is_idle(connection):
    status = connection.info.transaction_status
    return connection.closed is False and connection.autocommit is False and getattr(status, "name", None) == "IDLE"


class Runner:
    """One run on one caller-owned connection. Use `upgrade`, `adopt`, `status` or `verify`."""

    def __init__(self, connection, *, lock_timeout=DEFAULT_LOCK_TIMEOUT, statement_lock_timeout=DEFAULT_STATEMENT_LOCK_TIMEOUT,
                 registry=None, load=None, snapshots=None, past_reserved=False):
        if not _is_idle(connection):
            raise MigrationRefused("open, idle, non-autocommit connection required")
        if type(lock_timeout) not in (int, float) or not 0 < lock_timeout <= 3600:
            raise MigrationRefused("lock_timeout")
        if type(statement_lock_timeout) not in (int, float) or not 0 < statement_lock_timeout <= 600:
            raise MigrationRefused("statement_lock_timeout")
        self.connection = connection
        self.lock_timeout = float(lock_timeout)
        self.statement_lock_timeout = float(statement_lock_timeout)
        self.registry = migrations.REGISTRY if registry is None else registry
        self.load = migrations.registered_migration if load is None else load
        self.snapshots = snapshots
        if type(past_reserved) is not bool:
            raise MigrationRefused("past_reserved")
        # True only for a disposable test database that will never receive the reserved migration: apply registered
        # versions above a reserved, unregistered one. The command line (main) never sets it.
        self.past_reserved = past_reserved
        self.lock_wait_seconds = None
        from psycopg.rows import tuple_row  # noqa: PLC0415 - lazy: only a live connection needs the client
        self._tuple_row = tuple_row

    # ---- primitives ---------------------------------------------------------------------------

    def _snapshots(self):
        if self.snapshots is None:
            self.snapshots = expected_snapshots()
        return self.snapshots

    def _acquire(self):
        started = time.monotonic()
        try:
            with self.connection.transaction():
                cursor = self._cursor()
                cursor.execute(f"SET LOCAL lock_timeout = '{int(self.lock_timeout * 1000)}ms'")
                cursor.execute("SELECT pg_advisory_lock(%s)", (LOCK_KEY,))
        except Exception as error:
            if getattr(error, "sqlstate", None) == "55P03":
                raise MigrationLockTimeout(f"migration lock not acquired within {self.lock_timeout:g} s") from None
            raise
        self.lock_wait_seconds = time.monotonic() - started

    def _release(self):
        if self.connection.closed:
            return  # the server released a session lock with the session
        with self.connection.transaction():
            cursor = self._cursor()
            cursor.execute("SELECT pg_advisory_unlock(%s)", (LOCK_KEY,))
            row = cursor.fetchone()
        if row[0] is not True:
            raise MigrationRefused("migration lock was not held at release")

    def _ledger(self, cursor):
        cursor.execute(LEDGER_EXISTS_SQL)
        if cursor.fetchone()[0] is not True:
            return None
        cursor.execute(LEDGER_READ_SQL)
        return [dict(zip(("version", "filename", "sha256", "method"), row)) for row in cursor.fetchall()]

    def _owner_check(self, cursor):
        cursor.execute("SELECT current_user")
        current = cursor.fetchone()[0]
        cursor.execute(OWNERS_SQL)
        owners = sorted(row[0] for row in cursor.fetchall())
        if owners and owners != [current]:
            raise MigrationRefused("registered schemas are owned by " + ",".join(owners)
                                   + f"; run the migrations as that role, not {current}")

    def _fixture_present(self, cursor):
        cursor.execute(FIXTURE_SQL)
        return cursor.fetchone()

    def _fixture_ledger(self, cursor, through):
        """True when the pre-runner fixture ledger is present AND equal to 1..through; refuses by name when it is
        present in any other shape; False when it is absent. Reads only."""
        row = self._fixture_present(cursor)
        if row is None:
            return False
        kind, owner = row
        where = "adopt: the pre-runner fixture ledger " + FIXTURE_LEDGER
        if kind != "r":
            raise MigrationRefused(f"{where} is not a plain table (relkind {kind})")
        cursor.execute("SELECT current_user")
        current = cursor.fetchone()[0]
        if owner != current:
            raise MigrationRefused(f"{where} is owned by {owner}, not by {current}")
        cursor.execute(FIXTURE_COLUMNS_SQL)
        columns = [tuple(column) for column in cursor.fetchall()]
        if columns != FIXTURE_COLUMNS:
            raise MigrationRefused(f"{where} has columns " + ", ".join(f"{n} {t}" for n, t in columns)
                                   + ", not exactly version integer, sha256 text")
        cursor.execute(FIXTURE_ROWS_SQL)
        problems = fixture_problems([tuple(r) for r in cursor.fetchall()], through, self.registry)
        if problems:
            raise MigrationRefused(f"{where} does not equal registered migrations 1..{through}: " + "; ".join(problems))
        return True

    def _retire_fixture_ledger(self, cursor):
        """Rename the (already checked) fixture ledger and move it into the ledger schema; never drop it."""
        cursor.execute(RETIRED_STAMP_SQL)
        retired = cursor.fetchone()[0]
        if RETIRED_FIXTURE.fullmatch(retired) is None:
            raise MigrationRefused("adopt: retired fixture ledger name")
        cursor.execute(f"ALTER TABLE {FIXTURE_LEDGER} RENAME TO {retired}")
        cursor.execute(f"ALTER TABLE public.{retired} SET SCHEMA {LEDGER_SCHEMA}")
        return f"{LEDGER_SCHEMA}.{retired}"

    def _live(self, cursor):
        live = schema_snapshot.snapshot(cursor)
        live["runtime_index_faults"] = schema_snapshot.runtime_index_faults(cursor)
        return live

    def _locked(self, body):
        self._acquire()
        try:
            result = body()
        except BaseException:
            try:
                self._release()
            except Exception:  # the body's error is the one to report; a broken session drops the lock anyway
                pass
            raise
        self._release()
        return result

    def _cursor(self):
        return self.connection.cursor(row_factory=self._tuple_row)

    # ---- operations ---------------------------------------------------------------------------

    @staticmethod
    def _without_fixture_ledger(live):
        def _is_fixture(section, row):
            if row.get("schema") != "public":
                return False
            if section in ("relations", "types"):
                return row.get("name") == "rb_fixture_migrations"
            if section in ("columns", "triggers", "policies"):
                return row.get("relation") == "rb_fixture_migrations"
            if section == "constraints":
                return row.get("owner_object") == "rb_fixture_migrations"
            if section == "indexes":
                return " ON public.rb_fixture_migrations " in row.get("definition", "")
            return False

        sections = {
            name: [r for r in rows if not _is_fixture(name, r)]
            for name, rows in live["sections"].items()
        }
        section_digests = {name: schema_snapshot.digest_of(rows) for name, rows in sections.items()}
        return dict(live, sections=sections, section_digests=section_digests,
                    digest=schema_snapshot.digest_of(section_digests))

    def status(self, *, as_version=None):
        """Ledger, pending versions and whether the live schema equals the ledger (or --as-version) snapshot. No lock, no writes."""
        registry_versions(self.registry)
        if as_version is not None and (type(as_version) is not int or as_version not in self.registry):
            raise MigrationRefused("status: unregistered --as-version")
        fixture_check = None
        with self.connection.transaction():
            cursor = self._cursor()
            ledger = self._ledger(cursor)
            if as_version is not None:
                if ledger:
                    raise MigrationRefused("status --as-version: the ledger already records applied migrations")
                current = as_version
            else:
                current = check_ledger(ledger or [], self.registry)
            live = self._live(cursor)
            fixture = self._fixture_present(cursor) is not None
            if as_version is not None and fixture:
                try:
                    self._fixture_ledger(cursor, as_version)
                    fixture_check = (True, None)
                except MigrationRefused as error:
                    fixture_check = (False, str(error))
        hold = self._hold()
        pending = [v for v in sorted(self.registry) if v > current and (hold is None or v < hold)]
        held = [v for v in sorted(self.registry) if v > current and hold is not None and v > hold]
        result = {"ledger": ledger is not None, "version": current, "pending": [self.registry[v][0] for v in pending],
                  "live_digest": live["digest"], "fixture_ledger": fixture}
        if as_version is not None:
            result["as_version"] = as_version
            if fixture_check is not None:
                result["fixture_matches"] = fixture_check[0]
                if fixture_check[0]:
                    live = self._without_fixture_ledger(live)
                    result["live_digest"] = live["digest"]
                else:
                    result["fixture_error"] = fixture_check[1]
        if held:
            result["held"] = [self.registry[v][0] for v in held]
            result["held_by_reserved"] = migrations.RESERVED[hold]
        try:
            _compare(live, self._snapshots(), current, "status")
            result["schema_matches"] = True
        except SchemaMismatch as error:
            result["schema_matches"] = False
            result["mismatch"] = str(error)
        return result

    def verify(self):
        """Refuse unless the ledger is clean and the live schema equals the snapshot of its version."""
        registry_versions(self.registry)
        with self.connection.transaction():
            cursor = self._cursor()
            ledger = self._ledger(cursor)
            if ledger is None:
                raise MigrationRefused("no migration ledger: adopt or upgrade first")
            current = check_ledger(ledger, self.registry)
            _compare(self._live(cursor), self._snapshots(), current, "verify")
        return {"version": current, "verified": True}

    def adopt(self, through):
        """Record 1..through as 'adopted' on a base migrated without the runner, after an exact schema check.

        One transaction: the fixture-ledger check, its retirement (when present and equal), the schema check
        and the ledger rows commit together or not at all."""
        registry_versions(self.registry)
        if type(through) is not int or through not in self.registry:
            raise MigrationRefused("adopt: unregistered version")
        snapshots = self._snapshots()

        def body():
            with self.connection.transaction():
                cursor = self._cursor()
                self._owner_check(cursor)
                ledger = self._ledger(cursor)
                if ledger:
                    raise MigrationRefused("adopt: the ledger already records applied migrations")
                fixture = self._fixture_ledger(cursor, through)
                for statement in LEDGER_DDL:
                    cursor.execute(statement)
                retired = self._retire_fixture_ledger(cursor) if fixture else None
                _compare(self._live(cursor), snapshots, through, "adopt")
                for version in [v for v in sorted(self.registry) if v <= through]:
                    migration = self.load(version)
                    cursor.execute(LEDGER_INSERT_SQL, (version, self.registry[version][0], migration.sha256, "adopted"))
            return {"adopted": [self.registry[v][0] for v in sorted(self.registry) if v <= through], "version": through,
                    "retired_fixture_ledger": retired}
        return self._locked(body)

    def _hold(self):
        return None if self.past_reserved else reserved_hold(self.registry)

    def upgrade(self, target=None):
        """Apply every registered version above the ledger's highest, up to target, one transaction each.

        A reserved, unregistered version holds everything above it (reserved_hold): with no target the run stops below
        it and names what it held back; an explicit target above it is refused, naming the reserved version."""
        versions = registry_versions(self.registry)
        if target is not None and (type(target) is not int or target not in self.registry):
            raise MigrationRefused("upgrade: unregistered target version")
        hold = self._hold()
        if hold is not None and target is not None and target > hold:
            raise MigrationRefused(f"upgrade: version {hold} ({migrations.RESERVED[hold]}) is reserved and not registered;"
                                   f" no registered version above it is applied before it (target {target})")
        held = [v for v in versions if hold is not None and v > hold]
        implicit = target is None
        if implicit:
            target = max((v for v in versions if hold is None or v < hold), default=0)
        snapshots = self._snapshots()

        def body():
            with self.connection.transaction():
                cursor = self._cursor()
                self._owner_check(cursor)
                for statement in LEDGER_DDL:
                    cursor.execute(statement)
                ledger = self._ledger(cursor)
                current = check_ledger(ledger, self.registry)
                if current == 0:
                    cursor.execute(OWNERS_SQL)
                    if cursor.fetchone() is not None:
                        raise MigrationRefused("registered schemas exist but the ledger is empty: adopt the installed version first")
                if target < current and not implicit:
                    raise MigrationRefused(f"upgrade: target {target} is below the applied version {current}")
                if current:
                    _compare(self._live(cursor), snapshots, current, "installed base")
            stop = max(target, current)
            applied = []
            for version in [v for v in versions if current < v <= stop]:
                name, _ = self.registry[version]
                try:
                    migration = self.load(version)
                except ValueError as error:
                    raise MigrationRefused(f"{name}: {error}") from None
                try:
                    with self.connection.transaction():
                        cursor = self._cursor()
                        cursor.execute(f"SET LOCAL lock_timeout = '{int(self.statement_lock_timeout * 1000)}ms'")
                        cursor.execute(migration.sql.decode("utf-8"))
                        _compare(self._live(cursor), snapshots, version, name)
                        cursor.execute(LEDGER_INSERT_SQL, (version, name, migration.sha256, "applied"))
                except SchemaMismatch:
                    raise
                except Exception as error:
                    raise MigrationFailed(f"{name}: {type(error).__name__}: {error}".strip()) from None
                applied.append(name)
            result = {"applied": applied, "version": stop, "previous": current, "lock_wait_seconds": self.lock_wait_seconds}
            waiting = [self.registry[v][0] for v in held if v > current]
            if waiting:                          # stopped at the reserved gap: nothing above it was applied
                result["held"] = waiting
                result["held_by_reserved"] = migrations.RESERVED[hold]
            return result
        return self._locked(body)


# ---- command line ------------------------------------------------------------------------------

def _password(path):
    """One-line secret from a file the caller owns, mode 0600/0400, no symlink (the deployment mount rules)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or not 0 < info.st_size <= 4096:
            raise MigrationRefused("password file must be a regular file of the caller, mode 0600 or 0400, 1..4096 bytes")
        data = os.read(fd, 4097)
    finally:
        os.close(fd)
    text = data.decode("utf-8").rstrip("\n")
    if not text or "\n" in text:
        raise MigrationRefused("password file must hold one line")
    return text


def _connect(conninfo, password_file):
    import psycopg  # noqa: PLC0415 - lazy: the runner module imports without the client installed
    params = psycopg.conninfo.conninfo_to_dict(conninfo)
    if "password" in params:
        raise MigrationRefused("conninfo must not carry a password; use --password-file")
    kwargs = {"password": _password(password_file)} if password_file else {}
    return psycopg.connect(conninfo, autocommit=False, **kwargs)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="relaybrain-pg-migrate", description=__doc__.split("\n", 1)[0])
    parser.add_argument("command", choices=("status", "verify", "upgrade", "adopt", "archive-sqlite-control"))
    parser.add_argument("--conninfo", required=True, help="libpq conninfo of the migration owner, without a password")
    parser.add_argument("--password-file", help="file holding the migration owner's password (0600, owned by the caller)")
    parser.add_argument("--target", type=int, help="upgrade: highest version to apply (default: the registry's highest)")
    parser.add_argument("--through", type=int, help="adopt: the version the installed base is at")
    parser.add_argument("--as-version", type=int, help="status: compare an unledgered base read-only against snapshot N before adopt")
    parser.add_argument("--sqlite-path", help="archive-sqlite-control: path to legacy SQLite control.db")
    parser.add_argument("--deployment", help="archive-sqlite-control: target deployment UUID")
    parser.add_argument("--mode", choices=("prefix", "retire"), default="prefix", help="archive-sqlite-control: archive segment mode")
    parser.add_argument("--lock-timeout", type=float, default=DEFAULT_LOCK_TIMEOUT)
    args = parser.parse_args(argv)
    try:
        connection = _connect(args.conninfo, args.password_file)
    except MigrationRefused as error:
        print(json.dumps({"ok": False, "refused": str(error)}))
        return 2
    except Exception as error:
        print(json.dumps({"ok": False, "error": f"connection failed: {type(error).__name__}"}))
        return 3
    try:
        if args.as_version is not None and args.command != "status":
            raise MigrationRefused("--as-version is only for status")
        runner = Runner(connection, lock_timeout=args.lock_timeout)
        if args.command == "status":
            result = runner.status(as_version=args.as_version)
        elif args.command == "verify":
            result = runner.verify()
        elif args.command == "adopt":
            if args.through is None:
                raise MigrationRefused("adopt needs --through")
            result = runner.adopt(args.through)
        elif args.command == "archive-sqlite-control":
            from . import cutover  # noqa: PLC0415
            if not args.sqlite_path or not args.deployment:
                raise MigrationRefused("archive-sqlite-control needs --sqlite-path and --deployment")
            try:
                result = cutover.archive_sqlite_control(
                    args.sqlite_path, connection, args.deployment, mode=args.mode
                )
            except cutover.CutoverRefused as error:
                raise MigrationRefused(str(error)) from None
        else:
            result = runner.upgrade(args.target)
        print(json.dumps(dict(result, ok=True), sort_keys=True))
        return 0
    except MigrationRefused as error:
        print(json.dumps({"ok": False, "refused": str(error)}))
        return 2
    except (MigrationFailed, MigrationLockTimeout) as error:
        print(json.dumps({"ok": False, "error": str(error)}))
        return 3
    finally:
        connection.close()


if __name__ == "__main__":
    sys.exit(main())
