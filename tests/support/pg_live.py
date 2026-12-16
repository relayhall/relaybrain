"""Disposable-PostgreSQL support for the live tests (F:114 drills, migration runner, store roles).

Every live test runs only when RB_TEST_PG_DSN is set, and only against a disposable server reached over
loopback, a local socket, or the CI service container named by RB_TEST_PG_SERVICE_HOST. The guard checks
the PARSED effective target, not the text of the DSN: libpq connects to `hostaddr` when it is given (the
`host` is then only a name for TLS and authentication), falls back to PGHOST / PGHOSTADDR when the DSN
leaves them out, and expands `service` / PGSERVICE from a service file the guard cannot see. So:

- `service` in the DSN, or PGSERVICE in the environment, is refused outright;
- every effective `hostaddr` (DSN, else PGHOSTADDR) must be a loopback address;
- every effective `host` (DSN, else PGHOST; empty = the default local socket) must be loopback, a local
  socket directory (an absolute path), or exactly the CI service host;
- after connecting, the connection's own `info.host` / `info.hostaddr` are checked the same way before
  anything is created.

Nothing here writes to the database the DSN names: callers create and drop their own databases.

The server must ship pgvector >= 0.8.0 (default store N2: migration 0013 needs it). Every disposable
database gets the extension the way an operator installs it, by running
`deployment/target-roles/provision-vector.sql` as the superuser, unless the caller asks for a database
without it (`vector=False`, the negative control of 0013's prerequisite check).
"""
import ipaddress
import os
import re
import secrets
import time
from pathlib import Path

PROVISION_VECTOR = Path(__file__).resolve().parents[2] / "deployment" / "target-roles" / "provision-vector.sql"

DSN_ENV = "RB_TEST_PG_DSN"
SERVICE_HOST_ENV = "RB_TEST_PG_SERVICE_HOST"
CI_MARKERS = ("CI", "GITEA_ACTIONS", "GITHUB_ACTIONS")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
# A CI service container is addressed by one DNS label (its alias on the job network), never by a dotted name.
SERVICE_LABEL = re.compile(r"^[a-z][a-z0-9-]{0,62}$")


class UnsafeTarget(AssertionError):
    """The DSN or the live connection does not name a disposable server."""


def dsn():
    return os.environ.get(DSN_ENV)


def _is_ci(environ):
    return any(str(environ.get(name, "")).strip().lower() in ("1", "true", "yes") for name in CI_MARKERS)


def _service_host(environ):
    value = environ.get(SERVICE_HOST_ENV, "")
    if not value:
        return None
    if not _is_ci(environ):
        raise UnsafeTarget(SERVICE_HOST_ENV + " is allowed only in CI (requires CI/GITEA_ACTIONS/GITHUB_ACTIONS)")
    if SERVICE_LABEL.fullmatch(value) is None:
        raise UnsafeTarget(SERVICE_HOST_ENV + " must be a single lower-case DNS label")
    return value


def _loopback_address(value):
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def _host_allowed(host, service_host):
    if host == "" or host.startswith("/"):
        return True  # the default local socket, or an explicit socket directory
    if host in LOOPBACK_HOSTS or _loopback_address(host):
        return True
    return service_host is not None and host == service_host


def effective_targets(params, environ):
    """The (hosts, hostaddrs) libpq would use for these parsed conninfo params under this environment."""
    if params.get("service") or environ.get("PGSERVICE"):
        raise UnsafeTarget("a pg_service entry can supply any host; name the host explicitly instead")
    host = params.get("host")
    if host is None:
        host = environ.get("PGHOST", "")
    hostaddr = params.get("hostaddr")
    if hostaddr is None:
        hostaddr = environ.get("PGHOSTADDR", "")
    hosts = host.split(",") if host else [""]
    hostaddrs = [h for h in hostaddr.split(",") if h] if hostaddr else []
    return hosts, hostaddrs


def check_params(params, environ=None):
    environ = os.environ if environ is None else environ
    service_host = _service_host(environ)
    hosts, hostaddrs = effective_targets(params, environ)
    for addr in hostaddrs:
        if not _loopback_address(addr):
            raise UnsafeTarget("hostaddr must be a loopback address: " + addr)
    if hostaddrs and service_host is not None and service_host in hosts:
        raise UnsafeTarget("the CI service host is addressed by name only, never with hostaddr")
    for host in hosts:
        if not _host_allowed(host, service_host):
            raise UnsafeTarget("RB_TEST_PG_DSN must name a disposable loopback, local-socket or CI service server")
    return params


def check_dsn(text, environ=None):
    from psycopg import conninfo  # noqa: PLC0415 - lazy: only when a DSN is set
    return check_params(conninfo.conninfo_to_dict(text), environ)


def check_connection(connection, environ=None):
    """Re-check where the open connection actually went, before anything is created."""
    environ = os.environ if environ is None else environ
    service_host = _service_host(environ)
    info = connection.info
    host = info.host or ""
    if not _host_allowed(host, service_host):
        raise UnsafeTarget("connected to a non-disposable host")
    hostaddr = getattr(info, "hostaddr", "") or ""
    if hostaddr and not _loopback_address(hostaddr):
        if not (service_host is not None and host == service_host and ipaddress.ip_address(hostaddr).is_private):
            raise UnsafeTarget("connected to a non-loopback address")
    return connection


def psycopg_module():
    import psycopg  # noqa: PLC0415 - lazy: the live tests import it only when the DSN is set
    return psycopg


def admin_connection():
    psycopg = psycopg_module()
    text = dsn()
    check_dsn(text)
    connection = psycopg.connect(text, autocommit=True)
    try:
        check_connection(connection)
    except BaseException:
        connection.close()
        raise
    return connection


class DisposableDatabase:
    """CREATE DATABASE <prefix><random> on the guarded server; drop() removes it WITH (FORCE).

    `name` replaces the random name with an exact one (the association drill: the production pg_hba.conf admits
    the service logins to the database `relaybrain` only); CREATE DATABASE refuses a name that already exists."""

    def __init__(self, prefix, vector=True, name=None):
        if re.fullmatch(r"[a-z][a-z0-9_]{0,40}", prefix) is None:
            raise ValueError("database prefix")
        if name is not None and re.fullmatch(r"[a-z][a-z0-9_]{0,40}", name) is None:
            raise ValueError("database name")
        self.psycopg = psycopg_module()
        self.admin = admin_connection()
        self.name = name or prefix + secrets.token_hex(6)
        self.admin.execute(f'CREATE DATABASE "{self.name}"')
        self.dsn = self.psycopg.conninfo.make_conninfo(dsn(), dbname=self.name)
        if vector:
            try:
                with self.connect(autocommit=True) as connection:
                    connection.execute(PROVISION_VECTOR.read_text("utf-8"))
            except BaseException:
                self.drop()
                raise

    def connect(self, **kwargs):
        connection = self.psycopg.connect(self.dsn, **kwargs)
        check_connection(connection)
        return connection

    def connect_as(self, user, password, **kwargs):
        text = self.psycopg.conninfo.make_conninfo(self.dsn, user=user, password=password)
        connection = self.psycopg.connect(text, **kwargs)
        check_connection(connection)
        return connection

    def login(self, role, **kwargs):
        return self.connect_as(role, self.passwords[role], **kwargs)

    def drop(self):
        try:
            self.admin.execute(f'DROP DATABASE IF EXISTS "{self.name}" WITH (FORCE)')
        finally:
            self.admin.close()


def no_relaybrain_roles(admin, allow=()):
    """Cluster roles are global: refuse a server that already holds relaybrain_* roles (not disposable).

    `allow` names roles the disposable server was created with (the drill server's own superuser,
    relaybrain_superuser, as the production compose file names it); none of them is ever dropped here."""
    rows = admin.execute("SELECT rolname FROM pg_catalog.pg_roles WHERE rolname LIKE 'relaybrain\\_%' ORDER BY 1").fetchall()
    rows = [r for r in rows if r[0] not in allow]
    if rows:
        raise UnsafeTarget("the server already holds relaybrain roles; the live role tests need a disposable server: "
                           + ", ".join(r[0] for r in rows))


def drop_roles(admin, names):
    for name in names:
        admin.execute(f'DROP ROLE IF EXISTS "{name}"')


# ---- the operator's build (docs/migration-runner.md), shared by the N2 live tests -------------------------

TARGET_ROLES = Path(__file__).resolve().parents[2] / "deployment" / "target-roles"
PROVISION_ROLES = ("relaybrain_migration_owner", "relaybrain_capability_owner", "relaybrain_channel_owner",
                   "relaybrain_native_owner", "relaybrain_lexical_owner", "relaybrain_lifecycle", "relaybrain_native",
                   "relaybrain_channel")
STORE_LOGINS = ("relaybrain_ingest", "relaybrain_store_reader")
# Past migration 13: the erasure login (0014, provision-erasure.sql), the bound vector search's owner (0016,
# provision-store-capabilities.sql), the Governor's write login (0017, provision-notes.sql) and its read login
# (0019, provision-governor.sql).
CAPABILITY_ROLES = ("relaybrain_erasure", "relaybrain_vector_owner", "relaybrain_governor",
                    "relaybrain_governor_reader", "relaybrain_archive_auditor", "relaybrain_codemap")
# The provisioning files past migration 8, in the order docs/migration-runner.md gives (the capabilities file after the
# notes file: it revokes and re-grants the vector owner's rights, so a re-run keeps that owner's ACL entries in place;
# the ingest file of 0018 after its migration, re-stating the ingest writer's head rights the same way; the Governor
# state file of 0019 last: it needs the write login provision-notes.sql creates). The neighbourhood file of 0020 comes
# right after provision-notes.sql, as its proposal's README and docs/migration-runner.md order it. The documents file
# of 0022 and then the ingest-door file of 0023 (it grants on 0023's functions, after provision-documents.sql) last.
# A build that stops below 0022 or 0023 leaves out the files of the versions it does not carry (DOCUMENTS_PROVISIONING).
STORE_PROVISIONING = ("provision-store.sql", "provision-erasure.sql", "provision-notes.sql", "provision-neighbourhood.sql",
                      "provision-store-capabilities.sql", "provision-ingest.sql", "provision-governor.sql", "provision-documents.sql",
                      "provision-documents-ingest.sql", "provision-cutover.sql",
                      "provision-native-notes-stats.sql")
DOCUMENTS_PROVISIONING = ("provision-documents.sql", "provision-documents-ingest.sql")
# Mutation proofs only (scripts/sql_mutant.py): a file of CREATE OR REPLACE FUNCTION statements, each a registered
# function's definition with one guard removed, applied to the disposable database after it is built and verified.
# The registered migration files are never edited; unset, nothing is replaced.
SQL_MUTANT_ENV = "RB_TEST_SQL_MUTANT"


def login_retry(connect):
    """The migration owner has CONNECTION LIMIT 1: a just-closed session can still hold the slot for a moment."""
    for attempt in range(100):
        try:
            return connect()
        except Exception as error:  # psycopg.OperationalError
            if "too many connections" not in str(error) or attempt == 99:
                raise
            time.sleep(0.05)


def upgrade_past_provisioned(db, owner_login, *, target=None, past_reserved=False):
    from relaybrain.foundation.postgres import migration_runner  # noqa: PLC0415 - live tests only

    connect_fn = (lambda: db.login(owner_login)) if isinstance(owner_login, str) else owner_login
    registry = migration_runner.migrations.REGISTRY
    effective_max = max(registry) if target is None else target
    if 25 not in registry or effective_max < 25:
        with login_retry(connect_fn) as connection:
            return migration_runner.Runner(connection, past_reserved=past_reserved).upgrade(target)

    with login_retry(connect_fn) as connection:
        runner = migration_runner.Runner(connection, past_reserved=past_reserved)
        cur = runner.status()["version"]
        first = runner.upgrade(24) if cur < 24 and 24 in registry else None

    with db.connect(autocommit=True) as connection:
        connection.execute(
            "ALTER FUNCTION rb_authority.lifecycle_apply(jsonb, text, text, integer)"
            " OWNER TO relaybrain_migration_owner"
        )
        if (target if target is not None else max(registry)) >= 27:
            connection.execute(
                "ALTER FUNCTION rb_access.native_scope(uuid, uuid, text, text[], text, text)"
                " OWNER TO relaybrain_migration_owner"
            )
        if effective_max >= 40:
            for sig in (
                "rb_model.ensure_projection_index(uuid,uuid)",
                "rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)",
            ):
                if connection.execute("SELECT to_regprocedure(%s) IS NOT NULL", (sig,)).fetchone()[0]:
                    connection.execute(f"ALTER FUNCTION {sig} OWNER TO relaybrain_migration_owner")

    with login_retry(connect_fn) as connection:
        second = migration_runner.Runner(connection, past_reserved=past_reserved).upgrade(target)

    with db.connect(autocommit=True) as connection:
        connection.execute((TARGET_ROLES / "provision.sql").read_text("utf-8"))
        if (second is not None and second["version"] >= 27
                and connection.execute("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='relaybrain_governor'").fetchone() is not None):
            connection.execute((TARGET_ROLES / "provision-cutover.sql").read_text("utf-8"))
        if (second is not None and second["version"] >= 40
                and connection.execute("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='relaybrain_vector_owner'").fetchone() is not None):
            connection.execute((TARGET_ROLES / "provision-store-capabilities.sql").read_text("utf-8"))

    return {
        "applied": (first["applied"] if first else []) + second["applied"],
        "previous": first["previous"] if first else second["previous"],
        "version": second["version"],
    }


def apply_sql_mutant(connection):
    """Apply RB_TEST_SQL_MUTANT, if set, as the superuser (CREATE OR REPLACE keeps each function's owner and grants)."""
    path = os.environ.get(SQL_MUTANT_ENV)
    if not path:
        return None
    text = Path(path).read_text("utf-8")
    if not text.startswith("CREATE OR REPLACE FUNCTION rb_"):
        raise RuntimeError("not a function replacement")
    connection.execute(text)
    return path


class OperatorDatabase(DisposableDatabase):
    """A disposable database built the operator's way: provision-vector.sql (in DisposableDatabase), the runner
    as relaybrain_migration_owner to version 8, provision.sql, the runner to the highest version, then
    STORE_PROVISIONING in its order: provision-store.sql, provision-erasure.sql, provision-notes.sql,
    provision-neighbourhood.sql, provision-store-capabilities.sql, provision-ingest.sql, provision-governor.sql,
    provision-documents.sql and provision-documents-ingest.sql; the store logins and the erasure
    login get random passwords. The runner then verifies the result (`verified`), before any mutant of a
    mutation proof is applied. Roles are cluster-wide: the server must hold no relaybrain_* role before, and drop()
    removes every role this created."""

    PROVISIONING = STORE_PROVISIONING

    def __init__(self, prefix, name=None, allow_roles=()):
        from relaybrain.foundation.postgres import migration_runner  # noqa: PLC0415 - live tests only
        if set(allow_roles) & set(PROVISION_ROLES + STORE_LOGINS + CAPABILITY_ROLES):
            raise ValueError("a role this build creates and drops cannot be allowed")
        admin = admin_connection()
        try:
            no_relaybrain_roles(admin, allow_roles)
        finally:
            admin.close()
        super().__init__(prefix, name=name)
        sql = self.psycopg.sql
        self.passwords = {name: secrets.token_hex(16) for name in ("relaybrain_migration_owner", "relaybrain_erasure") + STORE_LOGINS}
        try:
            owner = "relaybrain_migration_owner"
            self.admin.execute(f"CREATE ROLE {owner} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS")
            self.admin.execute(f'GRANT CREATE ON DATABASE "{self.name}" TO {owner}')
            self._password(sql, owner)
            with self.connect_as(owner, self.passwords[owner]) as connection:
                migration_runner.Runner(connection).upgrade(8)
            self.superuser_script("provision.sql")
            self.upgraded = upgrade_past_provisioned(
                self, lambda: self.connect_as(owner, self.passwords[owner]), past_reserved=True
            )
            for name in self.PROVISIONING:
                if name == "provision-cutover.sql" and self.upgraded["version"] < 27:
                    continue
                if name == "provision-native-notes-stats.sql" and self.upgraded["version"] < 29:
                    continue
                self.superuser_script(name)
            for login in STORE_LOGINS + ("relaybrain_erasure",):
                self._password(sql, login)
            with login_retry(lambda: self.connect_as(owner, self.passwords[owner])) as connection:
                self.verified = migration_runner.Runner(connection).verify()
            with self.connect(autocommit=True) as connection:
                self.mutant = apply_sql_mutant(connection)
        except BaseException:
            self.drop()
            raise

    def _password(self, sql, role):
        self.admin.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(self.passwords[role])))

    def superuser_script(self, name):
        with self.connect(autocommit=True) as connection:
            connection.execute((TARGET_ROLES / name).read_text("utf-8"))

    def login(self, role, **kwargs):
        return self.connect_as(role, self.passwords[role], **kwargs)

    def login_conninfo(self, role):
        return self.psycopg.conninfo.make_conninfo(self.dsn, user=role, password=self.passwords[role])

    def drop(self):
        try:
            super().drop()
        finally:
            admin = admin_connection()
            try:
                drop_roles(admin, STORE_LOGINS + CAPABILITY_ROLES + PROVISION_ROLES)
            finally:
                admin.close()
