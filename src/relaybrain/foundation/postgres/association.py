"""The dedicated primary-association connection and its recovery (K1 production finding F-PROD-5).

The clock supervisor's primary loop runs `local_primary` on ONE dedicated connection (docs/pg-deployment.md).
On PROD, under host load, statement timeouts hit that connection's association query, a COMMIT was cancelled,
the aborted transaction stayed open, and the server ended the session after idle_in_transaction_session_timeout.
Nothing rolled the connection back and nothing re-opened it, so every later sample failed and readiness stayed
false for good while the process stayed active.

`AssociationLink` owns that connection, and keeps it only while it is PROVEN usable:

* a connection is usable only when it is open, its session is IDLE (libpq) AND the driver holds no transaction
  block on it (psycopg's nesting counter `_num_transactions` is 0). Both are needed: a cancel that lands on the
  BEGIN of `connection.transaction()` leaves the session IDLE while psycopg's counter stays 1, and from then on
  every `transaction()` on that connection fails client-side (AssertionError) without touching the socket, so
  not even a terminated backend would be noticed (review round 1, B1). Before every sample (`current()`) and
  after a successful one (`settle(None)`), a connection that is not usable is closed and dropped;
* after a FAILED sample the connection is kept only when it is usable AND a probe in a fresh
  `with connection.transaction()` block (SET LOCAL statement_timeout, SELECT 1) answers `(1,)` and leaves it
  usable again: the socket, the server session and the driver's transaction machinery all worked. Anything
  else (a closed, broken, INTRANS, INERROR, ACTIVE or UNKNOWN session, a non-zero or unreadable nesting counter,
  any error in the probe) closes and drops it. Nothing is rolled back in place, so no transaction is ever held
  between samples and idle_in_transaction_session_timeout cannot fire on this connection;
* a dropped connection is re-opened with the same conninfo. The re-open after a drop waits DROP_BACKOFF by the
  number of drops since the last successful sample (immediate for the first two, then at most 0.5 s), so a
  server that keeps failing fresh sessions is not hit in a tight loop while a burst of cancels (each fresh
  session's next sample may be hit again) still gets many attempts inside the evidence deadline; failed re-open
  attempts (connect or pin read) back off by BACKOFF. The new session's identity pins (`read_pins`: login and effective role, application_name, server
  address, port and postmaster incarnation, TLS in use and its version, and the session values of search_path and
  of every timeout and transaction default) must equal the pins recorded when the first connection opened. A
  re-opened connection whose pins differ is closed before any sample uses it, and AssociationPinsRefused tells the
  supervisor that this process can never produce evidence again (fail closed: the process exits and is restarted).

Every drop and re-open writes one line through `log`: the error's type name, the session state, the nesting counter
when it is the reason, and the backend pid; never an error message, a pin value, the conninfo or anything else
read from the database. A connection kept after a successful probe writes no line (it is counted in `probed`).
"""
import time

# Seconds before re-open attempt n+1 after attempt n failed (connect or pin read; the last value repeats).
BACKOFF = (0.0, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0, 5.0)
# Seconds before the re-open after drop n of a run without a successful sample (the last value repeats). The first
# two are immediate: a terminated backend or one cancelled statement is the common case and the server is up. The
# cap stays small: a storm of cancels can hit several fresh sessions in a row (the drill's storm did, under load),
# and a 5 s wait per drop left too few attempts inside the 90 s evidence deadline (an exit 4 the storm caught).
# At 0.5 s a pathological server costs at most about two sessions a second until the deadline ends the process.
DROP_BACKOFF = (0.0, 0.0, 0.1, 0.25, 0.5)

# The identity of one association session, read in one read-only transaction on a fresh connection. Session
# values come from pg_settings.reset_val: what the session uses outside this transaction's own SET LOCAL.
PIN_FIELDS = ("session_user", "current_user", "application_name", "server_address", "server_port", "postmaster",
              "ssl", "ssl_version", "search_path", "statement_timeout", "lock_timeout",
              "idle_in_transaction_session_timeout", "idle_session_timeout", "default_transaction_read_only",
              "default_transaction_isolation", "default_transaction_deferrable")
SETTING_PINS = PIN_FIELDS[8:]
PIN_SQL = ("SELECT session_user::text AS session_user, current_user::text AS current_user,"
           " current_setting('application_name') AS application_name,"
           " host(inet_server_addr()) AS server_address, inet_server_port() AS server_port,"
           " pg_postmaster_start_time()::text AS postmaster,"
           " (SELECT s.ssl FROM pg_catalog.pg_stat_ssl s WHERE s.pid=pg_backend_pid()) AS ssl,"
           " (SELECT s.version FROM pg_catalog.pg_stat_ssl s WHERE s.pid=pg_backend_pid()) AS ssl_version,"
           + ",".join(" (SELECT reset_val FROM pg_catalog.pg_settings WHERE name='%s') AS %s" % (name, name)
                      for name in SETTING_PINS)
           + ", pg_backend_pid() AS backend_pid")
# The probe after a failed sample: its own transaction block, bounded on the server, answering one fixed row.
PROBE_STATEMENTS = ("SET LOCAL statement_timeout='1s'", "SELECT 1")
STATES = ("IDLE", "INTRANS", "INERROR", "ACTIVE", "UNKNOWN")


class AssociationUnavailable(RuntimeError):
    """No usable association connection right now (re-open pending or failed); evidence stays invalid."""


class AssociationPinsRefused(RuntimeError):
    """A session's identity pins differ from the pinned identity; that connection was closed unused. Fatal."""


def session_state(connection):
    """IDLE, INTRANS, INERROR, ACTIVE, UNKNOWN, or CLOSED (closed, broken or unreadable)."""
    try:
        if connection.closed or getattr(connection, "broken", False):
            return "CLOSED"
        name = connection.info.transaction_status.name
    except Exception:
        return "CLOSED"
    return name if name in STATES else "CLOSED"


def nesting(connection):
    """The driver's transaction-block nesting counter (psycopg Connection._num_transactions); None if unreadable."""
    try:
        value = connection._num_transactions
    except Exception:
        return None
    return value if type(value) is int and value >= 0 else None


def usability(connection):
    """The string IDLE when the connection is usable; otherwise why not (INERROR, CLOSED, "IDLE, nesting 1", ...)."""
    state = session_state(connection)
    depth = nesting(connection)
    if state == "IDLE" and depth == 0:
        return "IDLE"
    if state == "IDLE":
        return "IDLE, nesting " + ("unreadable" if depth is None else str(depth))
    return state


def probe(connection):
    """One fresh transaction block that must answer (1,); raises on any defect. The caller re-checks usability."""
    with connection.transaction():
        with connection.cursor() as cursor:
            for statement in PROBE_STATEMENTS:
                cursor.execute(statement)
            row = cursor.fetchone()
    if type(row) is not tuple or row != (1,):
        raise AssociationUnavailable("probe answer")


def _quiet_close(connection):
    try:
        connection.close()
    except Exception:
        pass


def read_pins(connection):
    """(pins, backend_pid) of an open usable non-autocommit connection; leaves it usable. Raises on any defect."""
    if connection.autocommit is not False or usability(connection) != "IDLE":
        raise AssociationUnavailable("open IDLE non-autocommit connection outside any transaction block required")
    with connection.transaction():
        with connection.cursor() as cursor:
            cursor.execute("SET TRANSACTION READ ONLY")
            cursor.execute("SET LOCAL statement_timeout='2s'")
            cursor.execute("SET LOCAL lock_timeout='1s'")
            cursor.execute(PIN_SQL)
            row = cursor.fetchone()
            names = [column.name for column in (cursor.description or ())]
    if usability(connection) != "IDLE":
        raise AssociationUnavailable("pin read left the session open")
    expected = list(PIN_FIELDS) + ["backend_pid"]
    if row is None or names != expected or len(row) != len(expected):
        raise AssociationUnavailable("pin read shape")
    values = dict(zip(names, row))
    pid = values.pop("backend_pid")
    if type(pid) is not int or pid <= 0 or type(values["server_port"]) is not int:
        raise AssociationUnavailable("pin read integers")
    if values["ssl"] is not None and type(values["ssl"]) is not bool:
        raise AssociationUnavailable("pin read tls")
    for name in PIN_FIELDS:
        if name not in ("server_port", "ssl", "ssl_version") and type(values[name]) is not str:
            raise AssociationUnavailable("pin read " + name)
    if values["ssl_version"] is not None and type(values["ssl_version"]) is not str:
        raise AssociationUnavailable("pin read tls version")
    return values, pid


class AssociationLink:
    """Owns the dedicated association connection: open, keep only while proven usable, drop, re-open under the pins.

    After open(), only the primary loop calls current() and settle(); open() and close() belong to the owner.
    """

    def __init__(self, connect, conninfo, *, user, application_name, pins=read_pins, clock=time.monotonic,
                 backoff=BACKOFF, drop_backoff=DROP_BACKOFF, log=None, check=probe, allow_failover=False):
        if not callable(connect) or not callable(pins) or not callable(clock) or not callable(check):
            raise ValueError("association link components")
        if type(user) is not str or not user or type(application_name) is not str or not application_name:
            raise ValueError("association expectations")
        for schedule in (backoff, drop_backoff):
            if (type(schedule) is not tuple or not schedule
                    or any(type(v) not in (int, float) or not 0 <= v <= 60 for v in schedule)):
                raise ValueError("association backoff")
        self.connect = connect
        self.conninfo = conninfo
        self.user = user
        self.application_name = application_name
        self.read = pins
        self.check = check
        self.clock = clock
        self.backoff = backoff
        self.drop_backoff = drop_backoff
        self.log = log
        self.allow_failover = bool(allow_failover)
        self.connection = None
        self.pinned = None
        self.backend = None
        self.failed_attempts = 0
        self.drops_in_run = 0
        self.next_attempt = None
        self.closed = False
        self.counts = {"probed": 0, "dropped": 0, "reopened": 0, "reopen_failed": 0}

    def __repr__(self):
        return "AssociationLink(backend=%r)" % (self.backend,)

    def _say(self, line):
        if self.log is not None:
            try:
                self.log("relaybrain-pg-source: association " + line)
            except Exception:
                pass

    def open(self):
        """The first connection; its pins become THE identity. Closes it and raises on any defect."""
        if self.connection is not None or self.pinned is not None or self.closed:
            raise AssociationUnavailable("association already opened")
        connection = self.connect(self.conninfo)
        try:
            pins, pid = self.read(connection)
            if pins["session_user"] != self.user or pins["current_user"] != self.user:
                raise AssociationPinsRefused("session_user")
            if pins["application_name"] != self.application_name:
                raise AssociationPinsRefused("application_name")
        except BaseException:
            _quiet_close(connection)
            raise
        self.connection = connection
        self.pinned = dict(pins)
        self.backend = pid
        return connection

    def current(self):
        """A usable connection under the pinned identity; re-opens a dropped one when its backoff allows.

        Raises AssociationUnavailable while none is usable, and AssociationPinsRefused when a re-opened session's
        pins differ (that connection is already closed).
        """
        if self.closed or self.pinned is None:
            raise AssociationUnavailable("association closed")
        if self.connection is not None:
            found = usability(self.connection)
            if found == "IDLE":
                return self.connection
            self._drop(found, "no error")
        if self.next_attempt is not None and self.clock() < self.next_attempt:
            raise AssociationUnavailable("re-open backoff")
        attempt = self.failed_attempts + 1
        connection = None
        try:
            connection = self.connect(self.conninfo)
            pins, pid = self.read(connection)
        except Exception as error:
            if connection is not None:
                _quiet_close(connection)
            self.failed_attempts = attempt
            self.counts["reopen_failed"] += 1
            delay = self.backoff[min(attempt, len(self.backoff) - 1)]
            self.next_attempt = self.clock() + delay
            self._say("re-open attempt %d failed (%s); next attempt in %.2f s" % (attempt, type(error).__name__, delay))
            raise AssociationUnavailable("re-open failed") from None
        failover_volatile = ("server_address", "postmaster") if self.allow_failover else ()
        changed = sorted(name for name in set(PIN_FIELDS) | set(pins) | set(self.pinned)
                         if name not in failover_volatile and pins.get(name) != self.pinned.get(name))
        if changed:
            _quiet_close(connection)
            self._say("re-open refused: identity pins changed (%s); that connection was closed unused" % ",".join(changed))
            raise AssociationPinsRefused(",".join(changed))
        if self.allow_failover:
            for k in failover_volatile:
                if k in pins:
                    self.pinned[k] = pins[k]
        self.connection = connection
        self.backend = pid
        self.failed_attempts = 0
        self.next_attempt = None
        self.counts["reopened"] += 1
        self._say("re-opened on attempt %d (backend %d); identity pins equal" % (attempt, pid))
        return connection

    def settle(self, error):
        """After every sample: keep the connection only while it is proven usable, else drop it (current() re-opens)."""
        connection = self.connection
        if connection is None:
            return
        found = usability(connection)
        if error is None:
            if found == "IDLE":
                self.drops_in_run = 0  # a completed sample ends a run of drops
                return
            self._drop(found, "no error")
            return
        cause = type(error).__name__
        if found != "IDLE":
            self._drop(found, cause)
            return
        try:
            self.check(connection)
        except Exception as failure:
            self._drop("IDLE, probe failed (%s)" % type(failure).__name__, cause)
            return
        after = usability(connection)
        if after != "IDLE":
            self._drop("IDLE, probe left " + after, cause)
            return
        self.counts["probed"] += 1

    def _drop(self, state, cause):
        connection, self.connection = self.connection, None
        _quiet_close(connection)
        self.counts["dropped"] += 1
        self.drops_in_run += 1
        delay = self.drop_backoff[min(self.drops_in_run - 1, len(self.drop_backoff) - 1)]
        self.failed_attempts = 0
        self.next_attempt = self.clock() + delay
        self._say("connection dropped (state %s after %s, backend %s); re-opening under the pinned identity in %.2f s"
                  % (state, cause, self.backend, delay))

    def close(self):
        """Owner shutdown; idempotent. Closes the current connection; nothing is re-opened afterwards."""
        self.closed = True
        connection, self.connection = self.connection, None
        if connection is not None:
            _quiet_close(connection)
