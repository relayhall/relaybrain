"""Inactive caller-owned connection bridge; no driver imports or pool ownership."""
from collections.abc import Mapping, Sequence
from enum import Enum
from .authority import resolve_current
from .protocols import AuthorityDenied, AuthorityUnavailable, PrefilterScope

SETUP = (
    "SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE",
    "SET LOCAL statement_timeout='3s'",
    "SET LOCAL lock_timeout='1s'",
    "SET LOCAL idle_in_transaction_session_timeout='5s'",
)
READINESS_SQL = """SELECT pg_is_in_recovery() AS in_recovery,
 current_setting('transaction_read_only') AS read_only,
 current_setting('transaction_isolation') AS isolation,
 (SELECT setting::integer FROM pg_settings WHERE name='statement_timeout' AND unit='ms') AS statement_ms,
 (SELECT setting::integer FROM pg_settings WHERE name='lock_timeout' AND unit='ms') AS lock_ms,
 (SELECT setting::integer FROM pg_settings WHERE name='idle_in_transaction_session_timeout' AND unit='ms') AS idle_ms"""

def _require_idle(connection):
    try:
        status = connection.info.transaction_status
        valid = (connection.closed is False and connection.autocommit is False
                 and isinstance(status, Enum) and status.name == "IDLE")
    except BaseException:
        raise AuthorityUnavailable("connection state unavailable") from None
    if not valid:
        raise AuthorityUnavailable("open IDLE non-autocommit connection required") from None

class _NamedCursor:
    def __init__(self, cursor):
        self.cursor = cursor
    def fetchone(self):
        row = self.cursor.fetchone()
        if row is None:
            return None
        description = self.cursor.description
        names = [column.name for column in description]
        if any(type(n) is not str or not n for n in names) or len(names) != len(set(names)):
            raise AuthorityUnavailable("invalid named columns")
        if isinstance(row, Mapping):
            if set(row) != set(names):
                raise AuthorityUnavailable("named row mismatch")
            return dict(row)
        if isinstance(row, Sequence) and not isinstance(row, (str, bytes, bytearray)) and len(row) == len(names):
            return dict(zip(names, row))
        raise AuthorityUnavailable("unsupported row shape")

class _Transaction:
    fresh = True
    isolation_level = "read committed"
    def __init__(self, cursor):
        self.cursor = cursor
    def execute(self, sql, params):
        self.cursor.execute(sql, params)
        return _NamedCursor(self.cursor)

def resolve_in_fresh_transaction(connection, claims, deployment, operation="read"):
    """Own one fresh transaction, never the caller's connection or pool checkout.

    Existing transactions are refused without rollback. Returned scope remains
    unaudited prefilter only. A non-IDLE/closed connection after cleanup is
    unavailable and must be discarded by the caller; no close/reconnect here.
    """
    _require_idle(connection)
    scope = None
    body_error = None
    try:
        with connection.transaction():
            cursor = None
            try:
                cursor = connection.cursor()
                for statement in SETUP:
                    cursor.execute(statement)
                cursor.execute(READINESS_SQL)
                ready = _NamedCursor(cursor).fetchone()
                expected = {"in_recovery": False, "read_only": "off", "isolation": "read committed",
                            "statement_ms": 3000, "lock_ms": 1000, "idle_ms": 5000}
                if ready != expected or type(ready.get("in_recovery")) is not bool:
                    raise AuthorityUnavailable("primary transaction readiness failed")
                scope = resolve_current(claims, deployment, _Transaction(cursor), operation)
            except BaseException as error:
                body_error = error
                raise
            finally:
                # Closing before context exit makes failure roll back and dominate denial.
                if cursor is not None:
                    try:
                        cursor.close()
                    except BaseException:
                        raise AuthorityUnavailable("cursor cleanup failed") from None
        _require_idle(connection)
        if not isinstance(scope, PrefilterScope):
            raise AuthorityUnavailable("missing prefilter scope")
        return scope
    except BaseException as error:
        # Context cleanup has completed or failed; never rollback unowned work here.
        _require_idle(connection)
        if isinstance(error, AuthorityDenied):
            raise
        if not isinstance(error, Exception):
            if error is body_error:
                raise
            raise AuthorityUnavailable("transaction cleanup interrupted") from None
        raise AuthorityUnavailable("authority transaction unavailable") from None
