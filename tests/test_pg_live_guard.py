"""The live-test DSN guard (tests/support/pg_live.py) checks the PARSED effective target, including the
libpq environment fallbacks, and refuses anything but loopback, a local socket or the named CI service.
Pure: no connection is opened. The reviewer's N0 demonstrations are rows here."""
import unittest
from types import SimpleNamespace

from support import pg_live

ALLOWED = (
    ({"host": "127.0.0.1"}, {}),
    ({"host": "localhost"}, {}),
    ({"host": "::1"}, {}),
    ({"host": "/var/run/postgresql"}, {}),
    ({}, {}),  # no host anywhere: the default local socket
    ({"host": "127.0.0.1", "hostaddr": "127.0.0.1"}, {}),
    ({"host": "127.0.0.1,/tmp"}, {}),
    ({}, {"PGHOST": "127.0.0.1"}),
    ({"host": "postgres"}, {"RB_TEST_PG_SERVICE_HOST": "postgres", "CI": "true"}),
    ({"host": "postgres"}, {"RB_TEST_PG_SERVICE_HOST": "postgres", "GITEA_ACTIONS": "true"}),
)
REFUSED = (
    ({"host": "db.example.org"}, {}),
    ({"host": "192.0.2.10"}, {}),
    ({"host": "127.0.0.1", "hostaddr": "192.0.2.1"}, {}),  # N0 review: host is only the TLS name here
    ({"service": "anything"}, {}),
    ({"host": "127.0.0.1"}, {"PGSERVICE": "anything"}),
    ({}, {"PGHOST": "192.0.2.10"}),  # N0 review: a host-less DSN falls back to PGHOST
    ({}, {"PGHOSTADDR": "192.0.2.10"}),
    ({"host": "127.0.0.1,db.example.org"}, {}),
    ({"host": "postgres"}, {}),  # a service name is allowed only when it is the named CI service
    ({"host": "postgres"}, {"RB_TEST_PG_SERVICE_HOST": "postgres"}),  # refused outside CI
    ({"host": "postgres"}, {"RB_TEST_PG_SERVICE_HOST": "pg", "CI": "true"}),
    ({"host": "postgres", "hostaddr": "127.0.0.1"}, {"RB_TEST_PG_SERVICE_HOST": "postgres", "CI": "true"}),
    ({"host": "db.example.org"}, {"RB_TEST_PG_SERVICE_HOST": "db.example.org", "CI": "true"}),  # not a single label
)


class DsnGuard(unittest.TestCase):
    def test_allowed_targets(self):
        for params, environ in ALLOWED:
            with self.subTest(params=params, environ=environ):
                self.assertEqual(pg_live.check_params(params, environ), params)

    def test_refused_targets(self):
        for params, environ in REFUSED:
            with self.subTest(params=params, environ=environ):
                with self.assertRaises(pg_live.UnsafeTarget):
                    pg_live.check_params(params, environ)

    def test_the_connection_is_checked_where_it_actually_went(self):
        def conn(host, hostaddr=""):
            return SimpleNamespace(info=SimpleNamespace(host=host, hostaddr=hostaddr))
        pg_live.check_connection(conn("127.0.0.1", "127.0.0.1"), {})
        pg_live.check_connection(conn("/var/run/postgresql"), {})
        pg_live.check_connection(conn("postgres", "172.18.0.3"), {"RB_TEST_PG_SERVICE_HOST": "postgres", "CI": "true"})
        for bad, environ in ((conn("db.example.org", "192.0.2.4"), {}), (conn("127.0.0.1", "192.0.2.4"), {}),
                             (conn("postgres", "8.8.8.8"), {"RB_TEST_PG_SERVICE_HOST": "postgres", "CI": "true"}),
                             (conn("postgres", "172.18.0.3"), {"RB_TEST_PG_SERVICE_HOST": "postgres"}),
                             (conn("postgres", "172.18.0.3"), {})):
            with self.subTest(info=bad.info, environ=environ):
                with self.assertRaises(pg_live.UnsafeTarget):
                    pg_live.check_connection(bad, environ)

    def test_a_dsn_string_is_parsed_by_libpq_rules(self):
        try:
            import psycopg  # noqa: F401
        except ImportError:
            self.skipTest("psycopg not installed")
        pg_live.check_dsn("host=127.0.0.1 port=5432 dbname=postgres", {})
        pg_live.check_dsn("postgresql://u@127.0.0.1:5432/postgres", {})
        for text in ("postgresql://u@db.example.org/postgres", "host=127.0.0.1 hostaddr=192.0.2.1",
                     "service=anything", "dbname=postgres"):
            environ = {"PGHOST": "192.0.2.10"} if text == "dbname=postgres" else {}
            with self.subTest(dsn=text):
                with self.assertRaises(pg_live.UnsafeTarget):
                    pg_live.check_dsn(text, environ)


if __name__ == "__main__":
    unittest.main()
