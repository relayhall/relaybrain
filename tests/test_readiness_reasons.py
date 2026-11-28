"""Readiness with reason codes (D1 §3.6, slice D1-b): the default-store conjunction (roles, schema, lifecycle
checkpoint, CAS, clock), each refusal named by a reason from one closed set, never `none`.

The store part runs against a scripted cursor that answers readiness.STORE_SQL and the two repository reads; the
real-PostgreSQL behaviour of the same statements is in tests/test_readiness_reasons_live.py."""
import ast
import asyncio
import os
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from relaybrain.foundation.postgres import readiness as r
from relaybrain.foundation.postgres.readiness import Readiness

LOGIN = "relaybrain_native"


class Failing(Exception):
    def __init__(self, sqlstate):
        super().__init__("fixture")
        self.sqlstate = sqlstate


class Cursor:
    def __init__(self, store):
        self.store = store
        self.statements = []
        self.row = None

    def execute(self, sql, args=()):
        self.statements.append(sql)
        if sql == r.STORE_SQL:
            if isinstance(self.store, Exception):
                raise self.store
            self.row = self.store

    def fetchone(self):
        row, self.row = self.row, None
        return row


class Scenario:
    def __init__(self, store=(LOGIN, LOGIN, "0.8.7"), parent=None, observation=None):
        self.cursor = Cursor(store)
        self.parent_value = parent if parent is not None else {"initialized": True}
        self.observation_value = observation or {"denied": False, "checked_at": 1, "authority_expires_at": 2}

    def pools(self):
        @contextmanager
        def connection(**kw):
            yield object()
        return SimpleNamespace(closed=False, content=SimpleNamespace(connection=connection))

    def repository(self):
        def parent(cursor):
            if isinstance(self.parent_value, Exception):
                raise self.parent_value
            return self.parent_value
        return SimpleNamespace(parent=parent, observation=lambda cursor, subject: self.observation_value)

    def transaction(self):
        cursor = self.cursor

        @contextmanager
        def transaction(connection):
            yield cursor
        return transaction


class Reasons(unittest.TestCase):
    def setUp(self):
        self.cas = tempfile.TemporaryDirectory()
        self.addCleanup(self.cas.cleanup)

    def check(self, scenario, *, login=LOGIN, cas=None, monitor=lambda: True):
        ready = Readiness(scenario.pools(), scenario.repository(), monitor, login=login,
                          cas=self.cas.name if cas is None else cas)
        try:
            with patch.object(r, "_transaction", scenario.transaction()):
                return asyncio.run(ready.check())
        finally:
            ready.close()

    def test_ready_reads_the_store_part_in_the_readiness_transaction(self):
        scenario = Scenario()
        self.assertEqual(self.check(scenario), r.READY)
        self.assertEqual(scenario.cursor.statements[:2],
                         ["SET LOCAL statement_timeout='100ms'", "SET LOCAL lock_timeout='25ms'"])
        self.assertIn(r.STORE_SQL, scenario.cursor.statements)

    def test_roles(self):
        for store in (("someone_else", "someone_else", "0.8.7"), (LOGIN, "relaybrain_owner", "0.8.7"),
                      ("relaybrain_owner", LOGIN, "0.8.7")):
            with self.subTest(store=store):
                self.assertEqual(self.check(Scenario(store=store)), r.Verdict(False, "role"))

    def test_vector_extension(self):
        for version in (None, "0.7.4", "0.7", "x.y", "", "0.8.0.0.1"):
            with self.subTest(version=version):
                self.assertEqual(self.check(Scenario(store=(LOGIN, LOGIN, version))), r.Verdict(False, "vector_extension"))
        for version in ("0.8.0", "0.8.7", "0.10.1", "1.0"):
            with self.subTest(version=version):
                self.assertEqual(self.check(Scenario(store=(LOGIN, LOGIN, version))), r.READY)

    def test_a_store_row_of_another_shape_is_an_error(self):
        self.assertEqual(self.check(Scenario(store=None)), r.Verdict(False, "error"))
        self.assertEqual(self.check(Scenario(store=(LOGIN, LOGIN))), r.Verdict(False, "error"))

    def test_schema_and_grant_states(self):
        for state, reason in (("42883", "schema"), ("42P01", "schema"), ("3F000", "schema"), ("42501", "role")):
            with self.subTest(state=state):
                self.assertEqual(self.check(Scenario(parent=Failing(state))), r.Verdict(False, reason))
                self.assertEqual(self.check(Scenario(store=Failing(state))), r.Verdict(False, reason))
                self.assertNotIn(reason, r.TRANSIENT)

    def test_cas(self):
        missing = os.path.join(self.cas.name, "missing")
        self.assertEqual(self.check(Scenario(), cas=missing), r.Verdict(False, "cas"))
        afile = os.path.join(self.cas.name, "file")
        Path(afile).write_text("x")
        self.assertEqual(self.check(Scenario(), cas=afile), r.Verdict(False, "cas"))
        link = os.path.join(self.cas.name, "link")
        os.mkdir(os.path.join(self.cas.name, "real"))
        os.symlink(os.path.join(self.cas.name, "real"), link)
        self.assertEqual(self.check(Scenario(), cas=link), r.Verdict(False, "cas"))
        if os.geteuid() != 0:  # root reads any mode
            closed = os.path.join(self.cas.name, "closed")
            os.mkdir(closed, 0o300)
            self.addCleanup(os.chmod, closed, 0o700)
            self.assertEqual(self.check(Scenario(), cas=closed), r.Verdict(False, "cas"))

    def test_the_clock_comes_first_and_a_missing_login_reads_no_store_part(self):
        self.assertEqual(self.check(Scenario(store=("x", "y", None)), monitor=lambda: False),
                         r.Verdict(False, "clock_evidence"))
        scenario = Scenario(store=("x", "y", None))
        self.assertEqual(self.check(scenario, login=None), r.READY)
        self.assertNotIn(r.STORE_SQL, scenario.cursor.statements)

    def test_the_checkpoint_reasons_are_unchanged(self):
        self.assertEqual(self.check(Scenario(parent={"initialized": False})), r.Verdict(False, "not_initialized"))
        self.assertEqual(self.check(Scenario(observation={"denied": True, "checked_at": 1, "authority_expires_at": 2})),
                         r.Verdict(False, "denied"))
        self.assertEqual(self.check(Scenario(observation={"denied": False, "checked_at": 2, "authority_expires_at": 2})),
                         r.Verdict(False, "expired"))


class ClosedSet(unittest.TestCase):
    def test_every_reason_the_module_can_name_is_in_the_closed_set(self):
        tree = ast.parse(Path(r.__file__).read_text("utf-8"))
        named = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "Verdict" and len(node.args) == 2:
                if isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                    named.add(node.args[1].value)
            if isinstance(node, ast.Return) and node.value is not None:
                # a constant, or each branch of a conditional expression (`return "expired" if expired else None`)
                values = [node.value.body, node.value.orelse] if isinstance(node.value, ast.IfExp) else [node.value]
                named.update(v.value for v in values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        named.discard("")
        self.assertTrue({"cas", "role", "schema", "vector_extension", "expired", "clock_evidence",
                         "awaiting-checkpoint"} <= named, named)
        self.assertLessEqual(named, r.REASONS)
        self.assertEqual(r.REASONS, r.TRANSIENT | r.VERDICTS | r.STARTUP)
        self.assertFalse(r.TRANSIENT & r.VERDICTS)
        self.assertFalse(r.STARTUP & (r.TRANSIENT | r.VERDICTS))
        self.assertNotIn("none", r.REASONS)

    def test_the_documented_vocabulary_is_the_closed_set(self):
        doc = (Path(__file__).resolve().parent.parent / "docs" / "solo-compose-images.md").read_text("utf-8")
        listed = doc.split("<!-- readiness-reasons -->")[1].split("<!-- /readiness-reasons -->")[0]
        names = {part.strip().strip("`") for part in listed.replace("\n", " ").split(",") if part.strip()}
        self.assertEqual(names, set(r.REASONS))


class Builder(unittest.TestCase):
    def test_the_packaged_api_passes_its_login_and_cas(self):
        import sys
        import types
        from relaybrain.runtime_pg import Pools, build_native
        from relaybrain.foundation.postgres.access_release import ClockBounds
        from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor
        from relaybrain.foundation.postgres.protocols import Deployment
        from test_postgres_runtime import FakePool
        dep = Deployment("00000000-0000-0000-0000-000000000001", "iss", "aud")
        bounds = ClockBounds(1000, 1000, 100, 1, 100000000)
        with tempfile.TemporaryDirectory() as cas, \
                patch.dict(sys.modules, {"psycopg_pool": types.SimpleNamespace(ConnectionPool=FakePool)}):
            built = build_native(pools=Pools("fixture", "fixture", factory=FakePool), deployment=dep,
                                 chain="00000000-0000-0000-0000-000000000002", public_keys={"fixture": object()},
                                 channel_secret="fixture", cas=cas, categories=["relaybrain:note"], bounds=bounds,
                                 monitor=DisciplineMonitor(bounds, "host", "primary"), capability_mode=True,
                                 login="relaybrain_native")
            try:
                self.assertEqual((built.source.ready.login, built.source.ready.cas), ("relaybrain_native", cas))
            finally:
                built.close()

    def test_the_service_passes_the_configured_native_login(self):
        source = (Path(__file__).resolve().parent.parent / "src" / "relaybrain" / "runtime_pg_service.py")
        if not source.exists():  # the installed wheel: read the module the import resolved
            from relaybrain import runtime_pg_service
            source = Path(runtime_pg_service.__file__)
        tree = ast.parse(source.read_text("utf-8"))
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and getattr(node.func, "id", None) == "build_native"]
        self.assertEqual(len(calls), 1)
        keywords = {k.arg: ast.unparse(k.value) for k in calls[0].keywords}
        self.assertEqual(keywords.get("login"), "c.native_user")
        self.assertEqual(keywords.get("cas"), "c.cas")


if __name__ == "__main__":
    unittest.main()
