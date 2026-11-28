"""Pure checks of the erasure executor and registered migration 0014_erasure (default store N2b).

No database: the live drill is tests/test_erasure_live.py. These pin that 0014 is registered where the runner reads it
(the registry, sql/registry.json, a schema snapshot, the migrations directory; nothing left in docs/proposals but the
ratified README), that the executor's step order and table list are 0014's, that its provisioning file
(deployment/target-roles/provision-erasure.sql) grants its login only USAGE and EXECUTE on the path's
functions, that the receipt's residuals are the ones docs/erasure.md states (verbatim), the executor's input
refusals and CAS-file handling, and its control flow over a recording connection (order, resume after the last
recorded step, the fault seam rolling a step back, no VACUUM before the horizon is clear and a bounded refusal
when it never is, naming every kind of holder; the statistics rewrite checked, then rewritten, then journalled).
The signed erasure order (NM D-4, docs/erasure-signed-orders.md): verification by refusal code before any connection,
expiry and resume, replay, no cross-type confusion, key rotation, the config's trust settings, the envelope.
"""
import base64
import hashlib
import hmac
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from relaybrain import security
from relaybrain.foundation.postgres import erasure, migrations
from support import erasure_fixture

ROOT = Path(__file__).resolve().parents[1]
SQL_DIR = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql"
MIGRATION = SQL_DIR / "0014_erasure.sql"
PROVISIONING = ROOT / "deployment" / "target-roles" / "provision-erasure.sql"


def statements(text):
    body = re.sub(r"--[^\n]*", "", text)
    return [re.sub(r"\s+", " ", s).strip() for s in body.split(";") if s.strip()]


class Registered0014(unittest.TestCase):
    def test_registered_where_the_runner_reads_it(self):
        registry = json.loads((SQL_DIR / "registry.json").read_text("utf-8"))
        self.assertEqual(registry["14"], {"file": "0014_erasure.sql", "sha256": migrations.REGISTRY[14][1]})
        self.assertEqual(migrations.REGISTRY[14][0], "0014_erasure.sql")
        self.assertEqual(migrations.registered_migration(14).sql, MIGRATION.read_bytes())
        snapshots = json.loads((SQL_DIR / "schema-snapshots.json").read_text("utf-8"))
        self.assertEqual(snapshots["versions"]["14"]["file"], "0014_erasure.sql")
        # Moved, not copied: the proposal directory keeps only its ratified README.
        self.assertEqual(sorted(p.name for p in (ROOT / "docs" / "proposals" / "0014-erasure").iterdir()), ["README.md"])
        self.assertTrue(PROVISIONING.exists())

    def test_executor_step_order_and_tables_are_the_migrations(self):
        text = MIGRATION.read_text("utf-8")
        order = re.search(r"SELECT ARRAY\[([^\]]*)\]::text\[\]", text).group(1)
        self.assertEqual(tuple(re.findall(r"'([a-z]+)'", order)), erasure.STEPS)
        tables = re.search(r"SELECT ARRAY\[([^\]]*)\]::regclass\[\]", text).group(1)
        self.assertEqual(tuple(re.findall(r"'([a-z_.]+)'", tables)), erasure.AFFECTED_TABLES)
        # 0018 replaces rb_erasure.affected_tables with the list 0017_notes left (0014's seven and the two note tables),
        # in its order, and the chunk keyword rows (N5) after it. Both lists are read off the registered files, so the
        # composition is checked against 0017's text, not against the executor's constant alone.
        notes = (SQL_DIR / "0017_notes.sql").read_text("utf-8")
        notes = re.search(r"FUNCTION rb_erasure\.affected_tables\(\).*?SELECT ARRAY\[([^\]]*)\]::regclass\[\]", notes, re.S).group(1)
        later = (SQL_DIR / "0018_lexical_chunks.sql").read_text("utf-8")
        later = re.search(r"FUNCTION rb_erasure\.affected_tables\(\).*?SELECT ARRAY\[([^\]]*)\]::regclass\[\]", later, re.S).group(1)
        self.assertEqual(tuple(re.findall(r"'([a-z_.]+)'", later)),
                         tuple(re.findall(r"'([a-z_.]+)'", notes)) + ("rb_lexical.lexical_chunks",))
        self.assertEqual(tuple(re.findall(r"'([a-z_.]+)'", later)), erasure.CHUNKS_AFFECTED_TABLES)
        self.assertEqual(len(set(erasure.CHUNKS_AFFECTED_TABLES)), 10)
        self.assertEqual(erasure.STEPS[:len(erasure.DB_STEPS)], erasure.DB_STEPS)
        self.assertEqual(erasure.STEPS[len(erasure.DB_STEPS):], ("cas", "compact"))
        # run_step accepts exactly the database steps.
        accepted = re.search(r"p_step NOT IN \(([^)]*)\)", text).group(1)
        self.assertEqual(tuple(re.findall(r"'([a-z]+)'", accepted)), erasure.DB_STEPS)

    def test_the_replaced_trigger_functions_keep_their_messages_and_refuse_update(self):
        text = MIGRATION.read_text("utf-8")
        for name, message in (("rb_content.immutable_revision", "revisions are append only"),
                              ("rb_model.immutable_chunk", "chunks are immutable"),
                              ("rb_model.immutable_artifact", "vector artifacts are immutable")):
            body = re.search(r"CREATE OR REPLACE FUNCTION " + re.escape(name) + r"\(\).*?END \$f\$;", text, re.S).group(0)
            self.assertIn("IF TG_OP='DELETE' AND rb_erasure.covers_", body)
            self.assertIn("RAISE EXCEPTION '" + message + "'", body)
            self.assertEqual(body.count("RETURN OLD"), 1)
            self.assertNotIn("RETURN NEW", body)
        # No earlier migration file is touched: 0014 replaces bodies, the files stay byte-identical.
        for version in range(1, 14):
            migrations.registered_migration(version)

    def test_definer_functions_pin_search_path_and_grant_nothing(self):
        text = MIGRATION.read_text("utf-8")
        for match in re.finditer(r"CREATE (?:OR REPLACE )?FUNCTION ([a-z_.]+)\((.*?)\$f\$", text, re.S):
            self.assertIn("SET search_path=pg_catalog", match.group(0), match.group(1))
        self.assertNotRegex("\n".join(statements(text)), r"(?i)\bGRANT\b")
        self.assertIn("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_erasure FROM PUBLIC", text)

    def test_the_receipt_residuals_are_the_documented_ones(self):
        residuals = erasure_fixture.proposal_residuals(MIGRATION.read_text("utf-8"))
        self.assertEqual(len(residuals), 6)
        docs = re.sub(r"\s+", " ", (ROOT / "docs" / "erasure.md").read_text("utf-8"))
        for residual in residuals:
            self.assertIn(residual, docs)
        for topic in ("WAL", "backups written before closed_at", "freed filesystem blocks", "planner statistics",
                      "access-decision audit", "hot_standby_feedback"):
            self.assertTrue(any(topic in r for r in residuals), topic)
        # The backup claim names its exceptions (no unqualified "excludes it").
        self.assertNotIn("backups written after it exclude it", " ".join(residuals))


class Provisioning(unittest.TestCase):
    def setUp(self):
        self.text = PROVISIONING.read_text("utf-8")
        self.statements = statements(self.text)
        self.sql = MIGRATION.read_text("utf-8")

    def test_no_secret_public_grant_membership_or_attribute(self):
        joined = ";".join(self.statements)
        self.assertNotRegex(joined, r"(?i)\bPASSWORD\b")
        self.assertNotRegex(joined, r"(?i)GRANT [^;]* TO PUBLIC")
        self.assertNotRegex(joined, r"(?i)GRANT [^;]*\bROLE\b")
        for s in self.statements:
            self.assertNotRegex(s, r"(?i)(?<!NO)\b(SUPERUSER|CREATEDB|CREATEROLE|REPLICATION|BYPASSRLS)\b", s)

    def test_the_login_gets_usage_and_execute_on_the_path_only(self):
        grants = [s for s in self.statements if s.startswith("GRANT ")]
        self.assertEqual(len(grants), 2)
        self.assertEqual(grants[0], "GRANT USAGE ON SCHEMA rb_erasure TO relaybrain_erasure")
        self.assertTrue(grants[1].startswith("GRANT EXECUTE ON FUNCTION ") and grants[1].endswith(" TO relaybrain_erasure"))
        granted = set(re.findall(r"rb_erasure\.([a-z_]+)\(", grants[1]))
        definers = {m.group(1) for m in re.finditer(r"CREATE FUNCTION rb_erasure\.([a-z_]+)\([^)]*\)\s*(?:RETURNS [^\n]*\n)?LANGUAGE [a-z]+ (?:STABLE )?SECURITY DEFINER", self.sql)}
        # Every SECURITY DEFINER function but the two trigger functions is the path; the login gets exactly those.
        self.assertEqual(definers - {"insert_guard", "head_guard"}, granted)
        self.assertEqual(granted, {"open", "run_step", "cas_candidates", "record_cas", "horizon", "mark_horizon", "record_compaction",
                                   "close", "mark_statistics", "record_statistics", "state", "open_requests"})


class Inputs(unittest.TestCase):
    def test_policy(self):
        self.assertEqual(erasure.policy(14), {"backup_retention_days": 14, "wal_archive_retention_days": None})
        self.assertEqual(erasure.policy(0, 30)["wal_archive_retention_days"], 30)
        for bad in ((-1,), (3651,), (1.5,), ("7",), (True,), (7, -1), (7, 1.0)):
            with self.subTest(bad=bad), self.assertRaises(erasure.ErasureRefused):
                erasure.policy(*bad)

    def test_cas_lock_key(self):
        d = "a" * 64
        self.assertEqual(erasure.cas_lock_key(d), erasure.cas_lock_key(d))
        self.assertNotEqual(erasure.cas_lock_key(d), erasure.cas_lock_key("b" * 64))
        self.assertTrue(-2 ** 63 <= erasure.cas_lock_key(d) < 2 ** 63)
        for bad in ("A" * 64, "a" * 63, "../" + "a" * 61, None, b"a" * 64):
            with self.subTest(bad=bad), self.assertRaises(erasure.ErasureRefused):
                erasure.cas_lock_key(bad)

    def test_remove_cas_file(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            d = "c" * 64
            (Path(root) / d).write_bytes(b"x")
            self.assertTrue(erasure.remove_cas_file(root, d))
            self.assertFalse((Path(root) / d).exists())
            self.assertTrue(erasure.remove_cas_file(root, d))          # absent: still erased (idempotent)
            target = Path(outside) / "keep"
            target.write_bytes(b"keep")
            link = "d" * 64
            os.symlink(target, Path(root) / link)
            with self.assertRaises(erasure.ErasureRefused):
                erasure.remove_cas_file(root, link)
            self.assertEqual(target.read_bytes(), b"keep")
            with self.assertRaises(erasure.ErasureRefused):
                erasure.remove_cas_file(root, "../" + "e" * 61)


class _Cursor:
    def __init__(self, connection):
        self.c = connection
        self.result = None

    def execute(self, sql, args=()):
        self.c.log.append((sql, args))
        self.result = self.c.answer(sql, args)
        return self

    def fetchone(self):
        return self.result[0] if self.result else None

    def fetchall(self):
        return list(self.result or [])


class _Tx:
    def __init__(self, connection):
        self.c = connection

    def __enter__(self):
        self.c.log.append(("BEGIN", ()))

    def __exit__(self, kind, value, tb):
        self.c.log.append(("ROLLBACK" if kind else "COMMIT", ()))
        return False


class _Recording:
    """A connection double for control flow only: it answers the executor's own statements from a journal."""

    def __init__(self, done=(), closed=False, clear_after=0, *, ref="ref", tombstoned=True, head_exists=True,
                 request_exists=None, receipt=None, session_user="relaybrain_erasure", reported_path=None):
        self.log = []
        self.done = list(done)
        self.closed = closed
        self.autocommit = True
        self.polls = 0
        self.clear_after = clear_after      # horizon polls answered "not clear" before the first "clear"
        self.ref = ref
        self.tombstoned = tombstoned
        self.head_exists = head_exists
        self.request_exists = request_exists
        self.receipt = receipt
        self.session_user = session_user
        self.reported_path = reported_path
        self.opened = []
        self.closed_connection = False

    def close(self):
        self.closed_connection = True

    def transaction(self):
        return _Tx(self)

    def cursor(self):
        return _Cursor(self)

    def answer(self, sql, args):
        if sql == getattr(erasure, "SESSION_USER_SQL", None):
            return [(self.session_user,)]
        if sql == getattr(erasure, "HEAD_BY_REF_SQL", None):
            if not self.head_exists or args[1] != self.ref:
                return []
            return [(self.ref, self.tombstoned)]
        if sql == getattr(erasure, "HEAD_BY_SHA256_SQL", None):
            import hashlib
            digest = hashlib.sha256(self.ref.encode("utf-8")).hexdigest()
            if not self.head_exists or args[1] != digest:
                return []
            return [(self.ref, self.tombstoned)]
        if sql == erasure.PATH_PRESENT_SQL:
            return [(self.reported_path is not None,)]
        if sql == erasure.PATH_SQL:
            return [(self.reported_path,)]
        if sql == erasure.OPEN_SQL:
            self.opened.append(args)
            return [({"revisions": [], "artifacts": [], "digests": []},)]
        if sql == erasure.STATE_SQL:
            exists = bool(self.opened) or (
                self.request_exists
                if self.request_exists is not None
                else bool(self.done or self.closed or self.ref == "ref")
            )
            if not exists:
                return []
            rcpt = self.receipt if self.receipt is not None else ({"receipt": True} if self.closed else None)
            return [(self.ref, self.closed, list(self.done), rcpt)]
        if sql == erasure.STEP_SQL:
            self.done.append(args[2])
            return [(1,)]
        if sql == erasure.CANDIDATES_SQL:
            return []
        if sql == erasure.RECORD_CAS_SQL:
            self.done.append("cas")
            return [(0,)]
        if sql == erasure.HORIZON_SQL:
            self.polls += 1
            clear = self.clear_after is not None and self.polls > self.clear_after
            return [({"phase": "statistics" if "compact" in self.done else "compact", "xid": "7", "clear": clear,
                      "blockers": [] if clear else [{"source": "session", "pid": 42, "backend_type": "client backend"}]},)]
        if sql == erasure.MARK_HORIZON_SQL:
            return [({"xid": "7", "blockers": 0},)]
        if sql == erasure.RECORD_COMPACTION_SQL:
            self.done.append("compact")
            return [("0/0",)]
        if sql == erasure.MARK_STATISTICS_SQL:
            return [({"phase": "statistics", "xid": "8", "blockers": 0},)]
        if sql == erasure.RECORD_STATISTICS_SQL:
            if "statistics" not in self.done:
                self.done.append("statistics")
            return [({"phase": "statistics", "xid": "8", "lsn": "0/1"},)]
        if sql == erasure.AFFECTED_SQL:
            tables = self.reported_path["affected_tables"] if self.reported_path is not None else erasure.AFFECTED_TABLES
            return [(t,) for t in tables]
        if sql == erasure.CLOSE_SQL:
            return [({"closed": True, "policy": json.loads(args[2])},)]
        return [(None,)]


class ExecutorFlow(unittest.TestCase):
    D, R = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"

    def eraser(self, connection, owner, fault=None, **options):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        return erasure.Eraser(connection, owner, self.tmp.name, {"backup_retention_days": 7}, fault=fault, **options)

    def test_no_rewrite_before_the_horizon_is_clear_and_a_bounded_refusal(self):
        now = [0.0]
        clock, sleep = (lambda: now[0]), (lambda s: now.__setitem__(0, now[0] + s))
        c, o = _Recording(clear_after=3), _Recording()
        self.eraser(c, o, horizon_wait_ms=5000, clock=clock, sleep=sleep).run(self.D, self.R)
        self.assertGreaterEqual(c.polls, 4)
        first_mark = [s for s, _ in c.log].index(erasure.MARK_HORIZON_SQL)
        self.assertEqual(sum(1 for s, _ in c.log[:first_mark] if s == erasure.HORIZON_SQL), 4)
        self.assertEqual(len([s for s, _ in o.log if s.startswith("VACUUM")]), len(erasure.AFFECTED_TABLES))
        # Never clear: refused at the deadline, the request left open, no rewrite at all.
        now[0] = 0.0
        c, o = _Recording(clear_after=None), _Recording()
        with self.assertRaisesRegex(erasure.ErasureRefused, r"compaction refused: 1 snapshot.*after 1000 ms: session pid 42"):
            self.eraser(c, o, horizon_wait_ms=1000, clock=clock, sleep=sleep).run(self.D, self.R)
        self.assertEqual([s for s, _ in o.log if s.startswith("VACUUM")], [])
        self.assertNotIn(erasure.MARK_HORIZON_SQL, [s for s, _ in c.log])
        self.assertNotIn(erasure.CLOSE_SQL, [s for s, _ in c.log])
        self.assertGreaterEqual(now[0], 1.0)

    def test_the_refusal_names_every_kind_of_holder(self):
        horizon = {"phase": "compact", "xid": "900", "blockers": [
            {"source": "running_transactions", "xid": "900", "snapshot_xmin": "880"},
            {"source": "session", "pid": 41, "backend_type": "client backend", "database": "other"},
            {"source": "prepared_transaction", "xid": "881", "database": "other"},
            {"source": "replication_slot", "slot": "s1"}]}
        message = erasure._horizon_refusal(horizon, 1000)
        for part in ("compaction refused: 4 snapshot(s)", "transaction ids at or before xid 900 still running in the cluster (snapshot xmin 880)",
                     "session pid 41 (client backend, database other)", "prepared transaction xid 881 (database other)",
                     "replication slot s1", "after 1000 ms"):
            self.assertIn(part, message)
        self.assertIn("statistics rewrite refused", erasure._horizon_refusal(dict(horizon, phase="statistics"), 0))

    def test_statistics_rewrite_only_after_close_and_after_its_horizon(self):
        c, o, catalog = _Recording(), _Recording(), _Recording()
        with self.assertRaisesRegex(erasure.ErasureRefused, "before the erasure is closed"):
            self.eraser(c, o).rewrite_statistics(catalog, self.D, self.R)
        c = _Recording(done=erasure.STEPS, closed=True)
        addendum = self.eraser(c, o).rewrite_statistics(catalog, self.D, self.R)
        self.assertEqual(addendum["phase"], "statistics")
        self.assertEqual([s for s, _ in catalog.log], ["VACUUM (FULL) " + r for r in erasure.STATISTICS_CATALOGS])
        # The database checks before the rewrite and journals after it.
        calls = [s for s, _ in c.log if s in (erasure.HORIZON_SQL, erasure.MARK_STATISTICS_SQL, erasure.RECORD_STATISTICS_SQL)]
        self.assertEqual(calls[-2:], [erasure.MARK_STATISTICS_SQL, erasure.RECORD_STATISTICS_SQL])
        self.assertEqual(set(calls[:-2]), {erasure.HORIZON_SQL})
        # Journalled already: returned, no second rewrite.
        c, catalog = _Recording(done=erasure.STEPS + ("statistics",), closed=True), _Recording()
        self.assertEqual(self.eraser(c, o).rewrite_statistics(catalog, self.D, self.R)["phase"], "statistics")
        self.assertEqual(catalog.log, [])
        self.assertNotIn(erasure.MARK_STATISTICS_SQL, [s for s, _ in c.log])
        now = [0.0]
        c, catalog = _Recording(done=erasure.STEPS, closed=True, clear_after=None), _Recording()
        with self.assertRaisesRegex(erasure.ErasureRefused, "statistics rewrite refused"):
            self.eraser(c, o, horizon_wait_ms=0, clock=lambda: now[0], sleep=lambda s: None).rewrite_statistics(catalog, self.D, self.R)
        self.assertEqual(catalog.log, [])

    def test_runs_every_step_in_order_then_closes(self):
        c, o = _Recording(), _Recording()
        receipt = self.eraser(c, o).run(self.D, self.R)
        self.assertEqual(c.done, list(erasure.STEPS))
        self.assertEqual(receipt["policy"], {"backup_retention_days": 7, "wal_archive_retention_days": None})
        self.assertEqual([s for s, _ in o.log if s.startswith("VACUUM")], ["VACUUM (FULL, ANALYZE) " + t for t in erasure.AFFECTED_TABLES])

    def test_resume_continues_after_the_last_recorded_step(self):
        c, o = _Recording(done=erasure.STEPS[:4]), _Recording()
        self.eraser(c, o).run(self.D, self.R)
        steps = [a[2] for s, a in c.log if s == erasure.STEP_SQL]
        self.assertEqual(steps, list(erasure.DB_STEPS[4:]))

    def test_a_closed_request_returns_its_receipt_and_runs_nothing(self):
        c, o = _Recording(done=erasure.STEPS, closed=True), _Recording()
        self.assertEqual(self.eraser(c, o).run(self.D, self.R), {"receipt": True})
        self.assertEqual([s for s, _ in c.log if s not in (erasure.STATE_SQL, "BEGIN", "COMMIT")], [])
        self.assertEqual(o.log, [])

    def test_a_fault_inside_a_step_rolls_that_step_back_and_stops(self):
        class Crash(Exception):
            pass

        def fault(step, phase):
            if (step, phase) == ("chunks", "inside"):
                raise Crash()
        c, o = _Recording(), _Recording()
        with self.assertRaises(Crash):
            self.eraser(c, o, fault).run(self.D, self.R)
        chunk = [i for i, (s, a) in enumerate(c.log) if s == erasure.STEP_SQL and a[2] == "chunks"][0]
        self.assertEqual(next(s for s, _ in c.log[chunk:] if s in ("COMMIT", "ROLLBACK")), "ROLLBACK")
        self.assertNotIn(erasure.CLOSE_SQL, [s for s, _ in c.log])

    def test_refusals_before_any_statement(self):
        c, o = _Recording(), _Recording()
        e = self.eraser(c, o)
        for args in (("not-a-uuid", self.R), (self.D, "x"), (None, self.R)):
            with self.subTest(args=args), self.assertRaises(erasure.ErasureRefused):
                e.run(*args)
        with self.assertRaises(erasure.ErasureRefused):
            e.open(self.D, "")
        self.assertEqual(c.log, [])
        with self.assertRaises(erasure.ErasureRefused):
            erasure.Eraser(c, o, "/nonexistent-cas-directory", {"backup_retention_days": 7})
        with self.assertRaises(erasure.ErasureRefused):
            erasure.Eraser(c, o, self.tmp.name, {"backup_retention_days": "7"})
        for bad in (-1, 1.5, "60000", 86400001):
            with self.subTest(horizon_wait_ms=bad), self.assertRaises(erasure.ErasureRefused):
                erasure.Eraser(c, o, self.tmp.name, {"backup_retention_days": 7}, horizon_wait_ms=bad)


class _SignedOrders:
    """Synthetic core keys, a Guardian config and an erasure config of one deployment, and orders signed like the
    core signs them (design section 1.6). Keys a and b are pinned; key c is not."""

    D = "11111111-1111-4111-8111-111111111111"
    R = "22222222-2222-4222-8222-222222222222"
    ISS = "synthetic-core"
    AUD = "synthetic-native-source"
    NOTE_REF = "note/" + "c" * 32

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.ref_sha256 = hashlib.sha256(self.NOTE_REF.encode("utf-8")).hexdigest()
        self.notes_path = {"steps": list(erasure.NOTES_STEPS), "affected_tables": list(erasure.CHUNKS_AFFECTED_TABLES)}
        self.private = {kid: Ed25519PrivateKey.generate() for kid in ("a", "b", "c")}
        self.pem = {}
        for kid, key in self.private.items():
            path = self.root / ("key-" + kid + ".pem")
            path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                           serialization.PublicFormat.SubjectPublicKeyInfo))
            os.chmod(path, 0o644)
            self.pem[kid] = str(path)
        self.keys = {kid: self.private[kid].public_key() for kid in ("a", "b")}
        self.cas_dir = self.root / "cas"
        self.cas_dir.mkdir()
        self.order_dir = self.root / "orders"
        self.order_dir.mkdir()
        self.guardian = self.write_guardian()
        self.config = self.write_config()

    def write_json(self, name, document, mode=0o600):
        path = self.root / name
        path.write_text(json.dumps(document), encoding="utf-8")
        os.chmod(path, mode)
        return path

    def write_guardian(self, kids=("a", "b"), **deployment):
        names = dict({"id": self.D, "issuer": self.ISS, "audience": self.AUD, "chain": "33333333-3333-4333-8333-333333333333"},
                     **deployment)
        return self.write_json("guardian.json", {"schema_version": 1, "deployment": names,
                                                 "public_key_files": {k: self.pem[k] for k in kids}})

    def write_config(self, drop=(), kids=("a", "b"), **changes):
        document = {"deployment": self.D, "issuer": self.ISS, "audience": self.AUD,
                    "public_key_files": {k: self.pem[k] for k in kids}, "guardian_config": str(self.guardian),
                    "order_dir": str(self.order_dir), "cas_dir": str(self.cas_dir),
                    "erasure_conninfo": "postgresql://relaybrain_erasure@127.0.0.1/rb",
                    "owner_conninfo": "postgresql://relaybrain_migration_owner@127.0.0.1/rb",
                    "backup_retention_days": 14}
        document.update(changes)
        for key in drop:
            document.pop(key)
        return self.write_json("erasure.json", document)

    def claims(self, now=None, **changes):
        iat = int(time.time() if now is None else now)
        claims = {"iss": self.ISS, "act": "relayhall-core", "aud": self.AUD, "rid": self.R, "src": self.AUD,
                  "rsh": self.ref_sha256, "iat": iat, "nbf": iat - 10, "exp": iat + security.ORDER_LIFETIME_SECONDS,
                  "jti": base64.urlsafe_b64encode(os.urandom(18)).decode("ascii")}
        claims.update(changes)
        return claims

    def sign(self, kid="a", typ=security.ERASURE_ORDER_TYP, now=None, drop=(), key=None, **changes):
        claims = self.claims(now, **changes)
        for name in drop:
            claims.pop(name)
        return jwt.encode(claims, key or self.private[kid], algorithm="EdDSA", headers={"kid": kid, "typ": typ})

    def write_order(self, token, rid=None, document=None):
        return self.write_json("orders/" + (rid or self.R) + ".json",
                               document if document is not None else {"signed_order": token})

    def parse(self, token, now=None, ref=None):
        return erasure.parse_order({"signed_order": token}, keys=self.keys, issuer=self.ISS, audience=self.AUD,
                                   ref=ref, now=now)

    def eraser(self, c, o):
        return erasure.Eraser(c, o, str(self.cas_dir), {"backup_retention_days": 7})

    def connections(self, **state):
        state.setdefault("ref", self.NOTE_REF)
        state.setdefault("reported_path", self.notes_path)
        return (_Recording(**state), _Recording(session_user="relaybrain_migration_owner", **state))

    def run_cli(self, *extra, conns=None, config=None):
        connects = []
        pool = list(conns or self.connections())

        def connect(*args, **kwargs):
            connects.append(args[0])
            return pool.pop(0)

        out = io.StringIO()
        argv = ["run", "--order", self.R, "--config", str(config or self.config)] + list(extra)
        with mock.patch.object(erasure, "_connect", side_effect=connect), redirect_stdout(out):
            code = erasure.main(argv)
        return code, json.loads(out.getvalue()), connects

    def assertRefusedBeforeConnect(self, expected, *extra, config=None):
        code, payload, connects = self.run_cli(*extra, config=config)
        self.assertEqual((code, payload.get("refused"), connects), (2, expected, []), payload)


def _tamper(token):
    """One changed byte in the claims segment (header and signature untouched)."""
    header, payload, signature = token.split(".")
    i = len(payload) // 2
    payload = payload[:i] + ("A" if payload[i] != "A" else "B") + payload[i + 1:]
    return ".".join((header, payload, signature))


class _Control:
    def __init__(self):
        self.audits = 0

    def audit(self, *args, **kwargs):
        self.audits += 1


class SignedOrderVerification(_SignedOrders, unittest.TestCase):
    """Design section 1.6: the executor verifies the core's signature, its own typ, a pinned kid, issuer, audience,
    exactly the claims of the table, and the lifetime ruled by E794 (7 days, 10 s leeway)."""

    def test_the_ruled_lifetime_and_key_pin_window(self):
        self.assertEqual(security.ORDER_LIFETIME_SECONDS, 7 * 24 * 3600)
        self.assertEqual(security.ORDER_LEEWAY_SECONDS, 10)
        self.assertEqual(security.ORDER_KEY_PIN_SECONDS, 7 * 24 * 3600 + 10)
        self.assertEqual(security.ERASURE_ORDER_TYP, "rh-knowledge-erasure-order+jwt")
        self.assertEqual(security.ORDER_CLAIMS, {"iss", "act", "aud", "rid", "src", "rsh", "iat", "nbf", "exp", "jti"})

    def test_a_core_signed_order_verifies_to_its_claims(self):
        token = self.sign()
        order = self.parse(token, ref=self.NOTE_REF)
        claims = jwt.decode(token, options={"verify_signature": False})
        self.assertIsInstance(order, erasure.VerifiedOrder)
        self.assertEqual((order.request_id, order.source, order.ref_sha256, order.ref, order.kid, order.jti, order.expired),
                         (self.R, self.AUD, self.ref_sha256, self.NOTE_REF, "a", claims["jti"], False))
        with self.assertRaises(AttributeError):
            order.request_id = "33333333-3333-4333-8333-333333333333"
        with self.assertRaises(erasure.ErasureRefused):
            erasure.VerifiedOrder(object(), "a", claims, ref=None, expired=False)

    def test_a_plain_or_wrapped_order_is_refused_unsigned(self):
        plain = {"request_id": self.R, "source": self.AUD, "ref_sha256": self.ref_sha256}
        for candidate in (plain, {"order": plain}, {"appliedEffect": {"order": plain}},
                          {"signed_order": self.sign(), "request_id": self.R}, {"signed_order": None},
                          {"signed_order": "not-a-jws"}, json.dumps({"signed_order": self.sign()}), None, []):
            with self.subTest(candidate=str(candidate)[:40]), self.assertRaisesRegex(erasure.ErasureRefused, "^order unsigned$"):
                erasure.parse_order(candidate, keys=self.keys, issuer=self.ISS, audience=self.AUD)

    def test_a_tampered_order_is_refused_signature(self):
        with self.assertRaisesRegex(erasure.ErasureRefused, "^order signature$"):
            self.parse(_tamper(self.sign()))

    def test_an_unknown_key_id_is_refused(self):
        with self.assertRaisesRegex(erasure.ErasureRefused, "^order key unknown$"):
            self.parse(self.sign(kid="c"))

    def test_an_assertion_typ_is_refused_order_type(self):
        for typ in (security.WRITE_TYP, "rh-knowledge-assertion+jwt", "JWT"):
            with self.subTest(typ=typ), self.assertRaisesRegex(erasure.ErasureRefused, "^order type$"):
                self.parse(self.sign(typ=typ))

    def _forged_order(self, alg, signature=None, secret=None):
        """A compact JWS with the order's typ, a pinned kid and the right claims, but a header alg other than EdDSA:
        either a junk signature or an HMAC made with `secret`."""
        def b64(raw):
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        header = {"alg": alg, "typ": security.ERASURE_ORDER_TYP, "kid": "a"}
        signing = b64(json.dumps(header).encode("utf-8")) + "." + b64(json.dumps(self.claims()).encode("utf-8"))
        if secret is not None:
            signature = b64(hmac.new(secret, signing.encode("ascii"), hashlib.sha256).digest())
        return signing + "." + signature

    def _forged_orders(self):
        pinned_public_pem = Path(self.pem["a"]).read_bytes()
        return (
            ("alg none, junk signature", self._forged_order("none", signature="QUFBQUFBQUE")),
            ("alg None, junk signature", self._forged_order("None", signature="QUFBQUFBQUE")),
            ("alg HS256, a shared secret", self._forged_order("HS256", secret=b"s" * 32)),
            ("alg HS256, the pinned public key as the secret", self._forged_order("HS256", secret=pinned_public_pem)),
        )

    def test_an_order_whose_alg_is_not_eddsa_is_refused_before_any_connection(self):
        for label, token in self._forged_orders():
            with self.subTest(label), self.assertRaisesRegex(erasure.ErasureRefused, "^order signature$"):
                self.parse(token)
            self.write_order(token)
            self.assertRefusedBeforeConnect("order signature")

    def test_the_alg_is_refused_on_the_header_alone_before_any_signature_check(self):
        for label, token in self._forged_orders():
            with self.subTest(label), mock.patch.object(security.jwt, "decode", wraps=jwt.decode) as decode:
                with self.assertRaisesRegex(erasure.ErasureRefused, "^order signature$"):
                    self.parse(token)
                self.assertEqual(decode.call_count, 0)

    def test_the_signature_check_itself_only_allows_eddsa(self):
        good = self.sign()
        with mock.patch.object(security.jwt, "decode", wraps=jwt.decode) as decode:
            self.parse(good)
        self.assertEqual(decode.call_count, 1)
        self.assertEqual(decode.call_args.kwargs.get("algorithms"), ["EdDSA"])
        # A header that lies about the alg still meets the decode pin.
        eddsa_header = jwt.get_unverified_header(good)
        for label, token in self._forged_orders():
            with self.subTest(label), mock.patch.object(security.jwt, "get_unverified_header", return_value=eddsa_header):
                with self.assertRaisesRegex(erasure.ErasureRefused, "^order signature$"):
                    self.parse(token)

    def test_another_sources_audience_is_refused(self):
        with self.assertRaisesRegex(erasure.ErasureRefused, "^order audience$"):
            self.parse(self.sign(aud="another-source", src="another-source"))

    def test_another_issuer_is_refused(self):
        with self.assertRaisesRegex(erasure.ErasureRefused, "^order issuer$"):
            self.parse(self.sign(iss="another-core"))

    def test_src_other_than_aud_is_refused(self):
        with self.assertRaisesRegex(erasure.ErasureRefused, "^order source mismatch$"):
            self.parse(self.sign(src="another-source"))

    def test_an_extra_claim_is_refused(self):
        with self.assertRaisesRegex(erasure.ErasureRefused, "^order claims$"):
            self.parse(self.sign(sub="someone"))

    def test_claim_shapes_are_refused(self):
        now = int(time.time())
        for name, token in (("missing jti", self.sign(drop=("jti",))), ("missing src", self.sign(drop=("src",))),
                            ("act", self.sign(act="someone-else")), ("rid case", self.sign(rid="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".upper())),
                            ("rid shape", self.sign(rid="not-a-uuid")), ("rsh", self.sign(rsh="A" * 64)),
                            ("jti", self.sign(jti="short")), ("aud list", self.sign(aud=[self.AUD], src=self.AUD)),
                            ("iat type", self.sign(iat=str(now)))):
            with self.subTest(name=name), self.assertRaisesRegex(erasure.ErasureRefused, "^order claims$"):
                self.parse(token)

    def test_nbf_must_be_iat_minus_the_leeway(self):
        now = int(time.time())
        with self.assertRaisesRegex(erasure.ErasureRefused, "^order claims$"):
            self.parse(self.sign(now=now, nbf=now - 60))

    def test_a_lifetime_longer_than_the_ruled_one_is_refused(self):
        now = int(time.time())
        with self.assertRaisesRegex(erasure.ErasureRefused, "^order claims$"):
            self.parse(self.sign(now=now, exp=now + security.ORDER_LIFETIME_SECONDS + 1))
        self.assertFalse(self.parse(self.sign(now=now, exp=now + security.ORDER_LIFETIME_SECONDS)).expired)

    def test_an_order_before_nbf_is_refused(self):
        now = int(time.time())
        with self.assertRaisesRegex(erasure.ErasureRefused, "^order not yet valid$"):
            self.parse(self.sign(now=now + 100), now=now)

    def test_an_expired_order_verifies_flagged_and_the_verifier_raises_expired(self):
        now = int(time.time())
        token = self.sign(now=now - security.ORDER_LIFETIME_SECONDS - 20)
        self.assertTrue(self.parse(token, now=now).expired)
        with self.assertRaises(security.OrderExpired) as caught:
            security.verify_erasure_order(token, self.keys, self.ISS, self.AUD, now=now)
        self.assertEqual(caught.exception.code, "order expired")

    def test_expiry_has_a_ten_second_leeway(self):
        t = int(time.time())
        token = self.sign(now=t)
        exp = t + security.ORDER_LIFETIME_SECONDS
        self.assertFalse(self.parse(token, now=exp + 9).expired)
        self.assertTrue(self.parse(token, now=exp + 10).expired)

    def test_the_ref_must_match_rsh(self):
        with self.assertRaisesRegex(erasure.ErasureRefused, "^order ref_sha256 does not match ref$"):
            self.parse(self.sign(), ref="note/" + "d" * 32)

    def test_refusal_codes_are_the_closed_list(self):
        self.assertEqual(security.ORDER_REFUSALS, (
            "order unsigned", "order type", "order key unknown", "order signature", "order issuer", "order audience",
            "order claims", "order source mismatch", "order not yet valid", "order expired"))
        with self.assertRaises(ValueError):
            security.OrderRefused("free text")


class NoCrossTypeConfusion(_SignedOrders, unittest.TestCase):
    """Design section 1.6 "Its own type", section 8 test 11: an order never passes the Guardian's read or write
    verifier, and neither assertion passes the order verifier."""

    def assertion(self, typ, **claims):
        now = int(time.time())
        body = {"iss": self.ISS, "aud": self.AUD, "sub": "sub-A", "act": "relayhall-core", "grp": [], "iat": now,
                "nbf": now - 10, "exp": now + 30, "jti": "j-" + os.urandom(6).hex()}
        body.update(claims)
        return jwt.encode(body, self.private["a"], algorithm="EdDSA", headers={"kid": "a", "typ": typ})

    def test_the_guardian_read_verifier_refuses_an_order(self):
        guardian = security.Guardian(_Control(), self.keys, self.ISS, self.AUD, "channel-secret")
        self.assertEqual(guardian.verify(self.assertion("rh-knowledge-assertion+jwt"))["sub"], "sub-A")
        with self.assertRaises(security.Denied):
            guardian.verify(self.sign())

    def test_the_guardian_write_verifier_refuses_an_order(self):
        guardian = security.Guardian(_Control(), self.keys, self.ISS, self.AUD, "channel-secret")
        self.assertEqual(guardian.verify_write(self.assertion(security.WRITE_TYP, op="commit"), "commit")["op"], "commit")
        for op in security.WRITE_OPS:
            with self.subTest(op=op), self.assertRaises(security.AssertionRefused):
                guardian.verify_write(self.sign(), op)

    def test_the_order_verifier_refuses_a_read_and_a_write_assertion(self):
        for token in (self.assertion("rh-knowledge-assertion+jwt"), self.assertion(security.WRITE_TYP, op="commit")):
            with self.subTest(typ=jwt.get_unverified_header(token)["typ"]):
                with self.assertRaises(security.OrderRefused) as caught:
                    security.verify_erasure_order(token, self.keys, self.ISS, self.AUD)
                self.assertEqual(caught.exception.code, "order type")


class SignedOrderEnvelope(_SignedOrders, unittest.TestCase):
    """Design section 1.6 items 1 and 5, section 4.4: the envelope is built from the verified claims; it echoes kid
    and jti and states the proposal-title residual; the receipt and receipt_sha256 are unchanged."""

    def test_the_envelope_takes_only_a_verified_order(self):
        receipt = {"deployment": self.D, "request": self.R}
        for raw in ({"request_id": self.R, "source": self.AUD, "ref_sha256": self.ref_sha256}, {"signed_order": self.sign()}):
            with self.subTest(raw=sorted(raw)), self.assertRaisesRegex(erasure.ErasureRefused, "^order unsigned$"):
                erasure.receipt_envelope(raw, receipt)

    def test_the_envelope_echoes_kid_and_jti_and_lists_the_residual(self):
        token = self.sign(kid="b")
        order = self.parse(token)
        receipt = {"deployment": self.D, "request": self.R, "note": "café"}
        envelope = erasure.receipt_envelope(order, receipt)
        self.assertEqual(envelope["order_kid"], "b")
        self.assertEqual(envelope["order_jti"], jwt.decode(token, options={"verify_signature": False})["jti"])
        self.assertEqual(envelope["additional_residuals"], ["governor_proposal_titles"])
        self.assertEqual(envelope["receipt"], receipt)
        canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertEqual(envelope["receipt_sha256"], hashlib.sha256(canonical).hexdigest())
        self.assertNotIn("governor_proposal_titles", json.dumps(envelope["receipt"]))
        self.assertEqual((envelope["request_id"], envelope["source"], envelope["ref_sha256"]),
                         (self.R, self.AUD, self.ref_sha256))


class SignedOrderExecution(_SignedOrders, unittest.TestCase):
    """Design section 1.6 "Replay" and "Expiry": state first; an expired order runs only to resume a journalled rid."""

    def test_a_verified_order_runs_the_path_and_a_replay_returns_the_same_receipt(self):
        order = self.parse(self.sign())
        c, o = self.connections()
        envelope = self.eraser(c, o).execute_order(self.D, order)
        self.assertEqual(c.opened, [(self.D, self.R, self.NOTE_REF)])
        self.assertEqual(c.done, list(erasure.NOTES_STEPS))
        self.assertEqual((envelope["order_kid"], envelope["order_jti"]), ("a", order.jti))
        c2, o2 = self.connections(done=erasure.NOTES_STEPS, closed=True, head_exists=False, tombstoned=False,
                                  receipt=envelope["receipt"])
        again = self.eraser(c2, o2).execute_order(self.D, order)
        self.assertEqual((again["receipt_id"], again["receipt_sha256"]), (envelope["receipt_id"], envelope["receipt_sha256"]))
        self.assertEqual((c2.opened, o2.log), ([], []))

    def test_a_journalled_rid_for_another_ref_is_refused(self):
        c, o = self.connections(done=erasure.NOTES_STEPS, closed=True, receipt={"r": 1})
        other = self.parse(self.sign(rsh="f" * 64))
        with self.assertRaisesRegex(erasure.ErasureRefused, "order ref_sha256 does not match existing request"):
            self.eraser(c, o).execute_order(self.D, other)

    def test_an_expired_order_without_a_journal_row_is_refused_after_only_the_state_read(self):
        now = int(time.time())
        order = self.parse(self.sign(now=now - security.ORDER_LIFETIME_SECONDS - 20), now=now)
        c, o = self.connections()
        with self.assertRaisesRegex(erasure.ErasureRefused, "^order expired$"):
            self.eraser(c, o).execute_order(self.D, order)
        self.assertEqual([s for s, _ in c.log if s not in ("BEGIN", "COMMIT")], [erasure.STATE_SQL])
        self.assertEqual((c.opened, c.done, o.log), ([], [], []))

    def test_an_expired_order_whose_rid_is_journalled_resumes(self):
        now = int(time.time())
        order = self.parse(self.sign(now=now - security.ORDER_LIFETIME_SECONDS - 20), now=now)
        c, o = self.connections(done=erasure.NOTES_STEPS[:4], head_exists=False, tombstoned=False)
        envelope = self.eraser(c, o).execute_order(self.D, order)
        self.assertTrue(envelope["ok"])
        self.assertEqual(c.done, list(erasure.NOTES_STEPS))
        self.assertEqual(c.opened, [])
        c2, o2 = self.connections(done=erasure.NOTES_STEPS, closed=True, receipt=envelope["receipt"])
        self.assertEqual(self.eraser(c2, o2).execute_order(self.D, order)["receipt_sha256"], envelope["receipt_sha256"])

    def test_a_live_or_unknown_note_is_refused_before_open(self):
        order = self.parse(self.sign())
        for state, pattern in (({"tombstoned": False}, "retire the live note first"),
                               ({"head_exists": False}, "unknown reference")):
            c, o = self.connections(**state)
            with self.subTest(state=state), self.assertRaisesRegex(erasure.ErasureRefused, pattern):
                self.eraser(c, o).execute_order(self.D, order)
            self.assertEqual(c.opened, [])

    def test_execute_order_takes_only_a_verified_order(self):
        c, o = self.connections()
        for raw in ({"request_id": self.R, "source": self.AUD, "ref_sha256": self.ref_sha256}, {"signed_order": self.sign()}):
            with self.subTest(raw=sorted(raw)), self.assertRaisesRegex(erasure.ErasureRefused, "^order unsigned$"):
                self.eraser(c, o).execute_order(self.D, raw)
        self.assertEqual((c.log, o.log), ([], []))


class SignedOrderCli(_SignedOrders, unittest.TestCase):
    """`relaybrain erasure run --order <id>`: every verification refusal comes before any database connection,
    except the expiry rule's state read (design section 1.6 items 3 and 4, section 8 test 12)."""

    def test_a_signed_order_runs_and_the_receipt_file_is_the_envelope(self):
        token = self.sign()
        self.write_order(token)
        receipt_out = self.root / "receipt.json"
        c, o = self.connections()
        code, payload, connects = self.run_cli("--receipt-out", str(receipt_out), conns=(c, o))
        self.assertEqual(code, 0, payload)
        self.assertEqual(len(connects), 2)
        self.assertEqual((payload["request_id"], payload["source"], payload["ref_sha256"], payload["order_kid"]),
                         (self.R, self.AUD, self.ref_sha256, "a"))
        self.assertEqual(payload["order_jti"], jwt.decode(token, options={"verify_signature": False})["jti"])
        self.assertEqual(payload["additional_residuals"], ["governor_proposal_titles"])
        self.assertEqual(json.loads(receipt_out.read_text("utf-8")), payload)
        self.assertEqual(stat.S_IMODE(os.lstat(receipt_out).st_mode), 0o600)
        self.assertTrue(c.closed_connection and o.closed_connection)

    def test_every_verification_refusal_comes_before_any_connection(self):
        now = int(time.time())
        cases = (
            ("order unsigned", {"request_id": self.R, "source": self.AUD, "ref_sha256": self.ref_sha256}),
            ("order signature", _tamper(self.sign())),
            ("order key unknown", self.sign(kid="c")),
            ("order type", self.sign(typ=security.WRITE_TYP)),
            ("order audience", self.sign(aud="another-source", src="another-source")),
            ("order issuer", self.sign(iss="another-core")),
            ("order source mismatch", self.sign(src="another-source")),
            ("order claims", self.sign(sub="someone")),
            ("order not yet valid", self.sign(now=now + 100)),
        )
        for expected, order in cases:
            with self.subTest(expected=expected):
                if isinstance(order, dict):
                    self.write_order(None, document=order)
                else:
                    self.write_order(order)
                self.assertRefusedBeforeConnect(expected)

    def test_an_inline_order_is_refused_unsigned_before_any_connection(self):
        out = io.StringIO()
        connects = []
        with mock.patch.object(erasure, "_connect", side_effect=lambda *a, **k: connects.append(a)), redirect_stdout(out):
            code = erasure.main(["run", "--order", json.dumps({"signed_order": self.sign()}), "--config", str(self.config)])
        self.assertEqual((code, json.loads(out.getvalue())["refused"], connects), (2, "order unsigned", []))

    def test_the_signed_rid_must_be_the_requested_id(self):
        other = "44444444-4444-4444-8444-444444444444"
        self.write_order(self.sign(rid=other))
        self.assertRefusedBeforeConnect("order request_id mismatch")

    def test_an_expired_order_is_refused_after_only_the_journal_read(self):
        self.write_order(self.sign(now=int(time.time()) - security.ORDER_LIFETIME_SECONDS - 20))
        c, o = self.connections()
        code, payload, connects = self.run_cli(conns=(c, o))
        self.assertEqual((code, payload.get("refused")), (2, "order expired"), payload)
        self.assertEqual([s for s, _ in c.log if s not in ("BEGIN", "COMMIT", erasure.SESSION_USER_SQL)], [erasure.STATE_SQL])
        self.assertEqual([s for s, _ in o.log if s not in ("BEGIN", "COMMIT", erasure.SESSION_USER_SQL)], [])

    def test_an_expired_order_whose_rid_is_journalled_resumes(self):
        self.write_order(self.sign(now=int(time.time()) - security.ORDER_LIFETIME_SECONDS - 20))
        c, o = self.connections(done=erasure.NOTES_STEPS[:3], head_exists=False)
        code, payload, _ = self.run_cli(conns=(c, o))
        self.assertEqual(code, 0, payload)
        self.assertEqual(c.done, list(erasure.NOTES_STEPS))

    def test_the_trust_settings_are_required(self):
        self.write_order(self.sign())
        for key in erasure.REQUIRED_CONFIG_KEYS:
            with self.subTest(missing=key):
                self.assertRefusedBeforeConnect("config missing " + key, config=self.write_config(drop=(key,)))
        out = io.StringIO()
        with mock.patch.object(erasure, "_connect") as spy, redirect_stdout(out), \
                mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("RELAYBRAIN_ERASURE_CONFIG", None)
            code = erasure.main(["run", "--order", self.R])
        self.assertEqual(code, 2)
        self.assertIn("config file required", json.loads(out.getvalue())["refused"])
        self.assertEqual(spy.call_count, 0)

    def test_the_trust_settings_must_match_the_deployments_guardian_config(self):
        self.write_order(self.sign())
        for name, change in (("deployment", {"id": "55555555-5555-4555-8555-555555555555"}),
                             ("issuer", {"issuer": "another-core"}), ("audience", {"audience": "another-source"})):
            with self.subTest(field=name):
                self.write_guardian(**change)
                self.assertRefusedBeforeConnect("config " + name + " does not match the deployment's Guardian config")
        self.write_guardian(kids=("a",))
        self.assertRefusedBeforeConnect("config public_key_files do not match the deployment's Guardian config")
        self.write_guardian(kids=("a", "c"))
        self.assertRefusedBeforeConnect("config public_key_files do not match the deployment's Guardian config")
        swapped = self.write_json("guardian.json", {"schema_version": 1, "deployment": {"id": self.D, "issuer": self.ISS, "audience": self.AUD},
                                                    "public_key_files": {"a": self.pem["a"], "b": self.pem["c"]}})
        self.assertEqual(swapped, self.guardian)
        self.assertRefusedBeforeConnect("config public_key_files do not match the deployment's Guardian config")

    def test_the_source_setting_and_flag_are_gone(self):
        self.write_order(self.sign())
        self.assertRefusedBeforeConnect("config unknown field: source", config=self.write_config(source=self.AUD))
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            erasure.main(["run", "--order", self.R, "--config", str(self.config), "--source", self.AUD])

    def test_the_receipt_help_no_longer_claims_a_signed_receipt(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit), redirect_stdout(out):
            erasure.main(["--help"])
        text = " ".join(out.getvalue().split())
        self.assertNotIn("signed/verified", text)
        self.assertIn("the receipt is a digest", text)

    def test_a_wrong_login_is_refused_before_any_step(self):
        self.write_order(self.sign())
        c, o = self.connections()
        c.session_user = "relaybrain_governor"
        code, payload, _ = self.run_cli(conns=(c, o))
        self.assertEqual(code, 2)
        self.assertIn("relaybrain_erasure", payload["refused"])
        self.assertEqual(c.opened, [])

    def test_relaybrain_main_dispatches_erasure_run(self):
        self.write_order(self.sign())
        config = self.write_config(erasure_conninfo="postgresql://relaybrain_erasure:secret@127.0.0.1/rb")
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        proc = subprocess.run([sys.executable, "-m", "relaybrain", "erasure", "run", "--order", self.R, "--config", str(config)],
                              cwd=ROOT, env=env, stdin=subprocess.DEVNULL, timeout=300, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("password", json.loads(proc.stdout)["refused"])


class OrderKeyRotation(_SignedOrders, unittest.TestCase):
    """Design section 1.6 "Rotation" and "Compromise", section 8 test 13."""

    def test_an_order_of_a_replaced_key_runs_while_that_key_stays_pinned_and_is_refused_once_unpinned(self):
        self.write_order(self.sign(kid="a"))        # signed by a; the core's active key is now b
        code, payload, _ = self.run_cli()
        self.assertEqual(code, 0, payload)
        self.assertEqual(payload["order_kid"], "a")
        self.guardian = self.write_guardian(kids=("b",))
        self.config = self.write_config(kids=("b",))
        code, payload, connects = self.run_cli()
        self.assertEqual((code, payload.get("refused"), connects), (2, "order key unknown", []))

    def test_the_pin_window_covers_every_order_a_key_signed(self):
        t = int(time.time())
        token = self.sign(kid="a", now=t)
        self.assertFalse(self.parse(token, now=t + security.ORDER_KEY_PIN_SECONDS - 1).expired)
        self.assertTrue(self.parse(token, now=t + security.ORDER_KEY_PIN_SECONDS).expired)



def _core_parse_erasure(knowledge_source):
    """The core's descriptor parser, restated for the erasure block only.

    Source: backend/src/utils/serviceDescriptor.ts of the core at 0f51a559d10676cc1f39f3fea3c0a1caecacdc89 (branch
    note-erase-core), lines 709 to 719 for the block, 618 for the allowed keys of knowledgeSource, 647 to 652 for the v2
    dynamic-opaque requirement and 724 for the refusal of the block on any other protocol. Returns the accepted block, or
    raises ValueError where the core fails DESCRIPTOR_INVALID_KNOWLEDGE_SOURCE."""
    allowed = {"classes", "compartments", "protocol_version", "compartment_mode", "categories", "archiveCategories",
               "write", "notes", "erasure"}
    if not isinstance(knowledge_source, dict) or set(knowledge_source) - allowed:
        raise ValueError("knowledgeSource keys")
    if "erasure" not in knowledge_source:
        return None
    if knowledge_source.get("protocol_version") != 2 or type(knowledge_source.get("protocol_version")) is not int:
        raise ValueError("erasure requires a protocol_version 2 dynamic-opaque block")        # line 724
    categories = knowledge_source.get("categories")
    if (knowledge_source.get("compartment_mode") != "dynamic-opaque"
            or knowledge_source.get("compartments", []) != []
            or not isinstance(categories, list) or not 1 <= len(categories) <= 64
            or not all(isinstance(c, str) and len(c) <= 128 and re.fullmatch(r"[a-z][a-z0-9-]*:[a-z][a-z0-9._-]*", c)
                       for c in categories)
            or len(set(categories)) != len(categories)):
        raise ValueError("Invalid dynamic Compartment descriptor")
    block = knowledge_source["erasure"]
    if not isinstance(block, dict):                                                           # line 710
        raise ValueError("erasure must be an object")
    if set(block) - {"protocol_version", "kinds"}:                                            # line 714
        raise ValueError("unknown erasure key")
    version = block.get("protocol_version")
    kinds = block.get("kinds")
    if (type(version) is not int or version != 1 or not isinstance(kinds, list)
            or kinds not in (["note"], ["note", "document"])):                                # DD-7: note or note+document
        raise ValueError("erasure kinds must be ['note'] or ['note', 'document']")
    return {"protocol_version": 1, "kinds": list(kinds)}


def _shipped_core_parse_erasure(knowledge_source):
    """The SHIPPED core's erasure block rule (DD-7 review B1): core main f929c779 (1.0.0-beta.143),
    backend/src/utils/serviceDescriptor.ts lines 715 to 716, accepts kinds exactly ['note'] and refuses any other block
    with DESCRIPTOR_INVALID_KNOWLEDGE_SOURCE, which fails the whole descriptor publish and source registration. The
    rest of the parse is the same as _core_parse_erasure."""
    block = _core_parse_erasure(knowledge_source)
    if block is not None and block["kinds"] != ["note"]:
        raise ValueError("the shipped core accepts erasure kinds ['note'] only")
    return block


class NativeErasureDescriptor(unittest.TestCase):
    """The v2 descriptor declares knowledgeSource.erasure only where the native erasure executor exists: kinds ['note']
    by default (the shipped core accepts nothing else), ['note', 'document'] only when the deployment opts in."""

    EXACT = {"protocol_version": 1, "kinds": ["note"]}
    DOCUMENT_EXACT = {"protocol_version": 1, "kinds": ["note", "document"]}

    def source(self, capability_mode, **extra):
        import sys
        import tempfile
        import types
        from relaybrain.foundation.postgres.access_release import ClockBounds
        from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor
        from relaybrain.foundation.postgres.protocols import Deployment
        from relaybrain.runtime_pg import Pools, build_native
        from test_postgres_runtime import FakePool
        FakePool.made = []
        FakePool.fail_open = 0
        dep = Deployment("00000000-0000-0000-0000-000000000001", "iss", "aud")
        bounds = ClockBounds(1000, 1000, 100, 1, 100000000)
        cas = tempfile.TemporaryDirectory()
        self.addCleanup(cas.cleanup)
        with mock.patch.dict(sys.modules, {"psycopg_pool": types.SimpleNamespace(ConnectionPool=FakePool)}):
            built = build_native(pools=Pools("fixture", "fixture", factory=FakePool), deployment=dep,
                                 chain="00000000-0000-0000-0000-000000000002", public_keys={"fixture": object()},
                                 channel_secret="fixture", cas=cas.name, categories=["relaybrain:note"], bounds=bounds,
                                 monitor=DisciplineMonitor(bounds, "host", "primary"), capability_mode=capability_mode,
                                 login="relaybrain_native" if capability_mode else None, **extra)
        self.addCleanup(built.close)
        return built.source

    def test_the_native_store_declares_exactly_the_block_the_core_parser_accepts(self):
        descriptor = self.source(True).descriptor()
        self.assertEqual(descriptor["erasure"], self.EXACT)
        self.assertEqual(list(descriptor["erasure"]), ["protocol_version", "kinds"])
        self.assertEqual(_core_parse_erasure(descriptor), self.EXACT)

    def test_by_default_the_native_store_declares_note_only_which_the_shipped_core_accepts(self):
        descriptor = self.source(True).descriptor()
        self.assertEqual(descriptor["erasure"], {"protocol_version": 1, "kinds": ["note"]})
        self.assertEqual(_shipped_core_parse_erasure(descriptor), {"protocol_version": 1, "kinds": ["note"]})
        explicit_off = self.source(True, document_erasure=False).descriptor()
        self.assertEqual(explicit_off["erasure"], {"protocol_version": 1, "kinds": ["note"]})

    def test_the_document_kind_is_declared_only_on_opt_in(self):
        descriptor = self.source(True, document_erasure=True).descriptor()
        self.assertEqual(descriptor["erasure"], self.DOCUMENT_EXACT)
        self.assertEqual(list(descriptor["erasure"]), ["protocol_version", "kinds"])
        self.assertEqual(_core_parse_erasure(descriptor), self.DOCUMENT_EXACT)
        # Why it is off by default: the shipped core refuses this block, and with it the whole descriptor.
        with self.assertRaises(ValueError):
            _shipped_core_parse_erasure(descriptor)
        # The opt-in never makes a source without the capability store declare erasure.
        self.assertNotIn("erasure", self.source(False, document_erasure=True).descriptor())

    def test_the_document_erasure_switch_must_be_a_boolean(self):
        for bad in (1, "true", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.source(True, document_erasure=bad)

    def test_the_service_passes_the_configured_switch_to_build_native(self):
        # Static wiring check: the one production caller of build_native passes documents.erasure through.
        import ast
        import importlib.util
        from pathlib import Path
        # The module's file by its spec (no import alias: the next test binds a local `service` to a Service object).
        origin = importlib.util.find_spec("relaybrain.runtime_pg_service").origin
        calls = [node for node in ast.walk(ast.parse(Path(origin).read_text(encoding="utf-8")))
                 if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "build_native"]
        self.assertEqual(len(calls), 1)
        passed = {k.arg: ast.unparse(k.value) for k in calls[0].keywords}
        self.assertEqual(passed.get("document_erasure"), "c.documents.erasure")

    def test_the_declared_block_is_a_fresh_copy_each_time(self):
        source = self.source(True)
        source.descriptor()["erasure"]["kinds"].append("attachment")
        self.assertEqual(source.descriptor()["erasure"], self.EXACT)

    def test_a_source_without_the_capability_store_does_not_declare_erasure(self):
        descriptor = self.source(False).descriptor()
        self.assertNotIn("erasure", descriptor)
        self.assertIsNone(_core_parse_erasure(descriptor))

    def test_the_knowledge_fabric_only_service_does_not_declare_erasure(self):
        from relaybrain.service import Service
        service = Service.__new__(Service)
        service.categories = frozenset(("relaybrain:note",))
        service.drivers = []
        descriptor = service.descriptor()
        self.assertNotIn("erasure", descriptor)
        self.assertIsNone(_core_parse_erasure(descriptor))

    def test_the_core_parser_model_refuses_everything_but_the_exact_block(self):
        base = self.source(True).descriptor()
        for bad in ({"protocol_version": 2, "kinds": ["note", "document"]}, {"protocol_version": 1, "kinds": []},
                    {"protocol_version": 1, "kinds": ["note", "attachment"]}, {"protocol_version": 1, "kinds": ["document"]},
                    {"protocol_version": 1, "kinds": ["document", "note"]}, {"protocol_version": 1, "kinds": ["attachment"]},
                    {"protocol_version": 1, "kinds": ["note", "document"], "extra": True}, {"protocol_version": True, "kinds": ["note"]},
                    {"kinds": ["note", "document"]}, [], "note"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                _core_parse_erasure({**base, "erasure": bad})
        with self.assertRaises(ValueError):
            _core_parse_erasure({**base, "protocol_version": 1, "erasure": self.EXACT})

    def test_the_declaration_constant_is_the_core_block(self):
        from relaybrain.foundation.postgres import native
        self.assertEqual(native.ERASURE_DECLARATION, self.EXACT)
        self.assertEqual(json.dumps(native.ERASURE_DECLARATION, sort_keys=True), json.dumps(self.EXACT, sort_keys=True))
        self.assertEqual(native.DOCUMENT_ERASURE_DECLARATION, self.DOCUMENT_EXACT)
        self.assertEqual(json.dumps(native.DOCUMENT_ERASURE_DECLARATION, sort_keys=True),
                         json.dumps(self.DOCUMENT_EXACT, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
