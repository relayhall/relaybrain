"""Unit tests for native request & driver transient lock-timeout tolerance vs fail-closed denials."""
import unittest.mock as _s0b_mock
from relaybrain.foundation.postgres import native as _s0b_native
import base64
import enum
import json
import sys
import tempfile
import time
import types
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient

from relaybrain.control import Denied
from relaybrain.foundation.postgres import (
    access_encoding as enc,
    access_release as rel,
    final_access as fa,
    lexical as lex,
    native as n,
    native_repository as nr,
    vector_search as vs,
)
from relaybrain.foundation.postgres.channel_samples import ChannelSamples
from relaybrain.foundation.postgres.protocols import (
    AuthorityDenied,
    AuthorityUnavailable,
    Deployment,
    PrefilterScope,
    VerifiedClaims,
)
from relaybrain.security import Guardian

DEP = "00000000-0000-4000-8000-000000000001"
CHAIN = "00000000-0000-4000-8000-000000000002"
COMP = "00000000-0000-4000-8000-000000000003"
GEN = "00000000-0000-4000-8000-000000000004"


class TxStatus(enum.Enum):
    IDLE = 0
    INTRANS = 2
    INERROR = 3


class SqlFault(Exception):
    def __init__(self, code, message="transient sql contention"):
        super().__init__(message)
        self.sqlstate = code


TRANSIENT_CODES = ("55P03", "57014", "40001", "40P01")
HARD_CODES = ("42501", "23514", "22023")


class FakeTxConnection:
    """Tracks transaction status and rollbacks like psycopg.Connection."""

    def __init__(self, *, leave_dirty_on_error=False):
        self.closed = False
        self.autocommit = False
        self.info = SimpleNamespace(transaction_status=TxStatus.IDLE)
        self.rollbacks = 0
        self.commits = 0
        self.leave_dirty_on_error = leave_dirty_on_error
        self.cursor_fn = None

    @contextmanager
    def transaction(self):
        assert self.info.transaction_status == TxStatus.IDLE
        self.info.transaction_status = TxStatus.INTRANS
        try:
            yield
            self.commits += 1
            self.info.transaction_status = TxStatus.IDLE
        except BaseException:
            if self.leave_dirty_on_error:
                self.info.transaction_status = TxStatus.INERROR
            else:
                self.rollbacks += 1
                self.info.transaction_status = TxStatus.IDLE
            raise

    @contextmanager
    def cursor(self):
        yield self.cursor_fn() if self.cursor_fn else SimpleNamespace(
            execute=lambda *a, **k: None, fetchone=lambda: None, fetchall=lambda: []
        )

    def rollback(self):
        self.rollbacks += 1
        self.info.transaction_status = TxStatus.IDLE


@contextmanager
def fake_tx(connection):
    if hasattr(connection, "transaction"):
        with connection.transaction():
            with connection.cursor() as cur:
                yield cur
    else:
        yield SimpleNamespace(execute=lambda *a, **k: None)


class RunTransientRetriedTests(unittest.TestCase):
    def test_retries_all_four_transient_sqlstates_and_succeeds_after_rollback(self):
        for code in TRANSIENT_CODES:
            with self.subTest(sqlstate=code):
                conn = FakeTxConnection()
                sleeps = []
                attempts = []

                def step(_c):
                    attempts.append(conn.info.transaction_status)
                    if len(attempts) <= 3:
                        raise SqlFault(code)
                    return "ok-" + code

                res = nr.run_transient_retried(conn, step, transaction=fake_tx, sleep=sleeps.append)
                self.assertEqual(res, "ok-" + code)
                self.assertEqual(len(attempts), 4)
                self.assertEqual(conn.rollbacks, 3)
                self.assertEqual(conn.commits, 1)
                self.assertEqual(sleeps, list(nr.NATIVE_RETRY_DELAYS[:3]))

    def test_exhausted_retries_and_deadline_and_dirty_connection_fail_closed(self):
        conn = FakeTxConnection()
        sleeps = []
        calls = []

        def always_locked(_c):
            calls.append(1)
            raise SqlFault("55P03", "canceling statement due to lock timeout")

        with self.assertRaises(SqlFault) as ctx:
            nr.run_transient_retried(conn, always_locked, transaction=fake_tx, sleep=sleeps.append)
        self.assertEqual(ctx.exception.sqlstate, "55P03")
        self.assertEqual(len(calls), 1 + len(nr.NATIVE_RETRY_DELAYS))
        self.assertEqual(sleeps, list(nr.NATIVE_RETRY_DELAYS))
        self.assertEqual(conn.commits, 0)

        now = [100.0]
        sleeps_dl = []
        calls_dl = []

        def clock():
            return now[0]

        def sleep_fn(d):
            sleeps_dl.append(d)
            now[0] += d

        with self.assertRaises(SqlFault):
            nr.run_transient_retried(
                FakeTxConnection(),
                lambda _c: calls_dl.append(1) or (_ for _ in ()).throw(SqlFault("55P03")),
                transaction=fake_tx,
                deadline=100.12,
                clock=clock,
                sleep=sleep_fn,
            )
        self.assertEqual(len(calls_dl), 2)
        self.assertEqual(sleeps_dl, [0.05])

        dirty = FakeTxConnection(leave_dirty_on_error=True)
        with self.assertRaisesRegex(AuthorityUnavailable, "IDLE"):
            nr.run_transient_retried(
                dirty,
                lambda _c: (_ for _ in ()).throw(SqlFault("40001")),
                transaction=fake_tx,
                sleep=lambda _d: None,
            )

    def test_hard_sql_errors_and_genuine_denials_never_retry(self):
        for exc in [SqlFault(c, "hard error") for c in HARD_CODES] + [
            AuthorityUnavailable("denied"),
            AuthorityDenied("denied"),
            Denied("denied"),
            ValueError("bad input"),
        ]:
            with self.subTest(exc=repr(exc)):
                conn = FakeTxConnection()
                sleeps = []
                calls = []

                def fail_once(_c, exc=exc):
                    calls.append(1)
                    raise exc

                with self.assertRaises(type(exc)):
                    nr.run_transient_retried(conn, fail_once, transaction=fake_tx, sleep=sleeps.append)
                self.assertEqual(len(calls), 1)
                self.assertEqual(sleeps, [])


class FinalAccessLockToleranceTests(unittest.TestCase):
    def setUp(self):
        self.dep = Deployment(DEP, "iss", "aud")
        self.now = datetime.now(timezone.utc)
        self.valid_obs = {
            "denied": False,
            "checked_at": self.now,
            "authority_expires_at": self.now + timedelta(seconds=30),
            "authority_generation": 1,
            "mapping_epoch": 1,
            "acl_epoch": 1,
            "mapping_version": 1,
        }
        self.scope = PrefilterScope(DEP, "A", (COMP,), 1, 1, 1, 1, self.now + timedelta(seconds=30), "read")
        self.attempt = fa.Attempt(
            "00000000-0000-4000-8000-000000000099",
            "1" * 64,
            "get",
            "2" * 64,
            VerifiedClaims("iss", "aud", "A", ()),
            ("A", "jti-1", "iss", "aud", "relayhall-core"),
            None,
            (COMP,),
            ("docs",),
            (),
            None,
        )
        self.window = b"hello"
        self.digest = enc.sha(self.window)
        self.ref = "note/" + "a" * 32
        self.head = enc.Head(self.ref, COMP, 1, self.digest, len(self.window), "Title", "Label", "docs", "relaybrain:note")
        response = {
            "protocol_version": 2,
            "status": "content",
            "content_base64": base64.b64encode(self.window).decode(),
            "sha256": self.digest,
            "compartment": {"id": COMP, "label": "Label"},
            "contentKind": "docs",
            "category": "relaybrain:note",
            "offset": 0,
            "byteLength": len(self.window),
            "totalBytes": len(self.window),
            "truncated": False,
            "retrieval": {"status": "complete", "reasons": []},
        }
        body = json.dumps(response, separators=(",", ":")).encode()
        self.prepared = fa.Prepared("content", (self.head,), body, 0, self.window)
        self.head_row = {
            "ref": self.ref,
            "compartment_id": COMP,
            "publication_version": 1,
            "content_sha256": self.digest,
            "byte_length": len(self.window),
            "title": "Title",
            "label": "Label",
            "kind": "docs",
            "category": "relaybrain:note",
            "tombstoned": False,
            "state": "active",
        }

    def _repo(self, **overrides):
        appended = []
        base = dict(
            deployment=DEP,
            chain=CHAIN,
            parent=lambda _c: {"initialized": True},
            scope=lambda _c, _claims, _dep: self.scope,
            observation=lambda _c, _s: dict(self.valid_obs),
            existing=lambda _c, _id: None,
            head=lambda _c, _ref: dict(self.head_row),
            chain_head=lambda _c: {"sequence": 0, "digest": "0" * 64},
            fresh=lambda _c: {"fresh": True},
            append=lambda _c, *args: appended.append(args),
            appended=appended,
        )
        base.update(overrides)
        return SimpleNamespace(**base)

    def test_finalize_confirm_deny_and_custody_tolerate_transient_55P03_to_40P01(self):
        bounds = rel.ClockBounds(0, 0, 0, 1000, 50_000_000)
        for code in TRANSIENT_CODES:
            with self.subTest(sqlstate=code):
                conn = FakeTxConnection()
                p_calls = []

                def flaky_parent(_c, code=code, p_calls=p_calls):
                    p_calls.append(1)
                    if len(p_calls) <= 2:
                        raise SqlFault(code)
                    return {"initialized": True}

                repo = self._repo(parent=flaky_parent)
                with patch.object(fa, "_transaction", fake_tx),                         patch("relaybrain.foundation.postgres.native_repository.time.sleep", lambda _d: None):
                    env = fa.finalize(
                        conn, self.dep, CHAIN, self.attempt, self.prepared,
                        assertion_current=lambda: True, repository=repo,
                    )
                self.assertEqual(env.body, self.prepared.body)
                # 2 failed transactions (1 parent call each) + 1 winning transaction (2 parent calls in finalize) = 4
                self.assertEqual(len(p_calls), 4)
                self.assertEqual(len(repo.appended), 1)
                self.assertEqual(conn.rollbacks, 2)
                self.assertEqual(conn.commits, 1)

                # confirm_current rides out 2 transient faults AND keeps [m0, m1] tight per attempt!
                obs_calls = []
                fake_mono = [1_000_000_000]

                def mono_ns():
                    fake_mono[0] += 1_000_000
                    return fake_mono[0]

                def sleep_advancing_clock(sec):
                    fake_mono[0] += int(sec * 1_000_000_000)

                def flaky_obs(_c, _s, code=code, obs_calls=obs_calls):
                    obs_calls.append(1)
                    if len(obs_calls) <= 2:
                        raise SqlFault(code)
                    return dict(self.valid_obs)

                repo_cc = self._repo(observation=flaky_obs)
                with patch.object(fa, "_transaction", fake_tx),                         patch("relaybrain.foundation.postgres.native_repository.time.sleep", sleep_advancing_clock):
                    conf = fa.confirm_current(
                        FakeTxConnection(), self.dep, self.attempt, self.prepared, env,
                        monotonic_ns=mono_ns, repository=repo_cc,
                    )
                self.assertLess(conf.received_ns - conf.dispatch_ns, bounds.guard_age_ns)
                self.assertEqual(len(obs_calls), 3)

                # deny_request rides out transient contention on chain_head so audited denials still record cleanly.
                d_calls = []

                def flaky_chain(_c, code=code, d_calls=d_calls):
                    d_calls.append(1)
                    if len(d_calls) == 1:
                        raise SqlFault(code)
                    return {"sequence": 0, "digest": "0" * 64}

                repo_deny = self._repo(chain_head=flaky_chain)
                with patch.object(fa, "_transaction", fake_tx),                         patch("relaybrain.foundation.postgres.native_repository.time.sleep", lambda _d: None):
                    denied_row = fa.deny_request(
                        FakeTxConnection(), self.dep, CHAIN,
                        "00000000-0000-4000-8000-000000000098", "1" * 64, "get", "assertion_invalid",
                        repository=repo_deny,
                    )
                self.assertEqual(denied_row["decision"], "deny")
                self.assertEqual(len(d_calls), 2)
                self.assertEqual(len(repo_deny.appended), 1)

                # lookup_custody rides out transient contention on existing().
                e_calls = []

                def flaky_existing(_c, _did, code=code, e_calls=e_calls):
                    e_calls.append(1)
                    if len(e_calls) == 1:
                        raise SqlFault(code)
                    return {"request_fingerprint": "1" * 64, "decision": "allow", "result_fingerprint": self.prepared.fingerprint()}

                repo_cust = self._repo(existing=flaky_existing)
                with patch.object(fa, "_transaction", fake_tx),                         patch("relaybrain.foundation.postgres.native_repository.time.sleep", lambda _d: None):
                    cust = fa.lookup_custody(FakeTxConnection(), DEP, self.attempt.decision_id, repository=repo_cust)
                self.assertEqual(cust["decision"], "allow")
                self.assertEqual(len(e_calls), 2)

    def test_finalize_and_confirm_fail_closed_immediately_on_genuine_denials_and_exhausted_locks(self):
        ungranted_scope = PrefilterScope(DEP, "A", (), 1, 1, 1, 1, self.now + timedelta(seconds=30), "read")
        denial_cases = [
            ("no_parent", dict(parent=lambda _c: None), fa.AuditedDenied),
            ("not_init", dict(parent=lambda _c: {"initialized": False}), fa.AuditedDenied),
            ("dep_denied", dict(observation=lambda _c, _s: dict(self.valid_obs, denied=True)), fa.AuditedDenied),
            (
                "expired",
                dict(observation=lambda _c, _s: dict(self.valid_obs, authority_expires_at=self.now - timedelta(seconds=1))),
                fa.AuditedDenied,
            ),
            ("ungranted_compartment", dict(scope=lambda _c, _cl, _d: ungranted_scope), fa.AuditedDenied),
            ("hard_42501", dict(parent=lambda _c: (_ for _ in ()).throw(SqlFault("42501", "perm"))), fa.AuditUnavailable),
        ]
        for label, overrides, expected_exc in denial_cases:
            with self.subTest(case=label):
                tx_runs = []

                @contextmanager
                def counted_tx(conn, tx_runs=tx_runs):
                    tx_runs.append(1)
                    with fake_tx(conn) as cur:
                        yield cur

                repo = self._repo(**overrides)
                sleeps = []
                with patch.object(fa, "_transaction", counted_tx),                         patch("relaybrain.foundation.postgres.native_repository.time.sleep", sleeps.append):
                    with self.assertRaises(expected_exc):
                        fa.finalize(
                            FakeTxConnection(), self.dep, CHAIN, self.attempt, self.prepared,
                            assertion_current=lambda: True, repository=repo,
                        )
                self.assertEqual(len(tx_runs), 1)
                self.assertEqual(sleeps, [])

        # Exhausted 55P03 in finalize -> AuditUnavailable after exactly 5 attempts, nothing appended.
        lock_calls = []
        repo_locked = self._repo(parent=lambda _c: lock_calls.append(1) or (_ for _ in ()).throw(SqlFault("55P03")))
        with patch.object(fa, "_transaction", fake_tx),                 patch("relaybrain.foundation.postgres.native_repository.time.sleep", lambda _d: None):
            with self.assertRaises(fa.AuditUnavailable):
                fa.finalize(
                    FakeTxConnection(), self.dep, CHAIN, self.attempt, self.prepared,
                    assertion_current=lambda: True, repository=repo_locked,
                )
        self.assertEqual(len(lock_calls), 1 + len(nr.NATIVE_RETRY_DELAYS))
        self.assertEqual(repo_locked.appended, [])


class NativeHttpAndDriversLockToleranceTests(unittest.TestCase):
    def setUp(self):
        _s0b = _s0b_mock.patch.object(_s0b_native, "wire_catalog", lambda _source, _ids: {}); _s0b.start(); self.addCleanup(_s0b.stop)  # S0b: this fake checkout serves no compartment catalog read
        self.key = Ed25519PrivateKey.generate()
        self.samples = ChannelSamples(DEP, CHAIN, lambda: None)
        self.guardian = Guardian(None, {"k": self.key.public_key()}, "iss", "aud", "secret", channel_sink=self.samples)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = b"alpha beta gamma"
        self.digest = enc.sha(self.data)
        Path(self.tmp.name, self.digest).write_bytes(self.data)
        self.ref = "note/" + "a" * 32
        self.head = enc.Head(self.ref, COMP, 1, self.digest, len(self.data), "Alpha", "Project", "docs", "relaybrain:note")
        self.conn = FakeTxConnection()

        @contextmanager
        def checkout():
            yield self.conn

        self.checkout = checkout
        self.driver_refs = [self.ref]

        class StubDriver:
            compartments = None
            leg = "lexical"

            def query(_self, *_a):
                return list(self.driver_refs)

        self.source = n.Source(
            self.guardian,
            Deployment(DEP, "iss", "aud"),
            CHAIN,
            checkout,
            self.tmp.name,
            [StubDriver()],
            ["relaybrain:note"],
            rel.ClockBounds(0, 0, 0, 1000, 500_000_000),
            lambda: True,
        )
        self.addCleanup(self.source.dispatch.close)

    def _token(self, **changes):
        now = int(time.time())
        payload = {
            "iss": "iss", "aud": "aud", "sub": "A", "jti": "j-1",
            "act": "relayhall-core", "grp": [], "iat": now, "nbf": now - 10, "exp": now + 30,
            **changes,
        }
        return jwt.encode(payload, self.key, algorithm="EdDSA", headers={"kid": "k", "typ": "rh-knowledge-assertion+jwt"})

    def test_http_get_search_and_neighbourhood_ride_out_55P03_and_fail_closed_when_exhausted_or_denied(self):
        now = datetime.now(timezone.utc)
        scope = PrefilterScope(DEP, "A", (COMP,), 1, 1, 1, 1, now + timedelta(seconds=30), "read")
        obs = {
            "denied": False,
            "checked_at": now,
            "authority_expires_at": now + timedelta(seconds=30),
            "authority_generation": 1,
            "mapping_epoch": 1,
            "acl_epoch": 1,
            "mapping_version": 1,
        }
        head_row = {
            "ref": self.ref,
            "compartment_id": COMP,
            "publication_version": 1,
            "content_sha256": self.digest,
            "byte_length": len(self.data),
            "title": "Alpha",
            "label": "Project",
            "kind": "docs",
            "category": "relaybrain:note",
            "tombstoned": False,
            "state": "active",
        }
        counts = {"scope": 0, "head": 0, "walk": 0, "parent": 0}
        fail_scope_until = [2]
        fail_head_once = [True]
        denied_flag = [False]

        def mock_scope(_c, _claims, _dep):
            counts["scope"] += 1
            if counts["scope"] <= fail_scope_until[0]:
                raise SqlFault("55P03", "canceling statement due to lock timeout")
            if denied_flag[0]:
                raise AuthorityDenied("deployment denied")
            return scope

        def mock_head(_c, _ref):
            counts["head"] += 1
            if fail_head_once[0]:
                fail_head_once[0] = False
                raise SqlFault("55P03")
            return dict(head_row)

        def mock_parent(_c):
            counts["parent"] += 1
            if counts["parent"] == 1:
                raise SqlFault("55P03")
            return {"initialized": True}

        repo = SimpleNamespace(
            deployment=DEP,
            chain=CHAIN,
            parent=mock_parent,
            scope=mock_scope,
            observation=lambda _c, _s: dict(obs, denied=denied_flag[0]),
            existing=lambda _c, _id: None,
            head=mock_head,
            chain_head=lambda _c: {"sequence": 0, "digest": "0" * 64},
            fresh=lambda _c: {"fresh": True},
            append=lambda _c, *_a: None,
        )
        self.source.repository = repo

        def flaky_walk(_c, _p, _chain):
            counts["walk"] += 1
            if counts["walk"] == 1:
                raise SqlFault("55P03")
            return [], []

        headers = {"Authorization": "Bearer secret"}
        with patch.object(n, "_transaction", fake_tx),                 patch.object(fa, "_transaction", fake_tx),                 patch.object(n.nb, "walk", flaky_walk),                 patch("relaybrain.foundation.postgres.native_repository.time.sleep", lambda _d: None):
            client = TestClient(n.application(self.source))

            # 1. /knowledge/get succeeds (200) despite 55P03 on prefilter scope, hydrate head, and finalize parent!
            r_get = client.post(
                "/knowledge/get",
                headers=headers,
                json={
                    "protocol_version": 2, "assertion": self._token(jti="j-get"),
                    "ref": self.ref, "compartment_id": COMP, "limitBytes": 64,
                    "filter": {"version": 2, "kinds": ["docs"]},
                },
            )
            self.assertEqual(r_get.status_code, 200, r_get.text)
            self.assertEqual(r_get.json()["status"], "content")
            self.assertEqual(base64.b64decode(r_get.json()["content_base64"]), self.data)

            # 2. /knowledge/search succeeds (200) despite 55P03 on prefilter and hydrate!
            counts["scope"] = 0
            fail_scope_until[0] = 2
            fail_head_once[0] = True
            r_search = client.post(
                "/knowledge/search",
                headers=headers,
                json={
                    "protocol_version": 2, "assertion": self._token(jti="j-search"),
                    "q": "alpha", "limit": 5,
                    "filter": {"version": 2, "kinds": ["docs"]},
                },
            )
            self.assertEqual(r_search.status_code, 200, r_search.text)
            self.assertEqual(len(r_search.json()["results"]), 1)

            # 3. /knowledge/notes/neighbourhood succeeds (200) despite 55P03 on prefilter and neighbourhood walk!
            counts["scope"] = 0
            fail_scope_until[0] = 1
            r_nb = client.post(
                "/knowledge/notes/neighbourhood",
                headers=headers,
                json={
                    "protocol_version": 2, "assertion": self._token(jti="j-nb"),
                    "ref": self.ref, "compartment_id": COMP, "depth": 1,
                    "filter": {"version": 2, "kinds": ["docs"]},
                },
            )
            self.assertEqual(r_nb.status_code, 200, r_nb.text)
            self.assertEqual(r_nb.json()["status"], "neighbourhood")
            self.assertEqual(counts["walk"], 2)

            # 4. Exhausted 55P03 (held past all retries) fails closed with HTTP 503 and zero content released.
            counts["scope"] = 0
            fail_scope_until[0] = 99
            r_exhausted = client.post(
                "/knowledge/get",
                headers=headers,
                json={
                    "protocol_version": 2, "assertion": self._token(jti="j-exh"),
                    "ref": self.ref, "compartment_id": COMP, "limitBytes": 64,
                    "filter": {"version": 2, "kinds": ["docs"]},
                },
            )
            self.assertEqual(r_exhausted.status_code, 503)
            self.assertEqual(r_exhausted.json(), {"error": "unavailable"})
            self.assertEqual(counts["scope"], 1 + len(nr.NATIVE_RETRY_DELAYS))

            # 5. Genuine deployment denial (AuthorityDenied) fails closed immediately with HTTP 403 and 0 retries!
            counts["scope"] = 0
            fail_scope_until[0] = 0
            denied_flag[0] = True
            r_denied = client.post(
                "/knowledge/get",
                headers=headers,
                json={
                    "protocol_version": 2, "assertion": self._token(jti="j-den"),
                    "ref": self.ref, "compartment_id": COMP, "limitBytes": 64,
                    "filter": {"version": 2, "kinds": ["docs"]},
                },
            )
            self.assertEqual(r_denied.status_code, 403)
            self.assertEqual(counts["scope"], 1)

    def test_lexical_and_vector_drivers_retry_transient_contention_and_fail_closed_on_hard_errors(self):
        class FakePool:
            def __init__(self, conn):
                self.conn = conn

            @contextmanager
            def connection(self, timeout=None):
                yield self.conn

        with patch.dict(sys.modules, {"psycopg_pool": types.SimpleNamespace(ConnectionPool=FakePool)}):
            lex_conn = FakeTxConnection()
            lex_attempts = []

            def lex_cursor():
                def execute(sql, *_a, **_k):
                    if "search_refs(" in sql and "search_chunk_refs" not in sql:
                        lex_attempts.append(1)
                        if len(lex_attempts) <= 2:
                            raise SqlFault("55P03")

                def fetchall():
                    return [(self.ref,)]

                return SimpleNamespace(execute=execute, fetchall=fetchall)

            lex_conn.cursor_fn = lex_cursor
            ld = lex.LexicalDriver(DEP, FakePool(lex_conn), chain=CHAIN)
            with patch.object(lex, "_transaction", fake_tx),                     patch("relaybrain.foundation.postgres.document_reads.readable_refs", lambda _c, _d, _ch, refs: refs),                     patch("relaybrain.foundation.postgres.native_repository.time.sleep", lambda _d: None):
                refs = ld.query("alpha", [COMP], {"version": 2, "kinds": ["docs"]}, 5, time.monotonic() + 5.0)
            self.assertEqual(refs, [self.ref])
            self.assertEqual(len(lex_attempts), 3)
            self.assertEqual(lex_conn.rollbacks, 2)

            hard_attempts = []
            lex_conn.cursor_fn = lambda: SimpleNamespace(
                execute=lambda sql, *_a, **_k: (
                    hard_attempts.append(1) or (_ for _ in ()).throw(SqlFault("42501"))
                    if "search_refs(" in sql
                    else None
                ),
                fetchall=lambda: [],
            )
            with patch.object(lex, "_transaction", fake_tx),                     patch("relaybrain.foundation.postgres.native_repository.time.sleep", lambda _d: None):
                with self.assertRaises(AuthorityUnavailable):
                    ld.query("alpha", [COMP], {"version": 2, "kinds": ["docs"]}, 5, time.monotonic() + 5.0)
            self.assertEqual(len(hard_attempts), 1)

            vec_conn = FakeTxConnection()
            vec_attempts = []
            vd = vs.VectorDriver(DEP, FakePool(vec_conn), chain=CHAIN)

            def cap_search(_c, _params, _limit):
                vec_attempts.append(1)
                if len(vec_attempts) <= 2:
                    raise SqlFault("40001")
                return "exact", [self.ref]

            with patch.object(vs, "_transaction", fake_tx),                     patch.object(vd, "_capability", cap_search),                     patch("relaybrain.foundation.postgres.native_repository.time.sleep", lambda _d: None):
                path, vrefs = vd.search(
                    vs.VectorQuery(GEN, (1.0, 0.0, 0.0, 0.0)),
                    [COMP],
                    {"version": 2, "kinds": ["docs"]},
                    5,
                    time.monotonic() + 5.0,
                )
            self.assertEqual((path, vrefs), ("exact", [self.ref]))
            self.assertEqual(len(vec_attempts), 3)
            self.assertEqual(vec_conn.rollbacks, 2)


if __name__ == "__main__":
    unittest.main()
