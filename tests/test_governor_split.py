"""Split document store rev3 (E1029): notes stay on KF, documents go to native PG+CAS.

Covers T1..T11 from RB-NATIVE-DOCSTORE-SPLIT-CODE-DESIGN-DRAFT-REV3-FOLDED-2026-11-25.md
(plus live PostgreSQL 16 tests under RB_TEST_PG_DSN / optional RB_TEST_PG_DSN_2).
"""
import base64
import hashlib
import io
import json
import os
import pathlib
import secrets
import shutil
import tempfile
import time
import unittest
import uuid
from contextlib import contextmanager
from types import SimpleNamespace
from unittest import mock

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from starlette.testclient import TestClient

from relaybrain import control as ctrl_mod, governor, governor_native, http, stats_door
from relaybrain.drivers.fabric import CATEGORIES, IdentityMap, KnowledgeFabricDriver
from relaybrain.foundation.postgres import governor_authority, lifecycle as pg_lifecycle
from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer
from relaybrain.foundation.postgres.protocols import Deployment
from relaybrain.security import Guardian
from relaybrain.service import Service
from support import governor_fixture as gf
from support import pg_live
from test_dd2_governor_documents import _b64json, _make_png, fixture_digester
from test_governor_native_live import GOVERNOR, READER, GovernorDatabase

DSN = pg_live.dsn()
DSN_2 = os.environ.get("RB_TEST_PG_DSN_2")
ISS = gf.ISSUER
AUD = gf.AUDIENCE

# Core 696685d7 (unchanged through 181eee65) backend/src/services/KnowledgeWriteExecutor.ts:143-182
CORE_KNOWLEDGE_WRITE_SOURCE_REFUSALS = {
    "assertion_invalid": 403,
    "unavailable": 503,
    "target_not_writable": 403,
    "no_private_scope": 403,
    "audience_exceeds_basis": 403,
    "basis_unreadable": 403,
    "link_not_readable": 403,
    "link_revision_required": 400,
    "link_revision_invalid": 400,
    "not_own_note": 403,
    "content_invalid": 400,
    "content_secret_suspect": 403,
    "audience_changed": 409,
    "preview_mismatch": 409,
    "revision_conflict": 409,
    "unsupported_on_target": 409,
    "proposal_expired": 410,
    "egress_blocked": 403,
    "reserved_name": 403,
    "daily_cap": 429,
    "commit_unverified": 502,
    "internal_error": 500,
    "media_type_unsupported": 415,
    "media_mismatch": 415,
    "length_mismatch": 422,
    "digest_mismatch": 422,
    "too_large": 413,
    "active_content": 422,
    "encrypted": 422,
    "structure_limit": 422,
    "inspection_failed": 422,
    "staging_full": 429,
    "daily_bytes": 429,
    "store_full": 507,
    "target_mismatch": 400,
    "not_released_by_owner": 403,
    "task_context_shared_target_forbidden": 403,
}


class _FakeResult:
    def __init__(self, row=None, rows=None):
        self._row = row
        self._rows = list(rows or ([] if row is None else [row]))

    def fetchone(self):
        return self._row

    def fetchall(self):
        return list(self._rows)


class _FakePgCluster:
    """Minimal in-memory PostgreSQL cluster state for unit tests of _same_database_probe and session_user."""

    def __init__(self, db_oid=101, pid=4242):
        self.db_oid = db_oid
        self.pid = pid
        self.locks = set()  # {(k1, k2, pid, db_oid)}

    def make_connect(self, *, role_by_conninfo, db_oid=None, on_connect=None, raise_on_connect=None):
        eff_oid = self.db_oid if db_oid is None else db_oid
        cluster = self

        class _NativeConn:
            def __init__(self, role):
                self._role = role

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=()):
                s = " ".join(sql.split())
                if "SELECT session_user" in s:
                    return _FakeResult({"u": self._role})
                if "FROM pg_database" in s:
                    return _FakeResult({"db_oid": eff_oid})
                if "FROM pg_locks" in s:
                    k1, k2, pid = params
                    rows = [{"db_oid": l_oid} for (lk1, lk2, lpid, l_oid) in cluster.locks if (lk1, lk2, lpid) == (k1, k2, pid)]
                    return _FakeResult(rows=rows)
                raise AssertionError(f"unexpected probe sql: {s}")

            def rollback(self):
                pass

            def close(self):
                pass

        def connect(conninfo, timeout=3):
            if raise_on_connect is not None:
                raise raise_on_connect
            if on_connect is not None:
                on_connect(conninfo, timeout)
            return _NativeConn(role_by_conninfo[conninfo.strip()])

        return connect


class _FakePgControl:
    """In-memory PG-authority adapter over SQLite Control so unit tests exercise split-mode Governor."""

    is_pg_authority = True

    def __init__(self, sqlite_control, cluster: _FakePgCluster, deployment: str, inner_dep: str, issuer: str = ISS, audience: str = AUD):
        self._inner = sqlite_control
        self._cluster = cluster
        self.deployment = deployment
        self._inner_dep = inner_dep
        self.issuer = issuer
        self.audience = audience
        self.store_cids = {}
        self.kf_proposals = {}
        self.documents = {}
        self.doc_proposals = {}
        self.events = []
        self._seq = 0

    def __getattr__(self, name):
        return getattr(self._inner, name)

    @contextmanager
    def connect(self):
        cluster = self._cluster

        class _PoolConn:
            def execute(self, sql, params=()):
                s = " ".join(sql.split())
                if "pg_backend_pid" in s:
                    return _FakeResult({"pid": cluster.pid, "db_oid": cluster.db_oid})
                if "pg_advisory_lock(" in s:
                    k1, k2 = params
                    cluster.locks.add((k1, k2, cluster.pid, cluster.db_oid))
                    return _FakeResult((None,))
                if "pg_advisory_unlock(" in s:
                    k1, k2 = params
                    cluster.locks.discard((k1, k2, cluster.pid, cluster.db_oid))
                    return _FakeResult((True,))
                return self._sqlite_exec(sql, params)

            def _sqlite_exec(self, sql, params):
                raise AssertionError(f"unexpected pool sql: {sql}")

            def rollback(self):
                pass

        # When called without args by _SqliteState/Control vs _same_database_probe:
        # _same_database_probe calls control.connect(), whereas Control methods call self._inner.connect().
        yield _PoolConn()

    def write_scope(self, claims):
        return self._inner.write_scope(claims)

    def ensure_base(self, deployment, stable_id, label="", provenance=""):
        with self._inner.connect() as c:
            row = c.execute(
                "SELECT id FROM compartments WHERE kind='base' AND stable_id=?",
                (stable_id,),
            ).fetchone()
            if row is not None:
                return row[0]
            cid = str(uuid.uuid4())
            c.execute(
                "INSERT INTO compartments(id,deployment,kind,stable_id,label,state) VALUES(?,?, 'base',?,?, 'active')",
                (cid, self._inner_dep, stable_id, label),
            )
            return cid

    def resolve_store_cid(self, store_compartment_id):
        with self._inner.connect() as c:
            row = c.execute(
                "SELECT id FROM compartments WHERE id=? AND state='active'",
                (store_compartment_id,),
            ).fetchone()
            return row[0] if row else None

    def personal_labels(self, users=None):
        with self._inner.connect() as c:
            if users is None:
                rows = c.execute(
                    "SELECT label FROM compartments WHERE kind='personal' AND state='active'"
                ).fetchall()
            else:
                if not users:
                    return []
                placeholders = ",".join("?" for _ in users)
                rows = c.execute(
                    f"SELECT label FROM compartments WHERE kind='personal' AND stable_id IN ({placeholders})",
                    list(users),
                ).fetchall()
        return sorted((r[0] or "")[:128] for r in rows)

    def ledger_context(self):
        return self._inner.ledger_context()

    def generation(self):
        return self._inner.ledger_context()["generation"]

    def write_event(self, event, c=None):
        ctrl_mod.Control.check_write_event(event)
        self._seq += 1
        rec = {
            **event,
            "seq": self._seq,
            "prev_hash": f"prev-{self._seq - 1}",
            "hash": f"hash-{self._seq}",
        }
        self.events.append(rec)
        return rec["hash"]

    def by_stable(self, kind, stable_id):
        with self._inner.connect() as c:
            return c.execute(
                "SELECT id,kind,stable_id,label,state FROM compartments WHERE kind=? AND stable_id=? AND state='active'",
                (kind, stable_id),
            ).fetchone()

    def compartment(self, cid):
        with self._inner.connect() as c:
            return c.execute(
                "SELECT id,kind,stable_id,label,state FROM compartments WHERE id=?",
                (cid,),
            ).fetchone()

    def active_compartments(self):
        with self._inner.connect() as c:
            return c.execute(
                "SELECT id,kind,stable_id,label FROM compartments WHERE state='active'"
            ).fetchall()

    def readers(self, cid):
        with self._inner.connect() as c:
            row = c.execute("SELECT id,kind,stable_id,label,state FROM compartments WHERE id=?", (cid,)).fetchone()
            if row is None or row[4] != "active":
                return frozenset(), "private"
            if row[1] == "personal":
                return frozenset({("user", row[2])}), "private"
            if row[1] in ("project", "group"):
                grants = c.execute("SELECT type,subject FROM grants WHERE compartment=? AND operation='read'", (cid,)).fetchall()
                return frozenset(grants), "base"
            return None, "base"

    def _by_stable(self, kind, stable_id):
        return self.by_stable(kind, stable_id)


class _FakeSplitStoreMixin:
    """Adds real-enough NativeStore/PgState PG-like behaviour via _FakePgControl for unit tests when needed."""


class _UnreadableStream:
    def read(self, n=-1):
        raise AssertionError("stream must not be read before pre-body checks pass")

    def __iter__(self):
        raise AssertionError("stream must not be iterated before pre-body checks pass")


class GovernorSplitUnitTests(gf.GovernorWorld, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.split_dir = pathlib.Path(tempfile.mkdtemp(prefix="rb-split-unit-"))
        self.cas_dir = self.split_dir / "cas"
        self.cas_dir.mkdir(mode=0o700)
        self.staging_dir = self.split_dir / "staging"
        self.staging_dir.mkdir(mode=0o700)
        self.write_conn = self.split_dir / "write.conninfo"
        self.read_conn = self.split_dir / "read.conninfo"
        self.kf_write_cred = self.split_dir / "kf-write.cred"
        self.kf_read_cred = self.split_dir / "kf-read.cred"
        self.write_conn.write_text("host=127.0.0.1 user=relaybrain_governor\n", "utf-8")
        self.read_conn.write_text("host=127.0.0.1 user=relaybrain_governor_reader\n", "utf-8")
        self.kf_write_cred.write_text("kf-write-secret\n", "utf-8")
        self.kf_read_cred.write_text("kf-read-secret\n", "utf-8")
        for p in (self.write_conn, self.read_conn, self.kf_write_cred, self.kf_read_cred):
            p.chmod(0o600)

        self.cluster = _FakePgCluster()
        self.split_dep = str(uuid.uuid4())
        self.pg_ctrl = _FakePgControl(self.c, self.cluster, self.split_dep, self.driver.deployment)
        # Ensure rb:shared / rb:public share the same compartment IDs as kf:shared / kf:public on PG authority
        with self.c.connect() as db:
            for short, cid in self.driver.base_ids.items():
                db.execute("UPDATE compartments SET stable_id=? WHERE id=?", (short, cid))
        self.driver_split = KnowledgeFabricDriver.from_config(
            self.pg_ctrl,
            ISS,
            {
                "broker_url": "http://broker.invalid:8940",
                "credential_file": str(self.kf_read_cred),
                "identity_map": gf.MAP,
            },
            transport=self.broker,
        )
        self.s_split = Service(
            self.g,
            self.cas_dir,
            [self.driver_split],
            ["relaybrain:note", *CATEGORIES],
        )
        self.s_split.document_erasure = False
        self.native_connect_calls = []
        self.fail_native_connect = False

        def on_connect(conninfo, timeout):
            self.native_connect_calls.append(conninfo.strip())
            if self.fail_native_connect:
                raise RuntimeError("native store disabled")

        self.native_connect = self.cluster.make_connect(
            role_by_conninfo={
                self.write_conn.read_text("utf-8").strip(): GOVERNOR,
                self.read_conn.read_text("utf-8").strip(): READER,
            },
            on_connect=on_connect,
        )

    def tearDown(self):
        self.driver_split.close()
        shutil.rmtree(self.split_dir, ignore_errors=True)
        super().tearDown()

    def split_settings(self, *, accounts=None, markers=None, doc_extra=None, gov_extra=None, native_extra=None):
        native_cfg = {
            "write_conninfo_file": str(self.write_conn),
            "read_conninfo_file": str(self.read_conn),
            "deployment_id": self.pg_ctrl.deployment,
            "cas_root": str(self.cas_dir),
            "private_markers": ["zz-private-marker-zz"] if markers is None else markers,
            "daily_commits_total": 400,
        }
        if native_extra:
            native_cfg.update(native_extra)
        doc_cfg = {
            "max_bytes": 16 * 1024 * 1024,
            "store": "native",
            "accounts": [gf.A] if accounts is None else accounts,
        }
        if doc_extra:
            doc_cfg.update(doc_extra)
        cfg = {
            "target": "kf",
            "credential_file": str(self.kf_write_cred),
            "documents": doc_cfg,
            "native": native_cfg,
        }
        if gov_extra:
            cfg.update(gov_extra)
        return cfg

    def build_split(self, *, erasure=False, **kw):
        svc = Service(
            self.g,
            self.cas_dir,
            [self.driver_split],
            ["relaybrain:note", *CATEGORIES],
        )
        svc.document_erasure = erasure
        return governor.Governor(
            self.pg_ctrl,
            self.g,
            svc,
            self.driver_split,
            self.split_settings(**kw),
            transport=self.broker.relay,
            native_connect=self.native_connect,
        )

    def doc_wa(self, op="propose", sub="sub-A", payload=None, dsh=None, dln=None, task=None, **extra):
        changes = {"knd": "document", **extra}
        if op == "propose" and (payload is not None or dsh is not None or dln is not None):
            if payload is not None and dsh is None:
                dsh = hashlib.sha256(payload).hexdigest()
            if payload is not None and dln is None:
                dln = len(payload)
            if dsh is not None:
                changes["dsh"] = dsh
            if dln is not None:
                changes["dln"] = dln
        return self.wa(op, sub=sub, task=task, **changes)

    def wire_in_memory_doc_store(self, gov, *, override_store_cid=None):
        """Attach in-memory document tables onto gov.doc_store & gov.doc_state so non-PG unit tests can run
        full propose/preview/commit flows without a live PG server (live PG flows are in GovernorSplitLiveTests)."""
        from test_dd2_governor_documents import FakePgDocumentStore

        store_cids = {}
        with self.c.connect() as db:
            for cid, kind, stable in db.execute("SELECT id, kind, stable_id FROM compartments WHERE state='active'").fetchall():
                store_cids[(kind, stable)] = override_store_cid or cid
        fake = FakePgDocumentStore(self.c, self.pg_ctrl.deployment, self.cas_dir, store_cids)
        fake.markers = tuple(gov.doc_store.markers)
        fake.store_deployment = gov.doc_store.store_deployment
        fake.write_file = gov.doc_store.write_file
        fake.credential_file = gov.doc_store.credential_file
        fake.documents_cfg = gov.doc_store.documents_cfg
        gov.doc_store = fake
        gov.doc_state = SimpleNamespace(
            daily_commits=lambda acct, day: sum(
                1 for d in fake.documents.values() if d["owner_account"] == acct and d["created_at"] >= day
            ),
            write_event=lambda ev, c=None: self.pg_ctrl.write_event(ev, c),
        )
        gov.state = governor._SqliteState(self.c)
        return fake

    # -- T1: Today's config is unchanged
    def test_t1_today_config_unchanged(self):
        gov = governor.Governor(
            self.c,
            self.g,
            self.s,
            self.driver,
            {"target": "kf", "credential_file": str(self.cred), "documents": {"max_bytes": 16 * 1024 * 1024}},
            transport=self.broker.relay,
        )
        self.assertIsNone(gov.native)
        self.assertIsNone(gov.doc_store)
        self.assertIsNone(gov.doc_state)
        body = b"Hello doc"
        status, ans = gov.propose_document_stream(
            assertion=self.doc_wa("propose", payload=body),
            meta_header=_b64json({"media_type": "text/plain"}),
            content_type="application/octet-stream",
            stream=_UnreadableStream(),
        )
        self.assertEqual((status, ans["code"]), (415, "media_type_unsupported"))
        status_r, ans_r = gov.handle(
            "propose",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("propose"),
                "kind": "document",
                "action": "retire",
                "ref": "doc/" + "a" * 32,
            },
        )
        self.assertEqual((status_r, ans_r["code"]), (415, "media_type_unsupported"))
        # Note still goes through broker transport
        app = TestClient(http.application(self.s, gov))
        with app:
            r = app.post(
                "/knowledge/write/propose",
                json={"protocol_version": 1, "assertion": self.wa("propose"), "title": "Note", "content": "Note body", "expected_revision": "absent"},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r.status_code, 200)
        self.assertTrue(self.relay_calls("/v1/capture/preview"))

    # -- T2: Split starts
    def test_t2_split_starts_and_leaves_native_none(self):
        gov = self.build_split()
        self.assertIsNone(gov.native)
        self.assertIsNotNone(gov.doc_store)
        self.assertEqual(type(gov.doc_store).__name__, "NativeStore")
        self.assertEqual(type(gov.doc_state).__name__, "PgState")
        self.assertEqual(gov.doc_accounts, {gf.A})
        # Same-database probe opened writer & reader once each (plus startup_expire_documents) and released the advisory lock
        self.assertGreaterEqual(len(self.native_connect_calls), 2)
        self.assertIn(self.write_conn.read_text("utf-8").strip(), self.native_connect_calls)
        self.assertIn(self.read_conn.read_text("utf-8").strip(), self.native_connect_calls)
        self.assertEqual(self.cluster.locks, set())

    # -- T3: Notes still go through broker with zero native connections
    def test_t3_notes_use_broker_with_zero_native_connections(self):
        gov = self.build_split()
        self.native_connect_calls.clear()
        self.fail_native_connect = True

        sqlite_state = governor._SqliteState(self.c)
        gov.state = sqlite_state

        client = TestClient(http.application(self.s_split, gov))
        with client:
            r_prop = client.post(
                "/knowledge/write/propose",
                json={"protocol_version": 1, "assertion": self.wa("propose"), "title": "Split note", "content": "Note text", "expected_revision": "absent"},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_prop.status_code, 200, r_prop.text)
            prop = r_prop.json()

            r_prev = client.post(
                "/knowledge/write/preview",
                json={"protocol_version": 1, "assertion": self.wa("preview"), "proposal_id": prop["proposal_id"]},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_prev.status_code, 200, r_prev.text)

            r_comm = client.post(
                "/knowledge/write/commit",
                json={
                    "protocol_version": 1,
                    "assertion": self.wa("commit"),
                    "proposal_id": prop["proposal_id"],
                    "preview_digest": prop["preview_digest"],
                    "expected_revision": prop["expected_revision"],
                },
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_comm.status_code, 200, r_comm.text)
            self.assertTrue(r_comm.json()["ref"].startswith("kf:"))

            # Retire and links on notes still answer unsupported_on_target (409)
            r_ret = client.post(
                "/knowledge/write/propose",
                json={"protocol_version": 1, "assertion": self.wa("propose"), "title": "Split note", "content": "Note text", "retire": True, "revision_of": {"ref": r_comm.json()["ref"], "compartment": self.cid("personal", gf.A)}, "expected_revision": r_comm.json()["sha256"]},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual((r_ret.status_code, r_ret.json()["code"]), (409, "unsupported_on_target"))

        self.assertEqual(self.native_connect_calls, [])
        self.assertFalse(gov._is_document_proposal(prop["proposal_id"], {"proposal_id": prop["proposal_id"]}, {}))
        self.assertEqual(self.native_connect_calls, [])

    # -- T5: Personal target, store_cid equality at propose, preview text
    def test_t5_personal_target_store_cid_equality_and_preview_text(self):
        # Account C has no KF mapping -> no_private_scope even when admitted in documents.accounts
        gov = self.build_split(accounts=[gf.A, gf.B, gf.C])
        self.wire_in_memory_doc_store(gov)
        gov.state = governor._SqliteState(self.c)
        client = TestClient(http.application(self.s_split, gov))
        with client:
            md = b"# Personal doc\nHello\n"
            # C (unmapped in KF IdentityMap) -> 403 no_private_scope
            r_c = client.put(
                "/knowledge/write/document/propose",
                content=md,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-C", payload=md),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown"}),
                },
            )
            self.assertEqual((r_c.status_code, r_c.json()["code"]), (403, "no_private_scope"))

            # A targeting B's personal compartment -> 403 target_not_writable
            r_b = client.put(
                "/knowledge/write/document/propose",
                content=md,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-A", payload=md),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown", "target": {"kind": "compartment", "id": self.cid("personal", gf.B)}}),
                },
            )
            self.assertEqual((r_b.status_code, r_b.json()["code"]), (403, "target_not_writable"))

            # Document preview uses NATIVE_SENTENCE / NATIVE_WRITERS; note preview uses KF_SENTENCE / WRITERS
            r_doc = client.put(
                "/knowledge/write/document/propose",
                content=md,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-A", payload=md),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown"}),
                },
            )
            self.assertEqual(r_doc.status_code, 200, r_doc.text)
            doc_aud = r_doc.json()["audience"]
            self.assertEqual(doc_aud["knowledge_fabric"]["sentence"], governor_native.NATIVE_SENTENCE["private"])
            self.assertEqual(doc_aud["writers"], governor_native.NATIVE_WRITERS)
            self.assertEqual(doc_aud["knowledge_fabric"]["class"], "private:alpha")

            r_note = client.post(
                "/knowledge/write/propose",
                json={"protocol_version": 1, "assertion": self.wa("propose"), "title": "N", "content": "note body", "expected_revision": "absent"},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_note.status_code, 200, r_note.text)
            note_aud = r_note.json()["audience"]
            self.assertEqual(note_aud["knowledge_fabric"]["sentence"], governor.KF_SENTENCE["private"])
            self.assertEqual(note_aud["writers"], governor.WRITERS)

        # Forced store_cid != target.cid -> target_not_writable at propose
        gov2 = self.build_split(accounts=[gf.A])
        self.wire_in_memory_doc_store(gov2, override_store_cid=str(uuid.uuid4()))
        status, ans = gov2.propose_document_stream(
            assertion=self.doc_wa("propose", sub="sub-A", payload=md),
            meta_header=_b64json({"media_type": "text/markdown"}),
            content_type="application/octet-stream",
            stream=io.BytesIO(md),
        )
        self.assertEqual((status, ans["code"]), (403, "target_not_writable"))

    # -- T7a-g: Fail-closed config & 6 pairwise symlink/hardlink collisions
    def test_t7_fail_closed_configs_and_pairwise_collisions(self):
        # (a) native block without documents.store
        cfg_a = self.split_settings()
        del cfg_a["documents"]["store"]
        with self.assertRaises(ValueError):
            governor.Governor(self.pg_ctrl, self.g, self.s_split, self.driver_split, cfg_a, native_connect=self.native_connect)

        # (b) documents.store="native" without native block
        cfg_b = self.split_settings()
        del cfg_b["native"]
        with self.assertRaises(ValueError):
            governor.Governor(self.pg_ctrl, self.g, self.s_split, self.driver_split, cfg_b, native_connect=self.native_connect)

        # (c) unknown store value
        for bad_store in ("postgres", "kf", "", None):
            cfg_c = self.split_settings(doc_extra={"store": bad_store})
            with self.assertRaises(ValueError, msg=bad_store):
                governor.Governor(self.pg_ctrl, self.g, self.s_split, self.driver_split, cfg_c, native_connect=self.native_connect)

        # (d) documents.store under native target
        cfg_d = {
            "target": "native",
            "documents": {"store": "native"},
            "native": self.split_settings()["native"],
        }
        with self.assertRaises(ValueError):
            governor.Governor(self.pg_ctrl, self.g, self.s_split, self.driver_split, cfg_d, native_connect=self.native_connect)

        # (e) private_markers empty or blank
        for bad_markers in ([], ["   "]):
            with self.assertRaises(ValueError, msg=bad_markers):
                self.build_split(markers=bad_markers)

        # (f) forbidden document overrides, alone and beside an admitted governor.digester (T12)
        for key, val in (
            ("cas_root", str(self.cas_dir)),
            ("staging_dir", str(self.staging_dir)),
            ("digester_socket", "/tmp/digester.sock"),
            ("digester_uid", 1000),
        ):
            with self.assertRaisesRegex(ValueError, "override under split", msg=key):
                self.build_split(doc_extra={key: val})
            with self.assertRaisesRegex(ValueError, "override under split", msg=key):
                self.build_split(doc_extra={key: val}, gov_extra={"digester": {"socket": "/tmp/digester.sock"}})

        # (g) deployment mismatch, non-PG authority, cas_root mismatch, bad accounts
        with self.assertRaises(ValueError):
            self.build_split(native_extra={"deployment_id": str(uuid.uuid4())})
        with self.assertRaises(ValueError):
            governor.Governor(
                self.c,  # SQLite Control (not PG authority)
                self.g,
                self.s_split,
                self.driver_split,
                self.split_settings(),
                native_connect=self.native_connect,
            )
        other_cas = self.split_dir / "other-cas"
        other_cas.mkdir()
        with self.assertRaises(ValueError):
            self.build_split(native_extra={"cas_root": str(other_cas)})

        cfg_no_accts = self.split_settings()
        del cfg_no_accts["documents"]["accounts"]
        with self.assertRaises(ValueError):
            governor.Governor(self.pg_ctrl, self.g, self.s_split, self.driver_split, cfg_no_accts, native_connect=self.native_connect)
        for bad_accts in ([], ["not-a-uuid"], [gf.A, gf.A], 123):
            with self.assertRaises(ValueError, msg=bad_accts):
                self.build_split(accounts=bad_accts)

        # (g) all 6 pairwise file collisions as symlink AND hard link
        base_files = [self.write_conn, self.read_conn, self.kf_write_cred, self.kf_read_cred]
        for link_kind in ("symlink", "hardlink"):
            for i in range(len(base_files)):
                for j in range(i + 1, len(base_files)):
                    with self.subTest(link_kind=link_kind, i=i, j=j):
                        pair_dir = self.split_dir / f"pair-{link_kind}-{i}-{j}"
                        pair_dir.mkdir()
                        paths = []
                        for idx in range(4):
                            p = pair_dir / f"cred-{idx}"
                            if idx != j:
                                p.write_text(f"host=127.0.0.1 user=u{idx}\n", "utf-8")
                            paths.append(p)
                        if link_kind == "symlink":
                            paths[j].symlink_to(paths[i])
                        else:
                            os.link(paths[i], paths[j])
                        drv = KnowledgeFabricDriver.from_config(
                            self.pg_ctrl,
                            ISS,
                            {
                                "broker_url": "http://broker.invalid:8940",
                                "credential_file": str(paths[3]),
                                "identity_map": gf.MAP,
                            },
                            transport=self.broker,
                        )
                        try:
                            cfg = self.split_settings(
                                gov_extra={"credential_file": str(paths[2])},
                                native_extra={
                                    "write_conninfo_file": str(paths[0]),
                                    "read_conninfo_file": str(paths[1]),
                                },
                            )
                            with self.assertRaisesRegex(ValueError, "must not be the read credential"):
                                governor.Governor(
                                    self.pg_ctrl,
                                    self.g,
                                    self.s_split,
                                    drv,
                                    cfg,
                                    native_connect=self.native_connect,
                                )
                        finally:
                            drv.close()

    # -- T8: Marker scan at commit (non-personal targets only; sha mismatch -> internal_error)
    def test_t8_marker_scan_at_commit(self):
        gov = self.build_split(accounts="*", erasure=True, markers=["zz-private-marker-zz"])
        fake = self.wire_in_memory_doc_store(gov)
        client = TestClient(http.application(self.s_split, gov))
        with client:
            # 1. Shared target with marker (case-insensitive) -> 403 egress_blocked, proposal expired, staging unlinked
            bad_body = b"Shared doc carrying ZZ-PRIVATE-MARKER-ZZ inside.\n"
            r_p = client.put(
                "/knowledge/write/document/propose",
                content=bad_body,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", payload=bad_body, task=gf.P),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown", "target": {"kind": "project", "id": gf.P}}),
                },
            )
            self.assertEqual(r_p.status_code, 200, r_p.text)
            prop = r_p.json()
            st_name = fake.document_proposals[prop["proposal_id"]]["staging_name"]
            self.assertTrue((self.staging_dir / st_name).is_file())
            ev_count = len(self.pg_ctrl.events)
            r_c = client.post(
                "/knowledge/write/commit",
                json={
                    "protocol_version": 1,
                    "assertion": self.doc_wa("commit"),
                    "proposal_id": prop["proposal_id"],
                    "preview_digest": prop["preview_digest"],
                },
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual((r_c.status_code, r_c.json()["code"]), (403, "egress_blocked"))
            self.assertEqual(fake.document_proposals[prop["proposal_id"]]["state"], "expired")
            self.assertFalse((self.staging_dir / st_name).exists())
            self.assertEqual(fake.documents, {})
            deny_evs = [e for e in self.pg_ctrl.events[ev_count:] if e["phase"] == "write-commit" and e["decision"] == "deny"]
            self.assertEqual([e["reason"] for e in deny_evs], ["egress_blocked"])

            # 2. Exact same text to personal target commits 200
            r_pers = client.put(
                "/knowledge/write/document/propose",
                content=bad_body,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", payload=bad_body),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown"}),
                },
            )
            self.assertEqual(r_pers.status_code, 200, r_pers.text)
            p_pers = r_pers.json()
            r_pers_c = client.post(
                "/knowledge/write/commit",
                json={
                    "protocol_version": 1,
                    "assertion": self.doc_wa("commit"),
                    "proposal_id": p_pers["proposal_id"],
                    "preview_digest": p_pers["preview_digest"],
                },
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_pers_c.status_code, 200, r_pers_c.text)

            # 3. Marker in original_filename on project target -> 403 egress_blocked
            clean_body = b"Clean text body.\n"
            r_fn = client.put(
                "/knowledge/write/document/propose",
                content=clean_body,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", payload=clean_body, task=gf.P),
                    "X-RH-Document-Meta": _b64json({
                        "media_type": "text/plain",
                        "original_filename": "notes-zz-private-marker-zz.txt",
                        "target": {"kind": "project", "id": gf.P},
                    }),
                },
            )
            self.assertEqual(r_fn.status_code, 200, r_fn.text)
            p_fn = r_fn.json()
            r_fn_c = client.post(
                "/knowledge/write/commit",
                json={
                    "protocol_version": 1,
                    "assertion": self.doc_wa("commit"),
                    "proposal_id": p_fn["proposal_id"],
                    "preview_digest": p_fn["preview_digest"],
                },
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual((r_fn_c.status_code, r_fn_c.json()["code"]), (403, "egress_blocked"))

            # 4. Altered staging file after propose -> 500 internal_error, NOT egress_blocked
            r_tamper = client.put(
                "/knowledge/write/document/propose",
                content=clean_body,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", payload=clean_body, task=gf.P),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/plain", "target": {"kind": "project", "id": gf.P}}),
                },
            )
            self.assertEqual(r_tamper.status_code, 200)
            p_tamper = r_tamper.json()
            st_tamper = self.staging_dir / fake.document_proposals[p_tamper["proposal_id"]]["staging_name"]
            st_tamper.write_bytes(b"tampered with zz-private-marker-zz")
            r_tc = client.post(
                "/knowledge/write/commit",
                json={
                    "protocol_version": 1,
                    "assertion": self.doc_wa("commit"),
                    "proposal_id": p_tamper["proposal_id"],
                    "preview_digest": p_tamper["preview_digest"],
                },
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual((r_tc.status_code, r_tc.json()["code"]), (500, "internal_error"))

    # -- T9: Q2-b gate (account list, in-process removal, personal-only, "*" requires erasure)
    def test_t9_q2b_gate(self):
        with self.assertRaises(ValueError):
            self.build_split(accounts="*", erasure=False)

        gov = self.build_split(accounts=[gf.A])
        self.wire_in_memory_doc_store(gov)
        client = TestClient(http.application(self.s_split, gov))
        body = b"Q2-b gate doc\n"
        with client:
            # Unlisted account B refused at propose
            r_b = client.put(
                "/knowledge/write/document/propose",
                content=body,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-B", payload=body),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown"}),
                },
            )
            self.assertEqual((r_b.status_code, r_b.json()["code"]), (403, "target_not_writable"))

            # Listed account A refused on project / shared target while accounts is a list
            for tgt in ({"kind": "project", "id": gf.P}, {"kind": "shared"}):
                r_nonpers = client.put(
                    "/knowledge/write/document/propose",
                    content=body,
                    headers={
                        "Authorization": "Bearer " + self.secret,
                        "Content-Type": "application/octet-stream",
                        "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-A", payload=body),
                        "X-RH-Document-Meta": _b64json({"media_type": "text/markdown", "target": tgt}),
                    },
                )
                self.assertEqual((r_nonpers.status_code, r_nonpers.json()["code"]), (403, "target_not_writable"), tgt)

            # In-process removal between propose and preview -> target_not_writable
            r_p1 = client.put(
                "/knowledge/write/document/propose",
                content=body,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-A", payload=body),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown"}),
                },
            )
            self.assertEqual(r_p1.status_code, 200)
            gov.doc_accounts.remove(gf.A)
            r_prev1 = client.post(
                "/knowledge/write/preview",
                json={"protocol_version": 1, "assertion": self.doc_wa("preview", sub="sub-A"), "proposal_id": r_p1.json()["proposal_id"]},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual((r_prev1.status_code, r_prev1.json()["code"]), (403, "target_not_writable"))

            # Restore A, propose & preview, then remove A in-process before commit -> target_not_writable
            gov.doc_accounts.add(gf.A)
            r_p2 = client.put(
                "/knowledge/write/document/propose",
                content=body,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-A", payload=body),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown"}),
                },
            )
            self.assertEqual(r_p2.status_code, 200)
            p2 = r_p2.json()
            r_prev2 = client.post(
                "/knowledge/write/preview",
                json={"protocol_version": 1, "assertion": self.doc_wa("preview", sub="sub-A"), "proposal_id": p2["proposal_id"]},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_prev2.status_code, 200)
            gov.doc_accounts.remove(gf.A)
            r_comm2 = client.post(
                "/knowledge/write/commit",
                json={"protocol_version": 1, "assertion": self.doc_wa("commit", sub="sub-A"), "proposal_id": p2["proposal_id"], "preview_digest": p2["preview_digest"]},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual((r_comm2.status_code, r_comm2.json()["code"]), (403, "target_not_writable"))

            # Restore A -> personal target commits 200
            gov.doc_accounts.add(gf.A)
            r_comm_ok = client.post(
                "/knowledge/write/commit",
                json={"protocol_version": 1, "assertion": self.doc_wa("commit", sub="sub-A"), "proposal_id": p2["proposal_id"], "preview_digest": p2["preview_digest"]},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_comm_ok.status_code, 200, r_comm_ok.text)

        # With accounts="*" and erasure=True, project target commits 200
        gov_star = self.build_split(accounts="*", erasure=True)
        self.wire_in_memory_doc_store(gov_star)
        svc_star = Service(self.g, self.cas_dir, [self.driver_split], ["relaybrain:note", *CATEGORIES])
        svc_star.document_erasure = True
        with TestClient(http.application(svc_star, gov_star)) as client_star:
            r_ps = client_star.put(
                "/knowledge/write/document/propose",
                content=body,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", sub="sub-A", payload=body, task=gf.P),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown", "target": {"kind": "project", "id": gf.P}}),
                },
            )
            self.assertEqual(r_ps.status_code, 200, r_ps.text)
            ps = r_ps.json()
            r_cs = client_star.post(
                "/knowledge/write/commit",
                json={"protocol_version": 1, "assertion": self.doc_wa("commit", sub="sub-A"), "proposal_id": ps["proposal_id"], "preview_digest": ps["preview_digest"]},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_cs.status_code, 200, r_cs.text)

    # -- T10: Stats door reads doc_store under split; shared docs pinned as omitted (D8)
    def test_t10_stats_door_reads_doc_store_under_split(self):
        from test_stats_door import FakeNativeStore

        gov = self.build_split()
        fake_stats = FakeNativeStore({
            ("personal", gf.A): self.cid("personal", gf.A),
            ("base", "shared"): self.driver_split.base_ids["shared"],
        })
        fake_stats.add_doc("personal", gf.A, gf.A, "queued")
        gov.doc_store = fake_stats
        self.assertIsNone(gov.native)
        orig_fetch = self.driver_split.fetch_stats
        self.driver_split.fetch_stats = lambda: {"notes": {"total": 1}, "vectors": {}, "ingestion": {}}
        try:
            st_est, res_est = stats_door._handle_estate(self.s_split, gov)
        finally:
            self.driver_split.fetch_stats = orig_fetch
        self.assertEqual(st_est, 200)
        # Personal doc counted via doc_store while gov.native is None
        self.assertEqual(res_est["digestion"], {"available": True, "working": 1, "digested": 0, "reviewPaused": 0, "failed": 0})

        now_t = int(time.time())
        read_tok = jwt.encode(
            {"iss": ISS, "aud": AUD, "act": "relayhall-core", "sub": "sub-A", "grp": [], "iat": now_t, "nbf": now_t - 10, "exp": now_t + 30, "jti": secrets.token_hex(8), "op": "get"},
            self.key,
            algorithm="EdDSA",
            headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"},
        )
        self.s_split.control = self.c
        st_own, res_own = stats_door._handle_own(
            self.s_split,
            gov,
            {"protocol_version": 2, "audience": "own", "assertion": read_tok, "filter": {"version": 2, "kinds": ["docs"]}},
        )
        self.assertEqual(st_own, 200)
        self.assertEqual(res_own["digestion"], {"available": True, "working": 1, "digested": 0, "reviewPaused": 0, "failed": 0})

    # -- T11: proposal_expired is 410 + core KNOWLEDGE_WRITE_SOURCE_REFUSALS parity
    def test_t11_proposal_expired_is_410_and_core_refusal_map_parity(self):
        # Assert every code in governor.STATUS matches core 696685d7 KNOWLEDGE_WRITE_SOURCE_REFUSALS
        for code, status in governor.STATUS.items():
            self.assertIn(code, CORE_KNOWLEDGE_WRITE_SOURCE_REFUSALS, code)
            self.assertEqual(status, CORE_KNOWLEDGE_WRITE_SOURCE_REFUSALS[code], code)

        gov = self.build_split()
        fake = self.wire_in_memory_doc_store(gov)
        client = TestClient(http.application(self.s_split, gov))
        body = b"Expiry test doc\n"
        with client:
            # 1. Unknown proposal on preview and commit -> 410
            unknown_pid = str(uuid.uuid4())
            for verb, extra in (("preview", {}), ("commit", {"preview_digest": "0" * 64})):
                r = client.post(
                    f"/knowledge/write/{verb}",
                    json={"protocol_version": 1, "assertion": self.doc_wa(verb), "kind": "document", "proposal_id": unknown_pid, **extra},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual((r.status_code, r.json()["code"]), (410, "proposal_expired"), verb)

            # 2. Expired TTL proposal -> 410 on preview and commit
            r1 = client.put(
                "/knowledge/write/document/propose",
                content=body,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", payload=body),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown"}),
                },
            )
            p1 = r1.json()
            fake.document_proposals[p1["proposal_id"]]["expires_epoch"] = int(time.time()) - 10
            for verb, extra in (("preview", {}), ("commit", {"preview_digest": p1["preview_digest"]})):
                r = client.post(
                    f"/knowledge/write/{verb}",
                    json={"protocol_version": 1, "assertion": self.doc_wa(verb), "kind": "document", "proposal_id": p1["proposal_id"], **extra},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual((r.status_code, r.json()["code"]), (410, "proposal_expired"), verb)

            # 3. Missing staging file -> 410 on preview and commit
            r2 = client.put(
                "/knowledge/write/document/propose",
                content=body,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", payload=body),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown"}),
                },
            )
            p2 = r2.json()
            (self.staging_dir / fake.document_proposals[p2["proposal_id"]]["staging_name"]).unlink()
            for verb, extra in (("preview", {}), ("commit", {"preview_digest": p2["preview_digest"]})):
                r = client.post(
                    f"/knowledge/write/{verb}",
                    json={"protocol_version": 1, "assertion": self.doc_wa(verb), "kind": "document", "proposal_id": p2["proposal_id"], **extra},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual((r.status_code, r.json()["code"]), (410, "proposal_expired"), verb)

            # 4. Restart-expired (startup_expire_documents) and janitor-expired -> 410
            r3 = client.put(
                "/knowledge/write/document/propose",
                content=body,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", payload=body),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown"}),
                },
            )
            p3 = r3.json()
            fake.document_proposals[p3["proposal_id"]]["state"] = "expired"
            r_exp = client.post(
                "/knowledge/write/commit",
                json={"protocol_version": 1, "assertion": self.doc_wa("commit"), "kind": "document", "proposal_id": p3["proposal_id"], "preview_digest": p3["preview_digest"]},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual((r_exp.status_code, r_exp.json()["code"]), (410, "proposal_expired"))

            # 5. Retire commit after expiry -> 410
            r_ok = client.put(
                "/knowledge/write/document/propose",
                content=body,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": self.doc_wa("propose", payload=body),
                    "X-RH-Document-Meta": _b64json({"media_type": "text/markdown"}),
                },
            )
            p_ok = r_ok.json()
            r_c = client.post(
                "/knowledge/write/commit",
                json={"protocol_version": 1, "assertion": self.doc_wa("commit"), "kind": "document", "proposal_id": p_ok["proposal_id"], "preview_digest": p_ok["preview_digest"]},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_c.status_code, 200)
            ref = r_c.json()["ref"]
            r_ret = client.post(
                "/knowledge/write/propose",
                json={"protocol_version": 1, "assertion": self.doc_wa("propose"), "kind": "document", "action": "retire", "ref": ref},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r_ret.status_code, 200)
            p_ret = r_ret.json()
            fake.document_proposals[p_ret["proposal_id"]]["expires_epoch"] = int(time.time()) - 5
            r_ret_c = client.post(
                "/knowledge/write/commit",
                json={"protocol_version": 1, "assertion": self.doc_wa("commit"), "kind": "document", "proposal_id": p_ret["proposal_id"], "preview_digest": p_ret["preview_digest"]},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual((r_ret_c.status_code, r_ret_c.json()["code"]), (410, "proposal_expired"))

    # -- T12: the DD-3 digester under the split
    def test_t12a_split_starts_with_a_digester_and_declares_its_layout(self):
        gov = self.build_split(gov_extra={"digester": {"socket": "/run/relaybrain-digest/digest.sock", "uid": 64099,
                                                       "layout": "text"}})
        self.assertTrue(gov.split)
        self.assertIsNone(gov.native)
        self.assertIsNotNone(gov.doc_store)
        self.assertIsNotNone(gov.digester)
        self.assertEqual(gov.descriptor_write(), {
            "protocol_version": 1,
            "kinds": ["note", "document"],
            "door_revision": 2,
            "document": {
                "maxBytes": 16 * 1024 * 1024,
                "mediaTypes": sorted(governor.DOC_ALLOWED_MEDIA_TYPES),
                "digestion": {
                    "ocr": True,
                    "ocrLanguages": ["eng", "pol"],
                    "captions": False,
                    "layout": "text",
                    "embeddings": "text",
                    "embeddingsExternal": False,
                    "embeddingsProvider": "local",
                    "transcription": "off",
                    "transcriptionExternal": False,
                    "transcriptionMaxMinutesPerFile": 60,
                    "transcriptionMaxMinutesPerDay": 240,
                },
            },
            "media": {
                "maxBytes": 268435456,
                "mediaTypes": sorted(governor.DOC_AUDIO_VIDEO_MEDIA_TYPES),
            },
        })
        # the layout defaults to the value every earlier release declared
        gov_default = self.build_split(gov_extra={"digester": {"socket": "/run/relaybrain-digest/digest.sock"}})
        self.assertEqual(gov_default.descriptor_write()["document"]["digestion"]["layout"], "docling")
        # without a digester the split still declares notes only (today's PROD)
        self.assertEqual(self.build_split().descriptor_write(), {"protocol_version": 1, "kinds": ["note"], "door_revision": 2})
        self.assertTrue(self.build_split().split)

    def test_t12b_bad_digester_blocks_are_refused_under_the_split(self):
        for bad in (
            {"uid": 1},                                              # no socket
            {"socket": "/run/d.sock", "extra": 1},                   # unknown key
            {"socket": "/run/d.sock", "layout": "ocr"},              # unknown layout
            {"socket": "relative.sock"},                             # not absolute
            {"socket": "/run/d.sock", "uid": -1},                    # bad uid
            {"socket": "/run/d.sock", "uid": True},                  # bool uid
            "/run/d.sock",                                           # not an object
        ):
            with self.assertRaises(ValueError, msg=bad):
                self.build_split(gov_extra={"digester": bad})

    def _put_doc(self, client, body, meta, *, task=None):
        return client.put(
            "/knowledge/write/document/propose",
            content=body,
            headers={
                "Authorization": "Bearer " + self.secret,
                "Content-Type": "application/octet-stream",
                "X-RH-Write-Assertion": self.doc_wa("propose", payload=body, task=task),
                "X-RH-Document-Meta": _b64json(meta),
            },
        )

    def _commit_doc(self, client, prop):
        return client.post(
            "/knowledge/write/commit",
            json={"protocol_version": 1, "assertion": self.doc_wa("commit"), "proposal_id": prop["proposal_id"],
                  "preview_digest": prop["preview_digest"]},
            headers={"Authorization": "Bearer " + self.secret},
        )

    def test_t12c_a_binary_document_commits_to_a_personal_target_and_queues_its_digest(self):
        gov = self.build_split(gov_extra={"digester": {"socket": "/run/relaybrain-digest/digest.sock", "layout": "text"}})
        fake = self.wire_in_memory_doc_store(gov)
        probed = []
        gov.digester = lambda path, media_type: probed.append(media_type) or fixture_digester(path, media_type)
        calls_before = list(self.broker.calls)
        pdf = b"%PDF-1.4\n1 0 obj << /Type /Page >> endobj\n(split digester text)\n%%EOF\n"
        with TestClient(http.application(self.s_split, gov)) as client:
            r_p = self._put_doc(client, pdf, {"media_type": "application/pdf", "original_filename": "split.pdf"})
            self.assertEqual(r_p.status_code, 200, r_p.text)
            self.assertEqual(probed, ["application/pdf"])
            r_c = self._commit_doc(client, r_p.json())
            self.assertEqual(r_c.status_code, 200, r_c.text)
        ref = r_c.json()["ref"]
        self.assertTrue(ref.startswith("doc/"))
        self.assertEqual(fake.documents[ref]["media_type"], "application/pdf")
        self.assertEqual(fake.documents[ref]["digestion_state"], "queued")
        self.assertIn(("document-digest", ref), fake.outbox)
        self.assertEqual(list(self.broker.calls), calls_before)         # the document never went to the broker

    def test_t12d_a_binary_document_to_a_non_personal_target_is_refused_under_the_split(self):
        gov = self.build_split(accounts="*", erasure=True,
                               gov_extra={"digester": {"socket": "/run/relaybrain-digest/digest.sock"}})
        fake = self.wire_in_memory_doc_store(gov)
        gov.digester = fixture_digester
        png = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + (16).to_bytes(4, "big") + (16).to_bytes(4, "big") + b"\x08\x02\x00\x00\x00"
        with TestClient(http.application(self.s_split, gov)) as client:
            # (1) at propose: a project target refuses the image before a byte is staged
            r_proj = self._put_doc(client, png, {"media_type": "image/png", "target": {"kind": "project", "id": gf.P}}, task=gf.P)
            self.assertEqual((r_proj.status_code, r_proj.json()["code"]), (403, "target_not_writable"))
            self.assertEqual(fake.document_proposals, {})
            # a text document to the same target is still admitted (its marker scan runs at commit, T8)
            r_txt = self._put_doc(client, b"plain project text\n", {"media_type": "text/plain", "target": {"kind": "project", "id": gf.P}}, task=gf.P)
            self.assertEqual(r_txt.status_code, 200, r_txt.text)
            # the same image to the personal target is admitted
            r_pers = self._put_doc(client, png, {"media_type": "image/png"})
            self.assertEqual(r_pers.status_code, 200, r_pers.text)

            # (2) at commit, the second guard: a binary proposal staged while the guard was off is refused at commit
            with mock.patch.object(gov, "_doc_binary_admitted", lambda target, media_type: None):
                r_late = self._put_doc(client, png, {"media_type": "image/png", "target": {"kind": "project", "id": gf.P}}, task=gf.P)
            self.assertEqual(r_late.status_code, 200, r_late.text)
            ev_count = len(self.pg_ctrl.events)
            r_late_c = self._commit_doc(client, r_late.json())
            self.assertEqual((r_late_c.status_code, r_late_c.json()["code"]), (403, "target_not_writable"))
            deny = [e["reason"] for e in self.pg_ctrl.events[ev_count:] if e["phase"] == "write-commit" and e["decision"] == "deny"]
            self.assertEqual(deny, ["target_not_writable"])
            self.assertEqual([d for d in fake.documents.values() if d["media_type"] == "image/png"], [])

    # every binary type the door admits, with its own leading bytes (so a refusal is never a magic-byte refusal)
    _BINARY = {
        "application/pdf": b"%PDF-1.4\n%%EOF\n",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document": b"PK\x03\x04" + b"\x00" * 26,
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": b"PK\x03\x04" + b"\x00" * 26,
        "application/vnd.openxmlformats-officedocument.presentationml.presentation": b"PK\x03\x04" + b"\x00" * 26,
        "image/png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 24,
        "image/jpeg": b"\xff\xd8\xff\xe0" + b"\x00" * 24,
        "image/webp": b"RIFF\x00\x00\x00\x00WEBPVP8 " + b"\x00" * 16,
        "image/gif": b"GIF89a" + b"\x00" * 24,
        "image/tiff": b"II*\x00" + b"\x00" * 24,
        "application/zip": b"PK\x03\x04" + b"\x00" * 26,
        "application/x-zip-compressed": b"PK\x03\x04" + b"\x00" * 26,
        "application/x-tar": (b"\x00" * 257) + b"ustar" + b"\x00" * 16,
        "application/x-7z-compressed": b"7z\xbc\xaf\x27\x1c" + b"\x00" * 24,
        "application/gzip": b"\x1f\x8b\x08\x00" + b"\x00" * 24,
        "application/x-gzip": b"\x1f\x8b\x08\x00" + b"\x00" * 24,
        "application/x-bzip2": b"BZh91AY&SY" + b"\x00" * 16,
        "application/x-xz": b"\xfd7zXZ\x00" + b"\x00" * 20,
        "application/msword": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 24,
        "application/vnd.ms-excel": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 24,
        "application/vnd.ms-powerpoint": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 24,
        "application/vnd.oasis.opendocument.text": b"PK\x03\x04" + b"\x00" * 26,
        "application/vnd.oasis.opendocument.spreadsheet": b"PK\x03\x04" + b"\x00" * 26,
        "application/vnd.oasis.opendocument.presentation": b"PK\x03\x04" + b"\x00" * 26,
        "image/heic": b"\x00\x00\x00\x18ftypheic" + b"\x00" * 16,
        "image/heif": b"\x00\x00\x00\x18ftypheif" + b"\x00" * 16,
        "image/x-adobe-dng": b"II*\x00" + b"\x00" * 24,
        "image/x-canon-cr2": b"II*\x00\x10\x00\x00\x00CR" + b"\x00" * 18,
        "image/x-nikon-nef": b"MM\x00*" + b"\x00" * 24,
        "image/x-sony-arw": b"II*\x00" + b"\x00" * 24,
        "image/vnd.adobe.photoshop": b"8BPS\x00\x01" + b"\x00" * 24,
        "application/postscript": b"%!PS-Adobe-3.0\n" + b"\x00" * 16,
        "application/vnd.sketchup.skp": b"\xff\xfe\xff\x0eS\x00k\x00e\x00t\x00c\x00h\x00",
        "application/x-indesign": b"\x06\x06\xed\xf5\xd8\x1d\x46\xe5" + b"\x00" * 20,
        "application/octet-stream": b"\x01\x02\x03\x04RAWDATA" + b"\x00" * 16,
        "audio/mpeg": b"ID3\x03\x00" + b"\x00" * 20,
        "audio/mp3": b"ID3\x03\x00" + b"\x00" * 20,
        "audio/mp4": b"\x00\x00\x00\x18ftypM4A " + b"\x00" * 16,
        "audio/x-m4a": b"\x00\x00\x00\x18ftypM4A " + b"\x00" * 16,
        "audio/ogg": b"OggS\x00\x02" + b"\x00" * 20,
        "audio/opus": b"OggS\x00\x02" + b"\x00" * 20,
        "audio/wav": b"RIFF\x24\x00\x00\x00WAVEfmt " + b"\x00" * 16,
        "audio/x-wav": b"RIFF\x24\x00\x00\x00WAVEfmt " + b"\x00" * 16,
        "audio/wave": b"RIFF\x24\x00\x00\x00WAVEfmt " + b"\x00" * 16,
        "audio/webm": b"\x1a\x45\xdf\xa3" + b"\x00" * 20,
        "audio/flac": b"fLaC" + b"\x00" * 20,
        "audio/x-flac": b"fLaC" + b"\x00" * 20,
        "video/mp4": b"\x00\x00\x00\x18ftypisom" + b"\x00" * 16,
        "video/webm": b"\x1a\x45\xdf\xa3" + b"\x00" * 20,
        "video/quicktime": b"\x00\x00\x00\x14ftypqt  " + b"\x00" * 16,
    }

    def test_t12g_the_personal_only_rule_covers_every_binary_type_and_every_non_personal_kind(self):
        self.assertEqual(set(self._BINARY), set(governor.DOC_ALLOWED_MEDIA_TYPES - governor.DOC_TEXT_MEDIA_TYPES))
        gov = self.build_split(accounts="*", erasure=True,
                               gov_extra={"digester": {"socket": "/run/relaybrain-digest/digest.sock"}})
        kinds = ("personal", "project", "group", "base")
        for media_type in sorted(governor.DOC_ALLOWED_MEDIA_TYPES):
            for kind in kinds:
                with self.subTest(media_type=media_type, kind=kind):
                    target = SimpleNamespace(kind=kind)
                    if kind == "personal" or media_type in governor.DOC_TEXT_MEDIA_TYPES:
                        gov._doc_binary_admitted(target, media_type)          # admitted: no refusal
                    else:
                        with self.assertRaises(governor.Refusal) as caught:
                            gov._doc_binary_admitted(target, media_type)
                        self.assertEqual(caught.exception.code, "target_not_writable")
        # S2 (stand-alone design v0.2 G1): the rule belongs to native documents, not to the split flag. The split
        # flag alone off changes nothing; only a Governor with no document store (which refuses every document
        # before this rule) admits every pair here.
        gov.split = False
        for media_type in sorted(self._BINARY):
            for kind in kinds[1:]:
                with self.assertRaises(governor.Refusal):
                    gov._doc_binary_admitted(SimpleNamespace(kind=kind), media_type)
        gov.doc_store = None
        for media_type in sorted(self._BINARY):
            for kind in kinds:
                gov._doc_binary_admitted(SimpleNamespace(kind=kind), media_type)

    def test_t12h_binary_documents_to_group_and_shared_targets_are_refused_at_the_door(self):
        grp_id = "00000000-0000-4000-8000-000000000201"
        self.snapshot(
            shared_writers=[{"scope": "organisation", "accounts": [gf.A]}],
            group_spaces=[{
                "id": grp_id, "label": "Group Docs", "active": True,
                "grants": [
                    {"subject_type": "user", "subject_id": gf.A, "operation": "read", "consent_ref": "group-read"},
                    {"subject_type": "user", "subject_id": gf.A, "operation": "write", "consent_ref": "group-write"},
                ],
            }],
        )
        gov = self.build_split(accounts="*", erasure=True,
                               gov_extra={"digester": {"socket": "/run/relaybrain-digest/digest.sock"}})
        fake = self.wire_in_memory_doc_store(gov)
        gov.digester = fixture_digester
        targets = {"group": {"kind": "group", "id": grp_id}, "shared": {"kind": "shared"}}
        with TestClient(http.application(self.s_split, gov)) as client:
            for name, target in targets.items():
                for media_type, body in sorted(self._BINARY.items()):
                    with self.subTest(target=name, media_type=media_type):
                        r = self._put_doc(client, body, {"media_type": media_type, "target": target})
                        self.assertEqual((r.status_code, r.json()["code"]), (403, "target_not_writable"), r.text)
                # the control: a text document to the same target passes this rule (it is scanned at commit, T8)
                with self.subTest(target=name, media_type="text/plain"):
                    r_txt = self._put_doc(client, b"plain group or shared text\n", {"media_type": "text/plain", "target": target})
                    self.assertEqual(r_txt.status_code, 200, r_txt.text)
        self.assertEqual([p for p in fake.document_proposals.values() if p["media_type"] != "text/plain"], [])

    def test_t12e_the_split_without_a_digester_still_refuses_binary_types(self):
        gov = self.build_split()
        self.wire_in_memory_doc_store(gov)
        with TestClient(http.application(self.s_split, gov)) as client:
            r = self._put_doc(client, b"%PDF-1.4\n%%EOF\n", {"media_type": "application/pdf"})
            self.assertEqual((r.status_code, r.json()["code"]), (415, "media_type_unsupported"))

    # -- S2 (stand-alone design v0.2 G1, condition C4): the native target keeps the split's document posture
    _NO_ACCOUNTS = object()

    def native_settings(self, *, accounts=_NO_ACCOUNTS, gov_extra=None):
        cfg = self.split_settings()
        cfg.pop("credential_file")
        cfg["target"] = "native"
        cfg["documents"] = {"max_bytes": 16 * 1024 * 1024}
        if accounts is not self._NO_ACCOUNTS:
            cfg["documents"]["accounts"] = accounts
        cfg.update(gov_extra or {})
        return cfg

    def build_native(self, *, erasure=False, **kw):
        svc = Service(self.g, self.cas_dir, [self.driver_split], ["relaybrain:note", *CATEGORIES])
        svc.document_erasure = erasure
        return governor.Governor(self.pg_ctrl, self.g, svc, None, self.native_settings(**kw),
                                 native_connect=self.native_connect)

    @staticmethod
    def _admission(gov, account, kind, media_type):
        """The three document admission rules in the order the door applies them: account, target, binary."""
        target = SimpleNamespace(kind=kind)
        try:
            gov._doc_account_admitted(account)
            gov._doc_target_admitted(target)
            gov._doc_binary_admitted(target, media_type)
        except governor.Refusal as refusal:
            return refusal.code
        return "admitted"

    def test_s2_native_and_split_give_the_same_document_admission_under_a_list_and_under_star(self):
        kinds = ("personal", "project", "group", "base")
        media = ("text/plain", "text/markdown", "application/pdf", "image/png",
                 "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
        for accounts in ([gf.A], "*"):
            answers = {}
            for mode, build in (("split", self.build_split), ("native", self.build_native)):
                gov = build(accounts=accounts, erasure=(accounts == "*"))
                self.assertIsNotNone(gov.doc_store, mode)
                self.assertEqual(gov.split, mode == "split")
                self.assertEqual(gov.native is not None, mode == "native")
                answers[mode] = {(acct, kind, mt): self._admission(gov, acct, kind, mt)
                                 for acct in (gf.A, gf.B) for kind in kinds for mt in media}
            if answers:   # no subTest in the S2 tests: the mutation proof reads one verdict per test
                self.assertEqual(answers["native"], answers["split"])
                for (acct, kind, mt), answer in answers["native"].items():
                    if accounts == "*":
                        expected = kind == "personal" or mt in governor.DOC_TEXT_MEDIA_TYPES
                    else:   # a list (production's value, C4): listed Accounts, personal targets only
                        expected = acct == gf.A and kind == "personal"
                    self.assertEqual(answer, "admitted" if expected else "target_not_writable", (acct, kind, mt))

    def test_s2_native_without_accounts_keeps_every_account_but_binary_documents_stay_personal(self):
        gov = self.build_native()
        self.assertIsNone(gov.doc_accounts)
        for acct in (gf.A, gf.B):
            for kind in ("personal", "project", "group", "base"):
                for mt in ("text/plain", "application/pdf", "image/png", "audio/mpeg", "video/mp4"):
                    if mt:
                        expected = kind == "personal" or mt in governor.DOC_TEXT_MEDIA_TYPES
                        self.assertEqual(self._admission(gov, acct, kind, mt),
                                         "admitted" if expected else "target_not_writable", (acct, kind, mt))

    def test_s2_native_refuses_the_accounts_values_the_split_refuses(self):
        for bad in ([], [gf.A, gf.A], ["not-an-account"], "everyone", 7, {"a": 1}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.build_native(accounts=bad)
            with self.assertRaises(ValueError, msg="split %r" % (bad,)):
                self.build_split(accounts=bad)
        with self.assertRaises(ValueError) as caught:
            self.build_native(accounts="*", erasure=False)
        self.assertIn("document erasure", str(caught.exception))
        self.assertEqual(self.build_native(accounts=[gf.A, gf.B]).doc_accounts, {gf.A, gf.B})

    def test_s2_a_native_governor_refuses_non_personal_binary_documents_at_the_door(self):
        for accounts, text_to_project in ((self._NO_ACCOUNTS, 200), ([gf.A], 403)):
            if gf.P:   # both postures in one test (no subTest: see above)
                gov = self.build_native(accounts=accounts,
                                        gov_extra={"digester": {"socket": "/run/relaybrain-digest/digest.sock"}})
                fake = self.wire_in_memory_doc_store(gov)
                gov.digester = fixture_digester
                png = _make_png()
                project = {"kind": "project", "id": gf.P}
                with TestClient(http.application(self.s_split, gov)) as client:
                    r_bin = self._put_doc(client, png, {"media_type": "image/png", "target": project}, task=gf.P)
                    self.assertEqual((r_bin.status_code, r_bin.json()["code"]), (403, "target_not_writable"))
                    r_txt = self._put_doc(client, b"plain project text\n", {"media_type": "text/plain", "target": project},
                                          task=gf.P)
                    self.assertEqual(r_txt.status_code, text_to_project, r_txt.text)
                    r_pers = self._put_doc(client, png, {"media_type": "image/png"})
                    self.assertEqual(r_pers.status_code, 200, r_pers.text)
                    # the commit guard: a binary proposal to a project staged past the propose rule is refused
                    if accounts is self._NO_ACCOUNTS:
                        with mock.patch.object(gov, "_doc_binary_admitted", lambda target, media_type: None):
                            r_late = self._put_doc(client, png, {"media_type": "image/png", "target": project}, task=gf.P)
                        self.assertEqual(r_late.status_code, 200, r_late.text)
                        r_late_c = self._commit_doc(client, r_late.json())
                        self.assertEqual((r_late_c.status_code, r_late_c.json()["code"]), (403, "target_not_writable"))
                self.assertEqual([d for d in fake.documents.values() if d["media_type"] == "image/png"], [])


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class GovernorSplitLiveTests(unittest.TestCase):
    @classmethod
    def _clone_same_cluster_db(cls, source_db, prefix):
        """Create a second database on the SAME PostgreSQL cluster sharing cluster-wide relaybrain_* roles."""
        name = prefix + secrets.token_hex(6)
        source_db.admin.execute(f'CREATE DATABASE "{name}" TEMPLATE "{source_db.name}"')
        dsn_new = source_db.psycopg.conninfo.make_conninfo(DSN, dbname=name)

        class _ClonedDb:
            def __init__(self):
                self.name = name
                self.dsn = dsn_new
                self.passwords = dict(source_db.passwords)
                self.psycopg = source_db.psycopg

            def connect(self, **kwargs):
                return self.psycopg.connect(self.dsn, **kwargs)

            def login(self, role, **kwargs):
                ci = self.login_conninfo(role)
                return self.psycopg.connect(ci, **kwargs)

            def login_conninfo(self, role):
                return self.psycopg.conninfo.make_conninfo(self.dsn, user=role, password=self.passwords[role])

            def drop(self):
                source_db.admin.execute(f'DROP DATABASE IF EXISTS "{self.name}" WITH (FORCE)')

        return _ClonedDb()

    @classmethod
    def _provision_db(cls, prefix, *, base_dsn=None):
        """Create a disposable PG16 database migrated to latest and with a bootstrapped deployment."""
        if base_dsn is not None:
            orig_dsn = os.environ.get("RB_TEST_PG_DSN")
            os.environ["RB_TEST_PG_DSN"] = base_dsn
            try:
                db = GovernorDatabase(prefix)
            finally:
                if orig_dsn is not None:
                    os.environ["RB_TEST_PG_DSN"] = orig_dsn
        else:
            db = GovernorDatabase(prefix)
        return db

    @classmethod
    def setUpClass(cls):
        import psycopg

        cls.psycopg = psycopg
        cls.tmp = tempfile.mkdtemp(prefix="rb-split-live-")
        cls.cas_root = pathlib.Path(cls.tmp) / "cas"
        cls.cas_root.mkdir(mode=0o700)
        cls.staging_dir = pathlib.Path(cls.tmp) / "staging"
        cls.staging_dir.mkdir(mode=0o700)

        cls.db = cls._provision_db("rb_split1_")
        cls.db_same_cluster = cls._clone_same_cluster_db(cls.db, "rb_split2_")
        cls.db_cluster2 = cls._provision_db("rb_splitc2_", base_dsn=DSN_2) if DSN_2 else None

        cls.handles = []
        cls.dep = str(uuid.uuid4())
        cls.lc_key = Ed25519PrivateKey.generate()
        cls.key = Ed25519PrivateKey.generate()
        cls.secret = secrets.token_urlsafe(32)
        cls.generation = 0

        try:
            for d in [x for x in (cls.db, cls.db_cluster2) if x is not None]:
                d.passwords["relaybrain_lifecycle"] = secrets.token_hex(16)
                d._password(psycopg.sql, "relaybrain_lifecycle")
            if cls.db_same_cluster is not None:
                cls.db_same_cluster.passwords["relaybrain_lifecycle"] = cls.db.passwords["relaybrain_lifecycle"]
            for d in [x for x in (cls.db, cls.db_same_cluster, cls.db_cluster2) if x is not None]:
                with pg_live.login_retry(lambda d=d: d.login("relaybrain_migration_owner")) as owner_conn:
                    pg_lifecycle.bootstrap(owner_conn, cls.dep, ISS, AUD)
                with d.connect(autocommit=True) as su:
                    su.execute(
                        "INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,minimum_lifetime)"
                        " VALUES('relaybrain_lifecycle',%s,'v1',60) ON CONFLICT DO NOTHING",
                        (cls.dep,),
                    )
            cls._apply_snapshot()

            cls.files = {}
            for label, d in [("db1", cls.db)] + ([("c2", cls.db_cluster2)] if cls.db_cluster2 else []):
                for role in (GOVERNOR, READER):
                    d.passwords[role] = secrets.token_hex(16)
                    d._password(psycopg.sql, role)
            if cls.db_same_cluster is not None:
                for role in (GOVERNOR, READER):
                    cls.db_same_cluster.passwords[role] = cls.db.passwords[role]
            for label, d in [("db1", cls.db), ("db2", cls.db_same_cluster)] + ([("c2", cls.db_cluster2)] if cls.db_cluster2 else []):
                for role in (GOVERNOR, READER):
                    p = pathlib.Path(cls.tmp) / f"{label}_{role}.conninfo"
                    p.write_text(d.login_conninfo(role), "utf-8")
                    p.chmod(0o600)
                    cls.files[(label, role)] = str(p)

            cls.kf_write_cred = pathlib.Path(cls.tmp) / "kf_write.cred"
            cls.kf_read_cred = pathlib.Path(cls.tmp) / "kf_read.cred"
            cls.kf_write_cred.write_text("kf-write-live\n", "utf-8")
            cls.kf_read_cred.write_text("kf-read-live\n", "utf-8")
            cls.kf_write_cred.chmod(0o600)
            cls.kf_read_cred.chmod(0o600)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for h in getattr(cls, "handles", ()):
            try:
                h.close()
            except Exception:
                pass
        for d_attr in ("db_same_cluster", "db", "db_cluster2"):
            d = getattr(cls, d_attr, None)
            if d is not None:
                d.drop()
        if hasattr(cls, "tmp"):
            shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _apply_snapshot(cls):
        cls.generation += 1
        now = int(time.time())
        g = lambda subject, op: {"subject_type": "user", "subject_id": subject, "operation": op, "consent_ref": "test"}
        data = {
            "schema_version": 2,
            "iss": ISS,
            "aud": AUD,
            "iat": now,
            "exp": now + 60,
            "generation": cls.generation,
            "complete": True,
            "source_config_version": "v1",
            "actor_ref": "fixture",
            "accounts": [
                {"id": gf.A, "assertion_sub": "sub-A", "label": "Account A", "active": True},
                {"id": gf.B, "assertion_sub": "sub-B", "label": "Account B", "active": True},
            ],
            "groups": [],
            "projects": [
                {"id": gf.P, "label": "Project P", "active": True, "grants": [g(gf.A, "read"), g(gf.A, "write")]},
            ],
            "group_spaces": [],
            "personal_consents": [],
            "shared_writers": [{"scope": "organisation", "accounts": [gf.A]}],
        }
        token = jwt.encode(data, cls.lc_key, algorithm="EdDSA", headers={"kid": "lc", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
        adm = pg_lifecycle.Admission(60, 10, 1, 1, 1, 121)
        for d in [x for x in (cls.db, cls.db_same_cluster, cls.db_cluster2) if x is not None]:
            with pg_live.login_retry(lambda d=d: d.login("relaybrain_lifecycle")) as lc_conn:
                with CapabilityLifecycleConsumer(lc_conn, cls.dep, {"lc": cls.lc_key.public_key()}, ISS, AUD, "v1", adm) as c:
                    res = c.receive(token)
                    assert res.get("generation") == cls.generation, res

    def _make_world(self, *, accounts=None, erasure=False, write_conn=None, read_conn=None, native_connect=None, daily_commits=100, daily_bytes=1024 * 1024 * 1024, digester=None):
        broker = gf.FakeRelayBroker()
        broker.add(gf.PRIV_A, "---\ntitle: Diary\n---\nalpha private\n")
        broker.add(gf.SHARED, "---\ntitle: Rules\n---\nshared rules\n")
        pg_auth = governor_authority.PgGovernorAuthority(self.dep, ISS, AUD, lambda: self.db.login(GOVERNOR))
        pg_auth.ensure_kf_bases()
        driver = KnowledgeFabricDriver(
            pg_auth,
            self.dep,
            "http://broker.invalid:8940",
            str(self.kf_read_cred),
            IdentityMap(gf.MAP),
            base_ids=pg_auth.ensure_kf_bases(),
            notes=True,
            transport=broker,
        )
        guardian = Guardian(pg_auth, {"test": self.key.public_key()}, ISS, AUD, self.secret)
        svc = Service(guardian, self.cas_root, [driver], ["relaybrain:note", *CATEGORIES])
        svc.document_erasure = erasure
        cfg = {
            "target": "kf",
            "credential_file": str(self.kf_write_cred),
            "daily_commits_per_account": daily_commits,
            "documents": {
                "max_bytes": 16 * 1024 * 1024,
                "daily_bytes": daily_bytes,
                "store": "native",
                "accounts": [gf.A] if accounts is None else accounts,
            },
            "native": {
                "write_conninfo_file": write_conn or self.files[("db1", GOVERNOR)],
                "read_conninfo_file": read_conn or self.files[("db1", READER)],
                "deployment_id": self.dep,
                "cas_root": str(self.cas_root),
                "private_markers": ["zz-private-marker-zz"],
                "daily_commits_total": 400,
            },
        }
        if digester is not None:
            cfg["digester"] = digester
        gov = governor.Governor(pg_auth, guardian, svc, driver, cfg, transport=broker.relay, native_connect=native_connect)
        return gov, svc, driver, broker, pg_auth

    def _wa(self, op, sub="sub-A", payload=None, knd=None):
        now = int(time.time())
        claims = {
            "iss": ISS,
            "aud": AUD,
            "act": "relayhall-core",
            "sub": sub,
            "grp": [],
            "iat": now,
            "nbf": now - 10,
            "exp": now + 30,
            "jti": secrets.token_hex(12),
            "op": op,
            "via": "connector",
        }
        if knd is not None:
            claims["knd"] = knd
        if payload is not None:
            claims["dsh"] = hashlib.sha256(payload).hexdigest()
            claims["dln"] = len(payload)
        return jwt.encode(claims, self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-write-assertion+jwt"})

    def setUp(self):
        with self.db.connect(autocommit=True) as su:
            for t in (
                "rb_documents.documents",
                "rb_governor.document_proposals",
                "rb_governor.proposals",
                "rb_governor.kf_proposals",
                "rb_governor.jti",
                "rb_governor.ledger",
                "rb_jobs.jobs",
                "rb_jobs.outbox",
                "rb_lexical.lexical_chunks",
                "rb_content.revisions",
                "rb_publication.heads",
                "rb_content.objects",
            ):
                su.execute("ALTER TABLE " + t + " DISABLE TRIGGER USER")
                su.execute("DELETE FROM " + t)
                su.execute("ALTER TABLE " + t + " ENABLE TRIGGER USER")
        for d in (self.cas_root, self.staging_dir):
            for child in d.iterdir():
                if child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink(missing_ok=True)

    def test_t4_t6_t11_split_end_to_end_ledger_chain_and_independent_caps(self):
        gov, svc, driver, broker, _pg_auth = self._make_world(daily_commits=100, daily_bytes=512)
        try:
            with TestClient(http.application(svc, gov)) as client:
                # 1. Note goes to KF broker and appends to rb_governor.ledger; rb_governor.proposals stays empty
                rn = client.post(
                    "/knowledge/write/propose",
                    json={"protocol_version": 1, "assertion": self._wa("propose"), "title": "Live Note", "content": "Note via KF", "expected_revision": "absent"},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual(rn.status_code, 200, rn.text)
                pn = rn.json()
                rcn = client.post(
                    "/knowledge/write/commit",
                    json={"protocol_version": 1, "assertion": self._wa("commit"), "proposal_id": pn["proposal_id"], "preview_digest": pn["preview_digest"], "expected_revision": pn["expected_revision"]},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual(rcn.status_code, 200, rcn.text)
                self.assertTrue(rcn.json()["ref"].startswith("kf:"))

                # 2. Document with a declared KF basis reaches broker to hydrate basis and commits to native PG+CAS
                doc_bytes = b"# Split live doc\nVerified end to end.\n"
                with self.db.connect() as su:
                    pers_cid = su.execute("SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND kind='personal' AND stable_id=%s", (self.dep, gf.A)).fetchone()[0]
                rd = client.put(
                    "/knowledge/write/document/propose",
                    content=doc_bytes,
                    headers={
                        "Authorization": "Bearer " + self.secret,
                        "Content-Type": "application/octet-stream",
                        "X-RH-Write-Assertion": self._wa("propose", payload=doc_bytes, knd="document"),
                        "X-RH-Document-Meta": _b64json({
                            "media_type": "text/markdown",
                            "original_filename": "split.md",
                            "basis": [{"ref": "kf:" + gf.PRIV_A, "compartment": pers_cid}],
                        }),
                    },
                )
                self.assertEqual(rd.status_code, 200, rd.text)
                pd = rd.json()
                self.assertEqual(pd["audience"]["basis"]["resolved"], 1)
                rpd = client.post(
                    "/knowledge/write/preview",
                    json={"protocol_version": 1, "assertion": self._wa("preview", knd="document"), "kind": "document", "proposal_id": pd["proposal_id"]},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual(rpd.status_code, 200, rpd.text)
                rcd = client.post(
                    "/knowledge/write/commit",
                    json={"protocol_version": 1, "assertion": self._wa("commit", knd="document"), "kind": "document", "proposal_id": pd["proposal_id"], "preview_digest": pd["preview_digest"]},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual(rcd.status_code, 200, rcd.text)
                ref = rcd.json()["ref"]
                self.assertTrue(ref.startswith("doc/"))

                # Read-back from rb_documents + CAS digest match
                row = gov.doc_store.document_row(ref)
                self.assertIsNotNone(row)
                self.assertEqual(row["content_sha256"], hashlib.sha256(doc_bytes).hexdigest())
                self.assertEqual(gov.doc_store.blob(row["content_sha256"]), doc_bytes)

                # T10 live: stats_door reads doc_store for personal doc; shared doc in kf:shared is omitted (D8)
                driver.fetch_stats = lambda: {"notes": {"total": 1}, "vectors": {}, "ingestion": {}}
                _pg_auth.audit = lambda *a, **kw: None
                st_live, res_live = stats_door._handle_estate(svc, gov)
                self.assertEqual(st_live, 200)
                self.assertEqual(res_live["digestion"], {"available": True, "working": 1, "digested": 0, "reviewPaused": 0, "failed": 0})
                with self.db.connect() as su:
                    su.execute("SET LOCAL ROLE relaybrain_governor")
                    s_ref = f"doc/{secrets.token_hex(16)}"
                    s_sha = hashlib.sha256(b"shared-doc").hexdigest()
                    shared_cid = _pg_auth.ensure_kf_bases()["shared"]
                    su.execute("INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,10,'text/plain') ON CONFLICT DO NOTHING", (s_sha,))
                    su.execute(
                        "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned)"
                        " VALUES(%s,%s,%s,%s,10,'s','docs','relaybrain:document',1,false)",
                        (self.dep, s_ref, shared_cid, s_sha),
                    )
                    su.execute(
                        "INSERT INTO rb_documents.documents(deployment_id,ref,compartment_id,owner_account,captured_by,authority,media_type,byte_length,digestion_state,tombstoned,erased)"
                        " VALUES(%s,%s,%s,%s,%s,'agent-derived','text/plain',10,'queued',false,false)",
                        (self.dep, s_ref, shared_cid, gf.A, "relaybrain/" + gf.A),
                    )
                st_live2, res_live2 = stats_door._handle_estate(svc, gov)
                self.assertEqual(st_live2, 200)
                self.assertEqual(res_live2["digestion"], {"available": True, "working": 2, "digested": 0, "reviewPaused": 0, "failed": 0})
                now_tok = int(time.time())
                own_tok = jwt.encode(
                    {"iss": ISS, "aud": AUD, "act": "relayhall-core", "sub": "sub-A", "grp": [], "iat": now_tok, "nbf": now_tok - 10, "exp": now_tok + 30, "jti": secrets.token_hex(8), "op": "get"},
                    self.key,
                    algorithm="EdDSA",
                    headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"},
                )
                svc.control = _pg_auth
                st_own_live, res_own_live = stats_door._handle_own(
                    svc,
                    gov,
                    {"protocol_version": 2, "audience": "own", "assertion": own_tok, "filter": {"version": 2, "kinds": ["docs"]}},
                )
                self.assertEqual(st_own_live, 200)
                # In own-audience digestion stats, shared document in kf:shared is NOT counted (governor_native.py:628, D8)
                self.assertEqual(res_own_live["digestion"], {"available": True, "working": 1, "digested": 0, "reviewPaused": 0, "failed": 0})
                with self.db.connect() as su:
                    su.execute("ALTER TABLE rb_documents.documents DISABLE TRIGGER USER")
                    su.execute("DELETE FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s", (self.dep, s_ref))
                    su.execute("ALTER TABLE rb_documents.documents ENABLE TRIGGER USER")

                # Verify single ledger prev_hash chain continuity across note + document events & empty rb_governor.proposals
                with self.db.connect() as su:
                    prop_count = su.execute("SELECT count(*) FROM rb_governor.proposals WHERE deployment_id=%s", (self.dep,)).fetchone()[0]
                    self.assertEqual(prop_count, 0)
                    ledger = su.execute(
                        "SELECT seq, body->>'op' AS op, body->>'phase' AS phase, prev_hash, hash FROM rb_governor.ledger WHERE deployment_id=%s ORDER BY seq",
                        (self.dep,),
                    ).fetchall()
                self.assertGreaterEqual(len(ledger), 6)
                for idx in range(1, len(ledger)):
                    self.assertEqual(ledger[idx][3], ledger[idx - 1][4], f"chain break at seq {ledger[idx][0]}")

                # 3. T11 live: janitor-expired, restart-expired, and missing staging file -> 410 proposal_expired
                rexp = client.put(
                    "/knowledge/write/document/propose",
                    content=b"exp1",
                    headers={
                        "Authorization": "Bearer " + self.secret,
                        "Content-Type": "application/octet-stream",
                        "X-RH-Write-Assertion": self._wa("propose", payload=b"exp1", knd="document"),
                        "X-RH-Document-Meta": _b64json({"media_type": "text/plain"}),
                    },
                )
                self.assertEqual(rexp.status_code, 200)
                pexp = rexp.json()
                with self.db.connect() as su:
                    su.execute("UPDATE rb_governor.document_proposals SET expires_at=clock_timestamp()-interval '5 seconds' WHERE proposal_id=%s", (pexp["proposal_id"],))
                gov.run_document_janitor()
                r410 = client.post(
                    "/knowledge/write/commit",
                    json={"protocol_version": 1, "assertion": self._wa("commit", knd="document"), "kind": "document", "proposal_id": pexp["proposal_id"], "preview_digest": pexp["preview_digest"]},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual((r410.status_code, r410.json()["code"]), (410, "proposal_expired"))

                # Restart rule
                rexp2 = client.put(
                    "/knowledge/write/document/propose",
                    content=b"exp2",
                    headers={
                        "Authorization": "Bearer " + self.secret,
                        "Content-Type": "application/octet-stream",
                        "X-RH-Write-Assertion": self._wa("propose", payload=b"exp2", knd="document"),
                        "X-RH-Document-Meta": _b64json({"media_type": "text/plain"}),
                    },
                )
                self.assertEqual(rexp2.status_code, 200)
                gov.startup_expire_documents()
                r410_2 = client.post(
                    "/knowledge/write/preview",
                    json={"protocol_version": 1, "assertion": self._wa("preview", knd="document"), "kind": "document", "proposal_id": rexp2.json()["proposal_id"]},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual((r410_2.status_code, r410_2.json()["code"]), (410, "proposal_expired"))

                # 4. T6 live: daily_bytes cap (limit 512, already committed 38 bytes; 490 bytes -> 429 daily_bytes)
                big_doc = b"X" * 490
                rbig = client.put(
                    "/knowledge/write/document/propose",
                    content=big_doc,
                    headers={
                        "Authorization": "Bearer " + self.secret,
                        "Content-Type": "application/octet-stream",
                        "X-RH-Write-Assertion": self._wa("propose", payload=big_doc, knd="document"),
                        "X-RH-Document-Meta": _b64json({"media_type": "text/plain"}),
                    },
                )
                self.assertEqual((rbig.status_code, rbig.json()["code"]), (429, "daily_bytes"))

                # 5. T6 live: 100 KF notes do NOT block a document commit
                now_day = int(time.time()) // 86400 * 86400
                with self.db.connect() as su:
                    for i in range(99):
                        su.execute(
                            "INSERT INTO rb_governor.kf_proposals(deployment_id,id,sub,account,op,kf_preview_id,kf_path,"
                            "kf_path_sha256,content_sha256,byte_length,target_cid,target_kind,actor,project,task,"
                            "expected_revision,revision_of_ref,basis_json,digest,generation,created,expires,status,committed,result_json,basis_kind)"
                            " VALUES(%s,%s,'sub-A',%s,'capture','p','path',%s,%s,10,%s,'personal','alpha',NULL,NULL,'absent',NULL,'[]'::jsonb,%s,1,%s,%s,'committed',%s,'{}'::jsonb,'personal')",
                            (self.dep, str(uuid.uuid4()), gf.A, "a" * 64, "b" * 64, pers_cid, "c" * 64, now_day, now_day + 540, now_day + 10),
                        )
                # Now 100 KF commits today: 101st KF note commit is refused daily_cap, while a document still commits!
                rn_cap_p = client.post(
                    "/knowledge/write/propose",
                    json={"protocol_version": 1, "assertion": self._wa("propose"), "title": "101st note", "content": "cap", "expected_revision": "absent"},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual(rn_cap_p.status_code, 200, rn_cap_p.text)
                pn_cap = rn_cap_p.json()
                rn_cap = client.post(
                    "/knowledge/write/commit",
                    json={"protocol_version": 1, "assertion": self._wa("commit"), "proposal_id": pn_cap["proposal_id"], "preview_digest": pn_cap["preview_digest"], "expected_revision": pn_cap["expected_revision"]},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual((rn_cap.status_code, rn_cap.json()["code"]), (429, "daily_cap"))

                d2_bytes = b"Document #2 allowed despite 100 KF notes\n"
                rd2 = client.put(
                    "/knowledge/write/document/propose",
                    content=d2_bytes,
                    headers={
                        "Authorization": "Bearer " + self.secret,
                        "Content-Type": "application/octet-stream",
                        "X-RH-Write-Assertion": self._wa("propose", payload=d2_bytes, knd="document"),
                        "X-RH-Document-Meta": _b64json({"media_type": "text/plain"}),
                    },
                )
                self.assertEqual(rd2.status_code, 200, rd2.text)

                # Now seed 98 more documents (total 100 docs today): 101st document -> 429 daily_cap, while note on a fresh cap=100?
                # Delete kf_proposals so KF has 0 commits today while docs has 100 commits today:
                with self.db.connect() as su:
                    su.execute("ALTER TABLE rb_governor.kf_proposals DISABLE TRIGGER USER")
                    su.execute("DELETE FROM rb_governor.kf_proposals WHERE deployment_id=%s", (self.dep,))
                    su.execute("ALTER TABLE rb_governor.kf_proposals ENABLE TRIGGER USER")
                    obj_sha = hashlib.sha256(b"seed-doc").hexdigest()
                    su.execute("SET LOCAL ROLE relaybrain_governor")
                    su.execute("INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,8,'text/plain') ON CONFLICT DO NOTHING", (obj_sha,))
                    for i in range(99):
                        dref = f"doc/{secrets.token_hex(16)}"
                        su.execute(
                            "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned)"
                            " VALUES(%s,%s,%s,%s,8,'t','docs','relaybrain:document',1,false)",
                            (self.dep, dref, pers_cid, obj_sha),
                        )
                        su.execute(
                            "INSERT INTO rb_documents.documents(deployment_id,ref,compartment_id,owner_account,captured_by,authority,media_type,byte_length,digestion_state,tombstoned,erased,created_at)"
                            " VALUES(%s,%s,%s,%s,%s,'agent-derived','text/plain',1,'queued',false,false,to_timestamp(%s))",
                            (self.dep, dref, pers_cid, gf.A, "relaybrain/" + gf.A, now_day + 5),
                        )
                rd_cap = client.put(
                    "/knowledge/write/document/propose",
                    content=b"101st doc",
                    headers={
                        "Authorization": "Bearer " + self.secret,
                        "Content-Type": "application/octet-stream",
                        "X-RH-Write-Assertion": self._wa("propose", payload=b"101st doc", knd="document"),
                        "X-RH-Document-Meta": _b64json({"media_type": "text/plain"}),
                    },
                )
                self.assertEqual((rd_cap.status_code, rd_cap.json()["code"]), (429, "daily_cap"))
                # Note still commits when docs hit 100!
                rn_ok = client.post(
                    "/knowledge/write/propose",
                    json={"protocol_version": 1, "assertion": self._wa("propose"), "title": "Note ok", "content": "Note still ok", "expected_revision": "absent"},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual(rn_ok.status_code, 200, rn_ok.text)
        finally:
            driver.close()

    def test_t7h_same_database_probe_and_session_user_real_pg(self):
        # 1. Positive control: all 3 logins on db1 -> starts and leaves no advisory lock in pg_locks
        gov, _svc, driver, _broker, _pg_auth = self._make_world()
        driver.close()
        with self.db.connect() as su:
            left = su.execute(
                "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objsubid=2 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())"
            ).fetchone()[0]
            self.assertEqual(left, 0)

        # 2. Wrong session_user (writer holding reader conninfo, or reader holding writer conninfo) -> ValueError
        for w, r in (
            (self.files[("db1", READER)], self.files[("db1", READER)] + ".alt"),
            (self.files[("db1", GOVERNOR)] + ".alt", self.files[("db1", GOVERNOR)]),
        ):
            # Build distinct paths with swapped roles
            pass
        w_as_r = pathlib.Path(self.tmp) / "w_as_r.conninfo"
        w_as_r.write_text(pathlib.Path(self.files[("db1", READER)]).read_text("utf-8"), "utf-8")
        r_as_w = pathlib.Path(self.tmp) / "r_as_w.conninfo"
        r_as_w.write_text(pathlib.Path(self.files[("db1", GOVERNOR)]).read_text("utf-8"), "utf-8")
        with self.assertRaises(ValueError):
            self._make_world(write_conn=str(w_as_r))[2].close()
        with self.assertRaises(ValueError):
            self._make_world(read_conn=str(r_as_w))[2].close()

        # 3. Missing read conninfo / unprovisioned role -> refused at start
        missing_read = pathlib.Path(self.tmp) / "missing_read.conninfo"
        with self.assertRaises(ValueError):
            self._make_world(read_conn=str(missing_read))[2].close()

        # 4. Failing case (a): second database on the SAME PG cluster carrying the same deployment_id
        #    Writer pointed at db2 (own-database oid check rejects), then reader pointed at db2
        with self.assertRaises(ValueError):
            self._make_world(write_conn=self.files[("db2", GOVERNOR)])[2].close()
        with self.assertRaises(ValueError):
            self._make_world(read_conn=self.files[("db2", READER)])[2].close()

        # 5. Failing case (b): second cluster carrying the same deployment_id (no lock row visible)
        if self.db_cluster2 is not None:
            with self.assertRaises(ValueError):
                self._make_world(write_conn=self.files[("c2", GOVERNOR)])[2].close()
            with self.assertRaises(ValueError):
                self._make_world(read_conn=self.files[("c2", READER)])[2].close()
        else:
            # In single-PG CI, connect to real db2 via a proxy connection whose pg_locks view is cluster-isolated
            from psycopg.rows import dict_row

            def isolated_cluster_connect_factory(target_conninfo):
                def _conn_fn(ci, timeout):
                    real_conn = self.psycopg.connect(ci, connect_timeout=timeout, row_factory=dict_row)
                    if ci.strip() != pathlib.Path(target_conninfo).read_text("utf-8").strip():
                        return real_conn

                    class _Cluster2Proxy:
                        def __enter__(self):
                            return self

                        def __exit__(self, *args):
                            real_conn.close()
                            return False

                        def execute(self, sql, params=()):
                            if "FROM pg_locks" in sql:
                                return _FakeResult(rows=[])
                            return real_conn.execute(sql, params)

                        def rollback(self):
                            real_conn.rollback()

                        def close(self):
                            real_conn.close()

                    return _Cluster2Proxy()

                return _conn_fn

            with self.assertRaises(ValueError):
                self._make_world(
                    write_conn=self.files[("db2", GOVERNOR)],
                    native_connect=isolated_cluster_connect_factory(self.files[("db2", GOVERNOR)]),
                )[2].close()
            with self.assertRaises(ValueError):
                self._make_world(
                    read_conn=self.files[("db2", READER)],
                    native_connect=isolated_cluster_connect_factory(self.files[("db2", READER)]),
                )[2].close()

    def test_t12f_split_binary_document_is_digested_by_dd4_as_relaybrain_ingest(self):
        """The split's document state drives DD-4: a PDF committed through the split door is claimed by the
        document-digest worker (the relaybrain_ingest login, the same database) and published as derived text."""
        from relaybrain import ingest, parsers

        self.db.passwords["relaybrain_ingest"] = secrets.token_hex(16)
        self.db._password(self.psycopg.sql, "relaybrain_ingest")
        gov, svc, driver, broker, _pg_auth = self._make_world(
            digester={"socket": "/run/relaybrain-digest/digest.sock", "uid": 64099, "layout": "text"})
        gov.digester = fixture_digester
        pdf = b"%PDF-1.4\n1 0 obj << /Type /Page >> endobj\n(split live pdf)\n%%EOF\n"
        try:
            self.assertEqual(gov.descriptor_write()["document"]["digestion"]["layout"], "text")
            with TestClient(http.application(svc, gov)) as client:
                rp = client.put(
                    "/knowledge/write/document/propose",
                    content=pdf,
                    headers={
                        "Authorization": "Bearer " + self.secret,
                        "Content-Type": "application/octet-stream",
                        "X-RH-Write-Assertion": self._wa("propose", payload=pdf, knd="document"),
                        "X-RH-Document-Meta": _b64json({"media_type": "application/pdf", "original_filename": "split.pdf"}),
                    },
                )
                self.assertEqual(rp.status_code, 200, rp.text)
                pp = rp.json()
                rc = client.post(
                    "/knowledge/write/commit",
                    json={"protocol_version": 1, "assertion": self._wa("commit", knd="document"), "kind": "document",
                          "proposal_id": pp["proposal_id"], "preview_digest": pp["preview_digest"]},
                    headers={"Authorization": "Bearer " + self.secret},
                )
                self.assertEqual(rc.status_code, 200, rc.text)
                ref = rc.json()["ref"]
            with self.db.connect() as su:
                kinds = [r[0] for r in su.execute("SELECT effect_kind FROM rb_jobs.outbox").fetchall()]
            self.assertIn(ingest.document_digest_kind(self.dep, ref), kinds)

            class _Client:
                calls = []

                def digest_fd(self, fd, media_type, *, ocr=True, timeout=None):
                    self.calls.append(media_type)
                    return parsers.Derived(text="Split live PDF derived ZqxSplitDigestToken.", pages=1, word_count=5,
                                           enriched_by="pypdfium2@test", truncated=False)

            client_double = _Client()
            ingest_conn = self.db.login("relaybrain_ingest", autocommit=False)
            try:
                worker = ingest.DocumentDigestWorker(ingest_conn, self.dep, cas_root=str(self.cas_root),
                                                     digester_client=client_double,
                                                     free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024)
                worker.cycle()
            finally:
                ingest_conn.close()
            self.assertEqual(client_double.calls, ["application/pdf"])
            with self.db.connect() as su:
                state, derived = su.execute(
                    "SELECT digestion_state, derived_ref FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
                    (self.dep, ref)).fetchone()
            self.assertEqual((state, derived), ("done", ref + ".text"))
        finally:
            driver.close()


if __name__ == "__main__":
    unittest.main()
