"""KV-V2 statistics door (`POST /knowledge/stats`) unit, contract, security and isolation tests."""
import json
import pathlib
import secrets
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient

from relaybrain import stats_door
from relaybrain.control import Control, Scope, StoreUnavailable
from relaybrain.drivers import fabric
from relaybrain.drivers.fabric import CATEGORIES, KnowledgeFabricDriver, note_ref
from relaybrain.http import application
from relaybrain.security import Guardian
from relaybrain.service import Service
from test_vault_notes import (
    AGENT,
    DOCS,
    GROUP_DIR,
    GX,
    GX_NAME,
    HUBS,
    MAP,
    MEMBER,
    OTHER,
    OTHER_DIR,
    OUTSIDER,
    OWNER,
    OWNER_DIR,
    PX,
    PX_NAME,
    PY,
    SUBS,
    Broker,
    fm,
    moc_fm,
)

GY = "44444444-5555-4666-8777-888888888888"
GY_NAME = "Group Hidden"
GY_DIR = "knowledge/groups/" + GY + "/"


def sample_broker_stats(**overrides):
    data = {
        "generated_at": "2026-11-16T16:10:00Z",
        "search_mode_default": "hybrid",
        "provenance": "live",
        "notes": {
            "by_source": {"relayhall": 12, "nim-archive": 8, "content-engine": 5, "documents": 4},
            "shared": 20,
            "public": 3,
            "groups": 6,
            "projects": 9,
            "users_total": 14,
            "total": 52,
        },
        "vectors": {
            "ledger_notes": {"kf_shared": 20, "kf_public": 3},
            "ledger_chunks": {"kf_shared": 80, "kf_public": 9},
            "live": {
                "service": "kf-rag",
                "collections": [
                    {"name": "kf_shared", "points_count": 80},
                    {"name": "kf_public", "points_count": 9},
                ],
            },
            "by_tier": {
                "kf_shared": {"notes": 20, "chunks": 80, "live_points": 80},
                "kf_public": {"notes": 3, "chunks": 9, "live_points": 9},
                "kf_groups": {"notes": 6, "chunks": 18, "live_points": 18},
                "kf_projects": {"notes": 9, "chunks": 27, "live_points": 27},
                "kf_sources": {"notes": 4, "chunks": 12, "live_points": 12},
                "users_total": {"notes": 14, "chunks": 42, "live_points": 42},
            },
        },
        "ingestion": {
            "content_engine": {"reports_total": 5, "last_poll_age_s": 120.5, "success": True},
            "documents": {"snapshots_total": 4, "needs_ocr": 1, "last_run_age_s": 45, "success": True},
            "rag_indexer": {"last_run_age_s": 15, "notes_changed": 3, "notes_skipped": 49, "success": True},
        },
        "sync": {"couchdb_up": True, "daemon_up": True, "couchdb_vault_size_bytes": 1048576},
        "storage": {"fs_total_bytes": 10000, "fs_free_bytes": 2500, "mounted": True},
        "git_snapshot": {"last_age_s": 60, "local_bare_ok": True, "gitea_ok": True},
        "backup": {"last_run_age_s": 3600, "success": True, "size_bytes": 524288},
        "restore_test": {"last_run_age_s": 7200, "success": True, "doc_count": 52},
        "privacy_canary": {"shared_leaks": 0, "rag_shared_leaks": 0, "last_run_age_s": 300},
        "vault_health": {
            "notes_total": 52,
            "orphans": 2,
            "edges": 41,
            "broken_links": 1,
            "missing_frontmatter": 0,
            "duplicates": 0,
            "stale_notes": 3,
            "total_issues": 4,
            "freshness_errors": 1,
            "freshness_warnings": 2,
        },
        "retrieval_eval": {
            "evaluated_at": "2026-07-21T02:00:00Z",
            "report": "/internal/should/never/appear/eval.md",
            "hybrid": {"mrr": 0.752, "recall_at_5": 0.914, "paraphrase_recall_at_5": 0.88},
            "lexical_baseline": {"mrr": 0.51, "recall_at_5": 0.70, "paraphrase_recall_at_5": 0.62},
        },
        "notes_over_time": [
            {"date": "2026-11-15", "notes": 50, "orphans": 3},
            {"date": "2026-11-16", "notes": 52, "orphans": 2},
        ],
    }
    data.update(overrides)
    return data


class StatsBroker(Broker):
    def __init__(self):
        super().__init__()
        self.stats_status = 200
        self.stats_payload = sample_broker_stats()
        self.stats_error = None
        self.stats_gate = None

    def __call__(self, method, target, body, timeout):
        if target == "/v0/stats":
            self.calls.append(("stats", None))
            if self.stats_gate is not None:
                self.stats_gate.wait(5)
            if self.stats_error is not None:
                raise self.stats_error
            return self.stats_status, self.stats_payload
        return super().__call__(method, target, body, timeout)


class FakeNativeStore:
    """In-memory shadow-PG document stand-in matching governor_native.NativeStore.document_digestion_counts."""

    def __init__(self, store_map):
        self.deployment = "synthetic"
        self.store_map = dict(store_map)
        self.rows = []
        self.error = None

    def add_doc(self, kind, stable_id, owner_account, digestion_state, *,
                review_paused=False, released_sha256=None, tombstoned=False, erased=False, erasure_open=False):
        self.rows.append({
            "compartment_id": self.store_map[(kind, stable_id)],
            "owner_account": owner_account,
            "digestion_state": digestion_state,
            "review_paused": review_paused,
            "released_sha256": released_sha256,
            "tombstoned": tombstoned,
            "erased": erased,
            "erasure_open": erasure_open,
        })

    def document_digestion_counts(self, *, admitted_targets=None, owner_account=None, include_paused_others=True):
        if self.error is not None:
            raise self.error
        if admitted_targets is not None:
            store_cids = {self.store_map[pair] for pair in admitted_targets if pair in self.store_map}
            if not store_cids:
                return {"working": 0, "digested": 0, "reviewPaused": 0, "failed": 0}
        else:
            store_cids = None
        counts = {"working": 0, "digested": 0, "reviewPaused": 0, "failed": 0}
        for row in self.rows:
            if row["tombstoned"] or row["erased"] or row["erasure_open"]:
                continue
            if store_cids is not None and row["compartment_id"] not in store_cids:
                continue
            is_paused_or_quarantined = row["review_paused"] or row["digestion_state"] == "quarantined"
            if not include_paused_others and is_paused_or_quarantined and row["owner_account"] != owner_account:
                continue
            if row["review_paused"] or (row["digestion_state"] == "quarantined" and row["released_sha256"] is None):
                counts["reviewPaused"] += 1
            elif row["digestion_state"] == "queued" or (row["digestion_state"] == "quarantined" and row["released_sha256"] is not None):
                counts["working"] += 1
            elif row["digestion_state"] == "done":
                counts["digested"] += 1
            elif str(row["digestion_state"]).startswith("absent:"):
                counts["failed"] += 1
        return counts


class StatsDoorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.c = Control(root / "control.db")
        self.key, self.secret = Ed25519PrivateKey.generate(), secrets.token_urlsafe(32)
        for name, account in SUBS.items():
            self.c.bind("sub-" + name, account, "fixture")
        self.personal = {
            OWNER: self.c.ensure("synthetic", "personal", OWNER, "Owner", "fixture", owner=OWNER)["id"],
            OTHER: self.c.ensure("synthetic", "personal", OTHER, "Other", "fixture", owner=OTHER)["id"],
        }
        self.px = self.c.ensure("synthetic", "project", PX, PX_NAME, "fixture",
                                grants=[("user", OWNER, "read", "project"), ("user", MEMBER, "read", "project")])["id"]
        self.py = self.c.ensure("synthetic", "project", PY, "Project Y", "fixture",
                                grants=[("user", OWNER, "read", "project"), ("user", AGENT, "read", "project")])["id"]
        self.gx = "88888888-9999-4aaa-8bbb-cccccccccccc"
        self.gy = "99999999-aaaa-4bbb-8ccc-dddddddddddd"
        with self.c.connect() as conn:
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (self.gx, "synthetic", "group", GX, GX_NAME))
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (self.gy, "synthetic", "group", GY, GY_NAME))
            for subj in (OWNER, MEMBER):
                conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gx, subj))
            conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gy, AGENT))

        self.broker = StatsBroker()
        b = self.broker
        b.add("knowledge/shared/open.md", fm("Open") + "[[doc--a1b2c3d4]] [[pub-intro]]\n")
        b.add("knowledge/shared/orphan.md", fm("Orphan") + "[[py-secret]] [[gy-secret]]\n")
        b.add("knowledge/public/pub-intro.md", fm("Public Intro") + "public\n")
        b.add(HUBS + "moc-open.md", moc_fm("Open MOC") + "[[open]] [[px-note]]\n")
        b.add(HUBS + "hub-topic.md", '---\ntitle: "Topic Secrets"\ntype: hub\n---\n\n[[open]]\n')
        b.add(DOCS + "doc--a1b2c3d4.md", fm("Shared Doc") + "doc\n")
        b.add("knowledge/projects/px/px-note.md", fm("PX Note", "relayhall_project: " + PX + "\n") + "[[open]]\n")
        b.add("knowledge/projects/py/py-secret.md", fm("PY Secret", "relayhall_project: " + PY + "\n") + "[[orphan]]\n")
        b.add(GROUP_DIR + "gx-note.md", fm("GX Note") + "[[open]]\n")
        b.add(GY_DIR + "gy-secret.md", fm("GY Secret") + "[[orphan]]\n")
        b.add(OWNER_DIR + "owner-priv.md", fm("Owner Private") + "priv\n")
        b.add(OTHER_DIR + "other-priv.md", fm("Other Private") + "other priv\n")

        self.driver = KnowledgeFabricDriver.from_config(self.c, "synthetic", {
            "broker_url": "http://broker.invalid:8940",
            "credential_file": "/nonexistent/kf-credential",
            "identity_map": MAP,
            "notes": True,
        }, transport=self.broker)
        fixed_now = float(int(time.time()))
        self.driver.index_keeper._clock = lambda: fixed_now
        self.assertTrue(self.driver.index_keeper.refresh_once())
        self.g = Guardian(self.c, {"test": self.key.public_key()}, "synthetic-core", "synthetic-source", self.secret)
        self.s = Service(self.g, root / "cas", [self.driver], ["relaybrain:note", *CATEGORIES])

        store_map = {
            ("base", "shared"): "10000000-0000-4000-8000-000000000001",
            ("base", "public"): "10000000-0000-4000-8000-000000000002",
            ("base", "kf:shared"): "10000000-0000-4000-8000-000000000001",
            ("base", "kf:public"): "10000000-0000-4000-8000-000000000002",
            ("project", PX): "20000000-0000-4000-8000-000000000001",
            ("project", PY): "20000000-0000-4000-8000-000000000002",
            ("group", GX): "30000000-0000-4000-8000-000000000001",
            ("group", GY): "30000000-0000-4000-8000-000000000002",
            ("personal", OWNER): "40000000-0000-4000-8000-000000000001",
            ("personal", OTHER): "40000000-0000-4000-8000-000000000002",
        }
        self.native = FakeNativeStore(store_map)
        self.native.add_doc("base", "shared", OWNER, "done")
        self.native.add_doc("base", "shared", OWNER, "queued")
        self.native.add_doc("base", "shared", OWNER, "quarantined", review_paused=True)
        self.native.add_doc("base", "shared", OWNER, "quarantined", review_paused=False, released_sha256="a" * 64)
        self.native.add_doc("project", PX, MEMBER, "absent:parser_rejected")
        self.native.add_doc("project", PY, AGENT, "done")
        self.native.add_doc("group", GY, AGENT, "queued")
        self.native.add_doc("personal", OTHER, OTHER, "done")
        self.native.add_doc("base", "shared", OWNER, "done", tombstoned=True)
        self.native.add_doc("base", "shared", OWNER, "done", erased=True)
        self.native.add_doc("base", "shared", OWNER, "queued", erasure_open=True)

        self.gov = SimpleNamespace(deployment="synthetic", native=self.native)
        self.client = TestClient(application(self.s, self.gov))

    def tearDown(self):
        self.driver.close()
        self.tmp.cleanup()

    def assertion(self, who, *, typ="rh-knowledge-assertion+jwt", adm=None, exp_delta=30, key=None):
        now = int(time.time())
        claims = {
            "iss": "synthetic-core",
            "aud": "synthetic-source",
            "act": "relayhall-core",
            "sub": "sub-" + who,
            "grp": [],
            "iat": now,
            "nbf": now - 10,
            "exp": now + exp_delta,
            "jti": secrets.token_hex(12),
        }
        if adm is not None:
            claims["adm"] = adm
        return jwt.encode(claims, key or self.key, algorithm="EdDSA", headers={"kid": "test", "typ": typ})

    def post_stats(self, body, *, status=200, token=None):
        resp = self.client.post(
            "/knowledge/stats",
            json=body,
            headers={"Authorization": "Bearer " + (self.secret if token is None else token)},
        )
        self.assertEqual(resp.status_code, status, resp.text)
        return resp.json()

    def test_channel_auth_http_methods_and_request_validation(self):
        self.assertEqual(self.client.post("/knowledge/stats", json={"protocol_version": 2, "audience": "estate"}).status_code, 401)
        self.assertEqual(self.post_stats({"protocol_version": 2, "audience": "estate"}, token="wrong-secret", status=401),
                         {"error": "refused"})
        self.assertEqual(self.client.get("/knowledge/stats", headers={"Authorization": "Bearer " + self.secret}).status_code, 405)

        oversize = b'{"protocol_version":2,"audience":"estate","pad":"' + (b"x" * 70000) + b'"}'
        r_big = self.client.post("/knowledge/stats", content=oversize, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(r_big.status_code, 413)

        bad_json = self.client.post("/knowledge/stats", content=b"not-json{", headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(bad_json.status_code, 400)

        for bad in (
            {},
            {"protocol_version": 1, "audience": "estate"},
            {"protocol_version": "2", "audience": "estate"},
            {"protocol_version": True, "audience": "estate"},
            {"protocol_version": 2, "audience": "all"},
            {"protocol_version": 2, "audience": "estate", "extra": 1},
            {"protocol_version": 2, "audience": "own"},
            {"protocol_version": 2, "audience": "own", "assertion": "", "filter": {"version": 2, "kinds": ["docs"]}},
            {"protocol_version": 2, "audience": "own", "assertion": self.assertion("outsider"),
             "filter": {"version": 1, "kinds": ["docs"]}},
            {"protocol_version": 2, "audience": "own", "assertion": self.assertion("outsider"),
             "filter": {"version": 2, "kinds": ["docs"], "categories": ["unknown:cat"]}},
            {"protocol_version": 2, "audience": "own", "assertion": self.assertion("outsider"),
             "filter": {"version": 2, "kinds": ["docs"]}, "extra": 1},
        ):
            with self.subTest(bad=bad):
                self.assertEqual(self.post_stats(bad, status=400), {"error": "invalid_request"})

    def test_estate_green_whitelist_nullable_rag_down_and_ttl_cache(self):
        fake_clock = [100.0]
        self.driver._stats_clock = lambda: fake_clock[0]

        res = self.post_stats({"protocol_version": 2, "audience": "estate"})
        self.assertEqual(res["protocol_version"], 2)
        self.assertEqual(res["audience"], "estate")
        b = res["broker"]
        self.assertTrue(b["reachable"])
        self.assertEqual(b["asOf"], "2026-11-16T16:10:00Z")
        self.assertEqual(b["vaultNotes"]["total"], 52)
        self.assertEqual(b["vaultNotes"]["bySource"], {"relayhall": 12, "nim-archive": 8, "content-engine": 5, "documents": 4})
        self.assertEqual(b["vaultNotes"]["byTier"], {"shared": 20, "public": 3, "groups": 6, "projects": 9, "personal": 14})
        self.assertEqual(b["vectors"]["ledgerNotes"], 23)
        self.assertEqual(b["vectors"]["ledgerChunks"], 89)
        self.assertEqual(b["vectors"]["livePoints"], 89)
        self.assertEqual(b["vectors"]["byTier"]["kf_shared"], {"notes": 20, "chunks": 80, "livePoints": 80})
        self.assertEqual(b["retrievalEval"], {"hybridMrr": 0.752, "recallAt5": 0.914, "evalDate": "2026-07-21"})
        self.assertNotIn("report", json.dumps(res))
        self.assertEqual(b["storage"], {"usedBytes": 7500, "totalBytes": 10000, "usedPercent": 75.0})
        self.assertEqual(b["sync"], {"ok": True, "couchdbUp": True, "daemonUp": True, "couchdbVaultSizeBytes": 1048576})
        self.assertTrue(b["gitSnapshot"]["ok"])
        self.assertTrue(b["backup"]["ok"])
        self.assertTrue(b["restoreTest"]["ok"])
        self.assertEqual(b["privacyCanary"]["clean"], True)
        self.assertEqual([p["id"] for p in b["pipelines"]], ["content-engine", "documents", "rag-indexer"])
        self.assertEqual(b["vaultHealth"], {
            "brokenLinks": 1, "missingFrontmatter": 0, "staleNotes": 3,
            "duplicates": 0, "notesScanned": 52, "orphans": 2, "wikilinkEdges": 41,
        })
        self.assertEqual(len(b["notesOverTime"]), 2)
        self.assertEqual(res["digestion"], {"available": True, "working": 3, "digested": 3, "reviewPaused": 1, "failed": 1})

        # Within 30s TTL: zero extra /v0/stats calls even under concurrency.
        fake_clock[0] += 15.0
        self.post_stats({"protocol_version": 2, "audience": "estate"})
        self.assertEqual([c for c in self.broker.calls if c[0] == "stats"], [("stats", None)])

        # Past 30s TTL with kf-rag error: refreshes once and yields livePoints=None without leaking error path or faking zero.
        fake_clock[0] += 20.0
        self.broker.stats_payload = sample_broker_stats(
            vectors={
                "ledger_notes": {"kf_shared": 20},
                "ledger_chunks": {"kf_shared": 80},
                "live": {"error": "connect /run/kf-rag/socket.sock refused"},
                "by_tier": {"kf_shared": {"notes": 20, "chunks": 80, "live_points": None}},
            }
        )
        res2 = self.post_stats({"protocol_version": 2, "audience": "estate"})
        self.assertEqual(len([c for c in self.broker.calls if c[0] == "stats"]), 2)
        self.assertIsNone(res2["broker"]["vectors"]["livePoints"])
        self.assertIsNone(res2["broker"]["vectors"]["byTier"]["kf_shared"]["livePoints"])
        self.assertNotIn("/run/kf-rag", json.dumps(res2))

        # Concurrent requests at cold cache share a single broker /v0/stats round-trip under lock.
        self.driver._stats_cache = None
        self.broker.calls.clear()
        gate = threading.Event()
        self.broker.stats_gate = gate
        results = []

        def worker():
            results.append(self.post_stats({"protocol_version": 2, "audience": "estate"}))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        time.sleep(0.05)
        gate.set()
        for t in threads:
            t.join(timeout=5)
        self.broker.stats_gate = None
        self.assertEqual(len(results), 4)
        self.assertEqual(len([c for c in self.broker.calls if c[0] == "stats"]), 1)

    def test_estate_prometheus_integer_gauges_and_null_subcheck_contract(self):
        for val, expected in (
            (True, True),
            (False, False),
            (1, True),
            (0, False),
            (1.0, True),
            (0.0, False),
            (None, None),
            (2, None),
            (-1, None),
            (0.5, None),
            (float("nan"), None),
            (float("inf"), None),
            ("true", None),
            ("1", None),
        ):
            self.assertIs(stats_door._opt_bool(val), expected, repr(val))
        self.assertRaises(stats_door.StatsContract, stats_door._opt_bool, "bad/file.md")

        # Live Prometheus integer gauges (1/0, 1.0/0.0) normalize to native bools and "ok"/"error" pipelines.
        self.driver._stats_cache = None
        self.broker.stats_payload = sample_broker_stats(
            sync={"couchdb_up": 1, "daemon_up": 1, "couchdb_vault_size_bytes": 353280440},
            git_snapshot={"last_age_s": 1525, "local_bare_ok": 1, "gitea_ok": 1},
            backup={"last_run_age_s": 54158, "success": 1},
            restore_test={"last_run_age_s": 127545, "success": 0},
            privacy_canary={"shared_leaks": 0, "rag_shared_leaks": 0, "last_run_age_s": 300},
            ingestion={
                "content_engine": {"reports_total": 5, "last_poll_age_s": 120.5, "success": 1},
                "documents": {"snapshots_total": 4, "last_run_age_s": 45, "success": 0},
                "rag_indexer": {"last_run_age_s": 15, "notes_changed": 3, "success": 1.0},
                "custom_sync": {"last_run_age_s": 20, "items": 2, "success": 0.0},
            },
        )
        res = self.post_stats({"protocol_version": 2, "audience": "estate"})
        b = res["broker"]
        self.assertEqual(b["sync"], {"ok": True, "couchdbUp": True, "daemonUp": True, "couchdbVaultSizeBytes": 353280440})
        self.assertIs(b["sync"]["ok"], True)
        self.assertIs(b["sync"]["couchdbUp"], True)
        self.assertIs(b["sync"]["daemonUp"], True)
        self.assertEqual(b["gitSnapshot"], {"ok": True, "ageSeconds": 1525, "lastAt": None})
        self.assertIs(b["gitSnapshot"]["ok"], True)
        self.assertEqual(b["backup"], {"ok": True, "ageSeconds": 54158, "lastAt": None})
        self.assertIs(b["backup"]["ok"], True)
        self.assertEqual(b["restoreTest"], {"ok": False, "ageSeconds": 127545, "lastAt": None})
        self.assertIs(b["restoreTest"]["ok"], False)
        self.assertEqual(b["privacyCanary"], {"clean": True, "ageSeconds": 300, "lastAt": None})
        self.assertIs(b["privacyCanary"]["clean"], True)
        self.assertEqual(
            [(p["id"], p["status"]) for p in b["pipelines"]],
            [
                ("content-engine", "ok"),
                ("documents", "error"),
                ("rag-indexer", "ok"),
                ("custom-sync", "error"),
            ],
        )

        # Mixed 1/0 sub-checks yield False (never None) when both gauges are binary.
        self.driver._stats_cache = None
        self.broker.stats_payload = sample_broker_stats(
            sync={"couchdb_up": 1, "daemon_up": 0, "couchdb_vault_size_bytes": 128},
            git_snapshot={"last_age_s": 30, "local_bare_ok": 1, "gitea_ok": 0},
            privacy_canary={"shared_leaks": 1, "rag_shared_leaks": 0, "last_run_age_s": 60},
        )
        mixed = self.post_stats({"protocol_version": 2, "audience": "estate"})["broker"]
        self.assertEqual(mixed["sync"], {"ok": False, "couchdbUp": True, "daemonUp": False, "couchdbVaultSizeBytes": 128})
        self.assertIs(mixed["sync"]["ok"], False)
        self.assertIs(mixed["gitSnapshot"]["ok"], False)
        self.assertIs(mixed["privacyCanary"]["clean"], False)

        # Missing or non-binary values (None, 2, -1, "1") collapse whole sub-checks to None (never {"ok": None}).
        for bad_sync, bad_git, bad_bk, bad_rt, bad_pc, bad_succ in (
            (
                {"couchdb_up": None, "daemon_up": 1, "couchdb_vault_size_bytes": 10},
                {"last_age_s": 10, "local_bare_ok": 1, "gitea_ok": None},
                {"last_run_age_s": 20, "success": None},
                {"last_run_age_s": 30, "success": None},
                {"shared_leaks": None, "rag_shared_leaks": 0, "last_run_age_s": 40},
                None,
            ),
            (
                {"couchdb_up": 2, "daemon_up": 1, "couchdb_vault_size_bytes": 10},
                {"last_age_s": 10, "local_bare_ok": 2, "gitea_ok": 1},
                {"last_run_age_s": 20, "success": 2},
                {"last_run_age_s": 30, "success": -1},
                {"shared_leaks": -1, "rag_shared_leaks": 0, "last_run_age_s": 40},
                2,
            ),
            (
                {},
                {},
                {"last_run_age_s": 20, "success": "1"},
                {"last_run_age_s": 30, "success": float("nan")},
                {},
                -1,
            ),
        ):
            with self.subTest(bad_succ=bad_succ):
                self.driver._stats_cache = None
                self.broker.stats_payload = sample_broker_stats(
                    sync=bad_sync,
                    git_snapshot=bad_git,
                    backup=bad_bk,
                    restore_test=bad_rt,
                    privacy_canary=bad_pc,
                    ingestion={
                        "content_engine": {"reports_total": 5, "last_poll_age_s": 10, "success": bad_succ},
                        "extra_pipe": {"last_run_age_s": 10, "items": 1, "success": bad_succ},
                    },
                )
                null_b = self.post_stats({"protocol_version": 2, "audience": "estate"})["broker"]
                self.assertIsNone(null_b["sync"])
                self.assertIsNone(null_b["gitSnapshot"])
                self.assertIsNone(null_b["backup"])
                self.assertIsNone(null_b["restoreTest"])
                self.assertIsNone(null_b["privacyCanary"])
                self.assertEqual(
                    [(p["id"], p["status"]) for p in null_b["pipelines"]],
                    [("content-engine", "unknown"), ("extra-pipe", "unknown")],
                )

        # Unsafe paths inside an otherwise-None sub-check still fail closed.
        self.driver._stats_cache = None
        self.broker.stats_payload = sample_broker_stats(
            backup={"last_run_age_s": 10, "success": None, "last_at": "bad/file.md"},
        )
        self.assertEqual(self.post_stats({"protocol_version": 2, "audience": "estate"}, status=503), {"error": "unavailable"})

    def test_estate_broker_down_timeout_and_pg_unavailable_never_fake_zeros(self):
        for err_mode in ("http500", "store_unavailable", "timeout"):
            self.driver._stats_cache = None
            if err_mode == "http500":
                self.broker.stats_status, self.broker.stats_error = 500, None
            elif err_mode == "store_unavailable":
                self.broker.stats_status, self.broker.stats_error = 200, StoreUnavailable("down")
            else:
                self.broker.stats_status, self.broker.stats_error = 200, TimeoutError("timed out")
            with self.subTest(err_mode=err_mode):
                res = self.post_stats({"protocol_version": 2, "audience": "estate"})
                self.assertEqual(res["broker"], {"reachable": False})
                self.assertEqual(res["digestion"], {"available": True, "working": 3, "digested": 3, "reviewPaused": 1, "failed": 1})

        # No kf driver -> broker reachable=false; unconfigured or failing PG -> digestion available=false.
        no_kf_svc = Service(self.g, pathlib.Path(self.tmp.name) / "cas", [], ["relaybrain:note"])
        self.native.error = StoreUnavailable("pg down")
        client_down = TestClient(application(no_kf_svc, self.gov))
        r = client_down.post("/knowledge/stats", json={"protocol_version": 2, "audience": "estate"},
                             headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), {
            "protocol_version": 2,
            "audience": "estate",
            "broker": {"reachable": False},
            "digestion": {"available": False},
        })

    def test_fail_closed_when_path_separator_or_md_appears_in_stats(self):
        bad_payloads = [
            sample_broker_stats(notes={**sample_broker_stats()["notes"], "by_source": {"knowledge/shared/x": 1}}),
            sample_broker_stats(notes={**sample_broker_stats()["notes"], "by_source": {"secret.md": 1}}),
            sample_broker_stats(notes={**sample_broker_stats()["notes"], "by_source": {"ok": "bad/file.md"}}),
            sample_broker_stats(ingestion={"pipe/sub": {"success": True}}),
            sample_broker_stats(notes_over_time=[{"date": "2026/11/16", "notes": 1, "orphans": 0}]),
            sample_broker_stats(notes_over_time=[{"date": "2026-02-30", "notes": 1, "orphans": 0}]),
            sample_broker_stats(retrieval_eval={"evaluated_at": "notes/eval.md", "hybrid": {"mrr": 0.5, "recall_at_5": 0.5}}),
        ]
        for idx, payload in enumerate(bad_payloads):
            with self.subTest(idx=idx):
                self.driver._stats_cache = None
                self.broker.stats_payload = payload
                res = self.post_stats({"protocol_version": 2, "audience": "estate"}, status=503)
                self.assertEqual(res, {"error": "unavailable"})
                self.assertNotIn(".md", json.dumps(res))

        self.assertRaises(stats_door.StatsContract, stats_door._check_safe_output, {"ok": "a/b"}, is_own=False)
        self.assertRaises(stats_door.StatsContract, stats_door._check_safe_output, {"ok": "note.MD"}, is_own=False)
        self.assertRaises(stats_door.StatsContract, stats_door._check_safe_output, {"broker": {"reachable": False}}, is_own=True)

    def test_own_audience_isolation_auth_zero_broker_calls_and_paused_concealment(self):
        self.broker.calls.clear()
        other_key = Ed25519PrivateKey.generate()
        for bad_tok in (
            "not-a-jwt",
            self.assertion("outsider", key=other_key),
            self.assertion("outsider", typ="rh-knowledge-write-assertion+jwt"),
            self.assertion("outsider", exp_delta=-30),
        ):
            self.assertEqual(
                self.post_stats({
                    "protocol_version": 2,
                    "audience": "own",
                    "assertion": bad_tok,
                    "filter": {"version": 2, "kinds": ["docs"]},
                }, status=403),
                {"error": "refused"},
            )
        unknown_sub = jwt.encode(
            {"iss": "synthetic-core", "aud": "synthetic-source", "act": "relayhall-core", "sub": "missing-sub",
             "grp": [], "iat": int(time.time()), "nbf": int(time.time()) - 10, "exp": int(time.time()) + 30,
             "jti": secrets.token_hex(12)},
            self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"},
        )
        self.assertEqual(
            self.post_stats({
                "protocol_version": 2, "audience": "own",
                "assertion": unknown_sub, "filter": {"version": 2, "kinds": ["docs"]},
            }, status=403),
            {"error": "refused"},
        )

        # Outsider: reads shared (open, orphan, moc-open, hub-topic), public (pub-intro), sources (doc--a1b2c3d4).
        # Never sees px-note, py-secret, gx-note, gy-secret, owner-priv, other-priv.
        # Digestion for outsider sees shared done (1) + shared released/queued (1) = working 1, digested 1;
        # Owner's review_paused doc in shared is CONCEALED from outsider!
        out_res = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.assertion("outsider"),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertEqual([c for c in self.broker.calls if c[0] == "stats"], [])
        self.assertEqual(set(out_res), {"protocol_version", "audience", "indexComplete", "indexUpdatedAt", "readable", "digestion"})
        self.assertTrue(out_res["indexComplete"])
        self.assertRegex(out_res["indexUpdatedAt"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(out_res["readable"], {
            "notes": 6,
            "mocs": 2,
            "documents": 1,
            "wikilinkEdges": 4,
            "orphans": 1,
            "byTier": {"shared": 4, "public": 1, "groups": 0, "projects": 0, "personal": 0, "sources": 1},
        })
        self.assertEqual(out_res["digestion"], {"available": True, "working": 1, "digested": 1, "reviewPaused": 0, "failed": 0})

        # Member: also sees PX (px-note + failed doc) and GX (gx-note). Still conceals Owner's review_paused in shared!
        mem_res = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.assertion("member"),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertEqual(mem_res["readable"], {
            "notes": 8,
            "mocs": 2,
            "documents": 1,
            "wikilinkEdges": 7,
            "orphans": 1,
            "byTier": {"shared": 4, "public": 1, "groups": 1, "projects": 1, "personal": 0, "sources": 1},
        })
        self.assertEqual(mem_res["digestion"], {"available": True, "working": 1, "digested": 1, "reviewPaused": 0, "failed": 1})

        # Owner: sees shared + own personal + PX (failed) + PY (done) + GX + own reviewPaused; never OTHER's personal or GY!
        own_res = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.assertion("owner"),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertEqual(own_res["readable"]["byTier"]["personal"], 1)
        self.assertEqual(own_res["digestion"], {"available": True, "working": 2, "digested": 2, "reviewPaused": 1, "failed": 1})

        # Admin assertion sees paused and released docs too, without widening compartment scope.
        adm_out_res = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.assertion("outsider", adm=True),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertEqual(adm_out_res["digestion"], {"available": True, "working": 2, "digested": 1, "reviewPaused": 1, "failed": 0})

        # Incomplete K1-only index returns indexComplete=False, indexUpdatedAt=None, readable=None (never fake zeros).
        self.broker.k1w = False
        self.assertTrue(self.driver.index_keeper.refresh_once())
        inc_res = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.assertion("outsider"),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertFalse(inc_res["indexComplete"])
        self.assertIsNone(inc_res["indexUpdatedAt"])
        self.assertIsNone(inc_res["readable"])
        self.assertTrue(inc_res["digestion"]["available"])

        # Unavailable PG yields digestion: {available: False}.
        self.native.error = StoreUnavailable("down")
        no_pg = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.assertion("outsider"),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertEqual(no_pg["digestion"], {"available": False})

    def test_own_stats_byte_identical_with_hidden_project_and_hidden_group_mutations(self):
        def snapshot(who):
            return json.dumps(
                self.post_stats({
                    "protocol_version": 2,
                    "audience": "own",
                    "assertion": self.assertion(who),
                    "filter": {"version": 2, "kinds": ["docs"]},
                }),
                sort_keys=True,
                separators=(",", ":"),
            )

        before_outsider = snapshot("outsider")
        before_member = snapshot("member")

        # Add dense notes, docs, MOCs, hubs, wikilinks AND PG documents inside hidden PY, hidden GY, and OTHER personal.
        b = self.broker
        for i in range(10):
            b.add(f"knowledge/projects/py/py-hid-{i}.md",
                  fm(f"PY {i}", "relayhall_project: " + PY + "\n") + "[[open]] [[orphan]]\n")
            b.add(f"{GY_DIR}gy-hid-{i}.md",
                  fm(f"GY {i}") + "[[open]] [[orphan]]\n")
        b.add(DOCS + "py-doc--12345678.md", fm("PY Doc", "relayhall_project: " + PY + "\n") + "[[orphan]]\n")
        b.add(HUBS + "moc-py-hid.md", moc_fm("PY Map", "relayhall-project-id: " + PY + "\n") + "[[open]] [[orphan]]\n")
        b.add(GY_DIR + "hub-gy-hid.md", '---\ntitle: "GY Hub"\ntype: hub\n---\n\n[[open]] [[orphan]]\n')
        self.assertTrue(self.driver.index_keeper.refresh_once())

        for state in ("queued", "done", "absent:bad_pdf"):
            self.native.add_doc("project", PY, AGENT, state)
            self.native.add_doc("group", GY, AGENT, state)
            self.native.add_doc("personal", OTHER, OTHER, state)
        # Also add a paused upload by OWNER in shared: concealed from non-owner outsider and member!
        self.native.add_doc("base", "shared", OWNER, "quarantined", review_paused=True)

        self.assertEqual(snapshot("outsider"), before_outsider)
        self.assertEqual(snapshot("member"), before_member)


if __name__ == "__main__":
    unittest.main()
