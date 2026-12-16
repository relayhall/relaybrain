"""E1126 FAIL 2 unit tests: the notes/index consumer's control flow and the keyword-only semantic leg.

The live proof (real PostgreSQL 16 grants, commit -> outbox consumed -> keyword hit -> fallback partial) is
tests/test_notes_index_live.py; these run without a database.
"""
import hashlib
import http.server
import json
import os
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from relaybrain import ingest, runtime_pg, runtime_pg_ingest
from relaybrain.foundation.postgres.semantic_query import (
    KEYWORD_ONLY_FALLBACK_REASON,
    KeywordOnlySemanticLeg,
    NativeSemanticQueryDriver,
    SemanticFallback,
)

DEP = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"


class KeywordOnlySemanticLegTests(unittest.TestCase):
    def test_leg_always_answers_the_explicit_keyword_fallback(self):
        leg = KeywordOnlySemanticLeg()
        self.assertEqual(leg.leg, "semantic")
        self.assertIsNone(leg.compartments)
        with self.assertRaises(SemanticFallback) as caught:
            leg.query("meaning of life", {"x"}, {}, 8, 0.0)
        self.assertEqual((caught.exception.retrieval_reason, caught.exception.fallback_reason),
                         ("store-unavailable", KEYWORD_ONLY_FALLBACK_REASON))
        self.assertEqual(KEYWORD_ONLY_FALLBACK_REASON, "embedder_disabled")

    def test_driver_entry_builds_the_leg_and_refuses_contradictions(self):
        deployment = SimpleNamespace(id=DEP)
        drivers, _cats = runtime_pg._build_drivers(None, deployment, None, False, ({"type": "keyword-only"},), None,
                                                   None, ["relaybrain:note"])
        self.assertEqual([type(d) for d in drivers], [KeywordOnlySemanticLeg])
        for config, embedder in (
            (({"type": "keyword-only", "x": 1},), None),
            (({"type": "keyword-only"}, {"type": "vector", "embedder_url": "http://127.0.0.1:1/v1/embeddings"}), None),
            (({"type": "keyword-only"},), {"endpoint": "http://127.0.0.1:1/v1/embeddings"}),
        ):
            with self.assertRaises(ValueError):
                runtime_pg._build_drivers(None, deployment, None, False, config, None, None, ["relaybrain:note"],
                                          embedder_config=embedder)


class _Lease(SimpleNamespace):
    pass


class _FakeWorker(ingest.NoteIndexWorker):
    """The real cycle() control flow with the database statements replaced (adopt, claim, complete, fail)."""

    def __init__(self, pending=(), leases=(), **kw):
        root = tempfile.mkdtemp(prefix="rb-notes-index-unit-")
        super().__init__(object(), DEP, cas_root=root, **kw)
        self.root = Path(root)
        self._pending = list(pending)
        self._leases = list(leases)
        self.completed, self.failed_jobs, self.written = [], [], []

    def _tx(self, body):
        return body(self)

    # the methods cycle() reaches through _tx(lambda tx: ...) are routed via the module functions patched below


class NoteIndexWorkerTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self._orig = (ingest.adopt_notes_index_outbox, ingest.jobs.claim, ingest.jobs.commit_stage, ingest.jobs.fail)

    def tearDown(self):
        ingest.adopt_notes_index_outbox, ingest.jobs.claim, ingest.jobs.commit_stage, ingest.jobs.fail = self._orig

    def _patch(self, worker, adopted=0):
        ingest.adopt_notes_index_outbox = lambda tx, **kw: adopted
        ingest.jobs.claim = lambda tx, owner, secs, limit, kind_prefix=None: (
            self.calls.append(("claim", kind_prefix, limit)) or tuple(worker._leases))
        ingest.jobs.commit_stage = lambda tx, job_id, owner, epoch: worker.completed.append(job_id) or job_id
        ingest.jobs.fail = lambda tx, job_id, owner, epoch, attempts, rng: worker.failed_jobs.append(job_id) or {}

    def test_jobs_are_claimed_by_exact_kind_reconciled_then_completed(self):
        body = b"# Note\n\nzephyrquartz\n"
        digest = hashlib.sha256(body).hexdigest()
        row = {"ref": "note/" + "a" * 32, "publication_version": 1, "content_sha256": digest, "title": "Note",
               "kind": "docs", "category": "relaybrain:note-note", "compartment_id": DEP,
               "revision_id": "12345678-1234-4234-8234-123456789abc"}
        lease = _Lease(job_id="j1", epoch=1, attempts=0, effect_kind=ingest.NOTES_INDEX_KIND)
        foreign = _Lease(job_id="j2", epoch=1, attempts=0, effect_kind="notes/index-other")
        worker = _FakeWorker(leases=[lease, foreign])
        self._patch(worker, adopted=1)
        worker.pending = lambda: [dict(row)]
        worker._read = lambda d: body if d == digest else b""
        worker.index_note = lambda r, _orig=ingest.NoteIndexWorker.index_note: worker.written.append(r["ref"]) or 2
        res = worker.cycle()
        self.assertEqual(self.calls, [("claim", ingest.NOTES_INDEX_KIND, ingest.NOTES_INDEX_CLAIM_LIMIT)])
        self.assertEqual((res["adopted"], res["claimed"], res["completed"], res["indexed"], res["chunks"]), (1, 1, 1, 1, 2))
        self.assertEqual(worker.completed, ["j1"])            # a prefix-only match is never completed by this worker
        self.assertEqual(worker.written, [row["ref"]])

    def test_idle_pass_skips_the_store_until_the_sweep_is_due(self):
        now = [0.0]
        worker = _FakeWorker(clock=lambda: now[0], sweep_seconds=60.0)
        self._patch(worker)
        reads = []
        worker.pending = lambda: reads.append(now[0]) or []
        worker.cycle()                                         # first pass sweeps
        now[0] = 30.0
        worker.cycle()                                         # nothing claimed, sweep not due
        now[0] = 61.0
        worker.cycle()                                         # sweep due again
        self.assertEqual(reads, [0.0, 61.0])

    def test_refused_note_is_skipped_for_a_while_and_jobs_still_complete(self):
        now = [0.0]
        row = {"ref": "note/" + "b" * 32, "content_sha256": "0" * 64, "revision_id": "12345678-1234-4234-8234-123456789abd"}
        lease = _Lease(job_id="j3", epoch=2, attempts=0, effect_kind=ingest.NOTES_INDEX_KIND)
        worker = _FakeWorker(leases=[lease], clock=lambda: now[0])
        self._patch(worker)
        worker.pending = lambda: [dict(row)]
        attempts = []

        def refuse(r):
            attempts.append(r["ref"])
            raise FileNotFoundError("cas")
        worker.index_note = refuse
        res = worker.cycle()
        self.assertEqual(res["outcomes"], [(row["ref"], "refused:FileNotFoundError")])
        self.assertEqual(worker.completed, ["j3"])
        worker.cycle()                                          # skipped: no hot retry of a refused revision
        self.assertEqual(attempts, [row["ref"]])
        now[0] = ingest.NOTES_INDEX_SKIP_SECONDS + 1
        worker.cycle()
        self.assertEqual(attempts, [row["ref"], row["ref"]])

    def test_index_note_refuses_a_non_note_ref_and_a_cas_digest_mismatch(self):
        worker = _FakeWorker()
        with self.assertRaises(ValueError):
            worker.index_note({"ref": "doc/" + "c" * 32, "content_sha256": "0" * 64})
        body = b"# x\n\nbody\n"
        digest = hashlib.sha256(body).hexdigest()
        path = worker.root / digest
        path.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            worker._read(digest)


class RunNotesIndexTests(unittest.TestCase):
    def test_no_indexer_is_a_no_op(self):
        self.assertIsNone(runtime_pg_ingest.run_notes_index(SimpleNamespace()))

    def test_a_refusal_never_stops_the_document_loop_but_a_lost_connection_does(self):
        logged = []

        class Boom:
            def cycle(self):
                raise PermissionError("42501")
        self.assertIsNone(runtime_pg_ingest.run_notes_index(SimpleNamespace(notes_indexer=Boom()), log=logged.append))
        self.assertEqual(len(logged), 1)
        self.assertIn("note indexing refused", logged[0])
        import psycopg

        class Lost:
            def cycle(self):
                raise psycopg.OperationalError("connection lost")
        with self.assertRaises(psycopg.OperationalError):
            runtime_pg_ingest.run_notes_index(SimpleNamespace(notes_indexer=Lost()), log=logged.append)


class NativeSemanticQueryClientTests(unittest.TestCase):
    """Verify HTTP keep-alive reuse, bearer-key rotation/caching, stale-socket recovery, warm(), and close()."""

    def _start_keepalive_server(self, *, drop_after_first=False):
        stats = {"connections": 0, "requests": 0, "auths": []}
        lock = threading.Lock()

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def setup(self):
                with lock:
                    stats["connections"] += 1
                    self._conn_num = stats["connections"]
                super().setup()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                with lock:
                    stats["requests"] += 1
                    req_no = stats["requests"]
                    stats["auths"].append(self.headers.get("Authorization"))
                if drop_after_first and self._conn_num == 1 and req_no == 2:
                    self.connection.close()
                    self.close_connection = True
                    return
                body = json.dumps({"data": [{"embedding": [1.0, 0.0, 0.0, 0.0], "index": 0}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv, stats

    def _make_driver(self, url, *, api_key_file=None, has_gen=True):
        captured = []

        class FakeVec:
            def query(self, vq, ids, f, limit, deadline):
                captured.append(vq)
                return ["note/ok"]

        driver = NativeSemanticQueryDriver(
            DEP,
            pool=None,
            vector_driver=FakeVec(),
            embedder_url=url,
            timeout_seconds=2.0,
            api_key_file=api_key_file,
        )
        driver._active_generation = lambda: (
            {"generation_id": "gen-1", "dimensions": 4} if has_gen else None
        )
        self.addCleanup(driver.close)
        return driver, captured

    def test_keepalive_reuses_connection_across_sequential_and_concurrent_queries(self):
        srv, stats = self._start_keepalive_server()
        url = f"http://127.0.0.1:{srv.server_address[1]}/v1/embeddings"
        driver, captured = self._make_driver(url)
        self.assertTrue(driver.warm())
        for i in range(6):
            res = driver.query(f"query {i}", set(), {}, 5, time.monotonic() + 5.0)
            self.assertEqual(res, ["note/ok"])
        self.assertEqual(stats["requests"], 7)
        self.assertEqual(stats["connections"], 1, "sequential queries + warm() reused a single HTTP keep-alive socket")

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(
                lambda i: driver.query(f"conc {i}", set(), {}, 5, time.monotonic() + 5.0),
                range(24),
            ))
        self.assertEqual(len(results), 24)
        self.assertEqual(len(captured), 30)
        self.assertLessEqual(stats["connections"], 8)

    def test_api_key_rotation_and_missing_fail_closed(self):
        srv, stats = self._start_keepalive_server()
        url = f"http://127.0.0.1:{srv.server_address[1]}/v1/embeddings"
        with tempfile.TemporaryDirectory(prefix="rb-sem-key-") as td:
            key_path = Path(td) / "embed.key"
            key_path.write_text("tok-one\n", encoding="ascii")
            driver, _ = self._make_driver(url, api_key_file=str(key_path))
            driver.query("q1", set(), {}, 5, time.monotonic() + 5.0)
            driver.query("q2", set(), {}, 5, time.monotonic() + 5.0)
            key_path.write_text("tok-two-rotated\n", encoding="ascii")
            driver.query("q3", set(), {}, 5, time.monotonic() + 5.0)
            self.assertEqual(stats["auths"], ["Bearer tok-one", "Bearer tok-one", "Bearer tok-two-rotated"])
            key_path.write_text("   \n", encoding="ascii")
            with self.assertRaises(SemanticFallback) as caught:
                driver.query("q4", set(), {}, 5, time.monotonic() + 5.0)
            self.assertEqual(caught.exception.fallback_reason, "embedder_unavailable")

    def test_recovers_transparently_from_stale_server_closed_keepalive_socket(self):
        srv, stats = self._start_keepalive_server(drop_after_first=True)
        url = f"http://127.0.0.1:{srv.server_address[1]}/v1/embeddings"
        driver, _ = self._make_driver(url)
        self.assertEqual(driver.query("q1", set(), {}, 5, time.monotonic() + 5.0), ["note/ok"])
        self.assertEqual(driver.query("q2", set(), {}, 5, time.monotonic() + 5.0), ["note/ok"])
        self.assertEqual(stats["connections"], 2)
        self.assertEqual(stats["requests"], 3)

    def test_warm_returns_false_cleanly_when_unavailable(self):
        driver_no_gen, _ = self._make_driver("http://127.0.0.1:1/v1/embeddings", has_gen=False)
        self.assertFalse(driver_no_gen.warm())
        driver_bad_url, _ = self._make_driver("ftp://127.0.0.1:1/v1/embeddings", has_gen=True)
        self.assertFalse(driver_bad_url.warm())


if __name__ == "__main__":
    unittest.main()
