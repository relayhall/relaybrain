"""Slice DD-4 live PostgreSQL 16 + pgvector + real digest_worker SCM_RIGHTS tests:
post-commit document digestion as non-superuser relaybrain_ingest through proposed
0023_documents_ingest_door.sql, quarantine without text, owner review-release re-run
binding, free-space floor, concurrent retire, and outside-anchor revalidation drills [f5ad47bb]."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import socket
import threading
import time
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

from relaybrain import digester, ingest
from relaybrain.foundation import blobstore, embedder
from relaybrain.foundation.postgres import cas_files, lexical, native, reembedding, vector_search  # noqa: F401
from support import pg_live
from support.embeddings_stub import Authority, StubEmbeddingServer, stub_vector
from test_dd2_governor_documents import _b64json
import test_dd2_governor_documents_live as _dd2_live
from test_digester import finish, spawn

DSN = pg_live.dsn()
INGEST_LOGIN = "relaybrain_ingest"
NATIVE_LOGIN = "relaybrain_native"
ROOT = Path(__file__).resolve().parent.parent


class SubprocessDigestServer:
    """Unix-socket SCM_RIGHTS server running real `python -I -m relaybrain.digest_worker` per request."""

    def __init__(self, base_dir: Path, override=None):
        self.base_dir = base_dir
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.path = str(self.base_dir / "digest.sock")
        self.work_dir = self.base_dir / "slot0"
        self.work_dir.mkdir(mode=0o700, exist_ok=True)
        self.override = override
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        self.srv.listen(8)
        self._closed = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._closed:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            try:
                fd, req = digester.recv_fd_and_json(conn)
            except Exception:
                conn.close()
                continue
            try:
                if req.get("op") == "status":
                    ans = {"protocol_version": 1, "request_id": req["request_id"], "status": "ok", "retired": [], "slots": 1}
                    conn.sendall(json.dumps(ans).encode("utf-8") + b"\n")
                    continue
                if self.override is not None:
                    custom = self.override(fd, req)
                    if custom is not None:
                        if fd is not None:
                            os.close(fd)
                            fd = None
                        conn.sendall(json.dumps({**custom, "protocol_version": 1, "request_id": req["request_id"]}).encode("utf-8") + b"\n")
                        continue
                worker_req = {"op": req["op"], "media_type": req["media_type"], "ocr": bool(req.get("ocr", True))}
                if "original_filename" in req:
                    worker_req["original_filename"] = req["original_filename"]
                env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "TMPDIR": str(self.work_dir)}
                pid, r_out = spawn(
                    [os.sys.executable, "-I", "-m", "relaybrain.digest_worker", "--work-dir", str(self.work_dir), "--doc-fd", str(fd)],
                    env,
                    stdin_data=(json.dumps(worker_req) + "\n").encode("utf-8"),
                    keep_fd=fd,
                )
                os.close(fd)
                fd = None
                code, raw = finish(pid, r_out, timeout=30.0)
                if code == 0 and raw.strip():
                    parsed = json.loads(raw.decode("utf-8").splitlines()[-1])
                    parsed["protocol_version"] = 1
                    parsed["request_id"] = req["request_id"]
                else:
                    parsed = {"protocol_version": 1, "request_id": req["request_id"], "status": "absent", "reason": "worker-crash"}
                conn.sendall(json.dumps(parsed).encode("utf-8") + b"\n")
            finally:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                conn.close()

    def close(self):
        self._closed = True
        try:
            self.srv.close()
        except OSError:
            pass


def _minimal_pdf_with_text(text: str) -> bytes:
    esc = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 72 720 Td ({esc}) Tj ET".encode("utf-8")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("utf-8") + stream + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offs = [0]
    for o in objs:
        offs.append(len(out))
        out.extend(o)
    xref = len(out)
    out.extend(f"xref\n0 {len(offs)}\n0000000000 65535 f \n".encode("utf-8"))
    for off in offs[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("utf-8"))
    out.extend(f"trailer\n<< /Size {len(offs)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("utf-8"))
    return bytes(out)


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class DD4PostCommitDigestionLiveTests(_dd2_live.GovernorDocumentDoorLiveTests):
    test_streaming_propose_preview_commit_and_restart_and_janitor_rules = None
    test_retire_one_transaction_and_review_release_and_read_plane_revalidation = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            # GovernorDatabase's runner applied the registered 0023 and provision-documents-ingest.sql ran after it.
            cls.db.passwords[INGEST_LOGIN] = secrets.token_hex(16)
            cls.db._password(cls.psycopg.sql, INGEST_LOGIN)
            cls.ingest_conn = cls.db.login(INGEST_LOGIN, autocommit=False)
            cls.handles.append(cls.ingest_conn)
        except BaseException:
            cls.tearDownClass()
            raise

    def setUp(self):
        self.su.execute("DELETE FROM rb_jobs.jobs")
        super().setUp()
        self.proj_id = _dd2_live.gf.P
        self.store_proj_cid = self.store_cids[("project", _dd2_live.gf.P)]
        self.override_fn = None
        self.digest_srv = SubprocessDigestServer(Path(self.store_dir) / f"dig-{secrets.token_hex(4)}", override=lambda fd, req: self.override_fn(fd, req) if self.override_fn else None)
        self.addCleanup(self.digest_srv.close)
        self.digester_client = digester.DigesterClient(self.digest_srv.path, expected_supervisor_uid=os.geteuid())
        # every upload here is a project document whose digestion is the subject (S2 lifts the write-side rule only)
        self.lift_binary_rule()

    def _mint_doc_token(self, op="propose", sub="sub-A", **extra):
        return self.doc_wa(op=op, sub=sub, **extra)

    def _upload_and_commit(self, payload: bytes, media_type: str, filename: str) -> str:
        p_cid = self.cid("project", self.proj_id)
        r1 = self.put_doc_propose(payload, {"media_type": media_type, "target": {"kind": "compartment", "id": p_cid}, "original_filename": filename})
        self.assertEqual(r1.status_code, 200, r1.text)
        pid = r1.json()["proposal_id"]
        prev = self.preview(pid, status=200, assertion=self.doc_wa("preview", sub="sub-A"))   # knd=document (DD-2 r2)
        comm = self.call(
            "commit",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("commit", sub="sub-A"),
                "proposal_id": pid,
                "preview_digest": prev["preview_digest"],
            },
            status=200,
        )
        return comm["ref"]

    def test_live_digestion_as_relaybrain_ingest_quarantine_release_and_revalidation_drills(self):
        # Verify relaybrain_ingest has ZERO direct table grants on rb_documents.documents
        has_upd = self.su.execute(
            "SELECT has_table_privilege(%s, 'rb_documents.documents', 'UPDATE')", (INGEST_LOGIN,)
        ).fetchone()[0]
        self.assertFalse(has_upd)

        # 1. Text original indexed directly without derived .text head
        md_ref = self._upload_and_commit(b"# RelayBrain Design\nUniqueTokenAlphaBetaGamma in markdown.\n", "text/markdown", "design.md")
        worker = ingest.DocumentDigestWorker(
            self.ingest_conn,
            self.dep,
            cas_root=self.cas_root,
            digester_client=self.digester_client,
            free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
        )
        res1 = worker.cycle()
        self.assertEqual(res1["completed"], 1)
        md_row = self.su.execute(
            "SELECT digestion_state, derived_ref FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
            (self.dep, md_ref),
        ).fetchone()
        self.assertEqual((md_row[0], md_row[1]), ("done", None))

        # 2. Binary PDF -> derived .text head + lexical_chunks search + additive 'original' field + outside-anchor retire/pause revalidation
        pdf_bytes = _minimal_pdf_with_text("ZqxDocumentDoorSearchableToken")
        self.override_fn = lambda _fd, _req: {
            "status": "ok",
            "text": "ZqxDocumentDoorSearchableToken extracted cleanly from PDF.",
            "pages": 1,
            "word_count": 6,
            "enriched_by": "pypdfium2@5.14.0",
            "truncated": False,
        }
        pdf_ref = self._upload_and_commit(pdf_bytes, "application/pdf", "spec.pdf")
        worker.cycle()
        pdf_row = self.su.execute(
            "SELECT digestion_state, derived_ref, derived_sha256 FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
            (self.dep, pdf_ref),
        ).fetchone()
        self.assertEqual(pdf_row[0], "done")
        self.assertEqual(pdf_row[1], pdf_ref + ".text")

        # Direct lexical chunk search returns derived .text ref while live
        from psycopg_pool import ConnectionPool
        with ConnectionPool(self.db.dsn, min_size=1, max_size=2, open=True) as lpool:
            ldriver = lexical.LexicalDriver(self.dep, lpool)
            hits = ldriver.query("ZqxDocumentDoorSearchableToken", {self.store_proj_cid}, {"version": 2, "kinds": ["docs"]}, 10, time.monotonic() + 10)
            self.assertIn(pdf_ref + ".text", hits)

            # capability mode reads the live document: the search hit and both heads
            self.assertIn(pdf_ref + ".text", self._cap_search("ZqxDocumentDoorSearchableToken"))
            self.assertEqual(self._cap_head(pdf_ref).reference, pdf_ref)
            self.assertEqual(self._cap_head(pdf_ref + ".text").reference, pdf_ref + ".text")

            # Outside-anchor pause drill: raw lexical_chunks row still exists, but pausing original hides derived .text hit!
            self.su.execute("ALTER TABLE rb_documents.documents DISABLE TRIGGER USER")
            self.su.execute("UPDATE rb_documents.documents SET review_paused=true WHERE deployment_id=%s AND ref=%s", (self.dep, pdf_ref))
            self.su.execute("ALTER TABLE rb_documents.documents ENABLE TRIGGER USER")
            raw_cnt = self.su.execute(
                "SELECT count(*) FROM rb_lexical.lexical_chunks lc JOIN rb_content.revisions r ON r.deployment_id=lc.deployment_id AND r.id=lc.revision_id WHERE lc.deployment_id=%s AND r.ref=%s",
                (self.dep, pdf_ref + ".text"),
            ).fetchone()[0]
            self.assertGreater(raw_cnt, 0)
            self.assertEqual(
                ldriver.query("ZqxDocumentDoorSearchableToken", {self.store_proj_cid}, {"version": 2, "kinds": ["docs"]}, 10, time.monotonic() + 10),
                [],
            )
            # capability mode (the production read path) drops the paused document too: search hit and both heads
            self.assertEqual(self._cap_search("ZqxDocumentDoorSearchableToken"), [])
            self.assertIsNone(self._cap_head(pdf_ref))
            self.assertIsNone(self._cap_head(pdf_ref + ".text"))
            self.su.execute("ALTER TABLE rb_documents.documents DISABLE TRIGGER USER")
            self.su.execute("UPDATE rb_documents.documents SET review_paused=false WHERE deployment_id=%s AND ref=%s", (self.dep, pdf_ref))
            self.su.execute("ALTER TABLE rb_documents.documents ENABLE TRIGGER USER")

        # 3. Secret hit in extracted PDF -> quarantined WITHOUT storing derived text, review_paused=True; then owner review-release -> published!
        secret_extracted = "Benign header\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz123456\n"
        secret_sha = hashlib.sha256(secret_extracted.encode("utf-8")).hexdigest()
        self.override_fn = lambda _fd, _req: {
            "status": "ok",
            "text": secret_extracted,
            "pages": 2,
            "word_count": 5,
            "enriched_by": "pypdfium2@5.14.0",
            "truncated": False,
        }
        q_ref = self._upload_and_commit(_minimal_pdf_with_text("Benign Sample"), "application/pdf", "quarantine.pdf")
        worker.cycle()
        q_row = self.su.execute(
            "SELECT digestion_state, review_paused, quarantine_sha256, derived_ref FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
            (self.dep, q_ref),
        ).fetchone()
        self.assertEqual(q_row, ("quarantined", True, secret_sha, None))
        self.assertFalse(cas_files.cas_path(self.cas_root, secret_sha).exists())
        # the quarantine paused the original: the production (capability-mode) get answers as for an absent reference
        self.assertIsNone(self._cap_head(q_ref))

        # Owner review-release via Governor (session + rel=True)
        rel_prop = self.call(
            "propose",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("propose", sub="sub-A", rel=True, via="session"),
                "kind": "document",
                "action": "review-release",
                "ref": q_ref,
            },
            status=200,
        )
        rel_prev = self.preview(rel_prop["proposal_id"], status=200, assertion=self.doc_wa("preview", sub="sub-A"))
        self.call(
            "commit",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("commit", sub="sub-A", via="session"),
                "proposal_id": rel_prop["proposal_id"],
                "preview_digest": rel_prev["preview_digest"],
            },
            status=200,
        )

        # Re-run digestion: sha256 matches released_sha256 -> published!
        worker.cycle()
        q_after = self.su.execute(
            "SELECT digestion_state, review_paused, derived_ref, derived_sha256 FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
            (self.dep, q_ref),
        ).fetchone()
        self.assertEqual(q_after, ("done", False, q_ref + ".text", secret_sha))
        self.assertTrue(cas_files.cas_path(self.cas_root, secret_sha).is_file())
        self.assertEqual(self._cap_head(q_ref).reference, q_ref)

    # ---- capability-mode reads (the production path: a native login bound to (deployment, chain)) ----------------

    def _capability(self):
        if getattr(self, "_cap", None) is None:
            from psycopg_pool import ConnectionPool
            from support import vector_fixture as vf
            self.db.passwords.setdefault(NATIVE_LOGIN, secrets.token_hex(16))
            self.db._password(self.psycopg.sql, NATIVE_LOGIN)
            chain = vf.bind_native(self.su, self.dep, NATIVE_LOGIN)
            pool = ConnectionPool(self.db.login_conninfo(NATIVE_LOGIN), min_size=1, max_size=2, open=True, timeout=10)
            self.addCleanup(pool.close)
            self._cap = (chain, pool)
        return self._cap

    def _cap_search(self, word):
        chain, pool = self._capability()
        return lexical.LexicalDriver(self.dep, pool, chain=chain).query(
            word, {self.store_proj_cid}, {"version": 2, "kinds": ["docs"]}, 10, time.monotonic() + 10)

    def _cap_head(self, ref):
        from relaybrain.foundation.postgres import final_access, native_repository
        chain, pool = self._capability()
        with pool.connection() as connection:
            with connection.transaction():
                return final_access._head(connection.cursor(), self.dep, ref, native_repository.NativeRepository(self.dep, chain))


    # ---- round 2 (B2): one job per document, one lease per document ----------------------------------------------------

    def _worker(self, **kw):
        return ingest.DocumentDigestWorker(self.ingest_conn, self.dep, cas_root=self.cas_root, digester_client=self.digester_client,
                                           free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024, **kw)

    def _jobs_due_now(self):
        self.su.execute("UPDATE rb_jobs.jobs SET next_attempt_at=clock_timestamp() WHERE state='ready'")

    def _job(self, ref):
        return self.su.execute(
            "SELECT j.state, j.attempts, j.max_attempts FROM rb_jobs.jobs j JOIN rb_jobs.outbox o ON o.id=j.outbox_id"
            " WHERE o.effect_kind=%s", (ingest.document_digest_kind(self.dep, ref),)).fetchall()

    def _state(self, ref):
        return self.su.execute("SELECT digestion_state FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
                               (self.dep, ref)).fetchone()[0]

    def test_live_jobs_are_bound_to_their_documents_and_a_poison_document_dead_marks_only_itself(self):
        calls = []

        def answer(fd, _req):
            data = os.pread(fd, 1 << 20, 0)
            calls.append(b"PoisonToken" in data)
            if b"PoisonToken" in data:
                return {"status": "busy"}                             # transient: DigesterBusyError, counts an attempt
            return {"status": "ok", "text": "GoodTokenText extracted cleanly.", "pages": 1, "word_count": 4,
                    "enriched_by": "pypdfium2@5.14.0", "truncated": False}

        self.override_fn = answer
        poison = self._upload_and_commit(_minimal_pdf_with_text("PoisonToken"), "application/pdf", "poison.pdf")
        good = self._upload_and_commit(_minimal_pdf_with_text("GoodToken"), "application/pdf", "good.pdf")
        outbox = sorted(r[0] for r in self.su.execute("SELECT effect_kind FROM rb_jobs.outbox").fetchall())
        self.assertEqual(outbox, sorted([ingest.document_digest_kind(self.dep, poison), ingest.document_digest_kind(self.dep, good)]))
        worker = self._worker()
        for _ in range(5):
            worker.cycle()
            self._jobs_due_now()
        self.assertEqual(self._state(poison), "absent:dead")
        self.assertEqual(self._state(good), "done")
        self.assertEqual(self._job(poison), [("dead", 3, 3)])
        self.assertEqual(self._job(good), [("done", 0, 3)])
        self.assertEqual(calls.count(True), 3, "three digests of the poison document, all on its own job")
        self.assertEqual(calls.count(False), 1)

    def test_live_a_document_another_lease_holds_is_deferred_and_never_digested_twice(self):
        calls = []
        self.override_fn = lambda fd, _req: (calls.append(1), {"status": "ok", "text": "LockedTokenText.", "pages": 1,
                                                                "word_count": 1, "enriched_by": "pypdfium2@5.14.0",
                                                                "truncated": False})[1]
        ref = self._upload_and_commit(_minimal_pdf_with_text("LockedToken"), "application/pdf", "locked.pdf")
        other = self.db.connect(autocommit=True)          # another session (another worker process) holds the document
        self.addCleanup(other.close)
        key = ingest.document_lock_key(self.dep, ref)
        other.execute("SELECT pg_advisory_lock(%s)", (key,))
        first, second = self._worker(owner="worker-1"), self._worker(owner="worker-2")
        res1, res2 = first.cycle(), second.cycle()
        self.assertEqual(res1["outcomes"], [(ref, "deferred")])
        self.assertEqual(res2["claimed"], 0, "the deferred job is not due yet")
        self.assertEqual(calls, [])
        self.assertEqual(self._state(ref), "queued")
        self.assertEqual(self._job(ref), [("ready", 0, 3)], "deferral counts no attempt")
        other.execute("SELECT pg_advisory_unlock(%s)", (key,))
        self._jobs_due_now()
        res3 = second.cycle()
        self.assertEqual(res3["outcomes"], [(ref, "done")])
        self.assertEqual(len(calls), 1)
        # a second job for the same (now finished) document is a no-op: the door and the candidate read agree
        with self.ingest_conn.transaction():
            ingest.enqueue_document_digest(self._tx_of(self.ingest_conn), self.dep, ref)
        res4 = first.cycle()
        self.assertEqual(res4["outcomes"], [(ref, "noop")])
        self.assertEqual(len(calls), 1)
        self.assertTrue(other.execute("SELECT pg_try_advisory_lock(%s)", (key,)).fetchone()[0], "the worker released the lock")
        other.execute("SELECT pg_advisory_unlock(%s)", (key,))

    def _tx_of(self, connection):
        from relaybrain.foundation.postgres.transaction_bridge import SETUP, _Transaction
        cursor = connection.cursor()
        for statement in SETUP:
            cursor.execute(statement)
        return _Transaction(cursor)

    # ---- round 2 (B3): the production entrypoint embeds derived text ------------------------------------------------------

    def test_zz_live_runtime_entrypoint_chunks_keyword_indexes_and_embeds_derived_text(self):
        from relaybrain import runtime_pg_ingest
        from relaybrain.foundation import chunker, egress, embedding_models, parser
        from relaybrain.foundation.postgres import deployment_config, provider_registry
        dims = 8
        secret_ref = "secret-ref:stub/dd4-ingest"
        token = secrets.token_hex(12)
        work = Path(self.store_dir) / ("rt-" + secrets.token_hex(4))
        work.mkdir()
        authority = Authority(str(work), "dd4")
        server = StubEmbeddingServer(authority, dimensions=dims)
        server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        self.addCleanup(self._drop_generation_head)

        # an active generation, created and flipped by the code under test from a REGISTERED provider configuration
        login = self.db.login(INGEST_LOGIN, autocommit=False)
        self.addCleanup(login.close)
        config = embedder.build_config(
            embedder.EMBEDDINGGEMMA2, provider_id="stub-embeddings", endpoint_identity=server.base, model_id="stub-model",
            model_revision="rev1", dimensions=dims, secret_ref=secret_ref, tokenizer="stub-tokenizer", tokenizer_version="1",
            normalization="none", timeout_ms=5000, retry_budget=0, batch_size=4, concurrency=1,
            egress_policy="explicit-approved", activation="fixture")
        with login.transaction():
            ref_cfg = provider_registry.register(self._tx_of(login), self.dep, config)
        spec = {"id": str(uuid.uuid4()), "parser_spec": parser.PARSER_SPEC, "chunker_spec": chunker.CHUNKER_SPEC,
                "provider_config_id": ref_cfg.config_digest, "embedding_fingerprint": ref_cfg.fingerprint,
                "dimensions": dims, "metric": "cosine"}
        act = reembedding.OperatorAct("operator-a", egress.probe_disclosure(config))
        with login.transaction():
            generation = reembedding.begin(self._tx_of(login), self.dep, spec, act)
        writer = blobstore.CasWriter(self.cas_root)
        run = reembedding.Reembedding(login, self.dep, generation.id, templates=embedder.EMBEDDINGGEMMA2, cas_writer=writer,
                                      resolve_secret=lambda r: token, reader=self, blobs=reembedding.CasBlobs(writer),
                                      context=embedder.tls_context(ca_file=authority.ca_file), sleep=lambda s: None)
        run.prepare_index()
        self.assertTrue(run.run().complete)
        run.flip(0)

        # the production configuration file, with the embedding block, read by the production loader
        secret_file = work / "embed.secret"
        secret_file.write_text(token + "\n", encoding="utf-8")
        os.chmod(secret_file, 0o600)
        password_file = work / "ingest.pw"
        password_file.write_text("unused-by-this-test\n", encoding="utf-8")
        os.chmod(password_file, 0o600)
        cfg_path = work / "ingest.json"
        cfg_path.write_text(json.dumps({
            "schema_version": 1,
            "deployment": {"id": self.dep, "issuer": "https://core.example", "audience": "rb:test"},
            "database": {"host": "127.0.0.1", "hostaddr": "127.0.0.1", "port": 5432, "dbname": "relaybrain",
                         "sslrootcert_file": authority.ca_file},
            "login": {"user": INGEST_LOGIN, "password_file": str(password_file)},
            "cas": str(self.cas_root),
            "digester": {"socket": self.digest_srv.path, "uid": os.geteuid()},
            "embedding": {"model": embedding_models.EMBEDDINGGEMMA2_768, "secret_files": {secret_ref: str(secret_file)},
                          "ca_file": authority.ca_file},
        }), encoding="utf-8")
        cfg = deployment_config.load_ingest_config(str(cfg_path))
        worker = runtime_pg_ingest.build_worker(cfg, self.ingest_conn)
        worker.free_bytes_fn = lambda _p: 10 * 1024 * 1024 * 1024

        text = "\n\n".join("RuntimeEmbedToken paragraph %d %s" % (i, " ".join("w%dx%d" % (i, k) for k in range(40)))
                           for i in range(6))
        self.override_fn = lambda _fd, _req: {"status": "ok", "text": text, "pages": 2, "word_count": 250,
                                              "enriched_by": "pypdfium2@5.14.0", "truncated": False}
        ref = self._upload_and_commit(_minimal_pdf_with_text("RuntimeEmbedToken"), "application/pdf", "runtime.pdf")
        res = worker.cycle()
        self.assertEqual(res["outcomes"], [(ref, "done")], res)
        rev = self.su.execute("SELECT id FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s",
                              (self.dep, ref + ".text")).fetchone()[0]
        lexical_rows = self.su.execute("SELECT count(*) FROM rb_lexical.lexical_chunks WHERE deployment_id=%s AND revision_id=%s",
                                       (self.dep, rev)).fetchone()[0]
        chunk_rows = self.su.execute("SELECT count(*) FROM rb_model.chunks WHERE deployment_id=%s AND revision_id=%s"
                                     " AND generation_id=%s", (self.dep, rev, generation.id)).fetchone()[0]
        projections = self.su.execute("SELECT count(*), min(vector_dims(embedding)) FROM rb_model.projections WHERE deployment_id=%s"
                                      " AND revision_id=%s AND generation_id=%s", (self.dep, rev, generation.id)).fetchone()
        self.assertGreater(lexical_rows, 1)
        self.assertEqual(chunk_rows, lexical_rows, "every keyword-indexed chunk is a chunk row of the active generation")
        self.assertEqual(projections, (chunk_rows, dims), "every chunk row is embedded")
        self.assertTrue(server.requests, "the stub embedding server was called")
        self.assertTrue(all(r["headers"].get("Authorization") == "Bearer " + token for r in server.requests
                            if "headers" in r), "the configured secret file was used")

    def read(self, deployment_id, chunk):
        """The catch-up's ContentReader (no source generation here, so it is not expected to be called)."""
        row = self.su.execute("SELECT content_sha256 FROM rb_content.revisions WHERE deployment_id=%s AND id=%s",
                              (deployment_id, chunk.revision_id)).fetchone()
        return cas_files.cas_path(self.cas_root, row[0]).read_bytes()[chunk.start:chunk.end].decode("utf-8")

    def _drop_generation_head(self):
        self.su.execute("ALTER TABLE rb_model.generation_heads DISABLE TRIGGER USER")
        try:
            self.su.execute("DELETE FROM rb_model.generation_heads WHERE deployment_id=%s", (self.dep,))
        finally:
            self.su.execute("ALTER TABLE rb_model.generation_heads ENABLE TRIGGER USER")

if __name__ == "__main__":
    unittest.main()
