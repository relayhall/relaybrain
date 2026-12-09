"""Slice DD-4 unit and calibration tests: post-commit document digestion,
full-text secret pre-scan, quarantine without storing derived text, owner release re-run
with released_sha256 binding, free-space floor check, concurrent retire handling,
absent:<reason> states, text originals indexing without a .text head, additive 'original'
search field, runtime_pg_ingest configuration, and secret pre-scan calibration [f5ad47bb]."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from relaybrain import digester, ingest, parsers
from relaybrain.foundation import blobstore
from relaybrain.foundation.postgres import cas_files, deployment_config, final_access, lexical, vector_search


class StubDigesterClient:
    """DigesterClient double matching 9a3a767 DigesterClient.digest_fd(fd, media_type, *, ocr, timeout)."""

    def __init__(self, responses=()):
        self.responses = list(responses)
        self.calls: list[dict[str, object]] = []

    def digest_fd(self, fd: int, media_type: str, *, ocr: bool = True, timeout: float = 1800.0):
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        pos = os.lseek(fd, 0, os.SEEK_CUR)
        os.lseek(fd, 0, os.SEEK_SET)
        sample = os.read(fd, 4096)
        os.lseek(fd, pos, os.SEEK_SET)
        self.calls.append({"media_type": media_type, "ocr": ocr, "timeout": timeout, "flags": flags, "sample": sample})
        if not self.responses:
            return parsers.Derived(
                text="Clean extracted document text for indexing.",
                pages=2,
                word_count=6,
                enriched_by="pypdfium2@5.14.0",
                truncated=False,
            )
        nxt = self.responses.pop(0)
        if isinstance(nxt, BaseException):
            raise nxt
        if callable(nxt):
            return nxt()
        return nxt


class PayloadDigesterClient(StubDigesterClient):
    """Answers by the original's bytes, so the answer does not depend on the order jobs are claimed."""

    def __init__(self, by_payload, pages=1):
        super().__init__()
        self.by_payload = dict(by_payload)
        self.pages = pages

    def digest_fd(self, fd: int, media_type: str, *, ocr: bool = True, timeout: float = 1800.0):
        os.lseek(fd, 0, os.SEEK_SET)
        data = os.read(fd, 1 << 20)
        self.calls.append({"media_type": media_type, "payload": data})
        answer = self.by_payload[data]
        if isinstance(answer, BaseException):
            raise answer
        return parsers.Derived(text=answer, pages=self.pages, word_count=len(answer.split()), enriched_by="pypdfium2@5.14.0")


def _sql_error(code: str, message: str) -> Exception:
    err = RuntimeError(message)
    err.sqlstate = code  # type: ignore[attr-defined]
    return err


class SqlEmulatedCursor:
    def __init__(self, conn: "SqlEmulatedConnection"):
        self.conn = conn
        self._rows: list[dict[str, object]] = []
        self.description = ()

    def execute(self, sql: str, params=()):
        s = " ".join(sql.split())
        c = self.conn
        self._rows = []

        if s.startswith("SET "):
            return self
        if s.startswith("SELECT pg_advisory_xact_lock"):
            return self
        if s.startswith("SELECT pg_try_advisory_lock("):
            key = int(params[0])
            if key in c.foreign_locks:
                self._rows = [{"locked": False}]
            else:
                c.held_locks.add(key)
                self._rows = [{"locked": True}]
            return self
        if s.startswith("SELECT pg_advisory_unlock("):
            key = int(params[0])
            self._rows = [{"unlocked": key in c.held_locks}]
            c.held_locks.discard(key)
            return self
        if s.startswith("SELECT pg_current_xact_id()"):
            self._rows = [{"xact": "1"}]
            return self
        if "FROM rb_model.processing_generations" in s:
            self._rows = [dict(g) for g in c.generations]
            return self
        if "FROM rb_jobs.outbox o" in s and "LEFT JOIN rb_jobs.jobs j" in s:
            eff, plen, prefix = params
            for oid, orow in sorted(c.outbox.items(), key=lambda kv: kv[1]["seq"]):
                ek = orow["effect_kind"]
                if (ek == eff or ek[:plen] == prefix) and oid not in c.jobs_by_outbox:
                    self._rows.append({"id": oid})
            return self
        if s.startswith("SELECT 1 AS open FROM rb_jobs.jobs j JOIN rb_jobs.outbox o"):
            (kind,) = params
            for jrow in c.jobs.values():
                if jrow["effect_kind"] == kind and jrow["state"] in ("ready", "leased"):
                    self._rows = [{"open": 1}]
                    break
            return self
        if s.startswith("UPDATE rb_jobs.jobs SET state='ready', lease_owner=NULL"):
            _secs, jid, owner, epoch = params[0], str(params[1]), str(params[2]), int(params[3])
            jrow = c.jobs.get(jid)
            if jrow and jrow["state"] == "leased" and jrow["lease_owner"] == owner and jrow["lease_epoch"] == epoch:
                jrow["state"] = "ready"
                jrow["lease_owner"] = None
                c.deferred.append(jid)
                self._rows = [{"id": jid}]
            return self
        if s.startswith("INSERT INTO rb_jobs.outbox"):
            oid, ek = str(params[0]), str(params[1])
            if oid not in c.outbox:
                c.outbox[oid] = {"id": oid, "effect_kind": ek, "seq": len(c.outbox)}
                self._rows = [{"id": oid}]
            return self
        if s.startswith("INSERT INTO rb_jobs.jobs"):
            jid, oid, max_att = str(params[0]), str(params[1]), int(params[2])
            if oid not in c.jobs_by_outbox:
                jrow = {
                    "id": jid,
                    "outbox_id": oid,
                    "effect_kind": c.outbox[oid]["effect_kind"],
                    "state": "ready",
                    "lease_owner": None,
                    "lease_epoch": 0,
                    "attempts": 0,
                    "max_attempts": max_att,
                }
                c.jobs[jid] = jrow
                c.jobs_by_outbox[oid] = jid
                self._rows = [{"id": jid}]
            return self
        if "WITH claimable AS" in s and "UPDATE rb_jobs.jobs j SET state='leased'" in s:
            _plen, pfx, limit, owner, _secs = int(params[0]), str(params[1]), int(params[2]), str(params[3]), params[4]
            for jid, jrow in list(c.jobs.items()):
                if len(self._rows) >= limit:
                    break
                if jrow["state"] == "ready" and jrow["effect_kind"].startswith(pfx) and jrow["attempts"] < jrow["max_attempts"]:
                    jrow["state"] = "leased"
                    jrow["lease_owner"] = owner
                    jrow["lease_epoch"] += 1
                    self._rows.append({
                        "id": jid,
                        "outbox_id": jrow["outbox_id"],
                        "lease_epoch": jrow["lease_epoch"],
                        "attempts": jrow["attempts"],
                        "max_attempts": jrow["max_attempts"],
                        "effect_kind": jrow["effect_kind"],
                    })
            return self
        if s.startswith("UPDATE rb_jobs.jobs SET state='done'"):
            jid, owner, epoch = str(params[0]), str(params[1]), int(params[2])
            jrow = c.jobs.get(jid)
            if jrow and jrow["state"] == "leased" and jrow["lease_owner"] == owner and jrow["lease_epoch"] == epoch:
                jrow["state"] = "done"
                self._rows = [{"id": jid}]
            return self
        if s.startswith("UPDATE rb_jobs.jobs SET attempts=attempts+1"):
            jid, owner, epoch = str(params[1]), str(params[2]), int(params[3])
            jrow = c.jobs.get(jid)
            if jrow and jrow["state"] == "leased" and jrow["lease_owner"] == owner and jrow["lease_epoch"] == epoch:
                jrow["attempts"] += 1
                jrow["state"] = "dead" if jrow["attempts"] >= jrow["max_attempts"] else "ready"
                jrow["lease_owner"] = None
                self._rows = [{"id": jid, "attempts": jrow["attempts"], "state": jrow["state"]}]
            return self
        if "FROM rb_documents.ingest_candidates(" in s:
            dep, want = str(params[0]), params[1]
            for ref, d in sorted(c.documents.items()):
                h = c.heads.get(ref)
                if want is not None and ref != want:
                    continue
                if d["deployment_id"] != dep or d["tombstoned"] or d["erased"] or h is None or h["tombstoned"]:
                    continue
                if c.is_candidate(d):
                    self._rows.append({
                        "ref": ref,
                        "compartment_id": d["compartment_id"],
                        "content_sha256": h["content_sha256"],
                        "title": h["title"],
                        "byte_length": d["byte_length"],
                        "media_type": d["media_type"],
                        "page_count": d["page_count"],
                        "digestion_state": d["digestion_state"],
                        "review_paused": d["review_paused"],
                        "quarantine_sha256": d["quarantine_sha256"],
                        "released_sha256": d["released_sha256"],
                    })
            return self
        if "SELECT rb_documents.admit_derived_head(" in s:
            dep, derived_ref, cid = str(params[0]), str(params[1]), str(params[2])
            orig_ref = derived_ref[:-5] if derived_ref.endswith(".text") else derived_ref
            if c.concurrent_retire_on_publish and orig_ref in c.documents:
                c.documents[orig_ref]["tombstoned"] = True
                c.heads[orig_ref]["tombstoned"] = True
            d = c.documents.get(orig_ref)
            h = c.heads.get(orig_ref)
            admitted = bool(
                d and h and d["deployment_id"] == dep and d["compartment_id"] == cid and h["compartment_id"] == cid
                and not d["tombstoned"] and not d["review_paused"] and not d["erased"] and not h["tombstoned"]
            )
            self._rows = [{"admitted": admitted}]
            return self
        if "SELECT rb_documents.record_digestion(" in s:
            (dep, ref, state, paused, qsha, qlen, dref, dsha, enriched, pages) = params
            if c.concurrent_retire_on_publish and ref in c.documents and state == "done":
                c.documents[ref]["tombstoned"] = True
                c.heads[ref]["tombstoned"] = True
            d = c.documents.get(ref)
            h = c.heads.get(ref)
            if state != "done" and (dref is not None or dsha is not None):
                raise _sql_error("23514", "only a done binary original carries a derived head")
            if d is None or h is None or d["tombstoned"] or d["erased"] or h["tombstoned"]:
                self._rows = [{"recorded": False}]
                return self
            if d["review_paused"] and not paused:
                raise _sql_error("42501", "ingest never lifts a review pause")
            if not c.is_candidate(d):
                self._rows = [{"recorded": False}]
                return self
            if state == "done" and d["released_sha256"] is not None:
                published = h["content_sha256"] if d["media_type"] in ingest.TEXT_ORIGINAL_MEDIA_TYPES else dsha
                if published != d["released_sha256"]:
                    raise _sql_error("23514", "a released re-run publishes only the released text")
            c.recorded.append((ref, state))
            d.update({
                "digestion_state": state,
                "review_paused": bool(paused),
                "quarantine_sha256": qsha,
                "quarantine_length": qlen,
                "derived_ref": dref,
                "derived_sha256": dsha,
                "enriched_by": enriched,
                "page_count": pages if pages is not None else d["page_count"],
            })
            self._rows = [{"recorded": True}]
            return self
        if s.startswith("SELECT digest,byte_length,media_type FROM rb_content.objects"):
            digest = str(params[0])
            if digest in c.objects:
                self._rows = [dict(c.objects[digest])]
            return self
        if s.startswith("SELECT publication_version, content_sha256 FROM rb_publication.heads"):
            dep, ref = str(params[0]), str(params[1])
            h = c.heads.get(ref)
            if h and h["deployment_id"] == dep:
                self._rows = [{"publication_version": h["publication_version"], "content_sha256": h["content_sha256"]}]
            return self
        if s.startswith("SELECT 1 AS present FROM rb_content.objects"):
            digest = str(params[0])
            if digest in c.objects:
                self._rows = [{"present": 1}]
            return self
        if s.startswith("INSERT INTO rb_content.objects"):
            digest, blen, mtype = str(params[0]), int(params[1]), str(params[2])
            if digest not in c.objects:
                c.objects[digest] = {"digest": digest, "byte_length": blen, "media_type": mtype}
                self._rows = [{"digest": digest}]
            return self
        if "FROM rb_model.generation_heads" in s or "FROM rb_model.processing_generations" in s:
            self._rows = []
            return self
        if s.startswith("INSERT INTO rb_publication.heads"):
            dep, ref, cid, sha, blen, title = str(params[0]), str(params[1]), str(params[2]), str(params[3]), int(params[4]), str(params[5])
            orig_ref = ref[:-5] if ref.endswith(".text") else ref
            d = c.documents.get(orig_ref)
            if d is None or d["tombstoned"] or d["review_paused"] or d["erased"]:
                err = RuntimeError("derived document head requires a live released original in the same compartment")
                err.sqlstate = "42501"  # type: ignore[attr-defined]
                raise err
            if ref not in c.heads:
                c.heads[ref] = {
                    "deployment_id": dep,
                    "ref": ref,
                    "compartment_id": cid,
                    "content_sha256": sha,
                    "byte_length": blen,
                    "title": title,
                    "kind": "docs",
                    "category": "relaybrain:document-text",
                    "publication_version": 1,
                    "tombstoned": False,
                }
                self._rows = [{"publication_version": 1}]
            return self
        if s.startswith("SELECT id, content_sha256 FROM rb_content.revisions"):
            dep, ref = str(params[0]), str(params[1])
            for rev in c.revisions:
                if rev["deployment_id"] == dep and rev["ref"] == ref and rev["publication_version"] == 1:
                    self._rows = [{"id": rev["id"], "content_sha256": rev["content_sha256"]}]
                    break
            return self
        if s.startswith("SELECT deployment_id,id,ref,publication_version,content_sha256 FROM rb_content.revisions"):
            dep, rev_id = str(params[0]), str(params[1])
            for rev in c.revisions:
                if rev["deployment_id"] == dep and rev["id"] == rev_id:
                    self._rows = [dict(rev)]
                    break
            return self
        if s.startswith("INSERT INTO rb_content.revisions"):
            dep, rev_id, ref, ver, sha = str(params[0]), str(params[1]), str(params[2]), int(params[3]), str(params[4])
            for existing in c.revisions:
                if existing["deployment_id"] == dep and existing["id"] == rev_id:
                    return self
            rev = {"deployment_id": dep, "id": rev_id, "ref": ref, "publication_version": ver, "content_sha256": sha}
            c.revisions.append(rev)
            self._rows = [{"id": rev_id}]
            return self
        if s.startswith("INSERT INTO rb_lexical.lexical_chunks"):
            c.lexical_chunks.append({"revision_id": str(params[1]), "ordinal": int(params[2]), "text": str(params[6])})
            return self
        raise AssertionError(f"Unhandled SQL in SqlEmulatedCursor: {s}")

    def fetchone(self):
        if not self._rows:
            return None
        row = self._rows.pop(0)
        from types import SimpleNamespace
        self.description = tuple(SimpleNamespace(name=str(k)) for k in row.keys())
        return row

    def fetchall(self):
        out = list(self._rows)
        self._rows.clear()
        return out


class _TxCtx:
    def __init__(self, conn: "SqlEmulatedConnection"):
        self.conn = conn
        self.snap = None

    def __enter__(self):
        import copy
        self.snap = copy.deepcopy((
            self.conn.documents,
            self.conn.heads,
            self.conn.objects,
            self.conn.revisions,
            self.conn.lexical_chunks,
            self.conn.outbox,
            self.conn.jobs,
            self.conn.jobs_by_outbox,
        ))
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None and self.snap is not None:
            (
                self.conn.documents,
                self.conn.heads,
                self.conn.objects,
                self.conn.revisions,
                self.conn.lexical_chunks,
                self.conn.outbox,
                self.conn.jobs,
                self.conn.jobs_by_outbox,
            ) = self.snap
        return False


class SqlEmulatedConnection:
    """In-memory connection speaking the exact SQL statements DocumentDigestWorker executes."""

    def __init__(self, cas_root: Path, deployment_id: str | None = None):
        self.cas_root = cas_root
        self.deployment_id = deployment_id or str(uuid.uuid4())
        self.documents: dict[str, dict[str, object]] = {}
        self.heads: dict[str, dict[str, object]] = {}
        self.objects: dict[str, dict[str, object]] = {}
        self.revisions: list[dict[str, object]] = []
        self.lexical_chunks: list[dict[str, object]] = []
        self.outbox: dict[str, dict[str, object]] = {}
        self.jobs: dict[str, dict[str, object]] = {}
        self.jobs_by_outbox: dict[str, str] = {}
        self.concurrent_retire_on_publish: bool = False
        self.held_locks: set[int] = set()
        self.foreign_locks: set[int] = set()     # advisory locks another session holds
        self.deferred: list[str] = []
        self.recorded: list[tuple[str, str]] = []
        self.generations: list[dict[str, object]] = []

    @staticmethod
    def is_candidate(d: dict[str, object]) -> bool:
        """The 0023 candidate predicate (ingest_candidates and record_digestion's precondition)."""
        return not d["review_paused"] and (
            d["digestion_state"] == "queued"
            or (d["digestion_state"] == "quarantined" and d["released_sha256"] is not None)
        )

    def transaction(self):
        return _TxCtx(self)

    def cursor(self):
        return SqlEmulatedCursor(self)

    def seed_document(
        self,
        *,
        payload: bytes = b"%PDF-1.4\nminimal pdf",
        media_type: str = "application/pdf",
        digestion_state: str = "queued",
        review_paused: bool = False,
        quarantine_sha256: str | None = None,
        quarantine_length: int | None = None,
        released_sha256: str | None = None,
        tombstoned: bool = False,
    ) -> str:
        sha = hashlib.sha256(payload).hexdigest()
        ref = "doc/" + os.urandom(16).hex()
        cid = str(uuid.uuid4())
        p = cas_files.cas_path(self.cas_root, sha)
        p.parent.mkdir(parents=True, exist_ok=True)
        if not p.exists():
            p.write_bytes(payload)
            os.chmod(p, 0o400)
        self.objects[sha] = {"digest": sha, "byte_length": len(payload), "media_type": media_type}
        self.heads[ref] = {
            "deployment_id": self.deployment_id,
            "ref": ref,
            "compartment_id": cid,
            "content_sha256": sha,
            "byte_length": len(payload),
            "title": "seed.pdf",
            "kind": "docs",
            "category": "relaybrain:document",
            "publication_version": 1,
            "tombstoned": tombstoned,
        }
        rev_id = str(uuid.uuid4())
        self.revisions.append({
            "deployment_id": self.deployment_id,
            "id": rev_id,
            "ref": ref,
            "publication_version": 1,
            "content_sha256": sha,
        })
        self.documents[ref] = {
            "deployment_id": self.deployment_id,
            "ref": ref,
            "compartment_id": cid,
            "media_type": media_type,
            "byte_length": len(payload),
            "page_count": None,
            "original_filename": "seed.pdf",
            "digestion_state": digestion_state,
            "review_paused": review_paused,
            "quarantine_sha256": quarantine_sha256,
            "quarantine_length": quarantine_length,
            "released_sha256": released_sha256,
            "derived_ref": None,
            "derived_sha256": None,
            "enriched_by": None,
            "tombstoned": tombstoned,
            "erased": False,
        }
        oid = str(uuid.uuid4())
        self.outbox[oid] = {"id": oid, "effect_kind": ingest.document_digest_kind(self.deployment_id, ref), "seq": len(self.outbox)}
        return ref


class DD4PostCommitDigestionUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cas_root = Path(self.tmp.name) / "cas"
        self.cas_root.mkdir(parents=True, exist_ok=True)

    def test_binary_digestion_publishes_derived_head_and_truncates_utf8_at_16_mib(self):
        conn = SqlEmulatedConnection(self.cas_root)
        ref = conn.seed_document()
        # Construct 16 MiB + 10 bytes with a multi-byte character straddling the 16 MiB boundary
        prefix = "a" * (16 * 1024 * 1024 - 2)
        over_text = prefix + "\u20ac" * 4
        client = StubDigesterClient([
            parsers.Derived(text=over_text, pages=7, word_count=10, enriched_by="pypdfium2@5.14.0", truncated=False)
        ])
        worker = ingest.DocumentDigestWorker(
            conn,
            conn.deployment_id,
            cas_root=self.cas_root,
            digester_client=client,
            free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
        )
        res = worker.cycle()
        self.assertEqual(res["completed"], 1)
        doc = conn.documents[ref]
        self.assertEqual(doc["digestion_state"], "done")
        self.assertEqual(doc["derived_ref"], ref + ".text")
        self.assertIn("truncated=true", doc["enriched_by"])
        dsha = doc["derived_sha256"]
        self.assertIsNotNone(dsha)
        cpath = cas_files.cas_path(self.cas_root, dsha)
        self.assertTrue(cpath.is_file())
        self.assertEqual(len(cpath.read_bytes()), 16 * 1024 * 1024 - 2)
        self.assertIn(ref + ".text", conn.heads)
        self.assertGreater(len(conn.lexical_chunks), 0)

    def test_text_original_indexes_without_creating_derived_head(self):
        conn = SqlEmulatedConnection(self.cas_root)
        ref = conn.seed_document(payload=b"# Architecture\nPlain markdown body for chunk indexing.\n", media_type="text/markdown")
        client = StubDigesterClient()
        worker = ingest.DocumentDigestWorker(
            conn,
            conn.deployment_id,
            cas_root=self.cas_root,
            digester_client=client,
            free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
        )
        worker.cycle()
        self.assertEqual(client.calls, [])
        doc = conn.documents[ref]
        self.assertEqual(doc["digestion_state"], "done")
        self.assertIsNone(doc["derived_ref"])
        self.assertIsNone(doc["derived_sha256"])
        self.assertNotIn(ref + ".text", conn.heads)
        self.assertGreater(len(conn.lexical_chunks), 0)

    def test_secret_hit_quarantines_without_storing_text_and_sets_review_paused(self):
        conn = SqlEmulatedConnection(self.cas_root)
        ref = conn.seed_document()
        secret_text = ("Benign paragraph.\n" * 300) + "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456\n"
        secret_bytes = secret_text.encode("utf-8")
        secret_sha = hashlib.sha256(secret_bytes).hexdigest()
        client = StubDigesterClient([
            parsers.Derived(text=secret_text, pages=3, word_count=605, enriched_by="pypdfium2@5.14.0")
        ])
        worker = ingest.DocumentDigestWorker(
            conn,
            conn.deployment_id,
            cas_root=self.cas_root,
            digester_client=client,
            free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
        )
        worker.cycle()
        doc = conn.documents[ref]
        self.assertEqual(doc["digestion_state"], "quarantined")
        self.assertTrue(doc["review_paused"])
        self.assertEqual(doc["quarantine_sha256"], secret_sha)
        self.assertEqual(doc["quarantine_length"], len(secret_bytes))
        self.assertIsNone(doc["derived_ref"])
        self.assertIsNone(doc["derived_sha256"])
        self.assertFalse(cas_files.cas_path(self.cas_root, secret_sha).exists())
        self.assertNotIn(secret_sha, conn.objects)
        self.assertNotIn(ref + ".text", conn.heads)
        self.assertEqual(conn.lexical_chunks, [])

    def test_aws_access_key_and_low_entropy_github_token_quarantine_derived_and_text_original(self):
        for label, secret_text in (
            ("aws-derived", "Extracted PDF page\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"),
            ("gh-low-entropy-derived", "Token\nghp_" + "a" * 36 + "\n"),
        ):
            with self.subTest(label=label):
                conn = SqlEmulatedConnection(self.cas_root)
                ref = conn.seed_document()
                secret_sha = hashlib.sha256(secret_text.encode("utf-8")).hexdigest()
                client = StubDigesterClient([
                    parsers.Derived(text=secret_text, pages=1, word_count=4, enriched_by="pypdfium2@5.14.0")
                ])
                worker = self._worker(conn, client)
                worker.cycle()
                doc = conn.documents[ref]
                self.assertEqual(doc["digestion_state"], "quarantined")
                self.assertTrue(doc["review_paused"])
                self.assertEqual(doc["quarantine_sha256"], secret_sha)
                self.assertIsNone(doc["derived_ref"])
                self.assertEqual(conn.lexical_chunks, [])

        for label, payload_text in (
            ("aws-text-orig", "AWS_ACCESS_KEY_ID=ASIAIOSFODNN7EXAMPLE\n"),
            ("gh-low-entropy-text-orig", "gho_" + "b" * 36 + "\n"),
        ):
            with self.subTest(label=label):
                conn = SqlEmulatedConnection(self.cas_root)
                raw = payload_text.encode("utf-8")
                orig_sha = hashlib.sha256(raw).hexdigest()
                ref = conn.seed_document(payload=raw, media_type="text/plain")
                worker = self._worker(conn, StubDigesterClient([]))
                worker.cycle()
                doc = conn.documents[ref]
                self.assertEqual(doc["digestion_state"], "quarantined")
                self.assertTrue(doc["review_paused"])
                self.assertEqual(doc["quarantine_sha256"], orig_sha)
                self.assertEqual(conn.lexical_chunks, [])

    def test_release_rerun_publishes_when_sha256_matches_released_sha256_and_requarantines_on_mismatch(self):
        conn = SqlEmulatedConnection(self.cas_root)
        secret_text_1 = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n"
        sha_1 = hashlib.sha256(secret_text_1.encode("utf-8")).hexdigest()
        released = dict(
            digestion_state="quarantined",
            review_paused=False,
            quarantine_sha256=sha_1,
            quarantine_length=len(secret_text_1.encode("utf-8")),
            released_sha256=sha_1,
        )
        ref1 = conn.seed_document(payload=b"%PDF-1.4\none", **released)
        # Second doc: the re-run yields DIFFERENT output (clean, no secret) than released_sha256 -> quarantined again
        # with its new commitment (design 7.5), never published.
        clean_text_2 = "A clean but different extraction.\n"
        sha_2 = hashlib.sha256(clean_text_2.encode("utf-8")).hexdigest()
        ref2 = conn.seed_document(payload=b"%PDF-1.4\ntwo", **released)
        client = PayloadDigesterClient({b"%PDF-1.4\none": secret_text_1, b"%PDF-1.4\ntwo": clean_text_2})
        worker = ingest.DocumentDigestWorker(
            conn,
            conn.deployment_id,
            cas_root=self.cas_root,
            digester_client=client,
            free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
        )
        worker.cycle()
        self.assertEqual(conn.documents[ref1]["digestion_state"], "done")
        self.assertFalse(conn.documents[ref1]["review_paused"])
        self.assertEqual(conn.documents[ref1]["derived_sha256"], sha_1)
        self.assertIn(ref1 + ".text", conn.heads)

        self.assertEqual(conn.documents[ref2]["digestion_state"], "quarantined")
        self.assertTrue(conn.documents[ref2]["review_paused"])
        self.assertEqual(conn.documents[ref2]["quarantine_sha256"], sha_2)
        self.assertIsNone(conn.documents[ref2]["derived_ref"])
        self.assertNotIn(ref2 + ".text", conn.heads)
        self.assertFalse(cas_files.cas_path(self.cas_root, sha_2).exists())

    def test_free_space_floor_refuses_derived_write_and_marks_absent_store_full(self):
        conn = SqlEmulatedConnection(self.cas_root)
        ref = conn.seed_document()
        text = "Extracted text blocked by free-space floor."
        sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
        settings = ingest.DocumentsDigestSettings(min_free_bytes=2 * 1024 * 1024 * 1024)
        worker = ingest.DocumentDigestWorker(
            conn,
            conn.deployment_id,
            cas_root=self.cas_root,
            digester_client=StubDigesterClient([parsers.Derived(text=text, pages=1, word_count=6, enriched_by="pypdfium2@5.14.0")]),
            config=settings,
            free_bytes_fn=lambda _p: settings.min_free_bytes + 5,
        )
        worker.cycle()
        doc = conn.documents[ref]
        self.assertEqual(doc["digestion_state"], "absent:store-full")
        self.assertIsNone(doc["derived_ref"])
        self.assertFalse(cas_files.cas_path(self.cas_root, sha).exists())
        self.assertNotIn(ref + ".text", conn.heads)

    def test_concurrent_retire_during_digest_writes_no_derived_head_or_cas_orphan(self):
        conn = SqlEmulatedConnection(self.cas_root)
        conn.concurrent_retire_on_publish = True
        ref = conn.seed_document()
        text = "Extracted text racing with retire."
        sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
        worker = ingest.DocumentDigestWorker(
            conn,
            conn.deployment_id,
            cas_root=self.cas_root,
            digester_client=StubDigesterClient([parsers.Derived(text=text, pages=1, word_count=5, enriched_by="pypdfium2@5.14.0")]),
            free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
        )
        worker.cycle()
        self.assertNotIn(ref + ".text", conn.heads)
        self.assertFalse(cas_files.cas_path(self.cas_root, sha).exists())

    def test_an_ocr_failure_ends_the_document_failed_with_its_reason_not_done(self):
        conn = SqlEmulatedConnection(self.cas_root)
        ref = conn.seed_document()
        worker = ingest.DocumentDigestWorker(
            conn,
            conn.deployment_id,
            cas_root=self.cas_root,
            digester_client=StubDigesterClient([parsers.Absent("parse-error", detail="ocr_failed")]),
            free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
        )
        res = worker.cycle()
        self.assertEqual(res["outcomes"], [(ref, "absent:parse-error")])
        self.assertNotIn(ref + ".text", conn.heads)

    def test_three_transient_busy_failures_transition_job_and_document_to_absent_dead(self):
        conn = SqlEmulatedConnection(self.cas_root)
        ref = conn.seed_document()
        client = StubDigesterClient([
            digester.DigesterBusyError("busy 1"),
            digester.DigesterBusyError("busy 2"),
            digester.DigesterBusyError("busy 3"),
        ])
        worker = ingest.DocumentDigestWorker(
            conn,
            conn.deployment_id,
            cas_root=self.cas_root,
            digester_client=client,
            free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
        )
        for _ in range(3):
            worker.cycle()
        self.assertEqual(conn.documents[ref]["digestion_state"], "absent:dead")

    def test_derived_hit_revalidation_sql_and_additive_original_field(self):
        for sql in (lexical.QUERY, lexical.QUERY_CHUNKS, vector_search._DOC_ORIG_PRED):
            self.assertIn("AND NOT d_orig.tombstoned AND NOT d_orig.review_paused AND NOT d_orig.erased", sql)
        item = ingest.format_search_result_item(
            ref="doc/" + "b" * 32 + ".text",
            title="Spec.pdf",
            snippet="Spec excerpt",
            kind="docs",
            category="relaybrain:document-text",
            compartment_id=str(uuid.uuid4()),
            compartment_label="Project",
            score=0.9,
        )
        self.assertEqual(item["original"], "doc/" + "b" * 32)
        schema = json.loads(
            (Path(__file__).resolve().parent.parent / "src/relaybrain/contracts/selector-v2.schema.json").read_text("utf-8")
        )
        self.assertIn("original", json.dumps(schema))

    def test_ingest_config_and_document_prescan_calibration(self):
        import scripts.secret_prescan_calibration as cal
        report = cal.calibrate_document_prescan()
        self.assertEqual(report["false_positives"], 0)
        self.assertEqual(report["secret_misses"], 0)
        self.assertGreaterEqual(report["benign_fixtures"], 6)

        pw = Path(self.tmp.name) / "ingest.pw"
        pw.write_text("s3cret-ingest-pw\n", encoding="utf-8")
        os.chmod(pw, 0o600)
        ca = Path(self.tmp.name) / "ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
        cfg_file = Path(self.tmp.name) / "ingest.json"
        cfg_file.write_text(json.dumps({
            "schema_version": 1,
            "deployment": {"id": str(uuid.uuid4()), "issuer": "https://core.example", "audience": "rb:test"},
            "database": {"host": "127.0.0.1", "hostaddr": "127.0.0.1", "port": 5432, "dbname": "relaybrain", "sslrootcert_file": str(ca)},
            "login": {"user": "relaybrain_ingest", "password_file": str(pw)},
            "cas": str(self.cas_root),
            "digester": {"socket": "/run/relaybrain-digest/digest.sock", "uid": 0},
        }), encoding="utf-8")
        loaded = deployment_config.load_ingest_config(str(cfg_file))
        self.assertEqual(loaded.user, "relaybrain_ingest")
        self.assertEqual(loaded.digester_socket, "/run/relaybrain-digest/digest.sock")


    # ---- round 2: jobs bound to documents, the door's state rules, the runtime's pipeline ----

    def _worker(self, conn, client, **kw):
        return ingest.DocumentDigestWorker(conn, conn.deployment_id, cas_root=self.cas_root, digester_client=client,
                                           free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024, **kw)

    def test_bound_jobs_a_poison_document_never_dead_marks_another_and_attempts_count_per_document(self):
        conn = SqlEmulatedConnection(self.cas_root)
        poison = conn.seed_document(payload=b"%PDF-1.4\npoison")
        good = conn.seed_document(payload=b"%PDF-1.4\ngood")
        client = PayloadDigesterClient({b"%PDF-1.4\npoison": digester.DigesterProtocolError("bad answer"),
                                        b"%PDF-1.4\ngood": "Good document text."})
        worker = self._worker(conn, client)
        for _ in range(4):
            worker.cycle()
        self.assertEqual(conn.documents[poison]["digestion_state"], "absent:dead")
        self.assertEqual(conn.documents[good]["digestion_state"], "done")
        self.assertNotIn((good, "absent:dead"), conn.recorded)
        poison_calls = [c for c in client.calls if c["payload"] == b"%PDF-1.4\npoison"]
        self.assertEqual(len(poison_calls), 3, "three attempts for the poison document, its own job's")
        kinds = {j["effect_kind"]: j for j in conn.jobs.values()}
        self.assertEqual(kinds[ingest.document_digest_kind(conn.deployment_id, poison)]["attempts"], 3)
        self.assertEqual(kinds[ingest.document_digest_kind(conn.deployment_id, good)]["attempts"], 0)

    def test_a_document_another_lease_holds_is_deferred_without_an_attempt(self):
        conn = SqlEmulatedConnection(self.cas_root)
        ref = conn.seed_document()
        conn.foreign_locks.add(ingest.document_lock_key(conn.deployment_id, ref))
        client = StubDigesterClient()
        worker = self._worker(conn, client)
        res = worker.cycle()
        self.assertEqual(res["outcomes"], [(ref, "deferred")])
        self.assertEqual(client.calls, [])
        self.assertEqual(conn.documents[ref]["digestion_state"], "queued")
        job = next(iter(conn.jobs.values()))
        self.assertEqual((job["state"], job["attempts"]), ("ready", 0))
        conn.foreign_locks.clear()
        worker.cycle()
        self.assertEqual(conn.documents[ref]["digestion_state"], "done")
        self.assertEqual(conn.held_locks, set(), "the worker releases the document lock")

    def test_a_job_bound_to_a_finished_document_is_a_noop(self):
        conn = SqlEmulatedConnection(self.cas_root)
        ref = conn.seed_document(digestion_state="done")
        client = StubDigesterClient()
        res = self._worker(conn, client).cycle()
        self.assertEqual(res["outcomes"], [(ref, "noop")])
        self.assertEqual(client.calls, [])

    def test_legacy_unbound_signal_fans_out_into_bound_jobs(self):
        conn = SqlEmulatedConnection(self.cas_root)
        r1 = conn.seed_document(payload=b"%PDF-1.4\nl1")
        r2 = conn.seed_document(payload=b"%PDF-1.4\nl2")
        conn.outbox.clear()
        oid = str(uuid.uuid4())
        conn.outbox[oid] = {"id": oid, "effect_kind": ingest.DOC_OUTBOX_KIND, "seq": 0}
        client = PayloadDigesterClient({b"%PDF-1.4\nl1": "one", b"%PDF-1.4\nl2": "two"})
        worker = self._worker(conn, client)
        res = worker.cycle()
        self.assertEqual(res["outcomes"][0][1], "fanout:2")
        worker.cycle()
        self.assertEqual({conn.documents[r]["digestion_state"] for r in (r1, r2)}, {"done"})

    def test_invalid_utf8_text_original_is_absent_parse_error_not_dead(self):
        conn = SqlEmulatedConnection(self.cas_root)
        ref = conn.seed_document(payload=b"# Title\n\xff\xfe broken utf-8\n", media_type="text/plain")
        res = self._worker(conn, StubDigesterClient()).cycle()
        self.assertEqual(res["outcomes"], [(ref, "absent:parse-error")])
        self.assertEqual(conn.documents[ref]["digestion_state"], "absent:parse-error")

    def test_a_write_target_without_an_embedding_pipeline_refuses_to_publish(self):
        conn = SqlEmulatedConnection(self.cas_root)
        ref = conn.seed_document()
        conn.generations.append({"id": str(uuid.uuid4()), "provider_config_id": "0" * 64, "embedding_fingerprint": "f" * 64,
                                 "dimensions": 8, "metric": "cosine", "status": "active"})
        res = self._worker(conn, StubDigesterClient()).cycle()
        self.assertEqual(res["outcomes"], [(ref, "retry:EmbeddingNotConfigured")])
        self.assertEqual(conn.documents[ref]["digestion_state"], "queued")
        self.assertNotIn(ref + ".text", conn.heads)

    def test_runtime_builds_the_embedding_pipeline_from_the_ingest_configuration(self):
        from relaybrain import runtime_pg_ingest
        from relaybrain.foundation import embedding_models
        from relaybrain.foundation.postgres import publication, reembedding
        cfg_file, secret_value = self._ingest_config(embedding=True)
        cfg = deployment_config.load_ingest_config(str(cfg_file))
        self.assertNotIn(secret_value, repr(cfg))
        worker = runtime_pg_ingest.build_worker(cfg, object(), digester_client=StubDigesterClient(), context=_verifying_context())
        self.assertIsInstance(worker.pipeline, publication.Pipeline)
        self.assertIs(worker.pipeline.templates, embedding_models.PROFILES[embedding_models.EMBEDDINGGEMMA2_768].templates)
        self.assertIsInstance(worker.pipeline.blobs, reembedding.CasBlobs)
        self.assertIs(worker.cas_writer, worker.pipeline.cas_writer)
        self.assertEqual(worker.pipeline.resolve_secret("secret-ref:stub/ingest"), secret_value)
        with self.assertRaises(deployment_config.ConfigRefused) as caught:
            worker.pipeline.resolve_secret("secret-ref:other")
        self.assertNotIn(secret_value, str(caught.exception))
        plain = runtime_pg_ingest.build_worker(deployment_config.load_ingest_config(str(self._ingest_config()[0])), object(),
                                               digester_client=StubDigesterClient())
        self.assertIsNone(plain.pipeline)

    def _ingest_config(self, embedding=False):
        base = Path(tempfile.mkdtemp(dir=self.tmp.name))
        pw = base / "ingest.pw"
        pw.write_text("synthetic-ingest-pw\n", encoding="utf-8")
        os.chmod(pw, 0o600)
        ca = base / "ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
        doc = {
            "schema_version": 1,
            "deployment": {"id": str(uuid.uuid4()), "issuer": "https://core.example", "audience": "rb:test"},
            "database": {"host": "127.0.0.1", "hostaddr": "127.0.0.1", "port": 5432, "dbname": "relaybrain", "sslrootcert_file": str(ca)},
            "login": {"user": "relaybrain_ingest", "password_file": str(pw)},
            "cas": str(self.cas_root),
            "digester": {"socket": "/run/relaybrain-digest/digest.sock", "uid": 0},
        }
        secret_value = "synthetic-embedding-token-" + uuid.uuid4().hex
        if embedding:
            from relaybrain.foundation import embedding_models
            sec = base / "embed.secret"
            sec.write_text(secret_value + "\n", encoding="utf-8")
            os.chmod(sec, 0o600)
            doc["embedding"] = {"model": embedding_models.EMBEDDINGGEMMA2_768,
                                "secret_files": {"secret-ref:stub/ingest": str(sec)}, "ca_file": str(ca)}
        cfg_file = base / "ingest.json"
        cfg_file.write_text(json.dumps(doc), encoding="utf-8")
        return cfg_file, secret_value


class CapabilityDocumentReadUnitTests(unittest.TestCase):
    """DD-2 review N1, made reachable by DD-4's pause: capability-mode reads drop documents the database no longer
    admits (rb_documents.native_readable_refs, proposal 0023)."""

    DEP = "00000000-0000-4000-8000-0000000000d4"
    CHAIN = "00000000-0000-4000-8000-0000000000c4"
    LIVE = "doc/" + "a" * 32
    PAUSED = "doc/" + "b" * 32

    class Cursor:
        def __init__(self, answers):
            self.answers = list(answers)
            self.calls = []
            self._rows = []

        def execute(self, sql, params=(), prepare=None):
            self.calls.append((" ".join(sql.split()), params))
            self._rows = self.answers.pop(0)
            return self

        def fetchall(self):
            rows, self._rows = self._rows, []
            return rows

    def test_vector_capability_hits_of_unreadable_documents_are_dropped(self):
        from types import SimpleNamespace
        cur = self.Cursor([
            [("exact", 1, self.LIVE + ".text"), ("exact", 2, self.PAUSED + ".text"), ("exact", 3, "relayhall/report/x")],
            [(self.LIVE + ".text",)],
        ])
        driver = SimpleNamespace(deployment=self.DEP, chain=self.CHAIN)
        path, refs = vector_search.VectorDriver._capability(driver, cur, {}, 10)
        self.assertEqual((path, refs), ("exact", [self.LIVE + ".text", "relayhall/report/x"]))
        self.assertEqual(cur.calls[1], ("SELECT r FROM rb_documents.native_readable_refs(%s,%s,%s) AS r",
                                        (self.DEP, self.CHAIN, [self.LIVE + ".text", self.PAUSED + ".text"])))

    def test_capability_head_of_an_unreadable_document_is_absent(self):
        from relaybrain.foundation.postgres import native_repository

        class Repo(native_repository.NativeRepository):
            def head(self, c, reference):
                return {"ref": reference, "compartment_id": str(uuid.uuid4()), "publication_version": 1,
                        "content_sha256": "c" * 64, "byte_length": 3, "title": "t", "label": "l", "kind": "docs",
                        "category": "relaybrain:document", "tombstoned": False, "state": "active"}

        repo = Repo(self.DEP, self.CHAIN)
        self.assertIsNone(final_access._head(self.Cursor([[]]), self.DEP, self.PAUSED, repo))
        head = final_access._head(self.Cursor([[(self.LIVE,)]]), self.DEP, self.LIVE, repo)
        self.assertEqual(head.reference, self.LIVE)

    # ---- RB batch 2 leftover L3: the capability gate keys on what the direct gate keys on ---------------------------

    def _repo(self, category):
        from relaybrain.foundation.postgres import native_repository

        class Repo(native_repository.NativeRepository):
            def head(self, c, reference):
                return {"ref": reference, "compartment_id": str(uuid.uuid4()), "publication_version": 1,
                        "content_sha256": "c" * 64, "byte_length": 3, "title": "t", "label": "l", "kind": "docs",
                        "category": category, "tombstoned": False, "state": "active"}
        return Repo(self.DEP, self.CHAIN)

    def _direct(self, reference, row):
        """The direct-mode _head with its statement answered by `row` (None = the gate's join admits nothing)."""
        with mock.patch.object(final_access, "_one", return_value=row):
            return final_access._head(self.Cursor([]), self.DEP, reference)

    def test_l3_a_governed_document_reference_is_revalidated_whatever_its_category(self):
        """A head under doc/<32 hex> whose category is not a document category: direct mode still joins it to its
        original (and drops it while the original is paused); capability mode must ask the database too."""
        for category in ("relaybrain:note-note", "docs", "kf:shared"):
            with self.subTest(category=category):
                cur = self.Cursor([[]])
                self.assertIsNone(final_access._head(cur, self.DEP, self.PAUSED, self._repo(category)))
                self.assertEqual(cur.calls, [("SELECT r FROM rb_documents.native_readable_refs(%s,%s,%s) AS r",
                                              (self.DEP, self.CHAIN, [self.PAUSED]))])
                self.assertIsNone(self._direct(self.PAUSED, None))
                cur = self.Cursor([[(self.LIVE + ".text",)]])
                head = final_access._head(cur, self.DEP, self.LIVE + ".text", self._repo(category))
                self.assertEqual(head.reference, self.LIVE + ".text")

    def test_l3_a_document_category_outside_a_governed_reference_is_never_served(self):
        """A head with a document category under any other reference: direct mode answers absent, so capability mode
        must too (native_readable_refs passes every non-document reference unchanged, so it cannot decide this)."""
        for category in ("relaybrain:document", "relaybrain:document-text"):
            for reference in ("doc/live", "doc/" + "A" * 32, "notes/x.md", "doc/" + "a" * 32 + ".txt"):
                with self.subTest(category=category, reference=reference):
                    cur = self.Cursor([])
                    self.assertIsNone(final_access._head(cur, self.DEP, reference, self._repo(category)))
                    self.assertEqual(cur.calls, [])
                    row = {"ref": reference, "compartment_id": str(uuid.uuid4()), "publication_version": 1,
                           "content_sha256": "c" * 64, "byte_length": 3, "title": "t", "label": "l", "kind": "docs",
                           "category": category, "tombstoned": False, "state": "active"}
                    self.assertIsNone(self._direct(reference, row))

    def test_l3_a_note_head_runs_no_document_statement(self):
        cur = self.Cursor([])
        head = final_access._head(cur, self.DEP, "note/" + "e" * 32, self._repo("relaybrain:note-note"))
        self.assertEqual((head.reference, cur.calls), ("note/" + "e" * 32, []))

    def test_l3_lexical_capability_hits_of_unreadable_documents_are_dropped(self):
        """The lexical driver in capability mode (rb_lexical.search_refs / search_chunk_refs, which know nothing of
        rb_documents) passes its hits through native_readable_refs, as the vector driver does."""
        import contextlib
        import time as _time
        cur = self.Cursor([
            [],                                                                       # statement/lock timeouts
            [(self.PAUSED,), ("relayhall/report/x",)],                                # rb_lexical.search_refs
            [(self.LIVE + ".text",), (self.PAUSED + ".text",)],                       # rb_lexical.search_chunk_refs
            [(self.LIVE + ".text",)],                                                 # native_readable_refs
        ])

        class Pool:
            @contextlib.contextmanager
            def connection(self, timeout):
                yield object()

        driver = object.__new__(lexical.LexicalDriver)
        driver.deployment, driver.pool, driver.chain = self.DEP, Pool(), self.CHAIN
        scope = str(uuid.uuid4())
        with mock.patch.object(lexical, "_transaction", lambda _connection: contextlib.nullcontext(cur)):
            refs = driver.query("word", {scope}, {"version": 2, "kinds": ["docs"]}, 10, _time.monotonic() + 10)
        self.assertEqual(refs, ["relayhall/report/x", self.LIVE + ".text"])
        self.assertEqual(cur.calls[-1], ("SELECT r FROM rb_documents.native_readable_refs(%s,%s,%s) AS r",
                                         (self.DEP, self.CHAIN, [self.PAUSED, self.LIVE + ".text", self.PAUSED + ".text"])))

    def test_no_document_reference_runs_no_statement(self):
        from relaybrain.foundation.postgres import document_reads
        cur = self.Cursor([])
        self.assertEqual(document_reads.readable_refs(cur, self.DEP, self.CHAIN, ["relayhall/report/x", "doc/live"]),
                         ["relayhall/report/x", "doc/live"])
        self.assertEqual(cur.calls, [])

def _verifying_context():
    import ssl
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context

class Registered0023Test(unittest.TestCase):
    """0023 is registered at exactly the bytes the owner approved by sha256 (P-2597), and nothing is reserved."""

    ROOT = Path(__file__).resolve().parents[1]
    SQL_DIR = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql"
    MIGRATION = SQL_DIR / "0023_documents_ingest_door.sql"
    PROVISIONING = ROOT / "deployment" / "target-roles" / "provision-documents-ingest.sql"
    PROPOSAL_DIR = ROOT / "docs" / "proposals" / "0023-documents-ingest-door"      # only the review record stays here
    # Literals, independent of migrations.REGISTRY, so a registry entry that follows an edited file still fails.
    APPROVED = {MIGRATION: ("9d444892b353970a31ddb9030e6495df2bb03b590b6e8be76b2055c1bdbf5f51", 12467),
                PROVISIONING: ("0d4127405244297f613610482ed3ab4d7e0ee4a6e46903d57a733fce0d3b603c", 932)}

    def test_the_approved_bytes(self):
        for path, (digest, length) in self.APPROVED.items():
            data = path.read_bytes()
            self.assertEqual((hashlib.sha256(data).hexdigest(), len(data)), (digest, length), path.name)

    def test_23_is_registered_after_22_and_nothing_is_reserved(self):
        from relaybrain.foundation.postgres import migrations
        self.assertEqual(dict(migrations.RESERVED), {})   # 0024 (E854) registered at its approved bytes (P-2718)
        self.assertEqual(sorted(migrations.REGISTRY), list(range(1, 38)))
        self.assertEqual(migrations.REGISTRY[23], ("0023_documents_ingest_door.sql", self.APPROVED[self.MIGRATION][0]))
        self.assertEqual(migrations.registered_migration(23).sql, self.MIGRATION.read_bytes())
        registry = json.loads((self.SQL_DIR / "registry.json").read_text("utf-8"))
        self.assertEqual(registry["23"], {"file": "0023_documents_ingest_door.sql", "sha256": self.APPROVED[self.MIGRATION][0]})
        snapshot = json.loads((self.SQL_DIR / "schema-snapshots.json").read_text("utf-8"))["versions"]["23"]
        self.assertEqual(snapshot["file"], "0023_documents_ingest_door.sql")
        self.assertEqual(sorted(p.name for p in self.PROPOSAL_DIR.iterdir()), ["README.md"])
        for name, only in (("0023_documents_ingest_door.sql", self.MIGRATION),
                           ("provision-documents-ingest.sql", self.PROVISIONING)):
            copies = [p for top in ("src", "deployment", "docs", "scripts", "tests") for p in (self.ROOT / top).rglob(name)]
            self.assertEqual(copies, [only])


if __name__ == "__main__":
    unittest.main()
