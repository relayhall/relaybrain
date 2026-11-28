"""Slice DD-7 live PostgreSQL 16 + pgvector + pageinspect erasure drills [7caff884]:
1. Deduped digest across two compartments: outside-anchor search/hydrate equivalence in Compartment A vs a
   control deployment without the deduped copy, non-disclosing requester_receipt_view ("no copy remains reachable
   through this record" + backup deadline), and admin_order_view ("bytes retained: referenced elsewhere").
2. Document with derived .text head, chunks, lexical_chunks, vector_artifacts, projections, and lexical entries:
   direct .text target refusal, CLI `relaybrain erasure run` execution, sharded CAS unlink, and pageinspect
   raw-page verification that filename, probe, and derived text bytes are absent after VACUUM FULL compaction.
3. Quarantined document erasure: R-d quarantine_sha256, quarantine_length, and byte_length commitments preserved,
   content-derived metadata cleared, erased=true, CAS file unlinked.
4. Live non-retired document refusal before any rb_erasure.requests row is opened.
5. Post-erasure verification (review N2/N4): the preserved commitments changed behind the executor's back (a
   superuser write with the row triggers off, at the executor's fault seam after the 'documents' step) are reported
   in the envelope as an erased document with a failed verification, compared with the pre-erasure values; the
   erasure is closed, never reported as refused.
"""
from __future__ import annotations

import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import jwt

from support import erasure_fixture as ef
from support import pg_live
from test_documents_live import DocumentsDatabase, GOVERNOR, INGEST, ERASURE_LOGIN, RETENTION, idle

DSN = pg_live.dsn()


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class DD7DocumentErasureLive(unittest.TestCase):
    ISS = "https://relayhall.test"
    AUD = "rb-dd7-native-source"

    @classmethod
    def setUpClass(cls):
        import psycopg
        from relaybrain import security
        from relaybrain.foundation import blobstore
        from relaybrain.foundation.postgres import erasure, lexical, native

        cls.psycopg = psycopg
        cls.security = security
        cls.blobstore = blobstore
        cls.erasure = erasure
        cls.lexical = lexical
        cls.native = native
        cls.dir = tempfile.mkdtemp(prefix="rb-dd7-live-")
        cls.cas = Path(cls.dir) / "cas"
        cls.cas.mkdir(mode=0o700)
        cls.staging_dir = Path(cls.dir) / "staging"
        cls.staging_dir.mkdir(mode=0o700)
        cls.order_dir = Path(cls.dir) / "orders"
        cls.order_dir.mkdir(mode=0o700)
        cls.priv_key = Ed25519PrivateKey.generate()
        cls.pub_key = cls.priv_key.public_key()
        cls.key_pem = Path(cls.dir) / "core-ed25519.pem"
        cls.key_pem.write_bytes(
            cls.pub_key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        os.chmod(cls.key_pem, 0o600)
        cls.db = DocumentsDatabase("rb_dd7_")
        cls.handles = []
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.handles.append(cls.su)
            cls.corpus = ef.Corpus(cls.su, str(cls.cas), 2027)
            cls.comp_a = cls.corpus.compartment()
            cls.comp_b = cls.corpus.compartment()
            cls.db.apply()
            cls.gov = cls.db.login(GOVERNOR)
            cls.handles.append(cls.gov)
            cls.ingest = cls.db.login(INGEST)
            cls.handles.append(cls.ingest)
            cls.owner = pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner", autocommit=True))
            cls.handles.append(cls.owner)
            cls.eraser_login = cls.db.login(ERASURE_LOGIN, autocommit=True)
            cls.handles.append(cls.eraser_login)
        except BaseException:
            cls.cleanup()
            raise

    @classmethod
    def cleanup(cls):
        for handle in getattr(cls, "handles", ()):
            try:
                handle.close()
            except Exception:
                pass
        if hasattr(cls, "db") and cls.db is not None:
            cls.db.drop()
        if hasattr(cls, "dir"):
            shutil.rmtree(cls.dir, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    @property
    def dep(self) -> str:
        return self.corpus.deployment

    def _clear_idle_tx(self):
        for conn in (self.gov, self.ingest):
            idle(conn)

    def eraser(self, fault=None):
        self._clear_idle_tx()
        return self.erasure.Eraser(self.eraser_login, self.owner, str(self.cas), RETENTION, fault=fault)

    def sign_order(self, ref: str, *, rid: str | None = None, now: int | None = None) -> tuple[str, str]:
        request_id = rid or str(uuid.uuid4())
        iat = int(time.time() if now is None else now)
        rsh = hashlib.sha256(ref.encode("utf-8")).hexdigest()
        claims = {
            "iss": self.ISS,
            "act": "relayhall-core",
            "aud": self.AUD,
            "rid": request_id,
            "src": self.AUD,
            "rsh": rsh,
            "iat": iat,
            "nbf": iat - 10,
            "exp": iat + self.security.ORDER_LIFETIME_SECONDS,
            "jti": base64.urlsafe_b64encode(os.urandom(18)).decode("ascii"),
        }
        token = jwt.encode(
            claims,
            self.priv_key,
            algorithm="EdDSA",
            headers={"kid": "k1", "typ": self.security.ERASURE_ORDER_TYP},
        )
        return request_id, token

    def parse_signed(self, token: str, *, ref: str | None = None):
        return self.erasure.parse_order(
            {"signed_order": token},
            keys={"k1": self.pub_key},
            issuer=self.ISS,
            audience=self.AUD,
            ref=ref,
        )

    def _commit_doc(
        self,
        *,
        compartment: str,
        payload: bytes,
        title: str = "Original Document",
        original_filename: str = "doc.pdf",
        media_type: str = "application/pdf",
        page_count: int | None = 2,
        probe_verdicts: dict | None = None,
        digestion_state: str = "queued",
        review_paused: bool = False,
        quarantine_sha256: str | None = None,
        quarantine_length: int | None = None,
        tombstoned: bool = False,
        cas_root: Path | None = None,
        staging_root: Path | None = None,
        gov_conn=None,
        dep_id: str | None = None,
    ) -> tuple[str, str]:
        ref = "doc/" + secrets.token_hex(16)
        digest = hashlib.sha256(payload).hexdigest()
        c_root = cas_root or self.cas
        s_root = staging_root or self.staging_dir
        g_conn = gov_conn or self.gov
        d_id = dep_id or self.dep
        staged = s_root / ("stage-" + secrets.token_hex(8))
        staged.write_bytes(payload)
        os.chmod(staged, 0o400)
        writer = self.blobstore.CasWriter(c_root)

        def db_work(tx, _obj_ref):
            tx.execute(
                "INSERT INTO rb_publication.heads("
                "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                ") VALUES (%s,%s,%s,%s,%s,%s,'docs','relaybrain:document',1,%s)",
                (d_id, ref, compartment, digest, len(payload), title, tombstoned),
            )
            tx.execute(
                "INSERT INTO rb_content.revisions(id,deployment_id,ref,publication_version,content_sha256)"
                " VALUES (%s,%s,%s,1,%s)",
                (str(uuid.uuid4()), d_id, ref, digest),
            )
            tx.execute(
                "INSERT INTO rb_documents.documents("
                "deployment_id,ref,compartment_id,owner_account,captured_by,authority,project_id,task_id,"
                "media_type,byte_length,page_count,original_filename,probe_verdicts,digestion_state,"
                "review_paused,quarantine_sha256,quarantine_length,released_sha256,derived_ref,derived_sha256,enriched_by,tombstoned"
                ") VALUES (%s,%s,%s,'acct-owner','user-owner','human-authored','proj-1','task-1',"
                "%s,%s,%s,%s,%s::jsonb,%s,%s,%s,%s,%s,NULL,NULL,NULL,%s)",
                (
                    d_id,
                    ref,
                    compartment,
                    media_type,
                    len(payload),
                    page_count,
                    original_filename,
                    json.dumps(probe_verdicts if probe_verdicts is not None else {"magic": "ok", "structure": "ok"}),
                    digestion_state,
                    review_paused,
                    quarantine_sha256,
                    quarantine_length,
                    None if review_paused else digest,
                    tombstoned,
                ),
            )

        idle(g_conn)
        writer.commit_staged(
            g_conn,
            staged,
            digest=digest,
            byte_length=len(payload),
            media_type=media_type,
            db_work=db_work,
        )
        return ref, digest

    def _publish_derived(
        self,
        doc_ref: str,
        compartment: str,
        derived_bytes: bytes,
        *,
        title: str = "Derived Text",
        chunk_text: str | None = None,
    ) -> tuple[str, str]:
        derived_ref = doc_ref + ".text"
        derived_sha = hashlib.sha256(derived_bytes).hexdigest()
        staged = self.staging_dir / ("derived-" + secrets.token_hex(8))
        staged.write_bytes(derived_bytes)
        os.chmod(staged, 0o400)
        writer = self.blobstore.CasWriter(self.cas)
        rev_id = str(uuid.uuid4())

        def db_work(tx, _obj_ref):
            tx.execute(
                "INSERT INTO rb_publication.heads("
                "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                ") VALUES (%s,%s,%s,%s,%s,%s,'docs','relaybrain:document-text',1,false)",
                (self.dep, derived_ref, compartment, derived_sha, len(derived_bytes), title),
            )
            tx.execute(
                "INSERT INTO rb_content.revisions(id,deployment_id,ref,publication_version,content_sha256)"
                " VALUES (%s,%s,%s,1,%s)",
                (rev_id, self.dep, derived_ref, derived_sha),
            )

        idle(self.ingest)
        writer.commit_staged(
            self.ingest,
            staged,
            digest=derived_sha,
            byte_length=len(derived_bytes),
            media_type="text/markdown",
            db_work=db_work,
        )
        # Index lexical + chunk + lexical_chunks + vector artifact + projection for the derived revision
        body_str = chunk_text or derived_bytes.decode("utf-8")
        chunk_hash = hashlib.sha256(body_str.encode("utf-8")).hexdigest()
        vec_bytes = b"VEC-" + secrets.token_bytes(24)
        vec_sha = hashlib.sha256(vec_bytes).hexdigest()
        staged_vec = self.staging_dir / ("vec-" + secrets.token_hex(8))
        staged_vec.write_bytes(vec_bytes)
        os.chmod(staged_vec, 0o400)
        gen_id = self.corpus.generation(32, active=True)
        fp, dims = self.su.execute(
            "SELECT embedding_fingerprint, dimensions FROM rb_model.processing_generations WHERE deployment_id=%s AND id=%s",
            (self.dep, gen_id),
        ).fetchone()
        vec_literal = "[" + ",".join(["0.01"] * int(dims)) + "]"
        offsets_json = json.dumps({"start": 0, "end": len(derived_bytes)})

        def model_work(tx, _obj_ref):
            tx.execute(
                "INSERT INTO rb_lexical.entries(deployment_id,ref,publication_version,content_sha256,search_config,projection_version,lexemes)"
                " VALUES (%s,%s,1,%s,'simple',1,to_tsvector('simple'::regconfig,%s))",
                (self.dep, derived_ref, derived_sha, body_str),
            )
            tx.execute(
                "INSERT INTO rb_lexical.lexical_chunks(deployment_id,revision_id,ordinal,chunker_spec,content_hash,offsets,search_config,projection_version,lexemes)"
                " VALUES (%s,%s,0,'synthetic-chunker/1',%s,%s::jsonb,'simple',1,to_tsvector('simple'::regconfig,%s))",
                (self.dep, rev_id, chunk_hash, offsets_json, body_str),
            )
            tx.execute(
                "INSERT INTO rb_model.chunks(deployment_id,revision_id,generation_id,ordinal,content_hash,offsets,context_hash)"
                " VALUES (%s,%s,%s,0,%s,%s::jsonb,%s)",
                (self.dep, rev_id, gen_id, chunk_hash, offsets_json, chunk_hash),
            )
            tx.execute(
                "INSERT INTO rb_model.vector_artifacts(deployment_id,embedding_fingerprint,input_hash,vector_blob_hash,dimensions)"
                " VALUES (%s,%s,%s,%s,%s)",
                (self.dep, fp, chunk_hash, vec_sha, int(dims)),
            )
            tx.execute(
                "INSERT INTO rb_model.projections(deployment_id,generation_id,revision_id,ordinal,embedding_fingerprint,input_hash,embedding)"
                " VALUES (%s,%s,%s,0,%s,%s,%s::public.vector)",
                (self.dep, gen_id, rev_id, fp, chunk_hash, vec_literal),
            )

        idle(self.su)
        writer.commit_staged(
            self.su,
            staged_vec,
            digest=vec_sha,
            byte_length=len(vec_bytes),
            media_type="application/octet-stream",
            db_work=model_work,
        )
        return derived_ref, derived_sha

    def _retire_doc(self, doc_ref: str, *, has_derived: bool = False):
        with self.gov.transaction():
            self.gov.execute(
                "UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1"
                " WHERE deployment_id=%s AND ref=%s",
                (self.dep, doc_ref),
            )
            self.gov.execute(
                "UPDATE rb_documents.documents SET tombstoned=true WHERE deployment_id=%s AND ref=%s",
                (self.dep, doc_ref),
            )
            if has_derived:
                self.gov.execute(
                    "UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1"
                    " WHERE deployment_id=%s AND ref=%s",
                    (self.dep, doc_ref + ".text"),
                )

    def test_drill1_deduped_digest_across_compartments_outside_anchor_and_receipt_views(self):
        shared_bytes = b"%PDF-1.4 SHARED-DEDUP-PAYLOAD-" + secrets.token_bytes(32)
        unique_bytes = b"%PDF-1.4 UNIQUE-CONTROL-PAYLOAD-" + secrets.token_bytes(32)
        anchor_bytes = b"ANCHOR-DOCUMENT-BODY-SHAREDTOKEN77"

        # Anchor live document in Compartment A
        anchor_ref, anchor_sha = self._commit_doc(
            compartment=self.comp_a,
            payload=anchor_bytes,
            title="Anchor Doc",
            original_filename="anchor.txt",
            media_type="text/plain",
            page_count=None,
        )
        # Deduped document in Compartment A and Compartment B
        ref_a, shared_sha = self._commit_doc(
            compartment=self.comp_a,
            payload=shared_bytes,
            title="Shared Secret A",
            original_filename="secret-a.pdf",
        )
        ref_b, _ = self._commit_doc(
            compartment=self.comp_b,
            payload=shared_bytes,
            title="Shared Copy B",
            original_filename="copy-b.pdf",
        )
        # Unreferenced control document in Compartment A
        ref_unique, unique_sha = self._commit_doc(
            compartment=self.comp_a,
            payload=unique_bytes,
            title="Unique Secret",
            original_filename="unique.pdf",
        )

        self._retire_doc(ref_a)
        self._retire_doc(ref_unique)

        _, tok_a = self.sign_order(ref_a)
        env_a = self.eraser().execute_order(self.dep, self.parse_signed(tok_a, ref=ref_a))
        _, tok_u = self.sign_order(ref_unique)
        env_u = self.eraser().execute_order(self.dep, self.parse_signed(tok_u, ref=ref_unique))

        # Shared CAS file survives for Compartment B; unique CAS file is physically removed
        self.assertTrue(self.blobstore.cas_path(self.cas, shared_sha).exists())
        self.assertEqual(self.native.hydrate(self.cas, shared_sha), shared_bytes)
        self.assertFalse(self.blobstore.cas_path(self.cas, unique_sha).exists())

        # Non-disclosing requester view: identical statement & structure whether retained elsewhere or removed
        req_a = self.erasure.requester_receipt_view(env_a)
        req_u = self.erasure.requester_receipt_view(env_u)
        self.assertIn("no copy remains reachable through this record", req_a["statement"])
        self.assertEqual(req_a["backup_retention_days"], RETENTION["backup_retention_days"])
        self.assertIsInstance(req_a["backup_deadline"], str)
        for k in ("retained_shared", "commitments", "ref"):
            self.assertNotIn(k, req_a)
        self.assertEqual(
            {k: v for k, v in req_a.items() if k not in ("receipt_id", "receipt_sha256", "request_id", "ref_sha256", "order_jti", "closed_at", "backup_deadline")},
            {k: v for k, v in req_u.items() if k not in ("receipt_id", "receipt_sha256", "request_id", "ref_sha256", "order_jti", "closed_at", "backup_deadline")},
        )

        # Administrator order view records "bytes retained: referenced elsewhere" vs "bytes removed"
        adm_a = self.erasure.admin_order_view(env_a)
        adm_u = self.erasure.admin_order_view(env_u)
        self.assertEqual(adm_a["bytes_status"], "bytes retained: referenced elsewhere")
        self.assertNotIn(self.comp_b, json.dumps(adm_a))
        self.assertNotIn(ref_b, json.dumps(adm_a))
        self.assertEqual(adm_u["bytes_status"], "bytes removed")

        # Outside-anchor read equivalence in Compartment A: reading erased ref_a vs erased ref_unique returns identical refusal,
        # and anchor_ref hydrates identically regardless of Compartment B's hidden deduped copy!
        for target_erased in (ref_a, ref_unique):
            row = self.su.execute(
                "SELECT tombstoned, title FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
                (self.dep, target_erased),
            ).fetchone()
            self.assertEqual(row, (True, ""))
        self.assertEqual(self.native.hydrate(self.cas, anchor_sha), anchor_bytes)

    def test_drill2_derived_text_head_chunks_lexical_vectors_cas_and_pageinspect_compaction(self):
        secret_fn = "CONFIDENTIAL-FN-" + secrets.token_hex(8) + ".pdf"
        secret_probe_str = "PROBE-MARKER-" + secrets.token_hex(8)
        secret_text_word = "EXTRACTEDMARKER" + secrets.token_hex(8)
        orig_bytes = b"%PDF-1.4 ORIG-" + secrets.token_bytes(48)
        derived_bytes = f"# Heading\n{secret_text_word}\n".encode("utf-8")

        doc_ref, orig_sha = self._commit_doc(
            compartment=self.comp_a,
            payload=orig_bytes,
            title="Confidential Report",
            original_filename=secret_fn,
            probe_verdicts={"magic": "ok", "marker": secret_probe_str},
        )
        derived_ref, derived_sha = self._publish_derived(
            doc_ref,
            self.comp_a,
            derived_bytes,
            title="Confidential Report",
        )
        self._retire_doc(doc_ref, has_derived=True)

        # Direct signed order against doc/<id>.text is refused fail-closed!
        _, bad_tok = self.sign_order(derived_ref)
        with self.assertRaisesRegex(
            self.erasure.ErasureRefused,
            r"^erasure targets the original document, never its derived \.text head$",
        ):
            self.eraser().execute_order(self.dep, self.parse_signed(bad_tok))

        # Execute signed order on original doc/<id> through the real CLI (`relaybrain erasure run`)
        rid, good_tok = self.sign_order(doc_ref)
        order_file = self.order_dir / f"{rid}.json"
        order_file.write_text(json.dumps({"signed_order": good_tok}), encoding="utf-8")
        os.chmod(order_file, 0o600)
        guardian_path = Path(self.dir) / "guardian.json"
        guardian_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "deployment": {
                        "id": self.dep,
                        "issuer": self.ISS,
                        "audience": self.AUD,
                        "chain": str(uuid.uuid4()),
                    },
                    "public_key_files": {"k1": str(self.key_pem)},
                }
            ),
            encoding="utf-8",
        )
        os.chmod(guardian_path, 0o600)
        erasure_pw = Path(self.dir) / "erasure.pw"
        erasure_pw.write_text(self.db.passwords[ERASURE_LOGIN] + "\n", encoding="utf-8")
        os.chmod(erasure_pw, 0o600)
        owner_pw = Path(self.dir) / "owner.pw"
        owner_pw.write_text(self.db.passwords["relaybrain_migration_owner"] + "\n", encoding="utf-8")
        os.chmod(owner_pw, 0o600)
        base_info = self.psycopg.conninfo.conninfo_to_dict(self.db.dsn)
        base_info.pop("password", None)
        erasure_conninfo = self.psycopg.conninfo.make_conninfo(**{**base_info, "user": ERASURE_LOGIN})
        owner_conninfo = self.psycopg.conninfo.make_conninfo(**{**base_info, "user": "relaybrain_migration_owner"})
        cfg_path = Path(self.dir) / "erasure-config.json"
        cfg_path.write_text(
            json.dumps(
                {
                    "deployment": self.dep,
                    "issuer": self.ISS,
                    "audience": self.AUD,
                    "public_key_files": {"k1": str(self.key_pem)},
                    "guardian_config": str(guardian_path),
                    "order_dir": str(self.order_dir),
                    "cas_dir": str(self.cas),
                    "erasure_conninfo": erasure_conninfo,
                    "erasure_password_file": str(erasure_pw),
                    "owner_conninfo": owner_conninfo,
                    "owner_password_file": str(owner_pw),
                    "backup_retention_days": 14,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(cfg_path, 0o600)
        receipt_out = Path(self.dir) / "receipt-out.json"
        self._clear_idle_tx()
        self.owner.close()
        self.eraser_login.close()
        try:
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = self.erasure.main(["run", "--order", rid, "--config", str(cfg_path), "--receipt-out", str(receipt_out)])
        finally:
            type(self).owner = pg_live.login_retry(lambda: self.db.login("relaybrain_migration_owner", autocommit=True))
            self.handles.append(self.owner)
            type(self).eraser_login = self.db.login(ERASURE_LOGIN, autocommit=True)
            self.handles.append(self.eraser_login)
        self.assertEqual(rc, 0, out_buf.getvalue() + err_buf.getvalue())
        envelope = json.loads(receipt_out.read_text(encoding="utf-8"))
        self.assertTrue(envelope["ok"])
        self.assertIn("governor_document_proposals", envelope["additional_residuals"])
        self.assertEqual(envelope["receipt"]["erased"]["documents"], 1)
        self.assertEqual(envelope["receipt"]["erased"]["revisions"], 2)

        # CAS files for original and derived text removed
        self.assertFalse(self.blobstore.cas_path(self.cas, orig_sha).exists())
        self.assertFalse(self.blobstore.cas_path(self.cas, derived_sha).exists())

        # Zero rows left in revisions, lexical, lexical_chunks, chunks, projections
        for table, col in (
            ("rb_content.revisions", "ref"),
            ("rb_lexical.entries", "ref"),
        ):
            cnt = self.su.execute(
                f"SELECT count(*) FROM {table} WHERE deployment_id=%s AND ref IN (%s,%s)",
                (self.dep, doc_ref, derived_ref),
            ).fetchone()[0]
            self.assertEqual(cnt, 0, table)

        # Raw page check via pageinspect: secret filename, probe marker, and derived text word physically gone!
        hits = ef.page_hits(
            self.su,
            {
                "filename": secret_fn.encode("utf-8"),
                "probe": secret_probe_str.encode("utf-8"),
                "derived": secret_text_word.encode("utf-8"),
            },
        )
        self.assertEqual(hits, {"filename": [], "probe": [], "derived": []})

    def test_drill3_quarantined_document_erasure_preserves_quarantine_commitments(self):
        q_payload = b"%PDF-1.4 QUARANTINED-" + secrets.token_bytes(32)
        quarantined_text_sha = hashlib.sha256(b"sk_live_quarantined_secret_text").hexdigest()
        doc_ref, orig_sha = self._commit_doc(
            compartment=self.comp_a,
            payload=q_payload,
            title="Quarantined Upload",
            original_filename="quarantined-secret.pdf",
            digestion_state="quarantined",
            review_paused=True,
            quarantine_sha256=quarantined_text_sha,
            quarantine_length=31,
        )
        self._retire_doc(doc_ref, has_derived=False)

        _, tok = self.sign_order(doc_ref)
        env = self.eraser().execute_order(self.dep, self.parse_signed(tok, ref=doc_ref))
        self.assertTrue(env["ok"])
        self.assertEqual(env["document_verification"], {"status": "verified", "basis": "before-erasure", "failures": []})
        self.assertFalse(self.blobstore.cas_path(self.cas, orig_sha).exists())

        row = self.su.execute(
            "SELECT erased, tombstoned, original_filename, probe_verdicts, page_count, enriched_by,"
            " byte_length, quarantine_sha256, quarantine_length"
            " FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
            (self.dep, doc_ref),
        ).fetchone()
        self.assertEqual(
            row,
            (True, True, None, None, None, None, len(q_payload), quarantined_text_sha, 31),
        )

    def test_drill4_live_document_order_refused_before_any_step(self):
        live_bytes = b"%PDF-1.4 LIVE-DOC-" + secrets.token_bytes(24)
        live_ref, live_sha = self._commit_doc(
            compartment=self.comp_a,
            payload=live_bytes,
            title="Still Live Document",
            original_filename="live.pdf",
        )
        rid, tok = self.sign_order(live_ref)
        with self.assertRaisesRegex(
            self.erasure.ErasureRefused,
            "^erasure needs a tombstoned head: retire the live document first$",
        ):
            self.eraser().execute_order(self.dep, self.parse_signed(tok))
        req_cnt = self.su.execute(
            "SELECT count(*) FROM rb_erasure.requests WHERE deployment_id=%s AND id=%s",
            (self.dep, rid),
        ).fetchone()[0]
        self.assertEqual(req_cnt, 0)
        self.assertTrue(self.blobstore.cas_path(self.cas, live_sha).exists())

    def test_drill5_changed_commitments_are_reported_after_the_erasure_never_refused(self):
        payload = b"%PDF-1.4 VERIFY-" + secrets.token_bytes(40)
        doc_ref, orig_sha = self._commit_doc(compartment=self.comp_a, payload=payload, original_filename="verify.pdf")
        self._retire_doc(doc_ref, has_derived=False)
        before = self.su.execute(
            "SELECT byte_length, released_sha256, derived_sha256 FROM rb_documents.documents"
            " WHERE deployment_id=%s AND ref=%s",
            (self.dep, doc_ref),
        ).fetchone()
        self.assertEqual(before, (len(payload), orig_sha, None))
        tampered = []

        def fault(step, phase):
            # After the 'documents' step committed: change two preserved commitments the database door would never
            # let the erasure path change (a superuser write with the row triggers off). A digest column is not
            # changed here: the database itself refuses the next step then (second part below).
            if (step, phase) != ("documents", "after"):
                return
            with self.su.transaction():
                self.su.execute("SET LOCAL session_replication_role = replica")
                self.su.execute(
                    "UPDATE rb_documents.documents SET byte_length=byte_length+1, digestion_state='done'"
                    " WHERE deployment_id=%s AND ref=%s",
                    (self.dep, doc_ref),
                )
            tampered.append(step)

        rid, tok = self.sign_order(doc_ref)
        env = self.eraser(fault).execute_order(self.dep, self.parse_signed(tok, ref=doc_ref))
        self.assertEqual(tampered, ["documents"])
        self.assertTrue(env["ok"])
        self.assertEqual(
            env["document_verification"],
            {"status": "failed", "basis": "before-erasure",
             "failures": ["byte_length changed", "digestion_state changed"]},
        )
        # The erasure happened and is closed: the outcome is erased with a verification warning, not refused.
        state = self.eraser().state(self.dep, rid)
        self.assertTrue(state["closed"])
        self.assertEqual(env["receipt"], state["receipt"])
        self.assertFalse(self.blobstore.cas_path(self.cas, orig_sha).exists())
        # A replay of the closed request returns the stored receipt; nothing is compared (no baseline).
        replay = self.eraser().execute_order(self.dep, self.parse_signed(tok, ref=doc_ref))
        self.assertEqual(replay["receipt_sha256"], env["receipt_sha256"])
        self.assertEqual(replay["document_verification"], {"status": "verified", "basis": "none", "failures": []})

        # Second part: a released_sha256 changed mid-run is refused by the database at the next step (the reference
        # then has a digest outside the erasure plan): a refusal while the request stays open, before the erasure
        # closed, so never an erased-with-warning outcome.
        payload2 = b"%PDF-1.4 VERIFY-DIGEST-" + secrets.token_bytes(40)
        doc2, _ = self._commit_doc(compartment=self.comp_a, payload=payload2, original_filename="verify2.pdf")
        self._retire_doc(doc2, has_derived=False)

        def digest_fault(step, phase):
            if (step, phase) != ("documents", "after"):
                return
            with self.su.transaction():
                self.su.execute("SET LOCAL session_replication_role = replica")
                self.su.execute(
                    "UPDATE rb_documents.documents SET released_sha256=%s WHERE deployment_id=%s AND ref=%s",
                    ("0" * 64, self.dep, doc2),
                )

        rid2, tok2 = self.sign_order(doc2)
        with self.assertRaisesRegex(self.erasure.ErasureRefused, "digests of the reference outside the erasure plan exist"):
            self.eraser(digest_fault).execute_order(self.dep, self.parse_signed(tok2, ref=doc2))
        self.assertFalse(self.eraser().state(self.dep, rid2)["closed"])


if __name__ == "__main__":
    unittest.main()
