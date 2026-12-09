"""Live PostgreSQL 16 tests for ATT-B7: migration 0031 erasure extension (.transcript, multimodal projections,
rb_documents.large_media_chunks shared-chunk retention) and Account/Project/Transcription/Spend quotas."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import struct
import tempfile
import unittest
import uuid
from pathlib import Path

import base64
import time
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from support import erasure_fixture as ef, pg_live
from test_unified_native_a3_live import register_synthetic_segment
from relaybrain import governor, ingest, parsers, security
from relaybrain.foundation import blobstore
from relaybrain.foundation.postgres import (
    chunks as chunk_mod,
    document_reads,
    erasure,
    generations,
    native,
    projections,
    provider_registry,
    publication,
    quotas,
    revisions,
    vector_artifacts,
)
from relaybrain.foundation.postgres.transaction_bridge import _Transaction

DSN = pg_live.dsn()
GOVERNOR = "relaybrain_governor"
INGEST = "relaybrain_ingest"
ERASURE_LOGIN = "relaybrain_erasure"


def _vec_blob(dims: int = 4, val: float = 0.25) -> bytes:
    header = b"RBV1" + struct.pack("<BBH", 0, 1, dims)
    return header + struct.pack(f"<{dims}f", *([val] * dims))


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class AttB7Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.psycopg = pg_live.psycopg_module()
        cls.dir = tempfile.mkdtemp(prefix="rb-att-b7-live-")
        cls.cas = Path(cls.dir) / "cas"
        cls.cas.mkdir(mode=0o700)
        cls.db = pg_live.OperatorDatabase("rb_b7_")
        cls.su = cls.db.connect(autocommit=True)
        for role in (GOVERNOR, INGEST, ERASURE_LOGIN):
            cls.db.passwords[role] = secrets.token_hex(16)
            cls.db._password(cls.psycopg.sql, role)
        cls.corpus = ef.Corpus(cls.su, str(cls.cas), 2031)
        cls.dep = cls.corpus.deployment
        cls.comp = cls.corpus.compartment()
        cls.proj_comp = cls.corpus.compartment()
        cls.priv_key = Ed25519PrivateKey.generate()
        cls.pub_key = cls.priv_key.public_key()
        cls.owner = pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner", autocommit=True))
        cls.gov = cls.db.login(GOVERNOR)
        cls.ingest = cls.db.login(INGEST)
        cls.eraser_login = cls.db.login(ERASURE_LOGIN, autocommit=True)
        cls.db.passwords["relaybrain_native"] = secrets.token_hex(16)
        cls.db._password(cls.psycopg.sql, "relaybrain_native")
        cls.native_conn = cls.db.login("relaybrain_native")
        cls.su.execute("CREATE EXTENSION IF NOT EXISTS pageinspect")
        pg_live.apply_sql_mutant(cls.su)

    @classmethod
    def tearDownClass(cls):
        for h in (cls.su, cls.owner, cls.gov, cls.ingest, cls.eraser_login, cls.native_conn):
            try:
                h.close()
            except Exception:
                pass
        try:
            cls.db.drop()
        except Exception:
            pass
        shutil.rmtree(cls.dir, ignore_errors=True)

    def _order(self, ref: str):
        iat = int(time.time())
        claims = {
            "iss": "https://relayhall.invalid",
            "act": "relayhall-core",
            "aud": self.dep,
            "rid": str(uuid.uuid4()),
            "src": self.dep,
            "rsh": hashlib.sha256(ref.encode("utf-8")).hexdigest(),
            "iat": iat,
            "nbf": iat - 10,
            "exp": iat + security.ORDER_LIFETIME_SECONDS,
            "jti": base64.urlsafe_b64encode(os.urandom(18)).decode("ascii"),
        }
        tok = jwt.encode(
            claims,
            self.priv_key,
            algorithm="EdDSA",
            headers={"kid": "k1", "typ": security.ERASURE_ORDER_TYP},
        )
        return erasure.parse_order(
            {"signed_order": tok},
            keys={"k1": self.pub_key},
            issuer="https://relayhall.invalid",
            audience=self.dep,
        )

    def _eraser(self):
        return erasure.Eraser(self.eraser_login, self.owner, str(self.cas), {"backup_retention_days": 7})

    def _commit_doc(
        self,
        *,
        compartment: str | None = None,
        owner_account: str = "acct-b7-1",
        project_id: str | None = None,
        media_type: str = "video/mp4",
        payload: bytes | None = None,
        digest_class: str = "video",
        stored_only_reason: str | None = None,
        embedding_profile: str | None = "local:multimodal",
    ) -> tuple[str, str]:
        comp = compartment or self.comp
        ref = "doc/" + secrets.token_hex(16)
        raw = payload if payload is not None else ("MEDIA-ORIG-" + secrets.token_hex(8)).encode("utf-8")
        sha = hashlib.sha256(raw).hexdigest()
        staged = Path(self.dir) / ("stage-" + secrets.token_hex(8))
        staged.write_bytes(raw)
        os.chmod(staged, 0o400)
        writer = blobstore.CasWriter(self.cas)

        def db_work(tx, _obj):
            tx.execute(
                "INSERT INTO rb_publication.heads("
                "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                ") VALUES (%s,%s,%s,%s,%s,'Original Media Title','docs','relaybrain:document',1,false)",
                (self.dep, ref, comp, sha, len(raw)),
            )
            revisions.record(_Transaction(tx.cursor()), self.dep, ref, 1, sha, publication.revision_id(self.dep, ref, 1, sha))
            tx.execute(
                "INSERT INTO rb_documents.documents("
                "deployment_id,ref,compartment_id,owner_account,captured_by,authority,project_id,task_id,"
                "media_type,byte_length,page_count,original_filename,probe_verdicts,digestion_state,"
                "digest_class,stored_only_reason,embedding_profile,tombstoned,erased"
                ") VALUES (%s,%s,%s,%s,'relaybrain/user','human-authored',%s,'task-b7',"
                "%s,%s,NULL,'meeting.mp4',%s::jsonb,'queued',%s,%s,%s,false,false)",
                (self.dep, ref, comp, owner_account, project_id, media_type, len(raw), json.dumps({"magic": "ok"}), digest_class, stored_only_reason, embedding_profile),
            )

        writer.commit_staged(self.gov, staged, digest=sha, byte_length=len(raw), media_type=media_type, db_work=db_work)
        return ref, sha

    def test_large_media_chunks_door_enforces_immutability_and_erasure_only_delete(self):
        ref, _sha = self._commit_doc()
        chunk_bytes = b"CHUNK-" + secrets.token_bytes(64)
        chunk_sha = hashlib.sha256(chunk_bytes).hexdigest()
        staged = Path(self.dir) / ("chunk-" + secrets.token_hex(6))
        staged.write_bytes(chunk_bytes)
        os.chmod(staged, 0o400)
        writer = blobstore.CasWriter(self.cas)
        writer.commit_staged(
            self.gov,
            staged,
            digest=chunk_sha,
            byte_length=len(chunk_bytes),
            media_type="application/octet-stream",
            db_work=lambda tx, _o: tx.execute(
                "INSERT INTO rb_documents.large_media_chunks(deployment_id,manifest_ref,chunk_index,chunk_sha256,byte_length)"
                " VALUES (%s,%s,0,%s,%s)",
                (self.dep, ref, chunk_sha, len(chunk_bytes)),
            ),
        )
        # Non-governor insert, any UPDATE, and non-erasure DELETE are refused
        with self.assertRaises(self.psycopg.Error):
            with self.ingest.transaction():
                self.ingest.execute("SELECT 1 FROM rb_documents.large_media_chunks")
        with self.assertRaises(self.psycopg.Error):
            with self.owner.transaction():
                self.owner.execute(
                    "UPDATE rb_documents.large_media_chunks SET byte_length=byte_length+1 WHERE deployment_id=%s AND manifest_ref=%s",
                    (self.dep, ref),
                )
        with self.assertRaises(self.psycopg.Error):
            with self.owner.transaction():
                self.owner.execute(
                    "DELETE FROM rb_documents.large_media_chunks WHERE deployment_id=%s AND manifest_ref=%s",
                    (self.dep, ref),
                )

    def test_erasure_removes_transcript_multimodal_vectors_and_large_media_chunks_preserving_shared(self):
        # Two live documents sharing one chunk and having unique chunks + .text + .transcript + 2 generations
        ref_a, _sha_a = self._commit_doc(owner_account="acct-erase-1", embedding_profile="external:multimodal")
        ref_b, _sha_b = self._commit_doc(owner_account="acct-erase-2")

        shared_bytes = b"SHARED-MEDIA-CHUNK-" + secrets.token_bytes(64)
        shared_sha = hashlib.sha256(shared_bytes).hexdigest()
        unique_bytes = b"UNIQUE-MEDIA-CHUNK-" + secrets.token_bytes(64)
        unique_sha = hashlib.sha256(unique_bytes).hexdigest()

        writer = blobstore.CasWriter(self.cas)
        for ref, idx, payload in ((ref_a, 0, unique_bytes), (ref_a, 1, shared_bytes), (ref_b, 0, shared_bytes)):
            d = hashlib.sha256(payload).hexdigest()
            st = Path(self.dir) / ("ch-" + secrets.token_hex(6))
            st.write_bytes(payload)
            os.chmod(st, 0o400)
            writer.commit_staged(
                self.gov,
                st,
                digest=d,
                byte_length=len(payload),
                media_type="application/octet-stream",
                db_work=lambda tx, _o, r=ref, i=idx, dg=d, ln=len(payload): tx.execute(
                    "INSERT INTO rb_documents.large_media_chunks(deployment_id,manifest_ref,chunk_index,chunk_sha256,byte_length)"
                    " VALUES (%s,%s,%s,%s,%s)",
                    (self.dep, r, i, dg, ln),
                ),
            )

        # Attach .text and .transcript heads/revisions + 2 generations (text & multimodal projections) via ingest
        text_bytes = b"Derived OCR text for meeting"
        text_sha = hashlib.sha256(text_bytes).hexdigest()
        tr_bytes = b"Spoken transcript secret meeting notes"
        tr_sha = hashlib.sha256(tr_bytes).hexdigest()
        writer_ing = blobstore.CasWriter(self.cas)

        gen_text_id = str(uuid.uuid4())
        gen_mm_id = str(uuid.uuid4())
        with self.su.transaction():
            cfg_base = {
                "schema_version": 1, "provider_id": "local", "adapter_version": "1",
                "endpoint_identity": "https://localhost:8000/", "model_id": "m", "model_revision": "1",
                "dimensions": 4, "metric": "cosine", "tokenizer": "t", "tokenizer_version": "1",
                "normalization": "l2", "input_template_version": "1", "secret_ref": "secret-ref:local",
                "max_input_tokens": 512, "batch_size": 1, "concurrency": 1, "timeout_ms": 1000,
                "retry_budget": 0, "egress_policy": "disabled", "activation": "fixture",
            }
            p_txt = provider_registry.register(_Transaction(self.su.cursor()), self.dep, {**cfg_base, "model_id": "txt-v1"})
            p_mm = provider_registry.register(_Transaction(self.su.cursor()), self.dep, {**cfg_base, "model_id": "mm-v1"})
            for gid, reg_p, st_g in ((gen_text_id, p_txt, "building"), (gen_mm_id, p_mm, "building")):
                self.su.execute(
                    "INSERT INTO rb_model.processing_generations("
                    "id,deployment_id,provider_config_id,embedding_fingerprint,dimensions,metric,chunker_spec,parser_spec,status"
                    ") VALUES (%s,%s,%s,%s,4,'cosine','chunk@1','parser@1',%s)",
                    (gid, self.dep, reg_p.config_digest, reg_p.fingerprint, st_g),
                )

        with self.ingest.transaction():
            tx = _Transaction(self.ingest.cursor())
            writer_ing.put(tx, text_bytes, "text/plain")
            writer_ing.put(tx, tr_bytes, "text/plain")
            for deriv_ref, d_sha, raw_d, cat in (
                (ref_a + ".text", text_sha, text_bytes, "relaybrain:document-text"),
                (ref_a + ".transcript", tr_sha, tr_bytes, "relaybrain:document-transcript"),
            ):
                self.ingest.execute(
                    "INSERT INTO rb_publication.heads("
                    "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                    ") VALUES (%s,%s,%s,%s,%s,'Derived Title','docs',%s,1,false)",
                    (self.dep, deriv_ref, self.comp, d_sha, len(raw_d), cat),
                )
                rev_id = publication.revision_id(self.dep, deriv_ref, 1, d_sha)
                revisions.record(tx, self.dep, deriv_ref, 1, d_sha, rev_id)
                self.ingest.execute(
                    publication.LEXICAL_SQL,
                    (self.dep, str(rev_id), 0, "chunk@1", d_sha, '{"end": 10, "start": 0}', raw_d.decode("utf-8")),
                )
                for gid, fp in ((gen_text_id, p_txt.fingerprint), (gen_mm_id, p_mm.fingerprint)):
                    vb = _vec_blob(4, 0.25)
                    v_hash = hashlib.sha256(vb).hexdigest()
                    staged_v = Path(self.dir) / ("vec-" + secrets.token_hex(6))
                    staged_v.write_bytes(vb)
                    os.chmod(staged_v, 0o400)
                    # Put vector artifact + chunk + projection
                    self.ingest.execute(
                        "INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES (%s,%s,'application/octet-stream') ON CONFLICT DO NOTHING",
                        (v_hash, len(vb)),
                    )
                    self.ingest.execute(
                        "INSERT INTO rb_model.vector_artifacts(deployment_id,embedding_fingerprint,input_hash,dimensions,vector_blob_hash)"
                        " VALUES (%s,%s,%s,4,%s) ON CONFLICT DO NOTHING",
                        (self.dep, fp, d_sha, v_hash),
                    )
                    self.ingest.execute(
                        "INSERT INTO rb_model.chunks(deployment_id,revision_id,generation_id,ordinal,content_hash,offsets,context_hash)"
                        " VALUES (%s,%s,%s,0,%s,%s::jsonb,%s)",
                        (self.dep, str(rev_id), gid, d_sha, json.dumps({"start": 0, "end": 10}), d_sha),
                    )
                    self.ingest.execute(
                        "INSERT INTO rb_model.projections(deployment_id,generation_id,revision_id,ordinal,embedding_fingerprint,input_hash,embedding)"
                        " VALUES (%s,%s,%s,0,%s,%s,'[0.25,0.25,0.25,0.25]'::vector)",
                        (self.dep, gid, str(rev_id), fp, d_sha),
                    )
            self.ingest.execute(
                "SELECT rb_documents.record_digestion(%s,%s,'done',false,NULL,NULL,%s,%s,'asr@1',NULL)",
                (self.dep, ref_a, ref_a + ".transcript", tr_sha),
            )
            self.ingest.execute(
                "SELECT rb_documents.record_digestion_metadata(%s,%s,'video',NULL,%s,%s,'external:multimodal')",
                (self.dep, ref_a, ref_a + ".transcript", tr_sha),
            )

        # Native readability admits .transcript before retirement; .transcript target refused by Eraser
        chain = str(uuid.uuid4())
        with self.db.connect() as su_seg:
            register_synthetic_segment(su_seg, self.dep, chain, hashlib.sha256(b"att-b7-manifest").hexdigest())
        with self.su.transaction():
            self.su.execute("INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id) VALUES('relaybrain_native',%s,%s) ON CONFLICT DO NOTHING", (self.dep, chain))
        with self.native_conn.transaction():
            self.assertEqual(
                set(document_reads.readable_refs(self.native_conn, self.dep, chain, [ref_a, ref_a + ".text", ref_a + ".transcript"])),
                {ref_a, ref_a + ".text", ref_a + ".transcript"},
            )
        with self.assertRaisesRegex(erasure.ErasureRefused, "never its derived"):
            self._eraser().execute_order(self.dep, self._order(ref_a + ".transcript"))

        # Retire Doc A, then execute full 0031 erasure
        with self.gov.transaction():
            self.gov.execute(
                "UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1 WHERE deployment_id=%s AND ref=%s",
                (self.dep, ref_a),
            )
            self.gov.execute("UPDATE rb_documents.documents SET tombstoned=true WHERE deployment_id=%s AND ref=%s", (self.dep, ref_a))

        env = self._eraser().execute_order(self.dep, self._order(ref_a))
        receipt = env["receipt"]
        self.assertEqual(receipt["erased"]["projections"], 4)  # 2 derived refs x 2 generations
        self.assertEqual(receipt["erased"]["documents"], 1)

        # Assert complete erasure of Doc A (.text, .transcript, all projections, chunks, lexical, large_media_chunks, unique CAS)
        doc_row = self.su.execute(
            "SELECT erased, tombstoned, digest_class, stored_only_reason, transcript_ref, embedding_profile, original_filename"
            " FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
            (self.dep, ref_a),
        ).fetchone()
        self.assertEqual(doc_row, (True, True, None, None, None, None, None))
        for r in (ref_a, ref_a + ".text", ref_a + ".transcript"):
            self.assertEqual(
                self.su.execute("SELECT title, tombstoned FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s", (self.dep, r)).fetchone(),
                ("", True),
            )
        self.assertEqual(
            self.su.execute("SELECT count(*) FROM rb_documents.large_media_chunks WHERE deployment_id=%s AND manifest_ref=%s", (self.dep, ref_a)).fetchone()[0],
            0,
        )
        self.assertIsNone(self.su.execute("SELECT 1 FROM rb_content.objects WHERE digest=%s", (unique_sha,)).fetchone())
        self.assertFalse(blobstore.cas_path(self.cas, unique_sha).exists())

        # Shared chunk kept for Doc B in DB and CAS!
        self.assertEqual(
            self.su.execute("SELECT count(*) FROM rb_documents.large_media_chunks WHERE deployment_id=%s AND manifest_ref=%s AND chunk_sha256=%s",
                            (self.dep, ref_b, shared_sha)).fetchone()[0],
            1,
        )
        self.assertIsNotNone(self.su.execute("SELECT 1 FROM rb_content.objects WHERE digest=%s", (shared_sha,)).fetchone())
        self.assertTrue(blobstore.cas_path(self.cas, shared_sha).exists())
        with self.native_conn.transaction():
            self.assertEqual(document_reads.readable_refs(self.native_conn, self.dep, chain, [ref_a, ref_a + ".text", ref_a + ".transcript"]), [])

    def test_lifetime_and_project_storage_quotas_enforce_and_reclaim_on_erasure(self):
        with self.su.transaction():
            tx = _Transaction(self.su.cursor())
            self.assertEqual(quotas.get_policy(tx, self.dep)["accountLifetimeBytes"], 10 * 1024 * 1024 * 1024)
            quotas.save_policy(
                tx,
                self.dep,
                {"accountDailyBytes": 1024 * 1024, "accountLifetimeBytes": 200, "defaultProjectBytes": None},
                updated_by="admin",
            )
            quotas.set_project_quota(tx, self.dep, "proj-quota-1", 150, updated_by="admin")

        # Upload 120 bytes into proj-quota-1 under acct-q1
        doc1_ref, _ = self._commit_doc(
            compartment=self.proj_comp,
            owner_account="acct-q1",
            project_id="proj-quota-1",
            media_type="text/plain",
            payload=b"A" * 120,
            digest_class="text",
        )
        with self.su.transaction():
            tx = _Transaction(self.su.cursor())
            self.assertEqual(quotas.account_lifetime_used_bytes(tx, self.dep, "acct-q1"), 120)
            # Another 90 bytes for acct-q1 hits lifetime_quota (120+90=210 > 200)
            self.assertEqual(quotas.check_storage_quotas(tx, self.dep, "acct-q1", None, 90), "lifetime_quota")
            # Another 40 bytes in proj-quota-1 from acct-q2 hits project_quota (120+40=160 > 150) even though acct-q2 lifetime is 0
            self.assertEqual(quotas.check_storage_quotas(tx, self.dep, "acct-q2", "proj-quota-1", 40), "project_quota")

        # Retire + erase doc1 -> reclaims both lifetime and project quota!
        with self.gov.transaction():
            self.gov.execute(
                "UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1 WHERE deployment_id=%s AND ref=%s",
                (self.dep, doc1_ref),
            )
            self.gov.execute("UPDATE rb_documents.documents SET tombstoned=true WHERE deployment_id=%s AND ref=%s", (self.dep, doc1_ref))
        self._eraser().execute_order(self.dep, self._order(doc1_ref))

        with self.su.transaction():
            tx = _Transaction(self.su.cursor())
            self.assertEqual(quotas.account_lifetime_used_bytes(tx, self.dep, "acct-q1"), 0)
            self.assertIsNone(quotas.check_storage_quotas(tx, self.dep, "acct-q1", "proj-quota-1", 120))

    def test_per_account_daily_transcription_quota_and_external_spend_cap_hard_stop(self):
        doc_a, _ = self._commit_doc(owner_account="acct-tx-a", media_type="audio/wav", digest_class="audio")
        doc_b, _ = self._commit_doc(owner_account="acct-tx-b", media_type="audio/wav", digest_class="audio")
        with self.su.transaction():
            tx = _Transaction(self.su.cursor())
            quotas.save_policy(
                tx,
                self.dep,
                {"transcriptionMaxMinutesPerDay": 1, "externalDailySpendCapMicrousd": 500},
                updated_by="admin",
            )

        with self.ingest.transaction():
            tx = _Transaction(self.ingest.cursor())
            ok1, used1, lim1, acct1 = quotas.check_and_record_transcription_seconds(tx, self.dep, doc_a, 50)
            self.assertTrue(ok1)
            self.assertEqual((used1, lim1, acct1), (50, 60, "acct-tx-a"))
            # Over 60s limit for acct-tx-a -> refused
            ok2, used2, _, _ = quotas.check_and_record_transcription_seconds(tx, self.dep, doc_a, 20)
            self.assertFalse(ok2)
            self.assertEqual(used2, 50)
            # acct-tx-b in same deployment still has its full 60s daily quota!
            ok_b, used_b, _, acct_b = quotas.check_and_record_transcription_seconds(tx, self.dep, doc_b, 40)
            self.assertTrue(ok_b)
            self.assertEqual((used_b, acct_b), (40, "acct-tx-b"))

            # External spend cap hard stop: 300 ok, +300 (> 500) refused without charging!
            sp1, u1, cap1 = quotas.check_and_record_external_spend(tx, self.dep, "acct-tx-a", 300)
            self.assertTrue(sp1)
            self.assertEqual((u1, cap1), (300, 500))
            sp2, u2, _ = quotas.check_and_record_external_spend(tx, self.dep, "acct-tx-b", 300)
            self.assertFalse(sp2)
            self.assertEqual(u2, 300)


if __name__ == "__main__":
    unittest.main()
