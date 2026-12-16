"""Live PostgreSQL 16 + pgvector drills for slice DD-1:
migration 0022_documents, single-door trigger enforcement, document + derived-head erasure,
shared sharded CAS writer, and the crash-after-link reconcile + governed reclaim drill.
"""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from types import MappingProxyType
from unittest import mock

from support import erasure_fixture as ef
from support import pg_live

DSN = pg_live.dsn()
ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0022_documents.sql"
PROVISIONING = ROOT / "deployment" / "target-roles" / "provision-documents.sql"
PROPOSAL_ENV = "RB_TEST_DOCUMENTS_PROPOSAL"
GOVERNOR = "relaybrain_governor"
INGEST = "relaybrain_ingest"
ERASURE_LOGIN = "relaybrain_erasure"
RETENTION = {"backup_retention_days": 14, "wal_archive_retention_days": None}


def proposal_text():
    return Path(os.environ.get(PROPOSAL_ENV) or MIGRATION).read_text("utf-8")


def sqlstate(error):
    return getattr(error, "sqlstate", None)


def idle(connection):
    """commit_staged opens its own transaction: end a read the test left open on the connection."""
    if int(connection.info.transaction_status) != 0:
        connection.rollback()


class DocumentsDatabase(pg_live.OperatorDatabase):
    """The operator's build of the registered migrations through 0021, then 0022_documents and its provisioning (on the
    registered path the runner also applies 0023_documents_ingest_door, and provision-documents-ingest.sql follows)."""

    PROVISIONING = tuple(n for n in pg_live.STORE_PROVISIONING if n not in pg_live.DOCUMENTS_PROVISIONING + ("provision-cutover.sql", "provision-native-notes-stats.sql"))

    def __init__(self, prefix):
        from relaybrain.foundation.postgres import migrations

        full = migrations.REGISTRY
        saved_mutant = os.environ.pop(pg_live.SQL_MUTANT_ENV, None)
        migrations.REGISTRY = MappingProxyType({v: e for v, e in full.items() if v <= 21})
        try:
            super().__init__(prefix)
        finally:
            migrations.REGISTRY = full
            if saved_mutant is not None:
                os.environ[pg_live.SQL_MUTANT_ENV] = saved_mutant
        self.via_runner = None

    def apply(self):
        from relaybrain.foundation.postgres import migration_runner

        self.via_runner = not os.environ.get(PROPOSAL_ENV)
        if self.via_runner:
            self.upgraded = pg_live.upgrade_past_provisioned(
                self,
                lambda: self.login("relaybrain_migration_owner"),
                past_reserved=True,
            )
        else:
            with pg_live.login_retry(lambda: self.login("relaybrain_migration_owner", autocommit=True)) as owner:
                owner.execute(proposal_text())
        with self.connect(autocommit=True) as connection:
            connection.execute(PROVISIONING.read_text("utf-8"))
        if self.via_runner:       # the runner applied 0023..0027 after 0022: ingest & cutover provisioning too
            self.superuser_script("provision-documents-ingest.sql")
            self.superuser_script("provision-cutover.sql")
            self.superuser_script("provision-native-notes-stats.sql")
        if self.via_runner:
            with pg_live.login_retry(lambda: self.login("relaybrain_migration_owner")) as owner:
                self.verified = migration_runner.Runner(owner).verify()
        with self.connect(autocommit=True) as connection:
            connection.execute("CREATE EXTENSION IF NOT EXISTS pageinspect")
            pg_live.apply_sql_mutant(connection)
        for role in (GOVERNOR, INGEST, ERASURE_LOGIN):
            self.passwords[role] = secrets.token_hex(16)
            self._password(self.psycopg.sql, role)


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class DocumentsLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from relaybrain.foundation import blobstore
        from relaybrain.foundation.postgres import cas, erasure, lexical, migration_runner, migrations, native, revisions

        cls.psycopg = psycopg
        cls.blobstore = blobstore
        cls.cas_sql = cas
        cls.erasure = erasure
        cls.lexical = lexical
        cls.runner = migration_runner
        cls.migrations = migrations
        cls.native = native
        cls.revisions = revisions
        cls.dir = tempfile.mkdtemp(prefix="rb-dd1-live-")
        cls.cas = Path(cls.dir) / "cas"
        cls.cas.mkdir(mode=0o700)
        cls.staging_dir = Path(cls.dir) / "staging"
        cls.staging_dir.mkdir(mode=0o700)
        cls.reports_dir = Path(cls.dir) / "reports"
        cls.reports_dir.mkdir(mode=0o700)
        cls.db = DocumentsDatabase("rb_dd1_")
        cls.handles = []
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.handles.append(cls.su)
            cls.corpus = ef.Corpus(cls.su, str(cls.cas), 2021)
            cls.comp = cls.corpus.compartment()
            cls.other_comp = cls.corpus.compartment()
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
    def dep(self):
        return self.corpus.deployment

    def eraser(self, fault=None):
        return self.erasure.Eraser(self.eraser_login, self.owner, str(self.cas), RETENTION, fault=fault)

    def refused(self, state, fragment, call):
        with self.assertRaises(self.psycopg.Error) as caught:
            call()
        self.assertEqual(sqlstate(caught.exception), state, str(caught.exception))
        if fragment:
            self.assertIn(fragment, str(caught.exception))
        return caught.exception

    def _doc_ref(self):
        return "doc/" + secrets.token_hex(16)

    def _commit_document_as_governor(
        self,
        ref=None,
        compartment=None,
        payload=None,
        title="Original Document Title",
        media_type="application/pdf",
        original_filename="report.pdf",
        page_count=3,
        digestion_state="queued",
        review_paused=False,
        tombstoned=False,
        probe_verdicts=None,
        derived_ref=None,
        derived_sha256=None,
        enriched_by=None,
    ):
        ref = ref or self._doc_ref()
        compartment = compartment or self.comp
        payload = payload if payload is not None else ("PDF-ORIGINAL-" + secrets.token_hex(8)).encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        staged = self.staging_dir / ("stage-" + secrets.token_hex(8))
        staged.write_bytes(payload)
        os.chmod(staged, 0o400)
        writer = self.blobstore.CasWriter(self.cas)

        def db_work(tx, obj_ref):
            tx.execute(
                "INSERT INTO rb_publication.heads("
                "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                ") VALUES (%s,%s,%s,%s,%s,%s,'docs','relaybrain:document',1,%s)",
                (self.dep, ref, compartment, digest, len(payload), title, tombstoned),
            )
            tx.execute(
                "INSERT INTO rb_content.revisions("
                "id,deployment_id,ref,publication_version,content_sha256"
                ") VALUES (%s,%s,%s,1,%s)",
                (str(uuid.uuid4()), self.dep, ref, digest),
            )
            tx.execute(
                "INSERT INTO rb_documents.documents("
                "deployment_id,ref,compartment_id,owner_account,captured_by,authority,project_id,task_id,"
                "media_type,byte_length,page_count,original_filename,probe_verdicts,digestion_state,"
                "review_paused,quarantine_sha256,quarantine_length,released_sha256,derived_ref,derived_sha256,enriched_by,tombstoned"
                ") VALUES (%s,%s,%s,'acct-1','user-1','human-authored','proj-1','task-1',"
                "%s,%s,%s,%s,%s::jsonb,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    self.dep,
                    ref,
                    compartment,
                    media_type,
                    len(payload),
                    page_count,
                    original_filename,
                    json.dumps(probe_verdicts if probe_verdicts is not None else {"magic": "ok", "structure": "ok"}),
                    digestion_state,
                    review_paused,
                    digest if review_paused else None,
                    len(payload) if review_paused else None,
                    None if review_paused else digest,
                    derived_ref,
                    derived_sha256,
                    enriched_by,
                    tombstoned,
                ),
            )
            tx.execute(
                "INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES (%s,'documents/digest')",
                (str(uuid.uuid4()),),
            )

        idle(self.gov)
        writer.commit_staged(
            self.gov,
            staged,
            digest=digest,
            byte_length=len(payload),
            media_type=media_type,
            db_work=db_work,
        )
        return ref, digest, payload

    # ---- 1. Migration runner & preconditions --------------------------------------------------------------------------

    def test_runner_applies_0022_and_refuses_replay_open_erasure_or_preexisting_doc_head(self):
        ledger = self.su.execute(
            "SELECT count(*) FROM rb_migrations.applied WHERE version=22 AND filename='0022_documents.sql'"
        ).fetchone()[0]
        if self.db.via_runner:
            self.assertEqual(ledger, 1)
            self.assertEqual(
                (self.db.upgraded["applied"], self.db.upgraded["previous"], self.db.upgraded["version"]),
                (["0022_documents.sql", "0023_documents_ingest_door.sql", "0024_governor_basis_kind.sql",
                  "0025_lifecycle_schema_v2_group_spaces.sql", "0026_group_and_public_compartments.sql",
                  "0027_pg_cutover_parity_and_audit_archive.sql", "0028_codemap_foundations.sql", "0029_native_notes_and_stats.sql", "0030_provider_kinds_and_digestion_settings.sql", "0031_erasure_extension_and_quotas.sql", "0032_large_media.sql", "0033_vault_import_map.sql", "0034_import_owner_only.sql", "0035_overview_stats_v3.sql", "0036_graph_cluster_paging.sql", "0037_codemap_erasure_registry.sql", "0038_e1516_ocr_vision_settings.sql", "0039_notes_connectivity_list.sql", "0040_vector_search_hnsw_stability.sql"], 21, 40),
            )
            self.assertEqual(self.db.verified, {"version": 40, "verified": True})

        # Replaying 0022 is refused (its own message still says 0021: the approved bytes)
        with self.su.transaction(force_rollback=True):
            self.refused("55000", "0021_documents already applied", lambda: self.su.execute(proposal_text()))

        # An open erasure request refuses the precondition
        with self.su.transaction(force_rollback=True):
            self.su.execute("DROP SCHEMA rb_documents CASCADE")
            self.su.execute("ALTER TABLE rb_erasure.requests DISABLE TRIGGER ALL")
            self.su.execute(
                "INSERT INTO rb_erasure.requests(id,deployment_id,ref,tombstone_version,plan,opened_by)"
                " VALUES (%s,%s,'plain/x',1,'{}'::jsonb,'op')",
                (str(uuid.uuid4()), self.dep),
            )
            self.refused("55006", "0021 refused: an erasure request is open", lambda: self.su.execute(proposal_text()))

    # ---- 2. U1 forward constraint on rb_content.objects ---------------------------------------------------------------

    def test_u1_objects_byte_length_capped_at_16_mib(self):
        d_ok = hashlib.sha256(b"max-16-mib").hexdigest()
        d_bad = hashlib.sha256(b"over-16-mib").hexdigest()
        with self.su.transaction(force_rollback=True):
            self.su.execute(
                "INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES (%s,16777216,'application/pdf')",
                (d_ok,),
            )
            self.refused(
                "23514",
                "objects_byte_length_max",
                lambda: self.su.execute(
                    "INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES (%s,16777217,'application/pdf')",
                    (d_bad,),
                ),
            )

    # ---- 3. Single-door trigger & role grants -------------------------------------------------------------------------

    def test_single_door_governor_and_ingest_head_and_document_enforcement(self):
        ref, digest, payload = self._commit_document_as_governor(
            original_filename="architecture.pdf",
            page_count=5,
        )
        # Deferred head_agreement: inserting a doc/<32 hex> head without rb_documents.documents row is refused at COMMIT
        orphan_ref = self._doc_ref()
        def orphan_head():
            with self.gov.transaction():
                self.gov.execute(
                    "INSERT INTO rb_publication.heads("
                    "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                    ") VALUES (%s,%s,%s,%s,%s,'Orphan','docs','relaybrain:document',1,false)",
                    (self.dep, orphan_ref, self.comp, digest, len(payload)),
                )
        self.refused("23514", "every document head must have a matching rb_documents.documents row", orphan_head)

        # Governor cannot insert a derived head doc/<32 hex>.text
        derived_ref = ref + ".text"
        def gov_insert_derived():
            with self.gov.transaction():
                self.gov.execute(
                    "INSERT INTO rb_publication.heads("
                    "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                    ") VALUES (%s,%s,%s,%s,%s,'Derived','docs','relaybrain:document-text',1,false)",
                    (self.dep, derived_ref, self.comp, digest, len(payload)),
                )
        self.refused("42501", "notes only", gov_insert_derived)

        # Governor column-specific UPDATE on rb_documents.documents: can update (tombstoned, review_paused, released_sha256),
        # cannot update immutable columns (owner_account, byte_length, original_filename)
        for bad_col, val in (("owner_account", "'evil'"), ("byte_length", "42"), ("original_filename", "'hacked.pdf'")):
            with self.subTest(bad_col=bad_col):
                def update_bad_col():
                    with self.gov.transaction():
                        self.gov.execute(
                            f"UPDATE rb_documents.documents SET {bad_col}={val} WHERE deployment_id=%s AND ref=%s",
                            (self.dep, ref),
                        )
                self.refused("42501", "", update_bad_col)

        # Ingest cannot insert an original doc/<32 hex> head
        ingest_doc_ref = self._doc_ref()
        def ingest_insert_original():
            with self.ingest.transaction():
                self.ingest.execute(
                    "INSERT INTO rb_publication.heads("
                    "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                    ") VALUES (%s,%s,%s,%s,%s,'Ingest Orig','docs','relaybrain:document',1,false)",
                    (self.dep, ingest_doc_ref, self.comp, digest, len(payload)),
                )
        self.refused("42501", "only the governor writes document heads", ingest_insert_original)

        # Ingest cannot insert derived head when original is missing, review_paused=true, tombstoned=true, or wrong compartment
        missing_derived = self._doc_ref() + ".text"
        def ingest_missing_orig():
            with self.ingest.transaction():
                self.ingest.execute(
                    "INSERT INTO rb_publication.heads("
                    "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                    ") VALUES (%s,%s,%s,%s,%s,'Derived','docs','relaybrain:document-text',1,false)",
                    (self.dep, missing_derived, self.comp, digest, len(payload)),
                )
        self.refused("42501", "derived document head requires a live released original", ingest_missing_orig)

        # Pause review on ref -> ingest refused on derived head
        with self.gov.transaction():
            self.gov.execute(
                "UPDATE rb_documents.documents SET review_paused=true WHERE deployment_id=%s AND ref=%s",
                (self.dep, ref),
            )
        self.refused("42501", "derived document head requires a live released original",
                     lambda: self._ingest_try_derived(derived_ref, self.comp, digest, len(payload)))

        # A retired (tombstoned) original refuses its derived head: a retire that races a digest wins (design 6.3)
        retired_ref, retired_digest, retired_payload = self._commit_document_as_governor()
        with self.gov.transaction():
            self.gov.execute("UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1"
                             " WHERE deployment_id=%s AND ref=%s", (self.dep, retired_ref))
            self.gov.execute("UPDATE rb_documents.documents SET tombstoned=true WHERE deployment_id=%s AND ref=%s",
                             (self.dep, retired_ref))
        self.refused("42501", "derived document head requires a live released original",
                     lambda: self._ingest_try_derived(retired_ref + ".text", self.comp, retired_digest, len(retired_payload)))

        # Wrong compartment refused even when review_paused=false
        with self.gov.transaction():
            self.gov.execute(
                "UPDATE rb_documents.documents SET review_paused=false, released_sha256=%s WHERE deployment_id=%s AND ref=%s",
                (digest, self.dep, ref),
            )
        self.refused(
            "42501",
            "derived document head requires a live released original",
            lambda: self._ingest_try_derived(derived_ref, self.other_comp, digest, len(payload)),
        )

        # Ingest CAN insert derived head doc/<32 hex>.text when original is committed, live, unpaused, and in same compartment
        derived_bytes = ("DERIVED-MARKDOWN-" + secrets.token_hex(8)).encode("utf-8")
        derived_sha = hashlib.sha256(derived_bytes).hexdigest()
        staged_derived = self.staging_dir / ("derived-" + secrets.token_hex(8))
        staged_derived.write_bytes(derived_bytes)
        os.chmod(staged_derived, 0o400)
        writer = self.blobstore.CasWriter(self.cas)

        def ingest_db_work(tx, obj_ref):
            tx.execute(
                "INSERT INTO rb_publication.heads("
                "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                ") VALUES (%s,%s,%s,%s,%s,'Derived Text','docs','relaybrain:document-text',1,false)",
                (self.dep, derived_ref, self.comp, derived_sha, len(derived_bytes)),
            )
            tx.execute(
                "INSERT INTO rb_content.revisions("
                "id,deployment_id,ref,publication_version,content_sha256"
                ") VALUES (%s,%s,%s,1,%s)",
                (str(uuid.uuid4()), self.dep, derived_ref, derived_sha),
            )

        idle(self.ingest)
        writer.commit_staged(
            self.ingest,
            staged_derived,
            digest=derived_sha,
            byte_length=len(derived_bytes),
            media_type="text/markdown",
            db_work=ingest_db_work,
        )

        # Ingest CANNOT update derived head after insert
        def ingest_update_derived():
            with self.ingest.transaction():
                self.ingest.execute(
                    "UPDATE rb_publication.heads SET title='Changed', publication_version=2 WHERE deployment_id=%s AND ref=%s",
                    (self.dep, derived_ref),
                )
        self.refused("42501", "derived document heads cannot be updated by ingest", ingest_update_derived)

        # Governor CANNOT update derived head to change title or content_sha256, ONLY to set tombstoned=true with publication_version=OLD+1
        def gov_bad_derived_update():
            with self.gov.transaction():
                self.gov.execute(
                    "UPDATE rb_publication.heads SET title='Changed', tombstoned=true, publication_version=2"
                    " WHERE deployment_id=%s AND ref=%s",
                    (self.dep, derived_ref),
                )
        self.refused("42501", "the governor may only tombstone a derived document head", gov_bad_derived_update)

        # Governor CAN retire both original and derived head (tombstoned=true, publication_version=OLD+1)
        with self.gov.transaction():
            self.gov.execute(
                "UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1"
                " WHERE deployment_id=%s AND ref=%s",
                (self.dep, ref),
            )
            self.gov.execute(
                "UPDATE rb_documents.documents SET tombstoned=true WHERE deployment_id=%s AND ref=%s",
                (self.dep, ref),
            )
            self.gov.execute(
                "UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1"
                " WHERE deployment_id=%s AND ref=%s",
                (self.dep, derived_ref),
            )

    def _ingest_try_derived(self, derived_ref, compartment, digest, byte_length):
        with self.ingest.transaction():
            self.ingest.execute(
                "INSERT INTO rb_publication.heads("
                "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                ") VALUES (%s,%s,%s,%s,%s,'Derived','docs','relaybrain:document-text',1,false)",
                (self.dep, derived_ref, compartment, digest, byte_length),
            )

    # ---- 4. Full erasure drill on document original + derived head + deduped CAS object -------------------------------

    def test_erasure_of_document_original_and_derived_head_and_dedupe_preservation(self):
        secret_filename = "zqxdocfile" + secrets.token_hex(6) + ".pdf"
        secret_probe = "zqxdocprobe" + secrets.token_hex(6)
        secret_orig_body = ("zqxdocorig" + secrets.token_hex(8)).encode("utf-8")
        secret_derived_word = "zqxdocderived" + secrets.token_hex(6)
        secret_derived_body = ("# Document Heading\n\n" + secret_derived_word).encode("utf-8")

        ref = self._doc_ref()
        derived_ref = ref + ".text"
        derived_sha = hashlib.sha256(secret_derived_body).hexdigest()

        ref, orig_sha, _ = self._commit_document_as_governor(
            ref=ref,
            payload=secret_orig_body,
            title="Secret Document Title " + secret_filename,
            original_filename=secret_filename,
            page_count=12,
            probe_verdicts={"verdict": secret_probe},
            derived_ref=derived_ref,
            derived_sha256=derived_sha,
            enriched_by="digester-v1",
        )

        # Commit derived head + revision + lexical_chunks as ingest
        staged_derived = self.staging_dir / ("derived-erase-" + secrets.token_hex(8))
        staged_derived.write_bytes(secret_derived_body)
        os.chmod(staged_derived, 0o400)
        writer = self.blobstore.CasWriter(self.cas)
        derived_rev_id = str(uuid.uuid4())

        def ingest_work(tx, obj_ref):
            tx.execute(
                "INSERT INTO rb_publication.heads("
                "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                ") VALUES (%s,%s,%s,%s,%s,%s,'docs','relaybrain:document-text',1,false)",
                (self.dep, derived_ref, self.comp, derived_sha, len(secret_derived_body), "Derived " + secret_derived_word),
            )
            tx.execute(
                "INSERT INTO rb_content.revisions("
                "id,deployment_id,ref,publication_version,content_sha256"
                ") VALUES (%s,%s,%s,1,%s)",
                (derived_rev_id, self.dep, derived_ref, derived_sha),
            )
            tx.execute(
                "INSERT INTO rb_lexical.lexical_chunks("
                "deployment_id,revision_id,ordinal,chunker_spec,content_hash,offsets,search_config,projection_version,lexemes"
                ") VALUES (%s,%s,0,'relaybrain-chunker/1',%s,'{\"start\":0,\"end\":10}'::jsonb,'simple',1,to_tsvector('simple',%s))",
                (self.dep, derived_rev_id, derived_sha, secret_derived_word),
            )

        idle(self.ingest)
        writer.commit_staged(
            self.ingest,
            staged_derived,
            digest=derived_sha,
            byte_length=len(secret_derived_body),
            media_type="text/markdown",
            db_work=ingest_work,
        )

        # Also create a second pair of documents sharing a deduped payload to prove dedupe preservation on erase
        shared_payload = ("SHARED-DEDUPE-DOC-" + secrets.token_hex(8)).encode("utf-8")
        ref_shared_1, shared_sha, _ = self._commit_document_as_governor(
            compartment=self.comp,
            payload=shared_payload,
            original_filename="shared1.pdf",
        )
        ref_shared_2, _, _ = self._commit_document_as_governor(
            compartment=self.other_comp,
            payload=shared_payload,
            original_filename="shared2.pdf",
        )

        # Retire `ref` (and its derived head) and `ref_shared_1`
        with self.gov.transaction():
            for r in (ref, ref_shared_1):
                self.gov.execute(
                    "UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1"
                    " WHERE deployment_id=%s AND ref=%s",
                    (self.dep, r),
                )
                self.gov.execute(
                    "UPDATE rb_documents.documents SET tombstoned=true WHERE deployment_id=%s AND ref=%s",
                    (self.dep, r),
                )
            self.gov.execute(
                "UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1"
                " WHERE deployment_id=%s AND ref=%s",
                (self.dep, derived_ref),
            )

        # Run erasure on `ref`
        req_id, receipt = self.eraser().erase(self.dep, ref)
        self.assertEqual(
            self.eraser().state(self.dep, req_id)["steps"],
            list(self.erasure.DOCUMENTS_STEPS),
        )
        self.assertEqual(receipt["erased"]["documents"], 1)
        self.assertEqual(receipt["erased"]["revisions"], 2)  # original + derived

        # Verify rb_documents.documents row for `ref`: content-derived columns cleared, commitments preserved, erased=true
        doc_row = self.su.execute(
            "SELECT original_filename, probe_verdicts, page_count, enriched_by, erased, tombstoned,"
            " byte_length, released_sha256, derived_sha256, compartment_id::text"
            " FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
            (self.dep, ref),
        ).fetchone()
        self.assertEqual(
            doc_row,
            (
                None,
                None,
                None,
                None,
                True,
                True,
                len(secret_orig_body),
                orig_sha,
                derived_sha,
                self.comp,
            ),
        )

        # Both heads redacted (title = '') and tombstoned = true
        for r in (ref, derived_ref):
            h_row = self.su.execute(
                "SELECT title, tombstoned FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
                (self.dep, r),
            ).fetchone()
            self.assertEqual(h_row, ("", True), r)

        # Unreferenced CAS files for orig_sha and derived_sha removed from sharded CAS
        self.assertFalse(self.blobstore.cas_path(self.cas, orig_sha).exists())
        self.assertFalse(self.blobstore.cas_path(self.cas, derived_sha).exists())

        # Raw page check: neither secret_filename, secret_probe, nor secret_derived_word remains in heap/TOAST/index pages
        patterns = {
            "filename": secret_filename.encode("utf-8"),
            "probe": secret_probe.encode("utf-8"),
            "derived": secret_derived_word.encode("utf-8"),
        }
        hits = ef.page_hits(self.su, patterns)
        self.assertEqual(hits, {"filename": [], "probe": [], "derived": []})

        # Now erase ref_shared_1 while ref_shared_2 still references shared_sha: shared CAS file and objects row MUST remain!
        _, receipt_shared = self.eraser().erase(self.dep, ref_shared_1)
        self.assertEqual(receipt_shared["erased"]["documents"], 1)
        self.assertTrue(
            self.blobstore.cas_path(self.cas, shared_sha).exists(),
            "deduped CAS file referenced by another document must survive erasure",
        )
        self.assertEqual(self.native.hydrate(self.cas, shared_sha), shared_payload)

    # ---- 5. The shared CAS writer: lock across COMMIT, rollback unlink, crash drill, reconcile/scrub/reclaim -----------

    FAIL_AT_COMMIT = "dd1-fail-at-commit"

    def _commit_failure_fixture(self):
        """A deferred constraint trigger (disposable database, superuser) that fails the COMMIT of a transaction which
        inserted a head titled FAIL_AT_COMMIT, 1.5 s into the COMMIT: the failure the rollback unlink must survive."""
        self.su.execute(
            "CREATE OR REPLACE FUNCTION public.dd1_fail_at_commit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER"
            " SET search_path=pg_catalog AS $f$ BEGIN IF NEW.title='" + self.FAIL_AT_COMMIT + "' THEN PERFORM pg_sleep(1.5);"
            " RAISE EXCEPTION 'dd1 commit failure' USING ERRCODE='P0001'; END IF; RETURN NULL; END $f$")
        self.su.execute("DROP TRIGGER IF EXISTS dd1_fail_at_commit ON rb_publication.heads")
        self.su.execute("CREATE CONSTRAINT TRIGGER dd1_fail_at_commit AFTER INSERT ON rb_publication.heads"
                        " DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.dd1_fail_at_commit()")
        self.addCleanup(self.su.execute, "DROP TRIGGER IF EXISTS dd1_fail_at_commit ON rb_publication.heads")

    def _stage(self, payload, name="stage"):
        staged = self.staging_dir / (name + "-" + secrets.token_hex(8))
        staged.write_bytes(payload)
        os.chmod(staged, 0o600)
        return staged

    def _document_work(self, ref, digest, length, title="Document"):
        """db_work for one original: head, revision, document row and outbox row, as relaybrain_governor."""
        def work(tx, obj_ref):
            tx.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,"
                       "category,publication_version,tombstoned) VALUES (%s,%s,%s,%s,%s,%s,'docs','relaybrain:document',1,false)",
                       (self.dep, ref, self.comp, digest, length, title))
            tx.execute("INSERT INTO rb_content.revisions(id,deployment_id,ref,publication_version,content_sha256)"
                       " VALUES (%s,%s,%s,1,%s)", (str(uuid.uuid4()), self.dep, ref, digest))
            tx.execute("INSERT INTO rb_documents.documents(deployment_id,ref,compartment_id,owner_account,captured_by,authority,"
                       "media_type,byte_length,digestion_state) VALUES (%s,%s,%s,'acct-1','relaybrain/acct-1','human-authored',"
                       "'application/pdf',%s,'queued')", (self.dep, ref, self.comp, length))
            tx.execute("INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES (%s,'document-digest')", (str(uuid.uuid4()),))
        return work

    def _object_row(self, digest):
        return self.su.execute("SELECT byte_length FROM rb_content.objects WHERE digest=%s", (digest,)).fetchone()

    def _drill_root(self):
        root = Path(tempfile.mkdtemp(prefix="cas-", dir=self.dir))
        os.chmod(root, 0o700)
        return root

    def _ledger(self, action, digest):
        return self.su.execute("SELECT body FROM rb_governor.ledger WHERE body->>'action'=%s AND body->>'digest'=%s ORDER BY seq",
                               (action, digest)).fetchall()

    def test_the_lock_is_held_across_commit_so_a_concurrent_same_digest_commit_never_loses_its_file(self):
        # A commits the digest first and fails 1.5 s INTO its COMMIT; B commits the same bytes meanwhile. Held across
        # the COMMIT, the lock makes B wait until A has unlinked the file A created: B then links its own (created) and
        # the record B committed has its bytes. A writer that lets go of the lock before the COMMIT lets B dedupe onto
        # A's file, which A's rollback then removes under B's committed row.
        self._commit_failure_fixture()
        payload = ("CONCURRENT-SAME-DIGEST-" + secrets.token_hex(8)).encode()
        digest = hashlib.sha256(payload).hexdigest()
        target = self.blobstore.cas_path(self.cas, digest)
        writer = self.blobstore.CasWriter(self.cas)
        first, second = self.db.login(GOVERNOR), self.db.login(GOVERNOR)
        self.addCleanup(first.close)
        self.addCleanup(second.close)
        outcome = {}

        def run(name, connection, title):
            ref = self._doc_ref()
            try:
                outcome[name] = writer.commit_staged(connection, self._stage(payload, name), digest=digest, byte_length=len(payload),
                                                     media_type="application/pdf",
                                                     db_work=self._document_work(ref, digest, len(payload), title))
            except BaseException as error:              # the test reads it below
                outcome[name] = error

        a = threading.Thread(target=run, args=("a", first, self.FAIL_AT_COMMIT))
        a.start()
        deadline = time.monotonic() + 10
        while not target.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(target.exists(), "A linked its file")
        b = threading.Thread(target=run, args=("b", second, "Concurrent B"))
        b.start()
        a.join(30)
        b.join(30)
        self.assertIsInstance(outcome["a"], self.psycopg.Error)
        self.assertIn("dd1 commit failure", str(outcome["a"]))
        self.assertIsInstance(outcome["b"], self.blobstore.CommitResult, repr(outcome["b"]))
        self.assertTrue(outcome["b"].created, "B waited for A's rollback unlink, then linked its own file")
        self.assertEqual(self._object_row(digest), (len(payload),))
        self.assertEqual(self.native.hydrate(self.cas, digest), payload, "B's committed record has its bytes")

    def test_a_failed_commit_unlinks_the_file_it_created_and_never_one_it_did_not(self):
        self._commit_failure_fixture()
        writer = self.blobstore.CasWriter(self.cas)
        # (a) the database work fails before the COMMIT
        payload = ("ROLLBACK-IN-WORK-" + secrets.token_hex(8)).encode()
        digest = hashlib.sha256(payload).hexdigest()
        staged = self._stage(payload)

        def fail(tx, obj_ref):
            self.assertTrue(self.blobstore.cas_path(self.cas, digest).exists())
            raise RuntimeError("abort before commit")

        idle(self.gov)
        with self.assertRaisesRegex(RuntimeError, "abort before commit"):
            writer.commit_staged(self.gov, staged, digest=digest, byte_length=len(payload), media_type="application/pdf",
                                 db_work=fail)
        self.assertFalse(self.blobstore.cas_path(self.cas, digest).exists())
        self.assertIsNone(self._object_row(digest))
        self.assertTrue(staged.exists(), "the staged upload stays for the proposal's janitor")
        # (b) the COMMIT itself fails (a deferred constraint): the file is unlinked after the failed COMMIT, still locked
        payload = ("ROLLBACK-AT-COMMIT-" + secrets.token_hex(8)).encode()
        digest = hashlib.sha256(payload).hexdigest()
        with self.assertRaises(self.psycopg.Error):
            writer.commit_staged(self.gov, self._stage(payload), digest=digest, byte_length=len(payload),
                                 media_type="application/pdf",
                                 db_work=self._document_work(self._doc_ref(), digest, len(payload), self.FAIL_AT_COMMIT))
        self.assertFalse(self.blobstore.cas_path(self.cas, digest).exists())
        self.assertIsNone(self._object_row(digest))
        # (c) a deduped file (another record's) is never unlinked by a failed commit of the same bytes
        payload = ("ROLLBACK-DEDUPE-" + secrets.token_hex(8)).encode()
        kept_ref, digest, _ = self._commit_document_as_governor(payload=payload)
        def abort(tx, obj_ref):
            raise RuntimeError("abort before commit")

        with self.assertRaisesRegex(RuntimeError, "abort before commit"):
            writer.commit_staged(self.gov, self._stage(payload), digest=digest, byte_length=len(payload),
                                 media_type="application/pdf", db_work=abort)
        self.assertEqual(self.native.hydrate(self.cas, digest), payload)
        # The session lock is released after every outcome: an erasure-side transaction lock is free again.
        with self.su.transaction():
            self.assertTrue(self.su.execute("SELECT pg_try_advisory_xact_lock(%s)", (self.erasure.cas_lock_key(digest),)).fetchone()[0])

    def test_commit_layout_dedupe_anomaly_and_refusals(self):
        writer = self.blobstore.CasWriter(self.cas)
        payload = ("LAYOUT-" + secrets.token_hex(8)).encode()
        ref, digest, _ = self._commit_document_as_governor(payload=payload)
        target = self.blobstore.cas_path(self.cas, digest)
        self.assertEqual(target, self.cas / "sha256" / digest[:2] / digest[2:4] / digest)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)
        for directory in (target.parent, target.parent.parent, self.cas / "sha256"):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700, directory)
        # a second record of the same bytes dedupes onto the file (created False), the answer otherwise identical
        idle(self.gov)
        again = writer.commit_staged(self.gov, self._stage(payload), digest=digest, byte_length=len(payload),
                                     media_type="application/pdf",
                                     db_work=self._document_work(self._doc_ref(), digest, len(payload)))
        self.assertFalse(again.created)
        # a file under the digest's name with other bytes is an anomaly: refused, left for the operator, nothing committed
        bad = ("ANOMALY-" + secrets.token_hex(8)).encode()
        bad_digest = hashlib.sha256(bad).hexdigest()
        bad_path = self.blobstore.cas_path(self.cas, bad_digest)
        self.blobstore.ensure_shard_dirs(self.cas, bad_digest)
        bad_path.write_bytes(b"not the bytes")
        seen = []
        with self.assertRaises(self.blobstore.CasAnomaly):
            writer.commit_staged(self.gov, self._stage(bad), digest=bad_digest, byte_length=len(bad), media_type="application/pdf",
                                 db_work=self._document_work(self._doc_ref(), bad_digest, len(bad)), anomaly_sink=seen.append)
        self.assertEqual(bad_path.read_bytes(), b"not the bytes")
        self.assertEqual([e["digest"] for e in seen], [bad_digest])
        self.assertIsNone(self._object_row(bad_digest))
        # refusals before any write: the length bound, a staged file that is not the digest, an open transaction
        with self.assertRaises(self.blobstore.BlobRefused):
            writer.commit_staged(self.gov, self._stage(payload), digest=digest, byte_length=len(payload), media_type="application/pdf",
                                 max_bytes=len(payload) - 1)
        with self.assertRaises(self.blobstore.BlobRefused):
            writer.commit_staged(self.gov, self._stage(b"other"), digest=digest, byte_length=5, media_type="application/pdf")
        self.gov.execute("SELECT 1")
        try:
            with self.assertRaises(self.blobstore.BlobRefused):
                writer.commit_staged(self.gov, self._stage(payload), digest=digest, byte_length=len(payload),
                                     media_type="application/pdf")
        finally:
            self.gov.rollback()
        # the objects row refuses more than 16 MiB (U1) whatever a caller passes
        with self.assertRaises(self.blobstore.BlobRefused):
            writer.commit_staged(self.gov, self._stage(payload), digest=digest, byte_length=16777217, media_type="application/pdf")

    def test_crash_after_link_drill_reconcile_reports_and_governed_reclaim_removes_with_a_receipt(self):
        # Design 6.2's drill: a writer process killed after the link and before the COMMIT leaves one orphan. Reconcile
        # reports it (and deletes nothing), reads and an erasure are unaffected, a retried commit of the same bytes
        # adopts its orphan, and the reclaim (the erasure login) removes the other one with a ledger receipt.
        root = self._drill_root()
        writer = self.blobstore.CasWriter(root)
        live_payload = ("DRILL-LIVE-" + secrets.token_hex(8)).encode()
        live_digest = hashlib.sha256(live_payload).hexdigest()
        live_ref = self._doc_ref()
        idle(self.gov)
        writer.commit_staged(self.gov, self._stage(live_payload), digest=live_digest, byte_length=len(live_payload),
                             media_type="application/pdf", db_work=self._document_work(live_ref, live_digest, len(live_payload)))

        def crash(payload):
            digest = hashlib.sha256(payload).hexdigest()
            staged = self._stage(payload, "crash")
            conninfo = Path(self.dir) / ("gov-" + secrets.token_hex(4))
            conninfo.write_text(self.db.login_conninfo(GOVERNOR), encoding="utf-8")
            os.chmod(conninfo, 0o600)
            env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
            process = subprocess.run([sys.executable, "-c", CRASHING_WRITER, str(root), str(staged), digest, str(len(payload)),
                                      str(conninfo), self.dep, str(self.comp)], env=env, capture_output=True, text=True, timeout=120,
                                     stdin=subprocess.DEVNULL)
            conninfo.unlink()
            self.assertEqual(process.returncode, -signal.SIGKILL, process.stderr)
            self.assertTrue(self.blobstore.cas_path(root, digest).exists(), "the kill came after the link")
            self.assertIsNone(self._object_row(digest), "and before the COMMIT")
            return digest

        orphan = crash(("DRILL-ORPHAN-" + secrets.token_hex(8)).encode())
        adopted_payload = ("DRILL-ADOPTED-" + secrets.token_hex(8)).encode()
        adopted = crash(adopted_payload)
        # Young files are in flight: reported as skipped, not as orphans.
        young = self.blobstore.reconcile_cas(self.eraser_login, root)
        self.assertEqual(young["orphan_files"], [])
        self.assertEqual(set(young["skipped_in_flight"]), {orphan, adopted})
        # Ten minutes on: both are orphans; the live document's file is not; nothing was deleted.
        later = time.time() + 700
        report_path = self.reports_dir / ("reconcile-" + secrets.token_hex(4) + ".json")
        report = self.blobstore.reconcile_cas(self.eraser_login, root, report_out=report_path, clock=lambda: later)
        self.assertEqual(report["orphan_files"], sorted([orphan, adopted]))
        self.assertNotIn(live_digest, report["orphan_files"] + report["missing_files"])
        self.assertEqual(json.loads(report_path.read_text("utf-8")), report)
        for digest in (orphan, adopted, live_digest):
            self.assertTrue(self.blobstore.cas_path(root, digest).exists(), "reconcile deletes nothing")
        with self.assertRaises(self.blobstore.BlobRefused):
            self.blobstore.reconcile_cas(self.eraser_login, root, report_out=root / "inside.json")
        # Reads are unaffected; a retried commit of the same bytes adopts its orphan (dedupe, created False).
        self.assertEqual(self.native.hydrate(root, live_digest), live_payload)
        idle(self.gov)
        retried = writer.commit_staged(self.gov, self._stage(adopted_payload), digest=adopted, byte_length=len(adopted_payload),
                                       media_type="application/pdf",
                                       db_work=self._document_work(self._doc_ref(), adopted, len(adopted_payload)))
        self.assertFalse(retried.created)
        # Only the erasure login reclaims.
        with self.assertRaises(self.blobstore.BlobRefused):
            self.blobstore.reclaim_cas(self.gov, root, report_path)
        idle(self.gov)
        result = self.blobstore.reclaim_cas(self.eraser_login, root, report_path)
        self.assertEqual([r["digest"] for r in result["reclaimed"]], [orphan])
        self.assertEqual(result["skipped_referenced"], [adopted])
        self.assertEqual(result["reclaimed"][0]["operator"], ERASURE_LOGIN)
        self.assertFalse(self.blobstore.cas_path(root, orphan).exists())
        self.assertEqual(self.native.hydrate(root, adopted), adopted_payload)
        receipts = self._ledger("reclaim", orphan)
        self.assertEqual(len(receipts), 1)
        self.assertEqual((receipts[0][0]["byte_length"], receipts[0][0]["operator"]), (len(b"DRILL-ORPHAN-") + 16, ERASURE_LOGIN))
        # A second run of the same report finds nothing left to remove.
        self.assertEqual(self.blobstore.reclaim_cas(self.eraser_login, root, report_path)["skipped_missing"], [orphan])
        # An erasure over this root is unaffected by the drill: retire and erase the live document.
        with self.gov.transaction():
            self.gov.execute("UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1"
                             " WHERE deployment_id=%s AND ref=%s", (self.dep, live_ref))
            self.gov.execute("UPDATE rb_documents.documents SET tombstoned=true WHERE deployment_id=%s AND ref=%s", (self.dep, live_ref))
        self.erasure.Eraser(self.eraser_login, self.owner, str(root), RETENTION).erase(self.dep, live_ref)
        self.assertFalse(self.blobstore.cas_path(root, live_digest).exists())

    def test_reclaim_skips_a_file_changed_after_its_report_and_refuses_a_report_of_another_root(self):
        root = self._drill_root()
        payload = ("NEWER-" + secrets.token_hex(8)).encode()
        digest = hashlib.sha256(payload).hexdigest()
        self.blobstore.ensure_shard_dirs(root, digest)
        path = self.blobstore.cas_path(root, digest)
        path.write_bytes(payload)
        report_path = self.reports_dir / ("newer-" + secrets.token_hex(4) + ".json")
        report = self.blobstore.reconcile_cas(self.eraser_login, root, report_out=report_path, min_age_seconds=0)
        self.assertEqual(report["orphan_files"], [digest])
        time.sleep(0.05)
        os.chmod(path, 0o400)                                  # the inode changed after the report (ctime)
        result = self.blobstore.reclaim_cas(self.eraser_login, root, report_path)
        self.assertEqual(result["skipped_newer"], [digest])
        self.assertTrue(path.exists())
        with self.assertRaises(self.blobstore.BlobRefused):
            self.blobstore.reclaim_cas(self.eraser_login, self._drill_root(), report_path)

    def test_integrity_scrub_reports_and_records_an_anomaly_and_deletes_nothing_through_the_cli(self):
        root = self._drill_root()
        good = ("SCRUB-GOOD-" + secrets.token_hex(8)).encode()
        good_digest = hashlib.sha256(good).hexdigest()
        bad_digest = hashlib.sha256(("SCRUB-EXPECTED-" + secrets.token_hex(8)).encode()).hexdigest()
        for digest, data in ((good_digest, good), (bad_digest, b"tampered")):
            self.blobstore.ensure_shard_dirs(root, digest)
            self.blobstore.cas_path(root, digest).write_bytes(data)
        conninfo = Path(self.dir) / ("erasure-" + secrets.token_hex(4))
        conninfo.write_text(self.db.login_conninfo(ERASURE_LOGIN), encoding="utf-8")
        os.chmod(conninfo, 0o600)
        self.addCleanup(conninfo.unlink)
        out = io.StringIO()
        with redirect_stdout(out):
            code = self.blobstore.main(["scrub", "--cas-dir", str(root), "--conninfo-file", str(conninfo)])
        self.assertEqual(code, 1)
        report = json.loads(out.getvalue())
        self.assertEqual((report["verified_count"], report["ledger_failures"]), (1, 0))
        self.assertEqual([c["digest"] for c in report["corrupt_files"]], [bad_digest])
        self.assertEqual(len(self._ledger("anomaly", bad_digest)), 1)
        for digest in (good_digest, bad_digest):
            self.assertTrue(self.blobstore.cas_path(root, digest).exists())
        # The connection string never comes from the command line.
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            self.blobstore.main(["scrub", "--cas-dir", str(root), "--dsn", "x"])

    # ---- round 2 (review of 3a0ea6c2): B1, N1, N2 ------------------------------------------------------------------

    def _crash_after_link(self, root, payload):
        """Run CRASHING_WRITER: a commit SIGKILLed after its link and before its COMMIT. Returns the orphan's path."""
        digest = hashlib.sha256(payload).hexdigest()
        staged = self._stage(payload, "crash")
        conninfo = Path(self.dir) / ("gov-" + secrets.token_hex(4))
        conninfo.write_text(self.db.login_conninfo(GOVERNOR), encoding="utf-8")
        os.chmod(conninfo, 0o600)
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        try:
            process = subprocess.run([sys.executable, "-c", CRASHING_WRITER, str(root), str(staged), digest, str(len(payload)),
                                      str(conninfo), self.dep, str(self.comp)], env=env, capture_output=True, text=True,
                                     timeout=120, stdin=subprocess.DEVNULL)
        finally:
            conninfo.unlink()
        self.assertEqual(process.returncode, -signal.SIGKILL, process.stderr)
        path = self.blobstore.cas_path(root, digest)
        self.assertTrue(path.exists(), "the kill came after the link")
        self.assertIsNone(self._object_row(digest), "and before the COMMIT")
        return path

    def _lock_free(self, digest):
        with self.su.transaction():
            return self.su.execute("SELECT pg_try_advisory_xact_lock(%s)", (self.erasure.cas_lock_key(digest),)).fetchone()[0]

    def test_the_ingest_scrub_never_removes_a_document_door_crash_orphan_only_the_governed_reclaim_does(self):
        # B1 (design 6.2): an orphan is removed only by the governed reclaim, with a receipt. The N5 ingest worker's
        # per-cycle scrub (CasWriter.scan, then CasWriter.scrub) keeps its flat-root scope: the orphan a commit killed
        # after its link leaves in the sharded layout is never listed, even aged past the scrub's 300 s bound, and never
        # unlinked, even when its digest is handed in; then the ratified drill: reconcile reports it, reclaim removes it.
        from psycopg.rows import dict_row
        root = self._drill_root()
        payload = ("SCRUB-SCOPE-" + secrets.token_hex(8)).encode()
        path = self._crash_after_link(root, payload)
        digest = path.name
        old = time.time() - 400                                  # past SCRUB_MIN_AGE by mtime, the scrub's only age
        os.utime(path, (old, old))
        writer = self.blobstore.CasWriter(root)
        self.assertEqual(writer.scan(), ([], 0), "the scrub lists the flat root only")
        connection = self.db.connect(autocommit=True)
        self.addCleanup(connection.close)
        connection.row_factory = dict_row
        with connection.transaction():
            listed = writer.scrub(connection)
            handed = writer.scrub(connection, candidates=[digest])
        self.assertEqual((listed["candidates"], listed["removed"], handed["removed"]), (0, 0, 0), (listed, handed))
        self.assertTrue(path.exists(), "an orphan is removed only by the governed reclaim (design 6.2)")
        self.assertEqual(self._ledger("reclaim", digest), [])
        later = time.time() + 700
        report_path = self.reports_dir / ("scope-" + secrets.token_hex(4) + ".json")
        report = self.blobstore.reconcile_cas(self.eraser_login, root, report_out=report_path, clock=lambda: later)
        self.assertEqual(report["orphan_files"], [digest])
        self.assertTrue(path.exists(), "reconcile deletes nothing")
        result = self.blobstore.reclaim_cas(self.eraser_login, root, report_path)
        self.assertEqual([r["digest"] for r in result["reclaimed"]], [digest])
        self.assertFalse(path.exists())
        receipts = self._ledger("reclaim", digest)
        self.assertEqual([(r[0]["byte_length"], r[0]["operator"]) for r in receipts], [(len(payload), ERASURE_LOGIN)])

    def test_a_link_of_a_swapped_staged_name_is_unlinked_after_the_refusal(self):
        # N1: the staged name is replaced between the hash and the link. The link this call made points at the other
        # inode; the call refuses, and its rollback unlinks the inode it linked (lstat right after the link), so nothing
        # stays under the digest's name.
        payload = ("SWAP-" + secrets.token_hex(8)).encode()
        digest = hashlib.sha256(payload).hexdigest()
        staged = self._stage(payload, "swap")
        target = self.blobstore.cas_path(self.cas, digest)
        writer = self.blobstore.CasWriter(self.cas)
        real_link = os.link

        def swapping_link(src, dst, *args, **kwargs):
            other = Path(str(src) + ".swap")
            other.write_bytes(b"swapped bytes")
            os.replace(other, src)
            return real_link(src, dst, *args, **kwargs)
        idle(self.gov)
        with mock.patch.object(self.blobstore.os, "link", swapping_link):
            with self.assertRaisesRegex(self.blobstore.BlobRefused, "staging file changed"):
                writer.commit_staged(self.gov, staged, digest=digest, byte_length=len(payload), media_type="application/pdf",
                                     db_work=self._document_work(self._doc_ref(), digest, len(payload)))
        self.assertIsNone(self._object_row(digest))
        self.assertFalse(target.exists(), "a file this call linked is unlinked after the refusal")
        self.assertTrue(self._lock_free(digest), "the session lock is released")

    def test_reclaim_commits_its_receipt_before_it_removes_the_file_and_holds_the_lock_meanwhile(self):
        # N2 (design 6.2, "writes a receipt" before the removal): when the file is unlinked, the receipt is already
        # COMMITTED (another session reads it) and the digest's lock is still held (a commit of the same bytes cannot
        # adopt the file between the receipt and the unlink).
        root = self._drill_root()
        payload = ("RECEIPT-FIRST-" + secrets.token_hex(8)).encode()
        digest = hashlib.sha256(payload).hexdigest()
        self.blobstore.ensure_shard_dirs(root, digest)
        path = self.blobstore.cas_path(root, digest)
        path.write_bytes(payload)
        later = time.time() + 700
        report_path = self.reports_dir / ("receipt-" + secrets.token_hex(4) + ".json")
        report = self.blobstore.reconcile_cas(self.eraser_login, root, report_out=report_path, clock=lambda: later)
        self.assertEqual(report["orphan_files"], [digest])
        seen = []
        real_unlink = os.unlink

        def observing_unlink(name, *args, **kwargs):
            if Path(name) == path:
                seen.append((len(self._ledger("reclaim", digest)), self._lock_free(digest)))
            return real_unlink(name, *args, **kwargs)
        with mock.patch.object(self.blobstore.os, "unlink", observing_unlink):
            result = self.blobstore.reclaim_cas(self.eraser_login, root, report_path)
        self.assertEqual([r["digest"] for r in result["reclaimed"]], [digest])
        self.assertEqual(seen, [(1, False)], "(committed receipts, lock free) when the file was unlinked")
        self.assertFalse(path.exists())
        self.assertTrue(self._lock_free(digest), "the lock is released after the removal")


# The crashing writer of the drill (a separate process, killed after the link and before the COMMIT).
CRASHING_WRITER = """
import os, signal, sys, uuid
from pathlib import Path
import psycopg
from relaybrain.foundation import blobstore
root, staged, digest, length, conninfo, deployment, compartment = sys.argv[1:]
connection = psycopg.connect(Path(conninfo).read_text().strip())
def die(tx, ref):
    assert blobstore.cas_path(root, digest).exists()
    tx.execute("INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES (%s,'document-digest')", (str(uuid.uuid4()),))
    os.kill(os.getpid(), signal.SIGKILL)
blobstore.CasWriter(root).commit_staged(connection, staged, digest=digest, byte_length=int(length),
                                        media_type="application/pdf", db_work=die)
"""


if __name__ == "__main__":
    unittest.main()
