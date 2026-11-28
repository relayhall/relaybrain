"""Pure unit checks for slice DD-1: migration 0022_documents, shared sharded CAS writer,
orphan reconcile/scrub/reclaim CLI, and documents.* deployment configuration.
"""
import hashlib
import io
import json
import os
import re
import stat
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from relaybrain import __main__ as cli_main
from relaybrain.foundation import blobstore
from relaybrain.foundation.postgres import (
    cas,
    cas_files,
    deployment_config as dc,
    erasure,
    lexical,
    migrations,
    native,
    notes,
    reembedding,
)

ROOT = Path(__file__).resolve().parents[1]
SQL_DIR = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql"
MIGRATION = SQL_DIR / "0022_documents.sql"
PROVISIONING = ROOT / "deployment" / "target-roles" / "provision-documents.sql"
# The bytes the owner approved (unchanged by the rename from 0021 to 0022).
APPROVED = "88d24e7782f06da42773bb3da00b9e3d83934ba55d44b953e2645a444f6f6340"


def statements(text):
    body = re.sub(r"--[^\n]*", "", text)
    return [re.sub(r"\s+", " ", s).strip() for s in body.split(";") if s.strip()]


class Registered0022Tests(unittest.TestCase):
    def test_registered_where_the_runner_reads_it(self):
        self.assertTrue(MIGRATION.exists(), "0022_documents.sql must exist")
        self.assertTrue(PROVISIONING.exists(), "provision-documents.sql must exist")
        registry = json.loads((SQL_DIR / "registry.json").read_text("utf-8"))
        self.assertIn("22", registry)
        self.assertEqual(registry["21"]["file"], "0021_proposal_byte_length.sql")   # the note door's byte_length migration, below 22
        self.assertEqual(dict(migrations.RESERVED), {})   # 0024 (E854) registered at its approved bytes (P-2718)
        self.assertEqual(registry["22"], {"file": "0022_documents.sql", "sha256": APPROVED})
        self.assertEqual(migrations.REGISTRY[22], ("0022_documents.sql", APPROVED))
        self.assertEqual(migrations.registered_migration(22).sql, MIGRATION.read_bytes())
        self.assertEqual(hashlib.sha256(MIGRATION.read_bytes()).hexdigest(), APPROVED)
        snapshots = json.loads((SQL_DIR / "schema-snapshots.json").read_text("utf-8"))
        self.assertEqual(snapshots["versions"]["22"]["file"], "0022_documents.sql")
        for version in range(1, 21):
            migrations.registered_migration(version)

    def test_schema_and_tables_match_dd1_contract(self):
        text = MIGRATION.read_text("utf-8")
        self.assertIn("CREATE SCHEMA rb_documents;", text)
        self.assertIn("REVOKE ALL ON SCHEMA rb_documents FROM PUBLIC;", text)
        self.assertIn("CREATE TABLE rb_documents.documents(", text)
        docs_block = text[
            text.index("CREATE TABLE rb_documents.documents(") : text.index(
                "REVOKE ALL ON TABLE rb_documents.documents FROM PUBLIC;"
            )
        ]
        for col in (
            "deployment_id uuid NOT NULL",
            'ref text NOT NULL CHECK(ref COLLATE "C" ~ \'^doc/[0-9a-f]{32}$\')',
            "compartment_id uuid NOT NULL",
            "owner_account text NOT NULL",
            "captured_by text NOT NULL",
            "authority text NOT NULL CHECK(authority IN ('human-authored','agent-derived'))",
            "project_id text",
            "task_id text",
            "media_type text NOT NULL",
            "byte_length integer NOT NULL CHECK(byte_length>=0 AND byte_length<=16777216)",
            "page_count integer",
            "original_filename text",
            "probe_verdicts jsonb",
            "digestion_state text NOT NULL",
            "review_paused boolean NOT NULL DEFAULT false",
            "quarantine_sha256 text",
            "quarantine_length integer",
            "released_sha256 text",
            "derived_ref text",
            "derived_sha256 text",
            "enriched_by text",
            "tombstoned boolean NOT NULL DEFAULT false",
            "erased boolean NOT NULL DEFAULT false",
            "created_at timestamptz NOT NULL DEFAULT clock_timestamp()",
            "PRIMARY KEY(deployment_id,ref)",
            "CONSTRAINT documents_head FOREIGN KEY(deployment_id,ref) REFERENCES rb_publication.heads(deployment_id,ref) DEFERRABLE INITIALLY DEFERRED",
            "FOREIGN KEY(deployment_id,compartment_id) REFERENCES rb_authority.compartments(deployment_id,id)",
        ):
            self.assertIn(col, docs_block)
        self.assertNotIn("sample", docs_block)

        self.assertIn("CREATE TABLE rb_governor.document_proposals(", text)
        prop_block = text[
            text.index("CREATE TABLE rb_governor.document_proposals(") : text.index(
                "REVOKE ALL ON TABLE rb_governor.document_proposals FROM PUBLIC;"
            )
        ]
        for col in (
            "deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id)",
            "proposal_id text NOT NULL",
            "sub text NOT NULL",
            "account text NOT NULL",
            "acting_principal text NOT NULL",
            "target_compartment text NOT NULL",
            "sha256 text NOT NULL",
            "byte_length integer NOT NULL",
            "media_type text NOT NULL",
            "staging_name text",
            "original_filename text",
            "probe_verdicts jsonb",
            "sample text",
            "preview_digest text NOT NULL",
            "state text NOT NULL CHECK(state IN ('open','committing','committed','expired'))",
            "expires_at timestamptz NOT NULL",
            "created_at timestamptz NOT NULL DEFAULT clock_timestamp()",
            "PRIMARY KEY(deployment_id,proposal_id)",
        ):
            self.assertIn(col, prop_block)

        self.assertIn(
            "ALTER TABLE rb_content.objects ADD CONSTRAINT objects_byte_length_max CHECK(byte_length<=16777216);",
            text,
        )

    def test_definer_functions_pin_search_path_and_grant_nothing_in_migration(self):
        text = MIGRATION.read_text("utf-8")
        for match in re.finditer(r"CREATE (?:OR REPLACE )?FUNCTION ([a-z_.]+)\((.*?)\$f\$", text, re.S):
            self.assertIn("SET search_path=pg_catalog", match.group(0), match.group(1))
        self.assertNotRegex("\n".join(statements(text)), r"(?i)\bGRANT\b")
        self.assertIn("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_documents FROM PUBLIC;", text)
        self.assertIn("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_erasure FROM PUBLIC;", text)

    def test_erasure_step_order_and_affected_tables_extended(self):
        text = MIGRATION.read_text("utf-8")
        order = re.search(
            r"FUNCTION rb_erasure\.step_order\(\).*?SELECT ARRAY\[([^\]]*)\]::text\[\]", text, re.S
        ).group(1)
        self.assertEqual(tuple(re.findall(r"'([a-z]+)'", order)), erasure.DOCUMENTS_STEPS)
        tables = re.search(
            r"FUNCTION rb_erasure\.affected_tables\(\).*?SELECT ARRAY\[([^\]]*)\]::regclass\[\]", text, re.S
        ).group(1)
        self.assertEqual(tuple(re.findall(r"'([a-z_.]+)'", tables)), erasure.DOCUMENTS_AFFECTED_TABLES)
        self.assertEqual(
            erasure.DOCUMENTS_AFFECTED_TABLES, erasure.CHUNKS_AFFECTED_TABLES + ("rb_documents.documents",)
        )
        self.assertEqual(erasure.DOCUMENTS_STEPS[: len(erasure.DOCUMENTS_DB_STEPS)], erasure.DOCUMENTS_DB_STEPS)
        self.assertEqual(erasure.DOCUMENTS_STEPS[len(erasure.DOCUMENTS_DB_STEPS) :], ("cas", "compact"))

    def test_provisioning_grants_exact_privileges(self):
        text = PROVISIONING.read_text("utf-8")
        stmts = statements(text)
        joined = ";".join(stmts)
        self.assertNotRegex(joined, r"(?i)\bPASSWORD\b")
        self.assertNotRegex(joined, r"(?i)GRANT [^;]* TO PUBLIC")
        self.assertNotRegex(joined, r"(?i)GRANT [^;]*\bROLE\b")
        for s in stmts:
            self.assertNotRegex(s, r"(?i)(?<!NO)\b(SUPERUSER|CREATEDB|CREATEROLE|REPLICATION|BYPASSRLS)\b", s)
        self.assertIn("GRANT USAGE ON SCHEMA rb_documents TO relaybrain_governor", stmts)
        self.assertIn(
            "GRANT SELECT, INSERT, UPDATE (tombstoned, review_paused, released_sha256) ON TABLE rb_documents.documents TO relaybrain_governor",
            stmts,
        )
        self.assertIn("GRANT SELECT, INSERT, UPDATE ON TABLE rb_governor.document_proposals TO relaybrain_governor", stmts)
        self.assertIn("GRANT EXECUTE ON FUNCTION rb_documents.erasure_open(uuid, text) TO relaybrain_governor", stmts)
        self.assertIn("GRANT USAGE ON SCHEMA rb_documents TO relaybrain_ingest", stmts)
        self.assertIn(
            "GRANT EXECUTE ON FUNCTION rb_documents.admit_derived_head(uuid, text, uuid) TO relaybrain_ingest", stmts
        )
        self.assertIn("GRANT USAGE ON SCHEMA rb_documents TO relaybrain_erasure", stmts)
        self.assertIn("GRANT EXECUTE ON FUNCTION rb_documents.committed_digests() TO relaybrain_erasure", stmts)
        self.assertIn(
            "GRANT EXECUTE ON FUNCTION rb_documents.orphan_referenced(text), rb_documents.record_cas_event(text, text, bigint, text, jsonb) TO relaybrain_erasure",
            stmts,
        )

    def test_erasure_docs_header_preserves_ratified_0014_record(self):
        header = "\n".join((ROOT / "docs" / "erasure.md").read_text("utf-8").splitlines()[:20])
        self.assertIn("docs/proposals/0014-erasure/", header)


class _IdleConnection:
    """Only what commit_staged reads before its first statement: a connection with no transaction open."""

    class info:
        transaction_status = 0

    closed = False

    def transaction(self):
        raise AssertionError("a refusal must come before any database statement")


class SharedCasLayoutTests(unittest.TestCase):
    """One location function (cas_files.cas_path, design 6.1) for the writers and every reader; legacy flat files are read
    and removed, never written. The writer itself is proven against PostgreSQL in test_documents_live.py."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "cas"
        self.root.mkdir(mode=0o700)
        self.staging_dir = Path(self.tmp.name) / "staging"
        self.staging_dir.mkdir(mode=0o700)

    def test_cas_path_is_the_mm2_sharded_layout_for_every_writer(self):
        payload = b"hello sharded cas world"
        digest = hashlib.sha256(payload).hexdigest()
        expected = self.root / "sha256" / digest[:2] / digest[2:4] / digest
        self.assertEqual(cas_files.cas_path(self.root, digest), expected)
        self.assertEqual(cas_files.cas_path(str(self.root), digest), expected)
        self.assertEqual(blobstore.cas_path(self.root, digest), expected)
        writer = blobstore.CasWriter(self.root)
        self.assertEqual(writer.cas_path(digest), expected)
        self.assertEqual(reembedding.CasBlobs(writer)._path(digest), expected.resolve())
        self.assertEqual(cas_files.cas_locations(self.root, digest), (expected, self.root / digest))
        for bad in ("A" * 64, "a" * 63, "../" + "a" * 61, "", None):
            with self.subTest(bad=bad):
                with self.assertRaises(blobstore.BlobRefused):
                    blobstore.cas_path(self.root, bad)
                with self.assertRaises(cas.ContentConflict):
                    cas_files.cas_path(self.root, bad)

    def test_put_writes_the_sharded_file_and_every_reader_finds_it(self):
        payload = b"written by put"
        digest = hashlib.sha256(payload).hexdigest()
        writer = blobstore.CasWriter(self.root)
        calls = []

        class Tx:
            def execute(self, sql, params=()):
                calls.append(sql)
                rows = {cas.ENSURE_SQL: [{"digest": digest}]}.get(sql, [{"locked": True}])
                return type("C", (), {"fetchone": lambda _self: rows[0]})()

        _, created = writer.put(Tx(), payload, "text/plain")
        self.assertTrue(created)
        self.assertEqual(calls[0], blobstore.LOCK_SQL)
        target = cas_files.cas_path(self.root, digest)
        self.assertEqual(target.read_bytes(), payload)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)
        for directory in (target.parent, target.parent.parent, self.root / "sha256"):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        self.assertFalse((self.root / digest).exists(), "nothing is written in the flat layout")
        self.assertEqual(native.hydrate(self.root, digest), payload)
        with cas_files.open_cas_file(self.root, digest) as handle:
            self.assertEqual(handle.read(), payload)
        self.assertTrue(erasure.remove_cas_file(self.root, digest))
        self.assertFalse(target.exists())

    def test_a_legacy_flat_file_is_read_and_removed_but_never_written(self):
        payload = b"written before the sharded layout"
        digest = hashlib.sha256(payload).hexdigest()
        flat = self.root / digest
        flat.write_bytes(payload)
        self.assertEqual(native.hydrate(self.root, digest), payload)
        writer = blobstore.CasWriter(self.root)
        self.assertEqual(reembedding.CasBlobs(writer).get(digest), payload)
        flat.write_bytes(b"torn")
        with self.assertRaises(native.ContentRefused):
            native.hydrate(self.root, digest)
        flat.write_bytes(payload)
        self.assertTrue(erasure.remove_cas_file(self.root, digest))
        self.assertFalse(flat.exists())
        # A link in either location is never followed.
        outside = Path(self.tmp.name) / "outside"
        outside.write_bytes(payload)
        flat.symlink_to(outside)
        with self.assertRaises(native.ContentRefused):
            native.hydrate(self.root, digest)
        with self.assertRaises(erasure.ErasureRefused):
            erasure.remove_cas_file(self.root, digest)

    def test_shard_directories_refuse_a_link(self):
        digest = hashlib.sha256(b"link").hexdigest()
        elsewhere = Path(self.tmp.name) / "elsewhere"
        elsewhere.mkdir()
        (self.root / "sha256").symlink_to(elsewhere)
        with self.assertRaises(blobstore.BlobRefused):
            blobstore.ensure_shard_dirs(self.root, digest)

    def test_commit_staged_refuses_before_any_statement(self):
        payload = b"governed document original bytes"
        digest = hashlib.sha256(payload).hexdigest()
        staged = self.staging_dir / "prop-1.bin"
        staged.write_bytes(payload)
        writer = blobstore.CasWriter(self.root)
        conn = _IdleConnection()
        cases = (
            dict(digest=digest, byte_length=len(payload), max_bytes=len(payload) - 1),     # over the knob
            dict(digest=digest, byte_length=16777217),                                   # over the 16 MiB object limit
            dict(digest=digest, byte_length=len(payload) + 1),                           # not the staged length
            dict(digest="0" * 64, byte_length=len(payload)),                             # not the staged digest
            dict(digest="Z" * 64, byte_length=len(payload)),                             # digest shape
            dict(digest=digest, byte_length=len(payload), max_bytes=16777217),           # knob above the limit
        )
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(blobstore.BlobRefused):
                    writer.commit_staged(conn, staged, media_type="application/pdf", **case)
        link = self.staging_dir / "link.bin"
        link.symlink_to(staged)
        with self.assertRaises(blobstore.BlobRefused):
            writer.commit_staged(conn, link, digest=digest, byte_length=len(payload), media_type="application/pdf")
        busy = _IdleConnection()
        busy.info = type("info", (), {"transaction_status": 2})          # INTRANS
        with self.assertRaises(blobstore.BlobRefused):
            writer.commit_staged(busy, staged, digest=digest, byte_length=len(payload), media_type="application/pdf")
        self.assertFalse(cas_files.cas_path(self.root, digest).exists())


class CasMaintenanceRefusalTests(unittest.TestCase):
    """Refusals that need no database (the behaviour is proven live in test_documents_live.py)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "cas"
        self.root.mkdir(mode=0o700)

    def _report(self, **changes):
        report = {"kind": blobstore.REPORT_KIND, "report_id": "r-1", "timestamp": time.time(),
                  "cas_root": str(self.root.resolve()), "orphan_files": ["a" * 64]}
        report.update(changes)
        path = Path(self.tmp.name) / ("report-" + str(len(changes)) + ".json")
        path.write_text(json.dumps(report), encoding="utf-8")
        return path

    def test_reclaim_refuses_a_report_that_is_not_a_reconcile_report_of_this_root(self):
        for changes in ({"kind": "other"}, {"cas_root": "/elsewhere"}, {"orphan_files": ["../x"]},
                        {"timestamp": True}, {"orphan_files": "a" * 64}):
            with self.subTest(changes=changes):
                with self.assertRaises(blobstore.BlobRefused):
                    blobstore.reclaim_cas(None, self.root, self._report(**changes))

    def test_reports_are_never_written_inside_the_cas_directory(self):
        with self.assertRaises(blobstore.BlobRefused):
            blobstore.reconcile_cas(None, self.root, report_out=self.root / "sha256" / "r.json")
        with self.assertRaises(blobstore.BlobRefused):
            blobstore.scrub_cas_integrity(None, self.root, report_out=self.root / "r.json")

    def test_the_cli_reads_the_connection_string_from_a_file_only(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                blobstore.main(["reconcile", "--cas-dir", str(self.root), "--dsn", "host=x"])
        self.assertTrue(callable(cli_main.main))


class DocumentsDeploymentConfigTests(unittest.TestCase):
    DEP = "00000000-0000-0000-0000-000000000001"
    CHAIN = "00000000-0000-0000-0000-000000000002"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.native = self._secret("native.pw", "native-pass")
        self.channel = self._secret("channel.pw", "channel-pass")
        self.channel_secret = self._secret("channel.secret", "synthetic-channel")
        self.ca = self.root / "ca.pem"
        self.ca.write_text("synthetic", encoding="utf-8")
        self.cas = self.root / "cas"
        self.cas.mkdir()
        pem = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        self.key = self.root / "caller.pem"
        self.key.write_bytes(pem)
        self.key.chmod(0o644)
        self.helper = self.root / "clock-probe"
        self.helper.write_bytes(b"fixture")

    def _secret(self, name, value):
        p = self.root / name
        p.write_text(value + "\n", encoding="utf-8")
        p.chmod(0o600)
        return p

    def _api_doc(self, **changes):
        doc = {
            "schema_version": 1,
            "deployment": {
                "id": self.DEP,
                "issuer": "synthetic-core",
                "audience": "synthetic-brain",
                "chain": self.CHAIN,
            },
            "database": {
                "host": "db.fixture.invalid",
                "hostaddr": "10.0.0.2",
                "dbname": "relaybrain",
                "sslrootcert_file": str(self.ca),
            },
            "logins": {
                "native": {"user": "relaybrain_native", "password_file": str(self.native)},
                "channel": {"user": "relaybrain_channel", "password_file": str(self.channel)},
            },
            "channel_secret_file": str(self.channel_secret),
            "public_key_files": {"caller": str(self.key)},
            "cas": str(self.cas),
            "categories": ["relaybrain:note", "relaybrain:document", "relaybrain:document-text"],
            "clock": {
                "helper": str(self.helper),
                "helper_sha256": "0" * 64,
                "bounds": {
                    "primary_uncertainty_ns": 2000000000,
                    "verifier_uncertainty_ns": 2000000000,
                    "rate_ppm": 500,
                    "margin_ns": 1000000,
                    "guard_age_ns": 500000000,
                },
                "primary": {"container_id": "a" * 64, "network_id": "b" * 64, "address": "10.0.0.2"},
            },
            "server": {"host": "127.0.0.1", "port": 8765},
        }
        doc.update(changes)
        return doc

    def _write(self, doc, name="config.json"):
        p = self.root / name
        p.write_text(json.dumps(doc), encoding="utf-8")
        return str(p)

    def test_documents_config_defaults_and_bounds(self):
        cfg = dc.load_api_config(self._write(self._api_doc()))
        self.assertEqual(cfg.documents.max_bytes, 10485760)
        self.assertEqual(cfg.documents.min_free_bytes, 2147483648)
        self.assertEqual(cfg.documents.daily_bytes, 1073741824)
        self.assertEqual(cfg.documents.max_open_proposals_per_account, 8)
        self.assertEqual(cfg.documents.max_staged_bytes_per_account, 134217728)
        self.assertEqual(cfg.documents.max_staged_bytes_global, 536870912)
        self.assertEqual(cfg.documents.digest_timeout_seconds, 1800)
        self.assertTrue(cfg.documents.ocr)
        # DD-7 review B1: the document erasure kind is declared only on an explicit opt-in.
        self.assertIs(cfg.documents.erasure, False)
        self.assertIs(dc.DocumentsConfig().erasure, False)
        on = dc.load_api_config(self._write(self._api_doc(documents={"erasure": True})))
        self.assertIs(on.documents.erasure, True)
        off = dc.load_api_config(self._write(self._api_doc(documents={"erasure": False})))
        self.assertIs(off.documents.erasure, False)

        # Boundary values: 1 MiB floor and 16 MiB ceiling on max_bytes, 1 GiB floor on min_free_bytes
        c_floor = dc.load_api_config(
            self._write(
                self._api_doc(
                    documents={
                        "max_bytes": 1048576,
                        "min_free_bytes": 1073741824,
                        "ocr": False,
                    }
                )
            )
        )
        self.assertEqual(c_floor.documents.max_bytes, 1048576)
        self.assertEqual(c_floor.documents.min_free_bytes, 1073741824)
        self.assertFalse(c_floor.documents.ocr)
        # A documents block that does not name erasure keeps it off too.
        self.assertIs(c_floor.documents.erasure, False)

        c_ceil = dc.load_api_config(self._write(self._api_doc(documents={"max_bytes": 16777216})))
        self.assertEqual(c_ceil.documents.max_bytes, 16777216)

        for bad_docs in (
            {"max_bytes": 1048575},
            {"max_bytes": 16777217},
            {"max_bytes": True},
            {"min_free_bytes": 1073741823},
            {"daily_bytes": 0},
            {"max_open_proposals_per_account": 0},
            {"max_staged_bytes_per_account": 0},
            {"max_staged_bytes_per_account": 268435456, "max_staged_bytes_global": 134217728},
            {"digest_timeout_seconds": 0},
            {"ocr": "true"},
            {"erasure": "true"},
            {"erasure": 1},
            {"erasure": None},
            {"unknown_knob": 1},
        ):
            with self.subTest(bad_docs=bad_docs):
                with self.assertRaises(dc.ConfigRefused):
                    dc.load_api_config(self._write(self._api_doc(documents=bad_docs)))

    def test_declared_categories_include_document_and_document_text(self):
        # The production call (runtime_pg.build_native passes the configured categories) declares both.
        cats = notes.declared_categories(["kf:shared"])
        self.assertEqual(cats[0], "kf:shared")
        self.assertEqual(cats[-2:], notes.DOCUMENT_CATEGORIES)
        self.assertEqual(notes.DOCUMENT_CATEGORIES, ("relaybrain:document", "relaybrain:document-text"))


if __name__ == "__main__":
    unittest.main()
