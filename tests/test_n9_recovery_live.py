"""Slice N9 live PostgreSQL 16 + real pg_dump / pg_restore recovery drills [19540577]:
1. Real pg_dump (--format=custom) + pg_current_wal_lsn() + sharded CAS backup (excluding staging/).
2. Mismatched backup set (missing/corrupted CAS file or extra DB commitment) refused before touching live state.
3. Full loss drill (DROP SCHEMA / wipe live CAS) -> run_restore starts in DENIED posture (denied=true with acl_epoch
   bumped on initialized deployments while preserving lifecycle_checkpoints, restore-deny.lock), restores PostgreSQL +
   sharded CAS, runs real blobstore.reconcile_cas & scrub_cas_integrity, and records measured backup_duration_seconds
   and rto_seconds."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path

from relaybrain import installer
from relaybrain.foundation import blobstore
from relaybrain.foundation.postgres import cas_files
from support import pg_live
import test_installer

DSN = pg_live.dsn()


def _real_subprocess_runner(argv, *, input_bytes=None, timeout=600, user=None, secret=False, interactive=False):
    # Allow docker compose stop on synthetic estate to succeed as a no-op while executing real psql/pg_dump/pg_restore!
    if argv[:2] == ["docker", "compose"]:
        return b""
    if argv[0] in ("psql", "pg_dump", "pg_restore") and not shutil.which(argv[0]):
        cid = os.environ.get("RB_TEST_PG_CONTAINER")
        if cid:
            import re as _re
            c_argv = [_re.sub(r"port=\d+", "port=5432", _re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:5432", a)) for a in argv]
            argv = ["docker", "exec", "-i", cid, *c_argv]
    return installer.Runner()(argv, input_bytes=input_bytes, timeout=timeout, user=user, secret=secret, interactive=interactive)


# The drill runs the real PostgreSQL client tools: on PATH, or inside the disposable server's container.
PG_CLIENT = all(shutil.which(tool) for tool in ("psql", "pg_dump", "pg_restore")) or bool(
    os.environ.get("RB_TEST_PG_CONTAINER"))


@unittest.skipUnless(DSN, "disposable PostgreSQL 16 required (set RB_TEST_PG_DSN)")
@unittest.skipUnless(PG_CLIENT, "psql, pg_dump and pg_restore required (on PATH, or set RB_TEST_PG_CONTAINER)")
class N9LiveRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = pg_live.OperatorDatabase("rb_n9_")
        cls.su = cls.db.connect(autocommit=True)

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "su") and cls.su is not None:
            cls.su.close()
        if hasattr(cls, "db") and cls.db is not None:
            cls.db.drop()

    def test_live_pg_dump_and_pg_restore_full_loss_recovery_starts_denied_and_reconciles_cas(self):
        inst = test_installer.Installed(self)
        inst.run()
        dep = str(uuid.uuid4())
        chain = str(uuid.uuid4())
        with self.su.transaction():
            self.su.execute(
                "INSERT INTO rb_authority.deployments(id, issuer, audience, authority_generation, mapping_epoch, acl_epoch, authority_expires_at, denied)"
                " VALUES (%s, 'https://core.example', 'rb:n9', 0, 0, 0, clock_timestamp() + interval '1 day', true)",
                (dep,),
            )
            self.su.execute(
                "INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES (%s)",
                (dep,),
            )

        cas_dir = inst.estate.root / "cas"
        staging_dir = inst.estate.root / "staging"
        (staging_dir / "uncommitted.tmp").write_bytes(b"transient upload")

        writer = blobstore.CasWriter(cas_dir)
        payload_a = b"RelayBrain N9 live backup document alpha " * 64
        payload_b = b"RelayBrain N9 live backup document beta " * 64
        with self.db.connect(autocommit=False) as wconn:
            with wconn.transaction():
                from relaybrain.foundation.postgres.transaction_bridge import SETUP, _Transaction
                cur = wconn.cursor()
                for st in SETUP:
                    cur.execute(st)
                tx = _Transaction(cur)
                ref_a, _ = writer.put(tx, payload_a, "application/pdf")
                ref_b, _ = writer.put(tx, payload_b, "text/markdown")

        bdir = Path(tempfile.mkdtemp(prefix="rb-n9-bkp-"))
        self.addCleanup(lambda: shutil.rmtree(bdir, ignore_errors=True))
        backup_target = bdir / "set1"

        bm = installer.run_backup(
            argparse.Namespace(backup_dir=str(backup_target), pg_conninfo=self.db.dsn, cas_dir=str(cas_dir)),
            estate=inst.estate,
            runner=_real_subprocess_runner,
            output=io.StringIO(),
        )
        self.assertEqual(bm["object_count"], 2)
        self.assertGreaterEqual(bm["backup_duration_seconds"], 0.0)
        self.assertFalse((backup_target / "staging").exists())
        self.assertEqual((backup_target / "db.dump").read_bytes()[:5], b"PGDMP")

        # Simulate total loss of CAS files and live rb_content.objects + deployment state
        self.su.execute("ALTER TABLE rb_content.objects DISABLE TRIGGER USER")
        self.su.execute("DELETE FROM rb_content.objects")
        self.su.execute("ALTER TABLE rb_content.objects ENABLE TRIGGER USER")
        shutil.rmtree(cas_dir)
        cas_dir.mkdir(mode=0o700)

        receipt = installer.run_restore(
            argparse.Namespace(backup_dir=str(backup_target), pg_conninfo=self.db.dsn, cas_dir=str(cas_dir)),
            estate=inst.estate,
            runner=_real_subprocess_runner,
            output=io.StringIO(),
        )
        self.assertEqual(receipt["restored_objects"], 2)
        self.assertEqual(receipt["admission"], "denied")
        self.assertTrue(receipt["reconcile_clean"])
        self.assertGreaterEqual(receipt["rto_seconds"], 0.0)

        # Verify restored DB is in DENIED posture (denied=true, initialized=false) and both CAS files match byte-for-byte
        row = self.su.execute(
            "SELECT d.denied, cp.initialized FROM rb_authority.deployments d"
            " JOIN rb_authority.lifecycle_checkpoints cp ON cp.deployment_id=d.id WHERE d.id=%s",
            (dep,),
        ).fetchone()
        self.assertEqual(row, (True, False))
        for digest, expected in ((ref_a.digest, payload_a), (ref_b.digest, payload_b)):
            with cas_files.open_cas_file(cas_dir, digest) as fh:
                self.assertEqual(fh.read(), expected)
        self.assertEqual(list(staging_dir.iterdir()), [])

        # Verify migration_runner.Runner.verify() passes cleanly after restore (ownership & role grants preserved)
        from relaybrain.foundation.postgres import migration_runner
        with pg_live.login_retry(lambda: self.db.login("relaybrain_migration_owner")) as owner_conn:
            verified = migration_runner.Runner(owner_conn).verify()
        self.assertTrue(verified["verified"], verified)

        # Simulate wiped pgdata role/schema loss (drop rb_* schemas, drop non-migration store roles) and restore again
        for schema_row in self.su.execute(
            "SELECT nspname FROM pg_catalog.pg_namespace WHERE left(nspname, 3) = 'rb_'"
        ).fetchall():
            self.su.execute(f'DROP SCHEMA IF EXISTS "{schema_row[0]}" CASCADE')
        for role in ("relaybrain_ingest", "relaybrain_store_reader", "relaybrain_erasure",
                     "relaybrain_governor", "relaybrain_governor_reader", "relaybrain_native",
                     "relaybrain_channel", "relaybrain_lifecycle"):
            self.su.execute(f'DROP ROLE IF EXISTS "{role}"')
        shutil.rmtree(cas_dir)
        cas_dir.mkdir(mode=0o700)

        receipt2 = installer.run_restore(
            argparse.Namespace(backup_dir=str(backup_target), pg_conninfo=self.db.dsn, cas_dir=str(cas_dir)),
            estate=inst.estate,
            runner=_real_subprocess_runner,
            output=io.StringIO(),
        )
        self.assertTrue(receipt2["reconcile_clean"], receipt2)
        with pg_live.login_retry(lambda: self.db.login("relaybrain_migration_owner")) as owner_conn:
            verified2 = migration_runner.Runner(owner_conn).verify()
        self.assertTrue(verified2["verified"], verified2)
        # Verify restored store login role (relaybrain_ingest) has EXECUTE permission on its provisioned function
        has_exec = self.su.execute(
            "SELECT has_function_privilege('relaybrain_ingest',"
            " 'rb_documents.ingest_candidates(uuid, text)', 'EXECUTE')"
        ).fetchone()[0]
        self.assertTrue(has_exec)

        # B1 live check: rb_authority.lifecycle_apply MUST remain owned by relaybrain_capability_owner (least privilege),
        # never relaybrain_migration_owner, and capability_owner holds no DELETE on applied_migrations or objects
        fn_owner, can_del_mig, can_del_obj = self.su.execute(
            "SELECT p.proowner::regrole::text,"
            " has_table_privilege(p.proowner, 'rb_migrations.applied', 'DELETE'),"
            " has_table_privilege(p.proowner, 'rb_content.objects', 'DELETE')"
            " FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace"
            " WHERE n.nspname = 'rb_authority' AND p.proname = 'lifecycle_apply'"
        ).fetchone()
        self.assertEqual(fn_owner, "relaybrain_capability_owner")
        self.assertFalse(can_del_mig)
        self.assertFalse(can_del_obj)

        # B2 live check: a failed subsequent restore (corrupt PGDMP body failing inside real pg_restore) invalidates
        # receipt2 and rotates restore-deny.lock so run_resume is refused even if stale receipt2 is copied back
        broken_target = bdir / "set_corrupt_pgdmp"
        shutil.copytree(backup_target, broken_target)
        corrupt_dump = b"PGDMP" + b"\x00" * 64
        (broken_target / "db.dump").chmod(0o600)
        (broken_target / "db.dump").write_bytes(corrupt_dump)
        bm_bad = json.loads((broken_target / "backup-manifest.json").read_text(encoding="utf-8"))
        bm_bad["db_dump_sha256"] = hashlib.sha256(corrupt_dump).hexdigest()
        bm_bad["db_dump_byte_length"] = len(corrupt_dump)
        bm_bad["manifest_sha256"] = installer._canonical_manifest_sha256(bm_bad)
        (broken_target / "backup-manifest.json").chmod(0o600)
        (broken_target / "backup-manifest.json").write_text(json.dumps(bm_bad, indent=2) + "\n", encoding="utf-8")

        with self.assertRaises(installer.InstallerRefused):
            installer.run_restore(
                argparse.Namespace(backup_dir=str(broken_target), pg_conninfo=self.db.dsn, cas_dir=str(cas_dir)),
                estate=inst.estate,
                runner=_real_subprocess_runner,
                output=io.StringIO(),
            )
        self.assertFalse((inst.estate.root / "restore-receipt.json").exists())
        with self.assertRaisesRegex(installer.InstallerRefused, "restore-receipt.json missing"):
            installer.run_resume(argparse.Namespace(), estate=inst.estate, runner=_real_subprocess_runner,
                                 output=io.StringIO(), sleep=lambda _s: None)
        inst.estate.write_json("restore-receipt.json", receipt2, 0o600)
        with self.assertRaisesRegex(installer.InstallerRefused, "does not match the active restore-deny.lock"):
            installer.run_resume(argparse.Namespace(), estate=inst.estate, runner=_real_subprocess_runner,
                                 output=io.StringIO(), sleep=lambda _s: None)



@unittest.skipUnless(DSN, "disposable PostgreSQL 16 required (set RB_TEST_PG_DSN)")
@unittest.skipUnless(PG_CLIENT, "psql, pg_dump and pg_restore required (on PATH, or set RB_TEST_PG_CONTAINER)")
class N9InitializedLiveRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = pg_live.OperatorDatabase("rb_n9i_")
        cls.su = cls.db.connect(autocommit=True)

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "su") and cls.su is not None:
            cls.su.close()
        if hasattr(cls, "db") and cls.db is not None:
            cls.db.drop()

    def test_live_pg_restore_initialized_deployment_preserves_checkpoint_fences_scope_and_resumes(self):
        import time
        from relaybrain.foundation.postgres import final_access, lifecycle as pg_lifecycle, migration_runner

        inst = test_installer.Installed(self)
        inst.run()
        dep = str(uuid.uuid4())
        chain = str(uuid.uuid4())
        issuer = "https://core.n9-initialized.example"
        audience = str(uuid.uuid4())
        cfg_ver = "rev-n9-1"
        min_life = 30
        acct_id = str(uuid.uuid4())
        sub_id = "pairwise:" + acct_id
        manifest_sha = hashlib.sha256(f"{dep}:{chain}".encode("ascii")).hexdigest()

        state = inst.estate.read_json(installer.STATE_FILE)
        state["deployment_id"] = dep
        state["chain_id"] = chain
        inst.estate.write_json(installer.STATE_FILE, state, 0o600)

        for role in ("relaybrain_lifecycle", "relaybrain_native"):
            self.db.passwords[role] = uuid.uuid4().hex
            self.db._password(self.db.psycopg.sql, role)

        # 1. Bootstrap deployment + synthetic chain genesis and bind lifecycle & native logins as migration owner
        with pg_live.login_retry(lambda: self.db.login("relaybrain_migration_owner")) as owner_conn:
            pg_lifecycle.bootstrap(owner_conn, dep, issuer, audience)
            final_access.register_synthetic_segment(owner_conn, dep, chain, manifest_sha)
            with owner_conn.transaction():
                owner_conn.execute("DELETE FROM rb_authority.lifecycle_logins WHERE login_name = 'relaybrain_lifecycle'")
                owner_conn.execute(
                    "INSERT INTO rb_authority.lifecycle_logins(login_name, deployment_id, expected_config, minimum_lifetime)"
                    " VALUES ('relaybrain_lifecycle', %s, %s, %s)",
                    (dep, cfg_ver, min_life),
                )
                owner_conn.execute("DELETE FROM rb_access.native_logins WHERE login_name = 'relaybrain_native'")
                owner_conn.execute(
                    "INSERT INTO rb_access.native_logins(login_name, deployment_id, chain_id)"
                    " VALUES ('relaybrain_native', %s, %s)",
                    (dep, chain),
                )

        def make_snapshot(gen: int, iat: int) -> tuple[str, str]:
            payload = {
                "schema_version": 2,
                "iss": issuer,
                "aud": audience,
                "iat": iat,
                "exp": iat + 60,
                "generation": gen,
                "complete": True,
                "source_config_version": cfg_ver,
                "actor_ref": "relayhall-knowledge-exporter",
                "accounts": [{"id": acct_id, "assertion_sub": sub_id, "label": "N9 Operator", "active": True}],
                "projects": [],
                "groups": [],
                "personal_consents": [],
                "group_spaces": [],
            }
            raw_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
            tok_digest = hashlib.sha256(f"snap:{gen}:{iat}".encode("ascii")).hexdigest()
            return raw_json, tok_digest

        # 2. Apply real snapshot at generation G=2 via rb_authority.lifecycle_apply (initialized=true, denied=false)
        g_init = 2
        now_iat = int(time.time())
        snap_g2, dig_g2 = make_snapshot(g_init, now_iat)
        with pg_live.login_retry(lambda: self.db.login("relaybrain_lifecycle")) as lc_conn:
            with lc_conn.transaction():
                applied = lc_conn.execute(
                    "SELECT generation, replayed FROM rb_authority.lifecycle_apply_v2(%s::jsonb, NULL::jsonb, %s, %s, %s)",
                    (snap_g2, dig_g2, cfg_ver, min_life),
                ).fetchone()
        self.assertEqual(applied, (g_init, False))

        pre_row = self.su.execute(
            "SELECT d.denied, cp.initialized, d.authority_generation, d.acl_epoch"
            " FROM rb_authority.deployments d"
            " JOIN rb_authority.lifecycle_checkpoints cp ON cp.deployment_id = d.id WHERE d.id = %s",
            (dep,),
        ).fetchone()
        self.assertIs(pre_row[0], False)
        self.assertIs(pre_row[1], True)
        self.assertEqual(pre_row[2], g_init)
        e_before = pre_row[3]
        self.assertGreaterEqual(e_before, 1)

        # Confirm rb_access.native_scope admits the active principal before wipe
        with pg_live.login_retry(lambda: self.db.login("relaybrain_native")) as nat_conn:
            with nat_conn.transaction():
                pre_scope = nat_conn.execute(
                    "SELECT ready, principal_id, compartment_ids FROM rb_access.native_scope(%s, %s, %s, %s, %s, %s)",
                    (dep, chain, sub_id, [], issuer, audience),
                ).fetchone()
        self.assertIs(pre_scope[0], True)
        self.assertEqual(pre_scope[1], acct_id)
        self.assertEqual(len(pre_scope[2]), 3)

        # Store governed CAS object and take real N9 backup
        cas_dir = inst.estate.root / "cas"
        writer = blobstore.CasWriter(cas_dir)
        payload_doc = b"Initialized N9 deployment governed payload " * 48
        with self.db.connect(autocommit=False) as wconn:
            with wconn.transaction():
                from relaybrain.foundation.postgres.transaction_bridge import SETUP, _Transaction
                cur = wconn.cursor()
                for st in SETUP:
                    cur.execute(st)
                obj_ref, _ = writer.put(_Transaction(cur), payload_doc, "application/pdf")

        bdir = Path(tempfile.mkdtemp(prefix="rb-n9-init-bkp-"))
        self.addCleanup(lambda: shutil.rmtree(bdir, ignore_errors=True))
        backup_target = bdir / "set_init"
        bm = installer.run_backup(
            argparse.Namespace(backup_dir=str(backup_target), pg_conninfo=self.db.dsn, cas_dir=str(cas_dir)),
            estate=inst.estate,
            runner=_real_subprocess_runner,
            output=io.StringIO(),
        )
        self.assertEqual(bm["object_count"], 1)

        # 3. Full loss: drop all rb_* schemas, drop non-migration store roles, and wipe CAS
        for schema_row in self.su.execute(
            "SELECT nspname FROM pg_catalog.pg_namespace WHERE left(nspname, 3) = 'rb_'"
        ).fetchall():
            self.su.execute(f'DROP SCHEMA IF EXISTS "{schema_row[0]}" CASCADE')
        for role in ("relaybrain_ingest", "relaybrain_store_reader", "relaybrain_erasure",
                     "relaybrain_governor", "relaybrain_governor_reader", "relaybrain_native",
                     "relaybrain_channel", "relaybrain_lifecycle"):
            self.su.execute(f'DROP ROLE IF EXISTS "{role}"')
        shutil.rmtree(cas_dir)
        cas_dir.mkdir(mode=0o700)

        # 4. Restore initialized deployment: must succeed without 23514, bump acl_epoch, and preserve initialized=true
        receipt = installer.run_restore(
            argparse.Namespace(backup_dir=str(backup_target), pg_conninfo=self.db.dsn, cas_dir=str(cas_dir)),
            estate=inst.estate,
            runner=_real_subprocess_runner,
            output=io.StringIO(),
        )
        self.assertEqual(receipt["admission"], "denied")
        self.assertTrue(receipt["restore_denied"])
        self.assertTrue(receipt["reconcile_clean"], receipt)

        for role in ("relaybrain_migration_owner", "relaybrain_lifecycle", "relaybrain_native"):
            self.db._password(self.db.psycopg.sql, role)

        post_row = self.su.execute(
            "SELECT d.denied, cp.initialized, d.authority_generation, d.acl_epoch"
            " FROM rb_authority.deployments d"
            " JOIN rb_authority.lifecycle_checkpoints cp ON cp.deployment_id = d.id WHERE d.id = %s",
            (dep,),
        ).fetchone()
        self.assertEqual(post_row, (True, True, g_init, e_before + 1))

        with cas_files.open_cas_file(cas_dir, obj_ref.digest) as fh:
            self.assertEqual(fh.read(), payload_doc)

        with pg_live.login_retry(lambda: self.db.login("relaybrain_migration_owner")) as owner_conn:
            verified = migration_runner.Runner(owner_conn).verify()
        self.assertTrue(verified["verified"], verified)

        # 5. While fenced (denied=true), rb_access.native_scope returns no principal and empty compartment_ids
        with pg_live.login_retry(lambda: self.db.login("relaybrain_native")) as nat_conn:
            with nat_conn.transaction():
                fenced_scope = nat_conn.execute(
                    "SELECT ready, principal_id, compartment_ids FROM rb_access.native_scope(%s, %s, %s, %s, %s, %s)",
                    (dep, chain, sub_id, [], issuer, audience),
                ).fetchone()
        self.assertIsNone(fenced_scope[1])
        self.assertEqual(fenced_scope[2], [])

        # 6. Anti-rollback preserved: older generation (G - 1 = 1 < 2) raises SQLSTATE 23514 ('checkpoint rollback/config')
        snap_old, dig_old = make_snapshot(g_init - 1, int(time.time()))
        with pg_live.login_retry(lambda: self.db.login("relaybrain_lifecycle")) as lc_conn:
            with self.assertRaises(Exception) as ctx:
                with lc_conn.transaction():
                    lc_conn.execute(
                        "SELECT * FROM rb_authority.lifecycle_apply_v2(%s::jsonb, NULL::jsonb, %s, %s, %s)",
                        (snap_old, dig_old, cfg_ver, min_life),
                    )
        self.assertEqual(getattr(ctx.exception, "sqlstate", None), "23514")
        self.assertIn("checkpoint rollback/config", str(ctx.exception))

        # 7. Applying fresh generation G + 1 (= 3) lifts denied=false and restores live read scope
        snap_next, dig_next = make_snapshot(g_init + 1, int(time.time()))
        with pg_live.login_retry(lambda: self.db.login("relaybrain_lifecycle")) as lc_conn:
            with lc_conn.transaction():
                resumed_apply = lc_conn.execute(
                    "SELECT generation, replayed FROM rb_authority.lifecycle_apply_v2(%s::jsonb, NULL::jsonb, %s, %s, %s)",
                    (snap_next, dig_next, cfg_ver, min_life),
                ).fetchone()
        self.assertEqual(resumed_apply, (g_init + 1, False))

        cp_state = self.su.execute(
            "SELECT cp.initialized, d.denied, d.authority_expires_at > clock_timestamp()"
            " FROM rb_authority.deployments d"
            " JOIN rb_authority.lifecycle_checkpoints cp ON cp.deployment_id = d.id WHERE d.id = %s",
            (dep,),
        ).fetchone()
        self.assertEqual(cp_state, (True, False, True))

        with pg_live.login_retry(lambda: self.db.login("relaybrain_native")) as nat_conn:
            with nat_conn.transaction():
                resumed_scope = nat_conn.execute(
                    "SELECT ready, principal_id, compartment_ids FROM rb_access.native_scope(%s, %s, %s, %s, %s, %s)",
                    (dep, chain, sub_id, [], issuer, audience),
                ).fetchone()
        self.assertIs(resumed_scope[0], True)
        self.assertEqual(resumed_scope[1], acct_id)
        self.assertEqual(len(resumed_scope[2]), 3)


# --- Solo-Compose shape (review round 1, B-N9-1 and B-N9-2) -------------------------------------------------------------
# The API image as the PUID stores two documents into cas/ of the relaybrain-data volume; the documented backup (no
# --cas-dir) copies them out; the volume's cas/ and staging/ are wiped and the rows deleted; the documented restore
# writes them back; the API image as the PUID reads the same bytes. The backup and restore run as the installer does:
# root on the Docker host (on a rootless lane host: this whole module under `nsenter -U -t <dockerd pid>`).

STORE = r"""
import json, sys
import psycopg
from relaybrain.foundation import blobstore
from relaybrain.foundation.postgres.transaction_bridge import SETUP, _Transaction
writer = blobstore.CasWriter("/var/lib/relaybrain/cas")
out = {}
with psycopg.connect(sys.argv[1], autocommit=False) as conn:
    with conn.transaction():
        cur = conn.cursor()
        for st in SETUP:
            cur.execute(st)
        tx = _Transaction(cur)
        for text in sys.argv[2:]:
            ref, _ = writer.put(tx, text.encode(), "text/markdown")
            out[ref.digest] = text
with open("/var/lib/relaybrain/staging/inflight.part", "wb") as fh:
    fh.write(b"transient upload")
print(json.dumps(out))
"""

READ = r"""
import json, os, sys
from relaybrain.foundation.postgres import cas_files
out = {"id": [os.getuid(), os.getgid()], "staging": sorted(os.listdir("/var/lib/relaybrain/staging"))}
for d in sys.argv[1:]:
    try:
        with cas_files.open_cas_file("/var/lib/relaybrain/cas", d) as fh:
            out[d] = fh.read().decode()
    except OSError as e:
        out[d] = type(e).__name__
print(json.dumps(out))
"""


def _drill_runner(argv, *, input_bytes=None, timeout=600, user=None, secret=False, interactive=False):
    """The installer's real runner (docker volume inspect, docker compose stop), with the PostgreSQL client tools run
    inside the disposable server's container when they are not on PATH (as _real_subprocess_runner)."""
    if argv[0] in ("psql", "pg_dump", "pg_restore"):
        return _real_subprocess_runner(argv, input_bytes=input_bytes, timeout=timeout, user=user, secret=secret,
                                       interactive=interactive)
    return installer.Runner()(argv, input_bytes=input_bytes, timeout=timeout, user=user, secret=secret,
                              interactive=interactive)


SOLO_IMAGES = os.environ.get("RB_TEST_DD8_IMAGE_TAG", "")


@unittest.skipUnless(DSN, "disposable PostgreSQL 16 required (set RB_TEST_PG_DSN)")
@unittest.skipUnless(PG_CLIENT, "psql, pg_dump and pg_restore required (on PATH, or set RB_TEST_PG_CONTAINER)")
@unittest.skipUnless(SOLO_IMAGES and os.environ.get("RB_TEST_PG_CONTAINER"),
                     "needs the init images (RB_TEST_DD8_IMAGE_TAG) and the server's container (RB_TEST_PG_CONTAINER)")
@unittest.skipUnless(os.geteuid() == 0, "backup and restore run as root on the Docker host, as the installer does")
class N9SoloComposeRecoveryLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = pg_live.OperatorDatabase("rb_n9sc_")
        cls.su = cls.db.connect(autocommit=True)

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "su", None) is not None:
            cls.su.close()
        if getattr(cls, "db", None) is not None:
            cls.db.drop()

    def test_store_backup_wipe_restore_and_the_api_reads_the_same_bytes(self):
        import re as _re
        import test_dd8_solo_compose_live as dd8
        est = dd8.SoloComposeEstate(self, dd8.PROJECT + "n9")
        # the API container shares the server container's network namespace: the store step reaches 127.0.0.1:5432
        est.overlay["services"][installer.API_SERVICE]["network_mode"] = "container:" + os.environ["RB_TEST_PG_CONTAINER"]
        est.inst.estate.write(installer.OVERLAY_FILE, json.dumps(est.overlay, indent=2).encode(), 0o644)
        estate = installer.Estate(str(est.inst.estate.root))  # the real owner call (os.fchown), as an install has
        estate.write_json(installer.STATE_FILE, est.state, 0o600)  # the compose project these volumes belong to
        est.ops.prepare_volumes()
        inner_dsn = _re.sub(r"port=\d+", "port=5432", self.db.dsn)
        stored = est.run_python(installer.API_SERVICE, STORE, inner_dsn, "N9 solo-compose alpha " * 40,
                                "N9 solo-compose beta " * 40)
        self.assertEqual(len(stored), 2, stored)

        bdir = Path(tempfile.mkdtemp(prefix="rb-n9sc-"))
        self.addCleanup(lambda: shutil.rmtree(bdir, ignore_errors=True))
        bm = installer.run_backup(argparse.Namespace(backup_dir=str(bdir / "set"), pg_conninfo=self.db.dsn, cas_dir=None),
                                  estate=estate, runner=_drill_runner, output=io.StringIO())
        self.assertEqual(bm["object_count"], 2)
        self.assertFalse((bdir / "set" / "staging").exists())

        mount = Path(installer.Runner()(["docker", "volume", "inspect", "--format", "{{.Mountpoint}}",
                                         installer.data_volume_name(est.state)]).decode().strip())
        for sub in ("cas", "staging"):  # a full loss of the volume's content
            shutil.rmtree(mount / sub)
        self.su.execute("ALTER TABLE rb_content.objects DISABLE TRIGGER USER")
        self.su.execute("DELETE FROM rb_content.objects")
        self.su.execute("ALTER TABLE rb_content.objects ENABLE TRIGGER USER")

        receipt = installer.run_restore(argparse.Namespace(backup_dir=str(bdir / "set"), pg_conninfo=self.db.dsn,
                                                           cas_dir=None),
                                        estate=estate, runner=_drill_runner, output=io.StringIO())
        self.assertEqual(receipt["restored_objects"], 2)
        self.assertTrue(receipt["reconcile_clean"])
        read = est.run_python(installer.API_SERVICE, READ, *sorted(stored))
        self.assertEqual(read["id"], [est.state["puid"], est.state["pgid"]], read)
        self.assertEqual(read["staging"], [], read)
        for digest, text in stored.items():
            self.assertEqual(read[digest], text, (digest, read))


if __name__ == "__main__":
    unittest.main()
