"""Live PostgreSQL 16 proof for E1545 Step 5: lifecycle apply -> compartment resolution -> rb_codemap reconcile."""
from __future__ import annotations

import hashlib
import secrets
import time
import unittest
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import jwt

from support import pg_live
from relaybrain.foundation.postgres import codemap_sync, lifecycle
from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer


DSN = pg_live.dsn()
OWNER_ID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "step5-owner"))
TEAM_ID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "step5-team"))
PROJ_ID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "step5-project"))
REPO_ID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "step5-repo-1"))


CODEMAP_TABLES_SQL = """
CREATE SCHEMA IF NOT EXISTS rb_codemap;
CREATE TABLE IF NOT EXISTS rb_codemap.repositories (
  deployment_id            UUID NOT NULL,
  compartment_id           UUID NOT NULL,
  repository_id            UUID NOT NULL UNIQUE,
  project_id               UUID NOT NULL,
  owner_principal_id       UUID NOT NULL,
  display_name             TEXT NOT NULL,
  url_sanitized            TEXT NOT NULL,
  provider_type            TEXT NOT NULL CHECK (provider_type IN ('gitea','forgejo','github','gitlab','git')),
  credential_ref           TEXT,
  branch_mode              TEXT NOT NULL DEFAULT 'auto' CHECK (branch_mode IN ('auto','pinned')),
  pinned_default_branch    TEXT,
  extra_branches           TEXT[] NOT NULL DEFAULT '{}',
  release_globs            TEXT[] NOT NULL DEFAULT '{}',
  max_tracked_branches     INTEGER NOT NULL DEFAULT 3 CHECK (max_tracked_branches BETWEEN 1 AND 10),
  default_branch_resolved  TEXT,
  interval_hours           INTEGER NOT NULL DEFAULT 24 CHECK (interval_hours BETWEEN 1 AND 168),
  quiet_window             TEXT,
  state                    TEXT NOT NULL CHECK (state IN ('registered','active','disabled','unregistered')),
  sync_state               TEXT NOT NULL DEFAULT 'pending',
  last_sync_at             TIMESTAMPTZ,
  last_error_code          TEXT,
  last_error_redacted      TEXT,
  branch_truncation_reason TEXT,
  generation               BIGINT NOT NULL DEFAULT 0,
  updated_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (deployment_id, compartment_id),
  FOREIGN KEY (deployment_id, compartment_id) REFERENCES rb_authority.compartments(deployment_id, id)
);
CREATE TABLE IF NOT EXISTS rb_codemap.sync_jobs (
  deployment_id  UUID NOT NULL,
  id             UUID PRIMARY KEY,
  compartment_id UUID NOT NULL,
  trigger_kind   TEXT NOT NULL CHECK (trigger_kind IN ('schedule','manual_rebuild','policy_change')),
  triggered_by   UUID,
  status         TEXT NOT NULL CHECK (status IN ('queued','deferred_ci_load','fetching','scanning','indexing','completed','failed','cancelled')),
  defer_count    INTEGER NOT NULL DEFAULT 0,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at     TIMESTAMPTZ,
  finished_at    TIMESTAMPTZ,
  error_code     TEXT,
  FOREIGN KEY (deployment_id, compartment_id)
    REFERENCES rb_codemap.repositories(deployment_id, compartment_id) ON DELETE CASCADE
);
GRANT USAGE ON SCHEMA rb_codemap TO relaybrain_codemap;
GRANT SELECT, INSERT, UPDATE, DELETE ON rb_codemap.repositories, rb_codemap.sync_jobs TO relaybrain_codemap;
"""


@unittest.skipUnless(DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class E1545Step5CodemapSyncLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = pg_live.OperatorDatabase("rb_step5_")
        try:
            cls.passwords = dict(cls.db.passwords)
            cls.db.superuser_script("provision-codemap-base.sql")
            for role in ("relaybrain_lifecycle", "relaybrain_codemap"):
                cls.passwords[role] = secrets.token_hex(16)
                cls.db.admin.execute(f"ALTER ROLE {role} LOGIN PASSWORD '{cls.passwords[role]}'")
            cls.dep, cls.chain = str(uuid.uuid4()), str(uuid.uuid4())
            cls.issuer, cls.audience, cls.config = "https://core.invalid", "relaybrain-source", "cfg-step5"
            cls.key = Ed25519PrivateKey.generate()
            with cls.db.connect() as su:
                with su.transaction():
                    su.execute(
                        "INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,acl_epoch,"
                        "authority_expires_at,denied) VALUES(%s,%s,%s,0,0,0,now()-interval '1 hour',true)",
                        (cls.dep, cls.issuer, cls.audience),
                    )
                    su.execute("INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)", (cls.dep,))
                    su.execute(
                        "INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,minimum_lifetime)"
                        " VALUES('relaybrain_lifecycle',%s,%s,30)",
                        (cls.dep, cls.config),
                    )
                    su.execute(CODEMAP_TABLES_SQL)
        except BaseException:
            cls.db.drop()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.db.drop()

    def _snapshot_bytes(self, generation, *, repos=None):
        now = int(time.time())
        payload = {
            "schema_version": 2,
            "iss": self.issuer,
            "aud": self.audience,
            "iat": now,
            "exp": now + 60,
            "generation": generation,
            "complete": True,
            "source_config_version": self.config,
            "actor_ref": "synthetic",
            "accounts": [{"id": OWNER_ID, "assertion_sub": "sub-owner", "label": "Owner", "active": True}],
            "groups": [{"id": TEAM_ID, "assertion_grp": "grp-eng", "active": True}],
            "projects": [],
            "group_spaces": [],
            "personal_consents": [],
            "forge_hosts": [
                {
                    "host": "forge.example.invalid",
                    "port": 222,
                    "schemes": ["ssh"],
                    "ssh_host_key": "SHA256:" + "A" * 43,
                    "allow_private_address": False,
                    "require_credential": True,
                    "provider_type": "forgejo",
                }
            ],
            "forge_credentials": [
                {
                    "name": "forge/deploy-ro",
                    "host": "forge.example.invalid",
                    "port": 222,
                    "allowed_url_prefixes": ["ssh://git@forge.example.invalid:222/Org"],
                    "credential_scope": "repo",
                    "provider_type": "forgejo",
                    "org_name": None,
                    "usable_by": [OWNER_ID],
                    "audience_ceiling_groups": [TEAM_ID],
                    "audience_ceiling_projects": [PROJ_ID],
                }
            ],
        }
        if repos is not None:
            payload["repositories"] = repos
        return jwt.encode(payload, self.key, algorithm="EdDSA", headers={"kid": "k1", "typ": "rb-lifecycle-snapshot+jwt"}).encode("utf-8")

    def test_lifecycle_apply_resolves_compartment_and_reconciles_rb_codemap_sync_jobs(self):
        admission = lifecycle.Admission(
            minimum_lifetime=30,
            measured_renewal_seconds=15,
            measured_apply_seconds=1,
            skew_bound_seconds=1,
            safety_margin_seconds=5,
            sample_duration_seconds=121,
        )
        repo_v1 = {
            "id": REPO_ID,
            "label": "Example CodeMap",
            "active": True,
            "enabled": True,
            "url": "ssh://git@forge.example.invalid:222/Org/Repo.git?token=redact#frag",
            "branch": None,
            "interval_hours": 24,
            "quiet_window": None,
            "credential_ref": "forge/deploy-ro",
            "grants": [{"subject_type": "group", "subject_id": TEAM_ID, "operation": "read", "consent_ref": "attachment:" + OWNER_ID}],
            "owner_principal_id": OWNER_ID,
            "project_id": PROJ_ID,
            "registrant": OWNER_ID,
            "branch_mode": "auto",
            "extra_branches": [],
            "release_globs": [],
            "max_tracked_branches": 3,
        }
        raw1 = self._snapshot_bytes(1, repos=[repo_v1])
        dig1 = hashlib.sha256(raw1).hexdigest()
        payload1, _ = lifecycle.verify_snapshot(raw1, {"k1": self.key.public_key()}, self.issuer, self.audience, self.config)

        syncer = codemap_sync.CodemapLifecycleSyncer(
            deployment_id=self.dep,
            pg_reconcile_conn_factory=lambda: self.db.connect_as("relaybrain_codemap", self.passwords["relaybrain_codemap"]),
        )
        with self.db.connect_as("relaybrain_lifecycle", self.passwords["relaybrain_lifecycle"]) as lc_conn:
            with CapabilityLifecycleConsumer(
                lc_conn, self.dep, {"k1": self.key.public_key()}, self.issuer, self.audience, self.config, admission
            ) as intake:
                res1 = intake.receive(raw1)
                self.assertEqual(res1, {"generation": 1, "replayed": False})
                synced1 = syncer.sync_after_apply(intake, payload1, dig1, res1["generation"])
                self.assertTrue(synced1)

                # Identical digest replay skips duplicate job
                res1_dup = intake.receive(raw1)
                self.assertEqual(res1_dup, {"generation": 1, "replayed": True})
                syncer.sync_after_apply(intake, payload1, dig1, res1_dup["generation"])

                with self.db.connect() as su:
                    rows = su.execute(
                        "SELECT compartment_id::text, url_sanitized, provider_type, state FROM rb_codemap.repositories WHERE deployment_id=%s::uuid",
                        (self.dep,),
                    ).fetchall()
                    self.assertEqual(len(rows), 1)
                    comp_id, san_url, ptype, state = rows[0]
                    self.assertEqual(san_url, "ssh://git@forge.example.invalid:222/Org/Repo.git")
                    self.assertEqual(ptype, "forgejo")
                    self.assertEqual(state, "active")

                    jobs = su.execute(
                        "SELECT trigger_kind, status FROM rb_codemap.sync_jobs WHERE deployment_id=%s::uuid AND compartment_id=%s::uuid",
                        (self.dep, comp_id),
                    ).fetchall()
                    self.assertEqual(jobs, [("policy_change", "queued")])

                # Generation 2: remove repo -> state unregistered & queued job cancelled
                raw2 = self._snapshot_bytes(2, repos=None)
                dig2 = hashlib.sha256(raw2).hexdigest()
                payload2, _ = lifecycle.verify_snapshot(raw2, {"k1": self.key.public_key()}, self.issuer, self.audience, self.config)
                res2 = intake.receive(raw2)
                self.assertEqual(res2, {"generation": 2, "replayed": False})
                self.assertTrue(syncer.sync_after_apply(intake, payload2, dig2, res2["generation"]))

                with self.db.connect() as su:
                    row2 = su.execute(
                        "SELECT state FROM rb_codemap.repositories WHERE deployment_id=%s::uuid AND compartment_id=%s::uuid",
                        (self.dep, comp_id),
                    ).fetchone()
                    self.assertEqual(row2[0], "unregistered")
                    job2 = su.execute(
                        "SELECT status FROM rb_codemap.sync_jobs WHERE deployment_id=%s::uuid AND compartment_id=%s::uuid",
                        (self.dep, comp_id),
                    ).fetchone()
                    self.assertEqual(job2[0], "cancelled")


if __name__ == "__main__":
    unittest.main()
