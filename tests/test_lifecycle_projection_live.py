"""E438(4) on a real, disposable PostgreSQL 16 + pgvector: the PG lifecycle consumer and a 14-key snapshot.

The core signs a lifecycle snapshot with 14 top-level keys today (the 13 that registered migration 0005's
`rb_authority.lifecycle_apply` admits, plus the optional `shared_writers` element, card 549cc51f). The relay copies
the signed bytes unchanged, so the key cannot be dropped before the signature check. Owner ruling E438(4): the
native store gets only the 13 keys it knows; `shared_writers` stays with the relay-side consumers. Here a real
signed 14-key snapshot goes through `CapabilityLifecycleConsumer.receive` -- verify_snapshot over the WHOLE signed
token, then the 13-key projection, then lifecycle_apply as the real `relaybrain_lifecycle` login -- and the
deployment must apply it and stay undenied. A snapshot the verifier refuses (a malformed `shared_writers`) must
still be denied: the projection never runs before, or instead of, verification.

The database is built the operator's way (pg_live.OperatorDatabase), the deployment bootstrapped by the migration
owner, the lifecycle login bound to it the way bind-logins.sql binds it. Synthetic identities only. Skipped unless
RB_TEST_PG_DSN names a disposable server. scripts/lifecycle_projection_mutation_proof.py runs this module with the
projection removed and requires it red.
"""
import hashlib
import secrets
import time
import unittest
import uuid

from support import pg_live
from relaybrain.control import ORGANISATION_SCOPE
from relaybrain.foundation.postgres import lifecycle
from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer, LIFECYCLE_APPLY_KEYS

DSN = pg_live.dsn()
ISS = "https://core.example.invalid/api"
AUD = "00000000-0000-4000-8000-000000000001"
CONFIG = "v1"
MINIMUM_LIFETIME = 30
ACCOUNT = "00000000-0000-4000-8000-0000000000a1"
PROJECT = "00000000-0000-4000-8000-0000000000b1"


def admission():
    return lifecycle.Admission(minimum_lifetime=MINIMUM_LIFETIME, measured_renewal_seconds=1.0, measured_apply_seconds=1.0,
                               skew_bound_seconds=1.0, safety_margin_seconds=1.0, sample_duration_seconds=180.0)


@unittest.skipUnless(DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class LifecycleProjectionLive(unittest.TestCase):
    def setUp(self):
        import jwt  # noqa: PLC0415 - live tests only
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415
        self.jwt = jwt
        self.key = Ed25519PrivateKey.generate()
        self.deployment = str(uuid.uuid4())
        self.db = pg_live.OperatorDatabase("rb_lcproj_")
        self.addCleanup(self.db.drop)
        sql = self.db.psycopg.sql
        self.db.passwords["relaybrain_lifecycle"] = secrets.token_hex(16)
        self.db._password(sql, "relaybrain_lifecycle")
        owner = "relaybrain_migration_owner"
        with pg_live.login_retry(lambda: self.db.login(owner)) as connection:
            lifecycle.bootstrap(connection, self.deployment, ISS, AUD)
        with self.db.connect(autocommit=True) as connection:
            # bind-logins.sql's lifecycle row, written directly (the native/channel rows need a chain, not used here)
            connection.execute("INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,minimum_lifetime)"
                               " VALUES('relaybrain_lifecycle',%s,%s,%s)", (self.deployment, CONFIG, MINIMUM_LIFETIME))

    def snapshot(self, generation, **extra):
        now = int(time.time())
        payload = {"schema_version": 1, "iss": ISS, "aud": AUD, "iat": now, "exp": now + 60, "generation": generation,
                   "complete": True, "source_config_version": CONFIG, "actor_ref": "synthetic-core",
                   "accounts": [{"id": ACCOUNT, "assertion_sub": "pair-a1", "label": "Account A1", "active": True}],
                   "groups": [],
                   "projects": [{"id": PROJECT, "label": "Project B1", "active": True, "grants": [
                       {"subject_type": "user", "subject_id": ACCOUNT, "operation": "read", "consent_ref": "consent-a1"}]}],
                   "personal_consents": []}
        payload.update(extra)
        raw = self.jwt.encode(payload, self.key, algorithm="EdDSA",
                              headers={"kid": "control", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
        return payload, raw

    def state(self):
        with self.db.connect() as connection, connection.transaction():
            return connection.execute(
                "SELECT d.denied, d.authority_generation, cp.snapshot_digest FROM rb_authority.deployments d"
                " JOIN rb_authority.lifecycle_checkpoints cp ON cp.deployment_id=d.id WHERE d.id=%s",
                (self.deployment,)).fetchone()

    def consumer(self, connection):
        return CapabilityLifecycleConsumer(connection, self.deployment, {"control": self.key.public_key()}, ISS, AUD,
                                           CONFIG, admission())

    def test_a_real_fourteen_key_signed_snapshot_applies_and_the_deployment_stays_undenied(self):
        writers = [{"scope": ORGANISATION_SCOPE, "accounts": [ACCOUNT]}]
        payload, raw = self.snapshot(1, shared_writers=writers)
        self.assertEqual(len(payload), 14)
        self.assertEqual(set(payload) - set(LIFECYCLE_APPLY_KEYS), {"shared_writers"})
        self.assertEqual(self.state()[:2], (True, 0), "a bootstrapped deployment starts denied")
        with self.db.login("relaybrain_lifecycle") as connection, self.consumer(connection) as intake:
            self.assertEqual(intake.receive(raw), {"generation": 1, "replayed": False})
            self.assertEqual(self.state(), (False, 1, hashlib.sha256(raw.strip()).hexdigest()),
                             "applied; the checkpoint records the digest of the whole signed snapshot")
            self.assertEqual(intake.receive(raw), {"generation": 1, "replayed": True})
            self.assertFalse(self.state()[0], "a replay keeps the deployment undenied")
            _, later = self.snapshot(2, shared_writers=writers, future_element={"any": "shape"})
            self.assertEqual(intake.receive(later), {"generation": 2, "replayed": False})
            self.assertEqual(self.state()[:2], (False, 2), "an unknown key never reaches SQL either")

    def test_a_snapshot_the_verifier_refuses_is_denied_before_any_projection(self):
        _, good = self.snapshot(1, shared_writers=[{"scope": ORGANISATION_SCOPE, "accounts": [ACCOUNT]}])
        _, bad = self.snapshot(2, shared_writers=[{"scope": "group:synthetic", "accounts": [ACCOUNT]}])
        with self.db.login("relaybrain_lifecycle") as connection, self.consumer(connection) as intake:
            self.assertEqual(intake.receive(good), {"generation": 1, "replayed": False})
            self.assertFalse(self.state()[0])
            self.assertEqual(intake.receive(bad), {"denied": True})
            self.assertEqual(self.state()[:2], (True, 1), "a malformed shared_writers element still denies the whole snapshot")

    def test_a_thirteen_key_snapshot_still_applies(self):
        payload, raw = self.snapshot(1)
        self.assertEqual(sorted(payload), sorted(k for k in LIFECYCLE_APPLY_KEYS if k != "group_spaces"))
        with self.db.login("relaybrain_lifecycle") as connection, self.consumer(connection) as intake:
            self.assertEqual(intake.receive(raw), {"generation": 1, "replayed": False})
        self.assertEqual(self.state()[:2], (False, 1))

    def test_a_v2_snapshot_with_group_spaces_applies_and_reconciles_group_compartments(self):
        group_id = "20000000-0000-4000-8000-000000000002"
        g_spaces = [{
            "id": group_id,
            "label": "Engineering Group",
            "active": True,
            "grants": [
                {"subject_type": "user", "subject_id": ACCOUNT, "operation": "read", "consent_ref": f"group-member:{group_id}"},
                {"subject_type": "user", "subject_id": ACCOUNT, "operation": "write", "consent_ref": f"group-steward:{group_id}"},
            ],
        }]
        payload, raw = self.snapshot(1, schema_version=2, group_spaces=g_spaces)
        self.assertEqual(sorted(payload), sorted(LIFECYCLE_APPLY_KEYS))
        with self.db.login("relaybrain_lifecycle") as connection, self.consumer(connection) as intake:
            self.assertEqual(intake.receive(raw), {"generation": 1, "replayed": False})
            self.assertEqual(intake.receive(raw), {"generation": 1, "replayed": True})
        self.assertEqual(self.state()[:2], (False, 1))
        with self.db.connect() as su:
            comp = su.execute(
                "SELECT id::text, label, state FROM rb_authority.compartments WHERE deployment_id=%s AND kind='group' AND stable_id=%s",
                (self.deployment, group_id),
            ).fetchone()
            self.assertEqual(comp[1:], ("Engineering Group", "active"))
            grants = su.execute(
                "SELECT operation, consent_ref FROM rb_authority.compartment_grants WHERE deployment_id=%s AND compartment_id=%s ORDER BY operation",
                (self.deployment, comp[0]),
            ).fetchall()
            self.assertEqual(grants, [("read", f"group-member:{group_id}"), ("write", f"group-steward:{group_id}")])
        # Omitting group_spaces in generation 2 disables the group compartment and removes its managed grants
        _, raw2 = self.snapshot(2, schema_version=2, group_spaces=[])
        with self.db.login("relaybrain_lifecycle") as connection, self.consumer(connection) as intake:
            self.assertEqual(intake.receive(raw2), {"generation": 2, "replayed": False})
        with self.db.connect() as su:
            state2 = su.execute(
                "SELECT state FROM rb_authority.compartments WHERE deployment_id=%s AND kind='group' AND stable_id=%s",
                (self.deployment, group_id),
            ).fetchone()[0]
            self.assertEqual(state2, "disabled")
            rem_grants = su.execute(
                "SELECT count(*) FROM rb_authority.compartment_grants WHERE deployment_id=%s AND compartment_id=%s",
                (self.deployment, comp[0]),
            ).fetchone()[0]
            self.assertEqual(rem_grants, 0)


if __name__ == "__main__":
    unittest.main()
