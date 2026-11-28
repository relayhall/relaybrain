"""E813 (NM D-2, blocker B3): migration 0021_proposal_byte_length, live on a disposable PostgreSQL 16 + pgvector.

An installed base at 20, built the operator's way with the registry cut at 20, holds proposal rows at the 0019 bound.
The runner then applies 0021 after 0020 (ledger row, version-21 snapshot, verify). The rows already there stay valid
and unchanged; the CHECK keeps its name and is 1..524288; a true rendered length over 65536 is stored; 0 and 524289
are still refused; the file refuses a second application; and an upgrade at 21 applies nothing (forward only).
"""
import hashlib
import unittest
import uuid
from types import MappingProxyType

from support import pg_live

DSN = pg_live.dsn()
OWNER = "relaybrain_migration_owner"
NAME = "0021_proposal_byte_length.sql"
WIDENED = "CHECK (((byte_length >= 1) AND (byte_length <= 524288)))"
BOUND_0019 = "CHECK (((byte_length >= 1) AND (byte_length <= 65536)))"


class BaseAt20(pg_live.OperatorDatabase):
    """The operator's build of the registered migrations through 0020 (an installed base before this slice)."""

    # provision-documents.sql and provision-documents-ingest.sql go with 0022 and 0023, which a base at 20 does not carry.
    PROVISIONING = tuple(n for n in pg_live.STORE_PROVISIONING if n not in pg_live.DOCUMENTS_PROVISIONING)

    def __init__(self, prefix):
        from relaybrain.foundation.postgres import migrations
        full = migrations.REGISTRY
        migrations.REGISTRY = MappingProxyType({v: e for v, e in full.items() if v <= 20})
        try:
            super().__init__(prefix)
        finally:
            migrations.REGISTRY = full


def sqlstate(error):
    return getattr(error, "sqlstate", None)


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class ProposalByteLengthMigrationLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        cls.psycopg = psycopg
        cls.db = BaseAt20("rb_e813_")
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.dep, cls.cid = str(uuid.uuid4()), str(uuid.uuid4())
            with cls.su.transaction():
                cls.su.execute("INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,"
                               "acl_epoch,authority_expires_at,denied) VALUES(%s,'synthetic-issuer','synthetic-audience',0,0,0,"
                               "clock_timestamp()+interval '1 day',true)", (cls.dep,))
                cls.su.execute("INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)", (cls.dep,))
            cls.su.execute("INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)"
                           " VALUES(%s,%s,'personal','acct-a','store a','active')", (cls.cid, cls.dep))
        except BaseException:
            cls.db.drop()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.su.close()
        cls.db.drop()

    def insert(self, byte_length):
        """One open capture proposal row as the Governor writes it; -> its id."""
        pid = str(uuid.uuid4())
        ref = "note/" + uuid.uuid4().hex
        self.su.execute(
            "INSERT INTO rb_governor.proposals(deployment_id,id,sub,account,op,ref,ref_sha256,content_sha256,byte_length,"
            "note_type,title,target_cid,target_kind,store_compartment,project,task,expected_revision,expected_version,"
            "revision_of_ref,basis_json,digest,generation,created,expires) VALUES(%s,%s,'sub-a','acct-a','capture',%s,%s,%s,%s,"
            "'note','t','c1','personal',%s,NULL,NULL,'absent',NULL,NULL,'[]'::jsonb,%s,NULL,1,2)",
            (self.dep, pid, ref, hashlib.sha256(ref.encode()).hexdigest(), "a" * 64, byte_length, self.cid, "b" * 64))
        return pid

    def refused(self, byte_length):
        with self.assertRaises(self.psycopg.errors.CheckViolation):
            self.insert(byte_length)

    def constraint(self):
        return self.su.execute(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='rb_governor.proposals'::regclass"
            " AND conname='proposals_byte_length_check'").fetchone()[0]

    def test_0021_widens_the_check_after_0020_and_keeps_every_row(self):
        from relaybrain.foundation.postgres import migration_runner, migrations
        self.assertEqual(migrations.REGISTRY[21][0], NAME)
        # The base at 20: the 0019 bound holds, and the rows written there sit at its edges.
        self.assertEqual(self.db.verified, {"version": 20, "verified": True})
        self.assertEqual(self.constraint(), BOUND_0019)
        old = {self.insert(1): 1, self.insert(65536): 65536, self.insert(32768): 32768}
        self.refused(65537)
        # The runner applies 0021 after 0020: one transaction, the snapshot of 21 checked, the ledger row written.
        with pg_live.login_retry(lambda: self.db.login(OWNER)) as connection:
            upgraded = migration_runner.Runner(connection).upgrade(21)   # 0022_documents is registered above it
        self.assertEqual((upgraded["applied"], upgraded["previous"], upgraded["version"]), ([NAME], 20, 21))
        with pg_live.login_retry(lambda: self.db.login(OWNER)) as connection:
            self.assertEqual(migration_runner.Runner(connection).verify(), {"version": 21, "verified": True})
        ledger = self.su.execute("SELECT filename, sha256, method FROM rb_migrations.applied WHERE version=21").fetchone()
        self.assertEqual(tuple(ledger), (NAME, migrations.REGISTRY[21][1], "applied"))
        # Every existing row is still there, unchanged, and satisfies the widened CHECK.
        rows = dict(self.su.execute("SELECT id::text, byte_length FROM rb_governor.proposals WHERE deployment_id=%s",
                                    (self.dep,)).fetchall())
        self.assertEqual(rows, old)
        self.assertEqual(self.constraint(), WIDENED)
        # True lengths past the 0019 bound are stored as they are; the bounds still hold at both ends.
        for size in (65537, 262144 + 1024, 524288):
            pid = self.insert(size)
            self.assertEqual(self.su.execute("SELECT byte_length FROM rb_governor.proposals WHERE deployment_id=%s AND id=%s",
                                             (self.dep, pid)).fetchone()[0], size)
        self.refused(0)
        self.refused(524289)
        # Forward only: the runner at 21 applies nothing up to 21, and the file refuses a second application by name.
        with pg_live.login_retry(lambda: self.db.login(OWNER)) as connection:
            again = migration_runner.Runner(connection).upgrade(21)
        self.assertEqual((again["applied"], again["previous"]), ([], 21))
        with pg_live.login_retry(lambda: self.db.login(OWNER, autocommit=True)) as connection:
            with self.assertRaises(self.psycopg.Error) as caught:
                connection.execute(migrations.registered_migration(21).sql.decode("utf-8"))
        self.assertEqual(sqlstate(caught.exception), "55000")
        self.assertIn("does not carry the 0019 bound", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
