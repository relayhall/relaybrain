"""F:114 live drills on a disposable PostgreSQL 16 (default-store slice N0).

Runs only when RB_TEST_PG_DSN names a disposable PostgreSQL server; otherwise every test here is
skipped, like the Qdrant and broker live tests. The target is checked by tests/support/pg_live.py on the
PARSED conninfo and again on the open connection (loopback, a local socket, or the CI service host
named by RB_TEST_PG_SERVICE_HOST; `service`, a non-loopback `hostaddr` and the PGHOST / PGHOSTADDR /
PGSERVICE fallbacks are covered); any other target is refused, not skipped. The drill never writes to
the database the DSN names: it creates its own database `rb_f114_<random>`, applies every registered
migration through `migrations.registered_migration` (hash-verified), runs, and drops that database.
psycopg is in the locked set since N1 (design C4) and CI runs these drills against a pinned
postgres:16 service.

What is proven, with real concurrent sessions (one connection per worker, a barrier per race, every
transaction opened with the runtime's own SETUP statements from `transaction_bridge`):

1. 100 concurrent `cas.ensure_object` attempts for one digest leave exactly one row and exactly one
   `created=True`; with divergent metadata the losers are refused and nothing is overwritten.
2. 100 fenced job races per scenario leave zero stale publication. A "publication" is a drill row
   written in the same transaction right after `jobs.commit_stage`, so it lands only if the fence
   matched. Scenarios isolate each guard: reclaim by another owner (epoch and owner), restart under
   the same owner (epoch only), an expired lease racing a reclaimer (lease_until only), and an
   impostor presenting the live epoch (owner only). Concurrent claims must hand out distinct jobs.
   The database oracles (zero stale publications, one publication per job, every job done) are
   asserted BEFORE the client-side checks, so a red drill is reported by the database first.
3. The database-side identity count can fail: the same 100-way race, run without the primary key on a
   scratch copy of rb_content.objects and with the ensure statement minus its ON CONFLICT clause (both
   derived from the code under test), leaves more than one row. That is the negative control for the
   `count(*) = 1` oracle of drill 1.

`scripts/f114_mutation_proof.py` removes each guarding statement in turn and requires these drills
to go red, then restores the source byte-for-byte.
"""
import hashlib
import random
import secrets
import threading
import time
import unittest
import uuid

from support import pg_live
from relaybrain.foundation.postgres import cas, jobs, migrations
from relaybrain.foundation.postgres.protocols import ContentConflict, LeaseLost
from relaybrain.foundation.postgres.transaction_bridge import SETUP, _Transaction

DSN = pg_live.dsn()
RACES = 100
WORKERS = 2 * RACES
SHORT_LEASE = 1.0
LIVE_LEASE = 60.0

DRILL_DDL = (
    "CREATE SCHEMA f114_drill",
    # Every successful claim, written in the claim's own transaction: the fence tokens handed out.
    "CREATE TABLE f114_drill.claims(job_id uuid NOT NULL, owner text NOT NULL, epoch bigint NOT NULL,"
    " lease_until timestamptz NOT NULL, PRIMARY KEY(job_id, epoch))",
    # Stand-in for the S2 publication write: same transaction, after the fenced stage commit.
    "CREATE TABLE f114_drill.publications(id bigserial PRIMARY KEY, job_id uuid NOT NULL,"
    " owner text NOT NULL, epoch bigint NOT NULL, published_at timestamptz NOT NULL DEFAULT clock_timestamp())",
)
RECORD_CLAIM_SQL = ("INSERT INTO f114_drill.claims(job_id,owner,epoch,lease_until)"
                    " SELECT id,lease_owner,lease_epoch,lease_until FROM rb_jobs.jobs WHERE id=%s RETURNING job_id")
PUBLISH_SQL = "INSERT INTO f114_drill.publications(job_id,owner,epoch) VALUES(%s,%s,%s) RETURNING id"
# A publication is stale unless its (owner, epoch) is a claim that was handed out AND that claim is
# the newest epoch the job ever had. Zero rows is the F:114 invariant.
STALE_SQL = """
SELECT p.job_id, p.owner, p.epoch FROM f114_drill.publications p
 JOIN (SELECT job_id, max(epoch) AS newest FROM f114_drill.claims GROUP BY job_id) m ON m.job_id = p.job_id
 LEFT JOIN f114_drill.claims c ON c.job_id = p.job_id AND c.epoch = p.epoch AND c.owner = p.owner
 WHERE c.job_id IS NULL OR p.epoch <> m.newest
UNION ALL
SELECT p.job_id, p.owner, p.epoch FROM f114_drill.publications p
 WHERE NOT EXISTS (SELECT 1 FROM f114_drill.claims c WHERE c.job_id = p.job_id)
"""


# Negative control for the identity oracle: a scratch copy of the objects table without its primary key.
NOPK_TABLE = "f114_drill.objects_nopk"
NOPK_DDL = f"CREATE TABLE {NOPK_TABLE} (LIKE rb_content.objects INCLUDING DEFAULTS INCLUDING CONSTRAINTS)"


def unguarded_ensure_sql():
    """cas.ENSURE_SQL against the scratch table with its ON CONFLICT clause removed (mutant E1's statement)."""
    sql = cas.ENSURE_SQL.replace("rb_content.objects", NOPK_TABLE)
    clause = " ON CONFLICT (digest) DO NOTHING"
    if sql.count(clause) != 1 or sql.count(NOPK_TABLE) != 1:
        raise AssertionError("cas.ENSURE_SQL changed shape; re-derive the negative control")
    return sql.replace(clause, "")


@unittest.skipUnless(DSN, "disposable PostgreSQL drill only (set RB_TEST_PG_DSN)")
class F114LiveDrills(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = pg_live.DisposableDatabase("rb_f114_")
        cls.psycopg = cls.db.psycopg
        cls.dsn = cls.db.dsn
        try:
            with cls.db.connect() as conn:
                for version in sorted(migrations.REGISTRY):
                    migration = migrations.registered_migration(version)
                    with conn.transaction():
                        conn.execute(migration.sql.decode("utf-8"))
                with conn.transaction():
                    for statement in DRILL_DDL + (NOPK_DDL,):
                        conn.execute(statement)
            cls.pool = [cls.db.connect() for _ in range(WORKERS)]
        except BaseException:
            cls._drop()
            raise

    @classmethod
    def _drop(cls):
        for conn in getattr(cls, "pool", ()):
            conn.close()
        cls.db.drop()

    @classmethod
    def tearDownClass(cls):
        cls._drop()

    def setUp(self):
        with self.psycopg.connect(self.dsn) as conn:
            conn.execute("TRUNCATE rb_jobs.jobs, rb_jobs.outbox, f114_drill.claims, f114_drill.publications, " + NOPK_TABLE)

    # ---- harness -------------------------------------------------------------------------------

    def _conn(self, index):
        conn = self.pool[index]
        if conn.closed:
            conn = self.db.connect()
            self.pool[index] = conn
        return conn

    @staticmethod
    def in_tx(conn, body):
        """One runtime-shaped transaction: SETUP first, the body through the bridge's transaction."""
        with conn.transaction():
            cursor = conn.cursor()
            try:
                with conn.pipeline():
                    for statement in SETUP:
                        cursor.execute(statement)
                    # 100-thread barrier contention on shared 2-vCPU CI runners can stall Python threads
                    # past 5s between client round-trips; keep statement_timeout and lock_timeout from SETUP.
                    cursor.execute("SET LOCAL idle_in_transaction_session_timeout='30s'")
                return body(_Transaction(cursor))
            finally:
                cursor.close()

    def race(self, bodies):
        """Run each body on its own pooled connection, all released by one barrier, in random order.

        Returns one ('ok', value) or ('err', exception) per body, in the order given.
        """
        self.assertLessEqual(len(bodies), len(self.pool))
        for index in range(len(bodies)):
            self._conn(index)
        order = list(range(len(bodies)))
        random.SystemRandom().shuffle(order)
        barrier = threading.Barrier(len(bodies), timeout=60)
        results = [None] * len(bodies)

        def run(index):
            conn = self.pool[index]
            try:
                barrier.wait()
                results[index] = ("ok", self.in_tx(conn, bodies[index]))
            except BaseException as error:  # recorded and asserted on by the caller
                results[index] = ("err", error)

        threads = [threading.Thread(target=run, args=(i,), daemon=True) for i in order]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertTrue(all(r is not None for r in results), "a race worker did not finish")
        return results

    def query(self, sql, params=()):
        with self.psycopg.connect(self.dsn) as conn:
            return conn.execute(sql, params).fetchall()

    def enqueue(self, count):
        ids = []
        def body(tx):
            for _ in range(count):
                job_id = str(uuid.uuid4())
                jobs.Outbox.enqueue(tx, "f114.drill", str(uuid.uuid4()), job_id)
                ids.append(job_id)
        self.in_tx(self._conn(0), body)
        return ids

    @staticmethod
    def claim_body(owner, lease_seconds, limit):
        def body(tx):
            leases = jobs.claim(tx, owner, lease_seconds, limit)
            for lease in leases:
                if tx.execute(RECORD_CLAIM_SQL, (lease.job_id,)).fetchone() is None:
                    raise AssertionError("claimed job not visible to its own transaction")
            return leases
        return body

    @staticmethod
    def publish_body(job_id, owner, epoch):
        def body(tx):
            jobs.commit_stage(tx, job_id, owner, epoch)
            if tx.execute(PUBLISH_SQL, (job_id, owner, epoch)).fetchone() is None:
                raise AssertionError("publication insert returned no row")
            return (job_id, owner, epoch)
        return body

    def claim_all(self, owner, lease_seconds, expected):
        leases = self.in_tx(self._conn(0), self.claim_body(owner, lease_seconds, jobs.CLAIM_LIMIT_MAX))
        self.assertEqual(len(leases), expected)
        return {lease.job_id: lease for lease in leases}

    def wait_expired(self):
        """Wait until the database clock is past every live lease (never the Python clock)."""
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            expired = self.query("SELECT coalesce(bool_and(lease_until < clock_timestamp()), true)"
                                 " FROM rb_jobs.jobs WHERE state='leased'")[0][0]
            if expired:
                return
            time.sleep(0.05)
        self.fail("leases did not expire on the database clock")

    def race_claims(self, owners, lease_seconds):
        """One concurrent claimer per owner, limit 1 each; asserts no errors and distinct jobs."""
        results = self.race([self.claim_body(owner, lease_seconds, 1) for owner in owners])
        errors = [r[1] for r in results if r[0] == "err"]
        self.assertEqual(errors, [], "concurrent claims raised")
        leases = [lease for _, got in results for lease in got]
        handed = [lease.job_id for lease in leases]
        self.assertEqual(len(handed), len(set(handed)), "one job was handed to two concurrent claimers")
        return leases

    def assert_zero_stale(self, job_ids, forbidden_owners=()):
        stale = self.query(STALE_SQL)
        self.assertEqual(stale, [], "stale publication under a superseded or foreign fence")
        for owner in forbidden_owners:
            self.assertEqual(self.query("SELECT count(*) FROM f114_drill.publications WHERE owner=%s", (owner,))[0][0], 0,
                             f"publication by {owner}")
        rows = self.query("SELECT job_id::text, count(*) FROM f114_drill.publications GROUP BY job_id")
        self.assertEqual({job: n for job, n in rows}, {job: 1 for job in job_ids},
                         "every raced job publishes exactly once")
        states = self.query("SELECT state, count(*) FROM rb_jobs.jobs GROUP BY state")
        self.assertEqual(dict(states), {"done": len(job_ids)})

    @staticmethod
    def split(results):
        ok = [r[1] for r in results if r[0] == "ok"]
        errors = [r[1] for r in results if r[0] == "err"]
        return ok, errors

    # ---- 1. ensure ------------------------------------------------------------------------------

    def test_ensure_100_concurrent_attempts_produce_one_identity(self):
        payload = secrets.token_bytes(64)
        digest = hashlib.sha256(payload).hexdigest()
        results = self.race([lambda tx: cas.ensure_object(tx, digest, len(payload), "text/plain")
                             for _ in range(RACES)])
        refs, errors = self.split(results)
        self.assertEqual(errors, [], "ensure attempts raised")
        self.assertEqual(self.query("SELECT count(*) FROM rb_content.objects WHERE digest=%s", (digest,))[0][0], 1)
        self.assertEqual(sum(ref.created for ref in refs), 1, "exactly one attempt creates the identity")
        self.assertEqual({(r.digest, r.byte_length, r.media_type) for r in refs}, {(digest, 64, "text/plain")})

    def test_identity_count_oracle_fails_without_the_primary_key_guard(self):
        # Negative control: the same race on a table with no primary key and no ON CONFLICT duplicates.
        # (A comment, not a docstring: unittest -v would print a docstring on a second line, which the
        # mutation proof's result parser does not read.)
        payload = secrets.token_bytes(64)
        digest = hashlib.sha256(payload).hexdigest()
        sql = unguarded_ensure_sql()
        results = self.race([lambda tx: tx.execute(sql, (digest, len(payload), "text/plain")).fetchone()
                             for _ in range(RACES)])
        _, errors = self.split(results)
        self.assertEqual(errors, [])
        rows = self.query(f"SELECT count(*) FROM {NOPK_TABLE} WHERE digest=%s", (digest,))[0][0]
        self.assertGreater(rows, 1, "without the guard the database oracle must see duplicate identities")
        self.assertEqual(self.query("SELECT count(*) FROM rb_content.objects WHERE digest=%s", (digest,))[0][0], 0)

    def test_ensure_100_concurrent_divergent_attempts_never_overwrite(self):
        digest = hashlib.sha256(secrets.token_bytes(64)).hexdigest()
        media = ["text/plain" if i % 2 == 0 else "application/octet-stream" for i in range(RACES)]
        results = self.race([(lambda m: lambda tx: cas.ensure_object(tx, digest, 64, m))(m) for m in media])
        rows = self.query("SELECT media_type, byte_length FROM rb_content.objects WHERE digest=%s", (digest,))
        self.assertEqual(len(rows), 1, "one identity row")
        stored = rows[0][0]
        created = 0
        for m, (kind, value) in zip(media, results):
            if m == stored:
                self.assertEqual(kind, "ok", f"same-metadata attempt raised {value!r}")
                created += value.created
            else:
                self.assertEqual(kind, "err", "a divergent attempt was accepted")
                self.assertIsInstance(value, ContentConflict)
        self.assertEqual(created, 1, "exactly one attempt creates the identity")
        self.assertEqual(rows[0][1], 64)

    # ---- 2. fenced job races ---------------------------------------------------------------------

    def test_100_reclaim_races_other_owner_zero_stale_publication(self):
        job_ids = self.enqueue(RACES)
        stale = self.claim_all("worker-a", SHORT_LEASE, RACES)
        self.wait_expired()
        live = self.race_claims([f"worker-b-{i}" for i in range(RACES)], LIVE_LEASE)
        self.assertEqual(sorted(lease.job_id for lease in live), sorted(job_ids))
        self.assertTrue(all(lease.epoch == 2 for lease in live))
        bodies = [self.publish_body(j, "worker-a", stale[j].epoch) for j in job_ids]
        bodies += [self.publish_body(lease.job_id, lease.owner, lease.epoch) for lease in live]
        published, errors = self.split(self.race(bodies))
        self.assert_zero_stale(job_ids, forbidden_owners=("worker-a",))
        self.assertEqual(len(published), RACES)
        self.assertTrue(all(isinstance(e, LeaseLost) for e in errors), errors[:3])

    def test_100_restart_races_same_owner_zero_stale_publication(self):
        job_ids = self.enqueue(RACES)
        first = self.claim_all("worker-w", SHORT_LEASE, RACES)
        self.wait_expired()
        second = self.race_claims(["worker-w"] * RACES, LIVE_LEASE)
        self.assertEqual(sorted(lease.job_id for lease in second), sorted(job_ids))
        bodies = [self.publish_body(j, "worker-w", first[j].epoch) for j in job_ids]
        bodies += [self.publish_body(lease.job_id, lease.owner, lease.epoch) for lease in second]
        published, errors = self.split(self.race(bodies))
        self.assert_zero_stale(job_ids)
        self.assertEqual(len(published), RACES)
        self.assertTrue(all(isinstance(e, LeaseLost) for e in errors), errors[:3])
        self.assertTrue(all(epoch == 2 for _, _, epoch in published), "a superseded epoch published")

    def test_100_expired_lease_races_against_reclaim_zero_stale_publication(self):
        job_ids = self.enqueue(RACES)
        expired = self.claim_all("worker-a", SHORT_LEASE, RACES)
        self.wait_expired()

        def reclaim_and_publish(owner):
            def body(tx):
                leases = self.claim_body(owner, LIVE_LEASE, 1)(tx)
                for lease in leases:
                    self.publish_body(lease.job_id, lease.owner, lease.epoch)(tx)
                return leases
            return body

        bodies = [self.publish_body(j, "worker-a", expired[j].epoch) for j in job_ids]
        bodies += [reclaim_and_publish(f"worker-b-{i}") for i in range(RACES)]
        results = self.race(bodies)
        self.assert_zero_stale(job_ids, forbidden_owners=("worker-a",))
        stale_side, live_side = results[:RACES], results[RACES:]
        self.assertTrue(all(kind == "err" and isinstance(v, LeaseLost) for kind, v in stale_side),
                        "a holder whose lease had expired completed a stage")
        self.assertTrue(all(kind == "ok" for kind, _ in live_side), [v for k, v in live_side if k == "err"][:3])
        self.assertEqual(sorted(l.job_id for _, got in live_side for l in got), sorted(job_ids))

    def test_100_impostor_races_with_live_epoch_zero_stale_publication(self):
        job_ids = self.enqueue(RACES)
        live = self.race_claims([f"worker-b-{i}" for i in range(RACES)], LIVE_LEASE)
        self.assertEqual(sorted(lease.job_id for lease in live), sorted(job_ids))
        bodies = [self.publish_body(lease.job_id, "worker-x", lease.epoch) for lease in live]
        bodies += [self.publish_body(lease.job_id, lease.owner, lease.epoch) for lease in live]
        published, errors = self.split(self.race(bodies))
        self.assert_zero_stale(job_ids, forbidden_owners=("worker-x",))
        self.assertEqual(len(published), RACES)
        self.assertTrue(all(isinstance(e, LeaseLost) for e in errors), errors[:3])


if __name__ == "__main__":
    unittest.main()
