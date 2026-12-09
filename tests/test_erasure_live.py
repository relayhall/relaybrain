"""The erasure drill on registered migration 0014_erasure (default store N2b; design section 13 row N2b).

Skipped unless RB_TEST_PG_DSN names a disposable PostgreSQL 16 + pgvector (tests/support/pg_live.py). 0014 was ratified
by the owner at the exact bytes of its proposal and is registered with that sha256 (tests/test_ratified_0014.py pins
all four ratified files). The database is built the operator's way (pg_live.OperatorDatabase): the migration runner,
as the migration owner, applies every registered migration, 0014 included; a superuser runs the provisioning files,
deployment/target-roles/provision-erasure.sql (the erasure login, relaybrain_erasure) and, since 0017 is
registered, provision-notes.sql (the erasure login's read of the path the database reports) included; the runner then
verifies the result against the recorded schema snapshot. There is no other way 0014 reaches the database here.

Proofs:
- the drill: seed a reference with three revisions, two generations (a 768-dimension euclidean one, so vectors are
  TOASTed and stored raw in the HNSW index, and a 16-dimension cosine one), lexical rows, CAS originals and RBV1
  blobs, carrying distinctive marker bytes; ANALYZE (so the planner statistics hold them too); tombstone it; erase
  it. Before: the OUTSIDE ANCHORS (pageinspect over every page of every store relation and of the statistics
  catalogs, a COPY dump of every store table, the CAS directory) find every marker. After: none of the store
  anchors finds any marker; the live planner statistics hold none; the readers return nothing; the receipt carries
  the counts, the WAL position and settings, the backup deadline, the horizon evidence and the six residuals of
  docs/erasure.md; a vector artifact and a CAS blob shared with another document are retained (and still found,
  which shows the anchor would see a leftover); the WAL between the seed and the close still holds the markers (the
  residual the receipt states, observed with pg_walinspect); the operator's statistics rewrite then leaves no
  marker in the statistics catalogs' pages either, and is journalled as the request's 'statistics' row;
- the xmin horizon (B1 of the N2b review): VACUUM FULL copies a deleted row that an older snapshot can still see.
  An older snapshot, a snapshot taken between the deletes, an older transaction id, a prepared transaction and a
  logical replication slot each make compaction REFUSED (never recorded), by the executor's bounded wait and by
  the database (mark_horizon, record_compaction); so do an older transaction id and a prepared transaction in
  ANOTHER database of the same cluster (round 2 of the review: a running xid anywhere enters this database's
  snapshots, the rewrite's own included), and record_compaction refuses again after a rewrite under such a holder
  (shown carrying the erased rows); every refusal names its holder; a rewrite done while the snapshot was open is
  not accepted after it ends; once the holder is gone the erasure resumes and every anchor is clean. The wait itself
  passes when the holder ends inside it. The statistics rewrite waits the same way for snapshots older than the
  compaction, and the database checks and journals it (mark_statistics, record_statistics);
- a revision racing open is either in the plan (it committed first: open waits for its head lock) or refused (it
  came second: the insert guard waits for open's head lock, then sees the request), and a revision written behind
  every guard after open makes the next step refuse instead of leaving its bytes behind;
- VACUUM alone is not erasure: after the deletes and a plain VACUUM the markers are still in the heap/TOAST pages
  and in the GIN entry tree, and the database refuses to record compaction until the relations are rewritten;
- a crash at every step (inside the step's transaction, and after its record) is resumed by `Eraser.run` to the
  same receipt, with every step recorded exactly once;
- the guards: the delete-refusing triggers still refuse every other DELETE (also for the table owner, also for a
  row of another reference under an open request), every UPDATE and every TRUNCATE; while a request is open the
  reference gets no new rows and its head cannot change; the journal is append-only; the steps run only in order;
  close refuses while anything remains;
- least privilege: relaybrain_erasure holds USAGE on rb_erasure and EXECUTE on exactly the path's twelve functions and, from 0017's provisioning, path(),
  no table privilege and no attribute; the ingest worker, the store reader and the native login execute none of them.
The prepared-transaction tests need max_prepared_transactions > 0 and the slot test wal_level=logical (both set by
the CI service's initdb arguments); each skips, saying so, on a server without them. The other-database holders
use the server's own database that RB_TEST_PG_DSN names (the drill's databases are created beside it).
scripts/erasure_mutation_proof.py removes guards one at a time and requires the named tests to go red.
"""
import contextlib
import shutil
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

from support import pg_live
from support import erasure_fixture as ef

DSN = pg_live.dsn()
MIGRATION = Path(__file__).resolve().parents[1] / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0014_erasure.sql"
RATIFIED_0014 = "7497cb516b02eaacfddf24ff9bc43b035cd970c25b7e3a87727e235d72ca115e"
ERASURE_LOGIN = "relaybrain_erasure"
API_FUNCTIONS = {"path()", "open(uuid,uuid,text)", "run_step(uuid,uuid,text)", "cas_candidates(uuid,uuid)",
                 "record_cas(uuid,uuid,text[],text[])", "horizon(uuid,uuid)", "mark_horizon(uuid,uuid)",
                 "record_compaction(uuid,uuid)", "close(uuid,uuid,jsonb)", "mark_statistics(uuid,uuid)",
                 "record_statistics(uuid,uuid)", "state(uuid,uuid)", "open_requests(uuid)"}
RETENTION = {"backup_retention_days": 14, "wal_archive_retention_days": None}
FILTER = {"version": 2, "kinds": ["docs"], "categories": ["topic:general"]}
BIG = 768
SMALL = 16
SHORT_WAIT_MS = 1500


def marker_vector(values):
    return ef.f32([values[i % len(values)] for i in range(BIG)])


MARK1 = (1234.5678, -2345.6789, 3456.7891, -4567.8912)
MARK2 = (5678.1234, -6789.2345, 7891.3456, -8912.4567)
SHARED = (321.125, -432.25, 543.375, -654.5)


class Crash(Exception):
    pass


def login_retry(db, role, **kwargs):
    """The migration owner has CONNECTION LIMIT 1: a just-closed session can still hold the slot for a moment."""
    return pg_live.login_retry(lambda: db.login(role, **kwargs))


class ErasureDatabase(pg_live.OperatorDatabase):
    """The operator's build (the runner applied 0014; provision-erasure.sql ran), plus the superuser's inspection
    extensions the outside anchors use (pageinspect, pg_walinspect)."""

    def __init__(self, prefix):
        super().__init__(prefix)
        try:
            with self.connect(autocommit=True) as connection:
                connection.execute("CREATE EXTENSION IF NOT EXISTS pageinspect")
                connection.execute("CREATE EXTENSION IF NOT EXISTS pg_walinspect")
        except BaseException:
            self.drop()
            raise


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class ErasureLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from relaybrain.foundation.postgres import erasure, migration_runner
        cls.erasure, cls.runner = erasure, migration_runner
        cls.cas = tempfile.mkdtemp(prefix="rb-n2b-erase-")
        cls.db = ErasureDatabase("rb_erasure_")
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.owner = login_retry(cls.db, "relaybrain_migration_owner", autocommit=True)
            cls.eraser_login = cls.db.login(ERASURE_LOGIN, autocommit=True)
            cls.corpus = ef.Corpus(cls.su, cls.cas, 1023)
            cls.big = cls.corpus.generation(BIG, "euclidean", active=True)
            cls.small = cls.corpus.generation(SMALL, "cosine")
            cls.comp = cls.corpus.compartment()
        except BaseException:
            cls.cleanup()
            raise

    @classmethod
    def cleanup(cls):
        for name in ("eraser_login", "owner", "su"):
            thing = cls.__dict__.get(name)
            if thing is not None:
                thing.close()
        cls.db.drop()
        shutil.rmtree(cls.cas, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    def eraser(self, fault=None, **options):
        return self.erasure.Eraser(self.eraser_login, self.owner, self.cas, RETENTION, fault=fault, **options)

    def small_vector(self, key):
        """A 16-d vector unique to `key` (no accidental artifact sharing between documents)."""
        return ef.f32([(int(ef.h("small", key, k)[:6], 16) % 1000) / 1000.0 + 0.01 for k in range(SMALL)])

    def seed_simple(self, ref, word):
        """A small tombstoned document (lexical + one 16-d chunk) for the guard and crash tests."""
        c = self.corpus
        c.publish(ref, self.comp, "synthetic " + word, vectors={self.small: [self.small_vector(ref)]})
        c.tombstone(ref)

    def seed_marked(self, tag, vector):
        """A tombstoned document whose lexeme, title and (TOASTed) vector are markers; returns (ref, page patterns)."""
        c = self.corpus
        word, title = "zqxword" + tag, "zqxtitle" + tag
        ref = "secret/horizon-" + tag
        c.publish(ref, self.comp, "synthetic " + word, title="title " + title, vectors={self.big: [marker_vector(vector)]})
        c.tombstone(ref)
        return ref, {"word": word.encode(), "title": title.encode(), "vector": ef.le_pattern(vector)}

    def step_xids(self, request):
        return [int(r[0]) for r in self.su.execute("SELECT detail->>'xid' FROM rb_erasure.steps WHERE request_id=%s AND detail ? 'xid'",
                                                    (request,)).fetchall()]

    @contextlib.contextmanager
    def holder(self, how="snapshot"):
        """A second session of the same database holding the xmin horizon: an open REPEATABLE READ snapshot (what a
        long pg_dump holds), or (`xid`) a READ COMMITTED transaction with an xid and no snapshot left. It touches no
        table, so it holds no lock a rewrite would wait for."""
        connection = self.db.connect(autocommit=True)
        try:
            if how == "snapshot":
                connection.execute("BEGIN ISOLATION LEVEL REPEATABLE READ")
                connection.execute("SELECT 1")
            else:
                connection.execute("BEGIN")
                connection.execute("SELECT pg_current_xact_id()")
            yield connection
        finally:
            try:
                connection.execute("ROLLBACK")
            finally:
                connection.close()

    @contextlib.contextmanager
    def other_database_holder(self):
        """A session of ANOTHER database of the same cluster (the one RB_TEST_PG_DSN names) holding a transaction id and
        no snapshot (READ COMMITTED between statements). It touches nothing of the drill's database."""
        connection = pg_live.admin_connection()
        try:
            connection.execute("BEGIN")
            connection.execute("SELECT pg_current_xact_id()")
            yield connection
        finally:
            try:
                connection.execute("ROLLBACK")
            finally:
                connection.close()

    def prepare_elsewhere(self, gid):
        """A prepared transaction with an xid in ANOTHER database of the cluster; returns its xid."""
        sql = self.db.psycopg.sql
        with pg_live.admin_connection() as connection:
            connection.execute("BEGIN")
            connection.execute("SELECT pg_current_xact_id()")
            connection.execute(sql.SQL("PREPARE TRANSACTION {}").format(sql.Literal(gid)))
            return connection.execute("SELECT transaction::text, database FROM pg_prepared_xacts WHERE gid=%s", (gid,)).fetchone()

    def rollback_elsewhere(self, gid):
        sql = self.db.psycopg.sql
        with pg_live.admin_connection() as connection:   # a prepared transaction is finished in its own database
            connection.execute(sql.SQL("ROLLBACK PREPARED {}").format(sql.Literal(gid)))

    def assert_compaction_refused(self, request, eraser_call, names=()):
        with self.assertRaisesRegex(self.erasure.ErasureRefused, "compaction refused") as caught:
            eraser_call()
        for name in names:                                    # the refusal names what holds the horizon
            self.assertIn(name, str(caught.exception))
        state = self.eraser().state(self.corpus.deployment, request)
        self.assertFalse(state["closed"])
        self.assertEqual(state["steps"], list(self.erasure.DOCUMENTS_DB_STEPS) + ["cas"])   # compaction never recorded

    # ---- the drill ----------------------------------------------------------------------------------------------------

    def test_the_runner_applied_the_registered_0014_at_its_ratified_bytes_and_verifies_the_build(self):
        from relaybrain.foundation.postgres import migrations
        top = max(migrations.REGISTRY)
        self.assertGreaterEqual(top, 14)
        self.assertEqual(self.db.verified, {"version": top, "verified": True})
        self.assertEqual(migrations.REGISTRY[14], ("0014_erasure.sql", RATIFIED_0014))
        self.assertIn("0014_erasure.sql", self.db.upgraded["applied"])
        row = self.su.execute("SELECT filename, sha256, method, applied_by::text FROM rb_migrations.applied WHERE version=14").fetchone()
        self.assertEqual(row, ("0014_erasure.sql", RATIFIED_0014, "applied", "relaybrain_migration_owner"))
        self.assertEqual(self.su.execute("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='rb_erasure'").fetchone()[0],
                         "relaybrain_migration_owner")

    def test_erasure_drill_absence_on_every_reader_and_anchor(self):
        from psycopg_pool import ConnectionPool
        from relaybrain.foundation.postgres import lexical, vector_search
        c = self.corpus
        tag = uuid.uuid4().hex[:12]
        words = {"lex1": "zqxlexone" + tag, "lex2": "zqxlextwo" + tag, "title": "zqxtitle" + tag}
        # The WAL residual is read back below: a physical slot reserves the segments from here on, so a checkpoint during
        # the drill cannot remove them first. It holds no xmin (no standby feeds it back), so it holds no horizon.
        wal_slot = "rb_n2b_wal_" + tag
        self.su.execute("SELECT pg_create_physical_replication_slot(%s, true)", (wal_slot,))
        self.addCleanup(self.su.execute, "SELECT pg_drop_replication_slot(%s)", (wal_slot,))
        start_lsn =self.su.execute("SELECT pg_current_wal_lsn()::text").fetchone()[0]
        ref = "secret/target-" + tag
        c.publish(ref, self.comp, "synthetic version one " + words["lex1"], title="title " + words["title"],
                  vectors={self.big: [marker_vector(MARK1)], self.small: [self.small_vector(ref + "/1")]})
        c.publish(ref, self.comp, "synthetic version two " + words["lex2"], title="title " + words["title"],
                  vectors={self.big: [marker_vector(MARK2), marker_vector(SHARED)], self.small: [self.small_vector(ref + "/2")]})
        neighbour = "public/neighbour-" + tag
        # Its own single title too: with two titles seen once, ANALYZE keeps both in the histogram (one alone is kept nowhere).
        c.publish(neighbour, self.comp, "synthetic neighbour text", title="title zqxneighbour" + tag,
                  vectors={self.big: [marker_vector(SHARED)]})
        # The vector driver's own statements, as the superuser: since 0016 no runtime login reads the authority columns
        # directly (the bound path, rb_model.search_projections, is proven in test_inheritance_live and
        # test_vector_search_live); what this drill checks is that the rows are gone.
        reader = ConnectionPool(self.db.dsn, min_size=1, max_size=1, open=True,
                                configure=lambda connection: pg_live.check_connection(connection), timeout=10)
        lexical_pool = ConnectionPool(self.db.dsn, min_size=1, max_size=1, open=True,
                                      configure=lambda connection: pg_live.check_connection(connection), timeout=10)
        try:
            vdriver = vector_search.VectorDriver(c.deployment, reader, direct=True, candidates=25, exact_threshold=100000)
            ldriver = lexical.LexicalDriver(c.deployment, lexical_pool)

            def readers():
                deadline = time.monotonic() + 10
                vec = vdriver.search(vector_search.VectorQuery(self.big, tuple(marker_vector(MARK1))), {self.comp}, FILTER, 10, deadline)[1]
                lex = ldriver.query(words["lex2"], {self.comp}, FILTER, 25, deadline)
                return vec, lex

            vec, lex = readers()
            self.assertIn(ref, vec)                       # control: readable while published
            self.assertEqual(lex, [ref])
            c.tombstone(ref)
            vec, lex = readers()
            self.assertNotIn(ref, vec)                    # inheritance: the tombstone hides every revision at once
            self.assertEqual(lex, [])
            c.analyze()                                   # what autovacuum does: the planner statistics sample the rows

            vector_text = self.su.execute("SELECT %s::public.vector::text", (ef.vtext(marker_vector(MARK1)),)).fetchone()[0][:40]
            patterns = {"mark1": ef.le_pattern(MARK1), "mark2": ef.le_pattern(MARK2), "lex1": words["lex1"].encode(),
                        "lex2": words["lex2"].encode(), "title": words["title"].encode()}
            dump_patterns = {"lex1": words["lex1"].encode(), "lex2": words["lex2"].encode(), "title": words["title"].encode(),
                             "vector_text": vector_text.encode()}
            # Armed: before erasure every anchor sees every marker.
            before = ef.page_hits(self.su, patterns)
            for name in patterns:
                self.assertTrue(before[name], "anchor not armed for " + name)
            self.assertTrue(any(r.startswith("pg_toast.") for r in before["mark1"]), before["mark1"])
            self.assertTrue(any("projection_hnsw_" in r for r in before["mark1"]), before["mark1"])
            self.assertIn("rb_lexical.lexical_entries_terms", before["lex1"])
            dump = ef.logical_dump(self.su)
            for name, pattern in dump_patterns.items():
                self.assertIn(pattern, dump, "dump not armed for " + name)
            # The planner statistics hold the title too (pg_stats shows it; the catalog's pages hold it).
            self.assertIn("rb_publication.heads.title", ef.live_statistics_hits(self.su, {"title": words["title"]})["title"])
            self.assertIn("pg_statistic", ef.statistics_page_hits(self.su, {"title": words["title"].encode()})["title"])
            # The CAS holds originals and RBV1 blobs, whose floats are big-endian.
            cas_patterns = {"mark1": ef.be_pattern(MARK1), "mark2": ef.be_pattern(MARK2), "lex1": words["lex1"].encode(),
                            "lex2": words["lex2"].encode()}
            cas_before = ef.cas_hits(self.cas, cas_patterns)
            for name in cas_patterns:
                self.assertTrue(cas_before[name], "CAS not armed for " + name)

            request, receipt = self.eraser().erase(c.deployment, ref)

            # The receipt.
            self.assertEqual(receipt["ref"], ref)
            self.assertEqual(receipt["request"], request)
            self.assertEqual(receipt["erased"]["lexical"], 2)
            self.assertEqual(receipt["erased"]["projections"], 5)       # v1: 2 (big, small); v2: 3 (big x2, small)
            self.assertEqual(receipt["erased"]["chunks"], 5)
            self.assertEqual(receipt["erased"]["revisions"], 3)        # v1, v2 and the tombstone's revision
            self.assertEqual(receipt["erased"]["head"], 1)
            self.assertEqual(receipt["retained_shared"].get("artifacts"), 1)   # SHARED, embedded by the neighbour
            self.assertEqual(receipt["backups"]["retention_days"], 14)
            closed = self.su.execute("SELECT %s::timestamptz + interval '14 days' = %s::timestamptz",
                                     (receipt["closed_at"], receipt["backups"]["deadline"])).fetchone()[0]
            self.assertTrue(closed)
            for key in ("close_lsn", "checkpoint_timeout", "max_wal_size", "wal_keep_size", "archive_mode"):
                self.assertTrue(receipt["wal"][key], key)
            self.assertTrue(receipt["compaction"]["lsn"])
            horizon = receipt["compaction"]["horizon"]
            self.assertEqual(int(horizon["xid"]), max(self.step_xids(request)))   # the newest of the eight deletes
            self.assertEqual(len(self.step_xids(request)), len(self.erasure.DOCUMENTS_DB_STEPS))
            self.assertEqual(horizon["blockers"], 0)
            self.assertEqual(horizon["phase"], "compact")
            self.assertGreater(int(horizon["snapshot_xmin"]), int(horizon["xid"]))   # nothing at or before the deletes ran
            self.assertGreater(int(receipt["compaction"]["statistics_xid"]), int(horizon["xid"]))
            self.assertEqual(receipt["residuals"], ef.proposal_residuals(MIGRATION.read_text("utf-8")))
            self.assertEqual(len(receipt["residuals"]), 6)

            # Live rows: only the tombstone (title redacted, hash commitment kept).
            state = ef.raw_state(self.su, c.deployment, ref)
            self.assertEqual((state["revisions"], state["lexical"], state["chunks"], state["projections"]), ([], 0, 0, 0))
            self.assertTrue(state["head"]["tombstoned"])
            self.assertEqual(state["head"]["title"], "")
            # Readers.
            vec, lex = readers()
            self.assertNotIn(ref, vec)
            self.assertEqual(lex, [])
            self.assertEqual(ldriver.query(words["lex1"], {self.comp}, FILTER, 25, time.monotonic() + 10), [])
            # Pages, dump, CAS: nothing of the erased reference; the shared blob is still there (the anchor sees it).
            after = ef.page_hits(self.su, dict(patterns, shared=ef.le_pattern(SHARED)))
            for name in patterns:
                self.assertEqual(after[name], [], name)
            self.assertTrue(after["shared"])
            dump = ef.logical_dump(self.su)
            for name, pattern in dump_patterns.items():
                self.assertNotIn(pattern, dump, name)
            cas_after = ef.cas_hits(self.cas, dict(cas_patterns, shared=ef.be_pattern(SHARED)))
            for name in cas_patterns:
                self.assertEqual(cas_after[name], [], name)
            self.assertEqual(len(cas_after["shared"]), 1)
            # The live planner statistics were regenerated from the remaining rows by the compaction's ANALYZE.
            self.assertEqual(ef.live_statistics_hits(self.su, words), {name: [] for name in words})
            # No extended statistics object exists on the store's tables (pg_statistic_ext_data holds nothing of them).
            self.assertEqual(self.su.execute("SELECT count(*) FROM pg_statistic_ext WHERE stxrelid=ANY(%s::regclass[])",
                                             (list(self.erasure.LARGE_MEDIA_AFFECTED_TABLES),)).fetchone()[0], 0)
            # The neighbour is untouched and readable.
            self.assertIn(neighbour, vdriver.search(vector_search.VectorQuery(self.big, tuple(marker_vector(SHARED))), {self.comp},
                                                   FILTER, 10, time.monotonic() + 10)[1])
            # The residual the receipt states: the WAL written before the close still holds the erased rows.
            wal = ef.wal_hits(self.su, start_lsn, receipt["wal"]["close_lsn"], {"mark1": ef.le_pattern(MARK1), "lex1": words["lex1"].encode()})
            self.assertGreater(wal["mark1"], 0)
            self.assertGreater(wal["lex1"], 0)
            # Closing again returns the same receipt; the journal holds every step once.
            self.assertEqual(self.eraser().run(c.deployment, request), receipt)
            self.assertEqual(self.eraser().state(c.deployment, request)["steps"], list(self.erasure.DOCUMENTS_STEPS))
            # The operator's statistics rewrite (superuser here): no marker left in the statistics catalogs' pages, and
            # the rewrite is journalled as the request's statistics row (the receipt's addendum; the receipt is unchanged).
            addendum = self.eraser().rewrite_statistics(self.su, c.deployment, request)
            self.assertEqual((addendum["phase"], addendum["xid"]), ("statistics", receipt["compaction"]["statistics_xid"]))
            self.assertEqual(addendum["horizon"]["blockers"], 0)
            stats_patterns = {name: word.encode() for name, word in words.items()}
            self.assertEqual(ef.statistics_page_hits(self.su, stats_patterns), {name: [] for name in stats_patterns})
            state = self.eraser().state(c.deployment, request)
            self.assertEqual(state["steps"], list(self.erasure.DOCUMENTS_STEPS) + ["statistics"])
            self.assertEqual(state["receipt"], receipt)
        finally:
            reader.close()
            lexical_pool.close()

    def test_erasing_a_document_that_shares_its_bytes_keeps_the_other_documents_bytes(self):
        c = self.corpus
        tag = uuid.uuid4().hex[:12]
        text = "synthetic shared original " + tag
        c.publish("public/original-" + tag, self.comp, text)
        c.publish("secret/copy-" + tag, self.comp, text)
        c.tombstone("secret/copy-" + tag)
        digest = ef.sha(text.encode())
        _, receipt = self.eraser().erase(c.deployment, "secret/copy-" + tag)
        self.assertEqual(receipt["erased"]["cas"], 0)
        self.assertEqual(receipt["retained_shared"]["cas"], 1)
        self.assertTrue(ef.cas_path(Path(self.cas), digest).exists())
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_content.objects WHERE digest=%s", (digest,)).fetchone()[0], 1)
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_lexical.entries WHERE deployment_id=%s AND ref=%s",
                                         (c.deployment, "public/original-" + tag)).fetchone()[0], 1)

    def test_vacuum_alone_leaves_page_residue_and_compaction_is_verified(self):
        c = self.corpus
        tag = uuid.uuid4().hex[:12]
        word = "zqxvacuum" + tag
        ref = "secret/vacuum-" + tag
        c.publish(ref, self.comp, "synthetic " + word, vectors={self.big: [marker_vector((9876.5, -8765.25, 7654.125, -6543.0625))]})
        c.tombstone(ref)
        patterns = {"word": word.encode(), "vector": ef.le_pattern((9876.5, -8765.25, 7654.125, -6543.0625))}
        eraser = self.eraser()
        request, _ = eraser.open(c.deployment, ref)
        for step in self.erasure.DOCUMENTS_DB_STEPS:
            eraser._db_step(c.deployment, request, step)
        eraser._cas_step(c.deployment, request)
        eraser._mark_horizon(c.deployment, request, time.monotonic() + 30)
        # The design's plain VACUUM, as the table owner, after the horizon passed.
        for table in self.erasure.LARGE_MEDIA_AFFECTED_TABLES:
            self.owner.execute("VACUUM " + table)
        hits = ef.page_hits(self.su, patterns)
        self.assertIn("rb_lexical.lexical_entries_terms", hits["word"])          # GIN keeps the deleted lexeme
        self.assertTrue(any(r.startswith("pg_toast.") for r in hits["vector"]))  # TOAST pages keep the bytes
        self.assertFalse(any("projection_hnsw_" in r for r in hits["vector"]))  # HNSW vacuum overwrote the element
        with self.assertRaisesRegex(Exception, "was not rewritten after the horizon passed the erasure deletes"):
            with self.eraser_login.transaction():
                self.eraser_login.execute("SELECT rb_erasure.record_compaction(%s,%s)", (c.deployment, request))
        receipt = eraser.run(c.deployment, request)
        self.assertTrue(receipt["compaction"]["lsn"])
        hits = ef.page_hits(self.su, patterns)
        self.assertEqual(hits, {"word": [], "vector": []})

    def test_a_crash_at_every_step_resumes_to_the_same_receipt(self):
        c = self.corpus
        points = [("open", "inside"), ("open", "after")] + [(s, p) for s in self.erasure.DOCUMENTS_STEPS for p in ("inside", "after")] \
            + [("close", "inside"), ("close", "after")]
        for i, point in enumerate(points):
            with self.subTest(point=point):
                ref = "crash/%02d-%s-%s" % (i, point[0], point[1])
                self.seed_simple(ref, "zqxcrash%02d" % i)
                request = str(uuid.uuid4())

                def fault(step, phase, point=point):
                    if (step, phase) == point:
                        raise Crash(point)
                with self.assertRaises(Crash):
                    self.erasure.Eraser(self.eraser_login, self.owner, self.cas, RETENTION, fault=fault).erase(c.deployment, ref, request)
                self.assertEqual(self.eraser_login.info.transaction_status, 0)
                # Resume: the request id is the operator's handle; open again if the crash came before its commit.
                eraser = self.eraser()
                if request in [r for r, _ in eraser.open_requests(c.deployment)] or point == ("close", "after"):
                    receipt = eraser.run(c.deployment, request)
                else:
                    self.assertEqual(point, ("open", "inside"))
                    _, receipt = eraser.erase(c.deployment, ref, request)
                self.assertEqual(eraser.state(c.deployment, request)["steps"], list(self.erasure.DOCUMENTS_STEPS))
                self.assertEqual({k: receipt["erased"][k] for k in ("lexical", "projections", "chunks", "artifacts", "revisions", "head")},
                                 {"lexical": 1, "projections": 1, "chunks": 1, "artifacts": 1, "revisions": 2, "head": 1})
                state = ef.raw_state(self.su, c.deployment, ref)
                self.assertEqual((state["revisions"], state["lexical"], state["chunks"], state["projections"]), ([], 0, 0, 0))
                self.assertEqual(self.su.execute("SELECT count(*) FROM rb_erasure.steps WHERE request_id=%s", (request,)).fetchone()[0],
                                 len(self.erasure.DOCUMENTS_STEPS))

    # ---- the xmin horizon (B1) ---------------------------------------------------------------------------------------

    def test_an_older_snapshot_refuses_compaction_until_it_ends(self):
        c, d = self.corpus, self.corpus.deployment
        ref, patterns = self.seed_marked("a" + uuid.uuid4().hex[:10], (1111.5, -2222.25, 3333.125, -4444.0625))
        request = str(uuid.uuid4())
        with self.holder("snapshot"):                         # opened before the erasure, as a long pg_dump would be
            eraser = self.eraser(horizon_wait_ms=SHORT_WAIT_MS)
            self.assert_compaction_refused(request, lambda: eraser.erase(d, ref, request))
            # The database refuses too, whatever an executor does.
            self.refused(self.eraser_login, "SELECT rb_erasure.mark_horizon(%s,%s)", (d, request), "older than the erasure deletes")
            self.refused(self.eraser_login, "SELECT rb_erasure.record_compaction(%s,%s)", (d, request), "compaction refused")
            # What the horizon guards against: a rewrite while the snapshot is open copies the erased rows.
            for table in self.erasure.LARGE_MEDIA_AFFECTED_TABLES:
                self.owner.execute("VACUUM (FULL) " + table)
            carried = ef.page_hits(self.su, patterns)
            self.assertTrue(carried["title"], carried)
            self.assertIn("rb_lexical.lexical_entries_terms", carried["word"])
            self.assertTrue(any(r.startswith("pg_toast.") for r in carried["vector"]), carried)
            self.assertTrue(any("projection_hnsw_" in r for r in carried["vector"]), carried)
        # The snapshot has ended. A rewrite done before the horizon passed is not accepted.
        self.refused(self.eraser_login, "SELECT rb_erasure.record_compaction(%s,%s)", (d, request), "no horizon check passed")
        with self.eraser_login.transaction():
            evidence = self.eraser_login.execute("SELECT rb_erasure.mark_horizon(%s,%s)", (d, request)).fetchone()[0]
        self.assertEqual(int(evidence["xid"]), max(self.step_xids(request)))
        self.refused(self.eraser_login, "SELECT rb_erasure.record_compaction(%s,%s)", (d, request), "not rewritten after the horizon")
        receipt = self.eraser().run(d, request)
        self.assertEqual(int(receipt["compaction"]["horizon"]["xid"]), max(self.step_xids(request)))
        self.assertEqual(ef.page_hits(self.su, patterns), {name: [] for name in patterns})
        self.assertGreaterEqual(self.su.execute("SELECT count(*) FROM rb_erasure.horizons WHERE request_id=%s", (request,)).fetchone()[0], 2)

    def test_a_snapshot_taken_between_the_deletes_also_refuses_compaction(self):
        d = self.corpus.deployment
        ref, patterns = self.seed_marked("b" + uuid.uuid4().hex[:10], (1212.5, -2323.25, 3434.125, -4545.0625))
        request = str(uuid.uuid4())
        held = []

        def fault(step, phase):
            if (step, phase) == ("revisions", "after"):     # newer than the first deletes, older than the head's redaction
                held.append(self.holder("snapshot"))
                held[-1].__enter__()
        try:
            eraser = self.eraser(fault=fault, horizon_wait_ms=SHORT_WAIT_MS)
            self.assert_compaction_refused(request, lambda: eraser.erase(d, ref, request))
        finally:
            for h in held:
                h.__exit__(None, None, None)
        self.eraser().run(d, request)
        self.assertEqual(ef.page_hits(self.su, patterns), {name: [] for name in patterns})

    def test_the_horizon_wait_passes_when_the_older_snapshot_ends_inside_it(self):
        d = self.corpus.deployment
        ref, patterns = self.seed_marked("c" + uuid.uuid4().hex[:10], (1313.5, -2424.25, 3535.125, -4646.0625))
        with self.holder("snapshot") as connection:
            timer = threading.Timer(1.0, lambda: connection.execute("ROLLBACK"))
            timer.start()
            try:
                started = time.monotonic()
                _, receipt = self.eraser(horizon_wait_ms=30000).erase(d, ref)
                waited = time.monotonic() - started
            finally:
                timer.cancel()
                timer.join()
        self.assertTrue(receipt["closed_at"])
        self.assertGreaterEqual(waited, 0.9)
        self.assertEqual(ef.page_hits(self.su, patterns), {name: [] for name in patterns})

    def test_an_older_transaction_id_refuses_compaction(self):
        d = self.corpus.deployment
        ref, patterns = self.seed_marked("d" + uuid.uuid4().hex[:10], (1414.5, -2525.25, 3636.125, -4747.0625))
        request = str(uuid.uuid4())
        with self.holder("xid") as connection:
            # Armed: the holder has an xid and no snapshot (READ COMMITTED between statements).
            self.assertEqual(self.su.execute("SELECT backend_xmin IS NULL, backend_xid IS NOT NULL FROM pg_stat_activity WHERE pid=%s",
                                             (connection.info.backend_pid,)).fetchone(), (True, True))
            eraser = self.eraser(horizon_wait_ms=SHORT_WAIT_MS)
            self.assert_compaction_refused(request, lambda: eraser.erase(d, ref, request),
                                           names=("session pid %d " % connection.info.backend_pid, "still running in the cluster"))
        self.eraser().run(d, request)
        self.assertEqual(ef.page_hits(self.su, patterns), {name: [] for name in patterns})

    def test_a_prepared_transaction_refuses_compaction(self):
        if int(self.su.execute("SHOW max_prepared_transactions").fetchone()[0]) == 0:
            self.skipTest("the server runs with max_prepared_transactions=0 (no prepared transaction can exist)")
        sql = self.db.psycopg.sql
        d = self.corpus.deployment
        tag = uuid.uuid4().hex[:10]
        ref, patterns = self.seed_marked("e" + tag, (1515.5, -2626.25, 3737.125, -4848.0625))
        request = str(uuid.uuid4())
        gid = "rb-n2b-" + tag
        with self.db.connect(autocommit=True) as connection:
            connection.execute("BEGIN")
            connection.execute("SELECT pg_current_xact_id()")
            connection.execute(sql.SQL("PREPARE TRANSACTION {}").format(sql.Literal(gid)))
        xid = self.su.execute("SELECT transaction::text FROM pg_prepared_xacts WHERE gid=%s", (gid,)).fetchone()[0]
        try:
            eraser = self.eraser(horizon_wait_ms=SHORT_WAIT_MS)
            self.assert_compaction_refused(request, lambda: eraser.erase(d, ref, request), names=("prepared transaction xid %s " % xid,))
        finally:
            self.su.execute(sql.SQL("ROLLBACK PREPARED {}").format(sql.Literal(gid)))
        self.eraser().run(d, request)
        self.assertEqual(ef.page_hits(self.su, patterns), {name: [] for name in patterns})

    def test_an_older_transaction_id_in_another_database_refuses_compaction(self):
        d = self.corpus.deployment
        ref, patterns = self.seed_marked("h" + uuid.uuid4().hex[:10], (1818.5, -2929.25, 4040.125, -5151.0625))
        request = str(uuid.uuid4())
        with self.other_database_holder() as connection:
            pid = connection.info.backend_pid
            # Armed: another database of the cluster, an xid, no snapshot.
            self.assertEqual(self.su.execute("SELECT datname<>current_database(), backend_xmin IS NULL, backend_xid IS NOT NULL"
                                             " FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone(), (True, True, True))
            eraser = self.eraser(horizon_wait_ms=SHORT_WAIT_MS)
            self.assert_compaction_refused(request, lambda: eraser.erase(d, ref, request),
                                           names=("session pid %d " % pid, "still running in the cluster"))
            # The database refuses too, whatever an executor does.
            self.refused(self.eraser_login, "SELECT rb_erasure.mark_horizon(%s,%s)", (d, request), "older than the erasure deletes")
            # What the class is: a rewrite while that xid runs keeps the erased rows (the rewrite's own snapshot lists it).
            # A horizon mark the check could not have written (written directly here, as a standby's feedback moving the
            # horizon back after the check would leave one) is not enough: record_compaction checks again after the rewrite.
            with self.su.transaction():
                self.su.execute("INSERT INTO rb_erasure.horizons(deployment_id,request_id,evidence,filenodes)"
                                " VALUES(%s,%s,jsonb_build_object('phase','compact','forged',true),rb_erasure.filenodes())", (d, request))
            for table in self.erasure.LARGE_MEDIA_AFFECTED_TABLES:
                self.owner.execute("VACUUM (FULL) " + table)
            carried = ef.page_hits(self.su, patterns)
            self.assertTrue(carried["title"], carried)
            self.assertTrue(any(r.startswith("pg_toast.") for r in carried["vector"]), carried)
            self.refused(self.eraser_login, "SELECT rb_erasure.record_compaction(%s,%s)", (d, request), "open after the rewrite")
        # The holder has ended: the erasure resumes (a fresh mark, a fresh rewrite) and every anchor is clean.
        receipt = self.eraser().run(d, request)
        horizon = receipt["compaction"]["horizon"]
        self.assertNotIn("forged", horizon)
        self.assertGreater(int(horizon["snapshot_xmin"]), int(horizon["xid"]))
        self.assertEqual(ef.page_hits(self.su, patterns), {name: [] for name in patterns})

    def test_a_prepared_transaction_in_another_database_refuses_compaction(self):
        if int(self.su.execute("SHOW max_prepared_transactions").fetchone()[0]) == 0:
            self.skipTest("the server runs with max_prepared_transactions=0 (no prepared transaction can exist)")
        d = self.corpus.deployment
        tag = uuid.uuid4().hex[:10]
        ref, patterns = self.seed_marked("i" + tag, (1919.5, -3030.25, 4141.125, -5252.0625))
        request = str(uuid.uuid4())
        gid = "rb-n2b-other-" + tag
        xid, database = self.prepare_elsewhere(gid)
        try:
            self.assertNotEqual(database, self.db.name)       # armed: another database of the cluster
            eraser = self.eraser(horizon_wait_ms=SHORT_WAIT_MS)
            self.assert_compaction_refused(request, lambda: eraser.erase(d, ref, request),
                                           names=("prepared transaction xid %s (database %s)" % (xid, database), "still running in the cluster"))
            self.refused(self.eraser_login, "SELECT rb_erasure.mark_horizon(%s,%s)", (d, request), "older than the erasure deletes")
        finally:
            self.rollback_elsewhere(gid)
        receipt = self.eraser().run(d, request)
        self.assertGreater(int(receipt["compaction"]["horizon"]["snapshot_xmin"]), int(receipt["compaction"]["horizon"]["xid"]))
        self.assertEqual(ef.page_hits(self.su, patterns), {name: [] for name in patterns})

    def test_a_replication_slot_refuses_compaction(self):
        if self.su.execute("SHOW wal_level").fetchone()[0] != "logical":
            self.skipTest("the server runs without wal_level=logical (no logical slot can be created)")
        d = self.corpus.deployment
        tag = uuid.uuid4().hex[:10]
        ref, patterns = self.seed_marked("f" + tag, (1616.5, -2727.25, 3838.125, -4949.0625))
        request = str(uuid.uuid4())
        slot = "rb_n2b_" + tag
        self.su.execute("SELECT pg_create_logical_replication_slot(%s,'test_decoding')", (slot,))
        try:
            eraser = self.eraser(horizon_wait_ms=SHORT_WAIT_MS)
            self.assert_compaction_refused(request, lambda: eraser.erase(d, ref, request))
        finally:
            self.su.execute("SELECT pg_drop_replication_slot(%s)", (slot,))
        self.eraser().run(d, request)
        self.assertEqual(ef.page_hits(self.su, patterns), {name: [] for name in patterns})

    def test_the_statistics_rewrite_waits_for_snapshots_older_than_the_compaction(self):
        d = self.corpus.deployment
        ref, patterns = self.seed_marked("g" + uuid.uuid4().hex[:10], (1717.5, -2828.25, 3939.125, -5050.0625))
        held, pids = [], []

        def fault(step, phase):
            if (step, phase) == ("compact", "inside"):       # newer than the deletes, older than the compaction's ANALYZE
                held.append(self.holder("snapshot"))
                pids.append(held[-1].__enter__().info.backend_pid)
        try:
            request, receipt = self.eraser(fault=fault).erase(d, ref)
            self.assertTrue(receipt["closed_at"])
            with self.assertRaisesRegex(self.erasure.ErasureRefused, "statistics rewrite refused") as caught:
                self.eraser(horizon_wait_ms=SHORT_WAIT_MS).rewrite_statistics(self.su, d, request)
            self.assertIn("session pid %d " % pids[0], str(caught.exception))     # the executor's wait names the holder
            # The database refuses too: no check while the snapshot is open, no record without a check.
            self.refused(self.eraser_login, "SELECT rb_erasure.mark_statistics(%s,%s)", (d, request), "older than the compaction")
            self.refused(self.eraser_login, "SELECT rb_erasure.record_statistics(%s,%s)", (d, request), "no horizon check passed")
        finally:
            for h in held:
                h.__exit__(None, None, None)
        # A check alone is not a rewrite: record_statistics requires every statistics catalog file replaced after it.
        with self.eraser_login.transaction():
            evidence = self.eraser_login.execute("SELECT rb_erasure.mark_statistics(%s,%s)", (d, request)).fetchone()[0]
        self.assertEqual((evidence["phase"], evidence["xid"]), ("statistics", receipt["compaction"]["statistics_xid"]))
        self.refused(self.eraser_login, "SELECT rb_erasure.record_statistics(%s,%s)", (d, request), "was not rewritten after the horizon check")
        self.assertNotIn("statistics", self.eraser().state(d, request)["steps"])
        addendum = self.eraser().rewrite_statistics(self.su, d, request)
        self.assertEqual((addendum["phase"], addendum["xid"]), ("statistics", receipt["compaction"]["statistics_xid"]))
        self.assertEqual(self.eraser().state(d, request)["steps"], list(self.erasure.DOCUMENTS_STEPS) + ["statistics"])
        self.assertEqual(self.eraser().rewrite_statistics(self.su, d, request), addendum)       # journalled once

    # ---- writers racing open --------------------------------------------------------------------------------------------

    def test_a_revision_racing_open_is_in_the_plan_or_refused(self):
        c, d = self.corpus, self.corpus.deployment
        tag = uuid.uuid4().hex[:10]

        def new_bytes(name):
            data = ("synthetic race %s %s" % (name, tag)).encode()
            p = ef.cas_path(Path(self.cas), ef.sha(data))
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            return data, ef.sha(data)

        def write_revision(connection, ref, version, data, digest):
            connection.execute("INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,%s,'text/plain')", (digest, len(data)))
            revision = str(uuid.uuid4())
            connection.execute("INSERT INTO rb_content.revisions(deployment_id,id,ref,publication_version,content_sha256) VALUES(%s,%s,%s,%s,%s)",
                               (d, revision, ref, version, digest))
            return revision

        # (a) The writer first: open waits for the writer's head lock, and its revision is in the plan.
        ref_a = "race/a-" + tag
        self.seed_simple(ref_a, "zqxracea")
        data_a, digest_a = new_bytes("a")
        out = {}
        writer = self.db.connect()
        try:
            revision_a = write_revision(writer, ref_a, 90, data_a, digest_a)
            opener = threading.Thread(target=lambda: out.update(open=self.eraser().open(d, ref_a)))
            opener.start()
            opener.join(0.7)
            self.assertTrue(opener.is_alive(), "open did not wait for the writer")
            writer.commit()
            opener.join(10)
        finally:
            writer.close()
        request_a, plan_a = out["open"]
        self.assertIn(revision_a, plan_a["revisions"])
        self.assertIn(digest_a, plan_a["digests"])
        self.eraser().run(d, request_a)
        self.assertFalse(ef.cas_path(Path(self.cas), digest_a).exists())
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_content.objects WHERE digest=%s", (digest_a,)).fetchone()[0], 0)

        # (b) Open first: the writer's insert guard waits for open's head lock, then sees the request and refuses.
        ref_b = "race/b-" + tag
        self.seed_simple(ref_b, "zqxraceb")
        data_b, digest_b = new_bytes("b")
        race = {}

        def writer_b():
            connection = self.db.connect()
            try:
                with connection.transaction():
                    write_revision(connection, ref_b, 91, data_b, digest_b)
                race["committed"] = True
            except Exception as error:  # psycopg errors
                race["error"] = error
            finally:
                connection.close()

        def fault(step, phase):
            if (step, phase) == ("open", "inside"):
                race["thread"] = threading.Thread(target=writer_b)
                race["thread"].start()
                race["thread"].join(0.7)
                race["waited"] = race["thread"].is_alive()
        request_b, plan_b = self.eraser(fault=fault).open(d, ref_b)
        race["thread"].join(10)
        self.assertTrue(race["waited"], "the writer did not wait for open")
        self.assertNotIn("committed", race)
        self.assertRegex(str(race.get("error")), "an erasure is open for this reference")
        self.eraser().run(d, request_b)
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_content.objects WHERE digest=%s", (digest_b,)).fetchone()[0], 0)

        # (c) A revision written behind every guard after open: the next step refuses rather than leave its bytes.
        ref_c = "race/c-" + tag
        self.seed_simple(ref_c, "zqxracec")
        request_c, _ = self.eraser().open(d, ref_c)
        data_c, digest_c = new_bytes("c")
        with self.su.transaction():
            self.su.execute("SET LOCAL session_replication_role = replica")
            revision_c = write_revision(self.su, ref_c, 92, data_c, digest_c)
        self.refused(self.eraser_login, "SELECT rb_erasure.run_step(%s,%s,'lexical')", (d, request_c), "outside the erasure plan")
        with self.su.transaction():
            self.su.execute("SET LOCAL session_replication_role = replica")
            self.su.execute("DELETE FROM rb_content.revisions WHERE deployment_id=%s AND id=%s", (d, revision_c))
            self.su.execute("DELETE FROM rb_content.objects WHERE digest=%s", (digest_c,))
        self.assertTrue(self.eraser().run(d, request_c)["closed_at"])

    # ---- guards ---------------------------------------------------------------------------------------------------------

    def refused(self, connection, sql, args=(), pattern=None):
        with self.assertRaises(Exception) as caught:
            with connection.transaction():
                connection.execute(sql, args)
        if pattern:
            self.assertRegex(str(caught.exception), pattern)
        return caught.exception

    def test_delete_refusing_triggers_stay_for_every_other_path(self):
        c = self.corpus
        tag = uuid.uuid4().hex[:8]
        live, other = "guard/live-" + tag, "guard/other-" + tag
        self.seed_simple(other, "zqxguardother")
        c.publish(live, self.comp, "synthetic guard live", vectors={self.small: [self.small_vector(live)]})
        d = c.deployment
        for sql, message in (
                ("DELETE FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s", "revisions are append only"),
                ("DELETE FROM rb_model.chunks WHERE deployment_id=%s AND revision_id IN (SELECT id FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s)", "chunks are immutable"),
                ("DELETE FROM rb_model.projections WHERE deployment_id=%s AND revision_id IN (SELECT id FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s)", "projections are deleted only by the erasure path"),
                ("DELETE FROM rb_model.vector_artifacts WHERE deployment_id=%s AND input_hash IN (SELECT content_hash FROM rb_model.chunks WHERE deployment_id=%s AND revision_id IN (SELECT id FROM rb_content.revisions WHERE ref=%s))", "vector artifacts are immutable")):
            args = (d, live) if sql.count("%s") == 2 else (d, d, live)
            with self.subTest(message=message):
                self.refused(self.owner, sql, args, message)
        self.refused(self.owner, "DELETE FROM rb_content.objects WHERE digest=%s", (c.heads[live]["content"],),
                     "content commitments are deleted only by the erasure path")
        for table in ("rb_content.revisions", "rb_model.chunks", "rb_model.projections", "rb_model.vector_artifacts", "rb_content.objects"):
            with self.subTest(truncate=table):
                self.refused(self.su, "TRUNCATE " + table + " CASCADE", (), "never truncated")
        self.refused(self.owner, "UPDATE rb_content.revisions SET content_sha256=content_sha256 WHERE deployment_id=%s AND ref=%s",
                     (d, live), "revisions are append only")
        # An open request for one reference covers no row of another, even with the setting forged by the owner.
        request, _ = self.eraser().open(d, other)
        with self.assertRaisesRegex(Exception, "revisions are append only"):
            with self.owner.transaction():
                self.owner.execute("SELECT set_config('rb_erasure.request',%s,true)", (d + "/" + request,))
                self.owner.execute("DELETE FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s", (d, live))
        # While open: no new rows for the reference, no head change.
        revision = str(uuid.uuid4())
        self.refused(self.su, "INSERT INTO rb_content.revisions(deployment_id,id,ref,publication_version,content_sha256) VALUES(%s,%s,%s,99,%s)",
                     (d, revision, other, c.heads[other]["content"]), "an erasure is open for this reference")
        self.refused(self.su, "INSERT INTO rb_lexical.entries(deployment_id,ref,publication_version,content_sha256,search_config,projection_version,lexemes)"
                     " VALUES(%s,%s,99,%s,'simple',1,to_tsvector('simple','x'))", (d, other, c.heads[other]["content"]),
                     "an erasure is open for this reference")
        self.refused(self.su, "UPDATE rb_publication.heads SET tombstoned=false, publication_version=publication_version+1 WHERE deployment_id=%s AND ref=%s",
                     (d, other), "an erasure is open for this reference")
        # Order, idempotency, accounting.
        self.refused(self.eraser_login, "SELECT rb_erasure.run_step(%s,%s,'chunks')", (d, request), "erasure step chunks before lexical")
        self.refused(self.eraser_login, "SELECT rb_erasure.close(%s,%s,'{\"backup_retention_days\":1}'::jsonb)", (d, request), "before every step")
        self.refused(self.eraser_login, "SELECT rb_erasure.mark_horizon(%s,%s)", (d, request), "erasure step compact before")
        self.refused(self.eraser_login, "SELECT rb_erasure.mark_statistics(%s,%s)", (d, request), "before the erasure is closed")
        self.refused(self.eraser_login, "SELECT rb_erasure.record_statistics(%s,%s)", (d, request), "before the erasure is closed")
        with self.eraser_login.transaction():
            first = self.eraser_login.execute("SELECT rb_erasure.run_step(%s,%s,'lexical')", (d, request)).fetchone()[0]
        with self.eraser_login.transaction():
            again = self.eraser_login.execute("SELECT rb_erasure.run_step(%s,%s,'lexical')", (d, request)).fetchone()[0]
        self.assertEqual((first, again), (1, 1))
        # The journal is append-only, also for the owner.
        self.refused(self.owner, "DELETE FROM rb_erasure.steps WHERE request_id=%s", (request,), "append only")
        self.refused(self.owner, "UPDATE rb_erasure.requests SET ref=ref WHERE id=%s", (request,), "append only")
        # Open refuses a live head and a second request for an open reference.
        self.refused(self.eraser_login, "SELECT rb_erasure.open(%s,%s,%s)", (d, str(uuid.uuid4()), live), "tombstoned head")
        self.refused(self.eraser_login, "SELECT rb_erasure.open(%s,%s,%s)", (d, str(uuid.uuid4()), other), "already open")
        # record_cas must account for every planned digest; a referenced digest is never erased.
        for step in self.erasure.DOCUMENTS_DB_STEPS:
            self.eraser()._db_step(d, request, step)
        planned = [r[0] for r in self.eraser_login.execute("SELECT digest FROM rb_erasure.cas_candidates(%s,%s)", (d, request)).fetchall()]
        self.refused(self.eraser_login, "SELECT rb_erasure.record_cas(%s,%s,%s::text[],%s::text[])", (d, request, planned[1:], []),
                     "every planned digest")
        self.eraser().run(d, request)
        # The horizon evidence is append-only as well.
        self.refused(self.owner, "DELETE FROM rb_erasure.horizons WHERE request_id=%s", (request,), "append only")

    def test_close_refuses_while_rows_remain(self):
        c = self.corpus
        ref = "guard/remain-" + uuid.uuid4().hex[:8]
        self.seed_simple(ref, "zqxremain")
        eraser = self.eraser()
        request, _ = eraser.open(c.deployment, ref)
        for step in self.erasure.DOCUMENTS_DB_STEPS:
            eraser._db_step(c.deployment, request, step)
        eraser._cas_step(c.deployment, request)
        eraser._compact_step(c.deployment, request, self.erasure.LARGE_MEDIA_AFFECTED_TABLES)
        # A row written behind every guard (triggers off, superuser): close must notice it.
        with self.su.transaction():
            self.su.execute("SET LOCAL session_replication_role = replica")
            self.su.execute("INSERT INTO rb_lexical.entries(deployment_id,ref,publication_version,content_sha256,search_config,projection_version,lexemes)"
                            " VALUES(%s,%s,1,%s,'simple',1,to_tsvector('simple','x'))", (c.deployment, ref, c.heads[ref]["content"]))
        self.refused(self.eraser_login, "SELECT rb_erasure.close(%s,%s,'{\"backup_retention_days\":1}'::jsonb)", (c.deployment, request),
                     "lexical rows remain")
        with self.su.transaction():
            self.su.execute("SET LOCAL session_replication_role = replica")
            self.su.execute("DELETE FROM rb_lexical.entries WHERE deployment_id=%s AND ref=%s", (c.deployment, ref))
        self.assertTrue(eraser.run(c.deployment, request)["closed_at"])

    # ---- least privilege ------------------------------------------------------------------------------------------------

    def test_least_privilege(self):
        su = self.su
        role = su.execute("SELECT rolsuper,rolcreatedb,rolcreaterole,rolinherit,rolreplication,rolbypassrls,rolcanlogin FROM pg_roles"
                          " WHERE rolname=%s", (ERASURE_LOGIN,)).fetchone()
        self.assertEqual(role, (False, False, False, False, False, False, True))
        self.assertEqual(su.execute("SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member WHERE r.rolname=%s",
                                    (ERASURE_LOGIN,)).fetchone()[0], 0)
        tables = su.execute(
            "SELECT c.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace"
            " WHERE c.relkind IN ('r','v','m','p') AND n.nspname NOT IN ('pg_catalog','information_schema')"
            " AND (has_table_privilege(%s,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')"
            " OR has_any_column_privilege(%s,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))", (ERASURE_LOGIN, ERASURE_LOGIN)).fetchall()
        self.assertEqual(tables, [])
        executable = {r[0] for r in su.execute(
            "SELECT n.nspname||'.'||p.proname||'('||pg_catalog.oidvectortypes(p.proargtypes)||')' FROM pg_proc p"
            " JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname LIKE 'rb\\_%%' AND has_function_privilege(%s,p.oid,'EXECUTE')",
            (ERASURE_LOGIN,)).fetchall()}
        self.assertEqual({e.replace(" ", "") for e in executable},
                         {"rb_erasure." + f for f in API_FUNCTIONS}
                         | {"rb_documents.committed_digests()", "rb_documents.orphan_referenced(text)",
                            "rb_documents.record_cas_event(text,text,bigint,text,jsonb)"})
        self.assertFalse(su.execute("SELECT has_database_privilege(%s,current_database(),'CREATE,TEMPORARY')", (ERASURE_LOGIN,)).fetchone()[0])
        for login in ("relaybrain_ingest", "relaybrain_store_reader", "relaybrain_native", "relaybrain_lifecycle", "relaybrain_channel"):
            with self.subTest(login=login):
                self.assertEqual(su.execute(
                    "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='rb_erasure'"
                    " AND has_function_privilege(%s,p.oid,'EXECUTE')", (login,)).fetchone()[0], 0)
                self.assertFalse(su.execute("SELECT has_schema_privilege(%s,'rb_erasure','USAGE')", (login,)).fetchone()[0])
        # Neither the erasure login nor the table owner can vacuum the statistics catalogs (the residual's reason).
        for role_name in (ERASURE_LOGIN, "relaybrain_migration_owner"):
            with self.subTest(statistics=role_name):
                self.assertEqual(su.execute("SELECT rolsuper OR pg_has_role(r.oid,(SELECT datdba FROM pg_database WHERE datname=current_database()),'MEMBER')"
                                            " FROM pg_roles r WHERE rolname=%s", (role_name,)).fetchone()[0], False)
        # The erasure login reads no table directly; the store writer cannot call the path.
        self.refused(self.eraser_login, "SELECT count(*) FROM rb_content.revisions", (), "permission denied")
        self.refused(self.eraser_login, "DELETE FROM rb_lexical.entries", (), "permission denied")
        with self.db.login("relaybrain_ingest", autocommit=True) as ingest:
            self.refused(ingest, "SELECT rb_erasure.open(%s,%s,'x')", (self.corpus.deployment, str(uuid.uuid4())), "permission denied")


if __name__ == "__main__":
    unittest.main()
