"""The rollback reconciliation verifier of migration 0015 on a real, disposable PostgreSQL 16 + pgvector (default store N2b,
ratified with 0014; design section 6.3; docs/rollback-verifier.md).

Skipped unless RB_TEST_PG_DSN names a disposable server (tests/support/pg_live.py). The database is built the operator's
way (pg_live.OperatorDatabase: the runner applies every registered migration, 0015 included; the provisioning files give
the ingest worker EXECUTE on rb_model.verify_rollback). Every case gets its own deployment (tests/support/erasure_fixture.py
Corpus, written by the superuser): a target generation that was active and is now retired, the active generation the
pointer names at epoch 2, and four documents whose current revisions both generations project. Rollbacks are prepared and
activated through the real adapter (generations.prepare_rollback / activate_rollback) as relaybrain_ingest; the outside
anchor is the superuser reading the pointer, the statuses, the preparation and the journal directly.

Proofs:
- a reconciled rollback is verified, journalled and activated in ONE transaction (the pointer moves to the target at
  epoch 3, the statuses swap, the preparation reads reconciled=true, one journal row records what was checked);
- each check refuses on its own (one test per check, each in a state where only that check fails, asserting the
  check's own message), the preparation stays unverified, nothing is journalled and the pointer does not move:
  R1 unknown preparation, R2 pointer moved, R3 target not retired, R4 incompatible generation, R5 target index missing,
  R6 an erasure open in the deployment, R7 the claim behind the publication state, R8 rows of a tombstoned reference in
  the target (also a CHUNK-only row: a target chunk with no projection), R9 the current-revision sets differing
  (target lacks one; target holds one more);
- the strict readings are satisfiable: after the open erasure closes (R6), and after the tombstoned reference is erased
  (R8, the erasure path of 0014 removes every generation's rows), a fresh preparation activates;
- the guards that replace 0011's CHECK: a preparation inserted with reconciled=true is refused (also for the table
  owner); reconciled=true without a verification journalled in the same transaction is refused, and so is any other
  change of a verified row; within ONE transaction that verified P, another (unverified) preparation's flag is refused
  (the journal row must name the row it marks), and so is reconciled false -> true together with a change of another
  column (the only admitted UPDATE changes the flag alone); a retired -> active move in a transaction that did not
  journal a verification is refused, also right after a verification committed in an earlier transaction, and so is,
  within ONE transaction that verified P (targeting T), moving the pointer to another retired generation Y and Y to
  active (the journal row must name the generation it activates); the journal is append-only;
- the DEV smoke (deployment/target-roles/smoke-store-capabilities.sql) passes inside one rolled-back transaction and
  leaves nothing behind, and fails when one guard it checks is disabled (negative control).
scripts/rollback_verifier_mutation_proof.py removes each check and each guard conjunct in turn (in the disposable
database only, pg_live.SQL_MUTANT_ENV) and requires its test to go red (G3b, X1, X2 and X5: that test and no other).
"""
import json
import random
import shutil
import tempfile
import unittest
import uuid

from support import pg_live
from support import erasure_fixture as ef

DSN = pg_live.dsn()
DIMS = 8
DOCS = 4
RETENTION = {"backup_retention_days": 14, "wal_archive_retention_days": None}


def vector(i, salt=0):
    return ef.f32([((i * 7 + k * 3 + salt) % 11) / 10.0 + 0.05 for k in range(DIMS)])


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class RollbackVerifierLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from relaybrain.foundation.postgres import erasure, generations
        from relaybrain.foundation.postgres.protocols import GenerationHead, RollbackRefused
        cls.erasure, cls.generations, cls.GenerationHead, cls.RollbackRefused = erasure, generations, GenerationHead, RollbackRefused
        cls.psycopg = pg_live.psycopg_module()
        cls.cas = tempfile.mkdtemp(prefix="rb-n2b-rollback-")
        cls.db = pg_live.OperatorDatabase("rb_rollback_")
        cls.rnd = random.Random(20261023)
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.owner = pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner", autocommit=True))
            cls.eraser_login = cls.db.login("relaybrain_erasure", autocommit=True)
            cls.ingest_login = cls.db.login("relaybrain_ingest")
        except BaseException:
            cls.cleanup()
            raise

    @classmethod
    def cleanup(cls):
        for name in ("ingest_login", "eraser_login", "owner", "su"):
            thing = cls.__dict__.get(name)
            if thing is not None:
                thing.close()
        cls.db.drop()
        shutil.rmtree(cls.cas, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    # ---- fixtures ------------------------------------------------------------------------------------------------------

    def ingest(self, body):
        """One transaction of the ingest worker through the adapters' transaction bridge."""
        from relaybrain.foundation.postgres.transaction_bridge import SETUP, _Transaction
        with self.ingest_login.transaction():
            cursor = self.ingest_login.cursor()
            for statement in SETUP:
                cursor.execute(statement)
            return body(_Transaction(cursor))

    def world(self, extra_metric=None):
        """A deployment with the target generation (activated first, now retired), the active generation (the pointer at
        epoch 2) and DOCS documents both project; with `extra_metric`, a third, retired generation of that metric which
        projects them too (the incompatible target of R4)."""
        g = self.generations
        c = ef.Corpus(self.su, self.cas, self.rnd.getrandbits(32))
        target = c.generation(DIMS, "cosine", active=True)
        active = c.generation(DIMS, "cosine")
        extra = c.generation(DIMS, extra_metric) if extra_metric else None
        comp = c.compartment()
        gens = [x for x in (target, active, extra) if x]
        for i in range(DOCS):
            c.publish("doc/%d" % i, comp, "synthetic document %d" % i, vectors={gen: [vector(i)] for gen in gens})
        for gen in gens[1:]:
            self.su.execute("SELECT rb_model.ensure_projection_index(%s,%s)", (c.deployment, gen))
        self.ingest(lambda t: g.advance(t, c.deployment, active, "building", "validating"))
        self.ingest(lambda t: g.advance(t, c.deployment, active, "validating", "ready"))
        self.ingest(lambda t: g.activate(t, c.deployment, active, 1))
        if extra:
            for status in ("validating", "ready", "active", "retired"):   # the status edges alone; the pointer stays
                self.su.execute("UPDATE rb_model.processing_generations SET status=%s WHERE deployment_id=%s AND id=%s",
                                (status, c.deployment, extra))
        return type("World", (), {"c": c, "d": c.deployment, "target": target, "active": active, "extra": extra, "comp": comp})

    def claim(self, w):
        return self.su.execute("SELECT coalesce(max(publication_version),0) FROM rb_publication.heads WHERE deployment_id=%s",
                               (w.d,)).fetchone()[0]

    def prepare(self, w, claim=None):
        claim = self.claim(w) if claim is None else claim
        return self.ingest(lambda t: self.generations.prepare_rollback(t, w.d, w.target, 2, claim, 3600))

    def verify(self, w, preparation):
        with self.ingest_login.transaction():
            return self.ingest_login.execute("SELECT rb_model.verify_rollback(%s,%s)", (w.d, preparation)).fetchone()[0]

    def snapshot(self, w):
        """OUTSIDE ANCHOR: the pointer, the statuses, the preparations' flags and the journal, read directly."""
        head = self.su.execute("SELECT generation_id::text, publication_epoch FROM rb_model.generation_heads WHERE deployment_id=%s",
                               (w.d,)).fetchone()
        statuses = dict(self.su.execute("SELECT id::text, status FROM rb_model.processing_generations WHERE deployment_id=%s",
                                        (w.d,)).fetchall())
        flags = dict(self.su.execute("SELECT id::text, reconciled FROM rb_model.rollback_preparations WHERE deployment_id=%s",
                                     (w.d,)).fetchall())
        journal = self.su.execute("SELECT count(*) FROM rb_model.rollback_verifications WHERE deployment_id=%s", (w.d,)).fetchone()[0]
        return {"head": head, "statuses": statuses, "flags": flags, "journal": journal}

    def assert_refused(self, w, preparation, message, epoch=2):
        """The verifier refuses with `message`; so does the adapter's activation; nothing changed."""
        before = self.snapshot(w)
        with self.assertRaisesRegex(self.psycopg.Error, message):
            self.verify(w, preparation)
        with self.assertRaisesRegex(self.psycopg.Error, message):
            self.ingest(lambda t: self.generations.activate_rollback(t, w.d, preparation, epoch))
        after = self.snapshot(w)
        self.assertEqual(after, before)
        self.assertEqual(after["journal"], 0)
        self.assertNotIn(True, after["flags"].values())

    def activates(self, w, preparation, epoch=2):
        head = self.ingest(lambda t: self.generations.activate_rollback(t, w.d, preparation, epoch))
        self.assertEqual(head, self.GenerationHead(w.d, w.target, epoch + 1))
        state = self.snapshot(w)
        self.assertEqual(state["head"], (w.target, epoch + 1))
        self.assertEqual((state["statuses"][w.target], state["statuses"][w.active]), ("active", "retired"))
        self.assertIs(state["flags"][preparation], True)
        return state

    # ---- the reconciled rollback --------------------------------------------------------------------------------------

    def test_a_reconciled_rollback_is_verified_journalled_and_activated_in_one_transaction(self):
        w = self.world()
        prepared = self.prepare(w)
        self.assertIs(self.snapshot(w)["flags"][prepared.id], False)
        state = self.activates(w, prepared.id)
        self.assertEqual(state["journal"], 1)
        row = self.su.execute("SELECT generation_id::text, from_generation_id::text, publication_epoch, publication_version,"
                              " current_revisions, verified_xid IS NOT NULL FROM rb_model.rollback_verifications WHERE deployment_id=%s",
                              (w.d,)).fetchone()
        self.assertEqual(row, (w.target, w.active, 2, self.claim(w), DOCS, True))
        # The same preparation cannot be used again: the pointer moved.
        with self.assertRaisesRegex(self.psycopg.Error, "the generation pointer moved"):
            self.verify(w, prepared.id)

    # ---- each check, alone --------------------------------------------------------------------------------------------

    def test_r1_an_unknown_preparation_is_refused(self):
        w = self.world()
        self.prepare(w)
        with self.assertRaisesRegex(self.psycopg.Error, "rollback refused: unknown preparation"):
            self.verify(w, str(uuid.uuid4()))
        self.assertEqual(self.snapshot(w)["journal"], 0)

    def test_r2_a_preparation_whose_pointer_moved_is_refused(self):
        w = self.world()
        prepared = self.prepare(w)
        self.su.execute("UPDATE rb_model.generation_heads SET publication_epoch=publication_epoch+1 WHERE deployment_id=%s", (w.d,))
        self.assert_refused(w, prepared.id, "rollback refused: the generation pointer moved since the preparation")

    def test_r3_a_target_that_is_no_longer_retired_is_refused(self):
        w = self.world()
        prepared = self.prepare(w)
        self.su.execute("UPDATE rb_model.processing_generations SET status='failed' WHERE deployment_id=%s AND id=%s", (w.d, w.target))
        self.assert_refused(w, prepared.id, "rollback refused: the target must be retired and the from-generation active")

    def test_r4_an_incompatible_target_is_refused(self):
        w = self.world(extra_metric="dot")
        # The adapter refuses to prepare it; a preparation written directly (as the table owner may) meets the verifier.
        preparation = str(uuid.uuid4())
        self.su.execute("INSERT INTO rb_model.rollback_preparations(deployment_id,id,generation_id,from_generation_id,expected_epoch,"
                        "reconciled_through_publication_version) VALUES(%s,%s,%s,%s,2,%s)",
                        (w.d, preparation, w.extra, w.active, self.claim(w)))
        self.assert_refused(w, preparation, r"rollback refused: incompatible generation \(dimensions or metric differ\)")

    def test_r5_a_target_without_its_projection_index_is_refused(self):
        w = self.world()
        prepared = self.prepare(w)
        name = self.su.execute("SELECT 'rb_model.projection_hnsw_'||left(encode(sha256(convert_to(%s::text||'/'||%s::text,'UTF8')),'hex'),32)",
                               (w.d, w.target)).fetchone()[0]
        self.su.execute("DROP INDEX " + name)
        self.assert_refused(w, prepared.id, "rollback refused: the target generation's projection index is missing")

    def test_r6_an_open_erasure_is_refused_and_the_closed_one_is_not(self):
        w = self.world()
        # A reference only the active generation projects (no target row anywhere: R8 and R9 hold), tombstoned, then an
        # erasure opened and left open.
        w.c.publish("doc/open", w.comp, "synthetic document open", vectors={w.active: [vector(9)]})
        w.c.tombstone("doc/open")
        eraser = self.erasure.Eraser(self.eraser_login, self.owner, self.cas, RETENTION)
        request, _ = eraser.open(w.d, "doc/open")
        prepared = self.prepare(w)
        self.assert_refused(w, prepared.id, "rollback refused: an erasure is open in this deployment")
        eraser.run(w.d, request)
        self.activates(w, self.prepare(w).id)   # closed: the head's redaction moved the publication version, so a new claim

    def test_r7_a_claim_behind_the_publication_state_is_refused(self):
        w = self.world()
        prepared = self.prepare(w, claim=self.claim(w) - 1)
        self.assert_refused(w, prepared.id, "rollback refused: publication version [0-9]+ is past the reconciled version [0-9]+")
        self.activates(w, self.prepare(w).id)

    def test_r8_rows_of_a_tombstoned_reference_in_the_target_are_refused_until_it_is_erased(self):
        w = self.world()
        w.c.publish("doc/gone", w.comp, "synthetic document gone", vectors={w.target: [vector(7)], w.active: [vector(7)]})
        w.c.tombstone("doc/gone")       # the tombstone's own revision has no rows: only the earlier revision's rows remain
        prepared = self.prepare(w)
        self.assert_refused(w, prepared.id, r"rollback refused: the target holds rows of 1 revision\(s\) of tombstoned references")
        eraser = self.erasure.Eraser(self.eraser_login, self.owner, self.cas, RETENTION)
        eraser.erase(w.d, "doc/gone")    # 0014 removes the rows of every generation
        self.activates(w, self.prepare(w).id)

    def test_r8_a_chunk_without_a_projection_of_a_tombstoned_reference_in_the_target_is_refused(self):
        # R8 names chunks AND projections: here the target holds only a CHUNK of an earlier revision of a tombstoned
        # reference (no projection of it anywhere in the target), so the projection branch alone would admit it.
        w = self.world()
        w.c.publish("doc/chunk", w.comp, "synthetic document chunk", vectors={w.active: [vector(6)]})
        revision = self.su.execute("SELECT id::text FROM rb_content.revisions WHERE deployment_id=%s AND ref='doc/chunk'"
                                   " AND publication_version=1", (w.d,)).fetchone()[0]
        content = ef.h("chunk-only", w.d)
        self.su.execute("INSERT INTO rb_model.chunks(deployment_id,revision_id,generation_id,ordinal,content_hash,offsets,context_hash)"
                        " VALUES(%s,%s,%s,0,%s,%s::jsonb,%s)",
                        (w.d, revision, w.target, content, json.dumps({"end": 1, "start": 0}), ef.h("context", content)))
        w.c.tombstone("doc/chunk")
        # OUTSIDE ANCHOR: in the target, one chunk and no projection of that revision.
        held = self.su.execute("SELECT (SELECT count(*) FROM rb_model.chunks WHERE deployment_id=%s AND generation_id=%s AND revision_id=%s),"
                               " (SELECT count(*) FROM rb_model.projections WHERE deployment_id=%s AND generation_id=%s AND revision_id=%s)",
                               (w.d, w.target, revision) * 2).fetchone()
        self.assertEqual(held, (1, 0))
        prepared = self.prepare(w)
        self.assert_refused(w, prepared.id, r"rollback refused: the target holds rows of 1 revision\(s\) of tombstoned references")
        eraser = self.erasure.Eraser(self.eraser_login, self.owner, self.cas, RETENTION)
        eraser.erase(w.d, "doc/chunk")   # 0014 removes the chunk too
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_model.chunks WHERE deployment_id=%s AND revision_id=%s",
                                         (w.d, revision)).fetchone()[0], 0)
        self.activates(w, self.prepare(w).id)

    def test_r9_the_target_lacking_a_current_revision_the_active_generation_holds_is_refused(self):
        w = self.world()
        w.c.publish("doc/0", w.comp, "synthetic document zero, version two", vectors={w.active: [vector(0, 1)]})
        prepared = self.prepare(w)
        self.assert_refused(w, prepared.id, r"rollback refused: the target lacks projections of 1 current revision\(s\)")

    def test_r9_the_target_holding_a_current_revision_the_active_generation_does_not_is_refused(self):
        w = self.world()
        w.c.publish("doc/only-target", w.comp, "synthetic document only target", vectors={w.target: [vector(5, 2)]})
        prepared = self.prepare(w)
        self.assert_refused(w, prepared.id, r"rollback refused: the target holds projections of 1 current revision\(s\) the active")

    # ---- the guards in place of 0011's CHECK --------------------------------------------------------------------------

    def test_a_preparation_is_always_inserted_unverified(self):
        w = self.world()
        statement = ("INSERT INTO rb_model.rollback_preparations(deployment_id,id,generation_id,from_generation_id,expected_epoch,"
                     "reconciled_through_publication_version,reconciled) VALUES(%s,%s,%s,%s,2,%s,true)")
        for who, connection in (("table owner", self.owner), ("superuser", self.su)):
            with self.subTest(who=who):
                with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "a rollback preparation is recorded unverified"):
                    connection.execute(statement, (w.d, str(uuid.uuid4()), w.target, w.active, self.claim(w)))
        with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "a rollback preparation is recorded unverified"):
            with self.ingest_login.transaction():
                self.ingest_login.execute(statement, (w.d, str(uuid.uuid4()), w.target, w.active, self.claim(w)))
        self.assertEqual(self.snapshot(w)["flags"], {})

    def test_reconciled_is_written_only_in_the_transaction_that_journalled_a_verification(self):
        w = self.world()
        prepared = self.prepare(w)
        with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "rollback preparations are append only"):
            self.owner.execute("UPDATE rb_model.rollback_preparations SET reconciled=true WHERE deployment_id=%s AND id=%s",
                               (w.d, prepared.id))
        self.assertIs(self.snapshot(w)["flags"][prepared.id], False)
        # Verified (and committed) in one transaction: the flag is set; any other change of the row stays refused, also
        # in a later transaction that journals a verification of its own.
        self.verify(w, prepared.id)
        self.assertIs(self.snapshot(w)["flags"][prepared.id], True)
        with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "rollback preparations are append only"):
            self.owner.execute("UPDATE rb_model.rollback_preparations SET reconciled=false WHERE deployment_id=%s AND id=%s",
                               (w.d, prepared.id))
        with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "rollback preparations are append only"):
            with self.owner.transaction():
                self.owner.execute("SELECT rb_model.verify_rollback(%s,%s)", (w.d, prepared.id))
                self.owner.execute("UPDATE rb_model.rollback_preparations SET expected_epoch=3 WHERE deployment_id=%s AND id=%s",
                                   (w.d, prepared.id))
        with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "rollback preparations are append only"):
            self.owner.execute("DELETE FROM rb_model.rollback_preparations WHERE deployment_id=%s AND id=%s", (w.d, prepared.id))

    def test_a_verification_marks_only_the_preparation_it_verified(self):
        # In ONE transaction that verified P, another preparation Q (unverified, same deployment) is not marked: the
        # journal row of this transaction names P, and the update guard requires it to name the row it marks.
        w = self.world(extra_metric="cosine")
        p = self.prepare(w)
        q = self.ingest(lambda t: self.generations.prepare_rollback(t, w.d, w.extra, 2, self.claim(w), 3600))
        before = self.snapshot(w)
        self.assertEqual((before["flags"][p.id], before["flags"][q.id], before["journal"]), (False, False, 0))
        with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "rollback preparations are append only"):
            with self.owner.transaction():
                self.owner.execute("SELECT rb_model.verify_rollback(%s,%s)", (w.d, p.id))
                self.owner.execute("UPDATE rb_model.rollback_preparations SET reconciled=true WHERE deployment_id=%s AND id=%s",
                                   (w.d, q.id))
        self.assertEqual(self.snapshot(w), before)
        # Control: the same transaction without the second UPDATE commits P's flag alone.
        with self.owner.transaction():
            self.owner.execute("SELECT rb_model.verify_rollback(%s,%s)", (w.d, p.id))
        after = self.snapshot(w)
        self.assertEqual((after["flags"][p.id], after["flags"][q.id], after["journal"]), (True, False, 1))

    def test_the_flag_is_admitted_only_alone(self):
        # reconciled false -> true together with a change of any other column is refused, even in a transaction whose
        # journal names that very preparation. The journal row is written here directly by the superuser (the table owner
        # and the superuser stand outside the journal's writer rule, as they can disable a trigger; docs/rollback-verifier.md),
        # because rb_model.verify_rollback itself always sets the flag: the only way to isolate this conjunct.
        w = self.world()
        p = self.prepare(w)
        claim = self.claim(w)
        journal = ("INSERT INTO rb_model.rollback_verifications(deployment_id,preparation_id,verified_xid,generation_id,"
                   "from_generation_id,publication_epoch,publication_version,current_revisions)"
                   " VALUES(%s,%s,pg_current_xact_id(),%s,%s,2,%s,%s)")
        before = self.snapshot(w)
        for column, value in (("reconciled_through_publication_version", claim + 5), ("expected_epoch", 3)):
            with self.subTest(column=column):
                with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "rollback preparations are append only"):
                    with self.su.transaction():
                        self.su.execute(journal, (w.d, p.id, w.target, w.active, claim, DOCS))
                        self.su.execute("UPDATE rb_model.rollback_preparations SET reconciled=true, " + column + "=%s"
                                        " WHERE deployment_id=%s AND id=%s", (value, w.d, p.id))
                self.assertEqual(self.snapshot(w), before)
        # Control: the same transaction with the flag alone is admitted, so the refusals above are the column conjunct's.
        with self.su.transaction():
            self.su.execute(journal, (w.d, p.id, w.target, w.active, claim, DOCS))
            self.su.execute("UPDATE rb_model.rollback_preparations SET reconciled=true WHERE deployment_id=%s AND id=%s", (w.d, p.id))
        after = self.snapshot(w)
        self.assertEqual((after["flags"][p.id], after["journal"]), (True, 1))

    def test_a_verification_activates_only_the_generation_it_verified(self):
        # In ONE transaction as the ingest worker, rb_model.verify_rollback(P targeting T) succeeds; then the pointer is
        # replaced by another retired generation Y (compatible, projecting the same rows, never verified) and Y moved
        # retired -> active: the activation guard requires the journal row of this transaction to name Y, and refuses.
        w = self.world(extra_metric="cosine")
        prepared = self.prepare(w)
        before = self.snapshot(w)
        self.assertEqual((before["statuses"][w.extra], before["statuses"][w.target], before["head"]), ("retired", "retired", (w.active, 2)))
        g = self.generations
        verified = []
        with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "a rollback is activated only in the transaction that verified it"):
            with self.ingest_login.transaction():
                verified.append(self.ingest_login.execute("SELECT rb_model.verify_rollback(%s,%s)", (w.d, prepared.id)).fetchone()[0])
                self.ingest_login.execute(g.HEAD_REPLACE_SQL, (w.extra, w.d, 2))
                self.ingest_login.execute(g.ADVANCE_SQL, ("active", w.d, w.extra, "retired"))
                self.ingest_login.execute(g.ADVANCE_SQL, ("retired", w.d, w.active, "active"))
        self.assertEqual((verified[0]["generation"], verified[0]["preparation"]), (w.target, prepared.id))   # it verified T
        self.assertEqual(self.snapshot(w), before)
        # The same preparation activates its own target through the adapter.
        self.activates(w, prepared.id)

    def test_a_rollback_is_activated_only_in_the_transaction_that_verified_it(self):
        w = self.world()
        prepared = self.prepare(w)
        self.verify(w, prepared.id)                         # verified and committed: reconciled=true, one journal row
        before = self.snapshot(w)
        self.assertEqual((before["flags"][prepared.id], before["journal"]), (True, 1))
        g = self.generations
        # The adapter's pointer statements run in a LATER transaction, without a verification of their own: refused.
        with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "a rollback is activated only in the transaction that verified it"):
            with self.ingest_login.transaction():
                self.ingest_login.execute(g.HEAD_REPLACE_SQL, (w.target, w.d, 2))
                self.ingest_login.execute(g.ADVANCE_SQL, ("active", w.d, w.target, "retired"))
        with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "a rollback is activated only in the transaction that verified it"):
            self.su.execute("UPDATE rb_model.processing_generations SET status='active' WHERE deployment_id=%s AND id=%s", (w.d, w.target))
        self.assertEqual(self.snapshot(w), before)
        # Through the adapter (verification and pointer change in one transaction) it activates.
        self.activates(w, prepared.id)

    def test_the_verification_journal_is_append_only(self):
        w = self.world()
        prepared = self.prepare(w)
        self.verify(w, prepared.id)
        for statement in ("UPDATE rb_model.rollback_verifications SET current_revisions=0 WHERE deployment_id=%s",
                          "DELETE FROM rb_model.rollback_verifications WHERE deployment_id=%s"):
            with self.subTest(statement=statement.split()[0]):
                with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "rollback verifications are append only"):
                    self.owner.execute(statement, (w.d,))
        with self.assertRaisesRegex(self.psycopg.errors.CheckViolation, "rollback verifications are append only"):
            self.owner.execute("TRUNCATE rb_model.rollback_verifications CASCADE")
        self.assertEqual(self.snapshot(w)["journal"], 1)

    # ---- the DEV smoke -------------------------------------------------------------------------------------------------

    def run_smoke(self, text=None):
        """The smoke file as an operator runs it (psql -f: one simple-query text) on a fresh superuser session; returns
        its notices. On failure the session is rolled back and the error re-raised."""
        text = (pg_live.TARGET_ROLES / "smoke-store-capabilities.sql").read_text("utf-8") if text is None else text
        notices = []
        with self.db.connect(autocommit=True) as session:
            session.add_notice_handler(lambda diagnostic: notices.append(diagnostic.message_primary or ""))
            try:
                session.execute(text)
            except self.psycopg.Error:
                session.execute("ROLLBACK")
                raise
            self.assertEqual(session.info.transaction_status.name, "IDLE")   # the file's own ROLLBACK closed its transaction
        return notices

    def test_the_dev_smoke_passes_inside_one_rolled_back_transaction_and_catches_a_disabled_guard(self):
        w = self.world()
        self.prepare(w)

        def totals():
            return self.su.execute("SELECT (SELECT count(*) FROM rb_model.rollback_verifications),"
                                   " (SELECT count(*) FROM rb_model.rollback_preparations WHERE reconciled)").fetchone()
        before = totals()
        self.assertIn("store capabilities smoke: ok", self.run_smoke())
        self.assertEqual(totals(), before)
        # Negative control: one guard disabled, the smoke fails and names it.
        self.su.execute("ALTER TABLE rb_model.processing_generations DISABLE TRIGGER rollback_activation_guard")
        try:
            with self.assertRaisesRegex(self.psycopg.Error, "store capabilities smoke: of the five rollback guard triggers"):
                self.run_smoke()
        finally:
            self.su.execute("ALTER TABLE rb_model.processing_generations ENABLE TRIGGER rollback_activation_guard")
        self.assertIn("store capabilities smoke: ok", self.run_smoke())
        self.assertEqual(totals(), before)

    def test_the_dev_smoke_counts_every_non_superuser_executor_not_only_the_relaybrain_ones(self):
        # Review round 2: the executor census covers ALL non-superuser roles. A grant to a role outside the
        # relaybrain_ prefix fails the smoke and is named; the census as it was (relaybrain_* only) is shown blind to it.
        text = (pg_live.TARGET_ROLES / "smoke-store-capabilities.sql").read_text("utf-8")
        old_census = text.replace("  WHERE NOT a.rolsuper", "  WHERE a.rolname ~ '^relaybrain_' AND NOT a.rolsuper")
        self.assertEqual(text.count("  WHERE NOT a.rolsuper"), 2)
        search = "rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)"
        for prefix in ("rb_smoke_outsider_", "relaybrain_smoke_probe_"):
            role = prefix + uuid.uuid4().hex[:8]
            self.su.execute(f"CREATE ROLE {role} NOLOGIN")
            try:
                for function, label in (("rb_model.verify_rollback(uuid,uuid)", "rb_model.verify_rollback"),
                                        (search, "rb_model.search_projections")):
                    with self.subTest(role=prefix, function=label):
                        self.su.execute(f"GRANT EXECUTE ON FUNCTION {function} TO {role}")
                        try:
                            with self.assertRaisesRegex(self.psycopg.Error,
                                                        f"store capabilities smoke: {label} executors .*{role}"):
                                self.run_smoke()
                            if prefix == "rb_smoke_outsider_":
                                self.assertIn("store capabilities smoke: ok", self.run_smoke(old_census),
                                              "the relaybrain_-only census does not see the outside grant")
                        finally:
                            self.su.execute(f"REVOKE EXECUTE ON FUNCTION {function} FROM {role}")
            finally:
                self.su.execute(f"DROP ROLE {role}")
        self.assertIn("store capabilities smoke: ok", self.run_smoke())

    def test_least_privilege(self):
        su = self.su
        executors = [r[0] for r in su.execute(
            "SELECT rolname FROM pg_roles WHERE rolname ~ '^relaybrain_' AND has_function_privilege(rolname,"
            " 'rb_model.verify_rollback(uuid,uuid)','EXECUTE') ORDER BY 1").fetchall()]
        self.assertEqual(executors, ["relaybrain_ingest", "relaybrain_migration_owner"])
        owner, definer, config = su.execute("SELECT pg_get_userbyid(proowner), prosecdef, proconfig FROM pg_proc"
                                            " WHERE oid='rb_model.verify_rollback(uuid,uuid)'::regprocedure").fetchone()
        self.assertEqual((owner, definer, config), ("relaybrain_migration_owner", True, ["search_path=pg_catalog"]))
        for login in ("relaybrain_ingest", "relaybrain_store_reader", "relaybrain_native", "relaybrain_erasure"):
            with self.subTest(login=login):
                self.assertFalse(su.execute("SELECT has_table_privilege(%s,'rb_model.rollback_verifications','SELECT,INSERT,UPDATE,DELETE')",
                                            (login,)).fetchone()[0])
                self.assertFalse(su.execute("SELECT has_column_privilege(%s,'rb_model.rollback_preparations','reconciled','UPDATE')",
                                            (login,)).fetchone()[0])


if __name__ == "__main__":
    unittest.main()
