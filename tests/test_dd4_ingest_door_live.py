"""Proposal 0023_documents_ingest_door on a real, disposable PostgreSQL 16 (slice DD-4, review round 2) [f5ad47bb].

Skipped unless RB_TEST_PG_DSN names a disposable server (tests/support/pg_live.py). The database is the operator's build
of an installed base at 22 (IngestDoorDatabase: the runner through 0022 and the real provisioning through
provision-documents.sql, as DEV and PROD hold it); then the runner applies the registered 0023 as the migration owner
(ledger row, version-23 snapshot check), provision-documents-ingest.sql runs as the superuser and the runner verifies.
scripts/dd4_0023_mutation_proof.py sets RB_TEST_0023_MUTANT to a mutant of the registered file instead: its bytes are
not the registered ones, so it is applied as plain SQL by the migration owner and has no ledger row (the registered file
is never edited). Fixture rows are written by the superuser with triggers off; every call under test runs as the real
login.

What record_digestion must do (design 2.1, 7.5):
- write only a document that is a digestion candidate now: queued and not paused, or quarantined, not paused and
  released (the same predicate as ingest_candidates); anything else answers false and writes nothing, so a finished
  document's commitments are never rewritten;
- never lift a review pause: only the governor's owner review-release does (42501, no write);
- bind a released re-run to released_sha256: a done outcome publishes only the released text (the derived commitment
  for a binary original, the original's own bytes for a text original); different output may only be quarantined again;
- admit a derived head only for a done binary original: never on a text original, never with an absent:* outcome.
The door clause itself (document_door) still needs the owner login, the matching transaction-local marker and the
immutable columns unchanged.
"""
import hashlib
import os
import secrets
import unittest
import uuid
from pathlib import Path
from types import MappingProxyType

from support import pg_live

DSN = pg_live.dsn()
ROOT = Path(__file__).resolve().parent.parent
MIGRATION = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0023_documents_ingest_door.sql"
MUTANT_ENV = "RB_TEST_0023_MUTANT"
OWNER = "relaybrain_migration_owner"
INGEST = "relaybrain_ingest"
NATIVE = "relaybrain_native"
RD = "SELECT rb_documents.record_digestion(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"


def _sha(label):
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


class IngestDoorDatabase(pg_live.OperatorDatabase):
    """The operator's build of an installed base at 22 (DEV and PROD), then 0023 and provision-documents-ingest.sql."""

    PROVISIONING = tuple(n for n in pg_live.STORE_PROVISIONING if n != "provision-documents-ingest.sql")

    def __init__(self, prefix):
        from relaybrain.foundation.postgres import migration_runner, migrations
        full = migrations.REGISTRY
        migrations.REGISTRY = MappingProxyType({v: e for v, e in full.items() if v <= 22})
        try:
            super().__init__(prefix)
        finally:
            migrations.REGISTRY = full
        try:
            self.base = {"version": self.upgraded["version"], "verified": self.verified}
            mutant = os.environ.get(MUTANT_ENV)
            self.via_runner = not mutant
            if self.via_runner:       # the registered path: the runner applies 0023 only (target 23: 24 is registered too)
                with pg_live.login_retry(lambda: self.login(OWNER)) as connection:
                    self.upgraded = migration_runner.Runner(connection).upgrade(23)
            else:                     # a mutant of one guard: its bytes are not the registered ones, so the runner would refuse it
                with pg_live.login_retry(lambda: self.login(OWNER, autocommit=False)) as connection:
                    with connection.transaction():
                        connection.execute(Path(mutant).read_text("utf-8"))
            self.superuser_script("provision-documents-ingest.sql")
            if self.via_runner:
                with pg_live.login_retry(lambda: self.login(OWNER)) as connection:
                    self.verified = migration_runner.Runner(connection).verify()
        except BaseException:
            self.drop()
            raise


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class IngestDoorLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.psycopg = pg_live.psycopg_module()
        cls.db = IngestDoorDatabase("rb_dd4_door_")
        cls.handles = []
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.handles.append(cls.su)
            for role in (OWNER, INGEST, NATIVE):
                cls.db.passwords.setdefault(role, secrets.token_hex(16))
                cls.db._password(cls.psycopg.sql, role)
            cls.own = pg_live.login_retry(lambda: cls.db.login(OWNER, autocommit=False))
            cls.handles.append(cls.own)
            cls.ing = pg_live.login_retry(lambda: cls.db.login(INGEST, autocommit=False))
            cls.handles.append(cls.ing)
            cls.dep = str(uuid.uuid4())
            with cls.su.transaction():
                cls.su.execute("INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,"
                               "acl_epoch,authority_expires_at,denied) VALUES(%s,'i','a',0,0,0,clock_timestamp()+interval '1 day',"
                               "true)", (cls.dep,))
                cls.su.execute("INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)", (cls.dep,))
            cls.comp = str(uuid.uuid4())
            cls.other_comp = str(uuid.uuid4())
            for cid in (cls.comp, cls.other_comp):
                cls.su.execute("INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state) "
                               "VALUES(%s,%s,'personal',%s,'dd4','active')", (cid, cls.dep, str(uuid.uuid4())))
            from support import vector_fixture as vf
            cls.chain = vf.bind_native(cls.su, cls.dep, NATIVE)
            cls.native = pg_live.login_retry(lambda: cls.db.login(NATIVE, autocommit=False))
            cls.handles.append(cls.native)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for handle in cls.__dict__.get("handles", ()):
            try:
                handle.close()
            except Exception:
                pass
        db = cls.__dict__.get("db")
        if db is not None:
            db.drop()

    # ---- fixtures and calls -----------------------------------------------------------------------------------------

    def seed(self, *, media_type="application/pdf", state="queued", paused=False, quarantine=None, released=None,
             derived_sha256=None, tombstoned=False, head_sha256=None, erased=False, text_head_compartment=None):
        """One document row (and its head) as the superuser with triggers off: fixture rows only."""
        ref = "doc/" + secrets.token_hex(16)
        head_sha256 = head_sha256 or _sha("original:" + ref)
        with self.su.transaction():
            self.su.execute("SET LOCAL session_replication_role=replica")
            self.su.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,"
                            "kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,10,'t','docs','relaybrain:document',"
                            "1,%s)", (self.dep, ref, self.comp, head_sha256, tombstoned))
            self.su.execute("INSERT INTO rb_documents.documents(deployment_id,ref,compartment_id,owner_account,captured_by,"
                            "authority,media_type,byte_length,original_filename,digestion_state,review_paused,quarantine_sha256,"
                            "quarantine_length,derived_ref,derived_sha256,released_sha256,tombstoned,erased) VALUES(%s,%s,%s,'acct-A',"
                            "'relaybrain/acct-A','human-authored',%s,10,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                            (self.dep, ref, self.comp, media_type, None if erased else "private-name.pdf", state, paused,
                             quarantine, 5 if quarantine else None,
                             ref + ".text" if derived_sha256 else None, derived_sha256, released, tombstoned, erased))
            if text_head_compartment is not None:
                self.su.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,"
                                "title,kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,10,'t','docs',"
                                "'relaybrain:document-text',1,false)", (self.dep, ref + ".text", text_head_compartment,
                                                                         derived_sha256 or _sha("text:" + ref)))
        return ref

    def row(self, ref):
        return self.su.execute("SELECT digestion_state, review_paused, quarantine_sha256, derived_ref, derived_sha256, "
                               "released_sha256, enriched_by FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
                               (self.dep, ref)).fetchone()

    def record(self, ref, state, paused, *, quarantine=None, qlen=None, derived_ref=None, derived_sha256=None,
               enriched_by=None, conn=None):
        conn = conn or self.ing
        with conn.transaction():
            return conn.execute(RD, (self.dep, ref, state, paused, quarantine, qlen, derived_ref, derived_sha256,
                                     enriched_by, None)).fetchone()[0]

    def refused(self, sqlstate, ref, state, paused, **kw):
        before = self.row(ref)
        with self.assertRaises(self.psycopg.Error) as caught:
            self.record(ref, state, paused, **kw)
        self.assertEqual(caught.exception.sqlstate, sqlstate, str(caught.exception))
        self.assertEqual(self.row(ref), before, "a refused call writes nothing")

    def unchanged_false(self, ref, state, paused, **kw):
        before = self.row(ref)
        self.assertIs(self.record(ref, state, paused, **kw), False)
        self.assertEqual(self.row(ref), before, "a non-candidate document is never written")

    def candidates(self, ref=None):
        with self.ing.transaction():
            cursor = self.ing.execute("SELECT * FROM rb_documents.ingest_candidates(%s,%s)", (self.dep, ref))
            names = [d.name for d in cursor.description]
            return names, [r[0] for r in cursor.fetchall()]

    # ---- (b) ingest never lifts the owner's review pause --------------------------------------------------------------

    def test_0_the_runner_applies_only_0023_on_a_base_at_22_and_a_raw_rerun_is_refused(self):
        from relaybrain.foundation.postgres import migrations
        self.assertEqual(migrations.REGISTRY[23][0], "0023_documents_ingest_door.sql")
        self.assertEqual(self.db.base, {"version": 22, "verified": {"version": 22, "verified": True}})
        ledger = self.su.execute("SELECT count(*) FROM rb_migrations.applied WHERE version=23 "
                                 "AND filename='0023_documents_ingest_door.sql'").fetchone()[0]
        if not self.db.via_runner:
            self.assertEqual(ledger, 0)     # a mutant is applied as plain SQL and has no ledger row
            return
        self.assertEqual(ledger, 1)
        self.assertEqual((self.db.upgraded["applied"], self.db.upgraded["previous"], self.db.upgraded["version"]),
                         (["0023_documents_ingest_door.sql"], 22, 23))
        self.assertEqual(self.db.verified, {"version": 23, "verified": True})
        before = self.su.execute("SELECT count(*), max(version) FROM rb_migrations.applied").fetchone()
        with self.assertRaises(self.psycopg.Error) as caught:     # the file's own preflight refuses a second application
            with self.own.transaction():
                self.own.execute(MIGRATION.read_text("utf-8"))
        self.assertEqual(caught.exception.sqlstate, "55000")
        self.assertIn("0023_documents_ingest_door already applied", str(caught.exception))
        self.assertEqual(self.su.execute("SELECT count(*), max(version) FROM rb_migrations.applied").fetchone(), before)

    def test_a_ingest_never_lifts_a_review_pause(self):
        q = self.seed(state="quarantined", paused=True, quarantine=_sha("q"))
        self.refused("42501", q, "absent:parse-error", False)
        self.refused("42501", q, "absent:dead", False)
        self.refused("42501", q, "done", False, derived_ref=q + ".text", derived_sha256=_sha("y"), enriched_by="e@1")
        with self.ing.transaction():
            admitted = self.ing.execute("SELECT rb_documents.admit_derived_head(%s,%s,%s)", (self.dep, q + ".text", self.comp)).fetchone()[0]
        self.assertIs(admitted, False, "the paused original still admits no derived head")
        # a paused document is not a candidate even when the outcome keeps the pause
        self.unchanged_false(q, "quarantined", True, quarantine=_sha("other"), qlen=5)

    # ---- (a) only a digestion candidate is written ----------------------------------------------------------------------

    def test_b_a_finished_document_is_never_rewritten(self):
        d = self.seed(state="done", derived_sha256=_sha("d"))
        self.unchanged_false(d, "done", False, derived_ref=d + ".text", derived_sha256=_sha("x"), enriched_by="e@2")
        self.unchanged_false(d, "absent:parse-error", False)
        self.unchanged_false(d, "quarantined", True, quarantine=_sha("x"), qlen=5)
        a = self.seed(state="absent:dead")
        self.unchanged_false(a, "done", False, derived_ref=a + ".text", derived_sha256=_sha("x"))
        unreleased = self.seed(state="quarantined", paused=False, quarantine=_sha("q"))
        self.unchanged_false(unreleased, "done", False, derived_ref=unreleased + ".text", derived_sha256=_sha("q"))

    def test_b2_candidate_documents_are_written(self):
        b = self.seed()
        self.assertIs(self.record(b, "done", False, derived_ref=b + ".text", derived_sha256=_sha("b"), enriched_by="e@1"), True)
        self.assertEqual(self.row(b)[:5], ("done", False, None, b + ".text", _sha("b")))
        q = self.seed()
        self.assertIs(self.record(q, "quarantined", True, quarantine=_sha("s"), qlen=5), True)
        self.assertEqual(self.row(q)[:3], ("quarantined", True, _sha("s")))
        t = self.seed(media_type="text/markdown")
        self.assertIs(self.record(t, "done", False, enriched_by="native-text@1"), True)
        self.assertEqual(self.row(t)[:5], ("done", False, None, None, None))
        tomb = self.seed(tombstoned=True)
        self.unchanged_false(tomb, "absent:retired", False)

    # ---- (c) a released re-run publishes only the released text ------------------------------------------------------

    def test_c_a_released_binary_rerun_publishes_only_the_released_text(self):
        released = dict(state="quarantined", paused=False, quarantine=_sha("q"), released=_sha("q"))
        r1 = self.seed(**released)
        self.refused("23514", r1, "done", False, quarantine=_sha("q"), qlen=5, derived_ref=r1 + ".text",
                     derived_sha256=_sha("y"), enriched_by="e@1")
        # different output goes back to quarantine with its new commitment, paused, the release kept for the record
        self.assertIs(self.record(r1, "quarantined", True, quarantine=_sha("y"), qlen=5), True)
        self.assertEqual(self.row(r1)[:3], ("quarantined", True, _sha("y")))
        self.assertEqual(self.row(r1)[5], _sha("q"))
        self.assertEqual(self.candidates(r1)[1], [], "re-quarantined: not a candidate until a new release")
        r2 = self.seed(**released)
        self.assertIs(self.record(r2, "done", False, quarantine=_sha("q"), qlen=5, derived_ref=r2 + ".text",
                                  derived_sha256=_sha("q"), enriched_by="e@1"), True)
        self.assertEqual(self.row(r2)[:5], ("done", False, _sha("q"), r2 + ".text", _sha("q")))

    def test_c2_a_released_text_original_publishes_only_the_released_bytes(self):
        head = _sha("text-original")
        mismatch = self.seed(media_type="text/plain", state="quarantined", quarantine=_sha("q"), released=_sha("q"),
                             head_sha256=head)
        self.refused("23514", mismatch, "done", False, enriched_by="native-text@1")
        match = self.seed(media_type="text/plain", state="quarantined", quarantine=head, released=head, head_sha256=head)
        self.assertIs(self.record(match, "done", False, quarantine=head, qlen=5, enriched_by="native-text@1"), True)
        self.assertEqual(self.row(match)[:2], ("done", False))

    # ---- (d) a derived head only for a done binary original ---------------------------------------------------------

    def test_d_a_derived_head_only_for_a_done_binary_original(self):
        t = self.seed(media_type="text/markdown")
        self.refused("23514", t, "absent:parse-error", False, derived_ref=t + ".text", derived_sha256=_sha("x"))
        self.refused("23514", t, "done", False, derived_ref=t + ".text", derived_sha256=_sha("x"))
        self.refused("23514", t, "done", False, derived_sha256=_sha("x"))
        b = self.seed()
        self.refused("23514", b, "absent:store-full", False, derived_ref=b + ".text", derived_sha256=_sha("x"))
        self.refused("23514", b, "absent:x", False, derived_sha256=_sha("x"))
        self.refused("23514", b, "quarantined", True, quarantine=_sha("x"), qlen=5, derived_ref=b + ".text")
        self.refused("23514", b, "done", False)

    # ---- ingest_candidates -------------------------------------------------------------------------------------------

    def test_e_candidates_are_live_unpaused_queued_or_released_and_carry_no_filename(self):
        queued = self.seed()
        released = self.seed(state="quarantined", quarantine=_sha("q"), released=_sha("q"))
        paused = self.seed(state="quarantined", paused=True, quarantine=_sha("q"))
        paused_queued = self.seed(paused=True)
        done = self.seed(state="done", derived_sha256=_sha("d"))
        unreleased = self.seed(state="quarantined", quarantine=_sha("q"))
        tomb = self.seed(tombstoned=True)
        names, refs = self.candidates()
        self.assertNotIn("original_filename", names)
        self.assertIn(queued, refs)
        self.assertIn(released, refs)
        for ref in (paused, paused_queued, done, unreleased, tomb):
            self.assertNotIn(ref, refs)
        self.assertEqual(self.candidates(queued)[1], [queued])
        self.assertEqual(self.candidates(paused)[1], [])

    # ---- the door clause (document_door) ------------------------------------------------------------------------------

    def owner_update(self, sql, params, marker_ref=None):
        with self.own.transaction():
            if marker_ref is not None:
                self.own.execute("SELECT set_config('rb_documents.ingest_door', %s, true)", (self.dep + "/" + marker_ref,))
            self.own.execute(sql, params)

    def assert_door_refuses(self, sql, params, marker_ref=None):
        with self.assertRaises(self.psycopg.Error) as caught:
            self.owner_update(sql, params, marker_ref)
        self.assertEqual(caught.exception.sqlstate, "42501", str(caught.exception))

    def test_f_the_door_needs_the_marker_for_the_same_row_and_unchanged_immutable_columns(self):
        a = self.seed()
        b = self.seed()
        upd = "UPDATE rb_documents.documents SET digestion_state='absent:x' WHERE deployment_id=%s AND ref=%s"
        self.assert_door_refuses(upd, (self.dep, a))                    # no marker
        self.assert_door_refuses(upd, (self.dep, b), marker_ref=a)      # the marker names another row
        self.assert_door_refuses("UPDATE rb_documents.documents SET owner_account='acct-B' WHERE deployment_id=%s AND ref=%s",
                                 (self.dep, a), marker_ref=a)
        self.assert_door_refuses("UPDATE rb_documents.documents SET released_sha256=%s WHERE deployment_id=%s AND ref=%s",
                                 (_sha("x"), self.dep, a), marker_ref=a)
        self.owner_update(upd, (self.dep, a), marker_ref=a)             # the one admitted shape
        self.assertEqual(self.row(a)[0], "absent:x")
        with self.ing.transaction():
            self.assertEqual(self.ing.execute("SELECT current_setting('rb_documents.ingest_door', true)").fetchone()[0] or "", "")
        self.assertFalse(self.su.execute("SELECT has_table_privilege(%s,'rb_documents.documents','UPDATE')", (INGEST,)).fetchone()[0])


    # ---- capability-mode read revalidation (rb_documents.native_readable_refs; DD-2 review N1) -----------------------

    def readable(self, refs, chain=None, conn=None):
        conn = conn or self.native
        with conn.transaction():
            return [r[0] for r in conn.execute("SELECT r FROM rb_documents.native_readable_refs(%s,%s,%s) AS r",
                                               (self.dep, chain or self.chain, refs)).fetchall()]

    def test_g_capability_reads_admit_only_live_unpaused_unerased_documents(self):
        live = self.seed(state="done", derived_sha256=_sha("l"), text_head_compartment=self.comp)
        paused = self.seed(state="quarantined", paused=True, quarantine=_sha("q"), text_head_compartment=self.comp)
        retired = self.seed(state="done", derived_sha256=_sha("r"), tombstoned=True, text_head_compartment=self.comp)
        # an erased row is tombstoned with its display fields cleared (0022 documents_erased_shape)
        erased = self.seed(state="done", derived_sha256=_sha("e"), erased=True, tombstoned=True, text_head_compartment=self.comp)
        moved = self.seed(state="done", derived_sha256=_sha("m"), text_head_compartment=self.other_comp)
        note = "relayhall/report/00000000-0000-0000-0000-000000000001"
        asked = [note, live, live + ".text", paused, paused + ".text", retired, retired + ".text", erased, erased + ".text",
                 moved, moved + ".text", "doc/" + "0" * 32]
        self.assertEqual(self.readable(asked), [note, live, live + ".text", moved])

    def test_h_capability_read_revalidation_is_bound_to_the_native_login(self):
        live = self.seed(state="done", derived_sha256=_sha("l"), text_head_compartment=self.comp)
        with self.assertRaises(self.psycopg.Error) as caught:
            self.readable([live], chain=str(uuid.uuid4()))
        self.assertEqual(caught.exception.sqlstate, "42501")
        with self.assertRaises(self.psycopg.Error) as caught:
            self.readable([live], conn=self.ing)
        self.assertEqual(caught.exception.sqlstate, "42501")

    def test_i_the_production_get_of_a_paused_original_is_absent(self):
        from relaybrain.foundation.postgres import final_access, native_repository
        live = self.seed(state="done", derived_sha256=_sha("l"))
        paused = self.seed(state="quarantined", paused=True, quarantine=_sha("q"))
        repo = native_repository.NativeRepository(self.dep, self.chain)
        with self.native.transaction():
            cursor = self.native.cursor()
            self.assertEqual(final_access._head(cursor, self.dep, live, repo).reference, live)
            self.assertIsNone(final_access._head(cursor, self.dep, paused, repo))

    # ---- RB batch 2 leftover L3: the production get answers what the direct get answers -----------------------------

    def recategorize(self, ref, category):
        with self.su.transaction():
            self.su.execute("SET LOCAL session_replication_role=replica")
            self.su.execute("UPDATE rb_publication.heads SET category=%s WHERE deployment_id=%s AND ref=%s",
                            (category, self.dep, ref))

    def head_both_ways(self, ref):
        """(capability-mode head, direct-mode head) of `ref`: the native login through its bound capability, and the
        direct statement as the superuser (direct mode's own login reads the tables)."""
        from relaybrain.foundation.postgres import final_access, native_repository
        repo = native_repository.NativeRepository(self.dep, self.chain)
        with self.native.transaction():
            capability = final_access._head(self.native.cursor(), self.dep, ref, repo)
        with self.su.transaction():
            direct = final_access._head(self.su.cursor(), self.dep, ref)
        return capability, direct

    def test_j_a_governed_document_head_is_gated_whatever_its_category_in_both_modes(self):
        live = self.seed(state="done", derived_sha256=_sha("l"))
        paused = self.seed(state="quarantined", paused=True, quarantine=_sha("q"))
        for ref in (live, paused):
            self.recategorize(ref, "relaybrain:note-note")
        capability, direct = self.head_both_ways(live)
        self.assertEqual((capability.reference, direct.reference), (live, live))
        self.assertEqual(self.head_both_ways(paused), (None, None))

    def test_k_a_document_category_outside_a_governed_reference_is_absent_in_both_modes(self):
        ref = "doc/l3-" + secrets.token_hex(8)
        with self.su.transaction():
            self.su.execute("SET LOCAL session_replication_role=replica")
            self.su.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,"
                            "title,kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,10,'t','docs',"
                            "'relaybrain:document',1,false)", (self.dep, ref, self.comp, _sha(ref)))
        self.assertEqual(self.head_both_ways(ref), (None, None))
        self.recategorize(ref, "relaybrain:note-note")
        capability, direct = self.head_both_ways(ref)
        self.assertEqual((capability.reference, direct.reference), (ref, ref))


if __name__ == "__main__":
    unittest.main()
