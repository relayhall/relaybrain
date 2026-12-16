"""The note neighbourhood read on a real PostgreSQL 16 (notes design v1.2 section 6, slice D-3).

Skipped unless RB_TEST_PG_DSN names a disposable PostgreSQL 16 + pgvector (tests/support/pg_live.py). The database is
built the operator's way (pg_live.OperatorDatabase: the registered migrations through 0019 and their provisioning);
then the REGISTERED migration 0020_note_neighbourhood (owner ruling E613) is applied by the runner as the migration
owner (its ledger row and the version-20 snapshot check), deployment/target-roles/provision-neighbourhood.sql runs as
the superuser and the runner verifies the database. RB_TEST_NEIGHBOURHOOD_PROPOSAL names another copy of the migration
(scripts/neighbourhood_mutation_proof.py: one guard removed), which is then applied alone as plain SQL without a
ledger row; the tracked file is never edited. Notes are written as relaybrain_governor (SET LOCAL ROLE), with the store adapters' own statements, the
way tests/test_notes_live.py writes them.

What runs is native.Source.neighbourhood, the code path of POST /knowledge/notes/neighbourhood after the caller's
scope is resolved: the start note's get arms (Source.hydrate, through final_access._head), the walk, the per-node head
reads and the response bytes. In direct mode the statement (neighbourhood.STATEMENT) runs on a connection of the
fixture's superuser: what is under test is the statement's predicates. In capability mode (the production path) it
runs as the native login bound to this deployment and chain, which reads no table itself: the proposed
rb_notes.neighbourhood and rb_notes.note_references do. final_access.finalize, the release audit and the HTTP layer
are covered by tests/test_note_neighbourhood.py.

Proofs (each start note is its own, so the tests do not depend on each other):
- the neighbourhood to depth 1 and 2, both directions, the linked/backlinked marks, the order (depth, ref);
- NO DISCLOSURE (the outside-anchor drill): the answer is the same, byte for byte, before and after a hidden
  neighbourhood is added around the start note: notes in a Compartment outside the scope, in a disabled Compartment of
  the scope, a retired (tombstoned) note, an erased note, a note whose kind the filter excludes, a note that linked the
  start only in an EARLIER version, and a readable note reachable only THROUGH a hidden one. The raw link rows (read
  straight from rb_notes.links) show every hidden link exists, so the drill is armed;
- the page cap and `truncated` apply after the scope filter: 30 hidden backlinks that sort before 24 readable ones
  leave exactly the 24 readable ones, truncated false; one more readable one makes the page truncated, and the `after`
  cursor's next page holds exactly that one; the category filter narrows the neighbours too;
- the start note is refused (ContentRefused, the get refusal) when it is hidden, retired, in another Compartment than
  the request names, missing, or not a note;
- the start note's Report and Task links are its current version's only, each once;
- capability mode answers byte for byte as direct mode; the native login holds no privilege on rb_notes' tables; a
  login not bound to the deployment and chain is refused; the function owner holds exactly the six link columns.
"""
import contextlib
import os
import secrets
import shutil
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from types import MappingProxyType

from support import pg_live
from support import erasure_fixture as ef

DSN = pg_live.dsn()
ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0020_note_neighbourhood.sql"
PROVISION = ROOT / "deployment" / "target-roles" / "provision-neighbourhood.sql"
PROPOSAL_ENV = "RB_TEST_NEIGHBOURHOOD_PROPOSAL"
GOVERNOR = "relaybrain_governor"
NATIVE = "relaybrain_native"
FILTER = {"version": 2, "kinds": ["docs"]}


def proposal_text():
    return Path(os.environ.get(PROPOSAL_ENV) or MIGRATION).read_text("utf-8")


class NeighbourhoodDatabase(pg_live.OperatorDatabase):
    """The operator's build of the registered migrations through 0019, then 0020 and its provisioning."""

    # The build stops before 0020, so provision-neighbourhood.sql (which needs its two functions) runs after it.
    PROVISIONING = tuple(n for n in pg_live.STORE_PROVISIONING
                         if n not in ("provision-neighbourhood.sql", "provision-cutover.sql", "provision-native-notes-stats.sql") + pg_live.DOCUMENTS_PROVISIONING)

    def __init__(self, prefix):
        from relaybrain.foundation.postgres import migration_runner, migrations
        full = migrations.REGISTRY
        migrations.REGISTRY = MappingProxyType({v: e for v, e in full.items() if v <= 19})
        try:
            super().__init__(prefix)
        finally:
            migrations.REGISTRY = full
        owner = "relaybrain_migration_owner"
        try:
            self.via_runner = not os.environ.get(PROPOSAL_ENV)
            if self.via_runner:       # the registered path: the runner, the ledger row, the version-20 snapshot check
                self.upgraded = pg_live.upgrade_past_provisioned(
                    self,
                    lambda: self.login(owner),
                    past_reserved=True,
                )
            else:                     # a mutant of one guard: its bytes are not the registered ones, so the runner would refuse it
                with pg_live.login_retry(lambda: self.login(owner, autocommit=True)) as connection:
                    connection.execute(proposal_text())
            with self.connect(autocommit=True) as connection:
                connection.execute(PROVISION.read_text("utf-8"))
            if self.via_runner:       # the runner applied 0021-0027 after 0020: the documents & cutover files too
                for name in pg_live.DOCUMENTS_PROVISIONING + ("provision-cutover.sql", "provision-native-notes-stats.sql"):
                    self.superuser_script(name)
                with pg_live.login_retry(lambda: self.login(owner)) as connection:
                    self.verified = migration_runner.Runner(connection).verify()
        except BaseException:
            self.drop()
            raise


def ref_with(prefix):
    """A note ref whose hex starts with `prefix`, so a test can place it in the 'C' order."""
    return "note/" + (prefix + secrets.token_hex(16))[:32]


def task_id():
    return str(uuid.uuid4())


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class NeighbourhoodLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from relaybrain.foundation.postgres import cas, native, native_repository, neighbourhood, notes, revisions
        cls.psycopg, cls.cas_sql, cls.native, cls.nr = psycopg, cas, native, native_repository
        cls.nb, cls.notes, cls.revisions = neighbourhood, notes, revisions
        cls.cas = tempfile.mkdtemp(prefix="rb-d3-neighbourhood-")
        cls.db = NeighbourhoodDatabase("rb_neigh_")
        cls.handles = []
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.handles.append(cls.su)
            cls.corpus = ef.Corpus(cls.su, cls.cas, 2085783)
            cls.inside = cls.corpus.compartment()
            cls.second = cls.corpus.compartment()
            cls.outside = cls.corpus.compartment()
            cls.disabled = cls.corpus.compartment()
            cls.corpus.set_state(cls.disabled, "disabled")
            # The scope names the disabled Compartment too, as a stale scope could: only its state hides it.
            cls.scope = SimpleNamespace(compartment_ids=(cls.inside, cls.second, cls.disabled))
            cls.direct_connection = cls.db.connect()      # idle, non-autocommit: Source opens its own transactions
            cls.handles.append(cls.direct_connection)
            cls.bind_native()
            cls.native_connection = cls.db.login(NATIVE)
            cls.handles.append(cls.native_connection)
        except BaseException:
            cls.cleanup()
            raise

    @classmethod
    def bind_native(cls):
        cls.chain = str(uuid.uuid4())
        cls.db.passwords[NATIVE] = secrets.token_hex(16)
        cls.db._password(cls.db.psycopg.sql, NATIVE)
        with cls.su.transaction():
            cls.su.execute(
                "INSERT INTO rb_access.chain_heads(deployment_id,chain_id,sequence,digest,segment_manifest_sha256)"
                " SELECT %s::uuid,%s::uuid,0,sha256(convert_to('RBACCESS3-GENESIS','UTF8')||'\\x00'::bytea"
                "||uuid_send(%s::uuid)||uuid_send(%s::uuid)||m),m FROM (SELECT sha256('synthetic-manifest'::bytea) m) x",
                (cls.corpus.deployment, cls.chain, cls.corpus.deployment, cls.chain))
            cls.su.execute("INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id) VALUES(%s,%s,%s)",
                           (NATIVE, cls.corpus.deployment, cls.chain))

    @classmethod
    def cleanup(cls):
        for handle in cls.__dict__.get("handles", []):
            handle.close()
        cls.db.drop()
        shutil.rmtree(cls.cas, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    # ---- writers ------------------------------------------------------------------------------------------------------

    @property
    def dep(self):
        return self.corpus.deployment

    def write(self, ref, compartment, version, *, note_type="note", tombstoned=False, links=(), title=None):
        """One note version as the governor, with the statements of the store adapters (as test_notes_live.write)."""
        data = ("synthetic neighbourhood note " + ref + " v" + str(version)).encode()
        digest = ef.sha(data)
        (Path(self.cas) / digest).write_bytes(data)
        title = title or "note " + ref[-6:]
        category = self.notes.note_category(note_type)
        c = self.su
        with c.transaction():
            c.execute("SET LOCAL ROLE " + GOVERNOR)
            c.execute(self.cas_sql.ENSURE_SQL, (digest, len(data), "text/markdown"))
            if version == 1:
                c.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,"
                          "category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,%s,'docs',%s,1,%s)",
                          (self.dep, ref, compartment, digest, len(data), title, category, tombstoned))
                c.execute("INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority,"
                          "project_id,task_id,tombstoned) VALUES(%s,%s,%s,%s,'account-1','connector-1','agent-derived',NULL,NULL,%s)",
                          (self.dep, ref, compartment, note_type, tombstoned))
            else:
                cursor = c.execute("UPDATE rb_publication.heads SET content_sha256=%s,byte_length=%s,title=%s,kind='docs',category=%s,"
                                   "publication_version=publication_version+1,tombstoned=%s WHERE deployment_id=%s AND ref=%s"
                                   " AND publication_version=%s", (digest, len(data), title, category, tombstoned, self.dep, ref, version - 1))
                self.assertEqual(cursor.rowcount, 1)
                c.execute("UPDATE rb_notes.notes SET note_type=%s,updated_at=clock_timestamp(),tombstoned=%s"
                          " WHERE deployment_id=%s AND ref=%s", (note_type, tombstoned, self.dep, ref))
            self.assertEqual(c.execute(self.revisions.HEAD_SQL, (self.dep, ref)).fetchone(), (version, digest))
            self.assertIsNotNone(c.execute(self.revisions.RECORD_SQL, (self.dep, str(uuid.uuid4()), ref, version, digest)).fetchone())
            c.execute("INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,'notes/index')", (str(uuid.uuid4()),))
            for kind, target, cited in links:
                c.execute("INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,cited_revision,anchor_text)"
                          " VALUES(%s,%s,%s,%s,%s,%s,%s,'synthetic anchor')",
                          (self.dep, ref, version, "rb:link/" + secrets.token_hex(16), kind, target, cited))

    def note(self, compartment=None, *, ref=None, links=(), **kw):
        ref = ref or self.notes.new_note_ref()
        self.write(ref, compartment or self.inside, 1, links=links, **kw)
        return ref

    @staticmethod
    def to(*refs):
        return tuple(("note", r, "1") for r in refs)

    def version(self, ref):
        return self.su.execute("SELECT publication_version FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
                               (self.dep, ref)).fetchone()[0]

    def replica(self, statements):
        """Store states the door would never write, planted with the triggers off (superuser, disposable database)."""
        with self.su.transaction():
            self.su.execute("SET LOCAL session_replication_role=replica")
            for statement, args in statements:
                self.su.execute(statement, args)

    def erase(self, ref):
        """The end state the erasure path leaves for a note (0014 + 0017 step 'notes'): tombstone kept, title redacted,
        category relaybrain:note-erased, link rows gone, note row redacted to ref, compartment and tombstone."""
        self.replica((
            ("UPDATE rb_publication.heads SET tombstoned=true,title='',category='relaybrain:note-erased' WHERE deployment_id=%s AND ref=%s",
             (self.dep, ref)),
            ("DELETE FROM rb_notes.links WHERE deployment_id=%s AND from_ref=%s", (self.dep, ref)),
            ("UPDATE rb_notes.notes SET note_type=NULL,owner_account=NULL,captured_by=NULL,authority=NULL,project_id=NULL,task_id=NULL,"
             "created_at=NULL,updated_at=NULL,tombstoned=true WHERE deployment_id=%s AND ref=%s", (self.dep, ref))))

    def raw_links(self, ref):
        """OUTSIDE ANCHOR: every link row naming `ref`, either way, read straight from the table."""
        return {(r[0], r[1], r[2]) for r in self.su.execute(
            "SELECT from_ref,from_version,target FROM rb_notes.links WHERE deployment_id=%s AND link_kind='note'"
            " AND (from_ref=%s OR target=%s)", (self.dep, ref, ref)).fetchall()}

    # ---- the reader ---------------------------------------------------------------------------------------------------

    def source(self, capability=False):
        source = object.__new__(self.native.Source)
        source._hydration = threading.local()
        connection = self.native_connection if capability else self.direct_connection

        @contextlib.contextmanager
        def checkout():
            yield connection
        source.checkout = checkout
        source.deployment = SimpleNamespace(id=self.dep)
        source.repository = self.nr.NativeRepository(self.dep, self.chain) if capability else None
        source.cas = Path(self.cas)
        # The categories the source declares, as runtime_pg.build_native gives them (configured, then the six note ones).
        source.categories = frozenset(self.notes.declared_categories(["topic:general"]))
        return source

    def read(self, start, *, depth=1, after=None, compartment=None, f=FILTER, capability=False, scope=None):
        owner = SimpleNamespace(neighbourhood=(depth, after))
        r = {"ref": start, "compartment_id": compartment or self.inside}
        return self.source(capability).neighbourhood(owner, r, f, scope or self.scope)

    def answer(self, start, **kw):
        import json
        prepared = self.read(start, **kw)
        return prepared, json.loads(prepared.body)

    def nodes(self, answer):
        return [(n["ref"], n["depth"], n["linked"], n["backlinked"]) for n in answer["nodes"]]

    def refused(self, start, **kw):
        with self.assertRaises(self.native.ContentRefused):
            self.read(start, **kw)

    # ---- tests --------------------------------------------------------------------------------------------------------

    def test_the_runner_applied_the_registered_0020_and_verifies_the_database_that_carries_it(self):
        from relaybrain.foundation.postgres import migrations
        self.assertEqual(migrations.REGISTRY[20][0], "0020_note_neighbourhood.sql")
        ledger = self.su.execute("SELECT count(*) FROM rb_migrations.applied WHERE version=20 AND filename='0020_note_neighbourhood.sql'").fetchone()[0]
        if not self.db.via_runner:
            self.assertEqual(ledger, 0)     # a mutant is applied as plain SQL and has no ledger row
            return
        self.assertEqual(ledger, 1)
        self.assertEqual((self.db.upgraded["applied"], self.db.upgraded["previous"], self.db.upgraded["version"]),
                         (["0020_note_neighbourhood.sql", "0021_proposal_byte_length.sql", "0022_documents.sql",
                          "0023_documents_ingest_door.sql", "0024_governor_basis_kind.sql",
                          "0025_lifecycle_schema_v2_group_spaces.sql", "0026_group_and_public_compartments.sql", "0027_pg_cutover_parity_and_audit_archive.sql", "0028_codemap_foundations.sql", "0029_native_notes_and_stats.sql", "0030_provider_kinds_and_digestion_settings.sql", "0031_erasure_extension_and_quotas.sql", "0032_large_media.sql", "0033_vault_import_map.sql", "0034_import_owner_only.sql", "0035_overview_stats_v3.sql", "0036_graph_cluster_paging.sql", "0037_codemap_erasure_registry.sql", "0038_e1516_ocr_vision_settings.sql", "0039_notes_connectivity_list.sql", "0040_vector_search_hnsw_stability.sql"], 19, 40))
        self.assertEqual(self.db.verified, {"version": 40, "verified": True})

    def test_depth_one_and_two_in_both_directions_in_order(self):
        far = self.note()
        a = self.note(self.second, links=self.to(far))
        b = self.note()
        start = self.note(links=self.to(a, b))
        back = self.note(links=self.to(start))
        both = self.note(links=self.to(start))
        self.write(start, self.inside, 2, links=self.to(a, b, both))
        _, one = self.answer(start)
        self.assertEqual(self.nodes(one), sorted([(a, 1, True, False), (b, 1, True, False), (back, 1, False, True),
                                                  (both, 1, True, True)], key=lambda n: n[0]))
        self.assertFalse(one["truncated"]);self.assertNotIn("after", one)
        self.assertEqual(one["start"]["ref"], start);self.assertEqual(one["start"]["references"], [])
        prepared, two = self.answer(start, depth=2)
        self.assertEqual(self.nodes(two)[-1], (far, 2, True, False))
        self.assertEqual([n[:2] for n in self.nodes(two)[:-1]], [n[:2] for n in self.nodes(one)])
        self.assertEqual(two["nodes"][0]["compartment"]["label"], "synthetic")
        # every released note is one of the prepared heads, the start first: finalize re-checks exactly these
        self.assertEqual([h.reference for h in prepared.heads], [start] + [n[0] for n in self.nodes(two)])

    def test_a_hidden_neighbourhood_changes_no_byte_of_the_answer(self):
        visible = self.note()
        start = self.note(links=self.to(visible))
        through = self.note()                                   # readable, but reachable only through a hidden note
        f = {"version": 2, "kinds": ["docs"]}
        before_one, before_two = self.read(start).body, self.read(start, depth=2, f=f).body
        hidden = self.note(self.outside, links=self.to(start, through))
        hidden_back = self.note(self.outside, links=self.to(start))
        disabled = self.note(self.disabled, links=self.to(start))
        retired = self.note(links=self.to(start))
        self.write(retired, self.inside, 2, tombstoned=True, links=self.to(start))   # retired: its links stop counting
        stale = self.note(links=self.to(start))
        self.write(stale, self.inside, 2)                                             # its CURRENT version links nothing
        erased = self.note(links=self.to(start))
        other_kind = self.note(links=self.to(start))
        self.write(start, self.inside, 2, links=self.to(visible, hidden, disabled, retired, erased, other_kind))
        self.erase(erased)
        self.replica((("UPDATE rb_publication.heads SET kind='data' WHERE deployment_id=%s AND ref=%s", (self.dep, other_kind)),))
        # armed: the raw table holds a link to or from the start for every hidden neighbour, and the path through
        anchor = self.raw_links(start)
        for ref, version in ((hidden, 1), (hidden_back, 1), (disabled, 1), (retired, 2), (stale, 1), (other_kind, 1)):
            self.assertIn((ref, version, start), anchor, ref)
        for ref in (hidden, disabled, retired, erased, other_kind):
            self.assertIn((start, 2, ref), anchor, ref)
        self.assertIn((hidden, 1, through), self.raw_links(through))
        after_one, after_two = self.read(start).body, self.read(start, depth=2, f=f).body
        self.assertEqual(after_one, before_one)
        self.assertEqual(after_two, before_two)
        self.assertNotIn(through.encode(), after_two)
        for capability in (False, True):
            self.assertEqual(self.read(start, depth=2, capability=capability).body, before_two, capability)

    def test_the_page_cap_and_truncated_apply_after_the_scope_filter(self):
        start = self.note()
        for _ in range(30):                                     # hidden backlinks that sort before every readable one
            self.note(self.outside, ref=ref_with("00"), links=self.to(start))
        readable = sorted(self.note(ref=ref_with("f"), links=self.to(start)) for _ in range(self.nb.PAGE_NODES))
        _, full = self.answer(start)
        self.assertEqual([n[0] for n in self.nodes(full)], readable)
        self.assertFalse(full["truncated"]);self.assertNotIn("after", full)
        extra = self.note(ref=ref_with("f"), links=self.to(start))
        everything = sorted(readable + [extra])
        _, page = self.answer(start)
        self.assertEqual([n[0] for n in self.nodes(page)], everything[:self.nb.PAGE_NODES])
        self.assertTrue(page["truncated"])
        self.assertEqual(page["after"], "1:" + everything[self.nb.PAGE_NODES - 1])
        _, rest = self.answer(start, after=(1, everything[self.nb.PAGE_NODES - 1]))
        self.assertEqual([n[0] for n in self.nodes(rest)], everything[self.nb.PAGE_NODES:])
        self.assertFalse(rest["truncated"])
        for capability in (False, True):
            self.assertEqual(self.read(start, capability=capability, after=(1, everything[self.nb.PAGE_NODES - 1])).body,
                             self.read(start, after=(1, everything[self.nb.PAGE_NODES - 1])).body)

    def test_the_category_filter_narrows_the_neighbours(self):
        moc = self.note(note_type="moc")
        plain = self.note()
        start = self.note(links=self.to(moc, plain))
        f = {"version": 2, "kinds": ["docs"], "categories": ["relaybrain:note-note"]}
        _, answer = self.answer(start, f=f)
        self.assertEqual([n[0] for n in self.nodes(answer)], [plain])
        _, wide = self.answer(start)
        self.assertEqual(sorted(n[0] for n in self.nodes(wide)), sorted([moc, plain]))

    def test_a_note_of_an_undeclared_category_is_answered_as_one_the_caller_cannot_read(self):
        # 0017 accepts any type matching its pattern; the source declares six note categories. A neighbour of another
        # type must not reach the core (which would refuse the whole page), and such a note is not a start either.
        free = self.note(note_type="scratchpad")
        declared = self.note()
        start = self.note(links=self.to(free, declared))
        self.assertIn((start, 1, free), self.raw_links(free))                  # armed: the link row exists
        self.assertEqual(self.su.execute("SELECT category FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
                                         (self.dep, free)).fetchone()[0], "relaybrain:note-scratchpad")
        for capability in (False, True):
            _, answer = self.answer(start, capability=capability)
            self.assertEqual([n[0] for n in self.nodes(answer)], [declared], capability)
            self.assertNotIn(free.encode(), self.read(start, capability=capability, depth=2).body)
            self.refused(free, capability=capability)
        # a filter that names categories is the caller's own narrowing, applied as given
        _, named = self.answer(start, f={"version": 2, "kinds": ["docs"], "categories": ["relaybrain:note-note"]})
        self.assertEqual([n[0] for n in self.nodes(named)], [declared])

    def test_the_depth_bound_holds(self):
        far = self.note()
        near = self.note(links=self.to(far))
        start = self.note(links=self.to(near))
        _, one = self.answer(start)
        self.assertEqual([n[0] for n in self.nodes(one)], [near])

    def test_only_the_current_version_of_a_note_links(self):
        old, new = self.note(), self.note()
        start = self.note(links=self.to(old))
        self.write(start, self.inside, 2, links=self.to(new))
        self.assertIn((start, 1, old), self.raw_links(old))              # armed: the old version's link row exists
        for capability in (False, True):
            _, answer = self.answer(start, capability=capability)
            self.assertEqual([n[0] for n in self.nodes(answer)], [new], capability)

    def test_the_functions_refuse_out_of_bound_arguments(self):
        start = self.note()
        args = dict(start=start, compartments=[self.inside], kinds=["docs"], categories=None, depth=1, after_depth=None,
                    after_ref=None, limit=25)
        cases = ({"limit": 26}, {"limit": 0}, {"depth": 3}, {"depth": 0}, {"start": "doc/x"}, {"kinds": []},
                 {"after_depth": 2, "after_ref": start}, {"after_depth": 1, "after_ref": None})
        for change in cases:
            a = {**args, **change}
            with self.subTest(change=change), self.assertRaises(self.psycopg.Error) as caught:
                with self.native_connection.transaction():
                    self.native_connection.execute(self.nb.CAPABILITY_STATEMENT, (self.dep, self.chain, a["start"], a["compartments"], a["kinds"],
                                                                                  a["categories"], a["depth"], a["after_depth"], a["after_ref"], a["limit"]))
            self.assertEqual(getattr(caught.exception, "sqlstate", None), "23514", change)
        for change in ({"references": 201}, {"references": 0}, {"start": "doc/x"}):
            a = {**args, "references": 200, **change}
            with self.subTest(change=change), self.assertRaises(self.psycopg.Error) as caught:
                with self.native_connection.transaction():
                    self.native_connection.execute(self.nb.CAPABILITY_REFERENCES, (self.dep, self.chain, a["start"], a["compartments"], a["kinds"],
                                                                                   a["categories"], a["references"]))
            self.assertEqual(getattr(caught.exception, "sqlstate", None), "23514", change)

    def test_the_start_note_is_refused_as_a_get_is(self):
        live = self.note()
        self.assertEqual(self.answer(live)[1]["nodes"], [])
        self.refused(self.note(self.outside), compartment=self.outside)            # hidden
        retired = self.note()
        self.write(retired, self.inside, 2, tombstoned=True)
        self.refused(retired)                                                       # retired
        self.refused(live, compartment=self.second)                                 # the request names another Compartment
        self.refused(self.notes.new_note_ref())                                     # missing
        self.corpus.publish("doc/not-a-note", self.inside, "synthetic document")
        self.refused("doc/not-a-note", f={"version": 2, "kinds": ["docs"]})        # readable, but not a note
        self.refused(live, f={"version": 2, "kinds": ["code"]})                    # filtered out
        erased = self.note()
        self.erase(erased)
        self.refused(erased)                                                        # erased

    def test_the_references_are_the_current_versions_each_once(self):
        report, task = str(uuid.uuid4()), task_id()
        old_report = str(uuid.uuid4())
        start = self.note(links=(("report", old_report, "a" * 64),))
        cite = (("report", report, "b" * 64), ("report", report, "b" * 64), ("task", task, task_id()),
                ("attachment", "c" * 64, None))
        self.write(start, self.inside, 2, links=cite)
        _, answer = self.answer(start)
        got = answer["start"]["references"]
        self.assertEqual([(r["kind"], r["id"], r["revision"]) for r in got],
                         [("report", report, "b" * 64), ("task", task, cite[2][2])])
        self.assertNotIn(old_report, answer.__repr__())

    def test_capability_mode_is_the_production_path_with_least_privilege(self):
        for table in ("rb_notes.links", "rb_notes.notes", "rb_publication.heads", "rb_authority.compartments"):
            self.assertFalse(self.su.execute("SELECT has_table_privilege(%s,%s,'SELECT')", (NATIVE, table)).fetchone()[0], table)
        columns = {r[0] for r in self.su.execute(
            "SELECT a.attname::text FROM pg_attribute a WHERE a.attrelid='rb_notes.links'::regclass AND a.attnum>0"
            " AND NOT a.attisdropped AND has_column_privilege('relaybrain_lexical_owner','rb_notes.links'::regclass,a.attnum,'SELECT')").fetchall()}
        self.assertEqual(columns, {"deployment_id", "from_ref", "from_version", "link_kind", "target", "cited_revision"})
        self.assertFalse(self.su.execute("SELECT has_table_privilege('relaybrain_lexical_owner','rb_notes.notes','SELECT')").fetchone()[0])
        for privilege in ("INSERT", "UPDATE", "DELETE"):
            self.assertFalse(self.su.execute("SELECT has_table_privilege('relaybrain_lexical_owner','rb_notes.links',%s)",
                                             (privilege,)).fetchone()[0], privilege)
        target = self.note()
        start = self.note(links=self.to(target))
        self.assertEqual(self.read(start, capability=True).body, self.read(start).body)
        # bound to one deployment and chain: another chain is refused before anything is read
        with self.assertRaises(self.psycopg.Error) as caught:
            with self.native_connection.transaction():
                self.native_connection.execute(self.nb.CAPABILITY_STATEMENT, (self.dep, str(uuid.uuid4()), start, [self.inside], ["docs"],
                                                                              None, 1, None, None, 25))
        self.assertEqual(getattr(caught.exception, "sqlstate", None), "42501")


if __name__ == "__main__":
    unittest.main()
