"""Tombstone and ACL inheritance to revisions, chunks, lexical rows and projections (default store N2b).

Skipped unless RB_TEST_PG_DSN names a disposable PostgreSQL 16 + pgvector (tests/support/pg_live.py). The database
is built the operator's way (pg_live.OperatorDatabase); the corpus (tests/support/erasure_fixture.py) gives every
publication of a reference its own revision, CAS bytes, lexical row and per-generation chunks, artifacts and
projections, so the rows of EARLIER revisions exist next to the current ones.

The rule under test: a reference's revisions, chunks, lexical rows and projections are readable only through its
CURRENT head, and only while that head is not tombstoned, sits in an active Compartment of the caller's scope, and
matches the caller's filter; they never carry readability of their own. Every reader path is checked:
- the lexical driver in both modes: without a capability chain (its QUERY statement) and in capability mode, the
  production path (runtime_pg_service builds the native source with capability_mode=True, and runtime_pg gives the
  LexicalDriver the chain), where the driver calls rb_lexical.search_refs (0008) as the native login bound in
  rb_access.native_logins, which holds no SELECT on the lexical rows, the heads or the Compartments;
- the vector driver (vector_search.VectorDriver) in capability mode, the production path since 0016: it calls
  rb_model.search_projections as the same bound native login, which holds no SELECT on the projections, revisions,
  heads or Compartments; on the exact path and on the index path;
- get (native.Source.hydrate, which reads the head through final_access._head and the bytes from the CAS).

Traps, each with its own marker word and its own vector, each the nearest/only match of its own query:
- tombstoned: rows at the TOMBSTONE's own version (the version guard cannot hide them; only the tombstone does)
  and at the version before it;
- moved: the current version moved to a Compartment outside the scope (ACL narrowed), with rows at that version;
  the previous version's rows sit in a Compartment inside the scope;
- disabled: the current version's rows in a Compartment of the scope that is then disabled;
- stale: version 1's rows (lexical and vectors) under a head whose current version 2 has other text.
For each, the OUTSIDE ANCHOR (the raw tables, read directly) shows the trap's rows exist and match the query, so
the trap is armed; the reader must not return it, and the live control document must be returned.
scripts/erasure_mutation_proof.py removes one guard per path and requires the matching test to go red. For
rb_lexical.search_refs, a registered migration's function that must not be edited, the proof writes a copy of its
0008 definition without one predicate and names it in RB_TEST_SEARCH_REFS_MUTANT; setUpClass then replaces the
function in the disposable database only (CREATE OR REPLACE keeps its owner and grants). Unset, nothing is replaced.
rb_model.search_projections (0016) is replaced the same way through pg_live.SQL_MUTANT_ENV.
"""
import contextlib
import os
import secrets
import shutil
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

from support import pg_live
from support import erasure_fixture as ef

DSN = pg_live.dsn()
SEARCH_REFS_MUTANT = "RB_TEST_SEARCH_REFS_MUTANT"   # scripts/erasure_mutation_proof.py only
NATIVE_LOGIN = "relaybrain_native"
DIMS = 16
FILTER = {"version": 2, "kinds": ["docs"], "categories": ["topic:general"]}
WORDS = {name: "zqxinherit" + name for name in ("live", "tombone", "tombtwo", "movedone", "movedtwo", "disabled", "staleone", "staletwo")}


def axis(i, sign=1.0):
    v = [0.01] * DIMS
    v[i % DIMS] = sign * 1.0
    v[(i + 5) % DIMS] = 0.25 * (1 + i // DIMS)
    return v


VECTORS = {name: axis(i, 1.0 if i < DIMS else -1.0) for i, name in enumerate(WORDS)}


def deadline():
    return time.monotonic() + 10


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class InheritanceLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from psycopg_pool import ConnectionPool
        from relaybrain.foundation.postgres import lexical, native, vector_search
        cls.lexical, cls.native, cls.vs = lexical, native, vector_search
        cls.cas = tempfile.mkdtemp(prefix="rb-n2b-cas-")
        cls.db = pg_live.OperatorDatabase("rb_inherit_")
        cls.pools = []
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.get_connection = cls.db.connect()  # final_access runs its own transaction: idle, non-autocommit
            cls.build()
            # The lexical driver's own statement (QUERY, no capability chain) over a pool of the fixture's superuser:
            # what is under test is the statement's predicates, not the login.
            cls.lexical_pool = ConnectionPool(cls.db.dsn, min_size=1, max_size=2, open=True,
                                              configure=lambda connection: pg_live.check_connection(connection), timeout=10)
            # Capability mode: the native login, bound to this deployment and chain, the way bind-logins.sql binds it.
            cls.bind_native()
            cls.native_pool = ConnectionPool(cls.db.login_conninfo(NATIVE_LOGIN), min_size=1, max_size=2, open=True,
                                             configure=lambda connection: pg_live.check_connection(connection), timeout=10)
            cls.pools = [cls.lexical_pool, cls.native_pool]
            mutant = os.environ.get(SEARCH_REFS_MUTANT)
            if mutant:
                text = Path(mutant).read_text("utf-8")
                if not text.startswith("CREATE OR REPLACE FUNCTION rb_lexical.search_refs("):
                    raise RuntimeError("not a search_refs replacement")
                cls.su.execute(text)
        except BaseException:
            cls.cleanup()
            raise

    @classmethod
    def cleanup(cls):
        for pool in cls.__dict__.get("pools", []):
            pool.close()
        for name in ("su", "get_connection"):
            thing = cls.__dict__.get(name)
            if thing is not None:
                thing.close()
        cls.db.drop()
        shutil.rmtree(cls.cas, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    @classmethod
    def bind_native(cls):
        cls.chain = str(uuid.UUID(int=cls.corpus.rnd.getrandbits(128)))
        sql = cls.db.psycopg.sql
        cls.db.passwords[NATIVE_LOGIN] = secrets.token_hex(16)
        cls.db._password(sql, NATIVE_LOGIN)
        with cls.su.transaction():
            cls.su.execute(
                "INSERT INTO rb_access.chain_heads(deployment_id,chain_id,sequence,digest,segment_manifest_sha256)"
                " SELECT %s::uuid,%s::uuid,0,sha256(convert_to('RBACCESS3-GENESIS','UTF8')||'\\x00'::bytea"
                "||uuid_send(%s::uuid)||uuid_send(%s::uuid)||m),m FROM (SELECT sha256('synthetic-manifest'::bytea) m) x",
                (cls.corpus.deployment, cls.chain, cls.corpus.deployment, cls.chain))
            cls.su.execute("INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id) VALUES(%s,%s,%s)",
                           (NATIVE_LOGIN, cls.corpus.deployment, cls.chain))

    @classmethod
    def build(cls):
        c = cls.corpus = ef.Corpus(cls.su, cls.cas, 2085342)
        cls.gen = c.generation(DIMS, "cosine", active=True)
        cls.inside = c.compartment()
        cls.outside = c.compartment()
        cls.to_disable = c.compartment()
        cls.scope = [cls.inside, cls.to_disable]

        def text(name):
            return "synthetic document " + WORDS[name] + " body"

        def pub(ref, compartment, name, **options):
            return c.publish(ref, compartment, text(name), vectors={cls.gen: [VECTORS[name]]}, **options)

        pub("doc/live", cls.inside, "live")
        pub("doc/tombstoned", cls.inside, "tombone")
        pub("doc/tombstoned", cls.inside, "tombtwo", tombstoned=True)       # rows at the tombstone's own version
        pub("doc/moved", cls.inside, "movedone")
        pub("doc/moved", cls.outside, "movedtwo")                          # ACL narrowed: out of the scope
        pub("doc/disabled", cls.to_disable, "disabled")
        c.set_state(cls.to_disable, "disabled")                            # ACL narrowed: Compartment disabled
        pub("doc/stale", cls.inside, "staleone")
        c.publish("doc/stale", cls.inside, text("staletwo"))               # version 2: no vectors, other text
        for i in range(40):                                                # neighbours, so no query is trivially empty
            c.publish("doc/filler/%02d" % i, cls.inside, "synthetic filler number %d" % i,
                      vectors={cls.gen: [ef.f32([0.05 * ((i + k) % 7) + 0.01 for k in range(DIMS)])]})
        c.analyze()
        cls.raw = cls.anchor()

    @classmethod
    def anchor(cls):
        """OUTSIDE ANCHOR: per marker, the refs whose lexical rows match it and whose projections sit exactly at its
        vector, read straight from the tables."""
        out = {}
        with cls.su.transaction():
            for name, word in WORDS.items():
                lex = [r[0] for r in cls.su.execute(
                    "SELECT DISTINCT ref FROM rb_lexical.entries WHERE deployment_id=%s AND lexemes @@ to_tsquery('simple',%s)",
                    (cls.corpus.deployment, word)).fetchall()]
                vec = [r[0] for r in cls.su.execute(
                    "SELECT DISTINCT r.ref FROM rb_model.projections p JOIN rb_content.revisions r ON r.deployment_id=p.deployment_id"
                    " AND r.id=p.revision_id WHERE p.deployment_id=%s AND (p.embedding <=> %s::public.vector) < 1e-6",
                    (cls.corpus.deployment, ef.vtext(ef.f32(VECTORS[name])))).fetchall()]
                out[name] = {"lexical": lex, "vector": vec}
        return out

    # ---- readers ----------------------------------------------------------------------------------------------------

    def lexical_refs(self, word):
        driver = self.lexical.LexicalDriver(self.corpus.deployment, self.lexical_pool)
        return driver.query(word, set(self.scope), FILTER, 25, deadline())

    def capability_refs(self, word, chain=None):
        """The production lexical path: the driver with a chain, over the bound native login (runtime_pg.py builds
        LexicalDriver(deployment, pools.content, chain=chain) in capability mode)."""
        driver = self.lexical.LexicalDriver(self.corpus.deployment, self.native_pool, chain=chain or self.chain)
        return driver.query(word, set(self.scope), FILTER, 25, deadline())

    def vector_refs(self, name, path):
        """The production vector path: the driver with a chain, over the bound native login (rb_model.search_projections)."""
        threshold = 100000 if path == "exact" else 0
        driver = self.vs.VectorDriver(self.corpus.deployment, self.native_pool, chain=self.chain, candidates=200,
                                      exact_threshold=threshold)
        got_path, refs = driver.search(self.vs.VectorQuery(self.gen, tuple(ef.f32(VECTORS[name]))), set(self.scope), FILTER, 10, deadline())
        self.assertEqual(got_path, path)
        return refs

    def hydrate(self, ref):
        source = object.__new__(self.native.Source)
        source._hydration = threading.local()
        connection = self.get_connection

        @contextlib.contextmanager
        def checkout():
            yield connection
        source.checkout = checkout
        source.deployment = SimpleNamespace(id=self.corpus.deployment)
        source.repository = None
        source.cas = __import__("pathlib").Path(self.cas)
        return source.hydrate(None, ref, FILTER, SimpleNamespace(compartment_ids=tuple(self.scope)))

    def armed(self, name, ref):
        self.assertIn(ref, self.raw[name]["lexical"], "trap %s has no lexical row: not armed" % name)
        self.assertIn(ref, self.raw[name]["vector"], "trap %s has no projection at its vector: not armed" % name)

    # ---- controls -----------------------------------------------------------------------------------------------------

    def test_control_live_document_is_readable_on_every_path(self):
        self.armed("live", "doc/live")
        self.assertEqual(self.lexical_refs(WORDS["live"]), ["doc/live"])
        for path in ("exact", "index"):
            self.assertEqual(self.vector_refs("live", path)[0], "doc/live", path)
        head, data = self.hydrate("doc/live")
        self.assertIn(WORDS["live"].encode(), data)
        # the current version of a superseded document is readable; only its old revision is not
        self.assertEqual(self.lexical_refs(WORDS["staletwo"]), ["doc/stale"])
        self.assertIn(WORDS["staletwo"].encode(), self.hydrate("doc/stale")[1])

    # ---- lexical driver -----------------------------------------------------------------------------------------------

    def test_lexical_tombstoned_head_hides_every_revision(self):
        self.armed("tombtwo", "doc/tombstoned")
        self.armed("tombone", "doc/tombstoned")
        self.assertEqual(self.lexical_refs(WORDS["tombtwo"]), [])
        self.assertEqual(self.lexical_refs(WORDS["tombone"]), [])

    def test_lexical_moved_head_hides_rows_outside_the_scope(self):
        self.armed("movedtwo", "doc/moved")
        self.armed("movedone", "doc/moved")
        self.assertEqual(self.lexical_refs(WORDS["movedtwo"]), [])
        self.assertEqual(self.lexical_refs(WORDS["movedone"]), [])

    def test_lexical_disabled_compartment_hides_its_rows(self):
        self.armed("disabled", "doc/disabled")
        self.assertEqual(self.lexical_refs(WORDS["disabled"]), [])

    def test_lexical_stale_revision_is_unreadable(self):
        self.armed("staleone", "doc/stale")
        self.assertEqual(self.lexical_refs(WORDS["staleone"]), [])

    # ---- lexical driver, capability mode (rb_lexical.search_refs as the bound native login) ----------------------------

    def test_capability_control_runs_search_refs_as_the_bound_native_login(self):
        for table in ("rb_lexical.entries", "rb_publication.heads", "rb_authority.compartments"):
            self.assertFalse(self.su.execute("SELECT has_table_privilege(%s,%s,'SELECT')", (NATIVE_LOGIN, table)).fetchone()[0],
                             table)   # the login can reach the rows only through the definer function
        self.assertTrue(self.su.execute("SELECT has_function_privilege(%s,'rb_lexical.search_refs(uuid,uuid,text,uuid[],text[],text[],integer)',"
                                        "'EXECUTE')", (NATIVE_LOGIN,)).fetchone()[0])
        self.assertEqual(self.capability_refs(WORDS["live"]), ["doc/live"])
        self.assertEqual(self.capability_refs(WORDS["staletwo"]), ["doc/stale"])
        with self.assertRaises(self.lexical.AuthorityUnavailable):          # an unbound chain is refused by the binding
            self.capability_refs(WORDS["live"], chain=str(uuid.uuid4()))
        # The vector path the same way (0016): no table, only the bound function, and an unbound chain refused.
        for table in ("rb_model.projections", "rb_content.revisions"):
            self.assertFalse(self.su.execute("SELECT has_table_privilege(%s,%s,'SELECT')", (NATIVE_LOGIN, table)).fetchone()[0], table)
        self.assertTrue(self.su.execute("SELECT has_function_privilege(%s,'rb_model.search_projections(uuid,uuid,uuid,text,uuid[],"
                                        "text[],text[],integer,integer,integer,integer)','EXECUTE')", (NATIVE_LOGIN,)).fetchone()[0])
        driver = self.vs.VectorDriver(self.corpus.deployment, self.native_pool, chain=str(uuid.uuid4()), candidates=200)
        with self.assertRaises(self.lexical.AuthorityUnavailable):
            driver.search(self.vs.VectorQuery(self.gen, tuple(ef.f32(VECTORS["live"]))), set(self.scope), FILTER, 10, deadline())

    def test_capability_lexical_tombstoned_head_hides_every_revision(self):
        self.armed("tombtwo", "doc/tombstoned")
        self.armed("tombone", "doc/tombstoned")
        self.assertEqual(self.capability_refs(WORDS["tombtwo"]), [])
        self.assertEqual(self.capability_refs(WORDS["tombone"]), [])

    def test_capability_lexical_moved_head_hides_rows_outside_the_scope(self):
        self.armed("movedtwo", "doc/moved")
        self.armed("movedone", "doc/moved")
        self.assertEqual(self.capability_refs(WORDS["movedtwo"]), [])
        self.assertEqual(self.capability_refs(WORDS["movedone"]), [])

    def test_capability_lexical_disabled_compartment_hides_its_rows(self):
        self.armed("disabled", "doc/disabled")
        self.assertEqual(self.capability_refs(WORDS["disabled"]), [])

    def test_capability_lexical_stale_revision_is_unreadable(self):
        self.armed("staleone", "doc/stale")
        self.assertEqual(self.capability_refs(WORDS["staleone"]), [])

    # ---- vector driver (both paths) -----------------------------------------------------------------------------------

    def vector_hidden(self, name, ref):
        self.armed(name, ref)
        for path in ("exact", "index"):
            refs = self.vector_refs(name, path)
            self.assertNotIn(ref, refs, "%s returned on the %s path" % (ref, path))
            self.assertTrue(refs, "empty result on the %s path" % path)

    def test_vector_tombstoned_head_hides_every_revision(self):
        self.vector_hidden("tombtwo", "doc/tombstoned")
        self.vector_hidden("tombone", "doc/tombstoned")

    def test_vector_moved_head_hides_rows_outside_the_scope(self):
        self.vector_hidden("movedtwo", "doc/moved")
        self.vector_hidden("movedone", "doc/moved")

    def test_vector_disabled_compartment_hides_its_rows(self):
        self.vector_hidden("disabled", "doc/disabled")

    def test_vector_stale_revision_is_unreadable(self):
        self.vector_hidden("staleone", "doc/stale")

    # ---- get --------------------------------------------------------------------------------------------------------

    def test_get_tombstoned_head_is_refused(self):
        with self.assertRaises(self.native.ContentRefused):
            self.hydrate("doc/tombstoned")

    def test_get_moved_head_is_refused(self):
        with self.assertRaises(self.native.ContentRefused):
            self.hydrate("doc/moved")

    def test_get_disabled_compartment_is_refused(self):
        with self.assertRaises(self.native.ContentRefused):
            self.hydrate("doc/disabled")

    def test_get_serves_only_the_current_revision(self):
        head, data = self.hydrate("doc/stale")
        self.assertEqual(head.version, 2)
        self.assertNotIn(WORDS["staleone"].encode(), data)
        # the old revision's bytes are still in the CAS (no erasure here): the get path never reads them
        self.assertTrue(any(WORDS["staleone"].encode() in p.read_bytes()
                            for p in __import__("pathlib").Path(self.cas).rglob("*") if p.is_file()))


if __name__ == "__main__":
    unittest.main()
