"""The vector driver and 0013_projections on a real, disposable PostgreSQL 16 + pgvector (default store N2).

Skipped unless RB_TEST_PG_DSN names a disposable server (tests/support/pg_live.py) that ships pgvector >= 0.8.0.
The database is built the operator's way (pg_live.OperatorDatabase): provision-vector.sql, the runner, the
provisioning files; the driver runs in capability mode, the production path: as relaybrain_native over a psycopg
ConnectionPool, calling rb_model.search_projections (0016), with the login bound in rb_access.native_logins to the
deployment it searches (vector_fixture.bind_native, as bind-logins.sql binds it). The fixtures are written by the
superuser (tests/support/vector_fixture.py), and every expectation is computed by an OUTSIDE ANCHOR: the tables read
directly into Python (vector_fixture.raw_rows), authorization and brute-force cosine neighbours computed there,
never through the driver or its SQL.

Proofs (design section 13, N2):
- recall@10 against brute force at 0.1%, 1%, 3.5%, 5% and 10% selectivity (authorized rows as a fraction of
  the generation's rows), with the path each band takes (3.5% and 5% are the index path's lower band edge);
  and the same at 0.1% with the exact fallback switched off, which must collapse (the fallback is needed);
- no work separation (deterministic): the executed plans of the statements the bound function runs (auto_explain
  with nested statements, ANALYZE and BUFFERS, read back as JSON notices) of the index path for scopes
  whose candidates are ~70%, ~25% and 0% readable (and for two scopes on a larger, HNSW-served generation)
  handle the same rows at every node, touch the same pages (the lookup of the caller's own scope ids
  aside) and return the same number of rows; the exact path's plans for two equal authorized sets near and far
  from the query handle the same rows, and reach rows only through the caller's Compartments;
- no timing separation (statistical): on the index path, a scope whose nearest neighbours are all readable
  and a scope whose nearest neighbours are all unreadable give latency distributions a two-sample
  Kolmogorov-Smirnov statistic cannot separate (D <= TIMING_D_MAX), while the README's filtered iterative
  scan (the positive control) on the same data separates them (D >= CONTROL_D_MIN); the exact path likewise;
- no cross-Compartment leak: for every trap (another Compartment, tombstoned, stale version, disabled or
  pending Compartment, other kind, other category, other generation, other deployment) a query AT the trap's
  own vector, on both paths, never returns it, although the anchor shows the trap is the nearest row;
- one deployment only (the owner's ruling before N3): the native login bound to deployment A is refused
  for deployment B whatever chain it passes, although a second login is bound to B and the anchor shows B's trap is
  B's nearest row; bound to A with B's Compartment in its scope it never gets B's row; an unbound chain is refused;
  only the bound function reads authority (the store reader lost the authority columns; the native login reads no
  table); its owner holds column privileges only, and exactly the columns it reads (each one revoked alone, in a
  rolled-back transaction, breaks the search on both paths; the catalog shows no table-level SELECT and no other
  column);
- the settings the function makes (planner pins, HNSW settings) last until the end of the CALLER's transaction and
  are back at their reset values in the next one (docs/vector-projections.md, for N3);
- the per-generation index (name, type vector/halfvec, operator class), `relaybrain-pg-migrate verify`
  holding every runtime index to the shape its generation derives, the projection guard, the store roles,
  and 0013's pgvector prerequisite.
The mutation drill is scripts/vector_mutation_proof.py; it replaces rb_model.search_projections in the disposable
database only (pg_live.SQL_MUTANT_ENV), never 0016's file.
"""
import json
import math
import random
import re
import secrets
import statistics
import time
import unittest
import uuid

from support import pg_live
from support import vector_fixture as vf

DSN = pg_live.dsn()
NATIVE = "relaybrain_native"
# A second binding, to the other deployment, for a login that never connects: with it, a binding check that ignored
# session_user would find a binding for that deployment (mutant B2 of scripts/vector_mutation_proof.py).
OTHER_LOGIN = "relaybrain_probe_unbound"
K = 10
DIMS = 64
COMPARTMENTS = 1000
DOCS = 20000
# Test-scale driver parameters (the defaults are sized for 768-dimension production generations; the
# properties are structural): exact path at or under 1,000 authorized rows, 1,000 index candidates.
EXACT_THRESHOLD = 1000
CANDIDATES = 1000
# Selectivity = the authorized rows as a fraction of the generation's rows (about 30,000). The index path
# starts just above EXACT_THRESHOLD (about 3.3%); 3.5% and 5% sample its lower band edge, 10% its body.
BANDS = ((0.001, "exact"), (0.01, "exact"), (0.035, "index"), (0.05, "index"), (0.1, "index"))
QUERIES_PER_BAND = 15
INDEX_MEAN_RECALL_MIN = 0.95
INDEX_MIN_RECALL_MIN = 0.8
NO_FALLBACK_MEAN_RECALL_MAX = 0.5
# Set from a measured distribution on the repaired driver (docs/vector-projections.md, "The timing gate"): 37 runs of
# each timing test at 300 samples gave D 0.030-0.110 (index path) and 0.030-0.093 (exact path); 0.22 is the
# two-sample KS critical value at p = 1e-6 for 300 + 300 independent samples. Round 1 had 150 samples and 0.25.
TIMING_SAMPLES = 300
TIMING_WARMUP = 20
TIMING_D_MAX = 0.22
CONTROL_D_MIN = 0.6
CONTROL_RATIO_MIN = 1.5
FILTER = {"version": 2, "kinds": ["docs"], "categories": ["topic:general"]}
# What the work census compares per executed plan node (auto_explain ANALYZE, FORMAT JSON); timings are left out.
CENSUS_KEYS = ("Node Type", "Strategy", "Relation Name", "Index Name", "CTE Name", "Subplan Name", "Sort Method",
               "Actual Rows", "Actual Loops", "Rows Removed by Filter", "Rows Removed by Join Filter",
               "Rows Removed by Index Recheck")


def ks_statistic(a, b):
    """Two-sample Kolmogorov-Smirnov D = max |F_a - F_b|: 0 for identical samples, 1 for fully separated."""
    a, b = sorted(a), sorted(b)
    i = j = 0
    d = 0.0
    while i < len(a) and j < len(b):
        x = min(a[i], b[j])
        while i < len(a) and a[i] <= x:
            i += 1
        while j < len(b) and b[j] <= x:
            j += 1
        d = max(d, abs(i / len(a) - j / len(b)))
    return d


def deadline():
    return time.monotonic() + 10


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class VectorSearchLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from psycopg_pool import ConnectionPool
        from relaybrain.foundation.postgres import projections, vector_search
        cls.projections, cls.vs = projections, vector_search
        cls.db = pg_live.OperatorDatabase("rb_vector_")
        cls.bound = {}
        try:
            cls.owner = cls.db.connect()
            cls.build()
            cls.db.passwords[NATIVE] = secrets.token_hex(16)
            cls.db._password(cls.db.psycopg.sql, NATIVE)
            cls.pool = ConnectionPool(cls.db.login_conninfo(NATIVE), min_size=1, max_size=2, open=True,
                                      configure=lambda connection: pg_live.check_connection(connection), timeout=10)
            # The work census reads the plans the bound function executes: auto_explain is loaded by a superuser
            # session, which is bound like the native login (its own binding row) when it traces.
            cls.tracer = cls.db.connect(autocommit=True)
            cls.tracer.execute("LOAD 'auto_explain'")
            cls.tracer_login = cls.tracer.execute("SELECT session_user").fetchone()[0]
        except BaseException:
            cls.cleanup()
            raise

    @classmethod
    def cleanup(cls):
        for name in ("pool", "tracer", "owner"):
            thing = cls.__dict__.get(name)
            if thing is not None:
                thing.close()
        cls.db.drop()

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    # ---- fixtures ---------------------------------------------------------------------------------------

    @classmethod
    def build(cls):
        rnd = random.Random(20261021)
        centers = [vf.unit(rnd, DIMS) for _ in range(40)]
        # Main deployment: 20,000 documents in 1,000 Compartments of 20 (0.1% each); odd documents have two chunks.
        s = cls.store = vf.Store(cls.owner, 1)
        cls.gen = s.generation(DIMS)
        cls.comps = s.compartments(COMPARTMENTS)
        docs = []
        for i in range(DOCS):
            center = centers[rnd.randrange(len(centers))]
            vectors = [vf.near(rnd, center, 0.35) for _ in range(1 + i % 2)]
            docs.append(("doc/%05d" % i, cls.comps[i % COMPARTMENTS], vectors, {}))
        s.load(cls.gen, docs)
        # Traps: each is a row the caller must never get back, placed at its own distinctive vector.
        cls.c_in = s.compartment()
        cls.c_out = s.compartment()
        cls.c_disabled = s.compartment("disabled")
        cls.c_pending = s.compartment("pending")
        cls.trap_vectors = {}

        def trap(name, compartment, **options):
            vector = vf.f32(vf.unit(rnd, DIMS))
            cls.trap_vectors[name] = vector
            return (name, compartment, [vector], options)

        s.load(cls.gen, [("in/%d" % n, cls.c_in, [vf.near(rnd, centers[n], 0.35)], {}) for n in range(5)] + [
            trap("trap/out", cls.c_out),
            trap("trap/tombstoned", cls.c_in, tombstoned=True),
            trap("trap/stale", cls.c_in, version=2, projected_version=1),
            trap("trap/kind", cls.c_in, kind="code"),
            trap("trap/category", cls.c_in, category="topic:restricted"),
            trap("trap/disabled", cls.c_disabled),
            trap("trap/pending", cls.c_pending)])
        cls.gen_other = s.generation(DIMS)  # same deployment, never activated: its rows are not the active generation's
        s.load(cls.gen_other, [trap("trap/other-generation", cls.c_in)])
        s.ensure_index(cls.gen)
        s.activate(cls.gen)
        # Another deployment whose Compartment id the caller (wrongly) passes in its scope.
        s2 = cls.store2 = vf.Store(cls.owner, 2)
        cls.gen2 = s2.generation(DIMS)
        cls.c_other_deployment = s2.compartment()
        s2.load(cls.gen2, [trap("trap/other-deployment", cls.c_other_deployment)])
        s2.ensure_index(cls.gen2)
        s2.activate(cls.gen2)
        # Timing deployment: two background Compartments, a crowd of 600 rows around P, and two small
        # Compartments (one beside P, one far away) for the exact path. About 15,200 rows: large enough that the
        # planner serves the index path's candidate CTE through the HNSW index (measured: from about 10,600 rows
        # up; at 4,600 it takes an exact top-N sort), so the timing gate measures the HNSW-served index path.
        s3 = cls.store3 = vf.Store(cls.owner, 3)
        cls.gen3 = s3.generation(DIMS)
        cls.b1, cls.b2, cls.crowd, cls.near_small, cls.far_small = s3.compartments(5)
        # far_big: with far_small, an index-path scope (450 rows > 400) none of whose rows is among the candidates near P.
        cls.far_big = s3.compartment()
        cls.p = vf.unit(rnd, DIMS)
        far = [-x for x in cls.p]
        timing = []
        for name, compartment, count, center, spread in (("b1", cls.b1, 7000, None, None), ("b2", cls.b2, 7000, None, None),
                                                         ("crowd", cls.crowd, 600, cls.p, 0.02),
                                                         ("near", cls.near_small, 150, cls.p, 0.05),
                                                         ("far", cls.far_small, 150, far, 0.05),
                                                         ("farbig", cls.far_big, 300, far, 0.05)):
            for i in range(count):
                vector = vf.near(rnd, centers[rnd.randrange(len(centers))], 0.35) if center is None else vf.near(rnd, center, spread)
                timing.append(("%s/%04d" % (name, i), compartment, [vector], {}))
        s3.load(cls.gen3, timing)
        s3.ensure_index(cls.gen3)
        s3.activate(cls.gen3)
        # Small deployment (3,200 rows): the planner serves its candidate CTE by an exact top-N sort over the
        # generation instead of the HNSW walk; the work census covers that plan too. A crowd of 400 at Q5, two
        # background Compartments, and two Compartments of 200 rows at -Q5 (none of them among the candidates near Q5).
        s5 = cls.store5 = vf.Store(cls.owner, 9)
        cls.gen5 = s5.generation(DIMS)
        cls.s5_crowd, cls.s5_a, cls.s5_b, cls.s5_far, cls.s5_far2 = s5.compartments(5)
        cls.q5 = vf.unit(rnd, DIMS)
        small = []
        for name, compartment, count, center in (("crowd", cls.s5_crowd, 400, cls.q5), ("a", cls.s5_a, 1200, None),
                                                 ("b", cls.s5_b, 1200, None), ("far", cls.s5_far, 200, [-x for x in cls.q5]),
                                                 ("far2", cls.s5_far2, 200, [-x for x in cls.q5])):
            for i in range(count):
                vector = vf.near(rnd, centers[rnd.randrange(len(centers))], 0.35) if center is None else vf.near(rnd, center, 0.02)
                small.append(("%s/%04d" % (name, i), compartment, [vector], {}))
        s5.load(cls.gen5, small)
        s5.ensure_index(cls.gen5)
        s5.activate(cls.gen5)
        for store in (s, s2, s3, s5):
            store.analyze()
        cls.raw = vf.raw_rows(cls.owner, s.deployment, cls.gen)
        cls.rows_by_compartment = dict.fromkeys(cls.comps, 0)
        for ref, _ in vf.allowed_vectors(cls.raw, cls.comps, FILTER["kinds"], FILTER["categories"]):
            cls.rows_by_compartment[cls.raw["heads"][ref]["compartment"]] += 1
        cls.raw_other_generation = vf.raw_rows(cls.owner, s.deployment, cls.gen_other)
        cls.raw2 = vf.raw_rows(cls.owner, s2.deployment, cls.gen2)
        cls.raw3 = vf.raw_rows(cls.owner, s3.deployment, cls.gen3)
        cls.rnd = rnd
        cls.centers = centers

    def bind(self, deployment, login=NATIVE):
        """Bind `login` to `deployment` (one binding per login: binding again moves it)."""
        if self.bound.get(login) != deployment:
            vf.bind_native(self.owner, deployment, login)
            self.bound[login] = deployment

    def driver(self, deployment=None, **kwargs):
        options = {"candidates": CANDIDATES, "exact_threshold": EXACT_THRESHOLD}
        options.update(kwargs)
        deployment = deployment or self.store.deployment
        return self.vs.VectorDriver(deployment, self.pool, chain=vf.chain_of(deployment), **options)

    def search(self, driver, generation, vector, scope, f=FILTER, limit=K):
        """A search by the native login, bound to the driver's deployment first (as bind-logins.sql binds it)."""
        self.bind(driver.deployment)
        return driver.search(self.vs.VectorQuery(generation, tuple(vector)), scope, f, limit, deadline())

    # ---- recall@k against brute force --------------------------------------------------------------------

    def band_scopes(self, fraction, n):
        """n random scopes, each the fewest random Compartments whose authorized rows reach fraction * generation rows."""
        target = fraction * len(self.raw["vectors"])
        scopes = []
        for _ in range(n):
            order, scope, rows = self.rnd.sample(self.comps, len(self.comps)), [], 0
            while rows < target or not scope:
                scope.append(order[len(scope)])
                rows += self.rows_by_compartment[scope[-1]]
            scopes.append(scope)
        return scopes

    def recall_run(self, driver, fraction, expected_path, complete=True, fractions=None):
        recalls = []
        for scope in self.band_scopes(fraction, QUERIES_PER_BAND):
            if fractions is not None:
                fractions.append(sum(self.rows_by_compartment[c] for c in scope) / len(self.raw["vectors"]))
            query = vf.near(self.rnd, self.centers[self.rnd.randrange(len(self.centers))], 0.35)
            path, refs = self.search(driver, self.gen, query, scope)
            self.assertEqual(path, expected_path, f"selectivity {fraction}")
            allowed = vf.allowed_vectors(self.raw, scope, FILTER["kinds"], FILTER["categories"])
            truth, best = vf.brute_force(allowed, query, K)
            self.assertTrue(set(refs) <= set(best), "a returned reference is outside the anchor's allowed set")
            if complete:
                self.assertEqual(len(refs), min(K, len(best)))
            recalls.append(vf.recall(refs, truth, best))
        return recalls

    def test_recall_at_k_against_brute_force_by_selectivity(self):
        driver = self.driver()
        report = {}
        for fraction, path in BANDS:
            fractions = []
            recalls = self.recall_run(driver, fraction, path, fractions=fractions)
            report[fraction] = (path, round(statistics.mean(recalls), 3), min(recalls),
                                "authorized %.2f-%.2f%% of the generation" % (100 * min(fractions), 100 * max(fractions)))
            with self.subTest(selectivity=fraction, path=path):
                if path == "exact":
                    self.assertEqual(min(recalls), 1.0, report[fraction])
                else:
                    self.assertGreaterEqual(statistics.mean(recalls), INDEX_MEAN_RECALL_MIN, report[fraction])
                    self.assertGreaterEqual(min(recalls), INDEX_MIN_RECALL_MIN, report[fraction])
        print("\nrecall@%d by selectivity (path, mean, min):" % K, report)

    def test_without_the_exact_fallback_low_selectivity_recall_collapses(self):
        # Positive control of the recall proof: the index path alone cannot serve a 0.1% scope, which is why
        # the fallback exists and why removing it (mutation F1) must turn the recall test red.
        recalls = self.recall_run(self.driver(exact_threshold=0), 0.001, "index", complete=False)
        self.assertLessEqual(statistics.mean(recalls), NO_FALLBACK_MEAN_RECALL_MAX, recalls)

    # ---- no cross-Compartment leak, via the outside anchor ------------------------------------------------

    def anchor_rank(self, raw, ref, vector):
        everything = [(r, v) for r, v in ((raw["revisions"][rid][0], vec) for rid, vec in raw["vectors"])]
        ranked, _ = vf.brute_force(everything, vector, 1)
        return ranked[0]

    def test_no_reference_from_an_unreadable_row_on_either_path(self):
        driver = self.driver()
        small = [self.c_in, self.c_disabled, self.c_pending, self.c_other_deployment]
        large = small + self.comps[:100]
        for trap, vector in self.trap_vectors.items():
            raw = {"trap/other-generation": self.raw_other_generation, "trap/other-deployment": self.raw2}.get(trap, self.raw)
            distance, nearest = self.anchor_rank(raw, trap, vector)
            self.assertEqual(nearest, trap, "the anchor must see the trap as the nearest row (the test is armed)")
            self.assertLess(distance, 1e-6)
            for scope, path in ((small, "exact"), (large, "index")):
                with self.subTest(trap=trap, path=path):
                    got_path, refs = self.search(driver, self.gen, vector, scope)
                    self.assertEqual(got_path, path)
                    self.assertTrue(refs, "the driver returned nothing at all, which proves nothing")
                    self.assertNotIn(trap, refs)
                    allowed = {r for r, _ in vf.allowed_vectors(self.raw, scope, FILTER["kinds"], FILTER["categories"])}
                    self.assertTrue(set(refs) <= allowed, sorted(set(refs) - allowed))
        # And the traps are readable when the rule allows them: a scope and filter that admit trap/kind return it.
        path, refs = self.search(driver, self.gen, self.trap_vectors["trap/kind"], [self.c_in],
                                 {"version": 2, "kinds": ["code", "docs"], "categories": ["topic:general"]})
        self.assertEqual(refs[0], "trap/kind")

    # ---- no timing separation -------------------------------------------------------------------------

    def timed(self, run, scopes):
        samples = {name: [] for name in scopes}
        for _ in range(TIMING_WARMUP):
            for scope in scopes.values():
                run(scope)
        order = random.Random(7)
        for _ in range(TIMING_SAMPLES):
            names = list(scopes)
            order.shuffle(names)
            for name in names:
                started = time.perf_counter()
                run(scopes[name])
                samples[name].append(time.perf_counter() - started)
        return samples

    def separation(self, samples):
        a, b = samples.values()
        return ks_statistic(a, b), statistics.median(b) / statistics.median(a)

    def naive_runner(self, scopes):
        """The README's filtered iterative scan (filter inside the scan, stop at k): the positive control.

        enable_sort=off keeps the planner on the ordered HNSW scan for every scope (otherwise it may sort a small
        scope's rows exactly, which is not the pattern under comparison); each scope's plan is checked."""
        sql = ("WITH " + self.vs._SCOPE + ", hits AS MATERIALIZED (SELECT h.ref,"
               " p.embedding::public.vector(64) OPERATOR(public.<=>) %(vector)s::public.vector(64) AS distance"
               " FROM rb_model.projections p JOIN rb_content.revisions r ON r.deployment_id=p.deployment_id AND r.id=p.revision_id"
               " JOIN rb_publication.heads h ON h.deployment_id=r.deployment_id AND h.ref=r.ref"
               " AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256"
               " WHERE p.deployment_id=%(deployment)s AND p.generation_id=%(generation)s AND NOT h.tombstoned"
               " AND h.compartment_id IN (SELECT id FROM scope) AND h.kind=ANY(%(kinds)s::text[])"
               " ORDER BY p.embedding::public.vector(64) OPERATOR(public.<=>) %(vector)s::public.vector(64) LIMIT %(limit)s)"
               " SELECT ref FROM hits ORDER BY distance")
        query = self.query_near_p()
        connection = self.db.connect()   # the superuser: no runtime login reads the authority columns directly (0016)
        self.addCleanup(connection.close)
        driver = self.driver(self.store3.deployment)

        def params(scope):
            return {"deployment": self.store3.deployment, "generation": self.gen3, "scope": scope, "kinds": ["docs"],
                    "vector": vf.text(query), "limit": K}

        settings = dict(driver.settings(3000), enable_sort="off")

        def run(scope, explain=False):
            with connection.transaction():
                for name, value in settings.items():
                    connection.execute("SELECT set_config(%s,%s,true)", (name, value))
                return connection.execute(("EXPLAIN " if explain else "") + sql, params(scope), prepare=False).fetchall()

        for scope in scopes.values():
            plan = "\n".join(r[0] for r in run(scope, explain=True))
            self.assertIn(self.projections.index_name(self.store3.deployment, self.gen3), plan,
                          "the control must be the filtered HNSW scan, or it controls nothing")
            self.assertNotIn("Sort Key: ((p.embedding", plan)
        return run

    def query_near_p(self):
        return vf.f32([x + 0.001 for x in self.p])

    def test_index_path_latency_does_not_separate_readable_from_unreadable_neighbours(self):
        driver = self.driver(self.store3.deployment, candidates=CANDIDATES, exact_threshold=400)
        query = self.query_near_p()
        scopes = {"readable_neighbours": [self.crowd, self.b1], "unreadable_neighbours": [self.b1, self.b2]}
        for scope in scopes.values():
            path, refs = self.search(driver, self.gen3, query, scope)
            self.assertEqual((path, len(refs)), ("index", K))
            plans, _ = self.traced(driver, scope, self.gen3, query)
            self.assertEqual(self.candidate_source(plans["index"]),
                             [("Index Scan", self.projections.index_name(self.store3.deployment, self.gen3))],
                             "the timing gate must measure the HNSW-served index path")
        samples = self.timed(lambda scope: self.search(driver, self.gen3, query, scope), scopes)
        d, ratio = self.separation(samples)
        control_d, control_ratio = self.separation(self.timed(self.naive_runner(scopes), scopes))
        print("\nindex path: driver D=%.3f median ratio=%.3f; README control D=%.3f ratio=%.3f" % (d, ratio, control_d, control_ratio))
        self.assertGreaterEqual(control_d, CONTROL_D_MIN, "the control does not separate: the timing test has no power here")
        self.assertGreaterEqual(control_ratio, CONTROL_RATIO_MIN)
        self.assertLessEqual(d, TIMING_D_MAX)

    # ---- work census: the executed plans, row for row -------------------------------------------------------

    TRACE = (("auto_explain.log_min_duration", "0"), ("auto_explain.log_analyze", "on"), ("auto_explain.log_buffers", "on"),
             ("auto_explain.log_timing", "off"), ("auto_explain.log_nested_statements", "on"), ("auto_explain.log_format", "json"),
             ("auto_explain.log_level", "notice"), ("client_min_messages", "notice"))
    # How the census recognises each statement the function ran (its Query Text); the index check comes first.
    STATEMENT_MARKERS = (("index", "candidates AS MATERIALIZED"), ("exact", "authorized AS MATERIALIZED"),
                         ("count", "SELECT count(*) AS n FROM"))

    def traced(self, driver, scope, generation, vector):
        """({"count"|"exact"|"index": executed plan as JSON}, the rows the bound function returned): one call of
        rb_model.search_projections under the driver's pins, with auto_explain logging every nested statement it runs
        (ANALYZE, BUFFERS, no timing) as a NOTICE. The tracing superuser is bound to the driver's deployment."""
        self.bind(driver.deployment, self.tracer_login)
        params = driver.parameters(*self.vs.inputs(self.vs.VectorQuery(generation, tuple(vector)), scope, FILTER, K), K)
        notices = []

        def handler(diagnostic):
            notices.append(diagnostic.message_primary or "")
        self.tracer.add_notice_handler(handler)
        try:
            with self.tracer.transaction():
                for setting, value in tuple(driver.settings(3000).items()) + self.TRACE:
                    self.tracer.execute("SELECT set_config(%s,%s,true)", (setting, value))
                rows = self.tracer.execute(self.vs.SEARCH_SQL, params, prepare=False).fetchall()
        finally:
            self.tracer.remove_notice_handler(handler)
        plans = {}
        for message in notices:
            if "plan:" not in message:
                continue
            plan = json.loads(message.split("plan:", 1)[1])
            plan = plan[0] if isinstance(plan, list) else plan
            text = plan.get("Query Text", "")
            if "search_projections" in text or "set_config" in text:
                continue
            for kind, marker in self.STATEMENT_MARKERS:
                if marker in text:
                    self.assertNotIn(kind, plans, "one execution of each statement per call")
                    plans[kind] = plan
                    break
        return plans, rows

    @staticmethod
    def nodes(plan):
        out, stack = [], [(0, plan["Plan"])]
        while stack:
            depth, node = stack.pop()
            out.append((depth, node))
            stack.extend((depth + 1, child) for child in reversed(node.get("Plans", [])))
        return out

    def work(self, plan, blocks):
        """Per plan node: what ran and how many rows it handled; with `blocks`, also the pages each relation or
        index scan touched (scans only: an upper node's count includes its InitPlans', which several nodes share).
        The pages of the scope CTE (the lookup of the Compartment ids the caller passed, which sit on different
        pages for different scopes: the caller's own input) are left out of the page comparison; its rows are
        still compared."""
        signature = []

        def walk(node, depth, in_scope):
            in_scope = in_scope or node.get("Subplan Name") == "CTE scope"
            entry = [depth] + [node.get(key) for key in CENSUS_KEYS]
            if blocks:
                scan = node.get("Relation Name") is not None or node["Node Type"] == "Bitmap Index Scan"
                pages = node.get("Shared Hit Blocks", 0) + node.get("Shared Read Blocks", 0)
                if node["Node Type"] == "Bitmap Heap Scan":
                    pages -= sum(child.get("Shared Hit Blocks", 0) + child.get("Shared Read Blocks", 0)
                                 for child in node.get("Plans", []))
                entry.append(pages if scan and not in_scope else None)
            signature.append(tuple(entry))
            for child in node.get("Plans", []):
                walk(child, depth + 1, in_scope)

        walk(plan["Plan"], 0, False)
        return signature

    def index_census(self, driver, generation, vector, scopes, expected):
        """Compare the executed INDEX statement across scopes; return how the candidate CTE was served. The scopes
        of one census pass the same number of Compartment ids (the scope is the caller's own input, and the
        scope CTE's row count is compared with everything else)."""
        self.assertEqual(len({len(scope) for scope in scopes.values()}), 1, "scopes of one census must be the same size")
        census = {}
        for name, scope in scopes.items():
            got_path, refs = self.search(driver, generation, vector, scope)
            self.assertEqual(got_path, "index", name)
            if name in expected:
                self.assertEqual(len(refs), expected[name], name)
            self.traced(driver, scope, generation, vector)  # warm
            plans, rows = self.traced(driver, scope, generation, vector)
            self.assertEqual(sorted(plans), ["count", "index"], name)
            plan = plans["index"]
            census[name] = (self.work(plan, blocks=True), len(rows), plan)
            self.assertEqual(len(rows), K, "every index-path query returns `limit` rows on the wire")
            self.assertEqual({row[0] for row in rows}, {"index"})
            self.assertEqual(sum(row[2] is not None for row in rows), len(refs))
        baseline = next(iter(census.values()))
        for name in scopes:
            with self.subTest(statement="index", scope=name):
                self.assertEqual(census[name][:2], baseline[:2])
        return self.candidate_source(baseline[2])

    def candidate_source(self, plan):
        """How the executed plan served the candidate CTE: [(node type, index name or sort method)]; the full budget."""
        budget = [node for _, node in self.nodes(plan) if node.get("Subplan Name") == "CTE candidates"]
        self.assertEqual([node["Actual Rows"] for node in budget], [CANDIDATES], "the plan must deliver the full budget")
        return sorted({(n["Node Type"], n.get("Index Name") or n.get("Sort Method"))
                       for _, n in self.nodes({"Plan": budget[0]}) if n["Node Type"] in ("Index Scan", "Sort", "Seq Scan")})

    def index_used(self, node):
        """The index a relation node reads through: its own, or its Bitmap Index Scan child's."""
        if node["Node Type"] == "Bitmap Heap Scan":
            return next((child.get("Index Name") for _, child in self.nodes({"Plan": node})
                         if child["Node Type"] == "Bitmap Index Scan"), None)
        return node.get("Index Name")

    def test_work_census_the_executed_plans_do_not_depend_on_what_the_caller_may_read(self):
        # Index path: every node of the executed INDEX statement must handle the same rows in the same loops, touch
        # the same pages (the scope-id lookup aside), and the same number of rows must cross the wire, whatever share
        # of the candidates the caller may read. Three generations, because the planner serves the candidate CTE by size:
        # - the timing generation (about 15,200 rows, the HNSW index): three scopes over the same 1,000 candidates near
        #   P whose admitted share is about 70%, 25% and 0 (the last is the crowding case: the caller's 450 rows are
        #   all far away, nothing comes back);
        # - the main generation (about 30,000 rows, the HNSW index): two scopes of 100 Compartments;
        # - a small generation (3,200 rows), where the planner takes an exact top-N sort over the generation instead:
        #   three scopes whose admitted share is about 40%, 60% and 0.
        # Exact path: two scopes of 150 authorized rows, near P or far from it; the rows each node of the count and
        # the exact statement handles depend on the caller's own set only, so they must be equal too, and they reach
        # rows only through the caller's Compartments (heads by Compartment, projections by key).
        self.maxDiff = None
        timing = self.driver(self.store3.deployment, candidates=CANDIDATES, exact_threshold=400)
        near_p = self.query_near_p()
        hnsw = self.index_census(timing, self.gen3, near_p,
                                 {"readable_neighbours": [self.crowd, self.b1], "unreadable_neighbours": [self.b1, self.b2],
                                  "nothing_readable_nearby": [self.far_small, self.far_big]},
                                 {"readable_neighbours": K, "unreadable_neighbours": K, "nothing_readable_nearby": 0})
        self.assertEqual(hnsw, [("Index Scan", self.projections.index_name(self.store3.deployment, self.gen3))])
        large = self.index_census(self.driver(), self.gen, self.trap_vectors["trap/out"],
                                  {"first_hundred": self.comps[:100], "another_hundred": self.comps[500:600]}, {})
        self.assertEqual(large, [("Index Scan", self.projections.index_name(self.store.deployment, self.gen))])
        small = self.index_census(self.driver(self.store5.deployment, candidates=CANDIDATES, exact_threshold=300),
                                  self.gen5, vf.f32([x + 0.001 for x in self.q5]),
                                  {"readable_crowd": [self.s5_crowd, self.s5_far], "background": [self.s5_a, self.s5_b],
                                   "nothing_readable_nearby": [self.s5_far, self.s5_far2]},
                                  {"readable_crowd": K, "background": K, "nothing_readable_nearby": 0})
        self.assertIn("Sort", {node for node, _ in small})
        self.assertNotIn(self.projections.index_name(self.store5.deployment, self.gen5), {name for _, name in small})
        print("\nwork census: candidate CTE served by", hnsw, "(timing generation),", large, "(main generation) and",
              small, "(small generation)")
        census = {}
        for name, scope in {"readable_neighbours": [self.near_small], "unreadable_neighbours": [self.far_small]}.items():
            got_path, refs = self.search(timing, self.gen3, near_p, scope)
            self.assertEqual((got_path, len(refs)), ("exact", K), name)
            self.traced(timing, scope, self.gen3, near_p)  # warm
            plans, rows = self.traced(timing, scope, self.gen3, near_p)
            self.assertEqual(sorted(plans), ["count", "exact"], name)
            for statement in ("count", "exact"):
                census[(statement, name)] = (self.work(plans[statement], blocks=False), len(rows), plans[statement])
        for statement in ("count", "exact"):
            with self.subTest(statement=statement):
                self.assertEqual(census[(statement, "unreadable_neighbours")][:2], census[(statement, "readable_neighbours")][:2])
                for _, node in self.nodes(census[(statement, "readable_neighbours")][2]):
                    if node.get("Relation Name") is None:
                        continue
                    self.assertIn(node["Node Type"], ("Index Scan", "Index Only Scan", "Bitmap Heap Scan"), node["Relation Name"])
                    if node["Relation Name"] == "heads":
                        self.assertEqual(self.index_used(node), "heads_by_compartment")
                    if node["Relation Name"] == "projections":
                        self.assertEqual(self.index_used(node), "projections_pkey")

    def test_the_index_path_uses_the_generation_index_and_the_exact_path_does_not(self):
        exact, index = self.vs.statements(DIMS, "cosine")
        driver = self.driver()
        name = self.projections.index_name(self.store.deployment, self.gen)
        params = {"deployment": self.store.deployment, "generation": self.gen, "scope": self.comps[:100], "kinds": ["docs"],
                  "categories": None, "vector": vf.text(self.trap_vectors["trap/out"]), "limit": K, "cap": EXACT_THRESHOLD + 1,
                  "candidates": CANDIDATES, "index": "x"}
        with self.db.connect() as reader:   # the superuser: the statements as the bound function runs them (0016)
            with reader.transaction():
                for setting, value in driver.settings(3000).items():
                    reader.execute("SELECT set_config(%s,%s,true)", (setting, value))
                plans = {path: "\n".join(r[0] for r in reader.execute("EXPLAIN " + sql, params, prepare=False).fetchall())
                         for path, sql in (("index", index), ("exact", exact))}
                returned = reader.execute(index[:index.index(" judged AS MATERIALIZED")].rstrip(", ")
                                          + " SELECT count(*) FROM candidates", params, prepare=False).fetchone()[0]
        self.assertIn("Index Scan using " + name, plans["index"])
        self.assertNotIn(name, plans["exact"])
        self.assertEqual(returned, CANDIDATES, "the iterative scan must deliver the whole candidate budget")

    def test_exact_path_latency_does_not_separate_readable_from_unreadable_neighbours(self):
        driver = self.driver(self.store3.deployment, candidates=CANDIDATES, exact_threshold=400)
        query = self.query_near_p()
        scopes = {"readable_neighbours": [self.near_small], "unreadable_neighbours": [self.far_small]}
        for scope in scopes.values():
            path, refs = self.search(driver, self.gen3, query, scope)
            self.assertEqual((path, len(refs)), ("exact", K))
        d, ratio = self.separation(self.timed(lambda scope: self.search(driver, self.gen3, query, scope), scopes))
        print("\nexact path: driver D=%.3f median ratio=%.3f" % (d, ratio))
        self.assertLessEqual(d, TIMING_D_MAX)

    # ---- the per-generation index ---------------------------------------------------------------------

    def test_ensure_index_is_derived_from_the_generation_and_idempotent(self):
        name = self.projections.index_name(self.store.deployment, self.gen)
        self.assertEqual(self.store.ensure_index(self.gen), name)
        with self.owner.transaction():
            row = self.owner.execute(
                "SELECT am.amname, oc.opcname, pg_get_indexdef(i.indexrelid) FROM pg_index i JOIN pg_class ic ON ic.oid=i.indexrelid"
                " JOIN pg_am am ON am.oid=ic.relam JOIN pg_opclass oc ON oc.oid=i.indclass[0] WHERE ic.relname=%s", (name,)).fetchone()
        self.assertEqual(row[:2], ("hnsw", "vector_cosine_ops"))
        self.assertIn("::vector(64)", row[2])
        self.assertIn(self.gen, row[2])
        # Above 2,000 dimensions the index is halfvec; above 4,000 there is none; unknown generations are refused.
        for dims, metric, expected in ((2048, "euclidean", ("hnsw", "halfvec_l2_ops")), (32, "dot", ("hnsw", "vector_ip_ops"))):
            gid = self.store.generation(dims, metric)
            index = self.store.ensure_index(gid)
            with self.owner.transaction():
                got = self.owner.execute("SELECT am.amname, oc.opcname FROM pg_index i JOIN pg_class ic ON ic.oid=i.indexrelid"
                                         " JOIN pg_am am ON am.oid=ic.relam JOIN pg_opclass oc ON oc.oid=i.indclass[0]"
                                         " WHERE ic.relname=%s", (index,)).fetchone()
            self.assertEqual(got, expected)
        big = self.store.generation(4001)
        with self.assertRaisesRegex(Exception, "above 4000 dimensions"):
            self.store.ensure_index(big)
        with self.assertRaisesRegex(Exception, "unknown generation"):
            self.store.ensure_index(str(uuid.uuid4()))

    def test_migrate_verify_holds_every_runtime_index_to_the_shape_its_generation_derives(self):
        # The snapshot leaves the projection_hnsw_* indexes out of its digest; verify must still refuse, by name,
        # one that is not the index ensure_projection_index would build for its generation.
        from relaybrain.foundation.postgres import migration_runner as mr
        from relaybrain.foundation.postgres import migrations

        def verify():
            with self.db.login("relaybrain_migration_owner") as connection:
                return mr.Runner(connection).verify()

        top = max(migrations.REGISTRY)
        self.assertEqual(verify(), {"version": top, "verified": True})  # every real index of this database passes
        s = vf.Store(self.owner, 7)
        cosine, dot = s.generation(16), s.generation(16, "dot")
        name = self.projections.index_name(s.deployment, cosine)
        rogue = "projection_hnsw_" + "0" * 32

        def create(index, vtype="vector", dims=16, ops="vector_cosine_ops", options="m=16, ef_construction=64", generation=cosine):
            return (f"CREATE INDEX {index} ON rb_model.projections USING hnsw ((embedding::public.{vtype}({dims})) public.{ops})"
                    f" WITH ({options}) WHERE deployment_id='{s.deployment}'::uuid AND generation_id='{generation}'::uuid")

        cases = (("operator class", name, create(name, ops="vector_l2_ops"), "definition differs from its generation"),
                 ("expression", name, create(name, dims=8, ops="vector_cosine_ops"), "definition differs from its generation"),
                 ("type", name, create(name, vtype="halfvec", ops="halfvec_cosine_ops"), "definition differs from its generation"),
                 ("predicate", name, create(name, generation=dot), "definition differs from its generation"),
                 ("build options", name, create(name, options="m=8, ef_construction=64"), "definition differs from its generation"),
                 ("no generation", rogue, create(rogue), "no generation derives this name"))
        for case, index, statement, fault in cases:
            with self.subTest(case=case):
                with self.owner.transaction():
                    self.owner.execute(statement)
                try:
                    with self.assertRaisesRegex(mr.SchemaMismatch, re.escape(f"rb_model.{index} ({fault})")):
                        verify()
                finally:
                    with self.owner.transaction():
                        self.owner.execute(f"DROP INDEX rb_model.{index}")
        self.assertEqual(s.ensure_index(cosine), name)  # the derived index itself passes
        self.assertEqual(s.ensure_index(dot), self.projections.index_name(s.deployment, dot))
        self.assertEqual(verify(), {"version": top, "verified": True})

    def test_a_halfvec_generation_answers_with_full_precision_order(self):
        s = vf.Store(self.owner, 4)
        gid = s.generation(2048)
        comp = s.compartment()
        rnd = random.Random(4)
        s.load(gid, [("half/%03d" % i, comp, [vf.f32(vf.unit(rnd, 2048))], {}) for i in range(200)])
        s.ensure_index(gid)
        s.activate(gid)
        s.analyze()
        raw = vf.raw_rows(self.owner, s.deployment, gid)
        driver = self.driver(s.deployment, candidates=100, exact_threshold=0)
        for _ in range(5):
            query = vf.f32(vf.unit(rnd, 2048))
            path, refs = self.search(driver, gid, query, [comp])
            truth, best = vf.brute_force(vf.allowed_vectors(raw, [comp], ["docs"]), query, K)
            self.assertEqual(path, "index")
            self.assertEqual(refs, [r for _, r in truth])

    # ---- refusals ---------------------------------------------------------------------------------------

    def test_the_driver_refuses_what_it_cannot_answer_exactly(self):
        from relaybrain.foundation.postgres.protocols import AuthorityUnavailable
        driver = self.driver()
        vector = self.trap_vectors["trap/out"]
        with self.assertRaisesRegex(AuthorityUnavailable, "not the active generation"):
            self.search(driver, self.gen_other, vector, [self.c_in])
        with self.assertRaisesRegex(AuthorityUnavailable, "dimensions differ"):
            self.search(driver, self.gen, vector[:32], [self.c_in])
        with self.assertRaisesRegex(AuthorityUnavailable, "scope bound"):
            self.search(driver, self.gen, vector, [str(uuid.uuid4()) for _ in range(1025)])
        self.assertEqual(self.search(driver, self.gen, vector, []), ("none", []))
        self.assertEqual(self.search(driver, self.gen, vector, [str(uuid.uuid4())]), ("empty", []))
        for bad in ((float("nan"),) * DIMS, (0.0,) * DIMS, ("1",) * DIMS, (True,) * DIMS, ()):
            with self.assertRaises(ValueError):
                self.search(driver, self.gen, bad, [self.c_in])
        # A generation without its index is refused rather than answered by a silent full scan.
        s = vf.Store(self.owner, 5)
        gid = s.generation(DIMS)
        comp = s.compartment()
        s.load(gid, [("noindex/0", comp, [vector], {})])
        s.activate(gid)
        with self.assertRaisesRegex(AuthorityUnavailable, "index missing"):
            self.search(self.driver(s.deployment), gid, vector, [comp])

    # ---- writer side: stage, guard, roles -----------------------------------------------------------------

    def test_the_writer_stages_projections_idempotently_and_the_guard_refuses_mismatches(self):
        from relaybrain.foundation.postgres import chunks, revisions
        from relaybrain.foundation.postgres.protocols import IncompatibleGeneration, ProjectionConflict
        from relaybrain.foundation.postgres.transaction_bridge import SETUP, _Transaction
        from relaybrain.foundation.postgres import vector_artifacts
        s = vf.Store(self.owner, 6)
        gid = s.generation(8)
        comp = s.compartment()
        # A published head and its revision, then a chunk, its artifact and the projection, through the adapters.
        s.load(gid, [("w/seed", comp, [], {})])
        rid = str(uuid.UUID(hex=vf.h("revision", 6, "w/seed", 1)[:32]))
        vector = vf.f32([0.5, -1.0, 2.0, 0.25, 1.0, -0.5, 0.75, 3.0])

        def tx(connection, body):
            with connection.transaction():
                cursor = connection.cursor()
                for statement in SETUP:
                    cursor.execute(statement)
                return body(_Transaction(cursor))

        with self.db.login("relaybrain_ingest") as writer:
            ref = tx(writer, lambda t: revisions.get(t, s.deployment, rid))
            self.assertEqual(ref.ref, "w/seed")
            content_hash = vf.h("w-chunk")
            tx(writer, lambda t: chunks.stage(t, s.deployment, rid, gid, [{"ordinal": 0, "content_hash": content_hash,
                                                                            "context_hash": vf.h("w-context"),
                                                                            "offsets": {"start": 0, "end": 10}}]))
            from relaybrain.foundation.postgres import cas
            from relaybrain.foundation.vector_codec import vector_checksum
            tx(writer, lambda t: cas.ensure_object(t, vector_checksum(vector), 40, None))
            tx(writer, lambda t: vector_artifacts.record(t, s.deployment, s.fingerprints[gid], content_hash, vector, 8))
            first = tx(writer, lambda t: self.projections.stage(t, s.deployment, gid, rid, 0, vector))
            again = tx(writer, lambda t: self.projections.stage(t, s.deployment, gid, rid, 0, list(vector)))
            self.assertEqual((first.created, again.created), (True, False))
            with self.assertRaises(ProjectionConflict):
                tx(writer, lambda t: self.projections.stage(t, s.deployment, gid, rid, 0, [x + 1 for x in vector]))
            with self.assertRaises(IncompatibleGeneration):
                tx(writer, lambda t: self.projections.stage(t, s.deployment, gid, rid, 0, vector[:7]))
            self.assertTrue(tx(writer, lambda t: self.projections.ensure_index(t, s.deployment, gid)).startswith("projection_hnsw_"))
            # Direct writes the guard and the grants refuse, whoever holds the pen.
            errors = pg_live.psycopg_module().errors
            for statement, error in (
                    ("UPDATE rb_model.projections SET ordinal=0 WHERE deployment_id=%s", errors.InsufficientPrivilege),
                    ("DELETE FROM rb_model.projections WHERE deployment_id=%s", errors.InsufficientPrivilege),
                    ("CREATE INDEX n2_probe ON rb_model.projections(ordinal) WHERE deployment_id=%s", errors.InsufficientPrivilege)):
                with self.subTest(statement=statement):
                    with self.assertRaises(error):
                        with writer.transaction():
                            writer.execute(statement.replace("%s", "'" + s.deployment + "'"))
        errors = pg_live.psycopg_module().errors
        with self.owner.transaction():
            row = self.owner.execute("SELECT embedding_fingerprint, input_hash, embedding::text FROM rb_model.projections"
                                     " WHERE deployment_id=%s", (s.deployment,)).fetchone()
        for column, value, message in (("embedding_fingerprint", "0" * 64, "fingerprint differs"),
                                       ("embedding", "[1,2,3]", "dimensions differ")):
            with self.subTest(guard=column):
                values = dict(zip(("embedding_fingerprint", "input_hash", "embedding"), row), **{column: value})
                with self.assertRaisesRegex(errors.CheckViolation, message):
                    with self.owner.transaction():
                        self.owner.execute("INSERT INTO rb_model.projections(deployment_id,generation_id,revision_id,ordinal,"
                                           "embedding_fingerprint,input_hash,embedding) VALUES(%s,%s,%s,1,%s,%s,%s::public.vector)",
                                           (s.deployment, gid, rid, values["embedding_fingerprint"], values["input_hash"], values["embedding"]))
        with self.assertRaisesRegex(errors.CheckViolation, "immutable"):
            with self.owner.transaction():
                self.owner.execute("UPDATE rb_model.projections SET created_at=created_at WHERE deployment_id=%s", (s.deployment,))

    def test_only_the_bound_function_reads_authority(self):
        # 0016: the store reader lost the authority columns (provision-store.sql); the native login reads no table and
        # reaches the rows only through rb_model.search_projections, owned by relaybrain_vector_owner.
        exact, index = self.vs.statements(DIMS, "cosine")
        params = {"deployment": self.store.deployment, "generation": self.gen, "scope": [self.c_in], "kinds": ["docs"],
                  "categories": None, "vector": vf.text(self.trap_vectors["trap/out"]), "limit": K, "cap": 2, "candidates": 50,
                  "index": "rb_model.x"}
        errors = pg_live.psycopg_module().errors
        with self.db.login("relaybrain_store_reader") as reader, self.db.login("relaybrain_ingest") as writer, \
                self.db.login(NATIVE) as native:
            for name, sql in (("head", self.vs.HEAD_SQL), ("count", self.vs.COUNT_SQL), ("exact", exact), ("index", index)):
                for login, connection in (("native", native), ("reader", reader), ("writer", writer)):
                    allowed = name == "head" and login != "native"   # the store tables of the head lookup only
                    with self.subTest(statement=name, login=login, allowed=allowed):
                        if allowed:
                            with connection.transaction():
                                connection.execute("EXPLAIN " + sql, params, prepare=False)
                        else:
                            with self.assertRaises(errors.InsufficientPrivilege):
                                with connection.transaction():
                                    connection.execute("EXPLAIN " + sql, params, prepare=False)
            for login, connection, statements in (
                    ("reader", reader, ("SELECT ref, tombstoned FROM rb_publication.heads", "SELECT state FROM rb_authority.compartments",
                                        "SELECT title FROM rb_publication.heads", "SELECT * FROM rb_authority.compartment_grants",
                                        "SELECT * FROM rb_authority.deployments", "SELECT * FROM rb_access.native_logins",
                                        "INSERT INTO rb_model.projections DEFAULT VALUES",
                                        "SELECT rb_model.ensure_projection_index(gen_random_uuid(), gen_random_uuid())",
                                        "SELECT * FROM rb_model.search_projections(NULL,NULL,NULL,NULL,NULL,NULL,NULL,1,25,0,1)")),
                    ("native", native, ("SELECT count(*) FROM rb_model.projections", "SELECT count(*) FROM rb_content.revisions",
                                        "SELECT ref FROM rb_publication.heads", "SELECT state FROM rb_authority.compartments",
                                        "SELECT * FROM rb_access.native_logins", "SELECT * FROM rb_model.generation_heads"))):
                for statement in statements:
                    with self.subTest(login=login, denied=statement):
                        with self.assertRaises(errors.InsufficientPrivilege):
                            with connection.transaction():
                                connection.execute(statement)
        with self.owner.transaction():
            owner, definer, config = self.owner.execute(
                "SELECT pg_get_userbyid(proowner), prosecdef, proconfig FROM pg_proc"
                " WHERE oid='rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)'::regprocedure"
            ).fetchone()
            executors = [r[0] for r in self.owner.execute(
                "SELECT rolname FROM pg_roles WHERE rolname ~ '^relaybrain_' AND has_function_privilege(rolname,"
                " 'rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)','EXECUTE')"
                " ORDER BY 1").fetchall()]
        self.assertEqual((owner, definer, config), ("relaybrain_vector_owner", True, ["search_path=pg_catalog"]))
        self.assertEqual(executors, [NATIVE, "relaybrain_vector_owner"])

    def path_calls(self):
        """(path, parameters) of one bound call per path at the main deployment: exact (one Compartment, 20 rows) and
        index (100 Compartments, the exact path switched off)."""
        out = []
        for path, scope, threshold in (("exact", [self.comps[0]], EXACT_THRESHOLD), ("index", self.comps[:100], 0)):
            driver = self.driver(exact_threshold=threshold)
            out.append((path, driver.parameters(*self.vs.inputs(self.vs.VectorQuery(self.gen, tuple(self.centers[0])),
                                                                 scope, FILTER, K), K)))
        return out

    def test_the_function_owner_holds_exactly_the_columns_it_reads(self):
        # provision-store-capabilities.sql gives relaybrain_vector_owner column privileges only. OUTSIDE ANCHOR, the
        # catalog: no table-level SELECT on any relation of the store schemas, and the columns it may read. Then each
        # of them is NECESSARY: revoked alone, in a transaction that is rolled back, the bound search is refused on both
        # paths; the control (no revoke) answers on both. Sufficiency is every other test of this suite.
        errors = pg_live.psycopg_module().errors
        with self.owner.transaction():
            relations = [r[0] for r in self.owner.execute(
                "SELECT c.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace"
                " WHERE n.nspname LIKE 'rb\\_%' AND c.relkind IN ('r','p','v','m') ORDER BY 1").fetchall()]
            table_level = [r for r in relations if self.owner.execute(
                "SELECT has_table_privilege('relaybrain_vector_owner',%s,'SELECT')", (r,)).fetchone()[0]]
            held = [tuple(r) for r in self.owner.execute(
                "SELECT c.oid::regclass::text, a.attname::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace"
                " JOIN pg_attribute a ON a.attrelid=c.oid WHERE n.nspname LIKE 'rb\\_%' AND c.relkind IN ('r','p','v','m')"
                " AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege('relaybrain_vector_owner',c.oid,a.attnum,'SELECT')"
                " ORDER BY 1, 2").fetchall()]
        self.assertEqual(table_level, [])
        self.assertEqual(sorted({t for t, _ in held}), sorted(
            ["rb_access.native_logins", "rb_authority.compartments", "rb_content.revisions", "rb_model.generation_heads",
             "rb_model.processing_generations", "rb_model.projections", "rb_publication.heads"]))
        calls = self.path_calls()
        self.bind(self.store.deployment, self.tracer_login)
        for path, params in calls:                                  # control: both paths answer as the bound session
            with self.tracer.transaction():
                rows = self.tracer.execute(self.vs.SEARCH_SQL, params, prepare=False).fetchall()
            self.assertEqual({row[0] for row in rows}, {path})
            self.assertTrue(any(row[2] for row in rows), path)
        for table, column in held:
            for path, params in calls:
                with self.subTest(table=table, column=column, path=path):
                    with self.assertRaises(errors.InsufficientPrivilege):
                        with self.tracer.transaction():
                            self.tracer.execute('REVOKE SELECT("%s") ON %s FROM relaybrain_vector_owner' % (column, table))
                            self.tracer.execute(self.vs.SEARCH_SQL, params, prepare=False).fetchall()
        with self.owner.transaction():                              # every revoke was rolled back
            self.assertTrue(all(self.owner.execute("SELECT has_column_privilege('relaybrain_vector_owner',%s,%s,'SELECT')",
                                                   (table, column)).fetchone()[0] for table, column in held))

    def test_the_function_settings_last_until_the_end_of_the_callers_transaction(self):
        # rb_model.search_projections sets its planner pins and HNSW settings with set_config(..., true): they hold for
        # the REST OF THE CALLER'S TRANSACTION (not only the call) and are back at their reset values in the next one.
        # N3 must therefore end the transaction after the call (as VectorDriver does) or expect them (vector-projections.md).
        names = ("plan_cache_mode", "enable_seqscan", "jit", "hnsw.ef_search", "hnsw.iterative_scan", "hnsw.max_scan_tuples")
        expected = ("force_custom_plan", "off", "off", "77", "relaxed_order", str(max(20000, 10 * CANDIDATES)))
        path, params = self.path_calls()[0]
        params = dict(params, ef_search=77)
        read = "SELECT " + ",".join("current_setting(%s, true)" for _ in names)
        self.bind(self.store.deployment)
        with self.db.login(NATIVE) as native:
            with native.transaction():
                self.assertEqual(native.execute(self.vs.SEARCH_SQL, params, prepare=False).fetchall()[0][0], path)
                self.assertEqual(native.execute(read, names).fetchone(), expected)     # after the call, same transaction
            with native.transaction():
                after = native.execute(read, names).fetchone()
                reset = tuple(native.execute("SELECT reset_val FROM pg_settings WHERE name=%s", (n,)).fetchone()[0] for n in names)
        self.assertEqual(after, reset)
        self.assertNotEqual(after, expected)

    def test_a_native_login_bound_to_one_deployment_never_reads_another_deployments_projections(self):
        # The owner's ruling before N3: the vector search reads authority only through the deployment-bound function. Deployment B's
        # trap is B's nearest row (outside anchor); the native login, bound to deployment A, asks for B.
        from relaybrain.foundation.postgres.protocols import AuthorityUnavailable
        errors = pg_live.psycopg_module().errors
        trap = "trap/other-deployment"
        vector = self.trap_vectors[trap]
        distance, nearest = self.anchor_rank(self.raw2, trap, vector)
        self.assertEqual(nearest, trap, "the anchor must see B's trap as B's nearest row (the test is armed)")
        self.assertLess(distance, 1e-6)
        a, b = self.store.deployment, self.store2.deployment
        chain_a, chain_b = vf.chain_of(a), vf.chain_of(b)
        query = self.vs.VectorQuery(self.gen2, tuple(vector))
        # Another login is bound to B, so a binding check that ignored session_user would find a binding for B.
        self.bind(b, OTHER_LOGIN)
        # Control: bound to B, the native login reads B's trap on both paths (the refusals below are not an empty answer).
        self.bind(b)
        for threshold, path in ((EXACT_THRESHOLD, "exact"), (0, "index")):
            driver = self.vs.VectorDriver(b, self.pool, chain=chain_b, candidates=CANDIDATES, exact_threshold=threshold)
            got = driver.search(query, [self.c_other_deployment], FILTER, K, deadline())
            self.assertEqual((got[0], got[1][:1]), (path, [trap]), "control")
        # Bound to A from here on.
        self.bind(a)
        for chain_name, chain in (("A's chain", chain_a), ("B's chain", chain_b)):
            for threshold, path in ((EXACT_THRESHOLD, "exact"), (0, "index")):
                driver = self.vs.VectorDriver(b, self.pool, chain=chain, candidates=CANDIDATES, exact_threshold=threshold)
                with self.subTest(asks_for="B", chain=chain_name, path=path):
                    with self.assertRaises(AuthorityUnavailable) as caught:
                        driver.search(query, [self.c_other_deployment], FILTER, K, deadline())
                    self.assertEqual(str(caught.exception), "vector unavailable")
        # The function itself refuses before it reads anything (42501), for both chains; an unbound chain for A too.
        params = self.driver(b).parameters(self.gen2, vf.f32(vector), [self.c_other_deployment], ["docs"], ["topic:general"], K)
        with self.db.login(NATIVE) as native:
            for chain_name, deployment, chain in (("B with A's chain", b, chain_a), ("B with B's chain", b, chain_b),
                                                  ("A with an unbound chain", a, str(uuid.uuid4()))):
                with self.subTest(function=chain_name):
                    with self.assertRaises(errors.InsufficientPrivilege):
                        with native.transaction():
                            native.execute(self.vs.SEARCH_SQL, dict(params, deployment=deployment, chain=chain), prepare=False)
        # Bound to A, with B's Compartment passed in A's scope and the query at B's trap: nothing of B, on both paths.
        small = [self.c_other_deployment, self.c_in]
        for scope, path in ((small, "exact"), (small + self.comps[:100], "index")):
            driver = self.vs.VectorDriver(a, self.pool, chain=chain_a, candidates=CANDIDATES, exact_threshold=EXACT_THRESHOLD)
            got_path, refs = driver.search(self.vs.VectorQuery(self.gen, tuple(vector)), scope, FILTER, K, deadline())
            with self.subTest(asks_for="A", scope="B's Compartment and A's", path=path):
                self.assertEqual(got_path, path)
                self.assertTrue(refs, "an empty answer proves nothing")
                self.assertNotIn(trap, refs)
                allowed = {r for r, _ in vf.allowed_vectors(self.raw, scope, FILTER["kinds"], FILTER["categories"])}
                self.assertTrue(set(refs) <= allowed, sorted(set(refs) - allowed))

    def test_require_extension_reads_the_installed_pgvector(self):
        from relaybrain.foundation.postgres.transaction_bridge import _Transaction
        with self.db.login("relaybrain_store_reader") as reader:
            with reader.transaction():
                cursor = reader.cursor()
                version = self.projections.require_extension(_Transaction(cursor))
        self.assertGreaterEqual(version, (0, 8, 0))


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class ProjectionPrerequisiteLive(unittest.TestCase):
    def test_0013_refuses_without_the_vector_extension_and_names_the_provisioning_file(self):
        from relaybrain.foundation.postgres import migration_runner as mr
        db = pg_live.DisposableDatabase("rb_novector_", vector=False)
        self.addCleanup(db.drop)
        with db.connect() as connection:
            mr.Runner(connection).upgrade(12)
            with self.assertRaisesRegex(mr.MigrationFailed, "0013_projections") as caught:
                mr.Runner(connection).upgrade()
            self.assertIn("provision-vector.sql", str(caught.exception.__cause__ or caught.exception))
            self.assertEqual(mr.Runner(connection).status()["version"], 12)
            with connection.transaction():
                self.assertIsNone(connection.execute("SELECT to_regclass('rb_model.projections')").fetchone()[0])


if __name__ == "__main__":
    unittest.main()
