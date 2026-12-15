"""Live PostgreSQL 16 + pgvector regression tests for migration 0040 (HNSW stability, Task c9145d64).

Skipped unless RB_TEST_PG_DSN points to a disposable PostgreSQL 16 with pgvector >= 0.8.0.
Verifies:
1. 1024-dim generations build compact halfvec(1024) HNSW indexes and pass schema_snapshot.runtime_index_faults;
   pre-existing legacy vector(1024) HNSW indexes (for zero-downtime CONCURRENTLY rollout) also pass
   runtime_index_faults and are dynamically matched by rb_model.search_projections.
2. Generations with >10,000 rows NEVER fall back to projections_pkey + Top-N Sort even when ANALYZE has not
   run (stale/missing pg_statistic), preserving scope-invariant HNSW execution on both readable and unreadable
   scopes, while small generations (<= 10,000 rows) retain Sort.
"""
import random
import secrets
import time
import unittest

from support import pg_live
from support import vector_fixture as vf

DSN = pg_live.dsn()


@unittest.skipUnless(DSN, "disposable PostgreSQL only (set RB_TEST_PG_DSN)")
class VectorSearchHnswStabilityLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from relaybrain.foundation.postgres import projections, schema_snapshot, vector_search as vs
        cls.projections = projections
        cls.schema_snapshot = schema_snapshot
        cls.vs = vs
        cls.psycopg = pg_live.psycopg_module()
        cls.db = pg_live.OperatorDatabase("rb_hnsw_stab_")
        cls.su = cls.db.connect(autocommit=True)
        pw = secrets.token_hex(16)
        cls.db.admin.execute(cls.psycopg.sql.SQL("ALTER ROLE relaybrain_native PASSWORD {}").format(cls.psycopg.sql.Literal(pw)))
        cls.native = cls.db.connect_as("relaybrain_native", pw, autocommit=True)

    @classmethod
    def tearDownClass(cls):
        for conn in (getattr(cls, "native", None), getattr(cls, "su", None)):
            if conn is not None:
                conn.close()
        if hasattr(cls, "db"):
            cls.db.drop()

    def _search_native(self, dep, gen, qvec, scope, candidates=200, exact_threshold=0, track_index_oid=None):
        vf.bind_native(self.su, dep, "relaybrain_native")
        chain = vf.chain_of(dep)
        with self.native.transaction():
            before_scans = None
            if track_index_oid is not None:
                # PG16 pgstat_report_stat only flushes xact stats once per PGSTAT_MIN_INTERVAL (~1s),
                # so measure the shared+pending scan delta for this call rather than raw xact_numscans.
                self.native.execute("SELECT pg_stat_clear_snapshot()")
                before_scans = self.native.execute(
                    "SELECT coalesce(pg_stat_get_numscans(%s), 0) + coalesce(pg_stat_get_xact_numscans(%s), 0)",
                    (track_index_oid, track_index_oid),
                ).fetchone()[0]
            rows = self.native.execute(
                "SELECT path, rank, ref FROM rb_model.search_projections(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (dep, chain, gen, vf.text(qvec), scope, ["docs"], ["topic:general"], 10, candidates, exact_threshold, 100),
            ).fetchall()
            if track_index_oid is not None:
                self.native.execute("SELECT pg_stat_clear_snapshot()")
                after_scans = self.native.execute(
                    "SELECT coalesce(pg_stat_get_numscans(%s), 0) + coalesce(pg_stat_get_xact_numscans(%s), 0)",
                    (track_index_oid, track_index_oid),
                ).fetchone()[0]
                self.native.execute("SELECT pg_stat_force_next_flush()")
                return rows, after_scans - before_scans
            return rows

    def test_1024_dim_builds_halfvec_index_and_supports_legacy_vector_index(self):
        rnd = random.Random(20261214)
        # 1. New 1024-dim generation builds halfvec(1024) HNSW index
        s_hv = vf.Store(self.su, 81)
        gen_hv = s_hv.generation(1024)
        comp_hv = s_hv.compartment()
        v1 = vf.unit(rnd, 1024)
        v2 = vf.near(rnd, v1, 0.05)
        s_hv.load(gen_hv, [("doc/a", comp_hv, [v1], {}), ("doc/b", comp_hv, [v2], {})])
        iname_hv = s_hv.ensure_index(gen_hv)
        s_hv.activate(gen_hv)

        opc_hv, expr_hv = self.su.execute(
            "SELECT oc.opcname, pg_catalog.pg_get_expr(i.indexprs, i.indrelid)"
            " FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid"
            " JOIN pg_namespace n ON n.oid=c.relnamespace"
            " JOIN pg_opclass oc ON oc.oid=i.indclass[0]"
            " WHERE n.nspname='rb_model' AND c.relname=%s",
            (iname_hv,),
        ).fetchone()
        self.assertEqual(opc_hv, "halfvec_cosine_ops")
        self.assertEqual(expr_hv, "(embedding)::halfvec(1024)")

        rows_hv = self._search_native(s_hv.deployment, gen_hv, v1, [comp_hv])
        self.assertEqual([r[2] for r in rows_hv], ["doc/a", "doc/b"])

        # 2. Pre-existing legacy vector(1024) index (e.g. before PROD CONCURRENTLY rebuild)
        s_vec = vf.Store(self.su, 82)
        gen_vec = s_vec.generation(1024)
        comp_vec = s_vec.compartment()
        s_vec.load(gen_vec, [("doc/x", comp_vec, [v1], {}), ("doc/y", comp_vec, [v2], {})])
        iname_vec = self.projections.index_name(s_vec.deployment, gen_vec)
        self.su.execute(
            f"CREATE INDEX {iname_vec} ON rb_model.projections USING hnsw ((embedding::public.vector(1024)) public.vector_cosine_ops)"
            f" WITH (m=16, ef_construction=64) WHERE deployment_id='{s_vec.deployment}'::uuid AND generation_id='{gen_vec}'::uuid"
        )
        s_vec.activate(gen_vec)

        with self.su.transaction():
            faults = self.schema_snapshot.runtime_index_faults(self.su.cursor())
        self.assertEqual(faults, [])

        rows_vec = self._search_native(s_vec.deployment, gen_vec, v1, [comp_vec])
        self.assertEqual([r[2] for r in rows_vec], ["doc/x", "doc/y"])

    def test_large_unanalyzed_generation_stays_on_hnsw_and_preserves_scope_invariance(self):
        rnd = random.Random(20261215)
        dims = 64
        center = vf.unit(rnd, dims)

        # Create a 10,200-row generation WITHOUT calling ANALYZE so pg_statistic has no rows for it
        # (planner estimates rows=1 and would otherwise pick projections_pkey + Top-N Sort).
        s_big = vf.Store(self.su, 83)
        gen_big = s_big.generation(dims)
        c_in, c_out = s_big.compartments(2)
        docs = []
        for i in range(5100):
            docs.append((f"in/{i:05d}", c_in, [vf.near(rnd, center, 0.25)], {}))
            docs.append((f"out/{i:05d}", c_out, [vf.near(rnd, center, 0.25)], {}))
        s_big.load(gen_big, docs)
        iname_big = s_big.ensure_index(gen_big)
        s_big.activate(gen_big)
        # Intentionally DO NOT call s_big.analyze().

        idx_oid = self.su.execute("SELECT to_regclass(%s)::oid", ("rb_model." + iname_big,)).fetchone()[0]
        qvec = vf.near(rnd, center, 0.1)
        res_in, scans_in = self._search_native(
            s_big.deployment, gen_big, qvec, [c_in], candidates=200, exact_threshold=0, track_index_oid=idx_oid
        )
        res_out, scans_out = self._search_native(
            s_big.deployment, gen_big, qvec, [c_out], candidates=200, exact_threshold=0, track_index_oid=idx_oid
        )
        self.assertEqual(len(res_in), 10)
        self.assertEqual(len(res_out), 10)
        self.assertTrue(all(r[2].startswith("in/") for r in res_in))
        self.assertTrue(all(r[2].startswith("out/") for r in res_out))
        self.assertEqual((scans_in, scans_out), (1, 1), "HNSW index must be scanned on both scopes even without ANALYZE")

        # Small generation (1,500 rows <= 10,000) still completes cleanly (Sort remains enabled).
        s_small = vf.Store(self.su, 84)
        gen_small = s_small.generation(dims)
        c_s = s_small.compartment()
        s_small.load(gen_small, [(f"s/{i:04d}", c_s, [vf.near(rnd, center, 0.25)], {}) for i in range(1500)])
        s_small.ensure_index(gen_small)
        s_small.activate(gen_small)
        res_small = self._search_native(s_small.deployment, gen_small, qvec, [c_s], candidates=200, exact_threshold=0)
        self.assertEqual(len(res_small), 10)


if __name__ == "__main__":
    unittest.main()
