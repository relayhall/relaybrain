"""Pure checks of the N2 vector driver, the projection adapter, 0013, and the bound vector search of 0016 (no database;
live: test_vector_search_live.py)."""
import hashlib
import re
import struct
import time
import unittest
import uuid
from pathlib import Path

from relaybrain.foundation.postgres import projections, schema_snapshot, vector_search as vs
from relaybrain.foundation.postgres.protocols import (AuthorityUnavailable, IncompatibleGeneration, ProjectionConflict,
                                                      ProjectionUnavailable)
from relaybrain.foundation.vector_codec import vector_checksum

SQL = Path(__file__).resolve().parent.parent / "src" / "relaybrain" / "foundation" / "postgres" / "sql"
MIGRATION = (SQL / "0013_projections.sql").read_text("utf-8")
_BOUND_SQL = (SQL / "0040_vector_search_hnsw_stability.sql").read_text("utf-8")
BOUND = _BOUND_SQL[_BOUND_SQL.index("CREATE OR REPLACE FUNCTION rb_model.search_projections"):]
LEXICAL_0008 = (SQL / "0008_lexical_capability.sql").read_text("utf-8")
GEN = str(uuid.UUID(int=7))
DEP = str(uuid.UUID(int=9))
REV = str(uuid.UUID(int=11))
FILTER = {"version": 2, "kinds": ["docs"]}


def query(vector=(1.0, 0.5, -0.25), generation=GEN):
    return vs.VectorQuery(generation, tuple(vector))


class Inputs(unittest.TestCase):
    def test_a_valid_query_is_normalized(self):
        generation, vector, scope, kinds, categories = vs.inputs(query(), [str(uuid.UUID(int=2)), str(uuid.UUID(int=1))], FILTER, 10)
        self.assertEqual(generation, GEN)
        self.assertEqual(vector, (1.0, 0.5, -0.25))
        self.assertEqual(scope, sorted([str(uuid.UUID(int=1)), str(uuid.UUID(int=2))]))
        self.assertEqual((kinds, categories), (["docs"], None))

    def test_refusals_before_any_sql(self):
        bad = [
            (("not a query",), ValueError), ((query(generation="x"),), ValueError),
            ((query(vector=(float("nan"), 1.0)),), ValueError), ((query(vector=(float("inf"), 1.0)),), ValueError),
            ((query(vector=(0.0, 0.0)),), ValueError), ((query(vector=(True, 1.0)),), ValueError),
            ((query(vector=("1", 1.0)),), ValueError), ((query(vector=()),), ValueError),
            ((query(vector=(1.0,) * 4001),), ValueError), ((query(vector=(1e39, 1.0)),), ValueError),
        ]
        for (q,), error in bad:
            with self.subTest(q=str(q)[:40]):
                with self.assertRaises(error):
                    vs.inputs(q, [], FILTER, 10)
        for limit in (0, 26, True, 1.0):
            with self.assertRaises(ValueError):
                vs.inputs(query(), [], FILTER, limit)
        with self.assertRaisesRegex(AuthorityUnavailable, "scope bound"):
            vs.inputs(query(), [str(uuid.uuid4()) for _ in range(1025)], FILTER, 10)
        with self.assertRaises(ValueError):
            vs.inputs(query(), ["not-a-uuid"], FILTER, 10)
        with self.assertRaises(ValueError):
            vs.inputs(query(), [], {"version": 2, "kinds": ["docs", "docs"]}, 10)


class Statements(unittest.TestCase):
    def test_dimensions_and_metric_come_from_the_generation(self):
        exact, index = vs.statements(64, "cosine")
        self.assertIn("public.vector(64) OPERATOR(public.<=>) %(vector)s::public.vector(64)", exact)
        self.assertIn("ORDER BY p.embedding::public.vector(64) OPERATOR(public.<=>)", index)
        _, index = vs.statements(2048, "euclidean")
        self.assertIn("ORDER BY p.embedding::public.halfvec(2048) OPERATOR(public.<->) %(vector)s::public.halfvec(2048)", index)
        # the candidates' distance (the re-sort key) is full precision even for a halfvec index
        self.assertIn("SELECT p.revision_id, p.embedding::public.vector(2048) OPERATOR(public.<->)", index)
        self.assertIn("OPERATOR(public.<#>)", vs.statements(8, "dot")[0])
        with self.assertRaises(AuthorityUnavailable):
            vs.statements(8, "manhattan")
        for dims in (0, 4001, True):
            with self.assertRaises(IncompatibleGeneration):
                vs.statements(dims, "cosine")

    def test_every_statement_applies_the_authorization_in_the_same_statement(self):
        exact, index = vs.statements(64, "cosine")
        for name, sql in (("count", vs.COUNT_SQL), ("exact", exact), ("index", index)):
            with self.subTest(statement=name):
                for clause in ("rb_authority.compartments c", "c.deployment_id=%(deployment)s", "c.state='active'",
                               "c.id=ANY(%(scope)s::uuid[])", "rb_publication.heads h", "NOT h.tombstoned",
                               "h.compartment_id IN (SELECT id FROM scope)", "h.kind=ANY(%(kinds)s::text[])",
                               "h.category=ANY(%(categories)s::text[])", "%(generation)s"):
                    self.assertIn(clause, sql)
                for column in ("publication_version", "content_sha256"):
                    self.assertRegex(sql, r"\b(h\.{0}=r\.{0}|r\.{0}=h\.{0})\b".format(column))

    def test_the_index_path_fetches_a_fixed_candidate_budget_and_judges_all_of_it(self):
        _, index = vs.statements(64, "cosine")
        candidates = index[index.index("candidates AS MATERIALIZED ("):index.index("judged AS MATERIALIZED")]
        self.assertNotIn("heads", candidates)
        self.assertNotIn("compartment", candidates)
        self.assertTrue(candidates.rstrip(", ").endswith("LIMIT %(candidates)s)"))
        judged = index[index.index("judged AS MATERIALIZED"):index.index("grouped AS MATERIALIZED")]
        # every predicate is its own column: none short-circuits another, and no row is dropped here
        for column in ("coalesce(NOT h.tombstoned, false) AS live", "coalesce(h.compartment_id IN (SELECT id FROM scope), false) AS in_scope",
                       "coalesce(h.kind=ANY(%(kinds)s::text[]), false) AS kind_ok", "false) AS category_ok"):
            self.assertIn(column, judged)
        self.assertIn("LEFT JOIN rb_publication.heads h", judged)
        self.assertNotIn("WHERE", judged)
        # admission-independent after the judgement: every candidate grouped, every group ranked by one full sort,
        # the first `limit` ranks returned whatever they are, an unadmitted reference as NULL
        rest = index[index.index("grouped AS MATERIALIZED"):]
        self.assertIn("FROM judged GROUP BY ref)", rest)
        self.assertNotRegex(rest, r"FROM judged WHERE")
        self.assertIn("bool_or(live AND in_scope AND kind_ok AND category_ok) AS admitted", rest)
        self.assertIn("min(distance) FILTER (WHERE live AND in_scope AND kind_ok AND category_ok) AS admitted_distance", rest)
        self.assertIn("row_number() OVER (ORDER BY admitted DESC, coalesce(admitted_distance, any_distance), ref COLLATE \"C\")", rest)
        self.assertTrue(index.endswith("SELECT CASE WHEN admitted THEN ref END AS ref FROM ranked WHERE rank <= %(limit)s ORDER BY rank"))
        self.assertEqual(vs.enc.ref(vs._UNADMITTED), vs._UNADMITTED)

    def test_the_exact_path_scans_only_the_authorized_rows(self):
        exact, _ = vs.statements(64, "cosine")
        self.assertIn("authorized AS MATERIALIZED (SELECT h.ref, p.embedding FROM rb_publication.heads h", exact)
        self.assertNotIn("candidates", exact)
        self.assertIn("SELECT count(*) AS n FROM (SELECT h.ref, p.embedding FROM rb_publication.heads h", vs.COUNT_SQL)
        self.assertIn("LIMIT %(cap)s", vs.COUNT_SQL)


class Driver(unittest.TestCase):
    def bare(self, **kwargs):
        driver = vs.VectorDriver.__new__(vs.VectorDriver)
        driver.deployment, driver.pool, driver.chain = DEP, None, None
        driver.candidates, driver.exact_threshold, driver.ef_search = 2000, 4000, 100
        driver.__dict__.update(kwargs)
        if "direct" not in kwargs:      # the mode the constructor would derive: direct only without a chain
            driver.direct = driver.chain is None
        return driver

    def test_direct_mode_only_when_asked_for_by_name(self):
        # Capability mode (a chain) is the production path; direct mode (the driver's own statements, which only the
        # owner can run since 0016) must be asked for with direct=True, and never together with a chain.
        from unittest import mock

        class FakePool:
            pass
        chain = str(uuid.UUID(int=5))
        with mock.patch("psycopg_pool.ConnectionPool", FakePool):
            pool = FakePool()
            self.assertIs(vs.VectorDriver(DEP, pool, chain=chain).direct, False)
            self.assertIs(vs.VectorDriver(DEP, pool, direct=True).direct, True)
            for kwargs, message in (({}, "a chain is required"), ({"direct": False}, "a chain is required"),
                                    ({"chain": chain, "direct": True}, "exclusive"), ({"direct": 1}, "direct flag"),
                                    ({"direct": "yes"}, "direct flag"), ({"direct": None}, "direct flag")):
                with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ValueError, message):
                    vs.VectorDriver(DEP, pool, **kwargs)
        # A driver whose mode is missing or inconsistent (built around the constructor) refuses at every search, before
        # anything else (no pool is touched: there is none).
        for kwargs in ({"chain": None, "direct": False}, {"chain": None, "direct": None}, {"chain": chain, "direct": True}):
            driver = self.bare(**kwargs)
            with self.subTest(**{k: str(v) for k, v in kwargs.items()}), self.assertRaises(ValueError):
                driver.search(query(), [GEN], FILTER, 10, time.monotonic() + 5)
        missing = self.bare()
        del missing.direct
        with self.assertRaises(ValueError):
            missing.search(query(), [GEN], FILTER, 10, time.monotonic() + 5)

    def test_settings_pin_the_plan_and_bound_the_scan(self):
        settings = self.bare(candidates=1500).settings(2500)
        self.assertEqual(settings, {"statement_timeout": "2500", "lock_timeout": "1000", "plan_cache_mode": "force_custom_plan",
                                    "enable_seqscan": "off", "jit": "off", "hnsw.ef_search": "100",
                                    "hnsw.iterative_scan": "relaxed_order", "hnsw.max_scan_tuples": "20000"})
        self.assertEqual(self.bare(candidates=4000).settings(10)["hnsw.max_scan_tuples"], "40000")

    def test_an_empty_scope_makes_no_call(self):
        self.assertEqual(self.bare().search(query(), [], FILTER, 10, time.monotonic() + 5), ("none", []))

    def test_constructor_bounds(self):
        with self.assertRaises(ValueError):
            vs.VectorDriver(DEP, object())
        for name, low, high in (("candidates", 25, 20000), ("exact_threshold", 0, 100000), ("ef_search", 1, 1000)):
            self.assertEqual(getattr(vs, name.upper() + "_RANGE"), (low, high))
        self.assertTrue(vs.CANDIDATES_RANGE[0] <= vs.DEFAULT_CANDIDATES <= vs.CANDIDATES_RANGE[1])
        self.assertTrue(vs.EXACT_THRESHOLD_RANGE[0] <= vs.DEFAULT_EXACT_THRESHOLD <= vs.EXACT_THRESHOLD_RANGE[1])

    def test_an_expired_deadline_is_refused(self):
        with self.assertRaisesRegex(AuthorityUnavailable, "vector deadline"):
            self.bare().search(query(), [GEN], FILTER, 10, time.monotonic() - 1)


class Recorder:
    """A fake transaction answering each statement constant from a script; records what was executed."""

    def __init__(self, answers):
        self.answers, self.executed = answers, []

    def execute(self, sql, params):
        self.executed.append(sql)
        rows = self.answers.get(sql, [None])
        row = rows.pop(0) if len(rows) > 1 else rows[0]
        return type("Result", (), {"fetchone": lambda _self: row})()


class Projections(unittest.TestCase):
    VECTOR = [0.1, -2.5, 3.0]
    FP = "f" * 64
    INPUT = "a" * 64

    def answers(self, **over):
        answers = {projections.GENERATION_SQL: [{"embedding_fingerprint": self.FP, "dimensions": 3, "metric": "cosine"}],
                   projections.CHUNK_SQL: [{"content_hash": self.INPUT}],
                   projections.ARTIFACT_SQL: [{"vector_blob_hash": vector_checksum(self.VECTOR), "dimensions": 3}],
                   projections.STAGE_SQL: [{"ordinal": 0}]}
        answers.update(over)
        return answers

    def test_vector_text_is_float32_and_round_trips(self):
        text = projections.vector_text([0.1, 1, -3.5])
        self.assertEqual(text, "[" + ",".join(repr(x) for x in struct.unpack("<3f", struct.pack("<3f", 0.1, 1, -3.5))) + "]")
        parsed = [float(x) for x in text[1:-1].split(",")]
        self.assertEqual(struct.pack("<3f", *parsed), struct.pack("<3f", 0.1, 1, -3.5))
        for bad in ([], [float("nan")], [True], ["1"], [1e39], (1.0,) * 4001):
            with self.assertRaises(ValueError):
                projections.vector_text(bad)

    def test_index_name_and_type_mirror_the_migration(self):
        name = projections.index_name(DEP, GEN)
        self.assertEqual(name, "projection_hnsw_" + hashlib.sha256((DEP + "/" + GEN).encode()).hexdigest()[:32])
        self.assertRegex(name, schema_snapshot.RUNTIME_INDEX_PATTERN)
        self.assertIn("v_name:='projection_hnsw_'||left(encode(sha256(convert_to(p_deployment::text||'/'||p_generation::text,'UTF8')),'hex'),32);",
                      MIGRATION)
        self.assertEqual([projections.index_type(d) for d in (1, 768, 769, 4000)], ["vector", "vector", "halfvec", "halfvec"])
        self.assertIn("v_type:=CASE WHEN g.dimensions<=2000 THEN 'vector' ELSE 'halfvec' END;", MIGRATION)
        self.assertIn("IF g.dimensions>4000 THEN RAISE EXCEPTION 'no HNSW projection index above 4000 dimensions'", MIGRATION)
        for dims in (0, 4001, True, "8"):
            with self.assertRaises(IncompatibleGeneration):
                projections.index_type(dims)

    def test_stage_writes_once_and_refuses_in_order_before_any_write(self):
        tx = Recorder(self.answers())
        ref = projections.stage(tx, DEP, GEN, REV, 0, self.VECTOR)
        self.assertTrue(ref.created)
        self.assertEqual(tx.executed, [projections.GENERATION_SQL, projections.CHUNK_SQL, projections.ARTIFACT_SQL, projections.STAGE_SQL])
        cases = (({projections.GENERATION_SQL: [None]}, LookupError, 1),
                 ({}, IncompatibleGeneration, 1, [1.0, 2.0]),
                 ({projections.CHUNK_SQL: [None]}, LookupError, 2),
                 ({projections.ARTIFACT_SQL: [None]}, LookupError, 3),
                 ({projections.ARTIFACT_SQL: [{"vector_blob_hash": "0" * 64, "dimensions": 3}]}, ProjectionConflict, 3),
                 ({projections.ARTIFACT_SQL: [{"vector_blob_hash": vector_checksum(self.VECTOR), "dimensions": 4}]}, ProjectionConflict, 3))
        for case in cases:
            over, error, statements = case[:3]
            vector = case[3] if len(case) > 3 else self.VECTOR
            tx = Recorder(self.answers(**over))
            with self.subTest(error=error.__name__, statements=statements):
                with self.assertRaises(error):
                    projections.stage(tx, DEP, GEN, REV, 0, vector)
                self.assertEqual(len(tx.executed), statements)
                self.assertNotIn(projections.STAGE_SQL, tx.executed)

    def test_a_repeat_is_accepted_only_when_identical(self):
        same = {"embedding_fingerprint": self.FP, "input_hash": self.INPUT, "same": True}
        tx = Recorder(self.answers(**{projections.STAGE_SQL: [None], projections.EXISTING_SQL: [same]}))
        self.assertFalse(projections.stage(tx, DEP, GEN, REV, 0, self.VECTOR).created)
        for differing in (dict(same, same=False), dict(same, input_hash="b" * 64), None):
            tx = Recorder(self.answers(**{projections.STAGE_SQL: [None], projections.EXISTING_SQL: [differing]}))
            with self.assertRaises(ProjectionConflict):
                projections.stage(tx, DEP, GEN, REV, 0, self.VECTOR)

    def test_require_extension(self):
        for row, ok in (({"version": "0.8.7", "schema": "public"}, (0, 8, 7)), ({"version": "0.8.0", "schema": "public"}, (0, 8, 0)),
                        ({"version": "0.7.4", "schema": "public"}, None), ({"version": "0.8.7", "schema": "extensions"}, None),
                        (None, None), ({"version": "x", "schema": "public"}, None)):
            tx = Recorder({projections.EXTENSION_SQL: [row]})
            with self.subTest(row=row):
                if ok:
                    self.assertEqual(projections.require_extension(tx), ok)
                else:
                    with self.assertRaises(ProjectionUnavailable):
                        projections.require_extension(tx)


class Migration(unittest.TestCase):
    def test_0013_grants_nothing_and_revokes_from_public(self):
        code = re.sub(r"--[^\n]*", "", MIGRATION)
        self.assertNotRegex(code, r"(?i)\bGRANT\b")
        for revoke in ("REVOKE ALL ON rb_model.projections FROM PUBLIC;", "REVOKE ALL ON FUNCTION rb_model.projection_guard() FROM PUBLIC;",
                       "REVOKE ALL ON FUNCTION rb_model.ensure_projection_index(uuid,uuid) FROM PUBLIC;"):
            self.assertIn(revoke, code)
        self.assertNotRegex(code, r"(?i)CREATE EXTENSION")

    def test_0013_checks_its_prerequisite_and_keeps_the_generation_the_authority(self):
        self.assertIn("WHERE e.extname='vector' AND n.nspname='public'", MIGRATION)
        self.assertIn("< ARRAY[0,8,0]", MIGRATION)
        self.assertIn("provision-vector.sql", MIGRATION)
        for check in ("projections are immutable", "projection fingerprint differs from its generation",
                      "projection dimensions differ from its generation", "projection input differs from its chunk",
                      "BEFORE INSERT OR UPDATE ON rb_model.projections"):
            self.assertIn(check, MIGRATION)
        self.assertIn("CREATE INDEX heads_by_compartment ON rb_publication.heads(deployment_id,compartment_id);", MIGRATION)
        self.assertIn("LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog", MIGRATION)

    def test_the_snapshot_leaves_out_only_the_runtime_objects_it_names(self):
        self.assertEqual(schema_snapshot.PREREQUISITE_EXTENSIONS, ("plpgsql", "vector"))
        self.assertEqual(schema_snapshot.RUNTIME_INDEX_PATTERN, "^projection_hnsw_[0-9a-f]{32}$")
        self.assertEqual(schema_snapshot.OPTIONAL_EXTENSION_SCHEMAS, ("rb_codemap",))
        self.assertEqual(
            schema_snapshot.OPTIONAL_EXTENSION_TRIGGER,
            ("rb_publication.heads", "codemap_slice_head_guard", "rb_codemap", "slice_head_guard"),
        )
        self.assertIn("to_regclass('rb_model.projections')", schema_snapshot.QUERIES["indexes"])
        self.assertIn("%(prerequisites)s", schema_snapshot.QUERIES["extensions"])
        self.assertIn("%(excluded_schemas)s", schema_snapshot.QUERIES["schemas"])
        self.assertIn("%(excluded_schemas)s", schema_snapshot.QUERIES["policies"])
        self.assertIn("%(codemap_trigger_name)s", schema_snapshot.QUERIES["triggers"])
        self.assertIn("%(codemap_trigger_function)s", schema_snapshot.QUERIES["triggers"])
        self.assertNotRegex("projection_hnsw_" + "a" * 31, schema_snapshot.RUNTIME_INDEX_PATTERN)
        self.assertNotRegex("heads_by_compartment", schema_snapshot.RUNTIME_INDEX_PATTERN)



class _Cursor:
    def __init__(self, rows):
        self.rows, self.executed = rows, []

    def execute(self, sql, params=None, prepare=None):
        self.executed.append((sql, params))

    def fetchall(self):
        return list(self.rows)


class BoundFunction(unittest.TestCase):
    """The owner's ruling before N3: rb_model.search_projections (0016) binds the caller's login to one deployment and runs the driver's own
    statements; capability mode calls nothing else."""

    def test_the_bound_function_runs_the_driver_statements_byte_for_byte(self):
        self.assertEqual(re.findall(r"\$q\$(.*?)\$q\$", BOUND, re.S),
                         [vs.function_statement(vs.COUNT_SQL), vs.function_statement(vs.EXACT_SQL), vs.function_statement(vs.INDEX_SQL)])
        self.assertIn("EXECUTE format($q$" + vs.function_statement(vs.EXACT_SQL) + "$q$, v_head.dimensions, v_op, v_type)", BOUND)
        self.assertIn("EXECUTE format($q$" + vs.function_statement(vs.INDEX_SQL) + "$q$, v_head.dimensions, v_op, v_type)", BOUND)
        using = "USING p_deployment,p_generation,p_scope,p_kinds,p_categories,p_vector,p_limit,p_exact_threshold+1,p_candidates"
        self.assertEqual(BOUND.count(using), 3)
        self.assertEqual(vs.FUNCTION_PARAMETERS, ("deployment", "generation", "scope", "kinds", "categories", "vector", "limit", "cap",
                                                  "candidates"))

    def test_function_statement_maps_every_parameter_and_field(self):
        self.assertEqual(vs.function_statement("%(deployment)s %(cap)s %(candidates)s {dims} {op} {index_type}"),
                         "$1 $8 $9 %1$s %2$s %3$s")
        for sql in (vs.COUNT_SQL, vs.EXACT_SQL, vs.INDEX_SQL):
            out = vs.function_statement(sql)
            self.assertNotIn("%(", out)
            self.assertNotRegex(out, r"\{[a-z_]+\}")
            self.assertNotIn("$q$", out)
        for unknown in ("%(chain)s", "{metric}"):
            with self.assertRaises(ValueError):
                vs.function_statement(unknown)

    def test_the_binding_is_checked_first_exactly_as_the_lexical_capabilitys(self):
        start = LEXICAL_0008.index(" IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(")
        lexical = LEXICAL_0008[start:LEXICAL_0008.index("END IF;", start) + len("END IF;")]
        self.assertIn("n.login_name=session_user", lexical)
        self.assertIn(lexical.replace("'lexical binding'", "'vector binding'"), BOUND)
        body = BOUND[BOUND.index("\nBEGIN\n"):]
        self.assertEqual(body.index("rb_access.native_logins") < min(body.index(t) for t in ("rb_model.", "rb_publication.", "rb_content.")),
                         True, "the binding is read before anything of the store")
        self.assertIn("LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog", BOUND)
        self.assertNotRegex(re.sub(r"--[^\n]*", "", BOUND), r"(?i)\bGRANT\b")
        self.assertIn("REVOKE ALL ON FUNCTION rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,"
                      "integer,integer) FROM PUBLIC;", BOUND)
        for refusal in vs.FUNCTION_REFUSALS:
            self.assertIn("RAISE EXCEPTION '" + refusal + "'", BOUND)

    def test_capability_mode_calls_only_the_bound_function(self):
        self.assertTrue(vs.SEARCH_SQL.startswith("SELECT path, rank, ref FROM rb_model.search_projections("))
        self.assertNotRegex(vs.SEARCH_SQL, r"rb_publication|rb_authority|rb_content|JOIN")
        driver = Driver.bare(None, chain=str(uuid.UUID(int=5)))
        params = driver.parameters(GEN, (1.0, 0.5), [DEP], ["docs"], None, 10)
        self.assertLessEqual(set(re.findall(r"%\((\w+)\)s", vs.SEARCH_SQL)), set(params))
        self.assertEqual(params["chain"], str(uuid.UUID(int=5)))

    def test_capability_rows_are_validated_the_same_way(self):
        driver = Driver.bare(None, chain=str(uuid.UUID(int=5)))
        params = {"x": 1}
        self.assertEqual(driver._capability(_Cursor([("empty", 1, None)]), params, 10), ("empty", []))
        self.assertEqual(driver._capability(_Cursor([("exact", 1, "a/1"), ("exact", 2, "b/2")]), params, 10), ("exact", ["a/1", "b/2"]))
        self.assertEqual(driver._capability(_Cursor([("index", 1, "a/1"), ("index", 2, None), ("index", 3, "c/3")]), params, 3),
                         ("index", ["a/1", "c/3"]))
        for rows, limit in (([], 10), ([("exact", 1, "a")] * 11, 10), ([("exact", 1, "a"), ("index", 2, "b")], 10),
                            ([("exact", 2, "a")], 10), ([("exact", 1, None)], 10), ([("empty", 1, "a")], 10),
                            ([("other", 1, "a")], 10), ([("index", 1, "bad ref\x00")], 10)):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                driver._capability(_Cursor(rows), params, limit)


if __name__ == "__main__":
    unittest.main()
