#!/usr/bin/env python3
"""Measure the vector driver's two paths to size its defaults (default store N2; design section 5).

The design leaves the exact-scan threshold to be "measured in N2". This script builds a synthetic generation
in a disposable PostgreSQL 16 + pgvector database (tests/support/vector_fixture.py; no real data), then
measures, through the real VectorDriver as the superuser:

- the exact path's latency against the authorized row count n (its work is the authorized set);
- the index path's latency against the candidate budget M (its work is M HNSW candidates plus the join);
- the index path's recall@10 against brute force at several selectivities, per M. A selectivity is always
  the authorized rows as a fraction of the generation's projection rows (not of the base documents).

It prints one JSON document (recorded in docs/vector-projections.md). The defaults DEFAULT_EXACT_THRESHOLD
and DEFAULT_CANDIDATES in vector_search.py come from it: the exact path is used while it is no slower than
the index path at the default budget, and the budget is the smallest measured M whose recall holds at the
lowest selectivity the index path serves.

    RB_TEST_PG_DSN='host=127.0.0.1 port=<port> user=postgres password=<random> dbname=postgres' \\
        PYTHONPATH=src python scripts/measure_vector_paths.py [--dims 768] [--docs 12000] [--rounds 15]
"""
import argparse
import json
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

from support import pg_live  # noqa: E402
from support import vector_fixture as vf  # noqa: E402
from relaybrain.foundation.postgres import migration_runner, vector_search as vs  # noqa: E402

FILTER = {"version": 2, "kinds": ["docs"]}


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--dims", type=int, default=768)
    parser.add_argument("--docs", type=int, default=12000)
    parser.add_argument("--rounds", type=int, default=15)
    args = parser.parse_args(argv)
    if not pg_live.dsn():
        raise SystemExit("set RB_TEST_PG_DSN to a disposable PostgreSQL with pgvector")
    from psycopg_pool import ConnectionPool
    rnd = random.Random(768)
    db = pg_live.DisposableDatabase("rb_measure_")
    out = {"dims": args.dims, "docs": args.docs, "rounds": args.rounds}
    try:
        with db.connect() as owner:
            migration_runner.Runner(owner).upgrade()
            out["server"] = owner.execute("SELECT version()").fetchone()[0].split(" on ")[0]
            out["pgvector"] = owner.execute("SELECT extversion FROM pg_extension WHERE extname='vector'").fetchone()[0]
            owner.rollback()
            store = vf.Store(owner, 768)
            gen = store.generation(args.dims)
            # 100 Compartments of 1% each; the first ones are also sliced finer for small authorized sets.
            comps = store.compartments(100)
            small = {n: store.compartment() for n in (250, 500, 1000, 2000, 4000)}
            centers = [vf.unit(rnd, args.dims) for _ in range(40)]
            docs = [("doc/%06d" % i, comps[i % 100], [vf.near(rnd, centers[rnd.randrange(40)], 0.35 / (args.dims / 64) ** 0.5)], {})
                    for i in range(args.docs)]
            for n, comp in small.items():
                docs += [("small%d/%05d" % (n, i), comp, [vf.near(rnd, centers[rnd.randrange(40)], 0.35 / (args.dims / 64) ** 0.5)], {})
                         for i in range(n)]
            started = time.perf_counter()
            store.load(gen, docs)
            out["load_seconds"] = round(time.perf_counter() - started, 1)
            started = time.perf_counter()
            store.ensure_index(gen)
            out["index_build_seconds"] = round(time.perf_counter() - started, 1)
            store.activate(gen)
            store.analyze()
            raw = vf.raw_rows(owner, store.deployment, gen)
            out["projections"] = len(raw["vectors"])
        pool = ConnectionPool(db.dsn, min_size=1, max_size=1, open=True)
        try:
            def timed(driver, scope, queries):
                times, paths = [], set()
                for q in queries:
                    t = time.perf_counter()
                    path, _ = driver.search(vs.VectorQuery(gen, tuple(q)), scope, FILTER, 10, time.monotonic() + 30)
                    times.append((time.perf_counter() - t) * 1000)
                    paths.add(path)
                return {"median_ms": round(statistics.median(times), 2), "p90_ms": round(sorted(times)[int(0.9 * len(times))], 2),
                        "paths": sorted(paths)}

            queries = [vf.near(rnd, centers[rnd.randrange(40)], 0.35 / (args.dims / 64) ** 0.5) for _ in range(args.rounds)]
            exact = vs.VectorDriver(store.deployment, pool, direct=True, candidates=1000, exact_threshold=100000)
            out["exact_path_by_authorized_rows"] = {n: timed(exact, [comp], queries) for n, comp in small.items()}
            out["exact_path_by_authorized_rows"][len(raw["vectors"])] = timed(exact, comps + list(small.values()), queries[:5])
            out["index_path_by_candidates"] = {}
            out["index_recall_by_candidates"] = {}
            for m in (500, 1000, 2000, 4000):
                index = vs.VectorDriver(store.deployment, pool, direct=True, candidates=m, exact_threshold=0)
                out["index_path_by_candidates"][m] = timed(index, comps, queries)
                recalls = {}
                # Scopes of 1, 2, 5, 10 and 16 of the 100 base Compartments; each band is keyed and labelled by its
                # selectivity as a fraction of the GENERATION's rows (authorized rows / all projection rows).
                for size in (1, 2, 5, 10, 16):
                    values, rows = [], []
                    for q in queries:
                        scope = rnd.sample(comps, size)
                        allowed = vf.allowed_vectors(raw, scope, ["docs"])
                        rows.append(len(allowed))
                        _, refs = index.search(vs.VectorQuery(gen, tuple(q)), scope, FILTER, 10, time.monotonic() + 30)
                        truth, best = vf.brute_force(allowed, q, 10)
                        values.append(vf.recall(refs, truth, best))
                    fraction = round(statistics.mean(rows) / len(raw["vectors"]), 4)
                    recalls["%.2f%% of the generation" % (100 * fraction)] = {
                        "generation_fraction": fraction, "authorized_rows": round(statistics.mean(rows)),
                        "mean": round(statistics.mean(values), 3), "min": round(min(values), 3)}
                out["index_recall_by_candidates"][m] = recalls
        finally:
            pool.close()
    finally:
        db.drop()
    print(json.dumps(out, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
