"""Measure the installed psycopg variant (design C4: the libpq variant against psycopg-binary).

Run once per variant, in an environment holding exactly that variant, against a disposable PostgreSQL:

    RB_MEASURE_PG_DSN='host=... port=5432 user=postgres password=... dbname=postgres' \\
        python scripts/measure_pg_client.py [--service-host NAME] [--rounds 3]

The DSN must name loopback, a local socket or the one container name given as --service-host. Prints one
JSON object: the implementation psycopg loaded (`binary` = psycopg-binary's C extension with its bundled
libpq; `python` = pure Python over the system libpq), the libpq version, and the median of each round of:
fresh connections, single-row round trips, a 100,000-row fetch, a 1 MiB bytea fetch and pool checkouts.
Nothing is written to the database.
"""
import argparse
import ipaddress
import json
import os
import platform
import statistics
import subprocess
import sys
import time

CONNECTS = 50
ROUND_TRIPS = 5000
ROWS = 100000
BLOBS = 50
CHECKOUTS = 2000


def guard(dsn, service_host):
    from psycopg import conninfo
    params = conninfo.conninfo_to_dict(dsn)
    if params.get("service") or os.environ.get("PGSERVICE"):
        raise SystemExit("refused: service entries")
    hosts = (params.get("host") or os.environ.get("PGHOST", "")).split(",")
    for addr in filter(None, (params.get("hostaddr") or os.environ.get("PGHOSTADDR", "")).split(",")):
        if not ipaddress.ip_address(addr).is_loopback:
            raise SystemExit("refused: non-loopback hostaddr")
    for host in hosts:
        if not (host == "" or host.startswith("/") or host in ("localhost", "127.0.0.1", "::1") or (service_host and host == service_host)):
            raise SystemExit("refused: not a disposable target")


def timed(fn):
    start = time.perf_counter()
    fn()
    return time.perf_counter() - start


def import_seconds():
    code = "import time; t=time.perf_counter(); import psycopg, psycopg_pool; print(time.perf_counter()-t)"
    runs = [float(subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout) for _ in range(5)]
    return statistics.median(runs)


def round_once(psycopg, pool_module, dsn):
    out = {}

    def connects():
        for _ in range(CONNECTS):
            psycopg.connect(dsn).close()
    out["connect_ms_each"] = timed(connects) / CONNECTS * 1000
    with psycopg.connect(dsn, autocommit=True) as connection:
        def trips():
            for _ in range(ROUND_TRIPS):
                connection.execute("SELECT %s::integer", (1,)).fetchone()
        out["round_trip_us_each"] = timed(trips) / ROUND_TRIPS * 1e6

        def fetch():
            rows = connection.execute(
                "SELECT g, md5(g::text), now(), gen_random_uuid() FROM generate_series(1, %s) g", (ROWS,)).fetchall()
            assert len(rows) == ROWS
        out["fetch_100k_rows_ms"] = timed(fetch) * 1000

        def blobs():
            for _ in range(BLOBS):
                (data,) = connection.execute("SELECT decode(repeat('ab', 1048576), 'hex')").fetchone()
                assert len(data) == 1048576
        out["bytea_1mib_ms_each"] = timed(blobs) / BLOBS * 1000
    with pool_module.ConnectionPool(dsn, min_size=4, max_size=4, open=True) as pool:
        def checkouts():
            for _ in range(CHECKOUTS):
                with pool.connection() as connection:
                    connection.execute("SELECT 1").fetchone()
        out["pool_checkout_us_each"] = timed(checkouts) / CHECKOUTS * 1e6
    return out


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--service-host")
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args(argv)
    dsn = os.environ.get("RB_MEASURE_PG_DSN")
    if not dsn:
        raise SystemExit("set RB_MEASURE_PG_DSN")
    guard(dsn, args.service_host)
    import psycopg
    import psycopg_pool
    rounds = [round_once(psycopg, psycopg_pool, dsn) for _ in range(args.rounds)]
    with psycopg.connect(dsn) as connection:
        server = connection.execute("SHOW server_version").fetchone()[0]
    result = {
        "implementation": psycopg.pq.__impl__,
        "libpq_version": psycopg.pq.version(),
        "psycopg": psycopg.__version__,
        "python": platform.python_version(),
        "server": server,
        "import_ms": round(import_seconds() * 1000, 1),
        "rounds": args.rounds,
        "median": {key: round(statistics.median(r[key] for r in rounds), 2) for key in rounds[0]},
    }
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
