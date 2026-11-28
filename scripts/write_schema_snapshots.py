"""Derive src/relaybrain/foundation/postgres/sql/schema-snapshots.json from a disposable PostgreSQL.

For every registered version N (1..highest) it creates a fresh database, applies registered migrations
1..N through `migrations.registered_migration` (hash-verified bytes, one transaction each, no runner) and
records the catalog digest of the result (`schema_snapshot`). Run it whenever a migration is registered:

    RB_TEST_PG_DSN='host=127.0.0.1 port=<port> user=postgres password=<random> dbname=postgres' \\
        PYTHONPATH=src python scripts/write_schema_snapshots.py [--check]

`--check` writes nothing and exits 1 when the committed file differs from the derivation (the live test
`tests/test_migration_runner_live.py` performs the same comparison). The DSN guard is the live tests' one:
loopback, a local socket or the CI service host only.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

from support import pg_live  # noqa: E402
from relaybrain.foundation.postgres import migrations, schema_snapshot  # noqa: E402

TARGET = ROOT / "src/relaybrain/foundation/postgres/sql" / "schema-snapshots.json"


def derive():
    versions = {}
    major = None
    for top in sorted(migrations.REGISTRY):
        db = pg_live.DisposableDatabase("rb_snap_")
        try:
            with db.connect() as connection:
                for version in [v for v in sorted(migrations.REGISTRY) if v <= top]:
                    with connection.transaction():
                        connection.execute(migrations.registered_migration(version).sql.decode("utf-8"))
                with connection.transaction():
                    snap = schema_snapshot.snapshot(connection.cursor())
        finally:
            db.drop()
        major = snap["server_major"] if major is None else major
        if snap["server_major"] != major:
            raise SystemExit("server major changed during derivation")
        versions[str(top)] = {"file": migrations.REGISTRY[top][0], "digest": snap["digest"],
                              "section_digests": snap["section_digests"]}
    return {"format": schema_snapshot.FORMAT, "server_major": major, "versions": versions}


def main(argv):
    if not pg_live.dsn():
        raise SystemExit("set RB_TEST_PG_DSN to a disposable PostgreSQL")
    derived = derive()
    text = json.dumps(derived, indent=1, sort_keys=True) + "\n"
    if "--check" in argv:
        current = TARGET.read_text("utf-8") if TARGET.exists() else ""
        print("schema snapshots", "match" if current == text else "DIFFER")
        return 0 if current == text else 1
    TARGET.write_text(text, "utf-8", newline="\n")
    print("wrote", TARGET.relative_to(ROOT), "versions", len(derived["versions"]), "server_major", derived["server_major"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
