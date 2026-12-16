"""Catalog snapshot of the registered schema, structure only (default store N1, design section 7.3).

`snapshot(cursor)` reads the live catalog of every non-system schema except the runner's own ledger
schema and returns canonical rows per section, a sha256 per section and one digest over them. It is what
"the schema the registry declares" means operationally: `sql/schema-snapshots.json` records, for every
registered version N, the digest of a fresh database after registered migrations 1..N, and the runner
compares the live catalog against it (before building on an installed base, after every migration, and
when adopting a base that was migrated before the runner existed).

Structure only, on purpose: ownership and privileges are excluded, because role provisioning
(`deployment/target-roles/`) legitimately changes function owners and grants after the migrations ran,
and those are proven by the role tests instead. Objects owned by an extension are excluded too.

Two runtime objects are left out by name (default store N2):
- the `vector` extension row. pgvector is a superuser-installed prerequisite of migration 0013
  (`provision-vector.sql`), not something a migration creates; an operator may install it before or after
  any version and update it with ALTER EXTENSION. Its presence, schema and minimum version (0.8.0) are
  checked by 0013 itself and by `projections.require_extension`. The store's own objects that use it
  (column types, CHECKs, functions) stay in the snapshot.
- the per-generation partial HNSW indexes `rb_model.projection_hnsw_<32 hex>` on `rb_model.projections`,
  created at generation time by `rb_model.ensure_projection_index`. They come and go with generations, like
  rows; `ensure_projection_index` checks each one's definition structurally when it creates it. Leaving
  them out of the digest does not leave them unchecked: `runtime_index_faults` holds every one of them to
  the shape its generation derives (the name, access method, operator class, expression, predicate and
  build options `ensure_projection_index` creates), and the runner refuses a faulty one by name wherever it
  compares the live schema (status, verify, upgrade, adopt).
- the optional CodeMap extension (`--with-codemap`, RM-6) installed outside the core migration registry:
  schema `rb_codemap` and trigger `codemap_slice_head_guard` on `rb_publication.heads` (bound to
  `rb_codemap.slice_head_guard()`). Any other trigger on `rb_publication.heads` or object in another
  schema remains part of the digest and fails closed on mismatch.
Deparsed definitions are read under `search_path = pg_catalog`, so every user object is schema-qualified
and the text does not depend on the caller's search_path. The digests are bound to the server's major
version (deparse output is stable within a major release); `server_major` is part of every snapshot.

Read-only: the caller supplies a cursor inside its own transaction; this module only runs SELECTs and one
`SET LOCAL search_path`, and never commits.
"""
import hashlib
import json

FORMAT = "relaybrain-schema-snapshot/1"
LEDGER_SCHEMA = "rb_migrations"
OPTIONAL_EXTENSION_SCHEMAS = ("rb_codemap",)
# Optional CodeMap extension (`--with-codemap`) trigger on `rb_publication.heads` (`rb_codemap.slice_head_guard()`).
OPTIONAL_EXTENSION_TRIGGER = ("rb_publication.heads", "codemap_slice_head_guard", "rb_codemap", "slice_head_guard")
_EXCLUDED_SCHEMAS = (LEDGER_SCHEMA, *OPTIONAL_EXTENSION_SCHEMAS)
# Runtime objects left out by name (see the module docstring).
PREREQUISITE_EXTENSIONS = ("plpgsql", "vector")
RUNTIME_INDEX_PATTERN = "^projection_hnsw_[0-9a-f]{32}$"

_USER_SCHEMA = ("{n}.nspname NOT IN ('pg_catalog','information_schema') AND {n}.nspname !~ '^pg_' "
                "AND {n}.nspname <> ALL(%(excluded_schemas)s)")
_NOT_EXTENSION = ("NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend dep WHERE dep.classid={cls}::regclass "
                  "AND dep.objid={oid} AND dep.deptype='e')")
_OPTIONAL_EXTENSION_TRIGGER_SQL = (
    "coalesce("
    "t.tgrelid=pg_catalog.to_regclass(%(codemap_trigger_relation)s)::oid "
    "AND t.tgname=%(codemap_trigger_name)s "
    "AND EXISTS (SELECT 1 FROM pg_catalog.pg_proc tp "
    "JOIN pg_catalog.pg_namespace tpn ON tpn.oid=tp.pronamespace "
    "WHERE tp.oid=t.tgfoid AND tpn.nspname=%(codemap_trigger_schema)s "
    "AND tp.proname=%(codemap_trigger_function)s), false)"
)

QUERIES = {
    "schemas": (
        "SELECT n.nspname AS schema FROM pg_catalog.pg_namespace n WHERE " + _USER_SCHEMA.format(n="n")
        + " AND " + _NOT_EXTENSION.format(cls="'pg_catalog.pg_namespace'", oid="n.oid") + " ORDER BY 1"),
    "extensions": (
        "SELECT e.extname AS name, e.extversion AS version, n.nspname AS schema FROM pg_catalog.pg_extension e"
        " JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace WHERE e.extname <> ALL(%(prerequisites)s) ORDER BY 1"),
    "relations": (
        "SELECT n.nspname AS schema, c.relname AS name, c.relkind::text AS kind, c.relpersistence::text AS persistence,"
        " c.relrowsecurity AS row_security, c.relforcerowsecurity AS force_row_security,"
        " coalesce(c.reloptions, '{}'::text[]) AS options"
        " FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace"
        " WHERE c.relkind IN ('r','p','v','m','S','f','c') AND " + _USER_SCHEMA.format(n="n")
        + " AND " + _NOT_EXTENSION.format(cls="'pg_catalog.pg_class'", oid="c.oid") + " ORDER BY 1,2"),
    "columns": (
        "SELECT n.nspname AS schema, c.relname AS relation, a.attname AS name,"
        " row_number() OVER (PARTITION BY c.oid ORDER BY a.attnum) AS position,"
        " pg_catalog.format_type(a.atttypid, a.atttypmod) AS type, a.attnotnull AS not_null,"
        " pg_catalog.pg_get_expr(d.adbin, d.adrelid) AS default, a.attidentity::text AS identity,"
        " a.attgenerated::text AS generated,"
        " CASE WHEN a.attcollation<>t.typcollation THEN co.collname END AS collation"
        " FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid"
        " JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_type t ON t.oid=a.atttypid"
        " LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum"
        " LEFT JOIN pg_catalog.pg_collation co ON co.oid=a.attcollation"
        " WHERE a.attnum>0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m','f','c') AND "
        + _USER_SCHEMA.format(n="n") + " AND " + _NOT_EXTENSION.format(cls="'pg_catalog.pg_class'", oid="c.oid")
        + " ORDER BY 1,2,4"),
    "constraints": (
        "SELECT n.nspname AS schema, coalesce(c.relname, ty.typname) AS owner_object, con.conname AS name,"
        " con.contype::text AS type, pg_catalog.pg_get_constraintdef(con.oid, true) AS definition,"
        " con.condeferrable AS deferrable, con.condeferred AS deferred, con.convalidated AS validated"
        " FROM pg_catalog.pg_constraint con JOIN pg_catalog.pg_namespace n ON n.oid=con.connamespace"
        " LEFT JOIN pg_catalog.pg_class c ON c.oid=con.conrelid LEFT JOIN pg_catalog.pg_type ty ON ty.oid=con.contypid"
        " WHERE " + _USER_SCHEMA.format(n="n") + " ORDER BY 1,2,3"),
    "indexes": (
        "SELECT n.nspname AS schema, ic.relname AS name, pg_catalog.pg_get_indexdef(i.indexrelid) AS definition"
        " FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class ic ON ic.oid=i.indexrelid"
        " JOIN pg_catalog.pg_namespace n ON n.oid=ic.relnamespace"
        " WHERE " + _USER_SCHEMA.format(n="n") + " AND " + _NOT_EXTENSION.format(cls="'pg_catalog.pg_class'", oid="ic.oid")
        + " AND NOT coalesce(i.indrelid=pg_catalog.to_regclass('rb_model.projections')::oid AND ic.relname ~ %(runtime_index)s, false)"
        " ORDER BY 1,2"),
    "triggers": (
        "SELECT n.nspname AS schema, c.relname AS relation, t.tgname AS name,"
        " pg_catalog.pg_get_triggerdef(t.oid, true) AS definition, t.tgenabled::text AS enabled"
        " FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid"
        " JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace"
        " WHERE NOT t.tgisinternal AND " + _USER_SCHEMA.format(n="n")
        + " AND NOT " + _OPTIONAL_EXTENSION_TRIGGER_SQL + " ORDER BY 1,2,3"),
    "functions": (
        "SELECT n.nspname AS schema, p.proname AS name, pg_catalog.pg_get_function_identity_arguments(p.oid) AS arguments,"
        " pg_catalog.pg_get_function_result(p.oid) AS result, l.lanname AS language, p.prokind::text AS kind,"
        " p.prosecdef AS security_definer, p.provolatile::text AS volatility, p.proparallel::text AS parallel,"
        " p.proisstrict AS strict, p.proleakproof AS leakproof, coalesce(p.proconfig, '{}'::text[]) AS config,"
        " encode(sha256(convert_to(coalesce(p.prosrc, ''), 'UTF8')), 'hex') AS source_sha256"
        " FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace"
        " JOIN pg_catalog.pg_language l ON l.oid=p.prolang"
        " WHERE " + _USER_SCHEMA.format(n="n") + " AND " + _NOT_EXTENSION.format(cls="'pg_catalog.pg_proc'", oid="p.oid")
        + " ORDER BY 1,2,3"),
    "views": (
        "SELECT n.nspname AS schema, c.relname AS name, pg_catalog.pg_get_viewdef(c.oid, true) AS definition"
        " FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace"
        " WHERE c.relkind IN ('v','m') AND " + _USER_SCHEMA.format(n="n") + " ORDER BY 1,2"),
    "sequences": (
        "SELECT n.nspname AS schema, c.relname AS name, pg_catalog.format_type(s.seqtypid, NULL) AS type,"
        " s.seqstart AS start, s.seqincrement AS increment, s.seqmax AS max, s.seqmin AS min, s.seqcache AS cache,"
        " s.seqcycle AS cycle"
        " FROM pg_catalog.pg_sequence s JOIN pg_catalog.pg_class c ON c.oid=s.seqrelid"
        " JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace"
        " WHERE " + _USER_SCHEMA.format(n="n") + " ORDER BY 1,2"),
    "types": (
        "SELECT n.nspname AS schema, t.typname AS name, t.typtype::text AS kind,"
        " CASE WHEN t.typtype='d' THEN pg_catalog.format_type(t.typbasetype, t.typtypmod) END AS base_type,"
        " t.typnotnull AS not_null,"
        " ARRAY(SELECT e.enumlabel::text FROM pg_catalog.pg_enum e WHERE e.enumtypid=t.oid ORDER BY e.enumsortorder) AS labels"
        " FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace"
        " WHERE t.typtype IN ('d','e','r','m') AND " + _USER_SCHEMA.format(n="n")
        + " AND " + _NOT_EXTENSION.format(cls="'pg_catalog.pg_type'", oid="t.oid") + " ORDER BY 1,2"),
    "policies": (
        "SELECT p.schemaname::text AS schema, p.tablename::text AS relation, p.policyname::text AS name,"
        " p.permissive AS permissive, p.roles::text[] AS roles, p.cmd AS command, p.qual AS using, p.with_check AS with_check"
        " FROM pg_catalog.pg_policies p WHERE p.schemaname <> ALL(%(excluded_schemas)s) ORDER BY 1,2,3"),
}
SECTIONS = tuple(QUERIES)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest_of(value):
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()


def _plain(value):
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if value is None or isinstance(value, (bool, int, str)):
        return value
    return str(value)


def _rows(cursor, sql):
    cursor.execute(sql, {
        "excluded_schemas": list(_EXCLUDED_SCHEMAS),
        "prerequisites": list(PREREQUISITE_EXTENSIONS),
        "runtime_index": RUNTIME_INDEX_PATTERN,
        "codemap_trigger_relation": OPTIONAL_EXTENSION_TRIGGER[0],
        "codemap_trigger_name": OPTIONAL_EXTENSION_TRIGGER[1],
        "codemap_trigger_schema": OPTIONAL_EXTENSION_TRIGGER[2],
        "codemap_trigger_function": OPTIONAL_EXTENSION_TRIGGER[3],
    })
    names = [column.name for column in cursor.description]
    out = []
    for row in cursor.fetchall():
        values = row.values() if isinstance(row, dict) else row
        out.append({name: _plain(value) for name, value in zip(names, values)})
    return out


def server_major(cursor):
    cursor.execute("SELECT current_setting('server_version_num')::integer / 10000 AS major")
    row = cursor.fetchone()
    return int(row["major"] if isinstance(row, dict) else row[0])


def snapshot(cursor):
    """Canonical catalog snapshot: {format, server_major, sections, section_digests, digest}."""
    cursor.execute("SET LOCAL search_path TO pg_catalog")
    sections = {name: _rows(cursor, QUERIES[name]) for name in SECTIONS}
    section_digests = {name: digest_of(rows) for name, rows in sections.items()}
    return {"format": FORMAT, "server_major": server_major(cursor), "sections": sections,
            "section_digests": section_digests, "digest": digest_of(section_digests)}


# Every index the snapshot leaves out (same predicate as the "indexes" query) against the shape its generation
# derives, exactly as rb_model.ensure_projection_index (0013) creates and checks it: the name from
# sha256(deployment/generation), hnsw, one column, valid and ready, the metric's operator class in schema
# public (vector up to 768 dimensions, halfvec 769-4,000 while tolerating legacy vector up to 2,000), the expression, the predicate, m=16 and
# ef_construction=64. One row per faulty index: (name, fault). Read under search_path = pg_catalog.
RUNTIME_INDEX_FAULTS_SQL = (
    "WITH runtime AS (SELECT ic.relname AS name, ic.reloptions, i.indexrelid, i.indrelid, i.indnatts, i.indisvalid,"
    " i.indisready, i.indexprs, i.indpred, am.amname, oc.opcname, ocn.nspname AS opcschema"
    " FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class ic ON ic.oid=i.indexrelid"
    " JOIN pg_catalog.pg_am am ON am.oid=ic.relam"
    " LEFT JOIN pg_catalog.pg_opclass oc ON oc.oid=i.indclass[0]"
    " LEFT JOIN pg_catalog.pg_namespace ocn ON ocn.oid=oc.opcnamespace"
    " WHERE i.indrelid=pg_catalog.to_regclass('rb_model.projections')::oid AND ic.relname ~ %(runtime_index)s),"
    " derived AS (SELECT runtime.*, g.deployment_id, g.id AS generation_id, g.dimensions,"
    " CASE WHEN g.dimensions<=768 THEN 'vector' ELSE 'halfvec' END AS vtype,"
    " CASE g.metric WHEN 'cosine' THEN '_cosine_ops' WHEN 'dot' THEN '_ip_ops' WHEN 'euclidean' THEN '_l2_ops' END AS ops"
    " FROM runtime LEFT JOIN rb_model.processing_generations g ON 'projection_hnsw_'||pg_catalog.left(pg_catalog.encode("
    "pg_catalog.sha256(pg_catalog.convert_to(g.deployment_id::text||'/'||g.id::text,'UTF8')),'hex'),32)=runtime.name)"
    " SELECT name, CASE WHEN generation_id IS NULL THEN 'no generation derives this name'"
    " WHEN dimensions>4000 THEN 'its generation has more than 4000 dimensions'"
    " WHEN NOT coalesce(amname='hnsw' AND indnatts=1 AND indisvalid AND indisready"
    " AND opcschema='public'"
    " AND ((opcname=vtype||ops"
    " AND pg_catalog.pg_get_expr(indexprs,indrelid)=pg_catalog.format('(embedding)::public.%%s(%%s)',vtype,dimensions))"
    " OR (dimensions BETWEEN 769 AND 2000 AND opcname='vector'||ops"
    " AND pg_catalog.pg_get_expr(indexprs,indrelid)=pg_catalog.format('(embedding)::public.vector(%%s)',dimensions)))"
    " AND pg_catalog.pg_get_expr(indpred,indrelid)=pg_catalog.format("
    "'((deployment_id = %%L::uuid) AND (generation_id = %%L::uuid))',deployment_id,generation_id)"
    " AND reloptions IS NOT DISTINCT FROM ARRAY['m=16','ef_construction=64']::text[], false)"
    " THEN 'definition differs from its generation' END AS fault"
    " FROM derived ORDER BY 1")


def runtime_index_faults(cursor):
    """[(name, fault)] for every excluded runtime index that is not the one its generation derives ([] if none)."""
    cursor.execute("SET LOCAL search_path TO pg_catalog")
    cursor.execute("SELECT pg_catalog.to_regclass('rb_model.projections') IS NOT NULL AS present")
    row = cursor.fetchone()
    if (row["present"] if isinstance(row, dict) else row[0]) is not True:
        return []  # before 0013 nothing is left out, so there is nothing to hold to a generation
    cursor.execute(RUNTIME_INDEX_FAULTS_SQL, {"runtime_index": RUNTIME_INDEX_PATTERN})
    faults = []
    for row in cursor.fetchall():
        values = list(row.values()) if isinstance(row, dict) else list(row)
        if values[1] is not None:
            faults.append((values[0], values[1]))
    return faults


def differing_sections(left, right):
    """Names of the sections whose digests differ between two snapshot records (snapshot or registry entry)."""
    a, b = left.get("section_digests") or {}, right.get("section_digests") or {}
    return sorted(name for name in set(a) | set(b) if a.get(name) != b.get(name))
