-- 0028_codemap_foundations.sql
-- CodeMap v2 slice CM-2a (RM-2, RelayBrain half; owner rulings E952 CQ1-CQ4, E961; build notes R2-N1..R2-N3).
-- 1. Compartment kind 'repository' (stable_id 'repo:<uuid>', read grants only) and its isolation from
--    rb_access.native_scope / native_scope_v2 (default prose search never sees a repository compartment);
--    rb_access.codemap_scope, the same six-parameter claims signature, returning ONLY repository compartments.
-- 2. The owner-only registries rb_publication.door_registry, rb_erasure.step_registry and rb_erasure.table_registry
--    (regprocedure / regclass columns, written only by the migration owner; no runtime role holds any privilege),
--    the doors of 0017/0022/0023 seeded, and rb_erasure.affected_tables() extended by the registered tables.
-- 3. rb_authority.lifecycle_apply_v2 consumes the optional `repositories` element of the verified snapshot: one managed
--    repository compartment per record, its read grants synced each generation; absent = nothing changes.
-- Pure DDL and function bodies; ownership of the replaced functions is restored by provision-cutover.sql, and
-- rb_access.codemap_scope is provisioned by provision-codemap-base.sql.

DO $guard$
DECLARE
 owner_name text;
 is_super boolean;
 fn text;
BEGIN
 IF to_regnamespace('rb_archive') IS NULL
    OR to_regclass('rb_authority.compartments') IS NULL
    OR to_regclass('rb_authority.managed_compartments') IS NULL
    OR to_regclass('rb_authority.compartment_grants') IS NULL
    OR to_regclass('rb_authority.shared_writers') IS NULL
    OR to_regclass('rb_erasure.steps') IS NULL
    OR to_regclass('rb_documents.documents') IS NULL
    OR to_regprocedure('rb_authority.lifecycle_apply(jsonb,text,text,integer)') IS NULL
    OR to_regprocedure('rb_authority.lifecycle_apply_v2(jsonb,jsonb,text,text,integer)') IS NULL
    OR to_regprocedure('rb_access.native_scope(uuid,uuid,text,text[],text,text)') IS NULL
    OR to_regprocedure('rb_access.native_scope_v2(uuid,uuid,text,text[],text,text)') IS NULL
    OR to_regprocedure('rb_erasure.affected_tables()') IS NULL
    OR to_regprocedure('rb_notes.head_door()') IS NULL
    OR to_regprocedure('rb_notes.note_door()') IS NULL
    OR to_regprocedure('rb_notes.link_door()') IS NULL
    OR to_regprocedure('rb_notes.revision_door()') IS NULL
    OR to_regprocedure('rb_notes.outbox_door()') IS NULL
    OR to_regprocedure('rb_documents.document_door()') IS NULL
    OR NOT EXISTS(
      SELECT 1 FROM pg_catalog.pg_constraint
      WHERE conrelid='rb_authority.compartments'::regclass AND conname='compartments_kind_check' AND contype='c'
    ) THEN
  RAISE EXCEPTION '0028_codemap_foundations needs migrations 0001..0027' USING ERRCODE='55000';
 END IF;
 IF to_regclass('rb_publication.door_registry') IS NOT NULL
    OR to_regclass('rb_erasure.step_registry') IS NOT NULL
    OR to_regclass('rb_erasure.table_registry') IS NOT NULL
    OR to_regprocedure('rb_access.codemap_scope(uuid,uuid,text,text[],text,text)') IS NOT NULL
    OR EXISTS(
      SELECT 1 FROM pg_catalog.pg_constraint
      WHERE conrelid='rb_authority.compartments'::regclass AND conname='compartments_kind_check' AND contype='c'
       AND pg_catalog.pg_get_constraintdef(oid) LIKE '%repository%'
    ) THEN
  RAISE EXCEPTION '0028_codemap_foundations is already applied' USING ERRCODE='55000';
 END IF;
 SELECT r.rolsuper INTO is_super FROM pg_catalog.pg_roles r WHERE r.rolname=current_user;
 FOREACH fn IN ARRAY ARRAY[
  'rb_authority.lifecycle_apply_v2(jsonb,jsonb,text,text,integer)',
  'rb_access.native_scope(uuid,uuid,text,text[],text,text)',
  'rb_access.native_scope_v2(uuid,uuid,text,text[],text,text)',
  'rb_erasure.affected_tables()'
 ] LOOP
  SELECT pg_catalog.pg_get_userbyid(p.proowner) INTO owner_name
  FROM pg_catalog.pg_proc p WHERE p.oid=fn::regprocedure;
  IF NOT is_super AND owner_name IS DISTINCT FROM current_user THEN
   RAISE EXCEPTION '0028_codemap_foundations requires ownership of % (currently owned by %)', fn, owner_name
    USING ERRCODE='42501';
  END IF;
 END LOOP;
END
$guard$;

-- ---- 1. Compartment kind 'repository' ----

ALTER TABLE rb_authority.compartments
 DROP CONSTRAINT compartments_kind_check,
 ADD CONSTRAINT compartments_kind_check CHECK(kind IN ('personal','project','base','group','repository')),
 ADD CONSTRAINT compartments_repository_shape CHECK(
  kind<>'repository'
  OR stable_id COLLATE "C" ~ '^repo:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$');

-- A repository compartment is read-only: it takes read grants and nothing else (SECURITY DEFINER: the granting role
-- need not read compartments).
CREATE FUNCTION rb_authority.repository_grant_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.operation<>'read' AND EXISTS(SELECT 1 FROM rb_authority.compartments c
   WHERE c.deployment_id=NEW.deployment_id AND c.id=NEW.compartment_id AND c.kind='repository') THEN
  RAISE EXCEPTION 'a repository compartment takes read grants only' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER repository_read_grants_only BEFORE INSERT OR UPDATE ON rb_authority.compartment_grants
 FOR EACH ROW EXECUTE FUNCTION rb_authority.repository_grant_guard();

-- native_scope / native_scope_v2 as 0027 defined them, with repository compartments left out of the grant branch.
CREATE OR REPLACE FUNCTION rb_access.native_scope(
 p_deployment uuid, p_chain uuid, p_subject text, p_groups text[], p_issuer text, p_audience text
) RETURNS TABLE(
 ready boolean, checked_at timestamptz, principal_id text, mapping_epoch bigint,
 binding_version bigint, acl_epoch bigint, authority_generation bigint, compartment_ids text[]
) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg := rb_access.native_context(p_deployment, p_chain);
 IF p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 256 OR p_groups IS NULL
    OR cardinality(p_groups) > 256 OR EXISTS(SELECT 1 FROM unnest(p_groups) g WHERE g IS NULL OR length(g) > 256)
    OR p_issuer IS NULL OR p_audience IS NULL THEN
  RAISE EXCEPTION 'native claims bounds' USING ERRCODE='23514';
 END IF;
 RETURN QUERY WITH tick AS MATERIALIZED (
  SELECT clock_timestamp() AS checked_at,
         NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off' AS ready
 ), ctx AS (
  SELECT d.*, p.principal_id, p.active AS principal_active, p.mapping_version AS binding_version
  FROM rb_authority.deployments d
  LEFT JOIN rb_authority.principal_bindings p ON p.deployment_id=d.id AND p.assertion_subject=p_subject
  WHERE d.id=cfg.deployment_id::uuid AND d.issuer=p_issuer AND d.audience=p_audience
 ), eligible AS (
  SELECT ctx.*, tick.checked_at FROM ctx CROSS JOIN tick
  WHERE tick.ready AND NOT ctx.denied AND ctx.authority_generation>0
  AND ctx.principal_active AND ctx.binding_version=ctx.mapping_epoch
  AND tick.checked_at<ctx.authority_expires_at
 ), ids AS (
  SELECT DISTINCT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.state='active' AND c.kind<>'repository'
  JOIN rb_authority.compartment_grants g ON g.deployment_id=e.id AND g.compartment_id=c.id AND g.operation='read'
  WHERE (g.subject_type='user' AND g.subject_id=e.principal_id)
  OR (g.subject_type='group' AND EXISTS (
   SELECT 1 FROM rb_authority.group_bindings gb
   WHERE gb.deployment_id=e.id AND gb.active AND gb.group_id=g.subject_id AND gb.assertion_group=ANY(p_groups::text[])
  ))
  UNION
  SELECT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.kind='base' AND c.state='active'
 )
 SELECT tick.ready, tick.checked_at, e.principal_id, e.mapping_epoch, e.binding_version,
  e.acl_epoch, e.authority_generation,
  ARRAY(SELECT id::text FROM ids ORDER BY id) AS compartment_ids
 FROM tick LEFT JOIN eligible e ON true;
END $f$;

CREATE OR REPLACE FUNCTION rb_access.native_scope_v2(
 p_deployment uuid, p_chain uuid, p_subject text, p_groups text[], p_issuer text, p_audience text
) RETURNS TABLE(
 ready boolean, checked_at timestamptz, principal_id text, mapping_epoch bigint,
 binding_version bigint, acl_epoch bigint, authority_generation bigint,
 compartment_ids text[], owned_compartment_ids text[]
) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg := rb_access.native_context(p_deployment, p_chain);
 IF p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 256 OR p_groups IS NULL
    OR cardinality(p_groups) > 256 OR EXISTS(SELECT 1 FROM unnest(p_groups) g WHERE g IS NULL OR length(g) > 256)
    OR p_issuer IS NULL OR p_audience IS NULL THEN
  RAISE EXCEPTION 'native claims bounds' USING ERRCODE='23514';
 END IF;
 RETURN QUERY WITH tick AS MATERIALIZED (
  SELECT clock_timestamp() AS checked_at,
         NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off' AS ready
 ), ctx AS (
  SELECT d.*, p.principal_id, p.active AS principal_active, p.mapping_version AS binding_version
  FROM rb_authority.deployments d
  LEFT JOIN rb_authority.principal_bindings p ON p.deployment_id=d.id AND p.assertion_subject=p_subject
  WHERE d.id=cfg.deployment_id::uuid AND d.issuer=p_issuer AND d.audience=p_audience
 ), eligible AS (
  SELECT ctx.*, tick.checked_at FROM ctx CROSS JOIN tick
  WHERE tick.ready AND NOT ctx.denied AND ctx.authority_generation>0
  AND ctx.principal_active AND ctx.binding_version=ctx.mapping_epoch
  AND tick.checked_at<ctx.authority_expires_at
 ), ids AS (
  SELECT DISTINCT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.state='active' AND c.kind<>'repository'
  JOIN rb_authority.compartment_grants g ON g.deployment_id=e.id AND g.compartment_id=c.id AND g.operation='read'
  WHERE (g.subject_type='user' AND g.subject_id=e.principal_id)
  OR (g.subject_type='group' AND EXISTS (
   SELECT 1 FROM rb_authority.group_bindings gb
   WHERE gb.deployment_id=e.id AND gb.active AND gb.group_id=g.subject_id AND gb.assertion_group=ANY(p_groups::text[])
  ))
  UNION
  SELECT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.kind='base' AND c.state='active'
 ), owned AS (
  SELECT c.id
  FROM eligible e JOIN rb_authority.compartments c
   ON c.deployment_id=e.id AND c.kind='personal' AND c.state='active' AND c.stable_id=e.principal_id
  JOIN ids i ON i.id=c.id
 )
 SELECT tick.ready, tick.checked_at, e.principal_id, e.mapping_epoch, e.binding_version,
  e.acl_epoch, e.authority_generation,
  ARRAY(SELECT id::text FROM ids ORDER BY id) AS compartment_ids,
  ARRAY(SELECT id::text FROM owned ORDER BY id) AS owned_compartment_ids
 FROM tick LEFT JOIN eligible e ON true;
END $f$;

-- The CodeMap read scope (R2-N3: native_scope's claims signature): ONLY active repository compartments the caller
-- holds a read grant on, directly or through a bound group. No base union, no other kind.
CREATE FUNCTION rb_access.codemap_scope(
 p_deployment uuid, p_chain uuid, p_subject text, p_groups text[], p_issuer text, p_audience text
) RETURNS TABLE(
 ready boolean, checked_at timestamptz, principal_id text, mapping_epoch bigint,
 binding_version bigint, acl_epoch bigint, authority_generation bigint, compartment_ids text[]
) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg := rb_access.native_context(p_deployment, p_chain);
 IF p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 256 OR p_groups IS NULL
    OR cardinality(p_groups) > 256 OR EXISTS(SELECT 1 FROM unnest(p_groups) g WHERE g IS NULL OR length(g) > 256)
    OR p_issuer IS NULL OR p_audience IS NULL THEN
  RAISE EXCEPTION 'codemap claims bounds' USING ERRCODE='23514';
 END IF;
 RETURN QUERY WITH tick AS MATERIALIZED (
  SELECT clock_timestamp() AS checked_at,
         NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off' AS ready
 ), ctx AS (
  SELECT d.*, p.principal_id, p.active AS principal_active, p.mapping_version AS binding_version
  FROM rb_authority.deployments d
  LEFT JOIN rb_authority.principal_bindings p ON p.deployment_id=d.id AND p.assertion_subject=p_subject
  WHERE d.id=cfg.deployment_id::uuid AND d.issuer=p_issuer AND d.audience=p_audience
 ), eligible AS (
  SELECT ctx.*, tick.checked_at FROM ctx CROSS JOIN tick
  WHERE tick.ready AND NOT ctx.denied AND ctx.authority_generation>0
  AND ctx.principal_active AND ctx.binding_version=ctx.mapping_epoch
  AND tick.checked_at<ctx.authority_expires_at
 ), ids AS (
  SELECT DISTINCT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.state='active' AND c.kind='repository'
  JOIN rb_authority.compartment_grants g ON g.deployment_id=e.id AND g.compartment_id=c.id AND g.operation='read'
  WHERE (g.subject_type='user' AND g.subject_id=e.principal_id)
  OR (g.subject_type='group' AND EXISTS (
   SELECT 1 FROM rb_authority.group_bindings gb
   WHERE gb.deployment_id=e.id AND gb.active AND gb.group_id=g.subject_id AND gb.assertion_group=ANY(p_groups::text[])
  ))
 )
 SELECT tick.ready, tick.checked_at, e.principal_id, e.mapping_epoch, e.binding_version,
  e.acl_epoch, e.authority_generation,
  ARRAY(SELECT id::text FROM ids ORDER BY id) AS compartment_ids
 FROM tick LEFT JOIN eligible e ON true;
END $f$;

-- ---- 2. Owner-only registries (E538 R11/R12 + R2-B1) ----

CREATE TABLE rb_publication.door_registry(
 schema_name text NOT NULL CHECK(schema_name COLLATE "C" ~ '^rb_[a-z][a-z0-9_]{0,59}$'),
 door_function regprocedure NOT NULL,
 content_kind text CHECK(content_kind IS NULL OR content_kind IN ('code','docs','data')),
 category_prefix text CHECK(category_prefix IS NULL
  OR (length(category_prefix)<=128 AND category_prefix COLLATE "C" ~ '^[a-z][a-z0-9-]*:[a-z0-9._-]*$')),
 active boolean NOT NULL DEFAULT TRUE,
 registered_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(schema_name, door_function)
);
REVOKE ALL ON rb_publication.door_registry FROM PUBLIC;

CREATE TABLE rb_erasure.step_registry(
 step_order integer NOT NULL UNIQUE CHECK(step_order BETWEEN 1 AND 10000),
 schema_name text NOT NULL CHECK(schema_name COLLATE "C" ~ '^rb_[a-z][a-z0-9_]{0,59}$'),
 step_name text NOT NULL UNIQUE CHECK(step_name COLLATE "C" ~ '^[a-z][a-z0-9_]{0,62}$'
  AND step_name NOT IN ('lexical','projections','chunks','artifacts','notes','documents','revisions','objects','head',
                        'cas','compact','statistics')),
 step_function regprocedure NOT NULL,
 active boolean NOT NULL DEFAULT TRUE,
 registered_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(schema_name, step_name)
);
REVOKE ALL ON rb_erasure.step_registry FROM PUBLIC;

CREATE TABLE rb_erasure.table_registry(
 table_rel regclass PRIMARY KEY,
 added_by text NOT NULL CHECK(length(added_by) BETWEEN 1 AND 128)
);
REVOKE ALL ON rb_erasure.table_registry FROM PUBLIC;

-- The tables 0014/0017/0018/0022 put on the erasure path, in their order (affected_tables as 0022 left it).
CREATE FUNCTION rb_erasure.base_affected_tables() RETURNS regclass[] LANGUAGE sql STABLE SET search_path=pg_catalog AS
$f$ SELECT ARRAY['rb_lexical.entries','rb_model.projections','rb_model.chunks','rb_model.vector_artifacts',
  'rb_notes.links','rb_notes.notes','rb_content.revisions','rb_content.objects','rb_publication.heads',
  'rb_lexical.lexical_chunks','rb_documents.documents']::regclass[] $f$;

-- The base tables, then every registered table by name. With an empty registry this is exactly 0022's array, so
-- rb_erasure.path() and the compaction it drives are unchanged until a migration registers a table.
CREATE OR REPLACE FUNCTION rb_erasure.affected_tables() RETURNS regclass[] LANGUAGE sql STABLE SET search_path=pg_catalog AS
$f$ SELECT rb_erasure.base_affected_tables() || ARRAY(
  SELECT t.table_rel FROM rb_erasure.table_registry t
  WHERE NOT (t.table_rel = ANY(rb_erasure.base_affected_tables()))
  ORDER BY t.table_rel::text COLLATE "C") $f$;

-- What every registry row must name: a door or step function in the schema the row states (an rb_* schema), a step
-- function taking exactly (uuid, text) (deployment, reference), and an ordinary table of an rb_* schema that is not one
-- of the tables the erasure path already rewrites.
CREATE FUNCTION rb_erasure.registry_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE
 v_schema text;
 v_takes_ref boolean;
 v_kind "char";
BEGIN
 IF TG_TABLE_SCHEMA='rb_publication' AND TG_TABLE_NAME='door_registry' THEN
  SELECT n.nspname INTO v_schema FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
  WHERE p.oid=NEW.door_function;
  IF v_schema IS DISTINCT FROM NEW.schema_name THEN
   RAISE EXCEPTION 'a door is registered in its own schema' USING ERRCODE='23514';
  END IF;
 ELSIF TG_TABLE_SCHEMA='rb_erasure' AND TG_TABLE_NAME='step_registry' THEN
  SELECT n.nspname,
         p.pronargs=2 AND p.proargtypes[0]='pg_catalog.uuid'::regtype AND p.proargtypes[1]='pg_catalog.text'::regtype
  INTO v_schema, v_takes_ref
  FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
  WHERE p.oid=NEW.step_function;
  IF v_schema IS DISTINCT FROM NEW.schema_name THEN
   RAISE EXCEPTION 'an erasure step is registered in its own schema' USING ERRCODE='23514';
  END IF;
  IF v_takes_ref IS NOT TRUE THEN
   RAISE EXCEPTION 'an erasure step takes (uuid, text)' USING ERRCODE='23514';
  END IF;
 ELSIF TG_TABLE_SCHEMA='rb_erasure' AND TG_TABLE_NAME='table_registry' THEN
  SELECT n.nspname, c.relkind INTO v_schema, v_kind
  FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  WHERE c.oid=NEW.table_rel;
  IF v_schema IS NULL OR v_schema COLLATE "C" !~ '^rb_[a-z][a-z0-9_]{0,59}$' OR v_kind IS DISTINCT FROM 'r' THEN
   RAISE EXCEPTION 'an erasure table is an ordinary table of an rb_ schema' USING ERRCODE='23514';
  END IF;
  IF NEW.table_rel = ANY(rb_erasure.base_affected_tables()) THEN
   RAISE EXCEPTION 'the table is already on the erasure path' USING ERRCODE='23514';
  END IF;
 ELSE
  RAISE EXCEPTION 'registry_guard on an unexpected table' USING ERRCODE='55000';
 END IF;
 RETURN NEW;
END $f$;

CREATE TRIGGER door_registry_guard BEFORE INSERT OR UPDATE ON rb_publication.door_registry
 FOR EACH ROW EXECUTE FUNCTION rb_erasure.registry_guard();
CREATE TRIGGER step_registry_guard BEFORE INSERT OR UPDATE ON rb_erasure.step_registry
 FOR EACH ROW EXECUTE FUNCTION rb_erasure.registry_guard();
CREATE TRIGGER table_registry_guard BEFORE INSERT OR UPDATE ON rb_erasure.table_registry
 FOR EACH ROW EXECUTE FUNCTION rb_erasure.registry_guard();

-- The doors that exist (0017 notes, 0022/0023 documents). They stay trigger-enforced as before; the registry records them.
INSERT INTO rb_publication.door_registry(schema_name, door_function, content_kind, category_prefix) VALUES
 ('rb_notes', 'rb_notes.head_door()'::regprocedure, 'docs', 'relaybrain:note-'),
 ('rb_notes', 'rb_notes.note_door()'::regprocedure, 'docs', 'relaybrain:note-'),
 ('rb_notes', 'rb_notes.link_door()'::regprocedure, 'docs', 'relaybrain:note-'),
 ('rb_notes', 'rb_notes.revision_door()'::regprocedure, 'docs', 'relaybrain:note-'),
 ('rb_notes', 'rb_notes.outbox_door()'::regprocedure, 'docs', 'relaybrain:note-'),
 ('rb_documents', 'rb_documents.document_door()'::regprocedure, 'docs', 'relaybrain:document');

-- ---- 3. lifecycle_apply_v2: the optional `repositories` element ----

CREATE OR REPLACE FUNCTION rb_authority.lifecycle_apply_v2(
 payload jsonb,
 p_shared_writers jsonb,
 token_digest text,
 expected_config text,
 minimum_lifetime integer
) RETURNS TABLE(generation bigint, replayed boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE
 cfg record;
 item jsonb;
 g jsonb;
 seen_scopes text[] := ARRAY[]::text[];
 applied record;
 want_present boolean;
 have_present boolean;
 want_accounts text[];
 have_accounts text[];
 repos jsonb;
 repo_grants bigint := 0;
 subjects jsonb;
 cid uuid;
 managed boolean;
BEGIN
 SELECT * INTO cfg FROM rb_authority.lifecycle_logins WHERE login_name=session_user;
 IF NOT FOUND THEN RAISE EXCEPTION 'unbound lifecycle login' USING ERRCODE='42501'; END IF;
 IF jsonb_typeof(payload) IS DISTINCT FROM 'object' OR jsonb_typeof(payload->'accounts') IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION 'snapshot admission' USING ERRCODE='23514';
 END IF;
 IF p_shared_writers IS NOT NULL THEN
  IF octet_length(p_shared_writers::text) > 1048576 OR jsonb_typeof(p_shared_writers) IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
  END IF;
  FOR item IN SELECT value FROM jsonb_array_elements(p_shared_writers) LOOP
   IF NOT COALESCE(rb_authority.lifecycle_shape(item, ARRAY['scope','accounts']), false) THEN
    RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
   END IF;
   IF item->>'scope' IS DISTINCT FROM 'organisation' THEN
    RAISE EXCEPTION 'shared_writers_scope_unsupported' USING ERRCODE='23514';
   END IF;
   IF (item->>'scope') = ANY(seen_scopes) THEN
    RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
   END IF;
   seen_scopes := array_append(seen_scopes, item->>'scope');
   IF jsonb_typeof(item->'accounts') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
   END IF;
   IF EXISTS(
    SELECT 1 FROM jsonb_array_elements(item->'accounts') a
    WHERE NOT COALESCE(rb_authority.lifecycle_text(a), false)
   ) THEN
    RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
   END IF;
   IF EXISTS(
    SELECT 1 FROM jsonb_array_elements_text(item->'accounts') a(id)
    GROUP BY a.id HAVING count(*) > 1
   ) THEN
    RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
   END IF;
   IF EXISTS(
    SELECT 1 FROM jsonb_array_elements_text(item->'accounts') a(id)
    WHERE NOT EXISTS(
     SELECT 1 FROM jsonb_array_elements(payload->'accounts') acc
     WHERE acc->>'id' = a.id AND (acc->>'active')::boolean IS TRUE
    )
   ) THEN
    RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
   END IF;
  END LOOP;
 END IF;

 -- The repository section (core contract lifecycle-repositories-v1, verified in full by the caller before this runs):
 -- what this function uses is checked again here. Each record: a lower-case UUID id, a label, an active flag and 1..n
 -- distinct read grants on exported accounts or groups. At most 1000 records and 100000 grants, counted on their own.
 IF payload ? 'repositories' THEN
  repos := payload->'repositories';
  IF jsonb_typeof(repos) IS DISTINCT FROM 'array' OR jsonb_array_length(repos) > 1000
     OR jsonb_typeof(payload->'groups') IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'repositories_malformed' USING ERRCODE='23514';
  END IF;
  -- The exported subjects, built once per apply: one jsonb object keyed 'user:<account id>' / 'group:<group id>'.
  -- Each grant is then one key probe (jsonb ? is a binary search over the sorted keys), so the check grows with
  -- grants x log(subjects), never grants x accounts (R2 repair of review note N1).
  SELECT COALESCE(jsonb_object_agg(s.k, true), '{}'::jsonb) INTO subjects FROM (
   SELECT 'user:' || (x->>'id') AS k FROM jsonb_array_elements(payload->'accounts') x WHERE x->>'id' IS NOT NULL
   UNION ALL
   SELECT 'group:' || (x->>'id') FROM jsonb_array_elements(payload->'groups') x WHERE x->>'id' IS NOT NULL
  ) s;
  FOR item IN SELECT value FROM jsonb_array_elements(repos) LOOP
   IF jsonb_typeof(item) IS DISTINCT FROM 'object'
      OR jsonb_typeof(item->'id') IS DISTINCT FROM 'string'
      OR (item->>'id') COLLATE "C" !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      OR NOT COALESCE(rb_authority.lifecycle_text(item->'label'), false)
      OR jsonb_typeof(item->'active') IS DISTINCT FROM 'boolean'
      OR jsonb_typeof(item->'grants') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'repositories_malformed' USING ERRCODE='23514';
   END IF;
   IF jsonb_array_length(item->'grants') < 1 THEN
    RAISE EXCEPTION 'repositories_malformed' USING ERRCODE='23514';
   END IF;
   FOR g IN SELECT value FROM jsonb_array_elements(item->'grants') LOOP
    IF NOT COALESCE(rb_authority.lifecycle_shape(g, ARRAY['subject_type','subject_id','operation','consent_ref'])
      AND g->>'subject_type' IN ('user','group') AND g->>'operation'='read'
      AND rb_authority.lifecycle_text(g->'subject_id') AND rb_authority.lifecycle_text(g->'consent_ref'), false)
     OR NOT subjects ? ((CASE WHEN g->>'subject_type'='user' THEN 'user:' ELSE 'group:' END) || (g->>'subject_id')) THEN
     RAISE EXCEPTION 'repositories_malformed' USING ERRCODE='23514';
    END IF;
   END LOOP;
   IF EXISTS(SELECT 1 FROM jsonb_array_elements(item->'grants') x GROUP BY x->>'subject_type', x->>'subject_id' HAVING count(*)>1) THEN
    RAISE EXCEPTION 'repositories_malformed' USING ERRCODE='23514';
   END IF;
   repo_grants := repo_grants + jsonb_array_length(item->'grants');
  END LOOP;
  IF repo_grants > 100000
     OR EXISTS(SELECT 1 FROM jsonb_array_elements(repos) x GROUP BY x->>'id' HAVING count(*)>1) THEN
   RAISE EXCEPTION 'repositories_malformed' USING ERRCODE='23514';
  END IF;
 END IF;

 SELECT a.generation, a.replayed INTO applied
 FROM rb_authority.lifecycle_apply(payload - 'shared_writers' - 'repositories', token_digest, expected_config, minimum_lifetime) AS a;

 want_present := (p_shared_writers IS NOT NULL);
 IF NOT applied.replayed THEN
  IF want_present THEN
   INSERT INTO rb_authority.shared_writer_generations(deployment_id, generation)
   VALUES(cfg.deployment_id, applied.generation);
   INSERT INTO rb_authority.shared_writers(deployment_id, generation, scope, account)
   SELECT cfg.deployment_id, applied.generation, sw_elem.val->>'scope', acct.val
   FROM jsonb_array_elements(p_shared_writers) AS sw_elem(val),
        jsonb_array_elements_text(sw_elem.val->'accounts') AS acct(val);
  END IF;
  -- lifecycle_apply has just disabled every managed compartment (repository ones included) and removed every
  -- lifecycle grant; each exported record gets its compartment back with this generation's grants.
  IF repos IS NOT NULL THEN
   FOR item IN SELECT value FROM jsonb_array_elements(repos) LOOP
    SELECT c.id, EXISTS(SELECT 1 FROM rb_authority.managed_compartments m WHERE m.deployment_id=c.deployment_id AND m.compartment_id=c.id)
    INTO cid, managed FROM rb_authority.compartments c
    WHERE c.deployment_id=cfg.deployment_id AND c.kind='repository' AND c.stable_id='repo:' || (item->>'id');
    IF FOUND AND NOT managed THEN RAISE EXCEPTION 'adoption refused' USING ERRCODE='23514'; END IF;
    IF NOT FOUND THEN
     cid := gen_random_uuid();
     INSERT INTO rb_authority.compartments VALUES(cid, cfg.deployment_id, 'repository', 'repo:' || (item->>'id'), item->>'label', 'pending');
     INSERT INTO rb_authority.managed_compartments VALUES(cfg.deployment_id, cid);
    END IF;
    UPDATE rb_authority.compartments SET label=item->>'label',
     state=CASE WHEN (item->>'active')::boolean THEN 'active' ELSE 'disabled' END
    WHERE id=cid AND deployment_id=cfg.deployment_id;
    FOR g IN SELECT value FROM jsonb_array_elements(item->'grants') LOOP
     INSERT INTO rb_authority.compartment_grants VALUES(cfg.deployment_id, cid, g->>'subject_type', g->>'subject_id', 'read',
       'lifecycle', g->>'consent_ref', applied.generation,
       CASE WHEN g->>'subject_type'='user' THEN g->>'subject_id' END, CASE WHEN g->>'subject_type'='group' THEN g->>'subject_id' END)
     ON CONFLICT(compartment_id, subject_type, subject_id, operation) DO NOTHING;
    END LOOP;
   END LOOP;
  END IF;
 ELSE
  have_present := EXISTS(
   SELECT 1 FROM rb_authority.shared_writer_generations swg
   WHERE swg.deployment_id=cfg.deployment_id AND swg.generation=applied.generation
  );
  IF have_present IS DISTINCT FROM want_present THEN
   RAISE EXCEPTION 'replay conflict/shared_writers' USING ERRCODE='23514';
  END IF;
  IF want_present THEN
   SELECT COALESCE(array_agg(DISTINCT acct.val ORDER BY acct.val), ARRAY[]::text[]) INTO want_accounts
   FROM jsonb_array_elements(p_shared_writers) AS sw_elem(val),
        jsonb_array_elements_text(sw_elem.val->'accounts') AS acct(val);
   SELECT COALESCE(array_agg(sw.account ORDER BY sw.account), ARRAY[]::text[]) INTO have_accounts
   FROM rb_authority.shared_writers sw
   WHERE sw.deployment_id=cfg.deployment_id AND sw.generation=applied.generation AND sw.scope='organisation';
   IF want_accounts IS DISTINCT FROM have_accounts THEN
    RAISE EXCEPTION 'replay conflict/shared_writers' USING ERRCODE='23514';
   END IF;
  END IF;
  -- A replay (the same signed snapshot again) changes no repository compartment: the generation's first apply wrote
  -- them. A generation first applied before this migration keeps none until the next generation (fail closed).
 END IF;
 RETURN QUERY SELECT applied.generation, applied.replayed;
END $fn$;

-- ---- 4. Explicit PUBLIC EXECUTE revocation on every 0028 function ----

REVOKE ALL ON FUNCTION
 rb_authority.repository_grant_guard(),
 rb_authority.lifecycle_apply_v2(jsonb,jsonb,text,text,integer),
 rb_access.native_scope(uuid,uuid,text,text[],text,text),
 rb_access.native_scope_v2(uuid,uuid,text,text[],text,text),
 rb_access.codemap_scope(uuid,uuid,text,text[],text,text),
 rb_erasure.registry_guard(),
 rb_erasure.base_affected_tables(),
 rb_erasure.affected_tables()
FROM PUBLIC;
