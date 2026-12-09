-- Registered migration 0029: Native PG notes read capabilities, native PG statistics (v2),
-- and active vector generation metadata for relaybrain_native (E1120, E1121, E1122).
--
-- Security model (matching 0007, 0008, 0016, 0020):
--   * Every function is STABLE SECURITY DEFINER SET search_path=pg_catalog, owned by relaybrain_lexical_owner
--     (provision-native-notes-stats.sql), with EXECUTE revoked from PUBLIC and granted only to relaybrain_native.
--   * Every function asserts session_user is bound to (p_deployment, p_chain) in rb_access.native_logins.
--   * Every caller-scope parameter is bounded strictly before any query executes.

DO $guard$
DECLARE
 owner_name text;
 is_super boolean;
 fn text;
BEGIN
 IF to_regnamespace('rb_notes') IS NULL OR to_regclass('rb_notes.links') IS NULL THEN
  RAISE EXCEPTION '0029_native_notes_and_stats needs 0017_notes' USING ERRCODE='55000';
 END IF;
 IF to_regnamespace('rb_documents') IS NULL OR to_regclass('rb_documents.documents') IS NULL THEN
  RAISE EXCEPTION '0029_native_notes_and_stats needs 0022_documents' USING ERRCODE='55000';
 END IF;
 IF to_regnamespace('rb_model') IS NULL OR to_regclass('rb_model.generation_heads') IS NULL THEN
  RAISE EXCEPTION '0029_native_notes_and_stats needs 0011_generations' USING ERRCODE='55000';
 END IF;
 IF to_regprocedure('rb_authority.lifecycle_apply_v2(jsonb,jsonb,text,text,integer)') IS NULL
    OR to_regprocedure('rb_notes.base_grant_guard()') IS NULL
    OR to_regprocedure('rb_authority.repository_grant_guard()') IS NULL THEN
  RAISE EXCEPTION '0029_native_notes_and_stats needs 0028_codemap_foundations' USING ERRCODE='55000';
 END IF;
 IF to_regprocedure('rb_notes.native_note_head(uuid,uuid,text,uuid[],text[],text[])') IS NOT NULL THEN
  RAISE EXCEPTION '0029_native_notes_and_stats is already applied' USING ERRCODE='55000';
 END IF;
 SELECT r.rolsuper INTO is_super FROM pg_catalog.pg_roles r WHERE r.rolname=current_user;
 FOREACH fn IN ARRAY ARRAY[
  'rb_authority.lifecycle_apply_v2(jsonb,jsonb,text,text,integer)',
  'rb_notes.base_grant_guard()',
  'rb_authority.repository_grant_guard()'
 ] LOOP
  SELECT pg_catalog.pg_get_userbyid(p.proowner) INTO owner_name
  FROM pg_catalog.pg_proc p WHERE p.oid=fn::regprocedure;
  IF NOT is_super AND owner_name IS DISTINCT FROM current_user THEN
   RAISE EXCEPTION '0029_native_notes_and_stats requires ownership of % (currently owned by %)', fn, owner_name
    USING ERRCODE='42501';
  END IF;
 END LOOP;
END
$guard$;

CREATE FUNCTION rb_notes.native_note_head(
 p_deployment uuid, p_chain uuid, p_ref text,
 p_compartments uuid[], p_kinds text[], p_categories text[]
)
RETURNS TABLE(
 ref text, title text, kind text, category text,
 compartment_id uuid, compartment_label text, compartment_kind text,
 note_type text, publication_version bigint
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native notes binding' USING ERRCODE='42501'; END IF;
 IF p_ref IS NULL OR p_ref COLLATE "C" !~ '^(note|doc)/[0-9a-f]{32}$'
 OR p_compartments IS NULL OR cardinality(p_compartments)>1024
 OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
 OR EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)
   OR EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)))
 THEN RAISE EXCEPTION 'native notes bounds' USING ERRCODE='23514'; END IF;
 RETURN QUERY
 SELECT h.ref, h.title, h.kind, h.category,
  h.compartment_id, c.label, c.kind, n.note_type, h.publication_version
 FROM rb_publication.heads h
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
 LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
 WHERE h.deployment_id=p_deployment AND h.ref=p_ref
  AND NOT h.tombstoned AND c.state='active'
  AND h.compartment_id=ANY(p_compartments::uuid[])
  AND h.kind=ANY(p_kinds::text[])
  AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
  AND (
   (starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
   OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned
       AND NOT d.review_paused AND NOT d.erased AND d.compartment_id=h.compartment_id
       AND NOT rb_documents.erasure_open(d.deployment_id, d.ref))
  );
END
$f$;

CREATE FUNCTION rb_notes.native_links(
 p_deployment uuid, p_chain uuid, p_start text,
 p_compartments uuid[], p_kinds text[], p_categories text[],
 p_after_token text, p_limit integer
)
RETURNS TABLE(
 ref text, title text, kind text, category text,
 compartment_id uuid, compartment_label text, compartment_kind text,
 token text, anchor_text text
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native notes binding' USING ERRCODE='42501'; END IF;
 IF p_start IS NULL OR p_start COLLATE "C" !~ '^(note|doc)/[0-9a-f]{32}$'
 OR p_compartments IS NULL OR cardinality(p_compartments)>1024
 OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
 OR EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)
   OR EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)))
 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 25
 OR (p_after_token IS NOT NULL AND p_after_token COLLATE "C" !~ '^rb:link/[0-9a-f]{32}$')
 THEN RAISE EXCEPTION 'native notes bounds' USING ERRCODE='23514'; END IF;
 RETURN QUERY
 WITH dedup AS (
  SELECT DISTINCT ON (h.ref)
   h.ref, h.title, h.kind, h.category,
   h.compartment_id, c.label AS compartment_label, c.kind AS compartment_kind,
   l.token, l.anchor_text
  FROM rb_publication.heads f
  JOIN rb_notes.links l ON l.deployment_id=f.deployment_id AND l.from_ref=f.ref AND l.from_version=f.publication_version
  JOIN rb_publication.heads h ON h.deployment_id=l.deployment_id AND h.ref=l.target
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
  JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  WHERE f.deployment_id=p_deployment AND f.ref=p_start AND NOT f.tombstoned
   AND l.link_kind='note' AND l.target<>p_start
   AND NOT h.tombstoned AND c.state='active'
   AND h.compartment_id=ANY(p_compartments::uuid[])
   AND h.kind=ANY(p_kinds::text[])
   AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
  ORDER BY h.ref, l.token COLLATE "C" ASC
 )
 SELECT d.ref, d.title, d.kind, d.category, d.compartment_id, d.compartment_label, d.compartment_kind, d.token, d.anchor_text
 FROM dedup d
 WHERE p_after_token IS NULL OR d.token COLLATE "C" > p_after_token COLLATE "C"
 ORDER BY d.token COLLATE "C" ASC
 LIMIT p_limit;
END
$f$;

CREATE FUNCTION rb_notes.native_backlinks(
 p_deployment uuid, p_chain uuid, p_start text,
 p_compartments uuid[], p_kinds text[], p_categories text[],
 p_after_ref text, p_limit integer
)
RETURNS TABLE(
 ref text, title text, kind text, category text,
 compartment_id uuid, compartment_label text, compartment_kind text
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native notes binding' USING ERRCODE='42501'; END IF;
 IF p_start IS NULL OR p_start COLLATE "C" !~ '^(note|doc)/[0-9a-f]{32}$'
 OR p_compartments IS NULL OR cardinality(p_compartments)>1024
 OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
 OR EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)
   OR EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)))
 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 25
 OR (p_after_ref IS NOT NULL AND p_after_ref COLLATE "C" !~ '^note/[0-9a-f]{32}$')
 THEN RAISE EXCEPTION 'native notes bounds' USING ERRCODE='23514'; END IF;
 RETURN QUERY
 WITH matched AS (
  SELECT DISTINCT
   h.ref, h.title, h.kind, h.category,
   h.compartment_id, c.label AS compartment_label, c.kind AS compartment_kind
  FROM rb_notes.links l
  JOIN rb_publication.heads h ON h.deployment_id=l.deployment_id AND h.ref=l.from_ref AND h.publication_version=l.from_version
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
  JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  WHERE l.deployment_id=p_deployment AND l.link_kind='note' AND l.target=p_start AND l.from_ref<>p_start
   AND NOT h.tombstoned AND c.state='active'
   AND h.compartment_id=ANY(p_compartments::uuid[])
   AND h.kind=ANY(p_kinds::text[])
   AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
   AND (p_after_ref IS NULL OR h.ref COLLATE "C" > p_after_ref COLLATE "C")
 )
 SELECT m.ref, m.title, m.kind, m.category, m.compartment_id, m.compartment_label, m.compartment_kind
 FROM matched m
 ORDER BY m.ref COLLATE "C" ASC
 LIMIT p_limit;
END
$f$;

CREATE FUNCTION rb_notes.native_edges(
 p_deployment uuid, p_chain uuid, p_refs text[],
 p_compartments uuid[], p_kinds text[], p_categories text[]
)
RETURNS TABLE(from_ref text, to_ref text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native notes binding' USING ERRCODE='42501'; END IF;
 IF p_refs IS NULL OR cardinality(p_refs) NOT BETWEEN 1 AND 25 OR array_ndims(p_refs)<>1
 OR EXISTS(SELECT 1 FROM unnest(p_refs) x WHERE x IS NULL OR x COLLATE "C" !~ '^(note|doc)/[0-9a-f]{32}$')
 OR p_compartments IS NULL OR cardinality(p_compartments)>1024
 OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
 OR EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)
   OR EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)))
 THEN RAISE EXCEPTION 'native notes bounds' USING ERRCODE='23514'; END IF;
 RETURN QUERY
 WITH visible AS (
  SELECT h.ref, h.publication_version
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
  JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  WHERE h.deployment_id=p_deployment AND h.ref=ANY(p_refs::text[])
   AND NOT h.tombstoned AND c.state='active'
   AND h.compartment_id=ANY(p_compartments::uuid[])
   AND h.kind=ANY(p_kinds::text[])
   AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
 )
 , dedup AS (
  SELECT DISTINCT l.from_ref, l.target AS to_ref
  FROM visible vf
  JOIN rb_notes.links l ON l.deployment_id=p_deployment AND l.from_ref=vf.ref AND l.from_version=vf.publication_version
  JOIN visible vt ON vt.ref=l.target
  WHERE l.link_kind='note' AND l.from_ref<>l.target
 )
 SELECT d.from_ref, d.to_ref FROM dedup d
 ORDER BY d.from_ref COLLATE "C" ASC, d.to_ref COLLATE "C" ASC;
END
$f$;

CREATE FUNCTION rb_notes.native_list(
 p_deployment uuid, p_chain uuid,
 p_compartments uuid[], p_kinds text[], p_categories text[],
 p_compartment_id uuid, p_note_type text, p_order text,
 p_after_key text, p_after_ref text, p_limit integer
)
RETURNS TABLE(
 ref text, title text, kind text, category text,
 compartment_id uuid, compartment_label text, compartment_kind text,
 note_type text, sort_key text
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native notes binding' USING ERRCODE='42501'; END IF;
 IF p_compartments IS NULL OR cardinality(p_compartments)>1024
 OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
 OR EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)
   OR EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)))
 OR (p_note_type IS NOT NULL AND p_note_type COLLATE "C" !~ '^[A-Za-z0-9_-]{1,64}$')
 OR p_order NOT IN ('title','path')
 OR (p_after_key IS NULL) <> (p_after_ref IS NULL)
 OR (p_after_ref IS NOT NULL AND (length(p_after_key)>1024 OR p_after_ref COLLATE "C" !~ '^(note|doc)/[0-9a-f]{32}$'))
 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 25
 THEN RAISE EXCEPTION 'native notes bounds' USING ERRCODE='23514'; END IF;
 RETURN QUERY
 WITH readable AS (
  SELECT h.ref, h.title, h.kind, h.category,
   h.compartment_id, c.label AS compartment_label, c.kind AS compartment_kind,
   COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS note_type,
   CASE WHEN p_order='path' THEN h.ref ELSE lower(h.title) END AS sort_key
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
  LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
  WHERE h.deployment_id=p_deployment
   AND NOT h.tombstoned AND c.state='active'
   AND h.compartment_id=ANY(p_compartments::uuid[])
   AND (p_compartment_id IS NULL OR h.compartment_id=p_compartment_id)
   AND h.kind=ANY(p_kinds::text[])
   AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
   AND (
    (starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
    OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned
        AND NOT d.review_paused AND NOT d.erased AND d.compartment_id=h.compartment_id
        AND NOT rb_documents.erasure_open(d.deployment_id, d.ref))
   )
 )
 SELECT r.ref, r.title, r.kind, r.category, r.compartment_id, r.compartment_label, r.compartment_kind, r.note_type, r.sort_key
 FROM readable r
 WHERE (p_note_type IS NULL OR r.note_type=p_note_type)
  AND (
   p_after_ref IS NULL
   OR r.sort_key COLLATE "C" > p_after_key COLLATE "C"
   OR (r.sort_key COLLATE "C" = p_after_key COLLATE "C" AND r.ref COLLATE "C" > p_after_ref COLLATE "C")
  )
 ORDER BY r.sort_key COLLATE "C" ASC, r.ref COLLATE "C" ASC
 LIMIT p_limit;
END
$f$;

CREATE FUNCTION rb_notes.native_list_clusters(
 p_deployment uuid, p_chain uuid,
 p_compartments uuid[], p_kinds text[], p_categories text[],
 p_compartment_id uuid, p_note_type text, p_group text, p_order text, p_max_clusters integer
)
RETURNS TABLE(
 cluster_id text, kind text, label text, category text, compartment_id uuid,
 note_count integer, document_count integer, moc_count integer
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native notes binding' USING ERRCODE='42501'; END IF;
 IF p_compartments IS NULL OR cardinality(p_compartments)>1024
 OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
 OR EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)
   OR EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)))
 OR (p_note_type IS NOT NULL AND p_note_type COLLATE "C" !~ '^[A-Za-z0-9_-]{1,64}$')
 OR p_group NOT IN ('compartment','category','moc')
 OR p_order NOT IN ('title','path')
 OR p_max_clusters IS NULL OR p_max_clusters NOT BETWEEN 1 AND 61
 THEN RAISE EXCEPTION 'native notes bounds' USING ERRCODE='23514'; END IF;

 IF p_group='compartment' THEN
  RETURN QUERY
  SELECT
   'cluster:compartment:' || h.compartment_id::text,
   'compartment'::text,
   COALESCE(NULLIF(left(btrim(regexp_replace(c.label, E'[\\x00-\\x1f\\x7f]', ' ', 'g')), 200), ''), c.stable_id, h.compartment_id::text),
   NULL::text,
   h.compartment_id,
   LEAST(count(*)::integer, 1000000),
   LEAST(count(*) FILTER (WHERE starts_with(h.ref,'doc/'))::integer, 1000000),
   LEAST(count(*) FILTER (WHERE coalesce(n.note_type,'')='moc' OR h.category='relaybrain:note-moc')::integer, 1000000)
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
  LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'
   AND h.compartment_id=ANY(p_compartments::uuid[])
   AND (p_compartment_id IS NULL OR h.compartment_id=p_compartment_id)
   AND h.kind=ANY(p_kinds::text[])
   AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
   AND (
    (starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
    OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned
        AND NOT d.review_paused AND NOT d.erased AND d.compartment_id=h.compartment_id
        AND NOT rb_documents.erasure_open(d.deployment_id, d.ref))
   )
   AND (p_note_type IS NULL OR COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END)=p_note_type)
  GROUP BY h.compartment_id, c.label, c.stable_id
  ORDER BY COALESCE(NULLIF(left(btrim(regexp_replace(c.label, E'[\\x00-\\x1f\\x7f]', ' ', 'g')), 200), ''), c.stable_id, h.compartment_id::text) COLLATE "C" ASC, h.compartment_id::text COLLATE "C" ASC
  LIMIT p_max_clusters;
 ELSIF p_group='category' THEN
  RETURN QUERY
  SELECT
   'cluster:category:' || h.category,
   'category'::text,
   COALESCE(NULLIF(left(btrim(regexp_replace(regexp_replace(h.category,'^relaybrain:(note-)?',''), E'[\\x00-\\x1f\\x7f]', ' ', 'g')), 200), ''), h.category),
   h.category,
   NULL::uuid,
   LEAST(count(*)::integer, 1000000),
   LEAST(count(*) FILTER (WHERE starts_with(h.ref,'doc/'))::integer, 1000000),
   LEAST(count(*) FILTER (WHERE coalesce(n.note_type,'')='moc' OR h.category='relaybrain:note-moc')::integer, 1000000)
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
  LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'
   AND h.compartment_id=ANY(p_compartments::uuid[])
   AND (p_compartment_id IS NULL OR h.compartment_id=p_compartment_id)
   AND h.kind=ANY(p_kinds::text[])
   AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
   AND (
    (starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
    OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned
        AND NOT d.review_paused AND NOT d.erased AND d.compartment_id=h.compartment_id
        AND NOT rb_documents.erasure_open(d.deployment_id, d.ref))
   )
   AND (p_note_type IS NULL OR COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END)=p_note_type)
  GROUP BY h.category
  ORDER BY h.category COLLATE "C" ASC
  LIMIT p_max_clusters;
 ELSE
  RETURN QUERY
  WITH readable AS (
   SELECT h.ref, h.title, h.category, h.compartment_id, h.publication_version,
    COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS note_type
   FROM rb_publication.heads h
   JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
   LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
   LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
   WHERE h.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'
    AND h.compartment_id=ANY(p_compartments::uuid[])
    AND (p_compartment_id IS NULL OR h.compartment_id=p_compartment_id)
    AND h.kind=ANY(p_kinds::text[])
    AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
    AND (
     (starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
     OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned
         AND NOT d.review_paused AND NOT d.erased AND d.compartment_id=h.compartment_id
         AND NOT rb_documents.erasure_open(d.deployment_id, d.ref))
    )
    AND (p_note_type IS NULL OR COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END)=p_note_type)
  ),
  mocs AS (
   SELECT r.ref, r.title, r.category, r.compartment_id, r.publication_version
   FROM readable r
   WHERE starts_with(r.ref,'note/') AND (r.note_type='moc' OR r.category='relaybrain:note-moc')
  ),
  members AS (
   SELECT m.ref AS moc_ref, m.ref AS member_ref FROM mocs m
   UNION
   SELECT m.ref AS moc_ref, l.target AS member_ref
   FROM mocs m
   JOIN rb_notes.links l ON l.deployment_id=p_deployment AND l.from_ref=m.ref AND l.from_version=m.publication_version
   JOIN readable r ON r.ref=l.target
   WHERE l.link_kind='note'
  )
  SELECT
   'cluster:moc:' || left(encode(pg_catalog.sha256(convert_to(m.compartment_id::text || ':' || m.ref, 'UTF8')), 'hex'), 24),
   'moc'::text,
   COALESCE(NULLIF(left(btrim(regexp_replace(m.title, E'[\\x00-\\x1f\\x7f]', ' ', 'g')), 200), ''), 'MOC'),
   m.category,
   m.compartment_id,
   LEAST(count(DISTINCT mem.member_ref)::integer, 1000000),
   LEAST(count(DISTINCT mem.member_ref) FILTER (WHERE starts_with(mem.member_ref,'doc/'))::integer, 1000000),
   LEAST(count(DISTINCT mem.member_ref) FILTER (WHERE rm.note_type='moc' OR rm.category='relaybrain:note-moc')::integer, 1000000)
  FROM mocs m
  JOIN members mem ON mem.moc_ref=m.ref
  JOIN readable rm ON rm.ref=mem.member_ref
  GROUP BY m.ref, m.title, m.category, m.compartment_id
  ORDER BY CASE WHEN p_order='path' THEN m.ref ELSE lower(m.title) END COLLATE "C" ASC, m.ref COLLATE "C" ASC
  LIMIT p_max_clusters;
 END IF;
END
$f$;

CREATE FUNCTION rb_notes.native_list_galaxy(
 p_deployment uuid, p_chain uuid,
 p_compartments uuid[], p_kinds text[], p_categories text[],
 p_compartment_id uuid, p_note_type text, p_group text, p_cluster_ids text[]
)
RETURNS TABLE(orphan_count integer, from_cluster text, to_cluster text, weight integer)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
DECLARE v_orphans integer := 0;
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native notes binding' USING ERRCODE='42501'; END IF;
 IF p_compartments IS NULL OR cardinality(p_compartments)>1024
 OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
 OR EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)
   OR EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)))
 OR (p_note_type IS NOT NULL AND p_note_type COLLATE "C" !~ '^[A-Za-z0-9_-]{1,64}$')
 OR p_group NOT IN ('compartment','category','moc')
 OR p_cluster_ids IS NULL OR cardinality(p_cluster_ids)>60
 OR EXISTS(SELECT 1 FROM unnest(p_cluster_ids) x WHERE x IS NULL OR length(x)>200)
 THEN RAISE EXCEPTION 'native notes bounds' USING ERRCODE='23514'; END IF;

 WITH readable AS (
  SELECT h.ref, h.category, h.compartment_id, h.publication_version,
   COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS note_type
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
  LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'
   AND h.compartment_id=ANY(p_compartments::uuid[])
   AND (p_compartment_id IS NULL OR h.compartment_id=p_compartment_id)
   AND h.kind=ANY(p_kinds::text[])
   AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
   AND (
    (starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
    OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned
        AND NOT d.review_paused AND NOT d.erased AND d.compartment_id=h.compartment_id
        AND NOT rb_documents.erasure_open(d.deployment_id, d.ref))
   )
   AND (p_note_type IS NULL OR COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END)=p_note_type)
 ),
 edges_readable AS (
  SELECT DISTINCT l.from_ref, l.target AS to_ref
  FROM readable rf
  JOIN rb_notes.links l ON l.deployment_id=p_deployment AND l.from_ref=rf.ref AND l.from_version=rf.publication_version
  JOIN readable rt ON rt.ref=l.target
  WHERE l.link_kind='note' AND l.from_ref<>l.target
 ),
 connected AS (
  SELECT from_ref AS ref FROM edges_readable
  UNION
  SELECT to_ref AS ref FROM edges_readable
 )
 SELECT LEAST(count(*)::integer, 1000000) INTO v_orphans
 FROM readable r LEFT JOIN connected co ON co.ref=r.ref WHERE co.ref IS NULL;

 RETURN QUERY SELECT v_orphans, NULL::text, NULL::text, NULL::integer;

 IF cardinality(p_cluster_ids) >= 2 THEN
  RETURN QUERY
  WITH readable AS (
   SELECT h.ref, h.category, h.compartment_id, h.publication_version,
    COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS note_type
   FROM rb_publication.heads h
   JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
   LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
   LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
   WHERE h.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'
    AND h.compartment_id=ANY(p_compartments::uuid[])
    AND (p_compartment_id IS NULL OR h.compartment_id=p_compartment_id)
    AND h.kind=ANY(p_kinds::text[])
    AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
    AND (
     (starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
     OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned
         AND NOT d.review_paused AND NOT d.erased AND d.compartment_id=h.compartment_id
         AND NOT rb_documents.erasure_open(d.deployment_id, d.ref))
    )
    AND (p_note_type IS NULL OR COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END)=p_note_type)
  ),
  note_clusters AS (
   SELECT r.ref, 'cluster:compartment:' || r.compartment_id::text AS cid FROM readable r WHERE p_group='compartment'
   UNION ALL
   SELECT r.ref, 'cluster:category:' || r.category AS cid FROM readable r WHERE p_group='category'
   UNION ALL
   SELECT m.ref, 'cluster:moc:' || left(encode(pg_catalog.sha256(convert_to(m.compartment_id::text || ':' || m.ref, 'UTF8')), 'hex'), 24) AS cid
   FROM readable m WHERE p_group='moc' AND starts_with(m.ref,'note/') AND (m.note_type='moc' OR m.category='relaybrain:note-moc')
   UNION ALL
   SELECT l.target AS ref, 'cluster:moc:' || left(encode(pg_catalog.sha256(convert_to(m.compartment_id::text || ':' || m.ref, 'UTF8')), 'hex'), 24) AS cid
   FROM readable m
   JOIN rb_notes.links l ON l.deployment_id=p_deployment AND l.from_ref=m.ref AND l.from_version=m.publication_version
   JOIN readable rt ON rt.ref=l.target
   WHERE p_group='moc' AND starts_with(m.ref,'note/') AND (m.note_type='moc' OR m.category='relaybrain:note-moc') AND l.link_kind='note'
  ),
  kept_nc AS (
   SELECT DISTINCT ref, cid FROM note_clusters WHERE cid=ANY(p_cluster_ids::text[])
  ),
  edges_readable AS (
   SELECT DISTINCT l.from_ref, l.target AS to_ref
   FROM readable rf
   JOIN rb_notes.links l ON l.deployment_id=p_deployment AND l.from_ref=rf.ref AND l.from_version=rf.publication_version
   JOIN readable rt ON rt.ref=l.target
   WHERE l.link_kind='note' AND l.from_ref<>l.target
  ),
  pairs AS (
   SELECT
    CASE WHEN ca.cid < cb.cid THEN ca.cid ELSE cb.cid END AS from_cluster,
    CASE WHEN ca.cid < cb.cid THEN cb.cid ELSE ca.cid END AS to_cluster
   FROM edges_readable e
   JOIN kept_nc ca ON ca.ref=e.from_ref
   JOIN kept_nc cb ON cb.ref=e.to_ref
   WHERE ca.cid <> cb.cid
  )
  SELECT NULL::integer, p.from_cluster, p.to_cluster, LEAST(count(*)::integer, 1000000)
  FROM pairs p
  GROUP BY p.from_cluster, p.to_cluster
  ORDER BY 4 DESC, p.from_cluster COLLATE "C" ASC, p.to_cluster COLLATE "C" ASC
  LIMIT 240;
 END IF;
END
$f$;

CREATE FUNCTION rb_notes.native_own_stats(
 p_deployment uuid, p_chain uuid,
 p_compartments uuid[], p_kinds text[], p_categories text[]
)
RETURNS TABLE(
 index_updated_at timestamptz,
 notes_count integer, mocs_count integer, documents_count integer,
 wikilink_edges_count integer, orphans_count integer,
 tier_counts jsonb,
 digestion_working integer, digestion_digested integer, digestion_paused integer, digestion_failed integer
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
DECLARE
 v_updated timestamptz;
 v_notes integer := 0;
 v_mocs integer := 0;
 v_docs integer := 0;
 v_edges integer := 0;
 v_orphans integer := 0;
 v_tiers jsonb := '{}'::jsonb;
 v_work integer := 0;
 v_dig integer := 0;
 v_pause integer := 0;
 v_fail integer := 0;
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native notes binding' USING ERRCODE='42501'; END IF;
 IF p_compartments IS NULL OR cardinality(p_compartments)>1024
 OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
 OR EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)
   OR EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)))
 THEN RAISE EXCEPTION 'native stats bounds' USING ERRCODE='23514'; END IF;

 WITH readable AS (
  SELECT h.ref, h.category, h.publication_version,
   COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS tier,
   GREATEST(n.updated_at, d.created_at) AS ts
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
  LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'
   AND h.compartment_id=ANY(p_compartments::uuid[])
   AND h.kind=ANY(p_kinds::text[])
   AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
   AND (
    (starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
    OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned
        AND NOT d.review_paused AND NOT d.erased AND d.compartment_id=h.compartment_id
        AND NOT rb_documents.erasure_open(d.deployment_id, d.ref))
   )
 )
 SELECT
  max(r.ts),
  count(*)::integer,
  count(*) FILTER (WHERE r.tier='moc' OR r.category='relaybrain:note-moc')::integer,
  count(*) FILTER (WHERE starts_with(r.ref,'doc/'))::integer
 INTO v_updated, v_notes, v_mocs, v_docs
 FROM readable r;

 WITH readable AS (
  SELECT h.ref, h.category, h.publication_version,
   COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS tier
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
  LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'
   AND h.compartment_id=ANY(p_compartments::uuid[])
   AND h.kind=ANY(p_kinds::text[])
   AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
   AND (
    (starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
    OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned
        AND NOT d.review_paused AND NOT d.erased AND d.compartment_id=h.compartment_id
        AND NOT rb_documents.erasure_open(d.deployment_id, d.ref))
   )
 ),
 by_t AS (
  SELECT r.tier, count(*)::integer AS cnt FROM readable r GROUP BY r.tier
 )
 SELECT COALESCE(jsonb_object_agg(by_t.tier, by_t.cnt), '{}'::jsonb) INTO v_tiers FROM by_t;

 WITH readable AS (
  SELECT h.ref, h.publication_version
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
  LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'
   AND h.compartment_id=ANY(p_compartments::uuid[])
   AND h.kind=ANY(p_kinds::text[])
   AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
   AND (
    (starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
    OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned
        AND NOT d.review_paused AND NOT d.erased AND d.compartment_id=h.compartment_id
        AND NOT rb_documents.erasure_open(d.deployment_id, d.ref))
   )
 ),
 edges_readable AS (
  SELECT DISTINCT l.from_ref, l.target AS to_ref
  FROM readable rf
  JOIN rb_notes.links l ON l.deployment_id=p_deployment AND l.from_ref=rf.ref AND l.from_version=rf.publication_version
  JOIN readable rt ON rt.ref=l.target
  WHERE l.link_kind='note' AND l.from_ref<>l.target
 ),
 connected AS (
  SELECT from_ref AS ref FROM edges_readable
  UNION
  SELECT to_ref AS ref FROM edges_readable
 )
 SELECT
  (SELECT count(*)::integer FROM edges_readable),
  (SELECT count(*)::integer FROM readable r LEFT JOIN connected co ON co.ref=r.ref WHERE co.ref IS NULL)
 INTO v_edges, v_orphans;

 IF 'docs' = ANY(p_kinds::text[]) THEN
  SELECT
   count(*) FILTER (WHERE NOT d.review_paused AND (d.digestion_state='queued' OR (d.digestion_state='quarantined' AND d.released_sha256 IS NOT NULL)))::integer,
   count(*) FILTER (WHERE NOT d.review_paused AND d.digestion_state='done')::integer,
   count(*) FILTER (WHERE d.review_paused OR (d.digestion_state='quarantined' AND d.released_sha256 IS NULL))::integer,
   count(*) FILTER (WHERE NOT d.review_paused AND left(d.digestion_state, 7)='absent:')::integer
  INTO v_work, v_dig, v_pause, v_fail
  FROM rb_documents.documents d
  WHERE d.deployment_id=p_deployment AND NOT d.tombstoned AND NOT d.erased
   AND NOT rb_documents.erasure_open(d.deployment_id, d.ref)
   AND d.compartment_id=ANY(p_compartments::uuid[]);
 END IF;

 RETURN QUERY SELECT v_updated, v_notes, v_mocs, v_docs, v_edges, v_orphans, v_tiers, v_work, v_dig, v_pause, v_fail;
END
$f$;

CREATE FUNCTION rb_notes.native_estate_stats(p_deployment uuid, p_chain uuid)
RETURNS TABLE(
 as_of timestamptz,
 notes_total integer, mocs_total integer, documents_total integer,
 links_total integer, compartments_total integer,
 active_generation_id uuid, vector_dimensions integer, vector_metric text, vector_indexed boolean,
 vectors_count integer, vector_coverage_ratio double precision,
 digestion_working integer, digestion_digested integer, digestion_paused integer, digestion_failed integer
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
DECLARE
 v_as_of timestamptz := clock_timestamp();
 v_notes integer := 0;
 v_mocs integer := 0;
 v_docs integer := 0;
 v_links integer := 0;
 v_comps integer := 0;
 v_gen uuid := NULL;
 v_dims integer := NULL;
 v_metric text := NULL;
 v_indexed boolean := false;
 v_vecs integer := 0;
 v_cov double precision := 0.0;
 v_work integer := 0;
 v_dig integer := 0;
 v_pause integer := 0;
 v_fail integer := 0;
 v_live_heads integer := 0;
 v_covered_heads integer := 0;
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native stats binding' USING ERRCODE='42501'; END IF;

 SELECT
  COALESCE(GREATEST(max(n.updated_at), max(d.created_at)), clock_timestamp()),
  count(*) FILTER (WHERE starts_with(h.ref,'note/') AND n.ref IS NOT NULL)::integer,
  count(*) FILTER (WHERE starts_with(h.ref,'note/') AND (n.note_type='moc' OR h.category='relaybrain:note-moc'))::integer,
  count(*) FILTER (WHERE starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned AND NOT d.erased)::integer
 INTO v_as_of, v_notes, v_mocs, v_docs
 FROM rb_publication.heads h
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id AND c.state='active'
 LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
 LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
 WHERE h.deployment_id=p_deployment AND NOT h.tombstoned;

 SELECT count(*)::integer INTO v_links
 FROM rb_publication.heads h
 JOIN rb_notes.links l ON l.deployment_id=h.deployment_id AND l.from_ref=h.ref AND l.from_version=h.publication_version
 WHERE h.deployment_id=p_deployment AND NOT h.tombstoned AND l.link_kind='note';

 SELECT count(*)::integer INTO v_comps
 FROM rb_authority.compartments c WHERE c.deployment_id=p_deployment AND c.state='active';

 SELECT
  gh.generation_id, pg.dimensions, pg.metric,
  (pg_catalog.to_regclass('rb_model.projection_hnsw_' || left(encode(pg_catalog.sha256(convert_to(gh.deployment_id::text || '/' || gh.generation_id::text, 'UTF8')), 'hex'), 32)) IS NOT NULL)
 INTO v_gen, v_dims, v_metric, v_indexed
 FROM rb_model.generation_heads gh
 JOIN rb_model.processing_generations pg ON pg.deployment_id=gh.deployment_id AND pg.id=gh.generation_id
 WHERE gh.deployment_id=p_deployment AND pg.status='active';

 IF v_gen IS NOT NULL THEN
  SELECT count(*)::integer INTO v_vecs
  FROM rb_model.projections p WHERE p.deployment_id=p_deployment AND p.generation_id=v_gen;
  SELECT
   count(*)::integer,
   count(*) FILTER (WHERE EXISTS(
    SELECT 1 FROM rb_content.revisions r
    JOIN rb_model.projections p ON p.deployment_id=r.deployment_id AND p.revision_id=r.id AND p.generation_id=v_gen
    WHERE r.deployment_id=h.deployment_id AND r.ref=h.ref AND r.publication_version=h.publication_version
   ))::integer
  INTO v_live_heads, v_covered_heads
  FROM rb_publication.heads h
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned;
  IF v_live_heads > 0 THEN
   v_cov := round((v_covered_heads::numeric / v_live_heads::numeric), 4)::double precision;
  END IF;
 END IF;

 SELECT
  count(*) FILTER (WHERE NOT d.review_paused AND (d.digestion_state='queued' OR (d.digestion_state='quarantined' AND d.released_sha256 IS NOT NULL)))::integer,
  count(*) FILTER (WHERE NOT d.review_paused AND d.digestion_state='done')::integer,
  count(*) FILTER (WHERE d.review_paused OR (d.digestion_state='quarantined' AND d.released_sha256 IS NULL))::integer,
  count(*) FILTER (WHERE NOT d.review_paused AND left(d.digestion_state, 7)='absent:')::integer
 INTO v_work, v_dig, v_pause, v_fail
 FROM rb_documents.documents d
 WHERE d.deployment_id=p_deployment AND NOT d.tombstoned AND NOT d.erased
  AND NOT rb_documents.erasure_open(d.deployment_id, d.ref);

 RETURN QUERY SELECT v_as_of, v_notes, v_mocs, v_docs, v_links, v_comps,
  v_gen, v_dims, v_metric, COALESCE(v_indexed, false), v_vecs, v_cov,
  v_work, v_dig, v_pause, v_fail;
END
$f$;

CREATE FUNCTION rb_model.active_vector_generation(p_deployment uuid, p_chain uuid)
RETURNS TABLE(
 generation_id uuid, provider_config_id text, embedding_fingerprint text,
 dimensions integer, metric text, status text, indexed boolean
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'active generation binding' USING ERRCODE='42501'; END IF;
 RETURN QUERY
 SELECT
  gh.generation_id,
  pg.provider_config_id,
  pg.embedding_fingerprint,
  pg.dimensions,
  pg.metric,
  pg.status,
  (pg_catalog.to_regclass('rb_model.projection_hnsw_' || left(encode(pg_catalog.sha256(convert_to(gh.deployment_id::text || '/' || gh.generation_id::text, 'UTF8')), 'hex'), 32)) IS NOT NULL) AS indexed
 FROM rb_model.generation_heads gh
 JOIN rb_model.processing_generations pg ON pg.deployment_id=gh.deployment_id AND pg.id=gh.generation_id
 WHERE gh.deployment_id=p_deployment AND pg.status='active';
END
$f$;


-- Set-based lifecycle_apply_v2 and statement-level compartment_grants guard triggers so maximumSnapshot
-- (9999 accounts + 1000 repositories x 20 grants) applies well within the renewal period even under
-- contended 2-vCPU CI runners without changing any validation rule, error code, or table invariant.

DROP TRIGGER base_compartment_no_grant ON rb_authority.compartment_grants;
DROP TRIGGER repository_read_grants_only ON rb_authority.compartment_grants;

CREATE OR REPLACE FUNCTION rb_notes.base_grant_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 IF EXISTS(
  SELECT 1 FROM new_rows n
  JOIN rb_authority.compartments c ON c.deployment_id=n.deployment_id AND c.id=n.compartment_id
  WHERE c.kind='base'
 ) THEN
  RAISE EXCEPTION 'the shared base compartment takes no grant' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $f$;

CREATE OR REPLACE FUNCTION rb_authority.repository_grant_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 IF EXISTS(
  SELECT 1 FROM new_rows n
  JOIN rb_authority.compartments c ON c.deployment_id=n.deployment_id AND c.id=n.compartment_id
  WHERE n.operation<>'read' AND c.kind='repository'
 ) THEN
  RAISE EXCEPTION 'a repository compartment takes read grants only' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $f$;

CREATE TRIGGER base_compartment_no_grant AFTER INSERT ON rb_authority.compartment_grants
 REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION rb_notes.base_grant_guard();
CREATE TRIGGER base_compartment_no_grant_upd AFTER UPDATE ON rb_authority.compartment_grants
 REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION rb_notes.base_grant_guard();
CREATE TRIGGER repository_read_grants_only AFTER INSERT ON rb_authority.compartment_grants
 REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION rb_authority.repository_grant_guard();
CREATE TRIGGER repository_read_grants_only_upd AFTER UPDATE ON rb_authority.compartment_grants
 REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION rb_authority.repository_grant_guard();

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
 old record;
 core_payload jsonb;
 item jsonb;
 seen_scopes text[] := ARRAY[]::text[];
 gen bigint;
 issued timestamptz;
 expiry timestamptz;
 epoch bigint;
 n bigint;
 kind_value text;
 is_v2 boolean;
 expected_keys text[];
 check_keys text[];
 entity_count integer;
 want_present boolean;
 have_present boolean;
 want_accounts text[];
 have_accounts text[];
 repos jsonb;
 repo_grants bigint := 0;
 subjects jsonb;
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

 IF payload ? 'repositories' THEN
  repos := payload->'repositories';
  IF jsonb_typeof(repos) IS DISTINCT FROM 'array' OR jsonb_array_length(repos) > 1000
     OR jsonb_typeof(payload->'groups') IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'repositories_malformed' USING ERRCODE='23514';
  END IF;
  SELECT COALESCE(jsonb_object_agg(s.k, true), '{}'::jsonb) INTO subjects FROM (
   SELECT 'user:' || (x->>'id') AS k FROM jsonb_array_elements(payload->'accounts') x WHERE x->>'id' IS NOT NULL
   UNION ALL
   SELECT 'group:' || (x->>'id') FROM jsonb_array_elements(payload->'groups') x WHERE x->>'id' IS NOT NULL
  ) s;
  IF EXISTS(
   SELECT 1 FROM jsonb_array_elements(repos) AS r(v)
   WHERE jsonb_typeof(r.v) IS DISTINCT FROM 'object'
      OR jsonb_typeof(r.v->'id') IS DISTINCT FROM 'string'
      OR (r.v->>'id') COLLATE "C" !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      OR NOT COALESCE(rb_authority.lifecycle_text(r.v->'label'), false)
      OR jsonb_typeof(r.v->'active') IS DISTINCT FROM 'boolean'
      OR jsonb_typeof(r.v->'grants') IS DISTINCT FROM 'array'
      OR jsonb_array_length(r.v->'grants') < 1
  ) THEN
   RAISE EXCEPTION 'repositories_malformed' USING ERRCODE='23514';
  END IF;
  IF EXISTS(
   SELECT 1 FROM jsonb_array_elements(repos) AS r(v), jsonb_array_elements(r.v->'grants') AS rg(g)
   WHERE jsonb_typeof(rg.g) IS DISTINCT FROM 'object'
      OR (rg.g - 'subject_type' - 'subject_id' - 'operation' - 'consent_ref') <> '{}'::jsonb
      OR NOT (rg.g ?& ARRAY['subject_type','subject_id','operation','consent_ref'])
      OR rg.g->>'subject_type' NOT IN ('user','group')
      OR rg.g->>'operation' IS DISTINCT FROM 'read'
      OR NOT COALESCE(rb_authority.lifecycle_text(rg.g->'subject_id'), false)
      OR NOT COALESCE(rb_authority.lifecycle_text(rg.g->'consent_ref'), false)
      OR NOT subjects ? ((CASE WHEN rg.g->>'subject_type'='user' THEN 'user:' ELSE 'group:' END) || (rg.g->>'subject_id'))
  ) THEN
   RAISE EXCEPTION 'repositories_malformed' USING ERRCODE='23514';
  END IF;
  IF EXISTS(
   SELECT 1 FROM jsonb_array_elements(repos) WITH ORDINALITY AS r(v, ord), jsonb_array_elements(r.v->'grants') AS rg(g)
   GROUP BY r.ord, rg.g->>'subject_type', rg.g->>'subject_id' HAVING count(*) > 1
  ) THEN
   RAISE EXCEPTION 'repositories_malformed' USING ERRCODE='23514';
  END IF;
  SELECT COALESCE(sum(jsonb_array_length(r.v->'grants')), 0) INTO repo_grants
  FROM jsonb_array_elements(repos) AS r(v);
  IF repo_grants > 100000
     OR EXISTS(SELECT 1 FROM jsonb_array_elements(repos) x GROUP BY x->>'id' HAVING count(*) > 1) THEN
   RAISE EXCEPTION 'repositories_malformed' USING ERRCODE='23514';
  END IF;
 END IF;

 core_payload := payload - 'shared_writers' - 'repositories';
 SELECT d.*,cp.snapshot_digest,cp.last_iat,cp.source_config_version,cp.initialized INTO old
 FROM rb_authority.deployments d JOIN rb_authority.lifecycle_checkpoints cp ON cp.deployment_id=d.id
 WHERE d.id=cfg.deployment_id FOR UPDATE OF d,cp;
 IF NOT FOUND THEN RAISE EXCEPTION 'missing bootstrap' USING ERRCODE='23514'; END IF;
 IF expected_config IS DISTINCT FROM cfg.expected_config OR minimum_lifetime IS DISTINCT FROM cfg.minimum_lifetime
 OR token_digest IS NULL OR token_digest !~ '^[0-9a-f]{64}$' OR octet_length(core_payload::text)>8388608
 OR jsonb_typeof(core_payload) IS DISTINCT FROM 'object'
 OR (core_payload->'schema_version'<>'1'::jsonb AND core_payload->'schema_version'<>'2'::jsonb) THEN
  RAISE EXCEPTION 'snapshot admission' USING ERRCODE='23514';
 END IF;
 is_v2 := (core_payload->'schema_version'='2'::jsonb);
 expected_keys := CASE WHEN is_v2
  THEN ARRAY['schema_version','iss','aud','iat','exp','generation','complete','source_config_version','accounts','projects','groups','personal_consents','actor_ref','group_spaces']
  ELSE ARRAY['schema_version','iss','aud','iat','exp','generation','complete','source_config_version','accounts','projects','groups','personal_consents','actor_ref']
 END;
 IF NOT COALESCE(rb_authority.lifecycle_shape(core_payload,expected_keys),false)
 THEN RAISE EXCEPTION 'snapshot admission' USING ERRCODE='23514'; END IF;
 IF core_payload->'complete'<>'true'::jsonb
 OR core_payload->>'iss' IS DISTINCT FROM old.issuer OR core_payload->>'aud' IS DISTINCT FROM old.audience
 OR core_payload->>'source_config_version' IS DISTINCT FROM cfg.expected_config
 OR jsonb_typeof(core_payload->'source_config_version')<>'string'
 OR NOT COALESCE(rb_authority.lifecycle_text(core_payload->'actor_ref'),false)
 THEN RAISE EXCEPTION 'snapshot identity' USING ERRCODE='23514'; END IF;
 FOREACH kind_value IN ARRAY ARRAY['iat','exp','generation'] LOOP
  IF jsonb_typeof(core_payload->kind_value)<>'number' OR (core_payload->>kind_value)!~ '^-?[0-9]+$'
  THEN RAISE EXCEPTION 'integer required' USING ERRCODE='23514'; END IF;
 END LOOP;
 gen=(core_payload->>'generation')::bigint;
 issued=to_timestamp((core_payload->>'iat')::double precision);expiry=to_timestamp((core_payload->>'exp')::double precision);
 IF gen NOT BETWEEN 1 AND 9007199254740991 OR expiry-issued<make_interval(secs=>cfg.minimum_lifetime)
 OR expiry-issued>interval '60 seconds' OR issued>clock_timestamp()+interval '10 seconds' OR expiry<=clock_timestamp()
 THEN RAISE EXCEPTION 'snapshot time' USING ERRCODE='23514'; END IF;
 check_keys := CASE WHEN is_v2
  THEN ARRAY['accounts','projects','groups','personal_consents','group_spaces']
  ELSE ARRAY['accounts','projects','groups','personal_consents']
 END;
 FOREACH kind_value IN ARRAY check_keys LOOP
  IF jsonb_typeof(core_payload->kind_value)<>'array' THEN RAISE EXCEPTION 'array required' USING ERRCODE='23514'; END IF;
 END LOOP;
 entity_count := jsonb_array_length(core_payload->'accounts')+jsonb_array_length(core_payload->'projects')+jsonb_array_length(core_payload->'groups');
 IF is_v2 THEN entity_count := entity_count+jsonb_array_length(core_payload->'group_spaces'); END IF;
 IF entity_count>10000 THEN RAISE EXCEPTION 'entity cap' USING ERRCODE='23514'; END IF;

 IF EXISTS(
  SELECT 1 FROM jsonb_array_elements(core_payload->'accounts') AS e(v)
  WHERE jsonb_typeof(e.v) IS DISTINCT FROM 'object'
     OR (e.v - 'id' - 'assertion_sub' - 'label' - 'active') <> '{}'::jsonb
     OR NOT (e.v ?& ARRAY['id','assertion_sub','label','active'])
     OR NOT COALESCE(rb_authority.lifecycle_text(e.v->'id'), false)
     OR NOT COALESCE(rb_authority.lifecycle_text(e.v->'assertion_sub'), false)
     OR NOT COALESCE(rb_authority.lifecycle_text(e.v->'label'), false)
     OR jsonb_typeof(e.v->'active') IS DISTINCT FROM 'boolean'
 ) THEN RAISE EXCEPTION 'account shape' USING ERRCODE='23514'; END IF;

 IF EXISTS(
  SELECT 1 FROM jsonb_array_elements(core_payload->'groups') AS e(v)
  WHERE jsonb_typeof(e.v) IS DISTINCT FROM 'object'
     OR (e.v - 'id' - 'assertion_grp' - 'active') <> '{}'::jsonb
     OR NOT (e.v ?& ARRAY['id','assertion_grp','active'])
     OR NOT COALESCE(rb_authority.lifecycle_text(e.v->'id'), false)
     OR NOT COALESCE(rb_authority.lifecycle_text(e.v->'assertion_grp'), false)
     OR jsonb_typeof(e.v->'active') IS DISTINCT FROM 'boolean'
 ) THEN RAISE EXCEPTION 'group shape' USING ERRCODE='23514'; END IF;

 IF EXISTS(
  SELECT 1 FROM jsonb_array_elements(core_payload->'projects') AS e(v)
  WHERE jsonb_typeof(e.v) IS DISTINCT FROM 'object'
     OR (e.v - 'id' - 'label' - 'active' - 'grants') <> '{}'::jsonb
     OR NOT (e.v ?& ARRAY['id','label','active','grants'])
     OR NOT COALESCE(rb_authority.lifecycle_text(e.v->'id'), false)
     OR NOT COALESCE(rb_authority.lifecycle_text(e.v->'label'), false)
     OR jsonb_typeof(e.v->'active') IS DISTINCT FROM 'boolean'
     OR jsonb_typeof(e.v->'grants') IS DISTINCT FROM 'array'
 ) THEN RAISE EXCEPTION 'project shape' USING ERRCODE='23514'; END IF;

 IF is_v2 AND EXISTS(
  SELECT 1 FROM jsonb_array_elements(core_payload->'group_spaces') AS e(v)
  WHERE jsonb_typeof(e.v) IS DISTINCT FROM 'object'
     OR (e.v - 'id' - 'label' - 'active' - 'grants') <> '{}'::jsonb
     OR NOT (e.v ?& ARRAY['id','label','active','grants'])
     OR NOT COALESCE(rb_authority.lifecycle_text(e.v->'id'), false)
     OR NOT COALESCE(rb_authority.lifecycle_text(e.v->'label'), false)
     OR jsonb_typeof(e.v->'active') IS DISTINCT FROM 'boolean'
     OR jsonb_typeof(e.v->'grants') IS DISTINCT FROM 'array'
 ) THEN RAISE EXCEPTION 'group_space shape' USING ERRCODE='23514'; END IF;

 IF subjects IS NULL THEN
  SELECT COALESCE(jsonb_object_agg(s.k, true), '{}'::jsonb) INTO subjects FROM (
   SELECT 'user:' || (x->>'id') AS k FROM jsonb_array_elements(core_payload->'accounts') x WHERE x->>'id' IS NOT NULL
   UNION ALL
   SELECT 'group:' || (x->>'id') FROM jsonb_array_elements(core_payload->'groups') x WHERE x->>'id' IS NOT NULL
  ) s;
 END IF;

 IF EXISTS(
  SELECT 1 FROM (
   SELECT g.val FROM jsonb_array_elements(core_payload->'projects') p, jsonb_array_elements(p->'grants') g(val)
   UNION ALL
   SELECT g.val FROM jsonb_array_elements(CASE WHEN is_v2 THEN core_payload->'group_spaces' ELSE '[]'::jsonb END) gs, jsonb_array_elements(gs->'grants') g(val)
  ) all_g
  WHERE jsonb_typeof(all_g.val) IS DISTINCT FROM 'object'
     OR (all_g.val - 'subject_type' - 'subject_id' - 'operation' - 'consent_ref') <> '{}'::jsonb
     OR NOT (all_g.val ?& ARRAY['subject_type','subject_id','operation','consent_ref'])
     OR all_g.val->>'subject_type' NOT IN ('user','group')
     OR all_g.val->>'operation' NOT IN ('read','write')
     OR NOT COALESCE(rb_authority.lifecycle_text(all_g.val->'subject_id'), false)
     OR NOT COALESCE(rb_authority.lifecycle_text(all_g.val->'consent_ref'), false)
     OR NOT subjects ? ((CASE WHEN all_g.val->>'subject_type'='user' THEN 'user:' ELSE 'group:' END) || (all_g.val->>'subject_id'))
 ) THEN RAISE EXCEPTION 'grant shape/reference' USING ERRCODE='23514'; END IF;

 SELECT jsonb_array_length(core_payload->'personal_consents')
      + COALESCE((SELECT sum(jsonb_array_length(p->'grants')) FROM jsonb_array_elements(core_payload->'projects') p), 0)
      + COALESCE((SELECT sum(jsonb_array_length(gs->'grants')) FROM jsonb_array_elements(CASE WHEN is_v2 THEN core_payload->'group_spaces' ELSE '[]'::jsonb END) gs), 0)
 INTO n;
 IF n > 100000 THEN RAISE EXCEPTION 'grant cap' USING ERRCODE='23514'; END IF;

 IF EXISTS(
  SELECT 1 FROM jsonb_array_elements(core_payload->'personal_consents') AS pc(g)
  WHERE jsonb_typeof(pc.g) IS DISTINCT FROM 'object'
     OR (pc.g - 'owner_id' - 'reader_id' - 'consent_ref') <> '{}'::jsonb
     OR NOT (pc.g ?& ARRAY['owner_id','reader_id','consent_ref'])
     OR NOT COALESCE(rb_authority.lifecycle_text(pc.g->'consent_ref'), false)
     OR NOT COALESCE(rb_authority.lifecycle_text(pc.g->'owner_id'), false)
     OR NOT COALESCE(rb_authority.lifecycle_text(pc.g->'reader_id'), false)
     OR NOT subjects ? ('user:' || (pc.g->>'owner_id'))
     OR NOT subjects ? ('user:' || (pc.g->>'reader_id'))
 ) THEN RAISE EXCEPTION 'consent reference' USING ERRCODE='23514'; END IF;

 check_keys := CASE WHEN is_v2
  THEN ARRAY['accounts','projects','groups','group_spaces']
  ELSE ARRAY['accounts','projects','groups']
 END;
 FOREACH kind_value IN ARRAY check_keys LOOP
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(core_payload->kind_value) x GROUP BY x->>'id' HAVING count(*)>1)
  THEN RAISE EXCEPTION 'duplicate identity' USING ERRCODE='23514'; END IF;
 END LOOP;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(core_payload->'accounts') x GROUP BY x->>'assertion_sub' HAVING count(*)>1)
 OR EXISTS(SELECT 1 FROM jsonb_array_elements(core_payload->'groups') x GROUP BY x->>'assertion_grp' HAVING count(*)>1)
 THEN RAISE EXCEPTION 'duplicate assertion' USING ERRCODE='23514'; END IF;
 IF gen<old.authority_generation OR (old.last_iat IS NOT NULL AND issued<old.last_iat-interval '10 seconds')
 OR (old.initialized AND old.source_config_version IS DISTINCT FROM cfg.expected_config)
 THEN RAISE EXCEPTION 'checkpoint rollback/config' USING ERRCODE='23514'; END IF;

 want_present := (p_shared_writers IS NOT NULL);
 IF gen=old.authority_generation THEN
  IF NOT old.initialized OR token_digest IS DISTINCT FROM old.snapshot_digest OR old.authority_expires_at<=clock_timestamp()
  THEN RAISE EXCEPTION 'replay conflict/expiry' USING ERRCODE='23514'; END IF;
  UPDATE rb_authority.deployments SET denied=false WHERE id=cfg.deployment_id;
  have_present := EXISTS(
   SELECT 1 FROM rb_authority.shared_writer_generations swg
   WHERE swg.deployment_id=cfg.deployment_id AND swg.generation=gen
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
   WHERE sw.deployment_id=cfg.deployment_id AND sw.generation=gen AND sw.scope='organisation';
   IF want_accounts IS DISTINCT FROM have_accounts THEN
    RAISE EXCEPTION 'replay conflict/shared_writers' USING ERRCODE='23514';
   END IF;
  END IF;
  RETURN QUERY SELECT gen, true; RETURN;
 END IF;

 IF EXISTS(
  SELECT 1 FROM jsonb_array_elements(core_payload->'accounts') e(v)
  JOIN rb_authority.principal_bindings pb
    ON pb.deployment_id=cfg.deployment_id AND pb.principal_id=e.v->>'id'
  WHERE pb.assertion_subject <> e.v->>'assertion_sub'
 ) OR EXISTS(
  SELECT 1 FROM jsonb_array_elements(core_payload->'accounts') e(v)
  JOIN rb_authority.principal_bindings pb
    ON pb.deployment_id=cfg.deployment_id AND pb.assertion_subject=e.v->>'assertion_sub'
  WHERE pb.principal_id <> e.v->>'id'
 ) THEN RAISE EXCEPTION 'principal rebind' USING ERRCODE='23514'; END IF;

 IF EXISTS(
  SELECT 1 FROM jsonb_array_elements(core_payload->'groups') e(v)
  JOIN rb_authority.group_bindings gb
    ON gb.deployment_id=cfg.deployment_id AND gb.group_id=e.v->>'id'
  WHERE gb.assertion_group <> e.v->>'assertion_grp'
 ) OR EXISTS(
  SELECT 1 FROM jsonb_array_elements(core_payload->'groups') e(v)
  JOIN rb_authority.group_bindings gb
    ON gb.deployment_id=cfg.deployment_id AND gb.assertion_group=e.v->>'assertion_grp'
  WHERE gb.group_id <> e.v->>'id'
 ) THEN RAISE EXCEPTION 'group rebind' USING ERRCODE='23514'; END IF;

 epoch := old.mapping_epoch + 1;
 DELETE FROM rb_authority.shared_writers WHERE deployment_id=cfg.deployment_id;
 DELETE FROM rb_authority.shared_writer_generations WHERE deployment_id=cfg.deployment_id;
 UPDATE rb_authority.principal_bindings SET active=false, mapping_version=epoch WHERE deployment_id=cfg.deployment_id;
 UPDATE rb_authority.group_bindings SET active=false WHERE deployment_id=cfg.deployment_id;
 DELETE FROM rb_authority.compartment_grants WHERE deployment_id=cfg.deployment_id AND provenance='lifecycle';

 INSERT INTO rb_authority.principal_bindings(deployment_id, assertion_subject, principal_id, active, mapping_version)
 SELECT cfg.deployment_id, e.v->>'assertion_sub', e.v->>'id', (e.v->>'active')::boolean, epoch
 FROM jsonb_array_elements(core_payload->'accounts') AS e(v)
 ON CONFLICT(deployment_id, assertion_subject) DO UPDATE SET active=excluded.active, mapping_version=excluded.mapping_version;

 INSERT INTO rb_authority.group_bindings(deployment_id, group_id, assertion_group, active)
 SELECT cfg.deployment_id, e.v->>'id', e.v->>'assertion_grp', (e.v->>'active')::boolean
 FROM jsonb_array_elements(core_payload->'groups') AS e(v)
 ON CONFLICT(deployment_id, group_id) DO UPDATE SET active=excluded.active;

 IF want_present THEN
  INSERT INTO rb_authority.shared_writer_generations(deployment_id, generation)
  VALUES(cfg.deployment_id, gen);
  INSERT INTO rb_authority.shared_writers(deployment_id, generation, scope, account)
  SELECT cfg.deployment_id, gen, sw_elem.val->>'scope', acct.val
  FROM jsonb_array_elements(p_shared_writers) AS sw_elem(val),
       jsonb_array_elements_text(sw_elem.val->'accounts') AS acct(val);
 END IF;

 WITH wanted AS (
  SELECT 'personal'::text AS kind, e.v->>'id' AS stable_id, e.v->>'label' AS label,
         CASE WHEN (e.v->>'active')::boolean THEN 'active' ELSE 'disabled' END AS state
  FROM jsonb_array_elements(core_payload->'accounts') AS e(v)
  UNION ALL
  SELECT 'project'::text, e.v->>'id', e.v->>'label',
         CASE WHEN (e.v->>'active')::boolean THEN 'active' ELSE 'disabled' END
  FROM jsonb_array_elements(core_payload->'projects') AS e(v)
  UNION ALL
  SELECT 'group'::text, e.v->>'id', e.v->>'label',
         CASE WHEN (e.v->>'active')::boolean THEN 'active' ELSE 'disabled' END
  FROM jsonb_array_elements(CASE WHEN is_v2 THEN core_payload->'group_spaces' ELSE '[]'::jsonb END) AS e(v)
  UNION ALL
  SELECT 'repository'::text, 'repo:' || (e.v->>'id'), e.v->>'label',
         CASE WHEN (e.v->>'active')::boolean THEN 'active' ELSE 'disabled' END
  FROM jsonb_array_elements(COALESCE(repos, '[]'::jsonb)) AS e(v)
 )
 SELECT 1 INTO n FROM wanted w
 JOIN rb_authority.compartments c ON c.deployment_id=cfg.deployment_id AND c.kind=w.kind AND c.stable_id=w.stable_id
 WHERE NOT EXISTS(SELECT 1 FROM rb_authority.managed_compartments m WHERE m.deployment_id=c.deployment_id AND m.compartment_id=c.id)
 LIMIT 1;
 IF FOUND THEN RAISE EXCEPTION 'adoption refused' USING ERRCODE='23514'; END IF;

 WITH wanted AS (
  SELECT 'personal'::text AS kind, e.v->>'id' AS stable_id, e.v->>'label' AS label,
         CASE WHEN (e.v->>'active')::boolean THEN 'active' ELSE 'disabled' END AS state
  FROM jsonb_array_elements(core_payload->'accounts') AS e(v)
  UNION ALL
  SELECT 'project'::text, e.v->>'id', e.v->>'label',
         CASE WHEN (e.v->>'active')::boolean THEN 'active' ELSE 'disabled' END
  FROM jsonb_array_elements(core_payload->'projects') AS e(v)
  UNION ALL
  SELECT 'group'::text, e.v->>'id', e.v->>'label',
         CASE WHEN (e.v->>'active')::boolean THEN 'active' ELSE 'disabled' END
  FROM jsonb_array_elements(CASE WHEN is_v2 THEN core_payload->'group_spaces' ELSE '[]'::jsonb END) AS e(v)
  UNION ALL
  SELECT 'repository'::text, 'repo:' || (e.v->>'id'), e.v->>'label',
         CASE WHEN (e.v->>'active')::boolean THEN 'active' ELSE 'disabled' END
  FROM jsonb_array_elements(COALESCE(repos, '[]'::jsonb)) AS e(v)
 ),
 ins AS (
  INSERT INTO rb_authority.compartments(id, deployment_id, kind, stable_id, label, state)
  SELECT gen_random_uuid(), cfg.deployment_id, w.kind, w.stable_id, w.label, w.state
  FROM wanted w
  ON CONFLICT(deployment_id, kind, stable_id) DO NOTHING
  RETURNING id
 )
 INSERT INTO rb_authority.managed_compartments(deployment_id, compartment_id)
 SELECT cfg.deployment_id, id FROM ins;

 WITH wanted AS (
  SELECT 'personal'::text AS kind, e.v->>'id' AS stable_id, e.v->>'label' AS label,
         CASE WHEN (e.v->>'active')::boolean THEN 'active' ELSE 'disabled' END AS state
  FROM jsonb_array_elements(core_payload->'accounts') AS e(v)
  UNION ALL
  SELECT 'project'::text, e.v->>'id', e.v->>'label',
         CASE WHEN (e.v->>'active')::boolean THEN 'active' ELSE 'disabled' END
  FROM jsonb_array_elements(core_payload->'projects') AS e(v)
  UNION ALL
  SELECT 'group'::text, e.v->>'id', e.v->>'label',
         CASE WHEN (e.v->>'active')::boolean THEN 'active' ELSE 'disabled' END
  FROM jsonb_array_elements(CASE WHEN is_v2 THEN core_payload->'group_spaces' ELSE '[]'::jsonb END) AS e(v)
  UNION ALL
  SELECT 'repository'::text, 'repo:' || (e.v->>'id'), e.v->>'label',
         CASE WHEN (e.v->>'active')::boolean THEN 'active' ELSE 'disabled' END
  FROM jsonb_array_elements(COALESCE(repos, '[]'::jsonb)) AS e(v)
 ),
 target AS (
  SELECT c.id, COALESCE(w.label, c.label) AS new_label, COALESCE(w.state, 'disabled') AS new_state
  FROM rb_authority.compartments c
  JOIN rb_authority.managed_compartments m ON m.deployment_id=c.deployment_id AND m.compartment_id=c.id
  LEFT JOIN wanted w ON w.kind=c.kind AND w.stable_id=c.stable_id
  WHERE c.deployment_id=cfg.deployment_id
    AND (c.label IS DISTINCT FROM COALESCE(w.label, c.label) OR c.state IS DISTINCT FROM COALESCE(w.state, 'disabled'))
 )
 UPDATE rb_authority.compartments c
 SET label=t.new_label, state=t.new_state
 FROM target t
 WHERE c.id=t.id;

 INSERT INTO rb_authority.compartment_grants(
  deployment_id, compartment_id, subject_type, subject_id, operation, provenance, consent_ref, managed_generation, user_id, group_id
 )
 SELECT cfg.deployment_id, g.cid, g.subject_type, g.subject_id, g.operation, 'lifecycle', g.consent_ref, gen,
        CASE WHEN g.subject_type='user' THEN g.subject_id END,
        CASE WHEN g.subject_type='group' THEN g.subject_id END
 FROM (
  SELECT c.id AS cid, 'user'::text AS subject_type, e.v->>'id' AS subject_id, op AS operation, 'owner'::text AS consent_ref
  FROM jsonb_array_elements(core_payload->'accounts') AS e(v)
  JOIN rb_authority.compartments c ON c.deployment_id=cfg.deployment_id AND c.kind='personal' AND c.stable_id=e.v->>'id'
  CROSS JOIN unnest(ARRAY['read','write']) op
  UNION ALL
  SELECT c.id AS cid, rg.val->>'subject_type', rg.val->>'subject_id', rg.val->>'operation', rg.val->>'consent_ref'
  FROM jsonb_array_elements(core_payload->'projects') AS e(v)
  JOIN rb_authority.compartments c ON c.deployment_id=cfg.deployment_id AND c.kind='project' AND c.stable_id=e.v->>'id'
  CROSS JOIN LATERAL jsonb_array_elements(e.v->'grants') rg(val)
  UNION ALL
  SELECT c.id AS cid, rg.val->>'subject_type', rg.val->>'subject_id', rg.val->>'operation', rg.val->>'consent_ref'
  FROM jsonb_array_elements(CASE WHEN is_v2 THEN core_payload->'group_spaces' ELSE '[]'::jsonb END) AS e(v)
  JOIN rb_authority.compartments c ON c.deployment_id=cfg.deployment_id AND c.kind='group' AND c.stable_id=e.v->>'id'
  CROSS JOIN LATERAL jsonb_array_elements(e.v->'grants') rg(val)
  UNION ALL
  SELECT c.id AS cid, 'user'::text, pc.val->>'reader_id', 'read'::text, pc.val->>'consent_ref'
  FROM jsonb_array_elements(core_payload->'personal_consents') pc(val)
  JOIN rb_authority.compartments c ON c.deployment_id=cfg.deployment_id AND c.kind='personal' AND c.stable_id=pc.val->>'owner_id'
  UNION ALL
  SELECT c.id AS cid, rg.val->>'subject_type', rg.val->>'subject_id', 'read'::text, rg.val->>'consent_ref'
  FROM jsonb_array_elements(COALESCE(repos, '[]'::jsonb)) AS e(v)
  JOIN rb_authority.compartments c ON c.deployment_id=cfg.deployment_id AND c.kind='repository' AND c.stable_id='repo:' || (e.v->>'id')
  CROSS JOIN LATERAL jsonb_array_elements(e.v->'grants') rg(val)
 ) g
 ON CONFLICT(compartment_id, subject_type, subject_id, operation) DO NOTHING;

 IF expiry<=clock_timestamp() THEN RAISE EXCEPTION 'expired during apply' USING ERRCODE='23514'; END IF;
 UPDATE rb_authority.deployments SET authority_generation=gen,mapping_epoch=epoch,acl_epoch=acl_epoch+1,authority_expires_at=expiry,denied=false WHERE id=cfg.deployment_id;
 UPDATE rb_authority.lifecycle_checkpoints SET snapshot_digest=token_digest,last_iat=issued,source_config_version=cfg.expected_config,initialized=true WHERE deployment_id=cfg.deployment_id;
 RETURN QUERY SELECT gen, false;
END $fn$;

REVOKE ALL ON FUNCTION
 rb_authority.lifecycle_apply_v2(jsonb,jsonb,text,text,integer),
 rb_notes.base_grant_guard(),
 rb_authority.repository_grant_guard(),
 rb_notes.native_note_head(uuid,uuid,text,uuid[],text[],text[]),
 rb_notes.native_links(uuid,uuid,text,uuid[],text[],text[],text,integer),
 rb_notes.native_backlinks(uuid,uuid,text,uuid[],text[],text[],text,integer),
 rb_notes.native_edges(uuid,uuid,text[],uuid[],text[],text[]),
 rb_notes.native_list(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,integer),
 rb_notes.native_list_clusters(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,integer),
 rb_notes.native_list_galaxy(uuid,uuid,uuid[],text[],text[],uuid,text,text,text[]),
 rb_notes.native_own_stats(uuid,uuid,uuid[],text[],text[]),
 rb_notes.native_estate_stats(uuid,uuid),
 rb_model.active_vector_generation(uuid,uuid)
FROM PUBLIC;
