-- Registered migration 0035: Native PG Knowledge Overview v2 statistics & time-series (67d069c5, E1526/E1528 Q8).
--
-- Additive: 3 partial/covering read indexes + 4 STABLE SECURITY DEFINER SET search_path=pg_catalog read functions:
--   * rb_notes.native_estate_stats_v3(uuid, uuid)
--   * rb_notes.native_own_stats_v3(uuid, uuid, uuid[], text[], text[])
--   * rb_notes.native_estate_growth(uuid, uuid, text, integer, uuid, text, text)
--   * rb_notes.native_own_growth(uuid, uuid, uuid[], text[], text[], text, integer, uuid, text, text)
-- Role grants live in deployment/target-roles/provision-native-notes-stats.sql, never here.

DO $guard$
DECLARE
 is_super boolean;
 tbl text;
BEGIN
 IF to_regprocedure('rb_notes.native_estate_stats(uuid,uuid)') IS NULL
    OR to_regprocedure('rb_notes.native_own_stats(uuid,uuid,uuid[],text[],text[])') IS NULL
    OR to_regclass('rb_documents.large_media_chunks') IS NULL
    OR to_regprocedure('rb_import.owner_only_compartments(uuid,uuid,uuid[])') IS NULL THEN
  RAISE EXCEPTION '0035_overview_stats_v3 needs migrations 0001..0034' USING ERRCODE='55000';
 END IF;
 IF to_regprocedure('rb_notes.native_estate_stats_v3(uuid,uuid)') IS NOT NULL
    OR to_regprocedure('rb_notes.native_own_stats_v3(uuid,uuid,uuid[],text[],text[])') IS NOT NULL
    OR to_regprocedure('rb_notes.native_estate_growth(uuid,uuid,text,integer,uuid,text,text)') IS NOT NULL
    OR to_regprocedure('rb_notes.native_own_growth(uuid,uuid,uuid[],text[],text[],text,integer,uuid,text,text)') IS NOT NULL THEN
  RAISE EXCEPTION '0035_overview_stats_v3 is already applied' USING ERRCODE='55000';
 END IF;
 SELECT r.rolsuper INTO is_super FROM pg_catalog.pg_roles r WHERE r.rolname=current_user;
 FOR tbl IN
  SELECT t.tableowner FROM pg_catalog.pg_tables t
  WHERE (t.schemaname='rb_notes' AND t.tablename='notes')
     OR (t.schemaname='rb_model' AND t.tablename='chunks')
 LOOP
  IF NOT is_super AND tbl IS DISTINCT FROM current_user THEN
   RAISE EXCEPTION '0035_overview_stats_v3 requires ownership of notes/chunks tables (owned by %)', tbl
    USING ERRCODE='42501';
  END IF;
 END LOOP;
END
$guard$;

CREATE INDEX IF NOT EXISTS notes_dep_comp_created_idx
 ON rb_notes.notes (deployment_id, compartment_id, created_at) WHERE NOT tombstoned;

CREATE INDEX IF NOT EXISTS notes_dep_owner_created_idx
 ON rb_notes.notes (deployment_id, owner_account, created_at) WHERE NOT tombstoned;

CREATE INDEX IF NOT EXISTS chunks_dep_gen_idx
 ON rb_model.chunks (deployment_id, generation_id);

CREATE FUNCTION rb_notes.native_estate_stats_v3(p_deployment uuid, p_chain uuid)
RETURNS TABLE(
 as_of timestamptz,
 notes_total integer, mocs_total integer, documents_total integer,
 links_total integer, orphans_total integer, compartments_total integer,
 by_tier jsonb, by_note_type jsonb,
 cas_objects integer, cas_bytes bigint,
 active_generation_id uuid, vector_dimensions integer, vector_metric text, vector_indexed boolean,
 vector_model_id text, vector_indexed_items integer, vector_chunks integer,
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
 v_orphans integer := 0;
 v_comps integer := 0;
 v_by_tier jsonb := '{}'::jsonb;
 v_by_type jsonb := '{}'::jsonb;
 v_cas_objects integer := 0;
 v_cas_bytes bigint := 0;
 v_gen uuid := NULL;
 v_dims integer := NULL;
 v_metric text := NULL;
 v_indexed boolean := false;
 v_model_id text := NULL;
 v_indexed_items integer := 0;
 v_chunks integer := 0;
 v_vecs integer := 0;
 v_cov double precision := 0.0;
 v_work integer := 0;
 v_dig integer := 0;
 v_pause integer := 0;
 v_fail integer := 0;
 v_live_heads integer := 0;
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native stats binding' USING ERRCODE='42501'; END IF;

 WITH live AS (
  SELECT
   h.ref,
   h.publication_version,
   h.category,
   CASE c.kind
    WHEN 'base' THEN 'shared'
    WHEN 'personal' THEN 'personal'
    WHEN 'group' THEN 'groups'
    WHEN 'project' THEN 'projects'
    WHEN 'repository' THEN 'repositories'
    ELSE 'other'
   END AS space_tier,
   COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS node_type,
   GREATEST(n.updated_at, d.created_at) AS ts
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id AND c.state='active'
  LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned
   AND ((starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
        OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned AND NOT d.erased))
 ),
 tier_agg AS (SELECT space_tier, count(*)::integer AS cnt FROM live GROUP BY space_tier),
 type_agg AS (SELECT node_type, count(*)::integer AS cnt FROM live GROUP BY node_type)
 SELECT
  COALESCE(max(l.ts), clock_timestamp()),
  count(*) FILTER (WHERE starts_with(l.ref,'note/'))::integer,
  count(*) FILTER (WHERE starts_with(l.ref,'note/') AND (l.node_type='moc' OR l.category='relaybrain:note-moc'))::integer,
  count(*) FILTER (WHERE starts_with(l.ref,'doc/'))::integer,
  COALESCE((SELECT jsonb_object_agg(space_tier, cnt) FROM tier_agg), '{}'::jsonb),
  COALESCE((SELECT jsonb_object_agg(node_type, cnt) FROM type_agg), '{}'::jsonb)
 INTO v_as_of, v_notes, v_mocs, v_docs, v_by_tier, v_by_type
 FROM live l;

 WITH live_refs AS (
  SELECT h.ref, h.publication_version
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id AND c.state='active'
  LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned
   AND ((starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
        OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned AND NOT d.erased))
 ),
 edges AS (
  SELECT DISTINCT l.from_ref, l.target AS to_ref
  FROM live_refs rf
  JOIN rb_notes.links l ON l.deployment_id=p_deployment AND l.from_ref=rf.ref AND l.from_version=rf.publication_version
  JOIN live_refs rt ON rt.ref=l.target
  WHERE l.link_kind='note' AND l.from_ref<>l.target
 ),
 connected AS (
  SELECT from_ref AS ref FROM edges
  UNION
  SELECT to_ref AS ref FROM edges
 )
 SELECT
  (SELECT count(*)::integer FROM rb_publication.heads h
   JOIN rb_notes.links l ON l.deployment_id=h.deployment_id AND l.from_ref=h.ref AND l.from_version=h.publication_version
   WHERE h.deployment_id=p_deployment AND NOT h.tombstoned AND l.link_kind='note'),
  (SELECT count(*)::integer FROM live_refs r LEFT JOIN connected co ON co.ref=r.ref WHERE co.ref IS NULL)
 INTO v_links, v_orphans;

 SELECT count(*)::integer INTO v_comps
 FROM rb_authority.compartments c WHERE c.deployment_id=p_deployment AND c.state='active';

 WITH digests AS (
  SELECT h.content_sha256 AS digest
  FROM rb_publication.heads h
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned
  UNION
  SELECT d.derived_sha256
  FROM rb_documents.documents d
  WHERE d.deployment_id=p_deployment AND NOT d.tombstoned AND NOT d.erased AND d.derived_sha256 IS NOT NULL
  UNION
  SELECT d.quarantine_sha256
  FROM rb_documents.documents d
  WHERE d.deployment_id=p_deployment AND NOT d.tombstoned AND NOT d.erased AND d.quarantine_sha256 IS NOT NULL
  UNION
  SELECT m.chunk_sha256
  FROM rb_documents.large_media_chunks m
  JOIN rb_documents.documents d ON d.deployment_id=m.deployment_id AND d.ref=m.manifest_ref
  WHERE m.deployment_id=p_deployment AND NOT d.tombstoned AND NOT d.erased
 )
 SELECT count(o.digest)::integer, COALESCE(sum(o.byte_length), 0)::bigint
 INTO v_cas_objects, v_cas_bytes
 FROM digests dg
 JOIN rb_content.objects o ON o.digest=dg.digest;

 SELECT
  gh.generation_id, pg.dimensions, pg.metric,
  (pg_catalog.to_regclass('rb_model.projection_hnsw_' || left(encode(pg_catalog.sha256(convert_to(gh.deployment_id::text || '/' || gh.generation_id::text, 'UTF8')), 'hex'), 32)) IS NOT NULL),
  NULLIF(btrim(COALESCE(pc.config->>'model_id', pc.config->>'model', '')), '')
 INTO v_gen, v_dims, v_metric, v_indexed, v_model_id
 FROM rb_model.generation_heads gh
 JOIN rb_model.processing_generations pg ON pg.deployment_id=gh.deployment_id AND pg.id=gh.generation_id
 LEFT JOIN rb_provider.configs pc ON pc.deployment_id=pg.deployment_id AND pc.config_digest=pg.provider_config_id
 WHERE gh.deployment_id=p_deployment AND pg.status='active';

 IF v_gen IS NOT NULL THEN
  SELECT count(*)::integer INTO v_vecs
  FROM rb_model.projections p WHERE p.deployment_id=p_deployment AND p.generation_id=v_gen;
  SELECT count(*)::integer INTO v_chunks
  FROM rb_model.chunks ch WHERE ch.deployment_id=p_deployment AND ch.generation_id=v_gen;
  SELECT
   count(*)::integer,
   count(*) FILTER (WHERE EXISTS(
    SELECT 1 FROM rb_content.revisions r
    JOIN rb_model.projections p ON p.deployment_id=r.deployment_id AND p.revision_id=r.id AND p.generation_id=v_gen
    WHERE r.deployment_id=h.deployment_id AND r.ref=h.ref AND r.publication_version=h.publication_version
   ))::integer
  INTO v_live_heads, v_indexed_items
  FROM rb_publication.heads h
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned;
  IF v_live_heads > 0 THEN
   v_cov := round((v_indexed_items::numeric / v_live_heads::numeric), 4)::double precision;
  END IF;
 END IF;

 SELECT
  count(*) FILTER (WHERE NOT d.review_paused AND (d.digestion_state='queued' OR (d.digestion_state='quarantined' AND d.released_sha256 IS NOT NULL)))::integer,
  count(*) FILTER (WHERE NOT d.review_paused AND d.digestion_state='done')::integer,
  count(*) FILTER (WHERE d.review_paused OR (d.digestion_state='quarantined' AND d.released_sha256 IS NULL))::integer,
  count(*) FILTER (WHERE NOT d.review_paused AND left(d.digestion_state, 7)='absent:')::integer
 INTO v_work, v_dig, v_pause, v_fail
 FROM rb_documents.documents d
 WHERE d.deployment_id=p_deployment AND NOT d.tombstoned AND NOT d.erased;

 RETURN QUERY SELECT
  v_as_of, v_notes, v_mocs, v_docs, v_links, v_orphans, v_comps,
  v_by_tier, v_by_type, v_cas_objects, v_cas_bytes,
  v_gen, v_dims, v_metric, v_indexed, v_model_id, v_indexed_items, v_chunks, v_vecs, v_cov,
  v_work, v_dig, v_pause, v_fail;
END
$f$;

CREATE FUNCTION rb_notes.native_own_stats_v3(
 p_deployment uuid, p_chain uuid, p_compartments uuid[], p_kinds text[], p_categories text[]
)
RETURNS TABLE(
 index_updated_at timestamptz,
 notes_count integer, mocs_count integer, documents_count integer,
 wikilink_edges_count integer, orphans_count integer, compartments_count integer,
 by_tier jsonb, by_note_type jsonb,
 digestion_working integer, digestion_digested integer, digestion_paused integer, digestion_failed integer
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
DECLARE
 v_updated timestamptz := NULL;
 v_notes integer := 0;
 v_mocs integer := 0;
 v_docs integer := 0;
 v_edges integer := 0;
 v_orphans integer := 0;
 v_comps integer := 0;
 v_by_tier jsonb := '{}'::jsonb;
 v_by_type jsonb := '{}'::jsonb;
 v_work integer := 0;
 v_dig integer := 0;
 v_pause integer := 0;
 v_fail integer := 0;
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native stats binding' USING ERRCODE='42501'; END IF;
 IF p_compartments IS NULL OR cardinality(p_compartments)>1024
    OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1) THEN
  RAISE EXCEPTION 'native stats compartment bounds' USING ERRCODE='23514';
 END IF;
 IF p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
    OR EXISTS(SELECT 1 FROM unnest(p_kinds) k WHERE k IS NULL OR k NOT IN ('code','docs','data')) THEN
  RAISE EXCEPTION 'native stats kinds' USING ERRCODE='23514';
 END IF;
 IF p_categories IS NOT NULL AND (cardinality(p_categories)>64 OR array_ndims(p_categories)<>1) THEN
  RAISE EXCEPTION 'native stats categories' USING ERRCODE='23514';
 END IF;

 SELECT count(*)::integer INTO v_comps
 FROM rb_authority.compartments c
 WHERE c.deployment_id=p_deployment AND c.state='active' AND c.id=ANY(p_compartments::uuid[]);

 IF cardinality(p_compartments)=0 THEN
  RETURN QUERY SELECT v_updated,0,0,0,0,0,0,'{}'::jsonb,'{}'::jsonb,0,0,0,0;
  RETURN;
 END IF;

 WITH readable AS (
  SELECT
   h.ref, h.category, h.publication_version,
   CASE c.kind
    WHEN 'base' THEN 'shared'
    WHEN 'personal' THEN 'personal'
    WHEN 'group' THEN 'groups'
    WHEN 'project' THEN 'projects'
    WHEN 'repository' THEN 'repositories'
    ELSE 'other'
   END AS space_tier,
   COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS node_type,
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
 ),
 tier_agg AS (SELECT space_tier, count(*)::integer AS cnt FROM readable GROUP BY space_tier),
 type_agg AS (SELECT node_type, count(*)::integer AS cnt FROM readable GROUP BY node_type)
 SELECT
  max(r.ts),
  count(*)::integer,
  count(*) FILTER (WHERE r.node_type='moc' OR r.category='relaybrain:note-moc')::integer,
  count(*) FILTER (WHERE starts_with(r.ref,'doc/'))::integer,
  COALESCE((SELECT jsonb_object_agg(space_tier, cnt) FROM tier_agg), '{}'::jsonb),
  COALESCE((SELECT jsonb_object_agg(node_type, cnt) FROM type_agg), '{}'::jsonb)
 INTO v_updated, v_notes, v_mocs, v_docs, v_by_tier, v_by_type
 FROM readable r;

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

 RETURN QUERY SELECT
  v_updated, v_notes, v_mocs, v_docs, v_edges, v_orphans, v_comps,
  v_by_tier, v_by_type, v_work, v_dig, v_pause, v_fail;
END
$f$;

CREATE FUNCTION rb_notes.native_estate_growth(
 p_deployment uuid, p_chain uuid,
 p_granularity text, p_window_days integer,
 p_filter_compartment uuid, p_filter_type text, p_filter_author text
)
RETURNS TABLE(
 prior_baseline_notes integer, prior_baseline_documents integer, prior_baseline_total integer,
 buckets jsonb, compartments_facet jsonb, types_facet jsonb, authors_facet jsonb
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
DECLARE
 v_now_utc timestamp := pg_catalog.date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC');
 v_win_start timestamptz;
 v_end_utc timestamp;
 v_step interval;
 v_p_notes integer := 0;
 v_p_docs integer := 0;
 v_buckets jsonb := '[]'::jsonb;
 v_comp_facet jsonb := '[]'::jsonb;
 v_type_facet jsonb := '[]'::jsonb;
 v_auth_facet jsonb := '[]'::jsonb;
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native growth binding' USING ERRCODE='42501'; END IF;
 IF p_granularity NOT IN ('day', 'week') OR p_window_days NOT IN (30, 90, 365) THEN
  RAISE EXCEPTION 'native growth bounds' USING ERRCODE='23514';
 END IF;

 IF p_granularity = 'week' THEN
  v_end_utc := pg_catalog.date_trunc('week', v_now_utc);
  v_win_start := (pg_catalog.date_trunc('week', v_now_utc - ((p_window_days - 1)::text || ' days')::interval)) AT TIME ZONE 'UTC';
  v_step := interval '7 days';
 ELSE
  v_end_utc := v_now_utc;
  v_win_start := (v_now_utc - ((p_window_days - 1)::text || ' days')::interval) AT TIME ZONE 'UTC';
  v_step := interval '1 day';
 END IF;

 WITH live AS (
  SELECT
   starts_with(h.ref,'doc/') AS is_doc,
   c.id AS comp_id, c.label AS comp_label, c.kind AS comp_kind,
   COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS node_type,
   COALESCE(n.owner_account, d.owner_account) AS author
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id AND c.state='active'
  LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned
   AND ((starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
        OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned AND NOT d.erased))
 ),
 cf AS (SELECT comp_id::text AS id, comp_label AS label, comp_kind AS kind, count(*)::integer AS count FROM live GROUP BY comp_id, comp_label, comp_kind ORDER BY count DESC, comp_label ASC LIMIT 200),
 tf AS (SELECT node_type AS key, node_type AS label, count(*)::integer AS count FROM live GROUP BY node_type ORDER BY count DESC, node_type ASC LIMIT 64),
 af AS (SELECT author AS key, author AS display_name, count(*)::integer AS count FROM live WHERE author IS NOT NULL GROUP BY author ORDER BY count DESC, author ASC LIMIT 200)
 SELECT
  COALESCE((SELECT jsonb_agg(row_to_json(cf)) FROM cf), '[]'::jsonb),
  COALESCE((SELECT jsonb_agg(row_to_json(tf)) FROM tf), '[]'::jsonb),
  COALESCE((SELECT jsonb_agg(row_to_json(af)) FROM af), '[]'::jsonb)
 INTO v_comp_facet, v_type_facet, v_auth_facet;

 WITH filtered AS (
  SELECT
   starts_with(h.ref,'doc/') AS is_doc,
   COALESCE(n.created_at, d.created_at) AS created_at
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id AND c.state='active'
  LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
  LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
  WHERE h.deployment_id=p_deployment AND NOT h.tombstoned
   AND ((starts_with(h.ref,'note/') AND n.ref IS NOT NULL)
        OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned AND NOT d.erased))
   AND (p_filter_compartment IS NULL OR h.compartment_id=p_filter_compartment)
   AND (p_filter_type IS NULL OR COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END)=p_filter_type)
   AND (p_filter_author IS NULL OR COALESCE(n.owner_account, d.owner_account)=p_filter_author)
 ),
 prior AS (
  SELECT
   count(*) FILTER (WHERE NOT is_doc)::integer AS pn,
   count(*) FILTER (WHERE is_doc)::integer AS pd
  FROM filtered WHERE created_at < v_win_start
 ),
 series AS (
  SELECT gs AT TIME ZONE 'UTC' AS b_start
  FROM pg_catalog.generate_series(v_win_start AT TIME ZONE 'UTC', v_end_utc, v_step) AS gs
 ),
 counts AS (
  SELECT
   (pg_catalog.date_trunc(p_granularity, created_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') AS b_start,
   count(*) FILTER (WHERE NOT is_doc)::integer AS nn,
   count(*) FILTER (WHERE is_doc)::integer AS nd
  FROM filtered
  WHERE created_at >= v_win_start
  GROUP BY 1
 ),
 joined AS (
  SELECT
   to_char(s.b_start AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS bucket_date,
   COALESCE(c.nn, 0) AS new_notes,
   COALESCE(c.nd, 0) AS new_documents,
   (COALESCE(c.nn, 0) + COALESCE(c.nd, 0))::integer AS new_total
  FROM series s
  LEFT JOIN counts c ON c.b_start = s.b_start
  ORDER BY s.b_start
 )
 SELECT
  (SELECT pn FROM prior),
  (SELECT pd FROM prior),
  COALESCE((SELECT jsonb_agg(row_to_json(joined)) FROM joined), '[]'::jsonb)
 INTO v_p_notes, v_p_docs, v_buckets;

 RETURN QUERY SELECT COALESCE(v_p_notes,0), COALESCE(v_p_docs,0), COALESCE(v_p_notes,0)+COALESCE(v_p_docs,0),
  v_buckets, v_comp_facet, v_type_facet, v_auth_facet;
END
$f$;

CREATE FUNCTION rb_notes.native_own_growth(
 p_deployment uuid, p_chain uuid, p_compartments uuid[], p_kinds text[], p_categories text[],
 p_granularity text, p_window_days integer,
 p_filter_compartment uuid, p_filter_type text, p_filter_author text
)
RETURNS TABLE(
 prior_baseline_notes integer, prior_baseline_documents integer, prior_baseline_total integer,
 buckets jsonb, compartments_facet jsonb, types_facet jsonb, authors_facet jsonb
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
DECLARE
 v_now_utc timestamp := pg_catalog.date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC');
 v_win_start timestamptz;
 v_end_utc timestamp;
 v_step interval;
 v_p_notes integer := 0;
 v_p_docs integer := 0;
 v_buckets jsonb := '[]'::jsonb;
 v_comp_facet jsonb := '[]'::jsonb;
 v_type_facet jsonb := '[]'::jsonb;
 v_auth_facet jsonb := '[]'::jsonb;
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'native growth binding' USING ERRCODE='42501'; END IF;
 IF p_compartments IS NULL OR cardinality(p_compartments)>1024
    OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1) THEN
  RAISE EXCEPTION 'native stats compartment bounds' USING ERRCODE='23514';
 END IF;
 IF p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
    OR EXISTS(SELECT 1 FROM unnest(p_kinds) k WHERE k IS NULL OR k NOT IN ('code','docs','data')) THEN
  RAISE EXCEPTION 'native stats kinds' USING ERRCODE='23514';
 END IF;
 IF p_categories IS NOT NULL AND (cardinality(p_categories)>64 OR array_ndims(p_categories)<>1) THEN
  RAISE EXCEPTION 'native stats categories' USING ERRCODE='23514';
 END IF;
 IF p_granularity NOT IN ('day', 'week') OR p_window_days NOT IN (30, 90, 365) THEN
  RAISE EXCEPTION 'native growth bounds' USING ERRCODE='23514';
 END IF;

 IF p_granularity = 'week' THEN
  v_end_utc := pg_catalog.date_trunc('week', v_now_utc);
  v_win_start := (pg_catalog.date_trunc('week', v_now_utc - ((p_window_days - 1)::text || ' days')::interval)) AT TIME ZONE 'UTC';
  v_step := interval '7 days';
 ELSE
  v_end_utc := v_now_utc;
  v_win_start := (v_now_utc - ((p_window_days - 1)::text || ' days')::interval) AT TIME ZONE 'UTC';
  v_step := interval '1 day';
 END IF;

 IF cardinality(p_compartments)=0 THEN
  WITH series AS (
   SELECT gs AT TIME ZONE 'UTC' AS b_start
   FROM pg_catalog.generate_series(v_win_start AT TIME ZONE 'UTC', v_end_utc, v_step) AS gs
  ),
  empty_b AS (
   SELECT to_char(s.b_start AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS bucket_date, 0 AS new_notes, 0 AS new_documents, 0 AS new_total
   FROM series s ORDER BY s.b_start
  )
  SELECT COALESCE((SELECT jsonb_agg(row_to_json(empty_b)) FROM empty_b), '[]'::jsonb) INTO v_buckets;
  RETURN QUERY SELECT 0, 0, 0, v_buckets, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb;
  RETURN;
 END IF;

 WITH readable AS (
  SELECT
   starts_with(h.ref,'doc/') AS is_doc,
   c.id AS comp_id, c.label AS comp_label, c.kind AS comp_kind,
   COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS node_type,
   COALESCE(n.owner_account, d.owner_account) AS author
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
 cf AS (SELECT comp_id::text AS id, comp_label AS label, comp_kind AS kind, count(*)::integer AS count FROM readable GROUP BY comp_id, comp_label, comp_kind ORDER BY count DESC, comp_label ASC LIMIT 200),
 tf AS (SELECT node_type AS key, node_type AS label, count(*)::integer AS count FROM readable GROUP BY node_type ORDER BY count DESC, node_type ASC LIMIT 64),
 af AS (SELECT author AS key, author AS display_name, count(*)::integer AS count FROM readable WHERE author IS NOT NULL GROUP BY author ORDER BY count DESC, author ASC LIMIT 200)
 SELECT
  COALESCE((SELECT jsonb_agg(row_to_json(cf)) FROM cf), '[]'::jsonb),
  COALESCE((SELECT jsonb_agg(row_to_json(tf)) FROM tf), '[]'::jsonb),
  COALESCE((SELECT jsonb_agg(row_to_json(af)) FROM af), '[]'::jsonb)
 INTO v_comp_facet, v_type_facet, v_auth_facet;

 WITH readable_filtered AS (
  SELECT
   starts_with(h.ref,'doc/') AS is_doc,
   COALESCE(n.created_at, d.created_at) AS created_at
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
   AND (p_filter_compartment IS NULL OR h.compartment_id=p_filter_compartment)
   AND (p_filter_type IS NULL OR COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END)=p_filter_type)
   AND (p_filter_author IS NULL OR COALESCE(n.owner_account, d.owner_account)=p_filter_author)
 ),
 prior AS (
  SELECT
   count(*) FILTER (WHERE NOT is_doc)::integer AS pn,
   count(*) FILTER (WHERE is_doc)::integer AS pd
  FROM readable_filtered WHERE created_at < v_win_start
 ),
 series AS (
  SELECT gs AT TIME ZONE 'UTC' AS b_start
  FROM pg_catalog.generate_series(v_win_start AT TIME ZONE 'UTC', v_end_utc, v_step) AS gs
 ),
 counts AS (
  SELECT
   (pg_catalog.date_trunc(p_granularity, created_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') AS b_start,
   count(*) FILTER (WHERE NOT is_doc)::integer AS nn,
   count(*) FILTER (WHERE is_doc)::integer AS nd
  FROM readable_filtered
  WHERE created_at >= v_win_start
  GROUP BY 1
 ),
 joined AS (
  SELECT
   to_char(s.b_start AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS bucket_date,
   COALESCE(c.nn, 0) AS new_notes,
   COALESCE(c.nd, 0) AS new_documents,
   (COALESCE(c.nn, 0) + COALESCE(c.nd, 0))::integer AS new_total
  FROM series s
  LEFT JOIN counts c ON c.b_start = s.b_start
  ORDER BY s.b_start
 )
 SELECT
  (SELECT pn FROM prior),
  (SELECT pd FROM prior),
  COALESCE((SELECT jsonb_agg(row_to_json(joined)) FROM joined), '[]'::jsonb)
 INTO v_p_notes, v_p_docs, v_buckets;

 RETURN QUERY SELECT COALESCE(v_p_notes,0), COALESCE(v_p_docs,0), COALESCE(v_p_notes,0)+COALESCE(v_p_docs,0),
  v_buckets, v_comp_facet, v_type_facet, v_auth_facet;
END
$f$;

REVOKE ALL ON FUNCTION
 rb_notes.native_estate_stats_v3(uuid,uuid),
 rb_notes.native_own_stats_v3(uuid,uuid,uuid[],text[],text[]),
 rb_notes.native_estate_growth(uuid,uuid,text,integer,uuid,text,text),
 rb_notes.native_own_growth(uuid,uuid,uuid[],text[],text[],text,integer,uuid,text,text)
FROM PUBLIC;
