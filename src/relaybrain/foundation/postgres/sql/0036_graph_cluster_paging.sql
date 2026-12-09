-- Registered migration 0036: Native PG Knowledge Graph cluster paging & drill-down (56688033, E1526).
--
-- Additive: 1 STABLE SECURITY DEFINER SET search_path=pg_catalog read function:
--   * rb_notes.native_list_clusters_paged(...)
-- Role grants live in deployment/target-roles/provision-native-notes-stats.sql, never here.

DO $guard$
BEGIN
 IF to_regprocedure('rb_notes.native_list_clusters(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,integer)') IS NULL
    OR to_regprocedure('rb_notes.native_estate_stats_v3(uuid,uuid)') IS NULL THEN
  RAISE EXCEPTION '0036_graph_cluster_paging needs migrations 0001..0035' USING ERRCODE='55000';
 END IF;
 IF to_regprocedure('rb_notes.native_list_clusters_paged(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,text,text,integer,text,text,integer)') IS NOT NULL THEN
  RAISE EXCEPTION '0036_graph_cluster_paging is already applied' USING ERRCODE='55000';
 END IF;
END
$guard$;

CREATE FUNCTION rb_notes.native_list_clusters_paged(
 p_deployment uuid, p_chain uuid,
 p_compartments uuid[], p_kinds text[], p_categories text[],
 p_compartment_id uuid, p_note_type text, p_group text, p_order text,
 p_cluster_order text, p_cluster_kind text, p_cluster_query text,
 p_after_count integer, p_after_label text, p_after_id text,
 p_limit integer
)
RETURNS TABLE(
 cluster_id text, kind text, label text, category text, compartment_id uuid,
 note_count integer, document_count integer, moc_count integer, total_clusters integer
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
DECLARE
 v_pat text := NULL;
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
 OR p_cluster_order NOT IN ('count_desc','label_asc')
 OR (p_cluster_kind IS NOT NULL AND p_cluster_kind NOT IN ('base','project','group','personal','repository'))
 OR (p_cluster_query IS NOT NULL AND length(p_cluster_query)>128)
 OR (p_after_id IS NOT NULL AND (p_after_label IS NULL OR length(p_after_id)>200 OR length(p_after_label)>200
     OR (p_cluster_order='count_desc' AND (p_after_count IS NULL OR p_after_count<0))))
 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 61
 THEN RAISE EXCEPTION 'native notes bounds' USING ERRCODE='23514'; END IF;

 IF p_cluster_query IS NOT NULL AND btrim(p_cluster_query) <> '' THEN
  v_pat := '%' || replace(replace(replace(btrim(p_cluster_query), '\', '\\'), '%', '\%'), '_', '\_') || '%';
 END IF;

 IF p_group='compartment' THEN
  RETURN QUERY
  WITH base_clusters AS (
   SELECT
    'cluster:compartment:' || h.compartment_id::text AS cluster_id,
    'compartment'::text AS kind,
    COALESCE(NULLIF(left(btrim(regexp_replace(c.label, E'[\\x00-\\x1f\\x7f]', ' ', 'g')), 200), ''), c.stable_id, h.compartment_id::text) AS label,
    NULL::text AS category,
    h.compartment_id,
    LEAST(count(*)::integer, 1000000) AS note_count,
    LEAST(count(*) FILTER (WHERE starts_with(h.ref,'doc/'))::integer, 1000000) AS document_count,
    LEAST(count(*) FILTER (WHERE coalesce(n.note_type,'')='moc' OR h.category='relaybrain:note-moc')::integer, 1000000) AS moc_count
   FROM rb_publication.heads h
   JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
   LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
   LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
   WHERE h.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'
    AND h.compartment_id=ANY(p_compartments::uuid[])
    AND (p_compartment_id IS NULL OR h.compartment_id=p_compartment_id)
    AND (p_cluster_kind IS NULL OR c.kind=p_cluster_kind)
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
  ),
  filtered AS (
   SELECT bc.* FROM base_clusters bc
   WHERE v_pat IS NULL OR bc.label ILIKE v_pat ESCAPE '\'
  ),
  tot AS (
   SELECT LEAST(count(*)::integer, 1000000) AS cnt FROM filtered
  )
  SELECT f.cluster_id, f.kind, f.label, f.category, f.compartment_id, f.note_count, f.document_count, f.moc_count, (SELECT cnt FROM tot)
  FROM filtered f
  WHERE p_after_id IS NULL OR (
   CASE WHEN p_cluster_order='count_desc' THEN
    f.note_count < p_after_count
    OR (f.note_count = p_after_count AND lower(f.label) COLLATE "C" > lower(p_after_label) COLLATE "C")
    OR (f.note_count = p_after_count AND lower(f.label) COLLATE "C" = lower(p_after_label) COLLATE "C" AND f.cluster_id COLLATE "C" > p_after_id COLLATE "C")
   ELSE
    lower(f.label) COLLATE "C" > lower(p_after_label) COLLATE "C"
    OR (lower(f.label) COLLATE "C" = lower(p_after_label) COLLATE "C" AND f.cluster_id COLLATE "C" > p_after_id COLLATE "C")
   END
  )
  ORDER BY
   CASE WHEN p_cluster_order='count_desc' THEN -f.note_count ELSE 0 END ASC,
   lower(f.label) COLLATE "C" ASC,
   f.cluster_id COLLATE "C" ASC
  LIMIT p_limit;

 ELSIF p_group='category' THEN
  RETURN QUERY
  WITH base_clusters AS (
   SELECT
    'cluster:category:' || h.category AS cluster_id,
    'category'::text AS kind,
    COALESCE(NULLIF(left(btrim(regexp_replace(regexp_replace(h.category,'^relaybrain:(note-)?',''), E'[\\x00-\\x1f\\x7f]', ' ', 'g')), 200), ''), h.category) AS label,
    h.category,
    NULL::uuid AS compartment_id,
    LEAST(count(*)::integer, 1000000) AS note_count,
    LEAST(count(*) FILTER (WHERE starts_with(h.ref,'doc/'))::integer, 1000000) AS document_count,
    LEAST(count(*) FILTER (WHERE coalesce(n.note_type,'')='moc' OR h.category='relaybrain:note-moc')::integer, 1000000) AS moc_count
   FROM rb_publication.heads h
   JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
   LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned
   LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref
   WHERE h.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'
    AND h.compartment_id=ANY(p_compartments::uuid[])
    AND (p_compartment_id IS NULL OR h.compartment_id=p_compartment_id)
    AND (p_cluster_kind IS NULL OR c.kind=p_cluster_kind)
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
  ),
  filtered AS (
   SELECT bc.* FROM base_clusters bc
   WHERE v_pat IS NULL OR bc.label ILIKE v_pat ESCAPE '\'
  ),
  tot AS (
   SELECT LEAST(count(*)::integer, 1000000) AS cnt FROM filtered
  )
  SELECT f.cluster_id, f.kind, f.label, f.category, f.compartment_id, f.note_count, f.document_count, f.moc_count, (SELECT cnt FROM tot)
  FROM filtered f
  WHERE p_after_id IS NULL OR (
   CASE WHEN p_cluster_order='count_desc' THEN
    f.note_count < p_after_count
    OR (f.note_count = p_after_count AND lower(f.label) COLLATE "C" > lower(p_after_label) COLLATE "C")
    OR (f.note_count = p_after_count AND lower(f.label) COLLATE "C" = lower(p_after_label) COLLATE "C" AND f.cluster_id COLLATE "C" > p_after_id COLLATE "C")
   ELSE
    lower(f.label) COLLATE "C" > lower(p_after_label) COLLATE "C"
    OR (lower(f.label) COLLATE "C" = lower(p_after_label) COLLATE "C" AND f.cluster_id COLLATE "C" > p_after_id COLLATE "C")
   END
  )
  ORDER BY
   CASE WHEN p_cluster_order='count_desc' THEN -f.note_count ELSE 0 END ASC,
   lower(f.label) COLLATE "C" ASC,
   f.cluster_id COLLATE "C" ASC
  LIMIT p_limit;

 ELSE
  RETURN QUERY
  WITH readable AS (
   SELECT h.ref, h.title, h.category, h.compartment_id, c.kind AS comp_kind, h.publication_version,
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
    AND (p_cluster_kind IS NULL OR r.comp_kind=p_cluster_kind)
  ),
  members AS (
   SELECT m.ref AS moc_ref, m.ref AS member_ref FROM mocs m
   UNION
   SELECT m.ref AS moc_ref, l.target AS member_ref
   FROM mocs m
   JOIN rb_notes.links l ON l.deployment_id=p_deployment AND l.from_ref=m.ref AND l.from_version=m.publication_version
   JOIN readable r ON r.ref=l.target
   WHERE l.link_kind='note'
  ),
  base_clusters AS (
   SELECT
    'cluster:moc:' || left(encode(pg_catalog.sha256(convert_to(m.compartment_id::text || ':' || m.ref, 'UTF8')), 'hex'), 24) AS cluster_id,
    'moc'::text AS kind,
    COALESCE(NULLIF(left(btrim(regexp_replace(m.title, E'[\\x00-\\x1f\\x7f]', ' ', 'g')), 200), ''), 'MOC') AS label,
    m.category,
    m.compartment_id,
    LEAST(count(DISTINCT mem.member_ref)::integer, 1000000) AS note_count,
    LEAST(count(DISTINCT mem.member_ref) FILTER (WHERE starts_with(mem.member_ref,'doc/'))::integer, 1000000) AS document_count,
    LEAST(count(DISTINCT mem.member_ref) FILTER (WHERE rm.note_type='moc' OR rm.category='relaybrain:note-moc')::integer, 1000000) AS moc_count
   FROM mocs m
   JOIN members mem ON mem.moc_ref=m.ref
   JOIN readable rm ON rm.ref=mem.member_ref
   GROUP BY m.ref, m.title, m.category, m.compartment_id
  ),
  filtered AS (
   SELECT bc.* FROM base_clusters bc
   WHERE v_pat IS NULL OR bc.label ILIKE v_pat ESCAPE '\'
  ),
  tot AS (
   SELECT LEAST(count(*)::integer, 1000000) AS cnt FROM filtered
  )
  SELECT f.cluster_id, f.kind, f.label, f.category, f.compartment_id, f.note_count, f.document_count, f.moc_count, (SELECT cnt FROM tot)
  FROM filtered f
  WHERE p_after_id IS NULL OR (
   CASE WHEN p_cluster_order='count_desc' THEN
    f.note_count < p_after_count
    OR (f.note_count = p_after_count AND lower(f.label) COLLATE "C" > lower(p_after_label) COLLATE "C")
    OR (f.note_count = p_after_count AND lower(f.label) COLLATE "C" = lower(p_after_label) COLLATE "C" AND f.cluster_id COLLATE "C" > p_after_id COLLATE "C")
   ELSE
    lower(f.label) COLLATE "C" > lower(p_after_label) COLLATE "C"
    OR (lower(f.label) COLLATE "C" = lower(p_after_label) COLLATE "C" AND f.cluster_id COLLATE "C" > p_after_id COLLATE "C")
   END
  )
  ORDER BY
   CASE WHEN p_cluster_order='count_desc' THEN -f.note_count ELSE 0 END ASC,
   lower(f.label) COLLATE "C" ASC,
   f.cluster_id COLLATE "C" ASC
  LIMIT p_limit;
 END IF;
END
$f$;

REVOKE ALL ON FUNCTION
 rb_notes.native_list_clusters_paged(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,text,text,integer,text,text,integer)
FROM PUBLIC;
