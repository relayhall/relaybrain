-- Registered migration 0039: Graph-predicate connectivity list for /knowledge/notes/list (Task 72ed3810).
--
-- Additive: 1 STABLE SECURITY DEFINER SET search_path=pg_catalog read function:
--   * rb_notes.native_list_connectivity(...)
-- Reuses the exact 0035_overview_stats_v3.sql readable + edges_readable graph connectivity predicate so the
-- unlinked/linked paginated list and reader-scoped counts match native_own_stats_v3 without drift.
-- Role grants live in deployment/target-roles/provision-native-notes-stats.sql, never here.

DO $guard$
BEGIN
 IF to_regprocedure('rb_notes.native_own_stats_v3(uuid,uuid,uuid[],text[],text[])') IS NULL
    OR to_regprocedure('rb_notes.native_list(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,integer)') IS NULL THEN
  RAISE EXCEPTION '0039_notes_connectivity_list needs migrations 0001..0035' USING ERRCODE='55000';
 END IF;
 IF to_regprocedure('rb_notes.native_list_connectivity(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,text,integer)') IS NOT NULL THEN
  RAISE EXCEPTION '0039_notes_connectivity_list is already applied' USING ERRCODE='55000';
 END IF;
END
$guard$;

CREATE FUNCTION rb_notes.native_list_connectivity(
 p_deployment uuid, p_chain uuid,
 p_compartments uuid[], p_kinds text[], p_categories text[],
 p_compartment_id uuid, p_note_type text, p_order text,
 p_connectivity text,
 p_after_key text, p_after_ref text, p_limit integer
)
RETURNS TABLE(
 row_kind text,
 ref text, title text, kind text, category text,
 compartment_id uuid, compartment_label text, compartment_kind text,
 note_type text, sort_key text, created_at timestamptz,
 total_count integer, notes_count integer, documents_count integer,
 reason_standalone integer, reason_unresolved integer,
 reason_unavailable integer, reason_imports integer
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
 OR p_connectivity NOT IN ('all','unlinked','linked')
 OR (p_after_ref IS NULL) <> (p_after_key IS NULL)
 OR (p_after_ref IS NOT NULL AND (p_after_ref COLLATE "C" !~ '^(note|doc)/[0-9a-f]{32}$' OR length(p_after_key)>512))
 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 26
 THEN RAISE EXCEPTION 'native notes bounds' USING ERRCODE='23514'; END IF;

 RETURN QUERY
 WITH readable AS (
  SELECT
   h.ref, h.title, h.kind, h.category, h.compartment_id,
   c.label AS compartment_label, c.kind AS compartment_kind,
   COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS note_type,
   h.publication_version,
   COALESCE(n.created_at, d.created_at) AS created_at,
   COALESCE(n.captured_by, d.captured_by) AS captured_by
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
 ),
 classified AS (
  SELECT
   r.ref, r.title, r.kind, r.category, r.compartment_id, r.compartment_label, r.compartment_kind,
   r.note_type,
   CASE WHEN p_order='path' THEN r.ref ELSE lower(r.title) END AS sort_key,
   r.created_at,
   (co.ref IS NOT NULL) AS is_connected,
   CASE
    WHEN co.ref IS NOT NULL THEN 'connected'
    WHEN COALESCE(r.captured_by,'') ILIKE '%import%' THEN 'import'
    WHEN EXISTS(
     SELECT 1 FROM rb_notes.links l
     WHERE l.deployment_id=p_deployment AND l.from_ref=r.ref AND l.from_version=r.publication_version
      AND l.link_kind='note'
    ) THEN 'unresolved'
    ELSE 'standalone'
   END AS unlinked_reason
  FROM readable r
  LEFT JOIN connected co ON co.ref=r.ref
 ),
 matching AS (
  SELECT cl.* FROM classified cl
  WHERE (p_compartment_id IS NULL OR cl.compartment_id=p_compartment_id)
   AND (p_note_type IS NULL OR cl.note_type=p_note_type)
   AND (
    p_connectivity='all'
    OR (p_connectivity='unlinked' AND NOT cl.is_connected)
    OR (p_connectivity='linked' AND cl.is_connected)
   )
 ),
 summary_row AS (
  SELECT
   'summary'::text AS row_kind,
   NULL::text AS ref, NULL::text AS title, NULL::text AS kind, NULL::text AS category,
   NULL::uuid AS compartment_id, NULL::text AS compartment_label, NULL::text AS compartment_kind,
   NULL::text AS note_type, NULL::text AS sort_key, NULL::timestamptz AS created_at,
   LEAST(count(*)::integer, 1000000) AS total_count,
   LEAST(count(*) FILTER (WHERE starts_with(m.ref,'note/'))::integer, 1000000) AS notes_count,
   LEAST(count(*) FILTER (WHERE starts_with(m.ref,'doc/'))::integer, 1000000) AS documents_count,
   LEAST(count(*) FILTER (WHERE m.unlinked_reason='standalone')::integer, 1000000) AS reason_standalone,
   LEAST(count(*) FILTER (WHERE m.unlinked_reason='unresolved')::integer, 1000000) AS reason_unresolved,
   0::integer AS reason_unavailable,
   LEAST(count(*) FILTER (WHERE m.unlinked_reason='import')::integer, 1000000) AS reason_imports
  FROM matching m
 ),
 item_rows AS (
  SELECT
   'item'::text AS row_kind,
   m.ref, m.title, m.kind, m.category,
   m.compartment_id, m.compartment_label, m.compartment_kind,
   m.note_type, m.sort_key, m.created_at,
   NULL::integer AS total_count, NULL::integer AS notes_count, NULL::integer AS documents_count,
   NULL::integer AS reason_standalone, NULL::integer AS reason_unresolved,
   NULL::integer AS reason_unavailable, NULL::integer AS reason_imports
  FROM matching m
  WHERE p_after_ref IS NULL
   OR m.sort_key COLLATE "C" > p_after_key COLLATE "C"
   OR (m.sort_key COLLATE "C" = p_after_key COLLATE "C" AND m.ref COLLATE "C" > p_after_ref COLLATE "C")
  ORDER BY m.sort_key COLLATE "C" ASC, m.ref COLLATE "C" ASC
  LIMIT p_limit
 )
 SELECT * FROM summary_row
 UNION ALL
 SELECT * FROM item_rows;
END
$f$;

REVOKE ALL ON FUNCTION
 rb_notes.native_list_connectivity(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,text,integer)
FROM PUBLIC;
