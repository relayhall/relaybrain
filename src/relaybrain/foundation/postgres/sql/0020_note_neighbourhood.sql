-- PROPOSAL 0020_note_neighbourhood (notes, MOCs and documents design v1.2 section 6; slice D-3).
-- NOT REGISTERED, NOT APPLIED to any installed base, and its number is not reserved in migrations.RESERVED by this
-- slice: it goes to the owner as its own ruling before it merges (E454). The live suite
-- (tests/test_note_neighbourhood_live.py) applies it, with provision-neighbourhood.sql beside it, to disposable
-- databases only. Review notes: README.md beside it.
--
-- What it adds: two bounded read functions in rb_notes for the native login (capability mode, the production path),
-- each the exact statement the native source runs in direct mode (src/relaybrain/foundation/postgres/neighbourhood.py,
-- STATEMENT and REFERENCES, with every %(name)s written p_name; tests/test_note_neighbourhood.py pins the equality):
-- * rb_notes.neighbourhood: the notes linked to and from a start note the caller may read, to depth 1 or 2, every step
--   landing only on a note under the caller's read scope (current head, not tombstoned, active Compartment in
--   p_compartments, the caller's filter), links counted only from a readable note's
--   CURRENT version; ordered by (depth, ref) and capped AFTER that filter, continuing after a (depth, ref) cursor;
-- * rb_notes.note_references: the readable start note's Report and Task links at its current version.
-- Like rb_lexical.search_refs (0008) they check that session_user is the native login bound to this deployment and
-- chain (rb_access.native_logins); the scope array is the one the native source resolved through
-- rb_access.native_scope for the verified caller, exactly as search passes it.
-- What it changes: nothing else. No table, column, trigger, grant to a login or registered function changes; 0003 (the
-- access audit), 0014 and 0017 are untouched.
-- Like 0001-0018 this file grants nothing to a login; it only revokes PUBLIC (provision-neighbourhood.sql grants).

DO $guard$
BEGIN
 IF to_regnamespace('rb_notes') IS NULL OR to_regclass('rb_notes.links') IS NULL THEN
  RAISE EXCEPTION '0020_note_neighbourhood needs 0017_notes' USING ERRCODE='55000';
 END IF;
 IF to_regprocedure('rb_notes.neighbourhood(uuid,uuid,text,uuid[],text[],text[],integer,integer,text,integer)') IS NOT NULL THEN
  RAISE EXCEPTION '0020_note_neighbourhood is already applied' USING ERRCODE='55000';
 END IF;
END
$guard$;

CREATE FUNCTION rb_notes.neighbourhood(p_deployment uuid,p_chain uuid,p_start text,p_compartments uuid[],p_kinds text[],
 p_categories text[],p_depth integer,p_after_depth integer,p_after_ref text,p_limit integer)
RETURNS TABLE(ref text,depth integer,linked boolean,backlinked boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'neighbourhood binding' USING ERRCODE='42501'; END IF;
 IF p_start IS NULL OR p_start COLLATE "C" !~ '^note/[0-9a-f]{32}$'
 OR p_compartments IS NULL OR cardinality(p_compartments)>1024
 OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
 OR EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)
   OR EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)))
 THEN RAISE EXCEPTION 'neighbourhood bounds' USING ERRCODE='23514'; END IF;
 IF p_depth IS NULL OR p_depth NOT BETWEEN 1 AND 2 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 25
 OR (p_after_depth IS NULL)<>(p_after_ref IS NULL)
 OR (p_after_depth IS NOT NULL AND (p_after_depth NOT BETWEEN 1 AND p_depth OR p_after_ref COLLATE "C" !~ '^note/[0-9a-f]{32}$'))
 THEN RAISE EXCEPTION 'neighbourhood bounds' USING ERRCODE='23514'; END IF;
 RETURN QUERY
WITH RECURSIVE walk(ref,depth,linked,backlinked) AS (
 SELECT h.ref,0,false,false
 FROM rb_publication.heads h
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 WHERE h.deployment_id=p_deployment AND h.ref=p_start AND NOT h.tombstoned AND c.state='active'
  AND h.compartment_id=ANY(p_compartments::uuid[]) AND h.kind=ANY(p_kinds::text[])
  AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
 UNION ALL
 SELECT h.ref,w.depth+1,e.linked,e.backlinked
 FROM walk w
 CROSS JOIN LATERAL (
  SELECT l.target AS ref,true AS linked,false AS backlinked
  FROM rb_publication.heads f
  JOIN rb_notes.links l ON l.deployment_id=f.deployment_id AND l.from_ref=f.ref AND l.from_version=f.publication_version
  WHERE f.deployment_id=p_deployment AND f.ref=w.ref AND l.link_kind='note'
  UNION ALL
  SELECT l.from_ref AS ref,false AS linked,true AS backlinked
  FROM rb_notes.links l
  JOIN rb_publication.heads f ON f.deployment_id=l.deployment_id AND f.ref=l.from_ref AND f.publication_version=l.from_version
  WHERE l.deployment_id=p_deployment AND l.link_kind='note' AND l.target=w.ref
 ) e
 JOIN rb_publication.heads h ON h.deployment_id=p_deployment AND h.ref=e.ref
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 WHERE w.depth<p_depth AND NOT h.tombstoned AND c.state='active'
  AND h.compartment_id=ANY(p_compartments::uuid[]) AND h.kind=ANY(p_kinds::text[])
  AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
),
nearest AS (
 SELECT w.ref,min(w.depth) AS depth FROM walk w WHERE w.ref<>p_start GROUP BY w.ref
)
SELECT n.ref,n.depth,bool_or(w.linked) AS linked,bool_or(w.backlinked) AS backlinked
 FROM nearest n JOIN walk w ON w.ref=n.ref AND w.depth=n.depth
 WHERE p_after_depth::integer IS NULL OR n.depth>p_after_depth::integer
  OR (n.depth=p_after_depth::integer AND n.ref COLLATE "C">p_after_ref::text COLLATE "C")
 GROUP BY n.ref,n.depth
 ORDER BY n.depth ASC,n.ref COLLATE "C" ASC LIMIT p_limit;
END $f$;
REVOKE ALL ON FUNCTION rb_notes.neighbourhood(uuid,uuid,text,uuid[],text[],text[],integer,integer,text,integer) FROM PUBLIC;

CREATE FUNCTION rb_notes.note_references(p_deployment uuid,p_chain uuid,p_start text,p_compartments uuid[],p_kinds text[],
 p_categories text[],p_references integer)
RETURNS TABLE(link_kind text,target text,cited_revision text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'neighbourhood binding' USING ERRCODE='42501'; END IF;
 IF p_start IS NULL OR p_start COLLATE "C" !~ '^note/[0-9a-f]{32}$'
 OR p_compartments IS NULL OR cardinality(p_compartments)>1024
 OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
 OR EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)
   OR EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)))
 THEN RAISE EXCEPTION 'neighbourhood bounds' USING ERRCODE='23514'; END IF;
 IF p_references IS NULL OR p_references NOT BETWEEN 1 AND 200
 THEN RAISE EXCEPTION 'neighbourhood bounds' USING ERRCODE='23514'; END IF;
 RETURN QUERY
SELECT DISTINCT l.link_kind,l.target,l.cited_revision
 FROM rb_publication.heads h
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 JOIN rb_notes.links l ON l.deployment_id=h.deployment_id AND l.from_ref=h.ref AND l.from_version=h.publication_version
 WHERE h.deployment_id=p_deployment AND h.ref=p_start AND NOT h.tombstoned AND c.state='active'
  AND h.compartment_id=ANY(p_compartments::uuid[]) AND h.kind=ANY(p_kinds::text[])
  AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
  AND l.link_kind IN ('report','task')
 ORDER BY l.link_kind ASC,l.target ASC,l.cited_revision ASC LIMIT p_references;
END $f$;
REVOKE ALL ON FUNCTION rb_notes.note_references(uuid,uuid,text,uuid[],text[],text[],integer) FROM PUBLIC;
