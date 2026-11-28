-- Registered lexical projection and bounded read capability; maintenance remains owner-only.
CREATE SCHEMA rb_lexical;
REVOKE ALL ON SCHEMA rb_lexical FROM PUBLIC;
CREATE TABLE rb_lexical.entries(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 ref text NOT NULL CHECK(length(ref) BETWEEN 1 AND 512 AND ref COLLATE "C" ~ '^[ -;=?-_a-~]+$'),
 publication_version bigint NOT NULL CHECK(publication_version>0),
 content_sha256 text NOT NULL CHECK(content_sha256 ~ '^[0-9a-f]{64}$'),
 search_config text NOT NULL CHECK(search_config='simple'),
 projection_version integer NOT NULL CHECK(projection_version=1),
 lexemes tsvector NOT NULL,
 PRIMARY KEY(deployment_id,ref,publication_version,content_sha256)
);
CREATE INDEX lexical_entries_terms ON rb_lexical.entries USING GIN(lexemes);
REVOKE ALL ON rb_lexical.entries FROM PUBLIC;

CREATE FUNCTION rb_lexical.search_refs(p_deployment uuid,p_chain uuid,p_query text,
 p_compartments uuid[],p_kinds text[],p_categories text[],p_limit integer)
RETURNS TABLE(ref text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'lexical binding' USING ERRCODE='42501'; END IF;
 IF p_query IS NULL OR length(p_query) NOT BETWEEN 1 AND 1024
 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 25
 OR p_compartments IS NULL OR cardinality(p_compartments)>1024
 OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)))
 THEN RAISE EXCEPTION 'lexical bounds' USING ERRCODE='23514'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 OR (SELECT count(DISTINCT x) FROM unnest(p_compartments) x)<>cardinality(p_compartments)
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (SELECT count(DISTINCT x) FROM unnest(p_kinds) x)<>cardinality(p_kinds)
 OR (p_categories IS NOT NULL AND (
   EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)
   OR (SELECT count(DISTINCT x) FROM unnest(p_categories) x)<>cardinality(p_categories)))
 THEN RAISE EXCEPTION 'lexical array shape' USING ERRCODE='23514'; END IF;
 RETURN QUERY
SELECT e.ref
 FROM rb_lexical.entries e
 JOIN rb_publication.heads h ON h.deployment_id=e.deployment_id AND h.ref=e.ref
  AND h.publication_version=e.publication_version AND h.content_sha256=e.content_sha256
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 CROSS JOIN websearch_to_tsquery('simple'::regconfig,p_query) query
 WHERE e.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'
  AND h.compartment_id=ANY(p_compartments::uuid[]) AND h.kind=ANY(p_kinds::text[])
  AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
  AND e.search_config='simple' AND e.projection_version=1 AND e.lexemes @@ query
 ORDER BY ts_rank_cd(e.lexemes,query) DESC,e.ref COLLATE "C" ASC LIMIT p_limit;
END $$;
REVOKE ALL ON FUNCTION rb_lexical.search_refs(uuid,uuid,text,uuid[],text[],text[],integer) FROM PUBLIC;
