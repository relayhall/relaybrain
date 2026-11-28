-- Deployment-bound vector search (default store, before N3): the capability mode of the vector driver.
-- Role grants are an install artefact, not DDL: like 0001-0015 this file contains no GRANT (owner, EXECUTE and the
-- store reader's narrowed reads: deployment/target-roles/provision-store-capabilities.sql and provision-store.sql).
--
-- rb_model.search_projections reads authority only for the deployment its caller's login is bound to, exactly as
-- rb_lexical.search_refs (0008) does: session_user must be bound to (p_deployment, p_chain) in
-- rb_access.native_logins, or the call is refused before anything is read. The caller (relaybrain_native) holds no
-- SELECT on the heads, the Compartments, the revisions or the projections; the function's owner
-- (relaybrain_vector_owner, NOLOGIN) holds exactly the columns the statements read.
--
-- The statements are the vector driver's own (foundation/postgres/vector_search.py COUNT_SQL, EXACT_SQL and
-- INDEX_SQL, rendered by vector_search.function_statement: bind parameters $1..$9, the generation's dimensions,
-- operator and index type as format() fields %1$s..%3$s); a pure test compares them byte for byte, so the N2 work
-- shape (a fixed candidate budget judged, grouped and ranked whatever the caller may read; `limit` rows on the wire
-- on the index path) and its timing gate apply unchanged. Planner pins and the HNSW settings are set here, from
-- bounded arguments, for the rest of the transaction (set_config(..., true)).
-- Result: (path, rank, ref); one ('empty', 1, NULL) row when nothing is authorized, otherwise the path's rows in rank
-- order, ref NULL for an index-path rank whose reference was not admitted.
CREATE FUNCTION rb_model.search_projections(p_deployment uuid, p_chain uuid, p_generation uuid, p_vector text,
 p_scope uuid[], p_kinds text[], p_categories text[], p_limit integer, p_candidates integer, p_exact_threshold integer,
 p_ef_search integer)
RETURNS TABLE(path text, rank integer, ref text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE v_head record; v_vector public.vector; v_op text; v_type text; v_authorized bigint; v_row record; v_rank integer:=0;
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'vector binding' USING ERRCODE='42501'; END IF;
 IF p_generation IS NULL OR p_vector IS NULL OR length(p_vector) NOT BETWEEN 3 AND 262144
 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 25
 OR p_candidates IS NULL OR p_candidates NOT BETWEEN 25 AND 20000
 OR p_exact_threshold IS NULL OR p_exact_threshold NOT BETWEEN 0 AND 100000
 OR p_ef_search IS NULL OR p_ef_search NOT BETWEEN 1 AND 1000
 OR p_scope IS NULL OR cardinality(p_scope) NOT BETWEEN 1 AND 1024 OR array_ndims(p_scope)<>1
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)))
 THEN RAISE EXCEPTION 'vector bounds' USING ERRCODE='23514'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(p_scope) x WHERE x IS NULL)
 OR (SELECT count(DISTINCT x) FROM unnest(p_scope) x)<>cardinality(p_scope)
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (SELECT count(DISTINCT x) FROM unnest(p_kinds) x)<>cardinality(p_kinds)
 OR (p_categories IS NOT NULL AND (
   EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)
   OR (SELECT count(DISTINCT x) FROM unnest(p_categories) x)<>cardinality(p_categories)))
 THEN RAISE EXCEPTION 'vector array shape' USING ERRCODE='23514'; END IF;
 v_vector:=p_vector::public.vector;
 IF public.vector_norm(v_vector)=0 THEN RAISE EXCEPTION 'vector bounds' USING ERRCODE='23514'; END IF;
 SELECT h.generation_id, g.dimensions, g.metric, g.status INTO v_head FROM rb_model.generation_heads h
  JOIN rb_model.processing_generations g ON g.deployment_id=h.deployment_id AND g.id=h.generation_id
  WHERE h.deployment_id=p_deployment;
 IF NOT FOUND THEN RAISE EXCEPTION 'no active vector generation' USING ERRCODE='55000'; END IF;
 IF v_head.generation_id<>p_generation OR v_head.status<>'active' THEN
  RAISE EXCEPTION 'vector generation is not the active generation' USING ERRCODE='55000';
 END IF;
 IF public.vector_dims(v_vector)<>v_head.dimensions THEN
  RAISE EXCEPTION 'vector dimensions differ from the generation' USING ERRCODE='55000';
 END IF;
 IF to_regclass('rb_model.projection_hnsw_'||left(encode(sha256(convert_to(p_deployment::text||'/'||p_generation::text,'UTF8')),'hex'),32)) IS NULL THEN
  RAISE EXCEPTION 'vector projection index missing' USING ERRCODE='55000';
 END IF;
 v_op:=CASE v_head.metric WHEN 'cosine' THEN '<=>' WHEN 'dot' THEN '<#>' WHEN 'euclidean' THEN '<->' END;
 v_type:=CASE WHEN v_head.dimensions<=2000 THEN 'vector' WHEN v_head.dimensions<=4000 THEN 'halfvec' END;
 IF v_op IS NULL OR v_type IS NULL THEN RAISE EXCEPTION 'vector metric' USING ERRCODE='55000'; END IF;
 PERFORM set_config('plan_cache_mode','force_custom_plan',true), set_config('enable_seqscan','off',true),
  set_config('jit','off',true), set_config('hnsw.ef_search',p_ef_search::text,true),
  set_config('hnsw.iterative_scan','relaxed_order',true),
  set_config('hnsw.max_scan_tuples',greatest(20000,10*p_candidates)::text,true);
 EXECUTE $q$WITH scope AS MATERIALIZED (SELECT c.id FROM rb_authority.compartments c WHERE c.deployment_id=$1 AND c.state='active' AND c.id=ANY($3::uuid[])) SELECT count(*) AS n FROM (SELECT h.ref, p.embedding FROM rb_publication.heads h JOIN rb_content.revisions r ON r.deployment_id=h.deployment_id AND r.ref=h.ref AND r.publication_version=h.publication_version AND r.content_sha256=h.content_sha256 JOIN rb_model.projections p ON p.deployment_id=r.deployment_id AND p.generation_id=$2 AND p.revision_id=r.id WHERE h.deployment_id=$1 AND NOT h.tombstoned AND h.compartment_id IN (SELECT id FROM scope) AND h.kind=ANY($4::text[]) AND ($5::text[] IS NULL OR h.category=ANY($5::text[])) LIMIT $8) authorized$q$
  INTO v_authorized USING p_deployment,p_generation,p_scope,p_kinds,p_categories,p_vector,p_limit,p_exact_threshold+1,p_candidates;
 IF v_authorized=0 THEN
  path:='empty'; rank:=1; ref:=NULL; RETURN NEXT; RETURN;
 END IF;
 IF v_authorized<=p_exact_threshold THEN
  FOR v_row IN EXECUTE format($q$WITH scope AS MATERIALIZED (SELECT c.id FROM rb_authority.compartments c WHERE c.deployment_id=$1 AND c.state='active' AND c.id=ANY($3::uuid[])), authorized AS MATERIALIZED (SELECT h.ref, p.embedding FROM rb_publication.heads h JOIN rb_content.revisions r ON r.deployment_id=h.deployment_id AND r.ref=h.ref AND r.publication_version=h.publication_version AND r.content_sha256=h.content_sha256 JOIN rb_model.projections p ON p.deployment_id=r.deployment_id AND p.generation_id=$2 AND p.revision_id=r.id WHERE h.deployment_id=$1 AND NOT h.tombstoned AND h.compartment_id IN (SELECT id FROM scope) AND h.kind=ANY($4::text[]) AND ($5::text[] IS NULL OR h.category=ANY($5::text[]))) SELECT ref FROM authorized GROUP BY ref ORDER BY min(authorized.embedding::public.vector(%1$s) OPERATOR(public.%2$s) $6::public.vector(%1$s)), ref COLLATE "C" LIMIT $7$q$, v_head.dimensions, v_op, v_type)
   USING p_deployment,p_generation,p_scope,p_kinds,p_categories,p_vector,p_limit,p_exact_threshold+1,p_candidates LOOP
   v_rank:=v_rank+1; path:='exact'; rank:=v_rank; ref:=v_row.ref; RETURN NEXT;
  END LOOP;
 ELSE
  FOR v_row IN EXECUTE format($q$WITH scope AS MATERIALIZED (SELECT c.id FROM rb_authority.compartments c WHERE c.deployment_id=$1 AND c.state='active' AND c.id=ANY($3::uuid[])), candidates AS MATERIALIZED (SELECT p.revision_id, p.embedding::public.vector(%1$s) OPERATOR(public.%2$s) $6::public.vector(%1$s) AS distance FROM rb_model.projections p WHERE p.deployment_id=$1 AND p.generation_id=$2 ORDER BY p.embedding::public.%3$s(%1$s) OPERATOR(public.%2$s) $6::public.%3$s(%1$s) LIMIT $9), judged AS MATERIALIZED (SELECT candidates.distance, r.ref, coalesce(NOT h.tombstoned, false) AS live, coalesce(h.compartment_id IN (SELECT id FROM scope), false) AS in_scope, coalesce(h.kind=ANY($4::text[]), false) AS kind_ok, coalesce($5::text[] IS NULL OR h.category=ANY($5::text[]), false) AS category_ok FROM candidates LEFT JOIN rb_content.revisions r ON r.deployment_id=$1 AND r.id=candidates.revision_id LEFT JOIN rb_publication.heads h ON h.deployment_id=r.deployment_id AND h.ref=r.ref AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256), grouped AS MATERIALIZED (SELECT ref, bool_or(live AND in_scope AND kind_ok AND category_ok) AS admitted, min(distance) FILTER (WHERE live AND in_scope AND kind_ok AND category_ok) AS admitted_distance, min(distance) AS any_distance FROM judged GROUP BY ref), ranked AS MATERIALIZED (SELECT ref, admitted, row_number() OVER (ORDER BY admitted DESC, coalesce(admitted_distance, any_distance), ref COLLATE "C") AS rank FROM grouped) SELECT CASE WHEN admitted THEN ref END AS ref FROM ranked WHERE rank <= $7 ORDER BY rank$q$, v_head.dimensions, v_op, v_type)
   USING p_deployment,p_generation,p_scope,p_kinds,p_categories,p_vector,p_limit,p_exact_threshold+1,p_candidates LOOP
   v_rank:=v_rank+1; path:='index'; rank:=v_rank; ref:=v_row.ref; RETURN NEXT;
  END LOOP;
 END IF;
END $f$;
REVOKE ALL ON FUNCTION rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer) FROM PUBLIC;
