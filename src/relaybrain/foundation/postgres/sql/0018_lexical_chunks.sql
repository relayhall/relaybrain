-- Keyword index over chunk rows (default store N5; design section 13 row N5 and section 8.3: F:39 lexical_chunks).
-- Role grants are an install/acceptance artefact (contract :48), not DDL: deployment/target-roles/provision-ingest.sql.
--
-- One row per chunk of a revision as the ingest pipeline's chunker cut it (foundation/chunker.py), keyed on the revision,
-- not on a generation: the keyword leg must work before any embedder exists (design section 3, principle 1), and
-- rb_model.chunks rows need a generation. The per-head rb_lexical.entries (0008) reads at most 1 MiB of a head's text;
-- these rows index every chunk of any length up to the head cap.
--
-- Erasure (0014) covers the table with the smallest change to its path: the rows cascade from the revision the
-- 'revisions' step deletes (FOREIGN KEY ... ON DELETE CASCADE, in that step's statement, so the step stays one
-- transaction), the delete is allowed only for a revision of the plan of the request that step acts for (the same
-- transaction setting the other guards read), the insert guard of 0014 refuses new rows while a request is open, and
-- rb_erasure.affected_tables gains the table so the compaction rewrites and verifies its files (heap, TOAST, the GIN
-- index) like the others'. close() needs no change: the revisions it requires gone are these rows' parents.
CREATE TABLE rb_lexical.lexical_chunks(
 deployment_id uuid NOT NULL,
 revision_id uuid NOT NULL,
 ordinal integer NOT NULL CHECK(ordinal>=0),
 chunker_spec text NOT NULL CHECK(length(chunker_spec) BETWEEN 1 AND 128),
 content_hash text NOT NULL CHECK(content_hash ~ '^[0-9a-f]{64}$'),
 offsets jsonb NOT NULL,
 search_config text NOT NULL CHECK(search_config='simple'),
 projection_version integer NOT NULL CHECK(projection_version=1),
 lexemes tsvector NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,revision_id,ordinal),
 FOREIGN KEY(deployment_id,revision_id) REFERENCES rb_content.revisions(deployment_id,id) ON DELETE CASCADE,
 CONSTRAINT lexical_chunks_offsets_shape CHECK(jsonb_typeof(offsets)='object' AND offsets - 'start' - 'end' = '{}'::jsonb
  AND (offsets->>'start')::bigint>=0 AND (offsets->>'end')::bigint>(offsets->>'start')::bigint)
);
CREATE INDEX lexical_chunks_terms ON rb_lexical.lexical_chunks USING GIN(lexemes);
REVOKE ALL ON rb_lexical.lexical_chunks FROM PUBLIC;

-- Immutable: never updated; deleted only by the erasure cascade of a revision in the plan of the request whose step runs.
-- Like 0014's guards (docs/erasure.md, "One path"), this binds every role while the trigger is enabled: the table
-- owner (the migration login, never a runtime one) can still disable or drop it, and a superuser can bypass it with
-- session_replication_role=replica.
CREATE FUNCTION rb_lexical.immutable_lexical_chunk() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' AND EXISTS(SELECT 1 FROM rb_erasure.requests q
   WHERE q.deployment_id=OLD.deployment_id AND q.id=rb_erasure.current_request(OLD.deployment_id) AND q.closed_at IS NULL
   AND q.plan->'revisions' ? OLD.revision_id::text) THEN
  RETURN OLD;
 END IF;
 RAISE EXCEPTION 'lexical chunks are immutable' USING ERRCODE='23514';
END $f$;
REVOKE ALL ON FUNCTION rb_lexical.immutable_lexical_chunk() FROM PUBLIC;
CREATE TRIGGER lexical_chunk_immutable BEFORE UPDATE OR DELETE ON rb_lexical.lexical_chunks
 FOR EACH ROW EXECUTE FUNCTION rb_lexical.immutable_lexical_chunk();
CREATE TRIGGER lexical_chunk_erasure_insert_guard BEFORE INSERT ON rb_lexical.lexical_chunks
 FOR EACH ROW EXECUTE FUNCTION rb_erasure.insert_guard();
CREATE TRIGGER lexical_chunk_no_truncate BEFORE TRUNCATE ON rb_lexical.lexical_chunks
 FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();

-- The relations an erasure rewrites: 0014's seven, 0017's two note tables, and this table.
CREATE OR REPLACE FUNCTION rb_erasure.affected_tables() RETURNS regclass[] LANGUAGE sql STABLE SET search_path=pg_catalog AS
$f$ SELECT ARRAY['rb_lexical.entries','rb_model.projections','rb_model.chunks','rb_model.vector_artifacts',
  'rb_notes.links','rb_notes.notes','rb_content.revisions','rb_content.objects','rb_publication.heads',
  'rb_lexical.lexical_chunks']::regclass[] $f$;

-- The bound keyword search over chunk rows, for the native login: the binding, bounds and admission of
-- rb_lexical.search_refs (0008) character for character, over the chunks of CURRENT revisions (the revision the head
-- points at: version and hash), one row per reference with its best chunk's rank. The driver merges it with
-- search_refs (lexical.py).
CREATE FUNCTION rb_lexical.search_chunk_refs(p_deployment uuid,p_chain uuid,p_query text,
 p_compartments uuid[],p_kinds text[],p_categories text[],p_limit integer)
RETURNS TABLE(ref text,rank real) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
#variable_conflict use_column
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
SELECT m.ref, m.rank FROM (
 SELECT h.ref AS ref, max(ts_rank_cd(l.lexemes,query))::real AS rank
 FROM rb_lexical.lexical_chunks l
 JOIN rb_content.revisions r ON r.deployment_id=l.deployment_id AND r.id=l.revision_id
 JOIN rb_publication.heads h ON h.deployment_id=r.deployment_id AND h.ref=r.ref
  AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 CROSS JOIN websearch_to_tsquery('simple'::regconfig,p_query) query
 WHERE l.deployment_id=p_deployment AND NOT h.tombstoned AND c.state='active'
  AND h.compartment_id=ANY(p_compartments::uuid[]) AND h.kind=ANY(p_kinds::text[])
  AND (p_categories::text[] IS NULL OR h.category=ANY(p_categories::text[]))
  AND l.search_config='simple' AND l.projection_version=1 AND l.lexemes @@ query
 GROUP BY h.ref) m
 ORDER BY m.rank DESC,m.ref COLLATE "C" ASC LIMIT p_limit;
END $$;
REVOKE ALL ON FUNCTION rb_lexical.search_chunk_refs(uuid,uuid,text,uuid[],text[],text[],integer) FROM PUBLIC;

-- The Compartment a source's mapping names, for the ingest writer, which holds no right on rb_authority (only the bound
-- functions read authority): the id of the deployment's ACTIVE project Compartment with that stable_id, or NULL.
CREATE FUNCTION rb_publication.ingest_compartment(p_deployment uuid, p_stable_id text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS
$f$ SELECT c.id FROM rb_authority.compartments c WHERE c.deployment_id=p_deployment AND c.kind='project'
  AND c.stable_id=p_stable_id AND c.state='active' $f$;
REVOKE ALL ON FUNCTION rb_publication.ingest_compartment(uuid,text) FROM PUBLIC;

-- An erased reference stays erased: once an erasure request for it has closed, its head (the tombstone with the redacted
-- title) is not updated again, so no writer can lift the tombstone or give it a new title or content.
-- Like 0014's guards (docs/erasure.md, "One path"), this binds every role while the trigger is enabled: the table
-- owner (the migration login, never a runtime one) can still disable or drop it, and a superuser can bypass it with
-- session_replication_role=replica.
CREATE FUNCTION rb_erasure.erased_head_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 IF EXISTS(SELECT 1 FROM rb_erasure.requests q WHERE q.deployment_id=OLD.deployment_id AND q.ref=OLD.ref
   AND q.closed_at IS NOT NULL) THEN
  RAISE EXCEPTION 'an erased reference is never published again' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
REVOKE ALL ON FUNCTION rb_erasure.erased_head_guard() FROM PUBLIC;
CREATE TRIGGER erased_head_guard BEFORE UPDATE ON rb_publication.heads FOR EACH ROW EXECUTE FUNCTION rb_erasure.erased_head_guard();

-- Precondition: not applied while an erasure request is open (its plan and its compaction baseline were taken against the
-- list of affected tables this migration replaces). The whole migration rolls back. The SHARE lock keeps a request
-- from opening between the check and the commit.
LOCK TABLE rb_erasure.requests IN SHARE MODE;
DO $precondition$
BEGIN
 IF EXISTS(SELECT 1 FROM rb_erasure.requests WHERE closed_at IS NULL) THEN
  RAISE EXCEPTION '0018 refused: an erasure request is open; close it first' USING ERRCODE='55006';
 END IF;
END $precondition$;
