-- PROPOSAL (notes design v1.2 section 6, slice D-3), goes with 0020_note_neighbourhood.sql: NOT part of
-- deployment/target-roles until the owner rules the migration. IDEMPOTENT. Run as a superuser after the proposal is
-- applied, after provision.sql and provision-notes.sql.
--
-- Identity map (function -> owner -> caller):
--   rb_notes.neighbourhood, rb_notes.note_references -> relaybrain_lexical_owner (NOLOGIN, provision.sql; the owner of
--   rb_lexical.search_refs and search_chunk_refs, the bounded read functions of search) -> relaybrain_native (LOGIN,
--   bound to one deployment and chain by bind-logins.sql).
-- The owner gains exactly what the two statements read and nothing it could write: USAGE on rb_notes and SELECT on the
-- six link columns the walk joins and returns. It already holds SELECT on rb_publication.heads,
-- rb_authority.compartments and rb_access.native_logins (provision.sql). The native login gains USAGE on rb_notes and
-- EXECUTE on the two functions; it still reads no table itself.

REVOKE ALL ON FUNCTION rb_notes.neighbourhood(uuid,uuid,text,uuid[],text[],text[],integer,integer,text,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_notes.note_references(uuid,uuid,text,uuid[],text[],text[],integer) FROM PUBLIC;

GRANT USAGE ON SCHEMA rb_notes TO relaybrain_lexical_owner;
GRANT SELECT(deployment_id,from_ref,from_version,link_kind,target,cited_revision) ON rb_notes.links TO relaybrain_lexical_owner;
ALTER FUNCTION rb_notes.neighbourhood(uuid,uuid,text,uuid[],text[],text[],integer,integer,text,integer) OWNER TO relaybrain_lexical_owner;
ALTER FUNCTION rb_notes.note_references(uuid,uuid,text,uuid[],text[],text[],integer) OWNER TO relaybrain_lexical_owner;

GRANT USAGE ON SCHEMA rb_notes TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_notes.neighbourhood(uuid,uuid,text,uuid[],text[],text[],integer,integer,text,integer) TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_notes.note_references(uuid,uuid,text,uuid[],text[],text[],integer) TO relaybrain_native;
