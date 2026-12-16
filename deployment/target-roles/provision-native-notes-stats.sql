-- Goes with 0029_native_notes_and_stats.sql. IDEMPOTENT. Run as superuser after 0029, provision.sql,
-- provision-notes.sql, provision-neighbourhood.sql, provision-documents.sql and provision-store-capabilities.sql.

GRANT USAGE ON SCHEMA rb_notes, rb_documents, rb_model, rb_content, rb_provider TO relaybrain_native_owner;
GRANT SELECT ON rb_notes.notes TO relaybrain_native_owner;
GRANT SELECT ON rb_notes.links TO relaybrain_native_owner;
GRANT SELECT ON rb_documents.documents TO relaybrain_native_owner;
GRANT SELECT ON rb_content.revisions TO relaybrain_native_owner;
GRANT SELECT ON rb_content.objects, rb_documents.large_media_chunks, rb_provider.configs, rb_model.generation_heads, rb_model.processing_generations, rb_model.projections, rb_model.chunks TO relaybrain_native_owner;
GRANT EXECUTE ON FUNCTION rb_documents.erasure_open(uuid, text) TO relaybrain_native_owner;

ALTER FUNCTION rb_notes.native_note_head(uuid,uuid,text,uuid[],text[],text[]) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_links(uuid,uuid,text,uuid[],text[],text[],text,integer) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_backlinks(uuid,uuid,text,uuid[],text[],text[],text,integer) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_edges(uuid,uuid,text[],uuid[],text[],text[]) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_list(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,integer) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_list_clusters(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,integer) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_list_galaxy(uuid,uuid,uuid[],text[],text[],uuid,text,text,text[]) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_own_stats(uuid,uuid,uuid[],text[],text[]) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_estate_stats(uuid,uuid) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_model.active_vector_generation(uuid,uuid) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_estate_stats_v3(uuid,uuid) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_own_stats_v3(uuid,uuid,uuid[],text[],text[]) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_estate_growth(uuid,uuid,text,integer,uuid,text,text) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_own_growth(uuid,uuid,uuid[],text[],text[],text,integer,uuid,text,text) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_notes.native_list_connectivity(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,text,integer) OWNER TO relaybrain_native_owner;

REVOKE ALL ON FUNCTION
 rb_notes.native_note_head(uuid,uuid,text,uuid[],text[],text[]),
 rb_notes.native_links(uuid,uuid,text,uuid[],text[],text[],text,integer),
 rb_notes.native_backlinks(uuid,uuid,text,uuid[],text[],text[],text,integer),
 rb_notes.native_edges(uuid,uuid,text[],uuid[],text[],text[]),
 rb_notes.native_list(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,integer),
 rb_notes.native_list_clusters(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,integer),
 rb_notes.native_list_galaxy(uuid,uuid,uuid[],text[],text[],uuid,text,text,text[]),
 rb_notes.native_own_stats(uuid,uuid,uuid[],text[],text[]),
 rb_notes.native_estate_stats(uuid,uuid),
 rb_model.active_vector_generation(uuid,uuid),
 rb_notes.native_estate_stats_v3(uuid,uuid),
 rb_notes.native_own_stats_v3(uuid,uuid,uuid[],text[],text[]),
 rb_notes.native_estate_growth(uuid,uuid,text,integer,uuid,text,text),
 rb_notes.native_own_growth(uuid,uuid,uuid[],text[],text[],text,integer,uuid,text,text),
 rb_notes.native_list_connectivity(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,text,integer)
FROM PUBLIC;

GRANT USAGE ON SCHEMA rb_notes, rb_model TO relaybrain_native;
GRANT EXECUTE ON FUNCTION
 rb_notes.native_note_head(uuid,uuid,text,uuid[],text[],text[]),
 rb_notes.native_links(uuid,uuid,text,uuid[],text[],text[],text,integer),
 rb_notes.native_backlinks(uuid,uuid,text,uuid[],text[],text[],text,integer),
 rb_notes.native_edges(uuid,uuid,text[],uuid[],text[],text[]),
 rb_notes.native_list(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,integer),
 rb_notes.native_list_clusters(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,integer),
 rb_notes.native_list_galaxy(uuid,uuid,uuid[],text[],text[],uuid,text,text,text[]),
 rb_notes.native_own_stats(uuid,uuid,uuid[],text[],text[]),
 rb_notes.native_estate_stats(uuid,uuid),
 rb_model.active_vector_generation(uuid,uuid),
 rb_notes.native_estate_stats_v3(uuid,uuid),
 rb_notes.native_own_stats_v3(uuid,uuid,uuid[],text[],text[]),
 rb_notes.native_estate_growth(uuid,uuid,text,integer,uuid,text,text),
 rb_notes.native_own_growth(uuid,uuid,uuid[],text[],text[],text,integer,uuid,text,text)
TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_notes.native_list_clusters_paged(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,text,text,integer,text,text,integer) TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_notes.native_list_connectivity(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,text,integer) TO relaybrain_native;
