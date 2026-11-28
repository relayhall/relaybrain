-- Goes with 0023_documents_ingest_door.sql (document door slice DD-4). IDEMPOTENT.
-- Run as a superuser after 0023_documents_ingest_door.sql and provision-documents.sql.
-- Grants EXECUTE on the two narrow SECURITY DEFINER digestion helpers to relaybrain_ingest and on the read
-- revalidation helper to relaybrain_native;
-- relaybrain_ingest still holds zero direct table privileges on rb_documents.documents.

GRANT USAGE ON SCHEMA rb_documents TO relaybrain_ingest;
GRANT EXECUTE ON FUNCTION
 rb_documents.ingest_candidates(uuid, text),
 rb_documents.record_digestion(uuid, text, text, boolean, text, integer, text, text, text, integer)
TO relaybrain_ingest;

-- The native login's capability-mode document read revalidation (0023 rb_documents.native_readable_refs).
GRANT USAGE ON SCHEMA rb_documents TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_documents.native_readable_refs(uuid, uuid, text[]) TO relaybrain_native;
