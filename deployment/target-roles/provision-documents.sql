-- Goes with 0022_documents.sql (document door, slice DD-1). IDEMPOTENT. Run as a superuser after the migration is
-- applied and after provision-notes.sql, provision-ingest.sql, provision-erasure.sql and provision-governor.sql (it
-- grants to the logins those files create).
--
-- Identity map (table row -> role):
--   The Governor's write login (document originals, retire, review release) -> relaybrain_governor
--   The ingest worker (derived text heads, slice DD-4, through its S2 path) -> relaybrain_ingest
--   The erasure login (the CAS reconcile, integrity scrub and governed reclaim) -> relaybrain_erasure
-- relaybrain_governor inserts document rows and may update only tombstoned, review_paused and released_sha256 (design
-- 6.3; rb_documents.document_door narrows further), and holds the document proposal rows (slice DD-2). relaybrain_ingest
-- runs the derived-head admission helper the head trigger calls as the invoker and holds no table. relaybrain_erasure
-- runs the three SECURITY DEFINER CAS helpers and holds no table. Nothing else: no DELETE, TRUNCATE, REFERENCES or
-- TRIGGER, no CREATE, TEMPORARY, membership or attribute. The tests' census of these grants:
-- tests/test_notes_live.py and tests/test_governor_native_live.py (governor), tests/test_store_roles_live.py (ingest,
-- reader), tests/test_erasure_live.py (erasure).

GRANT USAGE ON SCHEMA rb_documents TO relaybrain_governor;
GRANT SELECT, INSERT, UPDATE (tombstoned, review_paused, released_sha256) ON TABLE rb_documents.documents TO relaybrain_governor;
GRANT SELECT, INSERT, UPDATE ON TABLE rb_governor.document_proposals TO relaybrain_governor;
GRANT EXECUTE ON FUNCTION rb_documents.erasure_open(uuid, text) TO relaybrain_governor;

GRANT USAGE ON SCHEMA rb_documents TO relaybrain_ingest;
GRANT EXECUTE ON FUNCTION rb_documents.admit_derived_head(uuid, text, uuid) TO relaybrain_ingest;

GRANT USAGE ON SCHEMA rb_documents TO relaybrain_erasure;
GRANT EXECUTE ON FUNCTION rb_documents.committed_digests() TO relaybrain_erasure;
GRANT EXECUTE ON FUNCTION rb_documents.orphan_referenced(text), rb_documents.record_cas_event(text, text, bigint, text, jsonb) TO relaybrain_erasure;

DO $b7$
BEGIN
 IF to_regclass('rb_documents.quota_policies') IS NOT NULL THEN
  GRANT SELECT,INSERT ON rb_documents.large_media_chunks TO relaybrain_governor;
  GRANT SELECT ON rb_documents.quota_policies,rb_documents.project_quotas TO relaybrain_governor;
  GRANT EXECUTE ON FUNCTION rb_documents.account_lifetime_used_bytes(uuid,text),rb_documents.project_used_bytes(uuid,text) TO relaybrain_governor;
  GRANT EXECUTE ON FUNCTION
   rb_documents.check_and_record_transcription_seconds(uuid,text,integer,integer),
   rb_documents.check_and_record_external_spend(uuid,text,bigint,bigint),
   rb_documents.record_digestion_metadata(uuid,text,text,text,text,text,text)
  TO relaybrain_ingest;
 END IF;
END $b7$;

DO $b8$
BEGIN
 IF to_regprocedure('rb_documents.large_media_manifest(uuid,text)') IS NOT NULL THEN
  GRANT EXECUTE ON FUNCTION rb_documents.large_media_manifest(uuid,text) TO relaybrain_governor, relaybrain_ingest;
 END IF;
END $b8$;
