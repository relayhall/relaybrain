-- PROPOSAL (notes design v1.2 section 4.2, slice D-1), goes with 0017_notes.sql: NOT part of deployment/target-roles
-- until the owner rules the migration. IDEMPOTENT. Run as a superuser after the proposal is applied and after
-- provision-store.sql and provision-erasure.sql.
--
-- Identity map (table row -> role):
--   The note writer (the Governor's native target, its own password file and pool) -> relaybrain_governor (LOGIN)
--   The erasure executor reads the extended path                                  -> relaybrain_erasure (from
--                                                                                     provision-erasure.sql)
-- relaybrain_governor is the only role the store lets write a note head, a note's revision, a note row or a link row
-- (rb_notes.head_door, revision_door, note_door, link_door), and the store refuses it every other head and revision.
-- Its grants are the ones the design names (section 4.2): rb_publication.heads INSERT and UPDATE of named columns; rb_content.objects and
-- rb_content.revisions INSERT; rb_jobs.outbox INSERT; rb_notes.*. Reads only where a commit statement needs them:
-- the four head columns of the publication-version compare-and-set and of revisions.record's re-read, the three
-- object columns cas.ensure_object re-reads after a conflict, and the five revision columns revisions.record re-reads.
-- Column grants cannot narrow rows: the governor can read those columns (a document's name, version and content hash)
-- of every document, never its title, compartment, category, bytes or any other column.
-- The store's triggers narrow the inserts: revisions of note refs only, outbox rows of kind 'notes/...' only. EXECUTE on the two SECURITY DEFINER
-- helpers its triggers call as the invoker. Nothing else: no DELETE, TRUNCATE, REFERENCES or TRIGGER, no UPDATE of a
-- head's identity or compartment, no rb_governor schema (the proposals/jti/ledger tables are slice D-2's, with their
-- own migration), no CREATE, TEMPORARY, membership or attribute.

DO $provision$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='relaybrain_governor') THEN
  CREATE ROLE relaybrain_governor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
 END IF;
END $provision$;

-- Attributes are re-asserted on every run so a pre-existing role cannot keep wider ones.
ALTER ROLE relaybrain_governor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_notes FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA rb_notes FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_erasure.path() FROM PUBLIC;

GRANT USAGE ON SCHEMA rb_publication,rb_content,rb_jobs,rb_notes TO relaybrain_governor;
GRANT INSERT(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned)
 ON rb_publication.heads TO relaybrain_governor;
GRANT UPDATE(content_sha256,byte_length,title,kind,category,publication_version,tombstoned) ON rb_publication.heads TO relaybrain_governor;
GRANT SELECT(deployment_id,ref,publication_version,content_sha256) ON rb_publication.heads TO relaybrain_governor;
GRANT SELECT(digest,byte_length,media_type),INSERT ON rb_content.objects TO relaybrain_governor;
GRANT SELECT(deployment_id,id,ref,publication_version,content_sha256),INSERT ON rb_content.revisions TO relaybrain_governor;
GRANT INSERT ON rb_jobs.outbox TO relaybrain_governor;
GRANT SELECT,INSERT ON rb_notes.notes,rb_notes.links TO relaybrain_governor;
GRANT UPDATE(note_type,captured_by,authority,project_id,task_id,updated_at,tombstoned) ON rb_notes.notes TO relaybrain_governor;
GRANT EXECUTE ON FUNCTION rb_notes.erasure_open(uuid,text),rb_notes.admit_link(uuid,text,bigint) TO relaybrain_governor;

GRANT EXECUTE ON FUNCTION rb_erasure.path() TO relaybrain_erasure;
