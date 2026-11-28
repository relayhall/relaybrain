-- 0021_documents.sql: Document Door schema rb_documents.documents, proposal state
-- rb_governor.document_proposals, 16 MiB cap on rb_content.objects, widened single-door
-- triggers for original and derived document heads, and erasure path extension.

DO $pre$
BEGIN
 IF to_regnamespace('rb_documents') IS NOT NULL THEN
  RAISE EXCEPTION '0021_documents already applied' USING ERRCODE='55000';
 END IF;
 IF to_regnamespace('rb_notes') IS NULL
  OR to_regclass('rb_governor.proposals') IS NULL
  OR to_regprocedure('rb_notes.neighbourhood(uuid,uuid,text,uuid[],text[],text[],integer,integer,text,integer)') IS NULL THEN
  RAISE EXCEPTION '0021_documents requires 0017_notes through 0020_note_neighbourhood' USING ERRCODE='55000';
 END IF;
 IF EXISTS(SELECT 1 FROM rb_erasure.requests WHERE closed_at IS NULL) THEN
  RAISE EXCEPTION '0021 refused: an erasure request is open; close it before extending the erasure path'
   USING ERRCODE='55006';
 END IF;
 IF EXISTS(
  SELECT 1 FROM rb_publication.heads
  WHERE ref COLLATE "C" ~ '^doc/[0-9a-f]{32}(\.text)?$'
   OR category IN ('relaybrain:document','relaybrain:document-text')) THEN
  RAISE EXCEPTION '0021_documents refused: a document-like head already exists in rb_publication.heads'
   USING ERRCODE='23514';
 END IF;
 IF EXISTS(SELECT 1 FROM rb_content.objects WHERE byte_length>16777216) THEN
  RAISE EXCEPTION '0021_documents refused: an object exceeds 16777216 bytes' USING ERRCODE='23514';
 END IF;
 IF EXISTS(
  SELECT 1 FROM pg_roles
  WHERE rolname IN ('relaybrain_governor','relaybrain_ingest')
   AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR rolinherit))
  OR EXISTS(
   SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member
   WHERE r.rolname IN ('relaybrain_governor','relaybrain_ingest')) THEN
  RAISE EXCEPTION '0021_documents refused: relaybrain_governor or relaybrain_ingest carries a forbidden role attribute or membership'
   USING ERRCODE='42501';
 END IF;
END $pre$;

-- 1. Forward 16 MiB ceiling on rb_content.objects (closing U1 without rewriting 0009/0012) ----------

ALTER TABLE rb_content.objects ADD CONSTRAINT objects_byte_length_max CHECK(byte_length<=16777216);

-- 2. Schema rb_documents and tables rb_documents.documents, rb_governor.document_proposals ----------

CREATE SCHEMA rb_documents;
REVOKE ALL ON SCHEMA rb_documents FROM PUBLIC;

CREATE TABLE rb_documents.documents(
 deployment_id uuid NOT NULL,
 ref text NOT NULL CHECK(ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$'),
 compartment_id uuid NOT NULL,
 owner_account text NOT NULL CHECK(btrim(owner_account)<>'' AND octet_length(owner_account)<=256),
 captured_by text NOT NULL CHECK(btrim(captured_by)<>'' AND octet_length(captured_by)<=256),
 authority text NOT NULL CHECK(authority IN ('human-authored','agent-derived')),
 project_id text CHECK(project_id IS NULL OR (btrim(project_id)<>'' AND octet_length(project_id)<=256)),
 task_id text CHECK(task_id IS NULL OR (btrim(task_id)<>'' AND octet_length(task_id)<=256)),
 media_type text NOT NULL CHECK(btrim(media_type)<>'' AND octet_length(media_type)<=255),
 byte_length integer NOT NULL CHECK(byte_length>=0 AND byte_length<=16777216),
 page_count integer CHECK(page_count IS NULL OR page_count>=0),
 original_filename text CHECK(original_filename IS NULL OR octet_length(original_filename)<=1024),
 probe_verdicts jsonb CHECK(probe_verdicts IS NULL OR pg_catalog.jsonb_typeof(probe_verdicts)='object'),
 digestion_state text NOT NULL CHECK(
  digestion_state IN ('queued','done','quarantined')
  OR digestion_state COLLATE "C" ~ '^absent:[a-z0-9_-]{1,64}$'),
 review_paused boolean NOT NULL DEFAULT false,
 quarantine_sha256 text CHECK(quarantine_sha256 IS NULL OR quarantine_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 quarantine_length integer CHECK(quarantine_length IS NULL OR (quarantine_length>=0 AND quarantine_length<=16777216)),
 released_sha256 text CHECK(released_sha256 IS NULL OR released_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 derived_ref text CHECK(derived_ref IS NULL OR derived_ref=ref || '.text'),
 derived_sha256 text CHECK(derived_sha256 IS NULL OR derived_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 enriched_by text CHECK(enriched_by IS NULL OR (btrim(enriched_by)<>'' AND octet_length(enriched_by)<=256)),
 tombstoned boolean NOT NULL DEFAULT false,
 erased boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,ref),
 CONSTRAINT documents_head FOREIGN KEY(deployment_id,ref) REFERENCES rb_publication.heads(deployment_id,ref) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(deployment_id,compartment_id) REFERENCES rb_authority.compartments(deployment_id,id),
 CONSTRAINT documents_erased_shape CHECK(
  (NOT erased)
  OR (tombstoned AND original_filename IS NULL AND probe_verdicts IS NULL AND page_count IS NULL AND enriched_by IS NULL))
);
REVOKE ALL ON TABLE rb_documents.documents FROM PUBLIC;
CREATE INDEX documents_compartment_idx ON rb_documents.documents(deployment_id,compartment_id,ref);
CREATE INDEX documents_owner_created_idx ON rb_documents.documents(deployment_id,owner_account,created_at);

CREATE TABLE rb_governor.document_proposals(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 proposal_id text NOT NULL CHECK(btrim(proposal_id)<>'' AND octet_length(proposal_id)<=128),
 sub text NOT NULL CHECK(btrim(sub)<>'' AND octet_length(sub)<=256),
 account text NOT NULL CHECK(btrim(account)<>'' AND octet_length(account)<=256),
 acting_principal text NOT NULL CHECK(btrim(acting_principal)<>'' AND octet_length(acting_principal)<=256),
 target_compartment text NOT NULL CHECK(btrim(target_compartment)<>'' AND octet_length(target_compartment)<=256),
 sha256 text NOT NULL CHECK(sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 byte_length integer NOT NULL CHECK(byte_length>=0 AND byte_length<=16777216),
 media_type text NOT NULL CHECK(btrim(media_type)<>'' AND octet_length(media_type)<=255),
 staging_name text CHECK(staging_name IS NULL OR (btrim(staging_name)<>'' AND octet_length(staging_name)<=256)),
 original_filename text CHECK(original_filename IS NULL OR octet_length(original_filename)<=1024),
 probe_verdicts jsonb CHECK(probe_verdicts IS NULL OR pg_catalog.jsonb_typeof(probe_verdicts)='object'),
 sample text CHECK(sample IS NULL OR octet_length(sample)<=16384),
 preview_digest text NOT NULL CHECK(preview_digest COLLATE "C" ~ '^[0-9a-f]{64}$'),
 state text NOT NULL CHECK(state IN ('open','committing','committed','expired')),
 expires_at timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,proposal_id)
);
REVOKE ALL ON TABLE rb_governor.document_proposals FROM PUBLIC;
CREATE INDEX document_proposals_account_state_idx ON rb_governor.document_proposals(deployment_id,account,state);

-- 3. Narrow DEFINER helpers in rb_documents ---------------------------------------------------------

CREATE FUNCTION rb_documents.erasure_open(p_deployment uuid, p_ref text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE v_ref text;
BEGIN
 IF p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.text$' THEN
  v_ref := substring(p_ref from 1 for 36);
 ELSIF p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' THEN
  v_ref := p_ref;
 ELSE
  RAISE EXCEPTION 'not a document reference' USING ERRCODE='22023';
 END IF;
 PERFORM 1 FROM rb_publication.heads h WHERE h.deployment_id=p_deployment AND h.ref=v_ref FOR KEY SHARE;
 RETURN EXISTS(SELECT 1 FROM rb_erasure.requests q WHERE q.deployment_id=p_deployment AND q.ref=v_ref AND q.closed_at IS NULL);
END $f$;

CREATE FUNCTION rb_documents.admit_derived_head(p_deployment uuid, p_ref text, p_compartment uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
SELECT p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.text$'
 AND NOT rb_documents.erasure_open(p_deployment, p_ref)
 AND EXISTS(
  SELECT 1 FROM rb_documents.documents d
  WHERE d.deployment_id=p_deployment
   AND d.ref=substring(p_ref from 1 for 36)
   AND d.compartment_id=p_compartment
   AND NOT d.tombstoned
   AND NOT d.review_paused
   AND NOT d.erased)
$f$;

CREATE FUNCTION rb_documents.committed_digests()
RETURNS SETOF text LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
SELECT digest FROM rb_content.objects ORDER BY digest
$f$;

CREATE FUNCTION rb_documents.orphan_referenced(p_digest text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
SELECT EXISTS(SELECT 1 FROM rb_content.objects WHERE digest=p_digest)
 OR EXISTS(SELECT 1 FROM rb_content.revisions WHERE content_sha256=p_digest)
 OR EXISTS(SELECT 1 FROM rb_model.vector_artifacts WHERE vector_blob_hash=p_digest)
 OR EXISTS(
  SELECT 1 FROM rb_documents.documents
  WHERE NOT erased
   AND (quarantine_sha256=p_digest OR released_sha256=p_digest OR derived_sha256=p_digest))
 OR EXISTS(
  SELECT 1 FROM rb_governor.document_proposals
  WHERE sha256=p_digest AND state IN ('open','committing'))
$f$;

CREATE FUNCTION rb_documents.record_cas_event(
 p_action text, p_digest text, p_byte_length bigint, p_operator text, p_detail jsonb DEFAULT '{}'::jsonb)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE
 v_deployment uuid;
 v_hash text := '';
BEGIN
 IF p_action NOT IN ('cas_reclaim','cas_scrub_anomaly','cas_commit_anomaly','reclaim','anomaly') THEN
  RAISE EXCEPTION 'unsupported cas event action' USING ERRCODE='23514';
 END IF;
 IF p_digest IS NULL OR p_digest COLLATE "C" !~ '^[0-9a-f]{64}$' THEN
  RAISE EXCEPTION 'invalid cas event digest' USING ERRCODE='23514';
 END IF;
 FOR v_deployment IN SELECT id FROM rb_authority.deployments ORDER BY id LIMIT 1 LOOP
  v_hash := rb_governor.append_event(
   v_deployment,
   jsonb_build_object(
    'kind','write',
    'schema_version','1',
    'action',p_action,
    'digest',p_digest,
    'byte_length',p_byte_length,
    'operator',p_operator,
    'timestamp',clock_timestamp(),
    'detail',coalesce(p_detail,'{}'::jsonb)));
 END LOOP;
 RETURN v_hash;
END $f$;

-- 4. Widened single-door triggers on heads, revisions, outbox, and rb_documents.documents -----------

CREATE OR REPLACE FUNCTION rb_notes.head_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE
 v_note boolean;
 v_doc_orig boolean;
 v_doc_text boolean;
BEGIN
 v_note := starts_with(NEW.ref,'note/') OR starts_with(NEW.category,'relaybrain:note-');
 v_doc_orig := NEW.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' OR NEW.category='relaybrain:document';
 v_doc_text := NEW.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.text$' OR NEW.category='relaybrain:document-text';
 IF TG_OP='UPDATE' THEN
  v_note := v_note OR starts_with(OLD.ref,'note/') OR starts_with(OLD.category,'relaybrain:note-');
  v_doc_orig := v_doc_orig OR OLD.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' OR OLD.category='relaybrain:document';
  v_doc_text := v_doc_text OR OLD.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.text$' OR OLD.category='relaybrain:document-text';
 END IF;
 IF current_user='relaybrain_governor' THEN
  IF v_note THEN
   IF NOT (starts_with(NEW.ref,'note/') AND starts_with(NEW.category,'relaybrain:note-'))
     OR (TG_OP='UPDATE' AND NOT (starts_with(OLD.ref,'note/') AND starts_with(OLD.category,'relaybrain:note-'))) THEN
    RAISE EXCEPTION 'the governor writes notes only' USING ERRCODE='42501';
   END IF;
   IF TG_OP='UPDATE' THEN
    IF EXISTS(SELECT 1 FROM rb_notes.notes n WHERE n.deployment_id=OLD.deployment_id AND n.ref=OLD.ref AND n.note_type IS NULL) THEN
     RAISE EXCEPTION 'the note was erased and is never written again' USING ERRCODE='55000';
    END IF;
   END IF;
   IF NEW.ref COLLATE "C" !~ '^note/[0-9a-f]{32}$' OR NEW.category COLLATE "C" !~ '^relaybrain:note-[a-z][a-z0-9-]{0,31}$'
     OR NEW.kind<>'docs' OR NEW.category='relaybrain:note-erased' THEN
    RAISE EXCEPTION 'note head shape' USING ERRCODE='23514';
   END IF;
   IF TG_OP='UPDATE' THEN
    IF NEW.compartment_id<>OLD.compartment_id THEN
     RAISE EXCEPTION 'a note does not move between compartments' USING ERRCODE='23514';
    END IF;
   END IF;
   RETURN NEW;
  ELSIF v_doc_orig THEN
   IF NEW.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}$' OR NEW.kind<>'docs' OR NEW.category<>'relaybrain:document'
     OR (TG_OP='UPDATE' AND (OLD.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}$' OR OLD.category<>'relaybrain:document')) THEN
    RAISE EXCEPTION 'document head shape' USING ERRCODE='23514';
   END IF;
   IF TG_OP='UPDATE' THEN
    IF EXISTS(SELECT 1 FROM rb_documents.documents d WHERE d.deployment_id=OLD.deployment_id AND d.ref=OLD.ref AND d.erased) THEN
     RAISE EXCEPTION 'the document was erased and is never written again' USING ERRCODE='55000';
    END IF;
    IF NEW.compartment_id<>OLD.compartment_id OR NEW.publication_version<>OLD.publication_version+1 THEN
     RAISE EXCEPTION 'a document does not move between compartments and advances its version by 1' USING ERRCODE='23514';
    END IF;
   ELSE
    IF NEW.publication_version<>1 THEN
     RAISE EXCEPTION 'a new document head must start at version 1' USING ERRCODE='23514';
    END IF;
   END IF;
   IF rb_documents.erasure_open(NEW.deployment_id, NEW.ref) THEN
    RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
   END IF;
   RETURN NEW;
  ELSIF v_doc_text THEN
   IF TG_OP='INSERT' THEN
    RAISE EXCEPTION 'the governor writes notes only' USING ERRCODE='42501';
   END IF;
   IF NEW.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}\.text$' OR NEW.kind<>'docs' OR NEW.category<>'relaybrain:document-text'
     OR OLD.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}\.text$' OR OLD.category<>'relaybrain:document-text' THEN
    RAISE EXCEPTION 'derived document head shape' USING ERRCODE='23514';
   END IF;
   IF rb_documents.erasure_open(NEW.deployment_id, NEW.ref) THEN
    RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
   END IF;
   IF NOT NEW.tombstoned
     OR ROW(NEW.compartment_id,NEW.content_sha256,NEW.byte_length,NEW.title,NEW.kind,NEW.category)
        IS DISTINCT FROM ROW(OLD.compartment_id,OLD.content_sha256,OLD.byte_length,OLD.title,OLD.kind,OLD.category)
     OR NEW.publication_version<>OLD.publication_version+1 THEN
    RAISE EXCEPTION 'the governor may only tombstone a derived document head' USING ERRCODE='42501';
   END IF;
   RETURN NEW;
  ELSE
   RAISE EXCEPTION 'the governor writes notes only' USING ERRCODE='42501';
  END IF;
 END IF;
 IF v_note THEN
  IF TG_OP='UPDATE' AND current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';
 END IF;
 IF v_doc_orig THEN
  IF TG_OP='UPDATE' AND current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'only the governor writes document heads' USING ERRCODE='42501';
 END IF;
 IF v_doc_text THEN
  IF TG_OP='UPDATE' AND current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) THEN RETURN NEW; END IF;
  END IF;
  IF current_user='relaybrain_ingest' THEN
   IF TG_OP='UPDATE' THEN
    RAISE EXCEPTION 'derived document heads cannot be updated by ingest' USING ERRCODE='42501';
   END IF;
   IF NEW.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}\.text$' OR NEW.kind<>'docs' OR NEW.category<>'relaybrain:document-text'
     OR NEW.publication_version<>1 OR NEW.tombstoned THEN
    RAISE EXCEPTION 'derived document head shape' USING ERRCODE='23514';
   END IF;
   IF NOT rb_documents.admit_derived_head(NEW.deployment_id, NEW.ref, NEW.compartment_id) THEN
    RAISE EXCEPTION 'derived document head requires a live released original in the same compartment'
     USING ERRCODE='42501';
   END IF;
   RETURN NEW;
  END IF;
  RAISE EXCEPTION 'only the governor or ingest writes document heads' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $f$;

CREATE OR REPLACE FUNCTION rb_notes.revision_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF current_user='relaybrain_governor' THEN
  IF NEW.ref COLLATE "C" !~ '^(note|doc)/[0-9a-f]{32}$' THEN
   RAISE EXCEPTION 'the governor writes notes only' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 IF starts_with(NEW.ref,'note/') THEN
  IF current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(NEW.deployment_id, NEW.ref) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';
 END IF;
 IF NEW.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' THEN
  IF current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(NEW.deployment_id, NEW.ref) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'only the governor writes document original revisions' USING ERRCODE='42501';
 END IF;
 IF NEW.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.text$' THEN
  IF current_user='relaybrain_ingest' THEN
   RETURN NEW;
  END IF;
  IF current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(NEW.deployment_id, NEW.ref) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'only ingest writes derived document revisions' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $f$;

CREATE OR REPLACE FUNCTION rb_notes.outbox_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF current_user='relaybrain_governor'
   AND NOT (starts_with(NEW.effect_kind,'notes/') OR starts_with(NEW.effect_kind,'documents/') OR NEW.effect_kind='document-digest') THEN
  RAISE EXCEPTION 'the governor writes notes only' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $f$;

CREATE FUNCTION rb_documents.document_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'document rows are never deleted; erasure redacts them' USING ERRCODE='23514';
 END IF;
 IF current_user='relaybrain_governor' THEN
  IF TG_OP='UPDATE' THEN
   IF ROW(
    NEW.deployment_id,NEW.ref,NEW.compartment_id,NEW.owner_account,NEW.captured_by,NEW.authority,
    NEW.project_id,NEW.task_id,NEW.media_type,NEW.byte_length,NEW.page_count,NEW.original_filename,
    NEW.probe_verdicts,NEW.digestion_state,NEW.quarantine_sha256,NEW.quarantine_length,
    NEW.derived_ref,NEW.derived_sha256,NEW.enriched_by,NEW.erased,NEW.created_at)
    IS DISTINCT FROM ROW(
    OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.owner_account,OLD.captured_by,OLD.authority,
    OLD.project_id,OLD.task_id,OLD.media_type,OLD.byte_length,OLD.page_count,OLD.original_filename,
    OLD.probe_verdicts,OLD.digestion_state,OLD.quarantine_sha256,OLD.quarantine_length,
    OLD.derived_ref,OLD.derived_sha256,OLD.enriched_by,OLD.erased,OLD.created_at) THEN
    RAISE EXCEPTION 'immutable document column' USING ERRCODE='42501';
   END IF;
   IF OLD.erased THEN
    RAISE EXCEPTION 'the document was erased and is never written again' USING ERRCODE='55000';
   END IF;
  ELSE
   IF NEW.erased THEN
    RAISE EXCEPTION 'a new document cannot be inserted as erased' USING ERRCODE='23514';
   END IF;
  END IF;
  IF rb_documents.erasure_open(NEW.deployment_id, NEW.ref) THEN
   RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
  END IF;
  RETURN NEW;
 END IF;
 IF TG_OP='UPDATE' AND current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
  IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref)
    AND NEW.erased AND NEW.tombstoned
    AND NEW.original_filename IS NULL AND NEW.probe_verdicts IS NULL
    AND NEW.page_count IS NULL AND NEW.enriched_by IS NULL
    AND ROW(NEW.deployment_id,NEW.ref,NEW.compartment_id,NEW.tombstoned,NEW.byte_length,
            NEW.quarantine_sha256,NEW.quarantine_length,NEW.released_sha256,NEW.derived_sha256)
        IS NOT DISTINCT FROM ROW(OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.tombstoned,OLD.byte_length,
            OLD.quarantine_sha256,OLD.quarantine_length,OLD.released_sha256,OLD.derived_sha256) THEN
   RETURN NEW;
  END IF;
 END IF;
 RAISE EXCEPTION 'documents are written only through the governed door' USING ERRCODE='42501';
END $f$;
CREATE TRIGGER document_door BEFORE INSERT OR UPDATE OR DELETE ON rb_documents.documents
 FOR EACH ROW EXECUTE FUNCTION rb_documents.document_door();
CREATE TRIGGER document_no_truncate BEFORE TRUNCATE ON rb_documents.documents
 FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();

CREATE FUNCTION rb_documents.head_agreement() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE
 h rb_publication.heads;
 d rb_documents.documents;
BEGIN
 SELECT * INTO h FROM rb_publication.heads WHERE deployment_id=NEW.deployment_id AND ref=NEW.ref;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'every document row must have a matching rb_publication.heads row' USING ERRCODE='23514';
 END IF;
 IF h.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}$' AND h.category<>'relaybrain:document' THEN
  RETURN NULL;
 END IF;
 SELECT * INTO d FROM rb_documents.documents WHERE deployment_id=NEW.deployment_id AND ref=NEW.ref;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'every document head must have a matching rb_documents.documents row' USING ERRCODE='23514';
 END IF;
 IF d.compartment_id<>h.compartment_id THEN
  RAISE EXCEPTION 'a document row and its head disagree on the compartment' USING ERRCODE='23514';
 END IF;
 IF d.tombstoned<>h.tombstoned THEN
  RAISE EXCEPTION 'a document row and its head disagree on the tombstone' USING ERRCODE='23514';
 END IF;
 IF h.kind<>'docs' OR h.category<>'relaybrain:document' THEN
  RAISE EXCEPTION 'a document row and its head disagree on the category' USING ERRCODE='23514';
 END IF;
RETURN NULL;
END $f$;
CREATE CONSTRAINT TRIGGER document_head_agreement AFTER INSERT OR UPDATE ON rb_publication.heads
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION rb_documents.head_agreement();
CREATE CONSTRAINT TRIGGER document_row_agreement AFTER INSERT OR UPDATE ON rb_documents.documents
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION rb_documents.head_agreement();

-- 5. Erasure path of 0014/0017/0018 extended to rb_documents.documents and derived .text heads -------

ALTER TABLE rb_erasure.steps DROP CONSTRAINT steps_step_check;
ALTER TABLE rb_erasure.steps ADD CONSTRAINT steps_step_check
 CHECK(step IN ('lexical','projections','chunks','artifacts','notes','documents','revisions','objects','head','cas','compact','statistics'));

CREATE OR REPLACE FUNCTION rb_erasure.step_order() RETURNS text[] LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS
$f$ SELECT ARRAY['lexical','projections','chunks','artifacts','notes','documents','revisions','objects','head','cas','compact']::text[] $f$;

CREATE OR REPLACE FUNCTION rb_erasure.affected_tables() RETURNS regclass[] LANGUAGE sql STABLE SET search_path=pg_catalog AS
$f$ SELECT ARRAY['rb_lexical.entries','rb_model.projections','rb_model.chunks','rb_model.vector_artifacts',
  'rb_notes.links','rb_notes.notes','rb_content.revisions','rb_content.objects','rb_publication.heads',
  'rb_lexical.lexical_chunks','rb_documents.documents']::regclass[] $f$;

CREATE OR REPLACE FUNCTION rb_erasure.covers_ref(p_deployment uuid, p_ref text) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT EXISTS(SELECT 1 FROM rb_erasure.requests q WHERE q.deployment_id=p_deployment AND q.id=rb_erasure.current_request(p_deployment)
  AND q.closed_at IS NULL AND (q.ref=p_ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND p_ref=q.ref || '.text'))) $f$;

CREATE OR REPLACE FUNCTION rb_erasure.digest_referenced(p_deployment uuid, p_ref text, p_digest text) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT EXISTS(SELECT 1 FROM rb_content.revisions r WHERE r.content_sha256=p_digest)
  OR EXISTS(SELECT 1 FROM rb_model.vector_artifacts a WHERE a.vector_blob_hash=p_digest)
  OR EXISTS(SELECT 1 FROM rb_lexical.entries e WHERE e.content_sha256=p_digest)
  OR EXISTS(SELECT 1 FROM rb_publication.heads h WHERE h.content_sha256=p_digest
    AND NOT (h.deployment_id=p_deployment AND (h.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND h.ref=p_ref || '.text'))))
  OR EXISTS(SELECT 1 FROM rb_documents.documents d WHERE NOT d.erased
    AND NOT (d.deployment_id=p_deployment AND d.ref=p_ref)
    AND (d.quarantine_sha256=p_digest OR d.released_sha256=p_digest OR d.derived_sha256=p_digest)) $f$;

CREATE OR REPLACE FUNCTION rb_erasure.plan_of(p_deployment uuid, p_ref text) RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT jsonb_build_object(
   'revisions', coalesce((SELECT jsonb_agg(r.id::text ORDER BY r.ref COLLATE "C", r.publication_version) FROM rb_content.revisions r
      WHERE r.deployment_id=p_deployment AND (r.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref=p_ref || '.text'))), '[]'::jsonb),
   'artifacts', coalesce((SELECT jsonb_agg(DISTINCT jsonb_build_array(g.embedding_fingerprint, c.content_hash))
      FROM rb_model.chunks c JOIN rb_content.revisions r ON r.deployment_id=c.deployment_id AND r.id=c.revision_id
      JOIN rb_model.processing_generations g ON g.deployment_id=c.deployment_id AND g.id=c.generation_id
      WHERE r.deployment_id=p_deployment AND (r.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref=p_ref || '.text'))), '[]'::jsonb),
   'digests', coalesce((SELECT jsonb_agg(DISTINCT d) FROM (
      SELECT r.content_sha256 AS d FROM rb_content.revisions r WHERE r.deployment_id=p_deployment AND (r.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref=p_ref || '.text'))
      UNION SELECT e.content_sha256 FROM rb_lexical.entries e WHERE e.deployment_id=p_deployment AND (e.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND e.ref=p_ref || '.text'))
      UNION SELECT h.content_sha256 FROM rb_publication.heads h WHERE h.deployment_id=p_deployment AND (h.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND h.ref=p_ref || '.text'))
      UNION SELECT a.vector_blob_hash FROM rb_model.chunks c JOIN rb_content.revisions r ON r.deployment_id=c.deployment_id AND r.id=c.revision_id
        JOIN rb_model.processing_generations g ON g.deployment_id=c.deployment_id AND g.id=c.generation_id
        JOIN rb_model.vector_artifacts a ON a.deployment_id=c.deployment_id AND a.embedding_fingerprint=g.embedding_fingerprint AND a.input_hash=c.content_hash
        WHERE r.deployment_id=p_deployment AND (r.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref=p_ref || '.text'))
      UNION SELECT u FROM rb_documents.documents doc, unnest(ARRAY[doc.quarantine_sha256, doc.released_sha256, doc.derived_sha256]) u
        WHERE doc.deployment_id=p_deployment AND doc.ref=p_ref AND u IS NOT NULL) x), '[]'::jsonb),
   'links', coalesce((SELECT jsonb_agg(jsonb_build_array(l.from_version, l.token) ORDER BY l.from_version, l.token)
      FROM rb_notes.links l WHERE l.deployment_id=p_deployment AND l.from_ref=p_ref), '[]'::jsonb)) $f$;

CREATE OR REPLACE FUNCTION rb_erasure.deletes_xid(p_deployment uuid, p_request uuid) RETURNS xid8 LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT CASE WHEN count(*)=9 THEN max((s.detail->>'xid')::xid8) END FROM rb_erasure.steps s
  WHERE s.deployment_id=p_deployment AND s.request_id=p_request
  AND s.step IN ('lexical','projections','chunks','artifacts','notes','documents','revisions','objects','head') $f$;

CREATE OR REPLACE FUNCTION rb_erasure.run_step(p_deployment uuid, p_request uuid, p_step text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests; n bigint := 0; m bigint := 0; done bigint; v_detail jsonb := '{}'::jsonb;
BEGIN
 IF p_step IS NULL OR p_step NOT IN ('lexical','projections','chunks','artifacts','notes','documents','revisions','objects','head') THEN
  RAISE EXCEPTION 'not a database erasure step: %', p_step USING ERRCODE='22023';
 END IF;
 q := rb_erasure.lock_request(p_deployment, p_request);
 SELECT affected INTO done FROM rb_erasure.steps WHERE deployment_id=p_deployment AND request_id=p_request AND step=p_step;
 IF FOUND THEN RETURN done; END IF;
 PERFORM rb_erasure.require_previous(p_deployment, p_request, p_step);
 PERFORM rb_erasure.require_plan_complete(p_deployment, q.ref, q.plan);
 PERFORM set_config('rb_erasure.request', p_deployment::text||'/'||p_request::text, true);
 IF p_step='lexical' THEN
  DELETE FROM rb_lexical.entries WHERE deployment_id=p_deployment
   AND (ref=q.ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND ref=q.ref || '.text'));
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='projections' THEN
  DELETE FROM rb_model.projections p USING rb_content.revisions r
   WHERE r.deployment_id=p_deployment AND (r.ref=q.ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref=q.ref || '.text'))
   AND p.deployment_id=r.deployment_id AND p.revision_id=r.id;
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='chunks' THEN
  DELETE FROM rb_model.chunks c USING rb_content.revisions r
   WHERE r.deployment_id=p_deployment AND (r.ref=q.ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref=q.ref || '.text'))
   AND c.deployment_id=r.deployment_id AND c.revision_id=r.id;
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='artifacts' THEN
  DELETE FROM rb_model.vector_artifacts a USING jsonb_array_elements(q.plan->'artifacts') x
   WHERE a.deployment_id=p_deployment AND a.embedding_fingerprint=x->>0 AND a.input_hash=x->>1
   AND NOT EXISTS(SELECT 1 FROM rb_model.projections p WHERE p.deployment_id=a.deployment_id
     AND p.embedding_fingerprint=a.embedding_fingerprint AND p.input_hash=a.input_hash)
   AND NOT EXISTS(SELECT 1 FROM rb_model.chunks c JOIN rb_model.processing_generations g ON g.deployment_id=c.deployment_id AND g.id=c.generation_id
     WHERE c.deployment_id=a.deployment_id AND c.content_hash=a.input_hash AND g.embedding_fingerprint=a.embedding_fingerprint);
  GET DIAGNOSTICS n = ROW_COUNT;
  SELECT count(*) INTO m FROM rb_model.vector_artifacts a, jsonb_array_elements(q.plan->'artifacts') x
   WHERE a.deployment_id=p_deployment AND a.embedding_fingerprint=x->>0 AND a.input_hash=x->>1;
  v_detail := jsonb_build_object('retained_shared', m);
 ELSIF p_step='notes' THEN
  DELETE FROM rb_notes.links WHERE deployment_id=p_deployment AND from_ref=q.ref;
  GET DIAGNOSTICS n = ROW_COUNT;
  UPDATE rb_notes.notes SET note_type=NULL, owner_account=NULL, captured_by=NULL, authority=NULL, project_id=NULL,
   task_id=NULL, created_at=NULL, updated_at=NULL
   WHERE deployment_id=p_deployment AND ref=q.ref AND note_type IS NOT NULL;
  GET DIAGNOSTICS m = ROW_COUNT;
  v_detail := jsonb_build_object('notes_redacted', m);
 ELSIF p_step='documents' THEN
  UPDATE rb_documents.documents
   SET original_filename=NULL, probe_verdicts=NULL, page_count=NULL, enriched_by=NULL, erased=true
   WHERE deployment_id=p_deployment AND ref=q.ref AND NOT erased;
  GET DIAGNOSTICS n = ROW_COUNT;
  v_detail := jsonb_build_object('documents_redacted', n);
 ELSIF p_step='revisions' THEN
  DELETE FROM rb_content.revisions WHERE deployment_id=p_deployment
   AND (ref=q.ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND ref=q.ref || '.text'));
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='objects' THEN
  DELETE FROM rb_content.objects o WHERE q.plan->'digests' ? o.digest AND NOT rb_erasure.digest_referenced(p_deployment, q.ref, o.digest);
  GET DIAGNOSTICS n = ROW_COUNT;
  SELECT count(*) INTO m FROM rb_content.objects o WHERE q.plan->'digests' ? o.digest;
  v_detail := jsonb_build_object('retained_shared', m);
 ELSIF p_step='head' THEN
  UPDATE rb_publication.heads SET title='',
   category=CASE WHEN (starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-')) THEN 'relaybrain:note-erased' ELSE category END,
   publication_version=publication_version+1
   WHERE deployment_id=p_deployment AND ref=q.ref AND tombstoned
   AND (title<>'' OR ((starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-')) AND category<>'relaybrain:note-erased'));
  GET DIAGNOSTICS n = ROW_COUNT;
  IF q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' THEN
   UPDATE rb_publication.heads SET title='', publication_version=publication_version+1
    WHERE deployment_id=p_deployment AND ref=q.ref || '.text' AND tombstoned AND title<>'';
  END IF;
  v_detail := jsonb_build_object('filenodes', rb_erasure.filenodes());
 END IF;
 PERFORM set_config('rb_erasure.request', '', true);
 v_detail := v_detail || jsonb_build_object('xid', pg_current_xact_id()::text);
 INSERT INTO rb_erasure.steps(deployment_id,request_id,step,affected,detail) VALUES(p_deployment,p_request,p_step,n,v_detail);
 RETURN n;
END $f$;

CREATE OR REPLACE FUNCTION rb_erasure.insert_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE v_ref text;
BEGIN
 IF TG_TABLE_NAME IN ('revisions','entries') THEN
  v_ref := NEW.ref;
 ELSE
  SELECT r.ref INTO v_ref FROM rb_content.revisions r WHERE r.deployment_id=NEW.deployment_id AND r.id=NEW.revision_id;
 END IF;
 IF v_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.text$' THEN
  v_ref := substring(v_ref from 1 for 36);
 END IF;
 PERFORM 1 FROM rb_publication.heads h WHERE h.deployment_id=NEW.deployment_id AND h.ref=v_ref FOR KEY SHARE;
 IF v_ref IS NOT NULL AND EXISTS(SELECT 1 FROM rb_erasure.requests q
   WHERE q.deployment_id=NEW.deployment_id AND q.ref=v_ref AND q.closed_at IS NULL) THEN
  RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
 END IF;
 RETURN NEW;
END $f$;

CREATE OR REPLACE FUNCTION rb_erasure.head_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q_id uuid; v_ref text;
BEGIN
 v_ref := CASE WHEN OLD.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.text$' THEN substring(OLD.ref from 1 for 36) ELSE OLD.ref END;
 SELECT q.id INTO q_id FROM rb_erasure.requests q WHERE q.deployment_id=OLD.deployment_id AND q.ref=v_ref AND q.closed_at IS NULL;
 IF NOT FOUND THEN RETURN NEW; END IF;
 IF rb_erasure.current_request(OLD.deployment_id) IS DISTINCT FROM q_id OR NOT NEW.tombstoned OR NEW.title<>''
   OR ROW(NEW.compartment_id,NEW.content_sha256,NEW.byte_length,NEW.kind)
      IS DISTINCT FROM ROW(OLD.compartment_id,OLD.content_sha256,OLD.byte_length,OLD.kind)
   OR (NEW.category IS DISTINCT FROM OLD.category AND NOT ((starts_with(OLD.ref,'note/') OR starts_with(OLD.category,'relaybrain:note-'))
      AND NEW.category='relaybrain:note-erased')) THEN
  RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
 END IF;
 RETURN NEW;
END $f$;

CREATE OR REPLACE FUNCTION rb_erasure.close(p_deployment uuid, p_request uuid, p_policy jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests; v_days integer; v_archive integer; left_over text; v_receipt jsonb; counts jsonb; retained jsonb; now_ts timestamptz;
BEGIN
 SELECT * INTO q FROM rb_erasure.requests WHERE deployment_id=p_deployment AND id=p_request FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'unknown erasure request' USING ERRCODE='22023'; END IF;
 IF q.closed_at IS NOT NULL THEN RETURN q.receipt; END IF;
 IF jsonb_typeof(p_policy) IS DISTINCT FROM 'object' OR jsonb_typeof(p_policy->'backup_retention_days') IS DISTINCT FROM 'number'
   OR (p_policy ? 'wal_archive_retention_days' AND jsonb_typeof(p_policy->'wal_archive_retention_days') NOT IN ('number','null'))
   OR (SELECT count(*) FROM jsonb_object_keys(p_policy) k WHERE k NOT IN ('backup_retention_days','wal_archive_retention_days'))>0 THEN
  RAISE EXCEPTION 'erasure policy shape' USING ERRCODE='22023';
 END IF;
 v_days := (p_policy->>'backup_retention_days')::integer;
 v_archive := (p_policy->>'wal_archive_retention_days')::integer;
 IF v_days NOT BETWEEN 0 AND 3650 OR (v_archive IS NOT NULL AND v_archive NOT BETWEEN 0 AND 3650) THEN
  RAISE EXCEPTION 'erasure policy bounds' USING ERRCODE='22023';
 END IF;
 IF EXISTS(SELECT 1 FROM unnest(rb_erasure.step_order()) s WHERE NOT EXISTS(SELECT 1 FROM rb_erasure.steps x
   WHERE x.deployment_id=p_deployment AND x.request_id=p_request AND x.step=s)) THEN
  RAISE EXCEPTION 'erasure close before every step' USING ERRCODE='55000';
 END IF;
 PERFORM rb_erasure.require_plan_complete(p_deployment, q.ref, q.plan);
 left_over := CASE
  WHEN EXISTS(SELECT 1 FROM rb_lexical.entries WHERE deployment_id=p_deployment
    AND (ref=q.ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND ref=q.ref || '.text'))) THEN 'lexical rows'
  WHEN EXISTS(SELECT 1 FROM rb_notes.links WHERE deployment_id=p_deployment AND from_ref=q.ref) THEN 'note links'
  WHEN EXISTS(SELECT 1 FROM rb_notes.notes WHERE deployment_id=p_deployment AND ref=q.ref AND note_type IS NOT NULL) THEN 'an unredacted note'
  WHEN EXISTS(SELECT 1 FROM rb_documents.documents WHERE deployment_id=p_deployment AND ref=q.ref
    AND (NOT erased OR NOT tombstoned OR original_filename IS NOT NULL OR probe_verdicts IS NOT NULL
     OR page_count IS NOT NULL OR enriched_by IS NOT NULL)) THEN 'an unredacted document'
  WHEN EXISTS(SELECT 1 FROM rb_content.revisions WHERE deployment_id=p_deployment
    AND (ref=q.ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND ref=q.ref || '.text'))) THEN 'revisions'
  WHEN EXISTS(SELECT 1 FROM rb_model.chunks c, jsonb_array_elements_text(q.plan->'revisions') r
    WHERE c.deployment_id=p_deployment AND c.revision_id=r::uuid) THEN 'chunks'
  WHEN EXISTS(SELECT 1 FROM rb_model.projections p, jsonb_array_elements_text(q.plan->'revisions') r
    WHERE p.deployment_id=p_deployment AND p.revision_id=r::uuid) THEN 'projections'
  WHEN EXISTS(SELECT 1 FROM rb_model.vector_artifacts a, jsonb_array_elements(q.plan->'artifacts') x
    WHERE a.deployment_id=p_deployment AND a.embedding_fingerprint=x->>0 AND a.input_hash=x->>1
    AND NOT EXISTS(SELECT 1 FROM rb_model.projections p WHERE p.deployment_id=a.deployment_id AND p.embedding_fingerprint=a.embedding_fingerprint AND p.input_hash=a.input_hash)
    AND NOT EXISTS(SELECT 1 FROM rb_model.chunks c JOIN rb_model.processing_generations g ON g.deployment_id=c.deployment_id AND g.id=c.generation_id
      WHERE c.deployment_id=a.deployment_id AND c.content_hash=a.input_hash AND g.embedding_fingerprint=a.embedding_fingerprint)) THEN 'unreferenced artifacts'
  WHEN EXISTS(SELECT 1 FROM rb_content.objects o WHERE q.plan->'digests' ? o.digest
    AND NOT rb_erasure.digest_referenced(p_deployment, q.ref, o.digest)) THEN 'unreferenced commitments'
  WHEN NOT EXISTS(SELECT 1 FROM rb_publication.heads WHERE deployment_id=p_deployment AND ref=q.ref AND tombstoned AND title=''
    AND NOT ((starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-')) AND category<>'relaybrain:note-erased')) THEN 'an unredacted head'
  WHEN q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$'
    AND EXISTS(SELECT 1 FROM rb_publication.heads WHERE deployment_id=p_deployment AND ref=q.ref || '.text' AND (NOT tombstoned OR title<>'')) THEN 'an unredacted derived head'
  END;
 IF left_over IS NOT NULL THEN RAISE EXCEPTION 'erasure close refused: % remain', left_over USING ERRCODE='55000'; END IF;
 SELECT jsonb_object_agg(step, affected), jsonb_object_agg(step, detail->'retained_shared') FILTER (WHERE detail ? 'retained_shared')
  INTO counts, retained FROM rb_erasure.steps WHERE deployment_id=p_deployment AND request_id=p_request;
 now_ts := clock_timestamp();
 v_receipt := jsonb_build_object(
  'version', 1, 'deployment', p_deployment, 'request', p_request, 'ref', q.ref, 'tombstone_version', q.tombstone_version,
  'opened_at', q.opened_at, 'opened_by', q.opened_by, 'closed_at', now_ts,
  'erased', counts, 'retained_shared', coalesce(retained, '{}'::jsonb),
  'commitments', q.plan->'digests',
  'compaction', (SELECT jsonb_build_object('lsn', detail->>'lsn', 'at', done_at, 'horizon', detail->'horizon',
     'statistics_xid', detail->>'statistics_xid') FROM rb_erasure.steps
     WHERE deployment_id=p_deployment AND request_id=p_request AND step='compact'),
  'wal', jsonb_build_object('close_lsn', pg_current_wal_lsn()::text, 'checkpoint_timeout', current_setting('checkpoint_timeout'),
     'max_wal_size', current_setting('max_wal_size'), 'wal_keep_size', current_setting('wal_keep_size'),
     'archive_mode', current_setting('archive_mode'), 'archive_retention_days', v_archive,
     'archive_deadline', CASE WHEN v_archive IS NULL THEN NULL ELSE now_ts + make_interval(days => v_archive) END),
  'backups', jsonb_build_object('retention_days', v_days, 'deadline', now_ts + make_interval(days => v_days)),
  'residuals', jsonb_build_array(
     'WAL written before close_lsn holds the erased rows until its segments are recycled and overwritten; archived WAL until archive_deadline',
     'backups written before closed_at hold the erased content until the backups deadline; a pg_dump or pg_basebackup started after closed_at excludes it except the planner statistics residual; a file-system or volume copy of the data directory also copies the WAL and freed-block residuals',
     'freed filesystem blocks of the relation files replaced by compaction and of the removed CAS files are not overwritten by RelayBrain',
     'planner statistics: superseded pg_statistic and pg_statistic_ext_data rows can hold sampled values of the erased rows until the database owner or a superuser rewrites those catalogs with VACUUM (FULL) once rb_erasure.horizon reports clear for compaction.statistics_xid, journalled as the request''s statistics step; the live statistics were regenerated from the remaining rows',
     'the access-decision audit (rb_access.decisions) keeps the reference names it recorded: identifiers, not content, append-only by design',
     'a physical standby that connects with hot_standby_feedback during compaction can move the horizon back after the horizon check; a rewrite in that moment can keep erased rows, and record_compaction refuses only while that older horizon still holds'));
 UPDATE rb_erasure.requests SET closed_at=now_ts, receipt=v_receipt WHERE deployment_id=p_deployment AND id=p_request;
 RETURN v_receipt;
END $f$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_documents FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA rb_documents FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_notes.head_door(), rb_notes.revision_door(), rb_notes.outbox_door() FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_erasure FROM PUBLIC;
