-- 0033_vault_import_map (RelayBrain stand-alone design v0.2, sections 4.1, 4.3, 4.6 and 6; slice S4, card 029705b4).
-- Additive: one new schema, two new tables, their door triggers, eight functions, and one BEFORE trigger on each of
-- rb_notes.notes and rb_documents.documents. No existing table, column, constraint, function or trigger changes.
--
-- What it adds:
-- * rb_import.sessions: the import window. One row per offline vault import run, opened and closed by the table owner
--   (the migration owner) with rb_import.open_session / rb_import.close_session; at most one open per deployment.
--   A row is never deleted, a closed row never reopens, and only closed_at ever changes (once).
-- * The date clause of the note and document doors: a created_at/updated_at value a writer supplies is kept ONLY while
--   an import session of that deployment is open, and never later than the clock. Outside a session the store's own
--   clock rules (rb_notes.notes: created_at = updated_at = clock_timestamp() at insert, and updated_at =
--   clock_timestamp() whenever an update changes it; rb_documents.documents: created_at = clock_timestamp() at insert)
--   apply whatever the writer sends (the only writer of a live row is relaybrain_governor: 0017's and 0022's doors).
--   So the original Fabric dates of imported notes (and the captured-at of imported attachments) are kept, and no
--   other write can back-date anything. The two trigger functions are SECURITY DEFINER (owner: the migration owner),
--   so a writer needs no right on rb_import for its writes to pass this clause; a row the erasure path redacts
--   (rb_notes.notes.note_type NULL) is left alone.
-- * rb_import.ref_map: the old Knowledge Fabric ref -> native ref map (design 4.3). kf_category is the category the
--   Fabric driver gave the ref (design 4.6: an old sealed handle is answered under it). Rows of kf_category
--   'kf:attachment' map an original attachment record (kf:attachment/att_...) to the native document it became;
--   every other row maps a note to a native note. Written by relaybrain_governor only (the importer writes as the
--   governor, through the same door as every note); its identity never changes and a row is never deleted.
--   kf_content_sha256 is the Fabric bytes last imported, native_content_sha256/native_version the native head the
--   importer last wrote (the delta mode's conflict check: a note changed natively since is never overwritten).
-- * rb_import.mapped_ref(deployment, chain, kf_ref): the one read of the map for the native read login, STABLE
--   SECURITY DEFINER, bound to (deployment, chain) in rb_access.native_logins like the 0029 functions. It answers the
--   mapping only; the caller still runs the native scope check on the native ref (design 4.6 item 2).
-- Like 0017-0032 this file grants nothing to a login; it only revokes PUBLIC (deployment/target-roles/
-- provision-import.sql grants).

DO $guard$
BEGIN
 IF to_regnamespace('rb_import') IS NOT NULL THEN
  RAISE EXCEPTION '0033_vault_import_map is already applied' USING ERRCODE='55000';
 END IF;
 IF to_regclass('rb_notes.notes') IS NULL OR to_regclass('rb_documents.documents') IS NULL
    OR to_regclass('rb_access.native_logins') IS NULL OR to_regclass('rb_publication.heads') IS NULL
    OR to_regprocedure('rb_erasure.no_truncate()') IS NULL THEN
  RAISE EXCEPTION '0033_vault_import_map needs 0017_notes and 0022_documents' USING ERRCODE='55000';
 END IF;
END
$guard$;

CREATE SCHEMA rb_import;
REVOKE ALL ON SCHEMA rb_import FROM PUBLIC;

-- ---- Import sessions ---------------------------------------------------------------------------------------------
CREATE TABLE rb_import.sessions(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 id uuid NOT NULL,
 label text NOT NULL CHECK(length(label) BETWEEN 1 AND 200 AND label !~ '[[:cntrl:]]'),
 opened_by text NOT NULL,
 opened_at timestamptz NOT NULL,
 closed_at timestamptz NULL,
 PRIMARY KEY(deployment_id,id),
 CONSTRAINT sessions_closed_after_opened CHECK(closed_at IS NULL OR closed_at>=opened_at)
);
CREATE UNIQUE INDEX sessions_one_open ON rb_import.sessions(deployment_id) WHERE closed_at IS NULL;
REVOKE ALL ON rb_import.sessions FROM PUBLIC;

CREATE FUNCTION rb_import.session_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'import sessions are never deleted' USING ERRCODE='23514';
 END IF;
 IF current_user<>pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
  RAISE EXCEPTION 'import sessions are opened and closed by the migration owner only' USING ERRCODE='42501';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.closed_at IS NOT NULL THEN
   RAISE EXCEPTION 'an import session is inserted open' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.closed_at IS NOT NULL THEN
  RAISE EXCEPTION 'a closed import session never changes' USING ERRCODE='23514';
 END IF;
 IF ROW(NEW.deployment_id,NEW.id,NEW.label,NEW.opened_by,NEW.opened_at)
    IS DISTINCT FROM ROW(OLD.deployment_id,OLD.id,OLD.label,OLD.opened_by,OLD.opened_at) THEN
  RAISE EXCEPTION 'immutable import session identity' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER session_door BEFORE INSERT OR UPDATE OR DELETE ON rb_import.sessions
 FOR EACH ROW EXECUTE FUNCTION rb_import.session_door();
CREATE TRIGGER session_no_truncate BEFORE TRUNCATE ON rb_import.sessions
 FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();

-- Called by the migration owner (the table owner); EXECUTE is never granted to anyone else.
CREATE FUNCTION rb_import.open_session(p_deployment uuid, p_label text) RETURNS uuid
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE v_id uuid := gen_random_uuid();
BEGIN
 INSERT INTO rb_import.sessions(deployment_id,id,label,opened_by,opened_at)
  VALUES(p_deployment,v_id,p_label,session_user,clock_timestamp());
 RETURN v_id;
END $f$;

CREATE FUNCTION rb_import.close_session(p_deployment uuid, p_id uuid) RETURNS timestamptz
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE v_at timestamptz;
BEGIN
 UPDATE rb_import.sessions SET closed_at=clock_timestamp()
  WHERE deployment_id=p_deployment AND id=p_id AND closed_at IS NULL RETURNING closed_at INTO v_at;
 IF v_at IS NULL THEN
  RAISE EXCEPTION 'no such open import session' USING ERRCODE='22023';
 END IF;
 RETURN v_at;
END $f$;

-- The open session of the deployment, or NULL (the importer runs as the governor, which reads nothing of
-- rb_import.sessions; SECURITY DEFINER answers the one id; provision-import.sql grants EXECUTE to the governor).
CREATE FUNCTION rb_import.open_session_id(p_deployment uuid) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS
$f$ SELECT s.id FROM rb_import.sessions s WHERE s.deployment_id=p_deployment AND s.closed_at IS NULL $f$;

-- ---- The date clause of the note and document doors ----------------------------------------------------------------
-- BEFORE triggers fire in name order: on rb_notes.notes 'import_dates' runs before 0017's 'note_door'; on
-- rb_documents.documents 0022's 'document_door' runs first and 'import_dates' second (the document door has no date
-- rule on insert, so the order changes nothing). The doors keep every other rule (only the governor writes;
-- created_at immutable on update; ...).
CREATE FUNCTION rb_import.note_dates() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE v_now timestamptz := clock_timestamp();
BEGIN
 IF NEW.note_type IS NULL THEN
  RETURN NEW;
 END IF;
 IF rb_import.open_session_id(NEW.deployment_id) IS NOT NULL THEN
  IF NEW.created_at>v_now OR NEW.updated_at>v_now THEN
   RAISE EXCEPTION 'an imported note date is later than the clock' USING ERRCODE='22008';
  END IF;
  RETURN NEW;
 END IF;
 IF TG_OP='INSERT' THEN
  NEW.created_at := v_now;
  NEW.updated_at := v_now;
 ELSIF NEW.updated_at IS DISTINCT FROM OLD.updated_at THEN
  NEW.updated_at := v_now;
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER import_dates BEFORE INSERT OR UPDATE ON rb_notes.notes
 FOR EACH ROW EXECUTE FUNCTION rb_import.note_dates();

CREATE FUNCTION rb_import.document_dates() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE v_now timestamptz := clock_timestamp();
BEGIN
 IF rb_import.open_session_id(NEW.deployment_id) IS NOT NULL THEN
  IF NEW.created_at>v_now THEN
   RAISE EXCEPTION 'an imported document date is later than the clock' USING ERRCODE='22008';
  END IF;
  RETURN NEW;
 END IF;
 NEW.created_at := v_now;
 RETURN NEW;
END $f$;
CREATE TRIGGER import_dates BEFORE INSERT ON rb_documents.documents
 FOR EACH ROW EXECUTE FUNCTION rb_import.document_dates();

-- ---- The old-ref map -------------------------------------------------------------------------------------------------
CREATE TABLE rb_import.ref_map(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 kf_ref text NOT NULL CHECK(length(kf_ref)<=512 AND kf_ref COLLATE "C" ~ '^kf:[!-~]+$'),
 note_ref text NOT NULL CHECK(note_ref COLLATE "C" ~ '^(note|doc)/[0-9a-f]{32}$'),
 target_kind text NOT NULL CHECK(target_kind IN ('note','document')),
 kf_category text NOT NULL CHECK(kf_category IN
  ('kf:private','kf:project','kf:shared','kf:source','kf:public','kf:group','kf:attachment')),
 kf_content_sha256 text NOT NULL CHECK(kf_content_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 native_content_sha256 text NOT NULL CHECK(native_content_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 native_version bigint NOT NULL CHECK(native_version>0),
 session_id uuid NULL,
 imported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,kf_ref),
 CONSTRAINT ref_map_native_unique UNIQUE(deployment_id,note_ref),
 CONSTRAINT ref_map_head FOREIGN KEY(deployment_id,note_ref) REFERENCES rb_publication.heads(deployment_id,ref)
  DEFERRABLE INITIALLY DEFERRED,
 CONSTRAINT ref_map_session FOREIGN KEY(deployment_id,session_id) REFERENCES rb_import.sessions(deployment_id,id),
 CONSTRAINT ref_map_kind_shape CHECK(
  (target_kind='note' AND starts_with(note_ref,'note/') AND kf_category<>'kf:attachment'
   AND NOT starts_with(kf_ref,'kf:attachment/'))
  OR (target_kind='document' AND starts_with(note_ref,'doc/') AND kf_category='kf:attachment'
   AND kf_ref COLLATE "C" ~ '^kf:attachment/att_[a-z2-7]{26}$'))
);
REVOKE ALL ON rb_import.ref_map FROM PUBLIC;

CREATE FUNCTION rb_import.ref_map_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'ref map rows are never deleted' USING ERRCODE='23514';
 END IF;
 IF current_user<>'relaybrain_governor' THEN
  RAISE EXCEPTION 'the ref map is written by the governor only' USING ERRCODE='42501';
 END IF;
 IF TG_OP='UPDATE' AND ROW(NEW.deployment_id,NEW.kf_ref,NEW.note_ref,NEW.target_kind,NEW.kf_category,NEW.imported_at)
    IS DISTINCT FROM ROW(OLD.deployment_id,OLD.kf_ref,OLD.note_ref,OLD.target_kind,OLD.kf_category,OLD.imported_at) THEN
  RAISE EXCEPTION 'immutable ref map identity' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND NEW.native_version<OLD.native_version THEN
  RAISE EXCEPTION 'the mapped native version only moves forward' USING ERRCODE='23514';
 END IF;
 NEW.updated_at := clock_timestamp();
 IF TG_OP='INSERT' THEN
  NEW.imported_at := NEW.updated_at;
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER ref_map_door BEFORE INSERT OR UPDATE OR DELETE ON rb_import.ref_map
 FOR EACH ROW EXECUTE FUNCTION rb_import.ref_map_door();
CREATE TRIGGER ref_map_no_truncate BEFORE TRUNCATE ON rb_import.ref_map
 FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();

-- At commit a map row agrees with its native head: a note row maps to a note head (category relaybrain:note-*), a
-- document row to a document head (category relaybrain:document), and the native version it records is that head's.
CREATE FUNCTION rb_import.ref_map_agreement() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE h rb_publication.heads;
BEGIN
 SELECT * INTO h FROM rb_publication.heads WHERE deployment_id=NEW.deployment_id AND ref=NEW.note_ref;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'a ref map row without its native head' USING ERRCODE='23503';
 END IF;
 IF (NEW.target_kind='note' AND NOT starts_with(h.category,'relaybrain:note-'))
    OR (NEW.target_kind='document' AND h.category<>'relaybrain:document') THEN
  RAISE EXCEPTION 'a ref map row and its native head disagree on the kind' USING ERRCODE='23514';
 END IF;
 IF NEW.native_version>h.publication_version THEN
  RAISE EXCEPTION 'a ref map row names a native version its head never had' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $f$;
CREATE CONSTRAINT TRIGGER ref_map_head_agreement AFTER INSERT OR UPDATE ON rb_import.ref_map
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION rb_import.ref_map_agreement();

-- The one read of the map for the native read login (design 4.3 / 4.6), bound like the 0029 functions.
CREATE FUNCTION rb_import.mapped_ref(p_deployment uuid, p_chain uuid, p_kf_ref text)
RETURNS TABLE(note_ref text, target_kind text, kf_category text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'import map binding' USING ERRCODE='42501'; END IF;
 IF p_kf_ref IS NULL OR length(p_kf_ref)>512 OR p_kf_ref COLLATE "C" !~ '^kf:[!-~]+$' THEN
  RAISE EXCEPTION 'import map bounds' USING ERRCODE='23514';
 END IF;
 RETURN QUERY
 SELECT m.note_ref, m.target_kind, m.kf_category FROM rb_import.ref_map m
  WHERE m.deployment_id=p_deployment AND m.kf_ref=p_kf_ref;
END
$f$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_import FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA rb_import FROM PUBLIC;
