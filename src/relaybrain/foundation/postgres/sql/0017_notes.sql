-- PROPOSAL 0017_notes (notes, MOCs and documents design v1.2, sections 2.2, 4.2, 4.3 and 4.6; slice D-1).
-- NOT REGISTERED, NOT APPLIED to any installed base. The design's ratification approved this migration in principle;
-- the migration itself needs its own owner ruling before it is registered (its number, 17, is reserved for it in
-- migrations.RESERVED). The live suite (tests/test_notes_live.py) applies it, as the migration owner, to disposable
-- databases only; the migration runner refuses a database that carries it. Review notes: README.md beside it.
--
-- What it adds:
-- * rb_notes.notes (one row per note: its type, owner Account, who captured it, its authority stamp, project, Task,
--   times, tombstone) and rb_notes.links (one row per link token of a note version), with their guards.
-- * The ONE write door, enforced by the store for every role, the table owner included: a head of
--   rb_publication.heads whose ref starts 'note/' or whose category starts 'relaybrain:note-', a revision of such a
--   ref, and every row of rb_notes, is written only by the role relaybrain_governor, which writes no other head and no
--   other revision (its other writes: content commitments by digest, and outbox rows of kind 'notes/...'). The only
--   other writer is the erasure path of 0014 (the table owner inside rb_erasure.run_step, for a reference its open
--   request covers). A superuser can still bypass a trigger.
-- * The shared area: one base compartment 'rb:shared' per deployment (kind 'base'), made for every deployment that
--   exists now and, by a trigger, for every new one; fixed (no update, no delete) and taking no grant.
-- * The erasure path of 0014 extended to the note tables: a step 'notes' (before 'revisions') deletes the reference's
--   link rows and redacts its note row to ref, compartment and tombstone, and the head step also sets a note head's
--   category to 'relaybrain:note-erased'; 0014's step order, affected tables, plan, deletes' xid, step runner, head
--   guard and close are redefined here (0014's bytes are untouched); rb_erasure.path() tells the
--   executor the step order and the tables to compact.
-- What it changes: the CHECK of rb_authority.compartments.kind ('base' added), the CHECK of rb_erasure.steps.step
-- ('notes' added), the bodies of seven rb_erasure functions (CREATE OR REPLACE keeps their owner and grants), and new
-- BEFORE triggers on rb_publication.heads, rb_content.revisions, rb_jobs.outbox, rb_authority.compartments and
-- rb_authority.compartment_grants, a deferred trigger on rb_publication.heads and an AFTER INSERT trigger on
-- rb_authority.deployments. For a document that is not a note these add prefix checks only; they change no row of it.
-- What it never touches: any registered migration file, rb_access, rb_lexical, rb_model, the lifecycle functions and
-- the read paths (rb_access.native_scope, authority.RESOLVE_SQL).
-- Like 0001-0016 this file grants nothing to a login; it only revokes PUBLIC (provision-notes.sql beside it grants).

-- ---- Preconditions: replay is refused before anything changes; an open erasure keeps its 0014 step order ----------
DO $guard$
BEGIN
 IF to_regnamespace('rb_erasure') IS NULL OR to_regclass('rb_erasure.requests') IS NULL THEN
  RAISE EXCEPTION '0017_notes needs the erasure path of 0014' USING ERRCODE='55000';
 END IF;
 IF to_regnamespace('rb_notes') IS NOT NULL THEN
  RAISE EXCEPTION '0017_notes is already applied' USING ERRCODE='55000';
 END IF;
 -- No open() can start or commit between this check and the end of the migration's transaction.
 LOCK TABLE rb_erasure.requests IN SHARE ROW EXCLUSIVE MODE;
 IF EXISTS(SELECT 1 FROM rb_erasure.requests WHERE closed_at IS NULL) THEN
  RAISE EXCEPTION '0017_notes refused: an erasure request is open; close it first' USING ERRCODE='55000';
 END IF;
 -- A document written before the door existed must not become a note it never was.
 IF EXISTS(SELECT 1 FROM rb_publication.heads WHERE starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-')) THEN
  RAISE EXCEPTION '0017_notes refused: a head already uses the note ref or category prefix' USING ERRCODE='55000';
 END IF;
END
$guard$;

CREATE SCHEMA rb_notes;
REVOKE ALL ON SCHEMA rb_notes FROM PUBLIC;

-- ---- The shared area: one fixed base compartment per deployment -------------------------------------------------
ALTER TABLE rb_authority.compartments DROP CONSTRAINT compartments_kind_check;
ALTER TABLE rb_authority.compartments ADD CONSTRAINT compartments_kind_check CHECK(kind IN ('personal','project','base'));
ALTER TABLE rb_authority.compartments ADD CONSTRAINT compartments_base_shape
 CHECK(kind<>'base' OR (stable_id='rb:shared' AND label='shared' AND state='active'));

CREATE FUNCTION rb_notes.ensure_shared() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)
  VALUES(gen_random_uuid(),NEW.id,'base','rb:shared','shared','active')
  ON CONFLICT (deployment_id,kind,stable_id) DO NOTHING;
 RETURN NULL;
END $f$;
CREATE TRIGGER deployment_shared_area AFTER INSERT ON rb_authority.deployments
 FOR EACH ROW EXECUTE FUNCTION rb_notes.ensure_shared();
INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)
 SELECT gen_random_uuid(),d.id,'base','rb:shared','shared','active' FROM rb_authority.deployments d
 ON CONFLICT (deployment_id,kind,stable_id) DO NOTHING;

-- The base compartment never changes and never goes away; no other row becomes one.
CREATE FUNCTION rb_notes.base_compartment_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF OLD.kind='base' OR (TG_OP='UPDATE' AND NEW.kind='base') THEN
  RAISE EXCEPTION 'the shared base compartment is fixed' USING ERRCODE='23514';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER base_compartment_fixed BEFORE UPDATE OR DELETE ON rb_authority.compartments
 FOR EACH ROW EXECUTE FUNCTION rb_notes.base_compartment_guard();

-- Its writers are the lifecycle snapshot's shared_writers list, applied by the Governor; its readers are every admitted
-- principal. A grant row would widen either, so none is accepted (SECURITY DEFINER: the granting role need not read
-- compartments).
CREATE FUNCTION rb_notes.base_grant_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 IF EXISTS(SELECT 1 FROM rb_authority.compartments c WHERE c.deployment_id=NEW.deployment_id AND c.id=NEW.compartment_id
   AND c.kind='base') THEN
  RAISE EXCEPTION 'the shared base compartment takes no grant' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER base_compartment_no_grant BEFORE INSERT OR UPDATE ON rb_authority.compartment_grants
 FOR EACH ROW EXECUTE FUNCTION rb_notes.base_grant_guard();

-- ---- The note tables ------------------------------------------------------------------------------------------------
-- A live row carries every content-derived column; an erased row (the erasure step 'notes') keeps only ref,
-- compartment and tombstone.
CREATE TABLE rb_notes.notes(
 deployment_id uuid NOT NULL,
 ref text NOT NULL CHECK(ref COLLATE "C" ~ '^note/[0-9a-f]{32}$'),
 compartment_id uuid NOT NULL,
 note_type text NULL CHECK(note_type COLLATE "C" ~ '^[a-z][a-z0-9-]{0,31}$'),
 owner_account text NULL CHECK(length(owner_account) BETWEEN 1 AND 256),
 captured_by text NULL CHECK(length(captured_by) BETWEEN 1 AND 256),
 authority text NULL CHECK(authority IN ('agent-derived','human-authored')),
 project_id text NULL CHECK(length(project_id) BETWEEN 1 AND 256),
 task_id text NULL CHECK(length(task_id) BETWEEN 1 AND 256),
 created_at timestamptz NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NULL DEFAULT clock_timestamp(),
 tombstoned boolean NOT NULL DEFAULT false,
 PRIMARY KEY(deployment_id,ref),
 CONSTRAINT notes_head FOREIGN KEY(deployment_id,ref) REFERENCES rb_publication.heads(deployment_id,ref)
  DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(deployment_id,compartment_id) REFERENCES rb_authority.compartments(deployment_id,id),
 CONSTRAINT notes_shape CHECK(
  (note_type IS NOT NULL AND owner_account IS NOT NULL AND captured_by IS NOT NULL AND authority IS NOT NULL
   AND created_at IS NOT NULL AND updated_at IS NOT NULL AND updated_at>=created_at)
  OR (tombstoned AND note_type IS NULL AND owner_account IS NULL AND captured_by IS NULL AND authority IS NULL
   AND project_id IS NULL AND task_id IS NULL AND created_at IS NULL AND updated_at IS NULL))
);
REVOKE ALL ON rb_notes.notes FROM PUBLIC;

-- One row per link token of one note version, written with that version (at most 200 per version). The target is a
-- note ref (cited: its publication version), a Report id (cited: its content hash), a Task id (cited: the Task stream
-- entry the author read) or an attachment's sha256 (no revision).
CREATE TABLE rb_notes.links(
 deployment_id uuid NOT NULL,
 from_ref text NOT NULL,
 from_version bigint NOT NULL CHECK(from_version>0),
 token text NOT NULL CHECK(token COLLATE "C" ~ '^rb:link/[0-9a-f]{32}$'),
 link_kind text NOT NULL CHECK(link_kind IN ('note','report','task','attachment')),
 target text NOT NULL,
 cited_revision text NULL,
 anchor_text text NOT NULL CHECK(length(anchor_text)<=200),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,from_ref,from_version,token),
 FOREIGN KEY(deployment_id,from_ref) REFERENCES rb_notes.notes(deployment_id,ref) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(deployment_id,from_ref,from_version) REFERENCES rb_content.revisions(deployment_id,ref,publication_version),
 CONSTRAINT links_target_shape CHECK(
  (link_kind='note' AND target COLLATE "C" ~ '^note/[0-9a-f]{32}$' AND cited_revision COLLATE "C" ~ '^[1-9][0-9]{0,18}$')
  OR (link_kind='report' AND target COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
   AND cited_revision COLLATE "C" ~ '^[0-9a-f]{64}$')
  OR (link_kind='task' AND target COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
   AND cited_revision COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
  OR (link_kind='attachment' AND target COLLATE "C" ~ '^[0-9a-f]{64}$' AND cited_revision IS NULL))
);
CREATE INDEX links_note_targets ON rb_notes.links(deployment_id,target) WHERE link_kind='note';
REVOKE ALL ON rb_notes.links FROM PUBLIC;

-- ---- The one write door (E254), enforced by the store ---------------------------------------------------------------
-- The trigger functions run as the invoker, so current_user is the role that writes. A superuser can still write
-- (it can assume relaybrain_governor or disable a trigger); nothing else can.
CREATE FUNCTION rb_notes.head_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE v_note boolean;
BEGIN
 v_note := starts_with(NEW.ref,'note/') OR starts_with(NEW.category,'relaybrain:note-');
 IF TG_OP='UPDATE' THEN
  v_note := v_note OR starts_with(OLD.ref,'note/') OR starts_with(OLD.category,'relaybrain:note-');
 END IF;
 IF current_user='relaybrain_governor' THEN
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
 END IF;
 IF v_note THEN
  IF TG_OP='UPDATE' AND current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER note_single_door BEFORE INSERT OR UPDATE ON rb_publication.heads
 FOR EACH ROW EXECUTE FUNCTION rb_notes.head_door();

-- Whether an erasure is open for a reference, after waiting for an open() in progress (it locks the head FOR UPDATE):
-- the note triggers call it as the governor, which reads nothing of rb_erasure.
CREATE FUNCTION rb_notes.erasure_open(p_deployment uuid, p_ref text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 IF p_ref COLLATE "C" !~ '^note/[0-9a-f]{32}$' THEN RAISE EXCEPTION 'not a note reference' USING ERRCODE='22023'; END IF;
 PERFORM 1 FROM rb_publication.heads h WHERE h.deployment_id=p_deployment AND h.ref=p_ref FOR KEY SHARE;
 RETURN EXISTS(SELECT 1 FROM rb_erasure.requests q WHERE q.deployment_id=p_deployment AND q.ref=p_ref AND q.closed_at IS NULL);
END $f$;

CREATE FUNCTION rb_notes.note_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'note rows are never deleted; erasure redacts them' USING ERRCODE='23514';
 END IF;
 IF current_user='relaybrain_governor' THEN
  IF TG_OP='UPDATE' THEN
   IF ROW(NEW.deployment_id,NEW.ref,NEW.compartment_id,NEW.owner_account,NEW.created_at)
      IS DISTINCT FROM ROW(OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.owner_account,OLD.created_at) THEN
    RAISE EXCEPTION 'immutable note identity' USING ERRCODE='23514';
   END IF;
   IF OLD.note_type IS NULL THEN
    RAISE EXCEPTION 'the note was erased and is never written again' USING ERRCODE='55000';
   END IF;
  END IF;
  IF rb_notes.erasure_open(NEW.deployment_id, NEW.ref) THEN
   RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
  END IF;
  RETURN NEW;
 END IF;
 IF TG_OP='UPDATE' AND current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
  IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) AND NEW.note_type IS NULL
    AND ROW(NEW.deployment_id,NEW.ref,NEW.compartment_id,NEW.tombstoned)
        IS NOT DISTINCT FROM ROW(OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.tombstoned) THEN
   RETURN NEW;
  END IF;
 END IF;
 RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';
END $f$;
CREATE TRIGGER note_door BEFORE INSERT OR UPDATE OR DELETE ON rb_notes.notes
 FOR EACH ROW EXECUTE FUNCTION rb_notes.note_door();
CREATE TRIGGER note_no_truncate BEFORE TRUNCATE ON rb_notes.notes FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();

-- A link row is admitted for the head's current version only (it is written with the version it belongs to), never
-- while an erasure is open for the reference, and at most 200 per version. The head lock (FOR UPDATE: the governor's
-- own version update already holds it) serialises the count.
CREATE FUNCTION rb_notes.admit_link(p_deployment uuid, p_ref text, p_version bigint) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE v_version bigint;
BEGIN
 IF p_ref COLLATE "C" !~ '^note/[0-9a-f]{32}$' THEN RAISE EXCEPTION 'not a note reference' USING ERRCODE='22023'; END IF;
 SELECT h.publication_version INTO v_version FROM rb_publication.heads h
  WHERE h.deployment_id=p_deployment AND h.ref=p_ref FOR UPDATE;
 IF EXISTS(SELECT 1 FROM rb_erasure.requests q WHERE q.deployment_id=p_deployment AND q.ref=p_ref AND q.closed_at IS NULL) THEN
  RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
 END IF;
 IF v_version IS DISTINCT FROM p_version THEN
  RAISE EXCEPTION 'links are written with the current version of their note' USING ERRCODE='23514';
 END IF;
 IF (SELECT count(*) FROM rb_notes.links l WHERE l.deployment_id=p_deployment AND l.from_ref=p_ref AND l.from_version=p_version)>=200 THEN
  RAISE EXCEPTION 'at most 200 links per note version' USING ERRCODE='54000';
 END IF;
END $f$;

CREATE FUNCTION rb_notes.link_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='INSERT' THEN
  IF current_user='relaybrain_governor' THEN
   PERFORM rb_notes.admit_link(NEW.deployment_id, NEW.from_ref, NEW.from_version);
   RETURN NEW;
  END IF;
  RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';
 END IF;
 IF TG_OP='DELETE' AND current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
  IF rb_erasure.covers_ref(OLD.deployment_id, OLD.from_ref) THEN RETURN OLD; END IF;
 END IF;
 RAISE EXCEPTION 'note links are append only' USING ERRCODE='23514';
END $f$;
CREATE TRIGGER link_door BEFORE INSERT OR UPDATE OR DELETE ON rb_notes.links
 FOR EACH ROW EXECUTE FUNCTION rb_notes.link_door();
CREATE TRIGGER link_no_truncate BEFORE TRUNCATE ON rb_notes.links FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();

-- The same door on the revision history (append-only, so a stray revision would take a version for good): a revision
-- of a note ref is written only by the governor (or by the table owner inside the erasure path for its reference), and
-- the governor writes the revision of no other reference.
CREATE FUNCTION rb_notes.revision_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF current_user='relaybrain_governor' THEN
  IF NEW.ref COLLATE "C" !~ '^note/[0-9a-f]{32}$' THEN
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
 RETURN NEW;
END $f$;
CREATE TRIGGER note_revision_door BEFORE INSERT ON rb_content.revisions
 FOR EACH ROW EXECUTE FUNCTION rb_notes.revision_door();

-- The governor's outbox rows are its own indexing requests: effect kinds under 'notes/' only.
CREATE FUNCTION rb_notes.outbox_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF current_user='relaybrain_governor' AND NOT starts_with(NEW.effect_kind,'notes/') THEN
  RAISE EXCEPTION 'the governor writes notes only' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER note_outbox_door BEFORE INSERT ON rb_jobs.outbox
 FOR EACH ROW EXECUTE FUNCTION rb_notes.outbox_door();

-- At commit, a note head and its note row agree: every note head has its row, in the same compartment, with the same
-- tombstone, and a live row's type is the head's category. (A note row without its head is refused by the deferred
-- foreign key notes_head.)
CREATE FUNCTION rb_notes.head_agreement() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE h rb_publication.heads; n rb_notes.notes;
BEGIN
 SELECT * INTO h FROM rb_publication.heads WHERE deployment_id=NEW.deployment_id AND ref=NEW.ref;
 IF NOT FOUND OR NOT (starts_with(h.ref,'note/') OR starts_with(h.category,'relaybrain:note-')) THEN RETURN NULL; END IF;
 SELECT * INTO n FROM rb_notes.notes WHERE deployment_id=NEW.deployment_id AND ref=NEW.ref;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'a note head without its note row' USING ERRCODE='23503';
 END IF;
 IF n.compartment_id<>h.compartment_id THEN
  RAISE EXCEPTION 'a note row and its head disagree on the compartment' USING ERRCODE='23514';
 END IF;
 IF n.tombstoned<>h.tombstoned THEN
  RAISE EXCEPTION 'a note row and its head disagree on the tombstone' USING ERRCODE='23514';
 END IF;
 IF n.note_type IS NOT NULL AND h.category<>'relaybrain:note-'||n.note_type THEN
  RAISE EXCEPTION 'a note row and its head disagree on the type' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $f$;
CREATE CONSTRAINT TRIGGER note_head_agreement AFTER INSERT OR UPDATE ON rb_publication.heads
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION rb_notes.head_agreement();
CREATE CONSTRAINT TRIGGER note_row_agreement AFTER INSERT OR UPDATE ON rb_notes.notes
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION rb_notes.head_agreement();

-- ---- The erasure path of 0014, extended to the note tables (section 4.6) ---------------------------------------------
ALTER TABLE rb_erasure.steps DROP CONSTRAINT steps_step_check;
ALTER TABLE rb_erasure.steps ADD CONSTRAINT steps_step_check
 CHECK(step IN ('lexical','projections','chunks','artifacts','notes','revisions','objects','head','cas','compact','statistics'));

-- 'notes' runs before 'revisions': a link row references its revision.
CREATE OR REPLACE FUNCTION rb_erasure.step_order() RETURNS text[] LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS
$f$ SELECT ARRAY['lexical','projections','chunks','artifacts','notes','revisions','objects','head','cas','compact']::text[] $f$;

CREATE OR REPLACE FUNCTION rb_erasure.affected_tables() RETURNS regclass[] LANGUAGE sql STABLE SET search_path=pg_catalog AS
$f$ SELECT ARRAY['rb_lexical.entries','rb_model.projections','rb_model.chunks','rb_model.vector_artifacts',
  'rb_notes.links','rb_notes.notes','rb_content.revisions','rb_content.objects','rb_publication.heads']::regclass[] $f$;

-- The plan also lists the reference's link rows ([version, token]); they are deleted by the reference, and no new one
-- can be written while the request is open (rb_notes.admit_link).
CREATE OR REPLACE FUNCTION rb_erasure.plan_of(p_deployment uuid, p_ref text) RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT jsonb_build_object(
   'revisions', coalesce((SELECT jsonb_agg(r.id::text ORDER BY r.publication_version) FROM rb_content.revisions r
      WHERE r.deployment_id=p_deployment AND r.ref=p_ref), '[]'::jsonb),
   'artifacts', coalesce((SELECT jsonb_agg(DISTINCT jsonb_build_array(g.embedding_fingerprint, c.content_hash))
      FROM rb_model.chunks c JOIN rb_content.revisions r ON r.deployment_id=c.deployment_id AND r.id=c.revision_id
      JOIN rb_model.processing_generations g ON g.deployment_id=c.deployment_id AND g.id=c.generation_id
      WHERE r.deployment_id=p_deployment AND r.ref=p_ref), '[]'::jsonb),
   'digests', coalesce((SELECT jsonb_agg(DISTINCT d) FROM (
      SELECT r.content_sha256 AS d FROM rb_content.revisions r WHERE r.deployment_id=p_deployment AND r.ref=p_ref
      UNION SELECT e.content_sha256 FROM rb_lexical.entries e WHERE e.deployment_id=p_deployment AND e.ref=p_ref
      UNION SELECT h.content_sha256 FROM rb_publication.heads h WHERE h.deployment_id=p_deployment AND h.ref=p_ref
      UNION SELECT a.vector_blob_hash FROM rb_model.chunks c JOIN rb_content.revisions r ON r.deployment_id=c.deployment_id AND r.id=c.revision_id
        JOIN rb_model.processing_generations g ON g.deployment_id=c.deployment_id AND g.id=c.generation_id
        JOIN rb_model.vector_artifacts a ON a.deployment_id=c.deployment_id AND a.embedding_fingerprint=g.embedding_fingerprint AND a.input_hash=c.content_hash
        WHERE r.deployment_id=p_deployment AND r.ref=p_ref) x), '[]'::jsonb),
   'links', coalesce((SELECT jsonb_agg(jsonb_build_array(l.from_version, l.token) ORDER BY l.from_version, l.token)
      FROM rb_notes.links l WHERE l.deployment_id=p_deployment AND l.from_ref=p_ref), '[]'::jsonb)) $f$;

-- Eight database steps now: the deletes' xid is the newest of them.
CREATE OR REPLACE FUNCTION rb_erasure.deletes_xid(p_deployment uuid, p_request uuid) RETURNS xid8 LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT CASE WHEN count(*)=8 THEN max((s.detail->>'xid')::xid8) END FROM rb_erasure.steps s
  WHERE s.deployment_id=p_deployment AND s.request_id=p_request
  AND s.step IN ('lexical','projections','chunks','artifacts','notes','revisions','objects','head') $f$;

-- 0014's step runner with the step 'notes': the reference's link rows are deleted and its note row keeps only ref,
-- compartment and tombstone. A reference that is not a note has neither (0 rows).
CREATE OR REPLACE FUNCTION rb_erasure.run_step(p_deployment uuid, p_request uuid, p_step text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests; n bigint := 0; m bigint := 0; done bigint; v_detail jsonb := '{}'::jsonb;
BEGIN
 IF p_step IS NULL OR p_step NOT IN ('lexical','projections','chunks','artifacts','notes','revisions','objects','head') THEN
  RAISE EXCEPTION 'not a database erasure step: %', p_step USING ERRCODE='22023';
 END IF;
 q := rb_erasure.lock_request(p_deployment, p_request);
 SELECT affected INTO done FROM rb_erasure.steps WHERE deployment_id=p_deployment AND request_id=p_request AND step=p_step;
 IF FOUND THEN RETURN done; END IF;
 PERFORM rb_erasure.require_previous(p_deployment, p_request, p_step);
 PERFORM rb_erasure.require_plan_complete(p_deployment, q.ref, q.plan);
 PERFORM set_config('rb_erasure.request', p_deployment::text||'/'||p_request::text, true);
 IF p_step='lexical' THEN
  DELETE FROM rb_lexical.entries WHERE deployment_id=p_deployment AND ref=q.ref;
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='projections' THEN
  DELETE FROM rb_model.projections p USING rb_content.revisions r
   WHERE r.deployment_id=p_deployment AND r.ref=q.ref AND p.deployment_id=r.deployment_id AND p.revision_id=r.id;
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='chunks' THEN
  DELETE FROM rb_model.chunks c USING rb_content.revisions r
   WHERE r.deployment_id=p_deployment AND r.ref=q.ref AND c.deployment_id=r.deployment_id AND c.revision_id=r.id;
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='artifacts' THEN
  -- An artifact another chunk still embeds (content-addressed reuse) is retained, and counted.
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
 ELSIF p_step='revisions' THEN
  DELETE FROM rb_content.revisions WHERE deployment_id=p_deployment AND ref=q.ref;
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='objects' THEN
  DELETE FROM rb_content.objects o WHERE q.plan->'digests' ? o.digest AND NOT rb_erasure.digest_referenced(p_deployment, q.ref, o.digest);
  GET DIAGNOSTICS n = ROW_COUNT;
  SELECT count(*) INTO m FROM rb_content.objects o WHERE q.plan->'digests' ? o.digest;
  v_detail := jsonb_build_object('retained_shared', m);
 ELSIF p_step='head' THEN
  -- The tombstone stays, with its hash commitment; the title (content-derived) is redacted at a new version, and a
  -- note's category (its type, content-derived too) becomes 'relaybrain:note-erased'.
  UPDATE rb_publication.heads SET title='',
   category=CASE WHEN (starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-')) THEN 'relaybrain:note-erased' ELSE category END,
   publication_version=publication_version+1
   WHERE deployment_id=p_deployment AND ref=q.ref AND tombstoned
   AND (title<>'' OR ((starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-')) AND category<>'relaybrain:note-erased'));
  GET DIAGNOSTICS n = ROW_COUNT;
  -- Baseline for record_compaction: every file that held the deleted rows.
  v_detail := jsonb_build_object('filenodes', rb_erasure.filenodes());
 END IF;
 PERFORM set_config('rb_erasure.request', '', true);
 -- The step's own xid: compaction waits until nothing at or before the newest of them holds the xmin horizon.
 v_detail := v_detail || jsonb_build_object('xid', pg_current_xact_id()::text);
 INSERT INTO rb_erasure.steps(deployment_id,request_id,step,affected,detail) VALUES(p_deployment,p_request,p_step,n,v_detail);
 RETURN n;
END $f$;

-- 0014's head guard, which lets the erasure's own head update change only the title: it may now also set a note head's
-- category to 'relaybrain:note-erased' (and nothing else).
CREATE OR REPLACE FUNCTION rb_erasure.head_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q_id uuid;
BEGIN
 SELECT q.id INTO q_id FROM rb_erasure.requests q WHERE q.deployment_id=OLD.deployment_id AND q.ref=OLD.ref AND q.closed_at IS NULL;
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

-- 0014's close with two more absence checks (no link row of the reference, no unredacted note row) and a note head's
-- category among the head's redactions.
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
  WHEN EXISTS(SELECT 1 FROM rb_lexical.entries WHERE deployment_id=p_deployment AND ref=q.ref) THEN 'lexical rows'
  WHEN EXISTS(SELECT 1 FROM rb_notes.links WHERE deployment_id=p_deployment AND from_ref=q.ref) THEN 'note links'
  WHEN EXISTS(SELECT 1 FROM rb_notes.notes WHERE deployment_id=p_deployment AND ref=q.ref AND note_type IS NOT NULL) THEN 'an unredacted note'
  WHEN EXISTS(SELECT 1 FROM rb_content.revisions WHERE deployment_id=p_deployment AND ref=q.ref) THEN 'revisions'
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

-- The executor reads the step order and the tables to compact from the database it runs against (0014 alone, or 0014
-- with this extension): EXECUTE for relaybrain_erasure (provision-notes.sql).
CREATE FUNCTION rb_erasure.path() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT jsonb_build_object('steps', to_jsonb(rb_erasure.step_order()),
  'affected_tables', (SELECT jsonb_agg(t::text ORDER BY o) FROM unnest(rb_erasure.affected_tables()) WITH ORDINALITY AS x(t,o))) $f$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_notes FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA rb_notes FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_erasure.path() FROM PUBLIC;
