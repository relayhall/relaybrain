-- PROPOSAL 0019_governor (default store design section 8.1 [C6], build row N4; notes design v1.2 section 4.1).
-- NOT REGISTERED, NOT APPLIED to any installed base. It proposes number 19 (not reserved in migrations.RESERVED: the runner's
-- live suite drills a synthetic next version); the migration needs its own owner ruling before it is registered (RelayBrain migrations go to the owner before merge).
-- The live suite (tests/test_governor_native_live.py) applies it, as the migration owner, to disposable databases only.
-- Review notes: README.md beside it.
--
-- What it adds: the Governor's native-target state in PostgreSQL, schema rb_governor:
-- * rb_governor.proposals: proposal METADATA only (ids, hashes, the relay-side target compartment id, the store
--   compartment, the audience digest, expiry, status). Never note content: the rendered bytes of an open proposal stay
--   in the Governor's process memory (RB-11 C.1), so a restart answers proposal_expired.
-- * rb_governor.jti: the write-assertion replay set (kept to exp+10 s, RB-11 C.3).
-- * rb_governor.ledger: the write ledger (kind 'write', schema 1), hash-chained per deployment, append-only for every
--   role; rows are appended only through rb_governor.append_event.
-- * rb_governor.store_compartment(): the store compartment id of an active personal or project compartment, or of the
--   fixed shared area, by stable id (the Governor's write login reads no authority table).
-- * rb_governor.note_head(): the read-back and the update's stored-note read for ONE note reference (the head, the note
--   row's owner, whether an erasure was ever opened for it), for the Governor's separate read login.
-- What it changes: nothing that exists (no ALTER, no CREATE OR REPLACE of another migration's function).
-- Authority is NOT here: who may write where is decided relay-side, from the lifecycle snapshot the relay holds,
-- shared_writers included (owner ruling E438(4)); this store holds no writer rule and the PG lifecycle record keeps its
-- 13 keys.
-- Like 0001-0018 this file grants nothing to a login; it only revokes PUBLIC (provision-governor.sql beside it grants).

DO $guard$
BEGIN
 IF to_regnamespace('rb_notes') IS NULL OR to_regclass('rb_erasure.requests') IS NULL THEN
  RAISE EXCEPTION '0019_governor needs 0017_notes and the erasure path of 0014' USING ERRCODE='55000';
 END IF;
 IF to_regnamespace('rb_governor') IS NOT NULL THEN
  RAISE EXCEPTION '0019_governor is already applied' USING ERRCODE='55000';
 END IF;
END
$guard$;

CREATE SCHEMA rb_governor;
REVOKE ALL ON SCHEMA rb_governor FROM PUBLIC;

CREATE TABLE rb_governor.proposals(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 id uuid NOT NULL,
 sub text NOT NULL CHECK(length(sub) BETWEEN 1 AND 256),
 account text NOT NULL CHECK(length(account) BETWEEN 1 AND 256),
 op text NOT NULL CHECK(op IN ('capture','update')),
 ref text NOT NULL CHECK(ref COLLATE "C" ~ '^note/[0-9a-f]{32}$'),
 ref_sha256 text NOT NULL CHECK(ref_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 content_sha256 text NOT NULL CHECK(content_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 byte_length integer NOT NULL CHECK(byte_length BETWEEN 1 AND 65536),
 note_type text NOT NULL CHECK(note_type COLLATE "C" ~ '^[a-z][a-z0-9-]{0,31}$'),
 title text NOT NULL CHECK(length(title) BETWEEN 1 AND 200),
 target_cid text NOT NULL CHECK(length(target_cid) BETWEEN 1 AND 128),
 target_kind text NOT NULL CHECK(target_kind IN ('personal','project','base')),
 store_compartment uuid NOT NULL,
 project text NULL CHECK(length(project) BETWEEN 1 AND 256),
 task text NULL CHECK(length(task) BETWEEN 1 AND 256),
 expected_revision text NOT NULL CHECK(expected_revision='absent' OR expected_revision COLLATE "C" ~ '^[0-9a-f]{64}$'),
 expected_version bigint NULL CHECK(expected_version>0),
 revision_of_ref text NULL CHECK(revision_of_ref COLLATE "C" ~ '^note/[0-9a-f]{32}$'),
 basis_json jsonb NOT NULL CHECK(jsonb_typeof(basis_json)='array'),
 digest text NOT NULL CHECK(digest COLLATE "C" ~ '^[0-9a-f]{64}$'),
 generation bigint NULL,
 created bigint NOT NULL,
 expires bigint NOT NULL CHECK(expires>created),
 status text NOT NULL DEFAULT 'open' CHECK(status IN ('open','committed','refused','unverified')),
 committed bigint NULL,
 result_json jsonb NULL,
 PRIMARY KEY(deployment_id,id),
 FOREIGN KEY(deployment_id,store_compartment) REFERENCES rb_authority.compartments(deployment_id,id),
 CONSTRAINT proposals_kind_shape CHECK((op='capture') = (expected_revision='absent' AND expected_version IS NULL AND revision_of_ref IS NULL)),
 CONSTRAINT proposals_update_ref CHECK(op='capture' OR revision_of_ref=ref),
 CONSTRAINT proposals_committed_shape CHECK(
  (status IN ('open','refused') AND committed IS NULL AND result_json IS NULL)
  OR (status='committed' AND committed IS NOT NULL AND result_json IS NOT NULL)
  OR (status='unverified' AND committed IS NOT NULL AND result_json IS NULL))
);
CREATE INDEX proposals_open ON rb_governor.proposals(deployment_id,account,expires) WHERE status='open';
CREATE INDEX proposals_committed ON rb_governor.proposals(deployment_id,account,committed) WHERE committed IS NOT NULL;
REVOKE ALL ON rb_governor.proposals FROM PUBLIC;

-- A proposal's identity never changes; its status only moves forward: open -> committed | refused | unverified,
-- committed -> unverified (a read-back that failed after the write). Never deleted: the rows are the audit of what was
-- proposed (metadata only).
CREATE FUNCTION rb_governor.proposal_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'proposals are never deleted' USING ERRCODE='23514';
 END IF;
 IF ROW(NEW.deployment_id,NEW.id,NEW.sub,NEW.account,NEW.op,NEW.ref,NEW.ref_sha256,NEW.content_sha256,NEW.byte_length,
        NEW.note_type,NEW.title,NEW.target_cid,NEW.target_kind,NEW.store_compartment,NEW.project,NEW.task,
        NEW.expected_revision,NEW.expected_version,NEW.revision_of_ref,NEW.basis_json,NEW.generation,NEW.created,NEW.expires)
    IS DISTINCT FROM
    ROW(OLD.deployment_id,OLD.id,OLD.sub,OLD.account,OLD.op,OLD.ref,OLD.ref_sha256,OLD.content_sha256,OLD.byte_length,
        OLD.note_type,OLD.title,OLD.target_cid,OLD.target_kind,OLD.store_compartment,OLD.project,OLD.task,
        OLD.expected_revision,OLD.expected_version,OLD.revision_of_ref,OLD.basis_json,OLD.generation,OLD.created,OLD.expires) THEN
  RAISE EXCEPTION 'immutable proposal identity' USING ERRCODE='23514';
 END IF;
 IF NEW.status IS DISTINCT FROM OLD.status AND NOT (
    (OLD.status='open' AND NEW.status IN ('committed','refused','unverified'))
    OR (OLD.status='committed' AND NEW.status='unverified')) THEN
  RAISE EXCEPTION 'a proposal status moves forward only' USING ERRCODE='23514';
 END IF;
 IF OLD.status<>'open' AND NEW.digest IS DISTINCT FROM OLD.digest THEN
  RAISE EXCEPTION 'a closed proposal keeps its digest' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER proposal_guard BEFORE UPDATE OR DELETE ON rb_governor.proposals
 FOR EACH ROW EXECUTE FUNCTION rb_governor.proposal_guard();

CREATE TABLE rb_governor.jti(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 jti text NOT NULL CHECK(length(jti) BETWEEN 1 AND 256),
 exp bigint NOT NULL,
 PRIMARY KEY(deployment_id,jti)
);
REVOKE ALL ON rb_governor.jti FROM PUBLIC;

-- The ledger: one hash chain per deployment. hash = sha256(prev_hash || body::text); the first row's prev_hash is 64
-- zeros. Appended only by rb_governor.append_event (SECURITY DEFINER, one writer at a time per deployment).
CREATE TABLE rb_governor.ledger(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 seq bigint NOT NULL CHECK(seq>0),
 at timestamptz NOT NULL DEFAULT clock_timestamp(),
 body jsonb NOT NULL CHECK(jsonb_typeof(body)='object' AND body->>'kind'='write' AND body->>'schema_version'='1'),
 prev_hash text NOT NULL CHECK(prev_hash COLLATE "C" ~ '^[0-9a-f]{64}$'),
 hash text NOT NULL CHECK(hash COLLATE "C" ~ '^[0-9a-f]{64}$'),
 PRIMARY KEY(deployment_id,seq)
);
REVOKE ALL ON rb_governor.ledger FROM PUBLIC;

CREATE FUNCTION rb_governor.ledger_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 RAISE EXCEPTION 'the write ledger and the proposals are append only' USING ERRCODE='23514';
END $f$;
CREATE TRIGGER ledger_append_only BEFORE UPDATE OR DELETE ON rb_governor.ledger
 FOR EACH ROW EXECUTE FUNCTION rb_governor.ledger_append_only();
CREATE TRIGGER ledger_no_truncate BEFORE TRUNCATE ON rb_governor.ledger
 FOR EACH STATEMENT EXECUTE FUNCTION rb_governor.ledger_append_only();
CREATE TRIGGER proposals_no_truncate BEFORE TRUNCATE ON rb_governor.proposals
 FOR EACH STATEMENT EXECUTE FUNCTION rb_governor.ledger_append_only();

CREATE FUNCTION rb_governor.append_event(p_deployment uuid, p_body jsonb) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE v_prev text; v_seq bigint; v_hash text;
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('rb_governor.ledger/'||p_deployment::text, 0));
 SELECT l.seq, l.hash INTO v_seq, v_prev FROM rb_governor.ledger l WHERE l.deployment_id=p_deployment
  ORDER BY l.seq DESC LIMIT 1;
 IF NOT FOUND THEN v_seq := 0; v_prev := repeat('0',64); END IF;
 v_hash := encode(sha256(convert_to(v_prev||p_body::text,'UTF8')),'hex');
 INSERT INTO rb_governor.ledger(deployment_id,seq,body,prev_hash,hash) VALUES(p_deployment,v_seq+1,p_body,v_prev,v_hash);
 RETURN v_hash;
END $f$;

-- The store compartment the Governor writes into, by the relay-side target's kind and stable id: an ACTIVE personal or
-- project compartment of the deployment, or the fixed shared area ('base', 'rb:shared'); NULL otherwise. Ids only.
CREATE FUNCTION rb_governor.store_compartment(p_deployment uuid, p_kind text, p_stable_id text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT c.id FROM rb_authority.compartments c
  WHERE c.deployment_id=p_deployment AND c.kind=p_kind AND c.stable_id=p_stable_id AND c.state='active'
  AND p_kind IN ('personal','project','base') AND (p_kind<>'base' OR p_stable_id='rb:shared') $f$;

-- One note reference, for the read-back and for an update's stored-note read: the head (its compartment's kind,
-- stable id and state, hash, length, version, tombstone, kind, category), the note row's owner, and whether an erasure
-- request was EVER opened for the reference (open or closed: such a note is never written again). A reference that
-- is not a note ref is refused; an unknown one answers no row.
CREATE FUNCTION rb_governor.note_head(p_deployment uuid, p_ref text)
RETURNS TABLE(compartment_kind text, compartment_stable_id text, compartment_state text, content_sha256 text,
              byte_length bigint, publication_version bigint, tombstoned boolean, kind text, category text,
              owner_account text, erasure_requested boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 IF p_ref IS NULL OR p_ref COLLATE "C" !~ '^note/[0-9a-f]{32}$' THEN
  RAISE EXCEPTION 'not a note reference' USING ERRCODE='22023';
 END IF;
 RETURN QUERY SELECT c.kind, c.stable_id, c.state, h.content_sha256, h.byte_length::bigint, h.publication_version,
   h.tombstoned, h.kind, h.category, n.owner_account,
   EXISTS(SELECT 1 FROM rb_erasure.requests q WHERE q.deployment_id=h.deployment_id AND q.ref=h.ref)
  FROM rb_publication.heads h
  JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
  LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref
  WHERE h.deployment_id=p_deployment AND h.ref=p_ref;
END $f$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_governor FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA rb_governor FROM PUBLIC;
