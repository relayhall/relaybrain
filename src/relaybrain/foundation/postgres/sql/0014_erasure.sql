-- PROPOSAL 0014_erasure (default store N2b). NOT REGISTERED, NOT APPLIED to any installed base.
--
-- The ratified default-store design (section 13, row N2b) names "an owner-ruled migration replacing the
-- delete-refusing triggers with one journalled erasure path". No owner ruling of this migration exists yet, so
-- this file is a proposal for that ruling: it is not in migrations.REGISTRY or sql/registry.json, has no schema
-- snapshot, and the migration runner refuses a database that carries it (tests/test_erasure_live.py). The live
-- erasure drill applies it, as the migration owner, to disposable databases only. Review notes: README.md beside it.
--
-- Shape (the proposal):
-- * rb_erasure.requests: one row per erasure, written FIRST (the journal); its plan records every key the
--   erasure removes. rb_erasure.steps: one row per completed step, in a fixed order. Both append-only (a request
--   row changes once, open -> closed with its receipt).
-- * The delete-refusing trigger functions of 0011/0012 (vector_artifacts, chunks, revisions) are REPLACED by
--   bodies that still refuse every UPDATE and every DELETE, except a DELETE of a row that the open request
--   named in this transaction's rb_erasure.request setting covers. New guards give rb_model.projections and
--   rb_content.objects the same rule (they had no delete trigger; no login holds DELETE on them) and refuse
--   TRUNCATE on all five tables. The rule holds for every role, the table owner included.
-- * While a request is open for a reference: no new revision, chunk, projection or lexical row for it, and its
--   head changes only by the erasure's own title redaction. The insert guard locks the head (FOR KEY SHARE) before
--   it looks for an open request and open locks it FOR UPDATE, so a writer is either in the plan or refused; every
--   database step and close re-derive the plan from the reference and refuse anything outside it.
-- * SECURITY DEFINER functions are the one path: open, run_step (the seven database steps), cas_candidates and
--   record_cas (the CAS file step, done by the executor), horizon and mark_horizon (nothing at or before the
--   deletes' xid is left: no running transaction id of ANY database of the cluster, prepared ones included, no
--   snapshot of this database, no replication slot; VACUUM FULL copies a deleted row that its own snapshot or an
--   older one can still see), record_compaction (checks that again and verifies that every relation the deletes
--   touched was rewritten after the horizon check), close (verifies absence, writes the receipt), mark_statistics
--   and record_statistics (the operator's statistics rewrite after close, journalled), state, open_requests.
--   EXECUTE on them goes to relaybrain_erasure only (provision-erasure.sql); no login gets DELETE on any table.
-- Like 0001-0013 this file grants nothing to a login; it only revokes PUBLIC.

CREATE SCHEMA rb_erasure;
REVOKE ALL ON SCHEMA rb_erasure FROM PUBLIC;

CREATE TABLE rb_erasure.requests(
 deployment_id uuid NOT NULL,
 id uuid NOT NULL,
 ref text NOT NULL CHECK(length(ref) BETWEEN 1 AND 512 AND ref COLLATE "C" ~ '^[ -;=?-_a-~]+$'),
 tombstone_version bigint NOT NULL CHECK(tombstone_version>0),
 plan jsonb NOT NULL CHECK(jsonb_typeof(plan)='object'),
 opened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 opened_by text NOT NULL DEFAULT session_user,
 closed_at timestamptz NULL,
 receipt jsonb NULL,
 PRIMARY KEY(deployment_id,id),
 FOREIGN KEY(deployment_id,ref) REFERENCES rb_publication.heads(deployment_id,ref),
 CONSTRAINT requests_closed_shape CHECK((closed_at IS NULL)=(receipt IS NULL))
);
CREATE UNIQUE INDEX requests_one_open ON rb_erasure.requests(deployment_id,ref) WHERE closed_at IS NULL;
REVOKE ALL ON rb_erasure.requests FROM PUBLIC;

CREATE TABLE rb_erasure.steps(
 deployment_id uuid NOT NULL,
 request_id uuid NOT NULL,
 step text NOT NULL CHECK(step IN ('lexical','projections','chunks','artifacts','revisions','objects','head','cas','compact','statistics')),
 affected bigint NOT NULL CHECK(affected>=0),
 detail jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(detail)='object'),
 done_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,request_id,step),
 FOREIGN KEY(deployment_id,request_id) REFERENCES rb_erasure.requests(deployment_id,id)
);
REVOKE ALL ON rb_erasure.steps FROM PUBLIC;

-- The xmin-horizon evidence: one row per check that found nothing at or before its xid, with every relation file it
-- guards at that moment. Phase 'compact' (the deletes' xid, the affected relations; record_compaction requires a
-- rewrite after the latest one) or 'statistics' (the compaction's statistics_xid, the statistics catalogs;
-- record_statistics likewise).
CREATE TABLE rb_erasure.horizons(
 deployment_id uuid NOT NULL,
 request_id uuid NOT NULL,
 seq bigint GENERATED ALWAYS AS IDENTITY,
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object'),
 filenodes jsonb NOT NULL CHECK(jsonb_typeof(filenodes)='object'),
 marked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,request_id,seq),
 FOREIGN KEY(deployment_id,request_id) REFERENCES rb_erasure.requests(deployment_id,id)
);
REVOKE ALL ON rb_erasure.horizons FROM PUBLIC;

-- The fixed step order; a step runs only after every earlier one is recorded.
CREATE FUNCTION rb_erasure.step_order() RETURNS text[] LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS
$f$ SELECT ARRAY['lexical','projections','chunks','artifacts','revisions','objects','head','cas','compact']::text[] $f$;

-- The relations an erasure deletes from or updates; their heap, TOAST and index files are what compaction rewrites.
CREATE FUNCTION rb_erasure.affected_tables() RETURNS regclass[] LANGUAGE sql STABLE SET search_path=pg_catalog AS
$f$ SELECT ARRAY['rb_lexical.entries','rb_model.projections','rb_model.chunks','rb_model.vector_artifacts',
  'rb_content.revisions','rb_content.objects','rb_publication.heads']::regclass[] $f$;

-- Every relation file holding rows of the given tables: the tables, their TOAST tables and all their indexes
-- (the per-generation HNSW indexes included), as {oid: filenode}. Keyed by oid: a rewrite keeps the oid and
-- replaces the file, and an oid is checked without a name lookup (the owner has no USAGE on pg_toast).
CREATE FUNCTION rb_erasure.relation_files(p_tables regclass[]) RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 WITH t AS (SELECT unnest(p_tables)::oid AS oid),
 rels AS (SELECT oid FROM t
   UNION SELECT c.reltoastrelid FROM pg_class c JOIN t ON t.oid=c.oid WHERE c.reltoastrelid<>0
   UNION SELECT i.indexrelid FROM pg_index i JOIN t ON t.oid=i.indrelid
   UNION SELECT i.indexrelid FROM pg_index i JOIN pg_class c ON c.reltoastrelid=i.indrelid JOIN t ON t.oid=c.oid)
 SELECT jsonb_object_agg(rels.oid::text, pg_relation_filenode(rels.oid)::text) FROM rels $f$;

CREATE FUNCTION rb_erasure.filenodes() RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS
$f$ SELECT rb_erasure.relation_files(rb_erasure.affected_tables()) $f$;

-- The catalogs that hold sampled column values (the planner-statistics residual) and their files.
CREATE FUNCTION rb_erasure.statistics_files() RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS
$f$ SELECT rb_erasure.relation_files(ARRAY['pg_catalog.pg_statistic','pg_catalog.pg_statistic_ext_data']::regclass[]) $f$;

-- The request this transaction's erasure step acts for: rb_erasure.request = '<deployment>/<request>', set
-- transaction-locally by run_step only. Anything else (unset, empty, malformed, another deployment) is NULL.
CREATE FUNCTION rb_erasure.current_request(p_deployment uuid) RETURNS uuid LANGUAGE plpgsql STABLE SET search_path=pg_catalog AS $f$
DECLARE s text := coalesce(current_setting('rb_erasure.request', true), '');
BEGIN
 IF s !~ '^[0-9a-f-]{36}/[0-9a-f-]{36}$' OR split_part(s,'/',1)<>p_deployment::text THEN RETURN NULL; END IF;
 RETURN split_part(s,'/',2)::uuid;
EXCEPTION WHEN invalid_text_representation THEN RETURN NULL;
END $f$;

-- The open request of this transaction's step, if it covers (deployment, ref).
CREATE FUNCTION rb_erasure.covers_ref(p_deployment uuid, p_ref text) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT EXISTS(SELECT 1 FROM rb_erasure.requests q WHERE q.deployment_id=p_deployment AND q.id=rb_erasure.current_request(p_deployment)
  AND q.closed_at IS NULL AND q.ref=p_ref) $f$;

CREATE FUNCTION rb_erasure.covers_revision(p_deployment uuid, p_revision uuid) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT EXISTS(SELECT 1 FROM rb_content.revisions r WHERE r.deployment_id=p_deployment AND r.id=p_revision
  AND rb_erasure.covers_ref(p_deployment, r.ref)) $f$;

CREATE FUNCTION rb_erasure.covers_artifact(p_deployment uuid, p_fingerprint text, p_input text) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT EXISTS(SELECT 1 FROM rb_erasure.requests q, jsonb_array_elements(q.plan->'artifacts') a
  WHERE q.deployment_id=p_deployment AND q.id=rb_erasure.current_request(p_deployment) AND q.closed_at IS NULL
  AND a->>0=p_fingerprint AND a->>1=p_input) $f$;

-- objects has no deployment column: the setting names the deployment, the plan the digest.
CREATE FUNCTION rb_erasure.covers_digest(p_digest text) RETURNS boolean LANGUAGE plpgsql STABLE SET search_path=pg_catalog AS $f$
DECLARE s text := coalesce(current_setting('rb_erasure.request', true), '');
BEGIN
 IF s !~ '^[0-9a-f-]{36}/[0-9a-f-]{36}$' THEN RETURN false; END IF;
 RETURN EXISTS(SELECT 1 FROM rb_erasure.requests q WHERE q.deployment_id=split_part(s,'/',1)::uuid AND q.id=split_part(s,'/',2)::uuid
  AND q.closed_at IS NULL AND q.plan->'digests' ? p_digest);
EXCEPTION WHEN invalid_text_representation THEN RETURN false;
END $f$;

-- A digest is still referenced when any remaining row other than (deployment, ref)'s own head needs its bytes.
CREATE FUNCTION rb_erasure.digest_referenced(p_deployment uuid, p_ref text, p_digest text) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT EXISTS(SELECT 1 FROM rb_content.revisions r WHERE r.content_sha256=p_digest)
  OR EXISTS(SELECT 1 FROM rb_model.vector_artifacts a WHERE a.vector_blob_hash=p_digest)
  OR EXISTS(SELECT 1 FROM rb_lexical.entries e WHERE e.content_sha256=p_digest)
  OR EXISTS(SELECT 1 FROM rb_publication.heads h WHERE h.content_sha256=p_digest AND NOT (h.deployment_id=p_deployment AND h.ref=p_ref)) $f$;

-- Every key the store holds for (deployment, ref) that an erasure removes: open's plan, and the check that the plan
-- is still complete (a key outside it would be deleted by reference while its bytes stayed behind).
CREATE FUNCTION rb_erasure.plan_of(p_deployment uuid, p_ref text) RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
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
        WHERE r.deployment_id=p_deployment AND r.ref=p_ref) x), '[]'::jsonb)) $f$;

CREATE FUNCTION rb_erasure.require_plan_complete(p_deployment uuid, p_ref text, p_plan jsonb) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE cur jsonb := rb_erasure.plan_of(p_deployment, p_ref); k text;
BEGIN
 FOREACH k IN ARRAY ARRAY['revisions','artifacts','digests'] LOOP
  IF NOT ((p_plan->k) @> (cur->k)) THEN
   RAISE EXCEPTION 'erasure refused: % of the reference outside the erasure plan exist', k USING ERRCODE='55000';
  END IF;
 END LOOP;
END $f$;

-- The deletes' xid: the newest transaction of the seven database steps (each records its own xid).
CREATE FUNCTION rb_erasure.deletes_xid(p_deployment uuid, p_request uuid) RETURNS xid8 LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT CASE WHEN count(*)=7 THEN max((s.detail->>'xid')::xid8) END FROM rb_erasure.steps s
  WHERE s.deployment_id=p_deployment AND s.request_id=p_request
  AND s.step IN ('lexical','projections','chunks','artifacts','revisions','objects','head') $f$;

-- What still holds the xmin horizon at or before p_xid. A deleted row that VACUUM FULL copies into the new file is one
-- whose deleting xid the rewrite's own snapshot, or a holder it must respect, may still not see as committed:
-- * a RUNNING TRANSACTION ID at or before p_xid in ANY database of the cluster (a session's xid, even READ COMMITTED
--   with no snapshot left, or a prepared transaction's): every new snapshot of this database lists it as running,
--   the rewrite's own included, so the rewrite keeps the deleted rows. The authority is this transaction's own
--   snapshot: its xmin is the oldest xid still running anywhere in the cluster, prepared transactions included
--   (pg_current_snapshot reads the process array; pg_stat_activity is a statistics view that can lag). While it is
--   at or before p_xid, one 'running_transactions' entry blocks, and the sessions and prepared transactions of
--   EVERY database holding such an xid are named beside it;
-- * a SNAPSHOT of this database (backend_xmin) at or before p_xid, also without an xid (walsenders, which have no
--   database and carry a standby's feedback xmin, included); a snapshot of another database without an xid does not
--   hold this database's horizon;
-- * a replication slot by xmin or catalog_xmin.
-- The calling session itself is left out (its snapshot is newer than the deletes).
CREATE FUNCTION rb_erasure.horizon_blockers(p_xid xid8) RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 WITH t AS (SELECT age(xid(p_xid)) AS a, pg_snapshot_xmin(pg_current_snapshot()) AS snapshot_xmin,
     pg_snapshot_xmin(pg_current_snapshot())<=p_xid AS running,
     (SELECT d.oid FROM pg_database d WHERE d.datname=current_database()) AS db),
 running_xids AS (SELECT jsonb_build_object('source','running_transactions','snapshot_xmin',t.snapshot_xmin::text,'xid',p_xid::text) AS o
   FROM t WHERE t.running),
 sessions AS (SELECT jsonb_build_object('source','session','pid',s.pid,'backend_type',s.backend_type,'database',s.datname,
     'xmin',s.backend_xmin::text,'xid',s.backend_xid::text) AS o
   FROM pg_stat_activity s, t
   WHERE s.pid<>pg_backend_pid()
    AND (((s.datid IS NULL OR s.datid=t.db) AND s.backend_xmin IS NOT NULL AND age(s.backend_xmin)>=t.a)
     OR (t.running AND s.backend_xid IS NOT NULL AND age(s.backend_xid)>=t.a))),
 slots AS (SELECT jsonb_build_object('source','replication_slot','slot',r.slot_name,'xmin',r.xmin::text,'catalog_xmin',r.catalog_xmin::text) AS o
   FROM pg_replication_slots r, t
   WHERE (r.xmin IS NOT NULL AND age(r.xmin)>=t.a) OR (r.catalog_xmin IS NOT NULL AND age(r.catalog_xmin)>=t.a)),
 prepared AS (SELECT jsonb_build_object('source','prepared_transaction','xid',p.transaction::text,'database',p.database) AS o
   FROM pg_prepared_xacts p, t
   WHERE t.running AND age(p.transaction)>=t.a)
 SELECT coalesce(jsonb_agg(b.o), '[]'::jsonb) FROM (SELECT o FROM running_xids UNION ALL SELECT o FROM sessions UNION ALL SELECT o FROM slots
   UNION ALL SELECT o FROM prepared) b $f$;

-- ---- The delete-refusing trigger functions, replaced: same triggers, same messages, one exception ----------------
CREATE OR REPLACE FUNCTION rb_content.immutable_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' AND rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) THEN RETURN OLD; END IF;
 RAISE EXCEPTION 'revisions are append only' USING ERRCODE='23514';
END $f$;
CREATE OR REPLACE FUNCTION rb_model.immutable_chunk() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' AND rb_erasure.covers_revision(OLD.deployment_id, OLD.revision_id) THEN RETURN OLD; END IF;
 RAISE EXCEPTION 'chunks are immutable' USING ERRCODE='23514';
END $f$;
CREATE OR REPLACE FUNCTION rb_model.immutable_artifact() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' AND rb_erasure.covers_artifact(OLD.deployment_id, OLD.embedding_fingerprint, OLD.input_hash) THEN RETURN OLD; END IF;
 RAISE EXCEPTION 'vector artifacts are immutable' USING ERRCODE='23514';
END $f$;
-- projections (0013) and objects (0009) had no delete trigger; they get the same rule.
CREATE FUNCTION rb_erasure.projection_delete_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF rb_erasure.covers_revision(OLD.deployment_id, OLD.revision_id) THEN RETURN OLD; END IF;
 RAISE EXCEPTION 'projections are deleted only by the erasure path' USING ERRCODE='23514';
END $f$;
CREATE TRIGGER projection_erasure_guard BEFORE DELETE ON rb_model.projections
 FOR EACH ROW EXECUTE FUNCTION rb_erasure.projection_delete_guard();
CREATE FUNCTION rb_erasure.object_delete_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF rb_erasure.covers_digest(OLD.digest) THEN RETURN OLD; END IF;
 RAISE EXCEPTION 'content commitments are deleted only by the erasure path' USING ERRCODE='23514';
END $f$;
CREATE TRIGGER object_erasure_guard BEFORE DELETE ON rb_content.objects
 FOR EACH ROW EXECUTE FUNCTION rb_erasure.object_delete_guard();
CREATE FUNCTION rb_erasure.no_truncate() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN RAISE EXCEPTION '% is never truncated', TG_TABLE_NAME USING ERRCODE='23514'; END $f$;
CREATE TRIGGER revision_no_truncate BEFORE TRUNCATE ON rb_content.revisions FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();
CREATE TRIGGER object_no_truncate BEFORE TRUNCATE ON rb_content.objects FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();
CREATE TRIGGER chunk_no_truncate BEFORE TRUNCATE ON rb_model.chunks FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();
CREATE TRIGGER artifact_no_truncate BEFORE TRUNCATE ON rb_model.vector_artifacts FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();
CREATE TRIGGER projection_no_truncate BEFORE TRUNCATE ON rb_model.projections FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();

-- ---- While a request is open: no new rows for its reference, and its head changes only by the title redaction ----
-- SECURITY DEFINER so the inserting login (the ingest worker) needs no privilege on rb_erasure.
CREATE FUNCTION rb_erasure.insert_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE v_ref text;
BEGIN
 IF TG_TABLE_NAME IN ('revisions','entries') THEN
  v_ref := NEW.ref;
 ELSE
  SELECT r.ref INTO v_ref FROM rb_content.revisions r WHERE r.deployment_id=NEW.deployment_id AND r.id=NEW.revision_id;
 END IF;
 -- The head lock first: it waits for an open() still in progress (FOR UPDATE), and the check below then reads the
 -- committed journal (READ COMMITTED, the store writers' level), so a writer is in the plan or refused.
 PERFORM 1 FROM rb_publication.heads h WHERE h.deployment_id=NEW.deployment_id AND h.ref=v_ref FOR KEY SHARE;
 IF v_ref IS NOT NULL AND EXISTS(SELECT 1 FROM rb_erasure.requests q
   WHERE q.deployment_id=NEW.deployment_id AND q.ref=v_ref AND q.closed_at IS NULL) THEN
  RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER revision_erasure_insert_guard BEFORE INSERT ON rb_content.revisions FOR EACH ROW EXECUTE FUNCTION rb_erasure.insert_guard();
CREATE TRIGGER chunk_erasure_insert_guard BEFORE INSERT ON rb_model.chunks FOR EACH ROW EXECUTE FUNCTION rb_erasure.insert_guard();
CREATE TRIGGER projection_erasure_insert_guard BEFORE INSERT ON rb_model.projections FOR EACH ROW EXECUTE FUNCTION rb_erasure.insert_guard();
CREATE TRIGGER entry_erasure_insert_guard BEFORE INSERT ON rb_lexical.entries FOR EACH ROW EXECUTE FUNCTION rb_erasure.insert_guard();

CREATE FUNCTION rb_erasure.head_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q_id uuid;
BEGIN
 SELECT q.id INTO q_id FROM rb_erasure.requests q WHERE q.deployment_id=OLD.deployment_id AND q.ref=OLD.ref AND q.closed_at IS NULL;
 IF NOT FOUND THEN RETURN NEW; END IF;
 IF rb_erasure.current_request(OLD.deployment_id) IS DISTINCT FROM q_id OR NOT NEW.tombstoned OR NEW.title<>''
   OR ROW(NEW.compartment_id,NEW.content_sha256,NEW.byte_length,NEW.kind,NEW.category)
      IS DISTINCT FROM ROW(OLD.compartment_id,OLD.content_sha256,OLD.byte_length,OLD.kind,OLD.category) THEN
  RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER erasure_head_guard BEFORE UPDATE ON rb_publication.heads FOR EACH ROW EXECUTE FUNCTION rb_erasure.head_guard();

-- ---- The journal is append-only: a request closes once, steps never change ------------------------------------------
CREATE FUNCTION rb_erasure.journal_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_TABLE_NAME='requests' AND TG_OP='UPDATE' THEN
  IF OLD.closed_at IS NULL AND NEW.closed_at IS NOT NULL
    AND ROW(NEW.deployment_id,NEW.id,NEW.ref,NEW.tombstone_version,NEW.plan,NEW.opened_at,NEW.opened_by)
        IS NOT DISTINCT FROM ROW(OLD.deployment_id,OLD.id,OLD.ref,OLD.tombstone_version,OLD.plan,OLD.opened_at,OLD.opened_by) THEN
   RETURN NEW;
  END IF;
 END IF;
 RAISE EXCEPTION 'the erasure journal is append only' USING ERRCODE='23514';
END $f$;
CREATE TRIGGER request_journal_guard BEFORE UPDATE OR DELETE ON rb_erasure.requests FOR EACH ROW EXECUTE FUNCTION rb_erasure.journal_guard();
CREATE TRIGGER step_journal_guard BEFORE UPDATE OR DELETE ON rb_erasure.steps FOR EACH ROW EXECUTE FUNCTION rb_erasure.journal_guard();
CREATE TRIGGER horizon_journal_guard BEFORE UPDATE OR DELETE ON rb_erasure.horizons FOR EACH ROW EXECUTE FUNCTION rb_erasure.journal_guard();
CREATE TRIGGER request_no_truncate BEFORE TRUNCATE ON rb_erasure.requests FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();
CREATE TRIGGER step_no_truncate BEFORE TRUNCATE ON rb_erasure.steps FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();
CREATE TRIGGER horizon_no_truncate BEFORE TRUNCATE ON rb_erasure.horizons FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();

-- ---- The erasure path (SECURITY DEFINER; EXECUTE for relaybrain_erasure only, provision-erasure.sql) ----------------
CREATE FUNCTION rb_erasure.lock_request(p_deployment uuid, p_request uuid) RETURNS rb_erasure.requests
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests;
BEGIN
 SELECT * INTO q FROM rb_erasure.requests WHERE deployment_id=p_deployment AND id=p_request FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'unknown erasure request' USING ERRCODE='22023'; END IF;
 IF q.closed_at IS NOT NULL THEN RAISE EXCEPTION 'erasure request already closed' USING ERRCODE='55000'; END IF;
 RETURN q;
END $f$;

CREATE FUNCTION rb_erasure.require_previous(p_deployment uuid, p_request uuid, p_step text) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE pos integer := array_position(rb_erasure.step_order(), p_step); missing text;
BEGIN
 IF pos IS NULL THEN RAISE EXCEPTION 'unknown erasure step %', p_step USING ERRCODE='22023'; END IF;
 SELECT s INTO missing FROM unnest((rb_erasure.step_order())[1:pos-1]) WITH ORDINALITY AS o(s,n)
  WHERE NOT EXISTS(SELECT 1 FROM rb_erasure.steps x WHERE x.deployment_id=p_deployment AND x.request_id=p_request AND x.step=o.s)
  ORDER BY n LIMIT 1;
 IF missing IS NOT NULL THEN RAISE EXCEPTION 'erasure step % before %', p_step, missing USING ERRCODE='55000'; END IF;
END $f$;

-- Open (idempotent per request id): the head must be tombstoned; the plan lists every key the erasure removes.
CREATE FUNCTION rb_erasure.open(p_deployment uuid, p_request uuid, p_ref text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE h record; q rb_erasure.requests; v_plan jsonb; other uuid;
BEGIN
 IF p_deployment IS NULL OR p_request IS NULL OR p_ref IS NULL THEN RAISE EXCEPTION 'erasure request shape' USING ERRCODE='22023'; END IF;
 SELECT * INTO q FROM rb_erasure.requests WHERE deployment_id=p_deployment AND id=p_request;
 IF FOUND THEN
  IF q.ref<>p_ref THEN RAISE EXCEPTION 'erasure request id already used for another reference' USING ERRCODE='23505'; END IF;
  RETURN q.plan;
 END IF;
 SELECT id INTO other FROM rb_erasure.requests WHERE deployment_id=p_deployment AND ref=p_ref AND closed_at IS NULL;
 IF FOUND THEN RAISE EXCEPTION 'an erasure is already open for this reference: %', other USING ERRCODE='55006'; END IF;
 SELECT * INTO h FROM rb_publication.heads WHERE deployment_id=p_deployment AND ref=p_ref FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'unknown reference' USING ERRCODE='22023'; END IF;
 IF NOT h.tombstoned THEN RAISE EXCEPTION 'erasure needs a tombstoned head' USING ERRCODE='55000'; END IF;
 v_plan := rb_erasure.plan_of(p_deployment, p_ref);
 INSERT INTO rb_erasure.requests(deployment_id,id,ref,tombstone_version,plan) VALUES(p_deployment,p_request,p_ref,h.publication_version,v_plan);
 RETURN v_plan;
END $f$;

-- One database step, recorded in the same transaction as its deletes; a recorded step returns its recorded count.
CREATE FUNCTION rb_erasure.run_step(p_deployment uuid, p_request uuid, p_step text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests; n bigint := 0; m bigint := 0; done bigint; v_detail jsonb := '{}'::jsonb;
BEGIN
 IF p_step IS NULL OR p_step NOT IN ('lexical','projections','chunks','artifacts','revisions','objects','head') THEN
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
 ELSIF p_step='revisions' THEN
  DELETE FROM rb_content.revisions WHERE deployment_id=p_deployment AND ref=q.ref;
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='objects' THEN
  DELETE FROM rb_content.objects o WHERE q.plan->'digests' ? o.digest AND NOT rb_erasure.digest_referenced(p_deployment, q.ref, o.digest);
  GET DIAGNOSTICS n = ROW_COUNT;
  SELECT count(*) INTO m FROM rb_content.objects o WHERE q.plan->'digests' ? o.digest;
  v_detail := jsonb_build_object('retained_shared', m);
 ELSIF p_step='head' THEN
  -- The tombstone stays, with its hash commitment; the title (content-derived) is redacted at a new version.
  UPDATE rb_publication.heads SET title='', publication_version=publication_version+1
   WHERE deployment_id=p_deployment AND ref=q.ref AND tombstoned AND title<>'';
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

-- The CAS file step is done by the executor (files are not transactional): it reads the candidates, holds the
-- per-digest advisory lock the CAS writer must also take, removes every unreferenced file, then records.
CREATE FUNCTION rb_erasure.cas_candidates(p_deployment uuid, p_request uuid) RETURNS TABLE(digest text, referenced boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests;
BEGIN
 q := rb_erasure.lock_request(p_deployment, p_request);
 PERFORM rb_erasure.require_previous(p_deployment, p_request, 'cas');
 RETURN QUERY SELECT d, rb_erasure.digest_referenced(p_deployment, q.ref, d)
  FROM jsonb_array_elements_text(q.plan->'digests') d ORDER BY d;
END $f$;

CREATE FUNCTION rb_erasure.record_cas(p_deployment uuid, p_request uuid, p_erased text[], p_retained text[]) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests; done bigint; planned text[]; bad text;
BEGIN
 q := rb_erasure.lock_request(p_deployment, p_request);
 SELECT affected INTO done FROM rb_erasure.steps WHERE deployment_id=p_deployment AND request_id=p_request AND step='cas';
 IF FOUND THEN RETURN done; END IF;
 PERFORM rb_erasure.require_previous(p_deployment, p_request, 'cas');
 SELECT array_agg(d ORDER BY d) INTO planned FROM jsonb_array_elements_text(q.plan->'digests') d;
 IF p_erased IS NULL OR p_retained IS NULL
   OR (SELECT array_agg(d ORDER BY d) FROM unnest(p_erased || p_retained) d) IS DISTINCT FROM planned THEN
  RAISE EXCEPTION 'the CAS step must account for every planned digest exactly once' USING ERRCODE='22023';
 END IF;
 SELECT d INTO bad FROM unnest(p_erased) d WHERE rb_erasure.digest_referenced(p_deployment, q.ref, d) LIMIT 1;
 IF bad IS NOT NULL THEN RAISE EXCEPTION 'a still referenced digest cannot be erased: %', bad USING ERRCODE='55000'; END IF;
 SELECT d INTO bad FROM unnest(p_retained) d WHERE NOT rb_erasure.digest_referenced(p_deployment, q.ref, d) LIMIT 1;
 IF bad IS NOT NULL THEN RAISE EXCEPTION 'an unreferenced digest must be erased: %', bad USING ERRCODE='55000'; END IF;
 INSERT INTO rb_erasure.steps(deployment_id,request_id,step,affected,detail)
  VALUES(p_deployment,p_request,'cas',cardinality(p_erased),jsonb_build_object('retained_shared',cardinality(p_retained)));
 RETURN cardinality(p_erased);
END $f$;

-- The horizon a rewrite needs: before compaction, the deletes' xid; once compaction is recorded, the xid of that
-- record (every statistics row the compaction's ANALYZE superseded was superseded before it), for the operator's
-- statistics rewrite (docs/erasure.md section 4). Read-only; the executor polls it before every VACUUM FULL.
CREATE FUNCTION rb_erasure.horizon(p_deployment uuid, p_request uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests; v_xid xid8; v_phase text := 'statistics'; b jsonb;
BEGIN
 SELECT * INTO q FROM rb_erasure.requests WHERE deployment_id=p_deployment AND id=p_request;
 IF NOT FOUND THEN RAISE EXCEPTION 'unknown erasure request' USING ERRCODE='22023'; END IF;
 SELECT (detail->>'statistics_xid')::xid8 INTO v_xid FROM rb_erasure.steps
  WHERE deployment_id=p_deployment AND request_id=p_request AND step='compact';
 IF v_xid IS NULL THEN
  v_phase := 'compact';
  v_xid := rb_erasure.deletes_xid(p_deployment, p_request);
 END IF;
 IF v_xid IS NULL THEN RAISE EXCEPTION 'erasure horizon before the deletes' USING ERRCODE='55000'; END IF;
 b := rb_erasure.horizon_blockers(v_xid);
 RETURN jsonb_build_object('phase', v_phase, 'xid', v_xid::text, 'clear', jsonb_array_length(b)=0, 'blockers', b);
END $f$;

-- The database's own horizon check before the rewrite: refuses while anything at or before the deletes' xid is
-- left, else records the evidence and every affected relation's file at this moment.
CREATE FUNCTION rb_erasure.mark_horizon(p_deployment uuid, p_request uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests; done jsonb; v_xid xid8; b jsonb; v_evidence jsonb;
BEGIN
 q := rb_erasure.lock_request(p_deployment, p_request);
 SELECT detail INTO done FROM rb_erasure.steps WHERE deployment_id=p_deployment AND request_id=p_request AND step='compact';
 IF FOUND THEN RETURN done->'horizon'; END IF;
 PERFORM rb_erasure.require_previous(p_deployment, p_request, 'compact');
 v_xid := rb_erasure.deletes_xid(p_deployment, p_request);
 b := rb_erasure.horizon_blockers(v_xid);
 IF jsonb_array_length(b)>0 THEN
  RAISE EXCEPTION 'compaction refused: % snapshot(s) or transaction(s) older than the erasure deletes (xid %) are open: %',
   jsonb_array_length(b), v_xid, b USING ERRCODE='55000';
 END IF;
 v_evidence := jsonb_build_object('phase', 'compact', 'xid', v_xid::text, 'checked_at', clock_timestamp(), 'blockers', 0,
  'snapshot_xmin', pg_snapshot_xmin(pg_current_snapshot())::text,
  'sessions_checked', (SELECT count(*) FROM pg_stat_activity s WHERE s.pid<>pg_backend_pid()),
  'slots_checked', (SELECT count(*) FROM pg_replication_slots),
  'prepared_checked', (SELECT count(*) FROM pg_prepared_xacts p));
 INSERT INTO rb_erasure.horizons(deployment_id,request_id,evidence,filenodes) VALUES(p_deployment,p_request,v_evidence,rb_erasure.filenodes());
 RETURN v_evidence;
END $f$;

-- Compaction (VACUUM FULL by the table owner; it cannot run in a function) is verified, not trusted: the horizon must
-- still be clear, and every file that existed at the end of the deletes must have been replaced by a rewrite AFTER
-- the latest horizon mark (a rewrite while an older snapshot is open copies the deleted rows into the new file).
CREATE FUNCTION rb_erasure.record_compaction(p_deployment uuid, p_request uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests; base jsonb; done jsonb; k text; v text; lsn text; m rb_erasure.horizons; b jsonb;
BEGIN
 q := rb_erasure.lock_request(p_deployment, p_request);
 SELECT detail INTO done FROM rb_erasure.steps WHERE deployment_id=p_deployment AND request_id=p_request AND step='compact';
 IF FOUND THEN RETURN done->>'lsn'; END IF;
 PERFORM rb_erasure.require_previous(p_deployment, p_request, 'compact');
 SELECT * INTO m FROM rb_erasure.horizons WHERE deployment_id=p_deployment AND request_id=p_request AND evidence->>'phase'='compact'
  ORDER BY seq DESC LIMIT 1;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'compaction refused: no horizon check passed before the rewrite' USING ERRCODE='55000';
 END IF;
 -- Again after the rewrite: anything at or before the deletes' xid still running or holding a snapshot now was there
 -- during the rewrite too (an xid at or before them was assigned before the mark), so the rewrite may have kept rows.
 b := rb_erasure.horizon_blockers(rb_erasure.deletes_xid(p_deployment, p_request));
 IF jsonb_array_length(b)>0 THEN
  RAISE EXCEPTION 'compaction refused: % snapshot(s) or transaction(s) older than the erasure deletes are open after the rewrite: %',
   jsonb_array_length(b), b USING ERRCODE='55000';
 END IF;
 SELECT detail->'filenodes' INTO base FROM rb_erasure.steps WHERE deployment_id=p_deployment AND request_id=p_request AND step='head';
 FOR k, v IN SELECT * FROM jsonb_each_text(base) LOOP
  IF NOT (m.filenodes ? k) OR pg_relation_filenode(k::oid)::text = m.filenodes->>k THEN
   RAISE EXCEPTION 'relation % was not rewritten after the horizon passed the erasure deletes', k::oid::regclass USING ERRCODE='55000';
  END IF;
 END LOOP;
 lsn := pg_current_wal_lsn()::text;
 INSERT INTO rb_erasure.steps(deployment_id,request_id,step,affected,detail)
  VALUES(p_deployment,p_request,'compact',(SELECT count(*) FROM jsonb_object_keys(base)),
   jsonb_build_object('lsn',lsn,'horizon',m.evidence,'statistics_xid',pg_current_xact_id()::text));
 RETURN lsn;
END $f$;

-- Close: every step recorded, nothing of the reference left but its tombstone; writes and returns the receipt.
CREATE FUNCTION rb_erasure.close(p_deployment uuid, p_request uuid, p_policy jsonb) RETURNS jsonb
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
  WHEN NOT EXISTS(SELECT 1 FROM rb_publication.heads WHERE deployment_id=p_deployment AND ref=q.ref AND tombstoned AND title='') THEN 'an unredacted head'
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

-- ---- The operator's statistics rewrite, journalled (residual 4 of the receipt) -------------------------------------
-- After close: mark_statistics checks that nothing at or before the compaction's statistics_xid holds the horizon and
-- records the statistics catalogs' files at that moment; the operator (database owner or superuser) then runs
-- VACUUM (FULL) on both catalogs; record_statistics verifies that every one of those files was replaced after the
-- check and writes the request's 'statistics' row, the receipt's addendum (the receipt itself is final; state() lists
-- the addendum after the steps).
CREATE FUNCTION rb_erasure.closed_request(p_deployment uuid, p_request uuid) RETURNS rb_erasure.requests
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests;
BEGIN
 SELECT * INTO q FROM rb_erasure.requests WHERE deployment_id=p_deployment AND id=p_request FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'unknown erasure request' USING ERRCODE='22023'; END IF;
 IF q.closed_at IS NULL THEN RAISE EXCEPTION 'statistics rewrite before the erasure is closed' USING ERRCODE='55000'; END IF;
 RETURN q;
END $f$;

CREATE FUNCTION rb_erasure.mark_statistics(p_deployment uuid, p_request uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests; done jsonb; v_xid xid8; b jsonb; v_evidence jsonb;
BEGIN
 q := rb_erasure.closed_request(p_deployment, p_request);
 SELECT detail INTO done FROM rb_erasure.steps WHERE deployment_id=p_deployment AND request_id=p_request AND step='statistics';
 IF FOUND THEN RETURN done->'horizon'; END IF;
 SELECT (detail->>'statistics_xid')::xid8 INTO v_xid FROM rb_erasure.steps
  WHERE deployment_id=p_deployment AND request_id=p_request AND step='compact';
 b := rb_erasure.horizon_blockers(v_xid);
 IF jsonb_array_length(b)>0 THEN
  RAISE EXCEPTION 'statistics rewrite refused: % snapshot(s) or transaction(s) older than the compaction (xid %) are open: %',
   jsonb_array_length(b), v_xid, b USING ERRCODE='55000';
 END IF;
 v_evidence := jsonb_build_object('phase', 'statistics', 'xid', v_xid::text, 'checked_at', clock_timestamp(), 'blockers', 0,
  'snapshot_xmin', pg_snapshot_xmin(pg_current_snapshot())::text);
 INSERT INTO rb_erasure.horizons(deployment_id,request_id,evidence,filenodes)
  VALUES(p_deployment,p_request,v_evidence,rb_erasure.statistics_files());
 RETURN v_evidence;
END $f$;

CREATE FUNCTION rb_erasure.record_statistics(p_deployment uuid, p_request uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests; done jsonb; m rb_erasure.horizons; k text; v text; b jsonb; v_detail jsonb;
BEGIN
 q := rb_erasure.closed_request(p_deployment, p_request);
 SELECT detail INTO done FROM rb_erasure.steps WHERE deployment_id=p_deployment AND request_id=p_request AND step='statistics';
 IF FOUND THEN RETURN done; END IF;
 SELECT * INTO m FROM rb_erasure.horizons WHERE deployment_id=p_deployment AND request_id=p_request AND evidence->>'phase'='statistics'
  ORDER BY seq DESC LIMIT 1;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'statistics rewrite refused: no horizon check passed before the rewrite' USING ERRCODE='55000';
 END IF;
 b := rb_erasure.horizon_blockers((m.evidence->>'xid')::xid8);
 IF jsonb_array_length(b)>0 THEN
  RAISE EXCEPTION 'statistics rewrite refused: % snapshot(s) or transaction(s) older than the compaction are open after the rewrite: %',
   jsonb_array_length(b), b USING ERRCODE='55000';
 END IF;
 FOR k, v IN SELECT * FROM jsonb_each_text(m.filenodes) LOOP
  IF pg_relation_filenode(k::oid)::text = v THEN
   RAISE EXCEPTION 'statistics catalog file % was not rewritten after the horizon check', k::oid::regclass USING ERRCODE='55000';
  END IF;
 END LOOP;
 v_detail := jsonb_build_object('phase', 'statistics', 'xid', m.evidence->>'xid', 'horizon', m.evidence,
  'lsn', pg_current_wal_lsn()::text);
 INSERT INTO rb_erasure.steps(deployment_id,request_id,step,affected,detail)
  VALUES(p_deployment,p_request,'statistics',(SELECT count(*) FROM jsonb_object_keys(m.filenodes)),v_detail);
 RETURN v_detail;
END $f$;

CREATE FUNCTION rb_erasure.state(p_deployment uuid, p_request uuid)
RETURNS TABLE(ref text, closed boolean, steps text[], receipt jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT q.ref, q.closed_at IS NOT NULL,
  ARRAY(SELECT s.step FROM rb_erasure.steps s WHERE s.deployment_id=q.deployment_id AND s.request_id=q.id
        ORDER BY array_position(rb_erasure.step_order(), s.step)), q.receipt
 FROM rb_erasure.requests q WHERE q.deployment_id=p_deployment AND q.id=p_request $f$;

CREATE FUNCTION rb_erasure.open_requests(p_deployment uuid) RETURNS TABLE(id uuid, ref text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT q.id, q.ref FROM rb_erasure.requests q WHERE q.deployment_id=p_deployment AND q.closed_at IS NULL ORDER BY q.opened_at, q.id $f$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_erasure FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA rb_erasure FROM PUBLIC;
