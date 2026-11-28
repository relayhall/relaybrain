-- Inactive access fence, trusted owner fixtures only. No runtime role qualification.
CREATE SCHEMA rb_publication;
CREATE SCHEMA rb_access;
CREATE TABLE rb_publication.heads(
 deployment_id uuid NOT NULL,
 ref text NOT NULL CHECK(length(ref) BETWEEN 1 AND 512 AND ref COLLATE "C" ~ '^[ -;=?-_a-~]+$'),
 compartment_id uuid NOT NULL,
 content_sha256 text NOT NULL CHECK(content_sha256 ~ '^[0-9a-f]{64}$'),
 byte_length bigint NOT NULL CHECK(byte_length BETWEEN 0 AND 16777216),
 title text NOT NULL CHECK(length(title)<=1024),
 kind text NOT NULL CHECK(kind IN ('code','docs','data')),
 category text NOT NULL CHECK(length(category)<=128),
 publication_version bigint NOT NULL CHECK(publication_version>0),
 tombstoned boolean NOT NULL DEFAULT false,
 PRIMARY KEY(deployment_id,ref),
 FOREIGN KEY(deployment_id,compartment_id) REFERENCES rb_authority.compartments(deployment_id,id)
);
CREATE FUNCTION rb_publication.version_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'use versioned tombstone' USING ERRCODE='23514'; END IF;
 IF ROW(NEW.deployment_id,NEW.ref) IS DISTINCT FROM ROW(OLD.deployment_id,OLD.ref)
    OR NEW.publication_version<>OLD.publication_version+1 THEN
  RAISE EXCEPTION 'immutable identity or invalid publication increment' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER publication_version BEFORE UPDATE OR DELETE ON rb_publication.heads
 FOR EACH ROW EXECUTE FUNCTION rb_publication.version_guard();

-- Deliberately no authority FK: configured missing-deployment denials can append.
CREATE TABLE rb_access.chain_heads(
 deployment_id uuid PRIMARY KEY, chain_id uuid NOT NULL UNIQUE,
 sequence bigint NOT NULL DEFAULT 0 CHECK(sequence>=0),
 digest bytea NOT NULL CHECK(octet_length(digest)=32),
 segment_manifest_sha256 bytea NOT NULL CHECK(octet_length(segment_manifest_sha256)=32),
 UNIQUE(deployment_id,chain_id)
);
CREATE TABLE rb_access.decisions(
 deployment_id uuid NOT NULL, chain_id uuid NOT NULL, sequence bigint NOT NULL CHECK(sequence>0),
 decision_id uuid NOT NULL, request_fingerprint text NOT NULL CHECK(request_fingerprint ~ '^[0-9a-f]{64}$'),
 schema_version integer NOT NULL DEFAULT 3 CHECK(schema_version=3),
 tool text NOT NULL CHECK(tool IN ('channel','verify','authorize','search','explain','get','request')),
 decision text NOT NULL CHECK(decision IN ('allow','deny')),
 reason text NOT NULL CHECK(reason IN ('allowed','empty_scope','no_entitled_store','not_modified',
  'channel_refused','assertion_invalid','authority_refused','content_refused','content_changed',
  'invalid_request','store_unavailable','internal_error')),
 checked_at_us bigint CHECK(checked_at_us>=0),
 result_fingerprint text CHECK(result_fingerprint ~ '^[0-9a-f]{64}$'),
 response_sha256 text CHECK(response_sha256 ~ '^[0-9a-f]{64}$'),
 response_length bigint CHECK(response_length BETWEEN 0 AND 393216),
 body bytea NOT NULL CHECK(octet_length(body) BETWEEN 1 AND 65536),
 previous_digest bytea NOT NULL CHECK(octet_length(previous_digest)=32),
 digest bytea NOT NULL CHECK(octet_length(digest)=32),
 PRIMARY KEY(chain_id,sequence), UNIQUE(deployment_id,decision_id),
 UNIQUE(chain_id,previous_digest), UNIQUE(chain_id,digest),
 FOREIGN KEY(deployment_id,chain_id) REFERENCES rb_access.chain_heads(deployment_id,chain_id),
 CHECK((decision='allow' AND result_fingerprint IS NOT NULL AND response_sha256 IS NOT NULL
   AND response_length IS NOT NULL AND checked_at_us IS NOT NULL
   AND reason IN ('allowed','empty_scope','no_entitled_store','not_modified')
   AND response_length<=CASE WHEN tool='get' THEN 393216 ELSE 262144 END)
  OR (decision='deny' AND result_fingerprint IS NULL AND response_sha256 IS NULL
   AND response_length IS NULL AND reason NOT IN ('allowed','empty_scope','no_entitled_store','not_modified')))
);
CREATE FUNCTION rb_access.immutable_decision() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN RAISE EXCEPTION 'access decisions are append only' USING ERRCODE='23514'; END $f$;
CREATE TRIGGER access_immutable BEFORE UPDATE OR DELETE ON rb_access.decisions
 FOR EACH ROW EXECUTE FUNCTION rb_access.immutable_decision();
CREATE TRIGGER access_no_truncate BEFORE TRUNCATE ON rb_access.decisions
 FOR EACH STATEMENT EXECUTE FUNCTION rb_access.immutable_decision();
CREATE FUNCTION rb_access.append_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE h rb_access.chain_heads%ROWTYPE; j jsonb; computed bytea; v jsonb; idx integer;
BEGIN
 SELECT * INTO h FROM rb_access.chain_heads
 WHERE deployment_id=NEW.deployment_id AND chain_id=NEW.chain_id FOR UPDATE;
 IF NOT FOUND OR h.sequence=9223372036854775807 OR NEW.sequence<>h.sequence+1
    OR NEW.previous_digest<>h.digest THEN
  RAISE EXCEPTION 'access predecessor mismatch' USING ERRCODE='23514';
 END IF;
 j:=convert_from(NEW.body,'UTF8')::jsonb;
 IF jsonb_typeof(j) IS DISTINCT FROM 'array' OR jsonb_array_length(j)<>22
   OR j->0 IS DISTINCT FROM to_jsonb('access'::text) OR j->1 IS DISTINCT FROM '3'::jsonb
   OR j->2 IS DISTINCT FROM to_jsonb(NEW.deployment_id::text) OR j->3 IS DISTINCT FROM to_jsonb(NEW.chain_id::text)
   OR j->4 IS DISTINCT FROM to_jsonb(NEW.sequence::text) OR j->5 IS DISTINCT FROM to_jsonb(NEW.decision_id::text)
   OR j->6 IS DISTINCT FROM to_jsonb(NEW.request_fingerprint) OR j->7 IS DISTINCT FROM to_jsonb(NEW.tool) OR j->8 IS DISTINCT FROM to_jsonb(NEW.decision) OR j->9 IS DISTINCT FROM to_jsonb(NEW.reason)
   OR j->10 IS DISTINCT FROM COALESCE(to_jsonb(NEW.checked_at_us::text),'null'::jsonb)
   OR j->19 IS DISTINCT FROM COALESCE(to_jsonb(NEW.result_fingerprint),'null'::jsonb)
   OR j->20 IS DISTINCT FROM COALESCE(to_jsonb(NEW.response_sha256),'null'::jsonb)
   OR j->21 IS DISTINCT FROM COALESCE(to_jsonb(NEW.response_length::text),'null'::jsonb)
   OR jsonb_typeof(j->17) IS DISTINCT FROM 'array' OR jsonb_array_length(j->17)>25
   OR (NEW.decision='deny' AND j->17<>'[]'::jsonb) THEN
  RAISE EXCEPTION 'access body typed binding mismatch' USING ERRCODE='23514';
 END IF;
 FOR idx IN 11..15 LOOP
  v:=j->idx;
  IF v IS DISTINCT FROM 'null'::jsonb AND (jsonb_typeof(v) IS DISTINCT FROM 'string' OR length(j->>idx)>256) THEN
   RAISE EXCEPTION 'identity field bounds' USING ERRCODE='23514';
  END IF;
 END LOOP;
 FOR v IN SELECT value FROM jsonb_array_elements(j->17) LOOP
  IF jsonb_typeof(v) IS DISTINCT FROM 'string' OR length(v#>>'{}') NOT BETWEEN 1 AND 512
   OR (v#>>'{}') COLLATE "C" !~ '^[ -;=?-_a-~]+$' THEN
   RAISE EXCEPTION 'ref bounds' USING ERRCODE='23514';
  END IF;
 END LOOP;
 IF (SELECT count(*)<>count(DISTINCT value) FROM jsonb_array_elements(j->17)) THEN
  RAISE EXCEPTION 'duplicate refs' USING ERRCODE='23514';
 END IF;
 IF NEW.decision='allow' AND (jsonb_typeof(j->18) IS DISTINCT FROM 'array'
  OR jsonb_array_length(j->18)<>9 OR j->18->0 IS DISTINCT FROM to_jsonb('postgresql'::text)
  OR j->18->1 IS DISTINCT FROM '1'::jsonb OR j->18->2 IS DISTINCT FROM to_jsonb(NEW.deployment_id::text)
  OR j->18->7 IS DISTINCT FROM j->10 OR j->18->8 IS DISTINCT FROM to_jsonb('final'::text)) THEN
  RAISE EXCEPTION 'allow basis' USING ERRCODE='23514';
 END IF;
 IF NEW.decision='allow' THEN
  FOR idx IN 3..7 LOOP
   IF jsonb_typeof(j->18->idx) IS DISTINCT FROM 'string' OR (j->18->>idx) !~ '^(0|[1-9][0-9]*)$'
     OR (j->18->>idx)::numeric>9223372036854775807 THEN
    RAISE EXCEPTION 'allow basis counter' USING ERRCODE='23514';
   END IF;
  END LOOP;
 END IF;
 computed:=sha256(convert_to('RBACCESS3','UTF8')||decode('00','hex')
  ||uuid_send(NEW.deployment_id)||uuid_send(NEW.chain_id)||int8send(NEW.sequence)
  ||NEW.previous_digest||int8send(octet_length(NEW.body)::bigint)||NEW.body);
 IF computed<>NEW.digest THEN RAISE EXCEPTION 'access digest mismatch' USING ERRCODE='23514'; END IF;
 UPDATE rb_access.chain_heads SET sequence=NEW.sequence,digest=NEW.digest
 WHERE deployment_id=NEW.deployment_id;
 RETURN NEW;
END $f$;
CREATE TRIGGER access_append BEFORE INSERT ON rb_access.decisions
 FOR EACH ROW EXECUTE FUNCTION rb_access.append_guard();
CREATE FUNCTION rb_access.chain_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE expected bytea;
BEGIN
 IF TG_OP='INSERT' THEN
  expected:=sha256(convert_to('RBACCESS3-GENESIS','UTF8')||decode('00','hex')
   ||uuid_send(NEW.deployment_id)||uuid_send(NEW.chain_id)||NEW.segment_manifest_sha256);
  IF NEW.sequence<>0 OR NEW.digest<>expected THEN
   RAISE EXCEPTION 'invalid configured genesis' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF TG_OP='DELETE' OR TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION 'immutable access segment' USING ERRCODE='23514';
 END IF;
 IF ROW(NEW.deployment_id,NEW.chain_id,NEW.segment_manifest_sha256)
    IS DISTINCT FROM ROW(OLD.deployment_id,OLD.chain_id,OLD.segment_manifest_sha256)
    OR pg_trigger_depth()<2 OR NEW.sequence<>OLD.sequence+1 THEN
  RAISE EXCEPTION 'access head advancement requires append' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER access_chain_guard BEFORE INSERT OR UPDATE OR DELETE ON rb_access.chain_heads
 FOR EACH ROW EXECUTE FUNCTION rb_access.chain_guard();
CREATE TRIGGER access_chain_no_truncate BEFORE TRUNCATE ON rb_access.chain_heads
 FOR EACH STATEMENT EXECUTE FUNCTION rb_access.chain_guard();
-- Trigger depth is an owner-fixture consistency check, not a privilege boundary.
-- No SECURITY DEFINER API or role grant. Owner fixtures must lock deployment first.
-- Direct DML and chain registration remain privileged/trusted, not runtime-safe.
REVOKE ALL ON SCHEMA rb_publication,rb_access FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA rb_publication,rb_access FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_publication,rb_access FROM PUBLIC;
