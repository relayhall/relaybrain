-- Inactive native verifier capabilities, separate owner-installed session map.
CREATE TABLE rb_access.native_logins(
 login_name name PRIMARY KEY,deployment_id uuid NOT NULL,chain_id uuid NOT NULL,
 FOREIGN KEY(deployment_id,chain_id) REFERENCES rb_access.chain_heads(deployment_id,chain_id));
REVOKE ALL ON rb_access.native_logins FROM PUBLIC;
CREATE FUNCTION rb_access.native_context(p_deployment uuid,p_chain uuid)
RETURNS rb_access.native_logins LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 SELECT * INTO cfg FROM rb_access.native_logins WHERE login_name=session_user;
 IF NOT FOUND OR p_deployment IS DISTINCT FROM cfg.deployment_id OR p_chain IS DISTINCT FROM cfg.chain_id
 THEN RAISE EXCEPTION 'native login binding refused' USING ERRCODE='42501'; END IF;
 RETURN cfg;
END $f$;
CREATE FUNCTION rb_access.native_parent(p_deployment uuid,p_chain uuid)
RETURNS TABLE(id uuid,initialized boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg:=rb_access.native_context(p_deployment,p_chain);
 RETURN QUERY SELECT d.id,c.initialized FROM rb_authority.deployments d
 LEFT JOIN rb_authority.lifecycle_checkpoints c ON c.deployment_id=d.id
 WHERE d.id=cfg.deployment_id FOR SHARE OF d;
END $f$;
CREATE FUNCTION rb_access.native_scope(p_deployment uuid,p_chain uuid,p_subject text,p_groups text[],p_issuer text,p_audience text)
RETURNS TABLE(ready boolean,checked_at timestamptz,principal_id text,mapping_epoch bigint,binding_version bigint,acl_epoch bigint,authority_generation bigint,compartment_ids text[]) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg:=rb_access.native_context(p_deployment,p_chain);

 IF p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 256 OR p_groups IS NULL
 OR cardinality(p_groups)>256 OR EXISTS(SELECT 1 FROM unnest(p_groups) g WHERE g IS NULL OR length(g)>256)
 OR p_issuer IS NULL OR p_audience IS NULL THEN
 RAISE EXCEPTION 'native claims bounds' USING ERRCODE='23514'; END IF;
 RETURN QUERY WITH tick AS MATERIALIZED (
 SELECT clock_timestamp() AS checked_at,
        NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off' AS ready
), ctx AS (
 SELECT d.*, p.principal_id, p.active AS principal_active, p.mapping_version AS binding_version
 FROM rb_authority.deployments d
 LEFT JOIN rb_authority.principal_bindings p ON p.deployment_id=d.id AND p.assertion_subject=p_subject
 WHERE d.id=cfg.deployment_id::uuid AND d.issuer=p_issuer AND d.audience=p_audience
), eligible AS (
 SELECT ctx.*, tick.checked_at FROM ctx CROSS JOIN tick
 WHERE tick.ready AND NOT ctx.denied AND ctx.authority_generation>0
 AND ctx.principal_active AND ctx.binding_version=ctx.mapping_epoch
 AND tick.checked_at<ctx.authority_expires_at
), ids AS (
 SELECT DISTINCT c.id
 FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.state='active'
 JOIN rb_authority.compartment_grants g ON g.deployment_id=e.id AND g.compartment_id=c.id AND g.operation='read'
 WHERE (g.subject_type='user' AND g.subject_id=e.principal_id)
 OR (g.subject_type='group' AND EXISTS (
  SELECT 1 FROM rb_authority.group_bindings gb
  WHERE gb.deployment_id=e.id AND gb.active AND gb.group_id=g.subject_id AND gb.assertion_group=ANY(p_groups::text[])
 ))
)
SELECT tick.ready, tick.checked_at, e.principal_id, e.mapping_epoch, e.binding_version,
 e.acl_epoch, e.authority_generation,
 ARRAY(SELECT id::text FROM ids ORDER BY id) AS compartment_ids
FROM tick LEFT JOIN eligible e ON true;
END $f$;
CREATE FUNCTION rb_access.native_head(p_deployment uuid,p_chain uuid,p_reference text)
RETURNS TABLE(ref text,compartment_id text,publication_version bigint,content_sha256 text,byte_length bigint,title text,label text,kind text,category text,tombstoned boolean,state text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg:=rb_access.native_context(p_deployment,p_chain);
 PERFORM d.id FROM rb_authority.deployments d WHERE d.id=cfg.deployment_id FOR SHARE OF d;

 IF p_reference IS NULL OR length(p_reference) NOT BETWEEN 1 AND 512 OR p_reference COLLATE "C" !~ '^[ -;=?-_a-~]+$'
 THEN RAISE EXCEPTION 'native ref bounds' USING ERRCODE='23514'; END IF;
 RETURN QUERY SELECT h.ref,h.compartment_id::text,h.publication_version,h.content_sha256,
 h.byte_length,h.title,c.label,h.kind,h.category,h.tombstoned,c.state
 FROM rb_publication.heads h JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 WHERE h.deployment_id=cfg.deployment_id AND h.ref=p_reference FOR SHARE OF h;
END $f$;
CREATE FUNCTION rb_access.native_existing(p_deployment uuid,p_chain uuid,p_decision_id uuid)
RETURNS TABLE(request_fingerprint text,decision text,result_fingerprint text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg:=rb_access.native_context(p_deployment,p_chain);

 IF p_decision_id IS NULL THEN RAISE EXCEPTION 'decision identity' USING ERRCODE='23514'; END IF;
 RETURN QUERY SELECT d.request_fingerprint,d.decision,d.result_fingerprint FROM rb_access.decisions d
 WHERE d.deployment_id=cfg.deployment_id AND d.decision_id=p_decision_id;
END $f$;
CREATE FUNCTION rb_access.native_chain(p_deployment uuid,p_chain uuid)
RETURNS TABLE(sequence bigint,digest text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg:=rb_access.native_context(p_deployment,p_chain);
 PERFORM d.id FROM rb_authority.deployments d WHERE d.id=cfg.deployment_id FOR SHARE OF d;

 RETURN QUERY SELECT h.sequence,encode(h.digest,'hex') FROM rb_access.chain_heads h
 WHERE h.deployment_id=cfg.deployment_id AND h.chain_id=cfg.chain_id FOR UPDATE OF h;
END $f$;
CREATE FUNCTION rb_access.native_observation(p_deployment uuid,p_chain uuid,p_subject text)
RETURNS TABLE(mapping_epoch bigint,acl_epoch bigint,authority_generation bigint,denied boolean,authority_expires_at timestamptz,mapping_version bigint,checked_at timestamptz) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg:=rb_access.native_context(p_deployment,p_chain);
 PERFORM d.id FROM rb_authority.deployments d WHERE d.id=cfg.deployment_id FOR SHARE OF d;

 IF p_subject IS NOT NULL AND length(p_subject) NOT BETWEEN 1 AND 256 THEN RAISE EXCEPTION 'subject bounds' USING ERRCODE='23514'; END IF;
 RETURN QUERY SELECT d.mapping_epoch,d.acl_epoch,d.authority_generation,d.denied,d.authority_expires_at,p.mapping_version,clock_timestamp()
 FROM rb_authority.deployments d LEFT JOIN rb_authority.principal_bindings p
 ON p.deployment_id=d.id AND p.assertion_subject=p_subject WHERE d.id=cfg.deployment_id;
END $f$;
CREATE FUNCTION rb_access.native_fresh(p_deployment uuid,p_chain uuid)
RETURNS TABLE(fresh boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg:=rb_access.native_context(p_deployment,p_chain);

 RETURN QUERY SELECT clock_timestamp()<d.authority_expires_at FROM rb_authority.deployments d WHERE d.id=cfg.deployment_id;
END $f$;
CREATE FUNCTION rb_access.native_append(p_deployment uuid,p_chain uuid,p_sequence bigint,p_decision_id uuid,p_request_fingerprint text,p_tool text,p_decision text,p_reason text,p_checked_at_us bigint,p_result_fingerprint text,p_response_sha256 text,p_response_length bigint,p_body bytea,p_previous_digest bytea,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg:=rb_access.native_context(p_deployment,p_chain);
 -- Cheap boundary checks precede locks and trigger JSON parsing.
 IF p_sequence IS NULL OR p_sequence<1 OR p_decision_id IS NULL
 OR p_request_fingerprint IS NULL OR p_request_fingerprint !~ '^[0-9a-f]{64}$'
 OR p_tool IS NULL OR p_tool NOT IN ('channel','verify','authorize','search','explain','get','request')
 OR p_decision IS NULL OR p_decision NOT IN ('allow','deny')
 OR p_reason IS NULL OR p_reason NOT IN ('allowed','empty_scope','no_entitled_store','not_modified',
 'channel_refused','assertion_invalid','authority_refused','content_refused','content_changed',
 'invalid_request','store_unavailable','internal_error')
 OR p_body IS NULL OR octet_length(p_body) NOT BETWEEN 1 AND 65536
 OR p_previous_digest IS NULL OR octet_length(p_previous_digest)<>32
 OR p_digest IS NULL OR octet_length(p_digest)<>32
 OR (p_checked_at_us IS NOT NULL AND p_checked_at_us<0)
 OR (p_result_fingerprint IS NOT NULL AND p_result_fingerprint !~ '^[0-9a-f]{64}$')
 OR (p_response_sha256 IS NOT NULL AND p_response_sha256 !~ '^[0-9a-f]{64}$')
 OR (p_response_length IS NOT NULL AND p_response_length NOT BETWEEN 0 AND 393216)
 THEN RAISE EXCEPTION 'native append bounds' USING ERRCODE='23514'; END IF;
 IF (p_decision='allow' AND (p_checked_at_us IS NULL OR p_result_fingerprint IS NULL
 OR p_response_sha256 IS NULL OR p_response_length IS NULL
 OR p_reason NOT IN ('allowed','empty_scope','no_entitled_store','not_modified')))
 OR (p_decision='deny' AND (p_result_fingerprint IS NOT NULL OR p_response_sha256 IS NOT NULL
 OR p_response_length IS NOT NULL OR p_reason IN ('allowed','empty_scope','no_entitled_store','not_modified')))
 THEN RAISE EXCEPTION 'native append decision shape' USING ERRCODE='23514'; END IF;
 PERFORM d.id FROM rb_authority.deployments d WHERE d.id=cfg.deployment_id FOR SHARE OF d;

 IF p_decision='allow' AND NOT FOUND THEN RAISE EXCEPTION 'missing allow authority' USING ERRCODE='23514'; END IF;
 PERFORM h.sequence FROM rb_access.chain_heads h WHERE h.deployment_id=cfg.deployment_id AND h.chain_id=cfg.chain_id FOR UPDATE OF h;
 IF NOT FOUND THEN RAISE EXCEPTION 'missing access segment' USING ERRCODE='23514'; END IF;
 INSERT INTO rb_access.decisions(deployment_id,chain_id,sequence,decision_id,request_fingerprint,
 tool,decision,reason,checked_at_us,result_fingerprint,response_sha256,response_length,body,previous_digest,digest)
 VALUES(cfg.deployment_id,cfg.chain_id,p_sequence,p_decision_id,p_request_fingerprint,p_tool,p_decision,p_reason,
 p_checked_at_us,p_result_fingerprint,p_response_sha256,p_response_length,p_body,p_previous_digest,p_digest);
 RETURN true;
END $f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_access FROM PUBLIC;
