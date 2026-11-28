-- 0027_pg_cutover_parity_and_audit_archive.sql
-- Wave A1: KF base compartments & ensure_kf_bases, generation-bound shared_writers + lifecycle_apply_v2,
-- native_scope base union + native_scope_v2 + native_compartment_catalog + native_ensure_kf_bases,
-- rb_governor write_scope / compartment_meta / kf_proposals, and rb_archive segmented SQLite audit custody.
-- Pure DDL and SECURITY DEFINER function bodies only; role grants live in provision-cutover.sql.

DO $guard$
DECLARE
 owner_name text;
 is_super boolean;
 fn text;
BEGIN
 IF to_regclass('rb_authority.deployments') IS NULL
    OR to_regclass('rb_authority.compartments') IS NULL
    OR to_regclass('rb_authority.managed_compartments') IS NULL
    OR to_regclass('rb_authority.lifecycle_checkpoints') IS NULL
    OR to_regclass('rb_authority.lifecycle_logins') IS NULL
    OR to_regclass('rb_authority.principal_bindings') IS NULL
    OR to_regclass('rb_authority.group_bindings') IS NULL
    OR to_regclass('rb_authority.compartment_grants') IS NULL
    OR to_regclass('rb_access.native_logins') IS NULL
    OR to_regclass('rb_governor.proposals') IS NULL
    OR to_regclass('rb_governor.ledger') IS NULL
    OR to_regclass('rb_documents.documents') IS NULL
    OR to_regclass('rb_notes.notes') IS NULL
    OR to_regprocedure('rb_authority.lifecycle_apply(jsonb,text,text,integer)') IS NULL
    OR to_regprocedure('rb_access.native_scope(uuid,uuid,text,text[],text,text)') IS NULL
    OR to_regprocedure('rb_governor.store_compartment(uuid,text,text)') IS NULL
    OR NOT EXISTS(
      SELECT 1 FROM pg_catalog.pg_constraint
      WHERE conrelid='rb_authority.compartments'::regclass AND conname='compartments_base_shape' AND contype='c'
    ) THEN
  RAISE EXCEPTION '0027_pg_cutover_parity_and_audit_archive needs migrations 0001..0026' USING ERRCODE='55000';
 END IF;
 IF to_regnamespace('rb_archive') IS NOT NULL
    OR to_regclass('rb_authority.shared_writers') IS NOT NULL
    OR to_regclass('rb_authority.shared_writer_generations') IS NOT NULL
    OR to_regclass('rb_governor.kf_proposals') IS NOT NULL
    OR to_regprocedure('rb_authority.lifecycle_apply_v2(jsonb,jsonb,text,text,integer)') IS NOT NULL THEN
  RAISE EXCEPTION '0027_pg_cutover_parity_and_audit_archive is already applied' USING ERRCODE='55000';
 END IF;
 SELECT r.rolsuper INTO is_super FROM pg_catalog.pg_roles r WHERE r.rolname=current_user;
 FOREACH fn IN ARRAY ARRAY[
  'rb_authority.lifecycle_apply(jsonb,text,text,integer)',
  'rb_access.native_scope(uuid,uuid,text,text[],text,text)',
  'rb_governor.store_compartment(uuid,text,text)'
 ] LOOP
  SELECT pg_catalog.pg_get_userbyid(p.proowner) INTO owner_name
  FROM pg_catalog.pg_proc p WHERE p.oid=fn::regprocedure;
  IF NOT is_super AND owner_name IS DISTINCT FROM current_user THEN
   RAISE EXCEPTION '0027_pg_cutover_parity_and_audit_archive requires ownership of % (currently owned by %)', fn, owner_name
    USING ERRCODE='42501';
  END IF;
 END LOOP;
END
$guard$;

-- ---- 1. Base compartments & KF base provisioning ----

ALTER TABLE rb_authority.compartments
 DROP CONSTRAINT compartments_base_shape,
 ADD CONSTRAINT compartments_base_shape CHECK(
  kind<>'base'
  OR (stable_id='rb:shared' AND label='shared' AND state='active')
  OR (stable_id='rb:public' AND label='public' AND state='active')
  OR (stable_id='kf:shared' AND label='Knowledge Fabric: shared' AND state='active')
  OR (stable_id='kf:public' AND label='Knowledge Fabric: public' AND state='active')
  OR (stable_id='kf:projects' AND label='Knowledge Fabric: projects' AND state='active')
  OR (stable_id='kf:sources' AND label='Knowledge Fabric: sources' AND state='active'));

CREATE FUNCTION rb_authority.ensure_kf_bases(p_deployment uuid)
RETURNS TABLE(stable_id text, compartment_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL THEN
  RAISE EXCEPTION 'missing deployment' USING ERRCODE='23514';
 END IF;
 PERFORM d.id FROM rb_authority.deployments d WHERE d.id=p_deployment FOR SHARE OF d;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'missing deployment' USING ERRCODE='23514';
 END IF;
 INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)
 VALUES
  (gen_random_uuid(),p_deployment,'base','kf:shared','Knowledge Fabric: shared','active'),
  (gen_random_uuid(),p_deployment,'base','kf:public','Knowledge Fabric: public','active'),
  (gen_random_uuid(),p_deployment,'base','kf:projects','Knowledge Fabric: projects','active'),
  (gen_random_uuid(),p_deployment,'base','kf:sources','Knowledge Fabric: sources','active')
 ON CONFLICT (deployment_id,kind,stable_id) DO NOTHING;
 RETURN QUERY
  SELECT c.stable_id, c.id FROM rb_authority.compartments c
  WHERE c.deployment_id=p_deployment AND c.kind='base'
   AND c.stable_id IN ('kf:shared','kf:public','kf:projects','kf:sources')
  ORDER BY c.stable_id;
END $f$;

-- ---- 2. Generation-bound shared_writers & lifecycle_apply_v2 ----

CREATE TABLE rb_authority.shared_writer_generations(
 deployment_id uuid PRIMARY KEY REFERENCES rb_authority.deployments(id),
 generation bigint NOT NULL CHECK(generation > 0),
 UNIQUE(deployment_id, generation)
);
REVOKE ALL ON rb_authority.shared_writer_generations FROM PUBLIC;

CREATE TABLE rb_authority.shared_writers(
 deployment_id uuid NOT NULL,
 generation bigint NOT NULL CHECK(generation > 0),
 scope text NOT NULL CHECK(scope = 'organisation'),
 account text NOT NULL CHECK(length(account) BETWEEN 1 AND 256),
 PRIMARY KEY(deployment_id, scope, account),
 FOREIGN KEY(deployment_id, generation) REFERENCES rb_authority.shared_writer_generations(deployment_id, generation),
 FOREIGN KEY(deployment_id, account) REFERENCES rb_authority.principal_bindings(deployment_id, principal_id)
);
REVOKE ALL ON rb_authority.shared_writers FROM PUBLIC;

CREATE OR REPLACE FUNCTION rb_authority.lifecycle_apply(payload jsonb,token_digest text,expected_config text,minimum_lifetime integer)
RETURNS TABLE(generation bigint,replayed boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE cfg record; old record; gen bigint; issued timestamptz; expiry timestamptz;
 item jsonb; g jsonb; cid uuid; epoch bigint; n bigint; kind_value text; managed boolean;
 is_v2 boolean; expected_keys text[]; check_keys text[]; iter_kinds text[]; entity_count integer;
BEGIN
 SELECT * INTO cfg FROM rb_authority.lifecycle_logins WHERE login_name=session_user;
 IF NOT FOUND THEN RAISE EXCEPTION 'unbound lifecycle login' USING ERRCODE='42501'; END IF;
 SELECT d.*,cp.snapshot_digest,cp.last_iat,cp.source_config_version,cp.initialized INTO old
 FROM rb_authority.deployments d JOIN rb_authority.lifecycle_checkpoints cp ON cp.deployment_id=d.id
 WHERE d.id=cfg.deployment_id FOR UPDATE OF d,cp;
 IF NOT FOUND THEN RAISE EXCEPTION 'missing bootstrap' USING ERRCODE='23514'; END IF;
 IF expected_config IS DISTINCT FROM cfg.expected_config OR minimum_lifetime IS DISTINCT FROM cfg.minimum_lifetime
 OR token_digest IS NULL OR token_digest !~ '^[0-9a-f]{64}$' OR octet_length(payload::text)>8388608
 OR jsonb_typeof(payload) IS DISTINCT FROM 'object'
 OR (payload->'schema_version'<>'1'::jsonb AND payload->'schema_version'<>'2'::jsonb) THEN
  RAISE EXCEPTION 'snapshot admission' USING ERRCODE='23514';
 END IF;
 is_v2 := (payload->'schema_version'='2'::jsonb);
 expected_keys := CASE WHEN is_v2
  THEN ARRAY['schema_version','iss','aud','iat','exp','generation','complete','source_config_version','accounts','projects','groups','personal_consents','actor_ref','group_spaces']
  ELSE ARRAY['schema_version','iss','aud','iat','exp','generation','complete','source_config_version','accounts','projects','groups','personal_consents','actor_ref']
 END;
 IF NOT COALESCE(rb_authority.lifecycle_shape(payload,expected_keys),false)
 THEN RAISE EXCEPTION 'snapshot admission' USING ERRCODE='23514'; END IF;
 IF payload->'complete'<>'true'::jsonb
 OR payload->>'iss' IS DISTINCT FROM old.issuer OR payload->>'aud' IS DISTINCT FROM old.audience
 OR payload->>'source_config_version' IS DISTINCT FROM cfg.expected_config
 OR jsonb_typeof(payload->'source_config_version')<>'string'
 OR NOT COALESCE(rb_authority.lifecycle_text(payload->'actor_ref'),false)
 THEN RAISE EXCEPTION 'snapshot identity' USING ERRCODE='23514'; END IF;
 FOREACH kind_value IN ARRAY ARRAY['iat','exp','generation'] LOOP
  IF jsonb_typeof(payload->kind_value)<>'number' OR (payload->>kind_value)!~ '^-?[0-9]+$'
  THEN RAISE EXCEPTION 'integer required' USING ERRCODE='23514'; END IF;
 END LOOP;
 gen=(payload->>'generation')::bigint;
 issued=to_timestamp((payload->>'iat')::double precision);expiry=to_timestamp((payload->>'exp')::double precision);
 IF gen NOT BETWEEN 1 AND 9007199254740991 OR expiry-issued<make_interval(secs=>cfg.minimum_lifetime)
 OR expiry-issued>interval '60 seconds' OR issued>clock_timestamp()+interval '10 seconds' OR expiry<=clock_timestamp()
 THEN RAISE EXCEPTION 'snapshot time' USING ERRCODE='23514'; END IF;
 check_keys := CASE WHEN is_v2
  THEN ARRAY['accounts','projects','groups','personal_consents','group_spaces']
  ELSE ARRAY['accounts','projects','groups','personal_consents']
 END;
 FOREACH kind_value IN ARRAY check_keys LOOP
  IF jsonb_typeof(payload->kind_value)<>'array' THEN RAISE EXCEPTION 'array required' USING ERRCODE='23514'; END IF;
 END LOOP;
 entity_count := jsonb_array_length(payload->'accounts')+jsonb_array_length(payload->'projects')+jsonb_array_length(payload->'groups');
 IF is_v2 THEN entity_count := entity_count+jsonb_array_length(payload->'group_spaces'); END IF;
 IF entity_count>10000 THEN RAISE EXCEPTION 'entity cap' USING ERRCODE='23514'; END IF;
 n=jsonb_array_length(payload->'personal_consents');
 FOR item IN SELECT value FROM jsonb_array_elements(payload->'accounts') LOOP
  IF NOT COALESCE(rb_authority.lifecycle_shape(item,ARRAY['id','assertion_sub','label','active'])
   AND rb_authority.lifecycle_text(item->'id') AND rb_authority.lifecycle_text(item->'assertion_sub')
   AND rb_authority.lifecycle_text(item->'label') AND jsonb_typeof(item->'active')='boolean',false)
  THEN RAISE EXCEPTION 'account shape' USING ERRCODE='23514'; END IF;
 END LOOP;
 FOR item IN SELECT value FROM jsonb_array_elements(payload->'groups') LOOP
  IF NOT COALESCE(rb_authority.lifecycle_shape(item,ARRAY['id','assertion_grp','active'])
   AND rb_authority.lifecycle_text(item->'id') AND rb_authority.lifecycle_text(item->'assertion_grp')
   AND jsonb_typeof(item->'active')='boolean',false)
  THEN RAISE EXCEPTION 'group shape' USING ERRCODE='23514'; END IF;
 END LOOP;
 FOR item IN SELECT value FROM jsonb_array_elements(payload->'projects') LOOP
  IF NOT COALESCE(rb_authority.lifecycle_shape(item,ARRAY['id','label','active','grants'])
   AND rb_authority.lifecycle_text(item->'id') AND rb_authority.lifecycle_text(item->'label')
   AND jsonb_typeof(item->'active')='boolean' AND jsonb_typeof(item->'grants')='array',false)
  THEN RAISE EXCEPTION 'project shape' USING ERRCODE='23514'; END IF;
  n=n+jsonb_array_length(item->'grants');
  FOR g IN SELECT value FROM jsonb_array_elements(item->'grants') LOOP
   IF NOT COALESCE(rb_authority.lifecycle_shape(g,ARRAY['subject_type','subject_id','operation','consent_ref'])
    AND g->>'subject_type' IN ('user','group') AND g->>'operation' IN ('read','write')
    AND rb_authority.lifecycle_text(g->'subject_id') AND rb_authority.lifecycle_text(g->'consent_ref'),false)
   OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(payload->(CASE WHEN g->>'subject_type'='user' THEN 'accounts' ELSE 'groups' END)) x WHERE x->>'id'=g->>'subject_id')
   THEN RAISE EXCEPTION 'grant shape/reference' USING ERRCODE='23514'; END IF;
  END LOOP;
 END LOOP;
 IF is_v2 THEN
  FOR item IN SELECT value FROM jsonb_array_elements(payload->'group_spaces') LOOP
   IF NOT COALESCE(rb_authority.lifecycle_shape(item,ARRAY['id','label','active','grants'])
    AND rb_authority.lifecycle_text(item->'id') AND rb_authority.lifecycle_text(item->'label')
    AND jsonb_typeof(item->'active')='boolean' AND jsonb_typeof(item->'grants')='array',false)
   THEN RAISE EXCEPTION 'group_space shape' USING ERRCODE='23514'; END IF;
   n=n+jsonb_array_length(item->'grants');
   FOR g IN SELECT value FROM jsonb_array_elements(item->'grants') LOOP
    IF NOT COALESCE(rb_authority.lifecycle_shape(g,ARRAY['subject_type','subject_id','operation','consent_ref'])
     AND g->>'subject_type' IN ('user','group') AND g->>'operation' IN ('read','write')
     AND rb_authority.lifecycle_text(g->'subject_id') AND rb_authority.lifecycle_text(g->'consent_ref'),false)
    OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(payload->(CASE WHEN g->>'subject_type'='user' THEN 'accounts' ELSE 'groups' END)) x WHERE x->>'id'=g->>'subject_id')
    THEN RAISE EXCEPTION 'grant shape/reference' USING ERRCODE='23514'; END IF;
   END LOOP;
  END LOOP;
 END IF;
 IF n>100000 THEN RAISE EXCEPTION 'grant cap' USING ERRCODE='23514'; END IF;
 FOR g IN SELECT value FROM jsonb_array_elements(payload->'personal_consents') LOOP
  IF NOT COALESCE(rb_authority.lifecycle_shape(g,ARRAY['owner_id','reader_id','consent_ref']) AND rb_authority.lifecycle_text(g->'consent_ref')
   AND rb_authority.lifecycle_text(g->'owner_id') AND rb_authority.lifecycle_text(g->'reader_id'),false)
   OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(payload->'accounts') x WHERE x->>'id'=g->>'owner_id')
   OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(payload->'accounts') x WHERE x->>'id'=g->>'reader_id')
  THEN RAISE EXCEPTION 'consent reference' USING ERRCODE='23514'; END IF;
 END LOOP;
 check_keys := CASE WHEN is_v2
  THEN ARRAY['accounts','projects','groups','group_spaces']
  ELSE ARRAY['accounts','projects','groups']
 END;
 FOREACH kind_value IN ARRAY check_keys LOOP
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(payload->kind_value) x GROUP BY x->>'id' HAVING count(*)>1)
  THEN RAISE EXCEPTION 'duplicate identity' USING ERRCODE='23514'; END IF;
 END LOOP;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(payload->'accounts') x GROUP BY x->>'assertion_sub' HAVING count(*)>1)
 OR EXISTS(SELECT 1 FROM jsonb_array_elements(payload->'groups') x GROUP BY x->>'assertion_grp' HAVING count(*)>1)
 THEN RAISE EXCEPTION 'duplicate assertion' USING ERRCODE='23514'; END IF;
 IF gen<old.authority_generation OR (old.last_iat IS NOT NULL AND issued<old.last_iat-interval '10 seconds')
 OR (old.initialized AND old.source_config_version IS DISTINCT FROM cfg.expected_config)
 THEN RAISE EXCEPTION 'checkpoint rollback/config' USING ERRCODE='23514'; END IF;
 IF gen=old.authority_generation THEN
  IF NOT old.initialized OR token_digest IS DISTINCT FROM old.snapshot_digest OR old.authority_expires_at<=clock_timestamp()
  THEN RAISE EXCEPTION 'replay conflict/expiry' USING ERRCODE='23514'; END IF;
  UPDATE rb_authority.deployments SET denied=false WHERE id=cfg.deployment_id;
  RETURN QUERY SELECT gen,true; RETURN;
 END IF;
 FOR item IN SELECT value FROM jsonb_array_elements(payload->'accounts') LOOP
  IF EXISTS(SELECT 1 FROM rb_authority.principal_bindings WHERE deployment_id=cfg.deployment_id AND
   ((principal_id=item->>'id' AND assertion_subject<>item->>'assertion_sub') OR
    (assertion_subject=item->>'assertion_sub' AND principal_id<>item->>'id')))
  THEN RAISE EXCEPTION 'principal rebind' USING ERRCODE='23514'; END IF;
 END LOOP;
 FOR item IN SELECT value FROM jsonb_array_elements(payload->'groups') LOOP
  IF EXISTS(SELECT 1 FROM rb_authority.group_bindings WHERE deployment_id=cfg.deployment_id AND
   ((group_id=item->>'id' AND assertion_group<>item->>'assertion_grp') OR
    (assertion_group=item->>'assertion_grp' AND group_id<>item->>'id')))
  THEN RAISE EXCEPTION 'group rebind' USING ERRCODE='23514'; END IF;
 END LOOP;
 epoch=old.mapping_epoch+1;
 DELETE FROM rb_authority.shared_writers WHERE deployment_id=cfg.deployment_id;
 DELETE FROM rb_authority.shared_writer_generations WHERE deployment_id=cfg.deployment_id;
 UPDATE rb_authority.principal_bindings SET active=false,mapping_version=epoch WHERE deployment_id=cfg.deployment_id;
 UPDATE rb_authority.group_bindings SET active=false WHERE deployment_id=cfg.deployment_id;
 UPDATE rb_authority.compartments c SET state='disabled' WHERE c.deployment_id=cfg.deployment_id
 AND EXISTS(SELECT 1 FROM rb_authority.managed_compartments m WHERE m.deployment_id=c.deployment_id AND m.compartment_id=c.id);
 DELETE FROM rb_authority.compartment_grants WHERE deployment_id=cfg.deployment_id AND provenance='lifecycle';
 FOR item IN SELECT value FROM jsonb_array_elements(payload->'accounts') LOOP
  INSERT INTO rb_authority.principal_bindings VALUES(cfg.deployment_id,item->>'assertion_sub',item->>'id',(item->>'active')::boolean,epoch)
  ON CONFLICT(deployment_id,assertion_subject) DO UPDATE SET active=excluded.active,mapping_version=excluded.mapping_version;
 END LOOP;
 FOR item IN SELECT value FROM jsonb_array_elements(payload->'groups') LOOP
  INSERT INTO rb_authority.group_bindings VALUES(cfg.deployment_id,item->>'id',item->>'assertion_grp',(item->>'active')::boolean)
  ON CONFLICT(deployment_id,group_id) DO UPDATE SET active=excluded.active;
 END LOOP;
 iter_kinds := CASE WHEN is_v2
  THEN ARRAY['personal','project','group'] ELSE ARRAY['personal','project']
 END;
 FOREACH kind_value IN ARRAY iter_kinds LOOP
  FOR item IN SELECT value FROM jsonb_array_elements(payload->(CASE kind_value
    WHEN 'personal' THEN 'accounts' WHEN 'project' THEN 'projects' ELSE 'group_spaces'
  END)) LOOP
   SELECT c.id,EXISTS(SELECT 1 FROM rb_authority.managed_compartments m WHERE m.deployment_id=c.deployment_id AND m.compartment_id=c.id)
   INTO cid,managed FROM rb_authority.compartments c
   WHERE c.deployment_id=cfg.deployment_id AND c.kind=kind_value AND c.stable_id=item->>'id';
   IF FOUND AND NOT managed THEN RAISE EXCEPTION 'adoption refused' USING ERRCODE='23514'; END IF;
   IF NOT FOUND THEN
    cid=gen_random_uuid();
    INSERT INTO rb_authority.compartments VALUES(cid,cfg.deployment_id,kind_value,item->>'id',item->>'label','pending');
    INSERT INTO rb_authority.managed_compartments VALUES(cfg.deployment_id,cid);
   END IF;
   UPDATE rb_authority.compartments SET label=item->>'label',state=CASE WHEN (item->>'active')::boolean THEN 'active' ELSE 'disabled' END
    WHERE id=cid AND deployment_id=cfg.deployment_id;
   IF kind_value='personal' THEN
    FOR g IN SELECT jsonb_build_object('subject_type','user','subject_id',item->>'id','operation',op,'consent_ref','owner')
     FROM unnest(ARRAY['read','write']) op LOOP
     INSERT INTO rb_authority.compartment_grants VALUES(cfg.deployment_id,cid,'user',g->>'subject_id',g->>'operation','lifecycle','owner',gen,g->>'subject_id',NULL)
     ON CONFLICT(compartment_id,subject_type,subject_id,operation) DO NOTHING;
    END LOOP;
   ELSE
    FOR g IN SELECT value FROM jsonb_array_elements(item->'grants') LOOP
     INSERT INTO rb_authority.compartment_grants VALUES(cfg.deployment_id,cid,g->>'subject_type',g->>'subject_id',g->>'operation','lifecycle',g->>'consent_ref',gen,
       CASE WHEN g->>'subject_type'='user' THEN g->>'subject_id' END,CASE WHEN g->>'subject_type'='group' THEN g->>'subject_id' END)
     ON CONFLICT(compartment_id,subject_type,subject_id,operation) DO NOTHING;
    END LOOP;
   END IF;
  END LOOP;
 END LOOP;
 FOR g IN SELECT value FROM jsonb_array_elements(payload->'personal_consents') LOOP
  SELECT id INTO cid FROM rb_authority.compartments WHERE deployment_id=cfg.deployment_id AND kind='personal' AND stable_id=g->>'owner_id';
  INSERT INTO rb_authority.compartment_grants VALUES(cfg.deployment_id,cid,'user',g->>'reader_id','read','lifecycle',g->>'consent_ref',gen,g->>'reader_id',NULL)
  ON CONFLICT(compartment_id,subject_type,subject_id,operation) DO NOTHING;
 END LOOP;
 IF expiry<=clock_timestamp() THEN RAISE EXCEPTION 'expired during apply' USING ERRCODE='23514'; END IF;
 UPDATE rb_authority.deployments SET authority_generation=gen,mapping_epoch=epoch,acl_epoch=acl_epoch+1,authority_expires_at=expiry,denied=false WHERE id=cfg.deployment_id;
 UPDATE rb_authority.lifecycle_checkpoints SET snapshot_digest=token_digest,last_iat=issued,source_config_version=cfg.expected_config,initialized=true WHERE deployment_id=cfg.deployment_id;
 RETURN QUERY SELECT gen,false;
END $fn$;


CREATE FUNCTION rb_authority.lifecycle_apply_v2(
 payload jsonb,
 p_shared_writers jsonb,
 token_digest text,
 expected_config text,
 minimum_lifetime integer
) RETURNS TABLE(generation bigint, replayed boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE
 cfg record;
 item jsonb;
 seen_scopes text[] := ARRAY[]::text[];
 applied record;
 want_present boolean;
 have_present boolean;
 want_accounts text[];
 have_accounts text[];
BEGIN
 SELECT * INTO cfg FROM rb_authority.lifecycle_logins WHERE login_name=session_user;
 IF NOT FOUND THEN RAISE EXCEPTION 'unbound lifecycle login' USING ERRCODE='42501'; END IF;
 IF jsonb_typeof(payload) IS DISTINCT FROM 'object' OR jsonb_typeof(payload->'accounts') IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION 'snapshot admission' USING ERRCODE='23514';
 END IF;
 IF p_shared_writers IS NOT NULL THEN
  IF octet_length(p_shared_writers::text) > 1048576 OR jsonb_typeof(p_shared_writers) IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
  END IF;
  FOR item IN SELECT value FROM jsonb_array_elements(p_shared_writers) LOOP
   IF NOT COALESCE(rb_authority.lifecycle_shape(item, ARRAY['scope','accounts']), false) THEN
    RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
   END IF;
   IF item->>'scope' IS DISTINCT FROM 'organisation' THEN
    RAISE EXCEPTION 'shared_writers_scope_unsupported' USING ERRCODE='23514';
   END IF;
   IF (item->>'scope') = ANY(seen_scopes) THEN
    RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
   END IF;
   seen_scopes := array_append(seen_scopes, item->>'scope');
   IF jsonb_typeof(item->'accounts') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
   END IF;
   IF EXISTS(
    SELECT 1 FROM jsonb_array_elements(item->'accounts') a
    WHERE NOT COALESCE(rb_authority.lifecycle_text(a), false)
   ) THEN
    RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
   END IF;
   IF EXISTS(
    SELECT 1 FROM jsonb_array_elements_text(item->'accounts') a(id)
    GROUP BY a.id HAVING count(*) > 1
   ) THEN
    RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
   END IF;
   IF EXISTS(
    SELECT 1 FROM jsonb_array_elements_text(item->'accounts') a(id)
    WHERE NOT EXISTS(
     SELECT 1 FROM jsonb_array_elements(payload->'accounts') acc
     WHERE acc->>'id' = a.id AND (acc->>'active')::boolean IS TRUE
    )
   ) THEN
    RAISE EXCEPTION 'shared_writers_malformed' USING ERRCODE='23514';
   END IF;
  END LOOP;
 END IF;

 SELECT g.generation, g.replayed INTO applied
 FROM rb_authority.lifecycle_apply(payload - 'shared_writers', token_digest, expected_config, minimum_lifetime) AS g;

 want_present := (p_shared_writers IS NOT NULL);
 IF NOT applied.replayed THEN
  IF want_present THEN
   INSERT INTO rb_authority.shared_writer_generations(deployment_id, generation)
   VALUES(cfg.deployment_id, applied.generation);
   INSERT INTO rb_authority.shared_writers(deployment_id, generation, scope, account)
   SELECT cfg.deployment_id, applied.generation, sw_elem.val->>'scope', acct.val
   FROM jsonb_array_elements(p_shared_writers) AS sw_elem(val),
        jsonb_array_elements_text(sw_elem.val->'accounts') AS acct(val);
  END IF;
 ELSE
  have_present := EXISTS(
   SELECT 1 FROM rb_authority.shared_writer_generations swg
   WHERE swg.deployment_id=cfg.deployment_id AND swg.generation=applied.generation
  );
  IF have_present IS DISTINCT FROM want_present THEN
   RAISE EXCEPTION 'replay conflict/shared_writers' USING ERRCODE='23514';
  END IF;
  IF want_present THEN
   SELECT COALESCE(array_agg(DISTINCT acct.val ORDER BY acct.val), ARRAY[]::text[]) INTO want_accounts
   FROM jsonb_array_elements(p_shared_writers) AS sw_elem(val),
        jsonb_array_elements_text(sw_elem.val->'accounts') AS acct(val);
   SELECT COALESCE(array_agg(sw.account ORDER BY sw.account), ARRAY[]::text[]) INTO have_accounts
   FROM rb_authority.shared_writers sw
   WHERE sw.deployment_id=cfg.deployment_id AND sw.generation=applied.generation AND sw.scope='organisation';
   IF want_accounts IS DISTINCT FROM have_accounts THEN
    RAISE EXCEPTION 'replay conflict/shared_writers' USING ERRCODE='23514';
   END IF;
  END IF;
 END IF;
 RETURN QUERY SELECT applied.generation, applied.replayed;
END $fn$;

-- ---- 3. Native capability read scope & catalog parity ----

CREATE OR REPLACE FUNCTION rb_access.native_scope(
 p_deployment uuid, p_chain uuid, p_subject text, p_groups text[], p_issuer text, p_audience text
) RETURNS TABLE(
 ready boolean, checked_at timestamptz, principal_id text, mapping_epoch bigint,
 binding_version bigint, acl_epoch bigint, authority_generation bigint, compartment_ids text[]
) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg := rb_access.native_context(p_deployment, p_chain);
 IF p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 256 OR p_groups IS NULL
    OR cardinality(p_groups) > 256 OR EXISTS(SELECT 1 FROM unnest(p_groups) g WHERE g IS NULL OR length(g) > 256)
    OR p_issuer IS NULL OR p_audience IS NULL THEN
  RAISE EXCEPTION 'native claims bounds' USING ERRCODE='23514';
 END IF;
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
  UNION
  SELECT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.kind='base' AND c.state='active'
 )
 SELECT tick.ready, tick.checked_at, e.principal_id, e.mapping_epoch, e.binding_version,
  e.acl_epoch, e.authority_generation,
  ARRAY(SELECT id::text FROM ids ORDER BY id) AS compartment_ids
 FROM tick LEFT JOIN eligible e ON true;
END $f$;

CREATE FUNCTION rb_access.native_scope_v2(
 p_deployment uuid, p_chain uuid, p_subject text, p_groups text[], p_issuer text, p_audience text
) RETURNS TABLE(
 ready boolean, checked_at timestamptz, principal_id text, mapping_epoch bigint,
 binding_version bigint, acl_epoch bigint, authority_generation bigint,
 compartment_ids text[], owned_compartment_ids text[]
) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg := rb_access.native_context(p_deployment, p_chain);
 IF p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 256 OR p_groups IS NULL
    OR cardinality(p_groups) > 256 OR EXISTS(SELECT 1 FROM unnest(p_groups) g WHERE g IS NULL OR length(g) > 256)
    OR p_issuer IS NULL OR p_audience IS NULL THEN
  RAISE EXCEPTION 'native claims bounds' USING ERRCODE='23514';
 END IF;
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
  UNION
  SELECT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.kind='base' AND c.state='active'
 ), owned AS (
  SELECT c.id
  FROM eligible e JOIN rb_authority.compartments c
   ON c.deployment_id=e.id AND c.kind='personal' AND c.state='active' AND c.stable_id=e.principal_id
  JOIN ids i ON i.id=c.id
 )
 SELECT tick.ready, tick.checked_at, e.principal_id, e.mapping_epoch, e.binding_version,
  e.acl_epoch, e.authority_generation,
  ARRAY(SELECT id::text FROM ids ORDER BY id) AS compartment_ids,
  ARRAY(SELECT id::text FROM owned ORDER BY id) AS owned_compartment_ids
 FROM tick LEFT JOIN eligible e ON true;
END $f$;

CREATE FUNCTION rb_access.native_compartment_catalog(p_deployment uuid, p_chain uuid)
RETURNS TABLE(id uuid, kind text, stable_id text, label text, state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg := rb_access.native_context(p_deployment, p_chain);
 RETURN QUERY
  SELECT c.id, c.kind, c.stable_id, c.label, c.state
  FROM rb_authority.compartments c
  WHERE c.deployment_id=cfg.deployment_id
  ORDER BY c.kind, c.stable_id, c.id;
END $f$;

CREATE FUNCTION rb_access.native_ensure_kf_bases(p_deployment uuid, p_chain uuid)
RETURNS TABLE(stable_id text, compartment_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE cfg rb_access.native_logins;
BEGIN
 cfg := rb_access.native_context(p_deployment, p_chain);
 RETURN QUERY SELECT b.stable_id, b.compartment_id FROM rb_authority.ensure_kf_bases(cfg.deployment_id) AS b;
END $f$;

-- ---- 4. Governor authority parity & KF proposal persistence ----

CREATE OR REPLACE FUNCTION rb_governor.store_compartment(p_deployment uuid, p_kind text, p_stable_id text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT c.id FROM rb_authority.compartments c
  WHERE c.deployment_id=p_deployment
   AND c.kind=CASE WHEN p_kind='public' AND p_stable_id IN ('rb:public','kf:public') THEN 'base' ELSE p_kind END
   AND c.stable_id=p_stable_id
   AND c.state='active'
   AND (p_kind IN ('personal','project','group')
     OR (p_kind='base' AND p_stable_id IN ('rb:shared','rb:public','kf:shared','kf:public','kf:projects','kf:sources'))
     OR (p_kind='public' AND p_stable_id IN ('rb:public','kf:public'))) $f$;

CREATE FUNCTION rb_governor.write_scope(
 p_deployment uuid, p_subject text, p_groups text[], p_issuer text, p_audience text
) RETURNS TABLE(
 ready boolean, checked_at timestamptz, principal_id text, authority_generation bigint, acl_epoch bigint,
 read_compartments uuid[], write_compartments uuid[], group_ids text[],
 shared_writers_present boolean, shared_writers text[]
) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 IF p_deployment IS NULL OR p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 256
    OR p_groups IS NULL OR cardinality(p_groups) > 256
    OR EXISTS(SELECT 1 FROM unnest(p_groups) g WHERE g IS NULL OR length(g) > 256)
    OR p_issuer IS NULL OR p_audience IS NULL THEN
  RAISE EXCEPTION 'governor write_scope bounds' USING ERRCODE='23514';
 END IF;
 RETURN QUERY WITH tick AS MATERIALIZED (
  SELECT clock_timestamp() AS checked_at,
         NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off' AS ready
 ), ctx AS (
  SELECT d.*, p.principal_id, p.active AS principal_active, p.mapping_version AS binding_version
  FROM rb_authority.deployments d
  LEFT JOIN rb_authority.principal_bindings p ON p.deployment_id=d.id AND p.assertion_subject=p_subject
  WHERE d.id=p_deployment AND d.issuer=p_issuer AND d.audience=p_audience
 ), eligible AS (
  SELECT ctx.*, tick.checked_at FROM ctx CROSS JOIN tick
  WHERE tick.ready AND NOT ctx.denied AND ctx.authority_generation>0
  AND ctx.principal_active AND ctx.binding_version=ctx.mapping_epoch
  AND tick.checked_at<ctx.authority_expires_at
 ), read_ids AS (
  SELECT DISTINCT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.state='active'
  JOIN rb_authority.compartment_grants g ON g.deployment_id=e.id AND g.compartment_id=c.id AND g.operation='read'
  WHERE (g.subject_type='user' AND g.subject_id=e.principal_id)
  OR (g.subject_type='group' AND EXISTS (
   SELECT 1 FROM rb_authority.group_bindings gb
   WHERE gb.deployment_id=e.id AND gb.active AND gb.group_id=g.subject_id AND gb.assertion_group=ANY(p_groups::text[])
  ))
  UNION
  SELECT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.kind='base' AND c.state='active'
 ), write_ids AS (
  SELECT DISTINCT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.state='active'
  JOIN rb_authority.compartment_grants g ON g.deployment_id=e.id AND g.compartment_id=c.id AND g.operation='write'
  WHERE (g.subject_type='user' AND g.subject_id=e.principal_id)
  OR (g.subject_type='group' AND EXISTS (
   SELECT 1 FROM rb_authority.group_bindings gb
   WHERE gb.deployment_id=e.id AND gb.active AND gb.group_id=g.subject_id AND gb.assertion_group=ANY(p_groups::text[])
  ))
 ), grp_ids AS (
  SELECT DISTINCT gb.group_id
  FROM eligible e JOIN rb_authority.group_bindings gb
   ON gb.deployment_id=e.id AND gb.active AND gb.assertion_group=ANY(p_groups::text[])
 )
 SELECT tick.ready, tick.checked_at, e.principal_id, e.authority_generation, e.acl_epoch,
  ARRAY(SELECT id FROM read_ids ORDER BY id) AS read_compartments,
  ARRAY(SELECT id FROM write_ids ORDER BY id) AS write_compartments,
  ARRAY(SELECT group_id FROM grp_ids ORDER BY group_id) AS group_ids,
  (e.id IS NOT NULL AND EXISTS(
   SELECT 1 FROM rb_authority.shared_writer_generations swg
   WHERE swg.deployment_id=e.id AND swg.generation=e.authority_generation
  )) AS shared_writers_present,
  ARRAY(
   SELECT sw.account FROM rb_authority.shared_writers sw
   WHERE e.id IS NOT NULL AND sw.deployment_id=e.id
    AND sw.generation=e.authority_generation AND sw.scope='organisation'
   ORDER BY sw.account
  ) AS shared_writers
 FROM tick LEFT JOIN eligible e ON true;
END $f$;

CREATE FUNCTION rb_governor.compartment_meta(p_deployment uuid, p_compartment_id uuid)
RETURNS TABLE(id uuid, kind text, stable_id text, label text, state text, read_subjects jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT c.id, c.kind, c.stable_id, c.label, c.state,
  COALESCE(
   (SELECT jsonb_agg(jsonb_build_array(g.subject_type, g.subject_id) ORDER BY g.subject_type, g.subject_id)
    FROM rb_authority.compartment_grants g
    WHERE g.deployment_id=c.deployment_id AND g.compartment_id=c.id AND g.operation='read'),
   '[]'::jsonb
  ) AS read_subjects
 FROM rb_authority.compartments c
 WHERE c.deployment_id=p_deployment AND c.id=p_compartment_id
$f$;

CREATE FUNCTION rb_governor.active_compartments(p_deployment uuid)
RETURNS TABLE(id uuid, kind text, stable_id text, label text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT c.id, c.kind, c.stable_id, c.label
 FROM rb_authority.compartments c
 WHERE c.deployment_id=p_deployment AND c.state='active'
 ORDER BY c.id
$f$;

CREATE FUNCTION rb_governor.ledger_state(p_deployment uuid)
RETURNS TABLE(acl_epoch bigint, authority_generation bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT d.acl_epoch, d.authority_generation
 FROM rb_authority.deployments d
 WHERE d.id=p_deployment
$f$;

CREATE FUNCTION rb_governor.ensure_kf_bases(p_deployment uuid)
RETURNS TABLE(stable_id text, compartment_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT k.stable_id, k.compartment_id
 FROM rb_authority.ensure_kf_bases(p_deployment) AS k
$f$;

CREATE TABLE rb_governor.kf_proposals(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 id text NOT NULL CHECK(length(id) BETWEEN 1 AND 64),
 sub text NOT NULL CHECK(length(sub) BETWEEN 1 AND 256),
 account text NOT NULL CHECK(length(account) BETWEEN 1 AND 256),
 op text NOT NULL CHECK(op IN ('capture','update')),
 kf_preview_id text NOT NULL CHECK(length(kf_preview_id) BETWEEN 1 AND 256),
 kf_path text NOT NULL CHECK(length(kf_path) BETWEEN 1 AND 1024),
 kf_path_sha256 text NOT NULL CHECK(kf_path_sha256 ~ '^[0-9a-f]{64}$'),
 content_sha256 text NOT NULL CHECK(content_sha256 ~ '^[0-9a-f]{64}$'),
 byte_length integer NOT NULL CHECK(byte_length BETWEEN 1 AND 524288),
 target_cid uuid NOT NULL,
 target_kind text NOT NULL CHECK(target_kind IN ('personal','project','base','group','public')),
 actor text CHECK(actor IS NULL OR length(actor) BETWEEN 1 AND 256),
 project text,
 task text,
 expected_revision text NOT NULL CHECK(expected_revision='absent' OR expected_revision ~ '^[0-9a-f]{64}$'),
 revision_of_ref text,
 basis_json text NOT NULL DEFAULT '[]',
 basis_kind text CHECK(basis_kind IS NULL OR basis_kind IN ('task','project_write','personal','shared','group_write','public_write')),
 digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),
 generation bigint CHECK(generation IS NULL OR generation >= 0),
 status text NOT NULL DEFAULT 'open' CHECK(status IN ('open','committed','expired','refused','unverified')),
 expires bigint NOT NULL CHECK(expires > 0),
 committed bigint CHECK(committed IS NULL OR committed >= 0),
 result_json text,
 created bigint NOT NULL CHECK(created >= 0),
 PRIMARY KEY(deployment_id, id),
 FOREIGN KEY(deployment_id, target_cid) REFERENCES rb_authority.compartments(deployment_id, id),
 FOREIGN KEY(deployment_id, account) REFERENCES rb_authority.principal_bindings(deployment_id, principal_id)
);
CREATE INDEX kf_proposals_open_lookup ON rb_governor.kf_proposals(deployment_id, status, expires, account);
REVOKE ALL ON rb_governor.kf_proposals FROM PUBLIC;

CREATE FUNCTION rb_governor.kf_proposal_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'kf proposals are never deleted' USING ERRCODE='23514';
 END IF;
 IF ROW(NEW.deployment_id,NEW.id,NEW.sub,NEW.account,NEW.op,NEW.kf_preview_id,NEW.kf_path,NEW.kf_path_sha256,
        NEW.content_sha256,NEW.byte_length,NEW.target_cid,NEW.target_kind,NEW.actor,NEW.project,NEW.task,
        NEW.expected_revision,NEW.revision_of_ref,NEW.basis_json,NEW.basis_kind,NEW.generation,NEW.expires,NEW.created)
    IS DISTINCT FROM
    ROW(OLD.deployment_id,OLD.id,OLD.sub,OLD.account,OLD.op,OLD.kf_preview_id,OLD.kf_path,OLD.kf_path_sha256,
        OLD.content_sha256,OLD.byte_length,OLD.target_cid,OLD.target_kind,OLD.actor,OLD.project,OLD.task,
        OLD.expected_revision,OLD.revision_of_ref,OLD.basis_json,OLD.basis_kind,OLD.generation,OLD.expires,OLD.created) THEN
  RAISE EXCEPTION 'immutable kf proposal identity' USING ERRCODE='23514';
 END IF;
 IF NEW.status IS DISTINCT FROM OLD.status AND NOT (
    (OLD.status='open' AND NEW.status IN ('committed','expired','refused','unverified'))
    OR (OLD.status='committed' AND NEW.status='unverified')) THEN
  RAISE EXCEPTION 'a kf proposal status moves forward only' USING ERRCODE='23514';
 END IF;
 IF OLD.status<>'open' AND NEW.digest IS DISTINCT FROM OLD.digest THEN
  RAISE EXCEPTION 'a closed kf proposal keeps its digest' USING ERRCODE='23514';
 END IF;
 IF OLD.status='committed' AND NEW.committed IS DISTINCT FROM OLD.committed THEN
  RAISE EXCEPTION 'a committed kf proposal keeps its commit timestamp' USING ERRCODE='23514';
 END IF;
 IF OLD.status='committed' AND NEW.status='committed' AND NEW.result_json IS DISTINCT FROM OLD.result_json THEN
  RAISE EXCEPTION 'a committed kf proposal keeps its result' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER kf_proposal_guard BEFORE UPDATE OR DELETE ON rb_governor.kf_proposals
 FOR EACH ROW EXECUTE FUNCTION rb_governor.kf_proposal_guard();

CREATE FUNCTION rb_governor.kf_proposal_no_truncate() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 RAISE EXCEPTION 'kf proposals are never truncated' USING ERRCODE='23514';
END $f$;
CREATE TRIGGER kf_proposals_no_truncate BEFORE TRUNCATE ON rb_governor.kf_proposals
 FOR EACH STATEMENT EXECUTE FUNCTION rb_governor.kf_proposal_no_truncate();

-- ---- 5. rb_archive: segmented WORM SQLite audit & custody archive ----

CREATE SCHEMA rb_archive;
REVOKE ALL ON SCHEMA rb_archive FROM PUBLIC;

CREATE TABLE rb_archive.cutover_manifests(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 segment_no integer NOT NULL CHECK(segment_no >= 1),
 mode text NOT NULL CHECK(mode IN ('prefix','retire')),
 from_seq bigint NOT NULL CHECK(from_seq >= 0),
 to_seq bigint NOT NULL CHECK(to_seq >= from_seq),
 event_count bigint NOT NULL CHECK(event_count >= 0),
 head_digest text NOT NULL CHECK(head_digest='' OR head_digest ~ '^[0-9a-f]{64}$'),
 sqlite_control_sha256 text CHECK(sqlite_control_sha256 IS NULL OR sqlite_control_sha256 ~ '^[0-9a-f]{64}$'),
 retired boolean NOT NULL DEFAULT false,
 recorded_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(deployment_id, segment_no),
 CHECK((mode='prefix' AND NOT retired) OR (mode='retire' AND retired)),
 CHECK((event_count=0 AND from_seq=0 AND to_seq=0 AND head_digest='')
       OR (event_count=0 AND from_seq>=1 AND from_seq=to_seq AND head_digest ~ '^[0-9a-f]{64}$')
       OR (event_count>0 AND from_seq>=1 AND to_seq>=from_seq AND event_count=to_seq-from_seq+1 AND head_digest ~ '^[0-9a-f]{64}$'))
);
CREATE UNIQUE INDEX cutover_manifests_retired_once ON rb_archive.cutover_manifests(deployment_id) WHERE retired;
REVOKE ALL ON rb_archive.cutover_manifests FROM PUBLIC;

CREATE TABLE rb_archive.legacy_sqlite_events(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 segment_no integer NOT NULL CHECK(segment_no >= 1),
 seq bigint NOT NULL CHECK(seq >= 1),
 body text NOT NULL CHECK(octet_length(body) BETWEEN 2 AND 1048576),
 previous_digest text NOT NULL CHECK(previous_digest='' OR previous_digest ~ '^[0-9a-f]{64}$'),
 digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),
 recorded_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(deployment_id, seq)
);
CREATE INDEX legacy_sqlite_events_segment ON rb_archive.legacy_sqlite_events(deployment_id, segment_no, seq);
REVOKE ALL ON rb_archive.legacy_sqlite_events FROM PUBLIC;

CREATE TABLE rb_archive.legacy_sqlite_write_proposals(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 segment_no integer NOT NULL CHECK(segment_no >= 1),
 id text NOT NULL CHECK(length(id) BETWEEN 1 AND 64),
 sub text,
 account text,
 op text,
 kf_preview_id text,
 kf_path text,
 kf_path_sha256 text,
 target_cid text,
 task text,
 project text,
 expected_revision text,
 content_sha256 text,
 basis_json text,
 basis_kind text,
 digest text,
 status text,
 expires bigint,
 committed bigint,
 result_json text,
 created bigint,
 recorded_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(deployment_id, id)
);
REVOKE ALL ON rb_archive.legacy_sqlite_write_proposals FROM PUBLIC;

CREATE FUNCTION rb_archive.immutable_archive_row() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 RAISE EXCEPTION 'archive records are immutable' USING ERRCODE='23514';
END $f$;

CREATE FUNCTION rb_archive.verify_legacy_event() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE
 is_retired boolean;
 sealed_to bigint;
 max_seg integer;
 prior_digest text;
 parsed jsonb;
 computed text;
BEGIN
 SELECT EXISTS(
  SELECT 1 FROM rb_archive.cutover_manifests m
  WHERE m.deployment_id=NEW.deployment_id AND m.retired
 ) INTO is_retired;
 IF is_retired THEN
  RAISE EXCEPTION 'legacy archive retired for deployment' USING ERRCODE='23514';
 END IF;
 SELECT COALESCE(MAX(m.to_seq), 0), COALESCE(MAX(m.segment_no), 0)
 INTO sealed_to, max_seg
 FROM rb_archive.cutover_manifests m WHERE m.deployment_id=NEW.deployment_id;
 IF NEW.segment_no <> max_seg + 1 THEN
  RAISE EXCEPTION 'legacy event segment_no out of sequence' USING ERRCODE='23514';
 END IF;
 IF NEW.seq <= sealed_to THEN
  RAISE EXCEPTION 'legacy event sequence behind sealed manifest' USING ERRCODE='23514';
 END IF;
 IF NEW.seq = 1 THEN
  IF NEW.previous_digest <> '' THEN
   RAISE EXCEPTION 'legacy genesis previous_digest must be empty' USING ERRCODE='23514';
  END IF;
 ELSE
  SELECT e.digest INTO prior_digest
  FROM rb_archive.legacy_sqlite_events e
  WHERE e.deployment_id=NEW.deployment_id AND e.seq=NEW.seq - 1;
  IF NOT FOUND THEN
   RAISE EXCEPTION 'missing predecessor legacy event' USING ERRCODE='23514';
  END IF;
  IF NEW.previous_digest IS DISTINCT FROM prior_digest THEN
   RAISE EXCEPTION 'legacy event chain break' USING ERRCODE='23514';
  END IF;
 END IF;
 parsed := NEW.body::jsonb;
 IF jsonb_typeof(parsed) IS DISTINCT FROM 'object'
    OR (parsed->>'kind') IS NULL
    OR (parsed->>'kind') NOT IN ('control','access','write')
    OR jsonb_typeof(parsed->'schema_version') IS DISTINCT FROM 'number'
    OR (parsed->>'schema_version') NOT IN ('1','2') THEN
  RAISE EXCEPTION 'legacy event body shape refused' USING ERRCODE='23514';
 END IF;
 computed := pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(NEW.previous_digest || NEW.body, 'UTF8')), 'hex');
 IF NEW.digest IS DISTINCT FROM computed THEN
  RAISE EXCEPTION 'legacy event digest mismatch' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;

CREATE FUNCTION rb_archive.verify_cutover_manifest() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE
 prev record;
 stats record;
 tail_digest text;
BEGIN
 IF EXISTS(SELECT 1 FROM rb_archive.cutover_manifests m WHERE m.deployment_id=NEW.deployment_id AND m.retired) THEN
  RAISE EXCEPTION 'archive already retired for deployment' USING ERRCODE='23514';
 END IF;
 SELECT m.segment_no, m.to_seq, m.head_digest INTO prev
 FROM rb_archive.cutover_manifests m
 WHERE m.deployment_id=NEW.deployment_id
 ORDER BY m.segment_no DESC LIMIT 1;
 IF NOT FOUND THEN
  IF NEW.segment_no <> 1 THEN
   RAISE EXCEPTION 'first cutover manifest must have segment_no=1' USING ERRCODE='23514';
  END IF;
  IF NEW.event_count = 0 THEN
   IF NEW.mode <> 'retire' OR NEW.from_seq <> 0 OR NEW.to_seq <> 0 OR NEW.head_digest <> ''
      OR EXISTS(SELECT 1 FROM rb_archive.legacy_sqlite_events e WHERE e.deployment_id=NEW.deployment_id) THEN
    RAISE EXCEPTION 'empty cutover manifest mismatch' USING ERRCODE='23514';
   END IF;
   RETURN NEW;
  END IF;
  IF NEW.from_seq <> 1 THEN
   RAISE EXCEPTION 'first cutover manifest must start at seq=1' USING ERRCODE='23514';
  END IF;
 ELSE
  IF NEW.segment_no <> prev.segment_no + 1 THEN
   RAISE EXCEPTION 'cutover manifest segment gap' USING ERRCODE='23514';
  END IF;
  IF NEW.event_count = 0 THEN
   IF NEW.mode <> 'retire' OR NEW.from_seq <> prev.to_seq OR NEW.to_seq <> prev.to_seq
      OR NEW.head_digest IS DISTINCT FROM prev.head_digest
      OR EXISTS(SELECT 1 FROM rb_archive.legacy_sqlite_events e WHERE e.deployment_id=NEW.deployment_id AND e.seq > prev.to_seq) THEN
    RAISE EXCEPTION 'empty retire cutover manifest mismatch' USING ERRCODE='23514';
   END IF;
   RETURN NEW;
  END IF;
  IF NEW.from_seq <> prev.to_seq + 1 THEN
   RAISE EXCEPTION 'cutover manifest sequence gap' USING ERRCODE='23514';
  END IF;
 END IF;
 SELECT COUNT(*) AS n, MIN(e.seq) AS lo, MAX(e.seq) AS hi INTO stats
 FROM rb_archive.legacy_sqlite_events e
 WHERE e.deployment_id=NEW.deployment_id AND e.segment_no=NEW.segment_no;
 IF stats.n <> NEW.event_count OR stats.lo <> NEW.from_seq OR stats.hi <> NEW.to_seq
    OR EXISTS(SELECT 1 FROM rb_archive.legacy_sqlite_events e WHERE e.deployment_id=NEW.deployment_id AND e.seq > NEW.to_seq) THEN
  RAISE EXCEPTION 'cutover manifest event range mismatch' USING ERRCODE='23514';
 END IF;
 SELECT e.digest INTO tail_digest
 FROM rb_archive.legacy_sqlite_events e
 WHERE e.deployment_id=NEW.deployment_id AND e.seq=NEW.to_seq;
 IF tail_digest IS DISTINCT FROM NEW.head_digest THEN
  RAISE EXCEPTION 'cutover manifest head_digest mismatch' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;

CREATE FUNCTION rb_archive.guard_legacy_proposal() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE
 max_seg integer;
BEGIN
 IF EXISTS(SELECT 1 FROM rb_archive.cutover_manifests m WHERE m.deployment_id=NEW.deployment_id AND m.retired) THEN
  RAISE EXCEPTION 'legacy archive retired for deployment' USING ERRCODE='23514';
 END IF;
 SELECT COALESCE(MAX(m.segment_no), 0) INTO max_seg
 FROM rb_archive.cutover_manifests m WHERE m.deployment_id=NEW.deployment_id;
 IF NEW.segment_no <> max_seg + 1 THEN
  RAISE EXCEPTION 'legacy proposal segment_no out of sequence' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;

CREATE TRIGGER cutover_manifests_verify BEFORE INSERT ON rb_archive.cutover_manifests
 FOR EACH ROW EXECUTE FUNCTION rb_archive.verify_cutover_manifest();
CREATE TRIGGER cutover_manifests_immutable BEFORE UPDATE OR DELETE ON rb_archive.cutover_manifests
 FOR EACH ROW EXECUTE FUNCTION rb_archive.immutable_archive_row();
CREATE TRIGGER legacy_sqlite_events_verify BEFORE INSERT ON rb_archive.legacy_sqlite_events
 FOR EACH ROW EXECUTE FUNCTION rb_archive.verify_legacy_event();
CREATE TRIGGER legacy_sqlite_events_immutable BEFORE UPDATE OR DELETE ON rb_archive.legacy_sqlite_events
 FOR EACH ROW EXECUTE FUNCTION rb_archive.immutable_archive_row();
CREATE TRIGGER legacy_sqlite_proposals_guard BEFORE INSERT ON rb_archive.legacy_sqlite_write_proposals
 FOR EACH ROW EXECUTE FUNCTION rb_archive.guard_legacy_proposal();
CREATE TRIGGER legacy_sqlite_proposals_immutable BEFORE UPDATE OR DELETE ON rb_archive.legacy_sqlite_write_proposals
 FOR EACH ROW EXECUTE FUNCTION rb_archive.immutable_archive_row();
CREATE TRIGGER cutover_manifests_no_truncate BEFORE TRUNCATE ON rb_archive.cutover_manifests
 FOR EACH STATEMENT EXECUTE FUNCTION rb_archive.immutable_archive_row();
CREATE TRIGGER legacy_sqlite_events_no_truncate BEFORE TRUNCATE ON rb_archive.legacy_sqlite_events
 FOR EACH STATEMENT EXECUTE FUNCTION rb_archive.immutable_archive_row();
CREATE TRIGGER legacy_sqlite_proposals_no_truncate BEFORE TRUNCATE ON rb_archive.legacy_sqlite_write_proposals
 FOR EACH STATEMENT EXECUTE FUNCTION rb_archive.immutable_archive_row();

-- ---- 6. Explicit PUBLIC EXECUTE revocation on every 0027 function ----

REVOKE ALL ON FUNCTION
 rb_authority.ensure_kf_bases(uuid),
 rb_authority.lifecycle_apply(jsonb,text,text,integer),
 rb_authority.lifecycle_apply_v2(jsonb,jsonb,text,text,integer),
 rb_access.native_scope(uuid,uuid,text,text[],text,text),
 rb_access.native_scope_v2(uuid,uuid,text,text[],text,text),
 rb_access.native_compartment_catalog(uuid,uuid),
 rb_access.native_ensure_kf_bases(uuid,uuid),
 rb_governor.store_compartment(uuid,text,text),
 rb_governor.write_scope(uuid,text,text[],text,text),
 rb_governor.compartment_meta(uuid,uuid),
 rb_governor.active_compartments(uuid),
 rb_governor.ledger_state(uuid),
 rb_governor.ensure_kf_bases(uuid),
 rb_archive.immutable_archive_row(),
 rb_archive.verify_legacy_event(),
 rb_archive.verify_cutover_manifest(),
 rb_archive.guard_legacy_proposal()
FROM PUBLIC;
