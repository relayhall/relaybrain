-- 0025_lifecycle_schema_v2_group_spaces.sql
-- Slice K0: Widen rb_authority.compartments.kind for 'group' and update
-- rb_authority.lifecycle_apply(jsonb,text,text,integer) to support schema_version 1 (13 keys)
-- and schema_version 2 (14 keys with group_spaces[]).

DO $guard$
DECLARE
 owner_name text;
 is_super boolean;
BEGIN
 IF to_regclass('rb_authority.compartments') IS NULL
    OR to_regclass('rb_authority.lifecycle_logins') IS NULL
    OR to_regprocedure('rb_authority.lifecycle_apply(jsonb,text,text,integer)') IS NULL THEN
  RAISE EXCEPTION '0025_lifecycle_schema_v2_group_spaces needs 0001_authority, 0002_lifecycle, 0005_lifecycle_capabilities'
   USING ERRCODE='55000';
 END IF;
 IF NOT EXISTS(
  SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='rb_authority.compartments'::regclass AND conname='compartments_kind_check' AND contype='c') THEN
  RAISE EXCEPTION '0025_lifecycle_schema_v2_group_spaces: missing compartments_kind_check' USING ERRCODE='55000';
 END IF;
 IF EXISTS(
  SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='rb_authority.compartments'::regclass AND conname='compartments_kind_check' AND contype='c'
   AND pg_catalog.pg_get_constraintdef(oid) LIKE '%group%') THEN
  RAISE EXCEPTION '0025_lifecycle_schema_v2_group_spaces is already applied' USING ERRCODE='55000';
 END IF;
 SELECT r.rolsuper INTO is_super FROM pg_catalog.pg_roles r WHERE r.rolname=current_user;
 SELECT pg_catalog.pg_get_userbyid(p.proowner) INTO owner_name
 FROM pg_catalog.pg_proc p WHERE p.oid='rb_authority.lifecycle_apply(jsonb,text,text,integer)'::regprocedure;
 IF NOT is_super AND owner_name IS DISTINCT FROM current_user THEN
  RAISE EXCEPTION '0025_lifecycle_schema_v2_group_spaces requires ownership of rb_authority.lifecycle_apply (currently owned by %)', owner_name
   USING ERRCODE='42501';
 END IF;
END
$guard$;

ALTER TABLE rb_authority.compartments
 DROP CONSTRAINT compartments_kind_check,
 ADD CONSTRAINT compartments_kind_check CHECK(kind IN ('personal','project','base','group'));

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

REVOKE ALL ON FUNCTION rb_authority.lifecycle_apply(jsonb,text,text,integer) FROM PUBLIC;
