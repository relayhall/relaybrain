-- Read-only smoke of the store capabilities of migrations 0015 (rollback verifier) and 0016 (bound vector search)
-- after a stage (docs/store-capabilities-stage.md). NOT A PROVISIONING FILE: it grants nothing.
-- Run as a superuser of the staged database, after the runner and every provisioning file:
--   psql -v ON_ERROR_STOP=1 -f deployment/target-roles/smoke-store-capabilities.sql
-- Everything happens inside one transaction that ends in ROLLBACK, as canary.sql does: whether it passes or fails,
-- nothing it does survives (no journal row, no preparation, no setting). Any failure raises 'store capabilities smoke:
-- ...' and psql exits non-zero; success prints the NOTICE 'store capabilities smoke: ok'.
-- It checks:
-- 1. rb_model.verify_rollback: owned by relaybrain_migration_owner, SECURITY DEFINER, search_path=pg_catalog,
--    executable by exactly relaybrain_ingest and its owner among ALL non-superuser roles of the cluster (a grant to
--    a role outside the relaybrain_ prefix counts as much as one inside it; superuser roles aside);
--    0011's CHECK rollback_preparations_unverified_at_0011 is gone and the five 0011/0015 guard triggers are enabled;
-- 2. the verifier runs end to end AS ITS CALLER (SET LOCAL ROLE relaybrain_ingest) and refuses an unknown preparation
--    with R1's message (23503) and a NULL argument with 22004, writing nothing;
-- 3. rb_model.search_projections: owned by relaybrain_vector_owner, SECURITY DEFINER, search_path=pg_catalog,
--    executable by exactly relaybrain_native and its owner among ALL non-superuser roles; the owner holds no table-level SELECT on the seven
--    tables it reads (column grants only, provision-store-capabilities.sql);
-- 4. the binding refuses this session (it is bound to no deployment) with 42501 'vector binding', as the native login.
BEGIN;

DO $smoke$
DECLARE r record; v_names text[]; v_message text; v_journal bigint; v_after bigint; v_table text;
BEGIN
 SELECT count(*) INTO v_journal FROM rb_model.rollback_verifications;

 -- 1. the verifier and the guards
 SELECT pg_catalog.pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS definer, p.proconfig AS config INTO r
  FROM pg_catalog.pg_proc p WHERE p.oid='rb_model.verify_rollback(uuid,uuid)'::regprocedure;
 IF r.owner IS DISTINCT FROM 'relaybrain_migration_owner' OR r.definer IS NOT TRUE
  OR r.config IS DISTINCT FROM ARRAY['search_path=pg_catalog'] THEN
  RAISE EXCEPTION 'store capabilities smoke: rb_model.verify_rollback shape % % %', r.owner, r.definer, r.config;
 END IF;
 SELECT array_agg(a.rolname::text ORDER BY a.rolname) INTO v_names FROM pg_catalog.pg_roles a
  WHERE NOT a.rolsuper
  AND pg_catalog.has_function_privilege(a.oid,'rb_model.verify_rollback(uuid,uuid)'::regprocedure,'EXECUTE');
 IF v_names IS DISTINCT FROM ARRAY['relaybrain_ingest','relaybrain_migration_owner'] THEN
  RAISE EXCEPTION 'store capabilities smoke: rb_model.verify_rollback executors %', v_names;
 END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conname='rollback_preparations_unverified_at_0011'
   AND c.conrelid='rb_model.rollback_preparations'::regclass) THEN
  RAISE EXCEPTION 'store capabilities smoke: 0011''s reconciled=false CHECK is still present (0015 not applied)';
 END IF;
 SELECT array_agg(t.tgrelid::regclass::text||'.'||t.tgname::text ORDER BY t.tgrelid::regclass::text, t.tgname::text)
  INTO v_names FROM pg_catalog.pg_trigger t
  WHERE NOT t.tgisinternal AND t.tgenabled='O' AND (t.tgrelid, t.tgname) IN (
   ('rb_model.rollback_preparations'::regclass,'preparation_immutable'),
   ('rb_model.rollback_preparations'::regclass,'rollback_preparation_insert_guard'),
   ('rb_model.processing_generations'::regclass,'rollback_activation_guard'),
   ('rb_model.rollback_verifications'::regclass,'verification_immutable'),
   ('rb_model.rollback_verifications'::regclass,'verification_no_truncate'));
 IF coalesce(cardinality(v_names),0)<>5 THEN
  RAISE EXCEPTION 'store capabilities smoke: of the five rollback guard triggers only % are enabled', v_names;
 END IF;

 -- 2. the verifier as its caller
 EXECUTE 'SET LOCAL ROLE relaybrain_ingest';
 BEGIN
  PERFORM rb_model.verify_rollback(pg_catalog.gen_random_uuid(), pg_catalog.gen_random_uuid());
  RAISE EXCEPTION 'store capabilities smoke: the verifier accepted an unknown preparation';
 EXCEPTION WHEN foreign_key_violation THEN
  GET STACKED DIAGNOSTICS v_message = MESSAGE_TEXT;
  IF v_message<>'rollback refused: unknown preparation' THEN
   RAISE EXCEPTION 'store capabilities smoke: unexpected R1 refusal %', v_message;
  END IF;
 END;
 BEGIN
  PERFORM rb_model.verify_rollback(NULL, pg_catalog.gen_random_uuid());
  RAISE EXCEPTION 'store capabilities smoke: the verifier accepted a NULL deployment';
 EXCEPTION WHEN null_value_not_allowed THEN NULL;
 END;
 EXECUTE 'RESET ROLE';

 -- 3. the bound vector search
 SELECT pg_catalog.pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS definer, p.proconfig AS config INTO r
  FROM pg_catalog.pg_proc p
  WHERE p.oid='rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)'::regprocedure;
 IF r.owner IS DISTINCT FROM 'relaybrain_vector_owner' OR r.definer IS NOT TRUE
  OR r.config IS DISTINCT FROM ARRAY['search_path=pg_catalog'] THEN
  RAISE EXCEPTION 'store capabilities smoke: rb_model.search_projections shape % % %', r.owner, r.definer, r.config;
 END IF;
 SELECT array_agg(a.rolname::text ORDER BY a.rolname) INTO v_names FROM pg_catalog.pg_roles a
  WHERE NOT a.rolsuper AND pg_catalog.has_function_privilege(a.oid,
   'rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)'::regprocedure,'EXECUTE');
 IF v_names IS DISTINCT FROM ARRAY['relaybrain_native','relaybrain_vector_owner'] THEN
  RAISE EXCEPTION 'store capabilities smoke: rb_model.search_projections executors %', v_names;
 END IF;
 FOREACH v_table IN ARRAY ARRAY['rb_access.native_logins','rb_publication.heads','rb_authority.compartments',
   'rb_content.revisions','rb_model.projections','rb_model.generation_heads','rb_model.processing_generations'] LOOP
  IF pg_catalog.has_table_privilege('relaybrain_vector_owner',v_table,'SELECT') THEN
   RAISE EXCEPTION 'store capabilities smoke: relaybrain_vector_owner holds table-level SELECT on %', v_table;
  END IF;
 END LOOP;

 -- 4. the binding refuses an unbound session
 EXECUTE 'SET LOCAL ROLE relaybrain_native';
 BEGIN
  PERFORM * FROM rb_model.search_projections(pg_catalog.gen_random_uuid(),pg_catalog.gen_random_uuid(),
   pg_catalog.gen_random_uuid(),'[1,0]',ARRAY[pg_catalog.gen_random_uuid()],ARRAY['docs'],NULL,1,25,0,1);
  RAISE EXCEPTION 'store capabilities smoke: the vector search answered an unbound session';
 EXCEPTION WHEN insufficient_privilege THEN
  GET STACKED DIAGNOSTICS v_message = MESSAGE_TEXT;
  IF v_message<>'vector binding' THEN
   RAISE EXCEPTION 'store capabilities smoke: unexpected binding refusal %', v_message;
  END IF;
 END;
 EXECUTE 'RESET ROLE';

 SELECT count(*) INTO v_after FROM rb_model.rollback_verifications;
 IF v_after<>v_journal THEN
  RAISE EXCEPTION 'store capabilities smoke: the verification journal changed (% -> %)', v_journal, v_after;
 END IF;
 RAISE NOTICE 'store capabilities smoke: ok';
END $smoke$;

ROLLBACK;
