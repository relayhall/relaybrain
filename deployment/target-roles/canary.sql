-- Future-function default qualification (docs/native-capability-integration.md).
-- NOT EXECUTED BY THIS CANDIDATE. Run as a superuser in the disposable database:
--   psql -v ON_ERROR_STOP=1 -f canary.sql
-- Everything happens inside one transaction that ends in ROLLBACK: no canary
-- function, temporary schema grant or state survives, whether it passes or fails.
-- For each creator identity it creates a harmless canary function as that role,
-- proves PUBLIC and every runtime login hold no EXECUTE on it (function-level
-- check first, then an actual call under SET LOCAL ROLE), then drops it.
-- Any failure raises 'canary executable ...' and psql exits non-zero.
-- The function-level proof is has_function_privilege (independent of schema
-- USAGE). The actual call under SET LOCAL ROLE is a second, coarser check:
-- for relaybrain_native/relaybrain_channel it fails already at rb_authority
-- schema USAGE, which is also a denial; it does not replace the first check.
BEGIN;
GRANT USAGE,CREATE ON SCHEMA rb_authority TO relaybrain_migration_owner,relaybrain_capability_owner,
 relaybrain_channel_owner,relaybrain_native_owner,relaybrain_lexical_owner; -- rolled back below

DO $canary$
DECLARE creator text; runtime text; ok boolean; canary oid;
BEGIN
 FOREACH creator IN ARRAY ARRAY['relaybrain_migration_owner','relaybrain_capability_owner','relaybrain_channel_owner',
   'relaybrain_native_owner','relaybrain_lexical_owner'] LOOP
  EXECUTE format('SET LOCAL ROLE %I',creator);
  EXECUTE format('CREATE FUNCTION rb_authority.rb_canary_%s() RETURNS integer LANGUAGE sql AS %L',creator,'SELECT 1');
  RESET ROLE;
  SELECT p.oid INTO canary FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
   WHERE n.nspname='rb_authority' AND p.proname='rb_canary_'||creator;
  IF canary IS NULL THEN RAISE EXCEPTION 'canary missing for creator %',creator; END IF;
  IF pg_catalog.has_function_privilege('public',canary,'EXECUTE')
  THEN RAISE EXCEPTION 'canary executable by PUBLIC for creator %',creator; END IF;
  FOREACH runtime IN ARRAY ARRAY['relaybrain_lifecycle','relaybrain_native','relaybrain_channel'] LOOP
   IF pg_catalog.has_function_privilege(runtime,canary,'EXECUTE')
   THEN RAISE EXCEPTION 'canary executable by % for creator % (function privilege)',runtime,creator; END IF;
   EXECUTE format('SET LOCAL ROLE %I',runtime);
   ok:=false;
   BEGIN
    EXECUTE format('SELECT rb_authority.rb_canary_%s()',creator);
   EXCEPTION WHEN insufficient_privilege THEN ok:=true;
   END;
   RESET ROLE;
   IF NOT ok THEN RAISE EXCEPTION 'canary executable by % for creator % (actual call)',runtime,creator; END IF;
  END LOOP;
  EXECUTE format('DROP FUNCTION rb_authority.rb_canary_%s()',creator);
  RAISE NOTICE 'canary ok for creator %',creator;
 END LOOP;
END $canary$;
ROLLBACK;
