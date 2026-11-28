-- Bind the immutable target logins to ONE deployment. IDEMPOTENT. NOT EXECUTED BY THIS CANDIDATE.
-- Run as the migration owner after provision.sql and explicit owner bootstrap
-- (lifecycle.bootstrap + register_synthetic_segment equivalents for the deployment).
-- psql -v ON_ERROR_STOP=1 -v deployment_id=<uuid> -v chain_id=<uuid> \
--      -v config_version=<revision> -v minimum_lifetime=<1..60> -f bind-logins.sql
-- A pre-existing row with a DIFFERENT binding aborts: owner mappings are immutable
-- for the lifetime of a login (docs/lifecycle-capabilities.md); rotate the login instead.
BEGIN;
SELECT set_config('rb.deployment_id',:'deployment_id',true);
SELECT set_config('rb.chain_id',:'chain_id',true);
SELECT set_config('rb.config_version',:'config_version',true);
SELECT set_config('rb.minimum_lifetime',:'minimum_lifetime',true);

INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,minimum_lifetime)
 VALUES('relaybrain_lifecycle',current_setting('rb.deployment_id')::uuid,current_setting('rb.config_version'),
        current_setting('rb.minimum_lifetime')::integer)
 ON CONFLICT (login_name) DO NOTHING;
INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id)
 VALUES('relaybrain_native',current_setting('rb.deployment_id')::uuid,current_setting('rb.chain_id')::uuid)
 ON CONFLICT (login_name) DO NOTHING;
INSERT INTO rb_access.channel_logins(login_name,deployment_id,chain_id)
 VALUES('relaybrain_channel',current_setting('rb.deployment_id')::uuid,current_setting('rb.chain_id')::uuid)
 ON CONFLICT (login_name) DO NOTHING;

DO $bind$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM rb_authority.lifecycle_logins WHERE login_name='relaybrain_lifecycle'
   AND deployment_id=current_setting('rb.deployment_id')::uuid AND expected_config=current_setting('rb.config_version')
   AND minimum_lifetime=current_setting('rb.minimum_lifetime')::integer)
 THEN RAISE EXCEPTION 'relaybrain_lifecycle is bound to a different deployment/config; rotate the login' USING ERRCODE='23514'; END IF;
 IF NOT EXISTS (SELECT 1 FROM rb_access.native_logins WHERE login_name='relaybrain_native'
   AND deployment_id=current_setting('rb.deployment_id')::uuid AND chain_id=current_setting('rb.chain_id')::uuid)
 THEN RAISE EXCEPTION 'relaybrain_native is bound to a different deployment/chain; rotate the login' USING ERRCODE='23514'; END IF;
 IF NOT EXISTS (SELECT 1 FROM rb_access.channel_logins WHERE login_name='relaybrain_channel'
   AND deployment_id=current_setting('rb.deployment_id')::uuid AND chain_id=current_setting('rb.chain_id')::uuid)
 THEN RAISE EXCEPTION 'relaybrain_channel is bound to a different deployment/chain; rotate the login' USING ERRCODE='23514'; END IF;
END $bind$;
COMMIT;
