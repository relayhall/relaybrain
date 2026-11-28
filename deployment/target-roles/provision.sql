-- RelayBrain target-role provisioning. IDEMPOTENT. NOT EXECUTED BY THIS CANDIDATE.
--
-- Consolidates the four reviewed disposable fixtures
--   deployment/lifecycle-capabilities/roles.sql + defaults.sql
--   deployment/channel-capability/roles.sql
--   deployment/native-capabilities/roles.sql
--   deployment/lexical-capability/roles.sql
-- into the least-privilege split of docs/native-capability-integration.md with
-- immutable target names. Run AFTER registered migrations 1-8 (exact bytes,
-- src/relaybrain/foundation/postgres/sql/*) and BEFORE any further function
-- creation, as a superuser or as the object owner holding membership in every
-- owner role below. Procedure: docs/pg-deployment.md "Role provisioning".
--
-- Identity map (table row -> role):
--   Migration owner              -> relaybrain_migration_owner (LOGIN, migrations/bootstrap only)
--   Lifecycle capability owner   -> relaybrain_capability_owner (NOLOGIN)
--   Lifecycle verifier login     -> relaybrain_lifecycle (LOGIN, CONNECTION LIMIT 1)
--   Native request/finalizer     -> relaybrain_native (LOGIN)
--   Channel sample login         -> relaybrain_channel (LOGIN)
--   Channel/native/lexical function owners stay separate NOLOGIN roles
--   (relaybrain_channel_owner, relaybrain_native_owner, relaybrain_lexical_owner):
--   folding them into one owner would widen table rights across capability
--   families, so the reviewed per-family ownership is preserved.
-- No password, no membership, no PUBLIC grant, no broad UPDATE on deployment or
-- audit tables. Passwords are set out of band from mounted secret files.

DO $provision$
DECLARE r text;
BEGIN
 FOREACH r IN ARRAY ARRAY['relaybrain_migration_owner','relaybrain_capability_owner','relaybrain_channel_owner',
   'relaybrain_native_owner','relaybrain_lexical_owner','relaybrain_lifecycle','relaybrain_native','relaybrain_channel'] LOOP
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=r) THEN
   EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS',r);
  END IF;
 END LOOP;
END $provision$;

-- Attributes are re-asserted on every run so a pre-existing role cannot keep wider ones.
ALTER ROLE relaybrain_migration_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1;
ALTER ROLE relaybrain_capability_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
ALTER ROLE relaybrain_channel_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
ALTER ROLE relaybrain_native_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
ALTER ROLE relaybrain_lexical_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
ALTER ROLE relaybrain_lifecycle LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1;
ALTER ROLE relaybrain_native LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
ALTER ROLE relaybrain_channel LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

-- Future-function defaults (deployment/lifecycle-capabilities/defaults.sql, generalised
-- to every creator identity). Global revoke is required; per-schema revoke cannot
-- remove the built-in PUBLIC EXECUTE default. Qualified by canary.sql.
ALTER DEFAULT PRIVILEGES FOR ROLE relaybrain_migration_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE relaybrain_capability_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE relaybrain_channel_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE relaybrain_native_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE relaybrain_lexical_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- ---- Lifecycle capability (deployment/lifecycle-capabilities/roles.sql) ----
GRANT USAGE ON SCHEMA rb_authority TO relaybrain_capability_owner,relaybrain_lifecycle;
GRANT SELECT ON rb_authority.deployments,rb_authority.lifecycle_checkpoints,rb_authority.principal_bindings,
 rb_authority.group_bindings,rb_authority.compartments,rb_authority.managed_compartments,
 rb_authority.compartment_grants,rb_authority.lifecycle_logins TO relaybrain_capability_owner;
GRANT INSERT ON rb_authority.principal_bindings,rb_authority.group_bindings,rb_authority.compartments,
 rb_authority.managed_compartments,rb_authority.compartment_grants TO relaybrain_capability_owner;
GRANT UPDATE(authority_generation,mapping_epoch,acl_epoch,authority_expires_at,denied) ON rb_authority.deployments TO relaybrain_capability_owner;
GRANT UPDATE(snapshot_digest,last_iat,source_config_version,initialized) ON rb_authority.lifecycle_checkpoints TO relaybrain_capability_owner;
GRANT UPDATE(active,mapping_version) ON rb_authority.principal_bindings TO relaybrain_capability_owner;
GRANT UPDATE(active) ON rb_authority.group_bindings TO relaybrain_capability_owner;
GRANT UPDATE(label,state) ON rb_authority.compartments TO relaybrain_capability_owner;
GRANT DELETE ON rb_authority.compartment_grants TO relaybrain_capability_owner;
ALTER FUNCTION rb_authority.lifecycle_shape(jsonb,text[]) OWNER TO relaybrain_capability_owner;
ALTER FUNCTION rb_authority.lifecycle_text(jsonb) OWNER TO relaybrain_capability_owner;
ALTER FUNCTION rb_authority.lifecycle_deny() OWNER TO relaybrain_capability_owner;
ALTER FUNCTION rb_authority.lifecycle_apply(jsonb,text,text,integer) OWNER TO relaybrain_capability_owner;
ALTER FUNCTION rb_authority.lifecycle_matches_deployment(uuid) OWNER TO relaybrain_capability_owner;
ALTER FUNCTION rb_authority.check_lifecycle_checkpoint() OWNER TO relaybrain_capability_owner;
REVOKE ALL ON FUNCTION rb_authority.lifecycle_shape(jsonb,text[]),rb_authority.lifecycle_text(jsonb),
 rb_authority.lifecycle_deny(),rb_authority.lifecycle_apply(jsonb,text,text,integer),
 rb_authority.lifecycle_matches_deployment(uuid),rb_authority.check_lifecycle_checkpoint() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION rb_authority.lifecycle_deny(),rb_authority.lifecycle_apply(jsonb,text,text,integer) TO relaybrain_lifecycle;
GRANT EXECUTE ON FUNCTION rb_authority.lifecycle_matches_deployment(uuid) TO relaybrain_lifecycle;
-- No runtime EXECUTE on the deferred trigger function; triggers invoke it through
-- the existing schema-2 bindings. No table privilege or bootstrap for the login.

-- ---- Channel sample capability (deployment/channel-capability/roles.sql) ----
GRANT USAGE ON SCHEMA rb_access TO relaybrain_channel_owner,relaybrain_channel;
GRANT SELECT ON rb_access.channel_logins TO relaybrain_channel_owner;
GRANT SELECT,INSERT ON rb_access.channel_samples TO relaybrain_channel_owner;
ALTER FUNCTION rb_access.store_channel_sample(uuid,uuid,uuid,bigint) OWNER TO relaybrain_channel_owner;
REVOKE ALL ON FUNCTION rb_access.store_channel_sample(uuid,uuid,uuid,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION rb_access.store_channel_sample(uuid,uuid,uuid,bigint) TO relaybrain_channel;

-- ---- Native request/finalizer capability (deployment/native-capabilities/roles.sql) ----
GRANT USAGE ON SCHEMA rb_access,rb_authority,rb_publication TO relaybrain_native_owner;
GRANT USAGE ON SCHEMA rb_access TO relaybrain_native;
GRANT SELECT ON rb_access.native_logins,rb_access.chain_heads,rb_access.decisions,
 rb_publication.heads,rb_authority.deployments,rb_authority.lifecycle_checkpoints,
 rb_authority.principal_bindings,rb_authority.group_bindings,rb_authority.compartments,
 rb_authority.compartment_grants TO relaybrain_native_owner;
-- Column-limited UPDATE exists only to take FOR UPDATE row locks inside definer
-- functions; it is not a broad UPDATE on deployment or audit tables.
GRANT UPDATE(id) ON rb_authority.deployments TO relaybrain_native_owner;
GRANT UPDATE(ref) ON rb_publication.heads TO relaybrain_native_owner;
GRANT UPDATE(sequence,digest) ON rb_access.chain_heads TO relaybrain_native_owner;
GRANT INSERT ON rb_access.decisions TO relaybrain_native_owner;
ALTER FUNCTION rb_access.native_context(uuid,uuid) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_access.native_parent(uuid,uuid) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_access.native_scope(uuid,uuid,text,text[],text,text) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_access.native_head(uuid,uuid,text) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_access.native_existing(uuid,uuid,uuid) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_access.native_chain(uuid,uuid) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_access.native_observation(uuid,uuid,text) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_access.native_fresh(uuid,uuid) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_access.native_append(uuid,uuid,bigint,uuid,text,text,text,text,bigint,text,text,bigint,bytea,bytea,bytea) OWNER TO relaybrain_native_owner;
REVOKE ALL ON FUNCTION rb_access.native_context(uuid,uuid),rb_access.native_parent(uuid,uuid),
 rb_access.native_scope(uuid,uuid,text,text[],text,text),rb_access.native_head(uuid,uuid,text),
 rb_access.native_existing(uuid,uuid,uuid),rb_access.native_chain(uuid,uuid),
 rb_access.native_observation(uuid,uuid,text),rb_access.native_fresh(uuid,uuid),
 rb_access.native_append(uuid,uuid,bigint,uuid,text,text,text,text,bigint,text,text,bigint,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION rb_access.native_parent(uuid,uuid) TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_access.native_scope(uuid,uuid,text,text[],text,text) TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_access.native_head(uuid,uuid,text) TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_access.native_existing(uuid,uuid,uuid) TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_access.native_chain(uuid,uuid) TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_access.native_observation(uuid,uuid,text) TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_access.native_fresh(uuid,uuid) TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_access.native_append(uuid,uuid,bigint,uuid,text,text,text,text,bigint,text,text,bigint,bytea,bytea,bytea) TO relaybrain_native;
-- native_context stays owner-internal: no runtime EXECUTE.

-- ---- Lexical capability (deployment/lexical-capability/roles.sql) ----
GRANT USAGE ON SCHEMA rb_lexical,rb_access,rb_authority,rb_publication TO relaybrain_lexical_owner;
GRANT SELECT ON rb_access.native_logins,rb_lexical.entries,rb_publication.heads,rb_authority.compartments TO relaybrain_lexical_owner;
ALTER FUNCTION rb_lexical.search_refs(uuid,uuid,text,uuid[],text[],text[],integer) OWNER TO relaybrain_lexical_owner;
REVOKE ALL ON FUNCTION rb_lexical.search_refs(uuid,uuid,text,uuid[],text[],text[],integer) FROM PUBLIC;
GRANT USAGE ON SCHEMA rb_lexical TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_lexical.search_refs(uuid,uuid,text,uuid[],text[],text[],integer) TO relaybrain_native;

-- Login maps (rb_authority.lifecycle_logins, rb_access.native_logins,
-- rb_access.channel_logins) are deployment-specific: bind-logins.sql.
