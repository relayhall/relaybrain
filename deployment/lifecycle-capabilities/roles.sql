-- DISPOSABLE FIXTURE ONLY, after capabilities.sql; executed by fixture provisioner.
CREATE ROLE fixture_capability_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE fixture_lifecycle LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1;
GRANT USAGE ON SCHEMA rb_authority TO fixture_capability_owner,fixture_lifecycle;
GRANT SELECT ON rb_authority.deployments,rb_authority.lifecycle_checkpoints,rb_authority.principal_bindings,
 rb_authority.group_bindings,rb_authority.compartments,rb_authority.managed_compartments,
 rb_authority.compartment_grants,rb_authority.lifecycle_logins TO fixture_capability_owner;
GRANT INSERT ON rb_authority.principal_bindings,rb_authority.group_bindings,rb_authority.compartments,
 rb_authority.managed_compartments,rb_authority.compartment_grants TO fixture_capability_owner;
GRANT UPDATE(authority_generation,mapping_epoch,acl_epoch,authority_expires_at,denied) ON rb_authority.deployments TO fixture_capability_owner;
GRANT UPDATE(snapshot_digest,last_iat,source_config_version,initialized) ON rb_authority.lifecycle_checkpoints TO fixture_capability_owner;
GRANT UPDATE(active,mapping_version) ON rb_authority.principal_bindings TO fixture_capability_owner;
GRANT UPDATE(active) ON rb_authority.group_bindings TO fixture_capability_owner;
GRANT UPDATE(label,state) ON rb_authority.compartments TO fixture_capability_owner;
GRANT DELETE ON rb_authority.compartment_grants TO fixture_capability_owner;
ALTER FUNCTION rb_authority.lifecycle_shape(jsonb,text[]) OWNER TO fixture_capability_owner;
ALTER FUNCTION rb_authority.lifecycle_text(jsonb) OWNER TO fixture_capability_owner;
ALTER FUNCTION rb_authority.lifecycle_deny() OWNER TO fixture_capability_owner;
ALTER FUNCTION rb_authority.lifecycle_apply(jsonb,text,text,integer) OWNER TO fixture_capability_owner;
GRANT EXECUTE ON FUNCTION rb_authority.lifecycle_deny(),rb_authority.lifecycle_apply(jsonb,text,text,integer) TO fixture_lifecycle;
-- Provisioner separately inserts exactly one synthetic login/deployment/admission map,
-- generates password remotely, and proves ownership/default grants before execution.
-- No role memberships, PUBLIC grants, table privileges or bootstrap for lifecycle login.

ALTER FUNCTION rb_authority.lifecycle_matches_deployment(uuid) OWNER TO fixture_capability_owner;
ALTER FUNCTION rb_authority.check_lifecycle_checkpoint() OWNER TO fixture_capability_owner;
GRANT EXECUTE ON FUNCTION rb_authority.lifecycle_matches_deployment(uuid) TO fixture_lifecycle;
-- No runtime EXECUTE on the deferred trigger function. Triggers invoke it through
-- existing schema2 trigger bindings; body/invariants and table ownership unchanged.
