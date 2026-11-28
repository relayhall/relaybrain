-- Disposable fixture role provisioning, after registered migration7.
CREATE ROLE fixture_native_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE fixture_native LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA rb_access,rb_authority,rb_publication TO fixture_native_owner;
GRANT USAGE ON SCHEMA rb_access TO fixture_native;
GRANT SELECT ON rb_access.native_logins,rb_access.chain_heads,rb_access.decisions,
 rb_publication.heads,rb_authority.deployments,rb_authority.lifecycle_checkpoints,
 rb_authority.principal_bindings,rb_authority.group_bindings,rb_authority.compartments,
 rb_authority.compartment_grants TO fixture_native_owner;
GRANT UPDATE(id) ON rb_authority.deployments TO fixture_native_owner;
GRANT UPDATE(ref) ON rb_publication.heads TO fixture_native_owner;
GRANT UPDATE(sequence,digest) ON rb_access.chain_heads TO fixture_native_owner;
GRANT INSERT ON rb_access.decisions TO fixture_native_owner;
ALTER DEFAULT PRIVILEGES FOR ROLE fixture_native_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER FUNCTION rb_access.native_context(uuid,uuid) OWNER TO fixture_native_owner;
ALTER FUNCTION rb_access.native_parent(uuid,uuid) OWNER TO fixture_native_owner;
GRANT EXECUTE ON FUNCTION rb_access.native_parent(uuid,uuid) TO fixture_native;
ALTER FUNCTION rb_access.native_scope(uuid,uuid,text,text[],text,text) OWNER TO fixture_native_owner;
GRANT EXECUTE ON FUNCTION rb_access.native_scope(uuid,uuid,text,text[],text,text) TO fixture_native;
ALTER FUNCTION rb_access.native_head(uuid,uuid,text) OWNER TO fixture_native_owner;
GRANT EXECUTE ON FUNCTION rb_access.native_head(uuid,uuid,text) TO fixture_native;
ALTER FUNCTION rb_access.native_existing(uuid,uuid,uuid) OWNER TO fixture_native_owner;
GRANT EXECUTE ON FUNCTION rb_access.native_existing(uuid,uuid,uuid) TO fixture_native;
ALTER FUNCTION rb_access.native_chain(uuid,uuid) OWNER TO fixture_native_owner;
GRANT EXECUTE ON FUNCTION rb_access.native_chain(uuid,uuid) TO fixture_native;
ALTER FUNCTION rb_access.native_observation(uuid,uuid,text) OWNER TO fixture_native_owner;
GRANT EXECUTE ON FUNCTION rb_access.native_observation(uuid,uuid,text) TO fixture_native;
ALTER FUNCTION rb_access.native_fresh(uuid,uuid) OWNER TO fixture_native_owner;
GRANT EXECUTE ON FUNCTION rb_access.native_fresh(uuid,uuid) TO fixture_native;
ALTER FUNCTION rb_access.native_append(uuid,uuid,bigint,uuid,text,text,text,text,bigint,text,text,bigint,bytea,bytea,bytea) OWNER TO fixture_native_owner;
GRANT EXECUTE ON FUNCTION rb_access.native_append(uuid,uuid,bigint,uuid,text,text,text,text,bigint,text,text,bigint,bytea,bytea,bytea) TO fixture_native;
