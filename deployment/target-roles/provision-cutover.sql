-- RelayBrain PG cutover role provisioning (0027_pg_cutover_parity_and_audit_archive.sql). IDEMPOTENT.
-- Run as a SUPERUSER after 0027 is applied and after provision.sql, provision-governor.sql and provision-documents-ingest.sql.
-- ATOMIC: one transaction (BEGIN ... COMMIT).
BEGIN;

DO $provision$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='relaybrain_archive_auditor') THEN
  CREATE ROLE relaybrain_archive_auditor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
 END IF;
END $provision$;

ALTER ROLE relaybrain_archive_auditor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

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
 rb_governor.kf_proposal_guard(),
 rb_governor.kf_proposal_no_truncate(),
 rb_archive.immutable_archive_row(),
 rb_archive.verify_legacy_event(),
 rb_archive.verify_cutover_manifest(),
 rb_archive.guard_legacy_proposal()
FROM PUBLIC;

-- Lifecycle capability (v2 adds generation-bound shared_writers; v1 EXECUTE revoked from lifecycle login)
GRANT SELECT, INSERT, DELETE ON rb_authority.shared_writer_generations, rb_authority.shared_writers TO relaybrain_capability_owner;
ALTER FUNCTION rb_authority.lifecycle_apply(jsonb,text,text,integer) OWNER TO relaybrain_capability_owner;
ALTER FUNCTION rb_authority.lifecycle_apply_v2(jsonb,jsonb,text,text,integer) OWNER TO relaybrain_capability_owner;
ALTER FUNCTION rb_authority.ensure_kf_bases(uuid) OWNER TO relaybrain_capability_owner;
REVOKE EXECUTE ON FUNCTION rb_authority.lifecycle_apply(jsonb,text,text,integer) FROM relaybrain_lifecycle;
GRANT EXECUTE ON FUNCTION rb_authority.lifecycle_apply_v2(jsonb,jsonb,text,text,integer) TO relaybrain_lifecycle;
GRANT EXECUTE ON FUNCTION rb_authority.ensure_kf_bases(uuid) TO relaybrain_native_owner, relaybrain_migration_owner;

-- Native read / catalog capabilities
ALTER FUNCTION rb_access.native_scope(uuid,uuid,text,text[],text,text) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_access.native_scope_v2(uuid,uuid,text,text[],text,text) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_access.native_compartment_catalog(uuid,uuid) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_access.native_ensure_kf_bases(uuid,uuid) OWNER TO relaybrain_native_owner;
GRANT EXECUTE ON FUNCTION
 rb_access.native_scope(uuid,uuid,text,text[],text,text),
 rb_access.native_scope_v2(uuid,uuid,text,text[],text,text),
 rb_access.native_compartment_catalog(uuid,uuid),
 rb_access.native_ensure_kf_bases(uuid,uuid)
TO relaybrain_native;

-- Governor authority & KF proposal persistence
REVOKE ALL ON TABLE rb_governor.kf_proposals FROM relaybrain_governor;
GRANT SELECT, INSERT, UPDATE(status, digest, committed, result_json) ON TABLE rb_governor.kf_proposals TO relaybrain_governor;
GRANT EXECUTE ON FUNCTION
 rb_governor.store_compartment(uuid,text,text),
 rb_governor.write_scope(uuid,text,text[],text,text),
 rb_governor.compartment_meta(uuid,uuid),
 rb_governor.active_compartments(uuid),
 rb_governor.ledger_state(uuid),
 rb_governor.ensure_kf_bases(uuid)
TO relaybrain_governor;

-- Read-only archive auditor role (zero write grants anywhere)
REVOKE ALL ON SCHEMA rb_archive FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA rb_archive FROM PUBLIC;
GRANT USAGE ON SCHEMA rb_archive TO relaybrain_archive_auditor;
GRANT SELECT ON rb_archive.cutover_manifests, rb_archive.legacy_sqlite_events, rb_archive.legacy_sqlite_write_proposals TO relaybrain_archive_auditor;

COMMIT;
