-- CodeMap v2 slice CM-2b (RM-2, RelayBrain half; E952 CQ1-CQ4, E961, E538 R2-B1).
-- IDEMPOTENT. Run as superuser after 0028..0030, provision.sql, provision-store.sql, and provision-cutover.sql.

DO $provision$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='relaybrain_codemap') THEN
  CREATE ROLE relaybrain_codemap NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
 END IF;
 EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END $provision$;

ALTER ROLE relaybrain_codemap LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

ALTER FUNCTION rb_access.codemap_scope(uuid,uuid,text,text[],text,text) OWNER TO relaybrain_native_owner;
REVOKE ALL ON FUNCTION rb_access.codemap_scope(uuid,uuid,text,text[],text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION rb_access.codemap_scope(uuid,uuid,text,text[],text,text) TO relaybrain_native;

REVOKE ALL ON FUNCTION rb_governor.write_scope(uuid,text,text[],text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION rb_governor.write_scope(uuid,text,text[],text,text) TO relaybrain_governor;

REVOKE ALL ON SCHEMA rb_content, rb_publication FROM relaybrain_codemap;
GRANT USAGE ON SCHEMA rb_content, rb_publication TO relaybrain_codemap;

REVOKE ALL ON TABLE rb_content.objects FROM relaybrain_codemap;
GRANT SELECT, INSERT ON TABLE rb_content.objects TO relaybrain_codemap;

REVOKE ALL ON TABLE rb_publication.heads FROM relaybrain_codemap;
GRANT SELECT(deployment_id, ref, publication_version, content_sha256) ON TABLE rb_publication.heads TO relaybrain_codemap;
GRANT SELECT(id, deployment_id, kind, stable_id) ON TABLE rb_authority.compartments TO relaybrain_lifecycle;
