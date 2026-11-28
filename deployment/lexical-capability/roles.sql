-- Disposable migration8 fixture; native role already provisioned.
CREATE ROLE fixture_lexical_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA rb_lexical,rb_access,rb_authority,rb_publication TO fixture_lexical_owner;
GRANT SELECT ON rb_access.native_logins,rb_lexical.entries,rb_publication.heads,rb_authority.compartments TO fixture_lexical_owner;
ALTER DEFAULT PRIVILEGES FOR ROLE fixture_lexical_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER FUNCTION rb_lexical.search_refs(uuid,uuid,text,uuid[],text[],text[],integer) OWNER TO fixture_lexical_owner;
GRANT USAGE ON SCHEMA rb_lexical TO fixture_native;
GRANT EXECUTE ON FUNCTION rb_lexical.search_refs(uuid,uuid,text,uuid[],text[],text[],integer) TO fixture_native;
