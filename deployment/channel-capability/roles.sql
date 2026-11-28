-- Disposable fixture only; separate migration owner installs schema first.
CREATE ROLE fixture_channel_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE fixture_channel LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA rb_access TO fixture_channel_owner,fixture_channel;
GRANT SELECT ON rb_access.channel_logins TO fixture_channel_owner;
GRANT SELECT,INSERT ON rb_access.channel_samples TO fixture_channel_owner;
ALTER FUNCTION rb_access.store_channel_sample(uuid,uuid,uuid,bigint) OWNER TO fixture_channel_owner;
GRANT EXECUTE ON FUNCTION rb_access.store_channel_sample(uuid,uuid,uuid,bigint) TO fixture_channel;
ALTER DEFAULT PRIVILEGES FOR ROLE fixture_channel_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
-- Owner separately inserts synthetic map and sets password remotely. No memberships.
