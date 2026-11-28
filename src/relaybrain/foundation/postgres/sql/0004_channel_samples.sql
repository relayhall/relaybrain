-- Inactive independent preauthentication samples. No runtime role grants.
CREATE TABLE rb_access.channel_samples(
 deployment_id uuid NOT NULL, chain_id uuid NOT NULL, sample_id uuid NOT NULL,
 schema_version integer NOT NULL DEFAULT 1 CHECK(schema_version=1),
 count bigint NOT NULL CHECK(count>0),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,chain_id,sample_id),
 FOREIGN KEY(deployment_id,chain_id) REFERENCES rb_access.chain_heads(deployment_id,chain_id)
);
CREATE TRIGGER channel_sample_immutable BEFORE UPDATE OR DELETE ON rb_access.channel_samples
 FOR EACH ROW EXECUTE FUNCTION rb_access.immutable_decision();
CREATE TRIGGER channel_sample_no_truncate BEFORE TRUNCATE ON rb_access.channel_samples
 FOR EACH STATEMENT EXECUTE FUNCTION rb_access.immutable_decision();
REVOKE ALL ON rb_access.channel_samples FROM PUBLIC;
