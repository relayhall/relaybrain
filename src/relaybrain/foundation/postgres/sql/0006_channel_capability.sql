-- Inactive channel capability; owner-managed login mapping, no automatic role grants.
CREATE TABLE rb_access.channel_logins(
 login_name name PRIMARY KEY,
 deployment_id uuid NOT NULL,
 chain_id uuid NOT NULL,
 FOREIGN KEY(deployment_id,chain_id) REFERENCES rb_access.chain_heads(deployment_id,chain_id)
);
REVOKE ALL ON rb_access.channel_logins FROM PUBLIC;
CREATE FUNCTION rb_access.store_channel_sample(expected_deployment uuid,expected_chain uuid,sample_id uuid,sample_count bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE target record; observed bigint;
BEGIN
 SELECT deployment_id,chain_id INTO target FROM rb_access.channel_logins WHERE login_name=session_user;
 IF NOT FOUND OR expected_deployment IS DISTINCT FROM target.deployment_id OR expected_chain IS DISTINCT FROM target.chain_id THEN
  RAISE EXCEPTION 'channel login binding refused' USING ERRCODE='42501';
 END IF;
 IF sample_id IS NULL OR sample_count IS NULL OR sample_count<1 THEN
  RAISE EXCEPTION 'channel sample bounds' USING ERRCODE='23514';
 END IF;
 INSERT INTO rb_access.channel_samples(deployment_id,chain_id,sample_id,count)
 VALUES(target.deployment_id,target.chain_id,sample_id,sample_count) ON CONFLICT DO NOTHING;
 SELECT s.count INTO observed FROM rb_access.channel_samples s
 WHERE s.deployment_id=target.deployment_id AND s.chain_id=target.chain_id AND s.sample_id=store_channel_sample.sample_id;
 IF observed IS DISTINCT FROM sample_count THEN
  RAISE EXCEPTION 'channel sample identity conflict' USING ERRCODE='23514';
 END IF;
 RETURN true;
END $f$;
REVOKE ALL ON FUNCTION rb_access.store_channel_sample(uuid,uuid,uuid,bigint) FROM PUBLIC;
