-- Inactive synthetic admission foundation; fixed migration only, no role grants.
-- Refuse adoption of authority rows without an explicit reviewed checkpoint import.
DO $guard$
BEGIN
 IF EXISTS (SELECT 1 FROM rb_authority.deployments) THEN
  RAISE EXCEPTION 'migration2 requires empty deployments; checkpoint import not supported' USING ERRCODE='23514';
 END IF;
END
$guard$;
CREATE TABLE rb_authority.managed_compartments(
 deployment_id uuid NOT NULL,
 compartment_id uuid NOT NULL,
 PRIMARY KEY(deployment_id,compartment_id),
 FOREIGN KEY(deployment_id,compartment_id) REFERENCES rb_authority.compartments(deployment_id,id)
);
CREATE TABLE rb_authority.lifecycle_checkpoints(
 deployment_id uuid PRIMARY KEY REFERENCES rb_authority.deployments(id),
 snapshot_digest text CHECK(snapshot_digest ~ '^[0-9a-f]{64}$'),
 last_iat timestamptz,
 source_config_version text CHECK(source_config_version ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 initialized boolean NOT NULL DEFAULT false,
 CHECK((initialized AND snapshot_digest IS NOT NULL AND last_iat IS NOT NULL AND source_config_version IS NOT NULL)
    OR (NOT initialized AND snapshot_digest IS NULL AND last_iat IS NULL AND source_config_version IS NULL))
);
CREATE FUNCTION rb_authority.check_lifecycle_checkpoint() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
DECLARE target uuid; initialized_flag boolean; generation bigint; denied_flag boolean;
BEGIN
 IF TG_TABLE_NAME='deployments' THEN target=NEW.id;
 ELSE target=COALESCE(NEW.deployment_id,OLD.deployment_id); END IF;
 SELECT d.authority_generation,d.denied,c.initialized INTO generation,denied_flag,initialized_flag
 FROM rb_authority.deployments d LEFT JOIN rb_authority.lifecycle_checkpoints c ON c.deployment_id=d.id
 WHERE d.id=target;
 IF FOUND AND (initialized_flag IS NULL OR
     (NOT initialized_flag AND (generation<>0 OR NOT denied_flag)) OR
     (initialized_flag AND generation<=0)) THEN
  RAISE EXCEPTION 'checkpoint and authority state inconsistent' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END
$guard$;
CREATE CONSTRAINT TRIGGER deployment_checkpoint_guard AFTER INSERT OR UPDATE ON rb_authority.deployments
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION rb_authority.check_lifecycle_checkpoint();
CREATE CONSTRAINT TRIGGER checkpoint_authority_guard AFTER INSERT OR UPDATE OR DELETE ON rb_authority.lifecycle_checkpoints
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION rb_authority.check_lifecycle_checkpoint();
REVOKE ALL ON rb_authority.managed_compartments,rb_authority.lifecycle_checkpoints FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_authority.check_lifecycle_checkpoint() FROM PUBLIC;

CREATE FUNCTION rb_authority.checkpoint_identity_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF NEW.deployment_id IS DISTINCT FROM OLD.deployment_id THEN
  RAISE EXCEPTION 'immutable checkpoint deployment' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$guard$;
CREATE TRIGGER checkpoint_identity_guard BEFORE UPDATE ON rb_authority.lifecycle_checkpoints
 FOR EACH ROW EXECUTE FUNCTION rb_authority.checkpoint_identity_guard();
REVOKE ALL ON FUNCTION rb_authority.checkpoint_identity_guard() FROM PUBLIC;
