-- DRAFT ONLY. Fixed registered migration resource; no public arbitrary SQL.
-- Dedicated migration identity owns schema; runtime role grants defined in later role gate.
CREATE SCHEMA rb_authority;
CREATE TABLE rb_authority.deployments(
 id uuid PRIMARY KEY, issuer text NOT NULL CHECK(length(issuer)>0),
 audience text NOT NULL CHECK(length(audience)>0),
 authority_generation bigint NOT NULL CHECK(authority_generation>=0),
 mapping_epoch bigint NOT NULL CHECK(mapping_epoch>=0),
 acl_epoch bigint NOT NULL CHECK(acl_epoch>=0),
 authority_expires_at timestamptz NOT NULL,
 denied boolean NOT NULL DEFAULT true,
 CHECK(authority_generation>0 OR denied)
);
CREATE TABLE rb_authority.principal_bindings(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 assertion_subject text NOT NULL CHECK(length(assertion_subject) BETWEEN 1 AND 256),
 principal_id text NOT NULL CHECK(length(principal_id) BETWEEN 1 AND 256),
 active boolean NOT NULL DEFAULT false,
 mapping_version bigint NOT NULL CHECK(mapping_version>=0),
 PRIMARY KEY(deployment_id,assertion_subject), UNIQUE(deployment_id,principal_id)
);
CREATE TABLE rb_authority.group_bindings(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 group_id text NOT NULL CHECK(length(group_id) BETWEEN 1 AND 256),
 assertion_group text NOT NULL CHECK(length(assertion_group) BETWEEN 1 AND 256),
 active boolean NOT NULL DEFAULT false,
 PRIMARY KEY(deployment_id,group_id), UNIQUE(deployment_id,assertion_group)
);
CREATE TABLE rb_authority.compartments(
 id uuid PRIMARY KEY,
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 kind text NOT NULL CHECK(kind IN ('personal','project')),
 stable_id text NOT NULL CHECK(length(stable_id) BETWEEN 1 AND 256),
 label text NOT NULL CHECK(length(label) BETWEEN 1 AND 256),
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','active','disabled')),
 UNIQUE(deployment_id,kind,stable_id), UNIQUE(deployment_id,id)
);
CREATE TABLE rb_authority.compartment_grants(
 deployment_id uuid NOT NULL,
 compartment_id uuid NOT NULL,
 subject_type text NOT NULL CHECK(subject_type IN ('user','group')),
 subject_id text NOT NULL CHECK(length(subject_id) BETWEEN 1 AND 256),
 operation text NOT NULL CHECK(operation IN ('read','write')),
 provenance text NOT NULL CHECK(provenance IN ('lifecycle','operator')),
 consent_ref text NOT NULL CHECK(length(consent_ref) BETWEEN 1 AND 256),
 managed_generation bigint,
 -- Auxiliary FK columns enforce polymorphic subjects without label matching.
 user_id text, group_id text,
 PRIMARY KEY(compartment_id,subject_type,subject_id,operation),
 FOREIGN KEY(deployment_id,compartment_id) REFERENCES rb_authority.compartments(deployment_id,id),
 FOREIGN KEY(deployment_id,user_id) REFERENCES rb_authority.principal_bindings(deployment_id,principal_id),
 FOREIGN KEY(deployment_id,group_id) REFERENCES rb_authority.group_bindings(deployment_id,group_id),
 CHECK((subject_type='user' AND user_id IS NOT NULL AND user_id=subject_id AND group_id IS NULL)
    OR (subject_type='group' AND group_id IS NOT NULL AND group_id=subject_id AND user_id IS NULL)),
 CHECK((provenance='lifecycle' AND managed_generation IS NOT NULL AND managed_generation>0)
    OR (provenance='operator' AND managed_generation IS NULL))
);
CREATE INDEX grants_subject_lookup ON rb_authority.compartment_grants(deployment_id,subject_type,subject_id,operation);
-- No role creation, events, ownership backfill, data import or runtime registration.

-- Identity keys and tombstones persist, including unreferenced rows.
CREATE FUNCTION rb_authority.binding_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'binding deletion requires reviewed mapping migration' USING ERRCODE='23514'; END IF;
 IF TG_TABLE_NAME='principal_bindings' THEN
  IF ROW(NEW.deployment_id,NEW.assertion_subject,NEW.principal_id) IS DISTINCT FROM ROW(OLD.deployment_id,OLD.assertion_subject,OLD.principal_id) THEN
   RAISE EXCEPTION 'immutable principal identity' USING ERRCODE='23514';
  END IF;
 ELSE
  IF ROW(NEW.deployment_id,NEW.group_id,NEW.assertion_group) IS DISTINCT FROM ROW(OLD.deployment_id,OLD.group_id,OLD.assertion_group) THEN
   RAISE EXCEPTION 'immutable group identity' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END
$guard$;
CREATE TRIGGER principal_identity_guard BEFORE UPDATE OR DELETE ON rb_authority.principal_bindings FOR EACH ROW EXECUTE FUNCTION rb_authority.binding_guard();
CREATE TRIGGER group_identity_guard BEFORE UPDATE OR DELETE ON rb_authority.group_bindings FOR EACH ROW EXECUTE FUNCTION rb_authority.binding_guard();
CREATE FUNCTION rb_authority.deployment_identity_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF ROW(NEW.id,NEW.issuer,NEW.audience) IS DISTINCT FROM ROW(OLD.id,OLD.issuer,OLD.audience) THEN
  RAISE EXCEPTION 'immutable deployment identity' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$guard$;
CREATE TRIGGER deployment_identity_guard BEFORE UPDATE ON rb_authority.deployments FOR EACH ROW EXECUTE FUNCTION rb_authority.deployment_identity_guard();
REVOKE ALL ON SCHEMA rb_authority FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA rb_authority FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_authority FROM PUBLIC;
-- Future lifecycle/runtime roles must also lack DELETE/TRUNCATE, trigger disabling,
-- ownership and migration-role assumption. Role-negative proof remains blocking.
-- No role is created here. Trusted migration owner can override safeguards only
-- through a separately reviewed mapping migration; no cryptographic owner defense.
