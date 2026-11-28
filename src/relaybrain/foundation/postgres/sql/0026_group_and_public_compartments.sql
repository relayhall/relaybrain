-- 0026_group_and_public_compartments.sql
-- Slice K2: Seed 'rb:public' base compartment, update rb_notes.ensure_shared() and
-- rb_governor.store_compartment(), and additively widen rb_governor.proposals and rb_governor.ledger checks.

DO $guard$
BEGIN
 IF to_regnamespace('rb_notes') IS NULL OR to_regnamespace('rb_governor') IS NULL THEN
  RAISE EXCEPTION '0026_group_and_public_compartments needs 0017_notes and 0019_governor' USING ERRCODE='55000';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
               WHERE attrelid='rb_governor.proposals'::regclass AND attname='basis_kind' AND NOT attisdropped) THEN
  RAISE EXCEPTION '0026_group_and_public_compartments needs 0024_governor_basis_kind' USING ERRCODE='55000';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
               WHERE conrelid='rb_authority.compartments'::regclass AND conname='compartments_base_shape' AND contype='c') THEN
  RAISE EXCEPTION '0026_group_and_public_compartments: missing compartments_base_shape' USING ERRCODE='55000';
 END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
           WHERE conrelid='rb_governor.proposals'::regclass AND conname='proposals_basis_kind' AND contype='c'
            AND pg_catalog.pg_get_constraintdef(oid) LIKE '%public_write%') THEN
  RAISE EXCEPTION '0026_group_and_public_compartments is already applied' USING ERRCODE='55000';
 END IF;
END
$guard$;

ALTER TABLE rb_authority.compartments
 DROP CONSTRAINT compartments_base_shape,
 ADD CONSTRAINT compartments_base_shape CHECK(
  kind<>'base'
  OR ((stable_id='rb:shared' AND label='shared' AND state='active')
   OR (stable_id='rb:public' AND label='public' AND state='active')));

CREATE OR REPLACE FUNCTION rb_notes.ensure_shared() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)
  VALUES
   (gen_random_uuid(),NEW.id,'base','rb:shared','shared','active'),
   (gen_random_uuid(),NEW.id,'base','rb:public','public','active')
  ON CONFLICT (deployment_id,kind,stable_id) DO NOTHING;
 RETURN NULL;
END $f$;

INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)
 SELECT gen_random_uuid(),d.id,'base','rb:public','public','active' FROM rb_authority.deployments d
 ON CONFLICT (deployment_id,kind,stable_id) DO NOTHING;

CREATE OR REPLACE FUNCTION rb_governor.store_compartment(p_deployment uuid, p_kind text, p_stable_id text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT c.id FROM rb_authority.compartments c
  WHERE c.deployment_id=p_deployment
   AND c.kind=CASE WHEN p_kind='public' AND p_stable_id='rb:public' THEN 'base' ELSE p_kind END
   AND c.stable_id=p_stable_id
   AND c.state='active'
   AND (p_kind IN ('personal','project','group')
     OR (p_kind='base' AND p_stable_id IN ('rb:shared','rb:public'))
     OR (p_kind='public' AND p_stable_id='rb:public')) $f$;

ALTER TABLE rb_governor.proposals
 DROP CONSTRAINT proposals_target_kind_check,
 ADD CONSTRAINT proposals_target_kind_check CHECK(target_kind IN ('personal','project','base','group','public')),
 DROP CONSTRAINT proposals_basis_kind,
 DROP CONSTRAINT proposals_basis_shape,
 ADD CONSTRAINT proposals_basis_kind CHECK(basis_kind IN ('task','project_write','personal','shared','group_write','public_write')),
 ADD CONSTRAINT proposals_basis_shape CHECK(
  (basis_kind='task') = (project IS NOT NULL)
  AND (basis_kind<>'project_write' OR target_kind='project')
  AND (basis_kind<>'group_write' OR target_kind='group')
  AND (basis_kind<>'shared' OR (target_kind='base' AND task IS NULL))
  AND (basis_kind<>'public_write' OR (target_kind IN ('base','public') AND task IS NULL)));

ALTER TABLE rb_governor.ledger
 DROP CONSTRAINT ledger_body_check,
 ADD CONSTRAINT ledger_body_check CHECK(jsonb_typeof(body)='object' AND body->>'kind'='write' AND (
  body->>'schema_version'='1'
  OR (body->>'schema_version'='2' AND body ? 'basis'
      AND (jsonb_typeof(body->'basis')='null'
           OR body->>'basis' IN ('task','project_write','personal','shared','group_write','public_write')))));
