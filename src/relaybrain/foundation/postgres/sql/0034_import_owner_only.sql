-- 0034_import_owner_only (owner ruling E1439 (1), confirming D-41; card 029705b4; Verifier finding V-184).
-- Additive: two read functions in rb_import. No table, column, constraint, trigger or existing function changes.
--
-- The rule: an imported private Fabric object stays readable by its owner only. The Knowledge Fabric released every
-- note and attachment it mapped to a personal compartment to that compartment's own Account only (the KF driver's
-- owner_only flag; a personal consent never reached it), and every object it mapped there is owner-only (the driver
-- maps nothing else to a personal compartment). Natively, a personal compartment's objects follow its read grants, a
-- consent included. So an object that rb_import.ref_map (0033) maps an old `kf:` ref to, and whose head sits in a
-- personal compartment, is released only from the caller's OWN personal compartments; a native object of the same
-- compartment keeps following its grants. These two functions are the store's half of that rule: they say which
-- objects (and which compartments) it covers. The native read path (foundation/postgres/owner_only.py) applies it.
--
-- * rb_import.owner_only_refs(deployment, chain, refs): of the given native refs (note/..., doc/..., and a document's
--   derived doc/....text|.transcript, which belongs to its original), those whose object is mapped and whose head
--   sits in a personal compartment, with that compartment. Bounded (1024 refs, each of a native ref's shape).
-- * rb_import.owner_only_compartments(deployment, chain, compartments): of the given compartments, the personal ones
--   that hold at least one live mapped head. Bounded (1024 ids).
-- Both are STABLE SECURITY DEFINER and bound to (deployment, chain) in rb_access.native_logins like
-- rb_import.mapped_ref; like 0017-0033 this file grants nothing to a login and only revokes PUBLIC
-- (deployment/target-roles/provision-import.sql gives them to relaybrain_native_owner and EXECUTE to relaybrain_native).

DO $guard$
BEGIN
 IF to_regprocedure('rb_import.owner_only_refs(uuid,uuid,text[])') IS NOT NULL THEN
  RAISE EXCEPTION '0034_import_owner_only is already applied' USING ERRCODE='55000';
 END IF;
 IF to_regclass('rb_import.ref_map') IS NULL OR to_regclass('rb_publication.heads') IS NULL
    OR to_regclass('rb_authority.compartments') IS NULL OR to_regclass('rb_access.native_logins') IS NULL THEN
  RAISE EXCEPTION '0034_import_owner_only needs 0033_vault_import_map' USING ERRCODE='55000';
 END IF;
END
$guard$;

CREATE FUNCTION rb_import.owner_only_refs(p_deployment uuid, p_chain uuid, p_refs text[])
RETURNS TABLE(ref text, compartment_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'import owner-only binding' USING ERRCODE='42501'; END IF;
 IF p_refs IS NULL OR cardinality(p_refs)>1024 OR (cardinality(p_refs)>0 AND array_ndims(p_refs)<>1)
    OR EXISTS(SELECT 1 FROM unnest(p_refs) x
              WHERE x IS NULL OR x COLLATE "C" !~ '^(note/[0-9a-f]{32}|doc/[0-9a-f]{32}(\.(text|transcript))?)$')
 THEN RAISE EXCEPTION 'import owner-only bounds' USING ERRCODE='23514'; END IF;
 RETURN QUERY
 SELECT DISTINCT r.x, h.compartment_id
 FROM unnest(p_refs) AS r(x)
 JOIN rb_import.ref_map m ON m.deployment_id=p_deployment
  AND m.note_ref=CASE WHEN starts_with(r.x,'doc/') THEN left(r.x,36) ELSE r.x END
 JOIN rb_publication.heads h ON h.deployment_id=m.deployment_id AND h.ref=m.note_ref
 JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id
 WHERE c.kind='personal';
END
$f$;

CREATE FUNCTION rb_import.owner_only_compartments(p_deployment uuid, p_chain uuid, p_compartments uuid[])
RETURNS TABLE(compartment_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
#variable_conflict use_column
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'import owner-only binding' USING ERRCODE='42501'; END IF;
 IF p_compartments IS NULL OR cardinality(p_compartments)>1024
    OR (cardinality(p_compartments)>0 AND array_ndims(p_compartments)<>1)
    OR EXISTS(SELECT 1 FROM unnest(p_compartments) x WHERE x IS NULL)
 THEN RAISE EXCEPTION 'import owner-only bounds' USING ERRCODE='23514'; END IF;
 RETURN QUERY
 SELECT c.id FROM rb_authority.compartments c
 WHERE c.deployment_id=p_deployment AND c.id=ANY(p_compartments) AND c.kind='personal'
  AND EXISTS(SELECT 1 FROM rb_publication.heads h
             JOIN rb_import.ref_map m ON m.deployment_id=h.deployment_id AND m.note_ref=h.ref
             WHERE h.deployment_id=c.deployment_id AND h.compartment_id=c.id AND NOT h.tombstoned);
END
$f$;

REVOKE ALL ON FUNCTION rb_import.owner_only_refs(uuid,uuid,text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_import.owner_only_compartments(uuid,uuid,uuid[]) FROM PUBLIC;
