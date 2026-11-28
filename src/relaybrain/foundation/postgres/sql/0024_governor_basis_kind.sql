-- PROPOSAL 0024_governor_basis_kind: the Governor's stored implicit basis (amendment E854, "project knowledge write
-- without a Task"). NOT REGISTERED, NOT APPLIED to any installed base: number 24 is reserved in migrations.RESERVED
-- until the owner approves these bytes by SHA-256 (README.md beside it). 0019_governor, 0021_proposal_byte_length,
-- 0022_documents, 0023_documents_ingest_door and every provisioning file are untouched.
--
-- What it adds:
-- * rb_governor.proposals.basis_kind: the implicit basis a proposal was decided on, stored at propose and re-checked
--   (never re-inferred) at preview and commit: 'task' (task context: the task's project), 'project_write' (no task
--   context, a named project already in the caller's write set), 'shared' (no task context, the shared area, RB-11 A1)
--   or 'personal' (no task context otherwise). NOT NULL, a closed CHECK, a shape CHECK against the row's own project
--   and target kind, and immutable (its own trigger; 0019's proposal_guard is not replaced).
-- * Backfill of every existing row, exactly as the Governor inferred the basis before E854: a stored task project ->
--   'task'; else a base (shared-area) target -> 'shared'; else 'personal'. No existing row becomes 'project_write'.
-- * rb_governor.ledger: the body CHECK also admits a write event of schema 2 (schema 1 plus `basis`, null or one of
--   the four kinds). Schema-1 rows are untouched; the hash chain covers each stored body as it is, so it verifies
--   across schema-1 and schema-2 rows.
-- What it changes: rb_governor.ledger's body CHECK (same name, widened); nothing else that exists. No grant changes:
-- relaybrain_governor's table-level INSERT and SELECT on rb_governor.proposals (provision-governor.sql) cover the new
-- column, and its column-level UPDATE (status, digest, committed, result_json) does not include it.

DO $guard$
BEGIN
 IF to_regclass('rb_governor.proposals') IS NULL OR to_regclass('rb_governor.ledger') IS NULL THEN
  RAISE EXCEPTION '0024_governor_basis_kind needs 0019_governor' USING ERRCODE='55000';
 END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
           WHERE attrelid='rb_governor.proposals'::regclass AND attname='basis_kind' AND NOT attisdropped) THEN
  RAISE EXCEPTION '0024_governor_basis_kind is already applied' USING ERRCODE='55000';
 END IF;
 IF NOT EXISTS(
  SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='rb_governor.ledger'::regclass AND conname='ledger_body_check' AND contype='c'
   AND pg_catalog.pg_get_constraintdef(oid)='CHECK (((jsonb_typeof(body) = ''object''::text) AND ((body ->> ''kind''::text) = ''write''::text) AND ((body ->> ''schema_version''::text) = ''1''::text)))') THEN
  RAISE EXCEPTION '0024_governor_basis_kind: rb_governor.ledger does not carry the 0019 body check' USING ERRCODE='55000';
 END IF;
END
$guard$;

ALTER TABLE rb_governor.proposals ADD COLUMN basis_kind text NULL;

-- The basis every existing row was decided on, as the Governor inferred it before E854. The update leaves every column
-- 0019's proposal_guard compares, the status and the digest as they are, so that guard admits it.
UPDATE rb_governor.proposals SET basis_kind =
 CASE WHEN project IS NOT NULL THEN 'task' WHEN target_kind='base' THEN 'shared' ELSE 'personal' END;

ALTER TABLE rb_governor.proposals
 ALTER COLUMN basis_kind SET NOT NULL,
 ADD CONSTRAINT proposals_basis_kind CHECK(basis_kind IN ('task','project_write','personal','shared')),
 ADD CONSTRAINT proposals_basis_shape CHECK(
  (basis_kind='task') = (project IS NOT NULL)
  AND (basis_kind<>'project_write' OR target_kind='project')
  AND (basis_kind<>'shared' OR target_kind='base'));

-- A proposal's basis never changes once it is written.
CREATE FUNCTION rb_governor.proposal_basis_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.basis_kind IS DISTINCT FROM OLD.basis_kind THEN
  RAISE EXCEPTION 'immutable proposal basis' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER proposal_basis_guard BEFORE UPDATE ON rb_governor.proposals
 FOR EACH ROW EXECUTE FUNCTION rb_governor.proposal_basis_guard();
REVOKE ALL ON FUNCTION rb_governor.proposal_basis_guard() FROM PUBLIC;

ALTER TABLE rb_governor.ledger
 DROP CONSTRAINT ledger_body_check,
 ADD CONSTRAINT ledger_body_check CHECK(jsonb_typeof(body)='object' AND body->>'kind'='write' AND (
  body->>'schema_version'='1'
  OR (body->>'schema_version'='2' AND body ? 'basis'
      AND (jsonb_typeof(body->'basis')='null' OR body->>'basis' IN ('task','project_write','personal','shared')))));
