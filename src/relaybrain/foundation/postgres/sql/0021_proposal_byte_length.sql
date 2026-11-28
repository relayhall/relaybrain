-- 0021_proposal_byte_length.sql: a Governor proposal row records the TRUE rendered byte length of its note
-- (NM D-2; owner rulings E499 (2), E813, E816).
--
-- 0019_governor bounds rb_governor.proposals.byte_length to 1..65536: the RB-11 32 KiB note body plus its rendered
-- frontmatter. The D-2 write door accepts a body of up to 256 KiB, whose rendered bytes go past 65536, so this
-- migration widens that one CHECK to 1..524288, the bound the RelayHall core puts on the rendered bytes of a proposal
-- (512 KiB; a 256 KiB body plus any frontmatter the renderer writes). The constraint keeps its name.
--
-- What it changes: that CHECK, nothing else. No table, column, type, index, trigger, function or grant changes, and
-- 0019_governor is untouched. Every existing row (1..65536) satisfies the new CHECK, which ADD CONSTRAINT validates.
-- Forward only, like every registered migration: code that predates D-2 never writes more than 65536, so running
-- older code on a base at 21 needs no schema change back.

DO $guard$
BEGIN
 IF to_regclass('rb_governor.proposals') IS NULL THEN
  RAISE EXCEPTION '0021_proposal_byte_length needs 0019_governor' USING ERRCODE='55000';
 END IF;
 IF NOT EXISTS(
  SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='rb_governor.proposals'::regclass AND conname='proposals_byte_length_check' AND contype='c'
   AND pg_catalog.pg_get_constraintdef(oid)='CHECK (((byte_length >= 1) AND (byte_length <= 65536)))') THEN
  RAISE EXCEPTION '0021_proposal_byte_length: rb_governor.proposals.byte_length does not carry the 0019 bound'
   USING ERRCODE='55000';
 END IF;
END
$guard$;

ALTER TABLE rb_governor.proposals
 DROP CONSTRAINT proposals_byte_length_check,
 ADD CONSTRAINT proposals_byte_length_check CHECK(byte_length BETWEEN 1 AND 524288);
