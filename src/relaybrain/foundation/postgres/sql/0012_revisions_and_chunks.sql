-- Revision identity and immutable chunk rows (S1 foundation F:21, F:36, F:75, F:77; contract :19, :48, :55).
-- Role grants are an install/acceptance artefact (contract :48), not DDL: this file, like 0001-0011,
-- contains no privilege statement other than the existing REVOKE ALL ... FROM PUBLIC shape.
-- No schema is created here: rb_content exists from 0009 and rb_model from 0011.
--
-- PROVISIONAL DESIGN READING Q3 (writer's fail-closed default; NOT accepted design, NOT quoted
-- foundation text; owner ruling open): F:36 keys chunks on revision_id but the pinned design
-- defines no revisions table anywhere. rb_publication.heads (0003) is a current pointer that
-- mutates in place (its trigger increments publication_version on the same row), so it cannot be
-- the referent of an immutable chunk. rb_content.revisions below is a surrogate, append-only
-- history minting id uuid, one-to-one with the natural tuple through
-- UNIQUE(deployment_id,ref,publication_version) so it reconciles with heads and rb_lexical.entries
-- without touching either.
-- PROVISIONAL DESIGN READING Q4 (writer's fail-closed default; NOT accepted design; owner ruling
-- open; an independent compatibility review of the publication-before-revision ordering is
-- pending): a revision may exist only for a ref that publication already knows:
-- FOREIGN KEY(deployment_id,ref) REFERENCES rb_publication.heads. Consequence: the head row is
-- written before the revision row; a revision for an unknown ref is refused. Tombstone and
-- compartment state are NOT propagated through that edge here. No acceptance or contract
-- ratification is implied by either reading; if the owner rules otherwise, 0012 is rewritten
-- before any data exists.
-- Q4 ordering review (independent, read-only, against 4c2f112c): COMPATIBLE-WITH-CONDITIONS, all
-- provisional. Heads have no inbound FK and only a BEFORE UPDATE OR DELETE trigger, so an INSERT
-- at publication_version=1 is free and head -> revision -> chunk orders cleanly; 0012 adds only
-- OUTBOUND edges, no trigger or constraint on heads or objects, and the heads FK is the two-column
-- (deployment_id,ref) shape on purpose (a version-bearing FK would block head advancement, whose
-- trigger mandates the version change on every update); both FKs stay NOT DEFERRABLE. The FK
-- cannot bind version or hash, so revisions.record re-reads the head in the same transaction and
-- refuses unless its publication_version and content_sha256 equal the row being inserted.
-- MIGRATED CONTENT (provisional reading for root/owner): the objects FK is KEPT, and the legacy
-- importer (migration_equality.plan_import) writes heads but never an rb_content.objects
-- commitment, so migrated content cannot receive a revision row until a follow-up slice extends
-- the importer; required import order: deployments/bindings -> compartments -> grants -> objects ->
-- heads -> revisions -> chunks. created_at is NULLABLE so that importer can record unknown
-- provenance as NULL (F:21); objects.created_at (0009) has the opposite shape and is out of scope.
-- A revision row IS written for a tombstoned head (no tombstone column here; release paths already
-- exclude tombstoned heads). Known asymmetry U1: objects.byte_length is unbounded while heads cap
-- byte_length at 16777216, so an oversize CAS object is permanently headless (not changed here).
-- F:38 projections and F:39 lexical_chunks are deliberately NOT in this migration (deferred).
CREATE TABLE rb_content.revisions(
 deployment_id uuid NOT NULL,
 id uuid NOT NULL,
 ref text NOT NULL CHECK(length(ref) BETWEEN 1 AND 512 AND ref COLLATE "C" ~ '^[ -;=?-_a-~]+$'),
 publication_version bigint NOT NULL CHECK(publication_version>0),
 content_sha256 text NOT NULL CHECK(content_sha256 ~ '^[0-9a-f]{64}$'),
 created_at timestamptz DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,id),
 UNIQUE(deployment_id,ref,publication_version),
 FOREIGN KEY(content_sha256) REFERENCES rb_content.objects(digest),
 FOREIGN KEY(deployment_id,ref) REFERENCES rb_publication.heads(deployment_id,ref)
);
CREATE FUNCTION rb_content.immutable_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN RAISE EXCEPTION 'revisions are append only' USING ERRCODE='23514'; END $f$;
CREATE TRIGGER revision_immutable BEFORE UPDATE OR DELETE ON rb_content.revisions
 FOR EACH ROW EXECUTE FUNCTION rb_content.immutable_revision();
REVOKE ALL ON rb_content.revisions FROM PUBLIC;
-- F:36 column set exactly, under F:21 deployment scope; the composite FKs are composite because the
-- referenced keys are. offsets is {"start","end"} in bytes of the original committed to
-- rb_content.objects; the structural CHECK below is a backstop, the authoritative validation
-- against the persisted byte_length lives in chunks.stage. Immutable (F:36): never updated or deleted.
CREATE TABLE rb_model.chunks(
 deployment_id uuid NOT NULL,
 revision_id uuid NOT NULL,
 generation_id uuid NOT NULL,
 ordinal integer NOT NULL CHECK(ordinal>=0),
 content_hash text NOT NULL CHECK(content_hash ~ '^[0-9a-f]{64}$'),
 offsets jsonb NOT NULL,
 context_hash text NOT NULL CHECK(context_hash ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,revision_id,generation_id,ordinal),
 FOREIGN KEY(deployment_id,revision_id) REFERENCES rb_content.revisions(deployment_id,id),
 FOREIGN KEY(deployment_id,generation_id) REFERENCES rb_model.processing_generations(deployment_id,id),
 CONSTRAINT chunks_offsets_shape CHECK(jsonb_typeof(offsets)='object' AND offsets - 'start' - 'end' = '{}'::jsonb AND (offsets->>'start')::bigint>=0 AND (offsets->>'end')::bigint>(offsets->>'start')::bigint)
);
CREATE FUNCTION rb_model.immutable_chunk() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN RAISE EXCEPTION 'chunks are immutable' USING ERRCODE='23514'; END $f$;
CREATE TRIGGER chunk_immutable BEFORE UPDATE OR DELETE ON rb_model.chunks
 FOR EACH ROW EXECUTE FUNCTION rb_model.immutable_chunk();
REVOKE ALL ON rb_model.chunks FROM PUBLIC;
