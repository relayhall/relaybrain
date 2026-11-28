-- Content-addressed object commitments and fenced job coordination (S1 foundation F:42, F:61, F:106).
-- Role grants are an install/acceptance artefact (contract :48), not DDL: this file, like 0001-0008,
-- contains no privilege statement other than the existing REVOKE ALL ... FROM PUBLIC shape.
CREATE SCHEMA rb_content;
REVOKE ALL ON SCHEMA rb_content FROM PUBLIC;
-- A row is a commitment to a digest, never the bytes: no payload column (F:106, contract :15).
CREATE TABLE rb_content.objects(
 digest text PRIMARY KEY CHECK(digest ~ '^[0-9a-f]{64}$'),
 byte_length bigint NOT NULL CHECK(byte_length>=0),
 media_type text CHECK(media_type IS NULL OR length(media_type) BETWEEN 1 AND 255),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON rb_content.objects FROM PUBLIC;
CREATE SCHEMA rb_jobs;
REVOKE ALL ON SCHEMA rb_jobs FROM PUBLIC;
CREATE TABLE rb_jobs.outbox(
 id uuid PRIMARY KEY,
 effect_kind text NOT NULL CHECK(length(effect_kind) BETWEEN 1 AND 128),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON rb_jobs.outbox FROM PUBLIC;
-- Row shape is F:42 exactly plus max_attempts, which the attempts CHECK below references; every
-- timestamp default is the database clock. Mutable retries/stages live here, never in the journal.
CREATE TABLE rb_jobs.jobs(
 id uuid PRIMARY KEY,
 outbox_id uuid NOT NULL UNIQUE REFERENCES rb_jobs.outbox(id),
 state text NOT NULL DEFAULT 'ready' CHECK(state IN ('ready','leased','done','dead')),
 lease_owner text NULL CHECK(lease_owner IS NULL OR length(lease_owner) BETWEEN 1 AND 256),
 lease_epoch bigint NOT NULL DEFAULT 0 CHECK(lease_epoch>=0),
 lease_until timestamptz NULL,
 max_attempts integer NOT NULL DEFAULT 8 CHECK(max_attempts BETWEEN 1 AND 64),
 attempts integer NOT NULL DEFAULT 0,
 next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CONSTRAINT jobs_attempts_bounded CHECK(attempts>=0 AND attempts<=max_attempts),
 CONSTRAINT jobs_lease_shape CHECK((state='leased')=(lease_owner IS NOT NULL AND lease_until IS NOT NULL))
);
CREATE INDEX jobs_claimable ON rb_jobs.jobs(next_attempt_at) WHERE state IN ('ready','leased');
REVOKE ALL ON rb_jobs.jobs FROM PUBLIC;
