-- Persisted provider configurations by reference (S1 foundation F:21, F:54, F:75, F:77; contract :19).
-- Role grants are an install/acceptance artefact (contract :48), not DDL: this file, like 0001-0009,
-- contains no privilege statement other than the existing REVOKE ALL ... FROM PUBLIC shape.
CREATE SCHEMA rb_provider;
REVOKE ALL ON SCHEMA rb_provider FROM PUBLIC;
-- A row persists one validated configuration under a deployment scope. The secret is a reference
-- string (F:13, F:75); no column can hold a secret value or a payload. config_digest covers the whole
-- canonical validated dict and is the conditional-write key; fingerprint covers the IDENTITY fields
-- only and is deliberately NOT unique (a rotated secret or a changed batch_size keeps it: F:77 reuse).
-- The key-name CHECKs are a downstream backstop; the authoritative field allowlist stays upstream in
-- provider_config.validate, which rejects unknown fields before any statement is emitted.
CREATE TABLE rb_provider.configs(
 deployment_id uuid NOT NULL,
 config_digest text NOT NULL CHECK(config_digest ~ '^[0-9a-f]{64}$'),
 fingerprint text NOT NULL CHECK(fingerprint ~ '^[0-9a-f]{64}$'),
 schema_version integer NOT NULL CHECK(schema_version=1),
 secret_ref text NOT NULL CHECK(secret_ref ~ '^secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}$'),
 egress_policy text NOT NULL CHECK(egress_policy IN ('disabled','explicit-approved')),
 activation text NOT NULL CHECK(activation IN ('disabled','fixture')),
 config jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,config_digest),
 CONSTRAINT configs_no_secret_value CHECK(NOT (config ?| ARRAY['api_key','secret','secret_value','password','token','authorization','cookie'])),
 CONSTRAINT configs_secret_ref_mirrors_config CHECK(config->>'secret_ref' = secret_ref)
);
CREATE INDEX configs_by_fingerprint ON rb_provider.configs(deployment_id,fingerprint);
REVOKE ALL ON rb_provider.configs FROM PUBLIC;
