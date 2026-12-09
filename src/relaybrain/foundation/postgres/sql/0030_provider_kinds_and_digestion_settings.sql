-- Registered migration 0030: Provider registry kinds (embedding, asr, ocr) and deployment
-- digestion settings (ATT-B5, Attachments & Digestion design section 6.1, 11; E1259).
--
-- Security model (matching 0010_provider_configs.sql, provision-store.sql):
--   * No inline secret columns (api_key, secret, password, token, authorization, cookie):
--     external providers hold only validated secret_ref names, endpoints, and explicit
--     egress_rule names.
--   * External embedding or transcription providers cannot be enabled without explicit
--     provider name, endpoint, egress_rule, and secret_ref (CHECK-enforced).
--   * Role grants live in deployment/target-roles/provision-store.sql, never here.

DO $guard$
DECLARE
 owner_name text;
 is_super boolean;
BEGIN
 IF to_regnamespace('rb_provider') IS NULL OR to_regclass('rb_provider.configs') IS NULL THEN
  RAISE EXCEPTION '0030_provider_kinds_and_digestion_settings needs 0010_provider_configs'
   USING ERRCODE='55000';
 END IF;
 IF to_regclass('rb_provider.digestion_settings') IS NOT NULL THEN
  RAISE EXCEPTION '0030_provider_kinds_and_digestion_settings is already applied'
   USING ERRCODE='55000';
 END IF;
 SELECT r.rolsuper INTO is_super FROM pg_catalog.pg_roles r WHERE r.rolname=current_user;
 SELECT t.tableowner INTO owner_name
 FROM pg_catalog.pg_tables t WHERE t.schemaname='rb_provider' AND t.tablename='configs';
 IF NOT is_super AND owner_name IS DISTINCT FROM current_user THEN
  RAISE EXCEPTION '0030_provider_kinds_and_digestion_settings requires ownership of rb_provider.configs (currently owned by %)', owner_name
   USING ERRCODE='42501';
 END IF;
END
$guard$;

ALTER TABLE rb_provider.configs
 ADD COLUMN kind text NOT NULL DEFAULT 'embedding'
  CONSTRAINT configs_kind_check CHECK(kind IN ('embedding','asr','ocr'));

CREATE INDEX configs_by_deployment_kind ON rb_provider.configs(deployment_id,kind,created_at);

CREATE TABLE rb_provider.digestion_settings(
 deployment_id uuid PRIMARY KEY,
 embeddings_mode text NOT NULL DEFAULT 'text'
  CHECK(embeddings_mode IN ('off','text','multimodal')),
 embeddings_provider text NOT NULL DEFAULT 'local'
  CHECK(embeddings_provider IN ('local','external')),
 embeddings_provider_name text NOT NULL DEFAULT 'embeddinggemma-2',
 embeddings_endpoint text,
 embeddings_egress_rule text,
 embeddings_secret_ref text
  CHECK(embeddings_secret_ref IS NULL OR embeddings_secret_ref ~ '^secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}$'),
 ocr_enabled boolean NOT NULL DEFAULT TRUE,
 ocr_languages text[] NOT NULL DEFAULT ARRAY['eng','pol'],
 transcription_enabled boolean NOT NULL DEFAULT FALSE,
 transcription_provider text NOT NULL DEFAULT 'off'
  CHECK(transcription_provider IN ('off','local','external')),
 transcription_provider_name text NOT NULL DEFAULT '',
 transcription_model text NOT NULL DEFAULT '',
 transcription_endpoint text,
 transcription_egress_rule text,
 transcription_secret_ref text
  CHECK(transcription_secret_ref IS NULL OR transcription_secret_ref ~ '^secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}$'),
 transcription_max_minutes_per_file integer NOT NULL DEFAULT 60
  CHECK(transcription_max_minutes_per_file BETWEEN 1 AND 1440),
 transcription_max_minutes_per_day integer NOT NULL DEFAULT 240
  CHECK(transcription_max_minutes_per_day BETWEEN 1 AND 10080),
 updated_by text,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CONSTRAINT digestion_embeddings_local_reset_check CHECK(
  embeddings_provider <> 'local'
  OR (embeddings_endpoint IS NULL AND embeddings_egress_rule IS NULL AND embeddings_secret_ref IS NULL)
 ),
 CONSTRAINT digestion_embeddings_external_check CHECK(
  embeddings_provider <> 'external'
  OR (
   embeddings_mode <> 'off'
   AND length(btrim(embeddings_provider_name)) > 0
   AND embeddings_endpoint IS NOT NULL AND length(btrim(embeddings_endpoint)) > 0
   AND embeddings_egress_rule IS NOT NULL AND length(btrim(embeddings_egress_rule)) > 0
   AND embeddings_secret_ref IS NOT NULL
  )
 ),
 CONSTRAINT digestion_transcription_mode_check CHECK(
  (NOT transcription_enabled AND transcription_provider = 'off'
   AND transcription_endpoint IS NULL AND transcription_egress_rule IS NULL AND transcription_secret_ref IS NULL)
  OR (transcription_enabled AND transcription_provider IN ('local','external'))
 ),
 CONSTRAINT digestion_transcription_local_reset_check CHECK(
  transcription_provider <> 'local'
  OR (transcription_endpoint IS NULL AND transcription_egress_rule IS NULL AND transcription_secret_ref IS NULL)
 ),
 CONSTRAINT digestion_transcription_external_check CHECK(
  transcription_provider <> 'external'
  OR (
   length(btrim(transcription_provider_name)) > 0
   AND length(btrim(transcription_model)) > 0
   AND transcription_endpoint IS NOT NULL AND length(btrim(transcription_endpoint)) > 0
   AND transcription_egress_rule IS NOT NULL AND length(btrim(transcription_egress_rule)) > 0
   AND transcription_secret_ref IS NOT NULL
  )
 ),
 CONSTRAINT digestion_ocr_languages_nonempty CHECK(cardinality(ocr_languages) >= 1)
);

REVOKE ALL ON rb_provider.digestion_settings FROM PUBLIC;
