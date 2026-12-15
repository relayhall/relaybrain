-- Registered migration 0038: E1516 Phase 2 universal OCR, Vision & local endpoint columns
-- on rb_provider.digestion_settings, plus rb_provider.configs kind='vision' (7ccea40c).
--
-- Security model (E1259, E454, matching 0030_provider_kinds_and_digestion_settings.sql):
--   * No inline secret columns: external/local providers store validated secret_ref names only.
--   * External OCR or Vision requires explicit provider_name, model, https:// endpoint,
--     egress_rule, and secret_ref (CHECK-enforced).
--   * Local custom HTTP(S) endpoints are permitted for OCR, Vision, and Transcription with
--     egress_rule IS NULL; local transcription secret_ref is allowed only with a non-null endpoint.
--   * Role grants live in deployment/target-roles/provision-store.sql, never here (E454).

DO $guard$
DECLARE
 cfg_owner text;
 ds_owner text;
 is_super boolean;
BEGIN
 IF to_regclass('rb_provider.configs') IS NULL
    OR to_regclass('rb_provider.digestion_settings') IS NULL THEN
  RAISE EXCEPTION '0038_e1516_ocr_vision_settings needs 0030_provider_kinds_and_digestion_settings'
   USING ERRCODE='55000';
 END IF;
 IF to_regclass('rb_erasure.step_registry') IS NULL
    OR to_regclass('rb_publication.door_registry') IS NULL THEN
  RAISE EXCEPTION '0038_e1516_ocr_vision_settings needs 0037_codemap_erasure_registry'
   USING ERRCODE='55000';
 END IF;
 IF EXISTS (
  SELECT 1 FROM information_schema.columns
  WHERE table_schema='rb_provider'
    AND table_name='digestion_settings'
    AND column_name='ocr_provider'
 ) THEN
  RAISE EXCEPTION '0038_e1516_ocr_vision_settings is already applied'
   USING ERRCODE='55000';
 END IF;
 SELECT r.rolsuper INTO is_super FROM pg_catalog.pg_roles r WHERE r.rolname=current_user;
 SELECT t.tableowner INTO cfg_owner
 FROM pg_catalog.pg_tables t WHERE t.schemaname='rb_provider' AND t.tablename='configs';
 SELECT t.tableowner INTO ds_owner
 FROM pg_catalog.pg_tables t WHERE t.schemaname='rb_provider' AND t.tablename='digestion_settings';
 IF NOT is_super AND (cfg_owner IS DISTINCT FROM current_user OR ds_owner IS DISTINCT FROM current_user) THEN
  RAISE EXCEPTION '0038_e1516_ocr_vision_settings requires ownership of rb_provider.configs (%) and rb_provider.digestion_settings (%)',
   cfg_owner, ds_owner
   USING ERRCODE='42501';
 END IF;
END
$guard$;

ALTER TABLE rb_provider.configs
 DROP CONSTRAINT configs_kind_check,
 ADD CONSTRAINT configs_kind_check CHECK(kind IN ('embedding','asr','ocr','vision'));

ALTER TABLE rb_provider.digestion_settings
 ADD COLUMN ocr_provider text NOT NULL DEFAULT 'tesseract'
  CHECK(ocr_provider IN ('tesseract','local','external')),
 ADD COLUMN ocr_mode text NOT NULL DEFAULT 'openai-vision'
  CHECK(ocr_mode IN ('openai-vision','ocr-json')),
 ADD COLUMN ocr_provider_name text NOT NULL DEFAULT '',
 ADD COLUMN ocr_model text NOT NULL DEFAULT '',
 ADD COLUMN ocr_endpoint text,
 ADD COLUMN ocr_egress_rule text,
 ADD COLUMN ocr_secret_ref text
  CHECK(ocr_secret_ref IS NULL OR ocr_secret_ref ~ '^secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}$'),
 ADD COLUMN ocr_max_pages integer NOT NULL DEFAULT 8
  CHECK(ocr_max_pages BETWEEN 1 AND 32),
 ADD COLUMN vision_enabled boolean NOT NULL DEFAULT FALSE,
 ADD COLUMN vision_provider text NOT NULL DEFAULT 'off'
  CHECK(vision_provider IN ('off','local','external')),
 ADD COLUMN vision_provider_name text NOT NULL DEFAULT '',
 ADD COLUMN vision_model text NOT NULL DEFAULT '',
 ADD COLUMN vision_endpoint text,
 ADD COLUMN vision_egress_rule text,
 ADD COLUMN vision_secret_ref text
  CHECK(vision_secret_ref IS NULL OR vision_secret_ref ~ '^secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}$'),
 ADD COLUMN vision_max_tokens integer NOT NULL DEFAULT 512
  CHECK(vision_max_tokens BETWEEN 64 AND 2048),
 ADD CONSTRAINT digestion_ocr_tesseract_reset_check CHECK(
  ocr_provider <> 'tesseract'
  OR (ocr_endpoint IS NULL AND ocr_egress_rule IS NULL AND ocr_secret_ref IS NULL)
 ),
 ADD CONSTRAINT digestion_ocr_local_check CHECK(
  ocr_provider <> 'local'
  OR (
   ocr_enabled
   AND length(btrim(ocr_model)) > 0
   AND ocr_endpoint IS NOT NULL AND ocr_endpoint ~* '^https?://'
   AND ocr_egress_rule IS NULL
  )
 ),
 ADD CONSTRAINT digestion_ocr_external_check CHECK(
  ocr_provider <> 'external'
  OR (
   ocr_enabled
   AND length(btrim(ocr_provider_name)) > 0
   AND length(btrim(ocr_model)) > 0
   AND ocr_endpoint IS NOT NULL AND ocr_endpoint ~* '^https://'
   AND ocr_egress_rule IS NOT NULL AND length(btrim(ocr_egress_rule)) > 0
   AND ocr_secret_ref IS NOT NULL
  )
 ),
 ADD CONSTRAINT digestion_vision_mode_check CHECK(
  (NOT vision_enabled AND vision_provider = 'off'
   AND vision_endpoint IS NULL AND vision_egress_rule IS NULL AND vision_secret_ref IS NULL)
  OR (vision_enabled AND vision_provider IN ('local','external'))
 ),
 ADD CONSTRAINT digestion_vision_local_check CHECK(
  vision_provider <> 'local'
  OR (
   length(btrim(vision_model)) > 0
   AND vision_endpoint IS NOT NULL AND vision_endpoint ~* '^https?://'
   AND vision_egress_rule IS NULL
  )
 ),
 ADD CONSTRAINT digestion_vision_external_check CHECK(
  vision_provider <> 'external'
  OR (
   length(btrim(vision_provider_name)) > 0
   AND length(btrim(vision_model)) > 0
   AND vision_endpoint IS NOT NULL AND vision_endpoint ~* '^https://'
   AND vision_egress_rule IS NOT NULL AND length(btrim(vision_egress_rule)) > 0
   AND vision_secret_ref IS NOT NULL
  )
 ),
 DROP CONSTRAINT digestion_transcription_local_reset_check,
 ADD CONSTRAINT digestion_transcription_local_reset_check CHECK(
  transcription_provider <> 'local'
  OR (
   (transcription_endpoint IS NULL OR transcription_endpoint ~* '^https?://')
   AND transcription_egress_rule IS NULL
   AND (transcription_endpoint IS NOT NULL OR transcription_secret_ref IS NULL)
  )
 );
