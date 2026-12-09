-- Goes with 0033_vault_import_map.sql (slice S4, the offline vault importer) and 0034_import_owner_only.sql (owner
-- ruling E1439 (1)). IDEMPOTENT. Run as the superuser after 0034, provision.sql, provision-notes.sql and
-- provision-native-notes-stats.sql, on an estate that imports from the Knowledge Fabric. Without it the note and
-- document doors work exactly as before (their 0033 date clause needs no right of the writer); only the importer and
-- the old-ref read are refused. The importer refuses to write unless
-- relaybrain_native holds EXECUTE on both 0034 functions (vault_import.PgStore.read_guard_ready): an imported private
-- object is never in a store whose native read cannot keep it owner-only.
--
-- Identity map (object -> owner -> caller):
--   rb_import.ref_map             -> relaybrain_migration_owner (the table owner) -> relaybrain_governor writes it
--                                    (the importer writes as the governor, through the governor's door, design 4.1)
--   rb_import.open_session_id     -> relaybrain_migration_owner -> relaybrain_governor (the importer stamps its session)
--   rb_import.mapped_ref          -> relaybrain_native_owner (NOLOGIN, like the 0029 functions) -> relaybrain_native
--   rb_import.owner_only_refs, rb_import.owner_only_compartments
--                                 -> relaybrain_native_owner -> relaybrain_native (the owner-only read rule, 0034)
--   rb_import.sessions, open_session, close_session: the migration owner only; nothing is granted.

GRANT USAGE ON SCHEMA rb_import TO relaybrain_governor;
GRANT SELECT, INSERT, UPDATE ON rb_import.ref_map TO relaybrain_governor;
GRANT EXECUTE ON FUNCTION rb_import.open_session_id(uuid) TO relaybrain_governor;

GRANT USAGE ON SCHEMA rb_import TO relaybrain_native_owner;
GRANT SELECT ON rb_import.ref_map TO relaybrain_native_owner;
ALTER FUNCTION rb_import.mapped_ref(uuid,uuid,text) OWNER TO relaybrain_native_owner;
REVOKE ALL ON FUNCTION rb_import.mapped_ref(uuid,uuid,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA rb_import TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_import.mapped_ref(uuid,uuid,text) TO relaybrain_native;
ALTER FUNCTION rb_import.owner_only_refs(uuid,uuid,text[]) OWNER TO relaybrain_native_owner;
ALTER FUNCTION rb_import.owner_only_compartments(uuid,uuid,uuid[]) OWNER TO relaybrain_native_owner;
REVOKE ALL ON FUNCTION rb_import.owner_only_refs(uuid,uuid,text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_import.owner_only_compartments(uuid,uuid,uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION rb_import.owner_only_refs(uuid,uuid,text[]) TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_import.owner_only_compartments(uuid,uuid,uuid[]) TO relaybrain_native;
