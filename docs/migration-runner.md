# Migration runner, upgrade path and store roles (default store N1)

Design: the ratified RelayBrain default-store design, section 7.3 ("N1 adds a fixed-registry migration
runner: an advisory lock, an applied-version ledger keyed by filename and sha256, and refusal on hash
drift. N1 also defines the upgrade path for `0013+` on an installed base. Role provisioning extends past
migration 8"). Module: `src/relaybrain/foundation/postgres/migration_runner.py`; entry point
`relaybrain-pg-migrate`. Roles: `deployment/target-roles/provision-store.sql`.

## What the runner does

- **Only registered migrations.** Versions come from `migrations.REGISTRY`; bytes come from
  `migrations.registered_migration`, which refuses a file whose sha256 differs from the registry. There
  is no API that takes SQL from a caller (a pure test asserts the public surface is exactly `status`,
  `verify`, `adopt`, `upgrade`).
- **One runner at a time.** A session advisory lock, key `LOCK_KEY` = the first 8 bytes (big-endian,
  signed) of `sha256("relaybrain/migration-runner/v1")`, is held for the whole run. A second runner waits
  (bounded by `--lock-timeout`, default 60 s, then `MigrationLockTimeout`, exit 3), re-reads the ledger
  and finds nothing to do. The migration owner's `CONNECTION LIMIT 1` is an extra brake, not the guard.
- **Ledger** `rb_migrations.applied(version, filename, sha256, method, applied_at, applied_by)`, created
  by the runner (schema `rb_migrations`, no PUBLIC privileges). `method` is `applied` or `adopted`.
  Before anything runs, the runner refuses **by name**: a row whose version or filename the registry
  does not know (`unknown applied migration: <file>`), a row whose sha256 is not the registry's
  (`edited applied migration: <file>`), and a gap in the applied versions.
- **One transaction per migration**: the migration bytes, then the schema check, then the ledger row.
  A failure rolls back all three and is reported as `MigrationFailed: <file>: <error>` (exit 3).
  Inside the migration transaction `lock_timeout` is 5 s, so a migration never queues behind a running
  service indefinitely.
- **Schema equality** ("migration_equality against a real database" in N1's proof). The runner reads a
  structural catalog snapshot (`schema_snapshot.py`: schemas, relations, columns, constraints, indexes,
  triggers, functions with a hash of their source, views, sequences, types, policies, extensions;
  ownership and privileges excluded; deparsed under `search_path = pg_catalog`) and compares its digest
  with `sql/schema-snapshots.json`, which records, per registered version N, the digest of a fresh
  database after migrations 1..N. It refuses to build on an installed base whose live schema differs
  from its ledger version, and refuses to commit a migration whose result differs from that version's
  snapshot. A mismatch names the differing sections.
- **One owner (needs `CREATE` on the database).** `relaybrain_migration_owner` must hold `CREATE` on the
  target database so the runner can create `rb_migrations` on first run and any new `rb_*` schema added by a
  later migration. The runner refuses to run as a role other than the owner of the `rb_*` schemas that
  already exist, so a later migration never creates objects under a second owner.

## Upgrade path (installed base, and `0013+`)

1. **Base migrated before the runner existed** (no ledger; the prepared DEV candidate applied 1-8 by hand
   through the registry): run read-only `relaybrain-pg-migrate status --as-version 8` first to compare the
   unledgered schema (and any `public.rb_fixture_migrations`) against snapshot 8 with zero writes, then run
   `relaybrain-pg-migrate adopt --through 8`. The live schema must equal the
   snapshot of version 8 exactly; the ledger then records 1..8 as `adopted`. `upgrade` on such a base
   refuses with "adopt the installed version first". A base that still carries the September fixture
   ledger is adopted as below ("The pre-runner fixture ledger").
2. **Any base with a ledger**: `relaybrain-pg-migrate upgrade [--target N]` applies every registered
   version above the ledger's highest, in order. A second run is a no-op that writes nothing.
   A version RESERVED for a migration that is not registered yet (`migrations.RESERVED`) holds every
   registered version above it: `upgrade` stops below it and reports the held files (`held`,
   `held_by_reserved`), `upgrade --target N` above it is refused naming the reserved file, and `status`
   lists them under `held`, not `pending` (`migration_runner.reserved_hold`). Applying a later version
   first would strand the reserved one as a ledger gap once it is registered. Only a disposable test
   database lifts the hold (`Runner(..., past_reserved=True)`); the command line has no such option.
3. **Adding a migration `00NN_<name>.sql`** (one change, one review):
   - the file under `src/relaybrain/foundation/postgres/sql/` and its line in `migrations.REGISTRY` and
     `sql/registry.json` (sha256 of the exact bytes); never edit a registered file - the ledger refuses
     an edited one by name on every installed base;
   - `PYTHONPATH=src python scripts/write_schema_snapshots.py` against a disposable PostgreSQL 16, which
     re-derives `sql/schema-snapshots.json` for every version; `tests/test_migration_runner_live.py`
     fails until the committed file equals a fresh derivation;
   - the role grants for any new table in `deployment/target-roles/provision-store.sql` (or a new
     capability file); `tests/test_store_roles_live.py` fails until every table in the store schemas is
     classified for both logins;
   - on each installed base: `upgrade` as the migration owner, then the provisioning file as superuser.
4. **0013_projections (default store N2) needs pgvector first.** pgvector is not a trusted extension, so
   a superuser runs `deployment/target-roles/provision-vector.sql` in the database (any time before 0013;
   it installs `vector` >= 0.8.0 in schema `public`, idempotently). Without it 0013 refuses and names the
   file; the ledger stays at 12. The structural snapshot leaves the `vector` extension row and the
   per-generation `rb_model.projection_hnsw_<32 hex>` indexes out (schema_snapshot.py), so installing or
   updating pgvector, or creating a generation's index, changes no recorded digest. Those indexes are
   still checked: every comparison of the live schema (`status`, `verify`, `upgrade`, `adopt`) holds each
   excluded index to the shape its generation derives (as `rb_model.ensure_projection_index` builds it:
   name, access method, operator class, expression, predicate, build options) and refuses a faulty one
   by name ("runtime index differs from the shape its generation derives: rb_model.<name> (<fault>)").
   The server image must ship pgvector (`pgvector/pgvector:0.8.x-pg16`, design 7.2); docs/vector-projections.md.
5. **0014_erasure, 0015_rollback_verifier, 0016_vector_search** (default store N2b and the bound vector search). 0014
   is the erasure migration the owner ratified at the exact bytes of its proposal: it was moved byte-identically
   (`git mv`) from `docs/proposals/0014-erasure/` into the migrations directory, its provisioning into
   `deployment/target-roles/provision-erasure.sql`; the proposal's README and `docs/erasure.md` stay where they were as
   the ratified record (their "not registered" wording describes the proposal at ratification), and
   `tests/test_ratified_0014.py` pins all four files to the ratified sha256s, so any byte change goes red and needs a
   new ruling. 0015 relaxes 0011's `reconciled=false` CHECK by name and ships the rollback reconciliation verifier
   (`docs/rollback-verifier.md`); 0016 adds the deployment-bound vector search `rb_model.search_projections`
   (docs/vector-projections.md, "The bound vector search"). On an installed base at 13, in this order:
   `upgrade` as the migration owner (applies 14, 15, 16 in one run, each in its own transaction, the snapshot
   checked after each), then as superuser `provision-store.sql` (it now REVOKES the store reader's head and
   Compartment columns), `provision-erasure.sql` (creates the erasure login; set its password out of band) and
   `provision-store-capabilities.sql` (the vector search owner and the two EXECUTE grants), then `verify`.
6. **0017_notes** (native note storage, notes design v1.2 slice D-1; owner ruling E570). Moved byte-identically
   (`git mv`) from `docs/proposals/0017-notes/` into the migrations directory, its provisioning into
   `deployment/target-roles/provision-notes.sql`; the proposal's README stays as the review record, and
   `tests/test_notes.py` pins the three files to the ruled sha256s. On an installed base at 16: `upgrade` as the
   migration owner (applies 17 in its own transaction, the snapshot checked), then as superuser
   `provision-notes.sql` (creates the `relaybrain_governor` login; set its password out of band and give it its own
   password file), then `verify`. Registering it is not deploying it. The file's header still reads "PROPOSAL ...
   NOT REGISTERED, NOT APPLIED": that text is historical, kept because the registered bytes must stay identical to
   the ruled ones (the registry pins its sha256); the registry, not the header, says it is registered.
7. **0018_lexical_chunks** (default store N5, docs/ingest-pipeline.md; owner ruling E584) adds the chunk keyword rows
   `rb_lexical.lexical_chunks`, their bound search `rb_lexical.search_chunk_refs`, the ingest writer's Compartment
   lookup `rb_publication.ingest_compartment`, and the new table in `rb_erasure.affected_tables` (after 0017's list, so
   `rb_erasure.path()` reports it too). On an installed base at 17: `upgrade` as the migration owner (applies 18 in its
   own transaction, the snapshot checked; refused while an erasure request is open), then as superuser
   `provision-ingest.sql`, then `verify`.
8. **0019_governor** (the Governor's native write target, default store N4; owner ruling E601: approved as built).
   Moved byte-identically (`git mv`) from `docs/proposals/0019-governor/` into the migrations directory, its
   provisioning into `deployment/target-roles/provision-governor.sql`; the proposal's README stays as the review
   record, and `tests/test_governor_native.py` pins the three files to the approved sha256s. It adds schema
   `rb_governor` (proposal metadata, the replay set, the hash-chained write ledger, `store_compartment()` and
   `note_head()`) and changes nothing that exists. On an installed base at 18: `upgrade` as the migration owner
   (applies 19 in its own transaction, the snapshot checked), then as superuser `provision-governor.sql` (creates the
   `relaybrain_governor_reader` login; set its password out of band and give it its own password file, distinct
   from the write login's), then `verify`. Registering it is not deploying it, and it does not switch the Governor:
   the kf target stays the default until a deployment sets `governor.target` to `native`. As with 0017, the file's
   header still reads "PROPOSAL ... NOT REGISTERED": the approved bytes may not change; the registry says it is
   registered.
9. **0020_note_neighbourhood** (the note neighbourhood read, notes design v1.2 section 6, slice D-3; owner ruling E613).
   Moved byte-identically (`git mv`) from `docs/proposals/0020-note-neighbourhood/` into the migrations directory, its
   provisioning into `deployment/target-roles/provision-neighbourhood.sql`; the README stays as the review record, and
   `tests/test_note_neighbourhood.py` pins the three files to the approved sha256s. It adds two bounded read functions
   in `rb_notes` (`neighbourhood`, `note_references`) and changes no table, column, trigger or registered function. On
   an installed base at 19: `upgrade` as the migration owner (applies 20 in its own transaction, the snapshot
   checked), then as superuser `provision-neighbourhood.sql` (no new role), then `verify`. Registering it is not
   deploying it; the core relays the read to a source only after its descriptor declares the neighbourhood.
   The same holds for the provisioning files moved with them (`provision-erasure.sql`, `provision-notes.sql`,
   `provision-governor.sql`, `provision-neighbourhood.sql`): their "PROPOSAL ... NOT part of deployment/target-roles"
   header is historical, kept because the files stay byte-identical to the ruled ones; they are part of it now.
10. **0021_proposal_byte_length** (NM D-2; owner rulings E813, E816). Widens the one CHECK on
   `rb_governor.proposals.byte_length` from 1..65536 (0019) to 1..524288, so a proposal of a 256 KiB note body records
   its true rendered length; the constraint keeps its name, nothing else changes, 0019 is untouched, and every existing
   row satisfies the new bound (ADD CONSTRAINT validates them). On an installed base at 20: `upgrade` as the migration
   owner (applies 21 in its own transaction, the snapshot checked), then `verify`; no provisioning. Forward only: code
   older than D-2 never writes more than 65536, so it runs on a base at 21 unchanged.
11. **0025_lifecycle_schema_v2_group_spaces, 0026_group_and_public_compartments** (Group & Public Knowledge Saves, K0 + K2).
   0025 widens `rb_authority.compartments.kind` to admit `'group'` and replaces
   `rb_authority.lifecycle_apply(jsonb,text,text,integer)` to accept both `schema_version = 1` (without `group_spaces`) and
   `schema_version = 2` (with `group_spaces[]`). Because `deployment/target-roles/provision.sql` transfers ownership of
   `rb_authority.lifecycle_apply(jsonb,text,text,integer)` to `relaybrain_capability_owner` after migration 8, an upgrade past
   24 on an already-provisioned base first transfers `rb_authority.lifecycle_apply(jsonb,text,text,integer)` back to
   `relaybrain_migration_owner` as superuser (`ALTER FUNCTION rb_authority.lifecycle_apply(jsonb,text,text,integer) OWNER TO relaybrain_migration_owner`),
   and for 0027 also returns `rb_access.native_scope(uuid,uuid,text,text[],text,text)` to `relaybrain_migration_owner`,
   runs `relaybrain-pg-migrate upgrade` (applying 0025, 0026, and 0027_pg_cutover_parity_and_audit_archive, then running
   `provision-cutover.sql`, which revokes v1 `lifecycle_apply` from `relaybrain_lifecycle`, provisions `rb_archive` / `relaybrain_archive_auditor`,
   and transfers ownership of the new/replaced functions; note 0026 widens `rb_governor.proposals_basis_kind` for
   `group_write` and `public_write` and seeds/triggers the `'rb:public'` base compartment alongside `'rb:shared'`),
   re-applies `deployment/target-roles/provision.sql` as superuser so `relaybrain_capability_owner` owns the replaced
   `lifecycle_apply` function again, and runs `relaybrain-pg-migrate verify`.
12. **0028_codemap_foundations** (CodeMap v2 slice CM-2a, RM-2 RelayBrain half; owner rulings E952, E961). It adds compartment kind `'repository'` (`stable_id` `repo:<uuid>`,
   read grants only, trigger `repository_read_grants_only`), leaves repository compartments out of
   `rb_access.native_scope` / `native_scope_v2` (prose search never sees them), adds `rb_access.codemap_scope` (the same
   six claims parameters, repository compartments only; provisioned by the CodeMap service slice, no login executes it
   yet), the owner-only registries `rb_publication.door_registry` (seeded with the note and document doors),
   `rb_erasure.step_registry` and `rb_erasure.table_registry` (no runtime role holds any privilege on them;
   `rb_erasure.affected_tables()` is the 0022 list followed by the registered tables, so with an empty registry
   `rb_erasure.path()` is unchanged), and replaces `rb_authority.lifecycle_apply_v2` to apply the snapshot's optional
   `repositories` element (absent: nothing changes; a replay changes no repository compartment). On an installed base
   at 27: as superuser return `rb_access.native_scope(uuid,uuid,text,text[],text,text)`,
   `rb_access.native_scope_v2(uuid,uuid,text,text[],text,text)` and
   `rb_authority.lifecycle_apply_v2(jsonb,jsonb,text,text,integer)` to `relaybrain_migration_owner`, run `upgrade` as the
   migration owner (applies 28 in its own transaction, the snapshot checked), re-apply `provision-cutover.sql` as
   superuser (it hands the three functions back to their capability owners; CREATE OR REPLACE kept their grants), then
   `verify`. Only then may a wheel that sends `repositories` start; a wheel sends the element only to a base that holds
   `rb_access.codemap_scope`, so an older base keeps receiving exactly the 0027 apply call.
13. **0029_native_notes_and_stats** (`E1120`/`E1121`/`E1122`). Adds STABLE SECURITY DEFINER native note read capabilities (`rb_notes.native_note_head`, `native_links`, `native_backlinks`, `native_edges`, `native_list_clusters`, `native_list_galaxy`, `native_search_clusters`), estate/own v2 statistics, and active generation metadata functions owned by `relaybrain_lexical_owner` (later transferred to `relaybrain_native_owner` via `deployment/target-roles/provision-native-notes-stats.sql`).
14. **0030_provider_kinds_and_digestion_settings, 0031_erasure_extension_and_quotas, 0032_large_media** (`ATT-B5`/`ATT-B7`/`ATT-B8`). `0030` extends `rb_provider` with embedding/ASR/OCR provider kinds and `digestion_settings` (secret references + explicit egress rules only; no inline secrets). `0031` extends `0014` erasure to `.transcript`, multimodal projections, and large-media chunks plus storage/spend quotas. `0032` adds `rb_documents.large_media_chunks` for `<= 256 MiB` chunked CAS media (`<= 4 MiB` chunks). Grants stay in `provision-store.sql`, `provision-documents.sql`, and `provision-documents-ingest.sql`.
15. **0033_vault_import_map** (`S4`, `029705b4`). Adds `rb_import.sessions` (`open_session`/`close_session`, `open_session_id`), `rb_import.ref_map`, and BEFORE triggers on `rb_notes.notes` / `rb_documents.documents` permitting Fabric `created_at`/`updated_at` timestamps only while a deployment import session is open.
16. **0034_import_owner_only** (`E1439 (1)`). Adds `rb_import.owner_only_refs` and `rb_import.owner_only_compartments` (`SECURITY DEFINER`, owned by `relaybrain_native_owner`, `EXECUTE` granted solely to `relaybrain_native` by `deployment/target-roles/provision-import.sql`) so imported personal objects remain strictly owner-only even under personal consents. Strict upgrade order (`V-210 R2`): apply `0033` + `0034`, re-run `provision-import.sql` as superuser, then upgrade/start the service wheel.
17. **0035_overview_stats_v3, 0036_graph_cluster_paging** (`E1526`/`E1528`, `029705b4`). Additive read indexes and `STABLE SECURITY DEFINER` statistics/growth (`native_estate_stats_v3`, `native_own_stats_v3`, `native_estate_growth`, `native_own_growth`) plus keyset-paged cluster drill-down (`native_list_clusters_paged`), granted via `provision-native-notes-stats.sql`.
18. **0037_codemap_erasure_registry** (`RM-2` CM-2b, renumbered from `0030` behind `0036`; OFF by default). Preserves `0031` erasure rules inside `rb_erasure.run_step` while switching `rb_erasure.{steps, step_order, run_step, deletes_xid}` to dynamic `rb_erasure.step_registry` dispatch, reserves `codemap/` heads on `rb_publication.heads`, and excludes `'repository'` compartments from `rb_governor.write_scope`. Optional CodeMap base login/grants (`provision-codemap-base.sql`) remain unapplied unless `--with-codemap` is explicitly enabled.
19. **0040_vector_search_hnsw_stability** (`v0.1.0-beta.3`, task `c9145d64`). Replaces `rb_model.ensure_projection_index(uuid,uuid)` (lowering the `vector -> halfvec` boundary from `2,000` to `768` dimensions) and `rb_model.search_projections(...)` (resolving `halfvec` vs `vector` from the live HNSW index opclass and guarding against large-generation Sort fallbacks). Because `provision-store.sql` and `provision-store-capabilities.sql` transfer those functions from `relaybrain_migration_owner` to `relaybrain_ingest` and `relaybrain_vector_owner`, upgrading an already-provisioned base through `0040` requires returning ownership of both functions to `relaybrain_migration_owner` as superuser beforehand, running `relaybrain-pg-migrate upgrade` through `0040`, and then calling `reapply_store_provisioning()` (or re-running `provision-store.sql` and `provision-store-capabilities.sql`) as superuser to restore capability owners and grants before starting runtime services.

Command line (the conninfo never carries a password; the password file is the deployment mount rule:
a regular file of the caller, mode 0600 or 0400, one line):

    relaybrain-pg-migrate status  [--as-version N] --conninfo "host=<tls name> hostaddr=<addr> dbname=<db> user=relaybrain_migration_owner sslmode=verify-full sslrootcert=<ca>" --password-file <file>
    relaybrain-pg-migrate adopt   --through 8 ...
    relaybrain-pg-migrate upgrade [--target N] [--lock-timeout S] ...
    relaybrain-pg-migrate verify  ...

Output is one JSON object; exit 0 done, 2 refused before any change, 3 lock timeout, failed migration
or connection failure.

## Roles past migration 8

`deployment/target-roles/provision-store.sql`, idempotent, run as superuser after `provision.sql` and
after the runner applied the registered migrations past 8 (`provision-vector.sql` comes before 0013); then
`provision-erasure.sql` (0014), `provision-notes.sql` (0017), `provision-neighbourhood.sql` (0020, right after
`provision-notes.sql`), `provision-store-capabilities.sql` (0015, 0016),
`provision-ingest.sql` (0018, the N5 publication path), `provision-governor.sql` (0019, after `provision-notes.sql`,
which creates the write login), `provision-documents.sql` (0022) and `provision-documents-ingest.sql` (0023, after
`provision-documents.sql`: EXECUTE on 0023's two digestion functions to `relaybrain_ingest` and on
`rb_documents.native_readable_refs` to `relaybrain_native`), in that order, also idempotent.

Deploy order on a base at 23 (DEV and PROD after RelayBrain batch 4): the runner applies 0024
(`relaybrain-pg-migrate upgrade`; no provisioning file runs and no grant changes), then the runner verifies 24, and
only then does the wheel that carries KF-CUT-P (E854) start. That wheel's native target writes `basis_kind` and
schema-2 ledger events, and answers `unavailable` to a native write on a base without the column. A wheel from before
0024 cannot insert a proposal on a base at 24 (`basis_kind` is NOT NULL), so after 0024 the only way is forward.

Deploy order on a base at 22 (DEV and PROD before batch 4): the runner applies 0023 (`relaybrain-pg-migrate upgrade`), then
`provision-documents-ingest.sql` runs as the superuser, then the runner verifies, and only then does the wheel that
carries 0023 start. A capability-mode read of a document reference calls `rb_documents.native_readable_refs`; before
the provisioning file ran, that call is refused with SQLSTATE 42501 and the read fails. 42501 is deliberately NOT
tolerated (no fallback that would serve a paused or retired original); the order above is the only remedy:

| Role | Kind | Holds |
|---|---|---|
| `relaybrain_migration_owner` | LOGIN, CONNECTION LIMIT 1 (from `provision.sql`) | owns every table it migrated; runs the runner; never a runtime login |
| `relaybrain_ingest` | LOGIN, the ingest worker (design 8.3) | USAGE on `rb_content`, `rb_jobs`, `rb_provider`, `rb_model`, `rb_publication`; SELECT+INSERT on the eleven store tables (N2 adds `rb_model.projections`); UPDATE only on `rb_jobs.jobs(state, lease_owner, lease_epoch, lease_until, attempts, next_attempt_at)`, `rb_model.processing_generations(status)`, `rb_model.generation_heads(generation_id, publication_epoch)`; SELECT on the four `rb_publication.heads` columns `revisions.record` re-reads; EXECUTE on `rb_model.ensure_projection_index(uuid,uuid)` (N2), the one definer function, which creates only a generation's derived HNSW index |
| `relaybrain_store_reader` | LOGIN, read paths | USAGE on `rb_content`, `rb_provider`, `rb_model`; SELECT on objects, revisions, provider configs, generations, the generation pointer, vector artifacts, chunks and projections; nothing outside the store schemas: the head and Compartment columns N2 gave it for the vector driver's authorization join are REVOKED since 0016 (USAGE on `rb_publication` and `rb_authority`, SELECT on `rb_publication.heads(deployment_id, ref, compartment_id, content_sha256, kind, category, publication_version, tombstoned)` and `rb_authority.compartments(deployment_id, id, state)`), because that join now runs inside the bound `rb_model.search_projections`; nothing in `rb_jobs` or `rb_erasure`, no rollback preparations or verifications, no grants, bindings or deployments, no function |
| `relaybrain_erasure` | LOGIN, the erasure executor (0014, `provision-erasure.sql`) | USAGE on `rb_erasure` and EXECUTE on the twelve functions of the erasure path; no table privilege (docs/erasure.md) |
| `relaybrain_vector_owner` | NOLOGIN, owner of `rb_model.search_projections` (0016, `provision-store-capabilities.sql`) | USAGE on `rb_access`, `rb_publication`, `rb_authority`, `rb_content`, `rb_model`; column SELECT only, exactly the columns the function reads (no table-level SELECT): `rb_access.native_logins(login_name, deployment_id, chain_id)`, the eight head columns and three Compartment columns above, `rb_content.revisions(deployment_id, id, ref, publication_version, content_sha256)`, `rb_model.projections(deployment_id, generation_id, revision_id, embedding)`, `rb_model.generation_heads(deployment_id, generation_id)`, `rb_model.processing_generations(deployment_id, id, dimensions, metric, status)`; the file revokes every right on those seven tables first, so a re-run narrows an older base; nothing else |
| `relaybrain_native` (from `provision.sql`) | LOGIN, bound to one deployment and chain by `bind-logins.sql` | adds USAGE on `rb_model` and EXECUTE on `rb_model.search_projections` (0016) and `rb_lexical.search_chunk_refs` (0018); no table privilege |
| `relaybrain_ingest`, from 0018 (`provision-ingest.sql`) | the publication path (N5) | adds USAGE on `rb_lexical`; SELECT+INSERT on `rb_lexical.lexical_chunks`; on `rb_publication.heads` SELECT and INSERT of all ten columns and UPDATE of the eight a new version or a versioned tombstone changes (never `ref` or `deployment_id`); EXECUTE on `rb_publication.ingest_compartment(uuid,text)`, so it resolves a Compartment without any right on `rb_authority`; `rb_lexical.entries` stays owner-only |
| `relaybrain_lexical_owner`, from 0018 | owner of `rb_lexical.search_chunk_refs` | adds USAGE on `rb_content`; column SELECT on `rb_lexical.lexical_chunks(deployment_id, revision_id, search_config, projection_version, lexemes)` and `rb_content.revisions(deployment_id, id, ref, publication_version, content_sha256)` |
| `relaybrain_governor`, from 0019 (`provision-governor.sql`) | the Governor's native-target write login | adds USAGE on `rb_governor`; SELECT+INSERT on `rb_governor.proposals` and UPDATE of `status, digest, committed, result_json` only; SELECT, INSERT, DELETE on `rb_governor.jti` (expired rows); EXECUTE on `rb_governor.append_event(uuid,jsonb)` and `rb_governor.store_compartment(uuid,text,text)`; no right on the ledger table itself |
| `relaybrain_lexical_owner`, from 0020 (`provision-neighbourhood.sql`) | owner of `rb_notes.neighbourhood` and `rb_notes.note_references` | adds USAGE on `rb_notes` and column SELECT on `rb_notes.links(deployment_id, from_ref, from_version, link_kind, target, cited_revision)` (never `anchor_text` or `token`) |
| `relaybrain_native`, from 0020 (`provision-neighbourhood.sql`) | the native login | adds USAGE on `rb_notes` and EXECUTE on the two neighbourhood read functions; still no table privilege |
| `relaybrain_governor_reader`, from 0019 (`provision-governor.sql`) | LOGIN, the Governor's native-target read login | USAGE on `rb_governor` and EXECUTE on `rb_governor.note_head(uuid,text)` only; no table, no other schema |

No login gets DELETE, TRUNCATE, REFERENCES, TRIGGER, UPDATE on an append-only table, CREATE on any
schema or the database, TEMPORARY (revoked from PUBLIC on the database), role membership, or a
password from the file. The 0011/0012/0013 trigger functions and the 0013 definer lose PUBLIC EXECUTE, and so does every
function of 0014-0016. `relaybrain_ingest` also executes `rb_model.verify_rollback(uuid,uuid)` (0015), owned by the
table owner like the erasure path. Unlike the 1-8 capability
logins (EXECUTE on definer functions only), the store adapters issue their own statements, so the
writer holds direct, column-limited table privileges; wrapping them in definer functions is not done.

Proof (`tests/test_store_roles_live.py`, real PostgreSQL 16 + pgvector): the database is built the
operator's way (`provision-vector.sql`, runner as the migration owner to 8, `provision.sql`, runner to the
top, `provision-store.sql`); every `*_SQL` statement constant of the eight store adapters (N2 adds
`projections`) is planned under the writer (EXPLAIN checks
privileges) and under the reader as the negative control; real cas and job transactions run as the
writer; the writer is refused 15 DDL/ledger/1-8 statements plus DELETE and TRUNCATE on every store
table, and every UPDATE of a column no adapter updates; the reader is refused every write and DDL and
reads only its tables; the privilege matrix over every table of the four store schemas equals the
reviewed one (the census covers `rb_erasure` and `rb_model.rollback_verifications` too), and an unclassified
table fails; logins carry no attribute, membership, CREATE or TEMPORARY; outside the store schemas the writer
reads exactly its four head columns and the reader nothing, neither writes anything there, and no `rb_*` function
is executable but the writer's `ensure_projection_index` and `verify_rollback`; running the provisioning files
again changes no ACL. In `tests/test_vector_search_live.py` the vector driver's own statements are refused under
the reader, the writer and the native login, which reaches the rows only through the bound function.

## The pre-runner fixture ledger

The DEV base was migrated 1..8 by hand in September, and the hand applications were recorded in a table of
their own, `public.rb_fixture_migrations(version integer, sha256 text)`. That table is not part of the
registered schema, so the version-8 schema check of `adopt` would refuse the base for it alone (DEV stage
receipt, stop S-B: a disposable v8 build differed from the live schema by exactly this table). `adopt
--through N` therefore recognises it, and only in one shape:

- a plain table (relkind `r`; a view, materialized view, partitioned or foreign table of that name refuses by
  name, `... is not a plain table (relkind v)`, and is left untouched: live test with a view of exactly the
  registry's rows, mutant MX1) owned by the role the runner runs as, with exactly the columns `version integer`
  and `sha256 text`;
- its rows are exactly the registered migrations 1..N: every version once, each at the registry's sha256,
  no other row (a version outside 1..N, a missing version, a repeated version or a different sha256 each
  refuses and is named: `adopt: the pre-runner fixture ledger public.rb_fixture_migrations does not equal
  registered migrations 1..8: version 3 (0003_access.sql) has sha256 ..., the registry has ...`).

Then, in the SAME transaction as the schema check and the ledger rows, the table is retired: `ALTER TABLE
... RENAME TO rb_fixture_migrations_retired_<UTC, YYYYMMDDtHHMMSSz>` and `ALTER TABLE ... SET SCHEMA
rb_migrations`. The ledger schema is outside the registered schema snapshot, so the retired table no longer
counts as drift; it keeps every row, and the result of `adopt` names it (`retired_fixture_ledger`). Nothing
drops it or deletes from it: removing it is the owner's decision. If the schema check then fails for any other
reason, the transaction rolls back and the table is where it was, unchanged. Any other shape refuses by name
and changes nothing. `status` reports whether the fixture ledger is present (`fixture_ledger`).

## Live tests and the mutation proof

`scripts/migration_runner_mutation_proof.py` requires the runner's live tests green, then removes one
guard at a time from `migration_runner.py` (the shared lock key, the ledger sha256 and filename checks,
the installed-base, adoption and per-migration schema checks, the one-owner check, the unledgered-base
refusal, and for the fixture ledger: the per-row sha256, no row outside 1..N, no missing row, the column
shape, the owner, its recognition at all, rename instead of DROP, and the retirement inside the adopting
transaction) and requires the named tests to go red, restoring the file byte-for-byte. Its first runs
reported both race tests green with the lock removed. The cause was the proof's own result parser, not
the races: a test whose subTest fails prints no status on its own line, so the parser missed it. A
diagnostic run of the lock-less runner showed the second runner failing at once (`tuple concurrently
updated` on the ledger DDL). The parser now also reads the failure summary. The lock is covered by four
tests: the 2- and 8-runner race, a forced overlap (an installed base plus one extra test-registered
migration that sleeps one second before a non-idempotent `CREATE TABLE`, where the no-op runners must have
waited on the lock), a runner observed waiting in `pg_locks` while another session holds the key, and the
lock timeout.

`tests/test_migration_runner_live.py`, `tests/test_store_roles_live.py`,
`tests/test_migration_equality_live.py` and the F:114 drills skip unless `RB_TEST_PG_DSN` names a
disposable server (README, "Live PostgreSQL drills"). CI sets it for a pinned
`pgvector/pgvector:0.8.7-pg16` service (PostgreSQL 16.15 + pgvector 0.8.7, by digest; it was `postgres:16`
until N2); every disposable database gets pgvector through `provision-vector.sql`.
