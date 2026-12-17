# Changelog

## Unreleased — RB-12 (`relayhall-project` Board Publication) & `v0.1.0-beta.3` Upgrade Notes

- **RB-12 (`relayhall-project` governed Project publication):** Extended the governed RelayHall Board v2 connector (`connectors/relayhall.py`, `deployment_config.py`, `foundation/postgres/notes.py`, `processing_status.py`, `runtime_pg_ingest.py`) to admit `relayhall-project` (`relayhall:project` category, `relayhall/project/<id>` ref). Projects render their description, goal, non-archived Phases with goals, and current Charter under Core v2 `publish`/`withdraw` + `/board-publication/broker/get` fail-closed release authorization. Automatically enabling Board publication remains OFF by default (`"enabled": false` on Core, opt-in `"relayhall-project"` in `relayhall_source.kinds`).
- **`v0.1.0-beta.3` Upgrade Notes:**
  1. **`"processing_status": true` in `config/ingest.json`:** Processing queue and inventory status sampling is an explicit top-level boolean opt-in (`"processing_status": true` on PostgreSQL + local CAS installs; existing configs keep sampling disabled unless set).
  2. **`relayhall_source.projects: "auto"` removed:** `deployment_config.py` refuses `"projects": "auto"`; operators must configure an explicit list of `{id, name, compartment}` project mappings matching `compartment == id`.
  3. **Migration `0040_vector_search_hnsw_stability.sql` ownership on already-provisioned bases:** Because `provision-store.sql` / `provision-store-capabilities.sql` transfer `rb_model.ensure_projection_index` (`relaybrain_ingest`) and `rb_model.search_projections` (`relaybrain_vector_owner`) away from `relaybrain_migration_owner`, return both functions to `relaybrain_migration_owner` as superuser before running `relaybrain-pg-migrate upgrade` through `0040`, then call `reapply_store_provisioning()` (or re-run `provision-store.sql` + `provision-store-capabilities.sql`) as superuser afterward before restarting services.

## Unreleased — Stand-alone RelayBrain Cutover & Migration 0034 Owner-Only Privacy (cards 029705b4, adb54bc9, 7defaf46)

- **S1/S2 (`embedder --adopt` & G1 document posture):** Added `relaybrain install embedder --adopt` for hand-built host-unit estates (`src/relaybrain/installer.py`), and enforced the split store's document posture when `governor.target = "native"` (personal binary uploads admitted with post-commit digestion; non-personal binary uploads refused under G1).
- **S3/S6 (search-quality gate & clean-install drill):** Added `scripts/search_quality_gate.py` (`freeze`, `run --side fabric|native`, `compare` through the core door, keeping bodies/questions local) and `scripts/s6_clean_install_drill.py` (`docs/installer.md`).
- **S4 + D-74 (vault importer, parity check & migration `0033`):** Added `relaybrain-import-vault` (`vault_import.py`), machine-checked parity (`vault_parity.py`: `counts`, `content`, `links`, `attachments`, advisory `search`), and `0033_vault_import_map.sql` (`rb_import.ref_map`, sessions, provenance triggers). Under `D-74`, Pass 2 (`link_body`) skips self-edges (`target_ref == own_ref`) before rewriting `[[...]]` so self-wikilinks stay literal without emitting self-rows in `rb_notes.links`.
- **Act B pieces (`N1`, `N5`, reverse sync):** Added `foundation/postgres/import_alias.py` (native alias `get` for old `kf:` refs once no `kf` driver serves), `vault_reverse.py` (Act B rollback export), `ref-map-export`, and the parity `access` (`N5`) element.
- **E1439 (1) / Migration `0034` / `N3`–`N5` owner-only release note (`V-210 R6`):** Added `0034_import_owner_only.sql` (`rb_import.owner_only_refs`, `rb_import.owner_only_compartments`, owned by `relaybrain_native_owner` with `EXECUTE` granted solely to `relaybrain_native` via `deployment/target-roles/provision-import.sql`) and `foundation/postgres/owner_only.py`. Every native read path (`N3`/`N4`/`N5`: `get`, alias `get`, `search`, `links`, `backlinks`, `list`, `edges`, `neighbourhood`, `stats`, and parity `access`) keeps imported personal objects strictly owner-only — even under personal consent grants — while native objects written in the same compartment remain consent-readable. **Upgrade order (`V-210 R2`):** apply `0033` + `0034`, re-run `provision-import.sql`, then start the new service code (if started before `0034` + `provision-import.sql`, all non-owner reads fail closed with `503`).
- **N8 (publication pack):** Completed `NOTICE`, `deployment/source-offer`, SBOM/image package lists, and `scripts/verify_n8_publication_pack.py` (`zero unreviewed residue`), with `.relaybrain-public-allowlist` parity verified against `git ls-files`.
- **Cutover follow-ups (`D-75`, `D-76`, `E1529`, `E1471`, `E1540`):** Added `--embedder-port` (`installer.py`), corrected `vault_parity.py` delta read-back handling, added selective-term lexical fallback plus weighted RRF / snapshot collapsing / MOC filtering (`lexical.py`, `native.py`), escaped bracket/backslash wikilink labels across `vault_import.py`/`governor.py`/`vault_parity.py`, and improved snippet extraction.
- **Overview v2, Graph paging & CodeMap OFF-by-default foundations (`0035`â€“`0037`, `RM-2`/`RM-4`/`RM-6`, `E1188`):** Added `0035_overview_stats_v3.sql`, `0036_graph_cluster_paging.sql`, `0037_codemap_erasure_registry.sql`, `codemap-qdrant` SBOM/inventory (`images-manifest.json`), `--with-codemap` / `codemap-enable` installer plumbing (`CODEMAP_ENABLE_PERMITTED = True` while strictly OFF by default), and `E1188` ON-path UDS/HMAC/Guardian integration (`codemap_client.py`, `runtime_pg.py`, `final_access.py`).
- **Universal OCR/Vision templates (`E1516` Phase 1) & machinery/parity hardening (`2085696`, `9b761f09`, `N3`):** Packaged ingest hardware templates in the wheel, added `check_venv_lock.py --self-version`, read-only `migration_runner.py status --as-version`, `embedder.py` `probe_only` egress enforcement, CI/live race hardening (`test_a2_boot_live`, `test_startup_readiness_live`), and `embedder_parity.py` duplicate-text / `top_k > 100` guards.

## Unreleased — S0b: compartment kind and Project on released knowledge items (card 029705b4)

- Contract change (additive, independent review): every released compartment object (search hits and `superseded`
  pointers, get answers, notes-door and neighbourhood nodes, and document status) carries `compartment.kind`
  (`personal`, `project`, `group`, `base`) and, for `project`, `compartment.project` = the Project's stable id (a Project
  without a canonical UUID id gets no placement at all, never kind alone), read from the deployment's
  compartment catalog (`relaybrain/compartment_fields.py`, `native.wire_catalog`). `selector-v2.schema.json`
  `$defs.compartment` declares both. Feeds the core's Project-coverage allow-list (design v0.2 section 3 G2/C1,
  slice S0a). Guardian unchanged. `docs/native-read.md` states the rule.
- `tests/test_s0b_compartment_fields.py`: the field rule per kind and edge, the schema, the native catalog read in
  both modes, and a cross-check through the real Service, Control and Fabric driver for every compartment kind.
  Existing tests that compared released compartment objects exactly now expect the two fields.

## Unreleased — E1249: the digester reads Polish scans

- `Dockerfile.digest` pins `tesseract-ocr-pol` 1:4.1.0-2 beside `tesseract-ocr-eng` and sets
  `RB_DIGEST_OCR_LANGS=eng+pol`; the unset default is now `eng+pol` as well.
- The supervisor's start-up pack check requires `eng` and `pol` whatever `RB_DIGEST_OCR_LANGS` names
  (`parsers.OCR_REQUIRED_PACKS`): with Tesseract installed and either pack missing it refuses to start, naming it.
  Without Tesseract and with no explicit setting it still starts (PDF text layers and DOCX need no OCR).
- `tests/test_digest_polish_ocr_live.py` (`RB_TEST_DIGEST_IMAGE`): the shipped image under the shipped compose
  overlay digests committed fixtures (`tests/fixtures/digest/`: a text-layer PDF, a Polish DOCX, an English PNG, a
  scanned Polish PNG and PDF) through the supervisor and its sandboxed workers; the Polish words come back with
  their diacritics. `scripts/split_digester_mutation_proof.py`: 20 mutants (D19 pol dropped from the required
  packs, D20 the required packs not added to the setting).
- SBOM (`deployment/digester/sbom.digest.json`, mirrored), NOTICE and the publication-pack check list
  `tesseract-ocr-pol`.
- `deployment/digester/UNIT-PLAN.md`: the container-under-systemd unit plan (E1249), DEV install, PROD first-time
  install rehearsal and read-backs.

## Unreleased — E1236: the digester under the split store

- The split store (`governor.target = "kf"`, `governor.documents.store = "native"`) now starts with a
  `governor.digester` block, so PDF, DOCX and images are probed by the DD-3 digester and digested by DD-4 after
  commit. The `documents.digester_*`, `cas_root` and `staging_dir` overrides stay refused under the split. Binary
  documents are personal-only under the split (propose and commit), because the commit-time private-marker scan reads
  text. Without a digester nothing changes: binary types answer `media_type_unsupported`.
- `governor.digester.layout` (`docling` | `text`, default `docling`) is what `descriptor_write()` declares as
  `digestion.layout` (it was always `docling`), so a weight-free deployment can declare `text` (design 7.1, 12.1).
- `RB_DIGEST_OCR_LANGS` sets the Tesseract languages (`eng+pol`; default `eng`, as before), passed to every worker;
  the supervisor refuses a malformed value (design 7.2).
- OCR fails loudly: the supervisor refuses to start when a configured Tesseract language pack is missing (it
  names the language), and an OCR run that fails makes the digest a `parse-error` (detail `ocr_failed`), so the
  document ends `absent:parse-error` instead of `done` without the pages OCR could not read.
- Known gap until a later slice: the post-commit scan of derived text (`digest_prescan.secret_rule`) is narrower
  than the preview probe (`parsers.prescan_text_secrets`): it has no AWS access-key-id or GitHub-token rule. Both
  rules join the post-commit scan before `documents.accounts` opens beyond personal targets.
- `scripts/calibrate_extracted_prescan.py`: the design 7.5 pre-scan calibration on text the real parsers extract
  (docs/digester.md). `scripts/split_digester_mutation_proof.py`: 18 mutants, each red.

## Unreleased — Item 7 (E1126 Q2) installer: the running API sees every config write

- `relaybrain install init` writes the `keyword-only` driver entry (`[{"type": "lexical"}, {"type": "keyword-only"}]`)
  into `config/api.json`, so the API answers a meaning search with the explicit keyword fallback from its first start.
- `config/api.json` is a single-file bind mount replaced atomically (new inode): a running `relaybrain-api` kept the
  stale inode after `embedder --keyword-only` (E1126 round 2, Step 5). Every installer step that writes `api.json`
  once `soak-lifecycle` has started the API (`embedder` in every mode, `digester` in every mode) now recreates it
  afterwards (`solo-compose`: `up --force-recreate relaybrain-api`; `host-units`: `systemctl try-restart
  relaybrain-pg-source.service`). Nothing is recreated before `soak-lifecycle` or in the post-restore denied posture.
- `relaybrain install embedder` (CLI) now receives the installer's runner, so it can start `relaybrain-embedder` and
  recreate the API (it was called without one, which made both silently impossible).
- No Core change: Core keeps no mode selector (`V2_QUERY_KEYS` unchanged).

## Unreleased — E1126 clean-room acceptance fixes

- Native notes reach keyword search: `relaybrain-ingest` now consumes the governor's `notes/index` outbox rows
  (`ingest.NoteIndexWorker`, run each poll by `runtime_pg_ingest.main` as `relaybrain_ingest`). Pending rows are adopted
  into `rb_jobs.jobs`, claimed, and every live note head whose current revision has no `rb_lexical.lexical_chunks` row
  is read from CAS (sha256 verified), cut by the pipeline parser/chunker and written through the S2 keyword statement;
  a periodic sweep (60 s) also indexes notes committed before this release. No migration, no new grant.
  (`rb_lexical.entries`, 0008's per-head projection, keeps no runtime writer; `lexical_chunks` is the keyword index.)
- Keyword-only installs say so: `relaybrain install embedder --keyword-only` (and a pending-parity embedder) now write
  the driver list `[{"type": "lexical"}, {"type": "keyword-only"}]`; the `keyword-only` semantic leg makes
  `/knowledge/search` answer `retrieval.status: "partial"` (`store-unavailable`) with
  `fallback: {"mode": "keyword", "reason": "embedder_disabled"}` (E1121) instead of a bare complete answer. A build
  without that entry answers exactly as before; KF/PROD configurations are untouched.
- `relaybrain install verify` retries `/healthz` for up to 30 s (1 s apart; a transport error re-raises only on the
  last attempt), so the transient 502 right after `soak-lifecycle` restarts `relaybrain-api` no longer fails verify.
- `POST /knowledge/stats` `stats_version: 2` wire shape pinned as the Core contract (`tests/test_stats_door.py`
  `StatsV2ContractTests`): estate `{protocol_version, stats_version, audience, nativeStore, digestion}`, own
  `{..., indexComplete, indexUpdatedAt, readable{..., byTier: note-type map}, digestion}`. The v1 answer (E1122 PROD
  config) is byte-identical. Live proof: `tests/test_notes_index_live.py` (new).

## [v0.1.0-beta.1] — 2026-11-28

First public beta release (`0.1.0b1`), paired with RelayHall `v1.0.0-beta.189`.

- Bumped package version and CycloneDX 1.6 SBOMs to `0.1.0b1`.
- Added public GitHub Actions CI workflow (`.github/workflows/ci.yml`), `.gitleaksignore`, `.relaybrain-public-allowlist`, and deterministic clean-export tooling (`scripts/publish-to-github.sh`).

## Unreleased — CodeMap foundations, migration 0028 (CodeMap v2 slice CM-2a, 12f48177)

- Migration `0028_codemap_foundations.sql` (its bytes wait for their own E454 ruling): compartment kind `'repository'`
  (`repo:<uuid>`, read grants only), left out of `rb_access.native_scope` / `native_scope_v2` so prose search never
  sees one; `rb_access.codemap_scope` (native_scope's six claims parameters, repository compartments only; no login
  executes it until the CodeMap service slice provisions it); owner-only registries `rb_publication.door_registry`
  (the note and document doors seeded), `rb_erasure.step_registry`, `rb_erasure.table_registry`, with
  `rb_erasure.affected_tables()` = the 0022 list + registered tables (unchanged while the registry is empty);
  `rb_authority.lifecycle_apply_v2` applies the snapshot's optional `repositories` element (managed repository
  compartments, read grants per generation; absent = nothing changes, a replay changes nothing).
- The snapshot verifier checks `repositories` against the core contract lifecycle-repositories-v1 (and admits the
  seven RM-1b policy fields, provisionally); the lifecycle consumer sends the element only to a base that holds 0028.
- selector-v2: `sourceSearchRequest.include_codemap` / `codemap_only` (codemap_only requires include_codemap),
  `query.sources` admits the token `"codemap"`. The PG source answers the CodeMap part `partial` /
  `store-unavailable` (no CodeMap channel in this build); absent or false, the answer is byte-identical.
- Upgrade on an installed base at 27: docs/migration-runner.md item 12. Tests: `tests/test_cm2a_codemap_foundations.py`,
  `tests/test_0028_codemap_foundations_live.py` (new), `tests/test_store_roles_live.py` (registries census).

## Unreleased — old base areas released to one owner (slice M, project access design v3 section 4)

- New optional `kf` settings `legacy_base_owner` and `legacy_routes` (`drivers/fabric.py` `LegacyAreas`): untagged
  notes of `knowledge/shared|projects|sources/` map to the owner Account's personal compartment, owner-only, or to a
  configured route (`public`, `group:<uuid>`, `project:<uuid>`, `owner`). Absent = unchanged. Invalid = refuses to
  start. A missing target compartment releases to nobody.
- Applied in the search narrowing, hydrate/get, attachments, the full-reader test and the vault notes door index
  (`drivers/vault_notes.py`; routes force per-entry evaluation).
- Governor: with the setting on, the shared area is never a target and old-area notes are never revised
  (`target_not_writable`).
- New read-only dry run `relaybrain-legacy-areas` (`legacy_areas.py`): counts per area/folder, target and kind, readers
  who lose, per Project; broker link-graph metadata and authority reads only.
- Tests: `tests/test_kf_legacy_areas.py` (new).

## Unreleased — backlinks and the bounded local graph reads (G2, ec8ec321)

- `VaultIndex.complete` replaces the constant `COMPLETE_WIKILINKS`: True only when the index is K1 and EVERY node carries
  the K1W fields `wikilinks` (list of strings, at most 2,000, each 1..1,024 characters) and `wikilinks_truncated`
  (boolean), read from the broker's link graph answer (fail closed; no setting turns it on). The wire names live in one
  place (`K1W_LINKS`, `K1W_TRUNCATED`). The index keeps each note's list and an inverted name map (stem / alias key, and
  full-path key for a body with `/`); the broker's own edges are no longer used to link.
- New read `POST /knowledge/notes/backlinks {ref, compartment_id, after?}` -> `{status:"backlinks", start,
  backlinks:[{ref, title, contentKind, category, compartment}], truncated, after?, retrieval}`: computed per reader on
  each call, never stored; metadata filter before the page limit (24), one lookahead for `truncated`, only the page's
  sources re-read (25 reads, 49 with document probes), no total, no count, no `raw`.
- Neighbourhood and edges are unparked on the same per-reader relation. The neighbourhood walk stops after 5,000
  admitted notes (`partial`, `deadline`); hidden notes never count. Backlinks, neighbourhood and edges answer
  `not_available_yet` until the index is complete, decided before the start note is read.
- Reviewer amendments A1 and A3 (pending the owner's ratification): the backlinks cursor names only the last source
  admitted for the reader (`VaultNotes.backlinks_cursor`); the read's time limit starts after the index walk
  (`VaultNotes.walk_done`).
- The descriptor is unchanged (`notes {links, list}`): declaring `backlinks`, `neighbourhood` and `edges` waits for a
  core that accepts the flags and the descriptor publish.
- Tests: `tests/test_vault_backlinks.py` (new), `tests/test_vault_notes.py` (the double sends K1W; `NotServedTests` runs
  K1 only).

## Unreleased — partial reasons in the contract (KV-5b, 88f8b527)

- A partial notes answer no longer says `refused`, a reason outside selector-v2 that the core refuses as a protocol
  error. A confirm read that disagrees with the index is `ingest-stale`, a deadline or read bound `deadline`, a broker
  failure `store-unavailable`, and a scope change during the read `acl-stale` (`drivers/vault_notes.py` `confirm`,
  `_Budget.retrieval`; `notes_door._recheck`). Every "not readable now" cause is one reason: no oracle.
- `notes_door.checked` is the one choke point: every notes answer (links, list, neighbourhood, edges, refusals) and
  every get answer (`Service.get`) is validated against the contract's `$defs.retrieval` and its refusals before it
  leaves; anything else is `503 unavailable` (fail closed).
- Tests: `tests/test_vault_notes.py` `PartialReasonsTests`, `tests/test_vault_notes_live.py`
  `LivePerReaderNamesTests.test_partial_answers_carry_a_contract_reason_and_tell_nothing`.

## Unreleased — batch-5 integration: migration 0024 registered (KF-CUT-P, 001b6888; approved by sha256, P-2718)

- `0024_governor_basis_kind.sql` moves by `git mv` from `docs/proposals/0024-governor-basis-kind/` into
  `foundation/postgres/sql/` at exactly the approved bytes (sha256 `d7da2765`, 4583 bytes); the review record README
  stays. 0001-0023 and every provisioning file are byte-identical; no provisioning file and no grant changes.
- `migrations.REGISTRY`, `sql/registry.json` and `sql/schema-snapshots.json` (derived with
  `scripts/write_schema_snapshots.py` on pgvector pg16; 1-23 unchanged) gain version 24; `RESERVED` is empty again.
- Live builders: `tests/test_governor_basis_kind_live.py` builds a base at 23 with rows of every kind and the runner
  applies only 0024 (ledger row, verify 24); `RB_TEST_0024_MUTANT` applies a mutant copy as plain SQL instead.
  `GovernorDatabase` gets 0024 from the runner; a build that stops below 24 (`documents=False` at 20, a 0024 mutant at
  23) gets the file as plain SQL. The DD-4 door's base at 22 stops the runner at 23 explicitly. Registry pins move to
  1..24; `tests/test_governor_native.py` pins the approved bytes as literals.
- Deploy order on a base at 23: 0024, verify 24, then the wheel that carries KF-CUT-P (`docs/migration-runner.md`).
  Forward only: a wheel from before 0024 cannot write a proposal on a base at 24.

## Unreleased — tree residue clean-up and class-based residue gate (N8 follow-up, 9351c55a)

- No deployment value is left in the tree: the operator account name in four documents is now `operator`
  (`/home/operator`), the DEV-validator tests and the timing-harness fixture use RFC 5737 addresses and invented
  probe names, and the residue gates no longer spell out the values they guard.
- `scripts/verify_n8_publication_pack.py` checks CLASSES (`scripts/residue_patterns.py`): private IPv4 literals
  (value-scoped fixture allowances as before), any domain under a real top-level domain that is neither a reserved
  placeholder (example.com/.org/.net, .example, .test, .invalid, .localhost) nor a listed vendor domain, home /
  estate / user-drive paths other than `/home/operator` and `/srv/example`-style placeholders, private environment
  file names and DEV key ids. Domain, path and deployment matches are reported by class and place, never echoed.
- The deployment-specific set (the estate's own hosts, paths and account names) comes from OUTSIDE the tree:
  `RELAYBRAIN_RESIDUE_PATTERNS` (JSON list of `[pattern, label]`), `RELAYBRAIN_RESIDUE_PATTERNS_FILE`, or the
  git-ignored `.residue-patterns.local.json`; a malformed set is refused, and a pass without one says so on stderr
  and in the report (`deployment_patterns`). Self-proof: `tests/test_n8_publication_pack.py` plants one synthetic
  value per class in a temp repository and sees the gate go red; mutants M8-M11 in `scripts/n8_mutation_proof.py`.
- `scripts/validate_dev_pg_candidate.py`: its estate-path, hostname and environment-file detectors are the same
  classes (any `/srv/<name>/…` but `/srv/example/`, any real-TLD hostname but example.com/.org/.net, any
  `<project>_private`); `deployment/dev-pg/candidate-manifest.json` re-frozen for the changed companions.
- Review round 1 fixes: fast CI runs the gate directly (shard 1, step "Residue gate states its deployment pattern
  set"), so the log states "loaded (N patterns, …)" or "WITHOUT the deployment pattern set (NOT LOADED …)";
  `RELAYBRAIN_RESIDUE_PATTERNS_REQUIRED=1` makes an absent or EMPTY set a failure (an unset forge secret expands to
  ""), and the workflow comment names the two env lines the owner adds with the secret. The address class no longer
  prints the address; an address at the end of a sentence is caught; a domain after `_` or before `-` / `(` is
  caught again in both domain classes (`Path.home(` / `threading.local(` excepted). Tests pin that the gate files
  are scanned and that vendor/placeholder allowances are exact dot-suffix matches; mutants M12-M20.

## Unreleased — per-reader link names and score release (knowledge views amendment v6 items j and k, 88f8b527)

- Vault link names resolve per reader (`drivers/vault_notes.py` `VaultIndex.candidates`, `reader_target`): a
  wikilink goes to its first candidate, in the broker builder's real order (full path first, its full-path map keeping
  the last note; then the stem/alias map shared in note order, first note wins), that the caller may read now by the
  K1 metadata, else it is unavailable. A hidden note sharing a name with a readable one no longer shadows it. Outgoing
  links only, and only with K1; the bounds stay 25 / 49 note reads.
- Before K1 the links read answers `not_available_yet` like list (round 2: per-candidate reads before K1 made the work
  and the deadline depend on hidden notes). Neighbourhood and edges answer `not_available_yet` until the index carries
  each note's complete wikilink list (`VaultIndex.COMPLETE_WIKILINKS`, a constant False); their per-reader walk is
  parked behind it. Every `not_available_yet` is decided before the start note is read (same bytes for every reader).
  The descriptor now declares `notes {protocol_version: 1, links: true, list: true}` (no `neighbourhood`).
- Search ratings: `explain.sourceScore`, `sourceScoreMax` and `scoreKind` from the broker go only to a full reader
  (every base and every active project compartment; `fabric.py` `query`, `_explain`). Everyone else gets "not
  scored"; rank order, retrievers and authority class are unchanged. No contract or schema change (the fields were
  already optional).
- Tests: `tests/test_vault_notes.py` `PerReaderNamesK1Tests`, `NotServedTests` / `NotServedPreK1Tests`,
  `tests/test_vault_notes_live.py` `LivePerReaderNamesTests`, `tests/test_search_ratings.py` (the default viewer is now
  a full reader; new non-full-reader and inactive-project tests). No migration.

## Unreleased — KF-CUT-P: a project knowledge write without a Task (amendment E854, 001b6888)

- Without task context, a write into a project the caller NAMES (or, for an update or retire, the stored note's own
  project) that is already in `W(account)` takes that project as its implicit basis (`project_write`) instead of the
  caller's personal compartment (`governor.py` `_basis_kind`, `_audience`). Task context still makes the task's project
  the basis; `default` without a Task is still personal; `W(account)`, the declared basis (INTERSECTION), the own-note
  rule, the ceilings and every refusal code are unchanged, and the target and W checks still run before any audience
  check (so `audience_exceeds_basis` is only reachable for a writable target).
- The implicit basis kind (`task` | `project_write` | `shared` | `personal`) is decided once at propose, stored on the
  proposal (`basis_kind`: SQLite `write_proposals` gains the column with a backfill on start; the native target's
  `rb_governor.proposals` needs proposed migration 0024) and re-checked, never re-inferred, at preview and commit. The
  answer carries `audience.basis.kind`; write ledger events are schema 2 (schema 1 + `basis`), schema-1 rows stay and
  the chain verifies across both. A project note written this way carries `relayhall_project` and no
  `relayhall-task-id`; the relay sends no `X-KF-Task-Id`. The document door keeps its own basis rule (named only).
- Proposed forward migration `docs/proposals/0024-governor-basis-kind/0024_governor_basis_kind.sql` (number 24
  reserved in `migrations.RESERVED`, not registered): the column, its backfill by the old inference, NOT NULL, closed
  and shape CHECKs, an immutability trigger, and the ledger body CHECK widened to schema 2. 0019, 0021, 0022, 0023 and
  every provisioning file are byte-identical. Deploy order once it is approved and registered: 0024 before the wheel
  that carries this change starts on a native-target deployment.
- Tests: `tests/test_governor_project_write.py` (acceptance T1-T11), `tests/test_governor_basis_kind_live.py` (0024 on
  a base at 23: backfill, constraints, ledger chain), `tests/test_governor_native_live.py` (native door, update and
  retire without a Task, chain across schemas), `tests/test_governor_kf_relay_live.py` (a real broker process, no task
  id). Mutation proof `scripts/kfcut_p_mutation_proof.py` (the amendment's four mutants); KF-CUT-T's T4 anchor moved to
  `_basis_kind`.

## Unreleased — batch-4 integration (DD-8, N9, N8, KF-CUT-T, KV-2, V1)

- N8's residue/terminology gate (`scripts/verify_n8_publication_pack.py`) was cut before KV-2 and V1, which read the
  Knowledge Fabric's stored vault format (a legacy project-id frontmatter key and a source path that carry the
  board's retired name). Their five files join `LEGACY_STAMP_REJECTION_PATHS`, the gate's existing
  exemption for that format (beside `tests/test_kf_driver.py`); every other check of the gate still scans them.

## Unreleased — search ratings (knowledge views S9, 9d12548f)

- The kf driver carries the broker's per-hit `score`, `retrievers` and `superseded_by` (`fabric.py` `_broker_search`,
  `Ranking`), and the Service adds the additive per-hit fields `explain {retrievers, legs?, sourceScore?,
  sourceScoreMax?, scoreKind?}`, `authorityClass` and `superseded {by?}` to `/knowledge/search` (`service.py` `ratings`,
  `_superseded`); the native app adds the fused legs (`native.py`). `score` is unchanged.
- A superseded hit links its newer version only when the caller may read it, through the same Guardian path as a hit;
  otherwise `superseded` is `{}`. `include_superseded` on the request passes the caller's opt-in to the broker.
- `selector-v2.schema.json` is the core's amendment v1.4 copy, byte for byte (sha256 pinned in
  `tests/test_search_ratings.py`). No migration. The native store's stored authority is not yet sent (needs one).


## Unreleased — KF-CUT-T: named write targets `shared` and `project` (5d7859f8)

- The Governor's propose `target` also accepts `{"kind":"shared"}` and `{"kind":"project","id":<lowercase RelayHall
  project UUID>}` (`governor.py` `_validate_propose`, `_resolve_target`). They are naming aliases: `shared` resolves to
  the `kf:shared` row and a project to the ACTIVE compartment of exactly that project, and both then pass the
  unchanged `_as_target`, W(account), shared-area writer list and INTERSECTION checks. Every refusal is the opaque
  form's: unlisted writer, ungranted, unknown or archived project = `target_not_writable`; `shared` in task context =
  `audience_exceeds_basis`; with `revision_of` the named target must be the stored note's compartment. No authority,
  wire answer or migration changes; the document stream's `target` is unchanged.
- Tests: `tests/test_governor_named_targets.py` (incl. a named-vs-opaque equivalence grid over accounts, task
  contexts and projects); mutation proof `scripts/kfcut_t_mutation_proof.py` (T1-T5); docs `docs/governor.md`,
  `docs/governor-contract.md`. `tests/test_governor.py` `test_c16_limits` now pins `{"kind":"group"}` as the
  invalid target shape (`{"kind":"shared"}` is valid since this change).
- As before, a project target (named or opaque) WITHOUT task context is `audience_exceeds_basis`: the implicit basis
  is the caller's personal compartment. The alias does not change that.

## Unreleased — licence review, per-image SBOMs, LGPL/MPL source offer, threat notes, and residue gate (N8, 7defaf46)

- `deployment/sbom/` and `deployment/digester/`: reviewed native-library inventory (`native-libraries-review.json`), per-image CycloneDX 1.6 SBOMs (`sbom.wheel.json`, `sbom.relaybrain.json`, `sbom.clockd.json`, `sbom.digest.json`, `sbom.pgvector.json`), `images-manifest.json`, and `source-offer.json`.
- `NOTICE`, `docs/source-offer.md`, `docs/threat-notes.md`, `scripts/verify_n8_publication_pack.py`, and `scripts/n8_mutation_proof.py`: complete LGPL-3.0-only (`psycopg`, `psycopg-pool`, `psycopg-binary` / `libpq`) and MPL-2.0 source offers, four-boundary threat notes, and repository-wide residue/terminology gate.
- Review round 1 fix: the residue gate's refusal fixture for a private address is a synthetic one (the file's other
  fixture value, its only allowed one) and the allowance for `tests/test_n8_publication_pack.py` names nothing
  else; documentation-range addresses (RFC 5737) and example hosts pass the gate. Every value-scoped allowance must
  occur in its file (two stale values removed: `src/relaybrain/installer.py`, `tests/test_installer.py`); mutant M7.

## Unreleased — matched-manifest backup, restore-starts-denied, and post-restore CAS reconcile (N9, 19540577)

- `relaybrain install backup` and `relaybrain install restore` (`src/relaybrain/installer.py`, `docs/installer.md`, `README.md`): runs real `pg_dump --format=custom` (`PGDMP`), records `pg_current_wal_lsn()`, builds `cas-manifest.json` from committed `rb_content.objects` digests, copies verified sharded CAS files while excluding `staging/`, refuses mismatched sets before touching live state (`BackupSetMismatchError`), fences restore in **denied** posture (`restore-deny.lock` + stopped services + `rb_authority.deployments.denied = true` / `initialized = false`), and runs post-restore `scrub_cas_integrity` + `reconcile_cas`.
- Review round 1 fixes: backup and restore act on the CAS the services read (`_cas_root_for_estate`): on
  `solo-compose` `cas/` inside the `relaybrain-data` volume (its mountpoint from `docker volume inspect`), on
  `host-units` `<estate>/cas`; restore gives every directory it makes or finds (CAS root, `sha256/`, both shard
  levels, `staging/`) and every file the service's `PUID:PGID` through descriptors opened without following a link.
  Proofs: three new `N9BackupAndRestore` tests, mutants `n9r-*`, and `N9SoloComposeRecoveryLive` (store through the
  API image as the PUID, the documented backup, wipe, the documented restore, the API image reads the same bytes).

## Unreleased — document door DD-8: Solo-Compose overlay, digester isolation, weight prompt, and CAS backup docs

Extends `relaybrain install` (`src/relaybrain/installer.py`), `deployment/solo-compose/Dockerfile`, and
`foundation/postgres/deployment_config.py` for the ratified document door container/host layout (sections 11 and 16,
row DD-8; card `e1740c69`):

- `render_overlay`: adds named volumes `relaybrain-data` (mounted at `/var/lib/relaybrain` RW in `relaybrain-api` and
  `relaybrain-ingest` only) and `relaybrain-digest-sock` (`/run/relaybrain-digest` RW in `relaybrain-api`,
  `relaybrain-ingest`, and `relaybrain-digest`). `relaybrain-digest` is the DD-3 digester service
  (`deployment/digest/compose.digest.overlay.yml`): supervisor `0:0` with `cap_drop: [ALL]`, `cap_add: [SETUID, SETGID]`,
  `no-new-privileges`, `network_mode: none`, workers on their own uids, and zero store/secret/config mounts.
- `render_digest_unit`: host-unit template with `User=relaybrain-digest`, `PrivateNetwork=yes`,
  `ProtectProc=invisible`, and `InaccessiblePaths=` barring `/var/lib/relaybrain` and estate data/secret/config dirs.
- `relaybrain install digester`: `--weight-free` (default OCR/parsers) or `--pin <pin.json>` with `--weights` /
  `--download` (printing licence terms + URL, requiring `yes`, verifying `O_NOFOLLOW`, exact size, and SHA-256).
- `relaybrain install uninstall --purge`: states and deletes `relaybrain-data` and `relaybrain-digest-sock` volumes
  after operator `purge` confirmation; `README.md` documents the pre-N9 CAS backup requirement.
- Proofs: `DD8SoloComposeDocuments` in `tests/test_installer.py` and 6 DD-8 mutants (`dd8-*`) in
  `scripts/installer_mutation_proof.py`.
- Review round 1 fixes: init builds `relaybrain-digest` from `Dockerfile.digest` (the Solo-Compose Dockerfile has no
  such stage; `installer.IMAGE_BUILDS`); init gives `relaybrain-data` (`cas/`, `staging/`, root: `PUID:PGID` `0700`) and
  `relaybrain-digest-sock` (the supervisor's `0:0` `0711`) their owner in one root run of the API image with `CAP_CHOWN` only
  (`prepare-volumes`, descriptors opened without following a link) before PostgreSQL starts; the ingest worker expects
  the digest container's uid on the socket (`installer.DIGEST_UID`, one source for both), and the digest service gets
  its three `/work/<slot>` tmpfs, `init`, `ipc: none` and the forbidden PUID; both named volumes are mounted
  `nocopy` (an image directory copied into an empty volume would undo its owner). Proofs: `DD8ImagesVolumesAndDigesterUid`
  (7 tests), the run_digester owner test in `DD8SoloComposeDocuments`, 10 mutants `dd8r-*` (89 run without
  `--live` on this head) and `tests/test_dd8_solo_compose_live.py`
  (real containers: the API and the ingest worker write and read `cas/` and `staging/` as the PUID, a fresh volume
  refuses them; the configured client accepts the digest container and refuses a socket of another uid).
- Review round 1, B-DD8-3 decided as option (a) (steering, 12 Nov): design 7.3 gives the supervisor only `CAP_SETUID`
  and `CAP_SETGID` and leaves its uid open, and Docker grants a non-root container user no effective capability (a
  `10040` supervisor retired every slot and digested nothing). The Solo-Compose digest service is now exactly the DD-3
  overlay's service (`user: "0:0"`, `cap_drop: [ALL]`, `cap_add: [SETUID, SETGID]`, `no-new-privileges`, `init`,
  `network_mode: none`, `ipc: none`, read-only root, `pids_limit` 128, `mem_limit` 2688m, the three `/work/<slot>`
  tmpfs, the slot environment; its extra `/tmp`, `cpus` and `ulimits` are gone), bound to that file by
  `test_the_solo_compose_digest_service_is_the_dd3_overlay_service`; `installer.DIGEST_UID` (0) stays the one source for
  the container user and `digester.uid`, and the socket directory is the supervisor's `0:0` `0711`. Mutants
  `dd8r-caps-widened`, `dd8r-user-changed`, `dd8r-ingest-uid` (a peer uid other than the container's). Live: one
  document digested end to end from the ingest side through a fresh worker on its slot uid
  (`test_a_document_is_digested_end_to_end_by_a_worker_on_its_slot_uid`).

## Unreleased — RelayBrain batch 3: migration 0023_documents_ingest_door registered (owner approval by sha, P-2597)

- `0023_documents_ingest_door.sql` moved by `git mv` from `docs/proposals/0023-documents-ingest-door/` into
  `foundation/postgres/sql/` and `provision-documents-ingest.sql` into `deployment/target-roles/`, bytes unchanged
  (sha256 9d444892…5f51, 12467 B, and 0d412740…603c, 932 B; the review record README stays). `migrations.REGISTRY`,
  `sql/registry.json` and `sql/schema-snapshots.json` gain version 23 (1-22 unchanged); nothing is reserved.
- `pg_live.STORE_PROVISIONING` and `installer.STORE_PROVISIONING` run `provision-documents.sql` and then
  `provision-documents-ingest.sql` last (the installer's list stopped at the Governor's file: N6 was cut before 0022;
  its test pins the two lists equal). Builders that stop below 22 or 23 leave both files out
  (`pg_live.DOCUMENTS_PROVISIONING`); the ones whose runner goes to the top provision them and expect version 23.
- `tests/test_dd4_ingest_door_live.py` builds a base at 22 the operator's way and lets the runner apply 0023 (only
  0023, ledger row, verify at 23, raw re-run refused 55000); `scripts/dd4_0023_mutation_proof.py` applies each mutant
  from a scratch file (`RB_TEST_0023_MUTANT`) and never edits the registered file. DD-4's digestion suite uses the
  registered 0023 through `GovernorDatabase`.
- Batch 2 leftover L1's base before 0022 now stops the runner at 20 explicitly (with 0021 registered nothing holds it).
- Deploy order (docs/migration-runner.md): 0023, then `provision-documents-ingest.sql`, then verify, then start.
  42501 from `rb_documents.native_readable_refs` is not tolerated.

## Unreleased — relaybrain install: the Solo-Compose and host-units installer (default store N6; D1 §4)

- `relaybrain install` (`src/relaybrain/installer.py`): `check`, `init`, `soak-clock`, `register`, `apply-return`,
  `soak-lifecycle`, `verify`, `embedder`, `doctor`, `uninstall`. Every operational step is a command through one
  runner: the host check (one active discipline daemon, chrony only with rtcsync, a synchronized kernel clock,
  rootful Docker, the core's PUID:PGID from its backend's main process, clockd's account rule), the clock helper
  (sha256 mandatory, out of band), the clockd unit, the estate files owned by PUID:PGID, the content directory
  preflight (E584), image pull/build or air-gapped load, PostgreSQL start, role provisioning and migrations in the
  documented order, the gateway and registration bundle /2, the return bundle with the verified lifecycle snapshot,
  the owner bootstrap and login binding, the lifecycle soak, the checkpoint wait and the API start, readiness through
  the pinned gateway, and the embedder weights with recorded acceptance.
- The deployment files are read from the release's source tree (`--source-dir`), never copied into the package: the
  provisioning files must exist once in the repository.
- Not done, and said so: the signed release manifest of the clock helper (no publisher-trust rule exists yet), the
  smoke search (needs the core's assertion key), the embedder runtime and provider registration.
- `tests/test_installer.py`, `tests/test_installer_live.py`, `scripts/installer_mutation_proof.py`, `docs/installer.md`.
- The Solo-Compose clock soak runs in a one-off `relaybrain-api` container (clockd refuses host processes of the
  core's uid; D1 §3.1). The installer reads the discipline daemon and its maximum poll interval on the host and passes
  them in (`relaybrain-timing-harness clock|doctor --daemon-unit --daemon-max-poll-seconds`); the step checks the
  bounds were accepted.
- `init` shows the docker group grant as root-equivalent, with the system account it would create, and goes on only
  on `y` or `--accept-docker-group` (DS §9.1 step 2); no unit that joins the docker group is installed without the
  recorded acceptance; `uninstall --purge` removes the account if `init` created it.
- `register` prints `allowedNetworks`: the subnet of the core's compose network the gateway sits on.
- CI job `clock-probe`: the static `clock_probe-linux-amd64` (arm64 where the runner can), its sha256 in the log and
  `SHA256SUMS` in the artifact `clock-probe`.
- The timing harness's SQL load no longer creates a TEMP table: the provisioned native login holds no TEMPORARY
  (found by the install drill: "permission denied to create temporary tables"). Each load transaction takes a
  transaction id, contends for one advisory transaction lock and computes a server-side SHA-256.
- Each container mounts only the secret files its configuration names; modes and owners are set through descriptors
  opened with `O_NOFOLLOW`; the embedder weights copy creates its file with `O_EXCL|O_NOFOLLOW`.
- One genesis per store (owner ruling E823 Q6 d): `init` refuses an estate with an install state or a non-empty
  `pgdata/`, and a store that already holds RelayBrain schemas; `apply-return` runs a read-only store check, then the
  owner bootstrap (which refuses any other deployment or chain head, and a same-id re-run with another issuer,
  audience or genesis manifest, instead of skipping), then `bind-logins.sql`, and writes the keys, configurations,
  genesis manifest and state only after all three succeeded.
- The step-6a lifecycle soak holds one session as the lifecycle login (`CONNECTION LIMIT 1`, unchanged), the
  consumer's; its load runs as the API's native login, whose password file the one-off soak run mounts.
## Unreleased — document door DD-7, review round 1 fixes

- B1: `Source.descriptor` declares `{"protocol_version": 1, "kinds": ["note"]}` by default, the only block the
  shipped core accepts. `["note", "document"]` (`native.DOCUMENT_ERASURE_DECLARATION`) is declared only when the API
  config sets `documents.erasure: true` (default false), passed through `build_native(document_erasure=...)`.
- N2: the post-erasure document check never refuses. The envelope of a document order carries
  `document_verification` (`verified` or `failed`, its basis and failure codes), the CLI exits 4 on `failed`; a
  resumed or replayed document order is verified too.
- N4: `byte_length`, `released_sha256`, `derived_ref`, `derived_sha256`, `digestion_state`, `quarantine_sha256` and
  `quarantine_length` are compared with the values read before the erasure.
- Proofs: new unit tests and live drill 5; `scripts/dd7_mutation_proof.py` 17 mutants;
  `scripts/erasure_order_mutation_proof.py` descriptor mutants D1-D10.

## Unreleased — document door DD-7: document erasure kind on signed orders

Extends the signed erasure order executor (`NM D-4`, `foundation/postgres/erasure.py`) and the capability-mode
source descriptor (`foundation/postgres/native.py`) to `doc/<32hex>` documents over `0022_documents` (design
sections 10 and 16, row DD-7; card `7caff884`).

- `Eraser.execute_order`: accepts core-signed `rh-knowledge-erasure-order+jwt` orders for tombstoned `doc/<32hex>`
  heads, refuses direct `doc/<32hex>.text` targets (`erasure targets the original document, never its derived .text head`),
  refuses un-retired documents (`erasure needs a tombstoned head: retire the live document first`), verifies post-run
  `R-d` commitments (`erased = true`, metadata cleared, `byte_length` and quarantined commitments preserved), and lists
  `governor_document_proposals` alongside `governor_proposal_titles` in `additional_residuals`.
- `requester_receipt_view` and `admin_order_view`: non-disclosing requester wording (`"no copy remains reachable through
  this record"` + backup/WAL deadlines, never `retained_shared`) and administrator retained-bytes summary
  (`"bytes retained: referenced elsewhere"` vs `"bytes removed"`).
- `Source.descriptor`: capability-mode `knowledgeSource.erasure` declares `{"protocol_version": 1, "kinds": ["note", "document"]}`
  (since review round 1: only with `documents.erasure: true`, see above).
- Proofs: `tests/test_dd7_document_erasure.py`, `tests/test_dd7_document_erasure_live.py` (deduped digest + outside-anchor
  equivalence, derived `.text` + `pageinspect` compaction, quarantined commitments, live refusal), and
  `scripts/dd7_mutation_proof.py` (6 mutants) + `scripts/erasure_order_mutation_proof.py` (31 mutants).
## Unreleased — RB batch 2 merge-review leftovers L1-L3 (35c67cdf)

- L1: `PgState.daily_commits` (`governor_native.py`) counts document commits under their own savepoint and reads only
  `undefined_table` (42P01) as zero documents, so a wheel serving before `0022_documents` is applied no longer answers
  every note commit `unavailable`. Every other failure of that count, a missing grant (42501) before
  `provision-documents.sql` included, still fails closed (`AuditUnavailable`, 503).
- L2: tests for the merge reviewer's surviving mutants O2 (a `knd=document` assertion with a note-shaped body is sent
  to the document door, refused `content_invalid`, and keeps no note proposal) and O10 (a body-size override on the
  read pair `/knowledge/search` or `/knowledge/get` fails the gateway preflight).
- L3: the capability-mode get (`final_access._head` through `NativeRepository`), which also serves every search hit
  and is re-read at release, gates by the same two keys as the direct-mode get: a `doc/<32 hex>[.text]` reference is
  revalidated through `rb_documents.native_readable_refs` whatever its head's category, and a head with a document
  category under any other reference is absent. No migration; `0022`/`0023` untouched. Tests in
  `test_dd4_post_commit_digestion.py` and `test_dd4_ingest_door_live.py` (`test_j`, `test_k`), including a unit test
  for the lexical capability post-filter; proof `scripts/rb_b2_leftovers_mutation_proof.py` (control run, 11 mutants).

## Unreleased — post-commit document digestion, quarantine/release, and S2 derived heads (DD-4, f5ad47bb)

- `DocumentDigestWorker` (`src/relaybrain/ingest.py`) and `relaybrain-pg-ingest` (`src/relaybrain/runtime_pg_ingest.py`, `deployment_config.py`): adopts `document-digest` outbox rows (`max_attempts = 3`), discovers queued/released documents via proposed `rb_documents.ingest_candidates(uuid, text)`, runs `DigesterClient.digest_fd` over `SCM_RIGHTS`, enforces the free-space floor (`absent:store-full`), runs full-text `digest_prescan.secret_rule` (`quarantined` + `review_paused = true` without storing derived text, and owner `released_sha256` re-run binding), and publishes `doc/<32hex>.text` heads + `lexical_chunks` + vector projections via the S2 path.
- Proposed forward migration `docs/proposals/0023-documents-ingest-door/` (`0023_documents_ingest_door.sql`, `provision-documents-ingest.sql`), staged unregistered for owner `E454` ratification (`0022_documents.sql` untouched).
- Additive `original` field on `relaybrain:document-text` search hits (`selector-v2.schema.json`, `native.py`, `service.py`) and extracted-text secret pre-scan calibration (`scripts/secret_prescan_calibration.py`).
- Round 2 (review 29936d7e): `record_digestion` writes only a current digestion candidate (queued, or released and
  not paused; anything else answers false), never lifts a review pause (42501), binds a released re-run to
  `released_sha256` (different output is quarantined again), and admits a derived head only for a done binary original;
  `ingest_candidates(uuid, text)` drops `original_filename` and excludes paused rows. Each document-digest job names its
  document (`documents/digest/<deployment>/<ref>`), a lease digests only that document under a per-document advisory
  lock (a held document is deferred without an attempt), so `max_attempts` counts per document and a failure
  dead-marks only its own document; legacy unbound `document-digest` rows fan out into bound jobs.
  `relaybrain-pg-ingest` builds the S2 embedding pipeline from an optional `embedding` block (`model`,
  `secret_files`, `ca_file`); with a write target and no pipeline the worker refuses to publish
  (`EmbeddingNotConfigured`). Invalid UTF-8 text originals end `absent:parse-error`. Tests:
  `tests/test_dd4_ingest_door_live.py`; mutation proofs `scripts/dd4_mutation_proof.py` (M1-M11) and
  `scripts/dd4_0023_mutation_proof.py` (14 mutants of the 0023 file itself).
- Capability-mode read revalidation (DD-2 review N1; DD-4's quarantine makes a paused original reachable): 0023 adds
  `rb_documents.native_readable_refs(uuid, uuid, text[])`, bound to the native login's (deployment, chain); the
  capability-mode get (`final_access._head` via `NativeRepository`) and the lexical and vector capability searches drop
  documents whose original is retired, paused or erased (`foundation/postgres/document_reads.py`).

## Unreleased — relaybrain-digest: the document digester image (document door DD-3)

The digester the document door needs (design 7.3, 7.1, 7.2, 7.4): one fresh worker per request under the slot's own
uid, one read-only descriptor over SCM_RIGHTS, no store, network or IPC namespace, its own lock, policy and SBOM. It is
proven by a real escape drill in disposable containers (no simulation) with a leftover-process fixture and fifteen
mutants. No migration; the core lock, policy and allowlist are unchanged. Nothing deploys it yet (DD-8).

- `relaybrain.digester` (supervisor + `DigesterClient`), `digest_work` / `digest_worker` (the per-request worker),
  `digest_reaper` (runs AS the slot uid: `kill(-1)`, census from `/proc/<pid>/status`, tmpfs wipe, System V and POSIX
  IPC removal), `digest_prescan` (the governor's pre-scan block byte for byte; the image cannot import governor.py).
  Anything the supervisor cannot confirm clean retires the slot until restart. Optional per-request cgroups with
  `cgroup.kill` under a delegated cgroup (host unit, `RB_DIGEST_CGROUP_ROOT=auto`).
- `relaybrain.parsers`: the weight-free path is pypdfium2 / python-docx / Tesseract only (no regex text reader, no
  stdlib DOCX reader; a missing library is `parser-unavailable`); page count from pdfium; GIF first frame needs pillow.
- `Dockerfile.digest` on `python:3.12-slim-bookworm` pinned by its real digest (the first draft pinned a Python 3.11
  digest under a 3.12 tag, on which the lock did not install), Tesseract pinned; lock check, licence audit and SBOM
  (now with Debian packages and pypdfium2's bundled libpdfium) run inside the build. certifi, defusedxml and tqdm
  (not needed) and their exceptions are gone; NOTICE carries no digester MPL text.
- `deployment/digest/`: compose overlay with per-slot 256 MiB tmpfs owned by each slot uid, `init`, `ipc: none`; the
  host unit with `PrivateIPC`, `Delegate=yes` and per-slot directories. `config.digest.example.json` removed (nothing
  read it).
- Tests: `tests/test_digester.py`, `tests/test_digest_parsers.py`, `tests/test_digest_prescan_copy.py` (CI);
  `tests/test_digest_escape_drill_live.py` (needs Docker and `scripts/digest_drill_image.py`; also runs the parser
  suite in the image with every library and no skip), `tests/test_digest_cgroup_live.py` (needs a delegated scope);
  `scripts/digest_escape_mutation_proof.py` (M1-M15); `scripts/measure_digest_paths.py`. Docs: `docs/digester.md`,
  `docs/digester-licences.md` (weights record with revision digests; TableFormer weights are CDLA-Permissive-2.0).
- No capability reaches a worker in either shape. In the host unit the supervisor is a non-root user holding
  `CAP_SETUID` and `CAP_SETGID` as AMBIENT capabilities, which survive the uid change and the exec: every worker held
  them and could become a sibling slot's uid (found in review). The supervisor now clears its ambient and inheritable
  sets before any thread and on the spawning thread before every worker and reaper, and confirms it; the worker's
  first act refuses (`worker_holds_capabilities`, exit 4) if any of its four sets is not empty. Drilled with a
  non-root supervisor holding those ambient capabilities (`DigestHostShapeCapabilitiesLive`); mutants M14 and M15.
- Both shapes set `RB_DIGEST_FORBIDDEN_UIDS` (the core's PUID and the CAS owner; the supervisor also refuses its own
  uid there) and a task limit of 128 (3 slots x `RLIMIT_NPROC` 32 plus the supervisor's threads, reapers and init).
- Replaced from the first draft: the in-process "sandbox" (monkey-patched `open`), fork-without-exec workers, the
  simulated drill (`tests/test_digester_escape_drill.py`, `scripts/digester_mutation_proof.py`) and the Docling
  measurements that were never taken.

## Unreleased — document door DD-1: migration 0022_documents and the shared CAS writer

### Governor document kind, streaming propose, status and byte-read gate (DD-2, 35c67cdf)

- `Guardian.verify_write` validates `knd` (`note`|`document`), `dsh`/`dln` on streaming document `propose`, and boolean `rel` (`security.py`).
- `PUT /knowledge/write/document/propose` streams uploads to `0600` staging with pre-body refusals, probing, `rb_governor.document_proposals` ceilings under `pg_advisory_xact_lock`, startup expiry, and a 60 s lifespan janitor (`governor.py`, `governor_native.py`, `http.py`, `deployment/governor/`).
- Document `create` (via `CasWriter.commit_staged`), single-transaction `retire` (original + `.text` head + `rb_documents.documents`), and owner session `review-release` (`rel = true`, `via = session`).
- Review round 1 (round 2 build): the in-process probe reads text originals only (UTF-8, no NUL, full secret
  pre-scan); every binary type is refused `media_type_unsupported` before the body is read until DD-3 wires the
  sandboxed digester (`Governor.digester`), and a probe answer must declare all six checks (no default `clean`/`ok`).
  Document `preview` and `commit` require a `knd = document` assertion. The gateway template gains the POST-only
  `location = /knowledge/document/status` and the preflight pins it. `documents.max_bytes` has a 1 MiB floor.
- `POST /knowledge/document/status` discloses `review_paused` and `quarantined` only to `owner_account` or administrators (`adm = true`), statement-level `d_orig` revalidation joins guard direct-mode reads/searches, and `ByteReadGate` (2/account, 4 global) answers 429 (`final_access.py`, `lexical.py`, `vector_search.py`, `native.py`, `service.py`).


The store side of the ratified document door (section 16, row DD-1). Details: `docs/documents-cas.md`.

- Migration `0022_documents` registered at its approved sha256 (unchanged bytes); grants in
  `deployment/target-roles/provision-documents.sql`.
- One CAS location function, `cas_files.cas_path` (MM-2's sharded `sha256/<aa>/<bb>/<digest>`, files 0400, directories 0700),
  for every writer; every reader opens through `cas_files.open_cas_file`, which also finds a legacy flat file. The
  erasure executor and `discard` remove both locations.
- `blobstore.CasWriter.commit_staged`: link a staged upload, one transaction, the per-digest lock held at session level
  across the COMMIT, rollback unlink of a file it created (also when the COMMIT itself fails), dedupe by re-hash,
  anomaly refusal, read-back.
- `relaybrain cas reconcile|scrub|reclaim` (report-only, report-only, governed with ledger receipts; the connection
  string from a file).
- `documents.*` knobs in the API configuration; the native source declares `relaybrain:document` and
  `relaybrain:document-text`.
- Tests: `tests/test_documents.py`, `tests/test_documents_live.py` (the concurrent same-digest commit across a failing
  COMMIT, rollback unlink, layout and anomaly, the crash-after-link drill with reconcile and reclaim, the integrity
  scrub through the CLI, the single door and the document erasure). Mutation proof: `scripts/documents_mutation_proof.py`.
- Round 2 (review of 3a0ea6c2): the ingest worker's per-cycle scrub lists and removes the legacy flat layout only, so a
  sharded orphan (any writer's) is removed only by the governed reclaim with its receipt (design 6.2); the migration
  runner holds every registered version above a reserved, unregistered one (`upgrade` stops below it, an explicit
  target above it is refused, `status` lists it as held), so 0022 cannot be applied ahead of the reserved 21; the
  commit's rollback unlinks the inode it linked; the reclaim commits its receipt before it unlinks, under a
  session-level lock.
- Integration (RelayBrain batch 2): on the batch-1 line 0021_proposal_byte_length is registered, so nothing is
  reserved (`migrations.RESERVED` is empty), the runner applies 21 then 22, and the version-22 schema snapshot is
  derived on top of 21. The bytes of 0022_documents are unchanged.

## Unreleased — NM D-2: the Governor's native note door, and migration 0021 (card 0a42b17d)

The RelayBrain half of NM D-2 (notes, MOCs and documents design v1.2 sections 3 and 4; owner rulings E498, E499 (2);
migration by E813 / E816).

- **256 KiB note body, 1 MiB write request** (E499 (2)): `governor.MAX_CONTENT_BYTES = 262144`; the write routes of
  `http.py` (`ChannelMiddleware` and the route) take a 1 MiB body, the read routes keep 64 KiB;
  `deployment/governor/gateway-write-locations.conf` sets `client_max_body_size 1m` on the three write locations.
- **`via` and the authority stamp** (section 4.4): `security._verify_write_assertion` accepts an optional string
  `via`; the native renderer stamps `authority: human-authored` only for `via == "session"`, otherwise
  `agent-derived`, and `rb_notes.notes.authority` records the same.
- **Retire** (section 4.5, R-i): `retire: true` on propose (only with `revision_of`) renders `tombstoned: true`, and
  the commit sets the head and the note row tombstoned and records no link rows for that version; revisions stay.
  The kf target answers `unsupported_on_target` (409).
- **Governed links** (section 3): `[anchor](rh-handle:<handle>)` (matched by `sha256(handle)` against the core's
  `links` list), `relayhall:report/<id>@<content_hash>`, `relayhall:task/<id>@stream:<entry>` and `sha256:<hex>`; each
  target is replaced by an opaque `rb:link/<32 hex>` token; a note link is resolved under the caller's CURRENT read
  scope and must be live (not tombstoned, no erasure request) in its declared compartment, else `link_not_readable`,
  and joins the audience intersection (`audience_exceeds_basis`); `preview_digest` covers the link list; commit
  re-resolves it (`audience_changed`) and writes `rb_notes.links`.
- **Nonce** (section 4.1): an optional `nonce` deduplicates an identical propose per account within the proposal TTL.
- **Pre-D-2 core** (B4, either deploy order): a write assertion without `via` comes from a core that predates D-2. Its
  propose is read exactly as before D-2: `retire`, `links` and `nonce` are `content_invalid`, and governed-link
  syntax in the body is NOT parsed (it stays text), so no D-2 refusal code reaches a core that cannot read it.
- **Migration 0021_proposal_byte_length** (E813, E816): `rb_governor.proposals.byte_length` CHECK widened from
  1..65536 (0019) to 1..524288; `PgState.insert_proposal` records the true rendered length (no clamp). 0019 is
  untouched. Owner approval by sha256 before merge (E454).
- Tests: `tests/test_governor_native_live.py` (the D-2 round trips, the true proposal length, the note-link read
  scope, the retired and erasure-requested link targets, the pre-D-2 core), `tests/test_governor.py` (the pre-D-2
  core on the kf target), `tests/test_proposal_byte_length_live.py` (0021 on a base at 20). Mutation proof
  `scripts/governor_native_mutation_proof.py`: M28-M43 for D-2.

## Unreleased — a lock timeout in the lifecycle apply is deferred, never a durable denial

On DEV the lifecycle singleton met five SQLSTATE 55P03 in a row on `lifecycle_apply`'s `DELETE FROM
rb_authority.compartment_grants` (a lock on that table held past the apply transaction's 1 s `lock_timeout` for
longer than the bounded retries). The consumer recorded the durable denial, the singleton wrote "stopped: denied" and
exited 3, which the host unit deliberately never restarts, and the source answered 503 "denied" until a restart by
hand. Lock contention says nothing about the snapshot, so it is no longer a verdict. No unit file, no migration.

- `SerialLifecycleConsumer.receive` (`foundation/postgres/lifecycle.py`): a transient refusal (55P03, 57014, 40001,
  40P01) that outlasts the retries, or leaves no time before the snapshot's margin, is answered `{"deferred":
  <SQLSTATE>}`: rolled back, nothing applied, NO durable denial. Every other error still denies as before.
- `runtime_pg_lifecycle.Singleton`: a deferred apply keeps the consumer, lease and connection, writes one line, and
  delivers the snapshot on file again after `DEFERRED_BACKOFF_SECONDS` (1, 2, 4, 8, then 15 s, never more than
  `renewal_seconds`); the next delivery that is not refused applies, in the same process. The deployment keeps the
  authority it last applied, which expires on its own (readers answer `expired`); a snapshot past its own margin by
  then lapses, as before. While lapsed a deferred snapshot is delivered again after the backoff and the lapse ends
  only when it applies. A genuine denial still stops with exit 3; a lost connection still exits 4.
- Where the lock comes from: no code path holds a conflicting lock in steady state. `lifecycle_apply` is the only
  writer of lifecycle grants (one singleton per deployment, serialised by the advisory lease and the deployment row
  lock taken before the DELETE); readers take ACCESS SHARE only; no foreign key references the table and it has no
  DELETE trigger. A conflicting lock is therefore a table lock of SHARE or stronger, i.e. DDL/maintenance, or
  (the likeliest automatic one) autovacuum's end-of-table truncation, which takes ACCESS EXCLUSIVE briefly and which
  the table's delete-all and re-insert on every new generation keeps triggering; under host I/O stalls that can last
  past 1 s. Not changed here (a storage-parameter change is a migration).
- Tests: `tests/test_lifecycle_retry.py` (the burst and every transient SQLSTATE deferred, never denied; only a
  transient SQLSTATE escapes the denial), `tests/test_lifecycle_locktimeout.py` (pure: the burst, the bounded backoff,
  deferral past the margin, deferral while lapsed, exit 3 for a genuine denial and none for deferrals),
  `tests/test_lifecycle_retry_live.py` (the persistent and margin cases now deferred on an applied deployment with
  no denial; a real lock held past every retry, then released: the next delivery applies) and
  `tests/test_lifecycle_locktimeout_live.py` (the real entrypoint as its own process under a real lock held past every
  retry: runs on, no denial, the same process applies a newer generation once released, SIGTERM exit 0).
  `scripts/lifecycle_retry_mutation_proof.py` now also covers `runtime_pg_lifecycle.py`: R5 a transient refusal
  denied again, D1 a deferral that stops the loop, D2 taken as applied, D3 backoff not bounded by renewal_seconds,
  D4 no backoff, D5 delivered again past its margin, D6 taken as a resume while lapsed, D7 the lapse poll ignoring
  the backoff: each red.

## Unreleased — two-part timing harness, accept flow and doctor reporting (D1 §3.7, §4, §6; slice D1-c)

- `relaybrain.timing_harness` (`relaybrain-timing-harness` and `relaybrain doctor`):
  - Active discipline daemon maximum poll interval from configuration (`timesyncd_max_poll_seconds` reading
    `PollIntervalMaxSec` / `PollIntervalMinSec` from `/usr/lib/systemd/timesyncd.conf`, drop-in directories and
    `/etc/systemd/timesyncd.conf` with `2048` s default; `chrony_max_poll_seconds` requiring `rtcsync` and reading
    `maxpoll` / `minpoll` across `server` / `pool` / `peer` sources with `1024` s default) and
    `required_clock_soak_seconds = max(1200, 2 * max_poll_seconds)`.
  - `HarnessLoad` and `LOAD_DESCRIPTION` (D1 §3.7, N9): two concurrent PostgreSQL worker threads executing
    read/write/commit transactions on session-local `TEMP` tables on `relaybrain-pg` plus one bounded SHA-256 CPU
    worker thread with brief pauses, loading the store and scheduler without modifying application tables or starving
    the RelayHall core stack.
  - Part 1 (`run_clock_soak`, `compute_clock_bounds`, `accept_clock_bounds`): loaded clock soak before
    `relaybrain-api` starts, one documented rule computing `ClockBounds` with zero defaults (refusing when
    `max_association_ns >= 250 ms`, `uncertainty > 10 s`, or `0 < margin_ns < guard_age_ns <= 1 s` fails), and
    writing `api.json` only after explicit operator acceptance (`yes` / `accept`).
  - Part 2 (`run_lifecycle_soak`, `compute_lifecycle_budgets`, `accept_lifecycle_budgets`): loaded 20-minute
    lifecycle soak on the real exporter -> volume -> loader path after registration and the core root act start the
    exporter, one documented rule computing `(Admission, renewal_seconds)` with zero defaults (refusing when clock
    bounds are unaccepted or the loader inequality fails), and writing `lifecycle.json` only after explicit operator
    acceptance.
  - `doctor_report` (`relaybrain doctor` / `relaybrain-timing-harness doctor`): re-measures and reports per-field
    drift (`accepted`, `recomputed`, `delta`, `exceeded`) against the accepted budgets in `api.json` and
    `lifecycle.json` without rewriting running configurations.
- `tests/test_timing_harness.py`, `scripts/timing_harness_mutation_proof.py` (15 mutants T1-T15),
  `docs/timing-harness.md`, `docs/pg-deployment.md`.

## Unreleased — NM D-4: the native source declares knowledgeSource.erasure

The native source's v2 descriptor carries the block the core's note-erase request requires before it files an erasure
against a source: `knowledgeSource.erasure` exactly `{"protocol_version": 1, "kinds": ["note"]}`. No migration.

- `Source.descriptor()` (native.py) declares it only for the capability-mode store, the one over the migrated schema with
  the journalled erasure path. The owner-fixture build and the Knowledge Fabric service (`Service.descriptor`) do not
  declare it, because the core refuses to file an erasure against a source without a native executor.
- Tests: `NativeErasureDescriptor` in `tests/test_erasure.py` (exact shape, absence without the capability store and on
  the KF-only service, and a model of the core parser's rules); six mutants D1 to D6 in
  `scripts/erasure_order_mutation_proof.py`.

## Unreleased — NM D-4: the erasure executor runs only core-signed orders (owner rulings E785 Q2 = B, E794)

The executor of `relaybrain erasure run` is reworked to the ratified note-erase design: an order is a compact JWS the
core signs with its knowledge assertion keyset under its own type, and RelayBrain verifies it before any database
connection. No migration; the used-order ledger is the existing `rb_erasure.requests` journal.

- `security.verify_erasure_order`: typ `rh-knowledge-erasure-order+jwt`, kid pinned, EdDSA signature, issuer,
  audience, exactly the ten claims, `src == aud`, `nbf == iat - 10`, lifetime at most 7 days (E794), 10 s leeway,
  expiry checked last; refusals are the design's closed list of codes.
- `erasure.py`: an order file holds only `{"signed_order": ...}` (plain fields and inline JSON are `order unsigned`);
  `parse_order` returns a `VerifiedOrder`, the only input `execute_order` and `receipt_envelope` take; an expired
  order runs only to resume a journalled `rid`; the envelope adds `order_kid`, `order_jti` and
  `additional_residuals: ["governor_proposal_titles"]` (the database receipt and `receipt_sha256` are unchanged).
- The erasure config requires `issuer`, `audience`, `public_key_files` and `guardian_config`, and they must match the
  same deployment's Guardian config (deployment id, issuer, audience, pinned keys). The `source` setting and the
  `--source` flag are removed; `--config` is required. The `--receipt-out` help no longer calls the receipt signed.
- Tests in `tests/test_erasure.py`; `scripts/erasure_order_mutation_proof.py` (30 mutants, pure); the operator's
  page `docs/erasure-signed-orders.md` (docs/erasure.md, ratified with 0014, is unchanged).

## Unreleased — migration 0020_note_neighbourhood registered as approved (owner ruling E613)

Registration at exactly the approved bytes (files at a0a7de37, merged here after 0019); nothing is deployed, the kf
target stays the Governor's default, and the core relays the neighbourhood read only to a source whose descriptor
declares it.

- `git mv docs/proposals/0020-note-neighbourhood/0020_note_neighbourhood.sql` into `foundation/postgres/sql/` and
  `provision-neighbourhood.sql` into `deployment/target-roles/` (content unchanged: sha256 4fd9b319 / 7299e336; the
  review record README 2037d23a stays). No other migration changed.
- `migrations.REGISTRY`, `sql/registry.json` and `sql/schema-snapshots.json` (1-19 unchanged) gain version 20.
- `tests/test_note_neighbourhood.py` pins the three files to the approved sha256s (literals) and fails if the registered
  0020 bytes, the runner's bytes, the registry row or the registry file differ; the live suite builds through 0019,
  lets the runner apply 20, provisions and verifies (a mutant is applied as plain SQL);
  `scripts/neighbourhood_mutation_proof.py` points at the registered file.
- `pg_live.STORE_PROVISIONING` runs `provision-neighbourhood.sql` right after `provision-notes.sql`. The notes suite's
  least-privilege oracle names the native login's USAGE on `rb_notes` and its EXECUTE on the two read functions;
  registry-range oracles count versions 1-20.
- docs/migration-runner.md (step 9, roles), docs/native-read.md.

## Unreleased — migration 0019_governor registered as approved (owner ruling E601)

Registration at exactly the approved bytes (files at ea7475a8); nothing is deployed, and the kf target stays the
Governor's default (`governor.target` defaults to `kf`; only a deployment that sets `native` uses `rb_governor`).

- `git mv docs/proposals/0019-governor/0019_governor.sql` into `foundation/postgres/sql/` and `provision-governor.sql`
  into `deployment/target-roles/` (content unchanged: sha256 81ab41b7 / 2dc0bd19; the review record README 2b24b462
  stays in `docs/proposals/0019-governor/`). No other migration changed.
- `migrations.REGISTRY`, `sql/registry.json` and `sql/schema-snapshots.json` (`write_schema_snapshots.py`; 1-18
  unchanged) gain version 19; `migrations.RESERVED` stays empty.
- `tests/test_governor_native.py` pins the three files to the approved sha256s written as literals, and fails if the
  registered 0019 bytes, the bytes the runner loads, the registry row or the registry file ever differ from them.
- `tests/test_governor_native_live.py` builds through 0018, then lets the runner apply 19 (ledger row, version-19
  snapshot check), runs `provision-governor.sql` and verifies; a mutant is applied as plain SQL.
  `scripts/governor_native_mutation_proof.py` points at the registered file.
- `pg_live`: `STORE_PROVISIONING` ends with `provision-governor.sql`; `relaybrain_governor_reader` is a capability
  role the build creates and drops. The notes suite's runner run applies 17, 18 and 19.
- Census: the store-roles census classifies the three `rb_governor` tables (no store login holds a privilege on
  them); `migration_equality` names them with the other deployment-scoped journals in `UNMEASURED_SCOPED_TABLES`
  and the scoped census (no matched-restore verdict changes); registry-range oracles count versions 1-19.
- docs/migration-runner.md (step 8, the two logins), docs/governor.md.

## Unreleased — the matched-restore check counts the note tables (owner ruling E580)

- `migration_equality.rollback_decision` now counts `rb_notes.notes` and `rb_notes.links` (deployment-scoped, zero
  baseline): they move from `UNMEASURED_SCOPED_TABLES` (now 9) to `SCOPED_WRITE_TABLES` (now 11). Defence in depth:
  every note today also adds a head and a content revision, both already covered, so no verdict changes; a note or
  link row without them now refuses `matched-restore` and is named in `written_tables`. The 0018 table
  `rb_lexical.lexical_chunks` was already counted. No migration, no SQL, no grant change.
- Tests: `tests/test_migration_rollback_evidence.py` (the outside anchor moves both tables to the counted set; a note
  row and a link row each refuse alone; another deployment's note row does not) and
  `tests/test_migration_equality_live.py` (real PostgreSQL 16: a note row without a head and a link row alone each
  refuse after a matched restore passed; a whole note still refuses on the `revisions` section).

## Unreleased — N4 review round 1 repairs (the native target's daily caps serialised)

- B1: both daily commit caps are counted inside the commit transaction under one advisory lock per store deployment
  and UTC day (`CAP_LOCK_SQL`), the relay cap and then the account's cap (E97: 100); before, the relay count ran
  unserialised under READ COMMITTED and the account cap only before the transaction, so concurrent commits of distinct
  proposals all passed. Live tests: 8 concurrent commits against each cap commit exactly the cap.
- The store compartment is re-checked inside the commit (`target_not_writable` when it was disabled after propose).
- A retired or erased basis note is unreadable, and the read-back's current relay-scope check, each pinned by a test.
- The write-commit ledger event follows the read-back, as on the kf target.
- `provision-governor.sql`: the read login executes `note_head` only.
- Mutation proof: 34 mutants (27 Python, 7 SQL), each red alone (new: the cap lock removed, the account cap forced to
  0, the compartment re-check, the basis tombstone check, the read-back scope check).

## Unreleased — the Governor's native write target (default store N4)

Design: default store 8.1 [C6] and build row N4 (sha256 8b3df2f5); RB-11 Governor v0 (unchanged contract); owner
ruling E438(4). Not deployed.

- `governor.target = "native"` (a deployment setting; `kf` stays the default): the Governor writes notes into the
  native store through the store's one note door (0017), as `relaybrain_governor`, in one transaction (CAS bytes and
  commitment, head, revision, note row, outbox `notes/index`, proposal status, ledger event), and reads them back
  through a separate read login (`relaybrain_governor_reader`). `src/relaybrain/governor_native.py`.
- E438(4) met by its first path: authority and the shared-area writer list stay relay-side (`Control.write_scope`,
  the snapshot's `shared_writers`); the store's lifecycle record keeps 13 keys; the native module and the proposal
  read no lifecycle or writer rule from the store (pinned by a test).
- One parity row per broker-side code (`governor_native.PARITY`): stamps, own-note, expected-revision CAS, the
  private-marker egress scan at commit, the daily relay cap; ceilings unchanged (20 / 40 / 100 / 32 KiB / 540 s).
- `write_proposals`, `write_jti` and the write ledger in PostgreSQL: PROPOSAL `0019_governor` with
  `provision-governor.sql` in `docs/proposals/0019-governor/`, NOT registered and not reserved (it proposes
  number 19; it waits for its ruling). The kf target keeps its SQLite state; its statements moved
  unchanged into `governor._SqliteState`. `Control.check_write_event` (the ledger's closed enums, shared by both
  ledgers) and `Control.ledger_context`.
- `runtime.build`: a native Governor needs no kf driver.
- Tests: `tests/test_governor_native.py` (13), `tests/test_governor_native_live.py` (real PostgreSQL 16 + pgvector:
  the write, CAS updates, own-note, E438(4), 100 duplicate commits, crash/replay, restart, erasure, parity rows, two
  logins, state-table guards, least privilege). `scripts/governor_native_mutation_proof.py`: 29 mutants (22 Python,
  7 SQL), each red alone; an import or set-up failure never counts as red, and a Python mutant must compile.
- Four planes: no core, dashboard, CLI or REST change; the native target answers the existing write-door wire, so
  every plane that reaches the door reaches it unchanged.

## Unreleased — a freshly started API waits for a fresh checkpoint (D1 amendment A2, E611)

- `runtime_pg_service.py` / `readiness.py`: at start-up only, an expired lifecycle checkpoint is no longer a verdict.
  The start answers the new readiness reason `awaiting-checkpoint`, serves nothing, and is ready only on a checkpoint
  issued after the start (a newer authority generation, unexpired, whose expiry minus the contract's 60 s lifetime is
  after the first expired observation); it serves as soon as one arrives. With none within the start-up window it
  parks as before (exit 3, `needs-operator`). The window (A2-1 A) is 3 x the checkpoint lifetime clamped to
  [60 s, 5 min]: 180 s. Once the API has served, N3 is unchanged. `awaiting-checkpoint` joins the closed reason set
  (`readiness.STARTUP`). The refusal line stays N3's `lifecycle/readiness prerequisite (expired)` (the window detail is
  logged on its own line before it); the window counts from the first `awaiting-checkpoint` answer and a transient
  meanwhile never turns the park into an exit-5 loop; the wait re-checks about once a second.
- `scripts/reboot_drill.py`: guards before the root act: an absolute `--work` only (resolved once); `arm` refuses
  when `systemctl cat relaybrain-clockd.service` finds a unit anywhere, when docker0 or the drill's bridge exists, or
  when 172.31.251.0/24 is in use in the network namespace.
- Tests, red first: tests/test_a2_boot_checkpoint.py (fresh arrives, stale or pre-start only, none in the window,
  N3 after serving, the window clamp), tests/test_a2_boot_live.py (the real entrypoint process on real PostgreSQL:
  a start on an expired checkpoint serves a fresh one; with the renewal stopped it parks after the window; a
  pre-start checkpoint is not served). scripts/container_mutation_proof.py: mutants A1-A12, D7-D12.

## Unreleased — Solo-Compose images, the entrypoint wrapper and readiness with reason codes (D1-b)

The container profile (D1 §3.6) needs what systemd gives the host units: exit-code semantics, a liveness answer for the
compose healthcheck, PID 1 duties and a start that waits for a disciplined clock. docs/solo-compose-images.md.

- `deployment/solo-compose/Dockerfile` (new): the `relaybrain-api` and `relaybrain-lifecycle` images on the pinned
  `python:3.11-slim` digest, the hash-pinned lock and the wheel; non-root default user, `STOPSIGNAL SIGTERM`, a
  `HEALTHCHECK` that reads `/livez` on the loopback. Built locally until the images are published at the RC (C8, N8).
- `src/relaybrain/container.py` (new, entrypoint `relaybrain-container`): PID 1 of both images. Exit 3 parks the
  container (`/livez` answers `needs-operator`, the healthcheck turns unhealthy, nothing restarts), as
  `RestartPreventExitStatus=3`; 4, 5, 2, other codes and a death by signal end it for `restart: on-failure`; a stop is
  forwarded and ends it with the program's code or 128 + the signal, never 0, so Docker restarts it after a host
  restart. Every child is reaped; the program starts with an empty signal mask. `/livez` listens on 127.0.0.1 only and
  reveals nothing else. The API image's boot wait holds the program until relaybrain-clockd answers a synchronized
  host observation (a `resolve` and a `begin` checked with the API client's own rules).
- `foundation/postgres/readiness.py`: the default-store conjunction (roles, schema, lifecycle checkpoint, CAS, clock):
  new verdicts `cas`, `role` (another `session_user` or `current_user`, or SQLSTATE 42501), `schema` (42883, 42P01,
  3F000) and `vector_extension` (pgvector below 0.8.0); every reason from one closed set (`REASONS`), documented.
  `runtime_pg.build_native` and `relaybrain-pg-source` pass the configured login and the CAS directory.
- `runtime_pg_lifecycle.py` (behaviour change, the reclassification D1 §3.6 N12 and gap 5 leave to D1-b): a stop whose
  cause is a lost or refused server connection exits 4 (restarted) instead of 3; every other stop stays 3. This also
  applies to the host units on their next deployment: a PostgreSQL restart no longer leaves the singleton failed, and
  a second singleton refused by the login's CONNECTION LIMIT is retried with the manager's backoff.
- `scripts/reboot_drill.py` (new): the reboot drill (root on a disposable rootful Docker host, a dispatcher step):
  `arm`, a host or daemon restart, `verify` (the restart policy with the wrapper's stop exit and an exit-0 canary, the
  boot wait, `/livez`, the forwarded stop, the parked container, the primary and clockd), `clean`. `render` and a
  rootless rehearsal run without root.
- Review round 2: the wrapper resets every signal a program can name (`signal.valid_signals()` minus SIGKILL and
  SIGSTOP) to its default at spawn, so a SIG_IGN inherited by the container reaches no program (positive control with
  SIGALRM and SIGTSTP ignored by the launcher); the empty-disposition test compares only nameable signals (glibc's
  internal 32 and 33, inherited ignored on a CI runner, are not); a stop during the boot wait is tested to end with
  128 + the signal; the drill's `clean` refuses a directory that is not its own and removes only the unit it wrote,
  `arm` refuses an existing clockd unit; the drill property `boot_wait_held` is renamed
  `boot_wait_logged_before_start`; connect-time misconfigurations (wrong password, missing role or database,
  NOLOGIN) are documented as exit 4, restarted every 5 s, not reclassified.
- Tests, red first: tests/test_container_entrypoint.py, tests/test_readiness_reasons.py,
  tests/test_lifecycle_connection_exit.py, tests/test_reboot_drill.py, tests/test_readiness_reasons_live.py (real
  PostgreSQL), tests/test_container_images_live.py (the built images on Docker; RB_TEST_CONTAINER_*_IMAGE);
  scripts/container_mutation_proof.py proves each new guard red alone.

## Unreleased — Solo-Compose clock evidence: the clock-domain check under per-container time namespaces (D1 amendment A1)

Docker Engine 29.5 and later put every container in a private time namespace with zero offsets, so the ratified
condition (b), equal namespace links on both ends, refused every sample from an API container (the rootful drill).
Amendment A1 replaces the inode comparison with a proof of each end's own clock domain.

- `foundation/postgres/clock_domain.py` (new): a process's domain is the host's when its `ns/time` link equals its
  `time_for_children` link and its `timens_offsets` parses, split on whitespace as the kernel prints it, to exactly
  `monotonic 0 0` and `boottime 0 0`; anything else refuses with a named reason.
- `clockd_client.py`: the API proves its own domain at start, before `begin` and after `end` of every sample, and
  requires clockd's own and peer domain results; namespace inodes are no longer compared.
- `clockd.py`: clockd proves its own domain at start and on every `begin` and `end` (`own_domain`), and reads the
  connecting process, bound by its starttime (no later than the accept, in truncated ticks, unchanged after the reads)
  and by `SO_PEERPIDFD` where the kernel has it (`peer_domain`).
- Tests no longer depend on the uid that runs them (CI runs the suite as root, whose uid 0 the client refuses by
  construction): they pin a fixed test uid; one test reads the real SO_PEERCRED and one proves root is refused.
- The rootful drill's scenario c covers the A1 cases with their refusal reasons and records every process's links and
  offsets; c-peer and c-peer-trap go through a raw protocol client that exists only in the test support.

## Unreleased — Solo-Compose clock evidence: relaybrain-clockd and the API's evidence client (D1-a)

The container profile (D1) runs RelayBrain as containers next to a RelayHall compose stack. A container cannot read
the host's clock discipline, the Docker socket or the primary's time namespace, so one host service does.

- `src/relaybrain/clockd.py` (new, entrypoint `relaybrain-clockd`): the host service at the core's PUID:PGID with the
  docker group, an empty capability bounding set and no network (`deployment/clockd/relaybrain-clockd.service`,
  `deployment/clockd/config.clockd.example.json`). It serves the begin/end protocol on a 0600 socket in a 0755
  directory it owns; resolves the one running compose-labelled primary on the installer's network (zero, two, or one
  outside the network refuse); inspects the container fresh on every begin and end, with live `/proc` reads; and
  refuses to start or resolve when its uid is a login account or runs a host process outside the allowed compose
  projects. It refuses root.
- `foundation/postgres/clockd_protocol.py` (new): the wire contract (docs/clockd.md), the trust contract
  docs/clock-collector.md requires for moving observations between processes.
- `foundation/postgres/clockd_client.py` (new): `ClockdEvidence`, the API side: identity resolved and pinned once per
  process; a pair accepted only on (a) SO_PEERCRED uid, (b) equal boot id and time namespaces on every sample, (c)
  fresh, bracketing and equal inspections, (d) the matching receipt, (e) completion inside the 250 ms window. The
  host observation is recomputed from clockd's raw helper samples.
- `foundation/postgres/clock_collector.py`: exactly one of systemd-timesyncd, chrony or chronyd active (aliases once),
  chrony only with `rtcsync`; the unit and invocation bracket the helper; `docker_get` for one fixed local GET.
- `foundation/postgres/supervision.py`: paired mode (one exchange yields host and primary; a valid host next to a
  failed primary counts for the watchdog, so a re-created primary ends the process with exit 4).
- `deployment_config.py` / `runtime_pg_service.py`: the `clock.clockd` block (never mixed with the helper form), and
  the entrypoint branch that resolves through clockd at the warm-up (identity verdicts exit 3, not-yet exits 5).
- Tests, red first: tests/test_clockd.py, tests/test_clockd_client.py, tests/test_clock_daemons.py,
  tests/test_clockd_profile.py, and the rootful drill tests/test_clockd_rootful_live.py (RB_TEST_CLOCKD_ROOTFUL=1;
  root on a disposable rootful Docker host). scripts/clockd_mutation_proof.py proves each guard red alone.

## Unreleased — the note neighbourhood read (notes design v1.2 section 6, slice D-3)

`POST /knowledge/notes/neighbourhood` on the native source: for one start note the caller may get, the notes linked to
it and from it, to depth 1 or 2, one page of at most 24 at a time, and the start note's Report and Task links
(`src/relaybrain/foundation/postgres/neighbourhood.py`; route and release in `native.py`).

- The start note passes the get arms (current head, active Compartment of the caller's scope, the filter, the CAS
  bytes) and must be a note in the Compartment the request names; otherwise the get refusal, byte for byte.
- The walk is one statement over `rb_notes.links` joined to the heads and Compartments under the caller's read scope:
  every step lands only on a readable note (not tombstoned, active Compartment of the scope, the caller's filter), so a
  hidden note is never returned and never traversed; a link counts only from a readable note's CURRENT version (a
  retired note's links stop counting; an erased note has none).
- Undeclared categories: 0017 accepts any note type matching its pattern, but the source declares six note
  categories, and the core refuses a whole page that releases a category it does not know. A filter that names no
  category is therefore narrowed to the source's declared categories, for the start note and every step of the walk:
  a note of an undeclared type is answered as one the caller cannot read (round 2 of the review).
- The page cap (24, plus one lookahead row) and the order (depth, then ref in "C" order) apply after the filter;
  `truncated` is true only when another readable note exists; the `after` cursor names the last released node. No
  count of anything omitted.
- Release: `final_access.finalize` re-reads every released head (the start note and the page) under current authority
  and refuses the whole answer on any change; the read is audited as tool `get` with the released refs in element 17
  (at most 25). The request fingerprint has its own domain (`access_encoding.neighbourhood_fingerprint`), and the
  result fingerprint knows the outcome `neighbourhood`. No access-audit change; 0003 is untouched.
- Capability mode (the production path) calls two functions of the PROPOSED migration
  `docs/proposals/0020-note-neighbourhood/` (`rb_notes.neighbourhood`, `rb_notes.note_references`: the same statements,
  pinned equal by `tests/test_note_neighbourhood.py`), owned by `relaybrain_lexical_owner` with SELECT on six link
  columns only. **The migration goes to the owner as its own ruling before it merges (E454)**; it is not registered and
  its number is not reserved. Until it is registered, a capability-mode source answers the read `503 unavailable`.
- The DEV gateway template gains the exact `location = /knowledge/notes/neighbourhood` (POST only); the candidate
  manifest is re-derived.
- Proofs: `tests/test_note_neighbourhood_live.py` (real PostgreSQL 16, both modes; the outside-anchor drill shows the
  answer is the same bytes before and after a hidden neighbourhood is added: other Compartments, a disabled
  Compartment, retired, erased, excluded kind, an earlier version's link, a note behind a hidden one),
  `tests/test_note_neighbourhood.py` (request, fingerprints, release audit, route), and
  `scripts/neighbourhood_mutation_proof.py` (24 mutants, among them the scope join removed and the cap moved before the
  filter).

## Unreleased — default store N3, the rest: the model as configuration and the runtime parity harness

N3a (the adapter, the re-embedding of generations, the flip) shipped before. This part adds the design's runtime choice
(section 6.2 (b), [C3]) as configuration and the harness that produces the parity and CPU latency evidence (6.2 (c)).
No migration, no new dependency, no weights, no pin with real values, no change to routing.

- `foundation/embedding_models.py` (new): the two model profiles (`embeddinggemma2-768`, `bge-m3`), the operator's
  runtime pin (`parse_pin`/`load_pin`: runtime, version, image digest, weights by https source and sha256, format, dtype,
  licence terms), `config_from_pin` (the runtime, its version, dtype and image digest are the configuration's
  `provider_id`; the weights digest its `model_revision`: every pin field that can change a vector is in the fingerprint),
  `verify_weights` (the air-gap import check) and `select_default`, the [C3] rule: EmbeddingGemma 2 only if MM-4 slice 2
  held, a pin serves it and a verified parity report over that pin's configuration passes; else bge-m3; S3 stays pending.
- `foundation/embedder_parity.py` (new): eval set and reference parsing (fp16 refused), parity figures (cosine, top-k
  agreement), query latency at concurrency 1/2/4/10, a report bound to the configuration's fingerprint with a digest;
  `verify_report` recomputes digest and verdict and refuses thresholds below the floor (0.99 / 0.995 / 0.9) and a report
  without a CPU figure. Only an Embedder built by `Embedder.for_registered` is measured (drill F11).
- `scripts/measure_embedder_parity.py` (new): registers the pin's configuration in a disposable PostgreSQL and measures a
  running https runtime; `--approve-egress` required. `scripts/embedder_reference_vectors.py` (new): the reference vectors
  with sentence-transformers (fp32 or bf16, offline, not a RelayBrain dependency).
- `Embedder.templates` (read-only property) for the harness; nothing else in the adapter changed.
- Tests: `test_embedding_models`, `test_embedder_parity`, `test_embedder_parity_live`, `test_model_switch_live` (new);
  `scripts/embedding_models_mutation_proof.py` (new, not run by CI, like the other mutation proofs).
- Review round 1 hardening of the parity floor: a passing report needs k >= 10 over more documents than k, at least 100
  queries and 1,000 documents, figures of that eval set, and every latency level (1/2/4/10); a report that fails only on
  the mean cosine fails (new test and mutant R3). The harness exits 2 for every refusal before a call (PinInvalid,
  Invalid, ParityError). parse_pin bounds the runtime version and the provider_id it yields (over 128 characters is
  PinInvalid). A zero reference vector is refused when the reference is read. The floor values 0.99 / 0.995 / 0.9 are
  unchanged.
- Planes: this is RelayBrain's store internals and an operator's host script; there is no dashboard, MCP, CLI or REST
  surface for it in RelayHall (the admin pages are N7), so no plane carries it yet.

## Unreleased — 0018 re-cut on top of 0017_notes (owner ruling E584)

N5 (connectors, parser and chunker, `lexical_chunks`; reviewed under E573) was cut before 0017_notes was registered. It
is merged into the served notes line (merge commit, both lines' reviewed commits keep their shas), and migration 0018 is
re-cut as the migration after 17:

- `rb_erasure.affected_tables` in 0018 is the list 0017_notes left (0014's seven tables and `rb_notes.links`,
  `rb_notes.notes`, in 0017's order) with `rb_lexical.lexical_chunks` after it: ten tables. 0017's `rb_erasure.path()`
  reports it to the executor, so the mechanism stays 0017's. Nothing else in 0018 changed (the comment above the list
  names the two note tables). 0018 sha256 9b1da4c8... -> e23eaa2c...; schema snapshot 18 re-derived on top of 17.
- The executor (`erasure.py`) knows a third path: 0017's steps with `CHUNKS_AFFECTED_TABLES` (0017's tables + the chunk
  keyword rows). The owner's own read of `rb_erasure.affected_tables()` before compaction (N5) must equal the path's
  tables, or nothing is rewritten.
- The notes suites now run with 0018 on top (the runner applies 17 and 18; a mutant of 0017 is applied alone). One
  observable difference: an update of an erased note's head is refused first by 0018's `rb_erasure.erased_head_guard`
  (23514, "an erased reference is never published again"), because it fires before 0017's note door; 0017's own refusal
  (55000) is shown with that one trigger disabled in a rolled-back transaction. A note row update is still 55000.
- New proofs: the database's path at 18 is read off the registered 0017 file plus the chunk keyword rows
  (`test_ingest_live`), with SQL mutants S8 (the note tables dropped from 0018's list) and S9 (the chunk keyword rows
  dropped); executor mutants P7 (the owner's list check) and P8 (the 0018 path) in the notes proof.
- Unchanged byte for byte: 0014_erasure.sql, 0017_notes.sql, provision-notes.sql, docs/erasure.md.
- The content directory preflight (E584): `deployment/content-store/preflight_content_dir.py --pipeline DIR --catch-up
  DIR --erasure DIR [-- COMMAND]` refuses (exit 1, and starts no command) unless the ingest pipeline, the re-embedding
  catch-up and the erasure clean-up resolve to the same content directory (realpath; every path an existing
  directory). The units that start the three (N6) run it before each start (docs/ingest-pipeline.md).
  `tests/test_preflight_content_dir.py` holds a negative control for each of the three diverging.

## Unreleased — the notes line carries N3a (merge of the embedder adapter and re-embedding into 0017_notes)

The notes line (0017_notes, slice D-1) was cut before N3a. It now merges the N3a head (the embedder adapter, the
re-embedding of generations and the flip/write lock fix) as a merge commit, so the reviewed commits of both lines keep
their shas and a deploy of the notes line no longer takes N3a away. Only this file conflicted (both lines added a
section here; both are kept in full below). N3a adds no migration; no SQL, provisioning or snapshot file changes.

- Where the two meet, `tests/test_notes_reembedding_live.py` (new, real PostgreSQL 16): the catch-up of an
  operator-created generation embeds a note's chunks like any document's (the 0017 door guards heads, revisions,
  outbox rows and the note tables, not `rb_model`); after the flip, a retired note keeps the rollback refused (the
  verifier's tombstone rule) and so does its erasure while open; the erasure on the path the database reports removes
  the note's chunks, projections, artifacts and the catch-up's vector blob files from both generations, the documents
  keep theirs, and the rollback is then verified. Red controls: the erasure's projection and chunk deletes limited to
  the active generation, and the executor running the 0014 step order.

## Unreleased — native note storage: proposal 0017_notes, one write door, the shared area, erasure of notes (notes design v1.2, slice D-1)

The ratified notes, MOCs and documents design (v1.2) builds notes into the default PostgreSQL store. Slice D-1 is the
storage under the Governor's native target (D-2): the tables, the one write door enforced by the store, the shared
area and the erasure of notes. The migration extends the ratified 0014 erasure path, so it is a PROPOSAL for its own
owner ruling: not registered, applied only to disposable databases by the tests.

- **Registered (owner ruling E570):** `0017_notes` is now migration 17 at exactly the ruled bytes. `git mv` moved
  `0017_notes.sql` into `foundation/postgres/sql/` and `provision-notes.sql` into `deployment/target-roles/` (content
  unchanged; sha256 6b761344, f371aa1a; the review record `docs/proposals/0017-notes/README.md`, a881a3c7, stays).
  `migrations.REGISTRY`, `sql/registry.json` and `sql/schema-snapshots.json` (derived by
  `scripts/write_schema_snapshots.py`) gain version 17; `migrations.RESERVED` is empty again. The store-roles census
  classifies `rb_notes.notes` and `rb_notes.links` (no store login holds a privilege on them). `migration_equality`'s
  reverse export leaves base compartments (`rb:shared`) out, as no legacy export has one. `tests/test_notes_live.py`
  now builds through 0016, creates its corpus, and lets the runner apply 17 (a mutant of one guard is applied as plain
  SQL). Nothing is deployed by this change.
- **The erasure mutation proof builds from the functions the database runs.** 0017 replaces `rb_erasure.run_step`,
  `close` and `deletes_xid`, so six X mutants (X5, X8, X9, X10, X13, X21) had been installing 0014's older
  definitions and going red for that reason. `scripts/sql_mutant.py` now finds each X anchor among the latest
  registered definition of every function (`mutate_latest`), refuses a source that a later registered migration
  replaced (`require_latest`; also on the V, S, rollback-verifier and vector mutants), and the proof reports each
  mutant's source file and the failure line of every expected red test. X10's anchor follows 0017's head step.
  `tests/test_sql_mutant.py` (pure) holds the rule for every SQL mutant and refuses a synthetic later replacement.
- `docs/proposals/0017-notes/` (new): `0017_notes.sql` adds `rb_notes.notes` and `rb_notes.links`; a door trigger on
  `rb_publication.heads`, `rb_content.revisions` and both note tables lets only `relaybrain_governor` write a note
  head (ref `note/` or category `relaybrain:note-`), a note's revision or a note row, and refuses that role every
  other head and revision, non-`notes/` outbox rows, a malformed note head, a move between compartments, an identity
  change and any write to an erased note; the table owner writes only inside the erasure path for its reference. A deferred agreement check keeps a note head and its row consistent; links are
  written with their note's current version, at most 200 per version, never while an erasure is open. One fixed base
  compartment `rb:shared` per deployment (made for existing and new deployments; it never changes and takes no
  grant). The erasure path gains a step `notes` before `revisions` (link rows deleted, the note row redacted to ref,
  compartment and tombstone) and the head step sets a note head's category to `relaybrain:note-erased`, by
  redefining seven 0014 functions in the database (0014's file is untouched);
  `rb_erasure.path()` reports the step order and the tables to compact. `provision-notes.sql` creates the governor
  login with the grants of design section 4.2 and gives the erasure login EXECUTE on `rb_erasure.path()`.
  `README.md` beside them is the review record.
- `foundation/postgres/migrations.py`: `RESERVED = {17: "0017_notes.sql"}`; the runner still knows only `REGISTRY`.
- `foundation/postgres/notes.py` (new): store-chosen random refs (`note/` + 128 random bits), the six note types and
  their categories. `runtime_pg.build_native`: the native source declares the six note categories after the
  configured ones; the deployment configs and the core's Service descriptor (`knowledgeSource.categories`) are not
  changed here — the six categories are added there at the D-2 deploy.
- `foundation/postgres/erasure.py`: the executor runs the step order and compacts the tables the database reports
  through `rb_erasure.path()` when it has one (0014 alone: unchanged); any other path is refused.
- Tests, red first: `tests/test_notes.py` (pure) and live `tests/test_notes_live.py` (real PostgreSQL 16); the erasure
  drill now covers a note with links of every kind. `scripts/notes_mutation_proof.py` removes each guard and
  requires its test red.
- Planes (E537): no user-facing function in this slice. The write door is reached through the Governor (D-2: REST,
  MCP, CLI, dashboard), the neighbourhood read through D-3 and erasure filing through D-4 (E551).
- Not in this slice: making `rb:shared` readable by every admitted principal (the read scope, `rb_access.native_scope`
  and `authority.RESOLVE_SQL`, with D-2/D-3, before any note can be written there) and the `rb_governor` schema (D-2).

## Unreleased — Default store N5: Reports and Tasks connectors; parser and chunker; `lexical_chunks` (design 8.2, 8.3, 13)

The design's N5 row: the built-in sources, the parser and chunker, the chunk keyword rows, on the S2 publication path,
with the S2 tests first (crash/replay, 100 duplicates, erasure) on real PostgreSQL (docs/ingest-pipeline.md). Migration
0018 (`rb_lexical.lexical_chunks`, its bound search, the writer's Compartment lookup, the erasure path's table list) and a
provisioning file (`provision-ingest.sql`). Version 17 is reserved for the notes migration (NM D-1,
`migrations.RESERVED`): the runner accepts a gap only at a reserved version, and refuses a base whose ledger misses
a version that has since been registered. No new dependency.

Review round 1 repairs: `project` locks the generation pointer again in the current (sub)transaction and reads the
targets under that lock, so a savepoint rollback or a hand-built token gains nothing (B1); the ingest worker scrubs
orphaned CAS files (a process killed inside its write) under the per-digest lock on every cycle, proven by a SIGKILL
drill (B2); 0018's `rb_erasure.erased_head_guard` refuses any update of an erased head (binding every role while enabled; the
table owner can disable it and a superuser can bypass it with session_replication_role=replica, as for 0014's guards),
and 0018 refuses to apply while an erasure request is open.

E558 repair round 1: the scrub checks committed rows in batches before it locks or counts anything, so orphans are
reached however many committed files sort before them; temporary files are removed only after a day. Vector blobs: the
blob write takes the per-digest erasure lock to its COMMIT, a failed write discards the blobs it created, and the
pipeline stores them in the CAS root, where the erasure executor and the scrub act.

E558 repair round 2: one CAS-rooted vector-blob store, `reembedding.CasBlobs` (a `DirectoryBlobs` over a CasWriter's
root), is the only store the catch-up (`Reembedding`) and the pipeline accept, so a catch-up can no longer write blobs an
erasure would leave behind. The scrub lists the root before its transaction opens (`CasWriter.scan`), skips a file that
vanishes while listed, and re-checks a row committed after its batch read under the lock (now pinned by tests). The ingest login now reads the head's title, tombstoned, compartment_id, kind,
category and byte_length (provision-ingest.sql).

- `foundation/parser.py`, `foundation/chunker.py` (new, pure): `relaybrain-text/1` (UTF-8 markdown or plain text within
  the head cap, refused by name otherwise) and `relaybrain-chunker/1` (heading-led blocks packed to 1,200 bytes, nothing
  above 2,000, byte offsets into the original, content and context hashes).
- `foundation/blobstore.py` (new): the store's CAS writer, under the erasure path's per-digest lock.
- `foundation/postgres/publication.py` (new): `publish` / `tombstone` (one write transaction: the job's fence, the
  pointer lock and this transaction's write targets, the head row, the CAS file and commitment, head, revision, keyword
  rows, chunk rows and projections for every target) and `Pipeline` (plan with a transaction, embed with none open,
  write; planned again when the targets changed).
- `connectors/relayhall.py` (new): Reports and Tasks of a RelayHall core, KF-B3's polling and fail-closed rules and
  MM-7's paged Tasks sweep, under the connector's own credential; `ingest.py` (new): the worker (poll, enqueue once,
  claim its own deployment's jobs, publish under the fence).
- `jobs.enqueue_once`, `jobs.claim(kind_prefix=)`; `chunks.stage(allow_active=)`; the keyword driver also searches the
  chunk rows; the erasure executor compacts the tables the database lists.
- Planes: none of the four RelayHall planes changes. The connectors read the core's existing REST surface (`GET
  /reports`, `GET /tasks`) under a read credential; what they ingest is served through the existing knowledge search
  and get contract. No new user-facing function, so no dashboard, MCP, CLI or OpenAPI change and no parity test.

## Unreleased — Default store N3a: the head lock is enforced at the write (review probe P1)

`write_targets` returns a `WriteTargets` token bound to the transaction (its xid8, under the pointer `FOR SHARE` lock),
and `project` refuses a missing token or one read in another transaction (`TargetsNotHeld`) and a generation the token
does not name with the same identity (`NotAWriteTarget`), before any write. A write that planned and embedded with no
transaction open (design 8.3) can no longer land only in a generation a flip retired meanwhile. Live tests for the review's
probe P1 (red on the previous head), the `LockNotAvailable` refusals of flip and rollback, a rollback against an open
write; mutants R30-R33.

## Unreleased — Default store N3a: the flip waits for the write transactions of the pipeline (the head lock)

The review of N3a found a lock race: `write_targets` read the generation pointer without a lock, so an alias flip could
commit while a write transaction that had read the old targets was still open, and that write then landed only in the
generation the flip had just retired. `write_targets` now takes the pointer row `FOR SHARE` in its own statement and reads
the targets in a second one; the lock holds to the write's commit. The flip already takes the row `FOR UPDATE` first, so it
waits for the write and its coverage check counts it (or it is refused `LockNotAvailable`, pointer unchanged), and a write
that comes during a flip reads the targets the flip committed. No migration, no grant change, no new dependency.

- Locking order: `docs/embedder-adapter.md` ("Locking order").
- Proof: two live tests in `tests/test_reembedding_live.py` (red on the previous head), and three mutants in
  `scripts/embedder_mutation_proof.py` (R27 no share lock, R28 the lock folded into the targets statement, R29 the flip
  without its row lock).

## Unreleased — Default store N3a: the embedder adapter and re-embedding of generations (design 6.1, 6.3)

The part of N3 the ratified design fully specifies. No migration, no new dependency, no model, weights or runtime; nothing is
wired into the native Source or the Governor (docs/embedder-adapter.md).

- `foundation/embedder.py` (new): the one embedder adapter, an OpenAI-compatible `/embeddings` client on the standard
  library. `Embedder.for_registered` builds it from a registered provider configuration only (drill F11: an unknown digest, a
  row that is not its own digest or fingerprint, a disabled egress policy or activation each refuse before any socket). https
  only (certificate and host name verified against the operator CA, no redirect followed, a plain server never contacted),
  the credential a `secret-ref:` resolved at call time and never in an exception, the task-prefix templates applied
  (`InputTemplates`; EmbeddingGemma 2 and bge-m3 presets) with the template version derived from their text and recorded as
  the fingerprint's `input_template_version`, the dimension checked, normalisation as configured, a named error per failure
  class carrying the fingerprint and a fixed reason code, bounded retry for the retryable classes only, and an explicit
  probe that needs the exact destination and cost disclosure.
- `foundation/postgres/reembedding.py` (new): `begin` (the only caller of `generations.create`; an `OperatorAct` carrying
  the provider's exact disclosure), `write_targets` and `project` (the dual-write hook), `Reembedding.run` (catch-up: chunk
  rows copied for current revisions when the chunker is unchanged, bounded batches, one transaction per batch, resumable from
  the tables, one session-lock holder per generation, unchanged vectors without a provider call), `flip` (coverage, index,
  status edges and the pointer in one transaction) and `rollback` (through the verifier of 0015, which shipped at this base).
- Tests: `tests/test_embedder.py` (stub https server and a CA the test creates), `tests/test_reembedding.py`,
  `tests/test_reembedding_live.py` (real PostgreSQL, including a SIGKILLed catch-up and a flip under concurrent readers);
  `scripts/embedder_mutation_proof.py` (the eleven identity fields one at a time, the https and registration rules, the
  operator-only rule and every guard of the catch-up and the flip).

## Unreleased — PG source: startup rides out transients; exit 3 only for verdicts, exit 5 restarts (K1 F-DEV46-1, review B1)

K1 DEV (25 Oct 2026, F-DEV46-1): the source's one startup readiness check lost a 25 ms lock race against a
lifecycle apply and exited 3, which systemd never restarts. The round-1 review of the repair then saw the soak's
restart overlap end the same way on another transient: ONE warm-up clock sample decided, and a `ClockUnavailable`
there (a sample past its 250 ms TTL under load) refused with exit 3.

- `readiness.py`: a read that times out on the deployment row lock is read again inside the check's 250 ms budget;
  every answer is a `Verdict` naming its reason (verdicts: no_deployment, not_initialized, denied, expired, closed,
  error; transients: lock_timeout, statement_timeout, pool_timeout, connection, slow, clock_evidence, busy).
  `/healthz` answers 503 with the reason. Every `OperationalError` subclass without a SQLSTATE is a lost connection
  (review N3); the pool's `PoolTimeout`/`TooManyRequests` are `pool_timeout`, `PoolClosed` is `closed`.
- `runtime_pg_service.py`: startup re-checks a transient readiness answer, re-samples a warm-up `ClockUnavailable`
  and waits for clock evidence, each within `ready_wait`. A verdict exits 3 at once (the N3 expired checkpoint, an
  identity or configuration refusal); a start that met only transients until `ready_wait` ran out exits **5**
  (`StartupNotReady`, one journal line `refused to start: not ready within ready_wait: ...; exiting with code 5 so
  that the service manager restarts it`), which `Restart=on-failure` restarts (`RestartPreventExitStatus=3` only,
  unchanged). docs/pg-deployment.md: readback keys N3 on exit 3 AND the reason `(expired)`.
- `scripts/pg_resilience_soak.py`: the E473(2) soak (real units, pgbench load, cancels, a COMMIT cancel,
  terminations, an idle-in-transaction end, a lifecycle apply held across a source restart).
- Tests, red first: `tests/test_postgres_readiness.py`, `tests/test_pg_service.py`, and live
  `tests/test_startup_readiness_live.py` (a held deployment row at start, at the restart after exit 4 and under
  `/healthz`; a clock helper failing the real way at start, at the restart after exit 4 and for the whole
  `ready_wait`). `scripts/startup_readiness_mutation_proof.py` proves each guard red, the live ones alone.

## Unreleased — PG source: the clock-association connection recovers; exit 4 when evidence is lost (K1 F-PROD-5)

K1 PROD attempt 5 (24 Oct 2026) passed every install phase, then readback found the PG source answering 503
`ready=false` for good. Readiness needs the clock `DisciplineMonitor`, which `ClockSupervisor._primary_loop` feeds over
ONE association connection that the entrypoint opened once. Under host load, statement timeouts hit the association
query, a COMMIT on that connection was cancelled, the aborted transaction stayed open, and 60 s later the server
ended the session (`terminating connection due to idle-in-transaction timeout`). Nothing rolled it back or re-opened
it; every later sample failed while the process stayed active, with no restart and no log line.

- `foundation/postgres/association.py` (new): `AssociationLink` owns the association connection and keeps it only
  while it is proven usable: open, IDLE in libpq AND outside any psycopg transaction block (the driver's nesting
  counter is 0), and after a failed sample also answering a probe in a fresh `transaction()` block (`SELECT 1`
  under `SET LOCAL statement_timeout`). Anything else (closed, broken, INTRANS, INERROR, ACTIVE, UNKNOWN, a
  non-zero counter, a failed probe) is closed and dropped, never rolled back in place, so no transaction is held
  between samples. Review round 1 (B1): a cancel that lands on BEGIN leaves psycopg's counter at 1 while libpq reads
  IDLE; the round-1 settle trusted IDLE, and every later sample failed client-side (AssertionError) until the
  deadline exited the process. A dropped session is re-opened with the same conninfo after `DROP_BACKOFF` (0, 0,
  0.1, 0.25, then 0.5 s per drop since the last successful sample); failed re-open attempts back off by `BACKOFF`
  (0, 0.1, 0.25, 0.5, 1, 2, 4, 5 s).
  `read_pins` records the first session's identity (login and effective role, application_name, server address,
  port and postmaster start, TLS and its version, and the session values of search_path, the statement, lock,
  idle-in-transaction and idle-session timeouts and the transaction defaults); a re-opened session must match it
  exactly, or it is closed unused and refused (fail closed).
- `supervision.py`: with a link, the primary loop takes the connection from it and settles it after every sample. A
  watchdog thread ends the supervisor when no association completed for `EVIDENCE_DEADLINE` = 90 s while one was
  wanted (the longest server-side end of a stuck session in the production postgresql.conf is the 60 s
  idle-in-transaction timeout, so in-process recovery always runs first); a changed pin ends it at once. Missing host
  evidence and `pause()` do not count. One log line starts a run of failed samples, one marks each further error
  type the first time it appears in that run, and one ends it; the deadline's reason names the last error type.
- `runtime_pg_service.py`: the Service opens the association through the link (a session of another login or
  application refuses startup) and checks the pinned incarnation against the receipt. When the supervisor ends, one
  stderr line names it, uvicorn's `Server.should_exit` stops the server (`serve` keeps the Server it builds with the
  same keywords as `uvicorn.run`), and `main` exits **4**; a shutdown longer than 15 s exits 4 at once. The units'
  `Restart=on-failure` restarts on 4 (`RestartPreventExitStatus=3` only, unchanged), so the loss is visible in
  `NRestarts`. docs/pg-deployment.md: after an outage that staled the lifecycle snapshot the restart refuses with
  exit 3 and stays failed until an operator restarts it by hand once the lifecycle is fresh.
- `deployment_config.py`: the association conninfo adds `keepalives`, `keepalives_idle=10`,
  `keepalives_interval=5`, `keepalives_count=3` and `tcp_user_timeout=30000`, so a half-open server ends the
  blocked sample in process (about 40 s) instead of at the 90 s deadline; the pools keep the plain conninfo.
- Tests, red first (against f2e8bc44, and the round-2 cases against 5b35e4a9): `tests/test_association_link.py`
  (the state machine over `tests/support/psycopg_fake.py`, a psycopg 3.3.6 stand-in that models the nesting
  counter, pinned to traces real psycopg produced on PostgreSQL 16.15), new supervisor and service cases, and
  `tests/test_association_recovery_live.py`: the real entrypoint as its own process against a store built the
  operator's way, under CPU load: terminate the association backend; cancel its statement inside and outside a
  transaction block; hold it idle in a transaction until the server ends it; answer a sample's BEGIN, and its
  COMMIT, with a real server QueryCanceled (each recovers in process, no exit); freeze the server for 25 s (no
  exit); compare the stand-in with real psycopg; refuse every re-open (exit 4 after the deadline, a restart is
  ready); change a pin (exit 4 at once); `RB_TEST_ASSOC_STORM=<s>` adds a storm of cancels and terminates.
  `RB_TEST_ASSOC_PROD=1` runs it against the K1 PROD postgresql.conf and pg_hba.conf over TLS with the production
  deadline. `scripts/association_recovery_mutation_proof.py` proves each guard red alone, the round-1
  IDLE-trusting settle among them (also red on the BEGIN drill run alone).

## Unreleased — fast CI: the suite is sharded to fit the runner's job lifetime (run 6520)

Fast CI run 6520 (job 18235, f3bb2a13) failed with no test failure. The runner gives every job a fixed lifetime of
899 s, whatever `timeout-minutes` says: the job container's entrypoint is `/bin/sleep 899`, and the runner's own
deadline also ends the job's log and status reporting. A job still running then logs nothing more, and the forge
marks it failed about ten minutes later. The last line came at 04:26:17 (the 132 dots before test 133, which
completes a line with its own expected stderr), the deadline was at about 04:36:40 and the failure at 04:49:38. Run
6504 ended the same way under the old 15-minute budget, so raising `timeout-minutes` to 45 could not help. No test
hangs: the CI-equivalent run with stdin from an open pipe that never closes, no TTY and the live services finished
908 tests in 312 s on the lane host. The suite no longer fits in 899 s on the shared runner (more than 11 min for
the suite there, plus about 3 min of install).

- `scripts/ci_test_shard.py --shard i --of n` runs one shard. Every test the loader discovers, including a module
  that fails to import, belongs to exactly one shard. Its shard depends only on its module name, so a module runs
  whole, with its fixtures, in discovery order. Measured module weights only balance the shards (lane host: about
  118 / 88 / 88 s). Each test's start line is written with its newline BEFORE the test runs, because the CI log is
  line based. A per-test faulthandler watchdog (300 s) dumps every thread's stack and fails nothing.
- `.gitea/workflows/ci.yml`: a `shard: [1, 2, 3]` matrix (fail-fast off). Every job runs every step, with its own
  PostgreSQL and Qdrant services. The suite step runs from `< /dev/null`. `timeout-minutes` is 14, inside the runner's
  lifetime, so an overrun is cancelled and reported by the job itself. No step or test is removed or weakened.
- The ten `subprocess` calls in the tests now pass `stdin=subprocess.DEVNULL` and `timeout=300`.
- `tests/test_ci_shards.py` (red first against f3bb2a13) proves:
  - the partition for 1..4 shards, and that no module straddles two shards;
  - that a broken module still runs in exactly one shard;
  - the start-line order and the watchdog;
  - that the workflow runs every shard from closed stdin, and that no budget exceeds 899 s;
  - a census: every test subprocess call closes stdin and has a timeout.

## Unreleased — default store: production readiness after DEV stage 2 (transient lifecycle retry, CI budget, categories)

DEV stage 2 passed on DEV with two findings that gate production, plus three review and documentation items. The
ratified 0014 files and every registered migration are byte-identical; nothing here deletes data.

- **F-2, a transient database error no longer becomes a durable denial.** The PG lifecycle consumer
  (`SerialLifecycleConsumer._apply_bounded`, used by `CapabilityLifecycleConsumer`) runs each apply attempt in its
  own transaction and retries ONLY SQLSTATE 55P03 (lock_not_available), 57014 (query_canceled), 40001
  (serialization_failure) and 40P01 (deadlock_detected): the failed attempt is rolled back and the connection must be
  idle again, then the same verified snapshot is retried after 0.2, 0.5, 1 and 2 s (at most four retries), and only
  while the pause plus `measured_apply_seconds` ends before `exp - skew - margin` (never towards or past `exp`). Each
  retry is one warning naming the SQLSTATE and the attempt, never the payload. Every other error, a transient one that
  outlasts the retries, or one with no time left denies exactly as before. `tests/test_lifecycle_retry.py` (pure, 9)
  and `tests/test_lifecycle_retry_live.py` (live, 7: a real lock held across lock_timeout, a real statement timeout,
  40001/40P01 raised after the whole apply was written, persistent, non-transient and margin cases);
  `scripts/lifecycle_retry_mutation_proof.py` (R1 retry everything, R2 retry forever, R3 retry past the margin, R4 no
  rollback between attempts: each red).
- **F-1, the fast CI job budget.** `timeout-minutes` 15 -> 45, with the measured basis in the workflow (run 6501: about
  11 min for 862 tests; run 6504: 5 min 29 s install and cancelled after 17 min 50 s in the suite on the loaded shared
  runner). Every step is kept unchanged; the live module list in the comment names the new module.
- **The fixture-ledger relkind guard** (`migration_runner.py`, `kind != "r"`): a live test with a VIEW
  `public.rb_fixture_migrations` of exactly the registry's rows (refused by name, left untouched) and mutant MX1 in
  `scripts/migration_runner_mutation_proof.py` (24 control tests).
- **Categories (N1 finding 6, S5).** `scripts/validate_dev_pg_candidate.py --source-config <file>` requires the PG API
  config's `categories` to equal the existing source config's exactly and names the missing and extra entries; it is
  required with `--estate`. docs/dev-pg-candidate.md S5 says where the list comes from (DEV: the DEV source's config;
  PROD: the PROD source's config, at install time, never from Git). candidate-manifest.json refrozen.
- **Stage documents.** docs/dev-pg-candidate.md S1a step 4 edits only the `image:` line of the LIVE compose (the
  template leaves the network gateway to Docker; instantiating it over a live estate that pins the gateway would be a
  second change); docs/store-capabilities-stage.md records `status` (its `fixture_ledger`) from the candidate runner,
  because the served previous sha prints no such key.

## Unreleased — default store: the three DEV stage stops (image, fixture ledger, 13-key lifecycle projection)

The DEV stage of 23-24 Oct stopped before any database write, on three findings; this closes them. The ratified 0014
files and every registered migration are byte-identical.

- **S-A, the DEV server image.** `deployment/dev-pg/compose.dev-pg.yml` pins `pgvector/pgvector:0.8.7-pg16` (local id
  `f1447071…`, the config digest of its `linux/amd64` image; repository digest `7b822b0a…`) instead of `postgres:16`
  (`80f4c7a5…`), which ships no pgvector. Both are PostgreSQL 16.15 (`pg_control` 1300, catalog 202307071), so the
  data directory needs no `pg_upgrade`; they differ in glibc (2.41 vs 2.36), so the written act repairs the libc
  collation versions (REINDEX, then REFRESH COLLATION VERSION). `scripts/validate_dev_pg_candidate.py` knows both
  images with their facts (`KNOWN_IMAGES`) and refuses an image without pgvector for a store whose registered version
  is 13 or above (tests and a control at 12). docs/dev-pg-candidate.md S1 and the new S1a: the DEV image act
  (digest-pinned pull, recreate only the PostgreSQL container keeping the data directory, the container pin
  re-taken, the validator) and its reverse; candidate-manifest.json refrozen.
- **S-B, the September fixture ledger.** `relaybrain-pg-migrate adopt` recognises `public.rb_fixture_migrations`
  only when it is the runner's own plain table with exactly `version integer, sha256 text` and its rows are exactly
  registered migrations 1..N at the registry's sha256, and then retires it in the adopting transaction (renamed to
  `rb_fixture_migrations_retired_<UTC>`, moved into `rb_migrations`; never dropped, no row deleted). Any other shape
  refuses by name and leaves it untouched; a later failure of the schema check rolls the retirement back. Seven live
  tests and eight new mutants in `scripts/migration_runner_mutation_proof.py` (one per guard).
- **S-C, owner ruling E438(4).** The PG lifecycle consumer passes `rb_authority.lifecycle_apply` only the 13 keys
  0005 admits, projected after `verify_snapshot` verified the whole signed snapshot; `shared_writers` and any other
  key stay relay-side. `tests/test_lifecycle_projection_live.py` applies a real signed 14-key snapshot with the
  deployment left undenied; `scripts/lifecycle_projection_mutation_proof.py` (two mutants) requires it red without
  the projection.
- **Stage documents** (review round 2 corrections): docs/store-capabilities-stage.md is written for DEV's real base
  (unledgered at 8: pgvector, `adopt --through 8`, `provision.sql`, one `upgrade` 9..16); its reverse redeploys the
  previous sha BEFORE the restore, sets the staged database aside by RENAME and restores the pre-stage dump into an
  empty database with `pg_restore --create --exit-on-error`. `provision-store-capabilities.sql` is one `BEGIN ...
  COMMIT`. The smoke's executor census covers every non-superuser role (a live negative control with a role outside
  the `relaybrain_` prefix, which the previous census missed).

## Unreleased — default store: review round 2 of the 0014 registration, the verifier and the bound vector search

- **The verifier's guards, conjunct by conjunct** (tests and mutants only; the ratified 0014 files and 0015/0016 are
  byte-identical). `tests/test_rollback_verifier_live.py` (21 tests) adds: in ONE transaction as the ingest worker
  that verified P (targeting T), moving the pointer to another retired generation Y and Y to active is refused
  (mutant G3b drops the activation guard's `v.generation_id=NEW.id`); in ONE transaction that verified P, another
  preparation's flag is refused (X2 drops `v.preparation_id=OLD.id`); the flag together with a change of another
  column is refused (X1 drops "every other column unchanged"); R8 refuses a CHUNK-only row of a tombstoned reference
  in the target (X5 drops R8's chunk branch). `scripts/rollback_verifier_mutation_proof.py` (18 mutants) requires
  these four to be red on their own test and on no other. docs/rollback-verifier.md states who stands outside the
  guards (the table owner and a superuser can write the journal directly) and the remaining concurrency test.
- **`relaybrain_vector_owner` narrowed to column grants**: `provision-store-capabilities.sql` revokes every right
  of the owner on the seven tables the bound search reads, then grants exactly the columns its statements read
  (native logins 3, heads 8, Compartments 3, revisions 5, projections 4, the pointer 2, generations 5). A live test
  reads the owner's privileges from the catalog (no table-level SELECT, no other relation) and revokes each column
  alone in a rolled-back transaction: the search is refused on both paths.
- **`VectorDriver` direct mode only by name**: `direct=True` with no chain; neither, or both, is refused at
  construction and at every search (the erasure drill and `scripts/measure_vector_paths.py` pass `direct=True`).
- **The search's transaction-local settings** (planner pins, HNSW settings via `set_config(..., true)`) are
  documented for N3 in docs/vector-projections.md and pinned by a live test: they hold for the rest of the caller's
  transaction and are back at their reset values in the next.
- **DEV stage procedure** (written, not run): docs/store-capabilities-stage.md (forward, the smoke, the reverse:
  stop the units, restore the pre-stage dump, redeploy the previous sha, drop or keep-and-re-provision the cluster
  roles `relaybrain_erasure` and `relaybrain_vector_owner`) and `deployment/target-roles/smoke-store-capabilities.sql`
  (BEGIN ... ROLLBACK; run on the disposable database by the live suite, with a negative control).

## Unreleased — default store: 0014 registered as ratified, the rollback verifier (0015), the bound vector search (0016)

- **0014_erasure registered at its ratified bytes.** The owner ratified the erasure proposal, with the rollback
  reconciliation verifier. `docs/proposals/0014-erasure/0014_erasure.sql` moved byte-identically (`git mv`) into the
  migrations directory and `provision-erasure.sql` into `deployment/target-roles/`; both are in `migrations.REGISTRY`
  and `sql/registry.json` (sha256 `7497cb51...` for the migration), and `sql/schema-snapshots.json` was re-derived
  (versions 1-13 unchanged). The proposal's README and `docs/erasure.md` stay in place, byte-identical, as the
  ratified record. `tests/test_ratified_0014.py` pins all four ratified files to their sha256s. The erasure drill
  and its mutation proof now run on the database the runner built: no test applies 0014 by any other path, and a
  mutant of 0014 replaces one function in the disposable database only (`RB_TEST_SQL_MUTANT`, `scripts/sql_mutant.py`).
- **0015_rollback_verifier** (docs/rollback-verifier.md): drops 0011's `rollback_preparations_unverified_at_0011`
  CHECK by name (0011 is not edited) and replaces it with three guards (a preparation is inserted unverified;
  `reconciled` goes false -> true only in a transaction that journalled a verification of that row; retired -> active
  only in a transaction that journalled a verification for that target), the append-only journal
  `rb_model.rollback_verifications`, and `rb_model.verify_rollback`, SECURITY DEFINER, executable by the ingest worker
  only: under row locks it checks the preparation, the pointer and epoch, retained and compatible generations, the
  target's index, no open erasure, the claimed publication version, no row of a tombstoned reference in the target,
  and equal current-revision sets. `generations.activate_rollback` verifies and moves the pointer in one transaction.
  Live suite (16 tests), pure tests, `scripts/rollback_verifier_mutation_proof.py` (14 mutants).
- **0016_vector_search**: the deployment-bound `rb_model.search_projections`, owned by the new NOLOGIN
  `relaybrain_vector_owner`, executable by the native login only, which must be bound to (deployment, chain) in
  `rb_access.native_logins` exactly as for `rb_lexical.search_refs`; it runs the vector driver's own statements (a
  pure test compares them byte for byte), so the N2 work shape and timing gate hold. `VectorDriver(..., chain=...)`
  calls it (capability mode). The store reader loses USAGE on `rb_publication` and `rb_authority` and its eight head
  and three Compartment columns (`provision-store.sql` revokes them). New provisioning file
  `provision-store-capabilities.sql`. The vector live tests run in capability mode (the work census reads the
  function's executed plans through auto_explain), with a new test that a login bound to one deployment never reads
  another's projections; `scripts/vector_mutation_proof.py` now mutates the function (18 mutants, four of them the
  binding).

## Unreleased — default store N2b: tombstone inheritance, the erasure path (proposal), retention

- **Tombstone and ACL inheritance** (no schema change): revisions, chunks, lexical rows and projections are
  readable only through their reference's current head, while it is not tombstoned, in an active Compartment of
  the scope and inside the filter, on every reader path (lexical driver in capability mode, i.e.
  `rb_lexical.search_refs` as the bound native login, which is the production path, and without a chain; vector
  driver on both paths; get). `tests/test_inheritance_live.py` proves it with an outside anchor for four traps
  (tombstoned with rows at the tombstone's own version, moved out of the scope, Compartment disabled, stale
  revision); a mutation per guard per path turns its test red (for `search_refs`, a replacement in the disposable
  database; the registered 0008 is not edited).
- **The erasure migration is a PROPOSAL, not registered** (`docs/proposals/0014-erasure/`): the design names it
  "owner-ruled" and no ruling exists. It replaces the bodies of the delete-refusing trigger functions of 0011/0012
  (same triggers and messages; UPDATE still refused; DELETE refused except for rows of the open erasure request),
  gives `projections` and `objects` the same rule and every content table a TRUNCATE refusal, adds the journal
  (`rb_erasure.requests` written first with the plan, `rb_erasure.steps` in a fixed order), insert and head guards
  while a request is open (the insert guard locks the head first, so a racing writer is planned or refused; every
  step re-derives the plan), the horizon journal `rb_erasure.horizons`, and twelve SECURITY DEFINER functions for one
  login, `relaybrain_erasure` (`provision-erasure.sql`). The registry still ends at 13; the runner refuses a
  database that carries it.
- **Executor** (`foundation/postgres/erasure.py`): open, then lexical, projections, chunks, artifacts, revisions,
  objects, head (title redacted, tombstone and hash kept), CAS files (under per-digest advisory locks), compaction,
  close with the receipt; every step recorded, resumable after a crash at any step.
- **VACUUM measured**: a plain VACUUM leaves deleted heap/TOAST bytes in the pages and deleted lexemes in the GIN
  index (pgvector's HNSW vacuum does overwrite), and a VACUUM FULL while an older snapshot is open copies the
  deleted rows into the new files, and so does one while an xid at or before the deletes still runs in ANY
  database of the server. Compaction waits (bounded, refusing at the deadline) until no such xid runs anywhere in
  the cluster (the checking transaction's snapshot xmin, prepared transactions included; holders named from every
  database), no snapshot of this database and no replication slot holds the horizon at or before the deletes' xid,
  the database checks and records that (`mark_horizon`, evidence in the receipt), then `VACUUM (FULL, ANALYZE)` of
  the seven affected tables, verified by the database: the horizon checked again after the rewrite and every
  relation file replaced after the mark.
- **Retention and backups** (`docs/erasure.md`): no time-based expiry; a `pg_dump` started after the close
  excludes the erased content, a `pg_basebackup` excludes it except the planner-statistics residual, a file-system
  copy also carries the WAL and freed-block residuals; the receipt states the WAL position and settings, the backup
  and archive deadlines and six residuals (the sixth: a standby's `hot_standby_feedback` moving the horizon back
  during the rewrite), the same text as the docs. Planner statistics: the compaction's ANALYZE regenerates the live
  statistics; superseded `pg_statistic` rows stay until the operator's `Eraser.rewrite_statistics` (superuser or
  database owner, which the path is not), which the database checks and journals as the request's `statistics` row.
- **Proofs**: the erasure drill on the proposal (pageinspect over every store relation and the statistics catalogs,
  a data dump of every store table and the CAS directory as outside anchors, before and after; pg_walinspect for the
  WAL residual), the horizon refusals (older snapshot, snapshot between the deletes, older xid, prepared
  transaction, replication slot, and an older xid or prepared transaction in another database of the server) and
  the wait, writers racing open, a crash at each of 22 points resumed, the guards, least privilege,
  `tests/test_erasure.py` (pure), and `scripts/erasure_mutation_proof.py` (42 mutants).

## Unreleased — default store N2: vector projections and the vector driver

- **Migration 0013_projections** (hash-pinned, schema snapshot recorded): `rb_model.projections`, one row
  per chunk and generation, the rebuildable projection of the chunk's RBV1 artifact; an untyped `vector`
  column so each generation keeps its own dimensions, checked against the generation record by the
  `projection_guard` trigger (fingerprint, dimensions, chunk input; rows immutable). One partial HNSW index
  per generation through `rb_model.ensure_projection_index` (SECURITY DEFINER): `vector(<dims>)` up to
  2,000 dimensions, `halfvec(<dims>)` up to 4,000, the operator class from the metric. An index
  `heads_by_compartment`. pgvector >= 0.8.0 is a prerequisite a superuser installs in schema `public`
  (`deployment/target-roles/provision-vector.sql`); 0013 refuses without it. The structural snapshot leaves
  out the `vector` extension row and the per-generation indexes; the runner (`status`, `verify`,
  `upgrade`, `adopt`) still holds every excluded index to the shape its generation derives and refuses a
  faulty one by name.
- **Vector driver** (`foundation/postgres/vector_search.py`): references only, as the store reader; the
  Compartment scope, current publication, tombstone, kind and category are applied in the same statement as
  the distance search. An exact scan over the authorized rows at or under `exact_threshold`; above it an
  HNSW iterative scan (`relaxed_order`, bounded `max_scan_tuples`) over a fixed candidate budget, after
  which every step handles every candidate alike: each condition judged as its own column, every
  candidate grouped, every group ranked by one full sort, the first `limit` ranks returned with an
  unadmitted reference as NULL (the same row count on the wire), every row validated alike on the client.
  So the work does not depend on how many unreadable rows are near the query (review round 1 found the
  admitted-only grouping still did).
  Writer side: `foundation/postgres/projections.py` (stage, ensure_index, require_extension).
- **Roles**: the writer may insert projections and execute `ensure_projection_index`; the reader reads
  projections and exactly the head and Compartment columns of the authorization join.
- **Proofs** (`tests/test_vector_search_live.py`, CI): recall@10 against brute force at 0.1/1/3.5/5/10%
  selectivity (of the generation's rows); a work census of the executed plans (EXPLAIN ANALYZE, row for
  row, on HNSW-served and sort-served generations); KS-statistic timing comparisons on an HNSW-served
  generation with the README filtered scan as the positive control, threshold and sample size set from a
  measured distribution (37 runs); a cross-Compartment leak test through an
  outside-anchor read; `verify` refusing wrong runtime indexes; `scripts/vector_mutation_proof.py`
  (14 mutants, including per-path kind and category and round 1's admitted-only tail).
  `scripts/measure_vector_paths.py` measured the defaults (docs/vector-projections.md).
- **CI** runs the live tests on a pinned `pgvector/pgvector:0.8.7-pg16` service instead of `postgres:16`.
- `rb_model.projections` joins the migration-equality census and its counted post-import writes
  (26 tables, 22 deployment-scoped).

## Unreleased — default store N1: locked PostgreSQL client, migration runner, store roles

- **Client lock (design C4).** `psycopg 3.3.6`, `psycopg-binary 3.3.6` and `psycopg-pool 3.3.3` join
  `requirements-ci.txt` (every PyPI file hash) and `dependency-policy.json`. They are LGPL-3.0-only and are
  admitted only through a new `licence_exceptions` block (name, version, licence, licence-file sha256);
  `allowed_licenses` is not widened and `scripts/audit_licenses.py` refuses the same licence anywhere else.
  The SBOM lists the native libraries psycopg-binary bundles; NOTICE carries the exception and the source
  offer; the LGPL-3.0 and GPL-3.0 texts ship in `relaybrain/licenses`. The libpq variant was measured and
  the binary variant chosen (docs/pg-client-lock.md). New extra `relaybrain[pg]`; new
  `scripts/check_venv_lock.py` (an installed environment against the lock) runs in CI.
- **Migration runner and upgrade path.** `relaybrain-pg-migrate {status,verify,adopt,upgrade}`: registered
  migrations only, one session advisory lock, one transaction per migration, an applied-version ledger
  `rb_migrations.applied` keyed by filename and sha256; an unknown or edited applied migration is refused by
  name; the live schema must equal the catalog snapshot the registry declares per version
  (`sql/schema-snapshots.json`) before and after every migration; a base migrated before the runner is
  adopted only on an exact match. docs/migration-runner.md.
- **Roles past migration 8.** `deployment/target-roles/provision-store.sql`: the ingest writer and the store
  reader with least privilege (column-limited UPDATE only where an adapter updates; no DELETE, TRUNCATE,
  DDL or TEMPORARY), live role-negative tests and a privilege census that fails on an unclassified table.
- **CI runs the live tests**: a pinned postgres:16 service (`RB_TEST_PG_DSN`, service host only) for the
  F:114 drills, the runner, the roles and the PostgreSQL side of migration equality.
- **N0 review follow-ups**: the live-test DSN guard checks the parsed effective target (host, hostaddr,
  service and the PGHOST / PGHOSTADDR / PGSERVICE fallbacks) and the open connection; the F:114 drills
  assert the database oracles first and gain a negative control proving the identity count can fail;
  docs and test docstrings that said F:114 was open now point at the drills.

## Unreleased — card dd59ef60: a reserved title leaves no broker preview

- A capture whose title the broker's slug rule turns into a `moc-`/`hub-` file stem is refused `reserved_name` before
  the Governor asks the broker for a preview (new `capture_stem` in `governor.py`, the broker's slug rule written out).
  Before, the refusal came after the preview existed, leaving an orphan broker preview on the one relay credential's
  preview cap that the Governor's open-proposal ceilings did not count until it expired.
- The refusal code, its status (403) and every other refusal are unchanged; the rendered-path check after the preview
  stays as the defence for a broker whose slug differs. The read path is unchanged.

## Unreleased — card 33ea1101: the lifecycle refresh failure stays visible, proven on the release base

- The repair (c8ecbf5, "Fix RB-5 lifecycle refresh failure visibility") is already on this line; nothing in `src/`
  changes. New `tests/test_lifecycle_refresh_failure_classes.py` re-proves it on the release base: control.db made
  unwritable on disk mid-run (chmod; skipped as root) keeps `/healthz` at 503 `lifecycle_refresh_failed` across two
  intervals and commits no generation, no acl_version change and no denial event; a snapshot refused on a writable
  control.db is still recorded as its own versioned `snapshot-deny` event (acl_version advances). Both red with the
  repair's `src/` reverted.
- `docs/native-read.md`: restoring write access means every `control.db*` file (a read-only `control.db-shm` left by
  the failed interval keeps the refresh failing until it is writable too).

## Unreleased — card 3e0ae06e: a first search answers inside the caller's budget

- A search request may carry `budget_ms` (1 to 8000). When present it is the whole search's deadline (store queries
  and hydration); the kf driver waits for the broker until that deadline less its hydration reserve
  (`3 s - deadline_seconds`). Without it RelayBrain's own 3 s default governs, as before. New `budget.py`.
- A `deadline` partial names its budget in `deadline_fired`: `caller_deadline` or `source_deadline`.
- Selector-v2 schema: `sourceSearchRequest.budget_ms` and `sourceSearchResponse.deadline_fired`, both optional
  (RelayHall selector amendment v1.3). Get, the Governor write path and every config key are unchanged.

## Unreleased — 549cc51f: the shared-area writer list arrives in the lifecycle snapshot

- The signed lifecycle snapshot may carry the optional top-level element `shared_writers`
  (`[{"scope": "organisation", "accounts": [<account id>, ...]}]`), the writer list the RelayHall core governs
  (owner rulings E298, E299, E310). Validation is strict: only the `organisation` scope; each id present and
  active in the same snapshot's accounts, unique; exact item keys. A malformed element denies the whole snapshot
  like every other malformed shape, so reads are refused too and `/healthz` reports the refresh failure.
- The element is kept in rows reset on every applied generation and honoured only for that generation. When
  the applied snapshot carries it, it decides who writes the shared area (an empty list = nobody) and
  `governor.shared_notes.accounts` is ignored; without it the config list decides as before. One log line per
  generation names the source that decided (`snapshot` or `config`), never an account id.
- A removed writer loses the shared area at its next propose, preview or commit after the next applied
  snapshot (about 15 s export plus 5 s refresh). The writers line of a shared preview names the list that
  decided; `preview_digest` is unchanged.
- Transition release: the preflight still accepts `governor.shared_notes`; a later release removes the key and
  its preflight refuses it. The PostgreSQL lifecycle line (not active) refuses the new key until a ruled
  migration admits it.

## Unreleased — E260(2): the shared-area preview says plainly who reads and who writes

- A shared-area (A1) proposal or preview opens its `audience` block with one plain sentence: "Shared area:
  everyone can read this note (every RelayHall account this source admits and every Knowledge Fabric reader
  credential); it is never private. Writers: the approved shared-area list (N account(s): ids cut to 8
  characters)". Its `writers` line names the same approved list (`governor.shared_notes.accounts`).
- Preview text only: the note bytes, the commit read-back and `preview_digest` are unchanged. Personal and project
  previews are unchanged byte for byte.

## Unreleased — RB-11 Amendment A1: non-project notes (owner ruling E258(2))

- The Governor writes side notes and MOC-type notes that belong to no project into the shared knowledge area
  (the base compartment `kf:shared`, root of `knowledge/shared/` only) for the accounts listed in the new
  optional `governor.shared_notes.accounts` setting; every connector of a listed account qualifies. Without
  the setting nobody writes the shared area (fail closed). The account's own private compartment stays
  writable as before.
- A shared target is refused in task context and with a narrower declared basis (`audience_exceeds_basis`);
  other accounts' private compartments, the sources area, the base projects folder, shared sub-folders and
  notes another writer stamped stay refused. Curator navigation names (`moc-*`, `hub-*`) are never written:
  a new refusal `reserved_name` (403), for every target kind (a note so named was previously written and then
  reported `commit_unverified`).
- Stamps for a shared note: `visibility: shared`, `captured-by` and `owner` = the account, no `group`.
- Needs, outside this repository: the Knowledge Fabric relay class accepting the shared area
  (`X-KF-Relay-Area: shared`), and the RelayHall core accepting `target.compartment.kind` `base` in a
  proposal answer. Ceilings unchanged. Example config and preflight gain the `shared_notes` shape.

## Unreleased — E189 Governor fill rule

- Verify the broker's derived `owner` and project `group` lines in Governor previews, alongside the existing capture, project and task stamps. Missing, forged or duplicate values refuse a proposal.
- Document the signed S1 fill rule and preserve byte-exact preview and commit read-back checks.

This local candidate starts from accepted RB-5 repair `c8ecbf5561de00c525e2a3d3743d5e956328690a`, which is still pending integration and deployment; production currently serves the earlier `266c5e6f749ffaeece7dc1b98bbbb9ecb2668e6c` line.
