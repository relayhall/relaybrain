# Model generations, unchanged-vector reuse and one-way rollback preparation (S1, card 635af901 subtask [4], reduced slice)

Status: **source-only private candidate.** Nothing here was executed against a database. No live
PostgreSQL ran, no provider (real or local) was called, no network was used, no pin, CI, contract,
grant or deployment file changed. Subtask [4] is **not** complete (its chunk half is not built),
subtasks [3] and [2] are **not** complete, and S1 stage completion is **not** claimed (contract
`11cf00ce…:55`); the card keeps its RB-5 (`7c6e4b6a`) dependency. Authority: contract `:55`
("isolated repository adapters/DDL/lease/CAS/provider-validation tests"), `:57` ("Post-write
PostgreSQL rollback cannot revert to stale SQLite … restore starts denied until fresh trusted
lifecycle"), `:19` (no re-embedding, no billable calls), `:48` (grants are an install/acceptance
artefact); foundation `f036340e…` `F:21`, `F:35`, `F:37`, `F:43`, `F:75`, `F:77`, `F:93` (drills
F11/F12), `F:112`, `F:135`. Base `0722b577` (the reviewed [3] tip; `[3]` is itself unintegrated).
The [3] half (`provider_registry.py`, `egress.py`, `0010`) and the offline half (`provider_config.py`,
`vector_codec.py`) are reused by import and byte-identical to the base.

## What exists

- Migration `0011_generations.sql`, hash-pinned in `migrations.REGISTRY` and `sql/registry.json` like
  `0001`–`0010`. Additive only: schema `rb_model` with four tables and four triggers.
  - `rb_model.processing_generations`: exactly `F:35`'s columns under `F:21` scope
    (`deployment_id, id, parser_spec, chunker_spec, provider_config_id, embedding_fingerprint,
    dimensions, metric, status, created_at`), `PRIMARY KEY(deployment_id,id)`, the `F:35` edge as a
    composite `FOREIGN KEY(deployment_id,provider_config_id) REFERENCES rb_provider.configs`
    (composite because [3]'s key is composite). Trigger `generation_immutable` (`BEFORE UPDATE OR
    DELETE`) raises on `DELETE` and on any change to a column other than `status`; trigger
    `generation_status_edge` (`BEFORE UPDATE`) raises on any status edge outside
    `building→validating→ready→active→retired`, `retired→active`, `*→failed`.
  - `rb_model.vector_artifacts`: `F:37`'s columns plus `deployment_id`, `PRIMARY
    KEY(deployment_id,embedding_fingerprint,input_hash)`, `FOREIGN KEY(vector_blob_hash) REFERENCES
    rb_content.objects(digest)` (the [2] CAS commitment), trigger `artifact_immutable` (`BEFORE
    UPDATE OR DELETE`, `F:112`).
  - `rb_model.generation_heads`: `F:43` exactly (`deployment_id, generation_id, publication_epoch`);
    `deployment_id` **is** the primary key, so "one active query generation per deployment" is
    structural, not a runtime check.
  - `rb_model.rollback_preparations` (root correction on Q2, see deviations): append-only record of
    a rollback intent (`generation_id`, `from_generation_id`, `expected_epoch`,
    `reconciled_through_publication_version`, `reconciled boolean NOT NULL DEFAULT false`) with
    `CONSTRAINT rollback_preparations_unverified_at_0011 CHECK(reconciled=false)` and trigger
    `preparation_immutable`.
  - `REVOKE ALL … FROM PUBLIC` on the schema, each table and `ALL TABLES IN SCHEMA`; **no `GRANT`**,
    no `ALTER` of `0001`–`0010`, no `chunks`/`projections`/`lexical_chunks`.
- `postgres/generations.py`, caller-owned `FreshPrimaryTransaction`, never connects, commits, rolls
  back, closes, opens files, reads a clock or touches the network (D2); ages and timestamps come
  from the database clock.
  - `create(tx, deployment_id, spec)`: validates the spec shape, calls `provider_registry.get` and
    binds the **persisted** row's `fingerprint`; a caller whose `embedding_fingerprint` disagrees is
    refused with `IncompatibleGeneration` before any write, and `dimensions`/`metric` are checked
    against the persisted configuration JSON the same way. `INSERT … ON CONFLICT (deployment_id, id)
    DO NOTHING RETURNING` plus re-read equality; `GenerationConflict` on any differing stored column.
  - `advance(tx, deployment_id, generation_id, from_status, to_status)`: `STATUS_EDGES` mirrors the
    trigger verbatim (a test compares them wholesale); an edge outside it, or one of the three
    pointer-bound edges, raises `GenerationStatusRefused` before any statement; otherwise one
    expected-status `UPDATE … WHERE … AND status=%s`.
  - `activate(tx, deployment_id, generation_id, expected_epoch)`: refuses unless the target is `ready`;
    `expected_epoch=0` creates the pointer once (`ON CONFLICT (deployment_id) DO NOTHING`), otherwise a
    single `UPDATE … WHERE deployment_id=%s AND publication_epoch=%s`; zero rows raises
    `GenerationConflict` (the stale caller loses, nothing is overwritten). The target moves
    `ready→active` and the previous head `active→retired` in the same caller-owned transaction.
  - `prepare_rollback(tx, deployment_id, generation_id, expected_epoch,
    reconciled_through_publication_version, retention_window)` — no defaults. Checks the evaluable
    `F:77` conjuncts: target `retired`; database-computed age within `retention_window` seconds
    (`F:135` window as a caller-supplied bound); `dimensions` and `metric` equal to the active
    generation's; epoch current. Then records the preparation (`INSERT … DO NOTHING` plus re-read).
    **It does not change the pointer or any status.**
  - `activate_rollback(tx, deployment_id, preparation_id, expected_epoch)`: reads the persisted
    preparation and raises `ReconciliationUnverified` unless `reconciled` reads exactly `True`.
    Migration `0011` makes that value unwritable and the module never binds the column, so at this
    base the call **always refuses** and the pointer-change statements after the gate are
    unreachable. No `sqlite`, `restore`, `export`, `snapshot` or reverse-path symbol exists in the
    module; no parameter names an external store (`:57`).
  - `head(tx, deployment_id)`.
- `postgres/vector_artifacts.py`, same D2 discipline; imports `vector_codec.vector_checksum` (never
  re-derived) and no provider or egress symbol at all.
  - `record(tx, deployment_id, embedding_fingerprint, input_hash, vector, dimensions)`: a vector whose
    length differs from `dimensions` is refused with `IncompatibleGeneration` before any statement
    (F11's quarantine); a non-finite vector is refused by the imported codec. `INSERT … ON CONFLICT
    (deployment_id, embedding_fingerprint, input_hash) DO NOTHING RETURNING` plus re-read equality;
    a differing checksum raises `VectorArtifactConflict` and nothing is overwritten (`F:112`).
  - `reuse_candidate(tx, deployment_id, embedding_fingerprint, input_hash, dimensions)`: the `WHERE`
    binds all four with `AND`; the returned row is re-checked against the request; any mismatch is
    `None` so the caller embeds. `metric` is bound through the fingerprint (`provider_config.IDENTITY`
    contains `metric` and `dimensions`), so fingerprint + dimensions binds metric.
- `protocols.py` gained only additive symbols: `GenerationConflict`, `GenerationStatusRefused`,
  `RollbackRefused`, `ReconciliationUnverified`, `VectorArtifactConflict`, `IncompatibleGeneration`,
  `GenerationRef`, `GenerationHead`, `RollbackPreparation`, `VectorArtifactRef`. Every pre-existing
  symbol is byte-identical.

## Declared deviations (owner-visible; the stricter reading is applied)

1. **Q1 — `vector_artifacts` key scope.** `F:37` names `PK(embedding_fingerprint,input_hash)` with no
   deployment column. Read literally that permits one deployment to reuse a vector artifact produced
   from another deployment's content, a cross-tenant data path `F:21` ("All deployment-owned
   identities use `deployment_id` UUID scope") and the contract nowhere authorise. The key here is
   `(deployment_id, embedding_fingerprint, input_hash)`; cross-deployment reuse is refused (V1
   asserts it). The discrepancy with `F:37`'s literal key is preserved for the owner; widening it is
   a later ruling, not something this slice decides.
2. **The `F:43` table is named `rb_model.generation_heads`**, not `publication_heads`, because
   `rb_publication.heads` (`0003`) already exists as the per-`ref` content pointer with
   `publication_version` and is must-not-touch. Columns and semantics are `F:43`'s.
3. **Q2 — the unevaluable half of `F:77`'s rollback predicate (root correction applied).** `F:77`:
   "Rollback head only to a fully retained compatible generation whose data is reconciled with
   current tombstones/ACLs; rollback never restores obsolete permission state." *Retained* and
   *compatible* are evaluable here and are checked. *Reconciled with current tombstones/ACLs* is
   **not evaluable at this base**: no revision-level tombstone or ACL surface exists
   (`rb_publication.heads.tombstoned` is per-`ref`, not per-generation). The selection document's
   draft default — record the caller's `reconciled_through_publication_version` and proceed — was
   corrected by root as not fail-closed: an unchecked claim must not authorise a pointer change. The
   applied reading is therefore: `prepare_rollback` records the intent and the claim with
   `reconciled=false`; `activate_rollback` refuses unless the persisted flag is `true`; `0011`'s
   `CHECK(reconciled=false)` makes `true` unrepresentable until an owner-ruled migration ships the
   verifier. Rollback is fully prepared and **never activated** at this base. The recorded value is
   a claim; nothing here reports it as verified or reconciled. The `rollback_preparations` table and
   the `ReconciliationUnverified`/`RollbackPreparation` symbols are additions beyond the selection's
   file-content list, made for this correction.
   **Since migration 0015** (ratified with the erasure migration 0014) the verifier exists: 0015 relaxes this CHECK
   by name, `rb_model.verify_rollback` checks the claim and the tombstone and ACL reconciliation in the database and
   is the only writer of `reconciled=true`, and `activate_rollback` verifies and moves the pointer in one transaction
   (docs/rollback-verifier.md). The text above describes 0011 as it stands; 0011 is not edited.

Two further readings, stated so they are not mistaken for proof: the `F:135` window is measured as
age since **creation** (no `retired_at` column exists in `F:35`'s exact column set), which is at
least as old as age since retirement and therefore the stricter bound; and `create` cross-checks
`dimensions`/`metric` against the persisted configuration JSON with its own `SELECT` in addition to
`provider_registry.get`, because the reference type carries the fingerprint only.

## What the tests prove

18 deterministic, in-process tests over fake transactions (`tests/test_foundation_generations.py`
G1–G12, `tests/test_foundation_vector_reuse.py` V1–V6), run with
`tests.test_foundation_postgres_contract`, `tests.test_foundation_cas`, `tests.test_foundation_jobs`
and `tests.test_foundation_provider_registry` as regression guards (59 tests, all green):

`env -i PATH=/usr/bin:/bin HOME=/home/operator PYTHONPATH=src:tests .venv/bin/python -m unittest
tests.test_foundation_generations tests.test_foundation_vector_reuse
tests.test_foundation_postgres_contract tests.test_foundation_cas tests.test_foundation_jobs
tests.test_foundation_provider_registry`

The exact column set of every `rb_model` table (negative controls); the immutability trigger's frozen
column list equals the column set minus `status`; the adapter's `STATUS_EDGES` equals the edge set
parsed from the `0011` trigger text, every edge outside it refuses before any statement; the persisted
fingerprint is the value bound (seeded literal, not a derivation) and a disagreeing caller is refused
after the read and before the write; activation refuses non-`ready` targets before any `UPDATE`,
carries `publication_epoch=%s`, and a zero-row epoch CAS raises with nothing else written; rollback
preparation refuses `failed`/`active`, out-of-window, dimension- and metric-mismatched, stale-epoch
and headless cases with no write, and the legal case writes one preparation `INSERT` and no `UPDATE`;
rollback activation refuses `False`, `None`, `0`, `1`, `'true'` and `'t'` with the pointer and
statuses unchanged, no write statement in the module names `reconciled`, and under a deliberately
lying fake (`reconciled=True`, a state `0011` cannot hold) the gated path emits exactly one epoch CAS
— so the gate is the only thing between a preparation and the pointer; `generations.py` carries no
`sqlite`/`restore`/`downgrade`/`export`/`snapshot` word and no defaulted or store-naming parameter;
`generation_heads` has `deployment_id` alone as its key; registry round-trip, byte-flip integrity
failure and wholesale `registry.json` equality for all eleven versions; no `GRANT`, only the five
statement verbs, `search_path=pg_catalog` on every function; D2 source controls with exact import
sets and zero lifecycle calls over a full flow; subprocess import isolation. Reuse requires the exact
four-tuple (the `WHERE` text is asserted, `OR`-free, and the fake filters by the columns the `WHERE`
names so a weakened predicate is answered honestly); same content under another fingerprint or
another deployment is a miss; a reload of `vector_artifacts` with `egress` and `provider_registry`
replaced by raising doubles records zero attribute reads across `record` and `reuse_candidate`;
the bound checksum equals sha256 over `RBV1 || len || big-endian float32` computed independently in
the test and differs from headerless or little-endian hashes; the module binds the imported
function and has no `hashlib`/`sha256`/`struct`; conflict refusal with no `UPDATE`; length-mismatch
refusal before any statement.

Scope adaptation (separate commit `c023893`, revertible): the pre-existing registry contract tests
that used `11` as the next unregistered version now use `12` — `tests/test_foundation_cas.py` (two
lines), `tests/test_foundation_postgres_contract.py` (one line) **and
`tests/test_foundation_provider_registry.py` (two lines)**. The selection document counted "three
lines, two files" and named the third file must-not-touch; its own registry test pins ten versions
exactly and fails against any tree that registers `0011`, so the count was wrong. Five lines, three
files, flagged for the owner's ruling.

## What is NOT proven — UNVERIFIED

- **No PostgreSQL ran.** `0011` was never parsed by a database. No CHECK, foreign key (including the
  composite `F:35` edge and the CAS edge), primary key, `REVOKE`, `EXTRACT(EPOCH …)` expression or —
  critically — **any of the four triggers** (generation immutability, status-edge allowlist,
  artifact immutability, preparation immutability) was executed. Trigger and constraint behaviour,
  including `CHECK(reconciled=false)`, is asserted only against the SQL **text**. `ON CONFLICT … DO
  NOTHING` behaviour under concurrent writers is unproven.
- **No provider was called, real or local.** Drill F11's "unchanged vectors zero provider calls" is
  proven as a source-level absence plus raising doubles in-process, **not** under a real embed. The
  caller must have committed the RBV1 bytes to `rb_content.objects` before `record`; the FK that
  enforces it is unexecuted.
- **F12 is half addressed.** "model generation activation/rollback **with tombstones**": the
  tombstone/ACL reconciliation conjunct of `F:77` is recorded as an unverified claim and activation
  of a rollback is refused outright at this base (Q2). No revision-level tombstone or ACL surface
  exists here; no rollback can be completed until an owner-ruled migration ships the verifier.
- **`F:135`'s capacity budget is not enforced.** Only the retention window is, as a caller-supplied
  bound against creation age. "Deny activation/build when space for required retained generations
  is unavailable" and GC are untouched.
- **`F:77`'s activation "equivalence/security/quality thresholds"** are S3 material and are not
  evaluated; only the `ready` status gate is.
- **`:19`'s air-gap requirement is NOT satisfied** — unchanged from [3]; source-level refusal is not
  proof that a process cannot reach the network.
- **`F:114`'s "100 concurrent duplicate ensure attempts" and "100 fenced job races"**: the F:114 drills exist since the default store's N0 slice (`tests/test_f114_live_drills.py`, README "Live PostgreSQL drills") and CI runs them against a pinned postgres:16 service since N1; they await independent review and owner acceptance.
  The advisory migration lock and role-negative tests exist since N1 (docs/migration-runner.md);
  reader/writer schema compatibility remains open.
- **`chunks` (`F:36`), `projections` (`F:38`) and `lexical_chunks` (`F:39`) are not built** — blocked
  on revision identity, subtask `[0]`. The "chunk" half of subtask [4]'s title is **not** delivered.
- `dimensions`/`metric` agreement between a generation and its configuration is checked against the
  persisted JSON at create time only; nothing here re-validates it later.
- Card `635af901` remains board-blocked on RB-5 `7c6e4b6a`; this candidate does not and cannot
  release that edge. `[3]` remains an unintegrated private candidate and `[4]` is built on its SHA.

## Red-proof record (each mutant applied once, then reverted; `git diff --stat -- src/ tests/` and `git status` empty between mutants; `__pycache__` cleared)

Every mutant compiled and imported (`registered_migration(11)` succeeded after each re-pin). After
each revert the six-module run was green: 59 tests. Run after commit `1ccb96e`, which narrowed two
cross-assertions (G6 no longer repeats G4's predicate; G8 no longer repeats G12's refusal) so that
M4 and M11 redden only their named tests.

| Mutant | Reddened test | Named green set held |
|---|---|---|
| M1 `notes text` column in `processing_generations`, hash re-pinned in both registries | `test_generation_ddl_exact_column_set` (G1) | G9 green (the point of the negative control) |
| M2 `create` binds `spec['embedding_fingerprint']` wherever `config.fingerprint` was read (the persisted row is ignored; the equality check becomes a tautology) | `test_fingerprint_comes_from_the_persisted_config` (G2) | G1 |
| M3 `('failed','active')` added to `STATUS_EDGES` only | `test_status_edges_allowlist_is_exhaustive_and_matches_the_ddl` (G3) | G4 |
| M4 `publication_epoch=%s` dropped from the head-replacement `UPDATE` | `test_activation_requires_ready_and_epoch_cas` (G4) | G3 |
| M5 `prepare_rollback` accepts a retired target whose `dimensions` differ | `test_rollback_refuses_unretained_incompatible_or_out_of_window` (G5) | G4 |
| M6 `prepare_rollback` gains `reverse_export_path=None` | `test_rollback_is_one_way` (G6) | G5 |
| M7 `generation_heads` key becomes `(deployment_id,generation_id)`, hash re-pinned | `test_pointer_is_one_active_generation_per_deployment` (G7) | G1, G9 |
| M8 `reuse_candidate` drops `dimensions` from the `WHERE` | `test_reuse_requires_the_exact_tuple` (V1) | V3 |
| M9 module-local `sha256` over raw big-endian float bytes, no `RBV1` header (adds `hashlib`, `struct`) | `test_checksum_is_vector_codec_checksum` (V4) **plus** V2 and G8 (exact-import controls saw the new imports) and V6 (the local hash no longer refuses a NaN vector that the imported codec refuses) | V3 |
| M10 `DO NOTHING` → `DO UPDATE SET vector_blob_hash=EXCLUDED.vector_blob_hash` | `test_artifact_write_is_conditional_and_conflict_refused` (V3) | V4 |
| M11 `activate_rollback` no longer refuses an unverified preparation (root correction) | `test_rollback_activation_refuses_unverified_preparation_and_pointer_unchanged` (G12) | G5 |

Honesty note on M9: it is wider than the table. Each extra red is a different control catching a
different consequence of the same defect (two import-exactness controls, one non-finite refusal),
not a duplicated assertion; V3 held. On M2: the literal mutation "bind the caller's value" with the
equality check retained is a semantic no-op (the values are equal on the happy path), so the
compiled mutant replaces every read of the persisted fingerprint, which is the defect the mutant
names. Both are reported rather than reworked.
