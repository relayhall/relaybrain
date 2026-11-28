# Proposal: migration `0024_governor_basis_kind` (amendment E854, KF-CUT-P) — for approval by SHA-256

**Not registered, not applied to any installed base.** Number 24 is reserved in `migrations.RESERVED`. `0019_governor.sql`,
`0021_proposal_byte_length.sql`, `0022_documents.sql`, `0023_documents_ingest_door.sql` and every provisioning file under
`deployment/target-roles/` are byte-identical. Every RelayBrain migration goes to the owner by SHA-256 before it merges.

- `0024_governor_basis_kind.sql` — sha256 `d7da2765c65237953678635e2573019f1a17ad2595028cfccacc7ad6b361867d`, 4583 bytes

## Why this forward migration is needed

Amendment E854 lets a write without task context take a project the caller already writes as its implicit basis
(`project_write`). The amendment requires the basis to be STORED with the proposal and re-checked at preview and commit,
never re-inferred from the proposal's `project` (a `project_write` proposal has no task project, so inference would
re-base it on the caller's personal area). On the native target the proposal lives in `rb_governor.proposals`
(`0019_governor.sql`), which has no column for it; and every write ledger event now carries `basis` (schema 2), which
`rb_governor.ledger`'s body CHECK (schema 1 only) refuses.

## What the approval accepts

1. `rb_governor.proposals.basis_kind text`, added NULL, then every existing row backfilled exactly as the Governor
   inferred the basis before E854: `project IS NOT NULL` -> `task`; else `target_kind = 'base'` -> `shared`; else
   `personal`. No existing row becomes `project_write` (no such proposal could be created before E854). The update keeps
   every column 0019's `proposal_guard` compares, the status and the digest, so that guard admits it.
2. Then `NOT NULL`, `proposals_basis_kind` (`task`, `project_write`, `personal`, `shared`) and `proposals_basis_shape`:
   `task` exactly when a task project is stored; `project_write` only for a project target; `shared` only for a base
   target.
3. `rb_governor.proposal_basis_guard()` with trigger `proposal_basis_guard` (BEFORE UPDATE): the basis of a row never
   changes (23514). 0019's `proposal_guard` is not replaced. The write login's column-level `UPDATE` (status, digest,
   committed, result_json, `provision-governor.sql`) does not include the column; its table-level `INSERT`/`SELECT`
   cover it, so no grant changes.
4. `rb_governor.ledger`'s body CHECK `ledger_body_check` (same name) widened: schema 1 as before, or schema 2 carrying
   `basis` (JSON null or one of the four kinds). Existing rows are untouched; the hash chain covers each stored body.
5. A preflight (55000) refuses a base without 0019, a base where the column already exists, and a ledger whose body
   CHECK is not 0019's.

## Deploy order (after approval and registration)

Registration moves this file by `git mv` into `src/relaybrain/foundation/postgres/sql/`, adds version 24 to
`migrations.REGISTRY`, `sql/registry.json` and `sql/schema-snapshots.json`, and releases the reservation. Then, on a
native-target deployment: the runner applies 0024, verify, then the wheel that carries KF-CUT-P starts (that wheel's
native target writes `basis_kind` and schema-2 ledger events, and fails closed with `unavailable` on a base without the
column). A kf-target deployment keeps its proposals in the relay's SQLite store, which gains the column and the same
backfill when the Governor starts. No provisioning file runs again.

## How it is proven

- `tests/test_governor_basis_kind_live.py` (disposable PostgreSQL 16): a base built the operator's way to 23 with
  proposal rows of every kind and schema-1 ledger rows written as before; the proposal applied as the migration owner;
  the backfill per kind, NOT NULL, the closed and shape CHECKs, immutability, schema-1 rows unchanged, schema-2 rows
  admitted only with a valid `basis`, the chain verified across both, and a second application refused (55000).
- `tests/test_governor_native_live.py` applies the proposal after the registered build and runs the native door with
  it (capture, update and retire without a Task, the column immutable to the owner and closed to the write login).
