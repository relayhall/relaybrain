# Offline Vault Import, Parity & Act B Rollback (`relaybrain-import-vault`)

`relaybrain-import-vault` (`src/relaybrain/vault_import.py`, `src/relaybrain/vault_parity.py`, `src/relaybrain/vault_reverse.py`) migrates Knowledge Fabric notes and attachments into the native PostgreSQL + CAS store (migrations `0033` and `0034`, `docs/migration-runner.md`), verifies parity before cutover (`Act B`), and supports a governed rollback export back into the Fabric's write door.

## Prerequisites & Upgrade Order (`0033` + `0034` + `provision-import.sql`)

1. Apply `0033_vault_import_map.sql` and `0034_import_owner_only.sql` via `relaybrain-pg-migrate upgrade`.
2. Re-run `deployment/target-roles/provision-import.sql` as superuser (`relaybrain_governor` writes `rb_import.ref_map`, `relaybrain_native` executes `rb_import.mapped_ref`, `rb_import.owner_only_refs`, and `rb_import.owner_only_compartments`).
3. Start or upgrade the service wheel only after step 2 completes: `owner_only.py` fails closed with `503` if `rb_import.ref_map` exists without `0034` execute grants.
4. Keep `rb_import.open_session` / `close_session` strictly bracketed around each import run (managed by `relaybrain_migration_owner`; `open_session_id` allows back-dated Fabric timestamps only while a session is open).

## Commands

All commands take `--config <import.json>` where credential paths are `0600` files (passwords/tokens are never passed on `argv` or printed to stdout) and `--report` / `--out` refuse to overwrite an existing file (`O_EXCL`-style check):

- **`import`** (`--config <cfg> --report <out.json> [--attachment-ids <file>] [--dry-run] [--native-dates]`):
  - Pass 1 imports notes into compartments through `rb_governor` + `rb_import.ref_map`; Pass 2 rewrites governed `[[wikilinks]]` (`D-74` skips self-edges so self-wikilinks stay literal; `E1471` escapes `\`, `[`, `]` in markdown link labels while storing unescaped `anchor_text`); Pass 3 imports listed attachments.
  - Re-running `import` is idempotent and handles deltas (`created`, `updated`, `linked`, `unchanged`, `conflicts`).
  - Normalize CAS ownership after an import run if the CLI did not run under the source service account so `relaybrain-prod/dev` source hydration can read imported blobs.
- **`parity`** (`--config <cfg> --import-report <import.json> --report <parity.json> [--questions <q.jsonl>]`):
  - Machine-checks `counts`, `content`, `links`, `attachments`, and `access` (`N5` per-account readback parity against `0034` owner-only personal visibility), returning exit `0` only on `RESULT PASS`.
  - Optional `--questions` accepts `{id, q, expect}` lines as well as `scripts/search_quality_gate.py` 5-key lines (`origin`, `meaning_only`) for the advisory `search` element.
- **`ref-map-export`** (`--config <cfg> --out <ref-map.json>`):
  - Exports `rb_import.ref_map` (`relaybrain-ref-map-export/1`, `0600`) for `scripts/search_quality_gate.py` (`docs/search-quality-gate.md`).
- **`reverse`** (`--config <cfg> --since <ISO-UTC> --report <rev.json> [--apply]`):
  - Dry-run by default (`--apply` required to send writes). Exports live native notes created or updated at/after `--since` back to the Fabric write door (skipping natively retired notes, unsupported compartments, and post-cut documents) and updates `rb_import.ref_map` so re-runs do not duplicate writes.
