# Staging 0009-0016 on DEV: forward, smoke, reverse (procedure, not executed by this branch)

Status: **written, not run.** It names no host, path or identity: `${ESTATE}` is the DEV estate directory of
`docs/dev-pg-candidate.md`, `<previous sha>` and `<candidate sha>` are recorded by the operator, and every command
runs where that document says the DEV database and its units run. The production stage is a separate act with its
own prerequisites (a VM snapshot taken and read back first) and is not described here.

**The DEV base this is written for** (DEV stage receipt of 23-24 Oct): a database migrated by hand to registered
version **8** before the migration runner existed, so it has **no ledger** (`relaybrain-pg-migrate status`:
`ledger: false, version: 0`), it still carries the September fixture ledger `public.rb_fixture_migrations` (versions
1..8 at the registry's sha256, `status` reports `fixture_ledger: true`), its roles were provisioned by `provision.sql`,
and its primary runs `postgres:16`, which ships no pgvector. The stage therefore adopts 8, then upgrades 9..16 in one
runner run, with pgvector provisioned before 13 (0013_projections refuses without it).

What the stage installs: registered migrations `0009` to `0013` (content and jobs, provider configs, generations,
revisions and chunks, projections), `0014_erasure` (ratified at its proposal bytes, docs/erasure.md),
`0015_rollback_verifier` (docs/rollback-verifier.md) and `0016_vector_search` (docs/vector-projections.md); the
pgvector extension; the provisioning files `provision-store.sql`, `provision-erasure.sql` and
`provision-store-capabilities.sql`; new CLUSTER roles (`relaybrain_ingest`, `relaybrain_store_reader`,
`relaybrain_erasure`, `relaybrain_vector_owner`, and the owners `provision-store.sql` creates). Roles are global to the
PostgreSQL cluster, not to the database: a database restore does not remove them, which is why the reverse procedure
handles them on their own.

## Forward (each step reads back before the next)

0. **Image** (docs/dev-pg-candidate.md S1a): the primary runs the pinned `pgvector/pgvector:0.8.7-pg16` image on the
   unchanged data directory, collation versions repaired, the container pin re-taken, the validator PASS. Nothing
   below starts on `postgres:16`.
1. **Record the pre-stage state**: the served sha (`<previous sha>`); `relaybrain-pg-migrate status` RUN FROM THE
   CANDIDATE (`<candidate sha>`'s runner: a clone of that commit with `PYTHONPATH=<clone>/src` under the estate
   interpreter, as the migration owner; `status` takes no lock and writes nothing). The served `<previous sha>`
   predates the fixture-ledger recognition (on the 23 Oct base it predates the runner itself), so its `status`,
   where it has one, prints no `fixture_ledger` key and cannot show the value this step records. Expected:
   `ledger false`, `version 0`, `fixture_ledger true`, its `live_digest`; the fixture ledger's rows (`SELECT
   version, sha256 FROM public.rb_fixture_migrations ORDER BY 1`); the cluster's `relaybrain_*` roles (`SELECT rolname FROM
   pg_roles WHERE rolname ~ '^relaybrain_' ORDER BY 1`); the database's ACL and settings (`SELECT datacl FROM
   pg_database WHERE datname='relaybrain'`, `SELECT setconfig FROM pg_db_role_setting s JOIN pg_database d ON
   d.oid=s.setdatabase WHERE d.datname='relaybrain'`); `SELECT denied, authority_generation FROM
   rb_authority.deployments`.
2. **Pre-stage dump** (docs/dev-pg-candidate.md S9): both units are stopped (they are `inactive` on this base);
   `pg_dump -Fc` of the store database into `${ESTATE}/backup/<utc>-pre-stage.dump`; record its sha256 and
   `pg_restore --list` (rc 0) beside the step-1 record. This dump is the reverse procedure's restore artefact;
   nothing below starts until it exists and its sha256 is recorded.
3. **Install `<candidate sha>`** (wheel and venv as S8 step 1 describes, the locked client set checked with
   `scripts/check_venv_lock.py`); read back the installed sha.
4. **pgvector** (superuser): `psql -v ON_ERROR_STOP=1 -f deployment/target-roles/provision-vector.sql`; read back
   `SELECT extversion, extnamespace::regnamespace FROM pg_extension WHERE extname='vector'` = `0.8.7`, `public`.
   pgvector is outside the registered schema snapshot, so `status` still shows the step-1 `live_digest`.
5. **Adopt 8** (migration owner): `relaybrain-pg-migrate adopt --through 8`. One transaction: the fixture ledger is
   recognised only when it records exactly 1..8 at the registry's sha256, renamed to
   `rb_fixture_migrations_retired_<UTC>` and moved into `rb_migrations` (never dropped), the live schema compared
   with the registered version-8 snapshot, and the ledger written with 1..8 `adopted`. Any difference refuses by name
   and changes nothing (docs/migration-runner.md "The pre-runner fixture ledger"). Read back: the result names the
   retired table; `status`: `ledger true`, `version 8`, `fixture_ledger false`; the retired table holds the step-1
   rows.
6. **Re-run `provision.sql`** (superuser; idempotent): its place is after migration 8 and before any later function
   is created, which is where the base now is. Read back the roles it names (attributes re-asserted).
7. **Upgrade 9..16** (migration owner): `relaybrain-pg-migrate upgrade` (applies 9, 10, ..., 16, one transaction
   each; the runner refuses changed bytes and checks every result against its registered snapshot), then
   `relaybrain-pg-migrate verify` = `version 16, verified true`; the ledger row 14 carries sha256 `7497cb51…`.
8. **Provisioning past 8**, as a superuser, in this order: `provision-store.sql`, `provision-erasure.sql`,
   `provision-store-capabilities.sql` (`psql -v ON_ERROR_STOP=1 -f ...`; all idempotent;
   `provision-store-capabilities.sql` is one `BEGIN ... COMMIT` of its own, so a failure leaves none of it applied).
   Set the new logins' credentials the way the estate sets every login's (never from a file in Git). Read back:
   `has_column_privilege('relaybrain_store_reader','rb_publication.heads','tombstoned','SELECT')` = false; the
   executors of `rb_model.search_projections` among all non-superuser roles = `relaybrain_native` and
   `relaybrain_vector_owner`.
9. **Smoke**: `psql -v ON_ERROR_STOP=1 -f deployment/target-roles/smoke-store-capabilities.sql` as a superuser. It is
   one transaction that ends in ROLLBACK (below); it must print `store capabilities smoke: ok` and exit 0.
10. **Units**: the lifecycle unit first (with this sha it passes `lifecycle_apply` only the 13 keys registered
    migration 0005 admits, owner ruling E438(4), so today's 14-key snapshot applies); read back a fresh applied
    generation and `denied = false`; then the source unit; health and the served sha. Then the erasure drill the
    stage was ordered for.

## The verifier smoke inside BEGIN ... ROLLBACK

`deployment/target-roles/smoke-store-capabilities.sql` is read-only by construction: `BEGIN;`, one `DO` block,
`ROLLBACK;`. Inside it:

- `rb_model.verify_rollback(uuid,uuid)`: owner `relaybrain_migration_owner`, SECURITY DEFINER,
  `search_path=pg_catalog`; executable by exactly `relaybrain_ingest` and its owner among ALL non-superuser roles of
  the cluster (not only the `relaybrain_*` ones); 0011's `rollback_preparations_unverified_at_0011` CHECK absent; the
  five guard triggers (`preparation_immutable`, `rollback_preparation_insert_guard`, `rollback_activation_guard`,
  `verification_immutable`, `verification_no_truncate`) present and enabled;
- under `SET LOCAL ROLE relaybrain_ingest` (the verifier's real caller), a call with a random deployment and a random
  preparation must refuse with `rollback refused: unknown preparation` (23503), and one with a NULL deployment with
  22004: the function runs end to end as its caller and writes nothing;
- `rb_model.search_projections(...)`: owner `relaybrain_vector_owner`, SECURITY DEFINER, `search_path=pg_catalog`,
  executable by exactly `relaybrain_native` and its owner among ALL non-superuser roles; the owner holds no
  table-level SELECT on any of the seven tables it reads;
- under `SET LOCAL ROLE relaybrain_native`, a call from this (unbound) session must refuse with `vector binding`
  (42501);
- the journal's row count is the same before and after.

Any mismatch raises `store capabilities smoke: ...` and psql exits non-zero; the transaction is rolled back either
way. `tests/test_rollback_verifier_live.py` runs the file on the disposable database with negative controls (a
`relaybrain_*` executor and a role outside that prefix).

## Reverse (DEV only; in this order)

Trigger: the smoke, the erasure drill or a read-back fails and the fix is not forward on DEV, or the stage is to be
withdrawn. Each step reads back before the next. Nothing here deletes data: the staged database is RENAMED and kept,
and only the owner rules on it.

1. **Stop the units**: `systemctl stop relaybrain-pg-source relaybrain-pg-lifecycle`; confirm both `inactive` and
   that no `relaybrain_*` session remains (`SELECT usename, count(*) FROM pg_stat_activity WHERE usename ~
   '^relaybrain_' GROUP BY 1` returns no row other than the operator's own). Stop any erasure drill still running
   first; an open erasure request stays with the staged database in step 3.
2. **Redeploy the previous sha first**: reinstall `<previous sha>` (the recorded wheel and venv, S8 step 1); read back
   the installed sha. Nothing starts yet. (It comes before the restore so that no unit of the candidate sha can ever
   run against the restored, older schema.)
3. **Set the staged database aside**: check the dump's sha256 against the forward step-2 record; as a superuser
   connected to `postgres`: `ALTER DATABASE relaybrain RENAME TO relaybrain_staged_<utc>;` (no session may be
   connected to it; step 1 ensured that). It keeps every row, the retired fixture ledger and the erasure journal;
   it is never started against, and never dropped by this procedure.
4. **Restore into an EMPTY database**: `pg_restore --exit-on-error --create -d postgres
   ${ESTATE}/backup/<utc>-pre-stage.dump` as a superuser. `--create` creates `relaybrain` empty from `template0`
   with the dump's owner, encoding, locale, ACL and settings, and restores into it; `--exit-on-error` stops at the
   first error instead of continuing over a half-restored schema. (Not S9's "S8 steps 2-8 then pg_restore": those
   steps re-create objects the dump also carries and the restore collides with them.) The roles already exist
   (cluster-wide), so ownership and grants restore as dumped; their passwords live in the cluster, not in the dump,
   and are unchanged. Read back: `relaybrain-pg-migrate status`, again run from the candidate runner as in forward
   step 1 (the reinstalled `<previous sha>` prints no `fixture_ledger`), equals the forward step-1 record
   (`ledger false`, `version 0`, `fixture_ledger true`, the same `live_digest`); the fixture rows equal the step-1 rows;
   `to_regprocedure('rb_model.verify_rollback(uuid,uuid)')` and
   `to_regprocedure('rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)')`
   are both NULL; no `vector` extension in `relaybrain`; `datacl` and the settings equal the step-1 record. The
   restored deployment row is what the dump held (on the 23 Oct base: `denied = false` with a checkpoint whose last
   snapshot expired on 16 Sep, so nothing is served until a fresh trusted snapshot applies); never clear or set
   `denied` by hand.
5. **The new cluster roles** (`relaybrain_ingest`, `relaybrain_store_reader`, `relaybrain_erasure`,
   `relaybrain_vector_owner` and any other role the forward step-1 record does not list; one of the two, recorded):
   - **keep for a re-stage** (the default: the stage will be repeated after a fix): leave them; they own nothing in
     the restored database. The next forward stage re-runs the provisioning files, which re-assert every attribute and
     revoke before they grant, so nothing wider survives. Read back: none owns an object in `relaybrain` (`SELECT
     count(*) FROM pg_class WHERE relowner IN (SELECT oid FROM pg_roles WHERE rolname IN (...))` and the same over
     `pg_proc` and `pg_namespace` return 0).
   - **drop** (the stage is withdrawn for good): these roles still own the objects of the renamed staged database,
     so dropping them would need that database's objects reassigned or dropped first, which is a decision about the
     staged data and belongs to the owner. Do not drop them in this procedure.
6. **The image**: the primary stays on the pgvector image (it serves the restored database unchanged). Only if the
   image itself is to be reversed: docs/dev-pg-candidate.md S1a-R, after this reverse (the restored database carries
   no `vector`; the renamed staged one does and is unreadable for vector operations under `postgres:16`).
7. **Start the units** and read back: health, the served sha equals `<previous sha>`, the runner's `status` as in
   step 4. With `<previous sha>` the lifecycle unit is not started while the core's snapshot carries 14 keys (the
   previous code passes the whole payload, and 0005 refuses it, denying the deployment).
8. Record the reverse with the dump's sha256, the staged database's new name, the role choice of step 5 and every
   read-back.
