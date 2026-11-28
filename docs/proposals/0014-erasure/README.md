# Proposal: migration 0014_erasure (default store N2b) — for the owner's ruling

**Not registered, not applied to any installed base.** The ratified default-store design (section 13, row N2b)
calls for "an owner-ruled migration replacing the delete-refusing triggers with one journalled erasure path"; the
same wording stands in `0011_generations.sql` ("Relaxing the CHECK is a later, owner-ruled migration") and
`docs/foundation-revisions-chunks.md` (deferred item 4, "the owner-ruled migration"). The design's ratification
approved building one; it did not rule a shape. This directory is that shape, written out for the ruling:

- `0014_erasure.sql` — the migration, exact SQL;
- `provision-erasure.sql` — its role provisioning (one login, `relaybrain_erasure`);
- the executor `src/relaybrain/foundation/postgres/erasure.py` and the drill `tests/test_erasure_live.py`, which
  apply both files to disposable databases; `docs/erasure.md` describes the path, the measurements and the policy.

## What the ruling would accept

1. **The journal.** `rb_erasure.requests` (one row per erasure, written first, with a plan of every key it removes;
   closes once, with its receipt), `rb_erasure.steps` (one row per step, fixed order, each database step with its own
   xid) and `rb_erasure.horizons` (the horizon evidence of compaction). Append-only, no TRUNCATE.
2. **Replacing the delete-refusing triggers.** The trigger FUNCTIONS of `vector_artifacts`, `chunks` and
   `revisions` (0011/0012) get new bodies: same triggers, same messages, UPDATE still always refused, DELETE refused
   except for a row covered by the open request this transaction's step acts for. No registered file is edited; the
   bodies are replaced by `CREATE OR REPLACE FUNCTION` in 0014.
3. **New guards** with the same rule on `projections` (0013) and `objects` (0009), which had no delete trigger, and
   TRUNCATE refused on all five tables.
4. **Insert and head guards** while a request is open (the plan stays complete): new triggers on `revisions`,
   `chunks`, `projections`, `rb_lexical.entries` (insert) and `rb_publication.heads` (update). The insert guard
   takes `FOR KEY SHARE` on the reference's head row before it looks for an open request (open takes `FOR UPDATE`),
   so a racing writer is either in the plan or refused. These add a lookup and a row lock on the hot write paths of
   0003, 0008, 0012 and 0013 (the lock does not conflict with a publication's own head update). Every database step
   and close re-derive the plan from the reference and refuse keys outside it.
5. **The head redaction.** Erasure keeps the tombstoned head and its `content_sha256` (the hash commitment R-d allows)
   and redacts its title at a new publication version. Without it, the title of an erased document stays live.
6. **VACUUM FULL instead of VACUUM, after the xmin horizon.** The design says "VACUUM"; the measurement
   (docs/erasure.md section 3) shows a plain VACUUM leaves deleted heap/TOAST bytes in the pages and deleted lexemes
   in the GIN index, and a VACUUM FULL while any older snapshot is open copies the deleted rows into the new files.
   So does a VACUUM FULL while a transaction id at or before the deletes is still running in ANY database of the
   cluster (prepared transactions included): every new snapshot lists it, the rewrite's own included. The proposal
   waits (bounded) until no such xid runs anywhere (the checking transaction's snapshot xmin is past the deletes'
   xid), no snapshot of this database and no replication slot holds the horizon at or before it, has the database
   check and record that (`mark_horizon`), rewrites the seven affected tables, and verifies by filenode that every
   file was replaced after the mark, checking the horizon again after the rewrite (`record_compaction`). Stricter
   than the design text; it costs an ACCESS EXCLUSIVE rewrite per compaction and waits for long transactions in
   every database of the server. One window stays, stated in the receipt: a standby connecting with
   `hot_standby_feedback` during the rewrite can move the horizon back after the check.
7. **The planner-statistics residual.** The compaction's ANALYZE regenerates the live statistics, but superseded
   `pg_statistic` rows keep sampled values until a superuser or the database owner rewrites that catalog. The path
   is given neither power; the receipt states the residual and its bound, and `Eraser.rewrite_statistics` is the
   operator act that removes it (docs/erasure.md section 4), checked before and verified after by the database
   (`mark_statistics`, `record_statistics`) and journalled as the request's `statistics` row (the receipt's
   addendum). The ruling decides whether that operator act stays separate (as proposed) or becomes a required step
   with a privileged connection.
8. **Roles.** `relaybrain_erasure`: USAGE on `rb_erasure`, EXECUTE on twelve SECURITY DEFINER functions, nothing else.
   The compaction runs as the table owner (`relaybrain_migration_owner`); PostgreSQL 16 has no delegable VACUUM
   right (`pg_maintain` arrives in 17).

## Review notes (the writer's, for the independent review)

- **What it changes for every other path:** nothing a runtime login could do before. No login held DELETE or
  TRUNCATE on these tables; the owner loses the ability to delete or truncate them outside an erasure (it keeps the
  power to alter triggers, as before).
- **Equivalent behaviour kept:** the trigger names, timings and refusal messages of 0011/0012 are unchanged (the
  existing tests and messages hold); `projection_guard` (0013) is untouched.
- **Ordering inside `run_step`:** projections before chunks before artifacts (foreign keys), revisions before objects
  (foreign key), the head last; the filenode baseline is taken after the last delete.
- **Shared content:** artifacts and commitments still referenced elsewhere are retained and counted; the CAS step
  re-checks references under per-digest advisory locks, and `record_cas` re-verifies the executor's accounting
  (every planned digest exactly once, nothing referenced erased, nothing unreferenced retained).
- **The horizon:** decided by the checking transaction's own snapshot xmin (running xids of every database,
  prepared ones included; `xid8`, so no wraparound) and by `pg_stat_activity.backend_xmin` of this database and of
  walsenders, `pg_replication_slots` (`xmin`, `catalog_xmin`); the holders of a running old xid are named from
  `pg_stat_activity.backend_xid` and `pg_prepared_xacts` of every database. All are readable by the function owner;
  the per-holder comparisons use `age()`, so they hold across xid wraparound within the usual 2^31 window. It is
  conservative (a slot's `catalog_xmin`, a vacuum worker's snapshot and any old xid of any database count).
- **The setting `rb_erasure.request`:** any session can set it; only a session that can DELETE (the owner) is
  affected, and only for rows of an OPEN request (tests: a forged setting does not cover another reference). No
  runtime login may ever be granted DELETE.
- **Not in this proposal, waiting for the same ruling:** the rollback reconciliation verifier (relaxing 0011's
  `reconciled=false` CHECK, design 6.3, `foundation-generations.md:111`). Elsewhere: the S5 restore's re-application
  of receipts (N9) and the CAS writer's lock discipline (N5).
- **Snapshot:** registering it means adding `0014_erasure.sql` with its line in `migrations.REGISTRY` and
  `sql/registry.json`, re-deriving `sql/schema-snapshots.json`, moving `provision-erasure.sql` into
  `deployment/target-roles/`, and adding `rb_erasure` to the store role census (`tests/test_store_roles_live.py`).

## Proof run against it

`tests/test_erasure_live.py` (18 tests) and the erasure half of `scripts/erasure_mutation_proof.py` (X1-X27): see
docs/erasure.md section 6.
