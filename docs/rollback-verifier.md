# The rollback reconciliation verifier (migration 0015; default store N2b)

Status: **private candidate, tested against a disposable PostgreSQL 16 + pgvector only.** Authority: the ratified
default store design, section 6.3 ("Rollback is prepared but refused at this base until the tombstone and ACL
reconciliation verifier ships (`foundation-generations.md:111`, `:180-183`); N2b delivers it"), F:77 as
`docs/foundation-generations.md` quotes it ("Rollback head only to a fully retained compatible generation whose data
is reconciled with current tombstones/ACLs; rollback never restores obsolete permission state"), and the owner's
ratification of the erasure proposal 0014 together with this verifier.

## What 0011 left, and what 0015 changes

`0011_generations.sql` recorded a rollback preparation's reconciliation claim (`reconciled_through_publication_version`)
as UNVERIFIED and made `reconciled=true` unrepresentable (`CONSTRAINT rollback_preparations_unverified_at_0011
CHECK(reconciled=false)`), so `generations.activate_rollback` could never move the pointer. `0015_rollback_verifier.sql`
(registered; 0011 is not edited):

- **journals** every verification in `rb_model.rollback_verifications` (deployment, preparation, the verifying
  transaction's `xid8`, target, from-generation, epoch, the publication version and the number of current revisions it
  checked); append-only, no TRUNCATE;
- **relaxes the 0011 CHECK by name** (`ALTER TABLE ... DROP CONSTRAINT rollback_preparations_unverified_at_0011`) and
  puts three guards in its place:
  - `rollback_preparation_insert_guard`: a preparation is always inserted with `reconciled=false` (for every role,
    the table owner and the superuser included);
  - `rb_model.immutable_preparation` (the 0011 trigger `preparation_immutable`, its message, a new body): the one
    UPDATE it admits is `reconciled` false -> true with every other column unchanged, in a transaction that journalled
    a verification of that row; DELETE and every other UPDATE stay refused;
  - `rollback_activation_guard` on `rb_model.processing_generations`: the rollback edge retired -> active is refused
    in any transaction that did not journal a verification of a preparation targeting that generation;
- **adds `rb_model.verify_rollback(deployment, preparation)`**, SECURITY DEFINER (`search_path=pg_catalog`), owned by
  the table owner like the erasure path of 0014, executable by `relaybrain_ingest` only
  (`deployment/target-roles/provision-store-capabilities.sql`). It is the only writer of the journal and of
  `reconciled=true`.

`generations.activate_rollback` calls the verifier in its own transaction, then moves the pointer only if the persisted
preparation reads `reconciled=true`; the activation guard makes the verification and the pointer change one atomic
step: a verification committed earlier does not let a later transaction activate.

## What the verifier checks

Under row locks on the preparation and on the generation pointer (`FOR UPDATE`), in this order; the first that fails
refuses with its own message (SQLSTATE 23514 unless stated), and nothing is written:

| check | what | refusal |
|---|---|---|
| R1 | the preparation exists in this deployment | `rollback refused: unknown preparation` (23503) |
| R2 | the pointer still names the preparation's from-generation at the preparation's expected epoch | `... the generation pointer moved since the preparation` |
| R3 | retained: the from-generation is `active` and the target `retired` | `... the target must be retired and the from-generation active` |
| R4 | compatible: equal dimensions and metric | `... incompatible generation (dimensions or metric differ)` |
| R5 | retained: the target's per-generation projection index (`projection_hnsw_<sha256(deployment/generation)>`) exists | `... projection index is missing` |
| R6 | no erasure request is open in the deployment | `... an erasure is open in this deployment` (55006) |
| R7 | the claim: `reconciled_through_publication_version` is at or past every head's current publication version | `... publication version N is past the reconciled version M` |
| R8 | tombstones: the target holds no chunk and no projection of ANY revision of a tombstoned reference | `... the target holds rows of N revision(s) of tombstoned references; erase them first` |
| R9 | ACLs: at the current publication state the target and the active generation hold projections of exactly the same current revisions (both directions) | `... the target lacks projections of N current revision(s) ...` / `... holds projections of N current revision(s) the active generation does not` |

On success it journals one row and sets `reconciled=true` (once; a later verification of the same preparation
journals again and changes nothing else), and returns the evidence as JSON.

## Readings where the text left a choice (the strictest evaluable one is applied)

The design and F:77 name the conjuncts but not their evaluation at this schema. Readers judge every row through its
reference's CURRENT head, Compartment and tombstone (`docs/erasure.md` section 1: a revision, chunk or projection
carries no readability of its own), so what a rollback can change is which rows exist under the pointer, not how a row
is judged. The verifier therefore checks the data the target would serve:

- **"reconciled with current tombstones"** (R8): the strictest reading, that a tombstoned reference has NO row in the
  target at any revision, not only none at its current version. A tombstone hides; it does not remove. A target built
  before the tombstone still holds the reference's earlier rows, and a rollback would bring them back under the
  pointer (hidden by the tombstone predicate alone). So the reference must be erased first (0014 removes the rows of
  every generation). The live test shows this is satisfiable: refused with the rows present, activated after the
  erasure. While any erasure is open (R6) the rows of its plan may be half removed, so the verifier refuses.
- **"reconciled with current ACLs"** and "never restores obsolete permission state" (R9): at the current publication
  state, the set of current revisions the target projects equals the active generation's. Every ACL change of a head
  (a Compartment move, a tombstone) is a new publication version (`rb_publication.version_guard`, 0003), and a row
  is admitted only for its head's current version and hash, so a row published under an earlier permission state is
  never admitted by either generation; with equal current sets, the pointer change alters nothing any current head,
  Compartment or tombstone admits, in either direction. Requiring the target to hold no row of any superseded revision
  was considered and not applied: superseded rows exist in every generation (revisions are history), are never
  admitted, and can be removed only by erasing the whole reference, so that reading would make a rollback unreachable.
- **the caller's claim** (R7): `reconciled_through_publication_version` is checked, not trusted: it must be at or past
  the highest current publication version of the deployment's heads, so any publication change after the claim
  requires a new preparation (the claim is part of the preparation's identity).
- **the retention window** (F:135) stays the caller's bound checked at preparation against the database clock; the
  verifier does not re-check it (no window is persisted).
- **the race window**: the checks read heads, revisions and projections at READ COMMITTED inside the verifying
  transaction; the pointer and the preparation are locked. A tombstone or publication committed after a check moves a
  head to a new version, whose rows the target does not hold until written, so such a race can hide a reference after
  the rollback, never admit an obsolete row.
- **cost**: R8 and R9 read every head and current revision of the deployment once, at rollback time only.

## Proofs and where they are

- `tests/test_rollback_verifier_live.py` (PostgreSQL 16 + pgvector, built by the runner, 22 tests): a reconciled
  rollback verified, journalled and activated in one transaction (pointer to the target at epoch 3, statuses
  swapped, one journal row); one test per check in a state where only that check fails, asserting its message and
  that nothing changed, through the verifier and through `generations.activate_rollback` as the ingest worker; R6 and
  R8 then satisfied (erasure closed; the tombstoned reference erased) and the rollback activated; R8 also for a
  CHUNK-only row (a target chunk of an earlier revision of a tombstoned reference with no projection of it, read
  directly as the outside anchor), refused, then erased and activated; the insert guard (owner, superuser, ingest);
  the update guard, conjunct by conjunct: no flag without a verification in the same transaction, no other change of
  a verified row, no DELETE; in ONE transaction that verified P, another unverified preparation Q's flag refused (the
  journal row must name the row it marks), with the control that the same transaction without that UPDATE commits
  P's flag alone; reconciled false -> true together with a change of `reconciled_through_publication_version` or of
  `expected_epoch` refused even when the transaction's journal names that preparation, with the control that the
  flag alone is then admitted (the journal row is written directly by the superuser there: the verifier always sets
  the flag itself, so that is the only way to isolate the conjunct; see "Who stands outside the guards" below); the
  activation guard, conjunct by conjunct: a verification committed earlier does not let a later transaction
  activate, and in ONE transaction as the ingest worker that verified P (targeting T), replacing the pointer by
  another retired, compatible, never-verified generation Y and moving Y retired -> active is refused (the journal row
  must name the generation it activates), after which P still activates T; the append-only journal; least
  privilege; the DEV smoke (below) inside one rolled-back transaction, with a negative control (one guard trigger
  disabled: the smoke fails and names it), and its executor census over ALL non-superuser roles (a grant to
  a role outside the `relaybrain_` prefix fails it by name, which the earlier `relaybrain_*`-only census missed).
- `tests/test_rollback_verifier.py` and `tests/test_foundation_generations.py` (pure): the 0015 text (the CHECK dropped
  by name, the three guards, the only writers, search paths, no GRANT, the check order) and the adapter's statement
  order (the verifier after the preparation read and before any UPDATE; a refusal writes nothing).
- `scripts/rollback_verifier_mutation_proof.py`: control green (22 tests), then eighteen mutants, each one check, one
  guard or one guard conjunct removed from the function in the disposable database only (0015's bytes are hashed
  before and after), each red on its test: R1-R9b, G1-G4 as before, and four conjunct mutants that must be red on
  their test and on NO other: G3b (the activation guard without `v.generation_id=NEW.id`), X1 (the update guard
  without "every other column unchanged"), X2 (the update guard without `v.preparation_id=OLD.id`), X5 (R8 without
  its chunk branch).

## Who stands outside the guards

The guards bind every login below the table owner: the ingest worker, the store reader, the native login and the
erasure login hold no right on the journal, and none can write `reconciled`. The table owner
(`relaybrain_migration_owner`) and a superuser can INSERT into `rb_model.rollback_verifications` directly (the journal
refuses UPDATE, DELETE and TRUNCATE for every role, but has no insert guard), exactly as they can disable a trigger or
drop the function: a journal row written that way satisfies the update and activation guards. The guards make a
reconciled rollback depend on the journal; they do not defend against the owner of the tables. The owner login has
CONNECTION LIMIT 1, runs only the migration runner and is never a runtime login (docs/migration-runner.md).

## The DEV smoke

`deployment/target-roles/smoke-store-capabilities.sql`, run as a superuser after a stage (docs/store-capabilities-stage.md),
is one transaction that ends in ROLLBACK: it checks the verifier's owner, definer, search path and executors, that
0011's CHECK is gone and the five guard triggers are enabled, calls the verifier AS `relaybrain_ingest` with an
unknown preparation (R1's refusal) and a NULL deployment (22004), checks the bound vector search's owner, executors and
the owner's column-only grants, and that the binding refuses an unbound session (42501), then compares the journal's
row count before and after. It grants nothing and leaves nothing behind; it prints `store capabilities smoke: ok`.

## Remaining (named, not done here)

- **A concurrency test (X6)**: two transactions verifying and activating against the same pointer at the same time.
  The pointer and the preparation are locked `FOR UPDATE` and the epoch is compared, so the second must refuse or wait;
  no live test races them yet.
