# Content-addressed storage and fenced job coordination (S1, card 635af901 subtask [2])

Status: **source-only private candidate.** Nothing here was executed against a database. No live
PostgreSQL ran, no network was used, no pin, CI, contract, grant or deployment file changed.
Subtask [2] is **not** complete and S1 stage completion is **not** claimed (contract `11cf00ce…:55`);
the card keeps its RB-5 (`7c6e4b6a`) dependency. Authority: contract `:55` ("isolated repository
adapters/DDL/lease/CAS/provider-validation tests"), `:35` (lease prototypes behind disabled
publication), foundation `f036340e…` `F:42`, `F:61`, `F:63`, `F:106`, `F:114`.

## What exists

- Migration `0009_content_and_jobs.sql`, hash-pinned in `migrations.REGISTRY` and `sql/registry.json`
  like `0001`–`0008`. Additive only: schemas `rb_content` and `rb_jobs`; tables `rb_content.objects`
  (digest, byte_length, media_type, created_at — **no payload column**, `F:106`), `rb_jobs.outbox`
  (id, effect_kind, created_at) and `rb_jobs.jobs` (`F:42` shape plus `max_attempts`, defined before
  the `attempts<=max_attempts` CHECK that references it). Every timestamp default is
  `clock_timestamp()`. The file issues **no `GRANT`**; like `0007`/`0008` it only carries
  `REVOKE ALL … FROM PUBLIC`. Role grants are an install/acceptance artefact (contract `:48`), not DDL,
  and a test asserts `0009` grants nothing.
- `cas.py`: `ensure_object` emits `INSERT … ON CONFLICT (digest) DO NOTHING RETURNING digest`, and on
  conflict re-reads the commitment and raises `ContentConflict` if byte_length or media_type differ
  (nothing is overwritten). `verify_digest` refuses any payload whose sha256 is not the claimed digest.
- `jobs.py`: `Outbox.enqueue` inserts the outbox row and its job row in the caller's transaction;
  `claim` emits `SELECT … FOR UPDATE SKIP LOCKED` on ready/expired rows plus `lease_epoch = lease_epoch + 1`
  and `lease_until = clock_timestamp() + …` in one statement; `commit_stage`, `renew` and `fail` all carry
  the four-predicate fence `WHERE id=%s AND lease_owner=%s AND lease_epoch=%s AND lease_until>clock_timestamp()`
  and raise `LeaseLost` unless exactly one row came back (`RETURNING id` on the primary key). `fail`
  applies bounded backoff plus jitter from an injected `random.Random` and dead-letters at `max_attempts`.
- Both adapters take a caller-supplied `FreshPrimaryTransaction` and never connect, commit, roll back,
  close, retry, open files or touch the network (D2). No module-global clock or random source. Python
  binds identities, counts and durations only — never a wall-clock timestamp.

## What the tests prove

Deterministic, in-process, fake transaction doubles (`tests/test_foundation_cas.py`,
`tests/test_foundation_jobs.py`): statement shape, bound-parameter shape, conflict refusal, one-byte
digest mutation refusal, the fence predicates, `LeaseLost` on zero rows, the stale-worker drill
(epoch N loses to N+1 with no publication statement emitted), crash seams (after `ensure_object`,
between outbox and job insert, at stage commit — the fault propagates and no compensating write is
emitted), registry round-trip and byte-flip integrity failure, the exact `rb_content.objects` column
set, and the no-grant/no-driver controls. Seven mutants were run once each and reddened the named
assertions (see the commit message).

## What is NOT proven — open S1 obligations

- **`F:114`: live drills now exist (slice N0, `tests/test_f114_live_drills.py`), pending independent
  review and owner acceptance.** On a disposable PostgreSQL 16 they run 100 concurrent
  `ensure_object` attempts for one digest (one row, one `created`, divergent metadata refused and
  never overwritten) and four 100-race fenced-job scenarios (other owner, same-owner restart, expired
  lease against a reclaimer, impostor with the live epoch) with zero stale publication and distinct
  concurrent claims. `scripts/f114_mutation_proof.py` turns them red for each removed guard. How to run
  them: README, "Live PostgreSQL drills (F:114)". The drills skip without `RB_TEST_PG_DSN`; since N1 CI
  sets it for a pinned postgres:16 service and runs them. "Publication" in the drill is a stand-in row written after the fenced stage commit
  in the same transaction; the S2 publication path itself does not exist yet.
- Outside the drills, no real concurrency is exercised; the deterministic tests' one-row fake is a
  simulation of the fence, not evidence about PostgreSQL.
- The advisory migration lock and role-negative tests exist since N1 (docs/migration-runner.md);
  reader/writer schema compatibility and the retention/erasure path for `rb_content.objects`
  (`F:106`) are untouched.
- No publication path, write surface, Governor, journal record kind or generation pointer exists here.

These need a real PostgreSQL under an owner-approved acceptance round and remain open.

## Red-proof record (each mutant applied once, then reverted; `git diff --stat -- src/ tests/` empty between mutants)

| Mutant | Reddened test(s) | Why that set is expected |
|---|---|---|
| M1 drop `SKIP LOCKED` from the claim | `test_claim_uses_for_update_skip_locked_and_epoch_increment` | only the claim-shape assertion measures it |
| M2 drop `lease_until>clock_timestamp()` from the fence | `test_commit_stage_binds_all_four_fence_predicates` | only the predicate assertion measures the fence text |
| M3 `_fenced` returns a synthetic row on zero matches | `test_zero_affected_rows_raises_lease_lost_for_every_fenced_write`, `test_stale_worker_drill_epoch_n_loses_to_epoch_n_plus_one` | both measure "zero rows must raise `LeaseLost`" — one directly, one through the epoch N vs N+1 drill |
| M4 `DO NOTHING` -> `DO UPDATE SET byte_length=EXCLUDED.byte_length` | `test_ensure_object_conditional_write_and_conflict_refusal` | only test 1 asserts the conditional-write text and that no UPDATE is emitted |
| M5 `lease_until = %s` bound to `datetime.datetime.now()` | `test_claim_lease_until_from_database_clock_no_python_timestamp`, `test_adapters_carry_no_connection_lifecycle_or_io_names`, `test_fail_retries_until_ceiling_then_dead_letters` | the clock assertion (regex + no `datetime` parameter); the D2 source control, because `import datetime` is now a module-level clock source; and the dead-letter test's sweep asserting no `datetime` is bound by any statement in its flow |
| M6 flip one byte of `0009` without updating the hash | `test_registry_round_trip_and_wholesale_json_equality` (ERROR: `migration integrity failure`) | only the registry test calls `registered_migration(9)`; the DDL tests read the file bytes directly by design so a hash defect is reported once |
| M7 add `payload bytea` to `rb_content.objects` with the hash updated in both registries | `test_objects_ddl_exact_column_set_no_payload` | only the negative control asserts the exact column set; the registry stays consistent, so test 7 is green |

Every mutant compiled and imported (an import error proves nothing). After each revert the targeted
run (`tests.test_foundation_cas tests.test_foundation_jobs tests.test_foundation_postgres_contract`)
was green: 32 tests.
