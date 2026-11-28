# The importer's CAS and revision writes (card 635af901, Q4 condition C2)

Status: **source-only private candidate.** Nothing here was executed against a database. No live
PostgreSQL ran, no provider was called, no network was used, no legacy SQLite database was migrated,
no DDL was added, **no migration and therefore no registry pin bump**, no CI, contract, grant or
deployment file changed, nothing was pushed and no board field was written. Subtask `[0]` is not
complete, subtask `[1]`'s live equality run is still open, and card `635af901` keeps its RB-5
(`7c6e4b6a`) dependency. Authority: the delivered `0012` DDL, the recorded conditions of
`Q4-ORDERING-COMPATIBILITY-REVIEW.md` (sha256 `58d0fd0b…`, which ratifies nothing and says so), and
contract `:55`/`:57`. Base `d29a153a` (the reviewed `[0]` tip). **No `F:` line is load-bearing for
this slice**, which is why it was chosen: the pinned S1 design is unreadable as `operator` and every
`F:` citation in the register is corroborated, not verified.

**No part of this slice depends on, or is justified by, any acceptance threshold.**
`RELAYBRAIN-ACCEPTANCE-THRESHOLDS-PROPOSAL.md` is an unratified proposal under revision. This work
measures no latency, no scale, no quality and no recovery figure. "This does not meet threshold X"
is not a finding against it.

## What it is for

`0012` declares `FOREIGN KEY(content_sha256) REFERENCES rb_content.objects(digest)` on
`rb_content.revisions`. The importer wrote `rb_publication.heads` rows carrying `content_sha256`
(`migration_equality.py`, the head statement in `plan_import`) and **no `rb_content.objects` row
anywhere** — re-verified at the base, not taken from the note: `git grep -n "rb_content\.objects"
d29a153a -- "*.py"` returns only `cas.py`, `protocols.py`, `vector_artifacts.py`, `revisions.py`'s
join and test files. So no migrated ref could receive a revision row, and therefore no migrated
content could be chunked, embedded or retrieved. That is Q4 C2, recorded as blocking. This slice
discharges it.

## What changed

Three files. `src/relaybrain/foundation/postgres/migration_equality.py` — **`plan_import`,
`apply_plan` and the constants they need, nothing else**; every other function is byte-identical.
One new test module, one mechanical drift commit against the existing suite, and this document.

**`plan_import` emits, in the Q4 order** (authority rows unchanged → objects → heads → revisions):

- **`rb_content.objects`**, one statement per **distinct** digest, sorted by digest,
  `VALUES(%s,%s,NULL)` with `media_type` a literal `NULL` (the legacy schema has no such column and
  inventing one would be fabrication), `ON CONFLICT (digest) DO NOTHING` mirroring `cas.py`. Two
  refs carrying the same hash with **different** `byte_length` is a self-inconsistent
  caller-supplied export and refuses (`MigrationRefused`, "object length disagreement for digest …")
  **before any statement is built**.
- **`rb_content.revisions`**, one row per imported head, sorted by ref, `publication_version` the
  literal `1` — the version the head above is written at — `content_sha256` the head's digest, and
  `created_at` an explicit `NULL` (Q4 C4: the import clock is not the content's provenance). A
  **tombstoned head still gets a revision row** and **no tombstone value is carried** (Q4 §2).
- `counts` gains `rb_content.revisions`; the plan carries `content_objects` explicitly, sorted by
  digest, because the object set cannot be expressed as a per-deployment count.
- `TARGET_TABLES` gains `rb_content.revisions`, so `EMPTY_TABLES` does too — a fresh deployment must
  have no revisions. **`rb_content.objects` is in neither** (Q4 C5): it has no `deployment_id`
  column, so the `… WHERE deployment_id=%s` count shape cannot express it, and requiring the shared
  CAS table to be empty would refuse a perfectly legal import into an estate that already holds
  content.

**`apply_plan` adds exactly one thing**: after the existing per-table count check, a single
statement reads every planned digest back (`SELECT digest,byte_length FROM rb_content.objects WHERE
digest = ANY(%s)`) and refuses unless the stored `{digest: byte_length}` mapping **equals** the
planned one. Nothing else in `apply_plan` changes. `export_legacy`, `reverse_export`,
`verify_reverse`, `reversible_projection`, `round_trip` and `rollback_decision` are untouched.

## PROVISIONAL DESIGN READINGS — not accepted design, not quoted foundation text

No acceptance or ratification is implied. Each is the writer's fail-closed default for the owner to
rule on.

- **Q5 — the migrated `revision_id`. A deterministic v5 UUID, and this is a ONE-WAY choice.**
  `rb_content.revisions.id` is a surrogate `uuid`. `plan_import` is a pure, replayable function
  whose output `apply_plan` re-derives and compares byte-for-byte against the plan it was handed, so
  a `uuid4()` id would make two derivations of the same export differ and **break that control
  outright**. The id is `uuid5(REVISION_NAMESPACE, deployment + "\x00" + ref + "\x00" + "1")` with
  `REVISION_NAMESPACE` a module-level literal fixed once in source
  (`b06150d8-c472-5175-93bd-3210c240e743`, derived as
  `uuid5(uuid.NAMESPACE_URL, "urn:relaybrain:rb_content.revisions:legacy-import")` and written down
  as a literal so a reviewer can recompute it). **Changing this constant after any import has run
  orphans every chunk keyed on the old id.** It must be ruled before any import runs. `uuid4` is
  asserted never to be called on this path.
- **Q6 — a digest the shared CAS table already holds.** `rb_content.objects` is deployment-unscoped
  and shared: another deployment may legitimately hold the same digest. A bare `INSERT` would fail
  the whole import on a collision; a plain `DO NOTHING` would **silently** accept a stored row whose
  `byte_length` differs from the planned one. The default is conflict-free insertion **plus** the
  post-insert read-back above. Silence on a mismatch is the failure mode this project keeps finding;
  it is closed here rather than trusted.

Carried from Q4 and not reopened: C1 (no FK, trigger or constraint added to `heads` or `objects` —
this slice adds **no DDL at all**), C3 (`revisions.record`'s same-transaction head re-read, already
delivered), C4 (nullable `created_at`, now used by passing explicit `NULL`), C6 (U1 documented, not
fixed).

## Tests and the red proof

`tests/test_migration_import_content.py`, eleven tests, all new assertions here. A synthetic export
dict sealed with the module's own digest helper and a locally declared recording double (the
`test_migration_equality.py` shape; test modules do not import each other). Targeted runs only, in a
clean `env -i` with `PYTHONPATH=src:tests`; never `discover`, never a broad suite.
`tests/test_migration_equality.py` stays the owner of every property it already covers and is re-run
**only** to show the mechanical drift edit is the whole of its change — never as evidence for a new
property.

| ID | Test | Proves |
|---|---|---|
| I1 | `test_plan_emits_one_object_commitment_per_distinct_digest` | dedupe across refs sharing a hash; digest order; `media_type` NULL; `ON CONFLICT (digest) DO NOTHING` and no `DO UPDATE` |
| I2 | `test_object_statements_precede_heads_which_precede_revisions` | the Q4 order asserted **positionally** on statement indexes, not by comment |
| I3 | `test_disagreeing_byte_length_for_one_digest_refuses_before_any_statement` | `MigrationRefused`, and the recording connection logs nothing |
| I4 | `test_revision_rows_are_written_for_every_head_including_tombstoned` | one per head, `publication_version` 1, the tombstoned ref included, no boolean bound at all |
| I5 | `test_revision_created_at_is_explicit_null` | Q4 C4 — the column is named and the bound value is `None`, not a clock read |
| I6 | `test_revision_ids_are_deterministic_and_never_uuid4` | replay equality; ids pinned to written-down literals; a changed ref, version or deployment changes the id; `uuid4` patched to raise is never reached |
| I7 | `test_expected_plan_control_still_holds_across_the_new_statements` | the re-derivation control survives the new rows, and three separate tamperings of the new statements are refused |
| I8 | `test_apply_verifies_every_planned_digest_and_refuses_a_divergent_stored_length` | Q6 — one read-back statement, every planned digest in it, a divergent stored length refuses, an identical pre-existing row does not, and the stored row is never overwritten |
| I9 | `test_target_tables_gained_revisions_and_not_objects` | membership as sets, with the `deployment_id`-shape reason (Q4 C5), and that `counts` and `TARGET_TABLES` agree |
| I10 | `test_counts_cover_revisions_and_the_object_set_is_carried_separately` | `counts["rb_content.revisions"]`, `content_objects` present, sorted, and surviving a `plan.json` round trip |
| I11 | `test_missing_byte_length_still_refuses_before_any_object_statement` | the pre-existing schema gate still fires first — measured by which refusal wins when both defects are present |

### Mutants

Twelve, one at a time, each applied with guaranteed restoration, `git status` empty and HEAD
unchanged between them, `__pycache__` cleared each time. **Three cross-assertions were narrowed in a
separate tests-only commit before this proof** (`34955aa`): I6 compared a whole id dict that a
missing row also reddened; I7 and I8 ran on the tombstone-bearing export; I10 held a
`TARGET_TABLES` membership rule that belongs to I9. No property was removed — each assertion still
exists, in the test that owns it.

| # | Mutation | Reddened | Named green set held |
|---|---|---|---|
| M1 | one object statement per ref, not per distinct digest | I1 | I4 |
| M2 | object statements moved after the heads (a genuine move) | I2 | I1 |
| M3 | cross-ref `byte_length` agreement check dropped | I3 | I1 |
| M4 | revision row skipped when the head is tombstoned | I4 | I2 |
| M5 | `created_at` omitted instead of an explicit `NULL` | I5 | I4 |
| M6 | id minted with `uuid4()` | I6 **and I7** (as the selection names it) | I4 |
| M7 | `REVISION_NAMESPACE` changed, nothing else | I6 | I1 |
| M8 | read-back compares key sets only, not values | I8 | I10 |
| M9 | read-back statement dropped entirely | I8 | I7 |
| M10 | `"rb_content.objects"` added to `TARGET_TABLES` | I9 **plus I7, I8** (see note) | I10 |
| M11 | `ON CONFLICT … DO UPDATE SET byte_length=EXCLUDED.byte_length` | I1 | I8 |
| M12 | the `byte_length` gate moved below the object emission | I11 | I3 |

**Honesty note.** **M10** is wider than the table and was deliberately **not** narrowed further.
Adding `rb_content.objects` to `TARGET_TABLES` does not merely change a membership: `apply_plan`
indexes `plan["counts"]` by `TARGET_TABLES`, so every plan becomes unrunnable and the two tests that
actually apply a plan raise on the missing count. Narrowing that away would mean removing the apply
call from I7 and I8 — deleting real properties to tidy a table. It is reported, not reworked.
**M6**'s second red is I7, which the selection itself names, and is the point: a random id breaks
the expected-plan control.

## UNVERIFIED register

Carried verbatim from `NEXT-SLICE-SELECTION-5.md` §11. A bare `:NNN` anchor is
`migration_equality.py` **at the base `d29a153a`**; this candidate's own commits moved lines in that
file, so the anchors are read against the base, not against the tip.

- **No PostgreSQL ran.** No statement this slice adds was ever parsed or executed by a database. The
  `0012` foreign keys it exists to satisfy remain **unexecuted**; that the emitted order actually
  satisfies them is argued from the DDL text and the single-transaction structure, **not observed**.
  `ON CONFLICT (digest) DO NOTHING` behaviour, `= ANY(%s)` parameter binding and immediate-FK
  ordering are all unproven against a real server.
- **The doubles cannot fail like the real thing.** `FakeConnection`/`FakeCursor` answer as told; a
  refusal proven against a double is a refusal in the *planner*, not in PostgreSQL.
- **The import has never been run end to end.** No legacy SQLite database was migrated in this
  slice. The `F:114` drills exist since N0 and the PostgreSQL side of the equality run (apply, reverse
  export, round trip, rollback decision) runs on a real database since N1
  (`tests/test_migration_equality_live.py`); a real legacy database has still never been imported.
- **`_cas_length`'s verification is inherited, not re-proven.** This slice trusts that a
  `byte_length` in the export was hash-verified at export time (`:159-171`). An export fabricated by
  hand can still carry a consistent-but-false length, and nothing here re-reads bytes.
- **Q5 and Q6 are unruled.** The namespace constant and the `DO NOTHING`+read-back shape are
  writer-chosen fail-closed defaults. **The namespace is one-way**: changing it after data exists
  orphans every chunk. If the owner rules otherwise it must be ruled before any import runs.
- **Provenance is honest only for the new revision rows.** `objects.created_at` still stamps the
  import clock (deferred item 7), so F:21's unknown-provenance requirement is satisfied on one of
  the two new tables, not both.
- **The `F:` citations are second-hand** (header caveat) — though, by construction, none is
  load-bearing for this slice.
- **The base is an unintegrated private chain.** `[2]`, `[3]`, `[4]` and `[0]` are reviewed
  candidates, not acceptances; `origin/codex/dev-pg-candidate` is still `ffbd2953`. This candidate
  inherits every UNVERIFIED item of all four.
- **`Q4-ORDERING-COMPATIBILITY-REVIEW.md` ratifies nothing** — it says so itself. Its conditions are
  technical evidence the writer follows, not accepted design.

## DEFERRED BY DESIGN — a reviewer must not attack these

Carried verbatim from `NEXT-SLICE-SELECTION-5.md` §10, under the same anchor convention. One
substitution: item 10's cross-reference is to the selection's §8, which this document does not have;
the equivalent statement is in this document's header.

1. **Chunk rows for migrated content** (Q4 step 7). Vehicle: the next slice. Withheld because a
   chunk requires a `rb_model.processing_generations` row, which does not exist at import time.
   **"The importer writes no chunks" is not a finding.**
2. **U1, the oversize-object asymmetry** (`objects.byte_length` unbounded vs the head's 16 MiB cap).
   Vehicle: a change to `cas.ensure_object`, a reviewed module. Documented per Q4 C6, not fixed.
3. **U4 and compartment state** — representable-but-unreleasable classes. Already fail-closed on the
   import path (`:326`, and `final_access.py:17`/`0008:48` on release). Not this slice's business.
4. **D1, head versions with no revision.** Structural: `heads` mutates in place and `0003` may not be
   altered. `rb_content.revisions` is a **forward-only record from the moment 0012 lands**, and every
   migrated ref enters at version `1` by construction (`:352`). A gap is not data loss and must be
   written down as such.
5. **D3, lexical entries with no revision.** Report-only census at most; a constraint would put an
   enforcement edge on the `0008` security path.
6. **The reverse export does not carry `rb_content.revisions`.** Correct and deliberate: every
   imported revision row is exactly `(ref, 1, head.content_sha256)` and is fully derivable from the
   head the reverse export already reads (`:445-448`). Round-trip equality is unchanged.
7. **`objects.created_at` stamps the import clock.** `0009:11` is `NOT NULL DEFAULT clock_timestamp()`;
   only a migration could change it, and this slice adds none. Noted, not repeated — the new
   **revision** rows do pass explicit `NULL`.
8. **Grants and roles.** Install/acceptance artefact (contract `:48`). No DDL here at all.
9. **Reader/writer schema-compatibility.** Open since `[2]`. (`F:114`'s live drills exist since N0;
   the advisory migration lock and role-negative tests since N1: README, docs/migration-runner.md.)
10. **Acceptance thresholds.** See this document's header. **"This does not meet threshold X" is not
    a finding.**
11. **Subtask completion and the RB-5 edge.** This produces a **reviewed private candidate** only.
    No subtask is completed, the card stays blocked on `7c6e4b6a`, nothing is pushed, nothing is
    deployed. **"The subtask is not marked done" is not a finding.**
