# Migration equality (S1) — legacy SQLite control state to registered PostgreSQL

Status: inactive tooling. Nothing here connects to a database at import, and no production data,
embeddings or CAS content is involved. Since the default store's N1 slice the PostgreSQL side of the
import, reverse export, round trip and rollback decision also run against a real, disposable
PostgreSQL 16 (`tests/test_migration_equality_live.py`).
SQLite appears solely as the LEGACY fixture side; it is historical evidence, not a product baseline.

Module: `src/relaybrain/foundation/postgres/migration_equality.py`. Tests: `tests/test_migration_equality.py`.

## What the module does

1. **Legacy reader** (`census`, `export_legacy`, `verify_export`). A whitelist census of the legacy
   SQLite schema as written by `control.py:18-25` and `lifecycle.py:56-60` (table names and exact
   column order); any unknown table or column drift refuses the export. The export is canonical JSON
   (sorted keys, Python-side sorting independent of database collation), deterministic for the same
   input, and secret-free: event bodies and FTS5 text never leave SQLite, only their sha256. It carries
   per-section hashes and one digest. Compartment UUIDs, stable ids, labels, states, grant tuples,
   consent refs, principal/group bindings, revision rows (with the tombstone flag) and lifecycle
   counters are carried literally. `byte_length` for revisions is taken from a caller-supplied CAS
   directory and verified against the content hash; without a CAS it is `None`.
2. **Import plan and apply** (`DeploymentMapping`, `plan_import`, `apply_plan`). Planning is pure and
   refuses before any SQL: unknown deployment mapping, non-canonical compartment UUID, unknown
   kind/state/grant type/operation/revision kind, grant to a user without a principal binding, grant to
   an unknown group, missing `byte_length`, invalid journal chain, tampered export hashes, a lifecycle
   generation without a config revision, a managed grant without a lifecycle generation. The plan is
      a list of parameterised statements plus expected row counts. `apply_plan(connection, export, mapping,
   config_version=, expected_plan=)` never executes caller-supplied statements: it re-derives the plan from
   the verified export and, when a persisted plan is passed, refuses unless it equals the re-derived plan
   (a foreign or edited statement, or a plan bound to another export digest, refuses before any SQL). It
   executes the re-derived plan through the reviewed caller-owned bridge (`lifecycle._transaction`: SETUP, readiness, 3 s statement timeout)
   into a deployment that must already be bootstrapped by `lifecycle.bootstrap` and    must be empty
   (including `rb_lexical.entries`), `denied`, generation 0, checkpoint uninitialized; row counts are re-checked after the writes and the
   transaction fails closed if the deployment is not still denied. No migration is added; migrations 1-3
   are the target schema.
3. **Equivalence checker** (`Assertion`, `legacy_reference_sets`, `postgres_reference_sets`,
   `compare_reference_sets`, `export_scope`). A frozen synthetic assertion set (subject, groups, query,
   kinds, categories, limit) is evaluated on the legacy path (`Control.authority` scope, `FTSDriver`
   refs, then the `Service._row` release filter without the CAS read) and on the PostgreSQL path
   (`transaction_bridge.resolve_in_fresh_transaction` scope, `LexicalDriver` refs). The comparison is
   deterministic: denial, scope and the SET of opaque refs must agree; duplicate refs are a
   difference; ranking order is reported per assertion and required only where an assertion says
   `require_order=True` (FTS5 bm25 and `ts_rank_cd` are different rankers by design; each driver's
   order is source-local input to RRF, not a contract). The legacy release filter is
   the exact `Service._row` SQL and predicate (`RELEASE_FILTER_SQL`/`RELEASE_FILTER_PREDICATE`, asserted
   against `service.py` source by a test so drift is loud). `export_scope` is a model of
   `Control.authority` over the export (binding version, `acl_fresh`, lifecycle denied/expired with the
   10 s grace, and the `lifecycle_enabled=0` raw-group branch) used as a third oracle; with
   `lifecycle_enabled=1` it equals the `ids` CTE of `authority.py` RESOLVE_SQL. It is a model, not a
   substrate.
4. **Reverse export and rollback** (`reverse_export`, `reversible_projection`, `round_trip`,
   `rollback_decision`). The reverse export reads the reversible sections back from PostgreSQL in the
   same canonical form and hashes them; `round_trip` compares them section by section against the
      original export's reversible projection. The reverse digest also covers the deployment counters and
   the post-import write evidence (`evidence_digest`), and `rollback_decision` refuses unless the verdict
   was computed from that exact reverse export. It returns `matched-restore` only when every section
   hashes identically AND no post-import write exists (no `rb_access.decisions` row, chain
   sequence 0, deployment counters and `denied` exactly as the plan left them). Anything else refuses.

## What is proven by the pure tests (19, all green; 27/27 mutants red — see the lane report)

- Same input, same export hashes; census bound to the exact legacy columns; unknown table / column
  drift refused.
- Stable IDs preserved literally through export, plan and reverse export; managed vs operator
  provenance mapped from `managed_grants`/`managed_compartments`; tombstones carried as
  `tombstoned=true`.
- Importer refuses every unknown mapping/kind/subject case listed above (including a trailing newline in a
  ref/hash, which PostgreSQL's CHECK regexes would also reject, but now before any SQL) with no statement
  executed; a legacy database whose `state.lifecycle_enabled` is absent or 0 (raw claim groups as grant
  subjects) refuses import and its export model reproduces the legacy raw-group scope;
  `apply_plan` refuses a non-empty, non-fresh, initialized or identity-mismatched target before any
  write.
- Equivalence: the legacy path agrees with an identical copy of itself and with the export model (also
  under the legacy denials: lifecycle denied, expired, `acl_fresh=0`); an injected grant on one side
  reddens the comparison naming the assertion and the extra ref, and a same-cardinality substitution
  (one ref swapped for another, on a dict and on a second fixture) reddens it with non-empty `left_only`
  and `right_only`; negative
  controls: a revoked grant is absent on both sides and in the export, an unknown group claim and an
  inactive group binding are ignored on both sides, an inactive account and an unbound subject are
  denied.
- Round trip on a recording fake: lossless, matched restore; a forged consent reddens exactly the
  `grants` section; one appended decision or a re-enabled deployment refuses rollback.
- Restore starts denied: the plan's only deployment update carries the literal `denied=true`.

## What is NOT proven (open S1 gates)

- **PostgreSQL execution, partly.** Since N1, `apply_plan`, `reverse_export`, `round_trip` and
  `rollback_decision` run against a real PostgreSQL 16 migrated by the migration runner
  (`tests/test_migration_equality_live.py`: lossless round trip, matched restore, a second import and a
  re-enabled deployment refused, a forged consent named as the `grants` section). `postgres_reference_sets`
  (authority + `LexicalDriver`) has still only run against the recording fake.
  The prepared harness (private planning evidence, PREPARED_NOT_EXECUTED) runs the real bridge,
  authority SQL, `LexicalDriver` and the reverse reader against a disposable PostgreSQL; until the
  coordinator executes it, real-driver equivalence and the real round trip are unproven.
- **Schema gate: `byte_length`.** Legacy `revisions` has no length column; `rb_publication.heads`
  requires one. The exporter derives it from CAS bytes; a revision whose CAS object is missing cannot
  import. No migration was added.
- **Schema gate: journal.** The legacy `events` chain (sha256(previous+body), schema 1/2 JSON) cannot
  be represented in `rb_access.decisions` (typed 22-field schema-3 body, different digest domain,
  append-only trigger, custody segment). It is exported as hashes with chain validity and kept as
  historical evidence; it is not imported and is not reversible.
- **Schema gate: lexical.** `rb_lexical.entries` holds a tsvector projection recomputed from CAS
  bytes; the FTS5 text is exported as sha256 only. The projection must be re-staged by the owner
  (`lexical.stage_synthetic`) from CAS; `export.lexical[].text_matches_revision` records whether the
  legacy text equals the CAS object.
- **Not represented on PostgreSQL:** `state.acl_fresh`, `state.mapping_version` (legacy audit
  counter; PostgreSQL carries `mapping_epoch` = legacy `state.version`), `state.lifecycle_enabled`
  (required to be 1), `lifecycle.denied` (forced true). The plan records each legacy VALUE next to its
  reason under `not_imported`. `authority_expires_at` is set from the legacy `lifecycle.expiry`
  and is normally already in the past at restore time.
- **Not exported: the snapshot element `shared_writers` (549cc51f).** The legacy census admits its two tables
  (`snapshot_elements`, `shared_writers`), which hold derived state of one applied lifecycle generation. They are
  not exported (`IRREVERSIBLE["lifecycle.shared_writers"]`): the PostgreSQL line refuses a snapshot carrying the
  element until a ruled migration admits it, and a restore starts denied until a fresh snapshot is applied.
- **Category vocabulary (found by harness run rb-driver-445cd37ef706).** The reviewed native v2 contract
  (`contracts/selector-v2.schema.json`, `$defs.filter.categories.items.pattern`, also on `result.category` and
  `sourceGetResponse.category`) requires `^[a-z][a-z0-9-]*:[a-z][a-z0-9._-]*$`. Both products enforce it at the
  request boundary (`service.py:48` validates `sourceSearchRequest`; `lexical.py:37` / `native.py:37-39` validate the
  filter) but neither substrate constrains the STORED value (`control.py:24` revisions, `0003_access.sql:12`
  length only). A stored category outside the vocabulary can never be released on either path, so `export_legacy`
  refuses it fail-closed (`CATEGORY_PATTERN` is read from the contract schema, never retyped) and `plan_import`
  re-checks; `Assertion.filter()` validates the assertion filter with the same schema so the equivalence checker
  never compares the two paths on different vocabularies. The bare `FTSDriver` accepts anything; only the Service
  boundary refuses, which is why the round-2 probe's `other` category passed the legacy driver call and failed on
  the PostgreSQL driver: fixture glue, not a substrate divergence.
- **Grants to unbound subjects.** Legacy `Control.ensure`/`grant` accept a user subject with no
  principal binding and a group subject with no group binding; PostgreSQL's FK columns do not. Such
  rows refuse the import (fail closed) and must be resolved by the owner before migration.
- **Lifecycle re-application after import.** A fresh snapshot replaces every `provenance='lifecycle'`
  grant and adopts only compartments listed in `managed_compartments`; operator grants survive.
  Whether the fresh snapshot's account/group ids equal the legacy stable ids is a deployment fact the
  harness checks, not something the module can prove.
- No vectors, no CAS content migration (hashes only), no production data, no DEV switch, no review of
  this candidate yet, no timing qualification of an import larger than the synthetic corpus (the bridge's
  3 s statement timeout bounds each statement; the plan is one transaction).

## Rollback policy

- Before the DEV switch, the operator keeps the legacy SQLite file whose `export_legacy` digest equals
  the plan's `export_digest` (the restore point).
- After `apply_plan`, the deployment is denied. Until a fresh trusted lifecycle snapshot is applied
  through `SerialLifecycleConsumer`/`CapabilityLifecycleConsumer`, `reverse_export` + `round_trip` +
  `rollback_decision` yields `matched-restore`: the retained SQLite file may be restored, the
  PostgreSQL deployment is discarded (it was never enabled).
- After a post-import write **that this module measures**, rollback to the stale SQLite state is
  refused: retain the PostgreSQL state and roll forward, or produce a new reviewed lossless reverse
  export and treat it as a fresh migration. The measured set is enumerated in *What the rollback
  decision measures* below and it is **not** "any post-import write" — until that section landed the
  decision covered 3 of the 15 deployment-scoped tables that no reversible section reconstructs (see
  *The denominator, stated rather than implied* below), and this sentence over-claimed a guard that did
  not exist. It still over-claims for the tables named in `UNMEASURED_SCOPED_TABLES` (9 at migration 18; see below). There is no reverse path for `rb_access.decisions` or `rb_lexical.entries` by design.
- A reverse export whose reversible sections do not hash to the original refuses rollback and names
  the divergent sections.

## What the rollback decision measures

`reverse_export` originally measured post-import state with two signals, a count of `rb_access.decisions`
and the maximum `rb_access.chain_heads.sequence`, and `rollback_decision` refused on those two plus
deployment drift. Since the content, jobs, generations and revisions schemas landed, PostgreSQL can hold
post-import state SQLite cannot represent at all: a whole generation could be built, chunked, embedded and
activated after import and the decision would still have answered `matched-restore`. The measured set is
now the following, each name and its deployment column read off the schema files.

**Deployment-scoped** — counted with the same `SELECT count(*) AS n FROM <t> WHERE deployment_id=%s` shape
the importer's emptiness check uses, so a row belonging to another deployment is excluded by the predicate:

| table | schema coordinate | baseline that refuses above it |
| --- | --- | --- |
| `rb_lexical.entries` | `sql/0008_lexical_capability.sql:4` (`deployment_id` :5) | 0 |
| `rb_content.revisions` | `sql/0012_revisions_and_chunks.sql:40` (:41) | the **planned** count, `plan["counts"]["rb_content.revisions"]` |
| `rb_model.chunks` | `sql/0012_revisions_and_chunks.sql:62` (:63) | 0 |
| `rb_model.processing_generations` | `sql/0011_generations.sql:13` (:14) | 0 |
| `rb_model.vector_artifacts` | `sql/0011_generations.sql:60` (:61) | 0 |
| `rb_model.generation_heads` | `sql/0011_generations.sql:80` (:81) | 0 |
| `rb_model.rollback_preparations` | `sql/0011_generations.sql:94` (:95) | 0 |

`rb_content.revisions` is the one scoped table the import writes itself (`REVISION_SQL`), so a zero
baseline would refuse every matched restore immediately after a successful import. Its baseline is the
plan's own planned count and the refusal is on **strictly greater**; every other scoped table is one the
import never touches, so any row refuses. The refusal names the offending tables in `written_tables`,
alongside `rb_access.decisions` and `rb_access.chain_heads` when those two original signals fire.

**Deployment-unscoped** — counted globally, because no deployment column exists to scope them by:
`rb_content.objects` (`sql/0009_content_and_jobs.sql:7`), `rb_jobs.outbox` (:16), `rb_jobs.jobs` (:24).

These counts are **disclosed, not decisive** (Q7 below). They are carried inside `post_import_writes`, so
they are covered by the existing evidence digest chain with no change to `verify_reverse`, and a
`matched-restore` verdict carries them in a positive `unattributed` token naming the three tables and the
observed counts. An operator therefore reads the boundary of the claim instead of inferring safety from
silence. Note that `rb_content.objects` is already non-zero straight after a successful import, because
the import writes object commitments itself.

### PROVISIONAL DESIGN READING — not accepted design, not quoted foundation text

No acceptance or ratification is implied. This is the writer's fail-closed default for the owner to rule
on, in the same form as Q5 and Q6 in `docs/migration-import-content.md`.

- **Q7 — a shared estate's unattributable rows. Disclosed, not decisive.** `rb_content.objects`,
  `rb_jobs.outbox` and `rb_jobs.jobs` carry no deployment column, so **nothing in the schema attributes a
  row in them to a deployment**. A shared estate may legitimately hold another deployment's content
  digests and jobs, and refusing rollback on a non-zero global count would refuse a legal matched restore
  for a write this deployment never made. Counting them and saying so is therefore the fail-closed
  default that does not invent an attribution the substrate cannot support. The alternatives — refusing on
  any non-zero global count, or adding a deployment column so the rows become attributable — are both
  owner-ruled changes (the second is DDL and is out of scope for this slice). **This slice does not
  decide it.** Until it is ruled, a `matched-restore` verdict is a bounded claim and the bound is printed
  in the verdict.

### Every table, and what covers it

**Since 0013 (default store N2):** the registered schema holds **26 tables, 22 deployment-scoped**.
The new one, `rb_model.projections` (`0013_projections.sql:30`, `deployment_id` `:31`), is post-import
writable and deployment-scoped, so it joins `SCOPED_WRITE_TABLES` (now **8**): a projection written
after the import refuses `matched-restore`, as a chunk does. The census constant, the parsed-schema
cross-check (`tests/test_migration_rollback_evidence.py`, 26/22) and the counted set moved with it. The
counts in the rest of this section are as written at migration 12; add one to "scoped", one to
`SCOPED_WRITE_TABLES` and one to "covered" (17 of 22, the same 5 unmeasured).

**Since 0018 and owner ruling E580:** the registered schema holds **33 tables, 29 deployment-scoped**.
`SCOPED_WRITE_TABLES` holds **11**: the 8 above, `rb_lexical.lexical_chunks` (`0018_lexical_chunks.sql:15`, `:16`)
and the two note tables of 0017, `rb_notes.notes` (`0017_notes.sql:107`, `:108`) and `rb_notes.links`
(`0017_notes.sql:135`, `:136`), each with a zero baseline (the import never writes them). Counting the note tables is
defence in depth and changes no verdict today: every note the store accepts also adds a head (the reversible
`revisions` section) and a content revision (counted), so a note written after an import was already refused. The two
counts refuse a note row or a link row that a later write path might add without either; on a real database a note
row with no head, or a link row alone, now refuses `matched-restore` and is named in `written_tables`
(`tests/test_migration_equality_live.py`). `UNMEASURED_SCOPED_TABLES` holds **9**: the 5 in the table below plus the
erasure journal of 0014 (`rb_erasure.requests`, `steps`, `horizons`) and the rollback verification journal of 0015
(`rb_model.rollback_verifications`), journals of acts on the restored store rather than content. 6 + 1 + 2 + 11 + 9 = 29.

The gap below is exhaustive by construction, not by what the reader infers from a list of examples. The
registered schema at migration 12 holds **25 tables: 21 deployment-scoped and 4 unscoped**
(`rb_authority.deployments`, which is keyed by `id` rather than scoped by one, plus the three in
`sql/0009`). Every one of the 25 appears in exactly one row group below.

| covered by | count | tables |
| --- | --- | --- |
| **reversible section hash** — reconstructed by `reverse_export` and compared section-by-section in `round_trip`, so a post-import write here makes the reverse export diverge and refuses on the `lossless` branch, before the write counters are read at all | 6 | `rb_authority.principal_bindings` `0001:14`, `rb_authority.group_bindings` `0001:22`, `rb_authority.compartments` `0001:29`, `rb_authority.compartment_grants` `0001:38`, `rb_authority.managed_compartments` `0002:10`, `rb_publication.heads` `0003:4` |
| **deployment-drift check** | 1 | `rb_authority.lifecycle_checkpoints` `0002:16` (its `initialized` flag is one of the five drift keys) |
| **the two original write signals** | 2 | `rb_access.decisions` `0003:39`, `rb_access.chain_heads` `0003:32` |
| **`SCOPED_WRITE_TABLES`, added by this slice** | 7 | the seven in the table above |
| **`UNMEASURED_SCOPED_TABLES` — deployment-scoped, post-import-writable, NOT measured** | 5 | `rb_access.channel_samples` `0004:2`, `rb_authority.lifecycle_logins` `0005:4`, `rb_access.channel_logins` `0006:2`, `rb_access.native_logins` `0007:2`, `rb_provider.configs` `0010:12` |
| **`UNSCOPED_WRITE_TABLES` — counted globally, disclosed not decisive (Q7)** | 3 | `rb_content.objects` `0009:7`, `rb_jobs.outbox` `0009:16`, `rb_jobs.jobs` `0009:24` |
| **not a write surface** | 1 | `rb_authority.deployments` `0001:4` — the deployment row itself; see the column-by-column note below |

6 + 1 + 2 + 7 = 16 of the 21 scoped tables are covered; **the remaining 5 are not**, and a row written in
any of them after the import still yields `matched-restore`. That was demonstrated, not argued: one row
staged in each of the five, full path run, five matched-restore verdicts. Those five are therefore named
in a second positive token, `unmeasured_scoped`, on the matched-restore return, beside `unattributed`.
Both tokens exist so the boundary of the claim is legible **in the verdict object**, which is what an
operator and any downstream tool actually consume; a boundary stated only in this document is one the
machine-readable artefact silently omits. Measuring the five would change refusal behaviour and is an
owner decision; naming them does not and is done here.

**`rb_authority.deployments`, column by column.** Saying it is "covered by the identity and drift
checks" was incomplete. Its eight columns are covered by **three** mechanisms, not two: `id` by the
lookup itself, `issuer` and `audience` by the configured-identity check in `reverse_export`,
`authority_generation`, `mapping_epoch`, `acl_epoch` and `denied` by the four deployment-drift keys, and
`authority_expires_at` (`0001_authority.sql:10`) by neither of those — it is read as `expiry` into the
**`lifecycle` reversible section** and covered by that section's hash.

**A narrow residual follows, and it is disclosed rather than guarded.** `reverse_export` builds the
`lifecycle` section only when the checkpoint is initialised; otherwise the section is `None`. So when the
import runs with no lifecycle checkpoint, `authority_expires_at` falls in no section and in no drift key,
and a hand-written `UPDATE` touching **only** that column would still yield `matched-restore`. It is
unreachable through the in-schema writer, which always sets `authority_expires_at` alongside the drift
keys in the same statement (`plan_import`, the deployments `UPDATE`), so the case needs a manual write
outside the module to reach at all. No guard is added for it here.

**The denominator, stated rather than implied.** The relevant population is the **15** deployment-scoped
tables that no reversible section reconstructs: 21 scoped minus the 6 section-hashed. Those 15 are the 2
original signal tables, `rb_authority.lifecycle_checkpoints`, the 7 this slice measures and the 5 it
names as unmeasured. Before this slice, 3 of the 15 were covered (`rb_access.decisions`,
`rb_access.chain_heads`, and `rb_authority.lifecycle_checkpoints` via drift) and **12 were not**. After
it, 10 of the 15 are covered and **5 are not**, and those 5 are named in the verdict.

An earlier draft of this work said "three signals out of thirteen". That figure is **not reproducible
from the schema** and should not be relied on: it followed from a miscount of the scoped tables as 22
rather than the actual 21 (22 − 6 − 2 − 1 = 13). The census is 25 tables, 21 scoped, and every count in
this section is computed from `sql/0001`–`0012` rather than carried over.

### What a `matched-restore` verdict does not say

The verdict is a partial result and the object says so, because a partial result that is silent about
its own partiality is the thing a downstream reader turns into a complete one. `matched-restore` carries
an `acceptance` block whose `recovery_verified`, `cutover_acceptable` and `complete` are written out as
**false** rather than omitted: an absent key reads as an oversight, an explicit false reads as a
statement. Its `means` field is the whole of what the decision establishes — that the retained restore
point still matches the reversible sections and that no write **this decision measures** has occurred.

It does **not** mean nothing was written: a row in any of the `UNMEASURED_SCOPED_TABLES`, or in the
three shared unscoped tables, is invisible to it. It does **not** verify that a restore would succeed;
nothing in this module attempts a restore. It is **not** cutover acceptance, and nothing here may be
quoted as such. `acceptance.measured_of_scoped_tables` is a two-element `[measured, total]` pair
computed from the constants, so the fraction is in the object rather than only in this file, and it is
asserted to be a strict fraction.

The `coverage` block carries the complete partition: `measured.counted`, `measured.deployment_drift`,
`covered_by_section_hash`, `unmeasured`, and the full `scoped_census`. Every deployment-scoped table is
in exactly one group, and that is enforced rather than asserted here — `rollback_decision` refuses
fail-closed if the groups overlap, if the census repeats a name, if a census entry falls in no group, or
if a group names a table outside the census. **A table added by a later migration therefore refuses
until it is classified, instead of vanishing from the verdict.** The census is written out independently
of the groups rather than derived from their union, because a census derived from what it checks cannot
fail. This changes no refusal behaviour for any table already covered; it changes what a reader of the
verdict can see, and it adds one new refusal for an unclassified table.

### Scope of the guard sweep, and a carry-forward

A surviving mutant showed that a guard written in this work was itself uncontrolled. The response was a
sweep, and the scope of that sweep must be stated exactly, because a claim slightly wider than its
evidence is the defect this whole slice exists to remove.

**The sweep covered the eight `_require` calls in `rollback_decision`**, not both changed functions.
Each is killed by exactly one control and no control is satisfiable by a sibling guard:

| guard | control |
| --- | --- |
| `plan/verdict binding` (pre-existing) | existing suite |
| `verdict/reverse binding` (pre-existing) | existing suite |
| coverage groups overlap | `test_a_table_classified_in_two_coverage_groups_refuses` |
| census repeats a table | `test_a_census_that_repeats_a_table_refuses` |
| tables in no coverage group | `test_a_census_entry_in_no_coverage_group_refuses` |
| group names a table outside the census | `test_a_coverage_group_naming_a_table_outside_the_census_refuses` |
| reverse did not count the measured set | `test_a_reverse_export_missing_a_measured_counter_refuses_at_the_seam` |
| no planned baseline for an import-written table | `test_a_missing_planned_baseline_refuses_instead_of_defaulting_to_zero` |

**`reverse_export` carries four more, so the two changed functions hold twelve, not eight.** An earlier
revision of this section claimed that `mapping type` (`migration_equality.py:541`) and `configured
identity mismatch` (`:546`) were "controlled by the existing suite". **That was wrong, and the way it
was wrong is worth recording:** both message fragments appear **twice** in the module, and the accepted
suite's assertions on them drill `plan_import:332` and `apply_plan:500`, not `reverse_export`. Coverage
was attributed from a coinciding string rather than from the function that raised. Every
`reverse_export` call in `tests/test_migration_equality.py` (lines 432, 450, 471, 481, 491) passes a
valid mapping against a well-formed estate, so **none of the four was controlled.**

The follow-up closes three of the four, each bound to the raising frame rather than to the message
where the message is ambiguous:

| guard | line | status |
| --- | --- | --- |
| `mapping type` | `:541` | controlled — `test_reverse_export_refuses_a_mapping_of_the_wrong_type` |
| `missing deployment` | `:545` | controlled — `test_reverse_export_refuses_a_deployment_the_estate_does_not_hold` |
| `configured identity mismatch` | `:546` | controlled — `test_reverse_export_refuses_a_deployment_whose_configured_identity_differs` |
| `missing checkpoint` | `:548` | **unreachable, deliberately uncontrolled** — see below |

**`missing checkpoint` is uncontrolled because it is unreachable while one invariant holds.** The
invariant is the load-bearing statement here, and it is deliberately not a list of mechanisms:

> **INV-CP — every committed row of `rb_authority.deployments` has a matching row in
> `rb_authority.lifecycle_checkpoints`.**

`reverse_export` reads committed state inside its own transaction (`migration_equality.py:544`, `:548`)
and cannot observe another transaction's transient, so while INV-CP holds the guard cannot fire and a
fixture for it would be a state the estate does not contain. **A control over an impossible state is a
control that cannot fail**, so none is written. If INV-CP does not hold, the guard is reachable and is
the thing that catches it.

**This document states INV-CP; it does not verify it.** No live database was used anywhere in this work.
The invariant is decidable at runtime by one query, which must return zero:

    SELECT count(*) FROM rb_authority.deployments d
     LEFT JOIN rb_authority.lifecycle_checkpoints c ON c.deployment_id = d.id
     WHERE c.deployment_id IS NULL;

The unqualified `FROM` is deliberate: it includes inheritance children, which is one of the ways INV-CP
can fail. Nobody has run it. Treat INV-CP as asserted and unverified until someone does.

#### How INV-CP can fail — illustrative, not exhaustive, and not the definition

`sql/0002_lifecycle.sql:42-45` installs two `DEFERRABLE INITIALLY DEFERRED` `CONSTRAINT TRIGGER`s,
`deployment_checkpoint_guard` on `rb_authority.deployments` and `checkpoint_authority_guard` on
`rb_authority.lifecycle_checkpoints`, both running `rb_authority.check_lifecycle_checkpoint()`, which
`LEFT JOIN`s the two tables and raises `checkpoint and authority state inconsistent` when the joined
`initialized` flag is `NULL`. Those triggers are what normally maintains INV-CP.

**The following are examples of how that maintenance can be defeated. They are not a definition of when
INV-CP holds, and no claim here depends on the list being complete.** Two consecutive reviews each added
members to it — `TRUNCATE` in one, `session_replication_role` and inheritance in the next — and
completeness would be a claim about PostgreSQL's whole trigger-dispatch surface rather than about this
schema, which nothing in this schema can settle. The list is kept because it is useful, and demoted
because it cannot carry weight. This is the same move the card already made once, when a census came off
an assertion path after every round found another hole in it.

- **F1 triggers dropped**, **F2 triggers disabled** (`ALTER TABLE ... DISABLE TRIGGER`, leaving them
  installed but inert), **F3 function replaced** — `CREATE OR REPLACE FUNCTION` changes the body the
  triggers execute while leaving them installed *and* enabled.
- **F4 `TRUNCATE` on `rb_authority.lifecycle_checkpoints`.** Row-level triggers do not fire on
  `TRUNCATE`, `0002_lifecycle.sql` declares no `BEFORE TRUNCATE` companion, and the foreign key at
  `0002:17` runs **from** `lifecycle_checkpoints` **to** `deployments`, so truncating the *referencing*
  table is not blocked and leaves every deployment row committed and checkpointless.
- **F5 `session_replication_role = 'replica'`. The one that matters, and not a hostile event.** It
  leaves the triggers installed, enabled and unaltered — `tgenabled` stays `'O'` — and suppresses them
  anyway, because origin-only triggers do not fire in replica role. No trigger in this schema is
  `ENABLE ALWAYS` or `ENABLE REPLICA`; `grep -rn "ENABLE ALWAYS\|ENABLE REPLICA" sql/` returns nothing.
  **`pg_restore --disable-triggers` sets exactly this**, and this module governs the restore route, so
  F5 is the subject matter of this document rather than an exotic scenario.
- **F6 old-style inheritance.** A child table of `rb_authority.deployments` takes DML that fires no
  parent row trigger, and all three of this module's reads of that table (`migration_equality.py:498`,
  `:517`, `:544`) are unqualified — no `ONLY`, and `FROM ONLY` appears zero times in the module — so a
  checkpointless child row reaches `reverse_export`. **Ranked below F5** because no legitimate workflow
  in this system creates such a child; F5 is reached by a documented restore flag.

**The sibling comparison, corrected.** `rb_access.decisions` pairs a row trigger (`0003_access.sql:68`)
with a `BEFORE TRUNCATE` companion (`0003:70`), and `rb_access.chain_heads` (`0003:159`) and
`rb_access.channel_samples` (`0004_channel_samples.sql:12`) carry the same companion, while
`rb_authority.lifecycle_checkpoints` has the row-level pair and none. An earlier revision leaned on that
contrast as though the siblings were strictly better protected. **They are not.** Those companions are
origin-enabled like everything else here, so adding one to `lifecycle_checkpoints` would close F4 and
would leave F5 exactly as it is. The gap is real and worth noting; it is narrower than the contrast
implied.

**R1, a verification hazard rather than a mechanism.** F1–F3 are stated in terms of trigger and function
*names*, so a rename-swap satisfies them vacuously: a reader who checks "is `deployment_checkpoint_guard`
installed?" gets yes, against a table that has been renamed away from the one `reverse_export` reads.
Any check of F1–F3 must be **on the tables `reverse_export` actually reads**, not on a name.

#### Ruled out, with reasons, so the next reader need not redo it

- **Schema rename — fails closed, does not bypass.** `check_lifecycle_checkpoint()` pins
  `SET search_path=pg_catalog` (`0002:26`) and fully qualifies both tables (`0002:32`). PL/pgSQL bodies
  are stored as text and are not rewritten on rename, so the function errors and the DML aborts.
- **`SET CONSTRAINTS` — cannot suppress firing.** `ALL IMMEDIATE` only makes the deferred triggers fire
  *earlier*; there is no value that skips them.
- **Dropping the FK at `0002:17`** removes no rows and no triggers, so it creates no checkpointless row
  by itself.
- **`TRUNCATE ... CASCADE` on the parent** empties `deployments` too, which yields `missing deployment`,
  not `missing checkpoint`.
- **Superuser or table owner** is the enabling privilege for F1–F4 and F6 rather than a separate
  mechanism; `0001_authority.sql:93-94` already names `DELETE`/`TRUNCATE` and trigger disabling as
  separate things a future role must be denied, with role grants — an install artefact, not DDL — as the
  only named mitigation.

**This is the argument for keeping the guard.** Every item above is a way INV-CP can fail, and F5 is one
a routine restore performs. The guard is harmless defence in depth, it does no routine work, and it
stays.

**Cross-reference.** In the mutation record this is the mutant labelled `M25`, which **survives by
design**; the logs are `s5_mut8-round7-reverse-export-guards.txt`,
`s5_mut9-round7b-reverse-export-guards.txt` and `s5_mut10-round7c-repointed-label.txt`. A survivor with
no reachable explanation is indistinguishable from an uncontrolled guard, which is why the explanation
lives here. **The logs are preserved evidence and are deliberately not rewritten, so their labels are of
their date:** the first two read "expected to SURVIVE: unreachable, see receipt", and the third adds an
abbreviated "installed and enabled" condition that this section now supersedes. The driver's label has
been reduced to a bare pointer to this section so no future log restates the condition. **This section
is the only authority on why M25 survives**; where a label disagrees with it, the label is stale.

### The revisions baseline is named, never defaulted

`rollback_decision` decides each scoped table's refusal baseline by name: a table in
`IMPORT_WRITTEN_SCOPED_TABLES` takes the plan's planned count and **refuses fail-closed if the plan does
not carry one**; every other measured scoped table takes a deliberate zero. The earlier defaulted
`plan["counts"].get(table, 0)` was silent in two directions. A plan missing the planned count would have
quietly become a zero baseline, which is safe — a zero baseline against a positive count refuses
everything — but would have refused every legal restore permanently with no diagnostic. And any future
member of `SCOPED_WRITE_TABLES` that happened to appear in `plan["counts"]` would have quietly adopted it
as a baseline; that is harmless only while the overlap is the single table it is today. Both paths are
now explicit and both are drilled.
