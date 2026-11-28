# Revision identity and immutable chunk rows (S1, card 635af901 subtask [0], reduced slice)

Status: **source-only private candidate.** Nothing here was executed against a database. No live
PostgreSQL ran, no provider (real or local) was called, no network was used, no parser or chunker
exists, no pin, CI, contract, grant or deployment file changed. Subtask [0] is **not** complete (its
lexical-index and journal thirds are not built), subtasks [2]/[3]/[4] are **not** complete, and S1
stage completion is **not** claimed (contract `11cf00ce…:55`); the card keeps its RB-5 (`7c6e4b6a`)
dependency. Authority: contract `:55`, `:19`, `:48`, `:17`; foundation `f036340e…` `F:21`, `F:36`,
`F:75`, `F:77` — verified at source by the coordinator
(`NEXT-SLICE-SELECTION-4-FOUNDATION-VERIFICATION.md`); the selection's own header caveat about the
scout's access stands as written. Base `4c2f112c` (the reviewed [4] tip). Independent Q4 ordering
review: `Q4-ORDERING-COMPATIBILITY-REVIEW.md` (sha256 `58d0fd0b…`), COMPATIBLE-WITH-CONDITIONS,
applied below.

## PROVISIONAL DESIGN READINGS — not accepted design, not quoted foundation text

No acceptance or contract ratification is implied by anything in this section; each is the writer's
fail-closed default for the owner to rule on, and `0012` is rewritten before any data exists if the
ruling differs.

- **Q3 — `rb_content.revisions` is a surrogate.** `F:36` keys chunks on `revision_id`, and the
  pinned design defines no revisions table anywhere (verified). `rb_publication.heads` (`0003`) is a
  current pointer that mutates in place, so it cannot be the referent of an immutable chunk. The
  table mints `id uuid`, append-only, one-to-one with the natural tuple through
  `UNIQUE(deployment_id,ref,publication_version)`, reconcilable with `heads` and `rb_lexical.entries`
  without touching either.
- **Q4 — a revision requires a published head.** `FOREIGN KEY(deployment_id,ref) REFERENCES
  rb_publication.heads(deployment_id,ref)`; the head is written before the revision, a revision for
  an unknown ref is refused by the database. Tombstone and compartment state are **not** propagated
  through that edge. The independent ordering review found no circular dependency (heads has one
  outbound FK, no inbound FK, and only a `BEFORE UPDATE OR DELETE` trigger, so an insert at
  `publication_version=1` is free; objects has no FK or trigger) and that the two-column FK is the
  **only** workable shape (a version-bearing FK would block head advancement, whose trigger mandates
  the version change on every update). Both FKs are `NOT DEFERRABLE`.
- **Q4 review conditions applied (all provisional):**
  - C1: `0012` adds no FK, trigger or constraint on `heads` or `objects`; outbound edges only.
  - C2 (**blocking, for root/owner**): the `objects` FK is **kept**. `migration_equality.plan_import`
    writes heads but never an `rb_content.objects` commitment, so **migrated content cannot receive
    a revision row until a follow-up slice extends the importer** to commit objects (`byte_length`
    is available there; `media_type` may be NULL). The importer is must-not-touch and was not
    touched. Required import order: deployments/bindings → compartments → grants → objects → heads
    → revisions → chunks.
  - C3: `revisions.record` re-reads the head in the same transaction and refuses
    (`RevisionConflict`) unless the head's `publication_version` and `content_sha256` equal the row
    offered (closes drift path D2, which no FK can). The review's further wording — "callable only
    from the code path that performs the head write" — is a **caller obligation** this layer cannot
    enforce; the same-transaction re-read is what is enforced.
  - C4: `revisions.created_at` is nullable (default `clock_timestamp()` for live writes) so the
    importer can record unknown provenance as NULL (`F:21`). `objects.created_at` (`0009`) has the
    opposite shape and is out of scope.
  - C5 (follow-up, not this slice): the importer's `EMPTY_TABLES`/`TARGET_TABLES` gates need
    `rb_content.revisions` added, and `rb_content.objects` has no `deployment_id` column, so a
    second query shape is needed there.
  - C6 / U1 (known asymmetry, unchanged): `objects.byte_length` is unbounded while `heads` caps
    `byte_length` at 16777216, so an oversize CAS object is permanently headless. `cas.py` not changed.
  - Tombstones: a revision row **is** written for a tombstoned head; no tombstone column is added
    (release paths already exclude tombstoned heads; a second copy of the flag would drift).
  - D1: **`rb_content.revisions` is a forward-only record from the moment `0012` lands, not a
    reconstruction of history.** A head at version 5 with revisions only at 1 and 3 is representable;
    versions 2 and 4 are gone with the overwritten head row. The migration imports every ref at
    version 1, so pre-migration history has no revisions by construction. A gap is not data loss.

One further reading of this writer: offsets may leave **gaps between chunks** (a chunker may drop
separators) but ordinals may not.

The adapter signatures are the §5 agreed API as written there; the CAS object's persisted
`byte_length`, read through `revisions.get`, is the only authority for the original's length and
`stage` takes no length argument. A departure from an agreed interface is not a reading of an
under-specified design text: any such departure would be recorded here as a **DECLARED DEVIATION**,
and there is none. The head re-read added to `revisions.record` is Q4 review condition C3 above, a
refusal, not a signature change.

## What exists

- Migration `0012_revisions_and_chunks.sql`, hash-pinned in `migrations.REGISTRY` and
  `sql/registry.json` like `0001`–`0011`. Additive only, no schema creation, REVOKE only, **no
  `GRANT`**, no `ALTER` of `0001`–`0011`.
  - `rb_content.revisions(deployment_id, id, ref, publication_version, content_sha256, created_at)`;
    `PRIMARY KEY(deployment_id,id)`; `UNIQUE(deployment_id,ref,publication_version)`;
    `FOREIGN KEY(content_sha256) REFERENCES rb_content.objects(digest)`;
    `FOREIGN KEY(deployment_id,ref) REFERENCES rb_publication.heads(deployment_id,ref)`. The `ref`
    CHECK is copied from `0003:6` character for character (a test anchors the two). Trigger
    `revision_immutable` (`BEFORE UPDATE OR DELETE`, raises `23514`).
  - `rb_model.chunks(deployment_id, revision_id, generation_id, ordinal, content_hash, offsets,
    context_hash, created_at)` — `F:36`'s columns in `F:36`'s order under `F:21` scope;
    `PRIMARY KEY(deployment_id,revision_id,generation_id,ordinal)`; composite FKs to `revisions`
    and `processing_generations`; structural CHECK on `offsets` (object with exactly `start`/`end`,
    `start>=0`, `end>start`); trigger `chunk_immutable`.
  - `F:38` `projections` and `F:39` `lexical_chunks` are deliberately absent.
- `postgres/revisions.py`: `record(tx, deployment_id, ref, publication_version, content_sha256,
  revision_id)` validates shapes (uuid; `cas.DIGEST_PATTERN` imported; the `0003` ref class;
  `publication_version>0`), re-reads the head (`HEAD_SQL`) and refuses on a missing head or a
  differing version/hash, then `INSERT … ON CONFLICT (deployment_id, id) DO NOTHING RETURNING id`
  with re-read equality (`RevisionConflict`, never updates). `get` returns the revision joined with
  the CAS object's `byte_length` in one statement, or `None`. No clock, no I/O, no driver.
- `postgres/chunks.py`: `stage(tx, deployment_id, revision_id, generation_id, chunks)`
  refuses, in this order and before any write: generation status outside `('building','validating')`
  → `ChunkConflict`; unknown revision (via the imported `revisions.get`) → `RevisionUnknown`;
  ordinals not contiguous from 0 / not strictly increasing, `start<0`, `end<=start`, `end>` the
  persisted `byte_length`, overlap → `OffsetsRefused`, each with its own message.
  Then per-row conditional inserts with re-read equality (`ChunkConflict`, nothing overwritten).
  `for_revision` reads ordered rows. `reuse_inputs(chunks)` is pure and returns `content_hash` and
  nothing else — the `input_hash` of `vector_artifacts.reuse_candidate`.
- `protocols.py` gained only `RevisionConflict`, `ChunkConflict`, `OffsetsRefused`, `RevisionUnknown`,
  `RevisionRef`, `ChunkRef`. Every pre-existing symbol byte-identical (asserted by diff).

## What the tests prove

16 deterministic in-process tests over fake transactions (`tests/test_foundation_revisions.py`
R1–R7, `tests/test_foundation_chunks.py` C1–C9), run with the four bumped modules
(`test_foundation_cas`, `test_foundation_provider_registry`, `test_foundation_generations`,
`test_foundation_postgres_contract`) as regression guards: **58 tests, all green** under
`env -i PATH=/usr/bin:/bin HOME=/home/operator PYTHONPATH=src:tests .venv/bin/python -m unittest <the six modules>`.

Exact column sets and the wholesale constraint sets of both tables; the `ref` CHECK equal to the
`0003` text and the adapter's pattern equal to it; the append-only trigger bound once; registry
round-trip, byte-flip integrity failure, wholesale `registry.json` equality for all twelve versions;
no `GRANT`, only four statement verbs, one reference into `0003`; conditional insert with re-read
equality and no `UPDATE`; the head re-read refusing a missing head, a differing version, a differing
hash, before any write, and recorded once in source order before the insert; offsets refused against
the **recorded CAS length** with a lying caller (`200` claimed, `100` persisted) refused even when
the offsets are in bounds; nine offset/ordinal refusals each by its own message; the status gate as
the first and only statement before refusal; unknown revision after exactly the status read;
conditional chunk writes with canonical `{"end":..,"start":..}` text and conflict refusal without
`UPDATE`; the seam — `reuse_inputs` fed to the imported `reuse_candidate` against a double returns
the hit, and the same content under another fingerprint, another dimension, or the `context_hash`
is a miss; D2 source controls with exact import sets, no Python-bound timestamp column, zero
lifecycle calls over a full flow; subprocess import isolation with `open` patched to raise.

Scope adaptation (separate commit `fa893b9`, revertible): recomputed with
`grep -rn "range(1, *1[0-9])\|registered_migration(1[0-9])\|True,0,1[0-9]" tests/` — **seven lines,
four files** (`cas.py:103,112`, `postgres_contract.py:53`, `provider_registry.py:228,237`,
`generations.py:166,175`), agreeing with the selection's table; `provider_registry.py:223,236` (pin
10) and `generations.py:161,174` (pin 11) untouched.

## DEFERRED BY DESIGN (§9 of the selection; a reviewer must not attack these)

1. `F:38` `projections` (vector index) — later S1/S3 slice once an index type and query path are ruled.
2. `F:39` `lexical_chunks` — a later slice that may edit `rb_lexical.search_refs` (`0008` is
   must-not-touch, `SECURITY DEFINER` on a security path). Built in N5 (0018, docs/ingest-pipeline.md) as its own
   table and its own bound function `rb_lexical.search_chunk_refs`; 0008 is untouched.
3. The journal spine / record-kind vocabulary — S2, contract `:49`.
4. Tombstone and ACL inheritance from `heads` to revisions and chunks — the owner-ruled migration
   that also unblocks [4]'s Q2; the FK edge exists, nothing is propagated or claimed.
5. Content release authority — the final access fence (contract `:17`, D27); these adapters return
   references and typed refusals, no denial string.
6. Parsing and chunking themselves — RB-7 ingestion; offsets and hashes are validated, never computed.
7. Grants and roles — install/acceptance (contract `:48`); REVOKE-only DDL.
8. Reader/writer compatibility — open since [2]. The `F:114` live drills (N0, README "Live
   PostgreSQL drills") and the advisory migration lock (N1, docs/migration-runner.md) now exist.
9. `F:135` capacity budget and retention GC — open since [4].
10. Subtask completion and the RB-5 edge — this is a reviewed private candidate only.

## What is NOT proven — UNVERIFIED (§10 of the selection, verbatim)

- **No PostgreSQL ran.** `0012` was never parsed by a database. No `CHECK`, foreign key (including
  the composite revision and generation edges and the `heads` edge), primary key, `UNIQUE`,
  `jsonb_typeof` expression, `REVOKE` or **either trigger** was executed. Trigger and constraint
  behaviour is asserted against **SQL text only**. `ON CONFLICT ... DO NOTHING` under concurrent
  writers is unproven.
- **The fake transaction is a simulation.** It answers from an in-memory model; it cannot fail the
  way a real driver fails, and a one-row result from the fake is not evidence about row counts in
  PostgreSQL.
- **Offset validation is proven against a *recorded* CAS length**, not against real bytes. Nothing
  here reads an original document or verifies that the offsets select the text whose hash is
  `content_hash`. That binding is asserted by the caller and is **not** checked at this layer.
- **`context_hash` has no verified derivation.** The column is carried as an opaque hex64; no rule
  in the corroborated text fixes how it is computed, so nothing here validates it.
- **The reuse seam (C7) is proven in-process** against a double. No provider was called and no
  vector was embedded; drill F11 remains a source-level absence plus raising doubles, as `[4]`
  recorded.
- **The `F:` quotations are second-hand** (see the header caveat): the pinned design was unreadable
  to the scout, the writer and, in all likelihood, the reviewer.
- **Q3 and Q4 are unruled.** The surrogate `revisions` table and the `heads` FK are fail-closed
  defaults chosen by the writer, not quoted design. If the owner rules otherwise, `0012` is
  rewritten before any data exists.
- **`:19`'s air-gap requirement is not satisfied** — unchanged from `[3]`/`[4]`: source-level refusal
  is not proof that a process cannot reach the network.
- **The base is an unintegrated private chain.** `[2]`, `[3]` and `[4]` are reviewed candidates, not
  acceptances; `origin/codex/dev-pg-candidate` is still `ffbd2953`. This candidate inherits every
  UNVERIFIED item of all three.

Writer's additions to the register: the coordinator has since verified the `F:` quotations at
source (the item above stays as the selection wrote it); the head re-read (C3) is proven against the
fake's answer, not against `rb_publication.heads`; the "callable only from the head-writing path"
half of C3 is unenforced; the C2 importer follow-up does not exist, so no migrated revision can be
written yet; U1 stands.

## Red-proof record (each mutant applied once, then reverted; `git diff --stat -- src/ tests/` and `git status` empty between mutants; `__pycache__` cleared)

Every mutant compiled and imported (`registered_migration(12)` succeeded after each re-pin). After
each revert the six-module run was green: 58 tests. Run after commit `10308e1`. Narrowings made in
tests-only commits **before** this run, each named in its commit: R4 no longer scans for the bare
word `UPDATE` (M4 had spread to it); the `STAGE_SQL` `%s` count moved from C6 to C8 (M12 had spread
to C6 through it); R3 filters `HEAD_SQL` out of its statement lists (M13 had spread to it).

| Mutant | Reddened test | Named green set held |
|---|---|---|
| M1 `notes text` column, re-pinned | R1 | R5 |
| M2 `UNIQUE(deployment_id,ref,publication_version)` dropped, re-pinned | R1 | R4 |
| M3 `ref` CHECK widened to 1..1024, re-pinned | R2 | R1 |
| M4 `record`: `DO NOTHING → DO UPDATE SET content_sha256=EXCLUDED.content_sha256` | R3 | R1 |
| M5 `revision_immutable` trigger and function dropped, re-pinned | R4 | R1 |
| M6 `stage` validates `end` against the caller's `byte_length` | C2 | C3 |
| M7 non-overlap predicate dropped | C3 | C2 |
| M8 `stage` accepts `ready` | C4 | C5 |
| M9 first row written before the revision lookup | C5 **plus C2, C3, C6** (see note) | C4 |
| M10 per-row `DO NOTHING → DO UPDATE SET content_hash=EXCLUDED.content_hash` | C6 | C1 |
| M11 `reuse_inputs` returns `context_hash` | C7 | C6 |
| M12 `import datetime`, `created_at` stamped in Python | C8, C9 **plus C6** (see note) | C1 |
| M13 head re-read dropped (Q4 C3) | R7 | R3 |

Note added 2026-09-20 at tip `ebdd0741` (the five-argument revert of `chunks.stage` to the §5
agreed API). The rows above record the proof run performed at `b6616b27` and are **left as that
historical record**; none of them is restated. Two consequences of the revert:

- **M6 as written above can no longer be applied in that form** — there is no caller `byte_length`
  to validate `end` against. The replacement M6 for the current tip is
  `_validate_offsets(shaped, revision.byte_length)` → another expression (a large constant was
  used). Re-run 2026-09-20 on `ebdd0741`: it reddens the **behavioural** C2 assertion
  (`OffsetsRefused not raised`), not a source string — the two source-text `assertIn`s on
  `chunks.py` that previously carried M6 are gone. The newly added C2 half (persisted CAS length
  50, chunk layout ending at 80) was also exercised in isolation: green unmutated, red under M6.
  C3 held green.
- **M7 re-verified** on the same tip: dropping the non-overlap predicate reddens C3 alone (its
  `overlap` case and C3's own "nothing written" assertion for that case — one test method, no
  spread); C2 held green.

The six-module targeted run is 58 tests green before and after the revert; the figure is unchanged
because it counts test methods and the revert changed assertions inside C2, not the method set.

Honesty notes. **M9** is wider than the table and was deliberately **not** narrowed further: C2 and
C3 assert "nothing is written" on an offsets refusal — the property §8 names for them — and a row
written before validation genuinely violates it; C6 sees the same defect from the write side (row 0
comes back `created=False` because the premature write already exists). Deleting those assertions
would remove named properties to make a table tidy. **M12** also reddens C6 because the Python
timestamp is an eighth bound parameter and C6 compares the bound tuple exactly; that is a real
second consequence, not a duplicated assertion. Both are reported, not reworked.
