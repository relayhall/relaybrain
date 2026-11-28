# Vector projections and the vector driver (default store N2)

Status: **private candidate, tested against a disposable PostgreSQL 16 + pgvector only.** Nothing is
activated: the driver is not wired into the native Source (that needs the embedder adapter, N3), no DEV,
TST or production database has the migration, and no real data was used. Authority: the ratified default
store design, section 5 [C1] (pgvector in the same database), section 13 row N2, section 2.3 (R-b
authorization in the primary database before dispatch, R-c, R-d), section 7.2 (pgvector >= 0.8.0).

## What exists

- **Migration `0013_projections.sql`** (registered with its sha256, snapshot recorded in
  `sql/schema-snapshots.json`):
  - `rb_model.projections(deployment_id, generation_id, revision_id, ordinal, embedding_fingerprint,
    input_hash, embedding, created_at)`, primary key `(deployment_id, generation_id, revision_id,
    ordinal)`; foreign keys to its chunk (`rb_model.chunks`) and to its RBV1 artifact
    (`rb_model.vector_artifacts`, by fingerprint and input hash). `embedding` is an untyped `vector`
    (1 to 4,000 dimensions) so every generation keeps its own dimensions in one table.
  - `projection_guard` (BEFORE INSERT OR UPDATE): the fingerprint and the dimensions must be the
    generation's, the input hash must be the chunk's content hash; UPDATE is refused (rows are
    immutable). No login holds DELETE: erasure is N2b's journalled path.
  - `rb_model.ensure_projection_index(deployment, generation)`, SECURITY DEFINER: creates the
    generation's one partial HNSW index `projection_hnsw_<first 32 hex of sha256(deployment/generation)>`
    over `embedding::vector(<dims>)` (or `halfvec(<dims>)` for 2,001-4,000 dimensions), with the operator
    class of the generation's metric (`<=>` cosine, `<#>` dot, `<->` euclidean), `m=16,
    ef_construction=64`, and `WHERE deployment_id=... AND generation_id=...`. It checks the created index
    structurally (access method, opclass, expression, predicate) before returning its name; above 4,000
    dimensions it refuses (there is no HNSW index).
  - `heads_by_compartment` on `rb_publication.heads(deployment_id, compartment_id)`, so the authorized set
    is read by Compartment.
  - Prerequisite check: the migration refuses, naming `deployment/target-roles/provision-vector.sql`,
    unless the `vector` extension >= 0.8.0 is installed in schema `public`.
- **`deployment/target-roles/provision-vector.sql`** (superuser, idempotent): `CREATE EXTENSION IF NOT
  EXISTS vector WITH SCHEMA public` and the same version/schema check. pgvector is not a trusted extension
  (its control file has no `trusted = true`, checked on the pinned image), so the migration owner cannot
  create it.
- **`foundation/postgres/projections.py`** (writer side, `relaybrain_ingest`): `stage` writes one chunk's
  projection once; before any write it refuses an unknown generation, a vector whose length is not the
  generation's dimensions, an unknown chunk, a missing artifact and a vector whose RBV1 checksum is not the
  artifact's (so a projection is always rebuildable from its artifact). `ensure_index` calls the definer.
  `require_extension` is the readiness check of the prerequisite. Vectors cross into SQL as text
  parameters of their float32 values; there is no pgvector client package (design section 10).
- **`foundation/postgres/vector_search.py`** (reader side): `VectorDriver`, the same seam as `LexicalDriver`
  (`query(q, ids, filter, limit, deadline)` returning references only), where `q` is a
  `VectorQuery(generation, vector)`. In capability mode (a chain is given, the production path) it calls the
  bound definer `rb_model.search_projections` of migration 0016 as the native login (next section). Direct mode runs
  the same statements itself, which only the owner can since 0016 (tests, `scripts/measure_vector_paths.py`), and is
  taken only when asked for by name: `VectorDriver(..., direct=True)` with no chain. Neither a chain nor
  `direct=True`, or both, is refused at construction and again at every search (no silent fallback from the bound
  path to the direct one).
- **Roles** (`provision-store.sql`, `provision-store-capabilities.sql`): the writer may insert and read projections
  and execute `ensure_projection_index`; the store reader reads projections and nothing outside the store schemas
  (N2 gave it the head and Compartment columns of the authorization join; 0016 revoked them); the native login
  executes `rb_model.search_projections` and reads no table.

## The bound vector search (migration 0016; the owner's ruling before N3)

The owner ruled that the vector search reads authority only through a deployment-bound database function, exactly
as the lexical search does, with a mutation proof that another deployment's rows cannot be read, before N3 wires the
vector search into the native source. N2 had the store reader read the authority columns of every deployment, with
the deployment passed as a parameter.

- **`rb_model.search_projections(deployment, chain, generation, vector, scope, kinds, categories, limit, candidates,
  exact_threshold, ef_search)`**, SECURITY DEFINER, `search_path=pg_catalog`, owned by `relaybrain_vector_owner`
  (NOLOGIN; column privileges only, exactly the columns the function reads, no table-level SELECT:
  `rb_access.native_logins(login_name, deployment_id, chain_id)`,
  `rb_publication.heads(deployment_id, ref, compartment_id, content_sha256, kind, category, publication_version,
  tombstoned)`, `rb_authority.compartments(deployment_id, id, state)`,
  `rb_content.revisions(deployment_id, id, ref, publication_version, content_sha256)`,
  `rb_model.projections(deployment_id, generation_id, revision_id, embedding)`,
  `rb_model.generation_heads(deployment_id, generation_id)`,
  `rb_model.processing_generations(deployment_id, id, dimensions, metric, status)`; nothing else.
  `provision-store-capabilities.sql` revokes every right of the owner on those seven tables before it grants the
  columns, so a re-run narrows a base provisioned by the first candidate, which granted table-level SELECT on the
  last four; a live test reads the catalog for the owner's privileges and revokes each column alone in a
  rolled-back transaction: the search is refused on both paths). First, before anything of the
  store is read, the caller's `session_user` must be bound to (deployment, chain) in `rb_access.native_logins`:
  the same check, word for word, as `rb_lexical.search_refs` (0008); otherwise it refuses with SQLSTATE 42501.
  Then the bounds (as the driver's), the generation head (active generation, dimensions, the partial index),
  the planner pins and HNSW settings (from bounded arguments, for the rest of the transaction), and the driver's
  own statements: `COUNT_SQL`, then `EXACT_SQL` or `INDEX_SQL`, rendered by `vector_search.function_statement`
  (bind parameters `$1..$9`, the generation's dimensions, operator and index type as `format()` fields); a pure test
  compares the three statements in 0016 with the driver's constants byte for byte. It returns `(path, rank, ref)`:
  one `('empty', 1, NULL)` row when nothing is authorized, else the path's rows in rank order (an unadmitted
  index-path rank as NULL), so the N2 work shape and the wire row count are unchanged.
- **The driver**: `VectorDriver(deployment, pool, chain=...)` sets its timeouts and pins, calls the function once,
  validates every row the same way (one path, ranks 1..n, at most `limit` rows, an `empty` row alone, NULL only on
  the index path) and maps the function's four named refusals (no active generation, not the active generation,
  dimensions, index missing) to `AuthorityUnavailable` with that message; anything else is "vector unavailable".
- **Settings the function leaves in the caller's transaction (for N3)**: after its checks the function sets, with
  `set_config(name, value, true)` (the `SET LOCAL` scope), `plan_cache_mode=force_custom_plan`,
  `enable_seqscan=off`, `jit=off`, `hnsw.ef_search=<ef_search>`, `hnsw.iterative_scan=relaxed_order` and
  `hnsw.max_scan_tuples=max(20000, 10 * candidates)`. The function has no `SET` clause for them, so they are NOT
  restored when it returns: they hold for the REST OF THE CALLER'S TRANSACTION (a rolled-back savepoint around the
  call reverts them) and are back at their reset values in the next transaction (a live test reads them after the
  call in the same transaction and at the start of the next one). It sets no `statement_timeout` or
  `lock_timeout`: those are the caller's. `VectorDriver` runs one READ COMMITTED transaction per query that sets
  its timeouts and the same pins first, calls the function once and ends; N3, wiring the search into the native
  source, keeps that shape (its own transaction, or the driver) and runs nothing in that transaction after the call
  that must not see `enable_seqscan=off` or a forced custom plan.
- **Roles**: the native login gets USAGE on `rb_model` and EXECUTE on the function, no table privilege; the store
  reader loses USAGE on `rb_publication` and `rb_authority` and its head and Compartment columns
  (`provision-store.sql` revokes them, so a re-run on an installed base removes them).
- **Proofs** (`tests/test_vector_search_live.py`, the driver in capability mode throughout, the native login bound
  per deployment as `bind-logins.sql` binds it): every N2 proof below now runs through the function (recall, the
  leak traps, the timing gate, the work census); the census reads the plans the function executes (auto_explain
  with nested statements, ANALYZE and BUFFERS, as JSON notices to a superuser session bound like the native login).
  One deployment only: deployment B's trap is B's nearest row by the outside anchor, and a second login is bound to
  B; the native login bound to A is refused for B with A's chain and with B's chain, on both paths, through the
  driver and calling the function directly; an unbound chain is refused; bound to A with B's Compartment in its
  scope and the query at B's trap it never returns B's row. Only the function reads authority: the reader, the
  writer and the native login are refused every driver statement but the reader's and writer's head lookup.
  `scripts/vector_mutation_proof.py` replaces the function in the disposable database only (0016's bytes are hashed
  before and after) with one guard removed, including the binding's deployment, login, chain and the whole check.
- **Schema snapshot**: the structural snapshot leaves out the `vector` extension row (a prerequisite an
  operator installs or updates) and the per-generation `projection_hnsw_*` indexes (runtime objects that
  come with generations). Versions 1-12 keep their digests. Left out of the digest is not left
  unchecked: wherever the runner compares the live schema (`relaybrain-pg-migrate status`, `verify`,
  `upgrade`, `adopt`), every excluded index must be the one its generation derives, exactly as
  `ensure_projection_index` builds it (name from sha256(deployment/generation), `hnsw`, one column, valid
  and ready, the metric's operator class in `public`, `vector`/`halfvec` by dimensions, the expression,
  the predicate, `m=16, ef_construction=64`); otherwise the runner refuses and names the index and the
  fault ("no generation derives this name", "definition differs from its generation").
- **CI**: the live tests run on `pgvector/pgvector:0.8.7-pg16` pinned by digest
  `sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a` (PostgreSQL 16.15, pgvector
  0.8.7; the same PostgreSQL minor as the previous `postgres:16` service, so the snapshots of 1-12 hold).

## How a query runs

One READ COMMITTED transaction (the lexical driver's setup and readiness check); in capability mode the steps
below after the pins run inside `rb_model.search_projections`, after its binding check:

1. **Pins**: `plan_cache_mode=force_custom_plan` and `prepare=False` (a generic plan cannot match the
   partial index predicate, measured), `enable_seqscan=off` (the planner otherwise prefers a sort over the
   whole generation once the candidate budget is a few hundred rows, measured, and the index path would
   silently become a different path; even so, on a small generation it reads the generation through the
   primary key and takes an exact top-N sort: measured at 3,200 and 4,600 rows, while from about 10,600
   rows up the HNSW index serves the candidates), `jit=off`, `hnsw.ef_search`, `hnsw.iterative_scan=relaxed_order`,
   `hnsw.max_scan_tuples` = ten times the candidate budget and at least 20,000 (at twice the budget
   the scan still delivered the whole budget, but of worse quality: recall@10 0.73 at 10% selectivity in
   the 64-dimension test fixture, against 1.0 from 20,000 up; measured), and a statement timeout from the deadline.
2. **Head**: the caller's generation must be the deployment's active generation (`generation_heads`,
   status `active`), its dimensions the vector's length, and its partial index present; otherwise the
   driver refuses (`AuthorityUnavailable`), never answering through an unindexed full scan.
3. **Count**: the authorized projection rows, stopping at `exact_threshold + 1`.
4. **Exact path** (count <= `exact_threshold`): an exact distance scan over the authorized rows only
   (materialized, no index), grouped by reference (best chunk), ordered by distance then reference.
5. **Index path** (count > `exact_threshold`): a materialized CTE takes the `candidates` nearest rows of
   the generation through the HNSW iterative scan (no filter inside it); a second materialized CTE judges
   every candidate (current publication version and hash, not tombstoned, an active Compartment of this
   deployment in the scope, kind, category; each condition its own column, so none short-circuits
   another); every candidate is grouped by reference (`admitted` = any admitted chunk), every group is
   ranked by one full sort (admitted groups first, by the full-precision distance of their best admitted
   chunk), and the first `limit` ranks are returned with the reference of an unadmitted group replaced
   by NULL. The client validates every row the same way and drops the NULLs.

Every statement joins `rb_publication.heads` and the scope's `rb_authority.compartments` in the same SQL
statement as the distance computation (R-b); no reference the join did not admit leaves the database
(an unadmitted rank arrives as NULL), nothing is filtered on the client beyond dropping those NULLs, and
the finalizer re-checks every reference as for every driver.

## Design readings (fail-closed defaults of this slice; not ruled design)

- **One table, one partial index per generation** (the design allows either). Grants and the census see
  one table; a generation adds an index, not a table. A plain index build scans the whole table under a
  SHARE lock, so `ensure_index` belongs at generation creation, in its own transaction with a timeout
  sized for the table (the store's transactions otherwise carry a 3 s statement timeout).
- **Chunk granularity.** Rows key on chunks (F:36 already exists in 0012); the driver returns
  references, ranked by their best chunk.
- **pgvector lives in `public`** and the store's SQL names it (`public.vector`, `OPERATOR(public.<=>)`),
  so search_path cannot redirect it. A database that has `vector` in another schema is refused.
- **N2 had the reader read the authorization columns directly** (the dispatcher's brief: the reader role reads),
  rather than through a definer function bound to a native login as `rb_lexical.search_refs` is. The owner ruled
  otherwise before N3: migration 0016 (above) binds it like the lexical search.
- **The fixed candidate budget** (next section) instead of the README's early-terminating filtered scan.

## Timing (design section 5: no separation between "no unauthorized neighbours" and "many")

The pgvector README's filtered pattern puts the filter inside the iterative scan and stops when `limit`
rows pass it. Its scan length therefore grows with the number of unreadable rows near the query, and so
does its latency: a timing channel. The live tests use exactly that statement as the **positive control**
and require it to separate the two cases (KS statistic D >= 0.6, median ratio >= 1.5) before they accept
that the driver does not.

### Work census, step by step

Round 1 fetched a fixed candidate budget but then grouped and sorted only the ADMITTED candidates, whose
number is the budget minus the unreadable candidates near the query: the review measured the unreadable
case about 1.5% faster in every run, and the timing gate failed once in eight runs. The repair is to the
class: every step of both paths was censused for work that depends on how many unreadable rows exist or
sit near the query, and each one is admission-independent or depends only on the caller's own data.

| step | its work depends on | unreadable rows involved? |
|---|---|---|
| pins (`set_config`), pool checkout | nothing (constants, the deadline) | no |
| head check (`HEAD_SQL`) | the deployment's generation head (one row) | no |
| count (`COUNT_SQL`, capped at `exact_threshold + 1`) | the caller's scope Compartments: heads read through `heads_by_compartment`, revisions and projections by key (asserted on the executed plan) | no: rows outside the scope's active Compartments are never read (heads inside them that a tombstone or the caller's filter excludes are read and dropped: the caller's own Compartments) |
| path choice | the caller's AUTHORIZED count only | no (the caller's own data) |
| exact path (`EXACT_SQL`): read, group, sort, `LIMIT` | the caller's authorized rows (same access as the count) | no |
| index path, candidate scan | a fixed `candidates` budget from the HNSW iterative scan (on a small generation the planner's exact top-N sort instead), no filter | no (the same rows whatever the caller may read) |
| index path, judgement | every candidate, every condition its own column | no (all candidates, all conditions) |
| index path, grouping | every candidate, grouped by reference; admission is an aggregate | no |
| index path, sorting | every group, one full sort (`row_number()` over a materialized CTE: not a top-N heap whose work varies with the admitted order) | no |
| index path, `LIMIT` and result materialisation | the first `limit` ranks, always `min(limit, groups)` rows | no |
| rows on the wire | the same row count; an unadmitted rank is NULL | no |
| client-side handling | every row validated the same way (a NULL against a fixed placeholder), NULLs dropped after | no |

The deterministic proof is the **work census** (`test_work_census_the_executed_plans_do_not_depend_on_what_the_caller_may_read`):
`EXPLAIN (ANALYZE, BUFFERS)` of the executed index-path statement, as the store reader under the driver's
pins, on three generations, because the planner serves the candidate CTE by size: the 15,200-row timing
generation and the 30,000-row main generation through the HNSW index, the 3,200-row small generation by
an exact top-N sort over the generation's rows (cheaper there than the HNSW walk; its work is the
generation's size, the same for every caller); each source is asserted. On the timing generation three
scopes over the same 1,000 candidates whose admitted share is about 70%, about 25% and 0% (the last one
returns nothing: the crowding case); on the main generation two scopes of 100 Compartments; on the small
generation three scopes whose admitted share is about 40%, 60% and 0%. Every plan node must be the same
node, handle the same rows in the same loops, remove the same rows, touch the same pages (each relation
and index scan its own; the lookup of the caller's own scope ids aside), and the same number of rows must
cross the wire. The timing tests run on the timing generation, and the index-path timing test asserts
first that its executed plan takes the candidates from the HNSW index (round 1's timing generation was
small enough that the planner sorted it instead). The exact path's count and exact statements for two equal authorized sets, one at the
query and one far from it, must handle the same rows at every node and reach rows only through
`heads_by_compartment` and keys. Mutant A1 (round 1's admitted-only tail) and W1 (dropping unadmitted
ranks in SQL) turn it red deterministically.

**What still varies, stated honestly.**
- The choice between the exact and the index path depends on the caller's authorized count (capped), and
  the exact path's work on the caller's authorized rows: both are the caller's own data, which the caller
  can read anyway; neither depends on a row the caller cannot read.
- The number of distinct references among the candidates (chunks of one reference group together) and
  the candidate scan's graph walk depend on the generation's geometry near the query, whoever may read it;
  they are the same for every caller asking that query, so they carry no authorization information.
- The HNSW graph's size (all rows of the generation) affects the scan's cost logarithmically, and on a
  small generation the planner serves the candidate CTE by an exact top-N sort over all its rows instead
  (measured at 3,200 and 4,600 rows; the HNSW index from about 10,600 rows up); both are properties of the whole generation and its
  statistics, the same for every caller.
- Comparisons inside the one full sort depend on the values sorted (as any sort's do): microsecond-level
  over `candidates` rows, below what the timing test resolves (next section).
- A short or empty index-path result is a result-count signal of crowding (Residuals).

### The timing gate

The statistic: a two-sample Kolmogorov-Smirnov D over 300 interleaved, order-randomized samples per case
after 20 warm-up rounds, client wall time (what a caller observes). Accepted: D <= 0.22, that is no
single latency threshold classifies the two cases better than 61%. The index-path case: a readable crowd
of 600 rows at the query (scope crowd + b1) against an unreadable one (scope b1 + b2), `candidates` 1,000,
on the 15,200-row timing generation whose candidates the HNSW index serves (asserted on the executed plan
before timing). The exact-path case: 150 authorized rows at the query against 150 far from it.

The threshold and the sample size come from the measured distribution on the repaired code, with margin
(never loosened to pass). Measured on the lane host (WSL2, rootless Docker, the database container limited
to 2 CPUs and 1.5 GiB): three processes, each building a fresh database and running both committed timing
tests 12 times (36 runs per path), plus one run inside the whole live file; and one process running
round 1's admitted-only tail (the same harness, `INDEX_SQL` swapped back) for comparison:

| case (300 samples per case) | runs | D min / median / max | median ratio min / median / max (unreadable / readable) | ratio < 1 |
|---|---|---|---|---|
| **index path, repaired** | **37** | **0.030 / 0.060 / 0.110** | **0.989 / 0.997 / 1.008** | 26 of 37 |
| exact path, repaired | 37 | 0.030 / 0.057 / 0.093 | 0.989 / 1.000 / 1.016 | 18 of 37 |
| index path, round 1's admitted-only tail | 12 | 0.077 / 0.114 / 0.150 | 0.976 / 0.989 / 0.993 | 12 of 12 |

The gate: **300 samples per case and D <= 0.22**: 0.22 is the two-sample KS critical value at p = 1e-6
for 300 + 300 independent samples, twice the largest D seen on unchanged repaired code (0.110 in 74 path
runs), and lower than round 1's 0.25 at 150 samples (where round 1's own D reached 0.273 on unchanged
code). The per-run values are in the slice's evidence.

What the numbers show, honestly: round 1's tail was faster when the neighbours were unreadable in every
run (median ratio 0.989, about 1.1%); the repaired index path is much closer to 1 (median 0.997) but not
centred on it: its ratio was below 1 in 26 of 37 runs, a residual of about 0.3% of the median latency.
The work census finds no difference in any executed node's rows, loops or pages
between those scopes, so it is not admission-dependent work in the plan; what differs between the two
scopes, besides admission, is the caller's own input (the count reads the scope's own Compartments) and
the values the one full sort compares. It is recorded as a residual, below what the gate (or a caller)
resolves at this sample size. The timing gate alone does not catch round 1's tail reliably (its D stayed
under 0.22 in all 12 runs, although its ratio was below 1 in every one); the work census does,
deterministically (mutant A1 and the round-1 statement in the harness both fail it: 4 of 4 census runs).

The README control on the same scopes separates completely in every run (D = 1.000, median ratio
10.9-11.2: every unreadable-crowd sample slower than every readable one). A significance test would turn a
microsecond-level, practically irrelevant difference into a failure at large n; the equivalence margin
together with the control's required separation is the statistical half of the proof, and the work census
the deterministic half.

## Recall (design section 5: recall@k against brute force at 0.1%, 1% and 10% selectivity)

Brute force is computed in Python from the tables read directly (the outside anchor), never through the
driver's SQL. Selectivity is always the authorized rows as a fraction of the generation's rows. Test
scale: 20,000 references in 1,000 Compartments of 20 (even Compartments hold 20 rows, odd ones 40: every
other reference has two chunks; 30,000 rows, 64 dimensions, a 40-centre Gaussian mixture),
`exact_threshold` 1,000 (so the index path starts at about 3.3%), `candidates` 1,000, k = 10, 15 queries
per band; each query's scope is the fewest random Compartments whose rows reach the band's fraction.

| selectivity (of the generation) | path | required |
|---|---|---|
| 0.1% (about 30 rows) | exact | recall 1.0 for every query |
| 1% (about 300 rows) | exact | recall 1.0 for every query |
| 3.5% (about 1,050 rows: the index path's lower band edge) | index | mean >= 0.95, every query >= 0.8 |
| 5% (about 1,500 rows) | index | mean >= 0.95, every query >= 0.8 |
| 10% (about 3,000 rows) | index | mean >= 0.95, every query >= 0.8 |
| 0.1% with the fallback switched off | index | mean <= 0.5 (control: the fallback is needed) |

The index path's 0.95 is the HNSW approximation over the first `candidates` rows: with an authorized
fraction s, about `candidates * s` admitted rows are among them (35 at the band edge, 300 at 10%), above
k, so a miss comes from the graph search or from a cluster thinner than that average. Measured in round 2
(three runs of the live file on the final test data): 0.1% and 1% recall 1.0 on every query (exact path);
the index path at 3.5% (scopes of 3.53-3.60%) mean 0.993, at 5% (5.06-5.13%) mean 0.973-0.987, at 10%
(10.06-10.13%) mean 0.993-1.0, every query >= 0.9 in every index band.
With the scan's visit bound at only twice the budget the 10% band measured 0.72-0.75; that is why
`hnsw.max_scan_tuples` is ten times the budget and at least 20,000.

## Measured defaults (`scripts/measure_vector_paths.py`)

The design leaves the exact-scan threshold to N2. Measured on PostgreSQL 16.15 + pgvector 0.8.7 (the CI image),
768 dimensions (the EmbeddingGemma shape), 19,750 projection rows in one generation, 15 queries per cell, client
wall time through the real driver; the database container limited to 2 CPUs and 1.5 GiB:

| exact path, authorized rows | 250 | 500 | 1,000 | 2,000 | 4,000 | 19,750 |
|---|---|---|---|---|---|---|
| median ms | 14.1 | 15.7 | 23.7 | 37.5 | 62.2 | 316.5 |

Both tables re-measured in review round 2 with the repaired index path (every candidate grouped and fully
sorted); the index path's latency hardly changes with the budget at this size (the statement's fixed
parts dominate).
Selectivity is the authorized rows as a fraction of the generation's 19,750 rows (round 1's table
labelled the same bands as fractions of the 12,000 base documents: its "1%, 2%, 5%, 10%" were 0.61%,
1.22%, 3.04% and 6.08% of the generation).

| index path, candidate budget | 500 | 1,000 | 2,000 | 4,000 |
|---|---|---|---|---|
| median ms | 65.1 | 64.9 | 72.5 | 72.3 |
| recall@10 at 0.61% of the generation, 120 rows (mean / min) | 0.36 / 0.1 | 0.66 / 0.3 | 0.97 / 0.6 | 1.0 / 1.0 |
| recall@10 at 1.22%, 240 rows | 0.67 / 0.2 | 0.91 / 0.6 | 1.0 / 1.0 | 1.0 / 1.0 |
| recall@10 at 3.04%, 6.08% and 9.72% | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 |

Defaults: **`candidates` 2,000** (the smallest budget whose recall is 1.0 from 1.22% of the generation up)
and **`exact_threshold` 4,000** (the exact path stays under the index path's latency up to there: 62.2 ms
against 72.5 ms). With them the index path serves only authorized sets above 4,000 rows; its measured
recall holds from 1.22% of the generation, so the defaults cover generations up to about 320,000 rows
(4,000 / 1.22%), an extrapolation from 19,750 measured rows, not a measurement at that size (round 1
stated 200,000 from the mislabelled table; that figure stays the conservative planning number until a
measurement at size). Larger generations need both settings raised (both are per-driver, bounded in
code: candidates 25-20,000, exact_threshold 0-100,000), with this script re-run at the target size.


## Proofs and where they are

- `tests/test_vector_search.py` (pure): input refusals, the statements (dimensions, metric, halfvec,
  authorization in every statement, the unfiltered fixed budget, the exact path over authorized rows
  only), the planner pins, the projection adapter's refusal order with a recording transaction, the
  index name mirrored between Python and the migration, the snapshot exclusions.
- `tests/test_vector_search_live.py` (PostgreSQL 16 + pgvector, the database built the operator's way):
  recall at five selectivities and the fallback control; the leak test; the work census; both timing
  tests; the per-generation index (name, type, operator class, idempotence, refusals); `verify` refusing
  each wrong runtime index by name (operator class, expression, type, predicate, build options, a name no
  generation derives) and passing the derived ones; a halfvec generation answering
  in full-precision order; driver refusals (inactive generation, wrong dimensions, scope bound, missing
  index, bad vectors); the writer staging through the adapters and the guard and grants refusing direct
  writes; the reader planning every driver statement and the writer refused; 0013 refusing without
  pgvector and leaving the ledger at 12.
- **Leak test through an outside anchor.** Traps, each placed at its own vector: a row in a Compartment
  outside the scope, a tombstoned head, a head whose current version has no projection (only its previous
  version does), a disabled and a pending Compartment passed in the scope, another kind, another category,
  a row of a non-active generation, and a row of another deployment whose Compartment id is passed in the
  scope. For each, the anchor (Python over the raw tables) shows the trap is the nearest row (distance 0)
  to the query, so the trap is armed; then a query at that vector, on the exact path and on the index path,
  must not return it, every returned reference must be in the anchor's allowed set, and the result must
  not be empty. A positive check shows a trap is returned when the rule admits it.
- `tests/test_store_roles_live.py`: the privilege matrix with `rb_model.projections`, the columns each login
  reads outside the store schemas (the reader: none, since 0016), and no `rb_*` function executable but the
  writer's `ensure_projection_index` and `verify_rollback`.
- `scripts/vector_mutation_proof.py`: control green, then each mutant removes one guard from
  `rb_model.search_projections`, the function the driver calls in capability mode, in the disposable database only
  (`RB_TEST_SQL_MUTANT`; 0016's bytes are hashed before and after), and the named tests must go red. Until 0016 the
  mutants edited `vector_search.py`; the statements are the same (the pure test binds them byte for byte).

| mutant | guard removed | must go red |
|---|---|---|
| J1 | the index path's judgement of the candidates (all admitted) | leak |
| J2 | the exact path's Compartment join | leak |
| J3 | the tombstone predicate, both paths | leak |
| J4 | the current version and hash match, both paths | leak |
| KX / CX | the exact path's kind / category filter (the count keeps it) | leak |
| KI / CI | the index path's kind / category condition | leak |
| J5 | the Compartment state check | leak |
| G1 | the generation predicate of the authorized rows | leak |
| F1 | the exact fallback | recall (and leak's path check) |
| T1 | the fixed budget (the README early-terminating filtered scan instead) | index-path timing, work census |
| A1 | admission-independent grouping and sorting (round 1's admitted-only tail restored) | work census |
| W1 | the fixed row count on the wire (unadmitted ranks dropped in SQL) | work census |
| B1 | the binding's deployment (`n.deployment_id=p_deployment`) | one deployment |
| B2 | the binding's login (`n.login_name=session_user`; a second login is bound to the other deployment) | one deployment |
| B3 | the binding's chain | one deployment (the unbound chain) |
| B4 | the whole binding check | one deployment |

Result of N2 (PostgreSQL 16.15 + pgvector 0.8.7, review round 2): the control green with all 15 live tests, every
mutant red on at least its expected tests (none missing), `vector_search.py` restored byte-for-byte after
each; "MUTATION PROOF PASSED". Since 0016 the control has 16 live tests and the 18 mutants above replace the function.

## Residuals, limits and threat notes (stated, not hidden)

- **Crowding.** If more than `candidates` unreadable rows are nearer the query than the caller's own
  rows, the index path sees none of the caller's rows and returns fewer than k or worse neighbours. This
  is the same bound the README pattern has at `hnsw.max_scan_tuples`; the difference is that it is fixed
  rather than adaptive, which is what closes the timing channel. A short result set is then a result-count
  signal (not a timing one). Quantified by the round-1 review: 1,500 unreadable rows at the query with
  `candidates` 1,000 gave a caller with 1,040 authorized rows 0 results (10 with `candidates` 2,000); the
  work census's third scope is this case by construction. Raising `candidates` raises the bound at a
  measured latency cost. Whether that is acceptable, or the index path needs a second stage, is a
  decision before N3 wires the driver into the native Source.
- **Envelope.** The index path needs `candidates * s` well above k, and it only serves s above
  `exact_threshold / N` (N rows in the generation). So recall holds while N <= `candidates *
  exact_threshold / (3 * limit)` roughly; beyond that both parameters must grow (they are per-driver
  settings, bounded in code).
- **What still varies with the caller's own data**: the path (by the caller's authorized count, capped)
  and the exact path's work (the caller's authorized rows). The index path's judgement, grouping,
  sorting, `LIMIT`, rows on the wire and client handling do not vary with what the caller may read (the
  work census above, where each remaining dependency is listed). None of it depends on rows the caller
  cannot read.
- **The projection guard does not check the vector against the artifact.** `projection_guard` checks the
  fingerprint and dimensions against the generation and the input hash against the chunk; it does not
  check that the stored embedding equals the RBV1 artifact's vector. Only `projections.stage` checks that
  (the RBV1 checksum, before the write). A direct INSERT by the writer login could therefore store a vector
  that is not rebuildable from its artifact. Accepted for N2 (the writer is the store's own ingest login);
  a rebuild from the artifacts restores the projection.
- **The store reader is still not bound to one deployment (remaining).** Since 0016 the authority columns
  are read only by the bound `rb_model.search_projections` (the owner's ruling before N3), and the store
  reader holds no head or Compartment column. It still holds SELECT on the store tables themselves
  (revisions, generations, the generation pointer, vector artifacts, chunks, projections) for EVERY
  deployment of the database: no authority, but content-derived rows (embeddings, chunk hashes) of other
  deployments. Binding the reader's paths to one deployment as the search is bound is a named remaining
  item, not done here.
- **The function's settings outlive the call** (see "Settings the function leaves in the caller's
  transaction"): stated, tested, and the caller's to contain.
- **Not wired into the native Source** and no embedder: N3. **Erasure** (dead tuples, HNSW pages, WAL,
  backups): N2b. **DEV**: the candidate template now pins the `pgvector/pgvector:0.8.7-pg16` image; the running DEV
  primary still runs `postgres:16` until the image act of docs/dev-pg-candidate.md S1a is done.
- Measured on a developer workstation (WSL2, rootless Docker, the database container limited to 2 CPUs and 1.5 GiB),
  not on DEV hardware; the defaults are starting points with the measurement method attached.
