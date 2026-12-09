# The embedder adapter and re-embedding of generations (default store N3a)

Status: **wired into the native Source and the ingest worker; on wherever `embedder` has run.** The PostgreSQL API
builds a `vector` driver from an `embedder` block and embeds each query inside the search deadline
(`runtime_pg.py` `_build_drivers`, `semantic_query.NativeSemanticQueryDriver`; no active generation, a timeout or an
unreachable embedder answers keyword results with `retrieval.status: "partial"`), and the ingest worker embeds every
published document chunk and native note under the active generation. `relaybrain install embedder` turns it on: the
default pin `bge-m3-Q8_0.gguf` on llama.cpp, CPU, local hardware only, over TLS and Bearer (`docs/installer.md`,
"Embedder and Search by Meaning"; `--adopt` for a hand-built host-units estate). The tests below run against a
disposable PostgreSQL 16 + pgvector and a stub https server; the runtime choice of section 6.2 (b) and (c) is
configuration plus a parity harness (below, "The runtime choice and its evidence"). Authority: the ratified default
store design (sha256 `8b3df2f5...663f`), section 6.1 [C2] (one adapter), section 6.3 (re-embedding), section 8.3 (pipeline
hook points), the N3 row of section 13 and rules R-e, R-b, R-d.
No migration and no new dependency: the adapter uses the standard library (`http.client`, `ssl`) and the tests use
`cryptography`, which is already a runtime dependency.

## The adapter (`foundation/embedder.py`)

One OpenAI-compatible `POST <endpoint>/embeddings` client over https. It is built from a **registered** provider
configuration (`rb_provider.configs`, migration 0010) and from nothing else:

    Embedder.for_registered(tx, deployment_id, config_digest, templates=..., resolve_secret=..., context=...)

- **No call without a registered provider (drill F11).** There is no constructor that takes a configuration (the class
  refuses a direct call with a `TypeError`). `for_registered` reads the stored row and refuses, before any socket exists: an
  unknown digest or another deployment's (`ProviderNotRegistered`); a stored row that does not validate, or whose digest or
  fingerprint is not its own (`ProviderNotRegistered`); an adapter version or a template version that is not the one given
  (`TemplateMismatch`); a disabled egress policy or activation (`EgressRefused`, `egress.decide`). `egress.decide` runs again
  before every call.
- **The endpoint** is `endpoint_identity` (an https URL in the validator's canonical spelling) with `/embeddings` appended;
  an OpenAI-compatible runtime is configured with its `/v1` base, e.g. `https://127.0.0.1:8443/v1`.
- **The credential** is the configuration's `secret-ref:`. The value comes from an injected resolver at each call, goes into
  the `Authorization: Bearer` header, and is in no exception, attribute or chained exception. A value with whitespace or
  control characters is refused (`CredentialUnavailable`).
- **The input template is part of the fingerprint.** `InputTemplates(query, document)` holds the two task-prefix templates
  (`{text}`, and `{title}` for documents, `none` when there is no title). `InputTemplates.version` is `tpl-` plus a sha256
  over both templates, and `build_config` records it as the configuration's `input_template_version`, which is an identity
  field. So the template text is in the fingerprint, and `for_registered` refuses a registered row whose version is not the
  version of the templates it is given. Two presets: `EMBEDDINGGEMMA2` (`task: search result | query: {text}` and
  `title: {title} | text: {text}`) and `BGE_M3` (`{text}` for both).
- **The fingerprint changes on every identity field** (`provider_id`, `adapter_version`, `endpoint_identity`, `model_id`,
  `model_revision`, `dimensions`, `metric`, `tokenizer`, `tokenizer_version`, `normalization`, `input_template_version`) and
  on no operational one (`secret_ref`, `max_input_tokens`, `batch_size`, `concurrency`, `timeout_ms`, `retry_budget`,
  `egress_policy`, `activation`). `provider_config.py` is unchanged; the test is a table over the eleven fields.
- **The dimension** of each returned vector is checked against the configuration (`DimensionMismatch`, not retried), and
  the generation's `vector(<dims>)` is the configuration's (`generations.create` binds them). `normalization` `l2` is
  applied on return (a zero vector is `ZeroNormVector`); vectors are rounded to float32 on arrival.

### Transport and failures

- **https only.** The validator refuses any other scheme (so a configuration with `http://` cannot be built or loaded),
  the client is `http.client.HTTPSConnection` and nothing else, and a plain server answering an https endpoint is
  `TlsRefused`. The trust anchor is the operator CA (`tls_context(ca_file=...)`, the installer's) or the system store;
  certificate and host name are verified, TLS 1.2 or later; a context that does not verify is refused.
- **No redirect is followed** (`RedirectRefused`): a redirect target is never contacted (R-e: no widening egress).
- **A named error per failure class**, all `ProviderFailure`s carrying the configuration's fingerprint and a fixed reason code
  (F:54), none carrying provider text:

  | class | cause | retried |
  |---|---|---|
  | `TlsRefused` | certificate, host name or protocol | no |
  | `EndpointUnreachable` | refused, reset, DNS | yes |
  | `EmbedTimeout` | `timeout_ms` per attempt, HTTP 408 | yes |
  | `ProviderBusy` | HTTP 429 (`Retry-After` honoured, capped at 10 s) | yes |
  | `ProviderServerError` | HTTP 5xx | yes |
  | `ProviderAuthRefused` | HTTP 401, 403 | no |
  | `ProviderRejected` | any other non-200 | no |
  | `RedirectRefused` | HTTP 3xx | no |
  | `ResponseTooLarge`, `MalformedResponse`, `DimensionMismatch`, `ZeroNormVector` | the answer | no |
  | `CredentialUnavailable`, `TemplateMismatch`, `ProviderNotRegistered`, `InputRefused`, `ProbeNotAcknowledged` | before any call | no |

  Retry is bounded by the configuration (`1 + retry_budget` attempts), backs off 0.25 s doubling to 4 s plus jitter, with an
  injectable `sleep` and `rng`.
- **A probe** (`probe`) is one billable call and needs the exact `ProbeDisclosure` (`egress.probe_disclosure`); a provider
  that is registered but not yet activated is probed through `for_registered(..., probe_only=True)`, which refuses every
  embedding call.

## Re-embedding (`foundation/postgres/reembedding.py`)

The sequence of design section 6.3, on the generations of migration 0011:

1. **Create (the operator act).** `begin(tx, deployment, spec, OperatorAct(operator, acknowledged))` is the only caller of
   `generations.create` in the source tree (a test counts the callers). The act must carry the exact disclosure the
   provider's configuration yields (destination and billability): an operator who was shown something else cannot create the
   generation. A provider whose egress is disabled, and a second generation while one is open (`building`, `validating`,
   `ready`), are refused. Nothing else creates a generation, so nothing re-embeds without an operator (R-e).
2. **Dual-write.** `write_targets(tx, deployment)` names the generations new content goes to (the active one and every
   `building`/`validating` one) and returns them as a `WriteTargets` token bound to the transaction;
   `project(tx, generation, items, vectors, blobs, targets=...)` writes the projections (stores the RBV1 blob, commits the
   object, records the artifact, stages the projection; idempotent) and accepts only that token (see "Enforcement"). The ingest pipeline (N5) embeds with
   `Embedder.embed_documents` outside any transaction and calls `project`; the catch-up uses the same function. The write
   transaction calls `write_targets` before its first write and keeps the pointer row locked `FOR SHARE` to its commit
   (see "Locking order" below).
3. **Catch-up.** `Reembedding(connection, ...).run()`: takes the generation's session advisory lock (a second catch-up is
   `CatchUpBusy` before it reads any work; a crashed one releases it with its connection), copies the active generation's
   chunk rows of **current** revisions into the target (`seed_chunks`; only when parser and chunker are unchanged, else
   `RechunkRequired`), then repeats: plan a bounded batch (chunks of current revisions without a projection), read the texts
   (injected `ContentReader`), embed the distinct inputs that have no artifact, write the batch in one transaction. The
   embedder is rebuilt from the registry for every batch. Progress is counted from the tables (`progress`); a resumed run
   starts at the first chunk without a projection. Unchanged vectors cost no provider call (drill F11): a chunk whose
   (fingerprint, input hash, dimensions) artifact exists is projected from its stored RBV1 vector.
4. **Flip.** `flip(expected_epoch)` is one transaction under the pointer's row lock: coverage (no chunk of a current revision
   without a projection; no current revision the active generation projects without chunks in the target), the generation's
   index, the status edges to `ready`, and `generations.activate` with the expected epoch. Concurrent readers see the old
   generation or the new one; two flips with one epoch have one winner.
5. **Rollback.** `rollback(target, expected_epoch, retention_window)` prepares and activates in one transaction through the
   verifier of migration 0015 (`docs/rollback-verifier.md`), which shipped at this base, so the refusal of
   `foundation-generations.md` no longer applies: the database moves the pointer back when the two generations hold the same
   current revisions and refuses (R9) when content reached only the new one.

### Locking order (the flip against the write transactions)

The design (section 6.3) names the sequence, not a lock order; this is the minimal one that keeps the flip's coverage check
true at its commit. Every lock is on one row, `rb_model.generation_heads` of the deployment (the pointer), and is taken
first:

- **A write transaction** of the pipeline (the one that makes content current or writes its chunks and projections) calls
  `write_targets` inside that transaction, before its first write. `write_targets` takes the pointer row `FOR SHARE` and
  only then reads the targets, in a second statement. The lock holds to the commit. Write transactions share it, so they
  do not wait for each other.
- **The flip** takes the pointer row `FOR UPDATE` as its first statement, then checks coverage and the index, moves the
  statuses and the pointer, and commits.

What this gives, under read committed (the worker's `SETUP`):

- A flip that comes while a write transaction is open waits for it. After the wait, its coverage check (a later statement)
  sees what the write committed, so a write that went to the active generation only (it read the targets before the
  operator created the new one) makes the flip `CoverageIncomplete` until the catch-up has taken it. If the write stays open
  longer than the worker's `lock_timeout` (1 s), the flip is refused `LockNotAvailable` and the pointer is unchanged: run it
  again. Without the lock the flip could commit while the write was open, and the write would land in the generation the
  flip had just retired.
- A write transaction that comes while a flip is open waits for it, then reads the targets the flip committed (the new
  head, never the retired one). Reading the targets in the same statement as the lock would return the pointer's new value
  with the statuses of the old snapshot, which is why the lock is its own statement.
- **Enforcement** (the N3a review's probe P1). The order above is not left to the caller: `write_targets` returns a
  `WriteTargets` token that carries the transaction's id (`pg_current_xact_id()`, an xid8, never reused), and `project`
  refuses before any write a missing token or one read in another transaction (`TargetsNotHeld`) and a generation the
  token does not name with the same identity (`NotAWriteTarget`). So the natural shape of section 8.3, plan and embed with
  no transaction open and write later, cannot carry targets across: the write transaction reads them again under its own
  lock, and a generation a flip retired in between is no longer among them. Without this, a write that read its targets
  before the flip would land only in the retired generation, which no coverage check looks at (the flip's and the
  catch-up's count the new head). The token is not the guard, the lock is: `project` takes the pointer row `FOR
  SHARE` again in the current (sub)transaction and reads the targets again under it, and the generation must be among
  those. A lock released by `ROLLBACK TO SAVEPOINT` after `write_targets`, or a token built by hand with the right
  transaction id, therefore gains nothing (review round 1, B1). The pipeline's entry point (`publication.publish`, N5) takes the token itself and
  refuses (`TargetsChanged`, nothing written) when a current target lacks the vectors the plan computed; the catch-up's
  batch write reads its own token too.
- No deadlock: both sides take the pointer row before any other row lock this module or the flip takes (the flip's status
  updates do not change a key column, so they do not conflict with the `FOR KEY SHARE` that the writes' foreign keys take
  on the generation rows).
- Privilege: `FOR SHARE` needs the `UPDATE` grant on the row's table, which `relaybrain_ingest` already holds for the flip
  (no grant changes; the live suite runs as that login).

Not covered by the lock, by design: a deployment with no pointer yet (the first generation flips from epoch 0 by an
insert, there is no previous generation for a write to be lost in); the rollback, which moves the pointer by an `UPDATE`
that waits for the same `FOR SHARE` and is verified by the database (0015).

### Readings and limits (for the reviewer and the owner)

- **No migration; progress is derived.** The operator act is the generation row plus the `OperatorAct` disclosure check; the
  progress is the committed rows. A stored counter or an operator identity column would need a new migration (an owner
  ruling); this slice adds none. The lock is a session advisory lock, not a table.
- **`activation`.** Migration 0010 allows `disabled` and `fixture` only; a real runtime is registered with `fixture` (the
  existing tests do the same). A distinct vocabulary needs an owner-ruled migration.
- **Content comes through an injected `ContentReader`** (the object store and the offsets belong to N5). A chunk whose
  content it cannot give (tombstoned, erased, missing) is counted as unavailable, is never sent anywhere, and keeps the flip
  refused: the ingest login cannot read the tombstone flag, so the reader is where a tombstoned reference is held back, and
  the reference is erased first (0014), as the verifier's R8 also requires.
- **Retired generations are not write targets**, so a rollback works only while the retired generation still holds exactly
  the current revisions (R9). Keeping one in sync during the retention window would be a billable call to a replaced
  provider and is left to a ruling.
- **Vector blobs** are stored as files named by their digest in the CAS root, through `CasBlobs` (a `DirectoryBlobs`
  over a `blobstore.CasWriter`'s root): the only store the catch-up and the pipeline accept, because the erasure executor
  removes a plan's vector blob digests only there and the CAS scrub covers only there. The write takes the per-digest
  erasure lock to its COMMIT, a failed write discards the blobs it created, and a stored vector is checked against its
  artifact before it is projected.
- **A stub, not a runtime.** The tests' https server answers the published OpenAI embeddings wire form; no real runtime
  answered, because no weights are used (design 6.2 (b)/(c), the runtime choice and the parity check against reference
  vectors, are the next part of N3).

## The runtime choice and its evidence (N3, the rest; design section 6.2 [C3])

The model is configuration (`foundation/embedding_models.py`, `foundation/embedder_parity.py`). Nothing here downloads
weights, starts a runtime or ships a pin; the repository holds no weights and no pin with real values.

- **Profiles** (in code; the design fixes them): `embeddinggemma2-768` (768-d, cosine, l2, the EmbeddingGemma 2 task
  prefixes, terms `Apache-2.0` + `Gemma Prohibited Use Policy`, served by `llama.cpp` or the `sentence-transformers`
  fallback, half precision refused: the card says "do not use float16") and `bge-m3` (1024-d, plain template, `MIT`, served
  by `llama.cpp`, `sentence-transformers` or `text-embeddings-inference`).
- **A runtime pin** (the operator's JSON file, `load_pin`, design 6.2 (b)): the profile, `model_id`, `tokenizer`,
  `tokenizer_version`, the runtime (`name`, `version`, and for an image runtime its `image` as `name@sha256:<digest>`; the
  sentence-transformers fallback also states `image_size_bytes`), the weights (`source` as an https URL without
  credentials, query or fragment; `sha256`; `format`, `gguf` for llama.cpp and `safetensors` otherwise; `dtype`;
  `size_bytes`) and `licence.terms`, exactly the profile's. Every field is required; anything else is `PinInvalid`.
- **The pin is in the fingerprint.** `config_from_pin` builds the provider configuration: `provider_id` is
  `<runtime>/<version>/<dtype>[/sha256:<image digest>]`, `model_revision` is `sha256:<weights digest>`, `model_id`,
  `tokenizer` and `tokenizer_version` are the pin's, dimensions, metric, normalisation and the template come from the profile.
  So the fingerprint changes on every pin field that can change a vector, and not on the weights' source or size, the image
  size, the licence or the operational fields (a table test, one field at a time). Identity cannot be passed as an
  operational field. Registering the configuration stays the operator's act (`provider_registry.register`), and a model
  switch is a new generation created by the operator (`reembedding.begin`), caught up and flipped as above; a runner given
  another profile's templates is refused (`TemplateMismatch`) before any request.
- **Rollback across a model switch.** The rollback goes only to a compatible generation (F:77; the verifier's R4: equal
  dimensions and metric), so a switch between EmbeddingGemma 2 (768) and bge-m3 (1024) is not rolled back: the preparation
  refuses it and moves nothing. The way back is the operator's act again, a new generation of the earlier configuration:
  its catch-up projects the stored vectors (no provider call, the artifacts are reused) and it is flipped like any other
  (`tests/test_model_switch_live.py`).
- **Weights from a local path** (the air-gap import): `verify_weights(path, pin)` opens without following a symlink, requires
  a regular file of the pinned size and the pinned sha256. The installer's download prompt and the recorded acceptance of
  the terms are N6.
- **The choice** (`select_default`): EmbeddingGemma 2 768-d only if (a) `mm4_slice2_held is True` (the operator's record
  that MM-4 slice 2 held its 7-day window on the Fabric), (b) a pin of that profile and a configuration of exactly that pin,
  and (c) a parity report over that configuration's fingerprint that `verify_report` accepts; otherwise `bge-m3`, with every
  unmet condition named. `s3_gate` is `pending` either way: model acceptance passes the S3 gate (N10), which nothing here
  claims.

### Runtime parity and CPU latency (design 6.2 (c))

- `scripts/embedder_reference_vectors.py` runs where sentence-transformers, torch and the model's ORIGINAL weights already
  are (none of them is a RelayBrain dependency; it sets `HF_HUB_OFFLINE` and `TRANSFORMERS_OFFLINE` and loads with
  `local_files_only`). It embeds exactly the strings the adapter sends (`rendered_inputs`: the profile's templates applied,
  `prompt=""` so no prompt of the library's is added), normalised, in `fp32` or `bf16`; fp16 is refused.
- `scripts/measure_embedder_parity.py` registers the pin's configuration in a disposable PostgreSQL it creates and drops
  (RB_TEST_PG_DSN, the live tests' guard), builds the adapter from that row (drill F11 holds for the harness), embeds the
  frozen eval set, compares with the reference and measures query latency at concurrency 1, 2, 4 and 10 after one warm-up
  call (the load levels of the Fabric's g3 measurement). `--approve-egress` is the operator's act; without it nothing is
  registered or called. The runtime's API key comes from the environment variable `--token-env` names, at call time.
- **The report** (`embedder_parity.measure`) records the profile, the configuration's fingerprint, the eval set's and the
  reference's sha256, the reference dtype and library, the thresholds, the figures (per-item cosine: min, mean, p5; top-k
  agreement of the documents ranked per query; the five worst ids), the latency per level and the stated hardware, and a
  digest over all of it. `verify_report` recomputes the digest and the verdict from the figures, refuses thresholds below
  the floor, a reference that is not fp32 or bf16, and a report without an error-free CPU latency figure.
- **The floor** (`FLOOR`): min cosine 0.99, mean cosine 0.995, top-10 agreement 0.9. The design names the check, not its
  numbers, so these are this harness's and are recorded in every report; raising them is a configuration of the run,
  lowering them below the floor is refused. The digest detects an edit; it does not authenticate the operator.
- **The evidence floor** (review round 1): a passing report also needs top-k at k >= 10 (`MIN_TOP_K`) over strictly more
  documents than k (with k documents or fewer every ranking agrees, a reversed one included), an eval set of at least 100
  queries and 1,000 documents (`MIN_QUERIES`, `MIN_DOCUMENTS`), figures that are of that eval set (items = queries +
  documents, the k stated), and an error-free latency figure at every level of `LEVELS` (1, 2, 4, 10). These are the
  harness's numbers, not the design's, like the thresholds above. `Thresholds` refuses k below 10 when it is built.
- **Refusals exit 2.** `measure_embedder_parity.py` exits 2 with `REFUSED (before any call)` for every refusal it raises
  before the runtime is called: no `--approve-egress`, an invalid pin (`PinInvalid`), a configuration the validator refuses
  (`Invalid`, e.g. a plain http endpoint), and an eval set, reference, profile or latency level the harness refuses
  (`ParityError`; a zero reference vector included). The pin's identity fields are bounded when it is parsed: a runtime
  version is one segment of at most 32 characters without `/`, and a `provider_id` over 128 characters is `PinInvalid`.
- The eval set is a JSON-lines file of `{"id", "kind": "query"|"document", "text"[, "title"]}`, frozen by its sha256. The
  default store's public eval set is N10's; no eval set is in the repository.
- On the lane, the harness ran against the stub https server only (no runtime, no weights): that proves the mechanism,
  not a model. The figures that decide [C3] come from a run against a real runtime (the dispatcher's step).

## Tests

`tests/test_embedding_models.py` (profiles, pins, the fingerprint of a pin, the [C3] choice, weights; no database),
`tests/test_embedder_parity.py` (the parity harness against the stub server), `tests/test_embedder_parity_live.py` (the
harness script end to end on a disposable PostgreSQL), `tests/test_model_switch_live.py` (A to bge-m3 to EmbeddingGemma 2
through generations, catch-up, flip and rollback, from pins), `scripts/embedding_models_mutation_proof.py` (one mutant per
new guard, the pin's fingerprint fields one at a time). `tests/test_embedder.py` (adapter against the stub server and a CA
the test creates), `tests/test_reembedding.py` (no
database), `tests/test_reembedding_live.py` (real PostgreSQL: begin, catch-up, crash and resume including a SIGKILLed
process, two catch-ups, the flip under concurrent readers, F11 reuse, the hook, rollback). `scripts/embedder_mutation_proof.py`
removes each guard in turn (the eleven identity fields one at a time included) and requires the named tests to go red:
control green (no test skipped), then 64 mutants, 64 red on every test named for them (47 red on those tests only; the others
also redden a neighbour, which the report lists), every file restored byte-for-byte. It needs a disposable server and is not
run by CI, like the other mutation proofs (README, "Live PostgreSQL drills").
