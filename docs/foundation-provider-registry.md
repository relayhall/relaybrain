# Provider configuration registry, egress decision and probe disclosure (S1, card 635af901 subtask [3], server-side half)

Status: **source-only private candidate.** Nothing here was executed against a database. No live
PostgreSQL ran, no provider (real or local) was called, no network was used, no pin, CI, contract,
grant or deployment file changed. Subtask [3] is **not** complete, subtask [2] is **not** complete,
and S1 stage completion is **not** claimed (contract `11cf00ce…:55`); the card keeps its RB-5
(`7c6e4b6a`) dependency. Authority: contract `:19` ("No widening egress, automatic cloud fallback,
downloads, billable calls or re-embedding. Provider probes are explicit owner actions with
destination/cost disclosed."), `:48` (provider fingerprint; grants are an install/acceptance
artefact), `:55` ("provider-validation tests"); foundation `f036340e…` `F:13`, `F:21`, `F:41`,
`F:54`, `F:75`, `F:77`, `F:79`, `F:133`. Base `47af3ea7` (the reviewed [2] tip). The offline half
(`provider_config.py`, `vector_codec.py`, `tests/support/provider_fixture.py`,
`tests/test_foundation_provider.py`) is reused by import and byte-identical to the base.

## What exists

- Migration `0010_provider_configs.sql`, hash-pinned in `migrations.REGISTRY` and `sql/registry.json`
  like `0001`–`0009`. Additive only: schema `rb_provider`, table `rb_provider.configs` with exactly
  `deployment_id, config_digest, fingerprint, schema_version, secret_ref, egress_policy, activation,
  config, created_at`; `PRIMARY KEY(deployment_id, config_digest)` (`F:21` scope; the conditional-write
  key); `fingerprint` indexed and deliberately **not unique** (`F:77` reuse key: a rotated secret
  reference or a changed `batch_size` keeps it); `secret_ref` constrained to the `secret-ref:` shape;
  `config jsonb` with two downstream backstop CHECKs (no `api_key`/`secret`/`secret_value`/`password`/
  `token`/`authorization`/`cookie` key; `config->>'secret_ref' = secret_ref`). The authoritative field
  allowlist stays upstream in `provider_config.validate`. `created_at` defaults to `clock_timestamp()`.
  The file issues **no `GRANT`**; like `0007`–`0009` it only carries `REVOKE ALL … FROM PUBLIC`.
- `postgres/provider_registry.py`: `register(tx, deployment_id, config)` validates first (unknown
  fields and inline secrets are refused before any statement), derives `fingerprint` by **importing**
  `provider_config.fingerprint` and `config_digest` as sha256 over the canonical JSON of the whole
  validated dict, emits `INSERT … ON CONFLICT (deployment_id, config_digest) DO NOTHING RETURNING
  config_digest`, and on conflict re-reads the row and raises `ProviderConfigConflict` if any stored
  column differs (nothing is overwritten, no `UPDATE` exists in the module). `get` returns the
  reference and the stored `secret_ref` **string**; `active_for_fingerprint` is a bounded
  (`LIMIT`, ceiling 100) lookup of non-disabled rows sharing one embedding identity. The adapter
  takes a caller-supplied `FreshPrimaryTransaction` and never connects, commits, rolls back, closes,
  retries, opens files or touches the network (D2). It never resolves, reads or returns a secret value.
- `foundation/egress.py`, pure, no networking import: `decide(config, intent)` takes exactly one
  configuration and one intent from the exhaustive set `('embed', 'query-embed', 'probe')`;
  `egress_policy='disabled'` raises `EgressRefused` for every intent including `probe`;
  `activation='disabled'` refuses the embedding intents; `explicit-approved` yields an
  `EgressDecision(allowed, destination, billable, reason_code)`. There is no second configuration,
  default destination or candidate list anywhere in the module, so the "no automatic switch" property
  of `:19`/`F:54` is structural. `on_provider_failure(config, error)` re-raises `ProviderFailure`
  carrying the same fingerprint and a fixed reason code (provider error text is not forwarded); it
  never returns. `probe_disclosure(config)` constructs `ProbeDisclosure(destination, billable,
  requires_owner_action=True)` and performs no call (`F:75`). Billability is fail-closed: only
  `provider_id='deterministic-fixture'` with `activation='fixture'` is declared not billable; every
  other destination is disclosed as billable, because no configuration field can claim a cost model
  and real-provider cost remains a review decision (`F:79`).
- `synthetic_validation(config, input_bytes, *, generator)` accepts the fixture configuration only
  (fixture provider, `activation='fixture'`, `egress_policy='disabled'`) and returns the RBV1
  artifact checksum of the injected generator's output. **Specification deviation, recorded:** the
  reviewed generator lives in `tests/support/provider_fixture.py`, which `src` must not import, so the
  generator is a required keyword argument. `egress.py` holds no vector generator of its own (a test
  asserts no `hashlib`/`struct`/`math`/`random` import and no `sha256` in its source).
- `protocols.py` gained only additive symbols: `ProviderConfigConflict`, `EgressRefused`,
  `ProviderFailure`, `ProviderConfigRef`, `EgressDecision`, `ProbeDisclosure`. Every pre-existing
  symbol is byte-identical.

## What the tests prove

Deterministic, in-process, fake transaction doubles (`tests/test_foundation_provider_registry.py`,
`tests/test_foundation_egress.py`; run with the existing `tests/test_foundation_provider.py` and
`tests/test_foundation_postgres_contract.py` unchanged in substance as regression guards): the
conditional-write statement shape and conflict refusal with no `UPDATE`; that the only
secret-bearing bound value is the `secret-ref:` string, bound exactly once, with no key-shaped
material in any parameter; the exact `rb_provider.configs` column set (negative control); that the
bound fingerprint equals `provider_config.fingerprint` computed independently and that the registry
binds the imported function itself; that every one of the 19 non-`schema_version` fields changes
`config_digest` while only `IDENTITY` fields change `fingerprint`; the exhaustive intent set and
refusal of every intent under `disabled`; no second configuration consulted, fixed signatures, and
no `fallback`/`alternate`/`candidates`/`retry` symbol in `egress.py`; disclosure fields under a
patched `socket`; subprocess import isolation for both modules (no driver, no client, no networking
name in module globals); registry round-trip, byte-flip integrity failure and wholesale
`registry.json` equality for all ten versions; the D2 source control (no lifecycle or I/O names, exact
import sets) plus zero recorded lifecycle calls; no `GRANT` in `0010`. 38 tests, all green.

Scope adaptation (separate commit, revertible): the two pre-existing registry contract tests that
used `10` as the next unregistered version (`tests/test_foundation_postgres_contract.py` line 53 and
two lines of `tests/test_foundation_cas.py`) now use `11`; `test_foundation_cas.py` is on the slice's
must-not-touch list, so this is flagged for the owner's ruling.

## What is NOT proven — UNVERIFIED

- **No PostgreSQL ran.** `0010` was never parsed by a database; no CHECK, index, jsonb operator
  (`?|`, `->>`), `::jsonb` cast or `REVOKE` was executed. The jsonb key-name backstop and the
  `secret_ref` mirror CHECK are unproven at runtime. `ON CONFLICT … DO NOTHING` behaviour under
  concurrent registers is unproven.
- **No provider was called, real or local.** `F:79`'s "one explicitly configured local model
  provider for qualification" is untouched; real provider/model/licence choice remains a separate
  review decision. Nothing here selects, downloads or stages a model.
- **`:19`'s "Actual air-gap tests must block egress and prove operation with prepared assets" is
  NOT satisfied.** What is proven is a source-level refusal, a patched-`socket` run and the absence
  of a second-configuration structure — not that a process cannot reach the network.
- **The `billable` disclosure is a fail-closed presumption**, not a cost fact: it is derived from
  the fixture identity, not from any provider's terms.
- **`F:114`'s "100 concurrent duplicate ensure attempts" and "100 fenced job races"**: the F:114 drills exist since the default store's N0 slice (`tests/test_f114_live_drills.py`, README "Live PostgreSQL drills") and CI runs them against a pinned postgres:16 service since N1; they await independent review and owner acceptance.
- The advisory migration lock and role-negative tests exist since N1 (docs/migration-runner.md);
  reader/writer schema compatibility remains open.
- No generation, chunk, vector-artifact or projection table exists; **subtask [4] is still unbuilt**
  and is unblocked by this slice, not completed by it.
- Card `635af901` remains board-blocked on RB-5 `7c6e4b6a`; this candidate does not and cannot
  release that edge.

## Red-proof record (each mutant applied once, then reverted; `git diff --stat -- src/ tests/` empty between mutants)

Every mutant compiled and imported. After each revert the targeted run
(`tests.test_foundation_provider_registry tests.test_foundation_egress tests.test_foundation_provider
tests.test_foundation_postgres_contract`) was green: 38 tests.

| Mutant | Reddened test | Named green set held |
|---|---|---|
| M1 `DO NOTHING` -> `DO UPDATE SET config=EXCLUDED.config` | `test_register_conditional_write_and_conflict_refusal` | all others |
| M2 `secret_value text` column added to `0010`, hash re-pinned in both registries | `test_configs_ddl_exact_column_set_no_secret_value` | `test_registry_round_trip_and_wholesale_json_equality` stayed green (the point of the negative control) |
| M3 `config['secret_ref']` bound a second time into a new `resolved_secret` parameter | `test_no_secret_value_is_ever_bound_or_stored` | tests 1, 3 |
| M4 registry-local sha256 over the identity fields in a different key order | `test_fingerprint_is_provider_config_fingerprint` | test 5 |
| M5 `decide` allows `intent='probe'` under `egress_policy='disabled'` | `test_disabled_policy_refuses_every_intent` | test 8 |
| M6 `on_provider_failure(config, error, alternates=())` returning `alternates[0]` | `test_no_fallback_second_config_never_consulted` | test 6 |
| M7 `billable` dropped from `ProbeDisclosure` (and from its construction) | `test_probe_discloses_destination_and_billable_and_performs_no_call` | tests 6, 7 |
| M8 `register` calls `tx.commit()` after the insert | `test_adapter_carries_no_connection_lifecycle_or_io_names` | test 1 |

Honesty note: the **first** run of this table (before commit "Separate the fingerprint anchor…")
had M4 reddening five tests (1, 2, 4, 5, 11) and M5 reddening tests 6 and 8, because the tests
seeded fake rows from `provider_config.fingerprint` and test 8 duplicated the refusal assertion.
The repair touched tests only and moved the outside anchor into test 4 alone; the table above is the
second run. A reviewer re-applying M4 against the first-run tests would see the wider set.
