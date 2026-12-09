# RelayBrain

Governed knowledge source and document engine for RelayHall. Native HTTP v2 search/get and channel-protected FastMCP share one Guardian, persisted stable bindings, current ACLs and hash-verified cited CAS revisions. RelayHall Service registry remains the sole outer source registry.

See docs/native-read.md for configuration, automatic signed lifecycle reconciliation, the FTS and vector drivers, deployment and validation limits, docs/ingest-pipeline.md and docs/digester.md for governed document digestion, and docs/vault-import.md plus docs/search-quality-gate.md for offline vault migration, parity, and cutover tooling. Standalone human bearer access is not exposed. Production requires explicit acceptance.

Run tests with PYTHONPATH=src python -m unittest discover -s tests. Install locked dependencies using pip install --require-hashes -r requirements-ci.txt. Build wheel without build isolation and audit with scripts/audit_licenses.py and scripts/build_sbom.py; scripts/check_venv_lock.py compares an installed environment with the lock.

## Live PostgreSQL tests (F:114 drills, migration runner, store roles, vector search)

The live tests run against a real PostgreSQL 16 with pgvector >= 0.8.0 (migration 0013 needs it; every
disposable database gets it through `deployment/target-roles/provision-vector.sql`) and skip unless
`RB_TEST_PG_DSN` is set:

- `tests/test_f114_live_drills.py`: 100 concurrent content-store `ensure` attempts for one digest must
  leave one identity (with a negative control proving the database-side count can fail), and 100 fenced
  job races per scenario (reclaim by another owner, restart under the same owner, an expired lease racing
  a reclaimer, an impostor holding the live epoch) must leave zero stale publication;
- `tests/test_migration_runner_live.py`: the migration runner, its lock, ledger, refusals and upgrade path
  (including `adopt` retiring the September fixture ledger only when it equals the registry), and the schema the
  runner leaves against the schema the registry declares (docs/migration-runner.md);
- `tests/test_store_roles_live.py`: roles past migration 8 and their negative tests;
- `tests/test_migration_equality_live.py`: the PostgreSQL side of the legacy-import round trip;
- `tests/test_vector_search_live.py`: the vector driver (N2) in capability mode, through the deployment-bound
  `rb_model.search_projections` (0016): recall@10 against brute force at 0.1%, 1%,
  3.5%, 5% and 10% selectivity (authorized rows as a fraction of the generation), a work census of the
  executed plans and no timing separation between readable and unreadable neighbours (with the README
  filtered scan as the positive control), no cross-Compartment leak through an outside-anchor read, a login bound
  to one deployment never reading another's projections, the per-generation index, `verify` holding every runtime
  index to its generation, and the projection guard (docs/vector-projections.md).
- `tests/test_inheritance_live.py`: tombstone and ACL inheritance to revisions, chunks, lexical rows and
  projections on the lexical (capability mode through `rb_lexical.search_refs`, and without a chain), vector and
  get paths (N2b, docs/erasure.md);
- `tests/test_erasure_live.py`: the erasure drill on registered migration 0014_erasure (ratified at the bytes of its
  proposal; the runner applies it), with the xmin-horizon refusals; it uses
  pageinspect and pg_walinspect, which the pgvector image ships. Its prepared-transaction tests need
  `max_prepared_transactions` > 0 and its replication-slot test `wal_level=logical` (each skips without); its
  other-database holders run in the database the DSN names.
- `tests/test_rollback_verifier_live.py`: the rollback reconciliation verifier of 0015 (docs/rollback-verifier.md):
  a reconciled rollback activated in the verifying transaction, each check refusing alone, the guards that replaced
  0011's CHECK conjunct by conjunct (a verification marks and activates only the preparation and the generation it
  names; the flag is admitted only alone), and the DEV smoke `deployment/target-roles/smoke-store-capabilities.sql`
  (one rolled-back transaction; docs/store-capabilities-stage.md).
- `tests/test_reembedding_live.py`: re-embedding over generations (N3a, docs/embedder-adapter.md): the operator act that
  begins a generation, the catch-up against a stub https embeddings server (bounded batches, every input once, a failed
  and a SIGKILLed run resumed, one catch-up per generation, unchanged vectors without a provider call), the alias flip
  under concurrent readers, the dual-write hook and the rollback through the verifier of 0015 (the adapter's own tests,
  `tests/test_embedder.py`, need no database);
- `tests/test_notes_reembedding_live.py`: notes (0017) and re-embedding (N3a) composed: a note's chunks caught up into
  a new generation, the rollback refused while the retired note is not erased, and its erasure reaching every
  generation and the catch-up's vector blobs;
- `tests/test_ingest_live.py`: the ingest pipeline (N5, docs/ingest-pipeline.md): one write transaction per document
  (head, revision, CAS file and commitment, chunk keyword rows, chunk rows and projections under every write target),
  the S2 tests (crash/replay, 100 duplicates, erasure) and the head lock at the pipeline's entry point (the parser,
  chunker and connector tests, `tests/test_ingest_text.py` and `tests/test_connectors_relayhall.py`, need no database);
- `tests/test_lifecycle_projection_live.py`: the PG lifecycle consumer with a real signed 14-key snapshot (the 13
  keys registered migration 0005 admits plus `shared_writers`): verified whole, projected to the 13 keys, applied
  as the `relaybrain_lifecycle` login, the deployment undenied; a snapshot the verifier refuses is still denied
  (owner ruling E438(4), docs/lifecycle-capabilities.md).

Point the DSN only at a disposable server: tests/support/pg_live.py checks the parsed target and the open
connection and refuses anything but loopback, a local socket or the CI service host named by
`RB_TEST_PG_SERVICE_HOST` (`service` entries, a non-loopback `hostaddr` and the PGHOST / PGHOSTADDR /
PGSERVICE fallbacks included). Each test creates and drops its own database; the role tests create
cluster roles, so they refuse a server that already holds `relaybrain_*` roles. psycopg is in the locked
set (design C4, docs/pg-client-lock.md). CI (`.github/workflows/ci.yml`) runs every live test module listed
above, through the sharded suite step (`scripts/ci_test_shard.py`: three matrix jobs, each with its own services, a
total partition of the discovered suite by module), against the `pgvector/pgvector:0.8.7-pg16` image pinned
by digest (PostgreSQL 16.15, pgvector 0.8.7), started with `max_connections=400`, `max_prepared_transactions=4` and
`wal_level=logical`, so no live test skips there. CI does NOT run the mutation proofs below; they are run by
hand against a disposable server, as below.

    docker run -d --rm --name rb-live-pg -e POSTGRES_PASSWORD=<random> -p 127.0.0.1:55432:5432 \
      pgvector/pgvector@sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a \
      -c max_connections=400 -c max_prepared_transactions=4 -c wal_level=logical
    RB_TEST_PG_DSN="host=127.0.0.1 port=55432 user=postgres password=<random> dbname=postgres" \
      PYTHONPATH=src python -m unittest discover -s tests -p "test_*live*.py" -v
    RB_TEST_PG_DSN=... python scripts/f114_mutation_proof.py
    RB_TEST_PG_DSN=... python scripts/vector_mutation_proof.py
    RB_TEST_PG_DSN=... python scripts/erasure_mutation_proof.py
    RB_TEST_PG_DSN=... python scripts/rollback_verifier_mutation_proof.py
    RB_TEST_PG_DSN=... python scripts/embedder_mutation_proof.py
    RB_TEST_PG_DSN=... python scripts/embedding_models_mutation_proof.py
    RB_TEST_PG_DSN=... python scripts/migration_runner_mutation_proof.py
    RB_TEST_PG_DSN=... python scripts/lifecycle_projection_mutation_proof.py
    RB_TEST_PG_DSN=... python scripts/notes_mutation_proof.py

A drill run opens about 200 connections, so the server needs `max_connections` above that.
`scripts/erasure_mutation_proof.py` refuses a control run in which any live test skipped.
`scripts/f114_mutation_proof.py` first requires a green control run, then removes each guarding statement
in turn (the ensure conflict clause, each fence comparison, the claim's row lock, the zero-row
`LeaseLost`), requires the named drills to go red, and restores each file byte-for-byte (sha256 checked).
When a migration is registered, re-derive `sql/schema-snapshots.json` with
`scripts/write_schema_snapshots.py` against the same kind of server.

## Document digester (DD-3)

`relaybrain-digest` is its own image (`Dockerfile.digest`, own lock, policy and SBOM) with a supervisor and one fresh
worker per request under the slot's own uid (docs/digester.md, docs/digester-licences.md). CI runs its unit suites;
the escape drill and its mutation proof need Docker and run by hand on a disposable host, never against a deployment:

    python scripts/digest_drill_image.py base --tag <base>
    python scripts/digest_drill_image.py drill --base <base> --tag <drill>
    RB_TEST_DIGEST_DRILL_IMAGE=<drill> python -m unittest -v tests.test_digest_escape_drill_live
    python scripts/digest_escape_mutation_proof.py --base <base>
    RB_TEST_DIGEST_CGROUP=1 systemd-run --user --scope -p Delegate=yes python -m unittest tests.test_digest_cgroup_live

## Vector search (N2)

`rb_model.projections` (migration 0013) holds each chunk's vector under its generation, with one partial
HNSW index per generation (`vector(<dims>)`, halfvec above 2,000 dimensions). The vector driver
(`foundation/postgres/vector_search.py`) calls, as the native login bound to one deployment, the definer
`rb_model.search_projections` (0016), which applies the Compartment scope in the same SQL statement as the
distance search (direct mode, the same statements run by the driver itself, only with `direct=True`, for tests
and measurement): an exact scan over the authorized rows when they are few, an
HNSW iterative scan over a fixed candidate budget otherwise. End-to-end Search by Meaning is wired through
`relaybrain install embedder` (default `bge-m3-Q8_0.gguf` semantic vector search over TLS + Bearer, with optional
`--keyword-only` fallback mode). See docs/vector-projections.md and docs/installer.md.

## Embedder adapter and re-embedding (N3a)

`foundation/embedder.py` is the one embedder adapter: an OpenAI-compatible `/embeddings` client over https, built only from
a provider configuration registered in `rb_provider.configs` (no call without a registered provider), with the task-prefix
templates in the fingerprint, certificate and host name verified, no redirect followed, a named error per failure class and
a bounded retry. `foundation/postgres/reembedding.py` runs the sequence of the generations: an operator creates a generation,
new content is written to it next to the active one, the existing content is caught up in resumable bounded batches, and
one transaction flips the pointer; rollback goes through the verifier of 0015. The default runtime model pin
(`bge-m3-Q8_0.gguf`, 1024-d, `cls` pooling, MIT) lives in `foundation/embedding_models.py` and is activated by
`relaybrain install embedder` (see docs/embedder-adapter.md and docs/installer.md).

## Ingest pipeline (N5)

`connectors/relayhall.py` reads RelayHall Reports and Tasks under the connector's own read credential and maps each to a
document or a tombstone, fail closed (shared visibility, a mapped project, no private marker); `ingest.py` enqueues each
upstream change once and publishes claimed jobs under their fence. `foundation/parser.py` and `foundation/chunker.py`
cut UTF-8 text into byte ranges of the original; `foundation/postgres/publication.py` writes a document in one transaction
(head, revision, CAS bytes, `rb_lexical.lexical_chunks` of 0018, chunk rows and projections), with the vectors embedded
before it with no transaction open and checked against that transaction's write targets. In `--profile solo-compose`,
`relaybrain-ingest` runs alongside `relaybrain-api` and `relaybrain-digest` and embeds both documents and notes when
the embedder is active. See docs/ingest-pipeline.md.

## Erasure (N2b)

A tombstone hides every revision of a reference at once on every reader path. Physical erasure (journal first,
then every lexical row, projection, chunk, unshared artifact, revision, unshared commitment and CAS file of the
reference, a verified table rewrite, and a receipt) runs on registered migration 0014_erasure, which the owner
ratified at the exact bytes of its proposal (docs/proposals/0014-erasure/README.md, docs/erasure.md; both are kept
as ratified). Migration 0015 ships the rollback reconciliation verifier ratified with it (docs/rollback-verifier.md).

## Notes in the native store (notes design v1.2, slice D-1)

A note is a head of kind `docs` with category `relaybrain:note-<type>` and a ref `note/<32 random hex>`, plus its row in
`rb_notes.notes` and its link rows in `rb_notes.links`. The store lets only `relaybrain_governor` write them, and that
role nothing else; erasure covers them. The migration, `0017_notes`, is a PROPOSAL waiting for its own owner ruling
(docs/proposals/0017-notes/README.md); number 17 is reserved for it and the tests apply it to disposable databases only.

## Migration runner (N1)

`relaybrain-pg-migrate {status,verify,adopt,upgrade}` applies only the registered migrations, under one
advisory lock, one transaction each, recorded in the ledger `rb_migrations.applied` by filename and
sha256; it refuses an unknown or edited applied migration by name and any schema that is not the one the
registry declares. Roles past migration 8: deployment/target-roles/provision-store.sql. See
docs/migration-runner.md.

## Governor v0 (RB-11)

With a `governor` block in the deployment config, RelayBrain serves three POST-only write verbs beside the read pair, `/knowledge/write/{propose,preview,commit}`, behind the same channel and body cap: a separate write assertion type with a write-side `jti` replay set, the caller's write set from the lifecycle snapshot, one refusal code for every target outside it, the INTERSECTION audience on the RelayHall and Knowledge Fabric planes, exact preview bytes, a write-ahead ledger event and a sha256 read-back. Writes go to Knowledge Fabric through a second, relay-class broker credential held only by RelayBrain. See docs/governor.md, the wire contract docs/governor-contract.md, and deployment/governor/.

## Knowledge Fabric driver (RB-5)

The `kf` driver (src/relaybrain/drivers/fabric.py) serves Knowledge Fabric notes through the governed kf-broker only (hybrid `/v0/search`, `/v0/note`) under the same Guardian as CAS revisions. Config keys live in deployment config, never Git: `kf.broker_url`, `kf.credential_file` (read-only mount, value read by path per call), `kf.identity_map` (RelayHall account -> KF actor -> `knowledge/users/<dir>/`), `kf.deadline_seconds` (2.5), `kf.search_timeout_seconds`, `kf.result_ttl_seconds`, `kf.mode`; `categories` must declare kf:private, kf:project, kf:shared, kf:source, kf:public and kf:group. Private notes reach only the mapped account; shared/projects/sources/public reach every principal the Guardian admits through base compartments; group notes reach principals granted on that group compartment. RelayBrain's own lexical index is deferred (card 21e6180d), so a cold search that does not fit the budget reports a truthful `deadline` partial; a caller's `budget_ms` bounds the whole search when it names one (docs/knowledge-fabric-driver.md, "The search budget"). See docs/knowledge-fabric-driver.md.

## Installer (N6)

`relaybrain install` installs RelayBrain beside a running RelayHall stack (`solo-compose`, the default: PostgreSQL,
the API, the lifecycle singleton and the TLS gateway as containers, plus the host service relaybrain-clockd) or as
host units (`host-units`). It runs as root, one step per subcommand, and refuses with a named reason (exit 3):

```
sudo relaybrain install check --estate /var/lib/relaybrain
sudo relaybrain install init --estate /var/lib/relaybrain --source-dir /opt/src/relaybrain \
  --clock-probe /opt/release/clock_probe-linux-amd64 --clock-probe-sha256 <sha256-from-SHA256SUMS>
sudo relaybrain install soak-clock --estate /var/lib/relaybrain
sudo relaybrain install register --estate /var/lib/relaybrain
sudo relaybrain install apply-return --estate /var/lib/relaybrain --bundle /root/return-bundle.json
sudo relaybrain install soak-lifecycle --estate /var/lib/relaybrain
sudo relaybrain install verify --estate /var/lib/relaybrain
```

`init` first shows that relaybrain-clockd (or, for `host-units`, relaybrain-pg-source) runs with the docker group,
which is root-equivalent on the host, and the system account it would create for the core's uid; it goes on only
after you answer `y` (or pass `--accept-docker-group`), and changes nothing otherwise. `soak-clock` runs the clock
soak in a one-off `relaybrain-api` container (clockd serves only containers of the compose project) with the
discipline daemon and its maximum poll interval read on the host; it takes at least
`max(20 min, 2 x the maximum poll interval)` (about 68 minutes with systemd-timesyncd's default) and asks you to
accept the computed bounds. `register` prints the registration bundle, the certificate fingerprint and the
`allowedNetworks` value (the subnet of the core's compose network the gateway sits on): enter it on the Service, or
the core refuses to dial the private gateway address. Between `register` and `apply-return` the core's
administrator uploads `registration-bundle.json` on Settings > Services, places the channel bearer, runs
`sudo ./setup.sh --with-knowledge-exporter --service <Service id>` and restarts the core once. `verify` checks
readiness through the gateway and reports the smoke search as not run (it needs the core's assertion key).

The clock helper comes from RelayBrain CI: the `clock-probe` job of each run builds `scripts/clock_probe.c` as a static
binary (`clock_probe-linux-amd64`; arm64 only where the runner has a cross compiler), prints its sha256 in the job log
and publishes the binaries with `SHA256SUMS` as the run's artifact `clock-probe`. Take the binary from the artifact of
the release commit's run and give the digest from that run's log or `SHA256SUMS` as `--clock-probe-sha256`, out of
band. The release manifest is not signed: no publisher-trust rule exists for RelayBrain artifacts yet (D1 §3.7). Run `sudo relaybrain install embedder --estate /var/lib/relaybrain --download` (or `--weights <path>`) to activate
end-to-end Search by Meaning with the default `bge-m3-Q8_0.gguf` model, or pass `--keyword-only` for lexical-only
search with explicit fallback metadata. Helm deployment is deprecated/unsupported; Code Map is post-RC. See
docs/installer.md for every step, `embedder`, `doctor`, `uninstall` and the air-gapped install.

## Solo-Compose Document Volume and CAS Backups (DD-8)

In `--profile solo-compose`, the named volume `relaybrain-data` is mounted at `/var/lib/relaybrain` in
`relaybrain-api` and `relaybrain-ingest` only (`cas/` and `staging/`, owned by `PUID:PGID`, root `0700`, CAS files
`0400`). `relaybrain-digest` is the DD-3 digester container (supervisor `0:0` with only `SETUID` and `SETGID`, workers
on their own uids `64100 + slot`) with `network_mode: none`, mounts only the socket
volume `relaybrain-digest-sock` at `/run/relaybrain-digest`, and never mounts `relaybrain-data`, credentials, or
configuration. Init gives both volumes their owner before any service starts (docs/installer.md, DD-8). `relaybrain install uninstall --purge` permanently deletes `relaybrain-data` and
`relaybrain-digest-sock` after operator confirmation (`purge`).

**CAS backups:** until `relaybrain install backup` / `restore` (`N9`) is run for matched recovery, the CAS volume is
not backed up automatically by RelayBrain (the MM-2 R7 limitation restated for the native store): a database dump
without the referenced `/var/lib/relaybrain/cas` files is incomplete, and restoring a backup requires post-restore
`relaybrain cas reconcile` before serving traffic.

## Licences, Per-Image SBOMs, Source Offer & Threat Notes (N8)

RelayBrain enforces a fail-closed dependency policy (`dependency-policy.json` for the core wheel and `dependency-policy.digest.json` / `deployment/digester/dependency-policy.digest.json` for `relaybrain-digest`) and ships deterministic CycloneDX 1.6 inventories and native-library licence reviews under `deployment/sbom/` and `deployment/digester/`:

- **Per-Image & Wheel SBOMs**:
  - `deployment/sbom/sbom.wheel.json` — `relaybrain` wheel and 16 reviewed bundled native libraries (`psycopg_binary.libs/*` and `cryptography`).
  - `deployment/sbom/sbom.relaybrain.json` — `relaybrain` container image (`deployment/solo-compose/Dockerfile`) + Debian bookworm-slim runtime packages.
  - `deployment/sbom/sbom.clockd.json` — `relaybrain-clockd` host service and static C helper `scripts/clock_probe.c`.
  - `deployment/digester/sbom.digest.json` (mirrored at `deployment/sbom/sbom.digest.json`) — `relaybrain-digest` container image (`Dockerfile.digest`) covering `requirements-digest.txt` wheels, `pypdfium2`/`pillow`/`lxml` bundled native libraries, and `tesseract-ocr` / `tesseract-ocr-eng` / `tesseract-ocr-pol` (`Apache-2.0`).
  - `deployment/sbom/sbom.pgvector.json` — digest-pinned `pgvector/pgvector:0.8.7-pg16@sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a`.
- **Written Source Offer (`NOTICE`, `docs/source-offer.md`, `deployment/sbom/source-offer.json`)**:
  - Complete `LGPL-3.0-only` source offer with exact sdist filenames and SHA-256 digests for `psycopg 3.3.6`, `psycopg-pool 3.3.3`, and `psycopg-binary 3.3.6` (`psycopg_c-3.3.6.tar.gz`), plus `LGPL-2.1` pointers for unmodified `libxcrypt`, `keyutils`, and `libiconv` shared libraries and `MPL-2.0` pointers.
  - All `GPL`, `AGPL`, and `SSPL` components are refused across every wheel and image closure (`scripts/verify_n8_publication_pack.py`).
- **Threat Notes (`docs/threat-notes.md`)**:
  - Documents the Solo-Compose and host-unit trust boundaries: (1) `relaybrain-clockd` `SO_PEERCRED` + `boot_id` + zero-offset `time-ns` verification, (2) per-Service pinned TLS leaf certificate (`rh.knowledge-source.registration/2` and `knowledge.source.certificate_replace`), (3) `relaybrain-digest` per-slot UID + `SCM_RIGHTS` + no-store-mount sandbox, and (4) `0014`/`0022` journalled erasure and non-disclosing cross-Compartment dedupe receipts.
