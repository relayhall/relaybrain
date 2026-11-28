# PostgreSQL Cutover (`0027`) & Kubernetes `[C11]` Multi-Replica Architecture

## 1. Migration `0027` & Role Provisioning (`E454` Staged Digests)

Exact SHA-256 digests staged for owner ratification (`E454`) prior to `main` / PROD merge:

- `src/relaybrain/foundation/postgres/sql/0027_pg_cutover_parity_and_audit_archive.sql`:
  `aba989395b84faa8482f5db8dd08b47140e8d327251fabb5daa1809e925a0825`
- `deployment/target-roles/provision-cutover.sql`:
  `e7cc9b99c0e2a14c053932bfaa0b8561453fa719cd53cb04f65f5a09ef8a473b`

## 2. Unified API Surface & Zero-SQLite Cutover (`cutover.py`)

- `rb_access.native_scope`, `rb_access.native_scope_v2` (`owned_compartment_ids` intersected with `ids`), and
  `rb_authority.ensure_kf_bases` provide base-compartment (`kf:shared`, `kf:public`,
  `kf:projects`, `kf:sources`) and owner-only private isolation parity without SQLite.
- `rb_authority.lifecycle_apply_v2` stores generation-bound `rb_authority.shared_writers`
  (`sw.generation = d.authority_generation`); `provision-cutover.sql` revokes v1 `lifecycle_apply`
  from `relaybrain_lifecycle`.
- `rb_governor.kf_proposals` (guarded by `kf_proposal_guard` / `kf_proposals_no_truncate` and column-limited
  `UPDATE(status, digest, committed, result_json)` grant to `relaybrain_governor`), `rb_governor.write_scope`,
  `rb_governor.active_compartments`, and `rb_governor.ledger_state` support `Governor` via `PgKfState` and
  `PgGovernorAuthority` under distinct `logins.governor` (`RB-11` login separation).
- `/knowledge/notes/neighbourhood` dispatches `kf:` refs through `KnowledgeFabricDriver.notes` (`VaultNotes`),
  binding `ExternalCandidateHead` custody into `rb_access.decisions`, while `/knowledge/stats`,
  `/knowledge/write/*`, and `/knowledge/document/status` enforce `source.monitor()` and real payload digests.
- `relaybrain-pg-migrate archive-sqlite-control` verifies the SQLite `events` SHA-256 hash chain
  (`seq=1` `previous=""`), seals segmented manifests into `rb_archive.cutover_manifests`
  (online `prefix` segments followed by quiescent `wal_checkpoint(TRUNCATE)` `retired=true` seal),
  guarded by WORM row triggers and `BEFORE TRUNCATE FOR EACH STATEMENT` triggers.

## 3. Kubernetes Multi-Replica Profile (`[C11]`)

### 3.1 `K8sRemotePgClockProvider`
- Verifies pod runtime sandbox (`runc`/`crun`, refusing synthetic-clock sandboxes such as
  `gVisor`, `Kata`, and `Fargate`), checks `clock_domain.read_domain("/proc/self")` (`0`/`0` time
  namespace offsets), reads kernel discipline via read-only `adjtimex` using `maxerror_us` (no `CAP_SYS_TIME`,
  compatible with `RuntimeDefault` seccomp), and brackets each primary PG receipt with monotonic
  `[m0, m1]` and wall `[w0, w1]` step detection (`<= 1 ms`).
- Enforces `NOT pg_is_in_recovery()`, `transaction_read_only = 'off'`, and per-connection TLS via
  `pg_catalog.pg_stat_ssl` (`pid = pg_backend_pid()`).
- Primary HA failover invalidates `DisciplineMonitor` immediately (`0 ms`) before jittered sleeping and
  in-process re-pinning via `DisciplineMonitor.repin_primary(...)`;
  pods exit `4` only after primary clock evidence stays unavailable past the `90 s` `EVIDENCE_DEADLINE`.

### 3.2 `S3CasBackend` & Strict Rule `R-d`
- Uses stdlib AWS SigV4 signing over stdlib `http.client` with TLS >= 1.2 for HTTPS endpoints
  (`access_id_file` / `secret_access_file`, never inline keys in JSON configs; HTTPS required for non-loopback).
- Startup (`relaybrain-pg-source`, `relaybrain-pg-ingest`), `/healthz`, and every `erasure.py` execution verify Rule `R-d`:
  1. `GetBucketVersioning` returns no `<Status>` element (`Enabled`, `Suspended`, and empty `<Status/>` are all refused);
  2. `GetObjectLockConfiguration` returns `404 ObjectLockConfigurationNotFoundError`;
  3. `GetBucketReplication` returns `404 ReplicationConfigurationNotFoundError`.
- CAS deletion in `erasure.py` requires `ListObjectVersions(Prefix=<exact_key>)` to prove `0`
  `<Version>` and `0` `<DeleteMarker>` objects remain before recording step `'cas'`.

### 3.3 HA Lifecycle Leader Lease, Pod Secret Projection & NetworkPolicy
- `deployment/target-roles/provision-k8s.sql` sets `ALTER ROLE relaybrain_lifecycle CONNECTION LIMIT 4;`.
- `runtime_pg_lifecycle.py` reuses single-argument `int8` `pg_try_advisory_lock(self._key)` (`objsubid=1`)
  in an active/standby loop (`1..4` replicas) with `HttpSnapshotSource` pulling from RelayHall Core
  internal port `3002` and serving `/livez` + `/readyz`.
- `relaybrain-{api,lifecycle,ingest}` pods run with `--config` (server bind host/port are configured in JSON),
  use an `init-secrets` container to project Kubernetes `Secret` keys into `0400` non-symlink regular files in a
  memory-backed `emptyDir` (`/run/rb/secrets`, satisfying `deployment_config.read_secret_file`), and include
  UDP/TCP `53` DNS egress alongside `5432`/`443` in `NetworkPolicy`.
- HA PostgreSQL clusters MUST configure `hot_standby_feedback = off` and bounded
  `max_slot_wal_keep_size` (for example `2048MB`) with `wal_level = logical` so standby read queries
  do not stall `rb_erasure` vacuum horizon convergence.
