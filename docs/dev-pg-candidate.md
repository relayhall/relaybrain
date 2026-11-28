# DEV PostgreSQL candidate manifest (relaybrain-dev-pg)

**STATUS: PREPARED, NOT EXECUTED.** Branch `codex/dev-pg-candidate` on base
`codex/migration-equality` a0ed988506fb12537f2340b7633a08f2539657a5. Round 2
(after the independent review of 98c4e30: F1–F7 repaired, notes F8–F13 folded);
Round 3 (after the host-side artifact build, Lane B1 report: PORT, L1, V1,
P1/P2 and the endpoint-switch mechanism folded — S13); Round 4 (review r3
MINOR-1/2, port 8768); Round 5 (two live-activation findings from Lane E1:
self-contained interpreter under `ProtectHome=yes`, D7, and libpq's
client-certificate probe, D8); Round 9 (owner direction: the `CAP_SYS_PTRACE`
route is **withdrawn** — PostgreSQL runs as the same uid as the two host units
instead, so no capability is proposed anywhere: D9, S2, S3, S8 step 2b, S8a,
G1c); Round 10 (review r9 MAJOR-1: the credential the kernel compares is uid
**and gid**, so `Group=` is enforced like `User=`; plus the user-database
content check under `--estate`, the clock-path reason for `cap_drop: ALL`, and
the re-taken container pins in the S8a rollback); Round 12 (from the
actual-evidence review of the executed migration: an explicitly EMPTY
`CapabilityBoundingSet=` on both units, and the shared-deployment-identity
caveat in the rollback). Nothing in this branch
has been run against DEV, TST or any PostgreSQL by this lane. Lane B1 built
the wheel, a policy-clean image, the estate venv and the helper on the host
and instantiated the estate files (its report is the record); no compose
project was created, no role provisioned, no unit started, no gateway route
added. The existing `relaybrain-dev` project stays running and
untouched. Every value that belongs to the DEV estate (paths, addresses,
identifiers, key ids) is a placeholder here and lives only in the private estate
directory the coordinator creates outside Git.

Shipped files (frozen by `deployment/dev-pg/candidate-manifest.json`):

| File | Role |
|---|---|
| `deployment/dev-pg/compose.dev-pg.yml` | compose template: the isolated PostgreSQL primary only (image-ID pin, no secrets, no ports) |
| `deployment/dev-pg/config.dev-pg.api.example.json` | `load_api_config` schema instance with placeholders |
| `deployment/dev-pg/config.dev-pg.lifecycle.example.json` | `load_lifecycle_config` schema instance with placeholders |
| `deployment/dev-pg/postgresql.dev-pg.conf` | server parameters (max_connections, TLS, logging) |
| `deployment/dev-pg/pg_hba.dev-pg.conf` | TLS-only, scram-only host-based authentication |
| `deployment/dev-pg/gateway-route.dev-pg.conf` | the ONE additional TLS route for the existing gateway |
| `deployment/dev-pg/relaybrain-pg-source.service` | host-process unit template for the API replica (decision D1) |
| `deployment/dev-pg/relaybrain-pg-lifecycle.service` | host-process unit template for the lifecycle singleton (decision D5) |
| `scripts/validate_dev_pg_candidate.py` | offline validator (`--strict` before any execution) |
| `tests/test_dev_pg_candidate.py` | pure tests: template green, mutations red |

Validator: `PYTHONPATH=src python3 scripts/validate_dev_pg_candidate.py
[--strict] [--allow-file <json>] [--estate <dir> --source-config <file>] [DIR]`. `--estate` adds the
D7 interpreter checks on an instantiated estate (venv resolves only inside it;
`python/SHA256SUMS` present). `--source-config <file>` names the deployment config the existing (kf) source runs
with; the validator reads only its `categories` and requires the PG API config's `categories` to equal it exactly
(S5). It is required with `--estate`: an instantiated estate never passes with a category list of its own. Non-strict PASS is the shipped state.
`--strict` refuses every `${...}` placeholder left in the compose file and any
profile service, so it FAILS on the shipped template by design and is the mode
for the **instantiated** estate files. Real files carry real identifiers
(issuer host, audience UUID, kids, the exporter's snapshot path, the helper
sha256, the container/network ids, the upstream bind address), which
`check_private`/`check_gateway` refuse unconditionally; strict mode therefore
takes `--allow-file`, a JSON list of the EXACT identifiers the estate is allowed
to carry (`{"identifiers": [...]}`; no wildcard or pattern characters, no
duplicates, no whitespace). Every matched identifier must be listed literally;
anything not listed still fails. The validator prints the allow-file's sha256
on PASS and the lane report records it beside the run. What no offline
validator can see is the first boot of the official postgres image (gate
G-boot, S12): the entrypoint's initdb and temporary-server behaviour is runtime
behaviour of the image, not a property of the shipped text.

## S0. Decisions taken by this candidate

- **D1 — the native API replica is a host process, not a container.** The
  packaged `relaybrain-pg-source` inherits the clock-evidence contract that
  passed 20/20 in the isolated harness, and that contract reads the host:
  `src/relaybrain/foundation/postgres/clock_collector.py:96` runs
  `/usr/bin/systemctl show systemd-timesyncd.service` (host systemd, host
  InvocationID); `:159` connects to `/var/run/docker.sock`; `:218-224` reads
  `/proc/<primary pid>/ns/time` and `/proc/<primary pid>/stat` of the PostgreSQL
  container's host pid. A read-only, `cap_drop: ALL`, `no-new-privileges`
  container cannot satisfy that without `pid: host`, a Docker socket mount and
  a host systemd bridge, which would void the hardening the overlay contract
  requires (`docs/native-read.md` "Deployment overlay contract"). The host
  process keeps the qualified shape (the isolated harness ran its probe as a
  transient host unit; the receipt is cited in `supervision.py:3-7`). The unit
  template is prepared, not installed; no containerised shape of the replica is
  shipped. Gate G1 records the privilege this needs (docker-group read of the
  socket for the service user).
- **D2 — service uid = the owner uid of the DEV exporter's snapshot.** The
  loader refuses any mounted file whose `st_uid != geteuid()`
  (`deployment_config.py:90`), root included, and `read_snapshot_file`
  (`:102-106`) turns a refused snapshot into `b""`, i.e. a durable denial. The
  existing exporter output `snapshot.jwt` is owned by the uid the current
  `relaybrain-dev` services run as, mode 0600. The lifecycle singleton and the
  host process therefore run as that same uid (`RELAYBRAIN_DEV_PG_SERVICE_UID`,
  `RELAYBRAIN_DEV_PG_SERVICE_USER`). All secret files of this project are
  chowned to it (S3). Round 9 extends that one identity to the PostgreSQL
  container itself (D9): server, singleton and API replica are the same uid and
  gid, which is what removes the last privilege from the design.
- **D3 — separate compose project, isolated primary network.** Project
  `relaybrain-dev-pg`; PostgreSQL on an `internal: true` network `pgnet` with a
  static address (`local_primary` compares the container's `IPAddress` on the
  configured `NetworkID` exactly, `clock_collector.py:216`); the primary port is
  5432 (`deployment_config.py:152`, `clock_collector.py:228`). The existing
  gateway is reused with one additional TLS server block (S7); the
  `relaybrain-dev` compose file is not modified.
- **D5 — the lifecycle singleton is a host unit too (Lane B1, L1).**
  `psycopg`/`psycopg_binary`/`psycopg_pool` are LGPL-3.0 and excluded by
  `dependency-policy.json`, so the policy-clean image built from this tree has
  no psycopg and `relaybrain-pg-lifecycle` would exit 3
  (`ModuleNotFoundError` inside `Singleton.run`, `runtime_pg_lifecycle.py:28-30,
  72-74`) on every container start. The owner decision recorded in the Lane B1
  report §3 (acquisition receipt, hash-verified wheels, `--no-index --no-deps`)
  keeps the LGPL packages only in the estate venv; both entrypoints therefore
  run as host units from that one venv under the service user, and the compose
  project carries the PostgreSQL primary only. No runtime container image is
  needed for DEV.
- **D6 — the listen port is configuration, not a constant.** `server.port`
  in `api.json` (`load_api_config`, `deployment_config.py:262`, integer
  1..65535) is the only place the port lives; the validator additionally refuses
  a privileged port (< 1024) and requires the gateway snippet's upstream port to
  equal it. The examples use 8768 because 8766 and 8767 are both bound on this
  host by an unrelated tool (Lane B1, B1 and its addendum); the estate is
  instantiated on 8768. Nothing else hard-codes the port.
- **D7 — the estate ships its own interpreter (Lane E1, step 5).** Both units
  run with `ProtectHome=yes`, which hides every path under `/home`; a venv
  whose `bin/python3.11` symlink and `pyvenv.cfg` `home =` point at a per-user
  toolchain (as the first estate venv did) fails at `ExecStart` under the exact
  hardening. The estate therefore holds `${ESTATE}/python`, the exact CPython
  tree (hash-manifested in `python/SHA256SUMS`, root:service-group, `go-w`),
  and `${ESTATE}/venv` points only inside the estate (`pyvenv.cfg`
  `home = ${ESTATE}/python/bin`, `venv/bin/python*` → `${ESTATE}/python/bin/`).
  `--estate` validates exactly that (S8 step 1); `ProtectHome=yes` stays;
  `BindReadOnlyPaths` into a home directory and `ProtectHome=read-only` are
  rejected alternatives (a service must not depend on a user's home).
- **D8 — libpq's client-certificate probe under `ProtectHome=yes` (Lane E1,
  step 5 r2).** When `sslcert` is unset, libpq `stat()`s
  `~/.postgresql/postgresql.crt` (and the key) at every TLS connect; `ENOENT`
  means "no client certificate", but ANY other errno is fatal, and under
  `ProtectHome=yes` the probe returns `EACCES` (libpq prints `Permission denied`) because `/home` is inaccessible —
  the connect aborts with `could not open certificate file … Permission
  denied` and the singleton exits 3 (`conninfo`, `deployment_config.py:130-136`,
  sets `sslrootcert` only; systemd sets `HOME` to the service user's home).
  Lane E1 bisected it: every other directive can stay, only `ProtectHome=yes`
  triggers it, and a foreground run passed only because it had no sandbox.
  Remedy: both unit templates carry exactly
  `Environment=PGSSLCERT=/nonexistent/postgresql.crt` and
  `Environment=PGSSLKEY=/nonexistent/postgresql.key`, so the probe yields
  `ENOENT`; `ProtectHome=yes` stays; an `Environment=HOME=` redirect is refused
  by the validator (broader, and it hides the cause). Record: the DEV
  activation applied these two lines as systemd drop-ins
  (`/etc/systemd/system/<unit>.d/override.conf`) so the installed estate unit
  bytes stayed as reviewed; the drop-ins are superseded by this template change
  and are removed when the r5 units are installed (S8 step 9).
- **D9 — no capability anywhere: PostgreSQL runs as the service uid AND gid
  (owner direction 2026-09-13, gate G1c; supersedes the round-5 addendum; the
  gid half added in round 10 after review r9 MAJOR-1).** What the
  collector needs from the primary is one thing: the time-namespace link
  `/proc/<postgres pid>/ns/time` (`clock_collector.py:219`, with
  `/proc/<pid>/stat` at `:223`) of the PostgreSQL container's host pid. Rounds
  5–8 obtained it with `AmbientCapabilities=CAP_SYS_PTRACE` on the API replica,
  because the container ran as the in-image uid 999 while the unit ran as the
  service uid, and reading another uid's `/proc/<pid>/ns/*` needs ptrace access
  (Lane E1 proved both the failure and the capability's effect live).
  **That route is withdrawn by owner direction; the capability is no longer
  proposed for DEV, TST or product.** Instead the container runs as the SAME
  uid **and gid** as both host units (`user:` in the compose template, S2),
  which makes the read a same-credential read. The rule is the kernel's ptrace
  access mode (`man 2 ptrace`, check step 3): the read is denied unless *the
  real, effective and saved-set UIDs of the target match the caller's user ID,
  **and** the real, effective and saved-set GIDs of the target match the
  caller's group ID* — or the caller holds `CAP_SYS_PTRACE`, which is exactly
  what this round withdraws. Three consequences, all of them load-bearing:
  (i) **both halves of the credential must match** — a matching uid with a
  mismatched gid reproduces precisely the Lane E1 round-3 failure (readlink →
  `PermissionError` → "clock evidence unavailable" → exit 3), silently, which
  is why `Group=` is compared exactly as `User=` is (r9 review, MAJOR-1);
  (ii) yama's `ptrace_scope` is not in the way — it gates
  `PTRACE_MODE_ATTACH`, not this read; (iii) **`cap_drop: ALL` on the
  container is now part of the clock path**: commoncap (access-mode step 5b,
  which does not distinguish READ from ATTACH) additionally requires the
  caller's capabilities to be a superset of the target's *permitted* set, and
  both host units hold none — so any `cap_add` on the postgres service would
  silently break the collector. The validator refuses `cap_add`, `privileged`
  and `userns_mode` with that reason in the message. Both unit templates
  therefore carry no capability grant and, since round 12, **declare an empty
  `CapabilityBoundingSet=` instead of leaving it absent**. The two are not the
  same thing: *absent* leaves systemd's full default bounding set — observed on
  the live r10 units as `CapPrm`/`CapEff` 0 with `CapBnd 000001ffffffffff`,
  `cap_sys_ptrace` included — so the withdrawal would hold only through the
  conjunction *the unit stays non-root* **and** *keeps `NoNewPrivileges`*;
  *declared empty* makes a future capability inert instead (a `User=root` edit,
  a dropped `NoNewPrivileges`, a file capability, an ambient grant can then add
  nothing) and it bounds every child the API replica execs. The unit asserts
  the property this decision claims rather than inheriting it from two other
  settings (Lane C-A3, actual-evidence review of the executed migration, q4).
  `AmbientCapabilities` is never declared at all — one canonical shape per
  unit — and the validator requires the empty bounding set on both, refuses any
  non-empty value and refuses every other capability directive. This is
  candidate work and was **not** applied to the running DEV deployment: the
  installed r10 units grant nothing today (verified live), so the empty set
  lands with the next unit installation, not with a restart of a working
  deployment (S12). The compose service must declare the same uid and gid the
  units declare — `check_identity` pairs the placeholders in the template, compares
  the numeric ids in an instantiated estate, and fails a half-instantiated
  pair closed. What that check can and cannot say: on the
  shipped template it is a pairing of placeholder NAMES, which binds the estate
  to instantiate one identity but cannot prove a number; the load-bearing check
  is the numeric equality on the instantiated files, which is exactly the mode
  the procedure runs (`--strict --allow-file --estate`, S8 step 1), and the
  physical proof is S8 step 2b. Alternative (b) of round 5 (a root-owned
  namespace helper — repository work under the frozen clock contract) is not
  needed and is not proposed. Two consequences of a non-root PostgreSQL are
  encoded in the template and carried in S3, because the official image only
  chowns, and only resolves an effective uid, when it is root: the data
  directory is a bind mount of `${ESTATE}/pgdata` pre-created 0700 for the
  service uid (a named volume is created root-owned, cannot be written by a
  non-root server, and is refused by the validator), and a one-line
  `${ESTATE}/postgres/passwd` is mounted read-only over `/etc/passwd` so
  `getpwuid(<service uid>)` resolves for `initdb` (its content is checked line
  by line under `--estate`, S3). Not proven offline, and
  owed as three one-line checks at the first boot (S8 step 2b): that the
  service user **under the unit's own group** really reads the link on this
  host, that the container's host uid IS the service uid (a Docker daemon with
  userns-remap would map it elsewhere and void the premise), and that the image
  boots non-root at all (G-boot).
- **D4 — empty, synthetic-staged DEV.** No legacy data is imported. The seven
  S1 migration gates in `docs/migration-equality.md` are therefore not on this
  candidate's path (S12 lists them for the case the owner later decides to
  import). Bootstrap starts denied and stays denied until the first trusted
  snapshot is applied (`foundation/postgres/lifecycle.py:78-86`).

## S1. Image and SHA pin rule

Pin form. Images are pinned the way the existing `relaybrain-dev` overlay pins
them: `image: sha256:<local image id>` with `pull_policy: never`, so `up` never
resolves a name or contacts a registry. The validator distinguishes two forms
explicitly: the **image-ID form** (`sha256:<id>`, the pin) and the
**digest-reference form** (`name@sha256:<repository digest>`, provenance and
pull fallback only); a tag beside a digest is refused.

PostgreSQL: local image id
`sha256:f1447071e6c8449dcf4056aa0994c81d3566ce5ee232de36b04dc25696a116dd`
(`pgvector/pgvector:0.8.7-pg16`: PostgreSQL 16.15 + pgvector 0.8.7, the image the
live tests and CI run). Its registry provenance is the repository (index) digest
`pgvector/pgvector@sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a`;
the local id is the config digest of that index's `linux/amd64` image, which a
classic-store `docker image inspect` reports as `Id` after a pull by that
digest (read from the image itself with `docker save --platform linux/amd64`,
`manifest.json` `Config`). The digest reference is the pull source and the only
fallback; the pulled id must equal the pin, or the act stops (S1a step 2).

It replaces `postgres:16`, local image id
`sha256:80f4c7a5e91618546dce5b4fe60cf03b14c0f9efa7e40157278d122772ced8d2`
(repository digest
`postgres@sha256:f1c3376c26f2609ab9f29f71f824103fe2fcd8ee0346485cb6122a4f93df6f94`,
inspected on the host 2026-09-12), which ships no pgvector: registered migration
0013_projections needs pgvector >= 0.8.0, so the validator refuses that image
for a store whose registered version is 13 or above (`KNOWN_IMAGES`,
`PGVECTOR_FROM_VERSION`; tests `ServerImageTests`) and still accepts it below 13.

Server version equality, from each image's own metadata: both report `PG_MAJOR=16`
and `postgres (PostgreSQL) 16.15`; `PG_VERSION` is `16.15-1.pgdg13+2` (postgres:16,
Debian 13, glibc 2.41) and `16.15-1.pgdg12+2` (the pgvector image, Debian 12, glibc
2.36). Same server release, same `pg_control` version (1300) and catalog version
(202307071), so the existing data directory needs no `pg_upgrade` and no dump and
reload. The two images differ in their C library, and the DEV cluster uses the libc
collation `en_US.utf8` (the image default, no `--locale` in `POSTGRES_INITDB_ARGS`):
started by the pgvector image, each database reports a collation version mismatch
(recorded 2.41, provided 2.36) and the act repairs it (S1a step 7). The image's own
`postgres` entry is `999:999` in both, which the mounted user database keeps (S3, D9).

Runtime = the wheel built from the exact candidate commit of this branch (the
SHA recorded in the lane report, never a branch name), installed into the
dedicated estate venv with `pip install --require-hashes -r requirements-ci.txt`
and then the wheel with `--no-index --no-deps` (Lane B1 built and recorded it:
wheel sha256 in its report §1). The provenance image built with the
`Dockerfile` at that same commit (base `python:3.11-slim` by digest,
`Dockerfile:1`) is recorded beside it but is not referenced by the compose
template (D5). The build record must state `git rev-parse HEAD`, the wheel
sha256 and the image id side by side.

Two facts of the current tree bound this rule: `requirements-ci.txt` carries
no `psycopg`/`psycopg_pool` (the entrypoints import them lazily,
`runtime_pg_service.py:37-39`, `runtime_pg_lifecycle.py:28-30`;
`docs/pg-deployment.md` "Gates still open"), and the `Dockerfile` neither
compiles `scripts/clock_probe.c` nor ships a compiler. This lane adds no
dependency. Consequence (D5): the image built from this tree is policy-clean
and psycopg-free (Lane B1 verified `pip list` inside it), so it cannot run
either entrypoint; DEV runs both from the estate venv. The image is built as
provenance of the wheel, not as a runtime; the compose template no longer
references it.

## S1a. Changing a running DEV primary from postgres:16 to the pgvector image (act and reverse)

For the DEV primary that already runs `postgres:16` (`80f4c7a5…`) on `${ESTATE}/pgdata` (written, not run by this
branch; root acts on DEV, each step read back before the next). It recreates ONE container and keeps the data
directory: nothing is deleted, no `down`, no `-v`, `${ESTATE}/pgdata` is never moved, emptied or re-initialised.
`<container>` is `relaybrain-dev-pg-postgres-1`, `<compose>` the INSTALLED estate compose file.

Preconditions: this sha reviewed and fast CI green; both host units `inactive`; a quiet minute; a fresh S9 dump
(`pg_dump -Fc`, sha256 and `pg_restore --list` recorded) taken first.

1. **Before record.** `docker inspect <container>` (`Id`, `Image`, the `/var/lib/postgresql/data` mount source,
   `relaybrain-dev-pg_pgnet` `NetworkID` and `IPAddress`); sha256 of `<compose>`, `${ESTATE}/config/api.json` and the
   allow-file; `clock.primary.container_id` and `network_id` of `api.json`; as `relaybrain_superuser`:
   `SELECT version()`, `SELECT datname, datlocprovider, datcollate, datcollversion,
   pg_database_collation_actual_version(oid) FROM pg_database WHERE datallowconn ORDER BY 1`; `docker exec <container>
   pg_controldata "$PGDATA"` (`pg_control version`, `Catalog version`, `Data page checksum version`);
   `relaybrain-pg-migrate status` (its `live_digest`).
2. **Pull by digest** (the one download, about 630 MB): `docker pull
   pgvector/pgvector@sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a`; then `docker image
   inspect -f '{{.Id}}'` of that reference must print
   `sha256:f1447071e6c8449dcf4056aa0994c81d3566ce5ee232de36b04dc25696a116dd`. A different id (an image store that
   reports the index digest as `Id`, or another platform) STOPS the act: the pin is not edited by hand. Read the
   image facts: `Config.Env` has `PG_MAJOR=16` and `PG_VERSION=16.15-1.pgdg12+2`; `docker run --rm --network none
   --entrypoint sh <id> -c 'grep ^postgres: /etc/passwd; postgres --version; cat
   /usr/share/postgresql/16/extension/vector.control'` prints `postgres:x:999:999:…`, `16.15` and
   `default_version = '0.8.7'`.
3. **Stop the primary only**: `docker compose -p relaybrain-dev-pg -f <compose> stop postgres`. Back `<compose>` up
   (root 0600, sha256) for the reverse.
4. **One line.** Edit the `image:` line of a copy of the LIVE `<compose>` (the step-3 backup), and nothing else:
   against the backup, the only non-comment change is that line (`sha256:80f4c7a5…` -> `sha256:f1447071…`); a
   comment line naming the image may change with it. Do NOT instantiate the template into `<compose>` for this act:
   the template leaves the `pgnet` gateway to Docker, while a live estate may pin it (`ipam.config[].gateway`, the
   address the source unit binds), so an instantiation would be a second non-comment change on a live network.
   Install the edited copy over `<compose>` (owner and mode as before) and run the validator of THIS sha on the live
   estate files (`--strict --allow-file <F> --estate ${ESTATE} --source-config <S>`, S5): PASS. (The old pin would
   fail here by name: `image-ID form: 80f4c7a5e916 is postgres:16 … without pgvector`.)
5. **Recreate the one container, keep the data**: `docker compose -p relaybrain-dev-pg -f <compose> up -d --no-deps
   --force-recreate postgres`; wait for `healthy`. `docker logs <container>` shows `Database directory appears to
   contain a database; Skipping initialization` and no `FATAL`.
6. **Read back**: new `Id`; `Image` = `sha256:f1447071…`; the same data mount source as step 1; the same network
   id and address; `SELECT version()` = `PostgreSQL 16.15 (Debian 16.15-1.pgdg12+2)`; `pg_controldata` versions and
   the checksum version equal step 1; `SELECT default_version FROM pg_available_extensions WHERE name='vector'` =
   `0.8.7`; the collation query now shows `datcollversion` 2.41 against an actual 2.36 for every database (and a
   session prints `WARNING: database "relaybrain" has a collation version mismatch`).
7. **Collation repair**, for every connectable database whose `datcollversion` differs from the actual version
   (expected: `relaybrain`, `postgres`, `template1`), as `relaybrain_superuser` connected to that database: `REINDEX
   DATABASE <db>;` then `ALTER DATABASE <db> REFRESH COLLATION VERSION;`. REINDEX rebuilds every index from its
   table's rows; no row is touched. Read back: the collation query shows equal versions, a new session prints no
   WARNING, and `relaybrain-pg-migrate status` shows the step-1 `live_digest` (the catalog is unchanged).
8. **Re-take the container pin** (the S8a step 7 method): write the new `docker inspect -f '{{.Id}}' <container>`
   into `${ESTATE}/config/api.json` `clock.primary.container_id` (backup first; the diff is that one value; if the
   file carries `clock.primary.postmaster_start`, re-take it too, it changes with every server start); confirm
   `network_id` still equals `docker network inspect -f '{{.Id}}' relaybrain-dev-pg_pgnet`. In the allow-file,
   replace the container id api.json no longer carries by the new one. Record both new sha256.
9. **Validator on the live files**: `--strict --allow-file <F> --estate ${ESTATE} --source-config <S>` PASS, with the allow-file
   sha256 it prints. Both units stay `inactive`; the database stage continues per docs/store-capabilities-stage.md.

Lane drill (disposable, lane's own Docker): a data directory initialised by `postgres:16` 16.15-1.pgdg13+2 with the
DEV initdb arguments was started by the pinned image: initialisation skipped, `pg_control` 1300 and catalog
202307071 on both, the mismatch 2.41 -> 2.36 on all three databases, `amcheck` clean on sample text indexes, REINDEX
+ REFRESH cleared it, `CREATE EXTENSION vector` gave 0.8.7; then `postgres:16` started again on the same directory
(mismatch 2.36 -> 2.41, the same repair applies).

**Reverse (S1a-R)**, only while the store database has NO `vector` extension (before `provision-vector.sql`). Once
the stage has run, reverse the stage first (docs/store-capabilities-stage.md "Reverse": the restored database
carries no `vector`), then this.

1. `docker compose -p relaybrain-dev-pg -f <compose> stop postgres`; reinstall the step-3 backup over `<compose>`
   (sha256 equal to the backup's).
2. `docker compose -p relaybrain-dev-pg -f <compose> up -d --no-deps --force-recreate postgres`; `healthy`; read back
   `Image` = `sha256:80f4c7a5…`, `16.15 (Debian 16.15-1.pgdg13+2)`, the same data mount and `pg_controldata` versions.
3. The collation versions now differ the other way (2.36 recorded, 2.41 provided): step 7 again, then its read-back.
4. Step 8 again (the container id changed again); validator `--strict --allow-file <F> --estate ${ESTATE}` with the
   PREVIOUS sha's validator (this sha's refuses `postgres:16` for a store at 13 or above, by design; the previous
   sha's validator has no `--source-config`, so compare the categories by hand against S5).
5. The pulled pgvector image stays on the host (removing it is not part of the reverse).

## S2. Topology

| Process | Where | Identity | Reaches |
|---|---|---|---|
| `postgres` (16) | container, project `relaybrain-dev-pg` (its only service), network `pgnet` (internal), static address | `RELAYBRAIN_DEV_PG_SERVICE_UID`:`RELAYBRAIN_DEV_PG_SERVICE_GID` — the SAME identity as both host units (D9), never the in-image uid 999 | nothing outside `pgnet` |
| `relaybrain-pg-lifecycle` | host unit (`relaybrain-pg-lifecycle.service`, estate venv) | `RELAYBRAIN_DEV_PG_SERVICE_USER` | `postgres` via the host side of `pgnet`; reads the exporter's snapshot in place |
| `relaybrain-pg-source` | host unit (`relaybrain-pg-source.service`, same venv, same user) | `RELAYBRAIN_DEV_PG_SERVICE_USER` | `postgres` via the host side of `pgnet`; Docker socket (inspect only); listens on `server.host:server.port` |
| existing `gateway` (project `relaybrain-dev`) | unchanged container | unchanged | + one TLS listener 8444 → host listener `server.port` (8768 in the examples) |

Mounts (long syntax, `create_host_path: false` everywhere; read-only except the
single data mount):

- `postgres`: `${ESTATE}/pgdata` → `/var/lib/postgresql/data` (**read-write**,
  the only writable mount of the project; pre-created 0700 and owned by the
  service uid, S3 — the official entrypoint chowns nothing when it is not root,
  and a named volume would be created root-owned); `${ESTATE}/postgres/conf` →
  `/etc/relaybrain-pg` (the two shipped parameter files copied verbatim);
  `${ESTATE}/postgres/tls` → `/run/relaybrain-pg-tls` (`server.pem`,
  `server-key.pem`, `ca.pem`); `${ESTATE}/postgres/passwd` → `/etc/passwd`
  (one-line user database so `getpwuid(<service uid>)` resolves for `initdb`;
  no secret, and it replaces rather than extends the image's file). `/tmp` and
  `/var/run/postgresql` stay tmpfs, now owned by the service uid:gid.
- lifecycle host unit: reads `${ESTATE}/config/lifecycle.json`,
  `${ESTATE}/secrets/lifecycle.pw`, `${ESTATE}/public/lifecycle.pem`,
  `${ESTATE}/postgres/ca-public/ca.pem` and the **existing** DEV exporter
  output `snapshot.jwt` in place (the very file the legacy source consumes,
  owner = service uid, 0600 — D2 holds without any bind).
- source host unit: reads `${ESTATE}/config/api.json`, `${ESTATE}/secrets/*`,
  `${ESTATE}/public/assertion.pem`, `${ESTATE}/postgres/ca-public/ca.pem`, the
  CAS directory `${ESTATE}/cas`, and the helper `${ESTATE}/bin/clock-probe`
  (P1: the helper lives in the estate `bin/`; a fixed `/usr/local/lib` path is
  not used — the sha256 pin in `api.json` is path-independent).
- neither host unit carries any capability, and both declare an empty
  `CapabilityBoundingSet=` rather than leaving it absent (D9, G1c — the
  capability route is withdrawn and the unit says so itself):
  `/proc/<postgres pid>/ns/time` is read by the credential that
  OWNS the postgres process, because the container runs with that same uid AND
  gid. The validator refuses any capability key on either unit, refuses a
  compose `user:` whose uid does not match the units' `User=` or whose gid does
  not match their `Group=`, and refuses `cap_add`/`privileged`/`userns_mode` on
  the service — with `cap_drop: ALL` these are clock-path requirements, not
  only container hardening (D9 (iii)).
- both host units: execute `${ESTATE}/venv/bin/<entrypoint>` whose interpreter
  is `${ESTATE}/python/bin/python3.11` (D7: nothing under `/home` is reachable
  with `ProtectHome=yes`); both carry `PGSSLCERT`/`PGSSLKEY` pointing at
  `/nonexistent/…` so libpq's client-certificate probe yields `ENOENT` instead
  of the fatal `EACCES` (D8). TLS to PostgreSQL is server-authenticated only
  (`sslmode=verify-full`, CA file); no client certificate exists or is wanted.

Placeholders (all supplied by the coordinator, none in Git):
`RELAYBRAIN_DEV_PG_ESTATE`, `RELAYBRAIN_DEV_PG_SUBNET` (/28),
`RELAYBRAIN_DEV_PG_PRIMARY_ADDR`, `RELAYBRAIN_DEV_PG_SERVICE_UID/GID/USER/GROUP`
(the compose template interpolates the two numeric ones; the units carry the
name placeholders, and an instantiated unit carries the numeric uid so the
equality stays checkable offline),
`RELAYBRAIN_DEV_LIFECYCLE_OUTPUT` (the existing exporter output directory;
`/opt/relaybrain-dev-lifecycle-output` in the lifecycle example),
`RELAYBRAIN_DEV_PG_VENV`, `RELAYBRAIN_DEV_PG_SOURCE_BIND_ADDR` (gateway
snippet), and the examples' `/opt/relaybrain-dev-pg-estate` prefix (S5). No
runtime image placeholder remains (D5).

Q-net (qualification, not a design claim): the host process binds
`server.host` to the host-side address of the `pgnet` bridge, and the existing
gateway must reach that address from its `relaybrain-dev` networks. Docker's
`internal` isolation is enforced in the FORWARD path; traffic addressed to the
host's own bridge address is INPUT. That is the expected behaviour, not a proven
one on this host: the first execution step proves it with one `curl` from the
gateway container (S8 step 9). If it fails, the fallback is an `extra_hosts`
`host-gateway` entry on the gateway service, which is a `relaybrain-dev` compose
change and needs the plugin-migration lane's ack (S11).

## S3. Secrets provisioning plan (remote files only)

Nothing below is done by this candidate. Directory `${ESTATE}` is created by
root, mode 0750, group = the service group. Every file is created on the host
with `umask 077`, written once, never echoed, never in Git, compose env or logs.

| File | Content | Owner | Mode | Consumer |
|---|---|---|---|---|
| `secrets/pg_superuser.pw` | one line | **service uid** (was uid 999 before round 9) | 0400 | postgres `POSTGRES_PASSWORD_FILE` (compose file secret) |
| `secrets/migration_owner.pw` | one line | root | 0400 | operator `psql` only (never mounted) |
| `secrets/native.pw`, `secrets/channel.pw`, `secrets/lifecycle.pw` | one line each, ≤4096 bytes | service uid | 0400 | loaders (`deployment_config.py:108-113`); all three are read by host units, none is a compose secret |
| `secrets/channel.secret` | the channel secret of the DEV core (same value the existing source uses, copied from its channel file by root) | service uid | 0400 | `channel_secret_file` |
| `public/assertion.pem`, `public/lifecycle.pem` | copies of the existing DEV public keys | service uid | 0444 | `public_key_files` (`:115-125`; group/other-writable refuses) |
| `postgres/tls/server-key.pem` | private CA-issued key | **service uid** (was uid 999) | 0400 | PostgreSQL `ssl_key_file` (refuses group/other bits) |
| `postgres/tls/server.pem`, `postgres/tls/ca.pem`, `postgres/ca-public/ca.pem` | certificate chain | **service uid** (was uid 999 for the first two) | 0444 | server / `sslrootcert_file` |
| `pgdata/` | the server's data directory, created EMPTY before the first boot and never by Docker (`create_host_path: false`) | service uid:service group | **0700** | the one writable mount; `initdb` refuses a data directory with any group/other bit |
| `postgres/passwd` | exactly three lines, no secret and no other host account: `root:x:0:0:root:/nonexistent:/sbin/nologin`, `postgres:x:999:999:postgres:/nonexistent:/sbin/nologin`, `relaybrain-pg:x:<service uid>:<service gid>::/tmp:/sbin/nologin`. `--estate` checks exactly that: three entries, each name a portable user name (a letter or underscore then up to 31 letters, digits, underscores or hyphens — the name is what the check classifies on, so a padded or empty one is refused), the literal `x` password field, a nologin shell on each, `root` 0:0, the image's `postgres` 999:999, the third entry's uid and gid equal to the compose identity, and no second uid 0. Run it against the INSTANTIATED files: `--estate` with a compose file still on placeholders is refused, not half-checked | root:service group | 0444 | mounted read-only over the container's `/etc/passwd`; `initdb` resolves its effective uid through `getpwuid` and exits when the uid is unknown |
| `postgres/ca-private/ca-key.pem` | private CA key | root | 0400 | issuing only; never mounted |
| `config/api.json`, `config/lifecycle.json` | the two examples with placeholders replaced | service uid | 0440 | loaders (`:172-189`, 64 KiB cap `:26`, forbidden keys `:187`) |
| `bin/clock-probe` | helper built on the host from `scripts/clock_probe.c` (`cc -O2 -Wall -Wextra -Werror`) | root | 0755 | `HostCollector` (`clock_collector.py:104-109`: regular file, not group/other-writable, sha256 = `clock.helper_sha256`) |
| `python/` | the exact CPython 3.11 tree the venv runs on (copied whole, not symlinked), with `python/SHA256SUMS` over every file (D7) | root:service-group | 0755 dirs, `go-w` | both units via the venv; `--estate` checks the manifest exists and the venv resolves inside |
| `venv/` | `pip install --require-hashes -r requirements-ci.txt`, the acquisition wheels `--no-index --no-deps`, the candidate wheel `--no-index --no-deps`; `pyvenv.cfg home = ${ESTATE}/python/bin`, `bin/python*` → `../../python/bin/python3.11` | root:service-group | 0750 | both units' `ExecStart` |

Directory modes (P2, revised in round 9): `${ESTATE}` and its sub-directories
are root:service-group 0750. The rounds-1–8 exception that made `postgres/conf`
and `postgres/tls` root:root **0755** is **withdrawn**: it existed only so the
in-image uid 999 could traverse them, and the container now runs with the
service uid *and* the service gid, so both are root:service-group **0750** like
the rest of the estate — one fewer world-traversable path, and **no file
becomes group- or world-readable that was not already**. Contents stay 0444 for
the certificates and the parameter files (public bytes; `postgres/passwd` joins
them) and 0400 for `server-key.pem`, now owned by the service uid so PostgreSQL
accepts it (the server refuses a key carrying any group/other bit).
`postgres/ca-private` stays root 0700. `pgdata` is the one writable directory:
service uid:service group, **0700**, created empty by root with `install -d -o
<service uid> -g <service gid> -m 0700 ${ESTATE}/pgdata` before the first boot —
`create_host_path: false` means a missing or mis-owned directory fails the start
instead of being invented root-owned by Docker. Host-side traversal of the bind
*sources* is done by the Docker daemon as root, so only the mode of each mounted
directory itself matters to the server.

Rules the loaders enforce and the checklist must satisfy: owner == service euid
for every mounted file (`:90`), no group/other bits on secrets and the snapshot
(`:100`, `:105`), regular file, no symlink (`:85`), absolute path without `..`
(`:69-71`). Compose file secrets are bind mounts of the host file: ownership
and mode travel with the file, so the host file must already carry the service
uid. The server certificate SAN must equal `database.host` (the TLS name;
`hostaddr` carries the address, `conninfo` `:130-136`, `sslmode=verify-full`).
The postgres superuser password file also feeds initdb on the first boot
(`POSTGRES_PASSWORD_FILE`); the first pg_hba rule admits that superuser over the
container-internal Unix socket with scram for exactly that purpose (G-boot).
Password rotation = new file, `ALTER ROLE ... PASSWORD` from that file, restart
the consumer; the lifecycle login is bound to one deployment for its lifetime
(`bind-logins.sql` header), so rotating it means a new login name.

## S4. Resources budget and `max_connections`

`Resources` (`runtime_config.py:5-25`) with `replicas=1`: 8 content + 2 channel
+ 1 association = 11 per replica, + 1 singleton + 1 migration + 8 reserve =
**21 ≤ database_budget 32**; two replicas would need 32 (`docs/pg-deployment.md`
"Process topology"). The singleton's one connection and the replica's eleven
now both arrive from the host side of `pgnet` (D5); the count is unchanged. The
server parameter file sets `max_connections = 40` and
`superuser_reserved_connections = 3`: 32 + 3 ≤ 40, leaving 5 for the operator
session and `pg_isready`. The validator recomputes `Resources.validate()` from
the API example and refuses `database_budget + reserve > max_connections`. The
lifecycle login additionally carries `CONNECTION LIMIT 1` (`provision.sql`,
asserted by `tests/test_target_roles.py`).

## S5. Configuration instances

`config.dev-pg.api.example.json` and `config.dev-pg.lifecycle.example.json`
load through `load_api_config` / `load_lifecycle_config` unchanged except for
throw-away placeholder files (the validator proves that in a temp dir). Path
convention (D1): the API example carries **host** paths under the placeholder
prefix `/opt/relaybrain-dev-pg-estate` — the rewrite is one prefix substitution
to `${RELAYBRAIN_DEV_PG_ESTATE}` (`postgres/ca-public/ca.pem`, `secrets/*.pw`,
`secrets/channel.secret`, `public/assertion.pem`, `cas`, `bin/clock-probe`).
The lifecycle example carries **host** paths too (D5): the same estate prefix
for `secrets/lifecycle.pw`, `public/lifecycle.pem` and the CA, and the
placeholder prefix `/opt/relaybrain-dev-lifecycle-output` for `snapshot_file`,
which is rewritten to the existing DEV exporter output directory
(`RELAYBRAIN_DEV_LIFECYCLE_OUTPUT`). Host CAS: `${ESTATE}/cas` is a read-only
bind or copy of the existing DEV CAS directory (their estate; ack in S11) — the
host process reads content bytes from it and never writes. Values that must be
replaced, and where they come from:

- `deployment.id`, `deployment.chain`: fresh UUIDs minted by the owner at
  bootstrap (`lifecycle.bootstrap`, `final_access.register_synthetic_segment`);
  the same two values go to `bind-logins.sql`.
- `deployment.issuer`, `deployment.audience`: **exactly** the `issuer` and
  `audience` strings of the existing DEV source configuration (the exporter
  signs `iss`/`aud` against them; `verify_snapshot` `lifecycle.py:25`, and
  `lifecycle_apply` compares them with the bootstrapped row,
  `0005_lifecycle_capabilities.sql:52`).
- `public_key_files`: kid → PEM. The lifecycle kid must be the exporter's `kid`
  header (`lifecycle.py:24` refuses an unknown kid); the API kid is the
  assertion key the DEV core signs channel assertions with.
- `config_version`: the existing DEV `lifecycle.config_version`. Checked
  read-only on 2026-09-12: it matches `config_revision`'s pattern
  (`foundation/postgres/lifecycle.py:22-25`), so `bind-logins.sql -v config_version=`
  accepts it.
- `admission`: measured values from the timing harness, not the example's
  numbers (`docs/pg-deployment.md` "Lifecycle singleton"). `minimum_lifetime`
  is 45 in the example so that the exporter's observed `exp - iat = 60` clears
  it with margin; `bind-logins.sql -v minimum_lifetime=` must carry the same
  number (`lifecycle_apply` compares, `0005:47`).
- `clock.helper_sha256`: sha256 of the host-built helper. `clock.primary.*`:
  the `postgres` container id and the `pgnet` network id from
  `docker inspect` **after** `docker compose create`, and the static address;
  `postmaster_start` optional (exact `pg_postmaster_start_time()::text`).
- `database.hostaddr` = `clock.primary.address` = the static primary address
  (`deployment_config.py:257`); `database.host` = the TLS name in the server
  certificate.
- `server.host`: the concrete host-side bind address (never a wildcard; the
  validator refuses `0.0.0.0`). `server.port`: the ONLY place the listen port
  lives (D6); an integer the loader bounds to 1..65535
  (`deployment_config.py:262`) and the validator to ≥ 1024. The examples use
  **8768**; 8766 and 8767 are bound on this host by an unrelated tool (Lane
  B1, B1 + addendum) and the existing source's 8765 lives inside its own
  network namespace. Before instantiation
  the coordinator confirms the port is free on the bind address (`ss -ltn`);
  the gateway snippet's upstream port must equal this value (validated).
- `categories`: the EXISTING source config's category list, copied verbatim (same entries, same order): the
  `categories` of the deployment config the existing (kf) source of the same environment runs with
  (`relaybrain-source --config <file>`), which is also the list its RelayHall Service descriptor publishes
  (`knowledgeSource.categories`, docs/knowledge-fabric-driver.md). On DEV that is the DEV source's config; for
  PROD it is the PROD source's config, read from the PROD deployment tree at install time, never from Git. The
  shipped example carries `["relaybrain:note"]` only so that the loader can be exercised; the validator's
  `--source-config <S>` (required with `--estate`) refuses an instantiated `config/api.json` whose `categories`
  differ from `<S>` and names the missing and extra entries. Copy, never retype: a category the source does not
  declare is one the core drops, and one the PG source lacks is one it never serves.

## S6. Snapshot compatibility (the exporter's snapshot vs the PG consumer)

Verdict: **COMPATIBLE for the observed structure; no additive change needed.**
One residual observation gate (G-snap).

Evidence, both consumers:

- One pure verifier. `src/relaybrain/lifecycle.py:15-49` `verify_snapshot`
  (header `alg=EdDSA`, `typ=rb-lifecycle-snapshot+jwt`, known `kid`, `:24`;
  JWT `iss/aud/iat/exp` with leeway 10, `:25`; `schema_version==1`,
  `complete is True`, `source_config_version==config_version`, `:26`;
  `generation`, `iat`, `exp` ints, `0 < exp-iat <= 60`, `:27`; `actor_ref` text,
  `:29`; four lists, entity cap 10000, `:30-33`; account/group/project/grant/
  consent shapes, `:34-48`). The legacy consumer calls it at
  `lifecycle.py:76` (`Lifecycle.apply`). The PG consumer imports the same
  function (`foundation/postgres/lifecycle.py:11`) and calls it at `:275`
  (`SerialLifecycleConsumer.receive`); the singleton pre-verifies with it at
  `runtime_pg_lifecycle.py:44` only to learn `exp`.
- What the PG path adds on top of the shared verifier:
  1. `admit` (`foundation/postgres/lifecycle.py:44-50`):
     `minimum_lifetime <= exp - iat <= 60`.
  2. `lifecycle_apply` (`0005_lifecycle_capabilities.sql`): exact top-level key
     set `{schema_version, iss, aud, iat, exp, generation, complete,
     source_config_version, accounts, projects, groups, personal_consents,
     actor_ref}` (`:49`, via `lifecycle_shape` `:12-17`, which compares the SORTED
     key arrays — no extra key, no missing key); `iss`/`aud` equal the bootstrapped
     row (`:52`); exact item key sets: account `{id, assertion_sub, label, active}`
     (`:73`), group `{id, assertion_grp, active}` (`:79`), project
     `{id, label, active, grants}` (`:85`), grant `{subject_type, subject_id,
     operation, consent_ref}` (`:91`), consent `{owner_id, reader_id, consent_ref}`
     (`:100`); time window `minimum_lifetime <= exp-iat <= 60`, `iat <= now+10 s`,
     `exp > now` (`:63-65`).
  3. The legacy verifier reads keys with `.get` and tolerates unknown keys;
     the SQL does not (`docs/lifecycle-capabilities.md`: "intentionally stricter
     than legacy unknown-field tolerance"). This is the only place the two
     consumers can diverge on a snapshot the exporter emits.

Evidence, the DEV exporter output (read-only structural inspection of the
existing `lifecycle-output/snapshot.jwt`, 2026-09-12; no value copied):

- Three-part compact JWS, header keys exactly `alg=EdDSA`,
  `typ=rb-lifecycle-snapshot+jwt`, `kid` (one kid, the same one the existing
  source configuration maps).
- Claim key set exactly the 13 keys above, no extra key; types
  `schema_version` int (=1), `complete` bool (=true), `iat/exp/generation` int,
  `exp - iat = 60`, `source_config_version` str, `actor_ref` str, four lists.
- `accounts` (7 items): every item's key set is exactly
  `{active, assertion_sub, id, label}`. `projects` (3 items): exactly
  `{active, grants, id, label}` with `grants` empty. `groups` and
  `personal_consents` empty.
- `generation.json` beside it carries `{generation, lastIat}` equal to the
  claim's `generation`/`iat`. Cadence: two samples 35 s apart showed
  `generation +2`, `iat +30`, file mtime +29 s (about one new signed generation
  per 15 s), so a singleton with `renewal_seconds` 10 always finds a changed
  snapshot before `exp - skew - margin` (`runtime_pg_lifecycle.py:63-71`).

Conclusion: every constraint the PG path adds is satisfied by the observed
snapshot: exact key sets at the top level and for accounts/projects, no unknown
keys, `exp-iat = 60` within `[45, 60]`, `iss/aud/kid/config_version` are the
same strings the legacy configuration already binds. The mounted file is the
same file the legacy source consumes, so both consumers see one producer.

G-snap (residual, observation-only): the DEV snapshot carried no group, no
project grant and no personal consent, so the exporter's key sets for those
three object kinds are unverified against `0005:79,91,100`. A legacy-tolerated
extra key (for example a `label` on a group or a `granted_at` on a grant) would
be refused by `lifecycle_apply` and recorded as a durable denial. Close it by
reading the exporter's v0.2 contract or by inspecting a snapshot that carries
at least one of each; if a mismatch appears, the additive change is on the
exporter side (emit exactly the reviewed key sets) or a ruled SQL migration —
never a relaxation of `lifecycle_shape` in a registered migration.

## S7. Readiness and health wiring

`/healthz` is `GET`, sits behind `ChannelMiddleware` (`http.py:13-19,73`), so it
needs the same channel `Authorization` header as the data routes and answers
`{"ready": true}` only when the readiness conjunction holds. The gateway
snippet proxies exactly `/knowledge/search`, `/knowledge/get` (POST) and
`/healthz` (GET) to the host listener and 404s everything else, mirroring the
existing block. The compose `healthcheck` on `postgres` is container-local
(`pg_isready`) and is never a product readiness signal; the lifecycle unit has
none (its exit code is the signal: 3 = denied/expired/refused, 0 = signal stop,
`runtime_pg_lifecycle.py:87-99`; `RestartPreventExitStatus=3` in the unit so a
durable denial is never auto-restarted into a loop). The host process refuses to serve
unless readiness (initialized, undenied, unexpired checkpoint and current clock
evidence, `readiness.py:12-26`) is true once at startup
(`runtime_pg_service.py:81-83`).

## S8. Startup order and provisioning sequence (procedure, not executed)

Preconditions: G1–G4 ruled, S3 files in place (directory modes per P2,
including `${ESTATE}/pgdata` empty at 0700 service uid and the three-line
`${ESTATE}/postgres/passwd`), the plugin-migration lane's TST deployment
finished and their ack for the route (S11), `--strict --allow-file` validation
green on the instantiated files with the allow-file's sha256 recorded (the
instantiated compose carries `user: "<uid>:<gid>"` and both instantiated units
carry `User=<uid>` **and `Group=<gid>`**, numeric on both sides — a user or
group NAME cannot be compared with the compose ids offline, D9), the listen port confirmed free (D6). Deployments made
before round 9 migrate per S8a first.

1. Confirm the server image id is present: `docker image inspect
   sha256:f1447071…`. If it is absent, pull the recorded repository digest
   `pgvector/pgvector@sha256:7b822b0a…` and confirm the resulting id is the
   pinned one (S1a step 2). A deployment that already runs on `postgres:16`
   changes image by S1a, not by this step. Build
   the wheel from the candidate SHA (and the provenance image, D5). Interpreter
   (D7): copy the exact CPython tree into `${ESTATE}/python` (root, `go-w`),
   write `python/SHA256SUMS` over every file and record its sha256; create the
   venv with `${ESTATE}/python/bin/python3.11 -m venv ${ESTATE}/venv` so
   `pyvenv.cfg` `home =` and `bin/python*` point only inside the estate; then
   install requirements, acquisition wheels and the candidate wheel per the
   owner's acquisition decision; record wheel sha256 and image id; instantiate
   the files; create the data directory and the user database of the same-uid
   topology (`install -d -o <service uid> -g <service gid> -m 0700
   ${ESTATE}/pgdata`; write `${ESTATE}/postgres/passwd` per S3 and set
   `postgres/conf`, `postgres/tls` to root:service-group 0750, chown
   `secrets/pg_superuser.pw` and `postgres/tls/*` to the service uid); run
   `--strict --allow-file <F> --estate ${ESTATE} --source-config <S>` on them — it
   must pass now, and the allow-file sha256 goes into the record. Proof that
   the units can execute under their exact hardening: a transient
   `systemd-run` with the unit's directives running
   `${ESTATE}/venv/bin/python -c "import relaybrain, psycopg"` (Lane E1's
   exec probe) and one TLS connect as `relaybrain_lifecycle` (D8).
2. **G-boot, disposable first-boot proof** (coordinator-run, throw-away
   project, e.g. `-p relaybrain-dev-pg-boot` with a throw-away `pgdata`
   directory and a throw-away password file): `up postgres` once, expect the entrypoint to
   initdb, start its temporary server with the shipped `postgresql.conf` and
   `pg_hba.conf`, create `relaybrain` over the Unix socket as
   `relaybrain_superuser` (scram, first hba rule), shut the temporary server
   down and then run the real server; `pg_isready` healthy; a TLS scram login
   from the host side works and a non-TLS one is refused. Run it with the
   SAME-UID shape (D9): `user: "<service uid>:<service gid>"`, a throw-away
   `pgdata` directory pre-created 0700 for that uid, and the `passwd` bind — a
   non-root first boot fails in two documented ways if either is missing
   (`initdb` cannot chown or create the data directory; `initdb` exits on
   `getpwuid` of an unknown uid). `down` the throw-away project and delete its
   directory. Nothing offline can prove this (the entrypoint's
   behaviour is image runtime); a refused first boot is repaired by editing the
   first hba rule, never by weakening `hostssl`.
   Then, for the real project: `docker compose -p relaybrain-dev-pg -f
   compose.dev-pg.yml create postgres`; `docker inspect` → container id and
   `pgnet` network id → `config/api.json`. Then `... up -d postgres`; wait for
   `service_healthy`.
   **Step 2b — same-credential proof (three one-line checks, D9/G1c; the
   design rests on them and nothing offline can show them).** With the primary
   running, take `PID=$(docker inspect -f '{{.State.Pid}}' <container>)` and
   run each check under the unit's WHOLE credential — `sudo -u <service user>
   -g <service group> …`, no capability, no `sudo -i`. The `-g` is not
   decoration: systemd's `Group=` sets the process's primary gid, which need
   not be the service user's passwd primary group, and the ptrace access mode
   compares the gid as well as the uid — `sudo -u` alone would prove a
   credential the unit never runs with (r9 review, MAJOR-1):
   (i) `stat -c %u /proc/$PID` equals the service uid — if it does not, the
   Docker daemon runs with userns-remap (`docker info | grep -i userns`) and
   the whole premise is void: stop and re-rule G1c;
   (ii) `readlink /proc/$PID/ns/time` succeeds and prints `time:[…]` — this is
   the read `clock_collector.py:219` performs;
   (iii) `cat /proc/$PID/stat > /dev/null` succeeds (`:223`).
   Record the three outputs; `kernel.yama.ptrace_scope` may be 1 and must not
   matter (it gates `PTRACE_MODE_ATTACH`, not this read). Record also
   `grep Cap /proc/$PID/status`: the target's permitted set must be empty, or
   commoncap denies the read to a caller that holds nothing (D9 (iii)) — that
   is what `cap_drop: ALL` guarantees, and a later `cap_add` would break it.
3. Migration owner, one session, via the reviewed registry only
   (`migrations.registered_migration`, `migrations.py:24-32`, exact sha256):
   apply registered migrations **1–8** in order (`registry.json`; all eight are
   registered at HEAD and at the frozen a4909c8 line — 60e455d, 22d5e59,
   4a2f299, CI 4802 — so `capability_mode=True`, `runtime_pg_service.py:76-78`,
   and `provision.sql:9` are satisfied). Note: an earlier brief pinned 1–5; that
   pin was stale and is withdrawn.
4. Owner bootstrap: `lifecycle.bootstrap(connection, deployment_id, issuer,
   audience)` (`foundation/postgres/lifecycle.py:78-86`) and the synthetic
   segment registration; the deployment row starts `denied=true`.
5. Superuser: `psql -v ON_ERROR_STOP=1 -f deployment/target-roles/provision.sql`.
6. Migration owner: `psql -v ON_ERROR_STOP=1 -v deployment_id= -v chain_id=
   -v config_version= -v minimum_lifetime= -f deployment/target-roles/bind-logins.sql`.
7. Superuser: `psql -v ON_ERROR_STOP=1 -f deployment/target-roles/canary.sql`
   (transactional, rolls back).
8. Out of band: `ALTER ROLE <login> PASSWORD` from the S3 files; verify
   `SELECT session_user` under each login and `CONNECTION LIMIT 1` on
   `relaybrain_lifecycle`.
9. Install and start the lifecycle host unit (`install -m 0644 … /etc/systemd/
   system/relaybrain-pg-lifecycle.service`, `daemon-reload`, `start`; enable
   only after the first clean run; where the DEV activation left
   `<unit>.d/override.conf` drop-ins carrying the two `PGSSL*` lines, remove
   them at this step — the r5 unit files carry the lines themselves, and
   `systemctl cat` must show no drop-in; the r9 units carry no
   `AmbientCapabilities`/`CapabilityBoundingSet` at all, and `systemctl show -p
   AmbientCapabilities,CapabilityBoundingSet <unit>` after the start is part of
   the record); expect the first delivery to apply the
   current generation and the deployment to become undenied. Then install and
   start the source host unit the same way; expect readiness once, then
   `uvicorn` on `server.host:server.port`. Then Q-net: one `curl` from the
   gateway container to `http://<server.host>:<server.port>/healthz` (401
   without the header proves reachability without exposing the secret).
10. Only after 9: add the S7 server block to the existing gateway's nginx.conf
    (their estate), `nginx -t` then `nginx -s reload` inside the gateway
    container; verify `/healthz` through 8444 with the channel header from a
    core-network client.
11. Endpoint switch per S13 (owner-plane PATCH + `expectedServiceRevision`
    update within the snapshot lifetime).

## S8a. Migration from a pre-round-9 (uid 999) deployment

Applies only where a `relaybrain-dev-pg` project already runs with
`user: "999:999"` and the named volume `relaybrain-dev-pg_pgdata` (the DEV
activation of rounds 5–8). The DEV database is empty and synthetic by design
(D4) and its content is disposable, so the migration is a **fresh database**,
not a data move: no `pg_upgrade`, no chown of a live data directory, no
re-initdb in place.

1. Record the state to roll back to: `docker inspect` output of the running
   container, `docker volume inspect relaybrain-dev-pg_pgdata`, the current
   unit files and any drop-ins (`systemctl cat`), and the current
   `${ESTATE}/config/*.json`. Copy the estate's `postgres/`, `secrets/` and
   `config/` trees to `${ESTATE}/backup/pre-r9/` (root, 0700) — the *config*
   backup, not a data backup.
2. Stop consumers first, primary last: `systemctl stop relaybrain-pg-source
   relaybrain-pg-lifecycle`, then `docker compose -p relaybrain-dev-pg stop
   postgres`. Take the S9 dump only if the owner wants the synthetic rows kept;
   otherwise skip it.
3. **Preserve, do not delete.** `docker compose -p relaybrain-dev-pg down`
   WITHOUT `-v`: the named volume `relaybrain-dev-pg_pgdata` survives, untouched
   and still uid-999-owned, and is the rollback artefact. Nothing in this
   migration writes to it. It is an **offline** artefact, never a second
   instance: the new database re-bootstraps the SAME deployment identifier, so
   the two databases claim one identity — see S10, "One deployment identity,
   two databases".
4. Lay the new shapes per S3/P2: `install -d -o <service uid> -g <service gid>
   -m 0700 ${ESTATE}/pgdata` (empty); write `${ESTATE}/postgres/passwd`;
   `chown <service uid> ${ESTATE}/secrets/pg_superuser.pw
   ${ESTATE}/postgres/tls/server-key.pem ${ESTATE}/postgres/tls/server.pem
   ${ESTATE}/postgres/tls/ca.pem` (modes unchanged: 0400, 0400, 0444, 0444);
   `chown root:<service group>` and `chmod 0750` on `${ESTATE}/postgres/conf`
   and `${ESTATE}/postgres/tls`. Install the r9 compose file and the r9 unit
   files (which carry no capability), remove the pre-r9 `PGSSL*` drop-ins,
   `daemon-reload`.
5. Re-run the validator on the instantiated estate (`--strict --allow-file <F>
   --estate ${ESTATE} --source-config <S>`) — the uid equality, the mount contract and the absent
   capabilities are all checked there — and record the allow-file sha256.
6. First boot of the new data directory: S8 step 2 (G-boot shape, **including
   its `create` → `docker inspect` → write the new container id and `pgnet`
   network id into `config/api.json`** — the old pins died with the old
   container) and step 2b (the same-credential proof), then S8 steps 3–9
   unchanged, which re-apply migrations
   1–8, re-bootstrap the deployment row (`denied=true` until the first trusted
   snapshot) and re-provision the logins. The deployment id, issuer, audience
   and `config_version` do not change, so S13 needs no second endpoint switch.
7. Rollback of the migration itself (before S13 is touched): stop both units,
   `down` the r9 project, delete `${ESTATE}/pgdata`, restore
   `${ESTATE}/backup/pre-r9/` over the estate, reinstall the pre-r9 compose and
   unit files (with their drop-ins) and `up -d postgres` — the preserved
   `relaybrain-dev-pg_pgdata` volume comes back with its uid-999 data intact.
   **Then re-take the two container pins before starting either host unit**:
   the `down` in step 3 destroyed the container and the `pgnet` network, so the
   `clock.primary.container_id` and `network_id` in the restored pre-r9
   `api.json` name objects that no longer exist, and `local_primary` compares
   both exactly (`clock_collector.py:216`) — `docker inspect` the new container
   and network and write the two new ids into the restored `api.json`, exactly
   as S8 step 2 does forward (r9 review, MINOR-2; the alternative, dropping the
   pins, is not available: they are the clock contract). Delete the preserved
   volume only when the owner declares round 9 accepted. The rollback brings the
   preserved database back **in place of** the new one, never beside it (S10,
   "One deployment identity, two databases").

## S9. Backup and restore of the DEV PG data directory

The data directory is the estate bind `${ESTATE}/pgdata` (round 9; data
checksums on, `POSTGRES_INITDB_ARGS`). Backup = stop both host units (they hold
sessions), then `pg_dump -Fc` as the migration owner over TLS into
`${ESTATE}/backup/<utc>.dump`; for the raw copy, stop the container as well and
`tar` `${ESTATE}/pgdata` on the host as root with `--numeric-owner` (a running
server must never be tar'd, and no `docker run` helper is needed now that the
directory is a host path); record sha256 of both and the migration set (1–8 +
registry sha256s) beside them. Restore = a new empty `${ESTATE}/pgdata` with the
same owner and mode (`install -d -o <service uid> -g <service gid> -m 0700`),
steps 2–8 of S8 against it, then `pg_restore` of the matched dump, then S8 step
9; a raw restore untars with `--numeric-owner` into that directory and must end
with the same ownership. A dump carries the deployment identity with it, so a
restored database is the same deployment, not a second one (S10, "One
deployment identity, two databases"). A restored deployment is
denied until a fresh trusted snapshot applies (bootstrap row `denied=true`,
`foundation/postgres/lifecycle.py:83-85`; rollback policy in
`docs/migration-equality.md` "Rollback policy"; the wider guidance lives in
`docs/deployment-preflight.md` on branch `codex/distribution-preflight`
9227f63, which is not on this branch); never clear `denied` by hand. No CAS or vector data
lives in this volume.

## S10. Rollback

Reverse order: S13 endpoint rollback first (PATCH back + revision update);
remove the S7 server block from the gateway's nginx.conf and reload;
`systemctl stop relaybrain-pg-source relaybrain-pg-lifecycle`, `disable`, remove
both unit files, `daemon-reload`; `docker compose -p relaybrain-dev-pg down`
(there is no project volume to remove since round 9 — the data lives in
`${ESTATE}/pgdata`, and that directory is deleted only when the owner rules the
data disposable, S9 backup first); unmount the CAS bind if one was used. The
existing `relaybrain-dev` project, its SQLite state, its exporter and its
routes are never touched by any step here, so rollback restores nothing on
their side. Secrets of this project are deleted from `${ESTATE}` on a final
rollback; the private CA key with them.

**One deployment identity, two databases — never both at once (round 12).** The
preserved `relaybrain-dev-pg_pgdata` volume and the live `${ESTATE}/pgdata`
hold two databases that claim the **same** `deployment_id`, issuer and
audience: the round-9 migration re-bootstrapped the existing identifier instead
of minting a new one (deliberate — the estate configs and the login bindings
already name it, and the core's Service row does not reference it at all; Lane
C-A3, actual-evidence review of the executed migration, q3). "Do not run both
at once" is therefore a property of the identifiers, not a sequencing
convenience: two runtimes would assert one deployment identity against one
exporter, both singletons would verify and apply the same generation stream
against their own checkpoints, and every statement about "the deployment" —
denied, expired, current generation — would be ambiguous, because nothing in a
snapshot binds a generation to one runtime. If the preserved volume must ever
be brought up (to read the old rows, to prove a dump, to answer a question
about what was there):

- **not while the current deployment runs.** Stop `relaybrain-pg-source` and
  `relaybrain-pg-lifecycle` first: the singleton is the actor that claims the
  identity, and the API replica serves from it.
- **isolate it**: a throw-away compose project name (e.g. `-p
  relaybrain-dev-pg-inspect`), its own `internal: true` network, no published
  port, no gateway route, the volume mounted read-only where the question
  allows (`:ro`), and **none of the live `${ESTATE}/config/*.json`** — those
  name this deployment id, the live snapshot file and the live logins.
- **start no RelayBrain unit against it**, above all not the lifecycle
  singleton, which would apply generations for that deployment id. Inspect with
  `psql` as the migration owner and read only.
- put it back: `down` the throw-away project (never `-v` — the volume is still
  the rollback artefact), then start the current deployment again.
- If the owner ever wants the two to exist **concurrently** for real, the
  preserved database needs a NEW deployment id: a fresh
  `lifecycle.bootstrap` (`foundation/postgres/lifecycle.py:78-86`) and re-bound
  logins (`deployment/target-roles/bind-logins.sql`). That is a decision of its
  own, not a rollback step. The same caveat covers a restored dump (S9).

## S11. Coordination checklist with the plugin-migration lane

They own the DEV estate files (`relaybrain-dev` compose, gateway nginx.conf,
`lifecycle-output`, deployment marker, overlays). This candidate needs from them:

- [ ] sequence: nothing here starts before their TST deployment is done;
- [ ] ack for the one additional TLS server block in their gateway nginx.conf
      (S7) and for the `nginx -s reload` inside their gateway container;
- [ ] ack that the lifecycle host unit reads their `lifecycle-output/snapshot.jwt`
      in place as the same uid (D2: mode 0600 stays; no bind, no copy);
- [ ] ack for the CAS read-only bind or copy into `${ESTATE}/cas`;
- [ ] the S13 endpoint switch: they are INFORMED before the PATCH and again
      before rollback. The `expectedServiceRevision` edit of
      `core-private/owner/lifecycle.json` is NOT theirs to make: the file is
      root-owned in the RelayBrain overlay (dir root:operator 0750, file 0640) and
      the exporter refuses a non-root-owned config
      (`KnowledgeLifecycleExporter.ts:117` @ 2aadd93), so the coordinator /
      root sentinel performs it within the snapshot lifetime of the PATCH
      (60 s + 10 s leeway) and again on rollback;
- [ ] confirmation of the `issuer`, `audience`, lifecycle `kid` and
      `config_version` strings (S5) and of the channel secret copy (S3);
- [ ] Q-net fallback, if needed: `extra_hosts` on their gateway service;
- [ ] a rollback window in which the route is removed without notice.

## S12. Gates still open (nothing below is closed by this candidate)

- **G1** Host placement for `relaybrain-pg-source` (D1) and the privilege it
  needs: docker-group read of `/var/run/docker.sock` for the service user and
  `systemctl show` of `systemd-timesyncd.service` (active on the host at
  inspection). Coordinator ruling (true on the host per Lane B1).
- **G1c (ruled 2026-09-13 — the capability is withdrawn)** No capability is
  proposed for either unit, in any environment. The owner directed alternative
  (a): PostgreSQL runs with the service uid **and gid**, so
  `/proc/<postgres pid>/ns/time` (the one thing the collector needs from the
  primary) is a same-credential read (D9). The templates carry no capability
  key, the validator refuses any, refuses a compose `user:` whose uid or gid
  does not match the units' `User=`/`Group=`, and refuses the service keys that
  would break the clock path (`cap_add`, `privileged`, `userns_mode`). What is still open
  is live proof, not a decision: S8 step 2b (the service user reads the link;
  the container's host uid IS the service uid; the daemon runs without
  userns-remap, and now with `sudo -u <user> -g <group>` so the gid half is
  proven too) and the non-root first boot below.
- **G2** (ruled for DEV, D5) `psycopg`/`psycopg_pool` stay out of the repo,
  the locked requirements and the image (LGPL, `dependency-policy.json`); they
  exist only in the estate venv per the owner's acquisition decision (Lane B1
  report §3). Any other environment needs its own ruling.
- **G3** (built, Lane B1) The clock helper is built on the host from
  `scripts/clock_probe.c` into `${ESTATE}/bin/clock-probe` (root 0755, not
  group/other-writable, `clock_collector.py:107`), sha256 pinned in `api.json`
  (Lane B1 reports the binary byte-identical to the reviewed fixture helper).
- **G4** `serve()`/uvicorn real-socket qualification: no real-socket case exists
  (`docs/pg-deployment.md` "Gates still open"); the host listener is unqualified
  until one runs.
- **G-boot** Disposable first-boot proof of the postgres image with the shipped
  parameter and hba files (S8 step 2), now **as a non-root server**: the
  pre-created 0700 data bind (the entrypoint chowns nothing when it is not
  root) and the `/etc/passwd` bind (`initdb` resolves its effective uid through
  `getpwuid` and exits when the uid is unknown). Unprovable offline — both are
  runtime behaviours of the image and of `initdb`, asserted here from their
  documented behaviour and proven only by that boot.
- (closed, note only) Migrations: 1–8 are registered and applied (S8 step 3);
  the former "G5" question came from a stale 1–5 pin.
- **G-snap** exporter key sets for groups, project grants and personal consents
  (S6).
- **Q-net** gateway → host listener reachability across Docker's internal
  isolation (S2).
- Independent non-author review of every file in `candidate-manifest.json`
  (rounds 1–9 done and repaired; round 10 — the gid half of the credential, the
  user-database content check and the S8a rollback pins — pending).
- Required before TST/product use (Lane E1 findings, not blocking today's
  DEV): the estate re-laid per D7 (`python/` tree + manifest, venv inside) and
  validated with `--estate`; the r9 unit files installed in place of the
  drop-ins (D8) and of the r5–r8 units that carried the capability (D9).
- **The installed units predate round 12.** The r10 units running in DEV carry
  no capability and no ambient set, but leave systemd's default bounding set
  (`CapBnd 000001ffffffffff`, verified live); the r12 templates declare
  `CapabilityBoundingSet=` empty. Deliberately not applied to the running
  deployment — it grants nothing today and would cost a `daemon-reload` and a
  restart of a working pair — so it lands at the next unit installation, with
  `systemctl show -p CapabilityBoundingSet <unit>` printing an empty value in
  the record (S8 step 9).
- **Migration of the live DEV deployment** from the uid-999 shape to the
  same-uid one (S8a): a fresh database on `${ESTATE}/pgdata`, with the old
  `relaybrain-dev-pg_pgdata` volume and the estate config backup preserved for
  rollback. Not executed by this lane.
- Not certified by anyone yet: the gateway snippet mirrors the existing block
  by construction (same cert paths, same timeouts, same exact-match locations;
  `relaybrain-dev-gateway`, `/run/tls/*` and 8765 are container-internal names
  of that block, not private identifiers), but live behaviour of the route is
  unproven until S8 step 10.
- The harness on the candidate wheel (PREPARED_NOT_EXECUTED in
  `docs/pg-deployment.md`); `--strict --allow-file` validation on the
  instantiated files with the allow-file sha256 recorded.
- Owner rulings on the seven S1 migration gates
  (`docs/migration-equality.md` "What is NOT proven") apply **only if** legacy
  data is imported; D4 (empty, synthetic-staged DEV) needs none of them.
- TST acceptance, main merge, production: out of scope.
- CI note (round 7). Gitea runs 4826 (b65c40b) and 4827 (8809ed4) exceeded
  the 15-minute job limit in "Offline bootstrap boundaries" while 4822
  (6495e25) passed in about two minutes. Root cause established on the host,
  not in this candidate: the runner container's `unittest discover` process
  sat in state `D`, `wchan=jbd2_log_wait_commit`, advancing slowly through the
  legacy SQLite-backed tests (`/tmp/tmp*/control.db` + WAL, fsync per commit)
  while a concurrent RelayHall "CI-full" job with a PostgreSQL service
  container (TRUNCATE/walwriter also in `D`) shared the same ext4 journal
  (root LV, 83 % full; PSI io full avg300 ≈ 17 %); the runner's `/tmp` is on
  overlay2 on that LV. The candidate test module needs 1.4 s and shells out
  to nothing; the whole suite finished in 210 s in a CI-identical sandbox
  (fresh 3.12 venv from `requirements-ci.txt`, installed wheel, no
  `PYTHONPATH`) on the same host. Mitigations are runner/CI-side (a tmpfs
  `TMPDIR` for the test step, or not co-scheduling I/O-heavy jobs on one
  runner host) and are the coordinator's, not this candidate's.

## S13. Endpoint switch (how the DEV core is pointed at the PG replica) — ordered

Mechanism (found by Lane B1 in the RelayHall core at 2aadd93; file:line are
that repository's): the core finds a knowledge source through a **Service
registry row**, not an environment variable.
`backend/src/migrations/114_knowledge_source_plane.sql:64-65` adds
`services.knowledge_query_endpoint` / `services.knowledge_get_endpoint`
(`:69` `knowledge_core_credential_ref`; CHECKs `:82-83` credential required,
`:89-90` get needs query, `:96-99` https only). They are read on every request,
uncached (`backend/src/services/KnowledgeFanoutExecutor.ts:651-677`
`loadCandidateRows()`, dial at `:808`; get leg
`KnowledgeGetExecutor.ts:317`). They are written only through
`PATCH /api/services/:id/owner-plane` (`backend/src/routes/services.ts:389-419`;
allowed fields `ServiceRegistry.ts:308-316`; `If-Match` revision required
`:363-367`; URL policy `KnowledgeSourcePolicy.ts:406-440`). **The PATCH bumps
`services.revision = gen_random_uuid()`** (`ServiceRegistry.ts:797`), and the
lifecycle exporter refuses to renew while
`s.revision !== c.expectedServiceRevision`
(`KnowledgeLifecycleExporter.ts:81`); it re-reads its config file
(`core-private/owner/lifecycle.json`, key `expectedServiceRevision`) on every
15 s tick (`:172-177` → `:115-118`). The credential the core sends is resolved
by `knowledge_core_credential_ref` name from `RELAYHALL_KNOWLEDGE_SOURCE_CREDENTIALS`
(`KnowledgeChannelAuth.ts:64,80-104`); because `secrets/channel.secret` is a
byte copy of the DEV channel file, the ref name stays unchanged and no core
restart is needed.

Activation (only after S8 step 10 is green; every step is theirs or the root
sentinel's, none is this candidate's):

1. Read the current row: `GET /api/services/:id` → note `revision`,
   `knowledgeQueryEndpoint`, `knowledgeGetEndpoint`.
2. Owner-plane PATCH by the root sentinel with `If-Match: <revision>`:
   `knowledgeQueryEndpoint` = the current URL with port **8444** (same gateway
   host, same server certificate), `knowledgeGetEndpoint` likewise (or unset),
   `knowledgeCoreCredentialRef` unchanged. Takes effect on the next request.
3. **Within the snapshot lifetime (exp − iat = 60 s + 10 s leeway): the
   coordinator / root sentinel — the same actor that issued the PATCH — writes
   the NEW `revision` into `expectedServiceRevision` of
   `core-private/owner/lifecycle.json`** (root-owned file in the RelayBrain
   overlay: the exporter refuses a non-root-owned config,
   `KnowledgeLifecycleExporter.ts:117` @ 2aadd93; edit in place as root, keep
   owner and mode, no restart; the exporter picks it up on its next 15 s tick).
   The plugin-migration lane is informed, not tasked. Missing this window stops
   renewal, and BOTH consumers (legacy and PG) fall into durable denial when the
   last snapshot expires.
4. Verify: a new generation appears in `lifecycle-output/generation.json`; the
   PG singleton stays running (no exit 3); one authorized search through the
   core returns from the replica; the legacy source sees no more traffic.

Rollback (mirror, same window rule, same actor): the coordinator / root
sentinel PATCHes the two endpoints back with the current `If-Match`, then
updates `expectedServiceRevision` again as root within 60 s (+ 10 s leeway),
informing the plugin-migration lane; verify a new generation; then S10.
