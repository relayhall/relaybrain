# relaybrain install (default store N6; D1 §3, §4)

`relaybrain install` installs RelayBrain on one Linux host beside a running RelayHall `docker compose` stack
(profile `solo-compose`, the default) or as host systemd units beside one PostgreSQL container (profile
`host-units`, the as-built shape of DS §4.1). Every step is a subcommand; each one checks that the previous one
finished (`install-state.json` in the estate) and refuses with a named reason otherwise (exit status 3). Every
command below is parsed by the real parser in `tests/test_installer.py`, so this page cannot drift from the code.

## What the host needs (step 1)

- Linux with systemd, the installer run as root (it installs a systemd unit and gives files to the core's uid);
- exactly one active discipline daemon: `systemd-timesyncd.service`, or `chrony.service`/`chronyd.service` with
  `rtcsync` in its configuration; the kernel clock synchronized (`timedatectl show --property=NTPSynchronized`
  must answer `yes`; anything else refuses);
- rootful Docker Engine without `userns-remap` (not rootless, not Docker Desktop);
- `solo-compose`: the RelayHall stack running. The core's PUID:PGID is read from the main process of its backend
  container (`/proc/<pid>/status`), never assumed, and refused if that uid is a login account or runs a host process
  outside the RelayHall containers (clockd's own rule, `clockd.account_refusal`);
- `host-units`: a service account without a login shell (`--service-user`);
- RelayBrain installed in a venv owned by root and writable by no one else (`--venv`, default the running
  interpreter's prefix): clockd and the host units run from it.

```
sudo relaybrain install check --estate /var/lib/relaybrain
sudo relaybrain install check --estate /var/lib/relaybrain --profile host-units --service-user relaybrain
```

`check` changes nothing.

## Steps 2 and 3: helper, clockd, files, images, PostgreSQL, roles, migrations

`--source-dir` is required for every profile: the RelayBrain source tree of the release being installed. The
installer reads the deployment files it writes or runs from it (the PostgreSQL parameter files, the provisioning SQL
under `deployment/target-roles/`, the unit templates, the content directory preflight, `scripts/clock_probe.c`) and,
for `solo-compose`, builds the images from its Dockerfile. Nothing is copied into the package: the provisioning files
exist once, in the tree.

```
sudo relaybrain install init --estate /var/lib/relaybrain --source-dir /opt/src/relaybrain \
  --clock-probe /opt/release/clock_probe-linux-amd64 --clock-probe-sha256 <sha256-from-SHA256SUMS>
sudo relaybrain install init --estate /var/lib/relaybrain --source-dir /opt/src/relaybrain \
  --clock-probe /opt/release/clock_probe-linux-amd64 --clock-probe-sha256 <sha256-from-SHA256SUMS> \
  --accept-docker-group
```

`init` installs exactly once per estate and per store (owner ruling E823 Q6 d: the genesis custody record is
accepted only because the installer refuses when a chain may already exist). It refuses, before it changes
anything, when the estate holds `install-state.json` or a PostgreSQL data directory (`pgdata/`) that is not empty,
and after starting PostgreSQL it refuses to provision a store that already holds RelayBrain schemas. A re-run is
never a skip: to start over, use a new `--estate`, or `uninstall --purge` and then remove `install-state.json`. An
`init` that failed before PostgreSQL first started (no state saved, `pgdata/` still empty) may simply be run again.

What `init` does, in order:
1. the host check above;
2. the privilege grant (DS §9.1 step 2): the units of this profile that join the docker group (read from the unit
   templates: `relaybrain-clockd.service` on `solo-compose`, `relaybrain-pg-source.service` on `host-units`) are
   named with the uid and gid they run as, and the grant is shown as what it is, root-equivalent on this host. On
   `solo-compose` the same text names the system account `relaybrain-core` the installer would create for the core's
   uid (no login shell, no home, locked password; `uninstall --purge` removes it). `init` goes on only after `y` at
   the prompt or `--accept-docker-group`; without a terminal and without the flag, or with any other answer, it
   refuses before anything is written. The acceptance is recorded in the install state, and no unit that joins the
   docker group is ever installed without it;
3. the clock helper: copied to `<estate>/bin/clock_probe` (root-owned, 0755) only when its sha256 equals
   `--clock-probe-sha256`. The digest is mandatory and comes from the release, out of band. D1 §3.7 wants a signed
   release manifest verified by a publisher-trust rule; no such rule exists for RelayBrain artifacts yet, so the
   installer never takes the digest from the place the binary came from. One collection through the installed
   helper must yield a synchronized observation. `host-units` may omit `--clock-probe`: the helper is then built
   from the shipped `clock_probe.c` with `cc -static` (DS §9.1 step 1) and its digest pinned;
4. `solo-compose`: `clockd/clockd.json` and the unit `relaybrain-clockd.service` (the D1-a template, filled with the
   PUID, PGID, the venv's `relaybrain-clockd` and the configuration), installed in `/etc/systemd/system`, enabled and
   started; it must report `active`;
5. the estate: password files for the superuser and every login, the channel bearer slot, a PostgreSQL CA (its key
   stays in `pki/`, root-only, never mounted) and server certificate for `relaybrain-pg` and its static address,
   the parameter files, a one-line `passwd`, and `config/api.json` / `config/lifecycle.json`. Every file a container
   or unit reads is owned by PUID:PGID; secrets are 0600 and referenced by path only, and each container mounts only
   the secret files its own configuration names (`relaybrain-api`: `native.pw`, `channel.pw`, `channel.secret`;
   `relaybrain-lifecycle`: `lifecycle.pw`); a one-off migration or bootstrap run mounts `migration.pw` for that run
   only. Modes and owners are set through descriptors opened without following a link. Clock bounds, admission and
   renewal stay empty until the operator accepts measured values (no default number is written);
6. the content directory preflight of owner ruling E584 (`deployment/content-store/preflight_content_dir.py`),
   run as PUID:PGID: pipeline, catch-up and erasure resolve to `<estate>/cas`;
7. images: the PostgreSQL + pgvector and gateway images pulled by repository digest; `relaybrain-api`,
   `relaybrain-lifecycle` and `relaybrain-ingest` built from `--source-dir` (`deployment/solo-compose/Dockerfile`, one
   stage each) and `relaybrain-digest` from its own `Dockerfile.digest`; air-gapped, all six loaded from the bundle
   instead;
8. the overlay `docker-compose.relaybrain.yml` (same compose project as the core), then `relaybrain-pg` started and
   waited for;
9. roles and migrations, exactly as `docs/migration-runner.md` "Roles past migration 8" orders them:
   `provision-vector.sql`, the migration owner, `relaybrain-pg-migrate upgrade --target 8`, `provision.sql`,
   `relaybrain-pg-migrate upgrade`, the nine store provisioning files (the last two: `provision-documents.sql` of 0022,
   then `provision-documents-ingest.sql` of 0023), the login passwords, `canary.sql`, and
   `relaybrain-pg-migrate verify`. SQL goes to `psql` on stdin inside the PostgreSQL container; the superuser
   password is read there from the mounted secret and never appears in an argument.

`host-units` adds `--service-user`, `--snapshot-dir` (the directory the core's exporter writes) and, optionally,
the primary's identity. The identity in `config/api.json` is always the running container's (`docker inspect`:
container id, network id, address); a value given on the command line must equal it:

```
sudo relaybrain install init --estate /var/lib/relaybrain --profile host-units --source-dir /opt/src/relaybrain \
  --service-user relaybrain \
  --snapshot-dir /var/lib/relayhall-lifecycle --primary-address 172.28.0.10
```

## Step 4: clock soak

```
sudo relaybrain install soak-clock --estate /var/lib/relaybrain
```

On `solo-compose` the installer first reads, on the host and as root, the active discipline daemon (`systemctl show`)
and its maximum poll interval from that daemon's own configuration (`timing_harness.detect_daemon_max_poll`), and
refuses if it is not the daemon `init` checked. It then runs `relaybrain-timing-harness clock --accept` in a one-off
`relaybrain-api` container of the compose project (`docker compose run --rm --no-deps`), with that daemon and interval
passed in as `--daemon-unit` and `--daemon-max-poll-seconds`: relaybrain-clockd answers only processes inside the
compose project's containers (D1 §3.1; a host process of the core's uid makes it refuse every resolve), and its
socket is mounted into `relaybrain-api` only. The harness samples through that socket under load for at least
`max(20 min, 2 x the maximum poll interval)` (4096 s, about 68 minutes, with systemd-timesyncd's default 2048 s),
shows the computed bounds, and writes them to `config/api.json` only when you type `yes`; the step then checks they
were written. `--duration` asks for a longer soak. On `host-units` the harness runs on the host from the venv as
PUID:PGID (no clockd there).

## Step 5: register

```
sudo relaybrain install register --estate /var/lib/relaybrain
```

Generates the channel bearer (0600, never printed) and the gateway's self-signed certificate (two years; its SAN is
the endpoint host, `relaybrain-gateway` unless `--endpoint-host` names another), starts `relaybrain-gateway`
(exactly `/knowledge/search`, `/knowledge/get` and `/healthz`; everything else 404) and writes
`registration-bundle.json` in format `rh.knowledge-source.registration/2` with the certificate PEM. Upload it on
Settings > Services and confirm the printed fingerprint. `register` also prints `allowedNetworks`: on
`solo-compose`, the IPv4 subnet of the core's compose network (read with `docker network inspect`), on which the
gateway has its address. Enter it as the Service's allowed networks: the core dials a private address only inside
them, and an empty list admits public addresses only. A subnet the core could never allow (loopback, link-local,
public) refuses the step. Then, on the core, as one root act: place the bearer in
`RELAYHALL_KNOWLEDGE_SOURCE_CREDENTIALS` under the reference the Service row records, run
`sudo ./setup.sh --with-knowledge-exporter --service <Service id>`, restart the core once, and download the return
bundle.

## Step 6: return bundle

```
sudo relaybrain install apply-return --estate /var/lib/relaybrain --bundle /root/return-bundle.json
```

Validates `rh.knowledge-source.return/1` (Service id = audience, the certificate this installer issued, Ed25519
public keys only, a lifecycle key present), reads the core exporter's current snapshot from the
`relayhall-lifecycle` volume (`--lifecycle-volume`) and verifies it with that lifecycle key, issuer and audience.
The snapshot gives the `source_config_version` the lifecycle configuration must name and its lifetime
(`exp - iat`). Every check runs before anything is saved (owner ruling E823 Q6 d): a read-only check of the store
refuses when it holds any deployment, chain head or login binding other than this install's own (another deployment
or chain, this chain with another genesis manifest, a login bound to another deployment or config); then the owner
bootstrap runs as the migration owner (`lifecycle.bootstrap` and the audit chain's genesis over the genesis
manifest), and refuses on its own, never skips, in the same cases (only a resumed run with exactly this deployment,
chain, issuer, audience and manifest finds its rows and writes nothing again); then `bind-logins.sql` binds the
logins to this deployment with that config version and lifetime. Only after all of them succeeded are the public
keys, both configurations, `genesis-manifest.json` and the install state written; the overlay gains the lifecycle
volume.

## Step 6a: lifecycle soak and start

```
sudo relaybrain install soak-lifecycle --estate /var/lib/relaybrain
```

Runs `relaybrain-timing-harness lifecycle --accept` inside the lifecycle image as PUID:PGID (the real exporter,
volume and loader path, at least 20 minutes). The lifecycle login has `CONNECTION LIMIT 1`
(`deployment/target-roles/provision.sql`), and the soak holds exactly that one session, the consumer's; its load
runs as the API's native login (idle until `relaybrain-api` starts after this step), whose password file is mounted
into this one run only. The accepted minimum lifetime must equal the bound one, or the step
refuses and names the login rotation. Then `relaybrain-lifecycle` starts; the installer waits (at most 300 s) until
the checkpoint is initialized, undenied and unexpired; then `relaybrain-api` starts. `host-units` installs and
starts `relaybrain-pg-lifecycle.service`, waits the same way, then `relaybrain-pg-source.service`.

## Step 7: verify

```
sudo relaybrain install verify --estate /var/lib/relaybrain
```

Dials `/healthz` through the gateway, trusting exactly the registered certificate with hostname verification, with
the channel bearer, and prints the HTTP status and the readiness body (a not-ready body names its reason). Right after
`soak-lifecycle` restarts the stack, `relaybrain-api` may still be binding its port and the gateway answers 502 for a
few seconds, so verify re-dials `/healthz` once a second for at most 30 s (a refused connection counts as not ready
until the last attempt, which reports it) and prints the attempt count when it needed more than one. Exit 0
only when ready. **The smoke search is reported as not run**: `/knowledge/search` needs a caller assertion signed by
the core's assertion key, which the installer never holds. Run one search from RelayHall on this Service to
finish DS §9.1 step 6.

`init` starts the API's driver list as `[{"type": "lexical"}, {"type": "keyword-only"}]` until `embedder` is
activated. Running `relaybrain install embedder` (default `bge-m3-Q8_0.gguf` pin) activates end-to-end Search by
Meaning; passing `--keyword-only` keeps or restores the lexical-only driver list so keyword search runs and every
search answers `retrieval.status: "partial"` with `fallback: {"mode": "keyword", "reason": "embedder_disabled"}`.

`config/api.json` reaches `relaybrain-api` as a single-file bind mount and the installer replaces it atomically (a
new inode), which a running container never sees. So once `soak-lifecycle` has started the API, every step that
writes `config/api.json` (`embedder`, `digester`) recreates it afterwards: `solo-compose` runs
`docker compose up --detach --no-deps --force-recreate relaybrain-api` (and recreates `relaybrain-ingest` when
`embedder` updates `config/ingest.json`, after starting `relaybrain-embedder` or `relaybrain-digest` when the step
adds one), `host-units` runs `systemctl try-restart relaybrain-pg-source.service`.
Before `soak-lifecycle`, and in the post-restore denied posture, nothing is recreated.

## Embedder and Search by Meaning (DS §9.1 step 5)

```
sudo relaybrain install embedder --estate /var/lib/relaybrain --download
sudo relaybrain install embedder --estate /var/lib/relaybrain --weights /media/bge-m3-Q8_0.gguf
sudo relaybrain install embedder --estate /var/lib/relaybrain --pin /root/runtime-pin.json --weights /media/w.gguf --parity-report /root/parity.json
sudo relaybrain install embedder --estate /var/lib/relaybrain --keyword-only
```

When `--pin` is omitted, `relaybrain install embedder` uses the built-in default `bge-m3-Q8_0.gguf` pin
(`foundation/embedding_models.py`: 1024 dimensions, `cls` pooling, MIT). A local `--weights` file is accepted only
when its size and sha256 match the pin; `--download` shows the size, source, digest and licence terms with their
links and proceeds only on a typed `yes` (or `--accept-licence`), recording the acceptance in the install state.
The weights and `pin.json` land in `<estate>/models/`.

With the default pin (or an explicit `--pin` accompanied by a verified `--parity-report`), the installer:

1. Generates internal TLS credentials (`public/embedder-ca.pem`, `tls/embedder.pem`, `tls/embedder-key.pem`) and a
   Bearer token (`secrets/embedder.pw`).
2. Starts `relaybrain-embedder` (`llama-server --pooling cls` over TLS + Bearer) in `solo-compose`.
3. Verifies `/v1/embeddings` over TLS + Bearer, registers the provider in `rb_provider.configs`, and creates and
   activates the vector generation and partial HNSW index (`activate-embedder`).
4. Updates `config/api.json` and `config/ingest.json` and recreates `relaybrain-api` and `relaybrain-ingest`
   (`solo-compose`) or restarts `relaybrain-pg-source.service` (`host-units`), enabling end-to-end Search by Meaning
   for both document chunks and notes.

Passing `--keyword-only` disables embedding in `config/api.json` and `config/ingest.json` and keeps/restores
lexical-only search with explicit `retrieval.status: "partial"` (`reason: "embedder_disabled"`) fallback metadata.

Hardware selection uses `--accelerator {cpu,cuda,remote-api}` (`cpu` default) on both `solo-compose` and `host-units`,
with optional `--embedder-port` (default `8081`), `--threads` (default `8`), `--gpu-device`, `--gpu-layers`,
`--embedder-image`, and `--start-period-seconds` (`cuda` templates NVIDIA device reservations/runtime; `remote-api`
points at an external TLS + Bearer endpoint). On `host-units` the step also renders the embedder's host unit into
`<estate>/units/relaybrain-embedder.service` (`docker run` with `--pull never` as the estate's PUID:PGID, published
on `127.0.0.1:<port>` with the estate's TLS files and Bearer key mounted read-only); installing and enabling that unit
is the operator's act.

### A hand-built host-units estate (`--adopt`)

An estate that was built by hand rather than by `init` has no `install-state.json`, so the step above refuses it.
`--adopt` runs the same embedder step on such an estate:

```
sudo relaybrain install embedder --estate /srv/relaybrain/estate --download --adopt --api-unit relaybrain-pg-source.service --ingest-unit relaybrain-pg-ingest.service --embedder-unit relaybrain-embedder.service --venv /srv/relaybrain/venv
```

It reads every fact it needs from the estate and verifies it first, refusing by name on anything it cannot verify:
`config/api.json` and the ingest configuration (`--ingest-config`, relative to the estate, default
`config/ingest.json`) must be regular files reached through no symbolic link, writable by their owner only and owned by
one non-root account (that account becomes the PUID:PGID of every file the step writes); both must be schema 1, name
the same deployment id and the same content store, and carry a database block; the drivers must be `lexical` (exactly
one), `vector`, `keyword-only` or `kf` entries; no other embedder may already be configured. `--venv` must be the
root-owned venv the units run from. An estate that has `install-state.json`, or is held by a restore, is refused.

An adoption only turns the pinned embedder on: `--keyword-only` and a pin without a passing parity check are refused
before any configuration changes. In order, it writes the weights, `pin.json`, the TLS files and the Bearer key,
renders the unit, restarts `--embedder-unit` (when given; otherwise the embedder must already serve on `127.0.0.1:8081`
with these files), activates the vector generation through the venv as the estate's owner against the named ingest
configuration, keeps `config/api.json` and the ingest configuration as they were beside them
(`*.pre-embedder`, written once: the way back), and only then writes `embedder` and `drivers` in `config/api.json` and
`embedding` in the ingest configuration, and restarts `--api-unit` and `--ingest-unit`. Nothing else in either file is
rewritten: the database, logins, governor and `kf` blocks stay as they are, and the vector driver goes in **beside** the
existing drivers (`[lexical, kf]` becomes `[lexical, vector, kf]`). The adopted facts are recorded in
`<estate>/embedder-adoption.json`; `install-state.json` is never written, so no other installer step runs on the
estate. A re-run is idempotent. To go back, restore the two `*.pre-embedder` files and restart the two units (the
vector generation stays in the store, unused).

## Doctor and uninstall

```
sudo relaybrain install doctor --estate /var/lib/relaybrain
sudo relaybrain install doctor --estate /var/lib/relaybrain --budgets
sudo relaybrain install uninstall --estate /var/lib/relaybrain
sudo relaybrain install uninstall --estate /var/lib/relaybrain --purge
```

`doctor` reports a PUID change of the core backend, the content directory preflight, the certificate's remaining
days (replace it within 30 days of `notAfter`: stage a pair, approve "Replace endpoint certificate" on the core,
reload the gateway), readiness, and with `--budgets` re-measures and reports drift from the accepted budgets
(`relaybrain-timing-harness doctor`). It never rewrites a configuration. `uninstall` stops and removes the
containers (and disables clockd or the host units) and keeps the data; `--purge` lists what it deletes and asks for
the word `purge`; it also removes the system account `relaybrain-core` if, and only if, `init` created it.

## Air-gapped install

```
sudo relaybrain install init --estate /var/lib/relaybrain --air-gapped --bundle-dir /media/relaybrain-assets \
  --source-dir /media/relaybrain-assets/source \
  --clock-probe-sha256 <release-sha256>
```

The bundle directory holds `manifest.json` (`relaybrain-airgap-bundle/1`: architecture and every file's sha256),
`bin/clock_probe` and `images/{relaybrain-api,relaybrain-lifecycle,pgvector,gateway}.tar` (`docker save` output).
The source tree comes with the bundle (`--source-dir`). Every listed path must be a clean relative path to a regular file reached through no symbolic link, and every digest
must match. The manifest is not signed, so it pins nothing on its own: the helper's digest still comes out of band.
Nothing is pulled; the images are loaded and must resolve under their pinned digests, which on Docker keeps a loaded
image's repository digest only with the containerd image store (the classic store refuses here).

## Not covered

- The signed release manifest and its publisher trust (D1 §3.7): no such mechanism exists for RelayBrain yet. The
  helper itself is built by CI (the `clock-probe` job: a static `clock_probe-linux-amd64`, its sha256 in the job log
  and in `SHA256SUMS` in the run's artifact `clock-probe`).
- The smoke search (needs the core's assertion key).
- Helm deployment (deprecated/unsupported) and Code Map (post-RC).
- The core side of registration (Services page, `setup.sh --with-knowledge-exporter`, the pinned dial): core D1-d.

## Digester weights and Solo-Compose document services (DD-8)

`solo-compose` mounts the named volume `relaybrain-data` at `/var/lib/relaybrain` (`cas/` and `staging/` on one
filesystem owned by `PUID:PGID`, mode `0700`) in `relaybrain-api` and `relaybrain-ingest` only. `relaybrain-digest`
is exactly the service of `deployment/digest/compose.digest.overlay.yml` (DD-3): the supervisor runs as `0:0` with every
capability dropped but `SETUID` and `SETGID`, `no-new-privileges`, a read-only root, `network_mode: none`, `ipc: none`,
`init`, and mounts only `relaybrain-digest-sock` at `/run/relaybrain-digest` (never `relaybrain-data`, `secrets/`, or
`config/`); each of its three worker slots runs under its own uid `64100 + slot` with its own `/work/<slot>` tmpfs, mode
`0700`. The ingest worker's configuration expects the supervisor's uid (`digester.uid` = `0`) on the socket before it
passes a descriptor. Design 7.3 gives the supervisor only those two capabilities and leaves its uid open; a container
holds them only as uid 0, so the uid follows the DD-3 container shape (a steering decision, 12 Nov).

A fresh named volume is root-owned `0755`. Before PostgreSQL starts, init runs one root `relaybrain-api` container
that holds `CAP_CHOWN` only and mounts both volumes (`python -I -m relaybrain.installer prepare-volumes --owner
PUID:PGID`): `cas/`, `staging/` and the volume root become `PUID:PGID` `0700`, and `relaybrain-digest-sock` becomes
the supervisor's `0:0` `0711` (the supervisor refuses any other socket directory). Owner and mode are set through descriptors
opened without following a link.

Choose either the weight-free parser + Tesseract OCR path or pinned Docling layout weights:

```
sudo relaybrain install digester --estate /var/lib/relaybrain --weight-free
sudo relaybrain install digester --estate /var/lib/relaybrain --pin /etc/relaybrain/digester-pin.json --download
```

## Backup and restore (N9)

Both commands act on the CAS the services read: on `solo-compose` the `cas/` directory inside the `relaybrain-data`
volume (`docker volume inspect` names its mountpoint on the host; the installer runs as root), on `host-units`
`<estate>/cas`. Restore gives every CAS directory and file, and an empty `staging/`, the service's `PUID:PGID`
(directories `0700`, files `0400`) through descriptors opened without following a link.

Write a matched backup set (`db.dump` custom archive, WAL LSN, `cas-manifest.json` of committed `rb_content.objects` digests, and sharded CAS files; `staging/` is never included):

```sh
sudo relaybrain install backup --estate /var/lib/relaybrain --backup-dir /var/backups/relaybrain-20261110
```

Verify a matched backup set before touching live state, fence the deployment in **denied** posture (`restore-deny.lock` + stopped services + `rb_authority.deployments.denied = true`), restore PostgreSQL and sharded CAS, and run post-restore CAS reconciliation and integrity scrub (optional `--pg-conninfo` and `--cas-dir` override target locations; `--resume` runs `resume` inline once reconciliation passes):

```sh
sudo relaybrain install restore --estate /var/lib/relaybrain --backup-dir /var/backups/relaybrain-20261110
```

Once a fresh lifecycle snapshot is available and post-restore CAS reconciliation is clean (`reconcile_clean: true` in `restore-receipt.json`), lift the denied posture and start the document, lifecycle, gateway, and API services:

```sh
sudo relaybrain install resume --estate /var/lib/relaybrain
```

## CodeMap extension (`--with-codemap`, RM-6)

The CodeMap extension is **off by default**. Enable it during `init` or idempotently post-init with `codemap-enable` (`--codemap-source-dir` points to the `relaybrain-codemap` source tree; `--codemap-allowed-hosts` and `--codemap-image-tag` configure remote hosts/image tags, and `host-units` also accepts `--codemap-qdrant-url` to point at an external Qdrant instance):

```sh
sudo relaybrain install init --estate /var/lib/relaybrain --source-dir /opt/src/relaybrain \
  --clock-probe /opt/release/clock_probe-linux-amd64 --clock-probe-sha256 <sha256-from-SHA256SUMS> \
  --with-codemap --codemap-source-dir /opt/src/relaybrain-codemap
sudo relaybrain install codemap-enable --estate /var/lib/relaybrain --codemap-source-dir /opt/src/relaybrain-codemap
```

Manage sealed forge credentials (`0700` directory, `0400` regular non-symlink files, never passed on argv or printed to stdout; names match `^forge/[a-z0-9][a-z0-9._-]{0,62}$`):

```sh
sudo relaybrain install codemap credential add --estate /var/lib/relaybrain --name forge/estate-1 --from-file /run/secrets/forge-1.token
sudo relaybrain install codemap credential list --estate /var/lib/relaybrain
sudo relaybrain install codemap credential remove --estate /var/lib/relaybrain --name forge/estate-1
```
