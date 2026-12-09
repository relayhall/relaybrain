# relaybrain-digester: the container under a systemd unit (E1249)

Ruling E1249 (a): the digester runs as the drilled container image (`Dockerfile.digest`) under a systemd unit on the
shared VM, one instance per environment, with the Polish OCR pack in the image. This plan follows the shipped
container shape exactly (`deployment/digest/compose.digest.overlay.yml`, drilled by
`tests/test_digest_escape_drill_live.py` and `tests/test_digest_polish_ocr_live.py`); it does NOT use the host-process
unit (`deployment/digest/relaybrain-digest.service`), which was never run under systemd.

Placeholders are in angle brackets and are filled on the target only: `<env>` (`dev`, `prod`, ...), `<estate>` (the
environment's RelayBrain estate directory), `<checkout>` (the release checkout the image was built from),
`<image-id>` (the image id READ ON THE TARGET, section 5), `<caller-uid>` / `<caller-gid>` (the uid and gid the
caller units run as: the environment's `relaybrain-pg-source` and `relaybrain-pg-lifecycle` units, one uid for both,
read from the running units), `<release-sha>` (the reviewed commit both the image and the caller wheel are built
from). No value of any of them belongs in Git.

Facts this plan relies on, read on the target VM by the Dispatcher (1 Dec 2026): Docker is rootful with no
user-namespace remapping (security options apparmor, seccomp, cgroupns); its storage driver is classic overlay2 (no
containerd snapshotter); host uids 64100-64102 are unused; on DEV and PROD the callers are the pg-source and
pg-lifecycle units, both under one uid and gid, and no separate CAS owner uid exists.

## 1. What the unit runs, and what it may reach

- **Nothing on the network.** `--network none`: the digester has no interface but loopback. It does not reach the
  kf-broker, kf-rag, the vault, PostgreSQL or the core. It receives one read-only descriptor per request over a Unix
  socket and answers with text (docs/digester.md, docs/threat-notes.md). The kf-broker is reached only by the CALLER
  (the environment's ingest worker and API, through the governed broker with their own read credential, as today);
  nothing in this unit changes what the caller may reach.
- **One host path**: the socket directory `/run/relaybrain-digest-<env>` (root `0:0`, mode `0711`; the supervisor
  refuses any other owner or mode), bind-mounted at `/run/relaybrain-digest`. No estate, CAS, staging, configuration
  or credential path is mounted. `--ipc none`, `--read-only` root, three per-slot tmpfs (`/work/0..2`, 256 MiB each,
  `noexec,nosuid,nodev`, mode `0700`, owned by the slot uid).
- **Credentials: none in this unit.** The digester holds no credential and no key: the KF read credential and the
  Governor's relay credential stay with the caller's units, mounted read-only by path as now. The unit is still
  installed DISABLED (section 4) until the caller side is ready for it.

## 2. Users and privileges

- The supervisor runs as container root `0:0` with every capability dropped but `SETUID` and `SETGID`,
  `no-new-privileges`, `--init` (reaps orphaned worker children). It cannot read, signal or delete anything of a slot
  uid; the slot reaper does that as the slot. This is the DD-3 container shape, the one drilled; a non-root supervisor
  in a container cannot hold the two capabilities it needs (docs/installer.md, "a steering decision, 12 Nov").
- Each request runs in a FRESH worker under its slot's uid `64100 + slot` (`DIGEST_UID_BASE=64100`), no capability in
  any set (the worker refuses otherwise), its own tmpfs, `RLIMIT_AS` 512 MiB (probe) / 1.5 GiB (digest),
  `RLIMIT_NPROC` 32, `RLIMIT_FSIZE` 256 MiB.
- Docker on the target is rootful without user-namespace remapping, so the slot uids 64100-64102 are host uids too:
  no host account or file may use them (`getent passwd 64100 64101 64102` is empty; re-check before every first
  install). The main image's service uid 10001 is not used here.
- `RB_DIGEST_FORBIDDEN_UIDS=<caller-uid>`: the supervisor refuses to start when a slot uid or its own uid is one of
  them. The caller uid also owns the CAS files and credentials on this estate (no separate owner), so it is the one
  forbidden uid; should a separate CAS owner appear, it is appended (`<caller-uid>,<cas-owner-uid>`).
- The socket: the directory `/run/relaybrain-digest-<env>` stays `0:0` mode `0711` (the supervisor refuses any other
  owner or mode, so it cannot be given to `<caller-gid>`); the socket in it is `0666`. The caller units reach it by
  path (they need `AF_UNIX` and no `InaccessiblePaths=` over `/run`); the caller authenticates the supervisor by
  `SO_PEERCRED` = 0 before it passes a descriptor, and the supervisor refuses a slot uid as a peer.
- The caller's configuration names the socket and the supervisor's uid as the caller sees it:
  `"governor": {"digester": {"socket": "/run/relaybrain-digest-<env>/digest.sock", "uid": 0, "layout": "text"}}`
  (`layout: text`: weight-free pypdfium2, python-docx and Tesseract; this image carries no Docling weights). `uid` is
  `0` because Docker is rootful without user-namespace remapping (container root is host root); a remapped or
  rootless Docker would need the mapped uid here.

## 3. Resource limits (the VM is shared)

Docker runs the container in its OWN cgroup (a `docker-<id>.scope`), not in the unit's: `MemoryMax=`, `CPUQuota=`
and `TasksMax=` on the unit would bound only the `docker` client. The limits are therefore `docker run` flags:

| Flag | Value | Why |
|---|---|---|
| `--memory` / `--memory-swap` | `2688m` / `2688m` (no swap) | The drilled overlay's bound: one digest worker (1.5 GiB `RLIMIT_AS`) + two probe workers (512 MiB each) + 128 MiB supervisor. Lower would let a legitimate digest be OOM-killed as a whole container instead of failing one worker cleanly. The tmpfs pages are charged to the same cgroup, so the worst case is bounded by this number, never by the host. |
| `--cpus` | `1.5` | Tesseract is the only heavy step and runs one page at a time per digest; 1.5 CPUs lets the single digest slot run at full speed while a probe runs beside it. A 20-page scanned PDF stays far inside the 1800 s digest deadline (measure on DEV, section 6, step 7). |
| `--cpu-shares` | `256` | A quarter of the default weight: under contention the VM's interactive services win. |
| `--pids-limit` | `128` | The drilled bound: 3 slot uids x `RLIMIT_NPROC` 32, the supervisor's threads, one reaper per slot and init (113 at most, `tests/test_digester.py`). |
| `--ulimit nofile` | `1024:1024` | The supervisor's sockets; each worker sets its own `RLIMIT_NOFILE` 64. |
| slots | `RB_DIGEST_PROBE_SLOTS=2`, `RB_DIGEST_DIGEST_SLOTS=1` | Only one OCR digest at a time per environment; further digests queue (bound 4) and then answer `busy` (the ingest worker retries later). |

The Dispatcher accepted 1.5 CPUs and 2688 MiB without swap as the proposal (1 Dec 2026), measured against the VM's
free capacity and load; the owner sees these numbers in this plan before PROD.

## 4. The unit (template, one instance per environment)

`/etc/systemd/system/relaybrain-digester@.service`:

```ini
# relaybrain-digester@<env>: the DD-3 digester container under systemd (E1249). INSTALLED DISABLED; see
# deployment/digester/UNIT-PLAN.md. Settings mirror deployment/digest/compose.digest.overlay.yml one for one.
[Unit]
Description=RelayBrain document digester (%i), container shape
Requires=docker.service
After=docker.service
# refuse to start without the environment file (image id, forbidden uids)
ConditionPathExists=/etc/relaybrain-digester/%i.env

[Service]
Type=simple
EnvironmentFile=/etc/relaybrain-digester/%i.env
# a container of this name left by a crash; never any other container
ExecStartPre=-/usr/bin/docker rm -f relaybrain-digester-%i
ExecStartPre=/usr/bin/install -d -m 0711 -o 0 -g 0 /run/relaybrain-digest-%i
ExecStart=/usr/bin/docker run --rm --name relaybrain-digester-%i --pull never \
    --init --user 0:0 --network none --ipc none --read-only \
    --security-opt no-new-privileges:true --cap-drop ALL --cap-add SETUID --cap-add SETGID \
    --memory 2688m --memory-swap 2688m --cpus 1.5 --cpu-shares 256 --pids-limit 128 --ulimit nofile=1024:1024 \
    --env DIGEST_UID_BASE=64100 --env RB_DIGEST_PROBE_SLOTS=2 --env RB_DIGEST_DIGEST_SLOTS=1 \
    --env RB_DIGEST_OCR_LANGS=eng+pol --env RB_DIGEST_FORBIDDEN_UIDS=${RB_DIGEST_FORBIDDEN_UIDS} \
    --tmpfs /work/0:rw,noexec,nosuid,nodev,size=256m,mode=0700,uid=64100,gid=64100 \
    --tmpfs /work/1:rw,noexec,nosuid,nodev,size=256m,mode=0700,uid=64101,gid=64101 \
    --tmpfs /work/2:rw,noexec,nosuid,nodev,size=256m,mode=0700,uid=64102,gid=64102 \
    --mount type=bind,source=/run/relaybrain-digest-%i,target=/run/relaybrain-digest \
    --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
    ${RB_DIGEST_IMAGE_ID}
ExecStop=/usr/bin/docker stop --time 20 relaybrain-digester-%i
Restart=on-failure
RestartSec=10s
# 2 = the supervisor refused its configuration (a missing eng/pol pack, a forbidden uid, a bad socket directory);
# 125 = docker could not create the container (image id absent). Neither heals by restarting.
RestartPreventExitStatus=2 125
StartLimitIntervalSec=300
StartLimitBurst=5
TimeoutStartSec=120
TimeoutStopSec=40

[Install]
WantedBy=multi-user.target
```

`/etc/relaybrain-digester/<env>.env` (root `0600`; ids and uids only, no secret):

```sh
RB_DIGEST_IMAGE_ID=<image-id>
RB_DIGEST_FORBIDDEN_UIDS=<caller-uid>
```

Installed with `systemctl daemon-reload` and NOT enabled. It is started by hand for the read-back (section 6) and
enabled in the order of section 4a. There is no digest key and no credential to wait for: the digester stays
credential-less with `--network none`.

## 4a. What switches the callers on, and the enable order

Two caller-side settings hand documents to the digester; without them the unit runs and nothing uses it.

- **Probe at preview (the API, `relaybrain-pg-source`)**: `governor.digester` in the API configuration
  (`<estate>/config/api.json`), keys `socket`, `uid`, `layout` (`src/relaybrain/governor.py:153`, `DIGESTER_KEYS`).
  The file's top-level `governor` object is loaded at `src/relaybrain/foundation/postgres/deployment_config.py:411`
  and handed to the Governor (`src/relaybrain/runtime_pg_service.py:207`, `src/relaybrain/runtime_pg.py:242`); the
  block is read at `src/relaybrain/governor.py:766` (`dig_cfg = settings.get("digester")`), `socket` and `uid` at
  `:772-773`, `layout` at `:774`, and the client made at `:853` (`make_digester_probe`). Under the split
  (`governor.documents.store = "native"`) the older `governor.documents.digester_socket` / `digester_uid` keys are
  refused (`SPLIT_FORBIDDEN_DOC_KEYS`, `governor.py:149`). Value:
  `"digester": {"socket": "/run/relaybrain-digest-<env>/digest.sock", "uid": 0, "layout": "text"}`. Without it every
  binary type answers `media_type_unsupported` before the body is read (`governor.py:757-760`).
- **Digest after commit (the ingest worker, `relaybrain-pg-ingest`)**: the top-level `digester` object of the ingest
  worker's own configuration, keys `socket` and `uid`, both REQUIRED (`load_ingest_config`,
  `src/relaybrain/foundation/postgres/deployment_config.py:557` declares it required, `:568-570` reads it; used at
  `src/relaybrain/runtime_pg_ingest.py:45`). The same socket and `uid: 0`. Committed binary documents are digested
  only by this daemon (`relaybrain.runtime_pg_ingest:main`, `pyproject.toml:25`); it is neither pg-source nor
  pg-lifecycle.

Enable order, each step read back before the next:

1. **Caller wheel updated** (section 5a): the installed files' sha256 equal `<release-sha>`'s, the caller units
   active, binary types still `media_type_unsupported`.
2. **Digester unit up and healthy**: `systemctl start relaybrain-digester@<env>`; read back the journal `ready` line
   with `"retired": []`, the `docker inspect` line, the socket directory `0:0 711`, the TARGET image id = the
   build's config digest, and the fixture read-back (section 6 steps 3-5) exit 0 with `"verdict": {"ok": true,
   ...}`. Then `systemctl enable`.
3. **Ingest worker unit installed and started, healthy** (section 4b): `systemctl start relaybrain-pg-ingest@<env>`;
   read back as section 4b "Read-back". It digests nothing yet: the API still refuses binary documents, so no
   document-digest job exists.
4. **Caller keys set, callers restarted**: add `governor.digester` to `api.json`; restart pg-source. Read back: the
   unit active with no refusal in its journal; `GET /healthz` answers; the knowledge descriptor declares
   `write.document.digestion.layout = "text"`; a PNG preview on a personal target is probed (an answer with
   `pages`/`dimensions`, not `media_type_unsupported`).
5. **One document of each type digested end to end**: on a personal target, preview and commit one text-layer PDF,
   one DOCX, one image and one scanned Polish PDF (the committed fixtures serve); each reaches `digestion` = `done`
   and its derived text reads back, the Polish words with their diacritics; the ingest worker's journal shows one
   `done` outcome per document.

**Where each step runs.**

- **DEV: all five steps**, after fast CI is green on the release sha and the Verifier has reviewed this branch.
  Before step 3, the checks of section 4b "Before the first start".
- **PROD: nothing starts before the owner's DEV acceptance.** Not the caller wheel, not the digester, not the
  ingest worker. Her acceptance of the DEV run is the first item of the PROD checklist (section 7).
  - After that acceptance, PROD runs all five steps in the order above.
  - The ingest worker as new PROD infrastructure is approved by owner ruling E1256, "Yes, after DEV". It is
    satisfied by the same DEV acceptance, not before it.
  - Step 1 on PROD is a production release of the Guardian-bearing API: it restarts pg-source and pg-lifecycle. It
    follows the release chain's gates (snapshot, read-back, release Report) and has its own way back (section 5a).

## 4b. The ingest worker unit (`relaybrain-pg-ingest`)

Post-commit digestion runs in its own daemon, `relaybrain-pg-ingest` (`relaybrain.runtime_pg_ingest:main`,
`pyproject.toml:25`). It is neither pg-source nor pg-lifecycle. It claims this deployment's document-digest jobs,
passes each committed original to the digester and publishes the derived text. It also consumes the `notes/index`
outbox (`runtime_pg_ingest.py:61-66`). It runs from the estate venv as a host process, the same convention as the
pg-source unit (`deployment/dev-pg/relaybrain-pg-source.service`), not in a container.

**It holds one credential.** Unlike the digester, the ingest worker holds the `relaybrain_ingest` database login.
Its password is in a file, mode `0400`, owned by `<caller-uid>`, read by path and never logged. If that login does
not exist yet on an environment's database, creating it and its password is an owner credential act. It goes on the
owner's list and is never done by a lane or the dispatcher on its own.

**The user it runs as.** `<caller-uid>`:`<caller-gid>`, the uid of the other caller units. That uid owns the CAS
root it writes, and it is already the digester's forbidden uid. Its database login is the separate writer role
`relaybrain_ingest` (`deployment/target-roles/provision-store.sql:41`), never the API's or the lifecycle's login.

**What it connects to** (from the code):

| Connection | Where | Needed |
|---|---|---|
| PostgreSQL, TCP with TLS: `database.hostaddr`, port 5432 only, CA `database.sslrootcert_file`, as `login.user` with `login.password_file` | `runtime_pg_ingest.py:105` (`psycopg.connect(cfg.conninfo)`); fields `deployment_config.py:165-175` (`_database`, port pinned to 5432), `:185-188` (`_login`) | always |
| The digester's Unix socket `digester.socket`, peer checked as `digester.uid` | `runtime_pg_ingest.py:45` (`DigesterClient`), `deployment_config.py:568-570` | always |
| The CAS root `cas` (local files, read and write: originals read, derived and vector blobs written) | `runtime_pg_ingest.py:32` (`CasWriter(cfg.cas)`), `deployment_config.py:565-566` | when `cas` is set (this estate) |
| An S3 endpoint | `runtime_pg_ingest.py:28-31` (`S3CasBackend`), `deployment_config.py:301` | only with an `s3` block: not on this estate |
| The registered embedding endpoint, TLS | `runtime_pg_ingest.py:34-43` (`publication.Pipeline`, `embedder.tls_context`), `deployment_config.py:520-537` | only with an `embedding` block (section 9) |

It never reaches the kf-broker, kf-rag or the vault: neither `runtime_pg_ingest.py` nor `ingest.py` imports a
Knowledge Fabric driver or opens an HTTP client. The database is reached by `hostaddr`, so no DNS lookup is needed.

**Its configuration** `<estate>/config/ingest.json` (the installer's name, `installer.py:1621`). Root-owned, mode
`0640`, group `<caller-gid>`; it holds paths, never values. Loaded by `load_ingest_config`
(`deployment_config.py:556-574`):

- required: `schema_version`, `deployment {id, issuer, audience}`, `database {host, hostaddr, dbname,
  sslrootcert_file}`, `login {user, password_file}`, `digester {socket, uid}`;
- optional: `cas`, `s3`, `poll_seconds` (default 2), `documents` (`deployment_config.py:226`: `ocr`,
  `digest_timeout_seconds` 1800, `min_free_bytes`, ...), `embedding`.

On this estate:

```json
{"schema_version": 1,
 "deployment": {"id": "<deployment-id>", "issuer": "<issuer>", "audience": "<audience>"},
 "database": {"host": "<pg-host-name>", "hostaddr": "<pg-hostaddr>", "dbname": "<dbname>",
              "sslrootcert_file": "<estate>/config/pg-ca.pem"},
 "login": {"user": "relaybrain_ingest", "password_file": "<estate>/secrets/relaybrain_ingest.password"},
 "cas": "<cas-root>",
 "digester": {"socket": "/run/relaybrain-digest-<env>/digest.sock", "uid": 0},
 "documents": {"ocr": true}}
```

Copy `schema_version` and the `deployment` values from the running `api.json` of the same environment. The password
file is the one credential this unit holds: the `relaybrain_ingest` login's password, mode `0400`, owned by
`<caller-uid>`, read by path and never logged.

**Resource limits** (a host process, so the unit's own cgroup limits apply directly):

| Setting | Value | Why |
|---|---|---|
| `CPUQuota=` | `100%` | One loop, one document at a time (`runtime_pg_ingest.py:113-115`). OCR CPU is spent in the digester's container, not here. |
| `MemoryMax=` | `768M` | At most the derived text (bounded by the digester's 16 MiB wire cap), its chunks, and the note-indexing batch. The pg-source unit runs in 512M; this leaves headroom for the publication pipeline. Measure on DEV (step 5) and lower if the peak stays well under. |
| `MemorySwapMax=` | `0` | No swap, the same as the digester. |
| `TasksMax=` | `64` | A Python process with psycopg; it starts no children. |
| `CPUWeight=` | `25` | Yields to the VM's interactive services under contention, like the digester's `--cpu-shares 256`. |

**Share of the shared VM** (32 vCPU, 94 GiB RAM, about 57 GiB available, load average 7-9 when read):

| Unit | CPU worst case | Memory worst case |
|---|---|---|
| digester container | 1.5 vCPU | 2688 MiB |
| ingest worker | 1.0 vCPU | 768 MiB |
| **both together** | **2.5 vCPU** (7.8 % of 32; the load average would rise to about 9.5-11.5) | **3456 MiB = 3.4 GiB** (3.6 % of 94 GiB, about 6 % of the 57 GiB available) |

Both numbers are hard ceilings (cgroup quotas and memory limits), not estimates. Neither unit uses swap.

**The unit** `/etc/systemd/system/relaybrain-pg-ingest@.service`:

```ini
# relaybrain-pg-ingest@<env>: post-commit document digestion and note indexing (UNIT-PLAN.md section 4b).
# Installed DISABLED. On PROD not installed before the owner approves it as new infrastructure.
[Unit]
Description=RelayBrain ingest worker (%i): document digestion and note indexing
After=network-online.target relaybrain-digester@%i.service
Wants=network-online.target relaybrain-digester@%i.service

[Service]
Type=simple
User=<caller-uid>
Group=<caller-gid>
ExecStart=<estate>/venv/bin/relaybrain-pg-ingest --config <estate>/config/ingest.json
Restart=on-failure
RestartSec=10s
# 3 = refused configuration or CAS policy (runtime_pg_ingest.py:13, :95, :118); 4 = database connection lost
# (:14, :107, :122), which a restart heals.
RestartPreventExitStatus=3
KillSignal=SIGTERM
TimeoutStopSec=60s
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
ReadOnlyPaths=<estate>
ReadWritePaths=<cas-root>
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressDeny=any
IPAddressAllow=<pg-hostaddr>
# IPAddressAllow=<embedding-endpoint-address>    only with an `embedding` block (section 9)
CPUQuota=100%
CPUWeight=25
MemoryMax=768M
MemorySwapMax=0
TasksMax=64

[Install]
WantedBy=multi-user.target
```

`IPAddressDeny=any` with one allowed address limits the network to the database. The digester socket is a Unix
socket, outside IP filtering. `ProtectSystem=strict` leaves `/run` readable, so the socket can be reached.

**How it is stopped, and in-flight work.**

- On SIGTERM the loop finishes its current cycle and then exits 0 (`runtime_pg_ingest.py:100-102`, `:113-116`). A
  cycle digests up to 10 claimed jobs one after another, so a graceful stop can wait for in-flight digests.
  `TimeoutStopSec=60s` then kills it.
- A kill loses nothing that was committed. Each publish is one database transaction. A killed digest leaves its job
  `leased` until the lease runs out: the lease is `digest_timeout_seconds` = 1800 s (`ingest.py:543-545`). Then the
  job is claimed again with NO attempt counted (`jobs.py:40-50`; attempts rise only on a failure, `jobs.py:67-72`).
  So the document is delayed by up to 30 minutes, not failed.
- A CAS file written before the kill and never published stays unreferenced. `relaybrain cas reconcile` reports
  it, and only the governed `relaybrain cas reclaim` removes it (`ingest.py:16-21`).
- **Standard stop**: switch `governor.digester` off in `api.json` and restart pg-source, so no new binary document
  is committed. Wait until no document-digest job is `ready` or `leased` (read `rb_jobs.jobs` through the
  environment's SQL helper). Then `systemctl stop relaybrain-pg-ingest@<env>`.
- **Minimum**: stop it when no job is leased.
- Stopping the ingest worker never burns an attempt. Stopping the digester under a running ingest worker does
  (section 8).

**Before the first start** (DEV and PROD, before enable order step 3):

1. **Read the note-indexing backlog depth.** A new ingest worker drains all of it, 100 notes per pass
   (`NOTES_INDEX_CLAIM_LIMIT`, `ingest.py:941`). Note heads without keyword chunks are counted by the shape of
   `NOTES_UNINDEXED_SQL` (`ingest.py:948-959`) as a `count(*)` for this deployment. Add the `notes/index` jobs in
   state `ready` or `leased`. Read both through the environment's SQL helper.
   - If the count is large (thousands), plan the first start outside working hours and watch `CPUQuota` and the
     database load while it drains.
   - With an `embedding` block every note is also embedded, which costs the embedding endpoint, not this host.
2. **Confirm that no path is under a home directory.** `ProtectHome=yes` would hide it and the unit would fail
   closed. Run `realpath` on `<estate>`, the venv, `<cas-root>`, the password file and the CA file. None may start
   with `/home/`, `/root/` or `/run/user/`.

**Read-back** (enable order step 3, and after every restart):

1. `systemctl is-active relaybrain-pg-ingest@<env>` shows active. The journal has no `refused configuration`, `refused CAS
   policy`, `connection refused` or `lost database connection` line (`runtime_pg_ingest.py:95`, `:107`, `:118`, `:122`).
2. `systemctl show -p MemoryMax,TasksMax,CPUQuotaPerSecUSec,IPAddressDeny relaybrain-pg-ingest@<env>` shows the
   limits above.
3. `pg_stat_activity` (through the SQL helper) shows one session with `application_name = 'relaybrain-pg-ingest'`
   (`deployment_config.py:554`) as `relaybrain_ingest`.
4. Its note indexing works: after one note commit, the note's lexical chunks appear within one poll.
5. Its digestion is read back in enable order step 5.

## 4c. Watching for a silently dead digester

Three failures leave no alarm on their own:
- a retired slot keeps the process up and answers every digest `busy`;
- the retired list is read only at a read-back;
- a unit that hits its start limit is simply `failed`.

**Choice: a systemd timer.** It runs the existing status probe every 5 minutes and fails loudly. It needs no new
infrastructure: two unit files, the estate venv's own `relaybrain.digester.DigesterClient.status()` (the `status` op,
`src/relaybrain/digester.py:445-447`, answers `retired` and `slots`), and the journal.

`/etc/systemd/system/relaybrain-digester-check@.service`:

```ini
[Unit]
Description=RelayBrain digester health check (%i)

[Service]
Type=oneshot
User=<caller-uid>
Group=<caller-gid>
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
SyslogIdentifier=relaybrain-digester-check
# 1: the unit must be active (a unit `failed` at its start limit fails here)
ExecStart=/bin/systemctl is-active --quiet relaybrain-digester@%i
# 2: the supervisor answers `status` with no retired slot and all three slots
ExecStart=<estate>/venv/bin/python -I -c 'import json, sys; from relaybrain import digester as d; s = d.DigesterClient("/run/relaybrain-digest-%i/digest.sock", expected_supervisor_uid=0).status(timeout=10); bad = bool(s.get("retired")) or s.get("slots") != 3; print(("RELAYBRAIN-DIGESTER-UNHEALTHY %i " if bad else "relaybrain-digester ok %i ") + json.dumps(s)); sys.exit(1 if bad else 0)'
ExecStopPost=/bin/sh -c '[ "$$SERVICE_RESULT" = success ] || echo "RELAYBRAIN-DIGESTER-UNHEALTHY %i check=$$SERVICE_RESULT exit=$$EXIT_STATUS"'
```

The probe lines need the caller wheel of section 5a (the estate venv's `relaybrain.digester`). `ExecStopPost=` writes
the `UNHEALTHY` line for the failures that print none themselves: the unit not active, or the socket not answering.

`/etc/systemd/system/relaybrain-digester-check@.timer`:

```ini
[Unit]
Description=RelayBrain digester health check every 5 minutes (%i)

[Timer]
OnBootSec=5min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
```

**What it reports.**

- On success it writes one journal line: `relaybrain-digester ok <env> {"retired": [], "slots": 3, ...}`.
- On failure it writes one line starting `RELAYBRAIN-DIGESTER-UNHEALTHY <env>` and the check unit ends `failed`.
  The reason is one of:
  - the digester unit is not active (including `failed` at its start limit);
  - one or more slots are retired;
  - the slot count is wrong;
  - the socket did not answer.
- The check unit then shows in `systemctl --failed`.
- With the ingest worker installed (section 4b), add a third line,
  `ExecStart=/bin/systemctl is-active --quiet relaybrain-pg-ingest@%i`, so a dead ingest worker is reported too.

**Who reads it.** The dispatcher's daily census reads `systemctl --failed 'relaybrain-*'` and
`journalctl -t relaybrain-digester-check --since -1d | grep UNHEALTHY`. A retired slot clears only when the digester
restarts. The fix is `systemctl restart relaybrain-digester@<env>` and then the section 6 read-back.

**Enable.** The timer is enabled with the digester (enable order step 2) and disabled with it.

## 5. The image on the target

1. Build on the lane host only (E875/E1214): `docker build -f Dockerfile.digest -t relaybrain-digest:<sha8> .` from
   the reviewed commit; record `docker save` sha256 and the CONFIG digest from the tarball's `manifest.json`
   (`Config: blobs/sha256/<config digest>`).
2. Transfer the `docker save` tarball; check its sha256 on the target before loading.
3. `docker load -i <tarball>`, then ON THE TARGET:
   `docker image inspect --format '{{.Id}}' relaybrain-digest:<sha8>`. Image ids differ across Docker stores: the
   lane host's containerd-snapshotter store reports the MANIFEST digest, the target's classic overlay2 store reports
   the CONFIG digest. So the target id must equal `sha256:<config digest>` from step 1, never the id the lane host
   printed (for the image built at efef78ec the lane host printed `sha256:3fc4b377...` and the config digest was
   `sha256:0893550c...`; every build records its own pair). Write the TARGET's id into `<env>.env`.
4. Content check on the target: `docker run --rm --network none --entrypoint tesseract <image-id> --list-langs`
   lists `eng`, `osd`, `pol`.

## 5a. The caller needs a wheel update first

The digester is useless to a caller that cannot admit it. Deployed caller files compared with this branch (sha256,
first 16 hex digits, the same on DEV and PROD unless stated):

| File | Deployed | Matches | At `0ba0b71f` (split admission) and later |
|---|---|---|---|
| `relaybrain/digester.py` | `2b8efec06667a838` | `0ba0b71f^` (last changed at `ec61179`, 10 Nov) | `03328395...` at `0ba0b71f`, `281e88b4...` at `3807ff68`, `49bdda34...` at `efef78ec` |
| `relaybrain/digest_work.py` | `bd3794da8e6f7d2c` | every commit from `0ba0b71f^` to `efef78ec` (unchanged) | unchanged |
| `relaybrain/ingest.py` (PROD) | `2092d723d816844a` | every commit from `0ba0b71f^` to `efef78ec` (unchanged) | unchanged |
| `relaybrain/ingest.py` (DEV) | `32f8ba63cf3bfda6` | `8f5f5eb` (20 Nov): DEV runs an OLDER ingest worker than PROD | `2092d723...` |

The split-store admission of the digester (`governor.digester` under `governor.documents.store = "native"`) landed in
`0ba0b71f`, which changed `governor.py`, `digester.py` and `parsers.py` together. The deployed `digester.py` is the one
before it, so the deployed callers do NOT carry the admission: with a `governor.digester` block under the split they
refuse to start. (`governor.py` was not hashed on the target; reading it is part of the read-back below.) The deploy
therefore updates the caller first, as its own step:

0. **Keep the way back.** Before anything else, store the CURRENTLY installed wheel under a dated name:
   `<estate>/wheels/relaybrain-<version>-<deployed-sha8>-<yyyymmdd>.whl`. Record its sha256.
   - If the estate does not hold the wheel it was installed from, build that wheel on the lane host from the
     deployed sha first.
   - The deployed sha is the one whose `digester.py`, `ingest.py` and `governor.py` hashes match the installed files.
     Store it under the same dated name before the update.
   - Also record `pip freeze` of the estate venv.
1. Build the RelayBrain wheel from `<release-sha>` on the lane host (CI's `pip wheel --no-build-isolation --no-deps`);
   record its sha256. Transfer, check the sha256 on the target, take the environment's usual backup (and on PROD the
   hypervisor snapshot, E316), install into the estate venv with the same extras as today.
   - **Expected downtime.** pg-source (the API) and pg-lifecycle restart one after the other. The API is
     unavailable from its stop until `GET /healthz` answers again, expected well under a minute per unit; measure
     it on DEV and state the measured figure in the PROD release Report.
   - Lifecycle snapshot renewal pauses for the lifecycle restart (it renews about every 15 s).
2. Restart the caller units WITHOUT the section 4a caller keys. Behaviour is unchanged: binary types still answer
   `media_type_unsupported`.
3. Read-back: lifecycle renewal resumes. The core's lifecycle pin for this Service shows `lastRenewal` advancing:
   read it twice, at least 30 s apart, after the restart. The pg-lifecycle journal shows no refusal. Then
   `sha256sum` of the installed `relaybrain/governor.py`, `digester.py`, `parsers.py`, `ingest.py` and
   `digest_work.py` in the estate venv equals the same files at `<release-sha>` (at `efef78ec`: governor
   `e7e910759df41835`, digester `49bdda34e1cfaed2`, ingest `2092d723d816844a`, digest_work `bd3794da8e6f7d2c`;
   recompute for the actual release sha); the caller units active; health and one note search answer as before; one text
   document preview and commit still pass on a personal target. On DEV this also brings `ingest.py` level with PROD.
4. Only then the digester unit (section 6) and, after its read-back, the caller keys (section 4a).
5. **Way back** (any read-back above fails, or renewal does not resume):
   - `<estate>/venv/bin/pip install --no-deps --force-reinstall <estate>/wheels/<the dated previous wheel>`;
   - restart pg-source and pg-lifecycle;
   - read back the installed hashes against the previous sha (deployed `digester.py` = `2b8efec06667a838`), `GET
     /healthz`, and `lastRenewal` advancing, as in step 3.
   - Same downtime as the update. The caller keys of section 4a must not be set while the previous wheel is in
     place (it refuses `governor.digester` under the split).

## 6. DEV install and read-back

1. Caller wheel updated and read back (section 5a). Image on the target (section 5); `getent passwd 64100 64101
   64102` empty.
2. Install the unit file and `/etc/relaybrain-digester/dev.env`; `systemctl daemon-reload`; confirm
   `systemctl is-enabled relaybrain-digester@dev` says `disabled`.
3. `systemctl start relaybrain-digester@dev`. Health: `journalctl -u relaybrain-digester@dev` shows
   `{"digest": "ready", "slots": 3, "retired": []}`; `docker inspect -f '{{.HostConfig.NetworkMode}}
   {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Memory}} {{.HostConfig.PidsLimit}}' relaybrain-digester-dev` reads
   `none true 2818572288 128`; `stat -c '%u:%g %a' /run/relaybrain-digest-dev` reads `0:0 711`; `docker image
   inspect --format '{{.Id}}'` of the running container's image equals the CONFIG digest recorded at build (section 5
   step 3).
4. Fixture read-back through the real supervisor and workers, from a caller container of the same image as the
   caller uid (only the socket and the committed fixtures mounted):

   ```sh
   docker run --rm --network none --read-only --user <caller-uid>:<caller-gid> --entrypoint python \
     -v <checkout>/tests/support/digest_fixture_caller.py:/opt/c/caller.py:ro \
     -v <checkout>/tests/fixtures/digest:/fixtures:ro \
     -v /run/relaybrain-digest-dev:/run/relaybrain-digest \
     <image-id> -I /opt/c/caller.py
   ```

   Pass = exit 0 and `"verdict": {"ok": true, "failures": []}`: the text-layer PDF, the Polish DOCX, the English PNG
   and the scanned Polish PNG and PDF all come back, the Polish words with their diacritics, no slot retired.
5. Refusal check: `docker run --rm --network none --read-only --tmpfs /tmp --entrypoint sh <image-id> -c 'mkdir
   /tmp/td && cp /usr/share/tesseract-ocr/5/tessdata/eng.traineddata /tmp/td/ && TESSDATA_PREFIX=/tmp/td
   RB_DIGEST_FORBIDDEN_UIDS=1 relaybrain-digest'` prints `the Tesseract language pack is missing for: pol` and
   exits 2.
6. Continue with section 4a steps 2-4: `systemctl enable relaybrain-digester@dev`; the ingest worker installed
   and read back (section 4b); then `governor.digester` in `api.json`, pg-source restarted and read back.
7. Verifier condition, end to end on DEV: commit a scanned Polish PDF (the fixture `polish-scan.pdf` or a real
   synthetic scan) to a PERSONAL target through the document door (preview, commit), wait for the ingest worker to
   digest it, read the document's status (`digestion` = `done`) and its derived text: the Polish words with
   diacritics. Record the digest time from the ingest outcome.
8. Watch the VM: `docker stats --no-stream relaybrain-digester-dev` during step 7 (CPU at or under 150 %, memory
   well under 2688 MiB).

## 7. PROD first-time install: rehearsal, then the install (E473)

The first PROD install is rehearsed once on TST (or DEV) with the PROD procedure word for word, from the same tarball:

- [ ] **First: the owner's DEV acceptance recorded** (her words, an E-number). Nothing below starts before it.
- [ ] Caller wheel updated as a production release of the Guardian-bearing API (section 5a): previous wheel kept
      under its dated name, snapshot taken, installed file hashes equal `<release-sha>`, units active,
      `lastRenewal` advancing, binary types still `media_type_unsupported`.
- [ ] Tarball sha256 checked on the target; `docker load`; TARGET image id equals the build's CONFIG digest
      (section 5); `pol` listed.
- [ ] Slot uids free on the target; the PROD caller uid read from the running pg-source and pg-lifecycle units, not
      from notes.
- [ ] The ingest worker as new PROD infrastructure: approved by owner ruling E1256, "Yes, after DEV" (satisfied by
      the DEV acceptance above).
- [ ] The ingest worker's credential: the `relaybrain_ingest` login exists on the PROD database and its password
      file is in place (`0400`, `<caller-uid>`). If the login does not exist, creating it is an owner credential act
      and this checklist waits for it.
- [ ] Unit and `prod.env` installed; `daemon-reload`; `is-enabled` = `disabled`.
- [ ] Hypervisor snapshot of the VM taken before the first start (E316).
- [ ] `systemctl start`; health as section 6 step 3; fixture read-back as step 4 (exit 0, verdict ok); refusal check
      as step 5.
- [ ] Stop and start once (`systemctl stop`, `start`): the socket directory is recreated, `ready` with no retired
      slot.
- [ ] Before the ingest worker's first start: note-indexing backlog depth read, no path under a home directory
      (section 4b "Before the first start"); then installed and read back (section 4b).
- [ ] Health-check timer enabled (section 4c); one `relaybrain-digester ok prod` line read in the journal.
- [ ] Caller switched on (the `governor.digester` block, caller restarted), unit enabled.
- [ ] One personal scanned Polish PDF end to end as section 6 step 7, its derived text read back; `docker stats` read.
- [ ] Rollback timed: the caller keys of section 4a removed (`governor.digester`, the ingest worker's `digester`
      block; the ingest worker stopped if it was added for this), the callers restarted, then `systemctl disable
      --now` (binary types then answer `media_type_unsupported` again; committed documents keep their state). The
      caller wheel is not rolled back for a digester fault: without the keys it behaves as before.

`documents.accounts` stays personal-only on PROD until C2 (the post-commit derived-text scan gains the AWS key-id and
GitHub-token rules) has landed: the digester being up does not open binary documents beyond personal targets.

## 8. Stopping, and in-flight digests

- **Standard stop** (planned maintenance, any stop longer than a restart): switch the caller's digester setting off
  first (remove the `governor.digester` block, restart the caller units; new binary uploads then answer
  `media_type_unsupported`), wait until the document digest queue has drained (no `document-digest` job leased or
  pending), then `systemctl stop relaybrain-digester@<env>`. No attempt is burnt.
- **Minimum** (a quick restart, e.g. an image swap): stop only when the queue is idle at that moment; anything that
  arrives while it is down costs one attempt per try (below).
- `systemctl stop relaybrain-digester@<env>` runs `docker stop --time 20`: SIGTERM to init, the supervisor stops
  accepting and exits; anything still running after 20 s is killed with the container. `systemctl disable --now`
  also keeps it down across reboots.
- An in-flight digest is lost, never half-written: the caller's connection breaks, the ingest worker fails the lease
  and retries the document later (one attempt counted, `DOC_DIGEST_MAX_ATTEMPTS` = 3; a third failure ends it
  `absent:dead`). A probe in flight fails the preview, which the user repeats. While the unit is down every digest
  attempt fails the same way: that is why the standard stop switches the caller off first.
- No state survives the container: the tmpfs and the socket go with it.

## 9. Settled questions and what stays open

Settled by the Dispatcher's reads on the target (1 Dec 2026): Docker rootful without remapping (supervisor uid 0
seen by the caller; slot uids are host uids and are free); classic overlay2 (expect the CONFIG digest); callers are
pg-source and pg-lifecycle under one uid, which is the forbidden uid; 1.5 CPUs and 2688 MiB accepted as the
proposal; standard stop = caller off, drain, stop. Settled from the code: the deployed callers predate the split
admission (section 5a), so the caller wheel is updated first.

No digest key and no read credential: the digester stays credential-less with `--network none` (section 4a).

Settled by ruling: the ingest worker on PROD is approved by E1256, "Yes, after DEV".

Notes and leftovers:
- **Measure the two-language OCR cost on DEV.** `eng+pol` runs both models on every page. Record the seconds per
  page of the scanned Polish PDF and of an English scan, and the digester's peak CPU and memory (`docker stats`),
  against the 1.5 CPU limit and the 1800 s digest deadline.
- **Leftover: the `osd` pack is unpinned and not in the SBOM.** `tesseract-ocr-osd` arrives as a dependency of
  `tesseract-ocr` with no version pin in `Dockerfile.digest`, and it is missing from
  `deployment/digester/sbom.digest.json`. This predates the Polish pack. Pin it and add it to the SBOM in a later
  slice.

Open:
- Does the `relaybrain_ingest` login exist on each environment's database with a password (provision-store.sql)?
  If it does not, it is created with a new password file for `login.password_file`. That is a credential act for
  the owner's list, not for a lane.
- Does the environment's `api.json` carry an `embedder` block (Search by Meaning active)? If so, the ingest worker
  needs an `embedding` block (`model`, `secret_files`, `ca_file`; `deployment_config.py:520-537`) and one more
  `IPAddressAllow=` for the embedding endpoint. Without it, a deployment with a write target refuses to publish
  derived text (`EmbeddingNotConfigured`, `runtime_pg_ingest.py:21-24`).
- Whether pg-source allows `AF_UNIX` and sees `/run` unobstructed: its template does; read the installed unit on the
  target before enable order step 4.
