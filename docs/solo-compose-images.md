# Solo-Compose images, the entrypoint wrapper and readiness (D1 §3.6, slice D1-b)

The container profile (D1) runs RelayBrain as containers next to a RelayHall `docker compose` stack. This slice adds
the images, the PID 1 wrapper that does for a container what systemd does for the host units, readiness with reason
codes, and the reboot drill. The overlay compose file, the installer and `relaybrain doctor` are N6; the timing
harness is D1-c; the core's pinned trust is D1-d.

## Images

`deployment/solo-compose/Dockerfile`, two targets on one base, built locally from this pinned file until the images
are published at the RC (D1 C8, N8):

    docker build -f deployment/solo-compose/Dockerfile --target relaybrain-api -t relaybrain-api:<sha> .
    docker build -f deployment/solo-compose/Dockerfile --target relaybrain-lifecycle -t relaybrain-lifecycle:<sha> .

- Base `python:3.11-slim` pinned by digest (the same pin as the repository's `Dockerfile`); the Python set is the
  hash-pinned lock `requirements-ci.txt` plus the wheel of the commit. No configuration, key or secret is in an image.
- `relaybrain-api`: `relaybrain-container --boot-wait-config /run/relaybrain/config.json -- relaybrain-pg-source
  --config /run/relaybrain/config.json`. `relaybrain-lifecycle`: `relaybrain-container -- relaybrain-pg-lifecycle
  --config /run/relaybrain/config.json` (no clock evidence, so no boot wait and no clock socket, D1 §3.1).
- `USER 10001:10001` is only a non-root default: the compose service sets the core's PUID:PGID (`user:`),
  `cap_drop: [ALL]`, `read_only: true`, `pids_limit`, the mounts and `restart: on-failure` (N6 writes it).
- `HEALTHCHECK`: a Python one-liner reads `http://127.0.0.1:${RELAYBRAIN_LIVEZ_PORT:-8766}/livez` (the slim image has
  no curl); a 503 raises, so the container turns unhealthy. Compose only reports health; nothing restarts on it.
- The PostgreSQL service is not one of these images (pgvector by digest, DS §4). Its compose restart policy must be
  `unless-stopped`, not `on-failure`: a server stopped by a host shutdown exits 0, and Docker restarts an
  `on-failure` container after a daemon restart only when its recorded exit code is non-zero (checked by the reboot
  drill's `exit0-canary`).

## The wrapper, `relaybrain-container` (src/relaybrain/container.py)

| Program exit | Container | As systemd for the host units |
|---|---|---|
| 4 (clock evidence lost; lifecycle: server connection lost), 5 (not ready within ready_wait), 2, any other non-zero, a death by signal (128 + n) | the wrapper exits with that code; `restart: on-failure` restarts the container | `Restart=on-failure` |
| 3 (refused configuration or a verdict) | the wrapper does NOT exit; `/livez` answers `needs-operator`, the healthcheck turns unhealthy, nothing restarts | `RestartPreventExitStatus=3` |
| 0 without a stop request | the wrapper exits 0; not restarted | `Restart=on-failure` |
| any exit after SIGTERM, SIGINT or SIGQUIT | the program's code, or 128 + the signal when it exited 0; never parked | a stop |

The operator act for a parked container is `docker compose restart <service>` (today's `systemctl reset-failed` +
`start`). A stop exits non-zero on purpose: when the host shuts down, the Docker daemon stops its containers
without marking them manually stopped and applies the restart policy to the recorded exit code on its next start,
so an `on-failure` container that exited 0 would stay down after a reboot. `docker compose stop` marks a container
manually stopped, so it is not restarted whatever its code. A reboot therefore also un-parks a parked container, as
systemd starts an enabled unit fresh at boot.

- PID 1: the forwarded signals (SIGTERM, SIGINT, SIGQUIT, SIGHUP, SIGUSR1, SIGUSR2) and SIGCHLD are blocked in the
  wrapper and taken synchronously; each is sent on to the program, and every child that ends is reaped, the program
  and any orphan. The program starts with an empty signal mask and default dispositions. When the wrapper is not
  PID 1 (`init: true`, a test) it makes itself the child subreaper.
- `/livez` listens on 127.0.0.1 inside the container only (the address is not configurable; the port is
  `--livez-port`, default `RELAYBRAIN_LIVEZ_PORT` or 8766, and must differ from the API's `server.port`). GET
  `/livez` answers 200 `{"live":true,"state":"boot_wait"|"running"|"stopping"}`, 503
  `{"live":false,"state":"needs-operator"}` after exit 3, and 503 `{"live":false,"state":"stalled"}` when the
  wrapper's loop has not run for 10 s (the "supervisor loop alive" half of D1 §3.6: the wrapper is the container's
  supervisor). Nothing else is revealed; every other path or method is 404 with an empty body, and no access log is
  written. The API's own health stays `/healthz` (below).
- The boot wait (API image): before the program starts, the wrapper reads `clock.clockd.socket`, `clock.clockd.uid`
  and `database.hostaddr` from the API's configuration and asks relaybrain-clockd once per second until it answers
  a synchronized host observation: a `resolve` (the primary is running and labelled) and a `begin` whose host part,
  recomputed with the API client's own rules (`ClockdEvidence`), is synchronized; the exchange stops after `begin`.
  It logs the first not-yet reason, each change and a reminder every 60 s, and `/livez` answers `boot_wait`. An
  identity verdict of the resolve, a clockd block the client refuses or an offset clock domain of the container end
  the wait: the program meets the same verdict at its start and refuses it (exit 3, parked). A configuration without
  a clockd block, or one the wrapper cannot read, skips the wait. The wait is a scheduling gate, never evidence.
- Wrapper refusals: no program, a port outside 1..65535 or a port it cannot bind exit 2 (restarted, visible).

## Readiness with reason codes (foundation/postgres/readiness.py, `/healthz`)

`/healthz` stays channel-authenticated (the core does not call it; the installer and `relaybrain doctor` do) and is
the default-store conjunction (roles, schema, lifecycle checkpoint, CAS, clock), in this order: the process is not
closing; the clock evidence is current; the CAS directory is a directory (not a symbolic link) the process can read
and search; in one readiness transaction, the store answers as the configured login (`session_user` and
`current_user`) with pgvector at least 0.8.0, and the objects readiness reads exist and are granted; the lifecycle
checkpoint is initialized, undenied and unexpired; the check finished inside its 250 ms budget. 200 `{"ready":true}`,
else 503 `{"ready":false,"reason":<code>}` with a code from this closed set:

<!-- readiness-reasons -->
`awaiting-checkpoint`, `busy`, `cas`, `clock_evidence`, `closed`, `connection`, `denied`, `error`, `expired`,
`lock_timeout`, `no_deployment`, `not_initialized`, `pool_timeout`, `role`, `schema`, `slow`, `statement_timeout`,
`vector_extension`
<!-- /readiness-reasons -->

Transient ("not yet"): `lock_timeout`, `statement_timeout`, `pool_timeout`, `connection`, `slow`,
`clock_evidence`, `busy`. Verdicts: `cas`, `role` (another login, or SQLSTATE 42501), `schema` (SQLSTATE 42883,
42P01 or 3F000: a function, table or schema readiness reads is missing), `vector_extension`, `no_deployment`,
`not_initialized`, `denied`, `expired`, `closed`, `error`. At startup a verdict refuses at once (exit 3, parked) and a
transient is re-checked within `ready_wait` (then exit 5, restarted), as before (docs/pg-deployment.md), with one
exception, D1 amendment A2 (E611): start-up only, `awaiting-checkpoint` (below).

### A freshly started API waits for a fresh checkpoint (D1 amendment A2, E611)

At start-up only, an expired lifecycle checkpoint is not a verdict. The first check that finds it expired records
that observation's database time and the checkpoint's authority generation; from then on the start answers
`awaiting-checkpoint`, serves nothing (the server is not started) and is ready only on a checkpoint issued after the
start: a newer authority generation, unexpired, whose expiry minus the lifecycle contract's longest lifetime (60 s,
`exp - iat <= 60` in the verifier) is after the recorded time, which proves its `iat` is after it whatever its own
lifetime. It serves as soon as one arrives. If none arrives within the start-up window it parks exactly as before:
exit 3: one line `startup readiness: no checkpoint issued after this start within 180 s`, then the unchanged N3
line `refused to start: lifecycle/readiness prerequisite (expired)` (readback keys on it), `/livez` `needs-operator`.
The window counts from the first `awaiting-checkpoint` answer: a transient meanwhile (a held row, a lost connection)
neither resets it nor ends the start with exit 5. While waiting the start re-checks about once a second
(`AWAITING_RECHECK_PAUSE`), not every 50 ms. The window (A2-1 A) is 3 x the checkpoint lifetime, at least 60 s and at most
5 min: `startup_window(60) = 180 s` (runtime_pg_service.STARTUP_WINDOW_*). A checkpoint that is unexpired at the
first look is served as before. Once the API has served, N3 is unchanged: a later expiry answers `expired`, and a
lapse behaves as before. A transient answer after an `awaiting-checkpoint` one gets its own full `ready_wait`. A source
built without readiness answers `not_configured` (native.py). There is no `none`.

What `schema` does not cover: the restricted API login cannot read the migration ledger (`rb_migrations.applied`
is revoked from PUBLIC), so readiness does not compare the schema version with the registry; the installer and
`relaybrain doctor` run `relaybrain-pg-migrate verify` as the migration owner for that.

## The lifecycle singleton's connection exit (N12)

`relaybrain-pg-lifecycle` exits 4 when it stops because the server connection was lost or refused (SQLSTATE class
08, 57P01-57P03, or a libpq `OperationalError` without one, anywhere in the error's cause chain), and 3 for every
other stop as before. D1 §3.6 and gap 5 leave this reclassification to D1-b: without it a restart of the server, or
a singleton started before the server accepts connections (a host boot), parks the singleton until an operator acts,
under compose and under the host units alike. The restarted process takes the lease again. The login's
`CONNECTION LIMIT 1` refusing a second session at connect is a refused connection too (libpq reports it without a
SQLSTATE), so a second singleton process is now retried with the service manager's backoff instead of stopping; the
limit and the advisory lease still keep exactly one consumer, and a second session that does connect is refused by
the lease, a verdict (exit 3). The same refusal is what lets a restarted singleton ride out its old session that the
server has not dropped yet.

Not reclassified, and stated: a connect-time misconfiguration (a wrong password, a missing role or database, a
login set NOLOGIN) also reaches libpq as an OperationalError without a SQLSTATE, so it too exits 4 and is restarted
every `RestartSec` (5 s on the host units) or by compose's backoff, one line each time, instead of stopping with
exit 3. The fix is the configuration; the restarts end when it is right.

## The reboot drill (scripts/reboot_drill.py)

Root on a disposable rootful Docker host (the dispatcher's step, never a lane's): `arm` installs relaybrain-clockd
as an enabled unit and starts the compose project `rbreboot` (a labelled pgvector primary with a persistent volume
and `restart: unless-stopped`; an API-image container with the boot wait in front of a recording program; a parked
container; an `exit0-canary` whose program exits 0 on a stop) and records the state; the host (or only the Docker
daemon) is restarted; `verify` reads the state back and reports each property PASS or FAIL; `clean` removes
everything. What it proves: Docker restarts the wrapper's containers after the restart (and not the canary), the
wrapper logged "boot wait passed" before the program's start line (`boot_wait_logged_before_start`), `/livez` answers again, PID 1 forwarded the stop at
shutdown, and the parked container came back un-parked. The real API's readiness after a reboot (a fresh lifecycle
checkpoint, the store) is the N6 proof on a clean machine.

## Proofs

- tests/test_container_entrypoint.py (the mapping, /livez, forwarding, reaping, the boot wait against the synthetic
  clockd), tests/test_readiness_reasons.py, tests/test_lifecycle_connection_exit.py, and on real PostgreSQL
  tests/test_readiness_reasons_live.py.
- tests/test_container_images_live.py: the built images on a Docker engine (RB_TEST_CONTAINER_API_IMAGE and
  RB_TEST_CONTAINER_LIFECYCLE_IMAGE; rootless is enough): PID 1, each exit code, a parked container turning unhealthy,
  `docker stop` forwarded, orphans reaped, /livez unreachable from another container on the same network, the boot
  wait against a synthetic clockd in a sidecar container, and the real entrypoints parking on a refused configuration.
- scripts/container_mutation_proof.py: each new guard removed alone, its named tests red.
