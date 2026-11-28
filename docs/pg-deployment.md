# PostgreSQL deployment packaging (candidate, unqualified)

Branch codex/runtime-supervision on a4909c8f034c3f1f743746d5c20481df74ec7114.
This document describes what the packaged entrypoints do and what remains open.
Nothing here has been executed against a database by this candidate; no DEV,
TST or production deployment exists or is implied. "Packaged" means importable,
unit-tested with fakes and wheel-buildable; it does not mean qualified.

## Process topology

| Process | Entrypoint | Connections | Count |
|---|---|---|---|
| Native API replica | `relaybrain-pg-source --config <api.json>` | 8 content (relaybrain_native) + 2 pinned channel (relaybrain_channel) + 1 dedicated association connection (relaybrain_native, clock supervisor) | per replica |
| Lifecycle singleton | `relaybrain-pg-lifecycle --config <lifecycle.json>` | 1 dedicated connection (relaybrain_lifecycle) holding the session advisory lease | exactly one per deployment |
| Migration | operator-run, migration owner | 1 | never concurrent with runtime |

`Resources.required` = replicas*(8 content + 2 channel + 1 association) + 1
singleton + 1 migration + 8 reserve: 21 at one replica, 32 at two (the default
`database_budget` 32 admits one replica with the full reserve; two replicas
need `database_budget` >= 32). The association connection ported from the
isolated harness (probe.py 187) is counted per replica, never against the
reserve; `validate()` refuses any topology whose total exceeds the budget.

The API never constructs a lifecycle consumer. The singleton never serves HTTP.

## Configuration schema

Both files are private JSON, at most 64 KiB, `schema_version` 1, strict keys
(unknown keys refuse), duplicate keys refuse. Any key named `password`,
`secret`, `channel_secret`, `token`, `private_key`, `public_key(s)`, `key(s)`,
`ready`, `control_db`, `sqlite`, `synthetic_fixture` or `sslkey` anywhere in the
document refuses the whole file: secrets are file paths, readiness is never a
setting, there is no SQLite fallback. Loader: `relaybrain.foundation.postgres.deployment_config`.

### API (`load_api_config`)

```json
{
  "schema_version": 1,
  "deployment": {"id": "<uuid>", "issuer": "<str>", "audience": "<str>", "chain": "<uuid>"},
  "database": {"host": "<TLS name>", "hostaddr": "<primary address>", "port": 5432,
               "dbname": "<name>", "sslrootcert_file": "/run/relaybrain/ca.pem", "connect_timeout": 3},
  "logins": {"native":  {"user": "relaybrain_native",  "password_file": "/run/secrets/native.pw"},
             "channel": {"user": "relaybrain_channel", "password_file": "/run/secrets/channel.pw"}},
  "channel_secret_file": "/run/secrets/channel.secret",
  "public_key_files": {"<kid>": "/run/relaybrain/keys/<kid>.pem"},
  "cas": "/srv/relaybrain/cas",
  "categories": ["relaybrain:note"],
  "resources": {"replicas": 1, "database_budget": 32},
  "clock": {"helper": "/usr/local/lib/relaybrain/clock-probe", "helper_sha256": "<64 hex>",
            "bounds": {"primary_uncertainty_ns": 0, "verifier_uncertainty_ns": 0, "rate_ppm": 0,
                       "margin_ns": 0, "guard_age_ns": 0},
            "primary": {"container_id": "<64 hex>", "network_id": "<64 hex>", "address": "<primary address>",
                        "postmaster_start": "<optional exact pg_postmaster_start_time text>"}},
  "server": {"host": "127.0.0.1", "port": 8765},
  "startup_timeout": 5,
  "ready_wait": 3
}
```

In the Solo-Compose profile `clock` takes the clockd form instead (docs/clockd.md):
`"clock": {"clockd": {"socket": "/run/relaybrain-clockd/clockd.sock", "uid": <clockd uid>}, "bounds": {...}}`,
with no `helper`, `helper_sha256` or `primary`; the two forms never mix and `uid` is never 0. The primary is then
resolved through clockd once per process and its address must equal `database.hostaddr`.

Rules: `port` must be 5432 (local_primary contract); `clock.primary.address`
must equal `database.hostaddr`; native and channel users must differ; `bounds`
values are shown as zero placeholders only — actual ClockBounds are the
separately accepted budgets computed by Part 1 of `relaybrain-timing-harness`
(docs/timing-harness.md), never synthetic constants; `postmaster_start`
optional and, when present, must match the receipt exactly or startup refuses.
Connections use `sslmode=verify-full`, `gssencmode=disable` and the mounted CA
(probe.py 23-24). `startup_timeout` is the shared pool/pinned deadline (max 30);
`ready_wait` bounds the wait for first real clock evidence (max 30) and, once
more, the startup readiness re-checks after it (below, F-DEV46-1).

### Lifecycle singleton (`load_lifecycle_config`)

```json
{
  "schema_version": 1,
  "deployment": {"id": "<uuid>", "issuer": "<str>", "audience": "<str>"},
  "database": {"host": "<TLS name>", "hostaddr": "<primary address>", "dbname": "<name>",
               "sslrootcert_file": "/run/relaybrain/ca.pem"},
  "login": {"user": "relaybrain_lifecycle", "password_file": "/run/secrets/lifecycle.pw"},
  "public_key_files": {"control": "/run/relaybrain/keys/control.pem"},
  "config_version": "<revision>",
  "admission": {"minimum_lifetime": 60, "measured_renewal_seconds": 0, "measured_apply_seconds": 0,
                "skew_bound_seconds": 0, "safety_margin_seconds": 0, "sample_duration_seconds": 0},
  "snapshot_file": "/run/relaybrain/lifecycle/snapshot.jwt",
  "renewal_seconds": 0
}
```

`admission` must satisfy `Admission.validate` (measured values from Part 2 of
`relaybrain-timing-harness`, docs/timing-harness.md, not defaults; `relaybrain
doctor` reports drift against the accepted `api.json` and `lifecycle.json`
budgets without rewriting them). `renewal_seconds` is the delivery cadence of the
mounted snapshot and is bound to the Admission it carries: the loader refuses
unless `renewal_seconds <= measured_renewal_seconds` and
`renewal_seconds + measured_apply_seconds + skew_bound_seconds +
safety_margin_seconds < minimum_lifetime`. The loop wakes at
`min(renewal_seconds, exp - skew - margin - now)` and never delivers an
unchanged snapshot inside the `skew + margin` window before `exp`: the
authority lapses there (below, "An expiry is a lapse") instead of letting the
consumer record a durable denial on a timing edge, and the singleton resumes
on the next fresher snapshot. Delivery never extends authority: a snapshot's
own `exp` does, and the
verifier caps `exp-iat` at 60 s, so the signed-snapshot producer must publish
a new generation inside that window; this candidate does not decide that
producer cadence.

## Secret-file mounts (mount policy)

Every mounted file is opened with `O_NOFOLLOW` (a symlink refuses), must be a
regular file owned by the process user, and must fit its bound; paths must be
absolute without `..` segments. Parent-directory permissions are the
operator's mount contract and are not inspected.

Ownership is checked as `st_uid == geteuid()` for every mounted file, public
keys and the snapshot included. Mounts provisioned by root (container secret
volumes, systemd credentials, files copied in as root) must therefore be
chowned to the service user before start, or the process refuses; root is not
accepted as an alternative owner. This is a DEV construction checklist item.

- `password_file`, `channel_secret_file`, `snapshot_file`: no group or other
  permission bits at all (mode & 0o077 == 0, i.e. 0600/0400); 1..4096 bytes for
  secrets (one line, trailing newline stripped), <=12 MiB for the snapshot. A
  snapshot that fails the policy is delivered as empty bytes so the consumer
  records the durable denial itself.
- `public_key_files`: PEM <=16 KiB; readable by group/other is allowed, writable
  by group/other refuses (mode & 0o022, the helper's own rule).
- CA: regular file, path passed to libpq; libpq applies its own checks.

Secrets are read once at startup and held only in process memory; `repr` of a
loaded config never shows them. Nothing in Git carries a secret, address or
deployment identifier.

## Startup and shutdown order (API)

Implemented in `relaybrain.runtime_pg_service.Service.build` / `close`:

1. load config and secret files (refuse on any defect);
2. `HostCollector(helper, sha256, boot_id)` and one warm-up sample (probe.py 159-160); in the Solo-Compose
   profile `ClockdEvidence(socket, uid, boot_id, hostaddr)` instead, whose warm-up resolves and pins the primary
   through clockd (docs/clockd.md), and the supervisor runs in paired mode (one begin/end exchange per sample);
3. `Pools` under `startup_timeout` (probe.py 209);
4. `SELECT session_user` on a content and a pinned channel connection must
   equal the configured logins (probe.py 213-214);
5. dedicated association connection, opened by an `AssociationLink`
   (`foundation/postgres/association.py`), which records the session's identity
   pins (`read_pins`: session and current user = the native login,
   application_name `relaybrain-pg-source`, server address, port and postmaster
   start, TLS in use and its version, and the session values of search_path,
   statement/lock/idle-in-transaction/idle-session timeouts and the transaction
   defaults); `primary_sql_receipt` pins the postmaster incarnation (probe.py
   161), compared with `postmaster_start` when configured and with the pinned
   one;
6. `DisciplineMonitor(bounds, collector.identity, container_id:postmaster)`;
   `ClockSupervisor.start()` then `wait_ready(ready_wait)` (probe.py 162-207);
7. `build_native(capability_mode=True)` (probe.py 210);
8. the readiness conjunction through the public `Readiness.check` (the same
   path `/healthz` uses): initialized, undenied, unexpired lifecycle
   checkpoint and current clock evidence. A verdict (`no_deployment`,
   `not_initialized`, `denied`, `error`) refuses at once; an expired checkpoint
   waits up to the start-up window for one issued after this start
   (`awaiting-checkpoint`, D1 amendment A2, docs/solo-compose-images.md) and
   only then refuses with exit 3; a
   transient "not yet" (`lock_timeout`, `statement_timeout`, `pool_timeout`,
   `connection`, `slow`, `clock_evidence`) is checked again every 50 ms until
   `ready_wait` has passed since the first check, then refuses naming it
   (below, F-DEV46-1);
9. `uvicorn.run(app, host, port, log_level="warning", access_log=False)` — the
   same server call as legacy `runtime.py`.

Any failure in 1–8 releases everything already created and raises
`StartupRefused`; the process exits non-zero. There is no degraded mode.

Shutdown: uvicorn stops admission and drains on SIGTERM/SIGINT; then
`ClockSupervisor.stop()` invalidates evidence and joins both producers (bounded,
daemon threads); then `Constructed.close()` closes readiness, waits for source
workers and closes pools (a borrowed channel refuses disposal until returned);
then the association connection closes (probe.py 326-332). If a producer is
still alive after its bounded join, `Service.close()` returns False and closes
nothing that producer may still touch (pools, association connection); `main`
exits 2 and process termination is the final supervisor action (probe.py
328-330).

### Exit codes

`relaybrain-pg-source`: 0 after a clean shutdown; 3 when the configuration or
a startup prerequisite is refused on a VERDICT (one stderr line, no traceback:
`refused to start: <what>`; a readiness verdict names its reason,
`lifecycle/readiness prerequisite (<reason>)`, e.g. `(expired)`, `(denied)`,
`(not_initialized)`; an identity or incarnation refusal names it; an unresolved
close during that refusal is reported on stderr but the code stays 3); 5 when
startup met only TRANSIENT answers until `ready_wait` ran out (one stderr line,
`refused to start: not ready within ready_wait: <what>; exiting with code 5 so
that the service manager restarts it`, where `<what>` is `clock warm-up sample
(ClockUnavailable for <s> s)`, `clock evidence unavailable (for <s> s)` or
`lifecycle/readiness prerequisite (<transient reason> for <s> s)`); 2 when a
producer outlived its bounded join after serving; 4 when clock evidence
production was lost while serving (below; 4 wins over 2). The units'
`Restart=on-failure` with `RestartPreventExitStatus=3` restarts the process on
4 and on 5, so a loss or a slow start shows in `NRestarts` and in the journal
instead of as an active process that answers 503 for good, or a unit left
`failed` on a transient. A transient that never clears (a time service that
stays down, a row held for good) therefore restarts every `RestartSec` plus
`ready_wait`, never serving, each time with that line; only a verdict stops
the unit.

`relaybrain-pg-lifecycle`: 0 after SIGTERM/SIGINT; 4 when it stops because
the server connection was lost or refused (SQLSTATE class 08, 57P01-57P03, or a
libpq OperationalError without one, anywhere in the error's cause chain: a
server restart, a server not up yet, the login's CONNECTION LIMIT refusing a
second session at connect), which `Restart=on-failure` restarts (D1 §3.6, N12;
docs/solo-compose-images.md). A connect-time misconfiguration (a wrong password,
a missing role or database, a NOLOGIN login) arrives the same way, without a
SQLSTATE, so it also exits 4 and restarts every `RestartSec` (5 s) with one
journal line each time until the configuration is fixed; it is not reclassified; 3 for a durable denial (including a tampered,
invalid or unreadable snapshot that reaches the file, before or after a lapse),
an unverifiable accepted snapshot, a second session refused by the advisory
lease, any other consumer failure, or a refused configuration — always one
stderr line, no traceback. A transient database refusal of an apply (55P03,
57014, 40001, 40P01) that outlasts the consumer's retries is never an exit: it
is deferred and delivered again ("Transient database refusals" below).
An expiry is not an exit (K1 DEV finding F-LC-1): the singleton lapses, keeps
its lease and resumes on the next fresher snapshot, so the unit stays `active`
through a snapshot outage while the deployment is not fresh and the source
answers 503 `expired` (below, "An expiry is a lapse").

## Supervision (`relaybrain.foundation.postgres.supervision`)

Port of probe.py 159-207 and 299-330. Host loop: `collect()` every 50 ms,
unsynchronized or failed samples invalidate. Primary loop: `local_primary`
with the exact configured container, network, address and pinned postmaster on
the dedicated connection every 5 ms after a host observation exists; publishes
only if the generation is unchanged and the host observation is still valid.
Any exception from either producer, an identity mismatch rejected by the
monitor, `pause()` or `stop()` invalidates before anything else is published.
No wait is unbounded; nothing extends the 250 ms validity. `HostCollector`,
`local_primary` and `DisciplineMonitor` are unchanged.

### Association recovery (K1 production finding F-PROD-5)

On PROD (24 Oct 2026, attempt 5) statement timeouts hit the association query
under load, a COMMIT on the association connection was cancelled, the aborted
transaction stayed open, and the server ended the session after
`idle_in_transaction_session_timeout` (60 s). Nothing re-opened it, so every
later sample failed and `/healthz` stayed 503 with the process active, no
restart and no log line. The primary loop now takes its connection from the
`AssociationLink` before each sample and hands the outcome back after it:

- a connection is kept only while it is PROVEN usable: open, its session IDLE
  (libpq) AND no transaction block held by the driver (psycopg's nesting
  counter `_num_transactions` is 0; psycopg 3.3.6 is pinned and the counter's
  place is checked by `tests/test_association_link.py`). Libpq's IDLE alone is
  not enough: a cancel that lands on the BEGIN of a sample's block leaves the
  session IDLE while psycopg's counter stays 1, and every later block on that
  connection then fails client-side (AssertionError) without touching the
  socket, so not even a terminated backend is noticed (review round 1, B1);
- before every sample and after a successful one, a connection that is not
  usable is closed and dropped. After a FAILED sample it is kept only when it is
  usable AND a probe in a fresh `with connection.transaction()` block
  (`SET LOCAL statement_timeout='1s'`, `SELECT 1`) answers `(1,)` and leaves it
  usable; anything else (closed, broken, INTRANS, INERROR, ACTIVE, UNKNOWN, a
  non-zero or unreadable counter, any probe error) drops it. Nothing is rolled
  back in place, so no transaction is held between samples. The PROD case (a
  cancelled COMMIT, the session INERROR) is dropped and re-opened at once;
- a dropped session is re-opened with the same conninfo after
  `association.DROP_BACKOFF` by the number of drops since the last successful
  sample (0, 0, 0.1, 0.25, then 0.5 s: a storm of cancels can hit several fresh
  sessions in a row, and a longer wait per drop left too few attempts inside
  the deadline), and failed re-open attempts (connect or pin read) back off by
  `association.BACKOFF` (0, 0.1, 0.25, 0.5, 1, 2, 4, then 5 s); its pins
  must equal the pinned ones exactly. A re-opened session with any changed pin
  is closed before any sample uses it and the supervisor ends at once (fail
  closed);
- the association conninfo adds TCP liveness (`deployment_config.
  ASSOCIATION_TCP`: `keepalives=1`, `keepalives_idle=10`,
  `keepalives_interval=5`, `keepalives_count=3`, `tcp_user_timeout=30000`), so
  a server whose host or network is gone (a half-open socket) ends the blocked
  sample in process within about 40 s and the link re-opens inside the
  deadline. A server PROCESS that is frozen while its kernel still answers TCP
  (`docker pause`, a stopped VM vCPU with a live bridge) is not detected that
  way: the sample resumes when the server does, and a freeze longer than the
  deadline exits 4 (the drill freezes the server for 25 s and it recovers in
  process; the round-1 review froze it past the deadline and it exited 4). The
  pools keep the plain conninfo;
- a watchdog thread ends the supervisor when no association has completed for
  `supervision.EVIDENCE_DEADLINE` = 90 s while one was wanted (a synchronized
  host sample younger than 1 s and not paused). 90 s outlasts every server-side
  end of a stuck association session in the production postgresql.conf (the
  longest is `idle_in_transaction_session_timeout` = 60 s), so the in-process
  recovery always runs first, and leaves 30 s for re-open attempts after it. A
  host clock that is not synchronized is not counted: it leaves nothing to
  associate, and a restart cannot fix it;
- when the supervisor ends, the service writes one stderr line, tells uvicorn to
  stop (`Server.should_exit`, no signal), and `main` exits 4; if shutdown takes
  longer than `FATAL_EXIT_GRACE` = 15 s the process exits 4 at once.

Each drop and re-open writes one journal line: `association connection dropped
(state <state> after <type>, backend <pid>); re-opening under the pinned
identity in <s> s` (state is the reason: `INERROR`, `CLOSED`, `IDLE, nesting 1`,
`IDLE, probe failed (<type>)`, ...), `association re-open attempt <n>
failed (<type>); next attempt in <s> s`, `association re-opened on attempt <n>
(backend <pid>); identity pins equal`, `association re-open refused: identity
pins changed (<pin names>)`, one `clock association sample failed (<type>)` when
a run of failed samples starts, one `clock association samples now fail with
<type> (after <n> failed sample(s) in this run, types <types>)` the first time
each further error type appears in that run (so a run stuck on another error
than the one that started it is visible), one `clock association recovered
after <n> failed sample(s) in <s> s (probed <n>, dropped <n>, re-opened <n> in
total)` when it ends, and `clock evidence producer lost: <reason>` plus `exiting
with code 4 ...` at the end; the deadline's reason names the run's last error
type (`last failure <type>`) or says that no sample failed because one is still
running (a blocked sample). A connection kept after a successful probe writes
no line. Lines carry type
names, states, counts and backend pids (the server log's `%p`), never an error
message, a pin value, the conninfo or a secret.

The real-server drill is `tests/test_association_recovery_live.py` (the real
entrypoint as its own process: terminate / cancel in and outside a transaction
block / idle-in-transaction end / BEGIN answered by a real server QueryCanceled
/ COMMIT answered by one / server frozen for 25 s / re-open refused / changed
pins, under CPU load, plus a comparison of the unit suites' psycopg stand-in
with real psycopg on the same server; `RB_TEST_ASSOC_PROD=1` with the
production postgresql.conf and pg_hba.conf over TLS; `RB_TEST_ASSOC_STORM=<s>`
adds a storm of cancels and terminates at random moments with BEGIN and COMMIT
cancels mixed in); `scripts/association_recovery_mutation_proof.py` proves each
guard red alone (the round-1 IDLE-trusting settle, also red on the BEGIN drill
run alone; no nesting check; no probe; a failed probe kept; an unusable session
kept; no drop backoff; no TCP liveness; no new-type line; no last type in the
reason; no re-open; re-open without pins; no exit; and the guards around them).

#### Exit 3 after a long outage (operators, K1 plan)

Since D1 amendment A2 (E611) a source that STARTS on an expired checkpoint first waits up to the start-up window
(180 s) for a checkpoint issued after its start (`awaiting-checkpoint`, re-checked about once a second; a transient
meanwhile neither resets the window nor ends the start with exit 5) and serves as soon as one arrives. The exit 3
below now happens only when none arrives within the window: one line `startup readiness: no checkpoint issued after
this start within 180 s`, then the unchanged N3 line `refused to start: lifecycle/readiness prerequisite (expired)`,
which readback keys on as before.

Exit 4 and exit 5 are retried by systemd (`Restart=on-failure`), exit 3 is not
(`RestartPreventExitStatus=3`, unchanged on purpose: a refused configuration or
verdict must not loop). Since K1 DEV finding F-LC-1 the LIFECYCLE side of a
long outage heals itself: a snapshot writer that is late, or the server or the
singleton's connection, never stops the lifecycle on an expiry; it lapses and
resumes on its own (below, "An expiry is a lapse"), and a SERVING source never
exits on an expired checkpoint either (503 `expired`, then 200 again). This
case (N3) is therefore only the source process that STARTS while the
checkpoint is expired: after an outage long enough for the lifecycle snapshot
to go stale, the exit-4 (or exit-5) restart comes up, or an operator starts the
unit, finds the lifecycle checkpoint expired and refuses startup with exit 3
(`refused to start: lifecycle/readiness prerequisite (expired)`), and systemd
then leaves the unit failed. That is visible (unit `failed`, one journal line),
not silent, but it does not heal itself: once `relaybrain-pg-lifecycle` is
active and its checkpoint is fresh again (it resumes by itself when a fresher
snapshot arrives), the operator runs `systemctl reset-failed` and `systemctl
start` for `relaybrain-pg-source` by hand. Readback must treat a source unit in `failed`
with exit status 3 AND the journal line `refused to start: lifecycle/readiness
prerequisite (expired)` as this case (check the lifecycle unit first), not as a
new defect; exit 3 with any other reason is another verdict (a denial, an
uninitialized deployment, an identity, incarnation or configuration refusal)
and is named by its line, never as N3. An expired checkpoint is a verdict, so
this exit 3 stays as it was; a transient never ends in exit 3 (next section and
"Exit codes"): a deployment row that a lifecycle apply holds, or a clock sample
that fails at startup, delays the start, and only when it lasts the whole
`ready_wait` does the start end, with exit 5, which systemd restarts.

#### Readiness under a lifecycle apply (K1 DEV finding F-DEV46-1)

On DEV (25 Oct 2026) the source refused to start with exit 3 and stayed failed:
its one readiness check read the deployment row (`rb_access.native_parent` and
`native_observation` take `FOR SHARE` on it, migration 0007) under
`lock_timeout` 25 ms while the lifecycle singleton's apply held the row `FOR
UPDATE` (applies held it 27-182 ms there), and the server cancelled the read
(`canceling statement due to lock timeout`). The exit-4 restart runs the same
check, and so does every `/healthz` probe. The reads, their `FOR SHARE`, the
25 ms and 100 ms bounds and the 250 ms budget of a check are unchanged (the
SQL is the published migration's); what changed is what a lock timeout means:

- inside one check (`foundation/postgres/readiness.py`), a read that times out
  on the row lock is read again, each time in a fresh transaction with the same
  bounds, while at least 50 ms of the check's 250 ms budget remain; an apply's
  usual hold is ridden out inside one check. Nothing waits longer than 25 ms on
  the lock and nothing extends the budget;
- a check that still meets the lock answers `Verdict(False, "lock_timeout")`, a
  transient "not yet": never an exception and never a lasting state (the next
  check reads again). Every answer names its reason; `Readiness.__call__` still
  answers the bare boolean;
- startup checks again within `ready_wait` while the answer is transient (one
  journal line `startup readiness not yet (<reason>); re-checking for up to <s>
  s`, and `startup readiness passed after <n> checks in <s> s` when it does);
  the restart after exit 4 is the same start, so it rides out an apply too.
  Only a row held for the whole `ready_wait` (3 s on DEV and PROD) ends the
  start, with `(lock_timeout for 3 s)` and exit 5 (restarted, never exit 3);
- `/healthz` answers 200 `{"ready": true}` or 503 `{"ready": false, "reason":
  "<reason>"}`; a check that raises is 503 with reason `error`, never a 500.
  `/healthz` stays channel-protected (401 without the bearer), so the reason is
  only shown to the channel holder.

Proven by `tests/test_postgres_readiness.py`, `tests/test_pg_service.py`,
`tests/test_native_postgres.py` and live by
`tests/test_startup_readiness_live.py` (the real entrypoint as its own process
on a disposable PostgreSQL 16 + pgvector: a session holding the deployment row
`FOR UPDATE` for 2 s while the source starts, while it restarts after exit 4,
and while `/healthz` is probed; apply-length holds of 0.12 s during probes);
`scripts/startup_readiness_mutation_proof.py` proves each guard red alone (the
one-shot startup check, a lock timeout taken as a verdict, the 25 ms abort
inside a check, no `ready_wait` bound, a verdict re-checked, no reason on 503,
a 500 on a raising check, an unbounded re-read, the SQLSTATE classes, the final
budget check).

#### A clock sample that fails at startup (K1 review of 461edf7a, B1)

The soak's restart overlap (next section) found a second way to a source left
`failed` on a transient: startup took ONE warm-up clock sample
(`HostCollector.collect`: two `systemctl show` calls and the helper inside the
sample's 250 ms TTL deadline), and a `ClockUnavailable` there (the deadline
outrun under load; 1 of 7 source starts in the reviewer's soak) refused with
exit 3, while the same class is a transient for the supervisor once serving.
Now a `ClockUnavailable` at the warm-up is sampled again every 50 ms until
`ready_wait` has passed (one journal line `startup clock sample not yet
(ClockUnavailable); sampling again for up to <s> s`, and `startup clock sample
passed after <n> samples in <s> s` when it does); any other warm-up error (a
helper that cannot be opened) still refuses at once. No clock evidence within
`ready_wait` after the supervisor started is a transient too, except when the
supervisor ended as fatal (a re-opened association session failed its identity
pins: `clock evidence producer lost`, a verdict). Each of the three startup
waits is bounded by `ready_wait`; when one runs out the start ends with exit 5.
Proven by `tests/test_pg_service.py` and live by
`tests/test_startup_readiness_live.py` e and f (the harness's clock fails the
real way: the real `bounded()` caller outrun by its deadline): three failed
samples at the start and again at the restart after exit 4 are ridden out; a
clock that stays unavailable for the whole `ready_wait` exits 5, and the
restart with the clock back is ready. `reason_of` now takes every
`OperationalError` subclass without a SQLSTATE (psycopg `ConnectionTimeout`,
...) as a lost connection, the pool's `PoolTimeout`/`TooManyRequests` as
`pool_timeout` and `PoolClosed` as `closed` (review N3).

#### Resilience soak (owner ruling E473(2))

`scripts/pg_resilience_soak.py run` drives a running store for at least 20
minutes: the REAL `relaybrain-pg-source` and `relaybrain-pg-lifecycle` units
against a DISPOSABLE PostgreSQL container (a rehearsal store, never a live
one). It changes no role, setting or store row; it creates and drops one
benchmark database. The whole time `pgbench` (from the server image) keeps the
server busy at the stated client count, in back-to-back runs of 60 s until the
last event has ended and the stated minutes have passed (each event records
whether the load was on), and the `probe` subcommand sends one
authenticated `/healthz` every 0.25 s. At fixed minutes it acts on the source's
own association backend (application_name `relaybrain-pg-source`, the session
running the clock samples) with the standard admin functions: a
`pg_cancel_backend` on a running statement (minute 2), one landing on a COMMIT
(minute 4: a server-side loop sends it the moment the backend runs one of the
sample's short statements, BEGIN, SET or COMMIT, until the server log shows the
cancel on COMMIT; a cancel that landed on another statement is recorded, and
the source must be 200 ready again within `--bound` before the next attempt),
`pg_terminate_backend` (minutes 6
and 15), and an end by `idle_in_transaction_session_timeout` (minute 11: the
source process is stopped while its association session is idle in a
transaction and continued as soon as the server ended it); at minutes 8 and 17 a
REAL lifecycle apply is held across a source restart (the source unit stopped,
the lifecycle process stopped inside an apply that holds the deployment row, as
a refused `FOR SHARE NOWAIT` proves, the source unit started, and the apply
resumed one second after the new source's readiness met the lock, inside the
apply's own 5 s idle-in-transaction bound); at minute 13 snapshot delivery stops
for 75 s, longer than a snapshot's 60 s lifetime (`--gap-unit`, the unit that
delivers the signed snapshot to the lifecycle: the snapshot bridge in the K1 PROD
topology, the writer elsewhere, is stopped and started again; K1 DEV finding
F-LC-1): the deployment row must go stale on its own expiry inside the gap (else
the try did not land), no probe may answer 200 from that expiry until delivery
resumes (nothing is served as fresh), and the lifecycle unit must then be the
same active process (it lapsed and resumed). After each event `/healthz` must be
200 ready again within `--bound` (90 s, the evidence deadline) of the fault's
end, recorded in seconds, without the source exiting (restart-overlap: the new
process is the one that is ready). Its `planted.txt` lists the exact FATAL
server-log lines it caused (the terminations and the idle-in-transaction end)
for a readback that takes them out by exact line.

Each event ends `recovered`, `NOT RECOVERED` or `inconclusive` (K1 review of
461edf7a, B2: the round-1 driver stopped on its own errors in 3 of 5 runs, and
a gate that needs reruns to go green invites retry-until-green). A try whose
fault did not land (a cancel that arrived after the COMMIT, an idle
transaction that ended by itself before the server's timeout, an overlap the
new source did not meet inside the hold, no association backend found) is
recorded with its reason and tried again, up to three tries, once `/healthz`
is 200 ready again; an event none of whose tries landed is `inconclusive`,
never scored as not recovered. A driver error is recorded with its traceback
and counts as a try that did not land. The product's failures stay
`NOT RECOVERED`: a landed fault after which `/healthz` is not 200 ready within
`--bound`, a source that exited (other than the overlap's restart), a source
not ready again within `--bound` after a try that did not land, and a
lifecycle unit that is not active. Verdict: `FAIL` (exit 1) when any event is
`NOT RECOVERED` or the last probe is not 200 ready, else `INCONCLUSIVE` (exit
3) when any is `inconclusive`, else `PASS` (exit 0); `--fail-fast` stops the
schedule at the first `NOT RECOVERED`. Every answer is read as one JSON row
per line (`SELECT row_to_json(q) FROM (<query>) AS q`), so a backend's query
text with a newline or a separator cannot split or shift a row, and each row
must have its exact column count; the idle-in-transaction moment counts only
when the backend reads `idle in transaction` with the same `state_change` for
0.5 s after the source was stopped; and every `SIGSTOP` is undone in a
`finally` when its act ends. `--schedule <minute>:<event>,...` runs a trial of
a few events instead (any length; recorded as a trial, not the soak).

    python3 -I scripts/pg_resilience_soak.py run --container <store container> \
        --source-unit relaybrain-pg-source --lifecycle-unit relaybrain-pg-lifecycle \
        --gap-unit <the unit that delivers the lifecycle snapshot> \
        --api-config <api.json> --out <new directory> --minutes 21 --pgbench-clients 4 \
        [--systemctl 'sudo -n systemctl'] [--probe-prefix '<argv prefix into the bind namespace>']

Expected controls: on 46978556 (the association repair without this one) the
restart overlap exits 3 (F-DEV46-1); on f2e8bc44 (neither repair) the
association does not come back and `/healthz` stays 503 (F-PROD-5); on
bb17ac5c (before the lapse) the snapshot gap leaves the lifecycle unit
`failed` with exit 3 (`stopped: expired`, F-LC-1). Each is `FAIL` with the
event named; a control that ends `INCONCLUSIVE` proves nothing and is
reported as such.

## Lifecycle singleton (`relaybrain.runtime_pg_lifecycle`)

One `CapabilityLifecycleConsumer` on one dedicated connection (probe.py
151-153); the database advisory lease refuses a second process and a process
lock refuses a second in-process consumer. Loop: deliver the snapshot file at
startup, then every `renewal_seconds`. Stops (releasing the lease, exit 3) when
the consumer records a durable denial (including an unreadable, oversized or
policy-refused snapshot delivered as empty bytes), when the consumer accepts
bytes the pure verifier refuses, or when the consumer fails; exit 4 instead when
the server connection was lost or refused (restarted, above); exit 0
on SIGTERM/SIGINT. When the last accepted snapshot reaches `exp - skew -
margin` without a changed snapshot it LAPSES and goes on (next section). A
deferred apply (a transient database refusal that outlasted the consumer's
retries) is no stop either: it is delivered again after a bounded backoff
("Transient database refusals" below). The
verifier runs once per delivery, before the consumer, only to learn `exp`. No
replay logic beyond the consumer's own.

#### An expiry is a lapse (K1 DEV finding F-LC-1)

On DEV (25-26 Oct 2026) the singleton stopped twice in about 31 h with
`stopped: expired` and exit 3, which systemd does not restart: a whole-host
stall delayed the core's snapshot writer by more than the snapshot's lifetime
(exp - iat = 60 s; the exporter writes every 15 s), the file was unchanged at
the margin, and the deployment stayed not fresh until a person restarted the
unit. In production the chain is longer (core, SSH relay, snapshot bridge), so
any gap of about a minute anywhere in it did the same. Now:

- at the margin an unchanged snapshot is still never delivered (the consumer
  would refuse it as expired: a durable denial on a timing edge), but the loop
  LAPSES instead of stopping: it keeps its consumer, the session advisory lease
  and the connection (so no second applier can start: a second process is
  refused exactly as before), writes one journal line `relaybrain-pg-lifecycle:
  authority lapsed (expired): ...; the deployment is not fresh and nothing is
  served as fresh; holding the lease and reading the snapshot file every 1.0 s
  for a fresher signed snapshot`, and reads the file every `LAPSE_POLL_SECONDS`
  (1 s, never less often than `renewal_seconds`); one more line every
  `LAPSE_REMINDER_SECONDS` (300 s) while it lasts;
- nothing is written while lapsed: the deployment row keeps its own
  `authority_expires_at`, which passes, so every reader refuses it as expired
  on the server's clock (`rb_access` and the final release check compare
  `clock_timestamp()` with it; the source's readiness answers 503 `expired`).
  Fail-closed is unchanged: an expired deployment is never served as fresh;
- the first CHANGED snapshot ends the lapse. One the pure verifier accepts and
  that is still outside its own margin is delivered: the consumer applies it
  (its own generation, iat and replay rules unchanged), the deployment is fresh
  again and the line `relaybrain-pg-lifecycle: resumed: a fresher signed
  snapshot was applied after <s> s lapsed` is written, in the same process,
  without a restart. One the verifier refuses (another key, an altered payload,
  an unreadable or policy-refused file, anything malformed) is delivered too,
  so the consumer records the durable denial and the loop stops with exit 3 as
  before: a verdict stays a verdict. A validly signed one that is already past
  its own margin, or that the verifier refuses only as expired (PyJWT checks
  the signature before the expiry, so it is signed by a configured key), is not
  delivered (`a changed snapshot is already past its own margin; not
  delivered; still lapsed`): the consumer could only refuse it as expired;
- the same rule holds at the margin (a changed snapshot already past its own
  margin lapses instead of being delivered) and at startup: a lifecycle
  started while the file holds such a snapshot (a restart during an outage)
  starts lapsed and writes no denial, instead of recording one and exiting 3.

Proven by `tests/test_pg_lifecycle_singleton.py` (simulated time; the real
verifier) and live by `tests/test_lifecycle_lapse_live.py` (the real
entrypoint as its own process, `tests/support/lifecycle_harness.py`, on a
disposable PostgreSQL 16 + pgvector, with the real source beside it: no new
snapshot for 70 s, then resumed; a second lifecycle during the lapse refused
with exit 3; a tampered snapshot after the lapse denied with exit 3; a start
during an outage); `scripts/lifecycle_lapse_mutation_proof.py` proves each
guard red alone (the permanent stop restored, no lapse at the margin, a late
snapshot delivered while lapsed, a refused snapshot taken as late, a startup
that delivers whatever is on disk, the lease given up during the lapse, the
poll, the lines, and the soak driver's snapshot-gap checks).

Transient database refusals (DEV stage 2, finding F-2). Each apply attempt runs
in its own transaction (`statement_timeout` 3 s, `lock_timeout` 1 s). When an
attempt fails with SQLSTATE 55P03 (lock_not_available), 57014
(query_canceled, e.g. the statement timeout), 40001 (serialization_failure) or
40P01 (deadlock_detected), the consumer requires the rolled-back connection to
be idle again and retries the SAME verified snapshot after 0.2, 0.5, 1 and 2 s
(at most four retries, `TRANSIENT_RETRY_DELAYS`), and only while the pause plus
`measured_apply_seconds` still ends before `exp - skew_bound_seconds -
safety_margin_seconds`; it never retries towards or past `exp`, and
`lifecycle_apply` refuses an expired snapshot on its own clock as before. Each
retry, and the decision to stop retrying, is one stderr warning naming the
SQLSTATE and the attempt (`relaybrain.pg_lifecycle`; never the payload). Every
other error records the durable denial exactly as before, and the singleton
then stops with exit 3.

A transient refusal that outlasts the retries, or that leaves no time before
the margin, is DEFERRED, never denied: the attempt was rolled back, nothing is
applied, no denial is written, and the consumer answers `{"deferred":
<SQLSTATE>}`. The singleton keeps its consumer, lease and connection, writes one
line (`apply deferred by transient SQLSTATE ... (n in a row); not a denial`) and
delivers the snapshot on file again after `DEFERRED_BACKOFF_SECONDS` (1, 2, 4,
8, then 15 s; never more than `renewal_seconds`); once the refusal clears the
next delivery applies, in the same process. Meanwhile the deployment keeps the
authority it last applied, which expires on its own (readers then answer
`expired`), so nothing is served as fresh past it; a snapshot that is past its
own margin by the time it is delivered again is not delivered and the
authority lapses (above) until a fresher one arrives. A lock held on
`rb_authority.compartment_grants` past `lock_timeout` for longer than the
retries (DEV: five 55P03 in a row on the grants DELETE) therefore no longer
ends in "stopped: denied" and exit 3, which the unit never restarts. Proven
by `tests/test_lifecycle_retry.py`, `tests/test_lifecycle_locktimeout.py`
(pure), `tests/test_lifecycle_retry_live.py` (a real lock held across
lock_timeout, a real statement timeout, 40001/40P01 raised after the whole
apply was written, persistent, a real lock held past every retry then
released, non-transient and margin cases), `tests/test_lifecycle_locktimeout_live.py`
(the real entrypoint as its own process: a real lock held past every retry,
no denial, the same process applies once it is released) and
`scripts/lifecycle_retry_mutation_proof.py` (retry everything, retry forever,
retry past the margin, no rollback between attempts, a transient refusal
denied again, a deferral that stops the loop, taken as applied, unbounded or
missing backoff, delivered past its margin, taken as a resume while lapsed:
each red).

## Role provisioning procedure (not executed)

Files under `deployment/target-roles/`; all idempotent; run in a disposable
database first, then by the operator in the target. Registered migration 5 is
used, never the template `deployment/lifecycle-capabilities/capabilities.sql`.

1. As `relaybrain_migration_owner` (created by step 2 on first use; on a fresh
   cluster create it first with the same attributes): apply registered
   migrations 1–8 with exact checksums (since N1: `relaybrain-pg-migrate upgrade
   --target 8`, docs/migration-runner.md) and run explicit owner bootstrap
   (`lifecycle.bootstrap`, `final_access.register_synthetic_segment` equivalents).
   Migrations 9 and later, and the store roles past migration 8, follow after
   step 5: `relaybrain-pg-migrate upgrade`, then `provision-store.sql` as
   superuser (docs/migration-runner.md "Roles past migration 8").
2. As superuser (or the object owner holding membership in every owner role):
   `psql -v ON_ERROR_STOP=1 -f deployment/target-roles/provision.sql`.
   Creates missing roles, re-asserts attributes, transfers function ownership,
   applies column-limited grants and the global PUBLIC EXECUTE default revocation
   for every creator identity.
3. As migration owner: `psql -v ON_ERROR_STOP=1 -v deployment_id=… -v chain_id=…
   -v config_version=… -v minimum_lifetime=… -f deployment/target-roles/bind-logins.sql`.
   Aborts if a login is already bound to a different deployment (rotate instead).
4. As superuser: `psql -v ON_ERROR_STOP=1 -f deployment/target-roles/canary.sql`.
   Per creator identity it creates a canary function, proves PUBLIC and each
   runtime login hold no EXECUTE (privilege check plus an actual call under
   `SET LOCAL ROLE`), drops it, and rolls the whole transaction back.
5. Out of band, never in Git or config: `ALTER ROLE <login> PASSWORD` from the
   same secret files that will be mounted; verify `SELECT session_user` under
   each login; verify `CONNECTION LIMIT 1` on the lifecycle login.

## Gates still open

- Harness execution: the prepared harness (private planning evidence, not in
  Git) is PREPARED_NOT_EXECUTED; the packaged entrypoints have not run against
  any PostgreSQL. The 20/20 evidence belongs to probe.py, not to this code.
  The prepared probe never reaches a second snapshot generation or an expiry
  edge; those remain unexercised until it is extended and run.
- Independent non-author review of every file in the candidate manifest.
- DEV construction (roles, bootstrap, mounts, helper build and pinning).
- Full Fabric recovery gate.
- TST acceptance; main merge; production.
- `serve()` / uvicorn: no real-socket case exists anywhere. The prepared
  harness drives the ASGI app directly because uvicorn is outside the exported
  dependency closure; extending that closure for one socket case is a
  coordinator decision and until then the socket path is unqualified.
- The "135 s renewal" figure from the timing qualification is not encoded:
  it cannot be a delivery cadence under the verifier's 60 s snapshot lifetime
  cap; `renewal_seconds` is bound by the Admission rules above.
- Since the default store's N1 slice (design C4) psycopg, psycopg-binary and
  psycopg-pool are in the locked requirements under a named licence exception
  (docs/pg-client-lock.md); the entrypoints still import them lazily.
