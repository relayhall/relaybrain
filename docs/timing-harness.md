# Two-part timing harness, accept flow, and doctor reporting (D1 §3.7, §4, §6; slice D1-c)

The final-access fence (`foundation/postgres/access_release.py`) and the lifecycle consumer
(`foundation/postgres/lifecycle.py`) require host-measured, operator-accepted budgets (`ClockBounds`, `Admission`,
and `renewal_seconds`), never constant defaults (`docs/postgres-runtime.md`, `docs/pg-deployment.md`). In the
Solo-Compose profile (and the host-unit profile), the timing harness lives in the repository
(`src/relaybrain/timing_harness.py`, entrypoint `relaybrain-timing-harness`) and runs in two parts because the
lifecycle snapshot path does not exist until after registration and the core's exporter root act (D1 §3.7, §4
steps 4 and 6a).

## Part 1: Clock soak (install step 4, before `relaybrain-api` starts)

1. **Active discipline daemon and maximum poll interval (`detect_daemon_max_poll`):**
   - Queries `systemctl show` for `systemd-timesyncd.service`, `chrony.service`, and `chronyd.service`
     (`clock_collector.DAEMONS`). Exactly one daemon must be active; zero or two active daemons refuse.
   - When `systemd-timesyncd.service` is active (`timesyncd_max_poll_seconds`): reads `[Time] PollIntervalMaxSec`
     and `PollIntervalMinSec` across `/usr/lib/systemd/timesyncd.conf`, `/usr/lib/systemd/timesyncd.conf.d/*.conf`,
     `/usr/local/lib/systemd/timesyncd.conf.d/*.conf`, `/run/systemd/timesyncd.conf.d/*.conf`,
     `/etc/systemd/timesyncd.conf`, and `/etc/systemd/timesyncd.conf.d/*.conf` (`O_NOFOLLOW`, regular files only).
     If `PollIntervalMaxSec` is unset, systemd's default `2048` s applies. Refuses if `PollIntervalMinSec` exceeds
     `PollIntervalMaxSec`.
   - When `chrony.service` or `chronyd.service` is active (`chrony_max_poll_seconds`): requires `rtcsync` in the
     active chrony configuration (`/etc/chrony/chrony.conf` or `/etc/chrony.conf`, with `include` and `confdir`
     expanded) and reads `maxpoll` across all `server`, `pool`, and `peer` directives (default `maxpoll 10` =
     `1024` s), taking the maximum `2**maxpoll` seconds across all configured sources. Refuses if `rtcsync` is
     missing, no time sources are configured, or `minpoll > maxpoll`.
2. **Required soak duration (`required_clock_soak_seconds`):**
   - `max(20 min, 2 * max_poll_seconds)` (`max(1200, 2 * max_poll_seconds)`): `4096` s (68 min 16 s) at
     timesyncd's default `2048` s poll interval, `2048` s (34 min 8 s) at chrony's default `1024` s poll interval,
     and never shorter than `1200` s (20 min). Any shorter soak is refused.
3. **Recorded maxima (`ClockMeasurement`):**
   - Records `max_error_ns` (observed maximum of `maxerror_ns + precision_ns + bracket_ns`), `max_bracket_ns`
     (observed maximum of helper `m1 - m0`), `max_drift_ppm` (observed maximum of `ceil(tolerance_scaled_ppm /
     65536)`), `max_association_ns` (observed maximum primary association round-trip latency), `sample_count`, and
     the completed load counters (`load_transactions`, `load_cpu_rounds`).

## Part 2: Lifecycle soak (install step 6a, after the core root act)

1. **Required soak duration:** at least `20 min` (`1200` s) on the real exporter -> shared volume -> loader path.
   Any shorter soak is refused.
2. **Recorded maxima (`LifecycleMeasurement`):**
   - Watches the mounted `snapshot.jwt`, verifies and applies each delivered snapshot generation through the loader,
     and records `renewal_count` (must be `>= 2`), `min_lifetime_seconds` (minimum observed `exp - iat`),
     `max_renewal_seconds` (maximum interval between consecutive delivered snapshots, including initial lag from
     soak start and trailing silence to soak end so a stalled exporter cannot pass), `max_apply_seconds` (maximum
     database apply time under load), and the completed load counters (`load_transactions`, `load_cpu_rounds`).

## What generates the load on a host that also runs the core (D1 §3.7, N9)

During both Part 1 and Part 2, `HarnessLoad` generates bounded in-band load (`LOAD_DESCRIPTION`):
- **Two concurrent PostgreSQL worker threads (`sql_workers = 2`)** on `relaybrain-pg` using the API's native
  deployment login from `api.json` (within its connection reserve), in both parts. Part 2 never opens a load session
  as the lifecycle login: that login has `CONNECTION LIMIT 1` (`deployment/target-roles/provision.sql`) and the
  soak's one session as it is the consumer's. The workers execute continuous read/write/commit transactions on
  session-local `TEMP` tables (`CREATE TEMP TABLE IF NOT EXISTS rb_timing_harness_load ...`, `INSERT ... ON CONFLICT
  DO UPDATE`, `SELECT`, `COMMIT`). This exercises PostgreSQL WAL flush (`fsync`), buffer/lock contention, and
  statement scheduling without touching any persistent application table or requiring superuser access.
- **One bounded CPU worker thread** executing SHA-256 digest bursts (`256` digests per round) with brief `5 ms`
  pauses so Linux scheduler wake-up latency and `adjtimex` / socket brackets are measured under realistic host
  contention without starving `relayhall-backend` (whose lifecycle exporter renews `snapshot.jwt` every 15 s) or
  `relayhall-db` on the shared host.
- Every `ClockMeasurement` and `LifecycleMeasurement` records `load_transactions` and `load_cpu_rounds`; a
  measurement where either counter is `<= 0` is refused.

## One documented rule per part (no default numbers)

### Clock bounds (`compute_clock_bounds`)

From a validated `ClockMeasurement`:
- `rate_ppm = max_drift_ppm`
- `ttl_drift_ns = (TTL_NS * rate_ppm + 999_999) // 1_000_000` (drift growth across the `250 ms` observation window)
- `primary_uncertainty_ns = 2 * max_error_ns + ttl_drift_ns`
- `verifier_uncertainty_ns = 2 * max_error_ns + ttl_drift_ns`
- `margin_ns = max(2 * max_bracket_ns, max_association_ns)`
- `guard_age_ns = 4 * max_association_ns`

Refuses if `max_association_ns >= TTL_NS` (`250 ms`), if `primary_uncertainty_ns` or `verifier_uncertainty_ns`
exceeds `10 s` (`MAX_UNCERTAINTY_NS`), if `rate_ppm > 1_000_000`, or if `ClockBounds.validate()` fails
(`0 < margin_ns < guard_age_ns <= 1 s`).

### Lifecycle budgets (`compute_lifecycle_budgets`)

From a validated `LifecycleMeasurement` and the already-accepted `ClockBounds` from `api.json`:
- `minimum_lifetime = min_lifetime_seconds`
- `measured_renewal_seconds = ceil_ms(max_renewal_seconds)`
- `measured_apply_seconds = ceil_ms(max_apply_seconds)`
- `skew_bound_seconds = ceil_ms((primary_uncertainty_ns + verifier_uncertainty_ns) / 1e9)`
- `safety_margin_seconds = ceil_ms(2 * max_apply_seconds)`
- `sample_duration_seconds = floor_ms(duration_seconds)`
- `renewal_seconds = max(1, floor(measured_renewal_seconds / 2))`

Refuses if `api.json` still carries unaccepted zero-placeholder `clock.bounds`, if `Admission.validate()` fails, or
if the loader inequality `measured_renewal_seconds + measured_apply_seconds + skew_bound_seconds +
safety_margin_seconds < minimum_lifetime` (and `1 <= renewal_seconds <= measured_renewal_seconds`) is violated.

## Operator accept flow and `relaybrain doctor`

- `accept_clock_bounds` (`relaybrain-timing-harness accept-clock`) and `accept_lifecycle_budgets`
  (`relaybrain-timing-harness accept-lifecycle`) print the raw measurements and the computed budgets and prompt the
  operator to accept (`yes` / `accept`). Only upon explicit acceptance is `api.json` or `lifecycle.json` updated
  atomically (`0600`); a refusal or EOF leaves the file byte-for-byte untouched and exits `3`.
- `relaybrain doctor` (and `relaybrain-timing-harness doctor`) re-measures (or evaluates fresh measurement files)
  against the accepted budgets in `api.json` and `lifecycle.json`, reports `accepted`, `recomputed`, `delta`, and
  `exceeded` for every field, exits `0` when within accepted budgets and `1` when any budget is exceeded (or `3` on
  refused input), and **never modifies** `api.json` or `lifecycle.json`. A new budget requires a fresh accept
  followed by a service restart.
