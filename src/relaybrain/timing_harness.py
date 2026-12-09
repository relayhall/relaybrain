"""Two-part timing harness, operator accept flow, and doctor drift reporting (D1 §3.7, §4, §6; slice D1-c).

Why two parts (D1 §3.7, check B8):
1. Part 1 (clock soak, install step 4, before `relaybrain-api` starts):
   Runs a loaded soak of at least `max(20 min, 2 * the active discipline daemon's maximum poll interval read
   from its configuration)` and records the observed maximum of `maxerror + precision + bracket`, kernel drift
   rate (`ppm`), helper syscall bracket (`m1 - m0`), and primary association latency for this host.
2. Part 2 (lifecycle soak, install step 6a, after registration and the core root act start the exporter):
   Runs a loaded soak of at least 20 min on the real exporter -> shared volume -> loader path, measuring the
   delivered snapshot renewal interval (`max_renewal_seconds`), minimum signed lifetime (`exp - iat`), and
   database apply time (`max_apply_seconds`).

What generates the load on a host that also runs the core (D1 §3.7, check N9; `LOAD_DESCRIPTION`):
- Two concurrent SQL worker threads on `relaybrain-pg`, as the API's native login, run continuous transactions
  that each take a transaction id (`txid_current()`, so the commit writes a WAL commit record), contend for one
  transaction-scoped advisory lock (`pg_advisory_xact_lock`) and compute a SHA-256 on the server, then `COMMIT`.
  They need no privilege beyond what every login holds: the provisioned logins have no `TEMPORARY` on the
  database (`provision-store.sql` revokes it from PUBLIC), so no table, temporary or not, is created or written.
- One bounded CPU worker thread runs SHA-256 digest bursts (`LOAD_CPU_DIGESTS_PER_ROUND = 256`) with brief
  pauses so Linux scheduler wake-up latency and `adjtimex`/socket brackets are measured under contention
  without starving the RelayHall core containers (`relayhall-backend`, `relayhall-db`) that share the host.
- Every measurement records `load_transactions` and `load_cpu_rounds`; an unloaded measurement (`<= 0`) is
  refused.

One documented rule per part (no default numbers are ever written):
- Clock bounds (`compute_clock_bounds`):
    rate_ppm                = max_drift_ppm
    ttl_drift_ns            = ceil(TTL_NS * rate_ppm / 1_000_000)
    primary_uncertainty_ns  = 2 * max_error_ns + ttl_drift_ns
    verifier_uncertainty_ns = 2 * max_error_ns + ttl_drift_ns
    margin_ns               = max(2 * max_bracket_ns, max_association_ns)
    guard_age_ns            = 4 * max_association_ns
  Refuses if `max_association_ns >= TTL_NS` (250 ms), `primary_uncertainty_ns > 10 s`, or `ClockBounds.validate()`
  fails (`0 < margin_ns < guard_age_ns <= 1 s`, `rate_ppm <= 1_000_000`).
- Lifecycle budgets (`compute_lifecycle_budgets`, given the accepted `ClockBounds`):
    minimum_lifetime         = min_lifetime_seconds
    measured_renewal_seconds = ceil_ms(max_renewal_seconds)
    measured_apply_seconds   = ceil_ms(max_apply_seconds)
    skew_bound_seconds       = ceil_ms((primary_uncertainty_ns + verifier_uncertainty_ns) / 1e9)
    safety_margin_seconds    = ceil_ms(2 * max_apply_seconds)
    sample_duration_seconds  = floor_ms(duration_seconds)
    renewal_seconds          = max(1, floor(measured_renewal_seconds / 2))
  Refuses if `clock_bounds` are unaccepted, if `Admission.validate()` fails, or if the loader inequality
  `measured_renewal_seconds + measured_apply_seconds + skew_bound_seconds + safety_margin_seconds < minimum_lifetime`
  (and `renewal_seconds <= measured_renewal_seconds`) is not satisfied.

Accept flow and `relaybrain doctor`:
- Computed budgets are shown to the operator, who must explicitly accept (`yes` / `accept`) before the target
  configuration file is written. Refusal or EOF leaves the configuration file byte-for-byte untouched.
- `relaybrain doctor` (and `relaybrain-timing-harness doctor`) re-measures and reports per-field drift against
  the accepted budgets in `api.json` and `lifecycle.json`. It never rewrites a running configuration; a new
  budget is a fresh accept plus a restart.
"""
import argparse
from dataclasses import dataclass
import glob
import hashlib
import json
import math
import os
import re
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path

from .foundation.postgres import clock_collector as cc
from .foundation.postgres.access_release import ClockBounds
from .foundation.postgres.clockd_client import ClockdEvidence
from .foundation.postgres.deployment_config import (
    ConfigRefused,
    Database,
    MAX_CONFIG_BYTES,
    _scan_forbidden,
    conninfo,
    read_mounted_file,
    read_public_key_files,
    read_secret_file,
    read_snapshot_file,
)
from .foundation.postgres.lifecycle import Admission, config_revision
from .lifecycle import verify_snapshot

DEFAULT_TIMESYNCD_MAX_POLL_SECONDS = 2048
DEFAULT_CHRONY_MAXPOLL = 10
MIN_CLOCK_SOAK_SECONDS = 20 * 60
MIN_LIFECYCLE_SOAK_SECONDS = 20 * 60
MAX_UNCERTAINTY_NS = 10_000_000_000
MAX_GUARD_AGE_NS = 1_000_000_000
MAX_RATE_PPM = 1_000_000
LOAD_CPU_DIGESTS_PER_ROUND = 256
LOAD_PAUSE_SECONDS = 0.005

TIMESYNCD_CONFIGS = (
    "/usr/lib/systemd/timesyncd.conf",
    "/usr/lib/systemd/timesyncd.conf.d",
    "/usr/local/lib/systemd/timesyncd.conf.d",
    "/run/systemd/timesyncd.conf.d",
    "/etc/systemd/timesyncd.conf",
    "/etc/systemd/timesyncd.conf.d",
)

LOAD_DESCRIPTION = (
    "Bounded in-band load for a host that also runs the RelayHall core stack (D1 §3.7, N9): "
    "(1) two concurrent PostgreSQL worker threads on relaybrain-pg, as the API's native login, committing "
    "transactions that each take a transaction id (a WAL commit record), contend for one transaction-scoped advisory "
    "lock and compute a server-side SHA-256 (no table is created or written: the provisioned logins hold no "
    "TEMPORARY), and (2) one bounded SHA-256 CPU worker thread with brief yields "
    "so Linux scheduler wake-up latency and adjtimex/socket brackets are measured under realistic host load "
    "without starving relayhall-backend or relayhall-db."
)

_SPAN_TOKEN = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]*)\s*$")
_SPAN_UNITS = {
    "": 1.0,
    "s": 1.0,
    "sec": 1.0,
    "second": 1.0,
    "seconds": 1.0,
    "ms": 1e-3,
    "msec": 1e-3,
    "millisecond": 1e-3,
    "milliseconds": 1e-3,
    "us": 1e-6,
    "usec": 1e-6,
    "microsecond": 1e-6,
    "microseconds": 1e-6,
    "m": 60.0,
    "min": 60.0,
    "minute": 60.0,
    "minutes": 60.0,
    "h": 3600.0,
    "hr": 3600.0,
    "hour": 3600.0,
    "hours": 3600.0,
    "d": 86400.0,
    "day": 86400.0,
    "days": 86400.0,
    "w": 604800.0,
    "week": 604800.0,
    "weeks": 604800.0,
}


class HarnessRefused(RuntimeError):
    """Timing harness measurement, budget computation, acceptance, or doctor check refused."""


def _require(condition, reason):
    if not condition:
        raise HarnessRefused(reason)


def _is_int(value):
    return type(value) is int and not isinstance(value, bool)


def _is_num(value):
    return type(value) in (int, float) and not isinstance(value, bool) and math.isfinite(value)


def _ceil_ms(seconds):
    _require(_is_num(seconds) and seconds > 0, "positive seconds required")
    return math.ceil(float(seconds) * 1000.0 - 1e-12) / 1000.0


def _floor_ms(seconds):
    _require(_is_num(seconds) and seconds > 0, "positive seconds required")
    return math.floor(float(seconds) * 1000.0 + 1e-12) / 1000.0


# --------------------------------------------------------------------------- discipline daemon poll interval

def _read_config_file(path, limit=cc.MAX_CHRONY_FILE):
    _require(type(path) is str and os.path.isabs(path) and "\0" not in path, "config path must be absolute")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        raise HarnessRefused("configuration unreadable: " + path) from None
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, "invalid configuration file: " + path)
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    _require(len(data) <= limit, "configuration file too large: " + path)
    return data.decode("utf-8", "replace")


def _parse_systemd_seconds(raw):
    _require(type(raw) is str and len(raw.strip()) > 0, "empty systemd time span")
    tokens = re.findall(r"[0-9]+(?:\.[0-9]+)?\s*[A-Za-z]*|\S+", raw.strip())
    _require(bool(tokens), "invalid systemd time span")
    total = 0.0
    for token in tokens:
        match = _SPAN_TOKEN.match(token)
        _require(match is not None, "invalid systemd time span: " + raw)
        amount = float(match.group(1))
        unit = match.group(2)
        _require(unit in _SPAN_UNITS, "unsupported systemd time unit: " + unit)
        total += amount * _SPAN_UNITS[unit]
    _require(math.isfinite(total) and total > 0, "systemd time span must be positive")
    return int(math.ceil(total))


def _expand_timesyncd_files(paths):
    files = []
    for entry in paths:
        _require(type(entry) is str and os.path.isabs(entry) and "\0" not in entry, "timesyncd path must be absolute")
        try:
            info = os.lstat(entry)
        except FileNotFoundError:
            continue
        except OSError:
            raise HarnessRefused("timesyncd path unreadable: " + entry) from None
        _require(not stat.S_ISLNK(info.st_mode), "timesyncd symlink refused: " + entry)
        if stat.S_ISDIR(info.st_mode):
            try:
                names = sorted(os.listdir(entry))
            except OSError:
                raise HarnessRefused("timesyncd drop-in directory unreadable: " + entry) from None
            for name in names:
                if name.endswith(".conf"):
                    files.append(os.path.join(entry, name))
        elif stat.S_ISREG(info.st_mode):
            files.append(entry)
        else:
            raise HarnessRefused("invalid timesyncd config path: " + entry)
    return files


def timesyncd_max_poll_seconds(paths=TIMESYNCD_CONFIGS):
    """Read PollIntervalMaxSec from timesyncd configuration and drop-ins (default 2048 s)."""
    max_sec = DEFAULT_TIMESYNCD_MAX_POLL_SECONDS
    min_sec = None
    for path in _expand_timesyncd_files(paths):
        section = None
        for raw_line in _read_config_file(path).splitlines():
            line = raw_line.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip()
                continue
            if section != "Time" or "=" not in line:
                continue
            key, value = (part.strip() for part in line.split("=", 1))
            if key == "PollIntervalMaxSec":
                max_sec = DEFAULT_TIMESYNCD_MAX_POLL_SECONDS if value == "" else _parse_systemd_seconds(value)
            elif key == "PollIntervalMinSec":
                min_sec = None if value == "" else _parse_systemd_seconds(value)
    if min_sec is not None:
        _require(min_sec <= max_sec, "timesyncd PollIntervalMinSec exceeds PollIntervalMaxSec")
    _require(_is_int(max_sec) and max_sec > 0, "invalid timesyncd PollIntervalMaxSec")
    return max_sec


def _chrony_lines(path, seen):
    _require(len(seen) < cc.MAX_CHRONY_FILES, "too many chrony configuration files")
    seen.add(path)
    text = _read_config_file(path, limit=cc.MAX_CHRONY_FILE)
    for raw_line in text.splitlines():
        words = raw_line.split("#", 1)[0].split("!", 1)[0].split()
        if not words:
            continue
        if words[0] in ("include", "confdir"):
            _require(len(words) >= 2, "chrony include/confdir missing path")
            targets = words[1:] if words[0] == "confdir" else words[1:2]
            for target in targets:
                pattern = target if words[0] == "include" else os.path.join(target, "*.conf")
                _require(os.path.isabs(pattern), "chrony include path must be absolute")
                for item in sorted(glob.glob(pattern)):
                    if item not in seen:
                        yield from _chrony_lines(item, seen)
        else:
            yield words


def chrony_max_poll_seconds(paths=cc.CHRONY_CONFIGS):
    """Require rtcsync and return the maximum source poll interval (2**maxpoll s, default 1024 s) across sources."""
    chosen = None
    for path in paths:
        if os.path.lexists(path):
            chosen = path
            break
    _require(chosen is not None, "chrony configuration missing")
    has_rtcsync = False
    source_polls = []
    for words in _chrony_lines(chosen, set()):
        directive = words[0]
        if directive == "rtcsync":
            _require(len(words) == 1, "invalid chrony rtcsync directive")
            has_rtcsync = True
        elif directive in ("server", "pool", "peer"):
            _require(len(words) >= 2, "chrony source directive missing target")
            maxpoll = DEFAULT_CHRONY_MAXPOLL
            minpoll = None
            idx = 2
            while idx < len(words):
                opt = words[idx]
                if opt in ("maxpoll", "minpoll"):
                    _require(idx + 1 < len(words), "chrony " + opt + " missing integer value")
                    try:
                        val = int(words[idx + 1], 10)
                    except ValueError:
                        raise HarnessRefused("chrony " + opt + " must be an integer") from None
                    if opt == "maxpoll":
                        _require(0 <= val <= 24, "chrony maxpoll out of range")
                        maxpoll = val
                    else:
                        _require(-6 <= val <= 24, "chrony minpoll out of range")
                        minpoll = val
                    idx += 2
                else:
                    idx += 1
            if minpoll is not None:
                _require(minpoll <= maxpoll, "chrony minpoll exceeds maxpoll")
            source_polls.append(1 << maxpoll)
    _require(has_rtcsync, "chrony configuration lacks rtcsync")
    _require(bool(source_polls), "chrony configuration has no time sources")
    return max(source_polls)


def required_clock_soak_seconds(max_poll_seconds):
    """D1 §3.7 part 1: at least max(20 min, 2 * the active daemon's maximum poll interval)."""
    _require(_is_int(max_poll_seconds) and max_poll_seconds > 0, "max_poll_seconds must be a positive integer")
    return max(MIN_CLOCK_SOAK_SECONDS, 2 * max_poll_seconds)


def detect_daemon_max_poll(*, systemctl_show=None, timesyncd_configs=TIMESYNCD_CONFIGS, chrony_configs=cc.CHRONY_CONFIGS):
    """Identify the active discipline daemon, read its max poll interval, and return (unit, max_poll_s, required_s)."""
    if systemctl_show is None:
        def systemctl_show():
            return cc.bounded(
                ["/usr/bin/systemctl", "show", *cc.DAEMONS, "--property=Id,ActiveState,InvocationID"],
                time.monotonic() + 2.0,
            )
    try:
        raw = systemctl_show()
        unit, _invocation = cc.active_daemon(cc.daemon_blocks(raw))
    except cc.ClockUnavailable as error:
        raise HarnessRefused("discipline daemon unavailable: " + str(error)) from None
    if unit == cc.TIMESYNCD:
        max_poll = timesyncd_max_poll_seconds(timesyncd_configs)
    elif unit in cc.CHRONY_UNITS:
        max_poll = chrony_max_poll_seconds(chrony_configs)
    else:
        raise HarnessRefused("unsupported discipline daemon: " + str(unit))
    return unit, max_poll, required_clock_soak_seconds(max_poll)


def given_daemon_detector(unit, max_poll_seconds):
    """A daemon detector for a harness that cannot read the host (the Solo-Compose clock part runs in a one-off
    relaybrain-api container: no systemctl, no daemon configuration). The root installer read both on the host with
    detect_daemon_max_poll and passes the unit and its maximum poll interval; the required window is still computed
    here, by the same rule."""
    _require(unit in cc.DAEMONS, "unsupported discipline daemon: " + str(unit))
    _require(_is_int(max_poll_seconds) and max_poll_seconds > 0, "max poll interval must be a positive integer")
    required = required_clock_soak_seconds(max_poll_seconds)
    return lambda: (unit, max_poll_seconds, required)


# --------------------------------------------------------------------------- bounded load generator (N9)

class HarnessLoad:
    """Bounded SQL transaction and CPU digest load generator for a host that also runs the RelayHall core."""

    def __init__(self, *, connect, sql_workers=2, pause_seconds=LOAD_PAUSE_SECONDS):
        _require(callable(connect), "load connect callable required")
        _require(_is_int(sql_workers) and 1 <= sql_workers <= 4, "sql_workers must be 1..4")
        _require(_is_num(pause_seconds) and 0 < pause_seconds <= 1.0, "invalid pause_seconds")
        self.connect = connect
        self.sql_workers = sql_workers
        self.pause_seconds = float(pause_seconds)
        self.stop_event = threading.Event()
        self._lock = threading.Lock()
        self.transactions = 0
        self.cpu_rounds = 0
        self.error = None
        self._threads = []

    def _record_error(self, exc):
        with self._lock:
            if self.error is None:
                self.error = exc
        self.stop_event.set()

    # One advisory lock key for every worker: the transactions contend in the lock manager. The key is the first
    # eight bytes of sha256("rb_timing_harness_load") as a signed bigint, a constant no RelayBrain path uses.
    LOAD_LOCK_KEY = int.from_bytes(hashlib.sha256(b"rb_timing_harness_load").digest()[:8], "big", signed=True)

    def _sql_loop(self, worker_id):
        conn = None
        try:
            conn = self.connect()
            seq = 0
            while not self.stop_event.is_set():
                seq += 1
                with conn.cursor() as cur:
                    cur.execute("SELECT pg_catalog.txid_current()")
                    _require(cur.fetchone() is not None, "load transaction id missing")
                    cur.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)", (self.LOAD_LOCK_KEY,))
                    cur.execute("SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(%s, 'UTF8')), 'hex')",
                                ("%d:%d" % (worker_id, seq),))
                    _require(cur.fetchone() is not None, "load digest missing")
                conn.commit()
                with self._lock:
                    self.transactions += 1
                self.stop_event.wait(self.pause_seconds)
        except BaseException as exc:
            self._record_error(exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _cpu_loop(self):
        try:
            block = b"relaybrain-timing-harness-load-block"
            while not self.stop_event.is_set():
                for _ in range(LOAD_CPU_DIGESTS_PER_ROUND):
                    block = hashlib.sha256(block).digest()
                with self._lock:
                    self.cpu_rounds += 1
                self.stop_event.wait(self.pause_seconds)
        except BaseException as exc:
            self._record_error(exc)

    def start(self):
        for idx in range(self.sql_workers):
            t = threading.Thread(target=self._sql_loop, args=(idx,), name="rb-load-sql-%d" % idx, daemon=True)
            t.start()
            self._threads.append(t)
        cpu = threading.Thread(target=self._cpu_loop, name="rb-load-cpu", daemon=True)
        cpu.start()
        self._threads.append(cpu)
        return self

    def step_wait(self, timeout):
        self.stop_event.wait(timeout)
        with self._lock:
            err = self.error
        if err is not None:
            raise HarnessRefused("load worker failed: " + str(err))

    def snapshot(self):
        with self._lock:
            err = self.error
            tx = self.transactions
            cpu = self.cpu_rounds
        if err is not None:
            raise HarnessRefused("load worker failed: " + str(err))
        return tx, cpu

    def stop(self):
        self.stop_event.set()
        for t in self._threads:
            t.join(timeout=2.0)
        self._threads.clear()
        with self._lock:
            err = self.error
        if err is not None:
            raise HarnessRefused("load worker failed: " + str(err))

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False


# --------------------------------------------------------------------------- Part 1: clock harness & bounds

@dataclass(frozen=True)
class ClockMeasurement:
    daemon: str
    max_poll_seconds: int
    required_duration_seconds: int
    duration_seconds: float
    sample_count: int
    max_error_ns: int
    max_bracket_ns: int
    max_drift_ppm: int
    max_association_ns: int
    load_transactions: int
    load_cpu_rounds: int

    def validate(self):
        _require(type(self.daemon) is str and self.daemon in cc.DAEMONS, "invalid discipline daemon")
        _require(_is_int(self.max_poll_seconds) and self.max_poll_seconds > 0, "invalid max_poll_seconds")
        expected_req = required_clock_soak_seconds(self.max_poll_seconds)
        _require(
            _is_int(self.required_duration_seconds) and self.required_duration_seconds == expected_req,
            "required_duration_seconds does not match max(1200, 2 * max_poll_seconds)",
        )
        _require(
            _is_num(self.duration_seconds) and self.duration_seconds >= self.required_duration_seconds,
            "clock soak duration shorter than required_duration_seconds",
        )
        _require(_is_int(self.sample_count) and self.sample_count >= 2, "insufficient clock samples")
        for name, value in (
            ("max_error_ns", self.max_error_ns),
            ("max_bracket_ns", self.max_bracket_ns),
            ("max_drift_ppm", self.max_drift_ppm),
            ("max_association_ns", self.max_association_ns),
        ):
            _require(_is_int(value) and value > 0, "invalid " + name)
        _require(
            _is_int(self.load_transactions) and self.load_transactions > 0
            and _is_int(self.load_cpu_rounds) and self.load_cpu_rounds > 0,
            "unloaded clock measurement refused",
        )
        return self

    def to_dict(self):
        self.validate()
        return {
            "schema_version": 1,
            "part": "clock",
            "daemon": self.daemon,
            "max_poll_seconds": self.max_poll_seconds,
            "required_duration_seconds": self.required_duration_seconds,
            "duration_seconds": float(self.duration_seconds),
            "sample_count": self.sample_count,
            "max_error_ns": self.max_error_ns,
            "max_bracket_ns": self.max_bracket_ns,
            "max_drift_ppm": self.max_drift_ppm,
            "max_association_ns": self.max_association_ns,
            "load_transactions": self.load_transactions,
            "load_cpu_rounds": self.load_cpu_rounds,
        }

    @classmethod
    def from_dict(cls, data):
        _require(type(data) is dict, "clock measurement object")
        expected_keys = {
            "schema_version",
            "part",
            "daemon",
            "max_poll_seconds",
            "required_duration_seconds",
            "duration_seconds",
            "sample_count",
            "max_error_ns",
            "max_bracket_ns",
            "max_drift_ppm",
            "max_association_ns",
            "load_transactions",
            "load_cpu_rounds",
        }
        _require(set(data) == expected_keys, "clock measurement keys")
        _require(data["schema_version"] == 1 and type(data["schema_version"]) is int, "clock measurement schema_version")
        _require(data["part"] == "clock", "clock measurement part")
        return cls(
            daemon=data["daemon"],
            max_poll_seconds=data["max_poll_seconds"],
            required_duration_seconds=data["required_duration_seconds"],
            duration_seconds=data["duration_seconds"],
            sample_count=data["sample_count"],
            max_error_ns=data["max_error_ns"],
            max_bracket_ns=data["max_bracket_ns"],
            max_drift_ppm=data["max_drift_ppm"],
            max_association_ns=data["max_association_ns"],
            load_transactions=data["load_transactions"],
            load_cpu_rounds=data["load_cpu_rounds"],
        ).validate()


def run_clock_soak(
    *,
    duration_seconds=None,
    daemon_detector=detect_daemon_max_poll,
    sample_fn=None,
    load_connect=None,
    load_counts=None,
    sample_interval=0.05,
    clock=time.monotonic,
    sleep=time.sleep,
):
    """Run Part 1 (clock soak) under load and return a validated ClockMeasurement."""
    _require(callable(sample_fn), "clock sample_fn required")
    _require(_is_num(sample_interval) and sample_interval > 0, "invalid sample_interval")
    daemon, max_poll, required_seconds = daemon_detector()
    target_duration = float(required_seconds if duration_seconds is None else duration_seconds)
    _require(
        _is_num(target_duration) and target_duration >= required_seconds,
        "clock soak duration shorter than required %d s" % required_seconds,
    )

    def _run_loop():
        started = float(clock())
        sample_count = 0
        max_error_ns = 0
        max_bracket_ns = 0
        max_drift_ppm = 0
        max_association_ns = 0
        while True:
            sample = sample_fn()
            _require(type(sample) is dict and sample.get("synchronized") is True, "clock sample not synchronized")
            err = sample.get("error_ns")
            brk = sample.get("bracket_ns")
            drift = sample.get("drift_ppm")
            assoc = sample.get("association_ns")
            _require(
                all(_is_int(v) and v > 0 for v in (err, brk, drift, assoc)),
                "invalid clock sample fields",
            )
            sample_count += 1
            if err > max_error_ns:
                max_error_ns = err
            if brk > max_bracket_ns:
                max_bracket_ns = brk
            if drift > max_drift_ppm:
                max_drift_ppm = drift
            if assoc > max_association_ns:
                max_association_ns = assoc
            elapsed = float(clock()) - started
            if elapsed >= target_duration and sample_count >= 2:
                return elapsed, sample_count, max_error_ns, max_bracket_ns, max_drift_ppm, max_association_ns
            sleep(min(sample_interval, max(0.001, target_duration - elapsed)))

    if load_connect is not None:
        with HarnessLoad(connect=load_connect) as load:
            elapsed, count, max_err, max_brk, max_drift, max_assoc = _run_loop()
            tx, cpu = load.snapshot()
    else:
        _require(
            type(load_counts) is tuple and len(load_counts) == 2,
            "either load_connect or load_counts is required",
        )
        elapsed, count, max_err, max_brk, max_drift, max_assoc = _run_loop()
        tx, cpu = load_counts

    return ClockMeasurement(
        daemon=daemon,
        max_poll_seconds=max_poll,
        required_duration_seconds=required_seconds,
        duration_seconds=elapsed,
        sample_count=count,
        max_error_ns=max_err,
        max_bracket_ns=max_brk,
        max_drift_ppm=max_drift,
        max_association_ns=max_assoc,
        load_transactions=tx,
        load_cpu_rounds=cpu,
    ).validate()


def _raw_clock_bounds_numbers(measurement):
    measurement.validate()
    rate_ppm = measurement.max_drift_ppm
    ttl_drift_ns = (cc.TTL_NS * rate_ppm + 999_999) // 1_000_000
    uncertainty_ns = 2 * measurement.max_error_ns + ttl_drift_ns
    margin_ns = max(2 * measurement.max_bracket_ns, measurement.max_association_ns)
    guard_age_ns = 4 * measurement.max_association_ns
    return {
        "primary_uncertainty_ns": uncertainty_ns,
        "verifier_uncertainty_ns": uncertainty_ns,
        "rate_ppm": rate_ppm,
        "margin_ns": margin_ns,
        "guard_age_ns": guard_age_ns,
    }


def compute_clock_bounds(measurement):
    """One documented rule computing ClockBounds from ClockMeasurement, with verifier/primary budget gates."""
    _require(type(measurement) is ClockMeasurement, "ClockMeasurement required")
    raw = _raw_clock_bounds_numbers(measurement)
    _require(
        measurement.max_association_ns < cc.TTL_NS,
        "observed association latency reaches or exceeds 250 ms sample TTL",
    )
    _require(
        0 < raw["primary_uncertainty_ns"] <= MAX_UNCERTAINTY_NS
        and 0 < raw["verifier_uncertainty_ns"] <= MAX_UNCERTAINTY_NS,
        "computed uncertainty exceeds 10 s verifier/primary budget ceiling",
    )
    _require(0 < raw["rate_ppm"] <= MAX_RATE_PPM, "computed rate_ppm exceeds budget ceiling")
    _require(
        0 < raw["margin_ns"] < raw["guard_age_ns"] <= MAX_GUARD_AGE_NS,
        "computed margin_ns/guard_age_ns violate primary bracket budget",
    )
    bounds = ClockBounds(
        primary_uncertainty_ns=raw["primary_uncertainty_ns"],
        verifier_uncertainty_ns=raw["verifier_uncertainty_ns"],
        rate_ppm=raw["rate_ppm"],
        margin_ns=raw["margin_ns"],
        guard_age_ns=raw["guard_age_ns"],
    )
    try:
        bounds.validate()
    except ValueError as error:
        raise HarnessRefused("computed clock bounds invalid: " + str(error)) from None
    return bounds


def validate_accepted_clock_bounds(bounds):
    """Verify ClockBounds are accepted (non-zero, within verifier/primary caps, and valid)."""
    _require(type(bounds) is ClockBounds, "ClockBounds required")
    try:
        bounds.validate()
    except ValueError:
        raise HarnessRefused("clock bounds in configuration are not accepted or invalid") from None
    _require(
        0 < bounds.primary_uncertainty_ns <= MAX_UNCERTAINTY_NS
        and 0 < bounds.verifier_uncertainty_ns <= MAX_UNCERTAINTY_NS
        and 0 < bounds.rate_ppm <= MAX_RATE_PPM
        and 0 < bounds.margin_ns < bounds.guard_age_ns <= MAX_GUARD_AGE_NS,
        "clock bounds in configuration are not accepted yet",
    )
    return bounds


# --------------------------------------------------------------------------- Part 2: lifecycle harness & budgets

@dataclass(frozen=True)
class LifecycleMeasurement:
    required_duration_seconds: int
    duration_seconds: float
    renewal_count: int
    min_lifetime_seconds: int
    max_renewal_seconds: float
    max_apply_seconds: float
    load_transactions: int
    load_cpu_rounds: int

    def validate(self):
        _require(
            _is_int(self.required_duration_seconds)
            and self.required_duration_seconds == MIN_LIFECYCLE_SOAK_SECONDS,
            "required_duration_seconds must equal 1200 s (20 min)",
        )
        _require(
            _is_num(self.duration_seconds) and self.duration_seconds >= self.required_duration_seconds,
            "lifecycle soak duration shorter than 1200 s (20 min)",
        )
        _require(_is_int(self.renewal_count) and self.renewal_count >= 2, "insufficient lifecycle renewals observed")
        _require(
            _is_int(self.min_lifetime_seconds) and 1 <= self.min_lifetime_seconds <= 60,
            "min_lifetime_seconds must be in 1..60",
        )
        _require(
            _is_num(self.max_renewal_seconds) and self.max_renewal_seconds >= 1.0,
            "max_renewal_seconds must be >= 1.0 s",
        )
        _require(
            _is_num(self.max_apply_seconds) and self.max_apply_seconds > 0.0,
            "max_apply_seconds must be positive",
        )
        _require(
            _is_int(self.load_transactions) and self.load_transactions > 0
            and _is_int(self.load_cpu_rounds) and self.load_cpu_rounds > 0,
            "unloaded lifecycle measurement refused",
        )
        return self

    def to_dict(self):
        self.validate()
        return {
            "schema_version": 1,
            "part": "lifecycle",
            "required_duration_seconds": self.required_duration_seconds,
            "duration_seconds": float(self.duration_seconds),
            "renewal_count": self.renewal_count,
            "min_lifetime_seconds": self.min_lifetime_seconds,
            "max_renewal_seconds": float(self.max_renewal_seconds),
            "max_apply_seconds": float(self.max_apply_seconds),
            "load_transactions": self.load_transactions,
            "load_cpu_rounds": self.load_cpu_rounds,
        }

    @classmethod
    def from_dict(cls, data):
        _require(type(data) is dict, "lifecycle measurement object")
        expected_keys = {
            "schema_version",
            "part",
            "required_duration_seconds",
            "duration_seconds",
            "renewal_count",
            "min_lifetime_seconds",
            "max_renewal_seconds",
            "max_apply_seconds",
            "load_transactions",
            "load_cpu_rounds",
        }
        _require(set(data) == expected_keys, "lifecycle measurement keys")
        _require(
            data["schema_version"] == 1 and type(data["schema_version"]) is int,
            "lifecycle measurement schema_version",
        )
        _require(data["part"] == "lifecycle", "lifecycle measurement part")
        return cls(
            required_duration_seconds=data["required_duration_seconds"],
            duration_seconds=data["duration_seconds"],
            renewal_count=data["renewal_count"],
            min_lifetime_seconds=data["min_lifetime_seconds"],
            max_renewal_seconds=data["max_renewal_seconds"],
            max_apply_seconds=data["max_apply_seconds"],
            load_transactions=data["load_transactions"],
            load_cpu_rounds=data["load_cpu_rounds"],
        ).validate()


def run_lifecycle_soak(
    *,
    duration_seconds=MIN_LIFECYCLE_SOAK_SECONDS,
    snapshot_reader=None,
    apply_fn=None,
    load_connect=None,
    load_counts=None,
    poll_interval=1.0,
    clock=time.monotonic,
    sleep=time.sleep,
):
    """Run Part 2 (lifecycle soak, >= 20 min) on the exporter -> volume -> loader path under load."""
    _require(callable(snapshot_reader), "lifecycle snapshot_reader required")
    _require(callable(apply_fn), "lifecycle apply_fn required")
    _require(_is_num(poll_interval) and poll_interval > 0, "invalid poll_interval")
    _require(
        _is_num(duration_seconds) and float(duration_seconds) >= MIN_LIFECYCLE_SOAK_SECONDS,
        "lifecycle soak duration shorter than required %d s" % MIN_LIFECYCLE_SOAK_SECONDS,
    )
    target_duration = float(duration_seconds)

    def _run_loop():
        started = float(clock())
        last_digest = None
        last_generation = None
        last_delivery_at = None
        renewal_count = 0
        min_lifetime = None
        max_renewal = 0.0
        max_apply = 0.0
        while True:
            now = float(clock())
            raw = snapshot_reader()
            _require(type(raw) is bytes and len(raw) > 0, "lifecycle snapshot unreadable or empty")
            digest = hashlib.sha256(raw).hexdigest()
            if digest != last_digest:
                apply_started = float(clock())
                payload = apply_fn(raw)
                apply_finished = float(clock())
                apply_elapsed = apply_finished - apply_started
                _require(apply_elapsed > 0, "lifecycle apply duration must be positive")
                _require(type(payload) is dict, "lifecycle apply must return payload")
                gen = payload.get("generation")
                iat = payload.get("iat")
                exp = payload.get("exp")
                _require(
                    _is_int(gen) and gen >= 0 and _is_int(iat) and _is_int(exp) and 1 <= exp - iat <= 60,
                    "invalid lifecycle snapshot payload fields",
                )
                if last_generation is not None:
                    _require(gen > last_generation, "lifecycle generation did not advance on changed snapshot")
                lifetime = exp - iat
                if min_lifetime is None or lifetime < min_lifetime:
                    min_lifetime = lifetime
                if last_delivery_at is not None:
                    interval = now - last_delivery_at
                    if interval > max_renewal:
                        max_renewal = interval
                else:
                    initial_lag = now - started
                    if initial_lag > max_renewal:
                        max_renewal = initial_lag
                if apply_elapsed > max_apply:
                    max_apply = apply_elapsed
                last_digest = digest
                last_generation = gen
                last_delivery_at = now
                renewal_count += 1
            end_now = float(clock())
            elapsed = end_now - started
            if elapsed >= target_duration:
                _require(renewal_count >= 2 and last_delivery_at is not None, "insufficient lifecycle renewals observed")
                trailing = end_now - last_delivery_at
                if trailing > max_renewal:
                    max_renewal = trailing
                return elapsed, renewal_count, min_lifetime, max(max_renewal, 1.0), max_apply
            sleep(min(float(poll_interval), max(0.001, target_duration - elapsed)))

    if load_connect is not None:
        with HarnessLoad(connect=load_connect) as load:
            elapsed, count, min_life, max_ren, max_app = _run_loop()
            tx, cpu = load.snapshot()
    else:
        _require(
            type(load_counts) is tuple and len(load_counts) == 2,
            "either load_connect or load_counts is required",
        )
        elapsed, count, min_life, max_ren, max_app = _run_loop()
        tx, cpu = load_counts

    return LifecycleMeasurement(
        required_duration_seconds=MIN_LIFECYCLE_SOAK_SECONDS,
        duration_seconds=elapsed,
        renewal_count=count,
        min_lifetime_seconds=min_life,
        max_renewal_seconds=max_ren,
        max_apply_seconds=max_app,
        load_transactions=tx,
        load_cpu_rounds=cpu,
    ).validate()


def _raw_lifecycle_budget_numbers(measurement, clock_bounds):
    measurement.validate()
    validate_accepted_clock_bounds(clock_bounds)
    minimum_lifetime = measurement.min_lifetime_seconds
    measured_renewal_seconds = _ceil_ms(measurement.max_renewal_seconds)
    measured_apply_seconds = _ceil_ms(measurement.max_apply_seconds)
    skew_bound_seconds = _ceil_ms(
        (clock_bounds.primary_uncertainty_ns + clock_bounds.verifier_uncertainty_ns) / 1_000_000_000.0
    )
    safety_margin_seconds = _ceil_ms(2.0 * measurement.max_apply_seconds)
    sample_duration_seconds = _floor_ms(measurement.duration_seconds)
    renewal_seconds = max(1, int(math.floor(measured_renewal_seconds / 2.0)))
    return {
        "minimum_lifetime": minimum_lifetime,
        "measured_renewal_seconds": measured_renewal_seconds,
        "measured_apply_seconds": measured_apply_seconds,
        "skew_bound_seconds": skew_bound_seconds,
        "safety_margin_seconds": safety_margin_seconds,
        "sample_duration_seconds": sample_duration_seconds,
        "renewal_seconds": renewal_seconds,
    }


def compute_lifecycle_budgets(measurement, clock_bounds):
    """One documented rule computing (Admission, renewal_seconds), enforcing the loader inequality."""
    _require(type(measurement) is LifecycleMeasurement, "LifecycleMeasurement required")
    raw = _raw_lifecycle_budget_numbers(measurement, clock_bounds)
    total = (
        raw["measured_renewal_seconds"]
        + raw["measured_apply_seconds"]
        + raw["skew_bound_seconds"]
        + raw["safety_margin_seconds"]
    )
    _require(
        total < raw["minimum_lifetime"],
        "computed lifecycle budgets violate loader inequality (insufficient headroom inside minimum_lifetime)",
    )
    admission = Admission(
        minimum_lifetime=raw["minimum_lifetime"],
        measured_renewal_seconds=raw["measured_renewal_seconds"],
        measured_apply_seconds=raw["measured_apply_seconds"],
        skew_bound_seconds=raw["skew_bound_seconds"],
        safety_margin_seconds=raw["safety_margin_seconds"],
        sample_duration_seconds=raw["sample_duration_seconds"],
    )
    try:
        admission.validate()
    except ValueError as error:
        raise HarnessRefused("computed lifecycle admission invalid: " + str(error)) from None
    renewal_seconds = raw["renewal_seconds"]
    _require(
        1 <= renewal_seconds <= admission.measured_renewal_seconds,
        "computed renewal_seconds exceeds measured_renewal_seconds",
    )
    _require(
        renewal_seconds
        + admission.measured_apply_seconds
        + admission.skew_bound_seconds
        + admission.safety_margin_seconds
        < admission.minimum_lifetime,
        "computed renewal_seconds leaves no headroom inside minimum_lifetime",
    )
    return admission, renewal_seconds


# --------------------------------------------------------------------------- config file I/O & operator accept flow

CONFIG_WORLD_MASK = 0o007
CONFIG_GROUP_WRITE_MASK = 0o020
CONFIG_GROUP_READ_MASK = 0o040
CONFIG_FORBIDDEN_BITS = 0o7110  # setuid/setgid/sticky and owner/group execute bits


def _check_config_path(path, name="config"):
    _require(type(path) is str and 1 <= len(path) <= 4096 and os.path.isabs(path) and "\0" not in path,
             name + " absolute path")
    _require(".." not in path.split("/"), name + " parent traversal")
    return path


def _check_config_stat(info, name="config", *, maximum=MAX_CONFIG_BYTES):
    _require(stat.S_ISREG(info.st_mode), name + " regular file")
    mode = stat.S_IMODE(info.st_mode)
    _require((mode & CONFIG_WORLD_MASK) == 0, name + " permissions: world mode bits must be 0")
    _require((mode & CONFIG_GROUP_WRITE_MASK) == 0, name + " permissions: group-writable refused")
    _require((mode & CONFIG_FORBIDDEN_BITS) == 0 and (mode & 0o0400) != 0, name + " permissions")
    _require(0 < info.st_size <= maximum, name + " size")
    return mode


def _check_config_owner_and_group(info, mode, path, name="config", *, euid=None, service_uid=None, service_gid=None):
    """Verify config ownership and group against authoritative sources ONLY.

    Never inspects configuration JSON content and never applies uid==gid or pwd heuristics:
    - Non-root (`effective_uid != 0`): file must belong to `expected_uid` (default `effective_uid`) or `0` (`root`).
      Root-owned files must carry group-read (`0o040`), and any group-readable or root-owned file must match
      `expected_gid` (default `os.getegid()`, the primary service group).
    - Root (`effective_uid == 0`): expected `(uid, gid)` come strictly from explicit `service_uid`/`service_gid`
      and/or the non-symlink, non-group/world-writable parent directory's `(st_uid, st_gid)` mount contract.
    """
    effective_uid = os.geteuid() if euid is None else euid
    _require(_is_int(effective_uid) and effective_uid >= 0, name + " effective user")
    if service_uid is not None:
        _require(_is_int(service_uid) and service_uid >= 0, name + " service user")
    if service_gid is not None:
        _require(_is_int(service_gid) and service_gid >= 0, name + " service group")
    group_readable = (mode & CONFIG_GROUP_READ_MASK) != 0
    if effective_uid != 0:
        expected_uid = effective_uid if service_uid is None else service_uid
        expected_gid = os.getegid() if service_gid is None else service_gid
        _require(_is_int(expected_gid) and expected_gid >= 0, name + " service group")
        _require(info.st_uid in (expected_uid, 0), name + " owner")
        if info.st_uid != expected_uid:
            _require(group_readable, name + " permissions")
        if group_readable or info.st_uid != expected_uid:
            _require(info.st_gid == expected_gid, name + " group must match service group")
        return
    if not group_readable and info.st_uid == 0 and service_uid is None and service_gid is None:
        return
    parent = os.lstat(os.path.dirname(os.path.abspath(path)))
    _require(not stat.S_ISLNK(parent.st_mode) and stat.S_ISDIR(parent.st_mode), name + " parent directory")
    parent_untrusted = (stat.S_IMODE(parent.st_mode) & 0o022) != 0
    expected_uid = (0 if parent_untrusted else parent.st_uid) if service_uid is None else service_uid
    expected_gid = (0 if parent_untrusted else parent.st_gid) if service_gid is None else service_gid
    _require(info.st_uid in (0, expected_uid), name + " owner")
    if group_readable or info.st_uid != 0:
        _require(info.st_gid == expected_gid, name + " group must match service group")


def _load_json_config(path, *, euid=None, service_uid=None, service_gid=None):
    _check_config_path(path, "config")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        raise HarnessRefused("config unreadable") from None
    try:
        info = os.fstat(fd)
        mode = _check_config_stat(info, "config", maximum=MAX_CONFIG_BYTES)
        _check_config_owner_and_group(
            info, mode, path, "config", euid=euid, service_uid=service_uid, service_gid=service_gid
        )
        raw = os.read(fd, MAX_CONFIG_BYTES + 1)
    finally:
        os.close(fd)
    _require(len(raw) == info.st_size, "config size")

    def no_duplicates(pairs):
        out = {}
        for k, v in pairs:
            _require(k not in out, "config duplicate key: " + str(k))
            out[k] = v
        return out

    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
        _require(type(doc) is dict, "config must be a JSON object")
        _scan_forbidden(doc)
    except (UnicodeDecodeError, ValueError, ConfigRefused) as error:
        raise HarnessRefused("invalid configuration JSON: " + str(error)) from None
    return doc


def _atomic_write_json_config(path, doc, *, euid=None, service_uid=None, service_gid=None):
    _scan_forbidden(doc)
    abs_path = os.path.abspath(path)
    _check_config_path(abs_path, "config")
    target_mode = 0o600
    target_owner = None
    try:
        existing = os.lstat(abs_path)
    except FileNotFoundError:
        existing = None
    except OSError:
        raise HarnessRefused("config unreadable") from None
    if existing is not None:
        _require(not stat.S_ISLNK(existing.st_mode) and stat.S_ISREG(existing.st_mode), "config regular file")
        existing_mode = stat.S_IMODE(existing.st_mode)
        _require((existing_mode & CONFIG_WORLD_MASK) == 0, "config permissions: world mode bits must be 0")
        _require((existing_mode & CONFIG_GROUP_WRITE_MASK) == 0, "config permissions: group-writable refused")
        _require((existing_mode & CONFIG_FORBIDDEN_BITS) == 0 and (existing_mode & 0o0400) != 0, "config permissions")
        _check_config_owner_and_group(
            existing, existing_mode, abs_path, "config",
            euid=euid, service_uid=service_uid, service_gid=service_gid,
        )
        target_mode = existing_mode
        target_owner = (existing.st_uid, existing.st_gid)
    directory = os.path.dirname(abs_path)
    encoded = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    _require(len(encoded) <= MAX_CONFIG_BYTES, "encoded configuration exceeds maximum size")
    fd, tmp_path = tempfile.mkstemp(prefix=".rb-cfg-", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        written = 0
        while written < len(encoded):
            n = os.write(fd, encoded[written:])
            _require(n > 0, "short write")
            written += n
        os.fsync(fd)
        if target_owner is not None and os.geteuid() == 0:
            os.fchown(fd, target_owner[0], target_owner[1])
        if target_mode != 0o600:
            os.fchmod(fd, target_mode)
        os.close(fd)
        fd = None
        os.replace(tmp_path, abs_path)
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def read_accepted_clock_bounds(api_config_path, *, euid=None, service_uid=None, service_gid=None):
    doc = _load_json_config(api_config_path, euid=euid, service_uid=service_uid, service_gid=service_gid)
    clock = doc.get("clock")
    _require(type(clock) is dict and type(clock.get("bounds")) is dict, "api config missing clock.bounds")
    b = clock["bounds"]
    keys = ("primary_uncertainty_ns", "verifier_uncertainty_ns", "rate_ppm", "margin_ns", "guard_age_ns")
    _require(set(b) == set(keys) and all(_is_int(b[k]) for k in keys), "api config clock.bounds malformed")
    bounds = ClockBounds(*(b[k] for k in keys))
    return validate_accepted_clock_bounds(bounds)


def read_accepted_lifecycle_budgets(lifecycle_config_path, *, euid=None, service_uid=None, service_gid=None):
    doc = _load_json_config(lifecycle_config_path, euid=euid, service_uid=service_uid, service_gid=service_gid)
    a = doc.get("admission")
    renewal = doc.get("renewal_seconds")
    _require(type(a) is dict and _is_int(renewal), "lifecycle config missing admission or renewal_seconds")
    keys = (
        "minimum_lifetime",
        "measured_renewal_seconds",
        "measured_apply_seconds",
        "skew_bound_seconds",
        "safety_margin_seconds",
        "sample_duration_seconds",
    )
    _require(set(a) == set(keys), "lifecycle config admission keys malformed")
    _require(_is_int(a["minimum_lifetime"]), "lifecycle minimum_lifetime must be int")
    for k in keys[1:]:
        _require(_is_num(a[k]) and a[k] > 0, "lifecycle admission." + k + " is not accepted yet")
    admission = Admission(
        minimum_lifetime=a["minimum_lifetime"],
        measured_renewal_seconds=float(a["measured_renewal_seconds"]),
        measured_apply_seconds=float(a["measured_apply_seconds"]),
        skew_bound_seconds=float(a["skew_bound_seconds"]),
        safety_margin_seconds=float(a["safety_margin_seconds"]),
        sample_duration_seconds=float(a["sample_duration_seconds"]),
    )
    try:
        admission.validate()
    except ValueError:
        raise HarnessRefused("lifecycle admission in configuration is not accepted or invalid") from None
    _require(
        1 <= renewal <= admission.measured_renewal_seconds
        and renewal
        + admission.measured_apply_seconds
        + admission.skew_bound_seconds
        + admission.safety_margin_seconds
        < admission.minimum_lifetime,
        "lifecycle renewal_seconds in configuration violates loader inequality",
    )
    return admission, renewal


def format_clock_proposal(measurement, bounds):
    return (
        "=== RelayBrain Timing Harness — Part 1 (Clock) Proposal ===\n"
        "Load model: %s\n"
        "Discipline daemon:          %s (max poll %d s)\n"
        "Soak duration:              %.1f s (required >= %d s, samples: %d)\n"
        "Load completed:             %d SQL transactions, %d CPU rounds\n"
        "Observed max error+bracket: %d ns (helper bracket max: %d ns)\n"
        "Observed max drift rate:    %d ppm\n"
        "Observed max association:   %d ns\n"
        "Computed clock.bounds (one documented rule, no defaults):\n"
        "  primary_uncertainty_ns:   %d\n"
        "  verifier_uncertainty_ns:  %d\n"
        "  rate_ppm:                 %d\n"
        "  margin_ns:                %d\n"
        "  guard_age_ns:             %d\n"
        % (
            LOAD_DESCRIPTION,
            measurement.daemon,
            measurement.max_poll_seconds,
            measurement.duration_seconds,
            measurement.required_duration_seconds,
            measurement.sample_count,
            measurement.load_transactions,
            measurement.load_cpu_rounds,
            measurement.max_error_ns,
            measurement.max_bracket_ns,
            measurement.max_drift_ppm,
            measurement.max_association_ns,
            bounds.primary_uncertainty_ns,
            bounds.verifier_uncertainty_ns,
            bounds.rate_ppm,
            bounds.margin_ns,
            bounds.guard_age_ns,
        )
    )


def format_lifecycle_proposal(measurement, clock_bounds, admission, renewal_seconds):
    headroom = admission.minimum_lifetime - (
        admission.measured_renewal_seconds
        + admission.measured_apply_seconds
        + admission.skew_bound_seconds
        + admission.safety_margin_seconds
    )
    return (
        "=== RelayBrain Timing Harness — Part 2 (Lifecycle) Proposal ===\n"
        "Load model: %s\n"
        "Soak duration:              %.1f s (required >= %d s, renewals: %d)\n"
        "Load completed:             %d SQL transactions, %d CPU rounds\n"
        "Observed min lifetime:      %d s\n"
        "Observed max renewal gap:   %.3f s\n"
        "Observed max apply time:    %.3f s\n"
        "Accepted clock uncertainty: %d ns + %d ns\n"
        "Computed lifecycle budgets (one documented rule, no defaults):\n"
        "  minimum_lifetime:         %d\n"
        "  measured_renewal_seconds: %.3f\n"
        "  measured_apply_seconds:   %.3f\n"
        "  skew_bound_seconds:       %.3f\n"
        "  safety_margin_seconds:    %.3f\n"
        "  sample_duration_seconds:  %.3f\n"
        "  renewal_seconds:          %d\n"
        "  loader headroom:          %.3f s\n"
        % (
            LOAD_DESCRIPTION,
            measurement.duration_seconds,
            measurement.required_duration_seconds,
            measurement.renewal_count,
            measurement.load_transactions,
            measurement.load_cpu_rounds,
            measurement.min_lifetime_seconds,
            measurement.max_renewal_seconds,
            measurement.max_apply_seconds,
            clock_bounds.primary_uncertainty_ns,
            clock_bounds.verifier_uncertainty_ns,
            admission.minimum_lifetime,
            admission.measured_renewal_seconds,
            admission.measured_apply_seconds,
            admission.skew_bound_seconds,
            admission.safety_margin_seconds,
            admission.sample_duration_seconds,
            renewal_seconds,
            headroom,
        )
    )


def _prompt_operator_accept(prompt_text, input_fn):
    try:
        answer = input_fn(prompt_text)
    except EOFError:
        raise HarnessRefused("operator did not accept budgets (EOF on input)") from None
    _require(
        type(answer) is str and answer.strip().lower() in ("yes", "accept"),
        "operator did not accept budgets",
    )


def accept_clock_bounds(measurement, api_config_path, *, input_fn=input, output=sys.stdout,
                        euid=None, service_uid=None, service_gid=None, auto_accept=False):
    """Compute ClockBounds, show them to the operator, and write api.json only if accepted."""
    bounds = compute_clock_bounds(measurement)
    doc = _load_json_config(api_config_path, euid=euid, service_uid=service_uid, service_gid=service_gid)
    _require(
        type(doc.get("clock")) is dict and type(doc["clock"].get("bounds")) is dict,
        "api config missing clock.bounds object",
    )
    output.write(format_clock_proposal(measurement, bounds))
    output.flush()
    if auto_accept:
        output.write("Accepted measured clock bounds with --accept-measured-bounds.\n")
        output.flush()
    else:
        _prompt_operator_accept(
            "Accept these clock bounds and write them to %s? Type 'yes' to accept: " % api_config_path,
            input_fn,
        )
    doc["clock"]["bounds"] = {
        "primary_uncertainty_ns": bounds.primary_uncertainty_ns,
        "verifier_uncertainty_ns": bounds.verifier_uncertainty_ns,
        "rate_ppm": bounds.rate_ppm,
        "margin_ns": bounds.margin_ns,
        "guard_age_ns": bounds.guard_age_ns,
    }
    _atomic_write_json_config(api_config_path, doc, euid=euid, service_uid=service_uid, service_gid=service_gid)
    return bounds


def accept_lifecycle_budgets(
    measurement,
    api_config_path,
    lifecycle_config_path,
    *,
    input_fn=input,
    output=sys.stdout,
    euid=None,
    service_uid=None,
    service_gid=None,
    auto_accept=False,
):
    """Compute (Admission, renewal_seconds), show them to the operator, and write lifecycle.json only if accepted."""
    clock_bounds = read_accepted_clock_bounds(
        api_config_path, euid=euid, service_uid=service_uid, service_gid=service_gid
    )
    admission, renewal_seconds = compute_lifecycle_budgets(measurement, clock_bounds)
    doc = _load_json_config(
        lifecycle_config_path, euid=euid, service_uid=service_uid, service_gid=service_gid
    )
    _require(
        type(doc.get("admission")) is dict and "renewal_seconds" in doc,
        "lifecycle config missing admission or renewal_seconds",
    )
    output.write(format_lifecycle_proposal(measurement, clock_bounds, admission, renewal_seconds))
    output.flush()
    if auto_accept:
        output.write("Accepted measured lifecycle budgets with --accept-measured-bounds.\n")
        output.flush()
    else:
        _prompt_operator_accept(
            "Accept these lifecycle budgets and write them to %s? Type 'yes' to accept: " % lifecycle_config_path,
            input_fn,
        )
    doc["admission"] = {
        "minimum_lifetime": admission.minimum_lifetime,
        "measured_renewal_seconds": admission.measured_renewal_seconds,
        "measured_apply_seconds": admission.measured_apply_seconds,
        "skew_bound_seconds": admission.skew_bound_seconds,
        "safety_margin_seconds": admission.safety_margin_seconds,
        "sample_duration_seconds": admission.sample_duration_seconds,
    }
    doc["renewal_seconds"] = renewal_seconds
    _atomic_write_json_config(
        lifecycle_config_path, doc, euid=euid, service_uid=service_uid, service_gid=service_gid
    )
    return admission, renewal_seconds


# --------------------------------------------------------------------------- doctor reporting

def doctor_report(api_config_path, lifecycle_config_path, clock_measurement, lifecycle_measurement, *,
                  euid=None, service_uid=None, service_gid=None):
    """Compare fresh measurements against accepted budgets in api.json and lifecycle.json (read-only)."""
    _require(type(clock_measurement) is ClockMeasurement, "ClockMeasurement required")
    _require(type(lifecycle_measurement) is LifecycleMeasurement, "LifecycleMeasurement required")
    clock_measurement.validate()
    lifecycle_measurement.validate()

    accepted_clock = read_accepted_clock_bounds(
        api_config_path, euid=euid, service_uid=service_uid, service_gid=service_gid
    )
    accepted_admission, accepted_renewal = read_accepted_lifecycle_budgets(
        lifecycle_config_path, euid=euid, service_uid=service_uid, service_gid=service_gid
    )

    raw_clock = _raw_clock_bounds_numbers(clock_measurement)
    clock_inequalities_ok = (
        clock_measurement.max_association_ns < cc.TTL_NS
        and 0 < raw_clock["primary_uncertainty_ns"] <= MAX_UNCERTAINTY_NS
        and 0 < raw_clock["verifier_uncertainty_ns"] <= MAX_UNCERTAINTY_NS
        and 0 < raw_clock["rate_ppm"] <= MAX_RATE_PPM
        and 0 < raw_clock["margin_ns"] < raw_clock["guard_age_ns"] <= MAX_GUARD_AGE_NS
    )
    clock_fields = {}
    for key in ("primary_uncertainty_ns", "verifier_uncertainty_ns", "rate_ppm", "margin_ns", "guard_age_ns"):
        acc_val = getattr(accepted_clock, key)
        rec_val = raw_clock[key]
        delta = rec_val - acc_val
        clock_fields[key] = {
            "accepted": acc_val,
            "recomputed": rec_val,
            "delta": delta,
            "exceeded": rec_val > acc_val,
        }

    effective_clock = (
        ClockBounds(**raw_clock)
        if clock_inequalities_ok
        else accepted_clock
    )
    raw_lc = _raw_lifecycle_budget_numbers(lifecycle_measurement, effective_clock)
    lc_total = (
        raw_lc["measured_renewal_seconds"]
        + raw_lc["measured_apply_seconds"]
        + raw_lc["skew_bound_seconds"]
        + raw_lc["safety_margin_seconds"]
    )
    lc_inequalities_ok = (
        lc_total < raw_lc["minimum_lifetime"]
        and 1 <= raw_lc["renewal_seconds"] <= raw_lc["measured_renewal_seconds"]
        and (
            raw_lc["renewal_seconds"]
            + raw_lc["measured_apply_seconds"]
            + raw_lc["skew_bound_seconds"]
            + raw_lc["safety_margin_seconds"]
            < raw_lc["minimum_lifetime"]
        )
    )

    lc_fields = {}
    for key in (
        "minimum_lifetime",
        "measured_renewal_seconds",
        "measured_apply_seconds",
        "skew_bound_seconds",
        "safety_margin_seconds",
        "sample_duration_seconds",
    ):
        acc_val = getattr(accepted_admission, key)
        rec_val = raw_lc[key]
        delta = round(rec_val - acc_val, 6) if isinstance(rec_val, float) or isinstance(acc_val, float) else rec_val - acc_val
        if key == "minimum_lifetime":
            exceeded = rec_val < acc_val
        elif key == "sample_duration_seconds":
            exceeded = rec_val < MIN_LIFECYCLE_SOAK_SECONDS
        else:
            exceeded = rec_val > acc_val
        lc_fields[key] = {
            "accepted": acc_val,
            "recomputed": rec_val,
            "delta": delta,
            "exceeded": exceeded,
        }
    lc_fields["renewal_seconds"] = {
        "accepted": accepted_renewal,
        "recomputed": raw_lc["renewal_seconds"],
        "delta": raw_lc["renewal_seconds"] - accepted_renewal,
        "exceeded": accepted_renewal > raw_lc["measured_renewal_seconds"],
    }

    any_clock_exceeded = any(item["exceeded"] for item in clock_fields.values()) or not clock_inequalities_ok
    any_lc_exceeded = any(item["exceeded"] for item in lc_fields.values()) or not lc_inequalities_ok
    within_budget = not (any_clock_exceeded or any_lc_exceeded)

    return {
        "within_accepted_budgets": within_budget,
        "config_modified": False,
        "guidance": (
            "Configuration files were not modified. A new budget requires a fresh accept "
            "(relaybrain-timing-harness accept-clock / accept-lifecycle) followed by a service restart."
        ),
        "clock": {
            "within_budget": not any_clock_exceeded,
            "inequalities_satisfied": clock_inequalities_ok,
            "fields": clock_fields,
        },
        "lifecycle": {
            "within_budget": not any_lc_exceeded,
            "inequalities_satisfied": lc_inequalities_ok,
            "fields": lc_fields,
        },
    }


def format_doctor_report(report):
    lines = [
        "=== RelayBrain Doctor — Budget Drift Report ===",
        "within_accepted_budgets: %s" % ("true" if report["within_accepted_budgets"] else "false"),
        "config_modified:         false",
        "Clock budgets (within_budget=%s, inequalities_satisfied=%s):"
        % (report["clock"]["within_budget"], report["clock"]["inequalities_satisfied"]),
    ]
    for name, item in report["clock"]["fields"].items():
        lines.append(
            "  %-24s accepted=%s recomputed=%s delta=%s exceeded=%s"
            % (name, item["accepted"], item["recomputed"], item["delta"], item["exceeded"])
        )
    lines.append(
        "Lifecycle budgets (within_budget=%s, inequalities_satisfied=%s):"
        % (report["lifecycle"]["within_budget"], report["lifecycle"]["inequalities_satisfied"])
    )
    for name, item in report["lifecycle"]["fields"].items():
        lines.append(
            "  %-24s accepted=%s recomputed=%s delta=%s exceeded=%s"
            % (name, item["accepted"], item["recomputed"], item["delta"], item["exceeded"])
        )
    lines.append(report["guidance"])
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- Live target helpers & CLI entrypoint

def _database_from_doc(doc):
    db = doc.get("database")
    _require(type(db) is dict, "config missing database object")
    try:
        read_mounted_file(db["sslrootcert_file"], "database.sslrootcert_file", maximum=16384, forbidden_mode=0o022)
    except (KeyError, ConfigRefused) as error:
        raise HarnessRefused("database.sslrootcert_file: " + str(error)) from None
    return Database(
        host=db["host"],
        hostaddr=db["hostaddr"],
        port=int(db.get("port", 5432)),
        dbname=db["dbname"],
        sslrootcert_file=db["sslrootcert_file"],
        connect_timeout=float(db.get("connect_timeout", 3)),
    )


def _native_dsn(doc, application_name):
    """The API's native login from api.json (the deployment login with the connection reserve the load fits in)."""
    database = _database_from_doc(doc)
    native = doc.get("logins", {}).get("native", {})
    try:
        user = native["user"]
        password = read_secret_file(native["password_file"], "logins.native.password_file").decode("utf-8").rstrip("\r\n")
    except (KeyError, UnicodeDecodeError, ConfigRefused) as error:
        raise HarnessRefused("logins.native: " + str(error)) from None
    return database, conninfo(database, user, password, application_name)


def _clockd_retry_sleep(seconds):
    time.sleep(seconds)


def live_clock_soak(api_config_path, *, duration_seconds=None, boot_id_file="/proc/sys/kernel/random/boot_id",
                    daemon_detector=None, service_uid=None, service_gid=None):
    """Run Part 1 against the live clock collector/clockd and PostgreSQL primary configured in api.json.
    `daemon_detector` (given_daemon_detector) replaces the host read when the harness runs in a container."""
    import psycopg
    daemon_detector = daemon_detector or detect_daemon_max_poll
    doc = _load_json_config(api_config_path, service_uid=service_uid, service_gid=service_gid)
    database, dsn = _native_dsn(doc, "relaybrain-timing-harness-clock")
    boot_id = Path(boot_id_file).read_text(encoding="utf-8").strip()
    clock_cfg = doc.get("clock", {})

    conn = psycopg.connect(dsn)
    try:
        if "clockd" in clock_cfg:
            cd = clock_cfg["clockd"]
            evidence = ClockdEvidence(cd["socket"], int(cd["uid"]), boot_id, database.hostaddr, boot_id_file=boot_id_file)
            # The warm-up pins the primary clockd resolved (container, network, address); every sample is the
            # begin/end exchange around a receipt on this connection, with the postmaster start the receipt read
            # once here (clockd_client.ClockdEvidence.collect/sample). The installer's clean-machine drill found the
            # earlier calls, collect(conn) and sample(conn), which match neither signature.
            primary = evidence.collect()
            postmaster = cc.primary_sql_receipt(conn).postmaster

            max_consecutive = 100
            max_total_transient = 400
            retry_sleep_seconds = 0.06
            total_transient = 0
            ever_synchronized = False

            def sample_fn():
                nonlocal total_transient, ever_synchronized
                consecutive = 0
                saw_unavailable = False
                while True:
                    t0 = time.monotonic_ns()
                    try:
                        host_obs, primary_obs = evidence.sample(*primary, postmaster, conn)
                        t1 = time.monotonic_ns()
                    except cc.ClockUnavailable:
                        saw_unavailable = True
                        consecutive += 1
                        total_transient += 1
                        if consecutive > max_consecutive or total_transient > max_total_transient:
                            raise
                        _clockd_retry_sleep(retry_sleep_seconds)
                        continue
                    synced = bool(host_obs.synchronized and primary_obs.synchronized)
                    if (saw_unavailable or ever_synchronized) and not synced:
                        consecutive += 1
                        total_transient += 1
                        if consecutive > max_consecutive or total_transient > max_total_transient:
                            break
                        _clockd_retry_sleep(retry_sleep_seconds)
                        continue
                    if synced:
                        ever_synchronized = True
                    break
                return {
                    "synchronized": synced,
                    "error_ns": host_obs.error_ns,
                    "bracket_ns": max(1, (t1 - t0) // 4),
                    "drift_ppm": host_obs.drift_ppm,
                    "association_ns": max(1, t1 - t0),
                }
        else:
            collector = cc.HostCollector(clock_cfg["helper"], clock_cfg["helper_sha256"], boot_id)
            collector.collect()
            time.sleep(0.02)
            p_cfg = clock_cfg["primary"]
            postmaster = p_cfg.get("postmaster_start") or cc.primary_sql_receipt(conn).postmaster

            def sample_fn():
                host_obs = collector.collect()
                _, _, _, raw_sample = collector.last
                t0 = time.monotonic_ns()
                primary_obs = cc.local_primary(
                    p_cfg["container_id"], p_cfg["network_id"], p_cfg["address"], postmaster, conn, host_obs
                )
                t1 = time.monotonic_ns()
                return {
                    "synchronized": bool(host_obs.synchronized and primary_obs.synchronized),
                    "error_ns": host_obs.error_ns,
                    "bracket_ns": max(1, raw_sample["m1"] - raw_sample["m0"]),
                    "drift_ppm": host_obs.drift_ppm,
                    "association_ns": max(1, t1 - t0),
                }

        return run_clock_soak(
            duration_seconds=duration_seconds,
            daemon_detector=daemon_detector,
            sample_fn=sample_fn,
            load_connect=lambda: psycopg.connect(dsn),
        )
    finally:
        conn.close()


def live_lifecycle_soak(api_config_path, lifecycle_config_path, *,
                        duration_seconds=MIN_LIFECYCLE_SOAK_SECONDS, service_uid=None, service_gid=None):
    """Run Part 2 against the live exporter -> volume -> loader path configured in lifecycle.json.

    The lifecycle login has CONNECTION LIMIT 1 (deployment/target-roles/provision.sql: one lifecycle process per
    deployment), so the soak holds exactly ONE session as that login, the consumer's, as the lifecycle unit does.
    The load's SQL workers run as the API's native login from api.json, as in Part 1: the deployment login with a
    connection reserve, idle at step 6a because relaybrain-api starts only after this soak."""
    import psycopg
    from .foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer
    read_accepted_clock_bounds(api_config_path, service_uid=service_uid, service_gid=service_gid)
    _database, load_dsn = _native_dsn(
        _load_json_config(api_config_path, service_uid=service_uid, service_gid=service_gid),
        "relaybrain-timing-harness-lifecycle-load",
    )
    doc = _load_json_config(lifecycle_config_path, service_uid=service_uid, service_gid=service_gid)
    database = _database_from_doc(doc)
    login = doc.get("login", {})
    try:
        user = login["user"]
        password = read_secret_file(login["password_file"], "login.password_file").decode("utf-8").rstrip("\r\n")
        public_keys = read_public_key_files(doc["public_key_files"], "public_key_files")
        version = config_revision(doc["config_version"])
    except (KeyError, UnicodeDecodeError, ValueError, ConfigRefused) as error:
        raise HarnessRefused("lifecycle configuration: " + str(error)) from None
    dep = doc["deployment"]
    snapshot_file = doc["snapshot_file"]
    dsn = conninfo(database, user, password, "relaybrain-timing-harness-lifecycle")
    soak_admission = Admission(60, 45.0, 5.0, 2.0, 2.0, float(MIN_LIFECYCLE_SOAK_SECONDS))

    conn = psycopg.connect(dsn)
    try:
        with CapabilityLifecycleConsumer(
            conn, dep["id"], public_keys, dep["issuer"], dep["audience"], version, soak_admission
        ) as consumer:
            # The verifier and the consumer's intake as the lifecycle singleton calls them (relaybrain.lifecycle.
            # verify_snapshot(raw, keys, issuer, audience, config_version) -> (payload, digest); receive(raw) -> the
            # applied row, or {"deferred": ...} / {"denied": True}). The live step-6a test found the earlier
            # verify_snapshot(public_keys=..., now=...) and consumer.deliver(), which match neither.
            def apply_fn(raw):
                try:
                    payload, _digest = verify_snapshot(raw, public_keys, dep["issuer"], dep["audience"], version)
                except Exception:  # ValueError or a PyJWT error: refused by name, never a traceback
                    raise HarnessRefused("lifecycle snapshot did not verify during the soak") from None
                result = consumer.receive(raw)
                _require(type(result) is dict and type(result.get("generation")) is int,
                         "lifecycle consumer did not apply the snapshot during the soak: %r" % (result,))
                return payload

            return run_lifecycle_soak(
                duration_seconds=duration_seconds,
                snapshot_reader=lambda: read_snapshot_file(snapshot_file),
                apply_fn=apply_fn,
                load_connect=lambda: psycopg.connect(load_dsn),
            )
    finally:
        conn.close()


def _load_measurement_file(path, cls, *, euid=None, service_uid=None, service_gid=None):
    doc = _load_json_config(path, euid=euid, service_uid=service_uid, service_gid=service_gid)
    return cls.from_dict(doc)


def _service_identity_arguments(parser):
    parser.add_argument("--service-uid", type=int, default=None,
                        help="expected service UID when invoked directly as root")
    parser.add_argument("--service-gid", type=int, default=None,
                        help="expected service GID when invoked directly as root")


def _daemon_arguments(parser):
    parser.add_argument("--daemon-unit", default=None,
                        help="the host's active discipline daemon, read on the host by the installer (container runs)")
    parser.add_argument("--daemon-max-poll-seconds", type=int, default=None,
                        help="its maximum poll interval from its configuration, read on the host by the installer")


def _daemon_from_args(args):
    """None (read the host here) or the facts the installer passed in; both or neither."""
    given = (args.daemon_unit is not None, args.daemon_max_poll_seconds is not None)
    _require(given in ((False, False), (True, True)), "--daemon-unit and --daemon-max-poll-seconds go together")
    return given_daemon_detector(args.daemon_unit, args.daemon_max_poll_seconds) if given[0] else None


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="relaybrain-timing-harness",
        description="RelayBrain two-part timing harness, operator accept flow, and doctor drift reporter (D1 §3.7)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_clock = sub.add_parser("clock", help="Run Part 1 (clock soak) under load and optionally prompt to accept")
    p_clock.add_argument("--api-config", required=True)
    p_clock.add_argument("--out", required=True)
    p_clock.add_argument("--duration", type=float, default=None)
    p_clock.add_argument("--accept", action="store_true")
    p_clock.add_argument("--accept-measured-bounds", action="store_true")
    _daemon_arguments(p_clock)
    _service_identity_arguments(p_clock)

    p_lc = sub.add_parser("lifecycle", help="Run Part 2 (lifecycle soak) under load and optionally prompt to accept")
    p_lc.add_argument("--api-config", required=True)
    p_lc.add_argument("--lifecycle-config", required=True)
    p_lc.add_argument("--out", required=True)
    p_lc.add_argument("--duration", type=float, default=MIN_LIFECYCLE_SOAK_SECONDS)
    p_lc.add_argument("--accept", action="store_true")
    p_lc.add_argument("--accept-measured-bounds", action="store_true")
    _service_identity_arguments(p_lc)

    p_acc_clock = sub.add_parser("accept-clock", help="Compute clock bounds from a Part 1 measurement and prompt to accept")
    p_acc_clock.add_argument("--api-config", required=True)
    p_acc_clock.add_argument("--measurement", required=True)
    p_acc_clock.add_argument("--accept-measured-bounds", action="store_true")
    _service_identity_arguments(p_acc_clock)

    p_acc_lc = sub.add_parser("accept-lifecycle", help="Compute lifecycle budgets from a Part 2 measurement and prompt to accept")
    p_acc_lc.add_argument("--api-config", required=True)
    p_acc_lc.add_argument("--lifecycle-config", required=True)
    p_acc_lc.add_argument("--measurement", required=True)
    p_acc_lc.add_argument("--accept-measured-bounds", action="store_true")
    _service_identity_arguments(p_acc_lc)

    p_doc = sub.add_parser("doctor", help="Report drift between fresh measurements and accepted configuration budgets")
    p_doc.add_argument("--api-config", required=True)
    p_doc.add_argument("--lifecycle-config", required=True)
    p_doc.add_argument("--clock-measurement", default=None)
    p_doc.add_argument("--lifecycle-measurement", default=None)
    p_doc.add_argument("--json", action="store_true")
    _daemon_arguments(p_doc)
    _service_identity_arguments(p_doc)

    args = parser.parse_args(argv)
    id_kw = {}
    if args.service_uid is not None:
        id_kw["service_uid"] = args.service_uid
    if args.service_gid is not None:
        id_kw["service_gid"] = args.service_gid
    try:
        if args.command == "clock":
            m = live_clock_soak(args.api_config, duration_seconds=args.duration, daemon_detector=_daemon_from_args(args), **id_kw)
            _atomic_write_json_config(args.out, m.to_dict(), **id_kw)
            if args.accept:
                accept_clock_bounds(m, args.api_config, auto_accept=bool(getattr(args, "accept_measured_bounds", False)), **id_kw)
            sys.exit(0)
        elif args.command == "lifecycle":
            m = live_lifecycle_soak(args.api_config, args.lifecycle_config, duration_seconds=args.duration, **id_kw)
            _atomic_write_json_config(args.out, m.to_dict(), **id_kw)
            if args.accept:
                accept_lifecycle_budgets(m, args.api_config, args.lifecycle_config, auto_accept=bool(getattr(args, "accept_measured_bounds", False)), **id_kw)
            sys.exit(0)
        elif args.command == "accept-clock":
            m = _load_measurement_file(args.measurement, ClockMeasurement, **id_kw)
            accept_clock_bounds(m, args.api_config, auto_accept=bool(getattr(args, "accept_measured_bounds", False)), **id_kw)
            sys.exit(0)
        elif args.command == "accept-lifecycle":
            m = _load_measurement_file(args.measurement, LifecycleMeasurement, **id_kw)
            accept_lifecycle_budgets(m, args.api_config, args.lifecycle_config, auto_accept=bool(getattr(args, "accept_measured_bounds", False)), **id_kw)
            sys.exit(0)
        elif args.command == "doctor":
            cm = (
                _load_measurement_file(args.clock_measurement, ClockMeasurement, **id_kw)
                if args.clock_measurement is not None
                else live_clock_soak(args.api_config, daemon_detector=_daemon_from_args(args), **id_kw)
            )
            lm = (
                _load_measurement_file(args.lifecycle_measurement, LifecycleMeasurement, **id_kw)
                if args.lifecycle_measurement is not None
                else live_lifecycle_soak(args.api_config, args.lifecycle_config, **id_kw)
            )
            rep = doctor_report(args.api_config, args.lifecycle_config, cm, lm, **id_kw)
            if args.json:
                sys.stdout.write(json.dumps(rep, indent=2) + "\n")
            else:
                sys.stdout.write(format_doctor_report(rep))
            sys.stdout.flush()
            sys.exit(0 if rep["within_accepted_budgets"] else 1)
    except HarnessRefused as error:
        sys.stderr.write("relaybrain-timing-harness refused: " + str(error) + "\n")
        sys.stderr.flush()
        sys.exit(3)


if __name__ == "__main__":
    main()
