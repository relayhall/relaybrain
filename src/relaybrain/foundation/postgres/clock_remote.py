"""[C11] Remote PostgreSQL & Kubernetes ClockEvidenceProvider abstraction.

Provides a unified `ClockEvidenceProvider` interface across deployment profiles:
- `HostUnitClockProvider`: wraps host-unit `ClockCollector` + `association.associate`
- `SoloComposeClockdProvider`: wraps `clockd_client.ClockdEvidence`
- `K8sRemotePgClockProvider`: stateless Kubernetes pod clock & remote HA PG primary verification:
  * verifies kernel container runtime is not a synthetic-clock sandbox (refuses gVisor / Kata / Firecracker / Fargate);
  * verifies pod Linux time namespace via `clock_domain.read_domain("/proc/self")` (0/0 monotonic/boottime offsets);
  * calls read-only `adjtimex(&timex)` (`modes = 0`, zero CAP_SYS_TIME, compatible with RuntimeDefault seccomp) verifying
    kernel synchronization (`STA_UNSYNC == 0`, state != TIME_ERROR);
  * brackets primary PG `clock_timestamp()` query with monotonic `[m0, m1]` and wall `[w0, w1]` reads, failing
    closed if wall step exceeds 1 ms (`max_wall_step_ns = 1_000_000`);
  * verifies `NOT pg_is_in_recovery()`, `transaction_read_only = 'off'`, and `ssl = 'on'`;
  * handles HA primary failover in-process with jittered re-pin (`DisciplineMonitor.repin_primary`), reserving
    `exit 4` strictly for primary evidence unavailability outlasting `EVIDENCE_DEADLINE` (90 s).
"""
from __future__ import annotations

import contextlib
import ctypes
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import random
import threading
import time
from typing import Callable, Protocol, runtime_checkable

from .association import AssociationPinsRefused
from .clock_collector import TTL_NS, ClockUnavailable
from .clock_domain import ClockDomainRefused, read_domain
from .clock_monitor import DisciplineMonitor, Observation
from .clockd_client import PrimaryUnavailable

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
DEFAULT_MAX_WALL_STEP_NS = 1_000_000  # 1 ms (S9)
DEFAULT_MAX_RTT_NS = 25_000_000       # 25 ms query RTT bound
STA_UNSYNC = 0x0040
TIME_ERROR = 5

REJECTED_SANDBOX_MARKERS = (
    "gvisor",
    "runsc",
    "kata-runtime",
    "kata",
    "firecracker",
    "fargate",
)


class _Timex(ctypes.Structure):
    """Exact 64-bit Linux glibc <sys/timex.h> layout (208 bytes verified on x86_64/aarch64)."""

    _fields_ = [
        ("modes", ctypes.c_uint32),
        ("_pad0", ctypes.c_uint32),
        ("offset", ctypes.c_int64),
        ("freq", ctypes.c_int64),
        ("maxerror", ctypes.c_int64),
        ("esterror", ctypes.c_int64),
        ("status", ctypes.c_int32),
        ("_pad1", ctypes.c_int32),
        ("constant", ctypes.c_int64),
        ("precision", ctypes.c_int64),
        ("tolerance", ctypes.c_int64),
        ("_tail", ctypes.c_ubyte * 136),
    ]


@runtime_checkable
class ClockEvidenceProvider(Protocol):
    identity: str

    def sample(
        self, container: str, network: str, address: str, postmaster: str, connection
    ) -> tuple[Observation, Observation]: ...


class HostUnitClockProvider:
    """Adapter around host-unit `ClockCollector` + `association.associate`."""

    def __init__(self, identity: str, collect_host: Callable[[], Observation], associate_fn: Callable) -> None:
        self.identity = identity
        self._collect_host = collect_host
        self._associate_fn = associate_fn

    def sample(
        self, container: str, network: str, address: str, postmaster: str, connection
    ) -> tuple[Observation, Observation]:
        host = self._collect_host()
        primary = self._associate_fn(container, network, address, postmaster, connection, host)
        return host, primary


class SoloComposeClockdProvider:
    """Adapter around Solo-Compose `ClockdEvidence` paired sampling."""

    def __init__(self, identity: str, clockd_sample: Callable) -> None:
        self.identity = identity
        self._clockd_sample = clockd_sample

    def sample(
        self, container: str, network: str, address: str, postmaster: str, connection
    ) -> tuple[Observation, Observation]:
        return self._clockd_sample(container, network, address, postmaster, connection)


def _read_text_if_exists(path: Path, limit: int = 4096) -> str:
    try:
        with open(path, "rb") as fh:
            return fh.read(limit).decode("utf-8", "replace").lower()
    except OSError:
        return ""


def check_k8s_sandbox(
    probe_paths: tuple[Path, ...] | None = None,
    extra_text: str = "",
) -> None:
    """Admit standard Linux kernel containers (runc/crun); refuse synthetic-clock sandboxes."""
    paths = probe_paths or (
        Path("/proc/1/cgroup"),
        Path("/proc/self/cgroup"),
        Path("/proc/version"),
        Path("/sys/class/dmi/id/sys_vendor"),
        Path("/sys/class/dmi/id/product_name"),
        Path("/run/.containerenv"),
    )
    corpus = extra_text.lower() + "\n" + "\n".join(_read_text_if_exists(p) for p in paths)
    for marker in REJECTED_SANDBOX_MARKERS:
        if marker in corpus:
            raise ClockDomainRefused(f"unsupported_sandbox:{marker}")


def read_kernel_timex() -> dict[str, int]:
    """Read-only adjtimex(&timex) with modes=0 (no CAP_SYS_TIME, RuntimeDefault seccomp safe)."""
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    tx = _Timex()
    ctypes.memset(ctypes.byref(tx), 0, ctypes.sizeof(tx))
    tx.modes = 0
    state = int(libc.adjtimex(ctypes.byref(tx)))
    if state < 0:
        err = ctypes.get_errno()
        raise ClockUnavailable(f"adjtimex_failed:errno={err}")
    return {
        "state": state,
        "status": int(tx.status),
        "maxerror_us": int(tx.maxerror),
        "esterror_us": int(tx.esterror),
        "precision_us": int(tx.precision),
        "tolerance_scaled_ppm": int(tx.tolerance),
    }


PRIMARY_CLOCK_SQL = (
    "SELECT clock_timestamp(), pg_is_in_recovery(), "
    "current_setting('transaction_read_only'), "
    "COALESCE((SELECT s.ssl FROM pg_catalog.pg_stat_ssl s WHERE s.pid = pg_catalog.pg_backend_pid()), false), "
    "pg_postmaster_start_time()::text"
)


class K8sRemotePgClockProvider:
    """[C11] Remote primary SQL clock receipt + host kernel adjtimex provider for Kubernetes."""

    def __init__(
        self,
        host_identity: str,
        monitor: DisciplineMonitor | None = None,
        *,
        container: str = "k8s-pg",
        pinned_postmaster: str | None = None,
        proc_dir: str = "/proc/self",
        sandbox_probe_paths: tuple[Path, ...] | None = None,
        sandbox_check: Callable[[], None] | None = None,
        domain_check: Callable[[str], tuple] = read_domain,
        timex_reader: Callable[[], dict[str, int]] = read_kernel_timex,
        mono_ns: Callable[[], int] = time.monotonic_ns,
        wall_ns: Callable[[], int] = time.time_ns,
        max_wall_step_ns: int = DEFAULT_MAX_WALL_STEP_NS,
        max_rtt_ns: int = DEFAULT_MAX_RTT_NS,
        ttl_ns: int = TTL_NS,
        require_ssl: bool = True,
        allow_failover_repin: bool = True,
        repin_jitter_max_s: float = 0.5,
        sleep_fn: Callable[[float], None] = time.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self.identity = host_identity
        self.monitor = monitor
        self.container = container
        self.pinned_postmaster = pinned_postmaster
        self.proc_dir = proc_dir
        self._sandbox_probe_paths = sandbox_probe_paths
        self._sandbox_check = sandbox_check
        self._domain_check = domain_check
        self._timex_reader = timex_reader
        self._mono_ns = mono_ns
        self._wall_ns = wall_ns
        self.max_wall_step_ns = max_wall_step_ns
        self.max_rtt_ns = max_rtt_ns
        self.ttl_ns = ttl_ns
        self.require_ssl = require_ssl
        self.allow_failover_repin = allow_failover_repin
        self.repin_jitter_max_s = repin_jitter_max_s
        self._sleep_fn = sleep_fn
        self._jitter_fn = jitter_fn
        self._lock = threading.Lock()

    def attach_monitor(self, monitor: DisciplineMonitor) -> None:
        self.monitor = monitor

    def read_host_discipline(self) -> Observation:
        if self._sandbox_check is not None:
            self._sandbox_check()
        else:
            check_k8s_sandbox(self._sandbox_probe_paths)
        self._domain_check(self.proc_dir)
        tx = self._timex_reader()
        captured_ns = self._mono_ns()
        synced = tx["state"] != TIME_ERROR and (tx["status"] & STA_UNSYNC) == 0 and tx["state"] >= 0
        error_ns = max(0, (tx["maxerror_us"] + tx["precision_us"]) * 1000)
        tol_ppm = max(1, (abs(int(tx["tolerance_scaled_ppm"])) + 65535) >> 16)
        return Observation(self.identity, captured_ns, captured_ns + self.ttl_ns, error_ns, tol_ppm, synced)

    def collect(self) -> Observation:
        """Host collector interface required by `ClockSupervisor.__init__` and warm-up."""
        return self.read_host_discipline()

    def sample(
        self, container: str, network: str, address: str, postmaster: str, connection
    ) -> tuple[Observation, Observation]:
        host = self.read_host_discipline()
        if not host.synchronized:
            raise ClockUnavailable("host_unsynchronized")

        try:
            tx_ctx = connection.transaction() if hasattr(connection, "transaction") else contextlib.nullcontext()
            with tx_ctx:
                with connection.cursor() as cur:
                    w0 = self._wall_ns()
                    m0 = self._mono_ns()
                    row = cur.execute(PRIMARY_CLOCK_SQL).fetchone()
                    m1 = self._mono_ns()
                    w1 = self._wall_ns()
        except Exception as exc:
            error = PrimaryUnavailable(f"primary_query_failed:{type(exc).__name__}")
            error.clock_host = host
            raise error from exc

        if row is None or len(row) != 5:
            error = PrimaryUnavailable("primary_receipt_malformed")
            error.clock_host = host
            raise error

        pg_dt, in_recovery, tx_ro, ssl_setting, observed_postmaster = row
        if m1 < m0 or w1 < w0:
            raise ClockUnavailable("clock_went_backwards")
        rtt_ns = m1 - m0
        wall_elapsed_ns = w1 - w0
        step_ns = abs(wall_elapsed_ns - rtt_ns)
        if step_ns > self.max_wall_step_ns:
            raise ClockUnavailable(f"wall_step_exceeded:{step_ns}")

        if in_recovery or str(tx_ro).lower() != "off":
            error = PrimaryUnavailable("primary_in_recovery_or_readonly")
            error.clock_host = host
            raise error
        ssl_active = (ssl_setting is True) or (isinstance(ssl_setting, str) and ssl_setting.lower() == "on")
        if self.require_ssl and not ssl_active:
            error = PrimaryUnavailable("primary_ssl_disabled")
            error.clock_host = host
            raise error
        if rtt_ns > self.max_rtt_ns:
            error = PrimaryUnavailable(f"primary_rtt_exceeded:{rtt_ns}")
            error.clock_host = host
            raise error

        eff_container = container or self.container
        expected_pm = self.pinned_postmaster or postmaster
        if observed_postmaster != expected_pm:
            if not self.allow_failover_repin:
                raise AssociationPinsRefused(f"postmaster_changed:{expected_pm}->{observed_postmaster}")
            # §B.2.1: 0 ms fail-closed invalidation before failover jitter sleep.
            with self._lock:
                if self.monitor is not None:
                    self.monitor.invalidate()
            if self.repin_jitter_max_s > 0:
                delay = max(0.0, float(self._jitter_fn(0.0, self.repin_jitter_max_s)))
                if delay > 0:
                    self._sleep_fn(delay)
            with self._lock:
                self.pinned_postmaster = observed_postmaster
                new_identity = f"{eff_container}:{observed_postmaster}"
                if self.monitor is not None:
                    self.monitor.repin_primary(new_identity)
            primary_identity = new_identity
        else:
            primary_identity = f"{eff_container}:{observed_postmaster}"

        if not isinstance(pg_dt, datetime):
            raise ClockUnavailable("primary_timestamp_type")
        pg_utc = pg_dt.astimezone(timezone.utc) if pg_dt.tzinfo is not None else pg_dt.replace(tzinfo=timezone.utc)
        delta = pg_utc - EPOCH
        pg_ns = (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1_000
        mid_m = (m0 + m1) // 2
        mid_w = (w0 + w1) // 2
        skew_ns = abs(pg_ns - mid_w)
        primary_err_ns = host.error_ns + (rtt_ns // 2) + step_ns + skew_ns + 1_000
        primary = Observation(primary_identity, mid_m, mid_m + self.ttl_ns, primary_err_ns, host.drift_ppm, True)
        return host, primary
