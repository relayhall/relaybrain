"""Unit & RuntimeDefault-seccomp tests for ClockEvidenceProvider & K8sRemotePgClockProvider ([C11])."""
import ctypes
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import time
import unittest

from relaybrain.foundation.postgres.access_release import ClockBounds
from relaybrain.foundation.postgres.association import AssociationPinsRefused
from relaybrain.foundation.postgres.clock_collector import TTL_NS, ClockUnavailable
from relaybrain.foundation.postgres.clock_domain import ClockDomainRefused
from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor, Observation
from relaybrain.foundation.postgres.clock_remote import (
    DEFAULT_MAX_WALL_STEP_NS,
    EPOCH,
    STA_UNSYNC,
    TIME_ERROR,
    ClockEvidenceProvider,
    K8sRemotePgClockProvider,
    _Timex,
    check_k8s_sandbox,
    read_kernel_timex,
)
from relaybrain.foundation.postgres.clockd_client import PrimaryUnavailable

BOUNDS = ClockBounds(
    primary_uncertainty_ns=50_000_000,
    verifier_uncertainty_ns=50_000_000,
    rate_ppm=500,
    margin_ns=25_000_000,
    guard_age_ns=500_000_000,
)


class _Cursor:
    def __init__(self, result):
        self._result = result

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql):
        return self

    def fetchone(self):
        return self._result


class _Conn:
    def __init__(self, fn):
        self._fn = fn

    def cursor(self):
        return _Cursor(self._fn())


class K8sClockProviderTests(unittest.TestCase):
    def test_timex_struct_layout_and_readonly_adjtimex_on_linux(self):
        self.assertEqual(ctypes.sizeof(_Timex), 208)
        self.assertEqual(
            (
                _Timex.modes.offset,
                _Timex.freq.offset,
                _Timex.maxerror.offset,
                _Timex.esterror.offset,
                _Timex.status.offset,
                _Timex.precision.offset,
                _Timex.tolerance.offset,
            ),
            (0, 16, 24, 32, 40, 56, 64),
        )
        # Real read-only adjtimex(modes=0) succeeds without CAP_SYS_TIME
        tx = read_kernel_timex()
        self.assertIn("state", tx)
        self.assertIn("status", tx)

    def test_sandbox_check_refuses_gvisor_kata_fargate_and_admits_runc(self):
        with tempfile.TemporaryDirectory() as tmp:
            cg = Path(tmp) / "cgroup"
            cg.write_text("0::/kubepods/pod123/cri-containerd-abc.scope\n", "utf-8")
            check_k8s_sandbox(probe_paths=(cg,))
            for marker in ("gVisor", "runsc", "kata-runtime", "firecracker", "fargate"):
                with self.subTest(marker=marker):
                    cg.write_text(f"0::/{marker}/abc\n", "utf-8")
                    with self.assertRaises(ClockDomainRefused):
                        check_k8s_sandbox(probe_paths=(cg,))

    def test_valid_sample_computes_bounds_and_satisfies_monitor(self):
        base_mono = 1_000_000_000_000
        base_wall = 1_795_000_000_000_000_000  # ~2026
        m_seq = iter([base_mono, base_mono + 100_000, base_mono + 1_100_000])
        w_seq = iter([base_wall, base_wall + 1_000_000])
        pg_dt = EPOCH + timedelta(seconds=1_795_000_000, microseconds=500)

        monitor = DisciplineMonitor(BOUNDS, "pod-1", "k8s-pg:stamp-1", clock=lambda: base_mono + 2_000_000)
        provider = K8sRemotePgClockProvider(
            "pod-1",
            monitor,
            container="k8s-pg",
            pinned_postmaster="stamp-1",
            sandbox_check=lambda: None,
            domain_check=lambda p: ("time:[1]", b"monotonic 0 0\nboottime 0 0\n"),
            timex_reader=lambda: {
                "state": 0,
                "status": 0,
                "maxerror_us": 1000,
                "esterror_us": 100,
                "precision_us": 1,
                "tolerance_scaled_ppm": 100 << 16,
            },
            mono_ns=lambda: next(m_seq),
            wall_ns=lambda: next(w_seq),
        )
        self.assertIsInstance(provider, ClockEvidenceProvider)
        conn = _Conn(lambda: (pg_dt, False, "off", "on", "stamp-1"))
        host, primary = provider.sample("k8s-pg", "", "", "stamp-1", conn)
        monitor.update(host, primary)
        self.assertTrue(host.synchronized)
        self.assertTrue(primary.synchronized)
        self.assertTrue(monitor())

    def test_wall_step_detector_refuses_jump_above_1ms(self):
        base_mono = 1_000_000_000_000
        base_wall = 1_795_000_000_000_000_000
        # mono advances 1 ms while wall jumps 5 ms (> 1 ms step limit)
        m_seq = iter([base_mono, base_mono + 10_000, base_mono + 1_010_000])
        w_seq = iter([base_wall, base_wall + 5_000_000])
        pg_dt = EPOCH + timedelta(seconds=1_795_000_000, microseconds=500)

        provider = K8sRemotePgClockProvider(
            "pod-1",
            sandbox_check=lambda: None,
            domain_check=lambda p: ("t", b""),
            timex_reader=lambda: {"state": 0, "status": 0, "maxerror_us": 100, "esterror_us": 10, "precision_us": 1, "tolerance_scaled_ppm": 0},
            mono_ns=lambda: next(m_seq),
            wall_ns=lambda: next(w_seq),
            max_wall_step_ns=DEFAULT_MAX_WALL_STEP_NS,
        )
        conn = _Conn(lambda: (pg_dt, False, "off", "on", "stamp-1"))
        with self.assertRaisesRegex(ClockUnavailable, "wall_step_exceeded"):
            provider.sample("k8s-pg", "", "", "stamp-1", conn)

    def test_unsync_host_raises_clock_unavailable_not_primary_unavailable(self):
        provider = K8sRemotePgClockProvider(
            "pod-1",
            sandbox_check=lambda: None,
            domain_check=lambda p: ("t", b""),
            timex_reader=lambda: {"state": TIME_ERROR, "status": STA_UNSYNC, "maxerror_us": 0, "esterror_us": 0, "precision_us": 1, "tolerance_scaled_ppm": 0},
        )
        with self.assertRaises(ClockUnavailable) as caught:
            provider.sample("k8s-pg", "", "", "stamp-1", _Conn(lambda: None))
        self.assertNotIsInstance(caught.exception, PrimaryUnavailable)

    def test_primary_in_recovery_readonly_or_ssl_off_refuses(self):
        base_mono = 1_000_000_000_000
        base_wall = 1_795_000_000_000_000_000
        pg_dt = EPOCH + timedelta(seconds=1_795_000_000)

        for row in (
            (pg_dt, True, "off", "on", "stamp-1"),
            (pg_dt, False, "on", "on", "stamp-1"),
            (pg_dt, False, "off", "off", "stamp-1"),
        ):
            with self.subTest(row=row[1:]):
                m_seq = iter([base_mono, base_mono + 10_000, base_mono + 500_000])
                w_seq = iter([base_wall, base_wall + 490_000])
                provider = K8sRemotePgClockProvider(
                    "pod-1",
                    sandbox_check=lambda: None,
                    domain_check=lambda p: ("t", b""),
                    timex_reader=lambda: {"state": 0, "status": 0, "maxerror_us": 100, "esterror_us": 10, "precision_us": 1, "tolerance_scaled_ppm": 0},
                    mono_ns=lambda: next(m_seq),
                    wall_ns=lambda: next(w_seq),
                )
                with self.assertRaises(PrimaryUnavailable):
                    provider.sample("k8s-pg", "", "", "stamp-1", _Conn(lambda r=row: r))

    def test_failover_jittered_repin_updates_monitor_without_exiting(self):
        base_mono = 1_000_000_000_000
        base_wall = 1_795_000_000_000_000_000
        pg_dt = EPOCH + timedelta(seconds=1_795_000_000, microseconds=100)
        sleeps = []
        monitor = DisciplineMonitor(BOUNDS, "pod-1", "k8s-pg:stamp-1", clock=lambda: base_mono + 2_000_000)
        m_seq = iter([base_mono, base_mono + 10_000, base_mono + 500_000])
        w_seq = iter([base_wall, base_wall + 490_000])
        provider = K8sRemotePgClockProvider(
            "pod-1",
            monitor,
            container="k8s-pg",
            pinned_postmaster="stamp-1",
            sandbox_check=lambda: None,
            domain_check=lambda p: ("t", b""),
            timex_reader=lambda: {"state": 0, "status": 0, "maxerror_us": 100, "esterror_us": 10, "precision_us": 1, "tolerance_scaled_ppm": 0},
            mono_ns=lambda: next(m_seq),
            wall_ns=lambda: next(w_seq),
            allow_failover_repin=True,
            repin_jitter_max_s=0.4,
            jitter_fn=lambda lo, hi: 0.123,
            sleep_fn=sleeps.append,
        )
        invalid_during_sleep = []
        def _check_sleep(delay):
            sleeps.append(delay)
            invalid_during_sleep.append(monitor())
        provider._sleep_fn = _check_sleep
        now_pre = base_mono
        monitor.update(Observation("pod-1", now_pre, now_pre + TTL_NS, 100, 10, True), Observation("k8s-pg:stamp-1", now_pre, now_pre + TTL_NS, 100, 10, True))
        self.assertTrue(monitor())
        host, primary = provider.sample("k8s-pg", "", "", "stamp-1", _Conn(lambda: (pg_dt, False, "off", True, "stamp-2")))
        self.assertEqual(sleeps, [0.123])
        self.assertEqual(invalid_during_sleep, [False], "monitor must invalidate at 0 ms BEFORE sleeping")
        self.assertEqual(provider.pinned_postmaster, "stamp-2")
        self.assertEqual(monitor.identities, ("pod-1", "k8s-pg:stamp-2"))
        monitor.update(host, primary)
        self.assertTrue(monitor())

    def test_collect_uses_maxerror_us_and_sql_queries_pg_stat_ssl(self):
        from relaybrain.foundation.postgres.clock_remote import PRIMARY_CLOCK_SQL
        self.assertIn("pg_stat_ssl", PRIMARY_CLOCK_SQL)
        self.assertIn("pg_backend_pid()", PRIMARY_CLOCK_SQL)
        self.assertNotIn("current_setting('ssl')", PRIMARY_CLOCK_SQL)
        provider = K8sRemotePgClockProvider(
            "pod-max",
            sandbox_check=lambda: None,
            domain_check=lambda p: ("t", b""),
            timex_reader=lambda: {"state": 0, "status": 0, "maxerror_us": 2500, "esterror_us": 5, "precision_us": 7, "tolerance_scaled_ppm": 0},
            mono_ns=lambda: 5000,
        )
        obs = provider.collect()
        self.assertEqual(obs.error_ns, (2500 + 7) * 1000)


if __name__ == "__main__":
    unittest.main()
