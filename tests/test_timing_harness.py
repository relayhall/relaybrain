"""Two-part timing harness, operator accept flow, and doctor drift reporting (D1 §3.7, §4, §6; slice D1-c).

Covers:
1. Active discipline daemon maximum poll interval from configuration (systemd-timesyncd PollIntervalMaxSec with
   2048 s default and drop-in precedence; chrony rtcsync requirement and maxpoll across server/pool/peer sources
   with 1024 s default) and required clock soak duration >= max(20 min, 2 * max_poll_seconds).
2. Bounded load generation (LOAD_DESCRIPTION and HarnessLoad: privilege-free SQL transactions on the primary plus
   bounded CPU digest rounds) suitable for a host that also runs the RelayHall core stack (N9).
3. Part 1 (clock soak) measurement validation and one documented rule computing ClockBounds with zero defaults,
   refusing short soaks, unloaded runs, or violated verifier/primary budgets.
4. Part 2 (lifecycle soak, >= 20 min on the exporter -> volume -> loader path) measurement validation and one
   documented rule computing (Admission, renewal_seconds), refusing short soaks, stalled exporters, unaccepted
   clock bounds, or violated loader inequalities.
5. Operator accept flow: displays raw measurements and computed budgets, writes api.json / lifecycle.json only
   after explicit acceptance, and leaves configuration files byte-for-byte untouched on refusal or EOF.
6. relaybrain doctor re-measurement and drift reporting: compares recomputed budgets against accepted budgets
   per field, reports drift and whether any budget is exceeded, never rewrites running configuration files, and
   states that a new budget is a fresh accept plus a restart.
"""
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from relaybrain.foundation.postgres import clock_collector as cc
from relaybrain.foundation.postgres.access_release import ClockBounds
from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor, Observation
from relaybrain.foundation.postgres.deployment_config import load_api_config, load_lifecycle_config
from relaybrain.foundation.postgres.lifecycle import Admission
from relaybrain import timing_harness as th

ROOT = Path(__file__).resolve().parents[1]
BOOT = "a" * 8 + "-" + "b" * 4 + "-" + "c" * 4 + "-" + "d" * 4 + "-" + "e" * 12


def systemctl_output(active_unit, invocation="1" * 32, alias_target=None):
    blocks = []
    for unit in cc.DAEMONS:
        if unit == active_unit:
            blocks.append("Id=%s\nActiveState=active\nInvocationID=%s" % (alias_target or unit, invocation))
        else:
            blocks.append("Id=%s\nActiveState=inactive\nInvocationID=" % unit)
    return ("\n\n".join(blocks) + "\n").encode("ascii")


class FakeClock:
    def __init__(self, start=1000.0):
        self.now = float(start)

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += max(0.0, float(seconds))


class DaemonPollIntervalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        path.chmod(0o644)
        return str(path)

    def test_timesyncd_default_is_2048_and_requires_4096_second_soak(self):
        absent = str(self.root / "absent.conf")
        self.assertEqual(th.timesyncd_max_poll_seconds((absent,)), 2048)
        self.assertEqual(th.required_clock_soak_seconds(2048), 4096)

        commented = self.write("timesyncd.conf", "[Time]\n#PollIntervalMaxSec=2048\nNTP=time.example.org\n")
        self.assertEqual(th.timesyncd_max_poll_seconds((commented,)), 2048)

        other_section = self.write("other.conf", "[Other]\nPollIntervalMaxSec=128\n[Time]\n")
        self.assertEqual(th.timesyncd_max_poll_seconds((other_section,)), 2048)

    def test_timesyncd_reads_poll_interval_from_config_and_dropins_in_precedence_order(self):
        base = self.write("timesyncd.conf", "[Time]\nPollIntervalMinSec=32\nPollIntervalMaxSec=1024\n")
        self.assertEqual(th.timesyncd_max_poll_seconds((base,)), 1024)
        self.assertEqual(th.required_clock_soak_seconds(1024), 2048)

        drop_dir = self.root / "timesyncd.conf.d"
        drop_dir.mkdir()
        self.write("timesyncd.conf.d/10-short.conf", "[Time]\nPollIntervalMaxSec=5min\n")
        self.assertEqual(th.timesyncd_max_poll_seconds((base, str(drop_dir))), 300)
        self.assertEqual(th.required_clock_soak_seconds(300), 1200)

        self.write("timesyncd.conf.d/20-compound.conf", "[Time]\nPollIntervalMaxSec=34min 8s\n")
        self.assertEqual(th.timesyncd_max_poll_seconds((base, str(drop_dir))), 2048)

        self.write("timesyncd.conf.d/30-reset.conf", "[Time]\nPollIntervalMaxSec=\n")
        self.assertEqual(th.timesyncd_max_poll_seconds((base, str(drop_dir))), 2048)

    def test_timesyncd_refuses_min_above_max_bad_values_or_symlinks(self):
        for bad in (
            "[Time]\nPollIntervalMinSec=1024\nPollIntervalMaxSec=512\n",
            "[Time]\nPollIntervalMaxSec=0\n",
            "[Time]\nPollIntervalMaxSec=-10\n",
            "[Time]\nPollIntervalMaxSec=notanumber\n",
            "[Time]\nPollIntervalMaxSec=10fortnights\n",
        ):
            with self.subTest(bad=bad):
                cfg = self.write("bad.conf", bad)
                with self.assertRaises(th.HarnessRefused):
                    th.timesyncd_max_poll_seconds((cfg,))

        real = self.write("real.conf", "[Time]\nPollIntervalMaxSec=1024\n")
        link = self.root / "link.conf"
        os.symlink(real, link)
        with self.assertRaises(th.HarnessRefused):
            th.timesyncd_max_poll_seconds((str(link),))

    def test_chrony_requires_rtcsync_and_reads_max_source_poll(self):
        no_rtc = self.write("chrony.conf", "pool pool.ntp.org iburst\n")
        with self.assertRaisesRegex(th.HarnessRefused, "rtcsync"):
            th.chrony_max_poll_seconds((no_rtc,))

        default_poll = self.write("chrony.conf", "pool pool.ntp.org iburst\nrtcsync\n")
        self.assertEqual(th.chrony_max_poll_seconds((default_poll,)), 1024)
        self.assertEqual(th.required_clock_soak_seconds(1024), 2048)

        conf_d = self.root / "chrony.d"
        conf_d.mkdir()
        self.write("chrony.d/sources.conf", "server s1.example.org minpoll 4 maxpoll 8 iburst\npeer s2.example.org maxpoll 11\n")
        with_confdir = self.write("chrony.conf", "rtcsync\nconfdir %s\n" % conf_d)
        self.assertEqual(th.chrony_max_poll_seconds((with_confdir,)), 2048)
        self.assertEqual(th.required_clock_soak_seconds(2048), 4096)

        short_poll = self.write("chrony_short.conf", "rtcsync\nserver s1.example.org maxpoll 7\n")
        self.assertEqual(th.chrony_max_poll_seconds((short_poll,)), 128)
        self.assertEqual(th.required_clock_soak_seconds(128), 1200)

    def test_chrony_refuses_missing_sources_or_invalid_poll_bounds(self):
        for bad in (
            "rtcsync\n",
            "rtcsync\nserver\n",
            "rtcsync\nserver s1.example.org maxpoll\n",
            "rtcsync\nserver s1.example.org maxpoll abc\n",
            "rtcsync\nserver s1.example.org maxpoll -1\n",
            "rtcsync\nserver s1.example.org maxpoll 25\n",
            "rtcsync\nserver s1.example.org minpoll 10 maxpoll 8\n",
        ):
            with self.subTest(bad=bad):
                cfg = self.write("chrony_bad.conf", bad)
                with self.assertRaises(th.HarnessRefused):
                    th.chrony_max_poll_seconds((cfg,))

    def test_detect_daemon_max_poll_uses_active_discipline_daemon(self):
        ts_cfg = self.write("timesyncd.conf", "[Time]\nPollIntervalMaxSec=1500\n")
        ch_cfg = self.write("chrony.conf", "rtcsync\nserver s1.example.org maxpoll 11\n")

        unit, poll, req = th.detect_daemon_max_poll(
            systemctl_show=lambda: systemctl_output(cc.TIMESYNCD),
            timesyncd_configs=(ts_cfg,),
            chrony_configs=(ch_cfg,),
        )
        self.assertEqual((unit, poll, req), (cc.TIMESYNCD, 1500, 3000))

        unit, poll, req = th.detect_daemon_max_poll(
            systemctl_show=lambda: systemctl_output("chrony.service"),
            timesyncd_configs=(ts_cfg,),
            chrony_configs=(ch_cfg,),
        )
        self.assertEqual((unit, poll, req), ("chrony.service", 2048, 4096))

        with self.assertRaises(th.HarnessRefused):
            th.detect_daemon_max_poll(
                systemctl_show=lambda: b"Id=systemd-timesyncd.service\nActiveState=inactive\nInvocationID=\n",
                timesyncd_configs=(ts_cfg,),
                chrony_configs=(ch_cfg,),
            )


class HarnessLoadTests(unittest.TestCase):
    def test_load_description_names_sql_and_cpu_workers_for_shared_core_host(self):
        self.assertIn("relaybrain-pg", th.LOAD_DESCRIPTION)
        self.assertIn("relayhall", th.LOAD_DESCRIPTION.lower())
        self.assertIn("advisory lock", th.LOAD_DESCRIPTION)
        self.assertIn("SHA-256", th.LOAD_DESCRIPTION)

    def test_load_runner_executes_sql_transactions_and_cpu_rounds_and_stops_cleanly(self):
        statements = []

        class FakeCursor:
            def execute(self, sql, params=()):
                statements.append(sql)
            def fetchone(self):
                return (1,)
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        class FakeConn:
            def cursor(self):
                return FakeCursor()
            def commit(self):
                statements.append("COMMIT")
            def close(self):
                statements.append("CLOSE")

        with th.HarnessLoad(connect=FakeConn, sql_workers=2, pause_seconds=0.001) as load:
            while load.transactions < 4 or load.cpu_rounds < 2:
                load.step_wait(0.005)
            tx, cpu = load.snapshot()
        self.assertGreaterEqual(tx, 4)
        self.assertGreaterEqual(cpu, 2)
        # The provisioned logins hold no TEMPORARY and no table privilege for this: no DDL, no table write.
        self.assertTrue(any("txid_current" in s for s in statements))
        self.assertTrue(any("pg_advisory_xact_lock" in s for s in statements))
        for statement in statements:
            self.assertNotRegex(statement.upper(), r"\b(CREATE|INSERT|UPDATE|DELETE|TEMP)\b")
        self.assertIn("COMMIT", statements)
        self.assertIn("CLOSE", statements)


class ClockHarnessAndBoundsTests(unittest.TestCase):
    def test_run_clock_soak_records_maxima_and_enforces_required_duration(self):
        clock = FakeClock()
        samples = [
            (250_000, 12_000, 500, 1_800_000),
            (410_000, 19_000, 500, 3_200_000),
            (320_000, 15_000, 500, 2_100_000),
        ]
        idx = [0]

        def sample_fn():
            item = samples[idx[0] % len(samples)]
            idx[0] += 1
            return {
                "synchronized": True,
                "error_ns": item[0],
                "bracket_ns": item[1],
                "drift_ppm": item[2],
                "association_ns": item[3],
            }

        measurement = th.run_clock_soak(
            daemon_detector=lambda: (cc.TIMESYNCD, 2048, 4096),
            sample_fn=sample_fn,
            load_counts=(120, 85),
            sample_interval=600.0,
            clock=clock,
            sleep=clock.sleep,
        )
        self.assertEqual(measurement.daemon, cc.TIMESYNCD)
        self.assertEqual(measurement.max_poll_seconds, 2048)
        self.assertEqual(measurement.required_duration_seconds, 4096)
        self.assertGreaterEqual(measurement.duration_seconds, 4096.0)
        self.assertEqual(measurement.max_error_ns, 410_000)
        self.assertEqual(measurement.max_bracket_ns, 19_000)
        self.assertEqual(measurement.max_drift_ppm, 500)
        self.assertEqual(measurement.max_association_ns, 3_200_000)
        self.assertEqual((measurement.load_transactions, measurement.load_cpu_rounds), (120, 85))

        short_clock = FakeClock()
        with self.assertRaisesRegex(th.HarnessRefused, "soak duration"):
            th.run_clock_soak(
                duration_seconds=4095,
                daemon_detector=lambda: (cc.TIMESYNCD, 2048, 4096),
                sample_fn=sample_fn,
                load_counts=(10, 10),
                sample_interval=600.0,
                clock=short_clock,
                sleep=short_clock.sleep,
            )

        unsync_clock = FakeClock()
        with self.assertRaisesRegex(th.HarnessRefused, "not synchronized"):
            th.run_clock_soak(
                daemon_detector=lambda: (cc.TIMESYNCD, 2048, 4096),
                sample_fn=lambda: {
                    "synchronized": False,
                    "error_ns": 250_000,
                    "bracket_ns": 12_000,
                    "drift_ppm": 500,
                    "association_ns": 1_800_000,
                },
                load_counts=(10, 10),
                sample_interval=600.0,
                clock=unsync_clock,
                sleep=unsync_clock.sleep,
            )

    def test_compute_clock_bounds_follows_documented_rule_with_no_defaults(self):
        m = th.ClockMeasurement(
            daemon=cc.TIMESYNCD,
            max_poll_seconds=2048,
            required_duration_seconds=4096,
            duration_seconds=4100.0,
            sample_count=8200,
            max_error_ns=500_000,
            max_bracket_ns=20_000,
            max_drift_ppm=500,
            max_association_ns=2_500_000,
            load_transactions=400,
            load_cpu_rounds=300,
        )
        bounds = th.compute_clock_bounds(m)
        ttl_drift = (cc.TTL_NS * 500 + 999_999) // 1_000_000
        expected_uncertainty = 2 * 500_000 + ttl_drift
        self.assertEqual(bounds, ClockBounds(
            primary_uncertainty_ns=expected_uncertainty,
            verifier_uncertainty_ns=expected_uncertainty,
            rate_ppm=500,
            margin_ns=2_500_000,
            guard_age_ns=10_000_000,
        ))
        bounds.validate()
        monitor = DisciplineMonitor(bounds, "host-id", "primary-id", clock=lambda: 1000 + cc.TTL_NS - 1)
        obs_h = Observation("host-id", 1000, 1000 + cc.TTL_NS, m.max_error_ns, m.max_drift_ppm, True)
        obs_p = Observation("primary-id", 1000, 1000 + cc.TTL_NS, m.max_error_ns, m.max_drift_ppm, True)
        monitor.update(obs_h, obs_p)
        self.assertTrue(monitor())

    def test_compute_clock_bounds_refuses_when_verifier_or_primary_budgets_violated(self):
        base = dict(
            daemon=cc.TIMESYNCD,
            max_poll_seconds=2048,
            required_duration_seconds=4096,
            duration_seconds=4100.0,
            sample_count=100,
            max_error_ns=500_000,
            max_bracket_ns=20_000,
            max_drift_ppm=500,
            max_association_ns=2_500_000,
            load_transactions=50,
            load_cpu_rounds=50,
        )
        for reason, override in (
            ("short soak", dict(duration_seconds=4095.0)),
            ("unloaded sql", dict(load_transactions=0)),
            ("unloaded cpu", dict(load_cpu_rounds=0)),
            ("uncertainty exceeds 10s grace", dict(max_error_ns=5_000_000_001)),
            ("association reaches sample TTL", dict(max_association_ns=cc.TTL_NS)),
            ("bracket exceeds guard age", dict(max_bracket_ns=6_000_000, max_association_ns=2_000_000)),
            ("drift exceeds 1e6 ppm", dict(max_drift_ppm=1_000_001)),
        ):
            with self.subTest(reason=reason):
                with self.assertRaises(th.HarnessRefused):
                    th.compute_clock_bounds(th.ClockMeasurement(**{**base, **override}))


class LifecycleHarnessAndBudgetsTests(unittest.TestCase):
    def test_run_lifecycle_soak_measures_delivered_renewal_and_apply_time(self):
        clock = FakeClock(0.0)
        # Snapshots delivered every 15 s, with one stretched 24.0 s gap under load.
        schedule = []
        t = 0.0
        gen = 1
        while t <= 1250.0:
            schedule.append((t, gen, 0.35 if gen != 5 else 0.62))
            t += 24.0 if gen == 4 else 15.0
            gen += 1

        def snapshot_at():
            now = clock()
            current = schedule[0]
            for item in schedule:
                if item[0] <= now:
                    current = item
                else:
                    break
            return json.dumps({"gen": current[1], "iat": int(current[0]), "exp": int(current[0]) + 60,
                               "apply": current[2]}).encode("utf-8")

        def apply_fn(raw):
            data = json.loads(raw.decode("utf-8"))
            clock.sleep(data["apply"])
            return {"generation": data["gen"], "iat": data["iat"], "exp": data["exp"]}

        m = th.run_lifecycle_soak(
            duration_seconds=1200,
            snapshot_reader=snapshot_at,
            apply_fn=apply_fn,
            load_counts=(240, 190),
            poll_interval=1.0,
            clock=clock,
            sleep=clock.sleep,
        )
        self.assertEqual(m.required_duration_seconds, 1200)
        self.assertGreaterEqual(m.duration_seconds, 1200.0)
        self.assertGreaterEqual(m.renewal_count, 70)
        self.assertEqual(m.min_lifetime_seconds, 60)
        self.assertGreaterEqual(m.max_renewal_seconds, 24.0)
        self.assertLess(m.max_renewal_seconds, 26.0)
        self.assertAlmostEqual(m.max_apply_seconds, 0.62, places=3)

    def test_run_lifecycle_soak_refuses_short_soak_stalled_exporter_or_rollback(self):
        clock = FakeClock(0.0)
        with self.assertRaisesRegex(th.HarnessRefused, "soak duration"):
            th.run_lifecycle_soak(
                duration_seconds=1199,
                snapshot_reader=lambda: b"x",
                apply_fn=lambda raw: {"generation": 1, "iat": 0, "exp": 60},
                load_counts=(10, 10),
                clock=clock,
                sleep=clock.sleep,
            )

        # Exporter renews twice at t=0 and t=15, then stalls for the remaining 1185 s of the 1200 s soak.
        clock2 = FakeClock(0.0)
        def stalled_reader():
            gen = 1 if clock2() < 15.0 else 2
            iat = 0 if gen == 1 else 15
            return json.dumps({"generation": gen, "iat": iat, "exp": iat + 60}).encode("utf-8")

        def apply_stalled(raw):
            clock2.sleep(0.1)
            return json.loads(raw.decode("utf-8"))

        m_stalled = th.run_lifecycle_soak(
            duration_seconds=1200,
            snapshot_reader=stalled_reader,
            apply_fn=apply_stalled,
            load_counts=(50, 50),
            poll_interval=5.0,
            clock=clock2,
            sleep=clock2.sleep,
        )
        # Trailing stall (> 1180 s) is captured in max_renewal_seconds, so compute_lifecycle_budgets refuses!
        self.assertGreater(m_stalled.max_renewal_seconds, 1100.0)
        bounds = ClockBounds(2_000_000, 2_000_000, 500, 2_000_000, 8_000_000)
        with self.assertRaisesRegex(th.HarnessRefused, "headroom|inequality"):
            th.compute_lifecycle_budgets(m_stalled, bounds)

        # Changed snapshot bytes whose generation does not advance must be refused immediately.
        clock3 = FakeClock(0.0)
        with self.assertRaisesRegex(th.HarnessRefused, "generation did not advance"):
            th.run_lifecycle_soak(
                duration_seconds=1200,
                snapshot_reader=lambda: json.dumps(
                    {"generation": 5, "iat": int(clock3()), "exp": int(clock3()) + 60}
                ).encode("utf-8"),
                apply_fn=lambda raw: (clock3.sleep(0.1), json.loads(raw.decode("utf-8")))[1],
                load_counts=(50, 50),
                poll_interval=15.0,
                clock=clock3,
                sleep=clock3.sleep,
            )

    def test_compute_lifecycle_budgets_follows_documented_rule_and_enforces_loader_inequality(self):
        bounds = ClockBounds(250_000_000, 250_000_000, 500, 2_500_000, 10_000_000)
        m = th.LifecycleMeasurement(
            required_duration_seconds=1200,
            duration_seconds=1205.0,
            renewal_count=80,
            min_lifetime_seconds=60,
            max_renewal_seconds=22.4,
            max_apply_seconds=0.45,
            load_transactions=300,
            load_cpu_rounds=250,
        )
        admission, renewal = th.compute_lifecycle_budgets(m, bounds)
        self.assertEqual(admission, Admission(
            minimum_lifetime=60,
            measured_renewal_seconds=22.4,
            measured_apply_seconds=0.45,
            skew_bound_seconds=0.5,
            safety_margin_seconds=0.9,
            sample_duration_seconds=1205.0,
        ))
        self.assertEqual(renewal, 11)
        admission.validate()
        self.assertLessEqual(renewal, admission.measured_renewal_seconds)
        self.assertLess(
            renewal + admission.measured_apply_seconds + admission.skew_bound_seconds + admission.safety_margin_seconds,
            admission.minimum_lifetime,
        )

        # Violates loader inequality: renewal + apply + skew + margin >= minimum_lifetime
        m_bad = th.LifecycleMeasurement(
            required_duration_seconds=1200,
            duration_seconds=1205.0,
            renewal_count=25,
            min_lifetime_seconds=45,
            max_renewal_seconds=42.0,
            max_apply_seconds=1.5,
            load_transactions=300,
            load_cpu_rounds=250,
        )
        with self.assertRaisesRegex(th.HarnessRefused, "headroom|inequality"):
            th.compute_lifecycle_budgets(m_bad, bounds)


class AcceptFlowAndDoctorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cas = self.root / "cas"
        self.cas.mkdir()
        self.native_pw = self._secret("native.pw", "native-secret\n")
        self.channel_pw = self._secret("channel.pw", "channel-secret\n")
        self.lifecycle_pw = self._secret("lifecycle.pw", "lifecycle-secret\n")
        self.channel_sec = self._secret("channel.secret", "bearer-secret\n")
        self.ca = self._secret("ca.pem", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", 0o600)
        pem = Ed25519PrivateKey.generate().public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        self.pub = self._secret("k1.pem", pem, 0o644)
        self.snapshot = self._secret("snapshot.jwt", "eyJ0eXAiOiJKV1QifQ.e30.sig\n", 0o600)

        self.api_path = self.root / "api.json"
        self.lifecycle_path = self.root / "lifecycle.json"
        self._write_json(self.api_path, {
            "schema_version": 1,
            "deployment": {
                "id": "11111111-2222-4333-8444-555555555555",
                "issuer": "https://relayhall.example",
                "audience": "https://relaybrain.example",
                "chain": "66666666-7777-4888-8999-aaaaaaaaaaaa",
            },
            "database": {
                "host": "pg.internal",
                "hostaddr": "198.51.100.20",
                "port": 5432,
                "dbname": "relaybrain",
                "sslrootcert_file": str(self.ca),
                "connect_timeout": 3,
            },
            "logins": {
                "native": {"user": "relaybrain_native", "password_file": str(self.native_pw)},
                "channel": {"user": "relaybrain_channel", "password_file": str(self.channel_pw)},
            },
            "channel_secret_file": str(self.channel_sec),
            "public_key_files": {"k1": str(self.pub)},
            "cas": str(self.cas),
            "categories": ["relaybrain:note"],
            "resources": {"replicas": 1, "database_budget": 32},
            "clock": {
                "clockd": {"socket": "/run/relaybrain-clockd/clockd.sock", "uid": 1002},
                "bounds": {
                    "primary_uncertainty_ns": 0,
                    "verifier_uncertainty_ns": 0,
                    "rate_ppm": 0,
                    "margin_ns": 0,
                    "guard_age_ns": 0,
                },
            },
            "server": {"host": "127.0.0.1", "port": 8765},
            "startup_timeout": 5,
            "ready_wait": 3,
        })
        self._write_json(self.lifecycle_path, {
            "schema_version": 1,
            "deployment": {
                "id": "11111111-2222-4333-8444-555555555555",
                "issuer": "https://relayhall.example",
                "audience": "https://relaybrain.example",
            },
            "database": {
                "host": "pg.internal",
                "hostaddr": "198.51.100.20",
                "dbname": "relaybrain",
                "sslrootcert_file": str(self.ca),
            },
            "login": {"user": "relaybrain_lifecycle", "password_file": str(self.lifecycle_pw)},
            "public_key_files": {"k1": str(self.pub)},
            "config_version": "rev-1",
            "admission": {
                "minimum_lifetime": 60,
                "measured_renewal_seconds": 0,
                "measured_apply_seconds": 0,
                "skew_bound_seconds": 0,
                "safety_margin_seconds": 0,
                "sample_duration_seconds": 0,
            },
            "snapshot_file": str(self.snapshot),
            "renewal_seconds": 0,
        })
        self.clock_measurement = th.ClockMeasurement(
            daemon=cc.TIMESYNCD,
            max_poll_seconds=2048,
            required_duration_seconds=4096,
            duration_seconds=4100.0,
            sample_count=8200,
            max_error_ns=400_000,
            max_bracket_ns=15_000,
            max_drift_ppm=500,
            max_association_ns=2_000_000,
            load_transactions=400,
            load_cpu_rounds=300,
        )
        self.lifecycle_measurement = th.LifecycleMeasurement(
            required_duration_seconds=1200,
            duration_seconds=1205.0,
            renewal_count=80,
            min_lifetime_seconds=60,
            max_renewal_seconds=20.0,
            max_apply_seconds=0.35,
            load_transactions=300,
            load_cpu_rounds=250,
        )

    def _secret(self, name, content, mode=0o600):
        path = self.root / name
        path.write_text(content, encoding="utf-8")
        path.chmod(mode)
        return path

    def _write_json(self, path, data):
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        path.chmod(0o600)

    def test_accept_clock_bounds_writes_only_on_explicit_operator_acceptance(self):
        before = self.api_path.read_bytes()
        for answer in ("no", "", "n", "maybe"):
            out = io.StringIO()
            with self.assertRaisesRegex(th.HarnessRefused, "accept"):
                th.accept_clock_bounds(self.clock_measurement, str(self.api_path), input_fn=lambda _p="": answer, output=out)
            self.assertEqual(self.api_path.read_bytes(), before)

        def raise_eof(_prompt=""):
            raise EOFError()

        with self.assertRaisesRegex(th.HarnessRefused, "accept"):
            th.accept_clock_bounds(self.clock_measurement, str(self.api_path), input_fn=raise_eof, output=io.StringIO())
        self.assertEqual(self.api_path.read_bytes(), before)

        out = io.StringIO()
        accepted = th.accept_clock_bounds(self.clock_measurement, str(self.api_path), input_fn=lambda _p="": "yes", output=out)
        self.assertIn("primary_uncertainty_ns", out.getvalue())
        self.assertIn("400000", out.getvalue())
        loaded = load_api_config(str(self.api_path))
        self.assertEqual(loaded.bounds, accepted)

    def test_accept_lifecycle_budgets_requires_accepted_clock_bounds_and_operator_acceptance(self):
        lc_before = self.lifecycle_path.read_bytes()
        # Clock bounds in api.json are still 0 -> must refuse before prompting!
        prompted = []
        with self.assertRaisesRegex(th.HarnessRefused, "clock bounds"):
            th.accept_lifecycle_budgets(
                self.lifecycle_measurement,
                str(self.api_path),
                str(self.lifecycle_path),
                input_fn=lambda p="": prompted.append(p) or "yes",
                output=io.StringIO(),
            )
        self.assertEqual(prompted, [])
        self.assertEqual(self.lifecycle_path.read_bytes(), lc_before)

        # Accept clock bounds first.
        th.accept_clock_bounds(self.clock_measurement, str(self.api_path), input_fn=lambda _p="": "yes", output=io.StringIO())

        # Decline lifecycle budgets -> lifecycle.json stays untouched.
        with self.assertRaisesRegex(th.HarnessRefused, "accept"):
            th.accept_lifecycle_budgets(
                self.lifecycle_measurement,
                str(self.api_path),
                str(self.lifecycle_path),
                input_fn=lambda _p="": "no",
                output=io.StringIO(),
            )
        self.assertEqual(self.lifecycle_path.read_bytes(), lc_before)

        # Accept lifecycle budgets -> lifecycle.json is updated and loads cleanly with load_lifecycle_config.
        out = io.StringIO()
        admission, renewal = th.accept_lifecycle_budgets(
            self.lifecycle_measurement,
            str(self.api_path),
            str(self.lifecycle_path),
            input_fn=lambda _p="": "yes",
            output=out,
        )
        self.assertIn("measured_renewal_seconds", out.getvalue())
        loaded_lc = load_lifecycle_config(str(self.lifecycle_path))
        self.assertEqual(loaded_lc.admission, admission)
        self.assertEqual(loaded_lc.renewal_seconds, renewal)

    def test_doctor_reports_drift_and_never_modifies_running_configurations(self):
        th.accept_clock_bounds(self.clock_measurement, str(self.api_path), input_fn=lambda _p="": "yes", output=io.StringIO())
        th.accept_lifecycle_budgets(
            self.lifecycle_measurement,
            str(self.api_path),
            str(self.lifecycle_path),
            input_fn=lambda _p="": "yes",
            output=io.StringIO(),
        )
        api_sha = hashlib.sha256(self.api_path.read_bytes()).hexdigest()
        lc_sha = hashlib.sha256(self.lifecycle_path.read_bytes()).hexdigest()

        # 1. Re-measurement within accepted budgets -> within_accepted_budgets is True, files untouched.
        report_ok = th.doctor_report(
            str(self.api_path),
            str(self.lifecycle_path),
            self.clock_measurement,
            self.lifecycle_measurement,
        )
        self.assertTrue(report_ok["within_accepted_budgets"])
        self.assertFalse(report_ok["config_modified"])
        self.assertIn("fresh accept", report_ok["guidance"])
        self.assertEqual(hashlib.sha256(self.api_path.read_bytes()).hexdigest(), api_sha)
        self.assertEqual(hashlib.sha256(self.lifecycle_path.read_bytes()).hexdigest(), lc_sha)

        # 2. Re-measurement where clock error and lifecycle renewal drifted above accepted budgets ->
        #    within_accepted_budgets is False, exact field deltas are positive and flagged, files STILL untouched!
        drifted_clock = th.ClockMeasurement(
            daemon=cc.TIMESYNCD,
            max_poll_seconds=2048,
            required_duration_seconds=4096,
            duration_seconds=4100.0,
            sample_count=8200,
            max_error_ns=950_000,
            max_bracket_ns=30_000,
            max_drift_ppm=500,
            max_association_ns=4_500_000,
            load_transactions=400,
            load_cpu_rounds=300,
        )
        drifted_lc = th.LifecycleMeasurement(
            required_duration_seconds=1200,
            duration_seconds=1205.0,
            renewal_count=70,
            min_lifetime_seconds=60,
            max_renewal_seconds=27.5,
            max_apply_seconds=0.80,
            load_transactions=300,
            load_cpu_rounds=250,
        )
        report_drift = th.doctor_report(
            str(self.api_path),
            str(self.lifecycle_path),
            drifted_clock,
            drifted_lc,
        )
        self.assertFalse(report_drift["within_accepted_budgets"])
        self.assertFalse(report_drift["config_modified"])
        self.assertTrue(report_drift["clock"]["fields"]["primary_uncertainty_ns"]["exceeded"])
        self.assertGreater(report_drift["clock"]["fields"]["primary_uncertainty_ns"]["delta"], 0)
        self.assertTrue(report_drift["clock"]["fields"]["guard_age_ns"]["exceeded"])
        self.assertTrue(report_drift["lifecycle"]["fields"]["measured_renewal_seconds"]["exceeded"])
        self.assertTrue(report_drift["lifecycle"]["fields"]["measured_apply_seconds"]["exceeded"])
        self.assertEqual(hashlib.sha256(self.api_path.read_bytes()).hexdigest(), api_sha)
        self.assertEqual(hashlib.sha256(self.lifecycle_path.read_bytes()).hexdigest(), lc_sha)

    def test_cli_accept_and_relaybrain_doctor_subcommands(self):
        clock_file = self.root / "clock_measurement.json"
        lc_file = self.root / "lifecycle_measurement.json"
        self._write_json(clock_file, self.clock_measurement.to_dict())
        self._write_json(lc_file, self.lifecycle_measurement.to_dict())

        # Subprocess accept-clock with closed stdin must refuse (exit 3) and leave api.json untouched.
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        refused = subprocess.run(
            [sys.executable, "-m", "relaybrain.timing_harness", "accept-clock",
             "--api-config", str(self.api_path), "--measurement", str(clock_file)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, env=env,
        )
        self.assertEqual(refused.returncode, 3, refused.stderr)

        # Accept via API, then run `python -m relaybrain doctor` in a subprocess.
        th.accept_clock_bounds(self.clock_measurement, str(self.api_path), input_fn=lambda _p="": "yes", output=io.StringIO())
        th.accept_lifecycle_budgets(
            self.lifecycle_measurement,
            str(self.api_path),
            str(self.lifecycle_path),
            input_fn=lambda _p="": "yes",
            output=io.StringIO(),
        )
        api_sha = hashlib.sha256(self.api_path.read_bytes()).hexdigest()
        lc_sha = hashlib.sha256(self.lifecycle_path.read_bytes()).hexdigest()

        doc_ok = subprocess.run(
            [sys.executable, "-m", "relaybrain", "doctor",
             "--api-config", str(self.api_path),
             "--lifecycle-config", str(self.lifecycle_path),
             "--clock-measurement", str(clock_file),
             "--lifecycle-measurement", str(lc_file),
             "--json"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, env=env,
        )
        self.assertEqual(doc_ok.returncode, 0, doc_ok.stderr)
        payload = json.loads(doc_ok.stdout)
        self.assertTrue(payload["within_accepted_budgets"])

        # Write a drifted clock measurement and verify `python -m relaybrain doctor` exits 1 and never modifies configs.
        drifted_file = self.root / "clock_drifted.json"
        drifted = th.ClockMeasurement(
            daemon=cc.TIMESYNCD,
            max_poll_seconds=2048,
            required_duration_seconds=4096,
            duration_seconds=4100.0,
            sample_count=8200,
            max_error_ns=950_000,
            max_bracket_ns=30_000,
            max_drift_ppm=500,
            max_association_ns=4_500_000,
            load_transactions=400,
            load_cpu_rounds=300,
        )
        self._write_json(drifted_file, drifted.to_dict())
        doc_drift = subprocess.run(
            [sys.executable, "-m", "relaybrain", "doctor",
             "--api-config", str(self.api_path),
             "--lifecycle-config", str(self.lifecycle_path),
             "--clock-measurement", str(drifted_file),
             "--lifecycle-measurement", str(lc_file),
             "--json"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, env=env,
        )
        self.assertEqual(doc_drift.returncode, 1, doc_drift.stderr)
        self.assertFalse(json.loads(doc_drift.stdout)["within_accepted_budgets"])
        self.assertEqual(hashlib.sha256(self.api_path.read_bytes()).hexdigest(), api_sha)
        self.assertEqual(hashlib.sha256(self.lifecycle_path.read_bytes()).hexdigest(), lc_sha)


    def test_0440_host_configs_and_root_group_owned_configs_accepted_by_doctor_and_accept(self):
        import stat as stat_mod
        from unittest import mock

        clock_file = self.root / "clock_measurement.json"
        lc_file = self.root / "lifecycle_measurement.json"
        self._write_json(clock_file, self.clock_measurement.to_dict())
        self._write_json(lc_file, self.lifecycle_measurement.to_dict())

        for cfg in (self.api_path, self.lifecycle_path, clock_file, lc_file):
            cfg.chmod(0o440)

        accepted_bounds = th.accept_clock_bounds(
            self.clock_measurement, str(self.api_path), input_fn=lambda _p="": "yes", output=io.StringIO()
        )
        self.assertEqual(stat_mod.S_IMODE(os.lstat(self.api_path).st_mode), 0o440)
        self.assertEqual(th.read_accepted_clock_bounds(str(self.api_path)), accepted_bounds)

        accepted_adm, accepted_ren = th.accept_lifecycle_budgets(
            self.lifecycle_measurement,
            str(self.api_path),
            str(self.lifecycle_path),
            input_fn=lambda _p="": "yes",
            output=io.StringIO(),
        )
        self.assertEqual(stat_mod.S_IMODE(os.lstat(self.lifecycle_path).st_mode), 0o440)
        self.assertEqual(th.read_accepted_lifecycle_budgets(str(self.lifecycle_path)), (accepted_adm, accepted_ren))

        rep = th.doctor_report(
            str(self.api_path), str(self.lifecycle_path), self.clock_measurement, self.lifecycle_measurement
        )
        self.assertTrue(rep["within_accepted_budgets"])

        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        cli = subprocess.run(
            [sys.executable, "-m", "relaybrain", "doctor",
             "--api-config", str(self.api_path),
             "--lifecycle-config", str(self.lifecycle_path),
             "--clock-measurement", str(clock_file),
             "--lifecycle-measurement", str(lc_file),
             "--json"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, env=env,
        )
        self.assertEqual(cli.returncode, 0, cli.stderr)
        self.assertTrue(json.loads(cli.stdout)["within_accepted_budgets"])
        self.assertEqual(stat_mod.S_IMODE(os.lstat(self.api_path).st_mode), 0o440)
        self.assertEqual(stat_mod.S_IMODE(os.lstat(self.lifecycle_path).st_mode), 0o440)

        real_fstat = os.fstat
        real_lstat = os.lstat
        real_open = os.open
        target_paths = {os.path.abspath(str(self.api_path)), os.path.abspath(str(self.lifecycle_path))}
        parent_abs = os.path.abspath(str(self.root))

        def fake_stat(st, uid, gid, mode=None):
            vals = list(st)
            if mode is not None:
                vals[0] = stat_mod.S_IFMT(st.st_mode) | mode
            vals[4] = uid
            vals[5] = gid
            return os.stat_result(vals)

        cases = (
            # Service user reading root:svc (0:2020) and svc:svc (2020:2020) 0440/0640 configs
            (0, 0o440, 0, 2020, 2020, None, 2020),
            (0, 0o640, 0, 2020, 2020, None, 2020),
            (2020, 0o440, 0, 2020, 2020, None, 2020),
            (2020, 0o640, 0, 2020, 2020, None, 2020),
            # Root reading root:svc (0:2020) 0440/0640 inside root:svc (0:2020, 0750) parent dir without explicit args
            (0, 0o440, 0, 2020, 0, None, None),
            (0, 0o640, 0, 2020, 0, None, None),
            # Root reading svc:svc (2020:2020) 0440 inside svc:svc (2020:2020, 0750) parent dir without explicit args
            (2020, 0o440, 2020, 2020, 0, None, None),
            # Root reading svc:svc (2020:2020) 0440 inside root:svc (0:2020, 0750) parent dir WITH explicit service_uid/gid
            (2020, 0o440, 0, 2020, 0, 2020, 2020),
        )
        for file_uid, file_mode, parent_uid, parent_gid, caller_euid, svc_uid, svc_gid in cases:
            with self.subTest(
                file_uid=file_uid, mode=oct(file_mode), parent_uid=parent_uid,
                euid=caller_euid, svc_uid=svc_uid, svc_gid=svc_gid,
            ):
                fd_targets = set()

                def tracked_open(p, flags, *a):
                    fd = real_open(p, flags, *a)
                    if os.path.abspath(p) in target_paths:
                        fd_targets.add(fd)
                    return fd

                def patched_fstat(fd):
                    st = real_fstat(fd)
                    if fd in fd_targets:
                        return fake_stat(st, file_uid, 2020, file_mode)
                    return st

                def patched_lstat(p, *a, **kw):
                    st = real_lstat(p, *a, **kw)
                    ap = os.path.abspath(str(p))
                    if ap in target_paths:
                        return fake_stat(st, file_uid, 2020, file_mode)
                    if ap == parent_abs:
                        return fake_stat(st, parent_uid, parent_gid, 0o750)
                    return st

                with mock.patch("os.open", side_effect=tracked_open),                         mock.patch("os.fstat", side_effect=patched_fstat),                         mock.patch("os.lstat", side_effect=patched_lstat):
                    self.assertEqual(
                        th.read_accepted_clock_bounds(
                            str(self.api_path), euid=caller_euid, service_uid=svc_uid, service_gid=svc_gid
                        ),
                        accepted_bounds,
                    )
                    self.assertEqual(
                        th.read_accepted_lifecycle_budgets(
                            str(self.lifecycle_path), euid=caller_euid, service_uid=svc_uid, service_gid=svc_gid
                        ),
                        (accepted_adm, accepted_ren),
                    )
                    dr = th.doctor_report(
                        str(self.api_path),
                        str(self.lifecycle_path),
                        self.clock_measurement,
                        self.lifecycle_measurement,
                        euid=caller_euid,
                        service_uid=svc_uid,
                        service_gid=svc_gid,
                    )
                    self.assertTrue(dr["within_accepted_budgets"])

    def test_root_never_trusts_document_password_file_or_uid_gid_coincidence(self):
        import stat as stat_mod
        from unittest import mock

        th.accept_clock_bounds(
            self.clock_measurement, str(self.api_path), input_fn=lambda _p="": "yes", output=io.StringIO()
        )
        th.accept_lifecycle_budgets(
            self.lifecycle_measurement,
            str(self.api_path),
            str(self.lifecycle_path),
            input_fn=lambda _p="": "yes",
            output=io.StringIO(),
        )
        real_fstat = os.fstat
        real_lstat = os.lstat
        real_open = os.open
        api_abs = os.path.abspath(str(self.api_path))
        lc_abs = os.path.abspath(str(self.lifecycle_path))
        parent_abs = os.path.abspath(str(self.root))
        pw_paths = {os.path.abspath(str(self.native_pw)), os.path.abspath(str(self.lifecycle_pw))}

        def fake_stat(st, uid, gid, mode):
            vals = list(st)
            vals[0] = stat_mod.S_IFMT(st.st_mode) | mode
            vals[4] = uid
            vals[5] = gid
            return os.stat_result(vals)

        def assert_root_refused(file_uid, file_gid, file_mode, parent_uid, parent_gid, parent_mode, svc_uid=None, svc_gid=None):
            fd_targets = set()

            def tracked_open(p, flags, *a):
                fd = real_open(p, flags, *a)
                if os.path.abspath(p) in (api_abs, lc_abs):
                    fd_targets.add(fd)
                return fd

            def patched_fstat(fd):
                st = real_fstat(fd)
                if fd in fd_targets:
                    return fake_stat(st, file_uid, file_gid, file_mode)
                return st

            def patched_lstat(p, *a, **kw):
                st = real_lstat(p, *a, **kw)
                ap = os.path.abspath(str(p))
                if ap in (api_abs, lc_abs):
                    return fake_stat(st, file_uid, file_gid, file_mode)
                if ap == parent_abs:
                    return fake_stat(st, parent_uid, parent_gid, parent_mode)
                if ap in pw_paths:
                    # Even when the config's password_file belongs to the same unprivileged user with 0600,
                    # root MUST NOT trust document content to authorize the config's owner!
                    return fake_stat(st, file_uid, file_gid, 0o600)
                return st

            with mock.patch("os.open", side_effect=tracked_open),                     mock.patch("os.fstat", side_effect=patched_fstat),                     mock.patch("os.lstat", side_effect=patched_lstat):
                with self.assertRaisesRegex(th.HarnessRefused, "owner"):
                    th._load_json_config(str(self.api_path), euid=0, service_uid=svc_uid, service_gid=svc_gid)
                with self.assertRaisesRegex(th.HarnessRefused, "owner"):
                    th.read_accepted_clock_bounds(str(self.api_path), euid=0, service_uid=svc_uid, service_gid=svc_gid)
                with self.assertRaisesRegex(th.HarnessRefused, "owner"):
                    th.read_accepted_lifecycle_budgets(
                        str(self.lifecycle_path), euid=0, service_uid=svc_uid, service_gid=svc_gid
                    )
                prompted = []
                with self.assertRaisesRegex(th.HarnessRefused, "owner"):
                    th.accept_clock_bounds(
                        self.clock_measurement,
                        str(self.api_path),
                        input_fn=lambda p="": prompted.append(p) or "yes",
                        output=io.StringIO(),
                        euid=0,
                        service_uid=svc_uid,
                        service_gid=svc_gid,
                    )
                self.assertEqual(prompted, [])

        # B1: unprivileged user's config in root-owned /tmp (0:0, 1777) or root-owned dir (0:0, 0755),
        # naming that user's own 0600 password_file in logins.native.password_file / login.password_file:
        for mode in (0o600, 0o640, 0o440):
            assert_root_refused(1002, 1002, mode, 0, 0, 0o1777)
            assert_root_refused(1002, 1002, mode, 0, 0, 0o755)
            # Group/world-writable parent dir (0775 / 0777) owned by 1002:1002 is also untrusted under euid=0:
            assert_root_refused(1002, 1002, mode, 1002, 1002, 0o775)
            assert_root_refused(1002, 1002, mode, 1002, 1002, 0o777)

        # Real unmocked filesystem reproduction when tests run as a non-root user (e.g. uid 1002):
        # a config inside a root-owned temp root (/tmp) owned by geteuid():getegid() (0600/0640/0440)
        # naming a real geteuid()-owned 0600 password_file MUST be refused under euid=0.
        tmp_dir = tempfile.gettempdir()
        if os.geteuid() != 0 and os.path.isdir(tmp_dir) and os.lstat(tmp_dir).st_uid == 0:
            fd, real_tmp_cfg = tempfile.mkstemp(prefix=".rb-b1-repro-", suffix=".json", dir=tmp_dir)
            os.close(fd)
            try:
                Path(real_tmp_cfg).write_bytes(self.api_path.read_bytes())
                for m in (0o600, 0o640, 0o440):
                    os.chmod(real_tmp_cfg, m)
                    with self.assertRaisesRegex(th.HarnessRefused, "owner"):
                        th._load_json_config(real_tmp_cfg, euid=0)
                    with self.assertRaisesRegex(th.HarnessRefused, "owner"):
                        th.read_accepted_clock_bounds(real_tmp_cfg, euid=0)
            finally:
                try:
                    os.unlink(real_tmp_cfg)
                except OSError:
                    pass

        # N1: numeric coincidence st_uid == expected_gid (2020:2020 file inside 0:2020 0750 dir) without explicit service_uid:
        for mode in (0o600, 0o640, 0o440):
            assert_root_refused(2020, 2020, mode, 0, 2020, 0o750, svc_uid=None, svc_gid=None)
            assert_root_refused(2020, 2020, mode, 0, 2020, 0o750, svc_uid=None, svc_gid=2020)

    def test_unsafe_modes_and_mismatched_group_or_owner_strictly_refused(self):
        import stat as stat_mod
        from unittest import mock

        th.accept_clock_bounds(
            self.clock_measurement, str(self.api_path), input_fn=lambda _p="": "yes", output=io.StringIO()
        )
        th.accept_lifecycle_budgets(
            self.lifecycle_measurement,
            str(self.api_path),
            str(self.lifecycle_path),
            input_fn=lambda _p="": "yes",
            output=io.StringIO(),
        )
        clock_file = self.root / "clock_measurement.json"
        lc_file = self.root / "lifecycle_measurement.json"
        self._write_json(clock_file, self.clock_measurement.to_dict())
        self._write_json(lc_file, self.lifecycle_measurement.to_dict())

        api_bytes = self.api_path.read_bytes()
        lc_bytes = self.lifecycle_path.read_bytes()
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))

        for bad_mode in (0o644, 0o444, 0o660, 0o460, 0o604, 0o404, 0o664, 0o750, 0o450):
            with self.subTest(bad_mode=oct(bad_mode)):
                self.api_path.chmod(bad_mode)
                self.lifecycle_path.chmod(0o440)
                try:
                    with self.assertRaisesRegex(th.HarnessRefused, "permissions"):
                        th.read_accepted_clock_bounds(str(self.api_path))
                    with self.assertRaisesRegex(th.HarnessRefused, "permissions"):
                        th.doctor_report(
                            str(self.api_path),
                            str(self.lifecycle_path),
                            self.clock_measurement,
                            self.lifecycle_measurement,
                        )
                    prompted = []
                    with self.assertRaisesRegex(th.HarnessRefused, "permissions"):
                        th.accept_clock_bounds(
                            self.clock_measurement,
                            str(self.api_path),
                            input_fn=lambda p="": prompted.append(p) or "yes",
                            output=io.StringIO(),
                        )
                    self.assertEqual(prompted, [])
                    self.assertEqual(self.api_path.read_bytes(), api_bytes)

                    if bad_mode in (0o644, 0o444, 0o660):
                        cli = subprocess.run(
                            [sys.executable, "-m", "relaybrain", "doctor",
                             "--api-config", str(self.api_path),
                             "--lifecycle-config", str(self.lifecycle_path),
                             "--clock-measurement", str(clock_file),
                             "--lifecycle-measurement", str(lc_file),
                             "--json"],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, env=env,
                        )
                        self.assertEqual(cli.returncode, 3, cli.stderr)
                finally:
                    self.api_path.chmod(0o440)

                self.lifecycle_path.chmod(bad_mode)
                try:
                    with self.assertRaisesRegex(th.HarnessRefused, "permissions"):
                        th.read_accepted_lifecycle_budgets(str(self.lifecycle_path))
                    prompted = []
                    with self.assertRaisesRegex(th.HarnessRefused, "permissions"):
                        th.accept_lifecycle_budgets(
                            self.lifecycle_measurement,
                            str(self.api_path),
                            str(self.lifecycle_path),
                            input_fn=lambda p="": prompted.append(p) or "yes",
                            output=io.StringIO(),
                        )
                    self.assertEqual(prompted, [])
                    self.assertEqual(self.lifecycle_path.read_bytes(), lc_bytes)
                finally:
                    self.lifecycle_path.chmod(0o440)

        link_cfg = self.root / "api-link.json"
        os.symlink(self.api_path, link_cfg)
        with self.assertRaises(th.HarnessRefused):
            th.read_accepted_clock_bounds(str(link_cfg))
        with self.assertRaises(th.HarnessRefused):
            th.accept_clock_bounds(
                self.clock_measurement, str(link_cfg), input_fn=lambda _p="": "yes", output=io.StringIO()
            )

        real_fstat = os.fstat
        real_lstat = os.lstat
        real_open = os.open
        api_abs = os.path.abspath(str(self.api_path))
        parent_abs = os.path.abspath(str(self.root))

        def check_case(file_uid, file_gid, file_mode, caller_euid, svc_uid, svc_gid, expected_msg):
            fd_targets = set()

            def tracked_open(p, flags, *a):
                fd = real_open(p, flags, *a)
                if os.path.abspath(p) == api_abs:
                    fd_targets.add(fd)
                return fd

            def patched_fstat(fd):
                st = real_fstat(fd)
                if fd in fd_targets:
                    vals = list(st)
                    vals[0] = stat_mod.S_IFMT(st.st_mode) | file_mode
                    vals[4] = file_uid
                    vals[5] = file_gid
                    return os.stat_result(vals)
                return st

            def patched_lstat(p, *a, **kw):
                st = real_lstat(p, *a, **kw)
                ap = os.path.abspath(str(p))
                if ap == api_abs:
                    vals = list(st)
                    vals[0] = stat_mod.S_IFMT(st.st_mode) | file_mode
                    vals[4] = file_uid
                    vals[5] = file_gid
                    return os.stat_result(vals)
                if ap == parent_abs:
                    vals = list(st)
                    vals[0] = stat_mod.S_IFMT(st.st_mode) | 0o750
                    vals[4] = 0
                    vals[5] = 2020
                    return os.stat_result(vals)
                return st

            with mock.patch("os.open", side_effect=tracked_open),                     mock.patch("os.fstat", side_effect=patched_fstat),                     mock.patch("os.lstat", side_effect=patched_lstat):
                with self.assertRaisesRegex(th.HarnessRefused, expected_msg):
                    th.read_accepted_clock_bounds(
                        str(self.api_path), euid=caller_euid, service_uid=svc_uid, service_gid=svc_gid
                    )
                prompted = []
                with self.assertRaisesRegex(th.HarnessRefused, expected_msg):
                    th.accept_clock_bounds(
                        self.clock_measurement,
                        str(self.api_path),
                        input_fn=lambda p="": prompted.append(p) or "yes",
                        output=io.StringIO(),
                        euid=caller_euid,
                        service_uid=svc_uid,
                        service_gid=svc_gid,
                    )
                self.assertEqual(prompted, [])

        check_case(0, 9999, 0o440, 2020, None, 2020, "service group")
        check_case(2020, 9999, 0o440, 2020, None, 2020, "service group")
        check_case(0, 9999, 0o440, 0, None, 2020, "service group")
        check_case(0, 2020, 0o400, 2020, None, 2020, "permissions")
        check_case(0, 2020, 0o600, 2020, None, 2020, "permissions")
        check_case(3333, 2020, 0o440, 2020, None, 2020, "owner")
        check_case(3333, 2020, 0o440, 0, 2020, 2020, "owner")

class LiveClockSoakTransientClockdTests(unittest.TestCase):
    def test_clockd_branch_retries_bounded_transient_clock_unavailable_and_post_reset_warmup(self):
        from unittest import mock
        import psycopg
        from relaybrain.foundation.postgres import clock_collector as cc

        with tempfile.TemporaryDirectory() as base:
            Path(base, "ca.pem").write_bytes(b"ca")
            os.chmod(os.path.join(base, "ca.pem"), 0o644)
            Path(base, "boot").write_text("b" * 36)
            Path(base, "native.pw").write_bytes(b"pw\n")
            os.chmod(os.path.join(base, "native.pw"), 0o600)
            api_p = os.path.join(base, "api.json")
            Path(api_p).write_text(json.dumps({
                "database": {"host": "relaybrain-pg", "hostaddr": "192.0.2.10", "port": 5432, "dbname": "relaybrain",
                             "sslrootcert_file": os.path.join(base, "ca.pem"), "connect_timeout": 3},
                "logins": {"native": {"user": "relaybrain_native", "password_file": os.path.join(base, "native.pw")}},
                "clock": {"clockd": {"socket": "/run/relaybrain-clockd/clockd.sock", "uid": 1002}, "bounds": {}},
            }))
            os.chmod(api_p, 0o600)
            ok_obs = mock.Mock(synchronized=True, error_ns=100, drift_ppm=5)
            unsync_obs = mock.Mock(synchronized=False, error_ns=100, drift_ppm=5)
            receipt = mock.Mock(postmaster="2026-11-10 06:17:00+00")
            real_run_clock_soak = th.run_clock_soak

            def invoke(outcomes, runner):
                seq = list(outcomes)
                sleeps = []

                def sample_se(*_a):
                    item = seq.pop(0)
                    if isinstance(item, BaseException):
                        raise item
                    return item

                ev = mock.Mock(collect=lambda: ("c" * 64, "d" * 64, "192.0.2.10"), sample=mock.Mock(side_effect=sample_se))
                with mock.patch.object(psycopg, "connect", return_value=mock.Mock()), \
                        mock.patch.object(th, "ClockdEvidence", return_value=ev), \
                        mock.patch.object(th.cc, "primary_sql_receipt", return_value=receipt), \
                        mock.patch.object(th, "_clockd_retry_sleep", side_effect=sleeps.append), \
                        mock.patch.object(th, "run_clock_soak", runner):
                    res = th.live_clock_soak(api_p, boot_id_file=os.path.join(base, "boot"))
                return res, sleeps

            # Cold unsynced fails immediately with 0 sleeps
            cold_slp = []
            ev_cold = mock.Mock(collect=lambda: ("c" * 64, "d" * 64, "192.0.2.10"), sample=lambda *_a: (unsync_obs, ok_obs))
            with mock.patch.object(psycopg, "connect", return_value=mock.Mock()), \
                    mock.patch.object(th, "ClockdEvidence", return_value=ev_cold), \
                    mock.patch.object(th.cc, "primary_sql_receipt", return_value=receipt), \
                    mock.patch.object(th, "_clockd_retry_sleep", side_effect=cold_slp.append), \
                    mock.patch.object(th, "run_clock_soak", lambda *, sample_fn, **_kw: real_run_clock_soak(
                        duration_seconds=128,
                        daemon_detector=lambda: ("systemd-timesyncd.service", 64, 128),
                        sample_fn=sample_fn,
                        load_counts=(1, 1),
                    )):
                with self.assertRaisesRegex(th.HarnessRefused, "clock sample not synchronized"):
                    th.live_clock_soak(api_p, boot_id_file=os.path.join(base, "boot"))
            self.assertEqual(cold_slp, [])

            # 100 consecutive recovers cleanly; 101 consecutive fails closed
            out100, slp100 = invoke(
                [cc.ClockUnavailable("host_unavailable")] + [(unsync_obs, ok_obs)] * 99 + [(ok_obs, ok_obs)],
                lambda *, sample_fn, **_kw: sample_fn(),
            )
            self.assertTrue(out100["synchronized"])
            self.assertEqual(slp100, [0.06] * 100)

            with self.assertRaisesRegex(th.HarnessRefused, "clock sample not synchronized"):
                invoke(
                    [cc.ClockUnavailable("host_unavailable")] + [(unsync_obs, ok_obs)] * 100,
                    lambda *, sample_fn, **_kw: real_run_clock_soak(
                        duration_seconds=128,
                        daemon_detector=lambda: ("systemd-timesyncd.service", 64, 128),
                        sample_fn=sample_fn,
                        load_counts=(1, 1),
                    ),
                )

            # Cumulative >400 mixed transient ticks fails closed on tick 401
            mixed = []
            for i in range(199):
                mixed.extend([cc.ClockUnavailable(f"m-{i}"), (unsync_obs, ok_obs), (ok_obs, ok_obs)])
            mixed.extend([cc.ClockUnavailable("m-199"), (ok_obs, ok_obs)])
            mixed.extend([cc.ClockUnavailable("m-200"), (unsync_obs, ok_obs), (ok_obs, ok_obs)])

            def run_mixed(*, sample_fn, **_kw):
                for _ in range(200):
                    self.assertTrue(sample_fn()["synchronized"])
                return real_run_clock_soak(
                    duration_seconds=128,
                    daemon_detector=lambda: ("systemd-timesyncd.service", 64, 128),
                    sample_fn=sample_fn,
                    load_counts=(1, 1),
                )

            with self.assertRaisesRegex(th.HarnessRefused, "clock sample not synchronized"):
                invoke(mixed, run_mixed)


if __name__ == "__main__":
    unittest.main()
