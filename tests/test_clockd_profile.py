"""The Solo-Compose clock profile end to end in the API process (D1-a): the clock.clockd configuration block, the
paired supervisor, and the entrypoint's once-per-process identity."""
import json
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

from relaybrain import runtime_pg_service as svc
from relaybrain.foundation.postgres import deployment_config as dc
from relaybrain.foundation.postgres import supervision as s
from relaybrain.foundation.postgres.association import AssociationPinsRefused
from relaybrain.foundation.postgres.clock_collector import TTL_NS, ClockUnavailable
from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor, Observation
from relaybrain.foundation.postgres.clockd_client import PrimaryIdentityRefused, PrimaryUnavailable
from test_pg_deployment_config import Fixture
import test_pg_service as ps

HOST = ps.HOST
CONTAINER, NETWORK = "c" * 64, "d" * 64


def until(predicate, timeout=2):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(.005)
    return bool(predicate())


class ClockdConfig(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.f = Fixture(self.tmp.name)

    def clock(self, **clockd):
        bounds = self.f.api()["clock"]["bounds"]
        return {"clockd": {"socket": "/run/relaybrain-clockd/clockd.sock", "uid": 1002, **clockd}, "bounds": bounds}

    def test_the_clockd_block_replaces_helper_and_primary(self):
        c = dc.load_api_config(self.f.write(self.f.api(clock=self.clock())))
        self.assertEqual((c.clockd_socket, c.clockd_uid), ("/run/relaybrain-clockd/clockd.sock", 1002))
        self.assertEqual((c.helper, c.helper_sha256, c.container_id, c.network_id, c.address, c.postmaster_start),
                         (None,) * 6)
        legacy = dc.load_api_config(self.f.write(self.f.api()))
        self.assertEqual((legacy.clockd_socket, legacy.clockd_uid), (None, None))
        self.assertEqual(legacy.container_id, "a" * 64)

    def test_the_two_profiles_never_mix_and_the_block_is_strict(self):
        legacy = self.f.api()["clock"]
        for clock in ({**self.clock(), "helper": legacy["helper"]}, {**self.clock(), "primary": legacy["primary"]},
                      {**legacy, "clockd": self.clock()["clockd"]}, self.clock(uid=0), self.clock(uid=True),
                      self.clock(uid=2**31), self.clock(socket="relative.sock"), self.clock(socket="/a/../b"),
                      {"clockd": {"socket": "/x.sock"}, "bounds": legacy["bounds"]},
                      {**self.clock(), "clockd": {**self.clock()["clockd"], "extra": 1}}, "clockd"):
            with self.subTest(clock=str(clock)[:80]):
                with self.assertRaises(dc.ConfigRefused):
                    dc.load_api_config(self.f.write(self.f.api(clock=clock)))


class FakePaired:
    """The ClockdEvidence.sample stand-in: one call yields the pair."""
    def __init__(self):
        self.calls = 0
        self.mode = "ok"
        self.lock = threading.Lock()

    def __call__(self, container, network, address, postmaster, connection):
        with self.lock:
            self.calls += 1
        now = time.monotonic_ns()
        host = Observation(HOST, now, now + TTL_NS, 1000, 100, self.mode != "unsynchronized")
        if self.mode == "primary":
            error = PrimaryUnavailable("clockd inspection: inspection_failed")
            error.clock_host = host
            raise error
        if self.mode == "host":
            raise ClockUnavailable("clockd host part: host_unavailable")
        if self.mode == "pins":
            raise AssociationPinsRefused("fixture")
        return host, Observation(container + ":" + postmaster, host.captured_ns, host.valid_until_ns, 1000, 100,
                                 host.synchronized)


class Collector:
    identity = HOST
    def collect(self):
        raise AssertionError("paired mode runs no host loop")


class PairedSupervisor(unittest.TestCase):
    ASSOC = s.PrimaryAssociation(CONTAINER, NETWORK, "10.0.0.2", "stamp-1")

    def make(self, **kw):
        paired = FakePaired()
        monitor = DisciplineMonitor(ps.BOUNDS, HOST, self.ASSOC.identity)
        fatal = []
        sup = s.ClockSupervisor(monitor, Collector(), self.ASSOC, object(), paired=paired, on_fatal=fatal.append, **kw)
        self.addCleanup(sup.stop)
        return sup, monitor, paired, fatal

    def test_one_exchange_publishes_the_pair_and_no_host_loop_runs(self):
        sup, monitor, paired, _ = self.make()
        sup.start()
        self.assertTrue(sup.wait_ready(2))
        self.assertEqual([w.name for w in sup.workers], ["rb-clock-paired", "rb-clock-watchdog"])
        self.assertGreater(sup.snapshot()["publications"], 0)

    def test_any_failure_invalidates_at_once(self):
        for mode in ("primary", "host", "unsynchronized"):
            with self.subTest(mode=mode):
                sup, monitor, paired, _ = self.make()
                sup.start()
                self.assertTrue(sup.wait_ready(2))
                generation = sup.snapshot()["generation"]
                paired.mode = mode
                self.assertTrue(until(lambda: sup.snapshot()["generation"] > generation, .05))
                self.assertFalse(monitor())
                paired.mode = "ok"
                self.assertTrue(until(monitor, 2))
                sup.stop()

    def test_a_primary_that_stays_unavailable_next_to_a_valid_host_ends_the_supervisor(self):
        sup, monitor, paired, fatal = self.make(evidence_deadline=.3)
        paired.mode = "primary"
        sup.start()
        self.assertTrue(until(lambda: fatal, 3))
        self.assertTrue(fatal[0].startswith("no primary association completed for"))
        self.assertIn("PrimaryUnavailable", fatal[0])

    def test_missing_host_evidence_never_ends_the_supervisor(self):
        sup, monitor, paired, fatal = self.make(evidence_deadline=.3)
        paired.mode = "host"
        sup.start()
        time.sleep(1.5)
        self.assertEqual(fatal, [])
        self.assertTrue(sup.alive())

    def test_changed_association_pins_end_it_at_once(self):
        sup, monitor, paired, fatal = self.make()
        paired.mode = "pins"
        sup.start()
        self.assertTrue(until(lambda: fatal, 1))
        self.assertIn("identity pins", fatal[0])


class FakeEvidence:
    """The ClockdEvidence stand-in for the entrypoint (records its arguments)."""
    created = []
    resolve = ("ok",)

    def __init__(self, socket_path, uid, boot_id, address):
        self.args = (socket_path, uid, boot_id, address)
        self.identity = HOST
        self.primary = None
        self.paired = FakePaired()
        self.collects = 0
        FakeEvidence.created.append(self)

    def collect(self):
        self.collects += 1
        outcome = FakeEvidence.resolve[min(self.collects - 1, len(FakeEvidence.resolve) - 1)]
        if outcome == "unavailable":
            raise ClockUnavailable("clockd socket")
        if outcome == "verdict":
            raise PrimaryIdentityRefused("clockd resolve: several_matches")
        self.primary = (CONTAINER, NETWORK, "10.0.0.2")
        return self.primary

    def sample(self, *args):
        return self.paired(*args)

    def reset(self):
        pass


class ClockdService(unittest.TestCase):
    def setUp(self):
        ps.FakeConnection.state = {"initialized": True, "denied": False}
        ps.FakeConnection.pin_row = ps.PIN_ROW
        FakeEvidence.created = []
        FakeEvidence.resolve = ("ok",)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.boot = self.tmp.name + "/boot_id"
        with open(self.boot, "w") as handle:
            handle.write("0f0f0f0f-0000-0000-0000-000000000000\n")
        self.config = dc.ApiConfig(
            ps.Deployment("00000000-0000-0000-0000-000000000001", "iss", "aud"), "00000000-0000-0000-0000-000000000002",
            dc.Database("db.fixture.invalid", "10.0.0.2", 5432, "relaybrain", self.tmp.name + "/ca.pem", 3),
            "relaybrain_native", "pw", "relaybrain_channel", "pw2", "channel-secret", {"caller": object()},
            self.tmp.name, ("relaybrain:note",), ps.Resources().validate(), ps.BOUNDS, None, None, None, None, None,
            None, "127.0.0.1", 8765, 5, .5, "/run/relaybrain-clockd/clockd.sock", 1002)
        modules = patch.dict(sys.modules, {"psycopg_pool": types.SimpleNamespace(ConnectionPool=ps.FakePool)})
        modules.start()
        self.addCleanup(modules.stop)
        self.connections = []

    def connect(self, conninfo):
        c = ps.FakeConnection("relaybrain_native")
        self.connections.append(c)
        return c

    def receipt(self, connection):
        return ps.PrimarySqlReceipt(time.monotonic_ns(), "10.0.0.2", 5432, "stamp-1")

    def service(self, **kwargs):
        def no_helper(*args):
            raise AssertionError("the clockd profile constructs no HostCollector")
        sv = svc.Service(self.config, connect=self.connect, pool_factory=ps.FakePool, collector_factory=no_helper,
                         receipt=self.receipt, boot_id_file=self.boot, clockd_factory=FakeEvidence, **kwargs)
        self.addCleanup(sv.close)
        return sv

    def test_the_primary_is_resolved_through_clockd_and_sampled_in_pairs(self):
        sv = self.service()
        self.assertIsNotNone(sv.build())
        evidence = FakeEvidence.created[0]
        self.assertEqual(evidence.args, ("/run/relaybrain-clockd/clockd.sock", 1002,
                                         "0f0f0f0f-0000-0000-0000-000000000000", "10.0.0.2"))
        self.assertEqual(evidence.collects, 1, "identity is taken once per process")
        self.assertEqual(sv.monitor.identities, (HOST, CONTAINER + ":stamp-1"))
        self.assertIsNotNone(sv.supervisor.paired)
        self.assertGreater(evidence.paired.calls, 0)
        self.assertTrue(sv.monitor())
        self.assertTrue(sv.close())

    def test_clockd_not_yet_answering_is_sampled_again_then_not_ready(self):
        FakeEvidence.resolve = ("unavailable", "unavailable", "ok")
        sv = self.service(log=lambda line: None)
        self.assertIsNotNone(sv.build())
        self.assertEqual(FakeEvidence.created[0].collects, 3)
        FakeEvidence.resolve = ("unavailable",)
        sv = self.service(log=lambda line: None)
        with self.assertRaises(svc.StartupNotReady):
            sv.build()

    def test_an_identity_verdict_refuses_at_once(self):
        FakeEvidence.resolve = ("verdict",)
        sv = self.service(log=lambda line: None)
        with self.assertRaises(svc.StartupRefused) as refused:
            sv.build()
        self.assertNotIsInstance(refused.exception, svc.StartupNotReady)
        self.assertEqual(str(refused.exception), "PrimaryIdentityRefused")
        self.assertEqual(FakeEvidence.created[0].collects, 1)
        self.assertEqual(self.connections, [])


if __name__ == "__main__":
    unittest.main()
