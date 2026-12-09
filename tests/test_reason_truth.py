"""Truthful retrieval reasons on two driver paths. Synthetic only: no store endpoint is contacted.

PATH 1, the qdrant-fixture driver. Its query vectors are a finite synthetic map, so a query text outside
the map has no vector. That is "no candidates", not a store outage: the driver answers [] before any
store request. The fixture is a loopback-only synthetic driver: `runtime.build` refuses a configuration
that declares it unless the caller passed the bypass, and refuses before any state is created.

PATH 2, the FTS driver's deadline. Its sqlite progress handler aborts a statement that runs past the
shared deadline, and sqlite reports that abort as `OperationalError`. The driver reports it as
`TimeoutError` (reason "deadline") only when its own handler fired; every other sqlite fault stays
"store-unavailable".

Clocks are patched, never slept on: the FTS interrupt and the service wait share one deadline, so a
sleep-based test would race them. The clock patched here is the `time` name inside
`relaybrain.drivers.read` only, so the service's own budget keeps the real clock.

The negative controls in `GenuineOutageTests` hold before and after the repair; every other test in
this module is red without it.
"""
import contextlib
import io
import json
import pathlib
import sqlite3
import tempfile
import time
import unittest
import urllib.error
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from relaybrain import runtime
from relaybrain.control import Control
from relaybrain.drivers.read import FTSDriver, QdrantDriver
from relaybrain.service import Service

REPO = pathlib.Path(__file__).resolve().parents[1]
SCOPE = frozenset({"c1"})
FILTER = {"kinds": ["docs"]}
COMPLETE = {"status": "complete", "reasons": []}
MAPPED = "mapped fixture query"
UNMAPPED = "a query the fixture never mapped"
GATE_MESSAGE = "qdrant-fixture is a loopback-only synthetic driver"
# The handler runs every 1000 sqlite bytecode steps; this many matching rows keeps a ranked MATCH well
# past that (measured on sqlite 3.37.2: 200 rows already invoke it twice, 1000 rows 15 times). The
# FTSDeadlineTests control below fails loudly if a sqlite build ever stops running it on this seed.
SEEDED_ROWS = 2000


class _Guardian:
    control = None

    def scope(self, claims, tool="authorize"):
        return SCOPE

    def audit(self, *args, **kwargs):
        pass


class _ReturningDriver:
    compartments = None

    def query(self, q, scope, f, limit, deadline):
        return []


class _StepClock:
    """Stands in for the `time` module inside `relaybrain.drivers.read`.

    The first reading returns 0.0 (inside any budget); every later reading returns +inf (past any
    budget). The FTS driver reads the clock once for its pre-check and afterwards only from its progress
    handler, so `readings > 1` proves the handler ran during the statement and `readings == 1` proves it
    never ran. Every later reading being past the deadline also means a driver that consulted the clock
    after a failure, instead of what its handler recorded, would misreport an outage as the deadline.
    """

    def __init__(self, inside=1):
        self.inside, self.readings = inside, 0

    def monotonic(self):
        self.readings += 1
        return 0.0 if self.readings <= self.inside else float("inf")


class _FaultingControl:
    """A connection whose statement fails with a genuine sqlite error while the progress handler never runs."""

    def __init__(self, message):
        self.message = message

    @contextlib.contextmanager
    def connect(self):
        message = self.message

        class _Connection:
            def set_progress_handler(self, handler, steps):
                pass

            def execute(self, sql, args):
                raise sqlite3.OperationalError(message)

        yield _Connection()


def search(drivers, q="needle"):
    """Drive the real `Service._search` and return the retrieval block it emitted."""
    service = Service(_Guardian(), "/nonexistent-cas", drivers, ("relaybrain:note",))
    return service._search({"q": q, "limit": 5}, object(), dict(FILTER))["retrieval"]


def seeded_control(root):
    control = Control(root / "control.db")
    with control.connect() as db:
        db.executemany("INSERT INTO lexical VALUES(?,?,?,?,?)",
                       [("rb://synthetic/n" + str(i), "c1", "docs", "relaybrain:note", "needle " + str(i))
                        for i in range(SEEDED_ROWS)])
    return control


def write_config(root, *, deployed):
    """A runtime config declaring one qdrant-fixture driver.

    deployed=True is the shape a deployed container carries (a lifecycle object, no bypass); the gate must
    refuse it before reading any of it. deployed=False is the explicit loopback synthetic mode.
    """
    public = Ed25519PrivateKey.generate().public_key()
    (root / "public.pem").write_bytes(public.public_bytes(serialization.Encoding.PEM,
                                                          serialization.PublicFormat.SubjectPublicKeyInfo))
    (root / "channel").write_text("synthetic-channel")
    config = {"control_db": str(root / "control.db"), "cas": str(root),
              "channel_secret_file": str(root / "channel"), "public_key_files": {"t": str(root / "public.pem")},
              "issuer": "synthetic-core", "audience": "synthetic-source", "categories": ["relaybrain:note"],
              "drivers": [{"type": "qdrant-fixture", "url": "http://synthetic.invalid", "collection": "fixture",
                           "query_vectors": {MAPPED: [1.0, 0.0]}}]}
    if deployed:
        config["lifecycle"] = {"snapshot_file": str(root / "snapshot.json"),
                               "public_key_files": {"t": str(root / "public.pem")}, "config_version": 1}
    else:
        config["synthetic_fixture"] = True
    path = root / "config.json"
    path.write_text(json.dumps(config))
    return path


def built_fixture_driver(root):
    """The qdrant-fixture driver exactly as `runtime.build` constructs it, with the bypass passed."""
    with patch.object(runtime, "application", side_effect=lambda service: service):
        service = runtime.build(write_config(root, deployed=False), allow_synthetic_fixture=True)
    (driver,) = service.drivers
    return driver


def image_entrypoint(config_path):
    """The argv the image runs, read from the Dockerfile rather than retyped, pointed at `config_path`."""
    lines = [line for line in (REPO / "Dockerfile").read_text().splitlines() if line.startswith("ENTRYPOINT ")]
    if len(lines) != 1:
        raise AssertionError("expected exactly one exec-form ENTRYPOINT in the Dockerfile")
    argv = json.loads(lines[0][len("ENTRYPOINT "):])
    argv[argv.index("--config") + 1] = str(config_path)
    return argv


def store_response():
    return io.BytesIO(b'{"result":{"points":[]}}')


class FixtureMissTests(unittest.TestCase):
    """T1: a query the fixture has no vector for yields no candidates, with no store request."""

    def test_a_query_with_no_vector_returns_no_candidates_and_sends_no_store_request(self):
        driver = QdrantDriver("http://synthetic.invalid", "fixture", None, Mock(return_value=None))
        with patch("relaybrain.drivers.read.urllib.request.urlopen", return_value=store_response()) as transport:
            self.assertEqual(driver.query(UNMAPPED, SCOPE, FILTER, 8, time.monotonic() + 10), [])
            transport.assert_not_called()
        self.assertEqual(driver.calls, 0)

    def test_an_unmapped_query_through_the_service_is_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = built_fixture_driver(pathlib.Path(tmp))
            with patch("relaybrain.drivers.read.urllib.request.urlopen",
                       side_effect=AssertionError("no store request expected")) as transport:
                retrieval = search([_ReturningDriver(), driver], q=UNMAPPED)
            transport.assert_not_called()
        self.assertEqual(retrieval, COMPLETE)
        self.assertEqual(driver.calls, 0)


class RuntimeGateTests(unittest.TestCase):
    """T2: the fixture is loopback-only synthetic; no deployed container path can load it."""

    def test_a_deployed_config_declaring_the_fixture_is_refused_before_any_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            path = write_config(root, deployed=True)
            with self.assertRaises(Exception) as caught:
                runtime.build(path)
            self.assertFalse((root / "control.db").exists(), "the gate must refuse before any state is created")
        self.assertIsInstance(caught.exception, ValueError)
        self.assertEqual(str(caught.exception), GATE_MESSAGE)

    def test_the_image_entrypoint_cannot_load_the_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            argv = image_entrypoint(write_config(root, deployed=True))
            self.assertNotIn("--allow-synthetic-fixture", argv)
            with patch("sys.argv", argv), patch("uvicorn.run") as serve:
                with self.assertRaises(Exception) as caught:
                    runtime.main()
                serve.assert_not_called()
            self.assertFalse((root / "control.db").exists())
        self.assertIsInstance(caught.exception, ValueError)
        self.assertEqual(str(caught.exception), GATE_MESSAGE)

    def test_the_bypass_is_refused_on_the_image_bind_before_build(self):
        """Control (holds before and after the repair): the image's bind address never accepts the bypass."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            argv = image_entrypoint(write_config(root, deployed=False)) + ["--allow-synthetic-fixture"]
            with patch("sys.argv", argv), patch.object(runtime, "build") as built, \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    runtime.main()
            built.assert_not_called()
            self.assertFalse((root / "control.db").exists())

    def test_the_bypass_builds_the_fixture_and_only_mapped_queries_reach_the_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = built_fixture_driver(pathlib.Path(tmp))
        self.assertIsInstance(driver, QdrantDriver)
        with patch("relaybrain.drivers.read.urllib.request.urlopen", return_value=store_response()) as transport:
            self.assertEqual(driver.query(UNMAPPED, SCOPE, FILTER, 8, time.monotonic() + 10), [])
            transport.assert_not_called()
            self.assertEqual(driver.calls, 0)
            # Positive control: the mapped text still reaches the store with its synthetic vector.
            self.assertEqual(driver.query(MAPPED, SCOPE, FILTER, 8, time.monotonic() + 10), [])
            transport.assert_called_once()
            self.assertEqual(json.loads(transport.call_args.args[0].data)["query"], [1.0, 0.0])
        self.assertEqual(driver.calls, 1)


class FTSDeadlineTests(unittest.TestCase):
    """T3: an FTS statement the progress handler aborted at the deadline reports the deadline."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.control = seeded_control(pathlib.Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_an_unexpired_handler_runs_on_this_seed_and_returns_rows(self):
        """Control (holds before and after the repair): the seed drives the handler, which lets the query finish."""
        clock = _StepClock(inside=10 ** 9)
        with patch("relaybrain.drivers.read.time", clock):
            refs = FTSDriver(self.control, None).query("needle", SCOPE, FILTER, 9, 10.0)
        self.assertEqual(len(refs), 9)
        self.assertGreater(clock.readings, 1, "the seed never ran the progress handler")

    def test_a_fired_interrupt_raises_the_deadline(self):
        clock = _StepClock()
        with patch("relaybrain.drivers.read.time", clock):
            with self.assertRaises(Exception) as caught:
                FTSDriver(self.control, None).query("needle", SCOPE, FILTER, 9, 10.0)
        self.assertGreater(clock.readings, 1, "the deadline must pass DURING the statement, not at the pre-check")
        self.assertIsInstance(caught.exception, TimeoutError)

    def test_a_fired_interrupt_reports_deadline_through_the_service(self):
        clock = _StepClock()
        with patch("relaybrain.drivers.read.time", clock):
            retrieval = search([_ReturningDriver(), FTSDriver(self.control, None)])
        self.assertGreater(clock.readings, 1, "the deadline must pass DURING the statement, not at the pre-check")
        self.assertEqual(retrieval, {"status": "partial", "reasons": ["deadline"]})


class GenuineOutageTests(unittest.TestCase):
    """T4, negative controls: a store that genuinely failed still reports store-unavailable."""

    OUTAGE = {"status": "partial", "reasons": ["store-unavailable"]}

    def assert_fts_outage(self, control):
        clock = _StepClock()
        with patch("relaybrain.drivers.read.time", clock):
            with self.assertRaises(sqlite3.OperationalError):
                FTSDriver(control, None).query("needle", SCOPE, FILTER, 9, 10.0)
        self.assertEqual(clock.readings, 1, "the progress handler must not have run")
        clock = _StepClock()
        with patch("relaybrain.drivers.read.time", clock):
            retrieval = search([_ReturningDriver(), FTSDriver(control, None)])
        self.assertEqual(clock.readings, 1, "the progress handler must not have run")
        self.assertEqual(retrieval, self.OUTAGE)

    def test_a_missing_lexical_table_stays_an_outage(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = seeded_control(pathlib.Path(tmp))
            with control.connect() as db:
                db.execute("DROP TABLE lexical")
            self.assert_fts_outage(control)

    def test_an_abort_the_handler_did_not_cause_stays_an_outage(self):
        # Same exception class and, for the first, the same text as the handler's own abort: only the
        # handler's record may turn an OperationalError into the deadline, never its message.
        for message in ("interrupted", "database is locked"):
            with self.subTest(message=message):
                self.assert_fts_outage(_FaultingControl(message))

    def test_a_qdrant_transport_failure_stays_an_outage(self):
        driver = QdrantDriver("http://synthetic.invalid", "fixture", None, lambda q: [1.0, 0.0])
        outage = urllib.error.URLError("synthetic outage")
        with patch("relaybrain.drivers.read.urllib.request.urlopen", side_effect=outage):
            with self.assertRaises(urllib.error.URLError):
                driver.query("needle", SCOPE, FILTER, 8, time.monotonic() + 10)
            self.assertEqual(search([_ReturningDriver(), driver]), self.OUTAGE)
        self.assertEqual(driver.calls, 2)

    def test_a_vector_provider_that_raises_stays_an_outage(self):
        driver = QdrantDriver("http://synthetic.invalid", "fixture", None, Mock(side_effect=RuntimeError("embedder down")))
        with patch("relaybrain.drivers.read.urllib.request.urlopen", return_value=store_response()) as transport:
            with self.assertRaises(RuntimeError):
                driver.query("needle", SCOPE, FILTER, 8, time.monotonic() + 10)
            self.assertEqual(search([_ReturningDriver(), driver]), self.OUTAGE)
            transport.assert_not_called()
        self.assertEqual(driver.calls, 0)


if __name__ == "__main__":
    unittest.main()
