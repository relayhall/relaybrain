"""The RelayHall Reports and Tasks source wired into the ingest daemon (relaybrain-pg-ingest): the `relayhall_source`
block of config/ingest.json, the board worker the runtime builds from it, and the pass that runs on its own cadence
without ever stopping document digestion. No database: the worker is built on a stand-in connection and the pass is
driven with stand-in boards."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path

from relaybrain import ingest, runtime_pg_ingest
from relaybrain.connectors import relayhall
from relaybrain.foundation.postgres import deployment_config

PROJECT = str(uuid.UUID(int=7))
REF = "secret-ref:relayhall/board-ingest"


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        (self.base / "cas").mkdir()
        self.token = "synthetic-board-token-" + uuid.uuid4().hex

    def _secret(self, name, value):
        path = self.base / name
        path.write_text(value + "\n", encoding="utf-8")
        os.chmod(path, 0o600)
        return str(path)

    def config(self, source=None, embedding=True, **overrides):
        ca = self.base / "ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
        doc = {
            "schema_version": 1,
            "deployment": {"id": str(uuid.uuid4()), "issuer": "https://core.example", "audience": "rb:test"},
            "database": {"host": "127.0.0.1", "hostaddr": "127.0.0.1", "port": 5432, "dbname": "relaybrain",
                         "sslrootcert_file": str(ca)},
            "login": {"user": "relaybrain_ingest", "password_file": self._secret("ingest.pw", "synthetic-ingest-pw")},
            "cas": str(self.base / "cas"),
            "digester": {"socket": "/run/relaybrain-digest/digest.sock", "uid": 0},
        }
        if embedding:
            from relaybrain.foundation import embedding_models
            doc["embedding"] = {"model": embedding_models.BGE_M3_1024,
                                "secret_files": {"secret-ref:stub/embedder": self._secret("embed.pw", "synthetic-embed")},
                                "ca_file": str(ca)}
        if source is not False:
            block = {
                "base_url": "http://relayhall-backend:3001",
                "plain_http_hosts": ["relayhall-backend"],
                "credential_ref": REF,
                "secret_files": {REF: self._secret("board.pw", self.token)},
                "projects": [{"id": PROJECT, "name": "Alpha", "compartment": PROJECT}],
                "shared_visibilities": ["default", "private"],
                "state_file": str(self.base / "relayhall-state.json"),
                "poll_seconds": 30,
            }
            block.update(source or {})
            for key, value in overrides.items():
                if value is None:
                    block.pop(key, None)
                else:
                    block[key] = value
            doc["relayhall_source"] = block
        path = self.base / ("ingest-%s.json" % uuid.uuid4().hex)
        path.write_text(json.dumps(doc), encoding="utf-8")
        return str(path)


class SourceConfiguration(Fixture):
    def test_the_block_loads_with_its_defaults_and_keeps_the_credential_out_of_repr(self):
        cfg = deployment_config.load_ingest_config(self.config(batch=None))
        source = cfg.relayhall_source
        self.assertEqual(source.base_url, "http://relayhall-backend:3001")
        self.assertEqual(source.kinds, (relayhall.REPORT_KIND, relayhall.TASK_KIND))
        self.assertEqual(source.shared_visibilities, ("default", "private"))
        self.assertEqual((source.poll_seconds, source.batch), (30.0, 10))
        self.assertEqual(source.resolve_secret(REF), self.token)
        self.assertNotIn(self.token, repr(cfg) + repr(source))

    def test_an_ingest_configuration_without_the_block_has_no_source(self):
        self.assertIsNone(deployment_config.load_ingest_config(self.config(source=False)).relayhall_source)

    def test_refusals(self):
        cases = {
            "plain http to a host the operator did not name": {"plain_http_hosts": None},
            "credential reference without its file": {"credential_ref": "secret-ref:relayhall/other"},
            "inline credential": {"token": "x"},
            "unknown kind": {"kinds": ["relayhall-phase"]},
            "empty visibility allowlist": {"shared_visibilities": []},
            "project id not a uuid": {"projects": [{"id": "alpha", "name": "Alpha", "compartment": "c"}]},
            "duplicate project": {"projects": [{"id": PROJECT, "name": "Alpha", "compartment": "c"},
                                               {"id": PROJECT, "name": "Beta", "compartment": "d"}]},
            "state file in a missing directory": {"state_file": "/nonexistent-relaybrain-dir/state.json"},
            "poll faster than five seconds": {"poll_seconds": 1},
        }
        for name, change in cases.items():
            with self.subTest(name), self.assertRaises(deployment_config.ConfigRefused) as caught:
                deployment_config.load_ingest_config(self.config(**change))
            self.assertNotIn(self.token, str(caught.exception))

    def test_the_source_needs_the_embedding_pipeline(self):
        with self.assertRaises(deployment_config.ConfigRefused):
            deployment_config.load_ingest_config(self.config(embedding=False))

    def test_auto_projects_and_resync(self):
        source = deployment_config.load_ingest_config(self.config(projects="auto")).relayhall_source
        self.assertEqual((source.projects, source.resync_seconds), ("auto", 21600))
        self.assertEqual(deployment_config.load_ingest_config(self.config(resync_seconds=0)).relayhall_source.resync_seconds, 0)
        for value in ("all", 30, 700000, 3600.5):
            with self.subTest(value=value), self.assertRaises(deployment_config.ConfigRefused):
                deployment_config.load_ingest_config(self.config(**({"projects": value} if isinstance(value, str)
                                                                    else {"resync_seconds": value})))


class BoardWorker(Fixture):
    class Digester:
        def digest_fd(self, *a, **k):
            raise AssertionError("not used")

    @staticmethod
    def context():
        import ssl
        return ssl.create_default_context()

    def test_the_runtime_builds_the_board_worker_from_the_block(self):
        cfg = deployment_config.load_ingest_config(self.config(kinds=["relayhall-task"], batch=25))
        worker = runtime_pg_ingest.build_worker(cfg, object(), digester_client=self.Digester(), context=self.context())
        board = worker.board_ingest
        self.assertIsInstance(board, ingest.IngestWorker)
        self.assertIs(board.pipeline, worker.pipeline)
        self.assertEqual(board.source.kinds, (relayhall.TASK_KIND,))
        self.assertEqual(board.source.policy.shared_visibilities, ("default", "private"))
        self.assertEqual(board.source.projects.by_id[PROJECT].compartment, PROJECT)
        self.assertEqual(board.source.client.base, "http://relayhall-backend:3001")
        self.assertEqual((board.poll_seconds, board.batch), (30.0, 25))
        self.assertTrue(board.owner.startswith("relaybrain-pg-ingest/relayhall/"))

    def test_no_block_no_board_worker(self):
        cfg = deployment_config.load_ingest_config(self.config(source=False))
        worker = runtime_pg_ingest.build_worker(cfg, object(), digester_client=self.Digester(), context=self.context())
        self.assertIsNone(worker.board_ingest)

    def test_auto_projects_build_a_self_refreshing_map(self):
        cfg = deployment_config.load_ingest_config(self.config(projects="auto", resync_seconds=3600))
        board = runtime_pg_ingest.build_worker(cfg, object(), digester_client=self.Digester(),
                                               context=self.context()).board_ingest
        self.assertIsInstance(board.source.projects, relayhall.AutoProjectMap)
        self.assertEqual((board.resync_seconds, board.next_resync_at), (3600, 0.0))


class Listing:
    """A stand-in core client: GET answers from a table of path -> (status, payload)."""

    def __init__(self, answers):
        self.answers, self.paths = answers, []

    def get(self, path, params=None):
        self.paths.append(path)
        return self.answers[path]

    def credential(self):
        return "x"


class AutoProjects(unittest.TestCase):
    A, B, C = (str(uuid.UUID(int=n)) for n in (11, 12, 13))

    def test_every_listed_project_maps_to_the_compartment_named_by_its_id(self):
        auto = relayhall.AutoProjectMap(Listing({"/projects": (200, {"projects": [
            {"id": self.A, "name": "Alpha"}, {"id": self.B, "name": "Twin"}, {"id": self.C, "name": "Twin"}]})}))
        auto.refresh()
        self.assertEqual({p: auto.by_id[p].compartment for p in auto.by_id}, {self.A: self.A, self.B: self.B, self.C: self.C})
        self.assertEqual(set(auto.by_name), {"Alpha"})       # an ambiguous name maps no Task

    def test_a_refused_listing_keeps_nothing_and_fails_the_pass(self):
        for answer in ((403, None), (200, {"projects": "no"})):
            auto = relayhall.AutoProjectMap(Listing({"/projects": answer}))
            with self.subTest(answer=answer), self.assertRaises(relayhall.ConnectorError):
                auto.refresh()

    def test_items_follow_the_refreshed_map(self):
        listing = Listing({"/projects": (200, {"projects": [{"id": self.A, "name": "Alpha"}]}),
                           "/reports": (200, {"reports": []}), "/tasks": (200, {"tasks": []})})
        auto = relayhall.AutoProjectMap(listing)
        source = relayhall.RelayHallSource(listing, auto, relayhall.Policy(shared_visibilities=("default", "private")))
        source.changes({})
        self.assertEqual(listing.paths[0], "/projects")      # refreshed before the listings
        report = {"id": str(uuid.uuid4()), "title": "R", "project_id": self.A, "visibility": "private", "content": "x"}
        self.assertEqual(relayhall.report_item(report, auto, source.policy).compartment, self.A)
        report["project_id"] = self.B                          # not listed (archived, or not readable): withdrawn
        self.assertEqual(relayhall.report_item(report, auto, source.policy).reason, "withdrawn")


class Board:
    """A stand-in board worker: records its cycles and raises what it is told to."""

    def __init__(self, raises=None, result=None):
        self.poll_seconds, self.batch, self.next_at = 60.0, 7, 0.0
        self.raises, self.result, self.cycles = raises, result or ingest.CycleResult(), []

    def cycle(self, limit):
        self.cycles.append(limit)
        if self.raises is not None:
            raise self.raises
        return self.result


class Holder:
    def __init__(self, board):
        self.board_ingest = board


class BoardPass(unittest.TestCase):
    def test_a_pass_runs_only_when_its_cadence_is_due(self):
        board, lines = Board(), []
        holder = Holder(board)
        self.assertIsNotNone(runtime_pg_ingest.run_board_ingest(holder, 100.0, lines.append))
        self.assertIsNone(runtime_pg_ingest.run_board_ingest(holder, 159.0, lines.append))
        self.assertIsNotNone(runtime_pg_ingest.run_board_ingest(holder, 160.0, lines.append))
        self.assertEqual(board.cycles, [7, 7])
        self.assertEqual(lines, [])                     # nothing happened, nothing logged

    def test_a_source_refusal_is_logged_by_class_and_never_stops_the_daemon(self):
        board, lines = Board(raises=relayhall.ConnectorError("status 503")), []
        self.assertIsNone(runtime_pg_ingest.run_board_ingest(Holder(board), 0.0, lines.append))
        self.assertEqual(lines, ["relaybrain-pg-ingest: relayhall source refused this pass (ConnectorError: status 503)\n"])
        self.assertEqual(board.next_at, 60.0)          # retried on the next cadence, not in a tight loop

    def test_a_lost_connection_propagates(self):
        import psycopg
        board = Board(raises=psycopg.OperationalError("server closed the connection unexpectedly"))
        with self.assertRaises(psycopg.OperationalError):
            runtime_pg_ingest.run_board_ingest(Holder(board), 0.0, lambda line: None)

    def test_outcomes_are_summarised_without_content(self):
        result = ingest.CycleResult(enqueued=2, seen=3, outcomes=[("ingest/d/relayhall-task/x", "published"),
                                                                   ("ingest/d/relayhall-report/y", "refused:withdrawn")],
                                    failed=[("ingest/d/relayhall-task/z", "ConnectorError")])
        lines = []
        runtime_pg_ingest.run_board_ingest(Holder(Board(result=result)), 0.0, lines.append)
        self.assertEqual(lines, ['relaybrain-pg-ingest: relayhall source seen=3 enqueued=2 '
                                 'outcomes={"published": 1, "refused:withdrawn": 1} failed=["ConnectorError"]\n'])

    def test_no_board_worker_is_a_noop(self):
        self.assertIsNone(runtime_pg_ingest.run_board_ingest(Holder(None), 0.0))

    def test_resync_re_enqueues_every_listed_item_under_a_resync_marker_on_its_own_cadence(self):
        listed = [relayhall.Change(relayhall.TASK_KIND, str(uuid.UUID(int=1)), "2026-12-10T00:00:00Z")]

        class Source:
            def __init__(self):
                self.states = []

            def changes(self, state):
                self.states.append(state)
                return listed, {"ignored": "watermarks"}

        board, enqueued = Board(), []
        board.source, board.resync_seconds, board.next_resync_at = Source(), 3600, 0.0
        board.enqueue = lambda changes: enqueued.append(list(changes)) or len(changes)
        holder, lines = Holder(board), []
        runtime_pg_ingest.run_board_ingest(holder, 0.0, lines.append, wall_clock=lambda: "S1")
        runtime_pg_ingest.run_board_ingest(holder, 60.0, lines.append, wall_clock=lambda: "S2")      # poll only
        runtime_pg_ingest.run_board_ingest(holder, 3600.0, lines.append, wall_clock=lambda: "S3")
        self.assertEqual(board.source.states, [{}, {}])        # from the start, never the stored watermarks
        self.assertEqual([[c.marker for c in batch] for batch in enqueued],
                         [["2026-12-10T00:00:00Z#resync:S1"], ["2026-12-10T00:00:00Z#resync:S3"]])
        self.assertEqual(len(board.cycles), 3)
        self.assertIn("enqueued=1", lines[0])


class TaskRendering(unittest.TestCase):
    def test_definition_of_done_is_rendered_as_success_criteria(self):
        row = {"id": str(uuid.uuid4()), "title": "T", "project": "Alpha", "definitionOfDone": ["Docs updated", "Tests pass"]}
        self.assertIn("## Success criteria\n\n- Docs updated\n- Tests pass\n", relayhall.render_task(row))
        row["definitionOfDone"] = "One sentence"
        self.assertIn("- One sentence\n", relayhall.render_task(row))


if __name__ == "__main__":
    unittest.main()
