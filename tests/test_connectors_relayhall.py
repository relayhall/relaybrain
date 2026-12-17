"""The built-in RelayHall sources: Reports and Tasks (default store N5; design section 8.2, R-k; KF-B3 and MM-7 rules).

No database. A recorded-shape stand-in for the core API (tests/support/relayhall_stub.py) serves /reports and /tasks on a
loopback port with the core's paging parameters; every expectation is computed here from the rows the stub holds (an
outside anchor), never from the connector's own output. scripts/ingest_mutation_proof.py removes each guard in turn and
requires the named tests to go red.
"""
import unittest
import uuid

from relaybrain.connectors import relayhall as rh
from relaybrain.foundation.postgres.publication import Document, Tombstone
from relaybrain.ingest import change_ids, effect_kind
from support.relayhall_stub import CoreStub, report_row, task_row

TOKEN = "synthetic-connector-token-1"
REF = "secret-ref:stub/relayhall"
P1, P2 = str(uuid.UUID(int=1)), str(uuid.UUID(int=2))
PROJECTS = rh.ProjectMap([rh.Project(P1, "Alpha", "c-alpha"), rh.Project(P2, "Beta", "c-beta")])


class Clock:
    def __init__(self):
        self.now, self.slept = 0.0, []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


class Base(unittest.TestCase):
    def setUp(self):
        self.core = CoreStub(TOKEN)
        self.core.__enter__()
        self.addCleanup(self.core.__exit__, None, None, None)
        self.clock = Clock()

    def client(self, resolve=None, **options):
        return rh.RelayHallClient(self.core.base, credential_ref=REF,
                                  resolve_secret=resolve or (lambda ref: TOKEN if ref == REF else None),
                                  sleep=self.clock.sleep, clock=self.clock, **options)

    def source(self, policy=rh.Policy(private_markers=("kf:private",)), **options):
        return rh.RelayHallSource(self.client(), PROJECTS, policy, **options)


class Transport(Base):
    def test_plain_http_only_to_a_loopback_host(self):
        for base in ("http://example.test/api", "http://10.0.0.1/api", "ftp://127.0.0.1/", "http://user:pw@127.0.0.1/",
                     "https://example.test/api?x=1", "relative/path", None):
            with self.subTest(base=base), self.assertRaises(rh.ConnectorError):
                rh.check_base(base)
        for base in ("http://127.0.0.1:3001", "http://[::1]:3001", "http://localhost:3001", "https://core.example.test/api"):
            self.assertTrue(rh.check_base(base))

    def test_plain_http_to_an_operator_named_host_only(self):
        self.assertEqual(rh.check_base("http://relayhall-backend:3001/", ("relayhall-backend",)), "http://relayhall-backend:3001")
        self.assertEqual(rh.check_base("http://RelayHall-Backend:3001", ("relayhall-backend",)), "http://RelayHall-Backend:3001")
        for base in ("http://relayhall-backend.evil.test:3001", "http://other:3001", "http://10.0.0.1/api"):
            with self.subTest(base=base), self.assertRaises(rh.ConnectorError):
                rh.check_base(base, ("relayhall-backend",))
        with self.assertRaises(rh.ConnectorError):
            rh.check_base("http://relayhall-backend:3001")

    def test_the_credential_is_a_secret_ref_sent_as_bearer_and_never_in_an_error(self):
        with self.assertRaises(rh.ConnectorError):
            rh.RelayHallClient(self.core.base, credential_ref=TOKEN, resolve_secret=lambda r: TOKEN)
        self.core.fail_with = (500, b"server error quoting " + TOKEN.encode())
        with self.assertRaises(rh.ConnectorError) as caught:
            self.client().get("/reports", {"limit": 1})
        self.assertNotIn(TOKEN, repr(caught.exception) + str(caught.exception) + repr(caught.exception.__cause__))
        self.assertEqual(self.core.authorizations[-1], "Bearer " + TOKEN)

    def test_a_resolver_failure_keeps_nothing_of_its_text(self):
        def resolver(ref):
            raise RuntimeError("could not read " + TOKEN)
        with self.assertRaises(rh.ConnectorError) as caught:
            self.client(resolve=resolver).get("/reports")
        self.assertEqual(caught.exception.reason, "credential unavailable")
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn(TOKEN, str(caught.exception.__context__ or ""))
        self.assertEqual(self.core.requests, [])

    def test_a_redirect_is_refused_and_never_followed(self):
        self.core.redirect_to = "/elsewhere"
        with self.assertRaises(rh.ConnectorError) as caught:
            self.client().get("/reports")
        self.assertEqual(caught.exception.reason, "redirect")
        self.assertNotIn("/elsewhere", [p for p, _ in self.core.requests])

    def test_requests_are_paced(self):
        client = self.client(pause=0.25)
        for _ in range(3):
            client.get("/reports", {"limit": 1})
        self.assertEqual(len(self.clock.slept), 2)
        self.assertTrue(all(abs(s - 0.25) < 1e-9 for s in self.clock.slept))

    def test_a_404_is_an_answer_other_statuses_are_errors(self):
        self.assertEqual(self.client().get("/reports/" + str(uuid.uuid4())), (404, None))
        self.core.fail_with = (403, b"")
        with self.assertRaises(rh.ConnectorError) as caught:
            self.client().get("/reports")
        self.assertEqual(caught.exception.reason, "status 403")


class Mapping(Base):
    def test_a_shared_report_is_a_document_with_its_compartment_and_category(self):
        row = report_row(project_id=P1, title="Release notes", content="Body **text**", summary="Short")
        item = rh.report_item(row, PROJECTS, rh.Policy(), TOKEN)
        self.assertIsInstance(item, Document)
        self.assertEqual((item.ref, item.compartment, item.category, item.kind, item.media_type, item.title),
                         ("relayhall/report/" + row["id"], "c-alpha", "relayhall:report", "docs", "text/markdown", "Release notes"))
        text = item.data.decode()
        self.assertTrue(text.startswith("# Release notes\n"))
        self.assertIn("Body **text**", text)
        self.assertIn("## Summary\n\nShort", text)

    def test_reports_that_are_not_shared_are_withdrawn(self):
        cases = {
            "private visibility": report_row(project_id=P1, visibility="private"),
            "no project": report_row(project_id=None),
            "unmapped project": report_row(project_id=str(uuid.UUID(int=99))),
            "marker in a tag": report_row(project_id=P1, tags=["KF:PRIVATE"]),
            "marker deep in the handover": report_row(project_id=P1, handover={"notes": [{"x": "see kf:private/x"}]}),
            "the credential in the body": report_row(project_id=P1, content="token " + TOKEN),
        }
        for name, row in cases.items():
            with self.subTest(name):
                item = rh.report_item(row, PROJECTS, rh.Policy(private_markers=("kf:private",)), TOKEN)
                self.assertEqual(item, Tombstone("relayhall/report/" + row["id"], "withdrawn"))

    def test_archived_and_deleted_reports_are_tombstones(self):
        archived = report_row(project_id=P1, status="archived")
        deleted = report_row(project_id=P1, deleted_at="2026-10-26T10:00:00Z")
        self.assertEqual(rh.report_item(archived, PROJECTS, rh.Policy()).reason, "archived")
        self.assertEqual(rh.report_item(deleted, PROJECTS, rh.Policy()).reason, "deleted")

    def test_a_task_maps_by_project_name_and_renders_its_subtasks(self):
        row = task_row(project="Beta", title="Ship it", description="Do the thing",
                       subtasks=[{"id": "1", "text": "first", "status": "completed"}, {"id": "2", "text": "second", "status": "empty"}])
        item = rh.task_item(row, PROJECTS, rh.Policy(), TOKEN)
        self.assertEqual((item.ref, item.compartment, item.category), ("relayhall/task/" + row["id"], "c-beta", "relayhall:task"))
        text = item.data.decode()
        self.assertIn("- [x] first (completed)", text)
        self.assertIn("- [ ] second (empty)", text)
        self.assertIn("Do the thing", text)
        self.assertEqual(rh.task_item(task_row(project="Beta", status="archived"), PROJECTS, rh.Policy()).reason, "archived")
        self.assertEqual(rh.task_item(task_row(project="Gamma"), PROJECTS, rh.Policy()).reason, "withdrawn")
        self.assertEqual(rh.task_item(task_row(project="Beta", description="kf:private"), PROJECTS,
                                      rh.Policy(private_markers=("kf:private",))).reason, "withdrawn")

    def test_a_project_renders_goal_phases_and_charter_and_fails_closed(self):
        row = {
            "id": P1,
            "projectId": P1,
            "name": "Alpha",
            "description": "Core project description",
            "goal": "Ship governed project publication",
            "status": "active",
            "phases": [
                {"id": "ph-1", "name": "Build", "goal": "Implement connector", "status": "in-progress", "position": 0},
            ],
            "charter": {"content": "Rule 1: Keep publication opt-in.", "version": 3},
            "createdAt": "2026-12-10T00:00:00Z",
            "updatedAt": "2026-12-14T00:00:00Z",
        }
        item = rh.project_item(row, PROJECTS, rh.Policy(private_markers=("kf:private",)), TOKEN)
        self.assertIsInstance(item, Document)
        self.assertEqual((item.ref, item.compartment, item.category, item.kind, item.media_type, item.title),
                         ("relayhall/project/" + P1, "c-alpha", "relayhall:project", "docs", "text/markdown", "Alpha"))
        text = item.data.decode()
        self.assertIn("# Alpha\n", text)
        self.assertIn("## Goal\n\nShip governed project publication\n", text)
        self.assertIn("## Description\n\nCore project description\n", text)
        self.assertIn("- **Build** (in-progress): Implement connector\n", text)
        self.assertIn("## Charter (v3)\n\nRule 1: Keep publication opt-in.\n", text)
        self.assertEqual(rh.project_item({**row, "status": "archived"}, PROJECTS, rh.Policy()).reason, "archived")
        self.assertEqual(rh.project_item({**row, "is_hidden": True}, PROJECTS, rh.Policy()).reason, "withdrawn")
        self.assertEqual(rh.project_item({**row, "id": str(uuid.UUID(int=99)), "projectId": str(uuid.UUID(int=99))},
                                         PROJECTS, rh.Policy()).reason, "withdrawn")
        self.assertEqual(rh.project_item({**row, "goal": "kf:private"}, PROJECTS,
                                         rh.Policy(private_markers=("kf:private",))).reason, "withdrawn")
        self.assertEqual(rh.project_item({**row, "description": "leak " + TOKEN}, PROJECTS, rh.Policy(), TOKEN).reason, "withdrawn")

    def test_the_project_map_refuses_bad_and_duplicate_entries(self):
        for rows in ([{"id": P1, "name": "A"}], [{"id": P1, "name": "A", "compartment": "c"}, {"id": P1, "name": "B", "compartment": "d"}],
                     "not a list", [None]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                rh.ProjectMap.from_config(rows)


class Polling(Base):
    def test_every_report_is_listed_once_across_pages_with_many_equal_instants(self):
        # 380 reports, 250 of them sharing one updated_at instant: more than two pages at one instant
        for i in range(380):
            stamp = "2026-10-26T10:00:00Z" if i < 250 else "2026-10-26T10:%02d:%02dZ" % (1 + i // 60, i % 60)
            self.core.reports.append(report_row(project_id=P1, updated_at=stamp))
        changes, state = self.source(kinds=(rh.REPORT_KIND,)).changes({})
        want = {r["id"] for r in self.core.reports}
        self.assertEqual({c.id for c in changes}, want)
        self.assertEqual(len(changes), len(want), "a report was listed twice")
        self.assertEqual(state[rh.REPORT_KIND], max(r["updated_at"] for r in self.core.reports))
        for path, query in self.core.requests:
            if path == "/reports":
                self.assertLessEqual(int(query["limit"][0]), 100)
                self.assertEqual((query["include_archived"], query["include_deleted"]), (["true"], ["true"]))

    def test_a_second_poll_lists_only_the_overlap_window(self):
        old = report_row(project_id=P1, updated_at="2026-10-26T08:00:00Z")
        recent = report_row(project_id=P1, updated_at="2026-10-26T09:55:00Z")
        newest = report_row(project_id=P1, updated_at="2026-10-26T10:00:00Z")
        self.core.reports.extend([old, recent, newest])
        source = self.source(kinds=(rh.REPORT_KIND,))
        _, state = source.changes({})
        again, _ = source.changes(state)
        self.assertEqual({c.id for c in again}, {recent["id"], newest["id"]})
        since = [q["updated_since"][0] for p, q in self.core.requests if p == "/reports" and "updated_since" in q]
        self.assertEqual(since, ["2026-10-26T09:45:00Z"])

    def test_tasks_are_swept_in_pages_of_at_most_100(self):
        for i in range(230):
            self.core.tasks.append(task_row(project="Alpha", updated="2026-10-26T10:00:%02dZ" % (i % 60)))
        changes, state = self.source(kinds=(rh.TASK_KIND,)).changes({})
        self.assertEqual({c.id for c in changes}, {t["id"] for t in self.core.tasks})
        offsets = [int(q["offset"][0]) for p, q in self.core.requests if p == "/tasks"]
        self.assertEqual(offsets, [0, 100, 200])
        self.assertTrue(all(q["includeArchived"] == ["true"] for p, q in self.core.requests if p == "/tasks"))

    def test_fetch_reads_the_item_now_and_a_404_is_absence(self):
        row = report_row(project_id=P1, title="Now")
        self.core.reports.append(row)
        source = self.source()
        item = source.fetch(rh.REPORT_KIND + "/" + row["id"])
        self.assertEqual((type(item), item.title), (Document, "Now"))
        gone = str(uuid.uuid4())
        self.assertEqual(source.fetch(rh.REPORT_KIND + "/" + gone), Tombstone("relayhall/report/" + gone, "absent"))
        task = task_row(project="Alpha")
        self.core.tasks.append(task)
        self.assertEqual(source.fetch(rh.TASK_KIND + "/" + task["id"]).compartment, "c-alpha")
        with self.assertRaises(rh.ConnectorError):
            source.fetch("other-kind/" + row["id"])
        with self.assertRaises(rh.ConnectorError):
            self.source(kinds=(rh.PROJECT_KIND,)).fetch(rh.PROJECT_KIND + "/" + P1)

    def test_a_row_that_is_not_the_one_asked_for_is_refused(self):
        row = report_row(project_id=P1)
        self.core.reports.append(row)
        self.core.swap_single = True
        with self.assertRaises(rh.ConnectorError):
            self.source().fetch(rh.REPORT_KIND + "/" + row["id"])

    def test_one_change_names_one_outbox_row(self):
        d, other = str(uuid.UUID(int=7)), str(uuid.UUID(int=8))
        change = rh.Change(rh.REPORT_KIND, P1, "2026-10-26T10:00:00Z")
        self.assertEqual(change_ids(d, change), change_ids(d, rh.Change(rh.REPORT_KIND, P1, "2026-10-26T10:00:00Z")))
        self.assertNotEqual(change_ids(d, change), change_ids(d, rh.Change(rh.REPORT_KIND, P1, "2026-10-26T10:00:01Z")))
        self.assertNotEqual(change_ids(d, change), change_ids(d, rh.Change(rh.TASK_KIND, P1, "2026-10-26T10:00:00Z")))
        self.assertNotEqual(change_ids(d, change), change_ids(other, change))
        for kind in (rh.REPORT_KIND, rh.TASK_KIND, rh.PROJECT_KIND):
            self.assertLessEqual(len(effect_kind(d, rh.Change(kind, P1, "x"))), 128)
        self.assertEqual(effect_kind(d, change), "ingest/%s/relayhall-report/%s" % (d, P1))


if __name__ == "__main__":
    unittest.main()
