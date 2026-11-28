"""Amendment E854, open gap G4: a project capture with NO task context through a real Knowledge Fabric broker process.

The Governor (kf target, its real HTTP transport) relays a project write that carries no X-KF-Task-Id; the broker
renders it, commits it and the Governor reads it back through the kf driver's own read credential. Before E854 the
Governor refused such a write itself (audience_exceeds_basis), so no relay project capture without a task id had
reached a broker.

Skipped unless every one of these names a LOOPBACK test broker (never a deployed one):
  RB_TEST_KF_RELAY_BROKER           base URL, http://127.0.0.1:<port> or http://localhost:<port>
  RB_TEST_KF_RELAY_CREDENTIAL_FILE  the broker's relay-class (RB-11) write credential, a throwaway test value
  RB_TEST_KF_RELAY_READ_CREDENTIAL_FILE  a read credential of that broker for the read-back
Optional: RB_TEST_KF_RELAY_VAULT (the broker's vault directory: the written bytes are compared) and
RB_TEST_KF_RELAY_AUDIT (its audit directory: the commit row must carry no task id). The broker must pin project P of
tests/support/governor_fixture.py to the directory slug proj-p and must NOT pin project U below. The broker's write door
runs as deployed (KF_WRITE_DOOR_MODE governed_only). Synthetic identities only; no credential value is printed.
"""
import base64, hashlib, json, os, pathlib, secrets, tempfile, unittest, urllib.parse
from support import governor_fixture as gf

BROKER = os.environ.get("RB_TEST_KF_RELAY_BROKER")
WRITE_CRED = os.environ.get("RB_TEST_KF_RELAY_CREDENTIAL_FILE")
READ_CRED = os.environ.get("RB_TEST_KF_RELAY_READ_CREDENTIAL_FILE")
VAULT = os.environ.get("RB_TEST_KF_RELAY_VAULT")
AUDIT = os.environ.get("RB_TEST_KF_RELAY_AUDIT")
U = "00000000-0000-4000-8000-000000000109"      # A may write it in RelayHall; the broker has no pinned directory for it


def _loopback(url):
    parts = urllib.parse.urlsplit(url or "")
    return parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost") and parts.port is not None


@unittest.skipUnless(BROKER and WRITE_CRED and READ_CRED and _loopback(BROKER),
                     "a loopback test Knowledge Fabric broker only (RB_TEST_KF_RELAY_*)")
class ProjectCaptureWithoutTaskThroughTheBroker(gf.GovernorWorld, unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.c = gf.Control(self.root / "control.db")
        self.key, self.lkey, self.secret = (gf.Ed25519PrivateKey.generate(), gf.Ed25519PrivateKey.generate(),
                                            secrets.token_urlsafe(32))
        self.lc = gf.Lifecycle(self.c, {"lc": self.lkey.public_key()}, gf.ISSUER, gf.AUDIENCE, "v1")
        self.generation = 0
        self.snapshot()
        self.driver = gf.KnowledgeFabricDriver.from_config(self.c, gf.ISSUER, {
            "broker_url": BROKER, "credential_file": READ_CRED, "identity_map": []})
        self.g = gf.Guardian(self.c, {"test": self.key.public_key()}, gf.ISSUER, gf.AUDIENCE, self.secret)
        self.s = gf.Service(self.g, self.root / "cas", [self.driver], ["relaybrain:note", *gf.CATEGORIES])
        self.gov = gf.Governor(self.c, self.g, self.s, self.driver, {"credential_file": WRITE_CRED})
        self.sent = []
        real = self.gov._transport

        def recorded(target, body, headers, timeout):      # the real transport; the headers are kept for the asserts
            self.sent.append((target, dict(headers)))
            return real(target, body, headers, timeout)
        self.gov._transport = recorded
        self.client = gf.TestClient(gf.application(self.s, self.gov))
        self.client.__enter__()

    def projects(self):
        g = lambda subject, op: {"subject_type": "user", "subject_id": subject, "operation": op, "consent_ref": "test"}
        return [{"id": gf.P, "label": "Project P", "active": True, "grants": [g(gf.A, "read"), g(gf.A, "write")]},
                {"id": U, "label": "Project U", "active": True, "grants": [g(gf.A, "read"), g(gf.A, "write")]}]

    def test_g4_a_project_capture_without_a_task_is_rendered_committed_and_read_back_by_the_broker(self):
        prop = self.propose(target={"kind": "project", "id": gf.P}, title="E854 relay probe " + secrets.token_hex(3))
        self.assertEqual(prop["status"], "proposed", prop)
        self.assertEqual(prop["audience"]["basis"]["kind"], "project_write")
        raw = base64.b64decode(prop["content_base64"]).decode()
        self.assertIn(f"\nrelayhall_project: {gf.P}\n", raw)
        self.assertIn(f"\ncaptured-by: relaybrain/{gf.A}\n", raw)
        self.assertNotIn("relayhall-task-id", raw)
        preview_headers = [h for t, h in self.sent if t == "/v1/capture/preview"][-1]
        self.assertEqual(preview_headers["X-KF-Relay-Project"], gf.P)
        self.assertNotIn("X-KF-Task-Id", preview_headers)
        done = self.commit(prop)
        self.assertEqual((done["status"], done["sha256"]), ("committed", prop["content_sha256"]), done)
        self.assertNotIn("X-KF-Task-Id", [h for t, h in self.sent if t == "/v1/write/commit"][-1])
        path = done["ref"][3:]
        self.assertTrue(path.startswith("knowledge/projects/proj-p/"), path)
        if VAULT:
            on_disk = (pathlib.Path(VAULT) / path).read_bytes()
            self.assertEqual(hashlib.sha256(on_disk).hexdigest(), prop["content_sha256"])
        if AUDIT:
            rows = [json.loads(line) for f in sorted(pathlib.Path(AUDIT).glob("*.jsonl")) for line in f.read_text().splitlines()
                    if line.strip()]
            commits = [r for r in rows if r.get("tool") == "write.commit" and r.get("path") == path]
            self.assertEqual(len(commits), 1, commits)
            self.assertEqual((commits[0].get("account"), commits[0].get("project")), (gf.A, gf.P))
            self.assertNotIn("task_id", commits[0])
        got = self.get(done["ref"], self.cid("project", gf.P))
        self.assertEqual((got["status"], got["sha256"]), ("content", prop["content_sha256"]))

    def test_g4_a_project_the_broker_does_not_pin_is_target_not_writable_and_nothing_is_written(self):
        r = self.propose(status=403, target={"kind": "project", "id": U})
        self.assertEqual(r, {"protocol_version": 1, "status": "refused", "code": "target_not_writable"})
        self.assertEqual((self.events()[-1]["kf_code"], self.events()[-1]["basis"]), ("project_unmapped", "project_write"))
        self.assertFalse([t for t, _h in self.sent if t == "/v1/write/commit"])


if __name__ == "__main__":
    unittest.main()
