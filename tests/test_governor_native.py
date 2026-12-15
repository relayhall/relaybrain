"""Default store N4, without a database: the native target's settings, parity table, renderer and the E438(4) rule.

The behaviour against a real PostgreSQL is tests/test_governor_native_live.py. Here:
- one parity row per broker-side code, and every mapped code is the C.11 code the kf target answers for it;
- the native settings: two distinct login files (the write credential is never the read credential), absolute paths,
  a store deployment uuid, a bounded marker list; the kf read credential is neither file; no broker credential;
- the ceilings and limits are the kf target's (E97 numbers), the daily relay cap defaults to the broker's 400;
- the renderer lays a note out exactly as the broker's relay class does (the fixture's literal C.10 layout);
- E438(4): the native target decides authority with the relay's Control.write_scope (shared_writers included) and
  neither the native module nor the proposal reads any lifecycle or writer rule from the store;
- 0019_governor is registered at exactly the approved bytes (owner ruling E601) and its provisioning file moved
  unchanged into deployment/target-roles; the runtime builds a native Governor without a kf driver.
"""
import hashlib
import json
import pathlib
import re
import tempfile
import unittest
import uuid

from support import governor_fixture as gf
from relaybrain import governor, governor_native
from relaybrain.foundation.postgres import migrations

ROOT = pathlib.Path(__file__).resolve().parents[1]
SQL_DIR = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql"
PROPOSAL_DIR = ROOT / "docs" / "proposals" / "0019-governor"      # only the review record stays here
PROPOSAL = SQL_DIR / "0019_governor.sql"
PROVISIONING = ROOT / "deployment" / "target-roles" / "provision-governor.sql"
# The owner approved these files as built (E601), at exactly these bytes; any change voids the approval. Written here
# as literals, independently of migrations.REGISTRY, so a registry entry that follows an edited file still fails.
APPROVED_0019 = "81ab41b73f76cc006c85beb05003605adb016890faa04e0f156bd0f8997ec5e7"
APPROVED = {PROPOSAL: APPROVED_0019,
            PROVISIONING: "2dc0bd19d0eddf33e5d05c5dc77988943610099db6068b5a6c6078b1538452ec",
            PROPOSAL_DIR / "README.md": "2b24b4622fd8951d8d4591ed4573a8404b97b72cdb5e59d74b88187c1d01be04"}


class Parity(unittest.TestCase):
    def test_one_row_per_broker_code(self):
        self.assertEqual(set(governor_native.PARITY), set(governor.KF_KNOWN))

    def test_a_mapped_row_answers_what_the_kf_target_answers(self):
        for code, (native, _where) in governor_native.PARITY.items():
            for table in (governor.KF_PREVIEW_CODES, governor.KF_COMMIT_CODES):
                if code in table:
                    self.assertEqual(native, table[code], code)
            if native != "n/a":
                self.assertIn(native, governor.STATUS, code)


class Settings(gf.GovernorWorld, unittest.TestCase):
    def native(self, **changes):
        self.cas = getattr(self, "cas", None) or tempfile.mkdtemp(dir=self.root)
        settings = {"write_conninfo_file": "/run/rb/governor-write", "read_conninfo_file": "/run/rb/governor-read",
                    "deployment_id": str(uuid.uuid4()), "cas_root": self.cas, "private_markers": []}
        settings.update(changes)
        return settings

    def build(self, native=None, **settings):
        return governor.Governor(self.c, self.g, self.s, self.driver, {"target": "native", "native": native or self.native(),
                                                                       **settings})

    def test_the_write_credential_is_never_the_read_credential(self):
        with self.assertRaisesRegex(ValueError, "must not be the read credential"):
            self.build(self.native(read_conninfo_file="/run/rb/governor-write"))
        with self.assertRaisesRegex(ValueError, "must not be the read credential"):
            self.build(self.native(write_conninfo_file=self.driver.credential_file))
        with self.assertRaisesRegex(ValueError, "must not be the read credential"):
            self.build(self.native(read_conninfo_file=self.driver.credential_file))

    def test_invalid_native_settings_refuse_start_up(self):
        for bad in ({"write_conninfo_file": "relative"}, {"cas_root": "relative"}, {"deployment_id": "x"},
                    {"private_markers": "x"}, {"private_markers": ["ab"]}, {"daily_commits_total": 0},
                    {"unknown": 1}):
            with self.assertRaises(ValueError, msg=bad):
                self.build(self.native(**bad))
        with self.assertRaises(ValueError):
            self.build(credential_file=str(self.cred))           # no broker credential on the native target
        with self.assertRaises(ValueError):
            governor.Governor(self.c, self.g, self.s, self.driver, {"credential_file": str(self.cred), "native": self.native()})
        with self.assertRaises(ValueError):
            self.build(target="elsewhere")

    def test_the_ceilings_are_the_kf_targets(self):
        gov = self.build()
        self.assertEqual((gov.open_per_account, gov.open_total, gov.daily_commits, gov.ttl), (20, 40, 100, 540))
        self.assertEqual((governor.MAX_CONTENT_BYTES, governor.MAX_BASIS, governor.MAX_TAGS), (262144, 25, 16))
        self.assertEqual(gov.native.daily_total, 400)
        self.assertIsInstance(gov.state, governor_native.PgState)
        self.assertIsInstance(self.gov.state, governor._SqliteState)

    def test_the_shared_area_is_a_relay_side_base_compartment(self):
        gov = self.build()
        with self.c.connect() as db:
            row = db.execute("SELECT kind, stable_id, label, state FROM compartments WHERE id=?", (gov.shared_cid,)).fetchone()
        self.assertEqual(tuple(row), ("base", "rb:shared", "shared", "active"))

    def test_authority_is_the_relay_snapshot_with_its_shared_writers(self):
        # E438(4): the writer list that decides is the one this relay's lifecycle store applied.
        gov = self.build()
        self.snapshot(shared_writers=[{"scope": "organisation", "accounts": [gf.A]}])
        calls = []
        real = self.c.write_scope
        self.c.write_scope = lambda claims: calls.append(claims) or real(claims)
        try:
            W, _scope, account, _groups, writers = gov._authority({"sub": "sub-A", "grp": []}, {})
        finally:
            self.c.write_scope = real
        self.assertEqual(len(calls), 1)
        self.assertEqual((account, writers), (gf.A, frozenset({gf.A})))
        self.assertIn(gov.shared_cid, W)
        self.snapshot(shared_writers=[])
        W, _scope, _account, _groups, writers = gov._authority({"sub": "sub-A", "grp": []}, {})
        self.assertNotIn(gov.shared_cid, W)


class StoreReadsNoWriterRule(unittest.TestCase):
    def test_the_native_module_and_the_proposal_read_no_lifecycle_or_writer_rule_from_the_store(self):
        code = (ROOT / "src" / "relaybrain" / "governor_native.py").read_text()
        sql = " ".join(re.findall(r'"([^"]*(?:SELECT|INSERT|UPDATE|DELETE)[^"]*)"', code))
        for word in ("shared_writers", "rb_lifecycle", "lifecycle_apply", "rb_authority.", "grants"):
            self.assertNotIn(word, sql, word)
        proposal = PROPOSAL.read_text()
        body = "\n".join(line for line in proposal.split("\n") if not line.startswith("--"))
        self.assertNotIn("shared_writers", body)
        self.assertNotIn("lifecycle", body)
        self.assertNotIn("grant", body.lower().replace("revoke all", ""))


class Renderer(unittest.TestCase):
    def test_the_layout_is_the_brokers_relay_layout(self):
        Target = governor.Target
        for target, project, visibility in ((Target("c", "project", "P", gf.P, None, None), gf.P, "project"),
                                            (Target("c", "personal", "A", gf.A, "native", None), None, "private"),
                                            (Target("c", "base", "shared", "rb:shared", None, governor.SHARED_ROOT), None, "shared")):
            for task in (None, gf.TASK):
                for authority in ("agent-derived", "human-authored"):
                    for retire in (False, True):
                        mine = governor_native.render(title='T "q"', note_type="decision", tags=["a", "b"], target=target,
                                                      account=gf.A, task=task, body="Body.\n\n", now=1767225600,
                                                      authority=authority, retire=retire)
                        theirs = gf.relay_render(title='T "q"', date="2026-01-01T00:00:00Z", updated="2026-01-01T00:00:00Z",
                                                 note_type="decision", tags=["a", "b"], visibility=visibility, account=gf.A,
                                                 project=project, task=task, body="Body.\n\n",
                                                 authority=authority, retire=retire)
                        self.assertEqual(mine, theirs)
                        self.assertTrue(governor.Governor._stamps_ok(mine, target, gf.A, task, authority, retire))

    def test_an_update_keeps_a_utc_stored_date_only(self):
        stored = "---\ntitle: \"x\"\ndate: 2025-02-03T04:05:06Z\n---\n\nbody\n"
        self.assertEqual(governor_native.stored_date(stored.encode()), "2025-02-03T04:05:06Z")
        self.assertIsNone(governor_native.stored_date(stored.replace("06Z", "06+01:00")))
        self.assertIsNone(governor_native.stored_date("no frontmatter"))

    def test_the_egress_scan_is_case_insensitive_and_names_nothing(self):
        self.assertTrue(governor_native.egress_hit("a SECRET-MARK b", ("secret-mark",)))
        self.assertFalse(governor_native.egress_hit("nothing here", ("secret-mark",)))
        self.assertFalse(governor_native.egress_hit("anything", ()))


class Registration(unittest.TestCase):
    def test_the_registered_0019_bytes_are_the_approved_bytes(self):
        # The file on disk, the bytes the runner loads, the registry row and the registry file all carry the approved
        # sha256; if any of them ever differs, this fails.
        self.assertEqual(hashlib.sha256(PROPOSAL.read_bytes()).hexdigest(), APPROVED_0019)
        self.assertEqual(hashlib.sha256(migrations.registered_migration(19).sql).hexdigest(), APPROVED_0019)
        self.assertEqual(migrations.REGISTRY[19], ("0019_governor.sql", APPROVED_0019))
        entry = json.loads((SQL_DIR / "registry.json").read_text("utf-8"))["19"]
        self.assertEqual(entry, {"file": "0019_governor.sql", "sha256": APPROVED_0019})

    def test_the_approved_files_are_byte_identical_to_the_approval(self):
        for path, digest in APPROVED.items():
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, path.name)

    def test_19_is_registered_after_18_and_nothing_is_reserved(self):
        self.assertEqual(dict(migrations.RESERVED), {})   # 0024 (E854) registered at its approved bytes (P-2718)
        self.assertEqual(sorted(migrations.REGISTRY), list(range(1, 41)))     # 0020_note_neighbourhood (E613) after it, 0021 proposal byte length (E813), 0022 documents (E817), 0023 documents ingest door (P-2597), 0025-0026 group/public compartments, 0030 provider kinds & digestion settings (ATT-B5), 0039 notes connectivity list (Task 72ed3810), 0040 vector search HNSW stability (Task c9145d64)
        snapshot = json.loads((SQL_DIR / "schema-snapshots.json").read_text("utf-8"))["versions"]["19"]
        self.assertEqual(snapshot["file"], "0019_governor.sql")
        # The header is the approved text (it still says PROPOSAL: the bytes may not change); the registry says registered.
        self.assertTrue(PROPOSAL.read_text().startswith("-- PROPOSAL 0019_governor"))
        self.assertEqual(sorted(p.name for p in PROPOSAL_DIR.iterdir()), ["README.md"])
        # Only one copy of each file in the tree: the registered migration and its provisioning.
        for name, only in (("0019_governor.sql", PROPOSAL), ("provision-governor.sql", PROVISIONING)):
            copies = [p for top in ("src", "deployment", "docs", "scripts", "tests") for p in (ROOT / top).rglob(name)]
            self.assertEqual(copies, [only])


    def test_24_is_registered_at_the_approved_bytes_and_only_the_review_record_stays_in_proposals(self):
        # Literals independent of migrations.REGISTRY (approved by sha256, P-2718): a registry row that followed an
        # edited file still fails here.
        path = SQL_DIR / "0024_governor_basis_kind.sql"
        data = path.read_bytes()
        self.assertEqual((hashlib.sha256(data).hexdigest(), len(data)), ("d7da2765c65237953678635e2573019f1a17ad2595028cfccacc7ad6b361867d", 4583))
        self.assertEqual(migrations.REGISTRY[24], ("0024_governor_basis_kind.sql", hashlib.sha256(data).hexdigest()))
        self.assertEqual(migrations.registered_migration(24).sql, data)
        self.assertEqual(json.loads((SQL_DIR / "registry.json").read_text("utf-8"))["24"],
                         {"file": "0024_governor_basis_kind.sql", "sha256": hashlib.sha256(data).hexdigest()})
        snapshot = json.loads((SQL_DIR / "schema-snapshots.json").read_text("utf-8"))["versions"]["24"]
        self.assertEqual(snapshot["file"], "0024_governor_basis_kind.sql")
        proposal_dir = ROOT / "docs" / "proposals" / "0024-governor-basis-kind"
        self.assertEqual(sorted(p.name for p in proposal_dir.iterdir()), ["README.md"])
        copies = [p for top in ("src", "deployment", "docs", "scripts", "tests") for p in (ROOT / top).rglob(path.name)]
        self.assertEqual(copies, [path])


class Runtime(unittest.TestCase):
    def test_a_native_governor_builds_without_a_kf_driver(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from relaybrain import runtime
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            pem = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.PEM,
                                                                          serialization.PublicFormat.SubjectPublicKeyInfo)
            (root / "k.pem").write_bytes(pem)
            (root / "channel").write_text("c" * 32)
            (root / "cas").mkdir()
            config = {"control_db": str(root / "control.db"), "channel_secret_file": str(root / "channel"),
                      "public_key_files": {"k": str(root / "k.pem")}, "issuer": "i", "audience": "a", "cas": str(root / "cas"),
                      "categories": ["relaybrain:note"], "drivers": [{"type": "fts"}], "synthetic_fixture": True,
                      "governor": {"target": "native", "native": {
                          "write_conninfo_file": "/run/rb/w", "read_conninfo_file": "/run/rb/r",
                          "deployment_id": str(uuid.uuid4()), "cas_root": str(root / "cas"), "private_markers": []}}}
            path = root / "config.json"
            path.write_text(json.dumps(config))
            app = runtime.build(path, allow_synthetic_fixture=True)
            with gf.TestClient(app) as client:
                r = client.post("/knowledge/write/propose", json={"protocol_version": 1, "assertion": "x"},
                                headers={"Authorization": "Bearer " + "c" * 32})
            # The routes exist; the refusal's ledger event goes to the store's ledger, which is unreachable here, so the
            # answer fails closed (C.8 step 4): unavailable, never a refusal that left no ledger row.
            self.assertEqual((r.status_code, r.json()["status"], r.json()["code"]), (503, "refused", "unavailable"))


class DailyCommitsWithoutTheDocumentsTable(unittest.TestCase):
    """RB batch 2 leftover L1: PgState.daily_commits counts note commits plus document commits. A store without the
    documents table (0022 not applied yet) counts no documents instead of failing every note commit; any other
    failure of the documents count, a missing grant (42501) included, is still AuditUnavailable (fail closed).
    The behaviour against a real PostgreSQL is test_governor_native_live (test_l1_*)."""

    class Error(Exception):
        def __init__(self, code):
            super().__init__(code)
            self.sqlstate = code

    class Connection:
        """psycopg's shape as PgState uses it: execute(...).fetchone() and transaction() (nested = a savepoint)."""

        def __init__(self, documents_error):
            self.documents_error, self.depth, self.seen = documents_error, 0, []

        def transaction(self):
            import contextlib
            outer = self

            @contextlib.contextmanager
            def tx():
                outer.depth += 1
                try:
                    yield
                finally:
                    outer.depth -= 1
            return tx()

        def execute(self, sql, params):
            table = "documents" if "rb_documents.documents" in sql else "proposals"
            self.seen.append((table, self.depth))
            if table == "documents" and self.documents_error is not None:
                raise self.documents_error
            row = {"n": 2 if table == "documents" else 3}
            return type("Result", (), {"fetchone": lambda _self: row})()

    def state(self, documents_error=None):
        import contextlib
        connection = self.Connection(documents_error)

        class Store:
            store_deployment = str(uuid.uuid4())

            @contextlib.contextmanager
            def writer(self):
                yield connection
        return governor_native.PgState(Store(), None), connection

    def test_notes_and_documents_are_both_counted(self):
        state, connection = self.state()
        self.assertEqual(state.daily_commits("acct-A", 0), 5)
        self.assertEqual(connection.seen, [("proposals", 1), ("documents", 2)])

    def test_a_missing_documents_table_counts_notes_only(self):
        state, connection = self.state(self.Error("42P01"))
        self.assertEqual(state.daily_commits("acct-A", 0), 3)
        # the documents count ran under its own savepoint, so the transaction is still usable after 42P01
        self.assertEqual(connection.seen, [("proposals", 1), ("documents", 2)])

    def test_every_other_failure_of_the_documents_count_fails_closed(self):
        for error in (self.Error("42501"), self.Error("3F000"), self.Error("42703"), self.Error("57014"),
                      self.Error(None), RuntimeError("boom"), OSError("gone")):
            with self.subTest(error=repr(error)):
                state, _connection = self.state(error)
                with self.assertRaises(governor_native.AuditUnavailable):
                    state.daily_commits("acct-A", 0)


if __name__ == "__main__":
    unittest.main()
