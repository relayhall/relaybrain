"""Live PostgreSQL 16 tests proving connectivity='unlinked'|'linked'|'all' exact parity with 0035 native_own_stats_v3
across all Criterion 5 edge cases in capability mode and direct mode (Task 72ed3810)."""
import hashlib
import secrets
import shutil
import tempfile
import time
import unittest
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient

from relaybrain import runtime_pg
from relaybrain.foundation.postgres import (
    cas as cas_sql,
    clock_monitor,
    governor_authority,
    lifecycle,
    notes as pg_notes,
    revisions,
)
from relaybrain.foundation.postgres.access_release import ClockBounds
from relaybrain.foundation.postgres.deployment_config import Resources
from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer
from relaybrain.foundation.postgres.notes_adapter import NativePgNotes
from relaybrain.foundation.postgres.protocols import Deployment
from types import SimpleNamespace
from support import pg_live
from test_unified_native_a3_live import register_synthetic_segment

CHAN_SECRET = "c" * 40
ISS = "urn:relayhall:connectivity-test"
AUD = "relaybrain:connectivity-test"
ALICE_ID = "11111111-1111-4111-8111-111111111111"
BOB_ID = "22222222-2222-4222-8222-222222222222"
PROJ_ID = "33333333-3333-4333-8333-333333333333"
PROJ2_ID = "44444444-4444-4444-8444-444444444444"
CFG_VER = "cfg-conn-v1"


@unittest.skipUnless(pg_live.dsn(), "RB_TEST_PG_DSN not set")
class NativePgConnectivityLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        cls.psycopg = psycopg
        cls.db = pg_live.OperatorDatabase("rb_pgconn_")
        cls.workdir = tempfile.mkdtemp(prefix="rb-pgconn-live-")
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.db._run_sql_file(pg_live.TARGET_ROLES / "provision-import.sql") if hasattr(cls.db, "_run_sql_file") else cls.su.execute((pg_live.TARGET_ROLES / "provision-import.sql").read_text("utf-8"))
            for role in ("relaybrain_native", "relaybrain_channel", "relaybrain_lifecycle", "relaybrain_governor"):
                cls.db.passwords[role] = secrets.token_hex(16)
                cls.db._password(psycopg.sql, role)

            cls.dep = str(uuid.uuid4())
            cls.chain = str(uuid.uuid4())
            cls.lc_key = Ed25519PrivateKey.generate()
            cls.assert_key = Ed25519PrivateKey.generate()
            cls.bounds = ClockBounds(2_000_000_000, 2_000_000_000, 500, 1_000_000, 500_000_000)

            with pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner")) as owner_conn:
                lifecycle.bootstrap(owner_conn, cls.dep, ISS, AUD)
            with cls.db.connect() as su_seg:
                register_synthetic_segment(su_seg, cls.dep, cls.chain, hashlib.sha256(b"pgconn-manifest").hexdigest())

            with cls.su.transaction():
                cls.su.execute(
                    "INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id) VALUES('relaybrain_native',%s,%s)",
                    (cls.dep, cls.chain),
                )
                cls.su.execute(
                    "INSERT INTO rb_access.channel_logins(login_name,deployment_id,chain_id) VALUES('relaybrain_channel',%s,%s)",
                    (cls.dep, cls.chain),
                )
                cls.su.execute(
                    "INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,minimum_lifetime)"
                    " VALUES('relaybrain_lifecycle',%s,%s,60)",
                    (cls.dep, CFG_VER),
                )

            now = int(time.time())
            snapshot = {
                "schema_version": 2,
                "iss": ISS,
                "aud": AUD,
                "iat": now,
                "exp": now + 60,
                "generation": 1,
                "complete": True,
                "source_config_version": CFG_VER,
                "actor_ref": "pgconn-test",
                "accounts": [
                    {"id": ALICE_ID, "label": "Alice", "active": True, "assertion_sub": "sub-alice"},
                    {"id": BOB_ID, "label": "Bob", "active": True, "assertion_sub": "sub-bob"},
                ],
                "groups": [],
                "projects": [
                    {
                        "id": PROJ_ID,
                        "label": "Project Conn",
                        "active": True,
                        "grants": [{"subject_type": "user", "subject_id": ALICE_ID, "operation": "read", "consent_ref": "c-1"}],
                    },
                    {
                        "id": PROJ2_ID,
                        "label": "Project Scale",
                        "active": True,
                        "grants": [{"subject_type": "user", "subject_id": ALICE_ID, "operation": "read", "consent_ref": "c-2"}],
                    },
                ],
                "group_spaces": [],
                "personal_consents": [{"owner_id": ALICE_ID, "reader_id": BOB_ID, "consent_ref": "c-ab"}],
                "shared_writers": [{"scope": "organisation", "accounts": [ALICE_ID]}],
            }
            raw_snap = jwt.encode(snapshot, cls.lc_key, algorithm="EdDSA", headers={"kid": "lk1", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
            adm = lifecycle.Admission(60, 10, 1, 1, 1, 121)
            with cls.db.login("relaybrain_lifecycle") as lc_conn:
                with CapabilityLifecycleConsumer(lc_conn, cls.dep, {"lk1": cls.lc_key.public_key()}, ISS, AUD, CFG_VER, adm) as consumer:
                    assert consumer.receive(raw_snap).get("generation") == 1

            pg_auth = governor_authority.PgGovernorAuthority(cls.dep, ISS, AUD, lambda: cls.db.login("relaybrain_governor"))
            bases = pg_auth.ensure_kf_bases()
            cls.shared_cid = bases["shared"]
            cls.alice_cid = str(cls.su.execute(
                "SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND kind='personal' AND stable_id=%s",
                (cls.dep, ALICE_ID),
            ).fetchone()[0])
            cls.proj_cid = str(cls.su.execute(
                "SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND kind='project' AND stable_id=%s",
                (cls.dep, PROJ_ID),
            ).fetchone()[0])
            cls.proj2_cid = str(cls.su.execute(
                "SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND kind='project' AND stable_id=%s",
                (cls.dep, PROJ2_ID),
            ).fetchone()[0])

            cls.monitor = clock_monitor.DisciplineMonitor(cls.bounds, "host-pgc", "primary-pgc")
            now_ns = time.monotonic_ns()
            cls.monitor.update(
                clock_monitor.Observation("host-pgc", now_ns, now_ns + 60_000_000_000, 0, 0, True),
                clock_monitor.Observation("primary-pgc", now_ns, now_ns + 60_000_000_000, 0, 0, True),
            )
            cls.pools = runtime_pg.Pools(
                cls.db.login_conninfo("relaybrain_native"),
                cls.db.login_conninfo("relaybrain_channel"),
                Resources(),
            )
            cls.built = runtime_pg.build_native(
                pools=cls.pools,
                deployment=Deployment(cls.dep, ISS, AUD),
                chain=cls.chain,
                public_keys={"k1": cls.assert_key.public_key()},
                channel_secret=CHAN_SECRET,
                cas=cls.workdir,
                categories=["relaybrain:note"],
                bounds=cls.bounds,
                monitor=cls.monitor,
                capability_mode=True,
                login="relaybrain_native",
            )
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "built"):
            try:
                cls.built.close()
            except Exception:
                pass
        elif hasattr(cls, "pools"):
            try:
                cls.pools.close()
            except Exception:
                pass
        if hasattr(cls, "su"):
            try:
                cls.su.close()
            except Exception:
                pass
        if hasattr(cls, "db"):
            cls.db.drop()
        if hasattr(cls, "workdir"):
            shutil.rmtree(cls.workdir, ignore_errors=True)

    def _jwt(self, sub, tool="request"):
        now = int(time.time())
        claims = {
            "iss": ISS, "sub": sub, "aud": AUD, "iat": now, "nbf": now - 10, "exp": now + 60,
            "act": "relayhall-core", "grp": [], "jti": secrets.token_hex(12), "tool": tool, "op": tool,
        }
        return jwt.encode(claims, self.assert_key, algorithm="EdDSA", headers={"kid": "k1", "typ": "rh-knowledge-assertion+jwt"})

    def _add_note(self, cid, title, *, note_type="note", version=1, captured_by=ALICE_ID, created_at=None, import_kf_ref=None):
        ref = pg_notes.new_note_ref()
        body = f"# {title}\nBody {ref}".encode("utf-8")
        sha = hashlib.sha256(body).hexdigest()
        sess_id = None
        if created_at is not None or import_kf_ref is not None:
            with pg_live.login_retry(lambda: self.db.login("relaybrain_migration_owner")) as ow:
                with ow.transaction():
                    sess_id = ow.execute("SELECT rb_import.open_session(%s, %s)", (self.dep, "conn-test")).fetchone()[0]
        try:
            with self.su.transaction():
                self.su.execute("SET LOCAL ROLE relaybrain_governor")
                self.su.execute(cas_sql.ENSURE_SQL, (sha, len(body), "text/markdown"))
                self.su.execute(
                    "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version)"
                    " VALUES(%s,%s,%s,%s,%s,%s,'docs',%s,%s)",
                    (self.dep, ref, cid, sha, len(body), title, pg_notes.note_category(note_type), version),
                )
                self.su.execute(revisions.RECORD_SQL, (self.dep, str(uuid.uuid4()), ref, version, sha))
                if created_at is not None:
                    self.su.execute(
                        "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority,created_at,updated_at)"
                        " VALUES(%s,%s,%s,%s,%s,%s,'human-authored',%s,%s)",
                        (self.dep, ref, cid, note_type, ALICE_ID, captured_by, created_at, created_at),
                    )
                else:
                    self.su.execute(
                        "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority)"
                        " VALUES(%s,%s,%s,%s,%s,%s,'human-authored')",
                        (self.dep, ref, cid, note_type, ALICE_ID, captured_by),
                    )
                if import_kf_ref is not None:
                    self.su.execute(
                        "INSERT INTO rb_import.ref_map(deployment_id,kf_ref,note_ref,target_kind,kf_category,kf_content_sha256,native_content_sha256,native_version,session_id)"
                        " VALUES(%s,%s,%s,'note','kf:private',%s,%s,%s,%s)",
                        (self.dep, import_kf_ref, ref, sha, sha, version, sess_id),
                    )
                self.su.execute("RESET ROLE")
        finally:
            if sess_id is not None:
                with pg_live.login_retry(lambda: self.db.login("relaybrain_migration_owner")) as ow:
                    with ow.transaction():
                        ow.execute("SELECT rb_import.close_session(%s, %s)", (self.dep, sess_id))
        return ref

    def _add_doc(self, cid, title, *, digestion_state="done", review_paused=False, tombstoned=False):
        ref = "doc/" + secrets.token_hex(16)
        body = f"doc {title}".encode("utf-8")
        sha = hashlib.sha256(body).hexdigest()
        with self.su.transaction():
            self.su.execute("SET LOCAL ROLE relaybrain_governor")
            self.su.execute(cas_sql.ENSURE_SQL, (sha, len(body), "text/plain"))
            self.su.execute(
                "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned)"
                " VALUES(%s,%s,%s,%s,%s,%s,'docs','relaybrain:document',1,%s)",
                (self.dep, ref, cid, sha, len(body), title, tombstoned),
            )
            self.su.execute(revisions.RECORD_SQL, (self.dep, str(uuid.uuid4()), ref, 1, sha))
            self.su.execute(
                "INSERT INTO rb_documents.documents(deployment_id,ref,compartment_id,owner_account,captured_by,authority,media_type,byte_length,digestion_state,review_paused,tombstoned)"
                " VALUES(%s,%s,%s,%s,%s,'human-authored','text/plain',%s,%s,%s,%s)",
                (self.dep, ref, cid, ALICE_ID, ALICE_ID, len(body), digestion_state, review_paused, tombstoned),
            )
            self.su.execute("RESET ROLE")
        return ref

    def _add_link(self, src, version, kind, target, raw="[[ref]]", cited=None):
        tok = f"rb:link/{secrets.token_hex(16)}"
        cited_rev = cited or ("1" if kind == "note" else (hashlib.sha256(b"r").hexdigest() if kind == "report" else None))
        with self.su.transaction():
            self.su.execute("SET LOCAL ROLE relaybrain_governor")
            self.su.execute(
                "INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,cited_revision,anchor_text)"
                " VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",
                (self.dep, src, version, tok, kind, target, cited_rev, raw),
            )
            self.su.execute("RESET ROLE")

    def test_01_all_edge_cases_match_0035_own_stats_v3_and_direct_mode(self):
        r_standalone = self._add_note(self.shared_cid, "01 Standalone")
        r_out = self._add_note(self.shared_cid, "02 Outbound")
        r_in = self._add_note(self.shared_cid, "03 Inbound Only")
        self._add_link(r_out, 1, "note", r_in, "[[03 Inbound Only]]")
        # Duplicate link from same note to same target
        self._add_link(r_out, 1, "note", r_in, "[[03 Inbound Only]]")
        # Self-link only
        r_self = self._add_note(self.shared_cid, "04 Self Link")
        self._add_link(r_self, 1, "note", r_self, "[[self]]")
        # Stale revision: insert v1 note + v1 link, then bump publication_version to 2 without re-linking
        r_stale_src = self._add_note(self.shared_cid, "05 Stale Src", version=1)
        r_stale_dst = self._add_note(self.shared_cid, "06 Stale Dst", version=1)
        self._add_link(r_stale_src, 1, "note", r_stale_dst)
        with self.su.transaction():
            self.su.execute("SET LOCAL ROLE relaybrain_governor")
            sha_v2 = hashlib.sha256(b"stale-v2").hexdigest()
            self.su.execute(cas_sql.ENSURE_SQL, (sha_v2, 8, "text/markdown"))
            self.su.execute(
                "UPDATE rb_publication.heads SET publication_version=2, content_sha256=%s, byte_length=8 WHERE deployment_id=%s AND ref=%s",
                (sha_v2, self.dep, r_stale_src),
            )
            self.su.execute(revisions.RECORD_SQL, (self.dep, str(uuid.uuid4()), r_stale_src, 2, sha_v2))
            self.su.execute("RESET ROLE")
        # Report link only (non-graph reference must NOT connect)
        r_report_only = self._add_note(self.shared_cid, "07 Report Ref Only")
        self._add_link(r_report_only, 1, "report", str(uuid.uuid4()), "Report #1")
        # Link to hidden project target (Alice sees both linked; Bob sees r_points_priv as unlinked)
        r_points_priv = self._add_note(self.shared_cid, "08 Points To Project")
        r_proj_target = self._add_note(self.proj_cid, "09 Project Private Target")
        self._add_link(r_points_priv, 1, "note", r_proj_target)
        # Link to owner_only imported private note in Alice's personal compartment (hidden from Bob despite personal consent)
        r_points_owner_imp = self._add_note(self.shared_cid, "08b Points Owner Imported")
        r_alice_imp = self._add_note(
            self.alice_cid, "09b Alice OwnerOnly Import", captured_by="kf-import",
            created_at="2024-02-01T00:00:00Z", import_kf_ref="kf:private/users/alice/secret.md",
        )
        self._add_link(r_points_owner_imp, 1, "note", r_alice_imp)
        # Historical import note in shared
        r_import = self._add_note(
            self.shared_cid, "10 Historical Import", captured_by="kf-import", created_at="2024-03-15T10:00:00Z"
        )
        # Mixed document (active done) + review_paused document (excluded by 0035 readable)
        r_doc_live = self._add_doc(self.shared_cid, "11 Live Unlinked Doc")
        _r_doc_paused = self._add_doc(self.shared_cid, "12 Paused Doc", review_paused=True)
        # Pair to delete target mid-test
        r_del_src = self._add_note(self.shared_cid, "13 Pre-Deletion Src")
        r_del_dst = self._add_note(self.shared_cid, "14 Target To Delete")
        self._add_link(r_del_src, 1, "note", r_del_dst)

        with TestClient(self.built.app) as client:
            # Bob: cannot see r_proj_target, so r_points_priv IS unlinked; r_del_src <-> r_del_dst connected
            bob_first, bob_items = self._list_all(client, "sub-bob", "unlinked")
            bob_stats = self._own_stats_v3(client, "sub-bob")
            expected_bob_unlinked = {
                r_standalone, r_self, r_stale_src, r_stale_dst, r_report_only,
                r_points_priv, r_points_owner_imp, r_import, r_doc_live,
            }
            self.assertEqual({x["ref"] for x in bob_items}, expected_bob_unlinked)
            self.assertEqual(bob_first["totalCount"], bob_stats["readable"]["orphans"])
            self.assertEqual(bob_first["totalCount"], 9)
            self.assertEqual(bob_first["notesCount"], 8)
            self.assertEqual(bob_first["documentsCount"], 1)
            self.assertEqual(bob_first["graphPredicateVersion"], "v3")
            self.assertEqual(bob_first["reasonBreakdown"]["unlinkedImports"], 1)
            self.assertGreaterEqual(bob_first["reasonBreakdown"]["unresolvedReferences"], 2)
            by_ref = {x["ref"]: x for x in bob_items}
            self.assertEqual(by_ref[r_import]["createdAt"], "2024-03-15T10:00:00Z")
            self.assertEqual(by_ref[r_doc_live]["recordKind"], "document")
            self.assertEqual(by_ref[r_standalone]["recordKind"], "note")

            # Alice: can see r_proj_target and owns r_alice_imp, so BOTH pairs are connected
            alice_first, alice_items = self._list_all(client, "sub-alice", "unlinked")
            alice_stats = self._own_stats_v3(client, "sub-alice")
            self.assertEqual(alice_first["totalCount"], alice_stats["readable"]["orphans"])
            self.assertEqual(alice_first["totalCount"], 7)
            self.assertNotIn(r_points_priv, {x["ref"] for x in alice_items})
            self.assertNotIn(r_proj_target, {x["ref"] for x in alice_items})
            self.assertNotIn(r_points_owner_imp, {x["ref"] for x in alice_items})
            self.assertNotIn(r_alice_imp, {x["ref"] for x in alice_items})

            # Deletion of r_del_dst -> r_del_src becomes unlinked for both readers
            with self.su.transaction():
                self.su.execute("SET LOCAL ROLE relaybrain_governor")
                sha_del = hashlib.sha256(b"").hexdigest()
                self.su.execute(cas_sql.ENSURE_SQL, (sha_del, 0, "text/markdown"))
                self.su.execute(
                    "UPDATE rb_publication.heads SET publication_version=2, tombstoned=true, content_sha256=%s, byte_length=0"
                    " WHERE deployment_id=%s AND ref=%s",
                    (sha_del, self.dep, r_del_dst),
                )
                self.su.execute(revisions.RECORD_SQL, (self.dep, str(uuid.uuid4()), r_del_dst, 2, sha_del))
                self.su.execute(
                    "UPDATE rb_notes.notes SET tombstoned=true WHERE deployment_id=%s AND ref=%s",
                    (self.dep, r_del_dst),
                )
                self.su.execute("RESET ROLE")
            bob_after_del, bob_items_del = self._list_all(client, "sub-bob", "unlinked")
            self.assertEqual(bob_after_del["totalCount"], self._own_stats_v3(client, "sub-bob")["readable"]["orphans"])
            self.assertEqual(bob_after_del["totalCount"], 10)
            self.assertIn(r_del_src, {x["ref"] for x in bob_items_del})

            # Legitimate link between r_standalone -> r_report_only removes BOTH from unlinked list & count
            self._add_link(r_standalone, 1, "note", r_report_only)
            bob_after_link, bob_items_link = self._list_all(client, "sub-bob", "unlinked")
            self.assertEqual(bob_after_link["totalCount"], self._own_stats_v3(client, "sub-bob")["readable"]["orphans"])
            self.assertEqual(bob_after_link["totalCount"], 8)
            self.assertNotIn(r_standalone, {x["ref"] for x in bob_items_link})
            self.assertNotIn(r_report_only, {x["ref"] for x in bob_items_link})

            # Direct mode (chain=None) matches capability mode
            direct = NativePgNotes(self.dep, self.db.connect, chain=None)
            direct_res, _ = direct.list(
                {"connectivity": "unlinked", "order": "path"},
                SimpleNamespace(compartment_ids=frozenset({self.shared_cid}), owned_compartment_ids=frozenset()),
                {"kinds": ["docs"]},
            )
            self.assertEqual(direct_res["totalCount"], 8)
            self.assertEqual(direct_res["notesCount"], 7)
            self.assertEqual(direct_res["documentsCount"], 1)

    def _list_all(self, client, sub, connectivity, **extra):
        hdrs = {"Authorization": f"Bearer {CHAN_SECRET}"}
        flt = {"version": 2, "kinds": ["docs"]}
        items, after, first = [], None, None
        while True:
            body = {"protocol_version": 2, "assertion": self._jwt(sub), "filter": flt, "order": "path", "connectivity": connectivity, **extra}
            if after is not None:
                body["after"] = after
            resp = client.post("/knowledge/notes/list", headers=hdrs, json=body)
            self.assertEqual(resp.status_code, 200, resp.text)
            data = resp.json()
            if first is None:
                first = data
            items.extend(data["notes"])
            if not data["truncated"]:
                break
            after = data["after"]
        return first, items

    def _own_stats_v3(self, client, sub):
        hdrs = {"Authorization": f"Bearer {CHAN_SECRET}"}
        resp = client.post("/knowledge/stats", headers=hdrs, json={
            "protocol_version": 2, "stats_version": 3, "audience": "own",
            "assertion": self._jwt(sub), "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertEqual(resp.status_code, 200, resp.text)
        return resp.json()

    def test_02_large_project_paging_and_all_filter(self):
        unlinked_refs = {self._add_note(self.proj2_cid, f"U-{i:03d}") for i in range(60)}
        hub = self._add_note(self.proj2_cid, "Hub")
        for i in range(50):
            c = self._add_note(self.proj2_cid, f"C-{i:03d}")
            self._add_link(hub, 1, "note", c)

        with TestClient(self.built.app) as client:
            first, items = self._list_all(client, "sub-alice", "unlinked", compartment_id=self.proj2_cid)
            stats = self._own_stats_v3(client, "sub-alice")
            # Alice has 6 unlinked in shared (7 initially + 1 deleted - 2 linked) + 60 in proj2 = 66 total in own_stats_v3
            first_all_scope, _ = self._list_all(client, "sub-alice", "unlinked")
            self.assertEqual(first_all_scope["totalCount"], stats["readable"]["orphans"])
            self.assertEqual(first_all_scope["totalCount"], 66)
            self.assertEqual(first["totalCount"], 60)
            self.assertEqual({x["ref"] for x in items}, unlinked_refs)

            first_linked, linked_items = self._list_all(client, "sub-alice", "linked", compartment_id=self.proj2_cid)
            self.assertEqual(first_linked["totalCount"], 51)
            self.assertEqual(len(linked_items), 51)

            first_all, all_items = self._list_all(client, "sub-alice", "all", compartment_id=self.proj2_cid)
            self.assertEqual(first_all["totalCount"], 111)
            self.assertEqual(len(all_items), 111)


if __name__ == "__main__":
    unittest.main()
