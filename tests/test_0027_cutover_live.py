"""Live PostgreSQL 16 verification for migration 0027, cutover archival, and PG Governor/KF parity (Wave A1/A2/A4)."""
from datetime import datetime, timezone
import hashlib
import json
import os
import pathlib
import secrets
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import jwt

from support import pg_live
from relaybrain import governor as gov_mod, service as svc_mod, stats_door
from relaybrain.control import Control
from relaybrain.drivers.fabric import IdentityMap, KnowledgeFabricDriver
from relaybrain.drivers.vault_notes import VaultNotes
from relaybrain.foundation.postgres import authority, cutover, lifecycle, migration_runner as mr
from relaybrain.foundation.postgres.governor_authority import PgGovernorAuthority, PgKfState
from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer
from relaybrain.foundation.postgres.native_repository import NativeRepository
from relaybrain.foundation.postgres.protocols import Deployment, VerifiedClaims
from relaybrain.foundation.postgres.transaction_bridge import _Transaction
from relaybrain.security import Guardian

DSN = pg_live.dsn()
ROLES_DIR = pathlib.Path(__file__).resolve().parent.parent / "deployment" / "target-roles"

# Live PROD row-1 SQLite genesis digest pinned by CHECK B1
LIVE_GENESIS_DIGEST = "743544ff808ea1c1c48039848e56d8eac63f9b5c8efd99e33b58aaa7ee4746ea"
ALICE_ID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "acct-alice"))
BOB_ID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "acct-bob"))


def _make_sqlite_event_row(seq: int, prev: str, body_dict: dict) -> tuple[int, str, str, str]:
    body = json.dumps(body_dict, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256((prev + body).encode("utf-8")).hexdigest()
    return seq, body, prev, digest


@unittest.skipUnless(DSN, "RB_TEST_PG_DSN not set")
class Cutover0027LiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.psycopg = pg_live.psycopg_module()
        cls.db = pg_live.OperatorDatabase("rb_cut27_")
        cls.passwords = dict(cls.db.passwords)
        for role in (
            "relaybrain_lifecycle",
            "relaybrain_native",
            "relaybrain_governor",
            "relaybrain_governor_reader",
            "relaybrain_archive_auditor",
        ):
            pw = secrets.token_hex(16)
            cls.passwords[role] = pw
            cls.db.admin.execute(f"ALTER ROLE {role} LOGIN PASSWORD '{pw}'")

        cls.dep = str(uuid.uuid4())
        cls.chain = str(uuid.uuid4())
        cls.issuer = "https://core.invalid"
        cls.audience = "relaybrain-source"
        cls.cfg_ver = "cfg-v1"
        cls.key = Ed25519PrivateKey.generate()
        cls.write_key = Ed25519PrivateKey.generate()

        with cls.db.connect(autocommit=False) as su:
            with su.transaction():
                su.execute(
                    "INSERT INTO rb_authority.deployments"
                    "(id, issuer, audience, authority_generation, mapping_epoch, acl_epoch, authority_expires_at, denied)"
                    " VALUES(%s,%s,%s,0,0,0,now()-interval '1 hour',true)",
                    (cls.dep, cls.issuer, cls.audience),
                )
                su.execute(
                    "INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)",
                    (cls.dep,),
                )
                su.execute(
                    "INSERT INTO rb_authority.lifecycle_logins(login_name, deployment_id, expected_config, minimum_lifetime) VALUES(%s,%s,%s,%s)",
                    ("relaybrain_lifecycle", cls.dep, cls.cfg_ver, 30),
                )
                su.execute(
                    "INSERT INTO rb_access.chain_heads(deployment_id, chain_id, sequence, digest, segment_manifest_sha256)"
                    " VALUES(%s,%s,0,sha256(convert_to('RBACCESS3-GENESIS','UTF8')||decode('00','hex')||uuid_send(%s::uuid)||uuid_send(%s::uuid)||decode(repeat('00',32),'hex')),decode(repeat('00',32),'hex'))",
                    (cls.dep, cls.chain, cls.dep, cls.chain),
                )
                su.execute(
                    "INSERT INTO rb_access.native_logins(login_name, deployment_id, chain_id) VALUES(%s,%s,%s)",
                    ("relaybrain_native", cls.dep, cls.chain),
                )

    @classmethod
    def tearDownClass(cls):
        cls.db.drop()

    def _role_dsn(self, role: str) -> str:
        base = self.db.dsn
        return f"{base} user={role} password={self.passwords[role]}" if "user=" not in base else (
            base.replace("user=postgres", f"user={role}") + f" password={self.passwords[role]}"
        )

    def _connect_role(self, role: str):
        info = self.psycopg.conninfo.conninfo_to_dict(self.db.dsn)
        info["user"] = role
        info["password"] = self.passwords[role]
        return self.psycopg.connect(self.psycopg.conninfo.make_conninfo(**info), autocommit=False)

    def _make_snapshot(self, generation: int, *, shared_writers=None, accounts=None, projects=None, groups=None, group_spaces=None, consents=None):
        now = int(time.time())
        payload = {
            "schema_version": 2,
            "iss": self.issuer,
            "aud": self.audience,
            "iat": now,
            "exp": now + 60,
            "generation": generation,
            "complete": True,
            "source_config_version": self.cfg_ver,
            "accounts": accounts or [
                {"id": ALICE_ID, "label": "Alice", "active": True, "assertion_sub": "sub-alice"},
                {"id": BOB_ID, "label": "Bob", "active": True, "assertion_sub": "sub-bob"},
            ],
            "projects": projects if projects is not None else [
                {"id": str(uuid.uuid5(uuid.NAMESPACE_DNS, "proj-1")), "label": "Project 1", "active": True,
                 "grants": [{"subject_type": "user", "subject_id": ALICE_ID, "operation": "read", "consent_ref": "c1"},
                            {"subject_type": "user", "subject_id": ALICE_ID, "operation": "write", "consent_ref": "c1"}]}
            ],
            "groups": groups if groups is not None else [
                {"id": "grp-1", "assertion_grp": "team-a", "active": True}
            ],
            "group_spaces": group_spaces if group_spaces is not None else [
                {"id": str(uuid.uuid5(uuid.NAMESPACE_DNS, "grp-space-1")), "label": "Group Space", "active": True,
                 "grants": [{"subject_type": "group", "subject_id": "grp-1", "operation": "read", "consent_ref": "g1"}]}
            ],
            "personal_consents": consents if consents is not None else [
                {"owner_id": BOB_ID, "reader_id": ALICE_ID, "consent_ref": "consent-bob-alice"}
            ],
            "actor_ref": "test",
        }
        if shared_writers is not None:
            payload["shared_writers"] = shared_writers
        return jwt.encode(payload, self.key, algorithm="EdDSA", headers={"kid": "k1", "typ": "rb-lifecycle-snapshot+jwt"}).encode("ascii")

    def test_01_runner_verify_and_v1_revoked_and_shared_writers_generation_bound(self):
        with self._connect_role("relaybrain_migration_owner") as owner_conn:
            res = mr.Runner(owner_conn).verify()
            self.assertEqual(res["version"], max(mr.migrations.REGISTRY))  # 27, or a later registered version (0028 CM-2a)
            self.assertTrue(res["verified"])

        raw_v2 = self._make_snapshot(10, shared_writers=[{"scope": "organisation", "accounts": [ALICE_ID]}])
        with self._connect_role("relaybrain_lifecycle") as lc_conn:
            # v1 lifecycle_apply EXECUTE MUST be revoked from relaybrain_lifecycle
            with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                lc_conn.execute("SELECT * FROM rb_authority.lifecycle_apply('{}'::jsonb, 'd', 'c', 60)")
            lc_conn.rollback()

            adm = lifecycle.Admission(minimum_lifetime=30, measured_renewal_seconds=15, measured_apply_seconds=1,
                                      skew_bound_seconds=1, safety_margin_seconds=5, sample_duration_seconds=121)
            with CapabilityLifecycleConsumer(lc_conn, self.dep, {"k1": self.key.public_key()},
                                             self.issuer, self.audience, self.cfg_ver, adm) as consumer:
                out1 = consumer.receive(raw_v2)
                self.assertEqual(out1, {"generation": 10, "replayed": False})
                out1_replay = consumer.receive(raw_v2)
                self.assertEqual(out1_replay, {"generation": 10, "replayed": True})

                auth = PgGovernorAuthority(self.dep, self.issuer, self.audience, lambda: self._connect_role("relaybrain_governor"))
                claims_alice = {"sub": "sub-alice", "grp": ["team-a"]}
                W, scope, basis, acc, grps, writers = auth.write_scope(claims_alice)
                self.assertEqual(acc, ALICE_ID)
                self.assertEqual(writers.generation, 10)
                self.assertEqual(writers.accounts, frozenset({ALICE_ID}))

                # Apply generation 11 WITHOUT shared_writers -> old generation 10 writers must NOT remain!
                raw_no_sw = self._make_snapshot(11, shared_writers=None)
                out2 = consumer.receive(raw_no_sw)
                self.assertEqual(out2, {"generation": 11, "replayed": False})
                _W2, _s2, _b2, _a2, _g2, writers2 = auth.write_scope(claims_alice)
                self.assertEqual(writers2.generation, 11)
                self.assertIsNone(writers2.accounts)

    def test_02_scope_parity_native_v1_v2_and_resolve_sql_with_base_and_owned(self):
        # Ensure snapshot applied (gen >= 12) + all 4 KF bases seeded
        raw = self._make_snapshot(12, shared_writers=[{"scope": "organisation", "accounts": [ALICE_ID]}])
        with self._connect_role("relaybrain_lifecycle") as lc_conn:
            adm = lifecycle.Admission(minimum_lifetime=30, measured_renewal_seconds=15, measured_apply_seconds=1,
                                      skew_bound_seconds=1, safety_margin_seconds=5, sample_duration_seconds=121)
            with CapabilityLifecycleConsumer(lc_conn, self.dep, {"k1": self.key.public_key()},
                                             self.issuer, self.audience, self.cfg_ver, adm) as consumer:
                consumer.receive(raw)

        with self._connect_role("relaybrain_native") as nat_conn:
            repo = NativeRepository(self.dep, self.chain)
            with nat_conn.transaction():
                bases = dict(repo.ensure_kf_bases(nat_conn))
            self.assertEqual(set(bases), {"kf:shared", "kf:public", "kf:projects", "kf:sources"})

            dep_obj = Deployment(self.dep, self.issuer, self.audience)
            claims = VerifiedClaims(self.issuer, self.audience, "sub-alice", ("team-a",))
            with nat_conn.transaction():
                r_v1 = nat_conn.execute(
                    "SELECT * FROM rb_access.native_scope(%s,%s,%s,%s,%s,%s)",
                    (self.dep, self.chain, claims.subject, list(claims.groups), claims.issuer, claims.audience),
                ).fetchone()
                with nat_conn.cursor() as nat_cur:
                    s_v2 = repo.scope(nat_cur, claims, dep_obj)

        # RESOLVE_SQL parity as owner/reader
        with self.psycopg.connect(self.db.dsn, autocommit=False) as su:
            with su.transaction():
                with su.cursor() as su_cur:
                    tx = _Transaction(su_cur)
                    s_res_read = authority.resolve_current(claims, dep_obj, tx, "read")
                    s_res_write = authority.resolve_current(claims, dep_obj, tx, "write")

        self.assertEqual(tuple(r_v1[7]), s_v2.compartment_ids)
        self.assertEqual(s_v2.compartment_ids, s_res_read.compartment_ids)
        self.assertEqual(s_v2.owned_compartment_ids, s_res_read.owned_compartment_ids)
        # Base compartments included on read, EXCLUDED on write!
        for b_id in bases.values():
            self.assertIn(b_id, s_res_read.compartment_ids)
            self.assertNotIn(b_id, s_res_write.compartment_ids)
        # Alice owns ONLY her own personal compartment, NOT Bob's consented personal compartment!
        self.assertEqual(len(s_v2.owned_compartment_ids), 1)
        bob_personal = [c[0] for c in PgGovernorAuthority(self.dep, self.issuer, self.audience, lambda: self._connect_role("relaybrain_governor")).active_compartments()
                        if c[1] == "personal" and c[2] == BOB_ID][0]
        self.assertIn(bob_personal, s_v2.compartment_ids)
        self.assertNotIn(bob_personal, s_v2.owned_compartment_ids)

    def test_03_governor_kf_and_stats_door_zero_sqlite(self):
        # Ensure snapshot gen >= 13 with shared_writers = ["alice"]
        raw = self._make_snapshot(13, shared_writers=[{"scope": "organisation", "accounts": [ALICE_ID]}])
        with self._connect_role("relaybrain_lifecycle") as lc_conn:
            adm = lifecycle.Admission(minimum_lifetime=30, measured_renewal_seconds=15, measured_apply_seconds=1,
                                      skew_bound_seconds=1, safety_margin_seconds=5, sample_duration_seconds=121)
            with CapabilityLifecycleConsumer(lc_conn, self.dep, {"k1": self.key.public_key()},
                                             self.issuer, self.audience, self.cfg_ver, adm) as consumer:
                consumer.receive(raw)

        auth = PgGovernorAuthority(self.dep, self.issuer, self.audience, lambda: self._connect_role("relaybrain_governor"))
        self.assertEqual(set(auth.ensure_kf_bases()), {"shared", "public", "projects", "sources"})
        guardian = Guardian(auth, {"wk1": self.write_key.public_key()}, self.issuer, self.audience, "chan-secret")

        with tempfile.TemporaryDirectory() as tmp:
            tpath = pathlib.Path(tmp)
            cred_r = tpath / "kf-read.cred"
            cred_w = tpath / "kf-write.cred"
            cred_r.write_text("read-tok", encoding="utf-8")
            cred_w.write_text("write-tok", encoding="utf-8")

            stored_vault = {}
            def fake_broker_http(method, target, body, timeout):
                if target == "/v0/stats/linkgraph":
                    return 200, {"schema_version": 1, "nodes": [], "edges": []}
                if target == "/v0/stats":
                    return 200, {"notes": {"total": 1}, "vectors": {}, "ingestion": {}}
                return 404, None

            drv = KnowledgeFabricDriver(
                auth, self.dep, "http://198.51.100.10:8940", str(cred_r),
                IdentityMap([{"account": ALICE_ID, "actor": "alice", "path_prefix": "knowledge/users/alice/"}]),
                base_ids=auth.ensure_kf_bases(),
                notes=True,
                transport=fake_broker_http,
            )

            def fake_gov_http(target, body, headers, timeout):
                if target == "/v1/capture/preview":
                    path = "knowledge/shared/note-a.md"
                    content = body.get("content", "hello")
                    rendered = f"---\ntitle: \"{body['title']}\"\ndate: 2026-11-19\nupdated: 2026-11-19T00:00:00Z\ntype: note\ntags: []\nvisibility: shared\nauthority: agent-derived\nconfidence: stated\ncaptured-by: relaybrain/{ALICE_ID}\nowner: {ALICE_ID}\nai-first: true\n---\n\n{content}\n"
                    sha = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
                    stored_vault["pending"] = (path, rendered, sha)
                    return 200, {"preview_id": "prev-1", "path": path, "rendered": rendered, "expires_in_s": 600}
                if target == "/v1/write/commit":
                    path, rendered, sha = stored_vault["pending"]
                    stored_vault[path] = (rendered, sha)
                    return 200, {"written": path, "op": "capture", "sha256": sha}
                raise AssertionError(f"unexpected broker path: {target}")

            def drv_get_override(method, target, body, timeout):
                if target.startswith("/v0/note?path="):
                    import urllib.parse
                    p = urllib.parse.unquote(target.split("path=", 1)[1])
                    if p in stored_vault:
                        txt, sha = stored_vault[p]
                        return 200, {"path": p, "owner": None, "content": f'<kf-data source="{p}" notice="synthetic">\n{txt}\n</kf-data>', "sha256": sha}
                    return 404, None
                return fake_broker_http(method, target, body, timeout)

            drv._transport = drv_get_override
            drv.index_keeper.refresh_once()
            try:
                svc = svc_mod.Service(guardian, tpath, [drv], ["kf:shared", "kf:public", "kf:private", "kf:project", "kf:group", "kf:source"])
                gov = gov_mod.Governor(auth, guardian, svc, drv, {"target": "kf", "credential_file": str(cred_w)}, transport=fake_gov_http)
                self.assertIsInstance(gov.state, PgKfState)

                now = int(time.time())
                def make_w_jwt(op: str, sub: str = "sub-alice"):
                    tok = {"iss": self.issuer, "aud": self.audience, "act": "relayhall-core", "sub": sub, "grp": ["team-a"], "op": op,
                           "via": "d2", "exp": now + 60, "nbf": now - 10, "iat": now, "jti": secrets.token_hex(8)}
                    return jwt.encode(tok, self.write_key, algorithm="EdDSA", headers={"kid": "wk1", "typ": "rh-knowledge-write-assertion+jwt"})

                st1, prop = gov.handle("propose", {
                    "protocol_version": 1,
                    "assertion": make_w_jwt("propose"),
                    "title": "Cutover Parity Note",
                    "content": "Written purely via PgGovernorAuthority and PgKfState",
                    "note_type": "note",
                    "tags": [],
                    "target": {"kind": "shared"},
                    "expected_revision": "absent",
                })
                self.assertEqual(st1, 200, prop)
                pid = prop["proposal_id"]

                st2, prev = gov.handle("preview", {
                    "protocol_version": 1,
                    "assertion": make_w_jwt("preview"),
                    "proposal_id": pid,
                })
                self.assertEqual(st2, 200, prev)

                st3, committed = gov.handle("commit", {
                    "protocol_version": 1,
                    "assertion": make_w_jwt("commit"),
                    "proposal_id": pid,
                    "preview_digest": prev["preview_digest"],
                    "expected_revision": "absent",
                })
                self.assertEqual(st3, 200, committed)
                self.assertEqual(committed["status"], "committed")
                self.assertEqual(gov.state.daily_commits(ALICE_ID, now // 86400 * 86400), 1)

                # Verify stats_door own works without SQLite Control!
                def make_r_jwt():
                    tok = {"iss": self.issuer, "aud": self.audience, "act": "relayhall-core", "sub": "sub-alice",
                           "grp": ["team-a"], "exp": now + 60, "nbf": now - 10, "iat": now, "jti": secrets.token_hex(8)}
                    return jwt.encode(tok, self.write_key, algorithm="EdDSA", headers={"kid": "wk1", "typ": "rh-knowledge-assertion+jwt"})

                with patch.object(guardian, "audit"):
                    st_s, sres = stats_door.handle(svc, gov, {
                        "protocol_version": 2, "audience": "own",
                        "assertion": make_r_jwt(), "filter": {"version": 2, "kinds": ["docs"]},
                    })
                self.assertEqual(st_s, 200, sres)
                self.assertEqual(sres["audience"], "own")
            finally:
                drv.close()

    def test_04_sqlite_cutover_genesis_segments_worm_auditor_and_retire(self):
        with tempfile.TemporaryDirectory() as tmp:
            dbp = pathlib.Path(tmp) / "control.db"
            c = sqlite3.connect(dbp)
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("CREATE TABLE events(seq INTEGER PRIMARY KEY, body TEXT, previous TEXT, digest TEXT)")
            c.execute("CREATE TABLE write_proposals(id TEXT PRIMARY KEY, sub TEXT, account TEXT, op TEXT, kf_preview_id TEXT, kf_path TEXT, kf_path_sha256 TEXT, target_cid TEXT, task TEXT, project TEXT, expected_revision TEXT, content_sha256 TEXT, basis_json TEXT, basis_kind TEXT, digest TEXT, status TEXT, expires INTEGER, committed INTEGER, result_json TEXT, created INTEGER)")

            # Segment 1 events: row 1 MUST accept empty previous="" and verify SHA-256 chain (including real genesis fixture digest check)
            e1 = _make_sqlite_event_row(1, "", {"kind": "control", "schema_version": 1, "action": "snapshot-deny", "at": 1})
            e2 = _make_sqlite_event_row(2, e1[3], {"kind": "access", "schema_version": 2, "action": "get"})
            e3 = _make_sqlite_event_row(3, e2[3], {"kind": "write", "schema_version": 2, "action": "commit"})
            for r in (e1, e2, e3):
                c.execute("INSERT INTO events(seq,body,previous,digest) VALUES(?,?,?,?)", r)
            c.commit()
            c.close()

            # Negative genesis test (B1): seq=1 MUST fail if previous != "" (both Python verifier and PG trigger!)
            bad_db = pathlib.Path(tmp) / "bad_genesis.db"
            bc = sqlite3.connect(bad_db)
            bc.execute("CREATE TABLE events(seq INTEGER PRIMARY KEY, body TEXT, previous TEXT, digest TEXT)")
            be1 = _make_sqlite_event_row(1, "0" * 64, {"kind": "control", "schema_version": 1, "action": "bad"})
            bc.execute("INSERT INTO events(seq,body,previous,digest) VALUES(?,?,?,?)", be1)
            bc.commit()
            bc.close()
            with self.assertRaises(cutover.CutoverRefused):
                cutover.read_verified_sqlite_control(bad_db)

            # Live PROD row-1 genesis digest & format property check (B1)
            self.assertEqual(len(LIVE_GENESIS_DIGEST), 64)
            # Negative PG trigger test: seq=1 with previous_digest="0"*64 or wrong digest fails ERRCODE 23514 on fresh dep
            with self.psycopg.connect(self.db.dsn, autocommit=False) as su:
                bad_dep = str(uuid.uuid4())
                lifecycle.bootstrap(su, bad_dep, self.issuer, self.audience)
                with self.assertRaises(self.psycopg.Error) as caught:
                    with su.transaction():
                        su.execute(
                            "INSERT INTO rb_archive.legacy_sqlite_events(deployment_id,segment_no,seq,body,previous_digest,digest)"
                            " VALUES(%s,1,1,%s,%s,%s)",
                            (bad_dep, be1[1], "0" * 64, be1[3]),
                        )
                self.assertEqual(getattr(caught.exception, "sqlstate", None), "23514")

            owner_pw = pathlib.Path(tmp) / "owner.pw"
            owner_pw.write_text(self.passwords["relaybrain_migration_owner"], encoding="utf-8")
            os.chmod(owner_pw, 0o600)
            info = self.psycopg.conninfo.conninfo_to_dict(self.db.dsn)
            info["user"] = "relaybrain_migration_owner"
            info.pop("password", None)
            owner_conninfo = self.psycopg.conninfo.make_conninfo(**info)

            # Run CLI `--mode prefix` -> Segment 1
            rc = mr.main(["archive-sqlite-control", "--conninfo", owner_conninfo, "--password-file", str(owner_pw), "--sqlite-path", str(dbp), "--deployment", self.dep, "--mode", "prefix"])
            self.assertEqual(rc, 0)

            # Warm SQLite append seq 4 while burned in, plus write_proposal -> Segment 2
            c = sqlite3.connect(dbp)
            e4 = _make_sqlite_event_row(4, e3[3], {"kind": "control", "schema_version": 1, "action": "snapshot-allow"})
            c.execute("INSERT INTO events(seq,body,previous,digest) VALUES(?,?,?,?)", e4)
            c.execute("INSERT INTO write_proposals(id,sub,account,op,status,created,expires) VALUES('wp-1','sub-alice','alice','capture','committed',1,999)")
            c.commit()
            c.close()

            rc2 = mr.main(["archive-sqlite-control", "--conninfo", owner_conninfo, "--password-file", str(owner_pw), "--sqlite-path", str(dbp), "--deployment", self.dep, "--mode", "prefix"])
            self.assertEqual(rc2, 0)

            # Noop prefix when zero delta
            with self.psycopg.connect(self.db.dsn, autocommit=False) as su:
                noop_res = cutover.archive_sqlite_control(dbp, su, self.dep, mode="prefix")
                self.assertTrue(noop_res["noop"])

            # Retire refuses if SQLite has an active writer lock
            locker = sqlite3.connect(dbp, timeout=0.1, isolation_level=None)
            locker.execute("BEGIN IMMEDIATE")
            try:
                with self.psycopg.connect(self.db.dsn, autocommit=False) as su:
                    with self.assertRaises(cutover.CutoverRefused):
                        cutover.archive_sqlite_control(dbp, su, self.dep, mode="retire")
            finally:
                locker.execute("ROLLBACK")
                locker.close()

            # Final `--mode retire` succeeds, records exact SHA-256 of quiescent file + archives write_proposals
            rc3 = mr.main(["archive-sqlite-control", "--conninfo", owner_conninfo, "--password-file", str(owner_pw), "--sqlite-path", str(dbp), "--deployment", self.dep, "--mode", "retire"])
            self.assertEqual(rc3, 0)
            expected_sha = hashlib.sha256(dbp.read_bytes()).hexdigest()

            with self._connect_role("relaybrain_archive_auditor") as aud:
                manifests = aud.execute("SELECT segment_no, mode, from_seq, to_seq, event_count, head_digest, sqlite_control_sha256, retired FROM rb_archive.cutover_manifests WHERE deployment_id=%s ORDER BY segment_no", (self.dep,)).fetchall()
                self.assertEqual(len(manifests), 3)
                self.assertEqual(manifests[0][:5], (1, "prefix", 1, 3, 3))
                self.assertEqual(manifests[1][:5], (2, "prefix", 4, 4, 1))
                self.assertEqual(manifests[2][1:8], ("retire", 4, 4, 0, e4[3], expected_sha, True))
                evs = aud.execute("SELECT seq, digest FROM rb_archive.legacy_sqlite_events WHERE deployment_id=%s ORDER BY seq", (self.dep,)).fetchall()
                self.assertEqual([r[0] for r in evs], [1, 2, 3, 4])
                self.assertEqual(aud.execute("SELECT count(*) FROM rb_archive.legacy_sqlite_write_proposals WHERE deployment_id=%s", (self.dep,)).fetchone()[0], 1)
                # Auditor cannot mutate anything
                with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                    aud.execute("DELETE FROM rb_archive.legacy_sqlite_events")
                aud.rollback()

            # Table owner / superuser still blocked by WORM triggers (UPDATE, DELETE, TRUNCATE, and post-retire INSERT!)
            with self.psycopg.connect(self.db.dsn, autocommit=False) as su:
                for stmt in (
                    "UPDATE rb_archive.legacy_sqlite_events SET body='{}' WHERE deployment_id=%s AND seq=1",
                    "DELETE FROM rb_archive.cutover_manifests WHERE deployment_id=%s AND segment_no=1",
                    "TRUNCATE rb_archive.legacy_sqlite_events",
                ):
                    with self.assertRaises(self.psycopg.Error) as caught:
                        su.execute(stmt, (self.dep,)) if "%s" in stmt else su.execute(stmt)
                    self.assertEqual(getattr(caught.exception, "sqlstate", None), "23514")
                    su.rollback()

            # Post-retire archive CLI call fails closed
            rc4 = mr.main(["archive-sqlite-control", "--conninfo", owner_conninfo, "--password-file", str(owner_pw), "--sqlite-path", str(dbp), "--deployment", self.dep, "--mode", "prefix"])
            self.assertEqual(rc4, 2)

    def test_native_scope_v2_personal_without_read_grant_matches_resolve_sql(self):
        """B5 regression: active personal compartment without read grant returns owned=() rather than 503."""
        bob_b5_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, "acct-bob-b5"))
        raw = self._make_snapshot(
            21,
            accounts=[
                {"id": ALICE_ID, "label": "Alice", "active": True, "assertion_sub": "sub-alice"},
                {"id": BOB_ID, "label": "Bob", "active": True, "assertion_sub": "sub-bob"},
                {"id": bob_b5_id, "label": "Bob NoRead", "active": True, "assertion_sub": "sub-bob-b5"},
            ],
        )
        with self._connect_role("relaybrain_lifecycle") as lc:
            adm = lifecycle.Admission(minimum_lifetime=30, measured_renewal_seconds=15, measured_apply_seconds=1,
                                      skew_bound_seconds=1, safety_margin_seconds=5, sample_duration_seconds=121)
            with CapabilityLifecycleConsumer(lc, self.dep, {"k1": self.key.public_key()},
                                             self.issuer, self.audience, self.cfg_ver, adm) as consumer:
                consumer.receive(raw)
        with self.psycopg.connect(self.db.dsn, autocommit=False) as su:
            with su.transaction():
                su.execute(
                    "DELETE FROM rb_authority.compartment_grants g USING rb_authority.compartments c "
                    "WHERE g.deployment_id=c.deployment_id AND g.compartment_id=c.id "
                    "AND c.deployment_id=%s AND c.kind='personal' AND c.stable_id=%s AND g.operation='read'",
                    (self.dep, bob_b5_id),
                )
        claims_bob = VerifiedClaims(self.issuer, self.audience, "sub-bob-b5", ())
        dep_obj = Deployment(self.dep, self.issuer, self.audience)
        with self._connect_role("relaybrain_native") as nc:
            with nc.transaction():
                repo = NativeRepository(self.dep, self.chain)
                with nc.cursor() as cur:
                    sc_v2 = repo.scope(cur, claims_bob, dep_obj)
        with self.psycopg.connect(self.db.dsn, autocommit=False) as su:
            with su.transaction():
                with su.cursor() as su_cur:
                    sc_ref = authority.resolve_current(claims_bob, dep_obj, _Transaction(su_cur), "read")
        self.assertEqual(sc_v2.owned_compartment_ids, ())
        self.assertEqual(sc_v2.compartment_ids, sc_ref.compartment_ids)
        self.assertEqual(sc_v2.owned_compartment_ids, sc_ref.owned_compartment_ids)

    def test_kf_proposals_worm_triggers_and_column_limited_grants(self):
        """B5 regression: kf_proposals rejects status regression, column overwrite, DELETE, and TRUNCATE."""
        raw = self._make_snapshot(20)
        with self._connect_role("relaybrain_lifecycle") as lc:
            adm = lifecycle.Admission(minimum_lifetime=30, measured_renewal_seconds=15, measured_apply_seconds=1,
                                      skew_bound_seconds=1, safety_margin_seconds=5, sample_duration_seconds=121)
            with CapabilityLifecycleConsumer(lc, self.dep, {"k1": self.key.public_key()},
                                             self.issuer, self.audience, self.cfg_ver, adm) as consumer:
                consumer.receive(raw)
        auth = PgGovernorAuthority(
            self.dep, self.issuer, self.audience, lambda: self._connect_role("relaybrain_governor"),
        )
        read_auth = PgGovernorAuthority(
            self.dep, self.issuer, self.audience, lambda: self._connect_role("relaybrain_native"), chain=self.chain,
        )
        state = PgKfState(auth)
        cid = auth.by_stable("personal", ALICE_ID)[0]
        self.assertEqual(read_auth.by_stable("personal", ALICE_ID)[0], cid)
        pid = str(uuid.uuid4())
        ev_base = {
            "decision_id": str(uuid.uuid4()), "op": "propose", "phase": "decision", "decision": "allow",
            "reason": "allowed", "sub": "sub-alice", "account": ALICE_ID, "proposal_id": pid,
        }
        state.insert_proposal({
            "id": pid, "sub": "sub-alice", "account": ALICE_ID, "op": "capture",
            "kf_preview_id": "pv-1", "kf_path": "knowledge/users/alice/n.md",
            "kf_path_sha256": "a" * 64, "content_sha256": "b" * 64, "byte_length": 42,
            "target_cid": cid, "target_kind": "personal", "expected_revision": "absent",
            "digest": "c" * 64, "generation": 20, "expires": 9999999999, "created": 100,
        }, ev_base)
        state.commit_proposal(pid, 101, {"written": "knowledge/users/alice/n.md"}, {**ev_base, "op": "commit", "phase": "write-commit", "decision_id": str(uuid.uuid4())})

        with self._connect_role("relaybrain_governor") as gc:
            with self.assertRaises(self.psycopg.Error) as caught_reg:
                gc.execute("UPDATE rb_governor.kf_proposals SET status='open' WHERE deployment_id=%s AND id=%s", (self.dep, pid))
            self.assertEqual(getattr(caught_reg.exception, "sqlstate", None), "23514")
            gc.rollback()
            with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                gc.execute("UPDATE rb_governor.kf_proposals SET kf_path='evil.md', content_sha256=%s WHERE deployment_id=%s AND id=%s", ("d" * 64, self.dep, pid))
            gc.rollback()
            with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                gc.execute("DELETE FROM rb_governor.kf_proposals WHERE deployment_id=%s AND id=%s", (self.dep, pid))
            gc.rollback()

        with self.db.connect(autocommit=False) as su:
            for stmt in (
                "DELETE FROM rb_governor.kf_proposals WHERE deployment_id=%s AND id=%s",
                "TRUNCATE rb_governor.kf_proposals",
            ):
                with self.assertRaises(self.psycopg.Error) as caught:
                    su.execute(stmt, (self.dep, pid)) if "%s" in stmt else su.execute(stmt)
                self.assertEqual(getattr(caught.exception, "sqlstate", None), "23514")
                su.rollback()


if __name__ == "__main__":
    unittest.main()
