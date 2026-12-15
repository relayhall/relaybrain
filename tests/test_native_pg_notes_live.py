"""Live PostgreSQL 16 tests for NativePgNotesDriver (/knowledge/notes/{list,links,backlinks,edges})
and native PG stats_version=2 (estate + own) in capability mode (E1120)."""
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
from relaybrain.foundation.postgres.protocols import Deployment
from support import pg_live
from test_unified_native_a3_live import register_synthetic_segment

CHAN_SECRET = "c" * 40
ISS = "urn:relayhall:native-notes-test"
AUD = "relaybrain:native-notes-test"
ALICE_ID = "11111111-1111-4111-8111-111111111111"
BOB_ID = "22222222-2222-4222-8222-222222222222"
PROJ_ID = "33333333-3333-4333-8333-333333333333"
CFG_VER = "cfg-v1"


@unittest.skipUnless(pg_live.dsn(), "RB_TEST_PG_DSN not set")
class NativePgNotesAndStatsV2LiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        cls.psycopg = psycopg
        cls.db = pg_live.OperatorDatabase("rb_pgnotes_")
        cls.workdir = tempfile.mkdtemp(prefix="rb-pgnotes-live-")
        try:
            cls.su = cls.db.connect(autocommit=True)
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
                register_synthetic_segment(su_seg, cls.dep, cls.chain, hashlib.sha256(b"pgnotes-manifest").hexdigest())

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
                "actor_ref": "pgnotes-test",
                "accounts": [
                    {"id": ALICE_ID, "label": "Alice", "active": True, "assertion_sub": "sub-alice"},
                    {"id": BOB_ID, "label": "Bob", "active": True, "assertion_sub": "sub-bob"},
                ],
                "groups": [],
                "projects": [
                    {
                        "id": PROJ_ID,
                        "label": "Project Alpha",
                        "active": True,
                        "grants": [{"subject_type": "user", "subject_id": ALICE_ID, "operation": "read", "consent_ref": "c-1"}],
                    }
                ],
                "group_spaces": [],
                "personal_consents": [],
                "shared_writers": [{"scope": "organisation", "accounts": [ALICE_ID]}],
            }
            raw_snap = jwt.encode(snapshot, cls.lc_key, algorithm="EdDSA", headers={"kid": "lk1", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
            adm = lifecycle.Admission(60, 10, 1, 1, 1, 121)
            with cls.db.login("relaybrain_lifecycle") as lc_conn:
                with CapabilityLifecycleConsumer(lc_conn, cls.dep, {"lk1": cls.lc_key.public_key()}, ISS, AUD, CFG_VER, adm) as consumer:
                    res = consumer.receive(raw_snap)
                    assert res.get("generation") == 1, res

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

            cls.ref_moc = pg_notes.new_note_ref()
            cls.ref_n1 = pg_notes.new_note_ref()
            cls.ref_n2 = pg_notes.new_note_ref()
            cls.ref_alice_priv = pg_notes.new_note_ref()
            notes_seed = [
                (cls.ref_moc, cls.shared_cid, "Alpha MOC", "moc", ALICE_ID),
                (cls.ref_n1, cls.shared_cid, "Shared Design Note", "architecture", ALICE_ID),
                (cls.ref_n2, cls.proj_cid, "Secret Alpha Plan", "decision", ALICE_ID),
                (cls.ref_alice_priv, cls.alice_cid, "Alice Private Journal", "note", ALICE_ID),
            ]
            with cls.su.transaction():
                cls.su.execute("SET LOCAL ROLE relaybrain_governor")
                for idx, (ref, cid, title, ntype, owner_acct) in enumerate(notes_seed, 1):
                    body = f"# {title}\nContent {idx}".encode("utf-8")
                    sha = hashlib.sha256(body).hexdigest()
                    cls.su.execute(cas_sql.ENSURE_SQL, (sha, len(body), "text/markdown"))
                    cls.su.execute(
                        "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version)"
                        " VALUES(%s,%s,%s,%s,%s,%s,'docs',%s,1)",
                        (cls.dep, ref, cid, sha, len(body), title, pg_notes.note_category(ntype)),
                    )
                    cls.su.execute(revisions.RECORD_SQL, (cls.dep, str(uuid.uuid4()), ref, 1, sha))
                    cls.su.execute(
                        "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority)"
                        " VALUES(%s,%s,%s,%s,%s,%s,'human-authored')",
                        (cls.dep, ref, cid, ntype, owner_acct, ALICE_ID),
                    )
                links_seed = [
                    (cls.ref_moc, cls.ref_n1, "[[Shared Design Note]]"),
                    (cls.ref_n1, cls.ref_moc, "[[Alpha MOC]]"),
                    (cls.ref_n1, cls.ref_n2, "[[Secret Alpha Plan]]"),
                ]
                for i, (src, dst, raw) in enumerate(links_seed, 1):
                    tok = f"rb:link/{i:032x}"
                    cls.su.execute(
                        "INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,cited_revision,anchor_text)"
                        " VALUES(%s,%s,1,%s,'note',%s,'1',%s)",
                        (cls.dep, src, tok, dst, raw),
                    )
                cls.su.execute("RESET ROLE")

            cls.monitor = clock_monitor.DisciplineMonitor(cls.bounds, "host-pgn", "primary-pgn")
            now_ns = time.monotonic_ns()
            cls.monitor.update(
                clock_monitor.Observation("host-pgn", now_ns, now_ns + 60_000_000_000, 0, 0, True),
                clock_monitor.Observation("primary-pgn", now_ns, now_ns + 60_000_000_000, 0, 0, True),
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

    def test_native_pg_notes_graph_and_stats_v2_and_acl_isolation(self):
        desc = self.built.source.descriptor()
        self.assertEqual(
            desc["notes"],
            {"protocol_version": 1, "neighbourhood": True, "links": True, "list": True, "backlinks": True, "edges": True, "connectivityFilter": True},
        )
        hdrs = {"Authorization": f"Bearer {CHAN_SECRET}"}
        flt = {"version": 2, "kinds": ["docs"]}

        with TestClient(self.built.app) as client:
            r_bob = client.post("/knowledge/notes/list", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._jwt("sub-bob"), "filter": flt, "group": "moc", "order": "title",
            })
            self.assertEqual(r_bob.status_code, 200, r_bob.text)
            jb = r_bob.json()
            self.assertEqual({n["ref"] for n in jb["notes"]}, {self.ref_moc, self.ref_n1})
            self.assertEqual(len(jb["clusters"]), 1)
            self.assertEqual(jb["clusters"][0]["kind"], "moc")
            self.assertEqual(jb["clusters"][0]["noteCount"], 2)

            r_alice = client.post("/knowledge/notes/list", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt, "group": "compartment", "order": "path",
            })
            self.assertEqual(r_alice.status_code, 200, r_alice.text)
            ja = r_alice.json()
            self.assertEqual(
                {n["ref"] for n in ja["notes"]},
                {self.ref_moc, self.ref_n1, self.ref_n2, self.ref_alice_priv},
            )
            self.assertEqual(ja["orphanCount"], 1)
            self.assertEqual(len(ja["clusterEdges"]), 1)

            l_bob = client.post("/knowledge/notes/links", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._jwt("sub-bob"), "filter": flt,
                "ref": self.ref_n1, "compartment_id": self.shared_cid,
            })
            self.assertEqual(l_bob.status_code, 200, l_bob.text)
            self.assertEqual([x["ref"] for x in l_bob.json()["links"]], [self.ref_moc])

            l_alice = client.post("/knowledge/notes/links", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt,
                "ref": self.ref_n1, "compartment_id": self.shared_cid,
            })
            self.assertEqual(l_alice.status_code, 200, l_alice.text)
            self.assertEqual({x["ref"] for x in l_alice.json()["links"]}, {self.ref_moc, self.ref_n2})

            b_bob = client.post("/knowledge/notes/backlinks", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._jwt("sub-bob"), "filter": flt,
                "ref": self.ref_n2, "compartment_id": self.proj_cid,
            })
            self.assertEqual((b_bob.status_code, b_bob.json()["status"]), (200, "refused"))

            b_alice = client.post("/knowledge/notes/backlinks", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt,
                "ref": self.ref_n2, "compartment_id": self.proj_cid,
            })
            self.assertEqual(b_alice.status_code, 200, b_alice.text)
            self.assertEqual([x["ref"] for x in b_alice.json()["backlinks"]], [self.ref_n1])

            e_bob = client.post("/knowledge/notes/edges", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._jwt("sub-bob"), "filter": flt,
                "refs": [self.ref_moc, self.ref_n1, self.ref_n2],
            })
            self.assertEqual(e_bob.status_code, 200, e_bob.text)
            self.assertEqual(
                {(e["from"], e["to"]) for e in e_bob.json()["edges"]},
                {(self.ref_moc, self.ref_n1), (self.ref_n1, self.ref_moc)},
            )

            e_alice = client.post("/knowledge/notes/edges", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt,
                "refs": [self.ref_moc, self.ref_n1, self.ref_n2],
            })
            self.assertEqual(
                {(e["from"], e["to"]) for e in e_alice.json()["edges"]},
                {(self.ref_moc, self.ref_n1), (self.ref_n1, self.ref_moc), (self.ref_n1, self.ref_n2)},
            )

            st_est2 = client.post("/knowledge/stats", headers=hdrs, json={
                "protocol_version": 2, "audience": "estate", "stats_version": 2,
            })
            self.assertEqual(st_est2.status_code, 200, st_est2.text)
            es2 = st_est2.json()
            self.assertEqual(es2["stats_version"], 2)
            self.assertEqual(es2["nativeStore"]["notes"], 4)
            self.assertEqual(es2["nativeStore"]["mocs"], 1)
            self.assertEqual(es2["nativeStore"]["wikilinkEdges"], 3)
            self.assertEqual(es2["nativeStore"]["compartments"], 9)

            st_bob2 = client.post("/knowledge/stats", headers=hdrs, json={
                "protocol_version": 2, "audience": "own", "stats_version": 2,
                "assertion": self._jwt("sub-bob", tool="get"), "filter": flt,
            })
            self.assertEqual(st_bob2.status_code, 200, st_bob2.text)
            sb2 = st_bob2.json()
            self.assertEqual(sb2["readable"]["notes"], 2)
            self.assertEqual(sb2["readable"]["mocs"], 1)
            self.assertEqual(sb2["readable"]["wikilinkEdges"], 2)

            st_alice2 = client.post("/knowledge/stats", headers=hdrs, json={
                "protocol_version": 2, "audience": "own", "stats_version": 2,
                "assertion": self._jwt("sub-alice", tool="get"), "filter": flt,
            })
            self.assertEqual(st_alice2.status_code, 200, st_alice2.text)
            sa2 = st_alice2.json()
            self.assertEqual(sa2["readable"]["notes"], 4)
            self.assertEqual(sa2["readable"]["wikilinkEdges"], 3)
            self.assertEqual(sa2["readable"]["orphans"], 1)

    def test_native_pg_stats_v3_and_growth_acl_isolation(self):
        import json as _json
        hdrs = {"Authorization": f"Bearer {CHAN_SECRET}"}
        flt = {"version": 2, "kinds": ["docs"]}

        doc_proj = "doc/" + secrets.token_hex(16)
        doc_paused = "doc/" + secrets.token_hex(16)
        doc_erased = "doc/" + secrets.token_hex(16)
        ref_old = pg_notes.new_note_ref()
        created_refs = [doc_proj, doc_paused, doc_erased, ref_old]
        try:
            for tbl in ("rb_documents.documents", "rb_notes.notes", "rb_content.revisions", "rb_publication.heads"):
                self.su.execute(f"ALTER TABLE {tbl} DISABLE TRIGGER USER")
            with self.su.transaction():
                for idx, (ref, cid, title, owner_acct, state, paused, erased, ts_off) in enumerate([
                    (doc_proj, self.proj_cid, "Alpha Spec PDF", ALICE_ID, "done", False, False, "0 days"),
                    (doc_paused, self.shared_cid, "Paused Shared PDF", ALICE_ID, "quarantined", True, False, "0 days"),
                    (doc_erased, self.shared_cid, "Erased Shared PDF", ALICE_ID, "done", False, True, "0 days"),
                ], 1):
                    body = f"pdf-body-{idx}".encode("utf-8")
                    sha = hashlib.sha256(body).hexdigest()
                    self.su.execute(cas_sql.ENSURE_SQL, (sha, len(body), "application/pdf"))
                    self.su.execute(
                        "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned)"
                        " VALUES(%s,%s,%s,%s,%s,%s,'docs','relaybrain:document',1,%s)",
                        (self.dep, ref, cid, sha, len(body), title, erased),
                    )
                    self.su.execute(revisions.RECORD_SQL, (self.dep, str(uuid.uuid4()), ref, 1, sha))
                    self.su.execute(
                        "INSERT INTO rb_documents.documents(deployment_id,ref,compartment_id,owner_account,captured_by,"
                        "authority,media_type,byte_length,digestion_state,review_paused,tombstoned,erased,created_at)"
                        " VALUES(%s,%s,%s,%s,'relaybrain/test','human-authored','application/pdf',%s,%s,%s,%s,%s,clock_timestamp() - %s::interval)",
                        (self.dep, ref, cid, owner_acct, len(body), state, paused, erased, erased, ts_off),
                    )
                old_body = b"# Old Alice Note\nBackdated"
                old_sha = hashlib.sha256(old_body).hexdigest()
                self.su.execute(cas_sql.ENSURE_SQL, (old_sha, len(old_body), "text/markdown"))
                self.su.execute(
                    "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version)"
                    " VALUES(%s,%s,%s,%s,%s,'Old Alice Note','docs','relaybrain:note-note',1)",
                    (self.dep, ref_old, self.alice_cid, old_sha, len(old_body)),
                )
                self.su.execute(revisions.RECORD_SQL, (self.dep, str(uuid.uuid4()), ref_old, 1, old_sha))
                self.su.execute(
                    "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority,created_at)"
                    " VALUES(%s,%s,%s,'note',%s,%s,'human-authored',clock_timestamp() - interval '45 days')",
                    (self.dep, ref_old, self.alice_cid, ALICE_ID, ALICE_ID),
                )
            for tbl in ("rb_documents.documents", "rb_notes.notes", "rb_content.revisions", "rb_publication.heads"):
                self.su.execute(f"ALTER TABLE {tbl} ENABLE TRIGGER USER")

            with TestClient(self.built.app) as client:
                # 1. Estate v3 (admin view includes paused doc in digestion + live totals, excludes erased)
                st_est = client.post("/knowledge/stats", headers=hdrs, json={
                    "protocol_version": 2, "audience": "estate", "stats_version": 3,
                    "growth": {"granularity": "week", "windowDays": 30},
                })
                self.assertEqual(st_est.status_code, 200, st_est.text)
                es = st_est.json()
                self.assertEqual(es["stats_version"], 3)
                ns = es["nativeStore"]
                self.assertEqual(ns["notes"], 5)
                self.assertEqual(ns["mocs"], 1)
                self.assertEqual(ns["documents"], 2)
                self.assertEqual(ns["byTier"], {"shared": 3, "projects": 2, "personal": 2})
                self.assertEqual(ns["byNoteType"]["document"], 2)
                self.assertGreater(ns["storage"]["casObjects"], 4)
                self.assertGreater(ns["storage"]["casBytes"], 0)
                self.assertEqual(es["digestion"]["digested"], 1)
                self.assertEqual(es["digestion"]["reviewPaused"], 1)
                eg = ns["growth"]
                self.assertEqual(eg["priorBaselineTotal"], 1)
                self.assertEqual(eg["buckets"][-1]["cumulativeTotal"], 7)

                # 2. Bob own v3: Q8 excludes paused/erased/project/personal from BOTH buckets and facets
                def bob_own_snap():
                    resp = client.post("/knowledge/stats", headers=hdrs, json={
                        "protocol_version": 2, "audience": "own", "stats_version": 3,
                        "assertion": self._jwt("sub-bob", tool="get"), "filter": flt,
                        "growth": {"granularity": "week", "windowDays": 30},
                    })
                    self.assertEqual(resp.status_code, 200, resp.text)
                    return _json.dumps(resp.json(), sort_keys=True, separators=(",", ":"))

                bob_before = bob_own_snap()
                bob_data = _json.loads(bob_before)
                self.assertEqual(bob_data["stats_version"], 3)
                br = bob_data["readable"]
                self.assertEqual(br["notes"], 2)
                self.assertEqual(br["documents"], 0)
                self.assertEqual(br["byTier"], {"shared": 2})
                self.assertEqual(br["byNoteType"], {"moc": 1, "architecture": 1})
                self.assertEqual(br["growth"]["priorBaselineTotal"], 0)
                self.assertEqual(br["growth"]["buckets"][-1]["cumulativeTotal"], 2)
                self.assertEqual([c["id"] for c in br["growth"]["facets"]["compartments"]], [self.shared_cid])
                self.assertEqual({t["key"] for t in br["growth"]["facets"]["noteTypes"]}, {"moc", "architecture"})
                self.assertNotIn("storage", br)
                self.assertNotIn("vectors", br)

                extra_priv = pg_notes.new_note_ref()
                created_refs.append(extra_priv)
                with self.su.transaction():
                    self.su.execute("SET LOCAL ROLE relaybrain_governor")
                    eb = b"# Secret Extra"
                    esha = hashlib.sha256(eb).hexdigest()
                    self.su.execute(cas_sql.ENSURE_SQL, (esha, len(eb), "text/markdown"))
                    self.su.execute(
                        "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version)"
                        " VALUES(%s,%s,%s,%s,%s,'Secret Extra','docs','relaybrain:note-note',1)",
                        (self.dep, extra_priv, self.alice_cid, esha, len(eb)),
                    )
                    self.su.execute(revisions.RECORD_SQL, (self.dep, str(uuid.uuid4()), extra_priv, 1, esha))
                    self.su.execute(
                        "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority)"
                        " VALUES(%s,%s,%s,'note',%s,%s,'human-authored')",
                        (self.dep, extra_priv, self.alice_cid, ALICE_ID, ALICE_ID),
                    )
                    self.su.execute("RESET ROLE")
                self.assertEqual(bob_own_snap(), bob_before)

                # 3. Alice own v3 + compartment/type filtering
                st_alice = client.post("/knowledge/stats", headers=hdrs, json={
                    "protocol_version": 2, "audience": "own", "stats_version": 3,
                    "assertion": self._jwt("sub-alice", tool="get"), "filter": flt,
                    "growth": {"granularity": "week", "windowDays": 30, "compartment": self.proj_cid, "noteType": "document"},
                })
                self.assertEqual(st_alice.status_code, 200, st_alice.text)
                ar = st_alice.json()["readable"]
                self.assertEqual(ar["documents"], 1)
                self.assertEqual(ar["growth"]["priorBaselineTotal"], 0)
                self.assertEqual(ar["growth"]["buckets"][-1]["cumulativeTotal"], 1)
                self.assertEqual(len(ar["growth"]["facets"]["compartments"]), 3)
        finally:
            for tbl in ("rb_documents.documents", "rb_notes.notes", "rb_content.revisions", "rb_publication.heads"):
                self.su.execute(f"ALTER TABLE {tbl} DISABLE TRIGGER USER")
                self.su.execute(f"DELETE FROM {tbl} WHERE deployment_id=%s AND ref=ANY(%s)", (self.dep, created_refs))
                self.su.execute(f"ALTER TABLE {tbl} ENABLE TRIGGER USER")

    def test_native_pg_cluster_paging_filters_and_concealment(self):
        import json as _json
        hdrs = {"Authorization": f"Bearer {CHAN_SECRET}"}
        flt = {"version": 2, "kinds": ["docs"]}

        # Create 64 extra project compartments + 2 group compartments readable by Alice (plus 2 hidden from Bob)
        # Note: Alice already reads shared (2 notes), PROJ_ID (1 note), alice_cid (1 note) -> 68 total readable compartment clusters!
        # Also include a literal '%' in one label ("100% Real Project") to verify LIKE wildcard escaping.
        extra_cids = []
        extra_refs = []
        hidden_cids = []
        try:
            for tbl in ("rb_documents.documents", "rb_notes.notes", "rb_content.revisions", "rb_publication.heads"):
                self.su.execute(f"ALTER TABLE {tbl} DISABLE TRIGGER USER")
            with self.su.transaction():
                for idx in range(1, 67):
                    cid = str(uuid.uuid4())
                    kind = "group" if idx <= 2 else "project"
                    label = "100% Real Group" if idx == 1 else f"Cluster-{idx:03d}"
                    self.su.execute(
                        "INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)"
                        " VALUES(%s,%s,%s,%s,%s,'active')",
                        (cid, self.dep, kind, str(uuid.uuid4()), label),
                    )
                    self.su.execute(
                        "INSERT INTO rb_authority.compartment_grants(deployment_id,compartment_id,subject_type,subject_id,operation,provenance,consent_ref,user_id)"
                        " VALUES(%s,%s,'user',%s,'read','operator','c-test',%s)",
                        (self.dep, cid, ALICE_ID, ALICE_ID),
                    )
                    extra_cids.append(cid)
                    # Add (idx % 3) + 1 notes in the first few or distinct counts so count_desc has real spread
                    n_notes = 3 if idx <= 2 else (2 if idx <= 10 else 1)
                    for k in range(n_notes):
                        ref = pg_notes.new_note_ref()
                        extra_refs.append(ref)
                        body = f"# {label} Note {k}".encode("utf-8")
                        sha = hashlib.sha256(body).hexdigest()
                        self.su.execute(cas_sql.ENSURE_SQL, (sha, len(body), "text/markdown"))
                        self.su.execute(
                            "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version)"
                            " VALUES(%s,%s,%s,%s,%s,%s,'docs','relaybrain:note-note',1)",
                            (self.dep, ref, cid, sha, len(body), f"{label} Note {k}"),
                        )
                        self.su.execute(revisions.RECORD_SQL, (self.dep, str(uuid.uuid4()), ref, 1, sha))
                        self.su.execute(
                            "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority)"
                            " VALUES(%s,%s,%s,'note',%s,%s,'human-authored')",
                            (self.dep, ref, cid, ALICE_ID, ALICE_ID),
                        )
            for tbl in ("rb_documents.documents", "rb_notes.notes", "rb_content.revisions", "rb_publication.heads"):
                self.su.execute(f"ALTER TABLE {tbl} ENABLE TRIGGER USER")

            with TestClient(self.built.app) as client:
                # 1. Stage-1 clustersOnly + count_desc paging (>60 clusters across 2 pages)
                p1 = client.post("/knowledge/notes/list", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt,
                    "group": "compartment", "order": "title", "clustersOnly": True, "clusterOrder": "count_desc",
                })
                self.assertEqual(p1.status_code, 200, p1.text)
                j1 = p1.json()
                self.assertEqual(j1["notes"], [])
                self.assertFalse(j1["truncated"])
                self.assertTrue(j1["truncatedClusters"])
                self.assertEqual(len(j1["clusters"]), 60)
                self.assertEqual(j1["totalClusters"], 69)  # shared, PROJ_ID, alice_cid + 66 extra
                self.assertIn("clusterAfter", j1)
                counts1 = [c["noteCount"] for c in j1["clusters"]]
                self.assertEqual(counts1, sorted(counts1, reverse=True))

                p2 = client.post("/knowledge/notes/list", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt,
                    "group": "compartment", "order": "title", "clustersOnly": True,
                    "clusterOrder": "count_desc", "clusterAfter": j1["clusterAfter"],
                })
                self.assertEqual(p2.status_code, 200, p2.text)
                j2 = p2.json()
                self.assertEqual(j2["notes"], [])
                self.assertFalse(j2["truncatedClusters"])
                self.assertNotIn("clusterAfter", j2)
                self.assertEqual(len(j2["clusters"]), 9)
                self.assertEqual(j2["totalClusters"], 69)
                ids1 = [c["clusterId"] for c in j1["clusters"]]
                ids2 = [c["clusterId"] for c in j2["clusters"]]
                self.assertEqual(len(set(ids1) | set(ids2)), 69)
                self.assertEqual(set(ids1) & set(ids2), set())

                # 2. label_asc paging
                la1 = client.post("/knowledge/notes/list", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt,
                    "group": "compartment", "clustersOnly": True, "clusterOrder": "label_asc",
                }).json()
                la2 = client.post("/knowledge/notes/list", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt,
                    "group": "compartment", "clustersOnly": True, "clusterOrder": "label_asc",
                    "clusterAfter": la1["clusterAfter"],
                }).json()
                self.assertEqual(len(la1["clusters"]) + len(la2["clusters"]), 69)
                self.assertEqual(len({c["clusterId"] for c in la1["clusters"] + la2["clusters"]}), 69)
                all_labels = [c["label"].lower() for c in la1["clusters"] + la2["clusters"]]
                self.assertEqual(all_labels, sorted(all_labels))

                # 3. clusterKind & clusterQuery (with % LIKE escaping)
                grp = client.post("/knowledge/notes/list", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt,
                    "group": "compartment", "clustersOnly": True, "clusterKind": "group",
                }).json()
                self.assertEqual(grp["totalClusters"], 2)
                self.assertFalse(grp["truncatedClusters"])

                pct = client.post("/knowledge/notes/list", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt,
                    "group": "compartment", "clustersOnly": True, "clusterQuery": "100%",
                }).json()
                self.assertEqual(pct["totalClusters"], 1)
                self.assertEqual([c["label"] for c in pct["clusters"]], ["100% Real Group"])

                # 4. Bob concealment: Bob only sees shared; adding hidden compartments leaves Bob byte-identical
                def bob_snap():
                    r = client.post("/knowledge/notes/list", headers=hdrs, json={
                        "protocol_version": 2, "assertion": self._jwt("sub-bob"), "filter": flt,
                        "group": "compartment", "clustersOnly": True, "clusterOrder": "count_desc",
                    })
                    self.assertEqual(r.status_code, 200, r.text)
                    return _json.dumps(r.json(), sort_keys=True, separators=(",", ":"))

                bob_before = bob_snap()
                self.assertEqual(_json.loads(bob_before)["totalClusters"], 1)

                # Add another unadmitted compartment for Alice -> Bob unchanged
                hcid = str(uuid.uuid4())
                href = pg_notes.new_note_ref()
                hidden_cids.append(hcid)
                extra_refs.append(href)
                for tbl in ("rb_documents.documents", "rb_notes.notes", "rb_content.revisions", "rb_publication.heads"):
                    self.su.execute(f"ALTER TABLE {tbl} DISABLE TRIGGER USER")
                with self.su.transaction():
                    self.su.execute(
                        "INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)"
                        " VALUES(%s,%s,'project',%s,'000 Hidden Top','active')",
                        (hcid, self.dep, str(uuid.uuid4())),
                    )
                    self.su.execute(
                        "INSERT INTO rb_authority.compartment_grants(deployment_id,compartment_id,subject_type,subject_id,operation,provenance,consent_ref,user_id)"
                        " VALUES(%s,%s,'user',%s,'read','operator','c-test',%s)",
                        (self.dep, hcid, ALICE_ID, ALICE_ID),
                    )
                    hb = b"# Hidden Top"
                    hs = hashlib.sha256(hb).hexdigest()
                    self.su.execute(cas_sql.ENSURE_SQL, (hs, len(hb), "text/markdown"))
                    self.su.execute(
                        "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version)"
                        " VALUES(%s,%s,%s,%s,%s,'Hidden Top','docs','relaybrain:note-note',1)",
                        (self.dep, href, hcid, hs, len(hb)),
                    )
                    self.su.execute(revisions.RECORD_SQL, (self.dep, str(uuid.uuid4()), href, 1, hs))
                    self.su.execute(
                        "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority)"
                        " VALUES(%s,%s,%s,'note',%s,%s,'human-authored')",
                        (self.dep, href, hcid, ALICE_ID, ALICE_ID),
                    )
                for tbl in ("rb_documents.documents", "rb_notes.notes", "rb_content.revisions", "rb_publication.heads"):
                    self.su.execute(f"ALTER TABLE {tbl} ENABLE TRIGGER USER")
                self.assertEqual(bob_snap(), bob_before)

                # 5. Invalid params return 400 invalid_request
                for bad_body in (
                    {"protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt, "clustersOnly": True},
                    {"protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt, "group": "compartment", "clustersOnly": "yes"},
                    {"protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt, "group": "compartment", "clusterOrder": "invalid"},
                    {"protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt, "group": "compartment", "clusterKind": "bogus"},
                    {"protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt, "group": "compartment", "clusterQuery": "bad\nline"},
                    {"protocol_version": 2, "assertion": self._jwt("sub-alice"), "filter": flt, "group": "compartment", "clusterAfter": "bad"},
                ):
                    rb = client.post("/knowledge/notes/list", headers=hdrs, json=bad_body)
                    self.assertEqual(rb.status_code, 400, bad_body)
        finally:
            all_cids = extra_cids + hidden_cids
            for tbl in ("rb_documents.documents", "rb_notes.notes", "rb_content.revisions", "rb_publication.heads"):
                self.su.execute(f"ALTER TABLE {tbl} DISABLE TRIGGER USER")
                if extra_refs:
                    self.su.execute(f"DELETE FROM {tbl} WHERE deployment_id=%s AND ref=ANY(%s)", (self.dep, extra_refs))
                self.su.execute(f"ALTER TABLE {tbl} ENABLE TRIGGER USER")
            if all_cids:
                for tbl in ("rb_authority.compartment_grants", "rb_authority.compartments"):
                    self.su.execute(f"ALTER TABLE {tbl} DISABLE TRIGGER USER")
                    col = "compartment_id" if "grants" in tbl else "id"
                    self.su.execute(f"DELETE FROM {tbl} WHERE deployment_id=%s AND {col}=ANY(%s)", (self.dep, all_cids))
                    self.su.execute(f"ALTER TABLE {tbl} ENABLE TRIGGER USER")
