"""Live PostgreSQL 16 + pgvector semantic meaning search & keyword fallback tests (E1119, E1120, E1121)."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import shutil
import tempfile
import threading
import time
import unittest
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient

from relaybrain import runtime_pg
from relaybrain.foundation.embedder import BGE_M3
from relaybrain.foundation.postgres import (
    cas as cas_sql,
    cas_files,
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
from relaybrain.foundation.vector_codec import vector_checksum
from support import pg_live
from test_unified_native_a3_live import register_synthetic_segment

CHAN_SECRET = "s" * 40
ISS = "urn:relayhall:semantic-live-test"
AUD = "relaybrain:semantic-live-test"
ALICE_ID = "11111111-1111-4111-8111-111111111111"
BOB_ID = "22222222-2222-4222-8222-222222222222"
OTHER_PROJ_ID = "44444444-4444-4444-8444-444444444444"
CFG_VER = "cfg-sem-v1"
DIMS = 1024


def _unit_axis(axis: int, dims: int = DIMS) -> list[float]:
    v = [0.0] * dims
    v[axis] = 1.0
    return v


def _vec_text(vec: list[float]) -> str:
    return "[" + ",".join(repr(x) for x in vec) + "]"


class _StubState:
    def __init__(self):
        self.delay_s = 0.0
        self.requests = []


def _start_embed_server():
    state = _StubState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_POST(self):
            if self.path != "/v1/embeddings":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            inputs = body.get("input") or []
            state.requests.append(inputs)
            if state.delay_s > 0:
                time.sleep(state.delay_s)
            text = (inputs[0] if inputs else "").lower()
            if "puppy" in text or "canine" in text:
                vec = _unit_axis(0)
            elif "vehicle" in text or "piston" in text:
                vec = _unit_axis(1)
            elif "classified" in text:
                vec = _unit_axis(2)
            else:
                vec = _unit_axis(3)
            resp = json.dumps({"data": [{"embedding": vec, "index": 0}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            try:
                self.wfile.write(resp)
            except BrokenPipeError:
                pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, state


@unittest.skipUnless(pg_live.dsn(), "RB_TEST_PG_DSN not set")
class SemanticQueryLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        cls.psycopg = psycopg
        cls.db = pg_live.OperatorDatabase("rb_sem_")
        cls.workdir = tempfile.mkdtemp(prefix="rb-sem-live-")
        cls.srv, cls.embed_state = _start_embed_server()
        cls.embed_url = f"http://127.0.0.1:{cls.srv.server_address[1]}/v1/embeddings"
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
                register_synthetic_segment(su_seg, cls.dep, cls.chain, hashlib.sha256(b"sem-manifest").hexdigest())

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
                "actor_ref": "semantic-test",
                "accounts": [
                    {"id": ALICE_ID, "label": "Alice", "active": True, "assertion_sub": "sub-alice"},
                    {"id": BOB_ID, "label": "Bob", "active": True, "assertion_sub": "sub-bob"},
                ],
                "groups": [],
                "projects": [
                    {
                        "id": OTHER_PROJ_ID,
                        "label": "Bob Private Project",
                        "active": True,
                        "grants": [{"subject_type": "user", "subject_id": BOB_ID, "operation": "read", "consent_ref": "c-bob"}],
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
            cls.other_proj_cid = str(cls.su.execute(
                "SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND kind='project' AND stable_id=%s",
                (cls.dep, OTHER_PROJ_ID),
            ).fetchone()[0])

            cls.ref_dog = pg_notes.new_note_ref()
            cls.ref_car = pg_notes.new_note_ref()
            cls.ref_secret = pg_notes.new_note_ref()

            cfg_digest = hashlib.sha256(b"sem-provider-cfg").hexdigest()
            emb_fp = hashlib.sha256(b"bge-m3-cls-fp").hexdigest()
            gid = str(uuid.uuid4())
            cls.gid = gid

            with cls.su.transaction():
                cls.su.execute(
                    "INSERT INTO rb_provider.configs(deployment_id,config_digest,fingerprint,schema_version,secret_ref,"
                    "egress_policy,activation,config) VALUES(%s,%s,%s,1,'secret-ref:none','disabled','fixture',%s::jsonb)",
                    (cls.dep, cfg_digest, emb_fp, json.dumps({"model": "bge-m3", "pooling": "cls"})),
                )
                cls.su.execute(
                    "INSERT INTO rb_model.processing_generations(deployment_id,id,parser_spec,chunker_spec,"
                    "provider_config_id,embedding_fingerprint,dimensions,metric) VALUES(%s,%s,'p/1','c/1',%s,%s,%s,'cosine')",
                    (cls.dep, gid, cfg_digest, emb_fp, DIMS),
                )
                for st in ("validating", "ready", "active"):
                    cls.su.execute(
                        "UPDATE rb_model.processing_generations SET status=%s WHERE deployment_id=%s AND id=%s",
                        (st, cls.dep, gid),
                    )
                cls.su.execute(
                    "INSERT INTO rb_model.generation_heads(deployment_id,generation_id,publication_epoch) VALUES(%s,%s,1)",
                    (cls.dep, gid),
                )

                notes_data = [
                    (cls.ref_dog, cls.shared_cid, "K9 Training Guide", "# K9 Training Guide\nStructured hound reinforcement.", _unit_axis(0)),
                    (cls.ref_car, cls.shared_cid, "Combustion Engine Guide", "# Combustion Engine Guide\nPiston timing and fuel injection.", _unit_axis(1)),
                    (cls.ref_secret, cls.other_proj_cid, "Vault Classified Brief", "# Vault Classified Brief\nPrivate Bob briefing.", _unit_axis(2)),
                ]
                for idx, (ref, cid, title, text_body, vec) in enumerate(notes_data):
                    raw = text_body.encode("utf-8")
                    sha = hashlib.sha256(raw).hexdigest()
                    cpath = cas_files.cas_path(cls.workdir, sha)
                    cpath.parent.mkdir(parents=True, exist_ok=True)
                    cpath.write_bytes(raw)
                    rid = str(uuid.uuid4())
                    chunk_hash = hashlib.sha256(f"chunk-{idx}".encode()).hexdigest()
                    ctx_hash = hashlib.sha256(f"ctx-{idx}".encode()).hexdigest()
                    blob_hash = vector_checksum(vec)
                    cls.su.execute("SET LOCAL ROLE relaybrain_governor")
                    cls.su.execute(cas_sql.ENSURE_SQL, (sha, len(raw), "text/markdown"))
                    cls.su.execute(cas_sql.ENSURE_SQL, (blob_hash, 8 + 4 * DIMS, "application/octet-stream"))
                    cls.su.execute(
                        "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version)"
                        " VALUES(%s,%s,%s,%s,%s,%s,'docs',%s,1)",
                        (cls.dep, ref, cid, sha, len(raw), title, pg_notes.note_category("note")),
                    )
                    cls.su.execute(revisions.RECORD_SQL, (cls.dep, rid, ref, 1, sha))
                    cls.su.execute(
                        "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority)"
                        " VALUES(%s,%s,%s,'note',%s,%s,'human-authored')",
                        (cls.dep, ref, cid, ALICE_ID, ALICE_ID),
                    )
                    cls.su.execute("RESET ROLE")
                    cls.su.execute(
                        "INSERT INTO rb_lexical.entries(deployment_id,ref,publication_version,content_sha256,search_config,"
                        "projection_version,lexemes) VALUES(%s,%s,1,%s,'simple',1,to_tsvector('simple'::regconfig,%s))",
                        (cls.dep, ref, sha, text_body),
                    )
                    cls.su.execute(
                        "INSERT INTO rb_model.chunks(deployment_id,revision_id,generation_id,ordinal,content_hash,offsets,context_hash)"
                        " VALUES(%s,%s,%s,0,%s,%s::jsonb,%s)",
                        (cls.dep, rid, gid, chunk_hash, json.dumps({"start": 0, "end": len(raw)}), ctx_hash),
                    )
                    cls.su.execute(
                        "INSERT INTO rb_model.vector_artifacts(deployment_id,embedding_fingerprint,input_hash,vector_blob_hash,dimensions)"
                        " VALUES(%s,%s,%s,%s,%s)",
                        (cls.dep, emb_fp, chunk_hash, blob_hash, DIMS),
                    )
                    cls.su.execute(
                        "INSERT INTO rb_model.projections(deployment_id,generation_id,revision_id,ordinal,embedding_fingerprint,input_hash,embedding)"
                        " VALUES(%s,%s,%s,0,%s,%s,%s::public.vector)",
                        (cls.dep, gid, rid, emb_fp, chunk_hash, _vec_text(vec)),
                    )
                cls.su.execute("SELECT rb_model.ensure_projection_index(%s,%s)", (cls.dep, gid))

            cls.monitor = clock_monitor.DisciplineMonitor(cls.bounds, "host-sem", "primary-sem")
            now_ns = time.monotonic_ns()
            cls.monitor.update(
                clock_monitor.Observation("host-sem", now_ns, now_ns + 60_000_000_000, 0, 0, True),
                clock_monitor.Observation("primary-sem", now_ns, now_ns + 60_000_000_000, 0, 0, True),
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
                embedder_config={"endpoint": cls.embed_url, "profile": "bge-m3", "pooling": "cls", "timeout_seconds": 0.4},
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
        if hasattr(cls, "srv"):
            try:
                cls.srv.shutdown()
                cls.srv.server_close()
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

    def _jwt(self, sub, tool="search"):
        now = int(time.time())
        claims = {
            "iss": ISS, "sub": sub, "aud": AUD, "iat": now, "nbf": now - 10, "exp": now + 60,
            "act": "relayhall-core", "grp": [], "jti": secrets.token_hex(12), "tool": tool, "op": tool,
        }
        return jwt.encode(claims, self.assert_key, algorithm="EdDSA", headers={"kid": "k1", "typ": "rh-knowledge-assertion+jwt"})

    def _headers(self):
        return {"Authorization": f"Bearer {CHAN_SECRET}"}

    def _search_body(self, sub_name, query, tool="search", limit=10):
        return {
            "protocol_version": 2,
            "assertion": self._jwt(sub_name, tool=tool),
            "filter": {"version": 2, "kinds": ["docs"]},
            "q": query,
            "limit": limit,
        }

    def test_01_active_generation_capability_and_binding(self):
        from psycopg.rows import dict_row
        with self.db.login("relaybrain_native") as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                row = cur.execute("SELECT * FROM rb_model.active_vector_generation(%s,%s)", (self.dep, self.chain)).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(str(row["generation_id"]), self.gid)
                self.assertEqual(row["dimensions"], DIMS)
                self.assertEqual(row["metric"], "cosine")
                self.assertTrue(row["indexed"])
                with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                    cur.execute("SELECT * FROM rb_model.active_vector_generation(%s,%s)", (self.dep, str(uuid.uuid4()))).fetchall()

    def test_02_meaning_search_and_explain_and_acl_isolation(self):
        with TestClient(self.built.app) as client:
            self.embed_state.delay_s = 0.0
            self.embed_state.requests.clear()

            # Zero lexical overlap ("puppy" vs "K9 Training Guide"), yet pgvector returns ref_dog
            r = client.post("/knowledge/search", headers=self._headers(), json=self._search_body("sub-alice", "puppy"))
            self.assertEqual(r.status_code, 200, r.text)
            data = r.json()
            self.assertEqual(data["retrieval"]["status"], "complete")
            self.assertNotIn("fallback", data)
            refs = [item["ref"] for item in data["results"]]
            self.assertIn(self.ref_dog, refs)
            self.assertEqual(refs[0], self.ref_dog)
            # Confirm BGE_M3 query prefix was sent to embedder
            self.assertTrue(any(BGE_M3.render_query("puppy") in req for req in self.embed_state.requests))

            # /knowledge/explain reports semantic leg
            ex = client.post("/knowledge/explain", headers=self._headers(), json=self._search_body("sub-alice", "puppy", tool="explain"))
            self.assertEqual(ex.status_code, 200, ex.text)
            ex_data = ex.json()
            self.assertEqual(ex_data["retrieval"]["status"], "complete")
            self.assertIn(self.ref_dog, [c["ref"] for c in ex_data["results"]])
            self.assertEqual(ex_data["explanation"]["ranking"], "reciprocal-rank-fusion")

            # ACL check: Alice cannot reach Bob's vector even when querying at Bob's exact vector
            r_leak = client.post("/knowledge/search", headers=self._headers(), json=self._search_body("sub-alice", "classified"))
            self.assertEqual(r_leak.status_code, 200)
            self.assertNotIn(self.ref_secret, [x["ref"] for x in r_leak.json()["results"]])

            # Bob CAN retrieve his own compartment via vector search
            r_bob = client.post("/knowledge/search", headers=self._headers(), json=self._search_body("sub-bob", "classified"))
            self.assertEqual(r_bob.status_code, 200)
            self.assertEqual(r_bob.json()["results"][0]["ref"], self.ref_secret)

    def test_03_slow_embedder_timeout_falls_back_to_keyword(self):
        with TestClient(self.built.app) as client:
            self.embed_state.delay_s = 0.7  # > 0.4s timeout_seconds
            try:
                r = client.post("/knowledge/search", headers=self._headers(), json=self._search_body("sub-alice", "Piston"))
                self.assertEqual(r.status_code, 200, r.text)
                data = r.json()
                self.assertEqual(data["retrieval"]["status"], "partial")
                self.assertIn("deadline", data["retrieval"]["reasons"])
                self.assertEqual(data.get("fallback"), {"mode": "keyword", "reason": "embedder_timeout"})
                self.assertIn(self.ref_car, [item["ref"] for item in data["results"]])
            finally:
                self.embed_state.delay_s = 0.0

    def test_04_embedder_unavailable_falls_back_to_keyword(self):
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            dead_port = s.getsockname()[1]
        down_built = runtime_pg.build_native(
            pools=self.pools,
            deployment=Deployment(self.dep, ISS, AUD),
            chain=self.chain,
            public_keys={"k1": self.assert_key.public_key()},
            channel_secret=CHAN_SECRET,
            cas=self.workdir,
            categories=["relaybrain:note"],
            bounds=self.bounds,
            monitor=self.monitor,
            capability_mode=True,
            login="relaybrain_native",
            embedder_config={"endpoint": f"http://127.0.0.1:{dead_port}/v1/embeddings", "profile": "bge-m3", "pooling": "cls", "timeout_seconds": 0.4},
        )
        try:
            with TestClient(down_built.app) as client:
                r = client.post("/knowledge/search", headers=self._headers(), json=self._search_body("sub-alice", "Piston"))
                self.assertEqual(r.status_code, 200, r.text)
                data = r.json()
                self.assertEqual(data["retrieval"]["status"], "partial")
                self.assertIn("store-unavailable", data["retrieval"]["reasons"])
                self.assertEqual(data.get("fallback"), {"mode": "keyword", "reason": "embedder_unavailable"})
                self.assertIn(self.ref_car, [item["ref"] for item in data["results"]])
        finally:
            down_built.source.dispatch.pool.shutdown(wait=True, cancel_futures=False)
            if down_built.source.ready is not None:
                down_built.source.ready.close()


if __name__ == "__main__":
    unittest.main()
