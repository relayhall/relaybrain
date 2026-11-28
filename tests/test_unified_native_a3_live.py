"""Wave A3 & [C11] unified :8769 HTTP/MCP/PG/KF/S3/K8s-clock verification suite."""
from contextlib import contextmanager
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.parse
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import jwt
from starlette.testclient import TestClient

from support import erasure_fixture as ef
from support import pg_live
from relaybrain import governor as gov_mod, runtime_pg, runtime_pg_service as svc_mod
from relaybrain.drivers.fabric import IdentityMap, KnowledgeFabricDriver
from relaybrain.drivers.read import QdrantDriver
from relaybrain.foundation.cas_backend import CasPolicyRefused, S3CasBackend, S3CasConfig
from relaybrain.foundation.postgres import (
    access_release as rel,
    cas as cas_sql,
    deployment_config as dc,
    erasure,
    final_access as fa,
    governor_authority,
    lifecycle,
    notes,
    revisions,
)
from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor, Observation
from relaybrain.foundation.postgres.clock_remote import K8sRemotePgClockProvider, _Timex, read_kernel_timex
from relaybrain.foundation.postgres.final_access import register_synthetic_segment
from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer
from relaybrain.foundation.postgres.native import ContentRefused
from relaybrain.foundation.postgres.protocols import Deployment, VerifiedClaims
from relaybrain.foundation.postgres.runtime_config import Resources

DSN = pg_live.dsn()
ISS = "https://core.invalid"
AUD = "relaybrain-source"
CFG = "cfg-v1"
CHAN_SECRET = "channel-secret-unified-a3"
ALICE_ID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "u3-alice"))
BOB_ID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "u3-bob"))


class LoopbackS3Server:
    """Thread-safe loopback HTTP S3 mock exercising real SigV4/http.client calls and Rule R-d."""

    def __init__(self):
        self.versioning_status = None  # None -> empty <VersioningConfiguration/> (Rule R-d compliant)
        self.object_lock_enabled = False
        self.replication_rules = 0
        self.retain_delete_marker = False
        self.objects = {}  # key -> [(vid, bytes, is_delete_marker)]
        self.lock = threading.Lock()
        srv_ref = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                srv_ref._dispatch(self, "GET")

            def do_PUT(self):
                srv_ref._dispatch(self, "PUT")

            def do_HEAD(self):
                srv_ref._dispatch(self, "HEAD")

            def do_DELETE(self):
                srv_ref._dispatch(self, "DELETE")

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2.0)

    def _dispatch(self, handler, method: str):
        parsed = urllib.parse.urlparse(handler.path)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        parts = [p for p in parsed.path.split("/") if p]
        key = "/".join(parts[1:]) if len(parts) > 1 else ""
        length = int(handler.headers.get("Content-Length", "0") or "0")
        body = handler.rfile.read(length) if length > 0 else b""

        def send(code: int, data: bytes = b""):
            handler.send_response(code)
            handler.send_header("Content-Length", str(len(data)))
            handler.end_headers()
            if method != "HEAD" and data:
                handler.wfile.write(data)

        with self.lock:
            if method == "GET" and not key:
                if "versioning" in qs:
                    inner = f"<Status>{self.versioning_status}</Status>" if self.versioning_status else ""
                    send(200, f'<VersioningConfiguration xmlns="http://s3.example.test/doc/2006-03-01/">{inner}</VersioningConfiguration>'.encode())
                    return
                if "object-lock" in qs:
                    if self.object_lock_enabled:
                        send(200, b"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>")
                    else:
                        send(404, b"<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>")
                    return
                if "replication" in qs:
                    if self.replication_rules > 0:
                        send(200, b"<ReplicationConfiguration><Rule><ID>r1</ID><Status>Enabled</Status></Rule></ReplicationConfiguration>")
                    else:
                        send(404, b"<Error><Code>ReplicationConfigurationNotFoundError</Code></Error>")
                    return
                if "versions" in qs:
                    prefix = (qs.get("prefix") or [""])[0]
                    xml = ['<ListVersionsResult><IsTruncated>false</IsTruncated>']
                    for k, entries in sorted(self.objects.items()):
                        if not k.startswith(prefix):
                            continue
                        for vid, _data, is_dm in entries:
                            tag = "DeleteMarker" if is_dm else "Version"
                            xml.append(f"<{tag}><Key>{k}</Key><VersionId>{vid}</VersionId></{tag}>")
                    xml.append("</ListVersionsResult>")
                    send(200, "".join(xml).encode())
                    return
            if method == "PUT" and key:
                self.objects[key] = [("null", body, False)]
                send(200)
                return
            if method == "HEAD" and key:
                entries = [e for e in self.objects.get(key, []) if not e[2]]
                send(200 if entries else 404)
                return
            if method == "GET" and key:
                entries = [e for e in self.objects.get(key, []) if not e[2]]
                send(200, entries[0][1]) if entries else send(404)
                return
            if method == "DELETE" and key:
                vid = (qs.get("versionId") or [None])[0]
                if vid:
                    kept = [e for e in self.objects.get(key, []) if e[0] != vid]
                    if kept:
                        self.objects[key] = kept
                    else:
                        self.objects.pop(key, None)
                elif self.retain_delete_marker:
                    self.objects.setdefault(key, []).append(("dm-1", b"", True))
                else:
                    self.objects.pop(key, None)
                send(204)
                return
            send(400)


class C11ConfigAndKernelTimexUnitTests(unittest.TestCase):
    def test_k8s_remote_and_s3_config_loading(self):
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            for name, val in (("native.pw", "pw1"), ("channel.pw", "pw2"), ("chan.sec", "csec"),
                              ("s3.ak", "AKIAEXAMPLE"), ("s3.sk", "secret-val")):
                p = tpath / name
                p.write_text(val + "\n", "utf-8")
                p.chmod(0o600)
            ca = tpath / "ca.pem"
            ca.write_text("ca\n", "utf-8")
            pem = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
            kpath = tpath / "caller.pem"
            kpath.write_bytes(pem)
            kpath.chmod(0o644)

            doc = {
                "schema_version": 1,
                "deployment": {"id": "00000000-0000-0000-0000-000000000001", "issuer": ISS, "audience": AUD, "chain": "00000000-0000-0000-0000-000000000002"},
                "database": {"host": "pg.example.test", "hostaddr": "198.51.100.10", "dbname": "relaybrain", "sslrootcert_file": str(ca)},
                "logins": {"native": {"user": "relaybrain_native", "password_file": str(tpath / "native.pw")},
                           "channel": {"user": "relaybrain_channel", "password_file": str(tpath / "channel.pw")}},
                "channel_secret_file": str(tpath / "chan.sec"),
                "public_key_files": {"caller": str(kpath)},
                "s3": {"endpoint": "https://s3.example.test:9000", "bucket": "rb-cas", "region": "us-east-1",
                       "prefix": "k8s-prod", "access_id_file": str(tpath / "s3.ak"), "secret_access_file": str(tpath / "s3.sk")},
                "categories": ["relaybrain:note"],
                "clock": {"profile": "k8s-remote",
                          "bounds": {"primary_uncertainty_ns": 250000000, "verifier_uncertainty_ns": 250000000,
                                     "rate_ppm": 500, "margin_ns": 1000000, "guard_age_ns": 500000000},
                          "k8s_remote": {"host_identity": "pod-0", "require_ssl": False}},
                "server": {"host": "0.0.0.0", "port": 8769},
                "enable_mcp": True,
            }
            cfg_path = tpath / "api.json"
            cfg_path.write_text(json.dumps(doc), "utf-8")
            loaded = dc.load_api_config(str(cfg_path))
            self.assertEqual(loaded.clock_profile, "k8s-remote")
            self.assertEqual(loaded.s3.bucket, "rb-cas")
            self.assertTrue(loaded.enable_mcp)
            self.assertIsNone(loaded.cas)

            # Inline secret keys remain strictly refused inside S3 config too
            doc_bad = {**doc, "s3": {**doc["s3"], "secret": "inline-bad"}}
            bad_path = tpath / "bad.json"
            bad_path.write_text(json.dumps(doc_bad), "utf-8")
            with self.assertRaises(dc.ConfigRefused):
                dc.load_api_config(str(bad_path))

    def test_kernel_timex_read_only_no_cap_sys_time(self):
        import ctypes
        self.assertEqual(ctypes.sizeof(_Timex), 208)
        info = read_kernel_timex()
        self.assertIn("status", info)
        self.assertIn("state", info)
        self.assertGreaterEqual(info["tolerance_scaled_ppm"], 0)


@unittest.skipUnless(DSN, "RB_TEST_PG_DSN not set")
class UnifiedNativeA3LiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = pg_live.OperatorDatabase("rb_u3_")
        cls.tmp = tempfile.TemporaryDirectory(prefix="rb-u3-")
        cls.cas_dir = Path(cls.tmp.name) / "cas"
        cls.cas_dir.mkdir()
        cls.s3_srv = LoopbackS3Server()
        try:
            sql = cls.db.psycopg.sql
            for role in ("relaybrain_lifecycle", "relaybrain_native", "relaybrain_channel", "relaybrain_governor", "relaybrain_governor_reader", "relaybrain_erasure"):
                cls.db.passwords[role] = secrets.token_hex(16)
                cls.db._password(sql, role)

            cls.dep = str(uuid.uuid4())
            cls.chain = str(uuid.uuid4())
            cls.cfg_ver = CFG
            cls.lc_key = Ed25519PrivateKey.generate()
            cls.assert_key = Ed25519PrivateKey.generate()
            cls.write_key = Ed25519PrivateKey.generate()
            cls.generation = 0

            with pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner")) as owner_conn:
                lifecycle.bootstrap(owner_conn, cls.dep, ISS, AUD)
            with cls.db.connect() as su_seg:
                register_synthetic_segment(su_seg, cls.dep, cls.chain, hashlib.sha256(b"u3-manifest").hexdigest())
            with cls.db.connect(autocommit=True) as su:
                with su.transaction():
                    su.execute(
                        "INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,minimum_lifetime)"
                        " VALUES('relaybrain_lifecycle',%s,%s,60)", (cls.dep, cls.cfg_ver),
                    )
                    su.execute("INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id) VALUES('relaybrain_native',%s,%s)", (cls.dep, cls.chain))
                    su.execute("INSERT INTO rb_access.channel_logins(login_name,deployment_id,chain_id) VALUES('relaybrain_channel',%s,%s)", (cls.dep, cls.chain))

            cls._apply_snapshot()

            pg_auth = governor_authority.PgGovernorAuthority(cls.dep, ISS, AUD, lambda: cls.db.login("relaybrain_governor"))
            bases = pg_auth.ensure_kf_bases()
            with cls.db.connect() as su:
                cls.alice_cid = su.execute("SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND kind='personal' AND stable_id=%s", (cls.dep, ALICE_ID)).fetchone()[0]
                cls.bob_cid = su.execute("SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND kind='personal' AND stable_id=%s", (cls.dep, BOB_ID)).fetchone()[0]
            cls.shared_cid = bases["shared"]

            # Build real S3Backend pointing at loopback HTTP mock
            ak = Path(cls.tmp.name) / "s3_ak"
            sk = Path(cls.tmp.name) / "s3_sk"
            ak.write_text("AKIAU3TEST\n", "utf-8")
            sk.write_text("secret-u3-test\n", "utf-8")
            ak.chmod(0o600)
            sk.chmod(0o600)
            cls.s3_backend = S3CasBackend(S3CasConfig(
                endpoint=cls.s3_srv.endpoint, bucket="rb-u3", prefix="unit", region="us-east-1",
                access_id_file=str(ak), secret_access_file=str(sk), timeout_seconds=3.0,
            ))

            # Publish native note head + object in PG AND store bytes into BOTH S3 & local CAS
            cls.native_ref = "note/" + "1" * 32
            cls.native_data = b"unified native postgresql multi-driver rocketship note"
            cls.native_sha = hashlib.sha256(cls.native_data).hexdigest()
            cls.s3_backend.put(cls.native_sha, cls.native_data)
            with cls.db.connect() as su, su.transaction():
                su.execute("SET LOCAL ROLE relaybrain_governor")
                su.execute(cas_sql.ENSURE_SQL, (cls.native_sha, len(cls.native_data), "text/markdown"))
                su.execute(
                    "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,"
                    "kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,'Unified Rocketship','docs',%s,1,false)",
                    (cls.dep, cls.native_ref, cls.shared_cid, cls.native_sha, len(cls.native_data), notes.note_category("note")),
                )
                su.execute(
                    "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,"
                    "authority,project_id,task_id,tombstoned) VALUES(%s,%s,%s,'note',%s,'c1','agent-derived',NULL,NULL,false)",
                    (cls.dep, cls.native_ref, cls.shared_cid, ALICE_ID),
                )
                su.execute(revisions.RECORD_SQL, (cls.dep, str(uuid.uuid4()), cls.native_ref, 1, cls.native_sha))
                su.execute("RESET ROLE")
                su.execute(
                    "INSERT INTO rb_lexical.entries(deployment_id,ref,publication_version,content_sha256,search_config,"
                    "projection_version,lexemes) VALUES(%s,%s,1,%s,'simple',1,to_tsvector('simple'::regconfig,%s))",
                    (cls.dep, cls.native_ref, cls.native_sha, cls.native_data.decode("utf-8")),
                )

            # Configure KF + VaultNotes + Qdrant mock + Governor
            kf_read = Path(cls.tmp.name) / "kf-read.cred"
            kf_write = Path(cls.tmp.name) / "kf-write.cred"
            kf_read.write_text("kf-r-secret\n", "utf-8")
            kf_write.write_text("kf-w-secret\n", "utf-8")
            cls.kf_read = kf_read
            cls.kf_write = kf_write

            cls.shared_kf_path = "knowledge/shared/rocket-kf.md"
            cls.shared_kf_body = "---\ntitle: \"KF Shared Rocket\"\n---\n\nUnified KF shared rocketship notes.\n"
            cls.alice_priv_path = "knowledge/users/alice/secret-diary.md"
            cls.alice_priv_body = "---\ntitle: \"Alice Private Diary\"\n---\n\nTop secret alice diary rocketship.\n"
            cls.vault = {
                cls.shared_kf_path: (None, cls.shared_kf_body, hashlib.sha256(cls.shared_kf_body.encode()).hexdigest()),
                cls.alice_priv_path: ("alice", cls.alice_priv_body, hashlib.sha256(cls.alice_priv_body.encode()).hexdigest()),
            }
            cls.broker_pending = {}

            cls.bounds = rel.ClockBounds(2_000_000_000, 2_000_000_000, 500, 1_000_000, 500_000_000)
            cls.monitor = DisciplineMonitor(cls.bounds, "host-u3", "primary-u3")
            cls._refresh_clock()

            cls.pools = runtime_pg.Pools(
                cls.db.login_conninfo("relaybrain_native"),
                cls.db.login_conninfo("relaybrain_channel"),
                Resources(),
            )

            def fake_kf_transport(method, target, body, timeout):
                if target == "/v0/search":
                    # Broker deliberately includes alice's private note in results; Source + FinalAccess must isolate Bob!
                    return 200, {
                        "results": [
                            {"path": cls.shared_kf_path, "score": 0.9, "retrievers": ["lexical", "semantic"], "legScores": {"bm25": 3.5, "dense": 0.85}},
                            {"path": cls.alice_priv_path, "score": 0.8, "retrievers": ["lexical"], "legScores": {"bm25": 2.9}},
                        ],
                        "legs": ["lexical", "semantic"],
                    }
                if target.startswith("/v0/note?path="):
                    p = urllib.parse.unquote(target.split("path=", 1)[1])
                    if p in cls.vault:
                        owner, txt, sha = cls.vault[p]
                        return 200, {"path": p, "owner": owner, "content": f'<kf-data source="{p}" notice="syn">\n{txt}\n</kf-data>', "sha256": sha}
                    return 404, None
                if target == "/v0/stats/linkgraph":
                    return 200, {
                        "nodes": [
                            {
                                "id": cls.shared_kf_path,
                                "path": cls.shared_kf_path,
                                "title": "KF Shared Rocket",
                                "type": "note",
                                "folder": "knowledge",
                                "in": 0,
                                "out": 0,
                                "degree": 0,
                                "aliases": [],
                                "relayhall_project": None,
                                "clawboard_project": None,
                                "tombstoned": False,
                                "retracted": False,
                                "wikilinks": [],
                                "wikilinks_truncated": False,
                            },
                        ],
                        "edges": [],
                        "stats": {"node_count": 1},
                    }
                if target == "/v0/stats":
                    return 200, {"notes": {"total": 2}, "vectors": {}, "ingestion": {}}
                return 404, None

            cls.kf_drv = KnowledgeFabricDriver(
                pg_auth, cls.dep, "http://198.51.100.22:8940", str(kf_read),
                IdentityMap([{"account": ALICE_ID, "actor": "alice", "path_prefix": "knowledge/users/alice/"}]),
                base_ids=bases, notes=True, transport=fake_kf_transport,
            )
            cls.kf_drv.index_keeper.refresh_once()

            cls.constructed = runtime_pg.build_native(
                pools=cls.pools,
                deployment=Deployment(cls.dep, ISS, AUD),
                chain=cls.chain,
                public_keys={"k1": cls.assert_key.public_key(), "wk1": cls.write_key.public_key()},
                channel_secret=CHAN_SECRET,
                cas=str(cls.cas_dir),
                categories=["relaybrain:note", "kf:shared", "kf:public", "kf:private", "kf:project", "kf:group", "kf:source"],
                bounds=cls.bounds,
                monitor=cls.monitor,
                capability_mode=True,
                login="relaybrain_native",
                cas_backend=cls.s3_backend,
                enable_mcp=True,
            )
            # Attach custom KF + Qdrant-fixture drivers alongside live PG LexicalDriver + Governor onto Source
            cls.qdrant_drv = QdrantDriver(
                "http://198.51.100.33:6333", "col-u3", None,
                lambda q: [0.1, 0.2] if "rocketship" in q else None,
            )
            cls.constructed.source.drivers = (cls.constructed.source.drivers[0], cls.kf_drv, cls.qdrant_drv)
            cls.constructed.source.notes_driver = cls.kf_drv
            cls.constructed.source.stats_control = pg_auth

            def fake_gov_http(target, body, headers, timeout):
                if target == "/v1/capture/preview":
                    p = "knowledge/shared/governor-written.md"
                    txt = (
                        f"---\ntitle: {json.dumps(body['title'])}\n"
                        f"captured-by: relaybrain/{ALICE_ID}\n"
                        f"owner: {ALICE_ID}\n"
                        f"visibility: shared\n"
                        f"ai-first: true\n"
                        f"authority: agent-derived\n"
                        f"---\n\n{body['content']}\n"
                    )
                    sha = hashlib.sha256(txt.encode()).hexdigest()
                    cls.broker_pending["last"] = (p, txt, sha)
                    return 200, {"preview_id": "prev-u3", "path": p, "rendered": txt, "expires_in_s": 600}
                if target == "/v1/write/commit":
                    p, txt, sha = cls.broker_pending["last"]
                    cls.vault[p] = (None, txt, sha)
                    return 200, {"written": p, "op": "capture", "sha256": sha}
                raise AssertionError(f"unexpected {target}")

            gov_bridge = runtime_pg._GovernorGuardianBridge(
                cls.constructed.source.guardian, cls.pools.checkout, cls.constructed.source.deployment,
                cls.chain, cls.constructed.source.repository,
            )
            cls.gov = gov_mod.Governor(
                pg_auth, gov_bridge, cls.constructed.source, cls.kf_drv,
                {"target": "kf", "credential_file": str(kf_write)}, transport=fake_gov_http,
            )
            cls.constructed.source.governor = cls.gov
            cls.constructed.governor = cls.gov
            from relaybrain.foundation.postgres.native import application  # noqa: PLC0415
            cls.app = application(
                cls.constructed.source, governor=cls.gov, notes_driver=cls.kf_drv,
                stats_control=pg_auth, enable_mcp=True,
            )
        except BaseException:
            cls._cleanup()
            raise

    @classmethod
    def _cleanup(cls):
        if getattr(cls, "constructed", None) is not None:
            try:
                cls.constructed.close()
            except Exception:
                pass
        if getattr(cls, "s3_srv", None) is not None:
            cls.s3_srv.close()
        if getattr(cls, "db", None) is not None:
            cls.db.drop()
        if getattr(cls, "tmp", None) is not None:
            cls.tmp.cleanup()

    @classmethod
    def tearDownClass(cls):
        cls._cleanup()

    @classmethod
    def _refresh_clock(cls):
        now = time.monotonic_ns()
        valid = now + 600_000_000_000
        cls.monitor.update(
            Observation("host-u3", now, valid, 1_000, 10, True),
            Observation("primary-u3", now, valid, 1_000, 10, True),
        )

    @classmethod
    def _apply_snapshot(cls):
        cls.generation += 1
        now = int(time.time())
        payload = {
            "schema_version": 2,
            "iss": ISS,
            "aud": AUD,
            "iat": now,
            "exp": now + 60,
            "generation": cls.generation,
            "complete": True,
            "source_config_version": CFG,
            "actor_ref": "u3-test",
            "accounts": [
                {"id": ALICE_ID, "label": "Alice", "active": True, "assertion_sub": "sub-alice"},
                {"id": BOB_ID, "label": "Bob", "active": True, "assertion_sub": "sub-bob"},
            ],
            "groups": [],
            "projects": [],
            "group_spaces": [],
            "personal_consents": [],
            "shared_writers": [{"scope": "organisation", "accounts": [ALICE_ID]}],
        }
        raw = jwt.encode(payload, cls.lc_key, algorithm="EdDSA", headers={"kid": "k1", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
        adm = lifecycle.Admission(60, 10, 1, 1, 1, 121)
        with cls.db.login("relaybrain_lifecycle") as lc_conn:
            with CapabilityLifecycleConsumer(lc_conn, cls.dep, {"k1": cls.lc_key.public_key()}, ISS, AUD, CFG, adm) as c:
                res = c.receive(raw)
                assert res.get("generation") == cls.generation, res

    def _read_jwt(self, sub="sub-alice"):
        now = int(time.time())
        return jwt.encode(
            {"iss": ISS, "aud": AUD, "sub": sub, "jti": secrets.token_hex(8), "act": "relayhall-core",
             "grp": [], "iat": now, "nbf": now - 10, "exp": now + 30},
            self.assert_key, algorithm="EdDSA", headers={"kid": "k1", "typ": "rh-knowledge-assertion+jwt"},
        )

    def _write_jwt(self, op, sub="sub-alice"):
        now = int(time.time())
        return jwt.encode(
            {"iss": ISS, "aud": AUD, "sub": sub, "jti": secrets.token_hex(8), "act": "relayhall-core",
             "grp": [], "op": op, "via": "d2", "iat": now, "nbf": now - 10, "exp": now + 30},
            self.write_key, algorithm="EdDSA", headers={"kid": "wk1", "typ": "rh-knowledge-write-assertion+jwt"},
        )

    def test_01_livez_and_healthz_s3_rule_rd_gate(self):
        self._refresh_clock()
        hdrs = {"authorization": f"Bearer {CHAN_SECRET}"}
        with TestClient(self.app) as client:
            # /livez unauthenticated succeeds synchronously
            lz = client.get("/livez")
            self.assertEqual((lz.status_code, lz.json()["live"]), (200, True))
            # /healthz requires bearer auth & passes when S3 Rule R-d clean
            self.assertEqual(client.get("/healthz").status_code, 401)
            self.assertEqual((client.get("/healthz", headers=hdrs).status_code, client.get("/healthz", headers=hdrs).json()), (200, {"ready": True}))

            # Flipping S3 bucket to Suspended versioning triggers /healthz 503 {"reason": "cas"}!
            self.s3_srv.versioning_status = "Suspended"
            try:
                bad = client.get("/healthz", headers=hdrs)
                self.assertEqual((bad.status_code, bad.json()), (503, {"ready": False, "reason": "cas"}))
            finally:
                self.s3_srv.versioning_status = None
            self.assertEqual(client.get("/healthz", headers=hdrs).status_code, 200)

    def test_02_unified_multi_driver_search_explain_get_owner_only_notes_stats_write_mcp(self):
        self._refresh_clock()
        hdrs = {"authorization": f"Bearer {CHAN_SECRET}"}
        flt = {"version": 2, "kinds": ["docs"]}

        # Patch QdrantDriver search endpoint to return a ref pointing to our native PG note without calling external network
        with patch.object(self.qdrant_drv, "query", return_value=[self.native_ref]):
            with TestClient(self.app) as client:
                # 1. Alice sees BOTH native PG note (from S3 CAS) AND KF shared + alice private note
                r_alice = client.post("/knowledge/search", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._read_jwt("sub-alice"), "q": "rocketship", "filter": flt, "limit": 10,
                })
                self.assertEqual(r_alice.status_code, 200, r_alice.text)
                alice_refs = {item["ref"] for item in r_alice.json()["results"]}
                self.assertIn(self.native_ref, alice_refs)
                self.assertIn("kf:" + self.shared_kf_path, alice_refs)
                self.assertIn("kf:" + self.alice_priv_path, alice_refs)

                # 2. Bob sees native PG shared & KF shared, NEVER alice's owner_only kf note!
                r_bob = client.post("/knowledge/search", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._read_jwt("sub-bob"), "q": "rocketship", "filter": flt, "limit": 10,
                })
                self.assertEqual(r_bob.status_code, 200, r_bob.text)
                bob_refs = {item["ref"] for item in r_bob.json()["results"]}
                self.assertIn(self.native_ref, bob_refs)
                self.assertIn("kf:" + self.shared_kf_path, bob_refs)
                self.assertNotIn("kf:" + self.alice_priv_path, bob_refs)

                # 3. /knowledge/explain carries explanation provenance across cited-CAS + external-store
                exp_r = client.post("/knowledge/explain", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._read_jwt("sub-alice"), "q": "rocketship", "filter": flt, "limit": 10,
                })
                self.assertEqual(exp_r.status_code, 200, exp_r.text)
                self.assertEqual(exp_r.json()["explanation"]["provenance"], "cited-CAS-revision+external-store")

                # 4. /knowledge/get on native PG (served from S3!) AND kf: external note, plus Bob refused on Alice private kf:
                g_nat = client.post("/knowledge/get", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._read_jwt("sub-bob"), "ref": self.native_ref,
                    "compartment_id": self.shared_cid, "limitBytes": 200, "filter": flt,
                })
                self.assertEqual(g_nat.status_code, 200)
                self.assertEqual(g_nat.json()["status"], "content")
                g_kf_priv_bob = client.post("/knowledge/get", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._read_jwt("sub-bob"), "ref": "kf:" + self.alice_priv_path,
                    "compartment_id": self.alice_cid, "limitBytes": 200, "filter": flt,
                })
                self.assertEqual((g_kf_priv_bob.status_code, g_kf_priv_bob.json()["status"]), (200, "refused"))

                # 5. Notes door (/knowledge/notes/list) & Stats door (estate + own)
                n_list = client.post("/knowledge/notes/list", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._read_jwt("sub-alice"), "filter": flt,
                })
                self.assertEqual(n_list.status_code, 200, n_list.text)
                self.assertEqual(n_list.json()["status"], "list", n_list.text)

                st_est = client.post("/knowledge/stats", headers=hdrs, json={"protocol_version": 2, "audience": "estate"})
                self.assertEqual(st_est.status_code, 200, st_est.text)
                self.assertEqual(st_est.json()["audience"], "estate")
                st_own = client.post("/knowledge/stats", headers=hdrs, json={
                    "protocol_version": 2, "audience": "own", "assertion": self._read_jwt("sub-alice"), "filter": flt,
                })
                self.assertEqual(st_own.status_code, 200, st_own.text)
                self.assertEqual(st_own.json()["audience"], "own")

                # 6. Governor write routes (propose -> preview -> commit) on same unified app
                w1 = client.post("/knowledge/write/propose", headers=hdrs, json={
                    "protocol_version": 1, "assertion": self._write_jwt("propose"), "title": "A3 Gov",
                    "content": "Written via unified app", "note_type": "note", "tags": [],
                    "target": {"kind": "shared"}, "expected_revision": "absent",
                })
                self.assertEqual(w1.status_code, 200, w1.text)
                pid = w1.json()["proposal_id"]
                w2 = client.post("/knowledge/write/preview", headers=hdrs, json={
                    "protocol_version": 1, "assertion": self._write_jwt("preview"), "proposal_id": pid,
                })
                self.assertEqual(w2.status_code, 200, w2.text)
                w3 = client.post("/knowledge/write/commit", headers=hdrs, json={
                    "protocol_version": 1, "assertion": self._write_jwt("commit"), "proposal_id": pid,
                    "preview_digest": w2.json()["preview_digest"], "expected_revision": "absent",
                })
                self.assertEqual((w3.status_code, w3.json()["status"]), (200, "committed"))

                # 7. Conditional /mcp mount reachable cleanly when enable_mcp=True
                mcp_res = client.post("/mcp/", headers={**hdrs, "accept": "application/json, text/event-stream"}, json={
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
                })
                self.assertIn(mcp_res.status_code, (200, 202), mcp_res.text)

        # 8. FinalAccess defense-in-depth rejects ExternalCandidateHead(owner_only=True) in non-owned readable compartment
        ext_owner_only = fa.ExternalCandidateHead(
            reference="kf:knowledge/shared/owner-only-leak.md",
            compartment=self.shared_cid,
            content_hash=hashlib.sha256(b"owner-only").hexdigest(),
            total_bytes=10,
            title="OwnerOnly",
            label="shared",
            kind="docs",
            category="kf:shared",
            owner_only=True,
        )
        prep_owner_only = fa.Prepared(
            "content",
            (ext_owner_only.to_head(),),
            b'{"status":"content"}',
            offset=0,
            window=b"owner-only",
            external_heads=(ext_owner_only,),
        )
        att_bob = fa.Attempt.new(
            request_hash="1" * 64,
            tool="get",
            assertion_hash="2" * 64,
            claims=VerifiedClaims(ISS, AUD, "sub-bob", ()),
            verified=("sub-bob", None, ISS, AUD, "relayhall-core"),
        )
        with self.pools.checkout() as fconn:
            with self.assertRaises(fa.AuditedDenied) as fa_err:
                fa.finalize(
                    fconn,
                    Deployment(self.dep, ISS, AUD),
                    self.chain,
                    att_bob,
                    prep_owner_only,
                    assertion_current=lambda: True,
                    repository=self.constructed.source.repository,
                )
        self.assertEqual(fa_err.exception.args[0], "content_refused")

        # 9. Source._hydrate_external independently rejects external item with owner_only=True in non-owned readable compartment
        bob_scope = self.constructed.source.prefilter(SimpleNamespace(admitted=SimpleNamespace(claims=VerifiedClaims(ISS, AUD, "sub-bob", ()))))
        leak_bytes = b"owner-only-leak"
        leak_store = SimpleNamespace(
            deadline_seconds=1.0,
            hydrate=lambda _ref, _sc, _dl: {
                "compartment": self.shared_cid,
                "sha256": hashlib.sha256(leak_bytes).hexdigest(),
                "title": "Leak",
                "kind": "docs",
                "category": "kf:shared",
                "label": "shared",
                "owner_only": True,
                "data": leak_bytes,
            },
        )
        with self.assertRaises(ContentRefused):
            self.constructed.source._hydrate_external(
                leak_store, "kf:knowledge/shared/owner-only-leak.md", flt, bob_scope
            )

        # Verify RBACCESS3 decision ledger rows exist in live PG16 for explain + get + request(notes/stats)
        with self.db.connect() as su:
            tools = {r[0] for r in su.execute("SELECT DISTINCT tool FROM rb_access.decisions WHERE deployment_id=%s", (self.dep,)).fetchall()}
            self.assertTrue({"search", "explain", "get", "request"} <= tools, tools)

    def test_03_live_erasure_with_s3_cas_backend_rule_rd(self):
        # Use standalone Eraser DB deployment via erasure_fixture + live PG16 roles
        with self.db.connect(autocommit=True) as su:
            corpus = ef.Corpus(su, str(self.cas_dir), 77)
            comp = corpus.compartment()
            secret_bytes = b"erasure s3 target secret payload"
            ref = "secret/s3-rd-test"
            corpus.publish(ref, comp, secret_bytes.decode("utf-8"))
            corpus.tombstone(ref)
            d = hashlib.sha256(secret_bytes).hexdigest()
            self.s3_backend.put(d, secret_bytes)
            self.assertTrue(self.s3_backend.exists(d))

        with self.db.login("relaybrain_erasure", autocommit=True) as e_conn, \
             pg_live.login_retry(lambda: self.db.login("relaybrain_migration_owner", autocommit=True)) as o_conn:
            eraser = erasure.Eraser(e_conn, o_conn, None, {"backup_retention_days": 14, "wal_archive_retention_days": None}, cas_backend=self.s3_backend)
            # Suspended bucket MUST be refused before touching anything
            self.s3_srv.versioning_status = "Suspended"
            try:
                req_id, _ = eraser.open(corpus.deployment, ref)
                with self.assertRaises(erasure.ErasureRefused):
                    eraser.run(corpus.deployment, req_id)
                self.assertEqual(eraser.state(corpus.deployment, req_id)["steps"], [])
                self.assertTrue(self.s3_backend.exists(d))
            finally:
                self.s3_srv.versioning_status = None

            # Delete marker retention MUST fail ListObjectVersions == 0 check during step 'cas'
            self.s3_srv.retain_delete_marker = True
            try:
                with self.assertRaises(erasure.ErasureRefused):
                    eraser.run(corpus.deployment, req_id)
                # Ensure 'cas' step did NOT mark closed
                self.assertFalse(eraser.state(corpus.deployment, req_id)["closed"])
            finally:
                self.s3_srv.retain_delete_marker = False
                # Clear stale delete markers in mock store to simulate compliant S3 bucket
                key = self.s3_backend._object_key(d)
                with self.s3_srv.lock:
                    entries = self.s3_srv.objects.get(key, [])
                    self.s3_srv.objects[key] = [e for e in entries if not e[2]]
                    if not self.s3_srv.objects[key]:
                        self.s3_srv.objects.pop(key, None)

            # Resuming cleanly finishes with closed receipt & 0 versions/markers on S3
            receipt = eraser.run(corpus.deployment, req_id)
            self.assertIsInstance(receipt, dict)
            self.assertTrue(eraser.state(corpus.deployment, req_id)["closed"])
            self.assertFalse(self.s3_backend.exists(d))

    def test_04_k8s_remote_pg_clock_provider_live_pg16(self):
        provider = K8sRemotePgClockProvider("k8s-pod-test", container="0" * 64, require_ssl=False)
        with self.db.login("relaybrain_native", autocommit=False) as conn:
            host_obs, pri_obs = provider.sample("0" * 64, "1" * 64, "127.0.0.1", provider.pinned_postmaster or "p0", conn)
            self.assertTrue(host_obs.synchronized)
            self.assertTrue(pri_obs.synchronized)
            self.assertEqual(conn.info.transaction_status.name, "IDLE")

    def test_05_build_native_unified_wiring_and_role_separation_and_kf_neighbourhood(self):
        """B1 + B2 regressions: build_native() direct wiring (drivers_config+kf_config+governor_config), RB-11 role separation, and kf: /knowledge/notes/neighbourhood."""
        from relaybrain.foundation.postgres import access_encoding as enc
        p_start = "knowledge/shared/a3-start.md"
        p_target = "knowledge/shared/a3-target.md"
        p_priv = "knowledge/users/alice/alice-priv.md"
        b_start = "---\ntitle: \"Start Note\"\n---\n\nSee [[a3-target]] and [[alice-priv]].\n"
        b_target = "---\ntitle: \"Target Note\"\n---\n\nLinked target body.\n"
        b_priv = "---\ntitle: \"Alice Private Note\"\n---\n\nPrivate body.\n"
        self.vault[p_start] = (None, b_start, hashlib.sha256(b_start.encode()).hexdigest())
        self.vault[p_target] = (None, b_target, hashlib.sha256(b_target.encode()).hexdigest())
        self.vault[p_priv] = ("alice", b_priv, hashlib.sha256(b_priv.encode()).hexdigest())
        outer = self
        class _KfHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self_h):
                parsed = urllib.parse.urlparse(self_h.path)
                qs = urllib.parse.parse_qs(parsed.query)
                if parsed.path == "/v0/stats/linkgraph":
                    nodes = [
                        {"id": p_start, "path": p_start, "title": "Start Note", "type": "note", "folder": "knowledge", "in": 0, "out": 2, "degree": 2, "aliases": [], "relayhall_project": None, "clawboard_project": None, "tombstoned": False, "retracted": False, "wikilinks": ["a3-target", "alice-priv"], "wikilinks_truncated": False},
                        {"id": p_target, "path": p_target, "title": "Target Note", "type": "note", "folder": "knowledge", "in": 1, "out": 0, "degree": 1, "aliases": [], "relayhall_project": None, "clawboard_project": None, "tombstoned": False, "retracted": False, "wikilinks": [], "wikilinks_truncated": False},
                        {"id": p_priv, "path": p_priv, "title": "Alice Private Note", "type": "note", "folder": "knowledge", "in": 1, "out": 0, "degree": 1, "aliases": [], "relayhall_project": None, "clawboard_project": None, "tombstoned": False, "retracted": False, "wikilinks": [], "wikilinks_truncated": False},
                    ]
                    edges = [
                        {"source": p_start, "target": p_target, "raw": "a3-target"},
                        {"source": p_start, "target": p_priv, "raw": "alice-priv"},
                    ]
                    payload = json.dumps({"nodes": nodes, "edges": edges, "stats": {"node_count": 3}}).encode()
                elif parsed.path == "/v0/note":
                    np = (qs.get("path") or [""])[0]
                    if np not in outer.vault:
                        self_h.send_response(404); self_h.end_headers(); return
                    owner, txt, sha = outer.vault[np]
                    payload = json.dumps({"path": np, "owner": owner, "content": f'<kf-data source="{np}" notice="syn">\n{txt}\n</kf-data>', "sha256": sha}).encode()
                elif parsed.path == "/v0/stats":
                    payload = json.dumps({"notes": {"total": 3}, "vectors": {}, "ingestion": {}}).encode()
                else:
                    self_h.send_response(404); self_h.end_headers(); return
                self_h.send_response(200); self_h.send_header("Content-Type", "application/json"); self_h.send_header("Content-Length", str(len(payload))); self_h.end_headers(); self_h.wfile.write(payload)
            def do_POST(self_h):
                self_h.send_response(404); self_h.end_headers()
            def log_message(self_h, *args): pass
        kf_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _KfHandler)
        kf_thr = threading.Thread(target=kf_srv.serve_forever, daemon=True); kf_thr.start()
        self.addCleanup(lambda: (kf_srv.shutdown(), kf_srv.server_close(), kf_thr.join(2.0)))
        kf_read = Path(self.tmp.name) / "kf-b1.cred"; kf_read.write_text("kf-r\n"); kf_read.chmod(0o600)
        kf_write = Path(self.tmp.name) / "kf-b1-w.cred"; kf_write.write_text("kf-w\n"); kf_write.chmod(0o600)
        kf_cfg = {
            "broker_url": f"http://127.0.0.1:{kf_srv.server_address[1]}",
            "credential_file": str(kf_read),
            "notes": True,
            "identity_map": [{"account": ALICE_ID, "actor": "alice", "path_prefix": "knowledge/users/alice/"}],
        }
        b1_mon = DisciplineMonitor(self.bounds, "host-b1", "primary-b1")
        now = time.monotonic_ns(); b1_mon.update(Observation("host-b1", now, now + 600_000_000_000, 1000, 10, True), Observation("primary-b1", now, now + 600_000_000_000, 1000, 10, True))
        with self.assertRaisesRegex(ValueError, "governor requires distinct"):
            runtime_pg.build_native(
                pools=runtime_pg.Pools(self.db.login_conninfo("relaybrain_native"), self.db.login_conninfo("relaybrain_channel"), Resources()),
                deployment=Deployment(self.dep, ISS, AUD), chain=self.chain,
                public_keys={"k1": self.assert_key.public_key(), "wk1": self.write_key.public_key()},
                channel_secret=CHAN_SECRET, cas=None, categories=["relaybrain:note"], bounds=self.bounds, monitor=b1_mon,
                capability_mode=True, login="relaybrain_native", cas_backend=self.s3_backend,
                drivers_config=[{"type": "lexical"}, {"type": "kf"}], kf_config=kf_cfg,
                governor_config={"target": "kf", "credential_file": str(kf_write)},
            )
        b1_pools = runtime_pg.Pools(self.db.login_conninfo("relaybrain_native"), self.db.login_conninfo("relaybrain_channel"), Resources())
        built = runtime_pg.build_native(
            pools=b1_pools,
            deployment=Deployment(self.dep, ISS, AUD),
            chain=self.chain,
            public_keys={"k1": self.assert_key.public_key(), "wk1": self.write_key.public_key()},
            channel_secret=CHAN_SECRET, cas=None, categories=["relaybrain:note"], bounds=self.bounds, monitor=b1_mon,
            capability_mode=True, login="relaybrain_native", cas_backend=self.s3_backend,
            drivers_config=[{"type": "lexical"}, {"type": "kf"}], kf_config=kf_cfg,
            governor_config={"target": "kf", "credential_file": str(kf_write)},
            governor_conninfo=self.db.login_conninfo("relaybrain_governor"),
            enable_mcp=True,
        )
        self.addCleanup(built.close)
        kf_drv = next(d for d in built.source.drivers if isinstance(d, KnowledgeFabricDriver))
        kf_drv.index_keeper.refresh_once()
        self.assertEqual(kf_drv.deployment, self.dep)
        self.assertIsNotNone(kf_drv._lookup("personal", ALICE_ID))
        hdrs = {"Authorization": f"Bearer {CHAN_SECRET}"}
        flt = {"version": 2, "kinds": ["docs"]}
        with TestClient(built.app) as client:
            # B2: /knowledge/notes/neighbourhood on kf: start ref with depth=1 + kf cursor + owner_only isolation for Bob
            nb_alice = client.post("/knowledge/notes/neighbourhood", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._read_jwt("sub-alice"),
                "ref": "kf:" + p_start, "compartment_id": kf_drv.base_ids["shared"],
                "filter": flt, "depth": 1,
            })
            self.assertEqual(nb_alice.status_code, 200, nb_alice.text)
            body_a = nb_alice.json()
            self.assertEqual(body_a["status"], "neighbourhood", body_a)
            self.assertEqual({n["ref"] for n in body_a["nodes"]}, {"kf:" + p_target, "kf:" + p_priv})
            nb_paged = client.post("/knowledge/notes/neighbourhood", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._read_jwt("sub-alice"),
                "ref": "kf:" + p_start, "compartment_id": kf_drv.base_ids["shared"],
                "filter": flt, "depth": 1, "after": "1:kf:knowledge/shared/a3-start-0.md",
            })
            self.assertEqual(nb_paged.status_code, 200, nb_paged.text)
            self.assertEqual(nb_paged.json()["status"], "neighbourhood")
            nb_bob = client.post("/knowledge/notes/neighbourhood", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._read_jwt("sub-bob"),
                "ref": "kf:" + p_start, "compartment_id": kf_drv.base_ids["shared"],
                "filter": flt, "depth": 1,
            })
            self.assertEqual(nb_bob.status_code, 200, nb_bob.text)
            self.assertEqual({n["ref"] for n in nb_bob.json()["nodes"]}, {"kf:" + p_target})
            # B2: stats_door binds exact wire payload digest into rb_access.decisions
            st_resp = client.post("/knowledge/stats", headers=hdrs, json={"protocol_version": 2, "audience": "estate"})
            self.assertEqual(st_resp.status_code, 200, st_resp.text)
            raw_st = st_resp.content
            with self.db.connect() as su:
                dec = su.execute(
                    "SELECT result_fingerprint, response_sha256, response_length FROM rb_access.decisions "
                    "WHERE deployment_id=%s ORDER BY sequence DESC LIMIT 1",
                    (self.dep,),
                ).fetchone()
                self.assertEqual(dec[0], enc.result_fingerprint("door", (), raw_st))
                self.assertEqual(dec[1], hashlib.sha256(raw_st).hexdigest())
                self.assertEqual(dec[2], len(raw_st))
            # R2-1: committed_body is captured & returned on the SAME worker thread, served verbatim, and fails closed 503 if None
            from relaybrain.foundation.postgres.native import _StatsGuardianBridge
            seen_tids = []
            orig_take = _StatsGuardianBridge.take_last_committed
            def _spy_take(bridge_self):
                seen_tids.append((threading.get_ident(), getattr(bridge_self._local, "last_committed_body", None)))
                return orig_take(bridge_self)
            loop_tid = threading.get_ident()
            with patch.object(_StatsGuardianBridge, "take_last_committed", _spy_take):
                st_tid = client.post("/knowledge/stats", headers=hdrs, json={"protocol_version": 2, "audience": "estate"})
                self.assertEqual(st_tid.status_code, 200)
                self.assertEqual(len(seen_tids), 1)
                self.assertNotEqual(seen_tids[0][0], loop_tid)
                self.assertEqual(seen_tids[0][1], st_tid.content)
            with patch.object(_StatsGuardianBridge, "take_last_committed", return_value=b'{"audited_wire":true}'):
                st_exact = client.post("/knowledge/stats", headers=hdrs, json={"protocol_version": 2, "audience": "estate"})
                self.assertEqual(st_exact.status_code, 200)
                self.assertEqual(st_exact.content, b'{"audited_wire":true}')
            with patch.object(_StatsGuardianBridge, "take_last_committed", return_value=None):
                st_unbound = client.post("/knowledge/stats", headers=hdrs, json={"protocol_version": 2, "audience": "estate"})
                self.assertEqual(st_unbound.status_code, 503)
            # B2: clock invalidation returns 503 on /knowledge/stats, /knowledge/write/*, and /knowledge/document/status
            b1_mon.invalidate()
            try:
                self.assertEqual(client.post("/knowledge/stats", headers=hdrs, json={"protocol_version": 2, "audience": "estate"}).status_code, 503)
                self.assertEqual(client.post("/knowledge/write/propose", headers=hdrs, json={"protocol_version": 1}).status_code, 503)
                self.assertEqual(client.post("/knowledge/document/status", headers=hdrs, json={"ref": "doc/0"}).status_code, 503)
            finally:
                n2 = time.monotonic_ns()
                b1_mon.update(Observation("host-b1", n2, n2 + 600_000_000_000, 1000, 10, True), Observation("primary-b1", n2, n2 + 600_000_000_000, 1000, 10, True))
            # B2: denied deployment blocks /knowledge/stats estate with 503 and commits 0 allow rows
            with self.db.connect() as su:
                before_cnt = su.execute("SELECT count(*) FROM rb_access.decisions WHERE deployment_id=%s", (self.dep,)).fetchone()[0]
                su.execute("UPDATE rb_authority.deployments SET denied=true WHERE id=%s", (self.dep,))
            try:
                self.assertEqual(client.post("/knowledge/stats", headers=hdrs, json={"protocol_version": 2, "audience": "estate"}).status_code, 503)
                with self.db.connect() as su:
                    after_cnt = su.execute("SELECT count(*) FROM rb_access.decisions WHERE deployment_id=%s", (self.dep,)).fetchone()[0]
                    self.assertEqual(before_cnt, after_cnt)
            finally:
                with self.db.connect() as su:
                    su.execute("UPDATE rb_authority.deployments SET denied=false WHERE id=%s", (self.dep,))

    def test_06_erasure_cli_main_with_s3_config(self):
        """B4 regression: erasure.main() accepts s3 in JSON config, checks Rule R-d, and executes physical S3 deletion."""
        with self.db.connect(autocommit=True) as su:
            corpus = ef.Corpus(su, str(self.cas_dir), 88)
            comp = corpus.compartment()
            payload = b"cli-erasure-s3-secret"
            ref = "secret/s3-cli-main"
            corpus.publish(ref, comp, payload.decode("utf-8"))
            corpus.tombstone(ref)
            d = hashlib.sha256(payload).hexdigest()
            self.s3_backend.put(d, payload)
        ak = Path(self.tmp.name) / "s3_cli_ak"; ak.write_text("AKIACLI\n"); ak.chmod(0o600)
        sk = Path(self.tmp.name) / "s3_cli_sk"; sk.write_text("CLISECRET\n"); sk.chmod(0o600)
        epw = Path(self.tmp.name) / "erasure.pw"; epw.write_text(self.db.passwords["relaybrain_erasure"]); epw.chmod(0o600)
        opw = Path(self.tmp.name) / "owner.pw"; opw.write_text(self.db.passwords["relaybrain_migration_owner"]); opw.chmod(0o600)
        order_dir = Path(self.tmp.name) / "orders"; order_dir.mkdir()
        key_priv = Ed25519PrivateKey.generate()
        pub_pem = Path(self.tmp.name) / "erase_pub.pem"
        pub_pem.write_bytes(key_priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        pub_pem.chmod(0o644)
        from relaybrain import security
        req_id = str(uuid.uuid4())
        iat = int(time.time())
        rsh = hashlib.sha256(ref.encode("utf-8")).hexdigest()
        order_jwt = jwt.encode(
            {
                "iss": ISS, "act": "relayhall-core", "aud": AUD, "rid": req_id, "src": AUD, "rsh": rsh,
                "iat": iat, "nbf": iat - 10, "exp": iat + security.ORDER_LIFETIME_SECONDS, "jti": secrets.token_hex(12),
            },
            key_priv, algorithm="EdDSA", headers={"kid": "ok1", "typ": security.ERASURE_ORDER_TYP},
        )
        order_path = order_dir / f"{req_id}.json"
        order_path.write_text(json.dumps({"signed_order": order_jwt})); order_path.chmod(0o600)
        guardian_path = Path(self.tmp.name) / "guardian-s3.json"
        guardian_path.write_text(json.dumps({
            "schema_version": 1,
            "deployment": {"id": corpus.deployment, "issuer": ISS, "audience": AUD},
            "public_key_files": {"ok1": str(pub_pem)},
        }))
        guardian_path.chmod(0o600)
        _pg = pg_live.psycopg_module()
        e_ci = _pg.conninfo.make_conninfo(**{k: v for k, v in _pg.conninfo.conninfo_to_dict(self.db.login_conninfo("relaybrain_erasure")).items() if k != "password"})
        o_ci = _pg.conninfo.make_conninfo(**{k: v for k, v in _pg.conninfo.conninfo_to_dict(self.db.login_conninfo("relaybrain_migration_owner")).items() if k != "password"})
        cfg_path = Path(self.tmp.name) / "erasure-s3.json"
        cfg_path.write_text(json.dumps({
            "deployment": corpus.deployment,
            "order_dir": str(order_dir),
            "issuer": ISS, "audience": AUD,
            "public_key_files": {"ok1": str(pub_pem)},
            "guardian_config": str(guardian_path),
            "erasure_conninfo": e_ci,
            "erasure_password_file": str(epw),
            "owner_conninfo": o_ci,
            "owner_password_file": str(opw),
            "backup_retention_days": 14, "wal_archive_retention_days": None,
            "s3": {"endpoint": self.s3_srv.endpoint, "bucket": "rb-u3", "prefix": "unit", "region": "us-east-1", "access_id_file": str(ak), "secret_access_file": str(sk)},
        }))
        cfg_path.chmod(0o600)
        rc = erasure.main(["run", "--config", str(cfg_path), "--order", req_id])
        self.assertEqual(rc, 0)
        self.assertFalse(self.s3_backend.exists(d))


    def test_07_mm8_kf_attachment_parity_and_isolation(self):
        """MM-8 PG-native parity: build_native attachment wiring, search original ref, >16 MiB get, E4 pause, SHA mismatch, and _owns isolation."""
        import base64
        from relaybrain.drivers.fabric import ATTACHMENT_CATEGORY, attachment_ref

        att_id = "att_aaaaaaaaaaaaaaaaaaaaaaaaaa"
        drv_id = "drv_bbbbbbbbbbbbbbbbbbbbbbbbbb"
        priv_att_id = "att_cccccccccccccccccccccccccc"
        priv_drv_id = "drv_dddddddddddddddddddddddddd"
        big_bytes = b"RIFF" + (b"A" * (16 * 1024 * 1024 + 256))  # > 16 MiB max_document, <= 64 MiB ATTACHMENT_MAX_BYTES
        big_sha = hashlib.sha256(big_bytes).hexdigest()
        drv_bytes = b"Transcript mentioning storage quota and invoice 4711."
        drv_sha = hashlib.sha256(drv_bytes).hexdigest()
        priv_bytes = b"Alice private audio attachment payload"
        priv_sha = hashlib.sha256(priv_bytes).hexdigest()
        priv_drv_bytes = b"Alice private invoice transcript quota"
        priv_drv_sha = hashlib.sha256(priv_drv_bytes).hexdigest()
        shared_note_path = "knowledge/shared/big-note-limit.md"
        shared_note_body = "---\ntitle: Big Note\n---\n\n" + ("X" * 80)
        shared_note_sha = hashlib.sha256(shared_note_body.encode()).hexdigest()

        state = {
            "paused_att": False,
            "header_sha_override": None,
            "records": {
                att_id: {
                    "scope_dir": "knowledge/shared/wrap-ups",
                    "raw": big_bytes,
                    "record": {
                        "record-id": att_id,
                        "record-role": "original",
                        "content-sha256": f"sha256:{big_sha}",
                        "media-type": "audio/wav",
                        "compartment": "comp_shared",
                        "original-filename": f'<kf-data source="knowledge/shared/wrap-ups/{att_id}" notice="untrusted">\nstandup.wav\n</kf-data>',
                    },
                },
                drv_id: {
                    "scope_dir": "knowledge/shared/wrap-ups",
                    "raw": drv_bytes,
                    "record": {
                        "record-id": drv_id,
                        "record-role": "derived",
                        "content-sha256": f"sha256:{drv_sha}",
                        "media-type": "text/markdown; charset=utf-8",
                        "compartment": "comp_shared",
                        "derived-from-record": att_id,
                        "derived-from": f"sha256:{big_sha}",
                        "original-filename": f'<kf-data source="knowledge/shared/wrap-ups/{drv_id}" notice="untrusted">\nstandup.wav\n</kf-data>',
                    },
                },
                priv_att_id: {
                    "scope_dir": "knowledge/users/alice",
                    "raw": priv_bytes,
                    "record": {
                        "record-id": priv_att_id,
                        "record-role": "original",
                        "content-sha256": f"sha256:{priv_sha}",
                        "media-type": "audio/wav",
                        "compartment": "comp_alice",
                        "original-filename": "alice-secret.wav",
                    },
                },
                priv_drv_id: {
                    "scope_dir": "knowledge/users/alice",
                    "raw": priv_drv_bytes,
                    "record": {
                        "record-id": priv_drv_id,
                        "record-role": "derived",
                        "content-sha256": f"sha256:{priv_drv_sha}",
                        "media-type": "text/markdown; charset=utf-8",
                        "compartment": "comp_alice",
                        "derived-from-record": priv_att_id,
                        "derived-from": f"sha256:{priv_sha}",
                        "original-filename": "alice-secret.wav",
                    },
                },
            },
        }

        class _KfAttHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self_h):
                parsed = urllib.parse.urlparse(self_h.path)
                if parsed.path == "/v0/note":
                    qs = urllib.parse.parse_qs(parsed.query)
                    np = (qs.get("path") or [""])[0]
                    if np == shared_note_path:
                        payload = json.dumps({
                            "path": np, "owner": None,
                            "content": f'<kf-data source="{np}" notice="syn">\n{shared_note_body}\n</kf-data>',
                            "sha256": shared_note_sha,
                        }).encode()
                        self_h.send_response(200); self_h.send_header("Content-Type", "application/json")
                        self_h.send_header("Content-Length", str(len(payload))); self_h.end_headers(); self_h.wfile.write(payload)
                        return
                if parsed.path.startswith("/v1/attachment/"):
                    rest = parsed.path[len("/v1/attachment/"):]
                    if rest.endswith("/meta"):
                        rid = rest[:-5]
                        ent = state["records"].get(rid)
                        if ent is None:
                            self_h.send_response(404); self_h.end_headers(); return
                        paused = state["paused_att"] if rid == att_id else False
                        payload = json.dumps({
                            "record_id": rid,
                            "scope_dir": ent["scope_dir"],
                            "record": ent["record"],
                            "state": {"paused": paused},
                        }).encode()
                        self_h.send_response(200); self_h.send_header("Content-Type", "application/json")
                        self_h.send_header("Content-Length", str(len(payload))); self_h.end_headers(); self_h.wfile.write(payload)
                        return
                    rid = rest
                    ent = state["records"].get(rid)
                    if ent is None:
                        self_h.send_response(404); self_h.end_headers(); return
                    raw = ent["raw"]
                    sha_hdr = state["header_sha_override"] if (rid == att_id and state["header_sha_override"]) else hashlib.sha256(raw).hexdigest()
                    self_h.send_response(200)
                    self_h.send_header("Content-Type", "application/octet-stream")
                    self_h.send_header("X-KF-Content-SHA256", sha_hdr)
                    self_h.send_header("Content-Length", str(len(raw)))
                    self_h.end_headers()
                    self_h.wfile.write(raw)
                    return
                self_h.send_response(404); self_h.end_headers()

            def do_POST(self_h):
                parsed = urllib.parse.urlparse(self_h.path)
                ln = int(self_h.headers.get("Content-Length", "0") or "0")
                _ = self_h.rfile.read(ln) if ln else b""
                if parsed.path == "/v0/search":
                    payload = json.dumps({"results": [], "legs": ["lexical"]}).encode()
                elif parsed.path == "/v1/attachment/search":
                    # Deliberately return Alice private hit too; PG Source must isolate Bob!
                    payload = json.dumps({
                        "results": [
                            {"record_id": drv_id, "original_id": att_id, "record_role": "derived", "scope_dir": "knowledge/shared/wrap-ups", "score": 1.5},
                            {"record_id": priv_drv_id, "original_id": priv_att_id, "record_role": "derived", "scope_dir": "knowledge/users/alice", "score": 9.0},
                        ],
                        "provenance": "kf-broker v0.7",
                    }).encode()
                else:
                    self_h.send_response(404); self_h.end_headers(); return
                self_h.send_response(200); self_h.send_header("Content-Type", "application/json")
                self_h.send_header("Content-Length", str(len(payload))); self_h.end_headers(); self_h.wfile.write(payload)

            def log_message(self_h, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _KfAttHandler)
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), thr.join(2.0)))
        kf_cfg = {
            "broker_url": f"http://127.0.0.1:{srv.server_address[1]}",
            "credential_file": str(self.kf_read),
            "identity_map": [{"account": ALICE_ID, "actor": "alice", "path_prefix": "knowledge/users/alice/"}],
        }
        mon = DisciplineMonitor(self.bounds, "host-mm8", "primary-mm8")
        now = time.monotonic_ns()
        mon.update(Observation("host-mm8", now, now + 600_000_000_000, 1000, 10, True),
                   Observation("primary-mm8", now, now + 600_000_000_000, 1000, 10, True))

        # 1. Omitting kf:attachment leaves attachments_enabled=False; explicit attachments_enabled=True without category refuses.
        b_off = runtime_pg.build_native(
            pools=runtime_pg.Pools(self.db.login_conninfo("relaybrain_native"), self.db.login_conninfo("relaybrain_channel"), Resources()),
            deployment=Deployment(self.dep, ISS, AUD), chain=self.chain,
            public_keys={"k1": self.assert_key.public_key()}, channel_secret=CHAN_SECRET,
            cas=None, categories=["relaybrain:note"], bounds=self.bounds, monitor=mon,
            capability_mode=True, login="relaybrain_native", cas_backend=self.s3_backend,
            drivers_config=[{"type": "kf"}], kf_config=kf_cfg,
        )
        self.addCleanup(b_off.close)
        drv_off = next(d for d in b_off.source.drivers if isinstance(d, KnowledgeFabricDriver))
        self.assertFalse(drv_off.attachments_enabled)

        with self.assertRaisesRegex(ValueError, "kf:attachment"):
            runtime_pg.build_native(
                pools=runtime_pg.Pools(self.db.login_conninfo("relaybrain_native"), self.db.login_conninfo("relaybrain_channel"), Resources()),
                deployment=Deployment(self.dep, ISS, AUD), chain=self.chain,
                public_keys={"k1": self.assert_key.public_key()}, channel_secret=CHAN_SECRET,
                cas=None, categories=["relaybrain:note"], bounds=self.bounds, monitor=mon,
                capability_mode=True, login="relaybrain_native", cas_backend=self.s3_backend,
                drivers_config=[{"type": "kf"}], kf_config={**kf_cfg, "attachments_enabled": True},
            )

        # 2. Declaring kf:attachment wires attachments_enabled=True into Source + PG custody chain
        built = runtime_pg.build_native(
            pools=runtime_pg.Pools(self.db.login_conninfo("relaybrain_native"), self.db.login_conninfo("relaybrain_channel"), Resources()),
            deployment=Deployment(self.dep, ISS, AUD), chain=self.chain,
            public_keys={"k1": self.assert_key.public_key()}, channel_secret=CHAN_SECRET,
            cas=None, categories=["relaybrain:note", ATTACHMENT_CATEGORY], bounds=self.bounds, monitor=mon,
            capability_mode=True, login="relaybrain_native", cas_backend=self.s3_backend,
            drivers_config=[{"type": "kf"}], kf_config=kf_cfg,
        )
        self.addCleanup(built.close)
        drv_on = next(d for d in built.source.drivers if isinstance(d, KnowledgeFabricDriver))
        self.assertTrue(drv_on.attachments_enabled)
        self.assertIn(ATTACHMENT_CATEGORY, built.source.descriptor()["categories"])

        hdrs = {"Authorization": f"Bearer {CHAN_SECRET}"}
        flt_att = {"version": 2, "kinds": ["docs"], "categories": [ATTACHMENT_CATEGORY]}
        with TestClient(built.app) as client:
            # 3. Search returns derived hit mapped onto docs with item["original"] == att_id; Bob cannot see Alice's private attachment
            sr = client.post("/knowledge/search", headers=hdrs, json={
                "protocol_version": 2, "q": "quota", "limit": 10, "assertion": self._read_jwt("sub-bob"), "filter": flt_att,
            })
            self.assertEqual(sr.status_code, 200, sr.text)
            hits = sr.json()["results"]
            self.assertEqual([h["ref"] for h in hits], [attachment_ref(drv_id)])
            self.assertEqual(hits[0]["contentKind"], "docs")
            self.assertEqual(hits[0]["category"], ATTACHMENT_CATEGORY)
            self.assertEqual(hits[0].get("original"), attachment_ref(att_id))

            # Bob cannot get Alice private attachment even on direct /knowledge/get
            g_priv_bob = client.post("/knowledge/get", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._read_jwt("sub-bob"),
                "ref": attachment_ref(priv_att_id), "compartment_id": self.alice_cid,
                "limitBytes": 1024, "filter": flt_att,
            })
            self.assertEqual((g_priv_bob.status_code, g_priv_bob.json()["status"]), (200, "refused"))

            # Alice can search & get her own private attachment
            sr_a = client.post("/knowledge/search", headers=hdrs, json={
                "protocol_version": 2, "q": "quota", "limit": 10, "assertion": self._read_jwt("sub-alice"), "filter": flt_att,
            })
            self.assertEqual(sr_a.status_code, 200, sr_a.text)
            self.assertEqual({h["ref"] for h in sr_a.json()["results"]}, {attachment_ref(drv_id), attachment_ref(priv_drv_id)})

            # 4. > 16 MiB binary original attachment succeeds under ATTACHMENT_MAX_BYTES (64 MiB), while non-attachment note remains bound to max_document
            g_big = client.post("/knowledge/get", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._read_jwt("sub-bob"),
                "ref": attachment_ref(att_id), "compartment_id": self.shared_cid,
                "limitBytes": 256, "filter": flt_att,
            })
            self.assertEqual(g_big.status_code, 200, g_big.text)
            gb = g_big.json()
            self.assertEqual(gb["status"], "content", gb)
            self.assertEqual(gb["totalBytes"], len(big_bytes))
            self.assertEqual(base64.b64decode(gb["content_base64"]), big_bytes[:256])

            orig_max_doc = built.source.max_document
            built.source.max_document = 32
            try:
                g_note_over = client.post("/knowledge/get", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._read_jwt("sub-bob"),
                    "ref": "kf:" + shared_note_path, "compartment_id": self.shared_cid,
                    "limitBytes": 256, "filter": {"version": 2, "kinds": ["docs"]},
                })
                self.assertEqual((g_note_over.status_code, g_note_over.json()["status"]), (200, "refused"))
            finally:
                built.source.max_document = orig_max_doc

            # 5. X-KF-Content-SHA256 mismatch refuses get
            state["header_sha_override"] = "0" * 64
            try:
                g_bad_sha = client.post("/knowledge/get", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._read_jwt("sub-bob"),
                    "ref": attachment_ref(att_id), "compartment_id": self.shared_cid,
                    "limitBytes": 256, "filter": flt_att,
                })
                self.assertEqual((g_bad_sha.status_code, g_bad_sha.json()["status"]), (200, "refused"))
            finally:
                state["header_sha_override"] = None

            # 6. E4 paused=True on original refuses both search and get
            state["paused_att"] = True
            try:
                sr_paused = client.post("/knowledge/search", headers=hdrs, json={
                    "protocol_version": 2, "q": "quota", "limit": 10, "assertion": self._read_jwt("sub-bob"), "filter": flt_att,
                })
                self.assertEqual(sr_paused.status_code, 200)
                self.assertEqual(sr_paused.json()["results"], [])
                g_paused = client.post("/knowledge/get", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._read_jwt("sub-bob"),
                    "ref": attachment_ref(drv_id), "compartment_id": self.shared_cid,
                    "limitBytes": 256, "filter": flt_att,
                })
                self.assertEqual((g_paused.status_code, g_paused.json()["status"]), (200, "refused"))
            finally:
                state["paused_att"] = False


if __name__ == "__main__":
    unittest.main()
