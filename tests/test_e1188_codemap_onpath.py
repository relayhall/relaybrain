"""E1188 CodeMap ON-path integration tests (V-13 Delta v2, V-20, V-21):
- Shared deterministic HMAC-SHA256 vector & secret parser/loader checks
- deployment_config.load_api_config codemap validation + non-fatal API boot on invalid HMAC secret
- Guardian codemap_route caller auth & compartment/admin scoping (rebuild/sync-summary/discover/read)
- Live AF_UNIX UDS + SO_PEERCRED + build_native + Starlette TestClient + /knowledge/search + rb_access.decisions + 0014 erasure
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import struct
import tempfile
import threading
import time
import unittest
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import jwt
from starlette.testclient import TestClient

from support import pg_live
from relaybrain import runtime_pg
from relaybrain.foundation.postgres import (
    access_release as rel,
    deployment_config as dc,
    erasure,
    final_access as fa,
    lifecycle,
    protocols,
)
from relaybrain.foundation.postgres.clock_monitor import DisciplineMonitor, Observation
from relaybrain.foundation.postgres.codemap_client import (
    CodemapSecretInvalidError,
    CodemapUdsClient,
    CodemapUnavailableError,
    load_codemap_hmac_secret,
    parse_codemap_hmac_secret,
    sign_guardian_scope_token,
)
from relaybrain.foundation.postgres.final_access import register_synthetic_segment
from relaybrain.foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer
from relaybrain.foundation.postgres.native import application
from relaybrain.foundation.postgres.runtime_config import Resources


DSN = pg_live.dsn()
ISS = "https://core.invalid"
AUD = "relaybrain-source"
CFG = "cfg-v1"
CHAN_SECRET = "e1188-channel-secret"

# Shared deterministic HMAC vector verified identically in RelayHall/relaybrain-codemap
SHARED_VECTOR_B64U = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
SHARED_VECTOR_SECRET = bytes(range(32))
SHARED_VECTOR_DEP = "00000000-0000-4000-8000-000000000001"
SHARED_VECTOR_COMP = "00000000-0000-4000-8000-000000000002"
EXPECTED_VECTOR_TOKEN = (
    "eyJhdXRob3JpemVkX2NvbXBhcnRtZW50X2lkcyI6WyIwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDIiXSwi"
    "ZGVjaXNpb25faWQiOiJkZWMtdmVjdG9yLTEiLCJkZXBsb3ltZW50X2lkIjoiMDAwMDAwMDAtMDAwMC00MDAwLTgwMDAtMDAw"
    "MDAwMDAwMDAxIiwiZXhwIjoxNzAwMDAwMDA1LCJpYXQiOjE3MDAwMDAwMDB9"
    ".J827JPSfniXrfOTuaiBWWGmmsJ1DmIMX1Uj_28kYR4c"
)

ALICE_ID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "e1188-alice"))
BOB_ID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "e1188-bob"))
REPO_1 = str(uuid.uuid5(uuid.NAMESPACE_DNS, "e1188-repo-1"))
REPO_2 = str(uuid.uuid5(uuid.NAMESPACE_DNS, "e1188-repo-2"))
COMP_1 = str(uuid.uuid5(uuid.NAMESPACE_DNS, "e1188-comp-1"))
COMP_2 = str(uuid.uuid5(uuid.NAMESPACE_DNS, "e1188-comp-2"))


def _b64u_decode(seg: str) -> bytes:
    return base64.urlsafe_b64decode(seg + "=" * ((4 - len(seg) % 4) % 4))


class _TestUdsCodemapServer:
    """Real AF_UNIX stream UDS harness verifying Guardian HMAC tokens, route/repo claims, and SO_PEERCRED."""

    def __init__(self, sock_path: Path, secret: bytes, deployment_id: str, db, *, mirrors_dir: Path, order_pub_key, allowed_uid: int):
        self.sock_path = sock_path
        self.secret = secret
        self.deployment_id = deployment_id
        self.db = db
        self.mirrors_dir = mirrors_dir
        self.order_pub_key = order_pub_key
        self.allowed_uid = allowed_uid
        self.calls: list[dict] = []

        outer = self

        class _Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                if hasattr(socket, "SO_PEERCRED"):
                    ucred = self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                    _pid, uid, _gid = struct.unpack("3i", ucred)
                    if uid != outer.allowed_uid:
                        self.wfile.write(json.dumps({"status": 403, "body": {"error": "PEER_UID_DENIED"}}).encode() + b"\n")
                        return
                line = self.rfile.readline(262144)
                if not line:
                    return
                req = json.loads(line.decode("utf-8"))
                st, body = outer._dispatch(req)
                self.wfile.write(json.dumps({"status": st, "body": body}, separators=(",", ":")).encode() + b"\n")

        class _Srv(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        sock_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(sock_path.parent, 0o750)
        if sock_path.exists():
            sock_path.unlink()
        self.srv = _Srv(str(sock_path), _Handler)
        os.chmod(sock_path, 0o660)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(2.0)

    def _verify_token(self, tok: str, expected_route: str) -> dict:
        body_b64, sig_b64 = tok.split(".", 1)
        expected_sig = base64.urlsafe_b64encode(
            hmac.new(self.secret, body_b64.encode("ascii"), hashlib.sha256).digest()
        ).rstrip(b"=").decode("ascii")
        assert hmac.compare_digest(sig_b64, expected_sig), "bad hmac signature"
        claims = json.loads(_b64u_decode(body_b64).decode("utf-8"))
        assert claims["deployment_id"] == self.deployment_id
        assert claims["exp"] - claims["iat"] <= 5
        assert claims.get("route") == expected_route
        return claims

    def _dispatch(self, req: dict) -> tuple[int, dict]:
        path = req["path"]
        headers = {k.lower(): v for k, v in (req.get("headers") or {}).items()}
        body = dict(req.get("body") or {})
        claims = self._verify_token(headers["x-guardian-scope-token"], path)
        auth_comps = tuple(claims["authorized_compartment_ids"])
        self.calls.append({"path": path, "body": body, "authorized_compartment_ids": auth_comps, "claims": claims})

        if path == "/internal/codemap/forge/discover":
            return 200, {"repositories": [{"name": "alpha", "full_name": "org/alpha", "default_branch": "main"}], "decision_id": claims["decision_id"]}
        if path == "/internal/codemap/sync-summary":
            all_repos = [
                {"repository_id": REPO_1, "compartment_id": COMP_1, "sync_state": "ready", "last_error_redacted": "err-r1"},
                {"repository_id": REPO_2, "compartment_id": COMP_2, "sync_state": "error", "last_error_redacted": "err-r2"},
            ]
            filtered = [r for r in all_repos if r["compartment_id"] in auth_comps]
            if not body.get("is_admin"):
                for item in filtered:
                    item.pop("last_error_redacted", None)
            return 200, {"repositories": filtered}
        if path == "/internal/codemap/status":
            assert auth_comps == (COMP_1,) or auth_comps == (COMP_2,)
            return 200, {"repository_id": body["repository_id"], "sync_state": "ready", "compartment_id": auth_comps[0]}
        if path == "/internal/codemap/rebuild":
            assert len(auth_comps) == 1
            return 200, {"queued": True, "job_id": str(uuid.uuid4()), "repository_id": body["repository_id"], "sync_state": "pending"}
        if path == "/internal/codemap/search":
            results = []
            if COMP_1 in auth_comps:
                results.append({
                    "ref": "codemap:" + REPO_1.replace("-", "") + ":0123456789abcdef0123456789abcdef",
                    "title": "verify_token (src/auth.py)",
                    "snippet": "Authenticates caller claims",
                    "score": 0.95,
                    "compartment": {"id": COMP_1, "label": "Repo One"},
                })
            return 200, {"results": results[: int(body.get("limit") or 25)]}
        if path == "/internal/codemap/hydrate":
            comp_id = body["compartment_id"]
            if comp_id not in auth_comps:
                return 403, {"error": "FORBIDDEN"}
            card = json.dumps({
                "truth_basis": "static_graph_only",
                "repository_id": REPO_1,
                "symbol": "verify_token",
                "file_path": "src/auth.py",
                "line_start": 10,
                "line_end": 25,
            }, separators=(",", ":"), sort_keys=True).encode("utf-8")
            return 200, {
                "ref": body["ref"],
                "content_base64": base64.b64encode(card).decode("ascii"),
                "sha256": hashlib.sha256(card).hexdigest(),
                "contentKind": "code",
                "category": "relaybrain:codemap",
            }
        if path == "/internal/codemap/erasure":
            comp_id = body["compartment_id"]
            repo_id = body["repository_id"]
            if comp_id not in auth_comps:
                return 403, {"error": "FORBIDDEN"}
            decoded = jwt.decode(
                body["signed_order"],
                self.order_pub_key,
                algorithms=["EdDSA"],
                issuer=ISS,
                audience=self.deployment_id,
                leeway=10,
            )
            assert decoded["rsh"] == hashlib.sha256(f"repo:{repo_id}".encode("utf-8")).hexdigest()
            tdir = self.mirrors_dir / comp_id
            removed = False
            if tdir.exists():
                for child in tdir.rglob("*"):
                    if child.is_file():
                        child.unlink()
                for child in sorted(tdir.rglob("*"), reverse=True):
                    if child.is_dir():
                        child.rmdir()
                tdir.rmdir()
                removed = True
            return 200, {"purged": True, "repository_id": repo_id, "compartment_id": comp_id, "mirror_removed": removed}
        return 404, {"error": "NOT_FOUND"}


class E1188CodemapUnitTests(unittest.TestCase):
    def test_01_shared_hmac_vector_matches_relaybrain_codemap(self):
        secret = parse_codemap_hmac_secret(SHARED_VECTOR_B64U + "\n")
        self.assertEqual(secret, SHARED_VECTOR_SECRET)
        tok = sign_guardian_scope_token(
            secret=secret,
            deployment_id=SHARED_VECTOR_DEP,
            authorized_compartment_ids=(SHARED_VECTOR_COMP,),
            decision_id="dec-vector-1",
            ttl_seconds=5,
            now=1_700_000_000,
        )
        self.assertEqual(tok, EXPECTED_VECTOR_TOKEN)

        for bad in ("", "short", SHARED_VECTOR_B64U[:-1], SHARED_VECTOR_B64U + "X", SHARED_VECTOR_B64U + "\r\n", "*" * 43):
            with self.assertRaises(CodemapSecretInvalidError):
                parse_codemap_hmac_secret(bad, source="/run/test/bad.secret")

    def test_02_load_codemap_hmac_secret_modes_symlinks_and_no_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sec = root / "codemap_hmac.secret"
            sec.write_text(SHARED_VECTOR_B64U + "\n", encoding="utf-8")
            os.chmod(sec, 0o400)
            self.assertEqual(load_codemap_hmac_secret(sec), SHARED_VECTOR_SECRET)

            os.chmod(sec, 0o644)
            with self.assertRaises(CodemapSecretInvalidError) as ctx:
                load_codemap_hmac_secret(sec)
            self.assertEqual(ctx.exception.code, "CODEMAP_SECRET_INVALID")
            self.assertIn(str(sec), str(ctx.exception))
            self.assertNotIn(SHARED_VECTOR_B64U, str(ctx.exception))

            os.chmod(sec, 0o400)
            sym = root / "link.secret"
            sym.symlink_to(sec)
            with self.assertRaises(CodemapSecretInvalidError):
                load_codemap_hmac_secret(sym)

            with self.assertRaises(ValueError):
                CodemapUdsClient(deployment_id="", hmac_secret=SHARED_VECTOR_SECRET)
            with self.assertRaises(ValueError):
                CodemapUdsClient(deployment_id=SHARED_VECTOR_DEP, hmac_secret=b"short")

    def test_03_load_api_config_admits_codemap_and_allows_missing_hmac_secret_at_config_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nat = root / "native.pw"; nat.write_text("npw\n"); nat.chmod(0o600)
            ch = root / "channel.pw"; ch.write_text("cpw\n"); ch.chmod(0o600)
            chs = root / "channel.sec"; chs.write_text("csec\n"); chs.chmod(0o600)
            ca = root / "ca.pem"; ca.write_text("ca\n")
            cas = root / "cas"; cas.mkdir()
            helper = root / "helper"; helper.write_bytes(b"h")
            pem = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
            k = root / "k.pem"; k.write_bytes(pem); k.chmod(0o644)

            doc = {
                "schema_version": 1,
                "deployment": {"id": SHARED_VECTOR_DEP, "issuer": ISS, "audience": AUD, "chain": SHARED_VECTOR_COMP},
                "database": {"host": "db.invalid", "hostaddr": "192.0.2.2", "dbname": "relaybrain", "sslrootcert_file": str(ca)},
                "logins": {"native": {"user": "relaybrain_native", "password_file": str(nat)}, "channel": {"user": "relaybrain_channel", "password_file": str(ch)}},
                "channel_secret_file": str(chs),
                "public_key_files": {"k1": str(k)},
                "cas": str(cas),
                "categories": ["relaybrain:note", "relaybrain:codemap"],
                "clock": {
                    "helper": str(helper), "helper_sha256": "0" * 64,
                    "bounds": {"primary_uncertainty_ns": 2_000_000_000, "verifier_uncertainty_ns": 2_000_000_000, "rate_ppm": 500, "margin_ns": 1_000_000, "guard_age_ns": 500_000_000},
                    "primary": {"container_id": "a" * 64, "network_id": "b" * 64, "address": "192.0.2.2"},
                },
                "server": {"host": "127.0.0.1", "port": 8765},
                "codemap": {
                    "enabled": True,
                    "guardian_socket": "/run/relaybrain-codemap/codemap-guardian.sock",
                    "expected_supervisor_uid": 1000,
                    "hmac_secret_file": str(root / "nonexistent_hmac.secret"),
                },
            }
            cfg_p = root / "api.json"
            cfg_p.write_text(json.dumps(doc))
            cfg = dc.load_api_config(str(cfg_p))
            self.assertTrue(cfg.codemap["enabled"])
            self.assertEqual(cfg.codemap["expected_supervisor_uid"], 1000)

            # Invalid non-socket UDS dial fails closed with CodemapUnavailableError
            client = CodemapUdsClient(socket_path=str(cfg_p), deployment_id=SHARED_VECTOR_DEP, hmac_secret=SHARED_VECTOR_SECRET)
            with self.assertRaises(CodemapUnavailableError):
                client.call("/internal/codemap/sync-summary", {}, authorized_compartment_ids=(), decision_id="d-1")


@unittest.skipUnless(DSN, "RB_TEST_PG_DSN is not set")
class E1188CodemapLiveOnPathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = pg_live.OperatorDatabase("rb_e1188_")
        try:
            cls.db.superuser_script("provision-codemap-base.sql")
            sql = cls.db.psycopg.sql
            for role in ("relaybrain_lifecycle", "relaybrain_native", "relaybrain_channel", "relaybrain_erasure"):
                cls.db.passwords[role] = secrets.token_hex(16)
                cls.db._password(sql, role)
            cls.dep = str(uuid.uuid4())
            cls.chain = str(uuid.uuid4())
            cls.assert_key = Ed25519PrivateKey.generate()
            cls.lc_key = Ed25519PrivateKey.generate()
            cls.order_key = Ed25519PrivateKey.generate()
            cls.pub_keys = {"k1": cls.assert_key.public_key()}
            cls.generation = 0

            with pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner")) as owner_conn:
                lifecycle.bootstrap(owner_conn, cls.dep, ISS, AUD)
            with cls.db.connect() as su:
                register_synthetic_segment(su, cls.dep, cls.chain, hashlib.sha256(b"e1188-manifest").hexdigest())
            with cls.db.connect(autocommit=True) as su:
                with su.transaction():
                    su.execute(
                        "INSERT INTO rb_authority.lifecycle_logins(login_name,deployment_id,expected_config,minimum_lifetime)"
                        " VALUES('relaybrain_lifecycle',%s,%s,60)",
                        (cls.dep, CFG),
                    )
                    su.execute(
                        "INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id) VALUES('relaybrain_native',%s,%s)",
                        (cls.dep, cls.chain),
                    )
                    su.execute(
                        "INSERT INTO rb_access.channel_logins(login_name,deployment_id,chain_id) VALUES('relaybrain_channel',%s,%s)",
                        (cls.dep, cls.chain),
                    )

            cls._apply_snapshot()

            with cls.db.connect() as su:
                with su.transaction():
                    su.execute(
                        "INSERT INTO rb_authority.compartments(id, deployment_id, kind, stable_id, label, state) "
                        "VALUES(%s, %s, 'repository', %s, 'Repo One', 'active'), (%s, %s, 'repository', %s, 'Repo Two', 'active')",
                        (COMP_1, cls.dep, f"repo:{REPO_1}", COMP_2, cls.dep, f"repo:{REPO_2}"),
                    )
                    su.execute(
                        "INSERT INTO rb_authority.compartment_grants(deployment_id, compartment_id, subject_type, subject_id, operation, provenance, consent_ref, user_id) "
                        "VALUES(%s, %s, 'user', %s, 'read', 'operator', 'e1188', %s), (%s, %s, 'user', %s, 'read', 'operator', 'e1188', %s)",
                        (cls.dep, COMP_1, ALICE_ID, ALICE_ID, cls.dep, COMP_2, BOB_ID, BOB_ID),
                    )

            cls.bounds = rel.ClockBounds(2_000_000_000, 2_000_000_000, 500, 1_000_000, 500_000_000)
            cls.monitor = DisciplineMonitor(cls.bounds, "host-cm", "primary-cm")
            cls._refresh_clock()
            cls.pools = runtime_pg.Pools(
                cls.db.login_conninfo("relaybrain_native"),
                cls.db.login_conninfo("relaybrain_channel"),
                Resources(),
            )
            cls.cas_dir = Path(cls.tmp.name) / "cas"
            cls.cas_dir.mkdir()
            cls.mirrors_dir = Path(cls.tmp.name) / "mirrors"
            cls.mirrors_dir.mkdir()
            cls.hmac_path = Path(cls.tmp.name) / "codemap_hmac.secret"
            cls.hmac_path.write_text(SHARED_VECTOR_B64U + "\n", encoding="utf-8")
            os.chmod(cls.hmac_path, 0o400)
            cls.sock_path = Path(cls.tmp.name) / "uds" / "codemap-guardian.sock"

            cls.uds_srv = _TestUdsCodemapServer(
                cls.sock_path,
                SHARED_VECTOR_SECRET,
                cls.dep,
                cls.db,
                mirrors_dir=cls.mirrors_dir,
                order_pub_key=cls.order_key.public_key(),
                allowed_uid=os.getuid(),
            )

            cls.built = runtime_pg.build_native(
                pools=cls.pools,
                deployment=protocols.Deployment(cls.dep, ISS, AUD),
                chain=cls.chain,
                public_keys=cls.pub_keys,
                channel_secret=CHAN_SECRET,
                cas=str(cls.cas_dir),
                categories=["relaybrain:note", "relaybrain:codemap"],
                bounds=cls.bounds,
                monitor=cls.monitor,
                capability_mode=True,
                login="relaybrain_native",
                codemap_config={
                    "enabled": True,
                    "guardian_socket": str(cls.sock_path),
                    "expected_supervisor_uid": os.getuid(),
                    "hmac_secret_file": str(cls.hmac_path),
                    "timeout_seconds": 5.0,
                },
            )
            cls.app = application(cls.built.source)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "uds_srv", None) is not None:
            cls.uds_srv.close()
        if getattr(cls, "built", None) is not None:
            cls.built.close()
        if getattr(cls, "db", None) is not None:
            cls.db.drop()
        if getattr(cls, "tmp", None) is not None:
            cls.tmp.cleanup()

    @classmethod
    def _refresh_clock(cls):
        now = time.monotonic_ns()
        valid = now + 600_000_000_000
        cls.monitor.update(
            Observation("host-cm", now, valid, 1_000, 10, True),
            Observation("primary-cm", now, valid, 1_000, 10, True),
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
            "actor_ref": "e1188-test",
            "accounts": [
                {"id": ALICE_ID, "label": "Alice", "active": True, "assertion_sub": "sub-alice"},
                {"id": BOB_ID, "label": "Bob", "active": True, "assertion_sub": "sub-bob"},
            ],
            "groups": [],
            "projects": [],
            "group_spaces": [],
            "personal_consents": [],
            "shared_writers": [],
        }
        raw = jwt.encode(payload, cls.lc_key, algorithm="EdDSA", headers={"kid": "k1", "typ": "rb-lifecycle-snapshot+jwt"}).encode()
        adm = lifecycle.Admission(60, 10, 1, 1, 1, 121)
        with cls.db.login("relaybrain_lifecycle") as lc_conn:
            with CapabilityLifecycleConsumer(lc_conn, cls.dep, {"k1": cls.lc_key.public_key()}, ISS, AUD, CFG, adm) as c:
                res = c.receive(raw)
                assert res.get("generation") == cls.generation, res

    def _assertion(self, sub: str, *, admin: bool = False) -> str:
        now = int(time.time())
        claims = {
            "iss": ISS, "aud": AUD, "sub": sub, "jti": secrets.token_hex(8),
            "act": "relayhall-core", "grp": [], "iat": now, "nbf": now - 10, "exp": now + 30,
        }
        if admin:
            claims["adm"] = True
        return jwt.encode(claims, self.assert_key, algorithm="EdDSA", headers={"kid": "k1", "typ": "rh-knowledge-assertion+jwt"})

    def test_01_live_onpath_auth_isolation_search_hydrate_and_audit(self):
        self._refresh_clock()
        hdrs = {"authorization": f"Bearer {CHAN_SECRET}"}
        with TestClient(self.app) as client:
            # 1. Missing channel bearer -> 401
            self.assertEqual(client.post("/knowledge/codemap/sync-summary", json={"protocol_version": 2}).status_code, 401)

            # 2. Unauthenticated sync-summary / rebuild / discover -> 403 assertion_invalid (V-20)
            for ep, payload in (
                ("/knowledge/codemap/sync-summary", {"protocol_version": 2}),
                ("/knowledge/codemap/rebuild", {"protocol_version": 2, "repository_id": REPO_1}),
                ("/knowledge/codemap/discover", {"protocol_version": 2}),
            ):
                r = client.post(ep, headers=hdrs, json=payload)
                self.assertEqual((ep, r.status_code, r.json().get("reason")), (ep, 403, "assertion_invalid"))

            # 3. Non-admin discover -> 403 admin_required
            r_disc_nonadm = client.post("/knowledge/codemap/discover", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._assertion("sub-alice", admin=False), "orgName": "acme",
            })
            self.assertEqual(r_disc_nonadm.status_code, 403)
            self.assertEqual(r_disc_nonadm.json().get("reason"), "admin_required")

            # 4. Admin discover -> 200 over real UDS
            r_disc_adm = client.post("/knowledge/codemap/discover", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._assertion("sub-alice", admin=True), "orgName": "acme",
            })
            self.assertEqual(r_disc_adm.status_code, 200, r_disc_adm.text)
            self.assertEqual(r_disc_adm.json()["repositories"][0]["full_name"], "org/alpha")

            # 5. Unauthorized rebuild on REPO_1 by Bob -> 403; authorized Alice -> 200
            r_reb_bob = client.post("/knowledge/codemap/rebuild", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._assertion("sub-bob"), "repository_id": REPO_1,
            })
            self.assertEqual(r_reb_bob.status_code, 403)
            r_reb_alice = client.post("/knowledge/codemap/rebuild", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._assertion("sub-alice"), "repository_id": REPO_1,
            })
            self.assertEqual(r_reb_alice.status_code, 200, r_reb_alice.text)
            self.assertTrue(r_reb_alice.json()["queued"])

            # 6. sync-summary isolates REPO_1 vs REPO_2 and strips admin-only error text
            r_sum_alice = client.post("/knowledge/codemap/sync-summary", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._assertion("sub-alice", admin=False),
            })
            self.assertEqual(r_sum_alice.status_code, 200)
            repos = r_sum_alice.json()["repositories"]
            self.assertEqual([x["repository_id"] for x in repos], [REPO_1])
            self.assertNotIn("last_error_redacted", repos[0])

            r_sum_adm = client.post("/knowledge/codemap/sync-summary", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._assertion("sub-alice", admin=True),
            })
            self.assertEqual(r_sum_adm.json()["repositories"][0]["last_error_redacted"], "err-r1")

            # 7. status tight compartment binding: UDS receives ONLY (COMP_1,)
            self.uds_srv.calls.clear()
            r_stat = client.post("/knowledge/codemap/status", headers=hdrs, json={
                "protocol_version": 2, "assertion": self._assertion("sub-alice"), "repository_id": REPO_1,
            })
            self.assertEqual(r_stat.status_code, 200)
            self.assertEqual(self.uds_srv.calls[-1]["authorized_compartment_ids"], (COMP_1,))

            # 8. Unified /knowledge/search with include_codemap + /knowledge/get hydration
            r_search = client.post("/knowledge/search", headers=hdrs, json={
                "protocol_version": 2,
                "assertion": self._assertion("sub-alice"),
                "q": "verify",
                "filter": {"version": 2, "kinds": ["code"]},
                "include_codemap": True,
                "limit": 10,
            })
            self.assertEqual(r_search.status_code, 200, r_search.text)
            hits = r_search.json()["results"]
            self.assertEqual(len(hits), 1)
            cm_ref = hits[0]["ref"]
            self.assertTrue(cm_ref.startswith("codemap:"))

            r_get = client.post("/knowledge/get", headers=hdrs, json={
                "protocol_version": 2,
                "assertion": self._assertion("sub-alice"),
                "ref": cm_ref,
                "compartment_id": COMP_1,
                "limitBytes": 65536,
                "filter": {"version": 2, "kinds": ["code"]},
            })
            self.assertEqual(r_get.status_code, 200, r_get.text)
            self.assertEqual(r_get.json()["status"], "content")
            self.assertIn("verify_token", base64.b64decode(r_get.json()["content_base64"]).decode("utf-8"))

            r_get_bob = client.post("/knowledge/get", headers=hdrs, json={
                "protocol_version": 2,
                "assertion": self._assertion("sub-bob"),
                "ref": cm_ref,
                "compartment_id": COMP_1,
                "limitBytes": 65536,
                "filter": {"version": 2, "kinds": ["code"]},
            })
            self.assertEqual((r_get_bob.status_code, r_get_bob.json()["status"]), (200, "refused"))

        # Verify rb_access.decisions recorded both allow and deny events
        with self.db.connect() as su:
            allow_cnt = su.execute("SELECT count(*) FROM rb_access.decisions WHERE deployment_id=%s AND decision='allow'", (self.dep,)).fetchone()[0]
            deny_cnt = su.execute("SELECT count(*) FROM rb_access.decisions WHERE deployment_id=%s AND decision='deny'", (self.dep,)).fetchone()[0]
            self.assertGreaterEqual(allow_cnt, 4)
            self.assertGreaterEqual(deny_cnt, 4)

    def test_02_invalid_hmac_secret_keeps_base_api_up_and_returns_503_codemap_secret_invalid(self):
        self._refresh_clock()
        bad_sec = Path(self.tmp.name) / "missing_codemap_hmac.secret"
        degraded_pools = runtime_pg.Pools(
            self.db.login_conninfo("relaybrain_native"),
            self.db.login_conninfo("relaybrain_channel"),
            Resources(),
        )
        degraded = runtime_pg.build_native(
            pools=degraded_pools,
            deployment=protocols.Deployment(self.dep, ISS, AUD),
            chain=self.chain,
            public_keys=self.pub_keys,
            channel_secret=CHAN_SECRET,
            cas=str(self.cas_dir),
            categories=["relaybrain:note", "relaybrain:codemap"],
            bounds=self.bounds,
            monitor=self.monitor,
            capability_mode=True,
            login="relaybrain_native",
            codemap_config={
                "enabled": True,
                "guardian_socket": str(self.sock_path),
                "hmac_secret_file": str(bad_sec),
            },
        )
        try:
            d_app = application(degraded.source)
            hdrs = {"authorization": f"Bearer {CHAN_SECRET}"}
            with TestClient(d_app) as client:
                self.assertEqual(client.get("/healthz", headers=hdrs).status_code, 200)
                r_cm = client.post("/knowledge/codemap/status", headers=hdrs, json={
                    "protocol_version": 2, "assertion": self._assertion("sub-alice"), "repository_id": REPO_1,
                })
                self.assertEqual(r_cm.status_code, 503)
                self.assertEqual(r_cm.json()["error"], "CODEMAP_SECRET_INVALID")
                self.assertIn(str(bad_sec), r_cm.json()["message"])

                r_srch = client.post("/knowledge/search", headers=hdrs, json={
                    "protocol_version": 2,
                    "assertion": self._assertion("sub-alice"),
                    "q": "verify",
                    "filter": {"version": 2, "kinds": ["code"]},
                    "include_codemap": True,
                    "codemap_only": True,
                    "limit": 5,
                })
                self.assertEqual(r_srch.status_code, 200)
                self.assertEqual(r_srch.json()["results"], [])
                self.assertEqual(r_srch.json()["retrieval"]["status"], "partial")
        finally:
            degraded.close()

    def test_03_reviewed_0014_repository_erasure_over_live_uds(self):
        mirror = self.mirrors_dir / COMP_1
        mirror.mkdir(parents=True, exist_ok=True)
        (mirror / "HEAD").write_text("ref: refs/heads/main\n")

        now = int(time.time())
        rsh = hashlib.sha256(f"repo:{REPO_1}".encode("utf-8")).hexdigest()
        order_jws = jwt.encode(
            {
                "iss": ISS, "aud": self.dep, "src": self.dep, "act": "relayhall-core",
                "rid": str(uuid.uuid4()), "rsh": rsh, "jti": "abcdefghijklmnopqrstuvwx",
                "iat": now, "nbf": now - 10, "exp": now + 3600,
            },
            self.order_key, algorithm="EdDSA", headers={"kid": "ok1", "typ": "rh-knowledge-erasure-order+jwt"},
        )
        with self.db.login("relaybrain_erasure") as er_conn, self.db.connect() as owner_conn:
            ex = erasure.Eraser(er_conn, owner_conn, str(self.cas_dir), {"backup_retention_days": 7})
            receipt = ex.erase_codemap_repository(
                self.dep,
                REPO_1,
                signed_order={"signed_order": order_jws},
                keys={"ok1": self.order_key.public_key()},
                issuer=ISS,
                audience=self.dep,
                codemap_client=self.built.source.codemap_client,
            )
            self.assertTrue(receipt["zero_head_purged"])
            self.assertEqual(receipt["compartment_id"], COMP_1)
            self.assertEqual(receipt["repository_id"], REPO_1)
            self.assertFalse(mirror.exists())


if __name__ == "__main__":
    unittest.main()
