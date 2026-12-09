"""ATT-B10: Optional ClamAV scanner at the probe (E1261, §7)."""
from __future__ import annotations

import array
import fcntl
import json
import os
import pathlib
import shutil
import socket
import tempfile
import threading
import unittest
import uuid

from starlette.testclient import TestClient

from relaybrain import clamav, governor, http
from relaybrain.foundation.postgres.deployment_config import ConfigRefused, load_api_config
from support import governor_fixture as gf
from test_dd2_governor_documents import (
    FakePgDocumentStore,
    _UnixSocketDigesterServer,
    _b64json,
    _make_pdf,
)


class _MockClamdServer:
    """Minimal AF_UNIX clamd server implementing zVERSION\\0 and zFILDES\\0 + SCM_RIGHTS."""

    def __init__(
        self,
        *,
        version_reply: bytes = b"ClamAV 1.0.7/27483/Tue Dec  1 08:20:00 2026\x00",
        hit_marker: bytes = b"EICAR-TEST-MARKER",
        hit_signature: str = "Eicar-Signature",
        force_reply: bytes | None = None,
    ) -> None:
        self.dir = tempfile.TemporaryDirectory(prefix="rb-clamd-")
        self.path = str(pathlib.Path(self.dir.name) / "clamd.sock")
        self.version_reply = version_reply
        self.hit_marker = hit_marker
        self.hit_signature = hit_signature
        self.force_reply = force_reply
        self.requests: list[dict] = []
        self._stop = threading.Event()
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        os.chmod(self.path, 0o666)
        self.srv.listen(16)
        self.srv.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                try:
                    self._handle(conn)
                except Exception:
                    pass

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(2.0)
        buf = bytearray()
        fds = array.array("i")
        cmsg_space = socket.CMSG_SPACE(4 * array.array("i").itemsize)
        while b"\x00" not in buf and len(buf) < 1024:
            data, anc, _flags, _ = conn.recvmsg(256, cmsg_space)
            for level, kind, cdata in anc:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    fds.frombytes(cdata[: len(cdata) - (len(cdata) % fds.itemsize)])
            if not data:
                break
            buf.extend(data)
        nul = buf.find(b"\x00")
        if nul == -1:
            for fd in fds:
                os.close(fd)
            return
        cmd = bytes(buf[:nul]).decode("utf-8", errors="replace")
        trailing = bytes(buf[nul + 1 :])
        if cmd == "zVERSION":
            for fd in fds:
                os.close(fd)
            self.requests.append({"cmd": "zVERSION"})
            conn.sendall(self.version_reply)
            return
        if cmd != "zFILDES":
            for fd in fds:
                os.close(fd)
            conn.sendall(b"UNKNOWN COMMAND\x00")
            return

        if not trailing or not fds:
            data, anc, _flags, _ = conn.recvmsg(64, cmsg_space)
            for level, kind, cdata in anc:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    fds.frombytes(cdata[: len(cdata) - (len(cdata) % fds.itemsize)])
        if len(fds) != 1:
            for fd in fds:
                os.close(fd)
            conn.sendall(b"FILDES: expected exactly 1 fd ERROR\x00")
            return
        fd = fds[0]
        try:
            fl = fcntl.fcntl(fd, fcntl.F_GETFL)
            readonly = (fl & os.O_ACCMODE) == os.O_RDONLY
            content = bytearray()
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                content.extend(chunk)
            raw = bytes(content)
            self.requests.append({"cmd": "zFILDES", "readonly": readonly, "size": len(raw)})
            if self.force_reply is not None:
                conn.sendall(self.force_reply)
            elif self.hit_marker and self.hit_marker in raw:
                conn.sendall(f"stream: {self.hit_signature} FOUND\x00".encode("utf-8"))
            else:
                conn.sendall(b"stream: OK\x00")
        finally:
            os.close(fd)

    def close(self) -> None:
        self._stop.set()
        try:
            self.srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        self.dir.cleanup()


class ClamAvProbeTests(gf.GovernorWorld, unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.doc_dir = pathlib.Path(tempfile.mkdtemp(prefix="rb-att-b10-"))
        self.cas_root = self.doc_dir / "cas"
        self.cas_root.mkdir(mode=0o700)
        self.staging_dir = self.doc_dir / "staging"
        self.staging_dir.mkdir(mode=0o700)
        store_cids = {("personal", acct): str(uuid.uuid4()) for acct in (gf.A, gf.B, gf.C)}
        for proj in (gf.P, gf.Q, gf.R, gf.S, gf.G):
            store_cids[("project", proj)] = str(uuid.uuid4())
        self.fake_native = FakePgDocumentStore(self.c, self.gov.deployment, self.cas_root, store_cids)
        self.digester_srv = _UnixSocketDigesterServer()
        self.addCleanup(self.digester_srv.close)

    def tearDown(self) -> None:
        shutil.rmtree(self.doc_dir, ignore_errors=True)
        super().tearDown()

    def _make_app(self, clamav_cfg: dict | None = None):
        extra = {}
        if clamav_cfg is not None:
            extra["clamav"] = clamav_cfg
        gov = governor.Governor(
            self.c,
            self.gov.guardian,
            self.gov.service,
            self.gov.driver,
            {
                "credential_file": self.gov.credential_file,
                "documents": {"cas_root": str(self.cas_root), "staging_dir": str(self.staging_dir)},
                "digester": {"socket": self.digester_srv.path, "uid": os.geteuid()},
                **extra,
            },
        )
        gov.native = self.fake_native
        gov.doc_store = self.fake_native
        gov.doc_state = gov.state
        gov.shared_cid = self.fake_native.base_ids["shared"]
        gov.public_cid = self.fake_native.base_ids["public"]
        return gov, TestClient(http.application(self.gov.service, gov))

    def _propose(self, client: TestClient, body: bytes, media_type: str, filename: str = "sample.bin"):
        import hashlib

        wa = self.wa(
            "propose",
            sub="sub-A",
            knd="document",
            dsh=hashlib.sha256(body).hexdigest(),
            dln=len(body),
        )
        return client.put(
            "/knowledge/write/document/propose",
            content=body,
            headers={
                "Authorization": "Bearer " + self.secret,
                "Content-Type": "application/octet-stream",
                "X-RH-Write-Assertion": wa,
                "X-RH-Document-Meta": _b64json({"media_type": media_type, "original_filename": filename}),
            },
        )

    def test_default_off_and_explicit_disabled_do_not_connect(self):
        gov_default, client_default = self._make_app(None)
        self.assertIsNone(gov_default.malware_scanner)
        r0 = self._propose(client_default, b"plain note text\n", "text/plain", "note.txt")
        self.assertEqual(r0.status_code, 200, r0.text)
        scans0 = {x["check"]: x["result"] for x in r0.json()["preview"]["scan"]}
        self.assertIn("not scanned", scans0["malware"])

        gov_off, client_off = self._make_app({"enabled": False})
        self.assertIsNone(gov_off.malware_scanner)
        r1 = self._propose(client_off, b"plain note text\n", "text/plain", "note.txt")
        self.assertEqual(r1.status_code, 200, r1.text)
        scans1 = {x["check"]: x["result"] for x in r1.json()["preview"]["scan"]}
        self.assertEqual(scans1["malware"], "not scanned")

    def test_clean_scan_passes_single_readonly_fd_and_commits(self):
        srv = _MockClamdServer()
        self.addCleanup(srv.close)
        _, client = self._make_app({"enabled": True, "socket": srv.path, "uid": os.geteuid()})

        pdf = _make_pdf("Clean document text for ClamAV probe", pages=1)
        r_pdf = self._propose(client, pdf, "application/pdf", "clean.pdf")
        self.assertEqual(r_pdf.status_code, 200, r_pdf.text)
        prop = r_pdf.json()
        scans = {x["check"]: x["result"] for x in prop["preview"]["scan"]}
        self.assertEqual(scans["malware"], "clean (signatures of 2026-12-01)")
        fildes_reqs = [x for x in srv.requests if x["cmd"] == "zFILDES"]
        self.assertEqual(len(fildes_reqs), 1)
        self.assertTrue(fildes_reqs[0]["readonly"])
        self.assertEqual(fildes_reqs[0]["size"], len(pdf))

        r_prev = client.post(
            "/knowledge/write/preview",
            headers={"Authorization": "Bearer " + self.secret},
            json={
                "protocol_version": 1,
                "assertion": self.wa("preview", sub="sub-A", knd="document"),
                "proposal_id": prop["proposal_id"],
            },
        )
        self.assertEqual(r_prev.status_code, 200, r_prev.text)
        prev_scans = {x["check"]: x["result"] for x in r_prev.json()["preview"]["scan"]}
        self.assertEqual(prev_scans["malware"], "clean (signatures of 2026-12-01)")

        r_comm = client.post(
            "/knowledge/write/commit",
            headers={"Authorization": "Bearer " + self.secret},
            json={
                "protocol_version": 1,
                "assertion": self.wa("commit", sub="sub-A", knd="document"),
                "proposal_id": prop["proposal_id"],
                "preview_digest": prop["preview_digest"],
            },
        )
        self.assertEqual(r_comm.status_code, 200, r_comm.text)

    def test_infected_document_refuses_before_commit_and_removes_staging(self):
        srv = _MockClamdServer(hit_marker=b"EICAR-TEST-MARKER", hit_signature="Win.Test.EICAR_HDB-1")
        self.addCleanup(srv.close)
        gov, client = self._make_app({"enabled": True, "socket": srv.path, "uid": os.geteuid()})

        bad_pdf = _make_pdf("Payload EICAR-TEST-MARKER inside PDF", pages=1)
        r_bad = self._propose(client, bad_pdf, "application/pdf", "bad.pdf")
        self.assertEqual(r_bad.status_code, 422, r_bad.text)
        body = r_bad.json()
        self.assertEqual(body["status"], "refused")
        self.assertEqual(body["code"], "active_content")
        self.assertIn("Win.Test.EICAR_HDB-1", body.get("detail", ""))
        self.assertEqual(gov._doc_meta, {})
        self.assertEqual(list(self.staging_dir.iterdir()), [])

        bad_txt = b"hello EICAR-TEST-MARKER world\n"
        r_txt = self._propose(client, bad_txt, "text/plain", "bad.txt")
        self.assertEqual(r_txt.status_code, 422, r_txt.text)
        self.assertEqual(r_txt.json()["code"], "active_content")
        self.assertIn("Win.Test.EICAR_HDB-1", r_txt.json().get("detail", ""))
        self.assertEqual(list(self.staging_dir.iterdir()), [])

    def test_unreachable_or_uid_mismatch_or_malformed_refuses_fail_closed(self):
        missing = str(self.doc_dir / "missing.sock")
        _, client_missing = self._make_app({"enabled": True, "socket": missing, "uid": os.geteuid()})
        r_missing = self._propose(client_missing, b"clean text", "text/plain", "a.txt")
        self.assertEqual(r_missing.status_code, 503, r_missing.text)
        self.assertEqual(r_missing.json()["code"], "unavailable")
        self.assertEqual(list(self.staging_dir.iterdir()), [])

        srv = _MockClamdServer()
        self.addCleanup(srv.close)
        _, client_bad_uid = self._make_app({"enabled": True, "socket": srv.path, "uid": os.geteuid() + 1})
        r_uid = self._propose(client_bad_uid, b"clean text", "text/plain", "b.txt")
        self.assertEqual(r_uid.status_code, 503, r_uid.text)
        self.assertEqual(r_uid.json()["code"], "unavailable")
        self.assertEqual(list(self.staging_dir.iterdir()), [])

        srv_err = _MockClamdServer(force_reply=b"stream: Can't open file ERROR\x00")
        self.addCleanup(srv_err.close)
        _, client_err = self._make_app({"enabled": True, "socket": srv_err.path, "uid": os.geteuid()})
        r_err = self._propose(client_err, b"clean text", "text/plain", "c.txt")
        self.assertEqual(r_err.status_code, 503, r_err.text)
        self.assertEqual(r_err.json()["code"], "unavailable")
        self.assertEqual(list(self.staging_dir.iterdir()), [])

    def test_stream_limit_exceeded_records_not_scanned_too_large(self):
        srv = _MockClamdServer()
        self.addCleanup(srv.close)
        _, client = self._make_app(
            {"enabled": True, "socket": srv.path, "uid": os.geteuid(), "stream_max_bytes": 1024}
        )
        big_txt = b"a" * 2048
        r_big = self._propose(client, big_txt, "text/plain", "big.txt")
        self.assertEqual(r_big.status_code, 200, r_big.text)
        scans = {x["check"]: x["result"] for x in r_big.json()["preview"]["scan"]}
        self.assertEqual(scans["malware"], "not scanned: too large")
        self.assertEqual(srv.requests, [])

        srv_limit = _MockClamdServer(force_reply=b"stream: INSTREAM size limit exceeded. ERROR\x00")
        self.addCleanup(srv_limit.close)
        _, client2 = self._make_app({"enabled": True, "socket": srv_limit.path, "uid": os.geteuid()})
        r_lim = self._propose(client2, b"medium text", "text/plain", "lim.txt")
        self.assertEqual(r_lim.status_code, 200, r_lim.text)
        scans2 = {x["check"]: x["result"] for x in r_lim.json()["preview"]["scan"]}
        self.assertEqual(scans2["malware"], "not scanned: too large")

    def test_symlink_staging_path_refused(self):
        srv = _MockClamdServer()
        self.addCleanup(srv.close)
        client = clamav.ClamAvClient(srv.path, expected_uid=os.geteuid())
        real_f = self.doc_dir / "real.txt"
        real_f.write_text("hello", encoding="utf-8")
        sym_f = self.doc_dir / "link.txt"
        sym_f.symlink_to(real_f)
        with self.assertRaises(clamav.ClamAvUnavailable):
            client.scan_path(sym_f)


class ClamAvConfigAndManifestTests(unittest.TestCase):
    def test_config_validation_and_default_off(self):
        cfg_default = clamav.parse_clamav_config(None)
        self.assertFalse(cfg_default.enabled)
        with self.assertRaises(ValueError):
            clamav.parse_clamav_config({"enabled": True})
        with self.assertRaises(ValueError):
            clamav.parse_clamav_config({"enabled": True, "socket": "relative.sock", "uid": 64200})
        with self.assertRaises(ValueError):
            clamav.parse_clamav_config({"enabled": True, "socket": "/run/clamd.sock"})
        with self.assertRaises(ValueError):
            clamav.parse_clamav_config({"enabled": False, "unknown": 1})

        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            pw = p / "pw"
            pw.write_text("secret\n", encoding="utf-8")
            pw.chmod(0o600)
            ca = p / "ca.pem"
            ca.write_text("ca", encoding="utf-8")
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
            pub = p / "pub.pem"
            pub.write_bytes(
                Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
            )
            cas = p / "cas"
            cas.mkdir()
            base_cfg = {
                "schema_version": 1,
                "deployment": {"id": str(uuid.uuid4()), "issuer": "iss", "audience": "aud", "chain": "00000000-0000-0000-0000-000000000002"},
                "database": {"host": "127.0.0.1", "hostaddr": "127.0.0.1", "dbname": "rb", "sslrootcert_file": str(ca)},
                "logins": {
                    "native": {"user": "u1", "password_file": str(pw)},
                    "channel": {"user": "u2", "password_file": str(pw)},
                },
                "channel_secret_file": str(pw),
                "public_key_files": {"k1": str(pub)},
                "cas": str(cas),
                "categories": ["relaybrain:note"],
                "clock": {"clockd": {"socket": "/run/clockd.sock", "uid": 1000}, "bounds": {"primary_uncertainty_ns": 1000000, "verifier_uncertainty_ns": 1000000, "rate_ppm": 100, "margin_ns": 1000000, "guard_age_ns": 1000000000}},
                "server": {"host": "127.0.0.1", "port": 8765},
            }
            cfg_path = p / "api.json"
            cfg_path.write_text(json.dumps(base_cfg), encoding="utf-8")
            loaded_off = load_api_config(str(cfg_path))
            self.assertIsNone(loaded_off.clamav)

            bad_cfg = {**base_cfg, "clamav": {"enabled": True, "socket": "/run/clamd.sock"}}
            cfg_path.write_text(json.dumps(bad_cfg), encoding="utf-8")
            with self.assertRaises(ConfigRefused):
                load_api_config(str(cfg_path))

            good_cfg = {**base_cfg, "clamav": {"enabled": True, "socket": "/run/clamd.sock", "uid": 64200}}
            cfg_path.write_text(json.dumps(good_cfg), encoding="utf-8")
            loaded_on = load_api_config(str(cfg_path))
            self.assertTrue(loaded_on.clamav.enabled)
            self.assertEqual(loaded_on.clamav.uid, 64200)

    def test_deployment_manifests_enforce_scanner_and_updater_isolation(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        compose = (root / "deployment" / "clamav" / "compose.clamav.overlay.yml").read_text(encoding="utf-8")
        self.assertIn("network_mode: none", compose)
        self.assertIn("relaybrain-clamav-db:/var/lib/clamav:ro", compose)
        self.assertIn("relaybrain-clamav-db:/var/lib/clamav:rw", compose)
        self.assertIn('user: "64200:64200"', compose)
        self.assertIn('user: "64201:64201"', compose)
        self.assertNotIn("relaybrain-data", compose)
        compose_body = "\n".join(l for l in compose.splitlines() if not l.lstrip().startswith("#"))
        self.assertNotIn("staging", compose_body)

        scanner_unit = (root / "deployment" / "clamav" / "relaybrain-clamav.service").read_text(encoding="utf-8")
        self.assertIn("PrivateNetwork=yes", scanner_unit)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", scanner_unit)
        self.assertIn("InaccessiblePaths=/var/lib/relaybrain /etc/relaybrain /run/relaybrain /run/secrets", scanner_unit)
        self.assertIn("ReadOnlyPaths=/var/lib/relaybrain-clamav-db", scanner_unit)

        updater_unit = (root / "deployment" / "clamav" / "relaybrain-clamav-updater.service").read_text(encoding="utf-8")
        self.assertIn("InaccessiblePaths=/var/lib/relaybrain /etc/relaybrain /run/relaybrain /run/secrets /run/relaybrain-clamav", updater_unit)
        self.assertIn("ReadWritePaths=/var/lib/relaybrain-clamav-db", updater_unit)
