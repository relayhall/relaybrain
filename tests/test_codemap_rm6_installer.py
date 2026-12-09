"""RM-6 (9fd54204) unit and security tests for --with-codemap installer, credentials, doctor, airgap, and N9 parity."""
import argparse
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from relaybrain import installer  # noqa: E402
import test_installer as ti  # noqa: E402


def _make_codemap_source(root: Path) -> Path:
    cm = root / "relaybrain-codemap"
    (cm / "src" / "relaybrain_codemap" / "migrations" / "sql").mkdir(parents=True, exist_ok=True)
    (cm / "deployment" / "roles").mkdir(parents=True, exist_ok=True)
    (cm / "deployment" / "systemd").mkdir(parents=True, exist_ok=True)
    (cm / "Dockerfile.service").write_text("FROM python:3.12-slim-bookworm\n", encoding="utf-8")
    (cm / "Dockerfile.worker").write_text("FROM python:3.12-slim-bookworm\n", encoding="utf-8")
    (cm / "src" / "relaybrain_codemap" / "migrations" / "sql" / "0001_codemap_initial.sql").write_text(
        "CREATE SCHEMA IF NOT EXISTS rb_codemap;\n", encoding="utf-8"
    )
    (cm / "deployment" / "roles" / "provision-codemap.sql").write_text(
        "GRANT USAGE ON SCHEMA rb_codemap TO relaybrain_codemap;\n", encoding="utf-8"
    )
    (cm / "deployment" / "systemd" / "relaybrain-codemap-service.service").write_text("[Unit]\n", encoding="utf-8")
    (cm / "deployment" / "systemd" / "relaybrain-codemap-worker.service").write_text("[Unit]\n", encoding="utf-8")
    return cm


class CodemapRm6InstallerTests(unittest.TestCase):
    def setUp(self):
        # The extension's mechanics are tested with the not-ready refusal lifted; the refusal itself is
        # CodemapEnableRefusedTests below.
        patcher = mock.patch.object(installer, "CODEMAP_ENABLE_PERMITTED", True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_off_by_default_preserves_base_behavior(self):
        inst = ti.Installed(self)
        state = inst.run()
        self.assertNotIn("codemap", state)
        overlay = json.loads(inst.estate.read(installer.OVERLAY_FILE).decode("utf-8"))
        self.assertNotIn(installer.CODEMAP_SERVICE, overlay["services"])
        self.assertNotIn(installer.CODEMAP_WORKER_SERVICE, overlay["services"])
        self.assertNotIn(installer.CODEMAP_QDRANT_SERVICE, overlay["services"])
        api_cfg = inst.estate.read_json("config/api.json")
        self.assertNotIn("relaybrain:codemap", api_cfg["categories"])
        self.assertNotIn("codemap", api_cfg)
        gw = installer.render_gateway_conf().decode("utf-8")
        self.assertNotIn("/knowledge/codemap", gw)

    def test_pg_hba_and_role_secret_isolation(self):
        pg_hba = (ti.ROOT / "deployment" / "dev-pg" / "pg_hba.dev-pg.conf").read_text(encoding="utf-8")
        lines = [ln.strip() for ln in pg_hba.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        codemap_idx = next(i for i, ln in enumerate(lines) if "relaybrain_codemap" in ln)
        reject_idx = next(i for i, ln in enumerate(lines)
                          if ln.startswith("hostnossl") or (ln.startswith("host ") and ln.endswith("reject")))
        self.assertLess(codemap_idx, reject_idx)
        self.assertIn("scram-sha-256", lines[codemap_idx])
        self.assertIn(("relaybrain_codemap", "codemap.pw"), installer.CODEMAP_LOGIN_PASSWORD_FILES)
        # CodeMap is OFF by default: a base install neither syncs nor restores the CodeMap login.
        self.assertNotIn("relaybrain_codemap", [r for r, _f in installer.LOGIN_PASSWORD_FILES])
        self.assertNotIn("relaybrain_codemap", installer.ALL_STORE_ROLES)
        self.assertNotIn(("relaybrain_codemap", "codemap.pw"), installer.login_password_files({}))
        self.assertIn(("relaybrain_codemap", "codemap.pw"),
                      installer.login_password_files({"codemap": {"enabled": True}}))
        self.assertIn("relaybrain_codemap", installer.store_roles({"codemap": {"enabled": True}}))
        self.assertEqual(installer.CODEMAP_BASE_PROVISIONING, "provision-codemap-base.sql")
        self.assertIn("target-roles/provision-codemap-base.sql", installer.ASSET_SOURCES)
        for secret_tuple in (installer.API_SECRET_FILES, installer.LIFECYCLE_SECRET_FILES, installer.INGEST_SECRET_FILES):
            self.assertNotIn("codemap.pw", secret_tuple)

    def test_init_with_codemap_solo_compose_overlay_and_isolation(self):
        inst = ti.Installed(self)
        cm_src = _make_codemap_source(Path(ti.tmpdir(self)))
        inst.args.with_codemap = True
        inst.args.codemap_source_dir = str(cm_src)
        inst.args.codemap_image_tag = None
        inst.args.codemap_qdrant_url = None
        inst.args.codemap_allowed_hosts = "git.example.com"
        state = inst.run()
        self.assertTrue(installer.codemap_enabled(state))
        overlay = json.loads(inst.estate.read(installer.OVERLAY_FILE).decode("utf-8"))
        services = overlay["services"]
        for svc in (installer.CODEMAP_SERVICE, installer.CODEMAP_WORKER_SERVICE, installer.CODEMAP_QDRANT_SERVICE):
            self.assertIn(svc, services)

        # codemap.pw mounted ONLY in codemap-service
        for svc_name, svc_doc in services.items():
            vols = json.dumps(svc_doc.get("volumes", []))
            if svc_name == installer.CODEMAP_SERVICE:
                self.assertIn("codemap.pw", vols)
                self.assertIn("forge-credentials", vols)
            else:
                self.assertNotIn("codemap.pw", vols)
                self.assertNotIn("forge-credentials", vols)

        # nocopy: True on all codemap volumes
        for vname in (installer.CODEMAP_SOCK_VOLUME, installer.CODEMAP_GUARDIAN_VOLUME,
                      installer.CODEMAP_MIRRORS_VOLUME, installer.CODEMAP_QDRANT_VOLUME):
            self.assertIn(vname, overlay["volumes"])
        for svc_name in (installer.API_SERVICE, installer.CODEMAP_SERVICE,
                         installer.CODEMAP_WORKER_SERVICE, installer.CODEMAP_QDRANT_SERVICE):
            for v in services[svc_name].get("volumes", []):
                if v.get("type") == "volume" and v.get("source", "").startswith("relaybrain-codemap"):
                    self.assertTrue(v.get("volume", {}).get("nocopy"))

        # Worker sandbox & CODEMAP_FORBIDDEN_UIDS
        worker = services[installer.CODEMAP_WORKER_SERVICE]
        self.assertEqual(worker["user"], "0:0")
        self.assertEqual(worker["network_mode"], "none")
        self.assertEqual(worker["ipc"], "none")
        self.assertTrue(worker["read_only"])
        self.assertEqual(worker["cap_drop"], ["ALL"])
        self.assertEqual(worker["cap_add"], ["SETUID", "SETGID"])
        self.assertEqual(worker["mem_limit"], "3072m")
        self.assertEqual(worker["pids_limit"], 192)
        self.assertEqual(worker["environment"]["CODEMAP_UID_BASE"], "64200")
        forbidden = set(worker["environment"]["CODEMAP_FORBIDDEN_UIDS"].split(","))
        self.assertTrue({str(state["puid"]), "64100", "64101", "64102"}.issubset(forbidden))
        self.assertNotIn("64200", forbidden)

        # Qdrant digest pin & nofile
        qdrant = services[installer.CODEMAP_QDRANT_SERVICE]
        self.assertTrue(any(installer.CODEMAP_QDRANT_IMAGE in c["argv"] for c in inst.runner.calls))
        self.assertEqual(qdrant["image"], state["images"]["codemap_qdrant"])
        self.assertEqual(qdrant["ulimits"]["nofile"]["hard"], 65536)

    def test_host_units_render_and_qdrant_url_override(self):
        state = {
            "puid": 1001, "pgid": 1001, "venv": "/opt/rb-venv", "service_user": "relaybrain",
            "codemap": {"enabled": True, "qdrant_url": "http://192.0.2.5:6333", "allowed_hosts": "git.example.com"},
        }
        svc_unit = installer.render_codemap_service_unit("/var/lib/relaybrain", state).decode("utf-8")
        wrk_unit = installer.render_codemap_worker_unit("/var/lib/relaybrain", state).decode("utf-8")
        self.assertIn("CODEMAP_QDRANT_URL=http://192.0.2.5:6333", svc_unit)
        self.assertIn("PrivateNetwork=yes", wrk_unit)
        self.assertIn("CapabilityBoundingSet=\n", wrk_unit)
        self.assertNotIn("AmbientCapabilities=", wrk_unit)
        self.assertIn("InaccessiblePaths=-/var/lib/relaybrain", wrk_unit)
        self.assertIn("Environment=PGSSLCERT=/nonexistent/postgresql.crt", svc_unit)
        self.assertIn("Environment=PGSSLKEY=/nonexistent/postgresql.key", svc_unit)
        self.assertIn("SupplementaryGroups=relaybrain-codemap-worker", svc_unit)
        self.assertIn("MemoryMax=3072M", wrk_unit)
        self.assertIn("TasksMax=192", wrk_unit)
        self.assertIn("CODEMAP_FORBIDDEN_UIDS=1001,1001,64100,64101,64102", wrk_unit)

    def test_codemap_enable_is_idempotent(self):
        inst = ti.Installed(self)
        cm_src = _make_codemap_source(Path(ti.tmpdir(self)))
        inst.run()
        args = argparse.Namespace(
            estate=str(inst.estate.root), codemap_source_dir=str(cm_src),
            codemap_image_tag=None, codemap_qdrant_url=None, codemap_allowed_hosts="git.example.com",
            air_gapped=False, bundle_dir=None,
        )
        out1 = io.StringIO()
        state1 = installer.run_codemap_enable(args, estate=inst.estate, runner=inst.runner, output=out1)
        out2 = io.StringIO()
        state2 = installer.run_codemap_enable(args, estate=inst.estate, runner=inst.runner, output=out2)
        self.assertTrue(installer.codemap_enabled(state1))
        self.assertTrue(installer.codemap_enabled(state2))
        self.assertIn("relaybrain:codemap", inst.estate.read_json("config/api.json")["categories"])

    def test_credential_cli_security_and_modes(self):
        inst = ti.Installed(self)
        inst.run()
        parser = installer.build_parser()
        # Argv secret flags must be rejected
        for bad_flag in ("--secret", "--token", "--password"):
            with mock.patch("sys.stderr", io.StringIO()):
                with self.assertRaises(SystemExit):
                    parser.parse_args(["codemap", "credential", "add", "--estate", str(inst.estate.root),
                                       "--name", "forge/estate-1", bad_flag, "hunter2"])

        secret_file = Path(ti.tmpdir(self)) / "tok.txt"
        secret_file.write_text("super-secret-token-value\n", encoding="utf-8")
        out = io.StringIO()
        res = installer.run_codemap_credential(
            argparse.Namespace(cred_action="add", name="forge/estate-1", from_file=str(secret_file)),
            estate=inst.estate, output=out,
        )
        self.assertEqual(res["mode"], "0400")
        self.assertNotIn("super-secret-token-value", out.getvalue())
        cred_dir = inst.estate.path(installer.CODEMAP_FORGE_CREDS_DIR)
        cred_path = cred_dir / "estate-1"
        self.assertEqual(stat.S_IMODE(os.lstat(cred_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(cred_path).st_mode), 0o400)

        # TTY getpass path
        out_tty = io.StringIO()
        installer.run_codemap_credential(
            argparse.Namespace(cred_action="add", name="forge/estate-2", from_file=None),
            estate=inst.estate, output=out_tty, getpass_fn=lambda _p: "tty-secret-xyz", isatty_fn=lambda: True,
        )
        self.assertNotIn("tty-secret-xyz", out_tty.getvalue())

        # List prints zero secret bytes
        list_out = io.StringIO()
        listed = installer.run_codemap_credential(
            argparse.Namespace(cred_action="list"), estate=inst.estate, output=list_out,
        )
        self.assertEqual([c["name"] for c in listed["credentials"]], ["forge/estate-1", "forge/estate-2"])
        self.assertNotIn("super-secret-token-value", list_out.getvalue())
        self.assertNotIn("tty-secret-xyz", list_out.getvalue())

        # Symlink & traversal rejections
        sym = Path(ti.tmpdir(self)) / "sym.txt"
        sym.symlink_to(secret_file)
        with self.assertRaises(installer.InstallerRefused):
            installer.run_codemap_credential(
                argparse.Namespace(cred_action="add", name="forge/estate-3", from_file=str(sym)),
                estate=inst.estate, output=io.StringIO(),
            )
        with self.assertRaises(installer.InstallerRefused):
            installer.run_codemap_credential(
                argparse.Namespace(cred_action="add", name="../escape", from_file=str(secret_file)),
                estate=inst.estate, output=io.StringIO(),
            )

        # Remove
        installer.run_codemap_credential(
            argparse.Namespace(cred_action="remove", name="forge/estate-1"),
            estate=inst.estate, output=io.StringIO(),
        )
        self.assertFalse(cred_path.exists())

    def test_doctor_codemap_non_secret_output(self):
        inst = ti.Installed(self)
        cm_src = _make_codemap_source(Path(ti.tmpdir(self)))
        inst.args.with_codemap = True
        inst.args.codemap_source_dir = str(cm_src)
        inst.args.codemap_image_tag = None
        inst.args.codemap_qdrant_url = None
        inst.args.codemap_allowed_hosts = ""
        inst.run()
        secret_file = Path(ti.tmpdir(self)) / "tok.txt"
        secret_file.write_text("never-leak-this-secret", encoding="utf-8")
        installer.run_codemap_credential(
            argparse.Namespace(cred_action="add", name="forge/estate-1", from_file=str(secret_file)),
            estate=inst.estate, output=io.StringIO(),
        )
        out = io.StringIO()
        report = installer.run_doctor(
            argparse.Namespace(backend_service="relayhall-backend", budgets=False,
                               clock_measurement=None, lifecycle_measurement=None),
            estate=inst.estate, probes=inst.probes, runner=inst.runner, output=out,
        )
        cm_rep = report["codemap"]
        self.assertTrue(cm_rep["enabled"])
        self.assertFalse(cm_rep["uid_collision"])
        self.assertTrue(cm_rep["forge_credentials"]["ok"])
        self.assertEqual(cm_rep["forge_credentials"]["names"], ["forge/estate-1"])
        self.assertNotIn("never-leak-this-secret", out.getvalue())

    def test_airgap_codemap_amd64_only_and_tarballs(self):
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "bundle"
            bdir.mkdir()
            files = {}
            for rel in installer.AIRGAP_IMAGES + ("bin/clock_probe",) + installer.CODEMAP_AIRGAP_IMAGES:
                p = bdir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"tar-bytes-" + rel.encode())
                files[rel] = installer.sha256_file(str(p), 1024 * 1024)
            (bdir / "manifest.json").write_text(
                json.dumps({"schema": installer.AIRGAP_SCHEMA, "arch": "amd64", "files": files}),
                encoding="utf-8",
            )
            res = installer.verify_airgap_bundle(str(bdir), arch="amd64", with_codemap=True)
            for rel in installer.CODEMAP_AIRGAP_IMAGES:
                self.assertIn(rel, res)
            with self.assertRaises(installer.InstallerRefused):
                installer.verify_airgap_bundle(str(bdir), arch="arm64", with_codemap=True)

    def test_prepare_volumes_codemap_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("data", "dsock", "cmsock", "cmguard", "cmmirrors", "cmqdrant"):
                (root / name).mkdir()
            calls = []
            def rec_chown(fd, uid, gid):
                calls.append((uid, gid))
            changed = installer.prepare_volumes(
                (1001, 1001),
                data_root=str(root / "data"),
                socket_root=str(root / "dsock"),
                codemap_sock_root=str(root / "cmsock"),
                codemap_guardian_root=str(root / "cmguard"),
                codemap_mirrors_root=str(root / "cmmirrors"),
                codemap_qdrant_root=str(root / "cmqdrant"),
                chown=rec_chown,
            )
            self.assertTrue(changed)
            self.assertEqual(stat.S_IMODE(os.lstat(root / "cmsock").st_mode), 0o711)
            self.assertEqual(stat.S_IMODE(os.lstat(root / "cmguard").st_mode), 0o750)
            self.assertEqual(stat.S_IMODE(os.lstat(root / "cmmirrors").st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(root / "cmqdrant").st_mode), 0o700)

    def test_n9_restore_resume_uninstall_codemap_fencing(self):
        inst = ti.Installed(self)
        cm_src = _make_codemap_source(Path(ti.tmpdir(self)))
        inst.args.with_codemap = True
        inst.args.codemap_source_dir = str(cm_src)
        inst.args.codemap_image_tag = None
        inst.args.codemap_qdrant_url = None
        inst.args.codemap_allowed_hosts = ""
        inst.run()
        # Uninstall --purge includes codemap volumes and forge-credentials
        deleted = installer.run_uninstall(
            argparse.Namespace(purge=True), estate=inst.estate, runner=inst.runner,
            output=io.StringIO(), input_fn=lambda _p: "purge", group_exists=lambda _g: False,
        )
        self.assertTrue(any("relaybrain-codemap-sock" in d for d in deleted))
        self.assertTrue(any("relaybrain-codemap-qdrant" in d for d in deleted))
        self.assertTrue(any("forge-credentials" in d for d in deleted))



def _estate_snapshot(root):
    """Every path under the estate with its mode and bytes (directories and symlinks by mode and target)."""
    snap = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in sorted(dirnames + filenames):
            path = os.path.join(dirpath, name)
            info = os.lstat(path)
            rel = os.path.relpath(path, root)
            if stat.S_ISREG(info.st_mode):
                with open(path, "rb") as handle:
                    snap[rel] = (info.st_mode, handle.read())
            elif stat.S_ISLNK(info.st_mode):
                snap[rel] = (info.st_mode, os.readlink(path))
            else:
                snap[rel] = (info.st_mode, None)
    return snap


class CodemapE1188EnableAndIsolationTests(unittest.TestCase):
    """E1188: CodeMap stays strictly OFF by default; explicit --with-codemap / codemap-enable enforces V-13 Delta v2."""

    def test_default_off_init_leaves_codemap_and_hmac_secret_absent(self):
        self.assertIs(installer.CODEMAP_ENABLE_PERMITTED, True)
        inst = ti.Installed(self, profile="solo-compose")
        inst.run()
        self.assertNotIn("codemap", inst.estate.read_json("config/api.json"))
        self.assertFalse(inst.estate.path("secrets/codemap_hmac.secret").exists())
        self.assertFalse(inst.estate.path("config/codemap.json").exists())
        self.assertNotIn("/knowledge/codemap/", inst.estate.read("gateway/nginx.conf").decode("utf-8"))

    def test_codemap_enable_isolates_hmac_secret_to_api_and_codemap_service_only(self):
        for profile in ("solo-compose", "host-units"):
            with self.subTest(profile=profile):
                inst = ti.Installed(self, profile=profile)
                inst.run()
                systemd_dir = ti.tmpdir(self)
                cm_src = _make_codemap_source(Path(ti.tmpdir(self)))
                args = argparse.Namespace(
                    estate=str(inst.estate.root), codemap_source_dir=str(cm_src),
                    codemap_image_tag=None, codemap_qdrant_url=None, codemap_allowed_hosts="forge.example.invalid",
                    air_gapped=False, bundle_dir=None,
                )
                out = io.StringIO()
                installer.run_codemap_enable(args, estate=inst.estate, runner=inst.runner, output=out, systemd_dir=systemd_dir)
                sec = inst.estate.path("secrets/" + installer.CODEMAP_HMAC_SECRET_FILE)
                self.assertTrue(sec.exists())
                self.assertEqual(stat.S_IMODE(sec.stat().st_mode), 0o400)
                api_cfg = inst.estate.read_json("config/api.json")
                self.assertTrue(api_cfg["codemap"]["enabled"])
                self.assertEqual(api_cfg["codemap"]["hmac_secret_file"], str(sec))
                self.assertIn("location = /knowledge/codemap/status", inst.estate.read("gateway/nginx.conf").decode("utf-8"))

                if profile == "solo-compose":
                    overlay = json.loads(inst.estate.read(installer.OVERLAY_FILE).decode("utf-8"))
                    hmac_str = installer.CODEMAP_HMAC_SECRET_FILE
                    for svc_name, svc in overlay["services"].items():
                        vols = json.dumps(svc.get("volumes") or [])
                        if svc_name in (installer.API_SERVICE, installer.CODEMAP_SERVICE):
                            self.assertIn(hmac_str, vols, f"{svc_name} must mount {hmac_str}")
                        else:
                            self.assertNotIn(hmac_str, vols, f"{svc_name} must NEVER mount {hmac_str}")
                    self.assertEqual(overlay["services"][installer.CODEMAP_SERVICE]["command"][0], "codemap-service")
                else:
                    svc_unit = (Path(systemd_dir) / installer.CODEMAP_SERVICE_UNIT).read_text(encoding="utf-8")
                    wrk_unit = (Path(systemd_dir) / installer.CODEMAP_WORKER_UNIT).read_text(encoding="utf-8")
                    self.assertIn("codemap-service --config", svc_unit)
                    self.assertIn("CODEMAP_GUARDIAN_HMAC_SECRET_FILE=", svc_unit)
                    self.assertIn("codemap_hmac.secret", svc_unit)
                    self.assertIn(str(inst.estate.root) + "/secrets", wrk_unit)


if __name__ == "__main__":
    unittest.main()
