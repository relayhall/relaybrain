"""Kubernetes Helm template, probe, secret-projection, CLI args, and NetworkPolicy contract tests (B6)."""
import ast
import http.server
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from relaybrain import runtime_pg_ingest, runtime_pg_lifecycle, runtime_pg_service
from relaybrain.foundation.postgres import deployment_config as dc

ROOT = Path(__file__).resolve().parents[1]
K8S_DIR = ROOT / "deployment" / "k8s"


def _render_helm_yaml(rel: str, values: dict) -> list[dict]:
    text = (K8S_DIR / "templates" / rel).read_text("utf-8")
    lookup = {
        ".Values.relaybrain.api.replicas": str(values["relaybrain"]["api"]["replicas"]),
        ".Values.relaybrain.api.image": str(values["relaybrain"]["api"]["image"]),
        ".Values.relaybrain.api.port": str(values["relaybrain"]["api"]["port"]),
        ".Values.relaybrain.lifecycle.replicas": str(values["relaybrain"]["lifecycle"]["replicas"]),
        ".Values.relaybrain.lifecycle.image": str(values["relaybrain"]["lifecycle"]["image"]),
        ".Values.relaybrain.lifecycle.port": str(values["relaybrain"]["lifecycle"]["port"]),
        ".Values.relaybrain.ingest.replicas": str(values["relaybrain"]["ingest"]["replicas"]),
        ".Values.relaybrain.ingest.image": str(values["relaybrain"]["ingest"]["image"]),
        ".Values.core.replicas": str(values["core"]["replicas"]),
        ".Values.core.image": str(values["core"]["image"]),
        ".Values.core.port": str(values["core"]["port"]),
        ".Values.core.internalPort": str(values["core"]["internalPort"]),
        ".Values.core.terminationGracePeriodSeconds": str(values["core"]["terminationGracePeriodSeconds"]),
        ".Values.core.realtimeTransport | quote": f'"{values["core"]["realtimeTransport"]}"',
        ".Values.core.lifecycleStorage | quote": f'"{values["core"]["lifecycleStorage"]}"',
        ".Values.core.internalPort | quote": f'"{values["core"]["internalPort"]}"',
        ".Values.core.dbPoolMax | quote": f'"{values["core"]["dbPoolMax"]}"',
        ".Values.postgres.coreHost | quote": f'"{values["postgres"]["coreHost"]}"',
        ".Values.postgres.sslMode | quote": f'"{values["postgres"]["sslMode"]}"',
    }
    for expr, val in lookup.items():
        text = text.replace("{{ " + expr + " }}", val)
    assert "{{" not in text and "}}" not in text, f"unrendered Helm expression in {rel}: {text}"
    return [doc for doc in yaml.safe_load_all(text) if doc is not None]


class K8sManifestContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.values = yaml.safe_load((K8S_DIR / "values.yaml").read_text("utf-8"))

    def test_all_templates_render_clean_yaml_and_cli_flags_match_entrypoints(self):
        entry_mains = {
            "relaybrain-api-deployment.yaml": ("relaybrain-pg-source", runtime_pg_service.main),
            "relaybrain-lifecycle-deployment.yaml": ("relaybrain-pg-lifecycle", runtime_pg_lifecycle.main),
            "relaybrain-ingest-deployment.yaml": ("relaybrain-pg-ingest", runtime_pg_ingest.main),
        }
        for name in sorted(p.name for p in (K8S_DIR / "templates").glob("*.yaml")):
            docs = _render_helm_yaml(name, self.values)
            self.assertTrue(docs, name)
            if name in entry_mains:
                expected_bin, main_fn = entry_mains[name]
                dep = docs[0]
                c0 = dep["spec"]["template"]["spec"]["containers"][0]
                args = c0["args"]
                self.assertEqual(args[0], expected_bin)
                with self.assertRaises(SystemExit) as ex:
                    main_fn(args[1:] + ["--help"])
                self.assertEqual(ex.exception.code, 0, f"{name} args rejected by {expected_bin}: {args}")
                probe_args = [
                    str(Path(tempfile.gettempdir()) / "rb-k8s-nonexistent-cfg.json") if a.startswith("/etc/") else a
                    for a in args[1:]
                ]
                try:
                    rc = main_fn(probe_args)
                except SystemExit as ex2:
                    rc = ex2.code
                self.assertEqual(rc, 3, f"{name} CLI args rejected by argparse for {expected_bin}: {args} (rc={rc})")

    def test_api_readiness_probe_syntax_no_argv_secret_and_executes(self):
        docs = _render_helm_yaml("relaybrain-api-deployment.yaml", self.values)
        probe_cmd = docs[0]["spec"]["template"]["spec"]["containers"][0]["readinessProbe"]["exec"]["command"]
        self.assertEqual(probe_cmd[:2], ["python3", "-c"])
        script = probe_cmd[2]
        self.assertNotIn("$SECRET", script)
        ast.parse(script)

        seen_auth = []

        class _H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen_auth.append(self.headers.get("Authorization"))
                if self.path == "/healthz" and self.headers.get("Authorization") == "Bearer k8s-probe-secret":
                    self.send_response(200)
                else:
                    self.send_response(403)
                self.end_headers()

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                sec_file = Path(tmp) / "channel_secret"
                sec_file.write_text("k8s-probe-secret\n", "utf-8")
                patched = (
                    script.replace("/run/rb/secrets/channel_secret", str(sec_file))
                    .replace(f":{self.values['relaybrain']['api']['port']}/healthz", f":{srv.server_address[1]}/healthz")
                )
                res = subprocess.run([sys.executable, "-c", patched], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(seen_auth, ["Bearer k8s-probe-secret"])
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(2.0)

    def test_init_secrets_projects_kubelet_symlinks_into_0400_regular_files(self):
        for rel in ("relaybrain-api-deployment.yaml", "relaybrain-lifecycle-deployment.yaml", "relaybrain-ingest-deployment.yaml"):
            docs = _render_helm_yaml(rel, self.values)
            pod = docs[0]["spec"]["template"]["spec"]
            init = pod["initContainers"][0]
            self.assertEqual(init["command"][:2], ["python3", "-c"])
            cmd = init["command"][2]
            ast.parse(cmd)
            volumes = {v["name"]: v for v in pod["volumes"]}
            self.assertEqual(volumes["secrets"]["emptyDir"]["medium"], "Memory")

            with tempfile.TemporaryDirectory() as tmp:
                src = Path(tmp) / "secrets-src"
                dst = Path(tmp) / "secrets"
                data_dir = src / "..2026_11_20_03_00_00.12345"
                data_dir.mkdir(parents=True)
                dst.mkdir()
                pw_raw = data_dir / "native_pw"
                pw_raw.write_text("super-secret-pg-pw\n", "utf-8")
                pw_raw.chmod(0o440)
                pem_raw = data_dir / "caller.pem"
                pem_bytes = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
                pem_raw.write_bytes(pem_bytes)
                pem_raw.chmod(0o440)
                (src / "..data").symlink_to(data_dir.name)
                (src / "native_pw").symlink_to("..data/native_pw")
                (src / "caller.pem").symlink_to("..data/caller.pem")

                with self.assertRaises(dc.ConfigRefused):
                    dc.read_password_file(str(src / "native_pw"), "raw")

                patched = cmd.replace("/run/rb/secrets-src", str(src)).replace("/run/rb/secrets", str(dst))
                res = subprocess.run([sys.executable, "-c", patched], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)
                self.assertEqual(res.returncode, 0, res.stderr)
                res_retry = subprocess.run([sys.executable, "-c", patched], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)
                self.assertEqual(res_retry.returncode, 0, f"init-secrets not idempotent on retry: {res_retry.stderr}")

                projected_pw = dst / "native_pw"
                st = os.lstat(projected_pw)
                self.assertTrue(stat.S_ISREG(st.st_mode))
                self.assertEqual(stat.S_IMODE(st.st_mode), 0o400)
                self.assertEqual(dc.read_password_file(str(projected_pw), "projected"), "super-secret-pg-pw")
                self.assertEqual(set(dc.read_public_key_files({"k1": str(dst / "caller.pem")}, "keys")), {"k1"})

    def test_networkpolicy_allows_dns_and_pg_and_s3_egress(self):
        docs = _render_helm_yaml("networkpolicy.yaml", self.values)
        api_np = next(d for d in docs if d["metadata"]["name"] == "relaybrain-api-ingress-and-egress")
        egress_ports = {(p["protocol"], p["port"]) for rule in api_np["spec"]["egress"] for p in rule["ports"]}
        self.assertTrue({("UDP", 53), ("TCP", 53), ("TCP", 5432), ("TCP", 443)} <= egress_ports, egress_ports)


if __name__ == "__main__":
    unittest.main()
