"""RB-11 D-11 deployment material: the gateway template, the compose overlay and the preflight checker,
against a synthetic deployment tree (no docker, no deployment values)."""
import importlib.util, io, json, os, pathlib, re, tempfile, unittest
from contextlib import redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parents[1] / "deployment" / "governor"
spec = importlib.util.spec_from_file_location("preflight_governor", ROOT / "preflight_governor.py")
pf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pf)

READ = """    location = /knowledge/search {
      limit_except POST { deny all; }
      proxy_pass http://source:8765/knowledge/search;
    }
    location = /knowledge/get {
      limit_except POST { deny all; }
      proxy_pass http://source:8765/knowledge/get;
    }
"""


def nginx(write_block, allow=True):
    head = "  server {\n    client_max_body_size 64k;\n" + ("    allow 10.0.0.9;\n    deny all;\n" if allow else "")
    return head + READ + write_block + "    location / { return 404; }\n  }\n"


class DeployMaterialTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.cred = self.root / "kf-governor" / "credential"
        self.config = {"drivers": [{"type": "fts"}, {"type": "kf"}],
                       "kf": {"broker_url": "http://broker.invalid:8940", "credential_file": "/run/relaybrain-kf/credential"},
                       **json.loads((ROOT / "config.governor.example.json").read_text())}
        self.config.pop("_about")
        self.compose = {"services": {"source": {"volumes": [
            {"type": "bind", "source": str(self.cred), "target": pf.TARGET, "read_only": True, "bind": {"create_host_path": False}}]},
            "gateway": {"volumes": []}}}
        self.template = (ROOT / "gateway-write-locations.conf").read_text()

    def tearDown(self):
        self.tmp.cleanup()

    def run_pf(self, *extra, config=None, compose=None, conf=None):
        (self.root / "config.json").write_text(json.dumps(config or self.config))
        (self.root / "compose.json").write_text(json.dumps(compose or self.compose))
        (self.root / "nginx.conf").write_text(conf if conf is not None else nginx(self.template))
        out = io.StringIO()
        with redirect_stdout(out):
            rc = pf.main(["--config", str(self.root / "config.json"), "--compose-json", str(self.root / "compose.json"),
                          "--nginx", str(self.root / "nginx.conf"), "--credential", str(self.cred), "--uid", str(os.getuid()),
                          *extra])
        return rc, out.getvalue()

    def test_the_template_has_exactly_the_write_and_status_locations(self):
        locs = re.findall(r"location = (\S+)", self.template)
        self.assertEqual(locs, ["/knowledge/write/propose", "/knowledge/write/document/propose",
                                "/knowledge/write/media/propose", "/knowledge/write/preview",
                                "/knowledge/write/commit", "/knowledge/document/status",
                                "/knowledge/documents/resolve"])
        self.assertEqual(self.template.count("limit_except POST { deny all; }"), 5)
        self.assertEqual(self.template.count("limit_except PUT { deny all; }"), 2)
        code = [line for line in self.template.splitlines() if not line.strip().startswith("#")]
        self.assertFalse([line for line in code if "location / " in line])

    def test_a_correct_tree_passes_and_the_missing_credential_is_pending(self):
        rc, out = self.run_pf("--allow", "10.0.0.9")
        self.assertEqual(rc, 0, out)
        self.assertIn("PENDING  governor credential absent", out)
        rc, out = self.run_pf("--allow", "10.0.0.9", "--strict")
        self.assertEqual(rc, 1)
        self.cred.parent.mkdir()
        self.cred.write_text("x" * 64)
        self.cred.chmod(0o400)
        rc, out = self.run_pf("--allow", "10.0.0.9", "--strict")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("FAIL", out)

    def test_each_defect_fails(self):
        bad_configs = [
            {**self.config, "governor": {**self.config["governor"], "credential_file": "/run/relaybrain-kf/credential"}},
            {**self.config, "governor": {**self.config["governor"], "proposal_ttl_seconds": 600}},
            {**self.config, "governor": {**self.config["governor"], "surprise": 1}},
            {**self.config, "drivers": [{"type": "fts"}]},
            {k: v for k, v in self.config.items() if k != "governor"},
        ]
        for config in bad_configs:
            self.assertEqual(self.run_pf(config=config)[0], 1, config)
        writable = json.loads(json.dumps(self.compose))
        writable["services"]["source"]["volumes"][0]["read_only"] = False
        leaked = json.loads(json.dumps(self.compose))
        leaked["services"]["gateway"]["volumes"] = [dict(self.compose["services"]["source"]["volumes"][0])]
        for compose in (writable, leaked):
            self.assertEqual(self.run_pf(compose=compose)[0], 1)
        for conf in (nginx(""), nginx(self.template + self.template.replace("commit", "delete")),
                     nginx(self.template.replace("limit_except POST { deny all; }", "", 1)),
                     nginx(self.template).replace("    location / { return 404; }\n", ""),
                     nginx(self.template, allow=False),
                     nginx(self.template).replace("    location / { return 404; }\n", "    # location / { return 404; }\n"),
                     # DD-2 §9.3: the status read must be reachable, POST-only and on the same source path
                     nginx(re.sub(r"    location = /knowledge/document/status \{.*?\n    \}\n", "", self.template, flags=re.S)),
                     nginx(self.template.replace("limit_except POST { deny all; }\n      proxy_pass http://source:8765/knowledge/document/status;",
                                                 "proxy_pass http://source:8765/knowledge/document/status;")),
                     nginx(self.template.replace("proxy_pass http://source:8765/knowledge/document/status;",
                                                 "proxy_pass http://source:8765/knowledge/get;"))):
            self.assertEqual(self.run_pf("--allow", "10.0.0.9", conf=conf)[0], 1)

    def test_the_overlay_binds_the_credential_alone_and_read_only(self):
        text = (ROOT / "compose.governor.overlay.yml").read_text()
        self.assertIn("target: /run/relaybrain-kf-governor/credential", text)
        self.assertIn("read_only: true", text)
        self.assertIn("create_host_path: false", text)
        self.assertEqual(text.count("- type: bind"), 1)


class RuntimeWiringTests(unittest.TestCase):
    """runtime.build: a `governor` block adds the three write routes; without it the application is exactly the
    read-only one (the same single-argument application(service) call); the governor needs one kf driver."""

    def config(self, root, **over):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        pub = root / "key.pem"
        pub.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        (root / "channel").write_text("c" * 32)
        (root / "snapshot.jwt").write_text("")
        cfg = {"control_db": str(root / "control.db"), "cas": str(root / "cas"), "channel_secret_file": str(root / "channel"),
               "public_key_files": {"k": str(pub)}, "issuer": "synthetic-core", "audience": "synthetic-source",
               "categories": ["relaybrain:note", "kf:private", "kf:project", "kf:shared", "kf:source", "kf:public", "kf:group"],
               "drivers": [{"type": "kf"}],
               "lifecycle": {"snapshot_file": str(root / "snapshot.jwt"), "public_key_files": {"l": str(pub)}, "config_version": "v1"},
               "kf": {"broker_url": "http://broker.invalid:8940", "credential_file": "/nonexistent/kf-read", "identity_map": []},
               "governor": {"credential_file": "/nonexistent/kf-governor"}, **over}
        path = root / "config.json"
        path.write_text(json.dumps({k: v for k, v in cfg.items() if v is not None}))
        return path

    def post(self, app):
        from starlette.testclient import TestClient
        with TestClient(app) as client:
            return client.post("/knowledge/write/propose", json={}, headers={"Authorization": "Bearer " + "c" * 32})

    def test_the_governor_block_wires_the_write_routes(self):
        from relaybrain import runtime
        with tempfile.TemporaryDirectory() as tmp:
            r = self.post(runtime.build(self.config(pathlib.Path(tmp))))
            self.assertEqual((r.status_code, r.json()["code"]), (400, "content_invalid"))
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.post(runtime.build(self.config(pathlib.Path(tmp), governor=None))).status_code, 404)

    def test_the_governor_needs_exactly_one_kf_driver(self):
        from relaybrain import runtime
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "exactly one kf driver"):
                runtime.build(self.config(pathlib.Path(tmp), drivers=[{"type": "fts"}]))


if __name__ == "__main__":
    unittest.main()
