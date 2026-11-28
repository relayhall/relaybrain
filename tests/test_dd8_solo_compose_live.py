"""DD-8 review round 1, B-DD8-2 and B-DD8-3, for real in disposable containers (card e1740c69), including one
document digested end to end by a worker in the DD-3 container shape.

Needs Docker with compose and the images init builds, tagged RB_TEST_DD8_IMAGE_TAG, built from this tree exactly as
Operations.build_images builds them (installer.IMAGE_BUILDS):

    RB_TEST_DD8_IMAGE_TAG=<tag> python -m unittest test_dd8_solo_compose_live

The overlay is the one init renders for an estate (test_installer.Installed), reduced to relaybrain-api,
relaybrain-ingest and relaybrain-digest (and the never started lifecycle and gateway), each with network_mode none (no probe here needs a network) and without the
host clockd socket bind; their users, capabilities, read-only roots, volumes, tmpfs and environment are the rendered
ones. The volumes are prepared by the very command init issues (Operations.prepare_volumes, a real `compose run`).
The compose projects are LANE_NAME_PREFIX + "-dd8" / "-dd8raw" (or RB_TEST_DD8_PROJECT); everything is removed at the
end, volumes included."""
import json
import os
import subprocess
import time
import unittest

from relaybrain import installer
import test_installer

TAG = os.environ.get("RB_TEST_DD8_IMAGE_TAG", "")
PROJECT = os.environ.get("RB_TEST_DD8_PROJECT") or (
    os.environ["LANE_NAME_PREFIX"] + "-dd8" if os.environ.get("LANE_NAME_PREFIX") else "rbdd8")
SERVICES = (installer.API_SERVICE, installer.INGEST_SERVICE, installer.DIGEST_SERVICE, installer.LIFECYCLE_SERVICE,
            installer.GATEWAY_SERVICE)  # the last two are never started; restore's `compose stop` names them

# As the service uid: the owner and mode of the volume and its directories, and a file created, read back and removed
# in cas/ and in staging/.
VOLUME_PROBE = r"""
import json, os, stat, sys
out = {"id": [os.getuid(), os.getgid()]}
for d in ("/var/lib/relaybrain", "/var/lib/relaybrain/cas", "/var/lib/relaybrain/staging", "/run/relaybrain-digest"):
    try:
        s = os.lstat(d)
        out[d] = [s.st_uid, s.st_gid, oct(stat.S_IMODE(s.st_mode))]
    except OSError as e:
        out[d] = type(e).__name__
for d in ("cas", "staging"):
    p = "/var/lib/relaybrain/%s/probe-%s" % (d, sys.argv[1])
    try:
        with open(p, "xb") as fh:
            fh.write(b"written by " + sys.argv[1].encode())
        with open(p, "rb") as fh:
            out[d] = fh.read().decode()
        os.unlink(p)
    except OSError as e:
        out[d] = type(e).__name__
print(json.dumps(out))
"""

# The ingest worker's client (relaybrain.digester.DigesterClient) with the uid its configuration names.
CLIENT = r"""
import json, sys
from relaybrain import digester
client = digester.DigesterClient(sys.argv[1], expected_supervisor_uid=int(sys.argv[2]))
try:
    print(json.dumps({"status": client.status()}))
except Exception as e:
    print(json.dumps({"error": type(e).__name__, "detail": str(e)}))
"""

# A process that is NOT the configured supervisor uid, serving the same protocol's status answer on a socket.
IMPOSTOR = r"""
import json, os, socket
path = "/s/digest.sock"
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
os.chmod(path, 0o666)
srv.listen(4)
print("ready", flush=True)
while True:
    conn, _ = srv.accept()
    try:  # a client that refuses the peer closes without a request
        req = json.loads(conn.recv(8192).decode().strip())
        conn.sendall((json.dumps({"protocol_version": req["protocol_version"], "request_id": req["request_id"],
                                  "status": "ok", "retired": [], "slots": 3}) + "\n").encode())
    except Exception:
        pass
    finally:
        conn.close()
"""

# Inside the digest container (root, its capability set): a /proc census of the supervisor, the workers and the
# reapers for the given seconds, ending one second after the first worker was seen. The image has no ps. Every pid is
# read again on every pass and its latest state kept: a fork shows the supervisor's command line until its exec.
WATCH = r"""
import json, os, sys, time
deadline, me, seen, first = time.monotonic() + float(sys.argv[1]), str(os.getpid()), {}, None
KEYS = ("PPid", "Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp")
while time.monotonic() < deadline and not (first and time.monotonic() > first + 1.0):
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or pid == me:
            continue
        try:
            cmd = open("/proc/%s/cmdline" % pid, "rb").read().replace(b"\0", b" ").decode().strip()
            if not any(k in cmd for k in ("relaybrain-digest", "relaybrain.digest_worker", "relaybrain.digest_reaper")):
                continue
            st = {}
            for line in open("/proc/%s/status" % pid):
                k, _, v = line.partition(":")
                if k in KEYS:
                    st[k] = " ".join(v.split())
        except OSError:
            continue
        seen[pid] = dict(cmd=cmd[:160], **st)
        if "relaybrain.digest_worker" in cmd and first is None:
            first = time.monotonic()
print(json.dumps(seen))
"""

# The ingest side (relaybrain-ingest as PUID:PGID): status, then one document digested through the configured client.
E2E = r"""
import json, os, sys
from relaybrain import digester
client = digester.DigesterClient(sys.argv[1], expected_supervisor_uid=int(sys.argv[2]))
out = {"status_before": client.status()}
p = "/var/lib/relaybrain/staging/e2e-digest.txt"
with open(p, "wb") as fh:
    fh.write(b"RelayBrain end to end digest through a worker slot")
results = []
for _ in range(3):
    r = client.digest_path(p, "text/plain", timeout=150)
    results.append({"type": type(r).__name__, "text": getattr(r, "text", None), "reason": getattr(r, "reason", None)})
os.unlink(p)
out["digests"] = results
out["status_after"] = client.status()
print(json.dumps(out))
"""


def _docker(*args, check=True, timeout=300):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, check=check,
                          stdin=subprocess.DEVNULL)


def _last_json(raw):
    lines = [ln for ln in (raw.decode() if isinstance(raw, bytes) else raw).splitlines() if ln.startswith("{")]
    return json.loads(lines[-1])


class SoloComposeEstate:
    """An estate rendered by init, its overlay reduced as the module docstring says, and Operations on a real runner."""

    def __init__(self, test, project):
        self.inst = test_installer.Installed(test)
        self.inst.run()
        doc = json.loads(self.inst.estate.read(installer.OVERLAY_FILE))
        services = {}
        for name in SERVICES:
            svc = dict(doc["services"][name])
            if not svc["image"].startswith("sha256:"):
                svc["image"] = name + ":" + TAG
            svc.pop("networks", None)
            svc["network_mode"] = "none"
            svc["volumes"] = [v for v in svc["volumes"] if v.get("source") != installer.CLOCKD_SOCKET_DIR]
            services[name] = svc
        self.overlay = {"services": services, "volumes": doc["volumes"]}
        self.inst.estate.write(installer.OVERLAY_FILE, json.dumps(self.overlay, indent=2).encode(), 0o644)
        self.state = dict(self.inst.estate.read_json(installer.STATE_FILE), core_project=project)
        self.project = project
        self.ops = installer.Operations(self.inst.estate, self.state, installer.Runner())
        test.addCleanup(self.down)

    def down(self):
        subprocess.run(["docker", "compose", "--project-name", self.project, "--file",
                        str(self.inst.estate.root / installer.OVERLAY_FILE), "down", "--volumes", "--remove-orphans",
                        "--timeout", "5"], capture_output=True, timeout=300, stdin=subprocess.DEVNULL)

    def run_python(self, service, code, *args):
        return _last_json(self.ops.compose("run", "--rm", "--no-deps", "--entrypoint", "python", service, "-I", "-c",
                                           code, *args, timeout=300))


@unittest.skipUnless(TAG, "needs Docker compose and the init images (set RB_TEST_DD8_IMAGE_TAG)")
class DataVolumeOwnershipLive(unittest.TestCase):
    """B-DD8-2: after init's prepare step the API and the ingest worker, as PUID:PGID, create and read files in cas/
    and staging/; without it (the negative control) they cannot."""

    def test_api_and_ingest_write_and_read_cas_and_staging_after_init_prepared_the_volumes(self):
        est = SoloComposeEstate(self, PROJECT)
        est.ops.prepare_volumes()
        puid = [est.state["puid"], est.state["pgid"]]
        for service in (installer.API_SERVICE, installer.INGEST_SERVICE):
            out = est.run_python(service, VOLUME_PROBE, service)
            self.assertEqual(out["id"], puid, out)
            for d in ("/var/lib/relaybrain", "/var/lib/relaybrain/cas", "/var/lib/relaybrain/staging"):
                self.assertEqual(out[d], puid + ["0o700"], (service, d, out))
            self.assertEqual(out["/run/relaybrain-digest"], [installer.DIGEST_UID, installer.DIGEST_GID, "0o711"], out)
            self.assertEqual(out["cas"], "written by " + service, out)
            self.assertEqual(out["staging"], "written by " + service, out)

    def test_negative_control_a_fresh_volume_is_root_owned_and_refuses_the_service_uid(self):
        est = SoloComposeEstate(self, PROJECT + "raw")
        out = est.run_python(installer.API_SERVICE, VOLUME_PROBE, "raw")
        self.assertEqual(out["/var/lib/relaybrain"][:2], [0, 0], out)
        self.assertEqual(out["/var/lib/relaybrain/cas"], "FileNotFoundError", out)
        self.assertEqual(out["cas"], "FileNotFoundError", out)  # cas/ cannot even be created (PermissionError below)
        mk = est.run_python(installer.API_SERVICE, "import json,os\ntry:\n os.mkdir('/var/lib/relaybrain/cas')\n"
                                                   " print(json.dumps({'mkdir':'ok'}))\nexcept OSError as e:\n"
                                                   " print(json.dumps({'mkdir':type(e).__name__}))\n")
        self.assertEqual(mk, {"mkdir": "PermissionError"})


@unittest.skipUnless(TAG, "needs Docker compose and the init images (set RB_TEST_DD8_IMAGE_TAG)")
class DigesterPeerUidLive(unittest.TestCase):
    """B-DD8-3: the digest service started from the rendered overlay answers the ingest worker's client, which checks
    SO_PEERCRED against the uid config/ingest.json names; a socket served by another uid is refused."""

    def test_the_configured_client_accepts_the_digest_container_and_refuses_another_uid(self):
        est = SoloComposeEstate(self, PROJECT)
        est.ops.prepare_volumes()
        expected = est.inst.estate.read_json("config/ingest.json")["digester"]["uid"]
        socket_path = est.inst.estate.read_json("config/ingest.json")["digester"]["socket"]
        est.ops.compose("up", "--detach", "--no-deps", installer.DIGEST_SERVICE, timeout=300)
        answer = None
        for _ in range(60):
            answer = est.run_python(installer.INGEST_SERVICE, CLIENT, socket_path, str(expected))
            if "status" in answer:
                break
            time.sleep(1)
        self.assertEqual(answer.get("status", {}).get("status"), "ok", answer)
        self.assertEqual(answer["status"]["slots"], 3, answer)

        # Another uid behind a socket: the same client (same expected uid) refuses it before sending anything.
        image = installer.API_SERVICE + ":" + TAG
        volume, name = PROJECT + "-impsock", PROJECT + "-impostor"
        self.addCleanup(lambda: (_docker("rm", "--force", name, check=False),
                                 _docker("volume", "rm", "--force", volume, check=False)))
        _docker("volume", "create", volume)
        other = 4242  # neither the supervisor's uid, nor the PUID, nor a slot uid
        _docker("run", "--rm", "--user", "0:0", "--network", "none", "-v", volume + ":/s", "--entrypoint", "chown",
                image, "%d:%d" % (other, other), "/s")
        _docker("run", "--detach", "--name", name, "--user", "%d:%d" % (other, other), "--network",
                "none", "--read-only", "--cap-drop", "ALL", "-v", volume + ":/s", "--entrypoint", "python", image,
                "-I", "-c", IMPOSTOR)
        for _ in range(30):
            if "ready" in _docker("logs", name, check=False).stdout:
                break
            time.sleep(1)

        def client(uid):
            out = _docker("run", "--rm", "--user", "%d:%d" % (est.state["puid"], est.state["pgid"]), "--network",
                          "none", "--read-only", "--cap-drop", "ALL", "-v", volume + ":/s", "--entrypoint", "python",
                          image, "-I", "-c", CLIENT, "/s/digest.sock", str(uid))
            return _last_json(out.stdout)
        refused = client(expected)
        self.assertEqual(refused.get("error"), "DigesterProtocolError", refused)
        self.assertIn("SO_PEERCRED", refused.get("detail", ""), refused)
        control = client(other)  # the refusal is the uid check: the same socket passes with its own uid
        self.assertEqual(control.get("status", {}).get("status"), "ok", control)

    def test_a_document_is_digested_end_to_end_by_a_worker_on_its_slot_uid(self):
        """The ingest side submits a document and gets its digest back from a fresh worker: no slot retires at start,
        the supervisor holds exactly CAP_SETUID and CAP_SETGID (effective, permitted and bounding), and the worker runs
        under its slot uid with no capability in any set."""
        import threading
        est = SoloComposeEstate(self, PROJECT + "e2e")
        est.ops.prepare_volumes()
        cfg = est.inst.estate.read_json("config/ingest.json")["digester"]
        est.ops.compose("up", "--detach", "--no-deps", installer.DIGEST_SERVICE, timeout=300)
        answer = {}
        for _ in range(60):
            answer = est.run_python(installer.INGEST_SERVICE, CLIENT, cfg["socket"], str(cfg["uid"]))
            if "status" in answer:
                break
            time.sleep(1)
        self.assertEqual(answer.get("status", {}).get("retired"), [], answer)
        census = {}

        def watch():
            census["out"] = est.ops.compose("exec", "-T", installer.DIGEST_SERVICE, "python", "-I", "-c", WATCH, "60",
                                            timeout=120)
        watcher = threading.Thread(target=watch)
        watcher.start()
        time.sleep(1.5)
        result = est.run_python(installer.INGEST_SERVICE, E2E, cfg["socket"], str(cfg["uid"]))
        watcher.join(150)
        seen = _last_json(census.get("out", b"{}"))
        print("E2E-EVIDENCE " + json.dumps({"result": result, "census": seen}), flush=True)
        self.assertEqual(result["status_before"]["retired"], [], result)
        self.assertEqual(result["status_after"]["retired"], [], result)
        for digest in result["digests"]:
            self.assertEqual(digest["type"], "Derived", result)
            self.assertIn("end to end digest through a worker slot", digest["text"], result)
        supervisors = [v for v in seen.values() if v["PPid"] == "1" and "python" in v["cmd"]
                       and v["cmd"].endswith("relaybrain-digest")]
        self.assertEqual(len(supervisors), 1, seen)
        sup = supervisors[0]
        self.assertEqual(sup["Uid"], "%d %d %d %d" % ((installer.DIGEST_UID,) * 4), sup)
        for key in ("CapEff", "CapPrm", "CapBnd"):
            self.assertEqual(int(sup[key], 16), (1 << 6) | (1 << 7), (key, sup))  # CAP_SETGID 6, CAP_SETUID 7
        self.assertEqual(int(sup["CapAmb"], 16), 0, sup)
        self.assertEqual(sup["NoNewPrivs"], "1", sup)
        workers = [v for v in seen.values() if "relaybrain.digest_worker" in v["cmd"]]
        self.assertTrue(workers, seen)
        slot_uids = {installer.DIGEST_UID_BASE + s for s in range(installer.DIGEST_SLOTS)}
        for w in workers:
            uids = {int(u) for u in w["Uid"].split()}
            self.assertEqual(len(uids), 1, w)
            self.assertIn(next(iter(uids)), slot_uids, w)
            self.assertEqual({int(g) for g in w["Gid"].split()}, uids, w)
            for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
                self.assertEqual(int(w[key], 16), 0, (key, w))
            self.assertEqual(w["NoNewPrivs"], "1", w)


GOVERNOR_DIGESTER_PROBE = r"""
import json, pathlib, sys, tempfile
from relaybrain import governor
probe = governor.make_digester_probe(sys.argv[1], expected_supervisor_uid=int(sys.argv[2]))
pdf = (
    b"%PDF-1.7\n"
    b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
    b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
    b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >> endobj\n"
    b"4 0 obj << /Length 31 >> stream\nBT /F1 12 Tf (Hello DD8) Tj ET\nendstream endobj\n"
    b"xref\n0 5\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n"
    b"0000000115 00000 n \n0000000202 00000 n \ntrailer << /Size 5 /Root 1 0 R >>\nstartxref\n284\n%%EOF\n"
)
evil = (
    b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >> endobj\n"
    b"2 0 obj << /Type /Pages /Kids [] /Count 1 >> endobj\n"
    b"3 0 obj << /S /Java#53cript /J#53 (app.alert\\(1\\)) >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n"
)
with tempfile.TemporaryDirectory() as tmp:
    p_ok = pathlib.Path(tmp) / "ok.pdf"
    p_ok.write_bytes(pdf)
    ok_res = probe(p_ok, "application/pdf")
    p_evil = pathlib.Path(tmp) / "evil.pdf"
    p_evil.write_bytes(evil)
    try:
        probe(p_evil, "application/pdf")
        evil_code = "accepted"
    except governor.Refusal as ref:
        evil_code = ref.code
print(json.dumps({"ok_pages": ok_res["pages"], "checks": [c["check"] for c in ok_res["scan"]], "evil_code": evil_code}))
"""


@unittest.skipUnless(TAG, "needs Docker compose and the init images (set RB_TEST_DD8_IMAGE_TAG)")
class GovernorToDigestContainerLive(unittest.TestCase):
    """DD-8 live container proof: Governor's make_digester_probe inside relaybrain-api probes a real PDF via pypdfium2
    and refuses hostile PDF active content over the shared relaybrain-digest-sock volume."""

    def test_governor_in_api_container_probes_real_pdf_and_refuses_hostile_pdf_over_digest_socket(self):
        est = SoloComposeEstate(self, PROJECT + "gov")
        est.ops.prepare_volumes()
        expected = est.inst.estate.read_json("config/ingest.json")["digester"]["uid"]
        socket_path = est.inst.estate.read_json("config/ingest.json")["digester"]["socket"]
        # Mount the digest socket volume read-only into relaybrain-api for Governor binary document probing
        est.overlay["services"][installer.API_SERVICE]["volumes"].append(
            {"type": "volume", "source": installer.DIGEST_SOCK_VOLUME, "target": "/run/relaybrain-digest",
             "read_only": True, "volume": {"nocopy": True}}
        )
        est.inst.estate.write(installer.OVERLAY_FILE, json.dumps(est.overlay, indent=2).encode(), 0o644)
        est.ops.compose("up", "--detach", "--no-deps", installer.DIGEST_SERVICE, timeout=300)
        for _ in range(60):
            ans = est.run_python(installer.INGEST_SERVICE, CLIENT, socket_path, str(expected))
            if "status" in ans:
                break
            time.sleep(1)
        out = est.run_python(installer.API_SERVICE, GOVERNOR_DIGESTER_PROBE, socket_path, str(expected))
        self.assertEqual(out["ok_pages"], 1, out)
        self.assertEqual(out["checks"], ["type", "structure", "active-content", "encryption", "secret-scan", "malware"])
        self.assertEqual(out["evil_code"], "active_content", out)


if __name__ == "__main__":
    unittest.main()
