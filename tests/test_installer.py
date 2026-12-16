"""relaybrain install (default store N6; D1 §3, §4): the design rules the installer must keep, each with a mutant in
scripts/installer_mutation_proof.py.

B1  every module attribute the installer calls exists (an AST census over the installer's own source).
B2  the clock check never passes by default: only a synchronized kernel and one active discipline daemon pass.
B3  init issues the operational steps in the design's order through the runner (PostgreSQL, roles, migrations,
    images, clockd unit); apply-return bootstraps and binds; soak-lifecycle starts lifecycle, waits for a fresh
    checkpoint, then starts the API.
B4  verify reports the smoke search as not run; it never prints a result it did not obtain.
B5  every file a container or unit reads belongs to the core's PUID:PGID.
B6  the host-units primary identity is the running container's, settable and cross-checked from the CLI.
B7  every `relaybrain install` command line in the README and docs/installer.md parses with the real parser.
B8  the clock helper's digest is mandatory and never taken from the air-gapped bundle that carries the binary.
B10 traversal and symbolic-link guards on every read and write.
"""
import argparse
import ast
import inspect
import hashlib
import shutil
import base64
import io
import json
import os
import re
import shlex
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from relaybrain import installer
from relaybrain.foundation.postgres import clock_collector as cc

ROOT = Path(__file__).resolve().parents[1]
INSTALLER_SOURCE = Path(inspect.getsourcefile(installer))
PUID, PGID = 1002, 1002
SYSTEMCTL_ONE_ACTIVE = (b"Id=systemd-timesyncd.service\nActiveState=active\nInvocationID=" + b"a" * 32 + b"\n\n"
                        b"Id=chrony.service\nActiveState=inactive\nInvocationID=\n\n"
                        b"Id=chronyd.service\nActiveState=inactive\nInvocationID=\n")


def tmpdir(test):
    path = os.path.realpath(tempfile.mkdtemp())
    test.addCleanup(lambda: __import__("shutil").rmtree(path, ignore_errors=True))
    return path


class Recorder:
    """The runner seam: records every argv (and stdin, user) and answers from a table of (predicate, bytes)."""

    def __init__(self, answers=()):
        self.calls = []
        self.answers = list(answers)
        self.query_answers = []

    def __call__(self, argv, *, input_bytes=None, timeout=None, user=None, secret=False, interactive=False):
        self.calls.append({"argv": list(argv), "input": input_bytes, "user": user, "secret": secret,
                           "interactive": interactive})
        for predicate, answer in self.answers:
            if predicate(argv):
                if isinstance(answer, Exception):
                    raise answer
                return answer(argv) if callable(answer) else answer
        if argv[:3] == ["docker", "image", "inspect"]:
            # A digest resolves to itself (the containerd store's id); any other reference to a fixed local id.
            return (argv[-1] if argv[-1].startswith("sha256:") else "sha256:" + "f" * 64).encode() + b"\n"
        if argv[:2] == ["systemctl", "show"] and "--property=ActiveState" in argv:
            return b"active\n"
        if argv[:2] == ["systemctl", "show"] and "--property=Id,ActiveState,InvocationID" in argv:
            return SYSTEMCTL_ONE_ACTIVE
        if argv[:3] == ["docker", "network", "inspect"]:
            return b'[{"Subnet":"172.30.0.0/16","Gateway":"172.30.0.1"}]\n'
        if "relaybrain-pg-migrate" in argv or any(a.endswith("/relaybrain-pg-migrate") for a in argv):
            return b'{"ok": true, "version": 0}\n' if "status" in argv else b'{"ok": true, "version": 20}\n'
        if "activate-embedder" in argv:
            return b'{"ok": true, "generation_id": "11111111-1111-4111-8111-111111111111", "epoch": 1, "index": "rb_model.projection_hnsw_test"}\n'
        if "psql" in " ".join(argv) and "-A" in " ".join(argv) and input_bytes is not None:
            # A fresh store (init) and a store holding nothing but this install (apply-return), unless a test says
            # otherwise through query_answers (a substring of the SQL, the answer).
            for marker, answer in self.query_answers:
                if marker in input_bytes:
                    return answer
            if b"pg_catalog.pg_namespace" in input_bytes:
                return b"0\n"
            if b"rb_access.channel_logins" in input_bytes:
                return b"0|0|0|0|0\n"
        return b""

    def argvs(self):
        return [c["argv"] for c in self.calls]


class Probes:
    """Host facts for check_host; every field is explicit (no fact defaults to passing here either)."""

    def __init__(self, **overrides):
        self.facts = dict(platform="linux", euid=0, systemd=True, daemon=("systemd-timesyncd.service", "a" * 32),
                          rtcsync=False, synchronized=True,
                          docker={"SecurityOptions": ["name=seccomp,profile=builtin"], "OperatingSystem": "Ubuntu"},
                          backend=["b" * 64], backend_pid=4242, ids=(PUID, PGID), networks={"relayhall_relayhall-network": {}},
                          account=None, passwd=None, pg=["c" * 64],
                          pg_networks={"relaybrain_relaybrain-internal": {"NetworkID": "d" * 64,
                                                                          "IPAddress": "172.28.0.10"}},
                          gateway=["e" * 64], ingest=["f" * 64], digest=["9" * 64],
                          ingest_state={"Running": True, "Health": {"Status": "healthy"}},
                          digest_state={"Running": True, "Health": {"Status": "healthy"}},
                          uid_known=True, gid_known=True)
        self.facts.update(overrides)

    def platform(self):
        return self.facts["platform"]

    def euid(self):
        return self.facts["euid"]

    def systemd(self):
        return self.facts["systemd"]

    def discipline_daemon(self):
        value = self.facts["daemon"]
        if isinstance(value, Exception):
            raise value
        return value

    def chrony_rtcsync(self):
        return self.facts["rtcsync"]

    def synchronized(self):
        return self.facts["synchronized"]

    def docker_info(self):
        return self.facts["docker"]

    def containers(self, project, service):
        return {"relayhall-backend": self.facts["backend"], installer.PG_SERVICE: self.facts["pg"],
                installer.GATEWAY_SERVICE: self.facts["gateway"],
                installer.INGEST_SERVICE: self.facts["ingest"],
                installer.DIGEST_SERVICE: self.facts["digest"]}.get(service, [])

    def inspect(self, ref):
        if ref == self.facts["backend"][0]:
            return {"State": {"Pid": self.facts["backend_pid"], "Running": True},
                    "NetworkSettings": {"Networks": self.facts["networks"]}}
        if self.facts["pg"] and ref == self.facts["pg"][0]:
            return {"Id": ref, "NetworkSettings": {"Networks": self.facts["pg_networks"]}}
        if self.facts["ingest"] and ref == self.facts["ingest"][0]:
            return {"Id": ref, "State": dict(self.facts["ingest_state"])}
        if self.facts["digest"] and ref == self.facts["digest"][0]:
            return {"Id": ref, "State": dict(self.facts["digest_state"])}
        return {"NetworkSettings": {"Networks": {"relayhall_relayhall-network": {"IPAddress": "172.30.0.5"}}}}

    def process_ids(self, pid):
        return self.facts["ids"]

    def account_refusal(self, uid, projects):
        return self.facts["account"]

    def uid_known(self, uid):
        return self.facts["uid_known"]

    def gid_known(self, gid):
        return self.facts["gid_known"]

    def passwd_entry(self, name):
        return self.facts["passwd"]


def init_args(**overrides):
    values = dict(profile="solo-compose", core_project="relayhall", backend_service="relayhall-backend",
                  core_network=None, service_user=None, venv="/opt/relaybrain/venv", source_dir="/src/relaybrain",
                  image_tag="local", clock_probe=None, clock_probe_sha256=None, subnet="172.28.0.0/24",
                  endpoint_host="relaybrain-gateway", snapshot_dir=None, primary_container_id=None,
                  primary_network_id=None, primary_address=None, air_gapped=False, bundle_dir=None,
                  accept_docker_group=True, backup_retention_days=30)
    values.update(overrides)
    return argparse.Namespace(**values)


class Installed:
    """A real estate directory written by run_init, with the host, Docker and systemd behind the recorder."""

    def __init__(self, test, profile="solo-compose", probes=None, answers=(), **args):
        self.test = test
        self.base = tmpdir(test)
        self.estate_dir = os.path.join(self.base, "estate")
        os.mkdir(self.estate_dir)
        self.systemd_dir = os.path.join(self.base, "systemd")
        os.mkdir(self.systemd_dir)
        self.helper = os.path.join(self.base, "clock_probe")
        Path(self.helper).write_bytes(b"\x7fELF test helper bytes")
        self.helper_sha = __import__("hashlib").sha256(b"\x7fELF test helper bytes").hexdigest()
        self.chowned = {}
        self.estate = installer.Estate(self.estate_dir, chown=self.chown)
        self.runner = Recorder(answers)
        self.probes = probes or Probes()
        self.output = io.StringIO()
        self.source = str(ROOT)  # the deployment files come from the source tree, as in an install
        defaults = dict(clock_probe=self.helper, clock_probe_sha256=self.helper_sha, source_dir=self.source)
        if profile == "host-units":
            defaults.update(profile="host-units", service_user="relaybrain", snapshot_dir=self.base)
            self.probes.facts["passwd"] = ["relaybrain", "x", str(PUID), str(PGID), "", "/", "/usr/sbin/nologin"]
        defaults.update(args)
        self.args = init_args(**defaults)

    def chown(self, fd, uid, gid):
        path = fd_path(fd)
        self.chowned[os.path.realpath(path) if not os.path.basename(path).startswith(".rb-") else path] = (uid, gid)

    def run(self, input_fn=None):
        with mock.patch.object(installer, "check_venv", lambda venv: venv), \
                mock.patch.object(installer.cc, "HostCollector", FakeCollector):
            return installer.run_init(self.args, estate=self.estate, probes=self.probes, runner=self.runner,
                                      output=self.output, systemd_dir=self.systemd_dir, input_fn=input_fn)


def fd_path(fd):
    """The path an open descriptor names (the Estate gives ownership through descriptors only)."""
    assert type(fd) is int, "ownership must be given through a descriptor, not %r" % (fd,)
    return os.readlink("/proc/self/fd/%d" % fd)


class FakeCollector:
    def __init__(self, helper, digest, boot):
        self.helper = helper

    def collect(self):
        return None


def sql_inputs(runner):
    return [c["input"] for c in runner.calls if c["input"] is not None and "psql" in " ".join(c["argv"])]


# ---------------------------------------------------------------------------------------------------- B1

class AttributeCensus(unittest.TestCase):
    def test_every_module_attribute_the_installer_calls_exists(self):
        tree = ast.parse(INSTALLER_SOURCE.read_text("utf-8"))
        modules = {"cc": installer.cc, "clockd": installer.clockd, "clockd_protocol": installer.clockd_protocol,
                   "embedding_models": installer.embedding_models}
        seen = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in modules:
                seen.add((node.value.id, node.attr))
        missing = sorted("%s.%s" % pair for pair in seen if not hasattr(modules[pair[0]], pair[1]))
        self.assertEqual(missing, [])
        self.assertIn(("cc", "daemon_blocks"), seen)
        self.assertIn(("clockd", "account_refusal"), seen)

    def test_the_real_daemon_probe_parses_systemctl_through_the_collector(self):
        probes = installer.HostProbes(Recorder())
        with mock.patch.object(installer.cc, "bounded", return_value=SYSTEMCTL_ONE_ACTIVE) as bounded:
            self.assertEqual(probes.discipline_daemon(), ("systemd-timesyncd.service", "a" * 32))
        self.assertEqual(bounded.call_args[0][0][:2], ["/usr/bin/systemctl", "show"])
        two = SYSTEMCTL_ONE_ACTIVE.replace(b"Id=chrony.service\nActiveState=inactive\nInvocationID=",
                                           b"Id=chrony.service\nActiveState=active\nInvocationID=" + b"b" * 32)
        with mock.patch.object(installer.cc, "bounded", return_value=two):
            with self.assertRaisesRegex(installer.InstallerRefused, "no single active discipline daemon"):
                probes.discipline_daemon()

    def test_the_real_account_probe_calls_clockd_account_refusal(self):
        probes = installer.HostProbes(Recorder())
        with mock.patch.object(installer.clockd, "account_refusal", return_value="login shell") as refusal:
            self.assertEqual(probes.account_refusal(PUID, ("relayhall",)), "login shell")
        self.assertEqual(refusal.call_args[0][0], PUID)


# ---------------------------------------------------------------------------------------------------- B2

class ClockCheckNeverDefaultsToPassing(unittest.TestCase):
    def probe(self, answer):
        probes = installer.HostProbes(Recorder())
        side = answer if isinstance(answer, Exception) else None
        with mock.patch.object(installer.cc, "bounded", side_effect=side, return_value=answer):
            return probes.synchronized()

    def test_only_yes_is_synchronized(self):
        self.assertIs(self.probe(b"yes\n"), True)
        self.assertIs(self.probe(b"no\n"), False)
        self.assertIs(self.probe(b""), False)
        self.assertIs(self.probe(cc.ClockUnavailable("gone")), False)

    def test_an_unsynchronized_host_is_refused(self):
        for value in (False, None, "yes", 1):
            with self.subTest(value=value):
                with self.assertRaisesRegex(installer.InstallerRefused, "not synchronized"):
                    installer.check_host(Probes(synchronized=value), "solo-compose")

    def test_chrony_counts_only_with_rtcsync(self):
        with self.assertRaisesRegex(installer.InstallerRefused, "rtcsync"):
            installer.check_host(Probes(daemon=("chrony.service", "a" * 32), rtcsync=False), "solo-compose")
        facts = installer.check_host(Probes(daemon=("chrony.service", "a" * 32), rtcsync=True), "solo-compose")
        self.assertEqual(facts["daemon"], "chrony.service")


class HostCheck(unittest.TestCase):
    def refused(self, pattern, profile="solo-compose", **facts):
        with self.assertRaisesRegex(installer.InstallerRefused, pattern):
            installer.check_host(Probes(**facts), profile, service_user="relaybrain")

    def test_each_named_refusal(self):
        self.refused("Linux", platform="darwin")
        self.refused("as root", euid=1000)
        self.refused("systemd", systemd=False)
        self.refused("rootless", docker={"SecurityOptions": ["name=rootless"], "OperatingSystem": "Ubuntu"})
        self.refused("userns", docker={"SecurityOptions": ["name=userns"], "OperatingSystem": "Ubuntu"})
        self.refused("Desktop", docker={"SecurityOptions": [], "OperatingSystem": "Docker Desktop"})
        self.refused("not running", backend=[])
        self.refused("runs as root", ids=(0, 0))
        self.refused("cannot run clockd: login shell", account="login shell")
        self.refused("no such service user", profile="host-units", passwd=None)
        self.refused("login shell", profile="host-units",
                     passwd=["relaybrain", "x", "1002", "1002", "", "/", "/bin/bash"])

    def test_the_puid_is_the_backend_main_process(self):
        facts = installer.check_host(Probes(ids=(1500, 1600)), "solo-compose")
        self.assertEqual((facts["puid"], facts["pgid"]), (1500, 1600))


# ---------------------------------------------------------------------------------------------------- B3

class InitIssuesTheOperationalSteps(unittest.TestCase):
    def test_solo_compose_init_runs_every_step_in_order(self):
        inst = Installed(self)
        state = inst.run()
        argvs = inst.runner.argvs()
        def index(predicate, after=-1):
            for i, argv in enumerate(argvs):
                if i > after and predicate(argv):
                    return i
            self.fail("no command matching the step after %d" % after)
        pull_pg = index(lambda a: a[:2] == ["docker", "pull"] and a[2] == installer.PG_IMAGE)
        pull_gw = index(lambda a: a[:2] == ["docker", "pull"] and a[2] == installer.GATEWAY_IMAGE)
        build = index(lambda a: a[:2] == ["docker", "build"] and "relaybrain-api" in a, pull_gw)
        index(lambda a: a[:2] == ["docker", "build"] and "relaybrain-lifecycle" in a, build)
        clockd_on = index(lambda a: a == ["systemctl", "enable", "--now", installer.CLOCKD_UNIT], build)
        up = index(lambda a: "up" in a and a[-1] == installer.PG_SERVICE, clockd_on)
        first_sql = index(lambda a: "exec" in a and installer.PG_SERVICE in a, up)
        to8 = index(lambda a: "relaybrain-pg-migrate" in a and "upgrade" in a and a[-2:] == ["--target", "8"], first_sql)
        top = index(lambda a: "relaybrain-pg-migrate" in a and "upgrade" in a and "--target" not in a, to8)
        index(lambda a: "relaybrain-pg-migrate" in a and "verify" in a, top)
        self.assertTrue(os.path.isfile(os.path.join(inst.systemd_dir, installer.CLOCKD_UNIT)))
        self.assertEqual(state["step"], "initialized")
        self.assertEqual(inst.estate.read_json(installer.STATE_FILE)["step"], "initialized")

    def test_the_provisioning_sql_is_the_operator_build_of_the_live_suites(self):
        from support import pg_live
        self.assertEqual(installer.STORE_PROVISIONING, pg_live.STORE_PROVISIONING)
        inst = Installed(self)
        inst.run()
        files = [installer.asset_bytes(str(ROOT), "target-roles/" + name) for name in
                 ("provision-vector.sql", "provision.sql", "provision.sql") + installer.STORE_PROVISIONING + ("canary.sql",)]
        sent = [s for s in sql_inputs(inst.runner) if s in set(files)]
        self.assertEqual(sent, files)

    def test_no_password_reaches_an_argument_and_password_input_hides_stderr(self):
        inst = Installed(self)
        inst.run()
        values = [inst.estate.read("secrets/" + f).decode().strip() for _r, f in installer.LOGIN_PASSWORD_FILES]
        values.append(inst.estate.read("secrets/" + installer.SUPERUSER_PASSWORD_FILE).decode().strip())
        for call in inst.runner.calls:
            joined = " ".join(call["argv"])
            for value in values:
                self.assertNotIn(value, joined)
            if call["input"] and b"PASSWORD" in call["input"]:
                self.assertTrue(call["secret"])
        self.assertTrue(any(c["input"] and b"ALTER ROLE relaybrain_native PASSWORD" in c["input"]
                            for c in inst.runner.calls))

    def test_the_runner_keeps_stderr_out_of_a_secret_refusal(self):
        runner = installer.Runner()
        with self.assertRaises(installer.InstallerRefused) as caught:
            runner(["sh", "-c", "cat >&2; exit 1"], input_bytes=b"SECRET-VALUE", secret=True)
        self.assertNotIn("SECRET-VALUE", str(caught.exception))
        with self.assertRaisesRegex(installer.InstallerRefused, "VISIBLE"):
            runner(["sh", "-c", "echo VISIBLE >&2; exit 1"])

    def test_a_failing_step_stops_init(self):
        inst = Installed(self, answers=[(lambda a: a[:2] == ["docker", "build"],
                                         installer.InstallerRefused("docker build exited 1"))])
        with self.assertRaisesRegex(installer.InstallerRefused, "docker build"):
            inst.run()
        self.assertFalse(any("up" in a for a in inst.runner.argvs()))

    def test_a_clockd_unit_that_does_not_stay_active_stops_init_with_its_log(self):
        inst = Installed(self, answers=[
            (lambda a: a[:2] == ["systemctl", "show"], b"failed\n"),
            (lambda a: a[0] == "journalctl", b"relaybrain-clockd: refused to start: account: login shell\n")])
        with self.assertRaisesRegex(installer.InstallerRefused, "(?s)relaybrain-clockd.service is failed.*login shell"):
            inst.run()
        self.assertFalse(any("up" in a for a in inst.runner.argvs()))

    def test_an_unresolvable_puid_gets_a_nologin_system_account_before_clockd_starts(self):
        inst = Installed(self, probes=Probes(uid_known=False, gid_known=False))
        inst.run()
        argvs = inst.runner.argvs()
        group = next(i for i, a in enumerate(argvs) if a[0] == "groupadd")
        user = next(i for i, a in enumerate(argvs) if a[0] == "useradd")
        start = argvs.index(["systemctl", "enable", "--now", installer.CLOCKD_UNIT])
        self.assertLess(group, user)
        self.assertLess(user, start)
        self.assertEqual(argvs[user][argvs[user].index("--uid") + 1], str(PUID))
        self.assertEqual(argvs[user][argvs[user].index("--shell") + 1], "/usr/sbin/nologin")
        inst = Installed(self)  # resolvable: nothing is created
        inst.run()
        self.assertFalse([a for a in inst.runner.argvs() if a[0] in ("groupadd", "useradd")])

    def test_air_gapped_refuses_a_loaded_image_that_is_not_the_pinned_content(self):
        inst = Installed(self, answers=[(lambda a: a[:3] == ["docker", "image", "inspect"] and a[-1].startswith("sha256:"),
                                         b"sha256:" + b"0" * 64 + b"\n")])
        bundle = make_bundle(self, inst.helper)
        inst.args = init_args(clock_probe=None, clock_probe_sha256=inst.helper_sha, air_gapped=True, bundle_dir=bundle,
                              source_dir=inst.source)
        with self.assertRaisesRegex(installer.InstallerRefused, "not the pinned content"):
            inst.run()
        self.assertFalse(any("up" in a for a in inst.runner.argvs()))

    def test_air_gapped_loads_the_images_and_pulls_nothing(self):
        inst = Installed(self)
        bundle = make_bundle(self, inst.helper)
        inst.args = init_args(clock_probe=None, clock_probe_sha256=inst.helper_sha, air_gapped=True, bundle_dir=bundle,
                              source_dir=inst.source)
        inst.run()
        argvs = inst.runner.argvs()
        self.assertFalse([a for a in argvs if a[:2] in (["docker", "pull"], ["docker", "build"])])
        loads = [a[-1] for a in argvs if a[:2] == ["docker", "load"]]
        self.assertEqual(loads, [os.path.join(bundle, rel) for rel in installer.AIRGAP_IMAGES])


class WaitForTheCheckpoint(unittest.TestCase):
    def ops(self, answers):
        estate = installer.Estate(tmpdir(self))
        runner = Recorder([(lambda a: "psql" in " ".join(a), lambda a: answers.pop(0))])
        return installer.Operations(estate, {"core_project": "relayhall", "profile": "solo-compose"}, runner)

    def test_only_an_initialized_undenied_unexpired_checkpoint_ends_the_wait(self):
        ops = self.ops([b"f|t|f\n", b"t|t|t\n", b"t|f|f\n", b"t|f|t\n"])
        clock = iter(range(100))
        self.assertTrue(ops.wait_checkpoint("x", sleep=lambda s: None, clock=lambda: next(clock)))
        self.assertEqual(len(ops.run.calls), 4)

    def test_the_wait_ends_in_a_named_refusal(self):
        ops = self.ops([b"f|t|f\n"] * 10)
        clock = iter([0, 1, 2, 400, 401])
        with self.assertRaisesRegex(installer.InstallerRefused, "no initialized, unexpired lifecycle checkpoint"):
            ops.wait_checkpoint("x", timeout=300, sleep=lambda s: None, clock=lambda: next(clock))


# ---------------------------------------------------------------------------------------------------- B5

class FilesBelongToThePuid(unittest.TestCase):
    """Every file the overlay mounts from the estate, and every file the configurations name, is owned by the core's
    PUID:PGID at its final path (Estate.write gives the owner before the rename, so the rename is followed). The set
    is derived from the rendered overlay and configurations, not listed by hand."""

    def test_every_mounted_or_configured_file_is_given_to_the_puid(self):
        owned, pending = {}, {}
        real_replace = os.replace

        def chown(fd, uid, gid):
            path = fd_path(fd)
            (pending if os.path.basename(path).startswith(".rb-") else owned)[os.path.realpath(path)] = (uid, gid)

        def replace(src, dst):
            real_replace(src, dst)
            if os.path.realpath(str(src)) in pending:
                owned[os.path.realpath(str(dst))] = pending.pop(os.path.realpath(str(src)))

        inst = Installed(self)
        inst.estate.chown = chown
        with mock.patch.object(installer.os, "replace", replace):
            inst.run()
        overlay = json.loads(inst.estate.read(installer.OVERLAY_FILE))
        sources = {overlay["secrets"]["pg_superuser_password"]["file"]}
        for service in overlay["services"].values():
            sources |= {v["source"] for v in service.get("volumes", [])
                        if v["type"] == "bind" and v["source"].startswith(inst.estate_dir)}
        api = inst.estate.read_json("config/api.json")
        lifecycle = inst.estate.read_json("config/lifecycle.json")
        sources |= {p for p in (api["database"]["sslrootcert_file"], api["cas"], lifecycle["login"]["password_file"]) if p.startswith(inst.estate_dir)}
        sources |= {login["password_file"] for login in api["logins"].values()}
        paths = set()
        for source in sources:
            if os.path.isdir(source):
                paths.add(source)
                paths |= {os.path.join(source, name) for name in os.listdir(source)}
            elif os.path.exists(source):
                paths.add(source)
        self.assertGreater(len(paths), 20)
        wrong = sorted(p for p in paths if owned.get(os.path.realpath(p)) != (PUID, PGID))
        self.assertEqual(wrong, [])
        for rel in ("secrets", "config", "postgres/tls", "pgdata", "cas"):
            self.assertEqual(stat.S_IMODE(os.stat(inst.estate.path(rel)).st_mode) & 0o077, 0, rel)
        self.assertEqual(stat.S_IMODE(os.stat(inst.estate.path("postgres/tls/server-key.pem")).st_mode), 0o600)
        # The CA key and the clock helper stay root's: never mounted, never the service uid's to replace.
        self.assertNotIn(os.path.realpath(inst.estate.path("pki/pg-ca-key.pem")), owned)
        self.assertNotIn(os.path.realpath(inst.estate.path("bin/clock_probe")), owned)


# ---------------------------------------------------------------------------------------------------- B6

class HostUnitsPrimaryIdentity(unittest.TestCase):
    def test_the_identity_is_the_running_container(self):
        inst = Installed(self, profile="host-units")
        state = inst.run()
        expected = {"container_id": "c" * 64, "network_id": "d" * 64, "address": "172.28.0.10"}
        self.assertEqual(state["primary"], expected)
        self.assertEqual(inst.estate.read_json("config/api.json")["clock"]["primary"], expected)

    def test_cli_values_must_match_the_running_container(self):
        inst = Installed(self, profile="host-units", primary_container_id="f" * 64)
        with self.assertRaisesRegex(installer.InstallerRefused, "--primary-container-id does not match"):
            inst.run()
        inst = Installed(self, profile="host-units", primary_container_id="c" * 64, primary_address="172.28.0.10")
        self.assertEqual(inst.run()["primary"]["container_id"], "c" * 64)

    def test_an_all_zero_or_unspecified_identity_is_refused(self):
        good = {"container_id": "c" * 64, "network_id": "d" * 64, "address": "172.28.0.10"}
        installer.check_primary_identity(good)
        for key, value in (("container_id", "0" * 64), ("network_id", "0" * 64), ("address", "0.0.0.0"),
                           ("address", "127.0.0.1"), ("container_id", "short")):
            with self.subTest(key=key, value=value):
                with self.assertRaises(installer.InstallerRefused):
                    installer.check_primary_identity(dict(good, **{key: value}))

    def test_a_container_on_two_networks_is_refused(self):
        probes = Probes(pg_networks={"a": {"NetworkID": "d" * 64, "IPAddress": "172.28.0.10"},
                                     "b": {"NetworkID": "e" * 64, "IPAddress": "172.29.0.10"}})
        inst = Installed(self, profile="host-units", probes=probes)
        with self.assertRaisesRegex(installer.InstallerRefused, "exactly one network"):
            inst.run()

    def test_the_cli_exposes_the_primary_flags(self):
        args = installer.build_parser().parse_args(["init", "--estate", "/e", "--profile", "host-units",
                                                    "--primary-container-id", "c" * 64, "--primary-network-id",
                                                    "d" * 64, "--primary-address", "172.28.0.10"])
        self.assertEqual(args.primary_container_id, "c" * 64)


# ---------------------------------------------------------------------------------------------------- B7

def documented_commands(path):
    text = path.read_text("utf-8")
    joined = re.sub(r"\\\n\s*", " ", text)
    commands = []
    for line in joined.splitlines():
        line = line.strip()
        if line.startswith("relaybrain install ") or line.startswith("sudo relaybrain install "):
            commands.append(shlex.split(line.replace("sudo ", "", 1))[2:])
    return commands


class DocumentedCommandsParse(unittest.TestCase):
    def test_every_documented_command_parses_with_the_real_parser(self):
        parser = installer.build_parser()
        total = 0
        for doc in (ROOT / "README.md", ROOT / "docs" / "installer.md"):
            commands = documented_commands(doc)
            self.assertTrue(commands, doc)
            for argv in commands:
                total += 1
                with self.subTest(doc=doc.name, argv=argv):
                    with mock.patch("sys.stderr", io.StringIO()):
                        try:
                            parser.parse_args(argv)
                        except SystemExit as exit_:
                            self.fail("%s does not parse: %s (exit %s)" % (doc.name, argv, exit_.code))
        self.assertGreaterEqual(total, 8)

    def test_every_subcommand_is_documented(self):
        parser = installer.build_parser()
        sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
        documented = {argv[0] for argv in documented_commands(ROOT / "docs" / "installer.md")}
        public = {name for name in sub.choices if name != "owner-bootstrap"}
        self.assertEqual(public - documented, set())

    def test_relaybrain_install_dispatches_to_the_installer(self):
        from relaybrain.__main__ import main
        with mock.patch.object(installer, "main", return_value=7) as entry:
            self.assertEqual(main(["install", "check", "--estate", "/e"]), 7)
        entry.assert_called_once_with(["check", "--estate", "/e"])


# ---------------------------------------------------------------------------------------------------- B8

def make_bundle(test, helper, extra=None, files=None):
    root = os.path.join(tmpdir(test), "bundle")
    contents = {rel: rel.encode() for rel in installer.AIRGAP_IMAGES}
    contents["bin/clock_probe"] = Path(helper).read_bytes()
    contents.update(files or {})
    manifest = {}
    for rel, data in contents.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        Path(path).write_bytes(data)
        manifest[rel] = __import__("hashlib").sha256(data).hexdigest()
    manifest.update(extra or {})
    Path(root, "manifest.json").write_text(json.dumps({"schema": installer.AIRGAP_SCHEMA, "arch": "amd64",
                                                       "files": manifest}))
    return root


class HelperPinIsOutOfBand(unittest.TestCase):
    def test_the_digest_is_mandatory_even_with_a_bundle_manifest(self):
        inst = Installed(self)
        bundle = make_bundle(self, inst.helper)
        inst.args = init_args(clock_probe=None, clock_probe_sha256=None, air_gapped=True, bundle_dir=bundle,
                              source_dir=inst.source)
        with self.assertRaisesRegex(installer.InstallerRefused, "--clock-probe-sha256 is required"):
            inst.run()

    def test_a_binary_that_is_not_the_pinned_one_is_refused(self):
        inst = Installed(self, clock_probe_sha256="0" * 64)
        with self.assertRaisesRegex(installer.InstallerRefused, "not the pinned binary"):
            inst.run()
        inst = Installed(self, clock_probe_sha256=None)
        with self.assertRaisesRegex(installer.InstallerRefused, "--clock-probe-sha256 is required"):
            inst.run()

    def test_host_units_builds_the_helper_from_the_shipped_source(self):
        def compile_(argv):
            Path(argv[argv.index("-o") + 1]).write_bytes(b"\x7fELF built")
            return b""
        inst = Installed(self, profile="host-units", clock_probe=None, clock_probe_sha256=None,
                         answers=[(lambda a: a[0] == "cc", compile_)])
        state = inst.run()
        self.assertEqual(state["helper_sha256"], __import__("hashlib").sha256(b"\x7fELF built").hexdigest())
        self.assertEqual(inst.estate.read("build/clock_probe.c"), installer.asset_bytes(str(ROOT), "clock_probe.c"))


# ---------------------------------------------------------------------------------------------------- B10

class TraversalAndLinks(unittest.TestCase):
    def test_the_manifest_refuses_traversal_absolute_and_odd_paths(self):
        helper = os.path.join(tmpdir(self), "h")
        Path(helper).write_bytes(b"h")
        for rel in ("../outside", "images/../../x", "/etc/passwd", "images\\x", "images//x", "./x", "images/./x"):
            with self.subTest(rel=rel):
                bundle = make_bundle(self, helper, extra={rel: "0" * 64})
                with self.assertRaisesRegex(installer.InstallerRefused, "clean relative path"):
                    installer.verify_airgap_bundle(bundle)

    def test_the_manifest_refuses_symbolic_links(self):
        helper = os.path.join(tmpdir(self), "h")
        Path(helper).write_bytes(b"h")
        outside = os.path.join(tmpdir(self), "outside")
        os.mkdir(outside)
        Path(outside, "x.tar").write_bytes(b"x")
        bundle = make_bundle(self, helper)
        os.symlink(os.path.join(outside, "x.tar"), os.path.join(bundle, "images", "link.tar"))
        doc = json.loads(Path(bundle, "manifest.json").read_text())
        doc["files"]["images/link.tar"] = __import__("hashlib").sha256(b"x").hexdigest()
        Path(bundle, "manifest.json").write_text(json.dumps(doc))
        with self.assertRaisesRegex(installer.InstallerRefused, "symbolic link"):
            installer.verify_airgap_bundle(bundle)
        bundle = make_bundle(self, helper)
        os.symlink(outside, os.path.join(bundle, "linkdir"))
        doc = json.loads(Path(bundle, "manifest.json").read_text())
        doc["files"]["linkdir/x.tar"] = __import__("hashlib").sha256(b"x").hexdigest()
        Path(bundle, "manifest.json").write_text(json.dumps(doc))
        with self.assertRaisesRegex(installer.InstallerRefused, "symbolic link"):
            installer.verify_airgap_bundle(bundle)
        bundle = make_bundle(self, helper)
        link = os.path.join(tmpdir(self), "bundle-link")
        os.symlink(bundle, link)
        with self.assertRaisesRegex(installer.InstallerRefused, "symbolic link"):
            installer.verify_airgap_bundle(link)

    def test_the_manifest_refuses_a_wrong_digest_and_missing_images(self):
        helper = os.path.join(tmpdir(self), "h")
        Path(helper).write_bytes(b"h")
        bundle = make_bundle(self, helper, extra={"images/pgvector.tar": "0" * 64})
        with self.assertRaisesRegex(installer.InstallerRefused, "sha256 mismatch"):
            installer.verify_airgap_bundle(bundle)
        bundle = make_bundle(self, helper)
        doc = json.loads(Path(bundle, "manifest.json").read_text())
        del doc["files"]["images/gateway.tar"]
        Path(bundle, "manifest.json").write_text(json.dumps(doc))
        with self.assertRaisesRegex(installer.InstallerRefused, "lacks images/gateway.tar"):
            installer.verify_airgap_bundle(bundle)

    def test_reads_refuse_a_link_and_a_path_through_a_link(self):
        base = tmpdir(self)
        Path(base, "real.json").write_text("{}")
        os.symlink(os.path.join(base, "real.json"), os.path.join(base, "link.json"))
        with self.assertRaises(installer.InstallerRefused):
            installer.read_regular(os.path.join(base, "link.json"), 100)
        os.mkdir(os.path.join(base, "dir"))
        Path(base, "dir", "f.json").write_text("{}")
        os.symlink(os.path.join(base, "dir"), os.path.join(base, "dirlink"))
        with self.assertRaisesRegex(installer.InstallerRefused, "symbolic link"):
            installer.read_regular(os.path.join(base, "dirlink", "f.json"), 100)
        self.assertEqual(installer.read_regular(os.path.join(base, "dir", "f.json"), 100), b"{}")

    def test_writes_never_follow_a_link_or_leave_the_estate(self):
        base = os.path.join(tmpdir(self), "estate")  # nested, so a mutant that lets '..' through stays in the tmpdir
        os.mkdir(base)
        estate = installer.Estate(base)
        outside = os.path.join(tmpdir(self), "victim")
        Path(outside).write_text("untouched")
        os.mkdir(os.path.join(base, "secrets"))
        os.symlink(outside, os.path.join(base, "secrets", "channel.secret"))
        with self.assertRaisesRegex(installer.InstallerRefused, "non-regular|symbolic link"):
            estate.write("secrets/channel.secret", b"x", 0o600)
        self.assertEqual(Path(outside).read_text(), "untouched")
        os.symlink(os.path.dirname(outside), os.path.join(base, "config"))
        with self.assertRaisesRegex(installer.InstallerRefused, "symbolic link"):
            estate.write("config/api.json", b"{}", 0o600)
        with self.assertRaisesRegex(installer.InstallerRefused, "symbolic link"):
            estate.ensure_dir("config", 0o700)
        for rel in ("../x", "a/../../x", "/abs", "a//b", "a\\b", ""):
            with self.subTest(rel=rel):
                with self.assertRaises(installer.InstallerRefused):
                    estate.write(rel, b"x", 0o600)

    def test_an_estate_through_a_link_is_refused(self):
        base = tmpdir(self)
        os.symlink(base, base + "-link")
        self.addCleanup(os.unlink, base + "-link")
        with self.assertRaisesRegex(installer.InstallerRefused, "symbolic link"):
            installer.Estate(base + "-link")


# ---------------------------------------------------------------------------------------------------- bundles

class Bundles(unittest.TestCase):
    def certificate(self, host="relaybrain-gateway"):
        return installer.make_gateway_certificate([host])

    def test_the_registration_bundle_is_format_2_and_names_the_endpoint(self):
        cert = self.certificate()
        bundle = installer.build_registration_bundle(
            name="RelayBrain", slug="relaybrain", endpoint="https://relaybrain-gateway:8443/knowledge/search",
            get_endpoint="https://relaybrain-gateway:8443/knowledge/get", certificate_pem=cert["pem"].decode())
        from relaybrain.foundation.postgres.notes import declared_categories
        self.assertEqual(bundle["schema"], installer.REGISTRATION_SCHEMA_V2)
        self.assertEqual(bundle["certificateSha256"], cert["sha256"])
        self.assertIsNone(bundle["writeEndpoint"])
        self.assertEqual(set(bundle), set(installer.REGISTRATION_FIELDS_V2))
        expected_cats = list(declared_categories(["relaybrain:note"]))
        self.assertEqual(len(expected_cats), 9)
        self.assertEqual(bundle["descriptor"]["knowledgeSource"]["categories"], expected_cats)
        self.assertIn("relaybrain:document", bundle["descriptor"]["knowledgeSource"]["categories"])
        self.assertIn("relaybrain:document-text", bundle["descriptor"]["knowledgeSource"]["categories"])
        with self.assertRaisesRegex(installer.InstallerRefused, "does not name the endpoint host"):
            installer.build_registration_bundle(name="R", slug="r", endpoint="https://other:8443/knowledge/search",
                                                get_endpoint=None, certificate_pem=cert["pem"].decode())
        with self.assertRaisesRegex(installer.InstallerRefused, "does not match"):
            installer.validate_registration_bundle(dict(bundle, certificateSha256="0" * 64))
        with self.assertRaisesRegex(installer.InstallerRefused, "loopback"):
            installer.validate_registration_bundle(dict(bundle, endpoint="https://127.0.0.1/knowledge/search"))

    def return_bundle(self, sha, **overrides):
        def jwk(kid):
            raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
            return {"kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode(),
                    "kid": kid, "alg": "EdDSA", "use": "sig"}
        sid = "44444444-5555-4666-8777-888888888888"
        doc = {"schema": installer.RETURN_SCHEMA, "serviceId": sid, "audience": sid, "issuer": "relayhall",
               "certificateSha256": sha, "credentialReference": "knowledge-source/relaybrain",
               "assertionKeys": {"keys": [jwk("a1")]}, "lifecycleKey": {"kid": "l1", "jwk": jwk("l1")}}
        doc.update(overrides)
        return doc

    def test_the_return_bundle_rules(self):
        sha = "a" * 64
        parsed = installer.validate_return_bundle(self.return_bundle(sha), sha)
        self.assertEqual(sorted(parsed["assertion"]), ["a1"])
        refusals = {
            "another certificate": self.return_bundle("b" * 64),
            "no lifecycle key": self.return_bundle(sha, lifecycleKey=None),
            "no assertion keys": self.return_bundle(sha, assertionKeys={"keys": []}),
            "audience": self.return_bundle(sha, audience="other"),
        }
        private = self.return_bundle(sha)
        private["assertionKeys"]["keys"][0]["d"] = "secret"
        refusals["only public JWK members"] = private
        for pattern, doc in refusals.items():
            with self.subTest(pattern=pattern):
                with self.assertRaisesRegex(installer.InstallerRefused, pattern):
                    installer.validate_return_bundle(doc, sha)
        self.assertIsNone(installer.validate_return_bundle(self.return_bundle(sha, credentialReference=None),
                                                           sha)["credential_reference"])

    def test_the_lifecycle_snapshot_gives_the_config_version_only_when_it_verifies(self):
        key = Ed25519PrivateKey.generate()
        pem = key.public_key().public_bytes(installer.serialization.Encoding.PEM,
                                            installer.serialization.PublicFormat.SubjectPublicKeyInfo)
        now = int(time.time())
        claims = {"schema_version": 1, "iss": "relayhall", "aud": "svc", "iat": now, "exp": now + 60, "generation": 1,
                  "complete": True, "source_config_version": "rev-7", "actor_ref": "core", "accounts": [],
                  "groups": [], "projects": [], "personal_consents": []}
        def token(c, k=key, kid="l1"):
            return jwt.encode(c, k, algorithm="EdDSA", headers={"kid": kid, "typ": "rb-lifecycle-snapshot+jwt"}).encode()
        self.assertEqual(installer.read_lifecycle_snapshot(token(claims), "l1", pem, "relayhall", "svc"),
                         {"config_version": "rev-7", "lifetime": 60})
        for bad in (token(claims, k=Ed25519PrivateKey.generate()), token(dict(claims, aud="other")),
                    token(dict(claims, iat=now - 400, exp=now - 340)), token(claims, kid="other"), b""):
            with self.assertRaises(installer.InstallerRefused):
                installer.read_lifecycle_snapshot(bad, "l1", pem, "relayhall", "svc")


# ---------------------------------------------------------------------------------------------------- steps 5-7

def advance(test, inst, step, **state):
    doc = inst.estate.read_json(installer.STATE_FILE)
    doc.update(step=step, **state)
    installer.save_state(inst.estate, doc)
    return doc


class LaterSteps(unittest.TestCase):
    def test_steps_refuse_out_of_order(self):
        inst = Installed(self)
        inst.run()
        args = argparse.Namespace(name="RelayBrain", slug="relaybrain", endpoint_host=None, bundle="/x",
                                  lifecycle_volume="v", duration=None)
        with self.assertRaisesRegex(installer.InstallerRefused, "needs the install to be at"):
            installer.run_register(args, estate=inst.estate, runner=inst.runner, output=io.StringIO())
        with self.assertRaisesRegex(installer.InstallerRefused, "needs the install to be at"):
            installer.run_apply_return(args, estate=inst.estate, runner=inst.runner, output=io.StringIO())

    def accept_bounds(self, inst):
        """Stands in for the operator's yes inside the harness: the bounds land in config/api.json."""
        def accept(argv):
            api = inst.estate.read_json("config/api.json")
            api["clock"]["bounds"] = {"primary_uncertainty_ns": 1, "verifier_uncertainty_ns": 1, "rate_ppm": 1,
                                      "margin_ns": 1, "guard_age_ns": 2}
            inst.estate.write_json("config/api.json", api, 0o600)
            return b""
        inst.runner.answers.insert(0, (lambda a: any(x.endswith("relaybrain-timing-harness") for x in a), accept))

    def test_soak_clock_runs_in_a_one_off_api_container_with_the_host_daemon_facts(self):
        """D1 §3.1: clockd refuses any host process of the PUID outside the compose containers and its socket is
        mounted into relaybrain-api only, so on solo-compose the clock part runs in a one-off relaybrain-api
        container, never on the host; the daemon and its maximum poll interval are read on the host (root) from the
        daemon's own configuration and passed in."""
        inst = Installed(self)
        inst.run()
        self.accept_bounds(inst)
        conf = os.path.join(tmpdir(self), "timesyncd.conf")
        Path(conf).write_text("[Time]\nPollIntervalMaxSec=600\n")
        start = len(inst.runner.calls)
        real = installer.host_daemon_facts
        with mock.patch.object(installer, "host_daemon_facts",
                               lambda state, runner: real(state, runner, timesyncd_configs=(conf,))):
            out = io.StringIO()
            state = installer.run_soak_clock(argparse.Namespace(duration=None), estate=inst.estate,
                                             runner=inst.runner, output=out)
        calls = inst.runner.calls[start:]
        show = [c for c in calls if c["argv"][:2] == ["systemctl", "show"]]
        self.assertEqual(len(show), 1)  # the host read, by the root installer, before the run
        self.assertIsNone(show[0]["user"])
        harness = [c for c in calls if "relaybrain-timing-harness" in c["argv"]]
        self.assertEqual(len(harness), 1)
        argv = harness[0]["argv"]
        self.assertEqual(argv[:2], ["docker", "compose"])
        self.assertEqual(argv[argv.index("run"):argv.index("run") + 3], ["run", "--rm", "--no-deps"])
        entry = argv.index("--entrypoint")
        self.assertEqual(argv[entry + 1:entry + 4], ["relaybrain-timing-harness", installer.API_SERVICE, "clock"])
        self.assertEqual(argv[argv.index("--daemon-unit") + 1], "systemd-timesyncd.service")
        self.assertEqual(argv[argv.index("--daemon-max-poll-seconds") + 1], "600")
        self.assertIn("--accept", argv)
        self.assertTrue(harness[0]["interactive"])
        self.assertIsNone(harness[0]["user"])  # not a host process of the PUID
        self.assertFalse([c for c in calls if any(a.endswith("/bin/relaybrain-timing-harness") for a in c["argv"])])
        self.assertIn("soak window at least 1200 s", out.getvalue())
        self.assertEqual(state["step"], "clock-accepted")

    def test_soak_clock_refuses_when_the_operator_did_not_accept(self):
        inst = Installed(self)
        inst.run()
        with self.assertRaisesRegex(installer.InstallerRefused, "not accepted"):
            installer.run_soak_clock(argparse.Namespace(duration=None), estate=inst.estate, runner=inst.runner,
                                     output=io.StringIO())
        self.assertEqual(inst.estate.read_json(installer.STATE_FILE)["step"], "initialized")

    def test_soak_clock_refuses_a_daemon_other_than_the_one_init_checked(self):
        inst = Installed(self)
        inst.run()
        advance(self, inst, "initialized", daemon="chrony.service")
        with self.assertRaisesRegex(installer.InstallerRefused, "init checked chrony.service"):
            installer.run_soak_clock(argparse.Namespace(duration=None), estate=inst.estate, runner=inst.runner,
                                     output=io.StringIO())

    def test_host_units_soak_clock_runs_on_the_host_as_the_puid(self):
        inst = Installed(self, profile="host-units")
        inst.run()
        self.accept_bounds(inst)
        installer.run_soak_clock(argparse.Namespace(duration=None), estate=inst.estate, runner=inst.runner,
                                 output=io.StringIO())
        call = inst.runner.calls[-1]
        self.assertEqual(call["user"], (PUID, PGID))
        self.assertEqual(call["argv"][:2], [init_args().venv + "/bin/relaybrain-timing-harness", "clock"])

    def test_soak_lifecycle_runs_the_harness_in_the_lifecycle_image(self):
        inst = Installed(self)
        inst.run()
        advance(self, inst, "returned", bound_minimum_lifetime=60, lifecycle_volume="relayhall-lifecycle")
        lifecycle = inst.estate.read_json("config/lifecycle.json")
        lifecycle["admission"] = {"minimum_lifetime": 60}
        inst.estate.write_json("config/lifecycle.json", lifecycle, 0o600)
        inst.runner.answers.insert(0, (lambda a: "psql" in " ".join(a) and "-A" in " ".join(a), b"t|f|t\n"))
        start = len(inst.runner.calls)
        installer.run_soak_lifecycle(argparse.Namespace(duration=None), estate=inst.estate, runner=inst.runner,
                                     output=io.StringIO(), sleep=lambda s: None)
        argv = inst.runner.calls[start]["argv"]
        self.assertEqual(argv[argv.index("--entrypoint") + 1:argv.index("--entrypoint") + 4],
                         ["relaybrain-timing-harness", installer.LIFECYCLE_SERVICE, "lifecycle"])

    def test_register_starts_the_gateway_and_prints_no_secret(self):
        inst = Installed(self)
        inst.run()
        advance(self, inst, "clock-accepted")
        out = io.StringIO()
        bundle = installer.run_register(argparse.Namespace(name="RelayBrain", slug="relaybrain", endpoint_host=None),
                                        estate=inst.estate, runner=inst.runner, output=out)
        bearer = inst.estate.read("secrets/" + installer.CHANNEL_SECRET_FILE).decode().strip()
        self.assertNotIn(bearer, out.getvalue())
        self.assertNotIn(bearer, json.dumps(bundle))
        self.assertIn(installer.GATEWAY_SERVICE, inst.runner.calls[-1]["argv"])
        self.assertIn("up", inst.runner.calls[-1]["argv"])

    def test_soak_lifecycle_starts_lifecycle_waits_then_starts_the_api(self):
        inst = Installed(self)
        inst.run()
        advance(self, inst, "returned", bound_minimum_lifetime=60, lifecycle_volume="relayhall-lifecycle")
        lifecycle = inst.estate.read_json("config/lifecycle.json")
        lifecycle["admission"] = {"minimum_lifetime": 60}
        inst.estate.write_json("config/lifecycle.json", lifecycle, 0o600)
        inst.runner.answers.insert(0, (lambda a: "psql" in " ".join(a) and "-A" in " ".join(a), b"t|f|t\n"))
        installer.run_soak_lifecycle(argparse.Namespace(duration=None), estate=inst.estate, runner=inst.runner,
                                     output=io.StringIO(), sleep=lambda s: None)
        tail = [c["argv"] for c in inst.runner.calls[-4:]]
        self.assertIn(installer.LIFECYCLE_SERVICE, tail[1])
        self.assertIn("rb_authority.lifecycle_checkpoints", inst.runner.calls[-2]["input"].decode())
        self.assertIn(installer.API_SERVICE, tail[3])

    def test_soak_lifecycle_refuses_a_minimum_lifetime_the_login_is_not_bound_to(self):
        inst = Installed(self)
        inst.run()
        advance(self, inst, "returned", bound_minimum_lifetime=60)
        lifecycle = inst.estate.read_json("config/lifecycle.json")
        lifecycle["admission"] = {"minimum_lifetime": 45}
        inst.estate.write_json("config/lifecycle.json", lifecycle, 0o600)
        # A checkpoint answer is ready, so a mutant without the guard runs to the end at once instead of waiting.
        inst.runner.answers.insert(0, (lambda a: "psql" in " ".join(a) and "-A" in " ".join(a), b"t|f|t\n"))
        with self.assertRaisesRegex(installer.InstallerRefused, "rotate the login"):
            installer.run_soak_lifecycle(argparse.Namespace(duration=None), estate=inst.estate, runner=inst.runner,
                                         output=io.StringIO(), sleep=lambda s: None)

    def test_verify_reports_the_smoke_search_as_not_run(self):
        inst = Installed(self)
        inst.run()
        advance(self, inst, "lifecycle-accepted", endpoint_host="relaybrain-gateway", certificate_sha256="a" * 64)
        cert = installer.make_gateway_certificate(["relaybrain-gateway"])
        inst.estate.write("tls/gateway.pem", cert["pem"], 0o644)
        inst.estate.write("secrets/" + installer.CHANNEL_SECRET_FILE, b"bearer\n", 0o600)
        seen = {}
        def get(address, port, name, pem, path, bearer):
            seen.update(address=address, port=port, name=name, path=path)
            return 200, {"ready": True}
        out = io.StringIO()
        result = installer.run_verify(argparse.Namespace(), estate=inst.estate, probes=inst.probes, output=out, get=get)
        self.assertEqual(result["smoke_search"], "not-run")
        self.assertIn("Smoke search: NOT RUN", out.getvalue())
        self.assertNotRegex(out.getvalue(), r"Smoke search:\s+\d{3}")
        self.assertEqual(seen, {"address": "172.30.0.5", "port": installer.GATEWAY_PORT,
                                "name": "relaybrain-gateway", "path": "/healthz"})
        self.assertEqual(inst.estate.read_json(installer.STATE_FILE)["step"], "ready")
        advance(self, inst, "lifecycle-accepted")
        slept = []
        result = installer.run_verify(argparse.Namespace(), estate=inst.estate, probes=inst.probes,
                                      output=io.StringIO(), get=lambda *a: (503, {"ready": False, "reason": "expired"}),
                                      sleep=slept.append)
        self.assertFalse(result["ready"])
        self.assertEqual(inst.estate.read_json(installer.STATE_FILE)["step"], "lifecycle-accepted")
        # E1126: a not-ready gateway is retried within the bounded 30 s window, never forever
        self.assertEqual(len(slept), int(installer.VERIFY_READY_WAIT_SECONDS / installer.VERIFY_READY_INTERVAL_SECONDS))

    def _verify_ready_install(self):
        inst = Installed(self)
        inst.run()
        advance(self, inst, "lifecycle-accepted", endpoint_host="relaybrain-gateway", certificate_sha256="a" * 64)
        cert = installer.make_gateway_certificate(["relaybrain-gateway"])
        inst.estate.write("tls/gateway.pem", cert["pem"], 0o644)
        inst.estate.write("secrets/" + installer.CHANNEL_SECRET_FILE, b"bearer\n", 0o600)
        return inst

    def test_verify_retries_transient_502_after_soak_lifecycle_until_ready(self):
        """E1126 clean-room: `install verify` right after soak-lifecycle met a transient 502 on /healthz while
        relaybrain-api was still binding port 8765; verify now retries within its bounded readiness window."""
        inst = self._verify_ready_install()
        answers = [(502, {"unparsed": True}), (502, {"unparsed": True}), ConnectionRefusedError(),
                   (503, {"ready": False, "reason": "starting"}), (200, {"ready": True})]
        calls, slept = [], []

        def get(address, port, name, pem, path, bearer):
            calls.append(path)
            answer = answers.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            return answer
        out = io.StringIO()
        result = installer.run_verify(argparse.Namespace(), estate=inst.estate, probes=inst.probes, output=out,
                                      get=get, sleep=slept.append)
        self.assertTrue(result["ready"], result)
        self.assertEqual(result["status"], 200)
        self.assertEqual(calls, ["/healthz"] * 5)
        self.assertEqual(slept, [installer.VERIFY_READY_INTERVAL_SECONDS] * 4)
        self.assertIn("Readiness: 5 attempt(s)", out.getvalue())
        self.assertEqual(inst.estate.read_json(installer.STATE_FILE)["step"], "ready")

    def test_verify_readiness_window_is_bounded_and_reraises_a_persistent_transport_error(self):
        inst = self._verify_ready_install()
        self.assertLessEqual(installer.VERIFY_READY_WAIT_SECONDS, 30)
        calls = []

        def refused(*a):
            calls.append(a[4])
            raise ConnectionRefusedError()
        with self.assertRaises(ConnectionRefusedError):
            installer.run_verify(argparse.Namespace(), estate=inst.estate, probes=inst.probes, output=io.StringIO(),
                                 get=refused, sleep=lambda _s: None)
        self.assertEqual(len(calls), int(installer.VERIFY_READY_WAIT_SECONDS / installer.VERIFY_READY_INTERVAL_SECONDS) + 1)
        self.assertEqual(inst.estate.read_json(installer.STATE_FILE)["step"], "lifecycle-accepted")
        # the monotonic clock bounds the window too: a clock past the window stops after the first attempt
        ticks = iter([0.0, 31.0, 31.0, 31.0])
        status, body, attempts = installer.wait_gateway_ready(
            lambda *a: (502, {}), "127.0.0.1", {"endpoint_host": "relaybrain-gateway"}, "pem", "bearer",
            sleep=lambda _s: None, clock=lambda: next(ticks))
        self.assertEqual((status, attempts), (502, 1))
        # a first answer that is ready never sleeps
        slept = []
        self.assertEqual(installer.wait_gateway_ready(
            lambda *a: (200, {"ready": True}), "127.0.0.1", {"endpoint_host": "relaybrain-gateway"}, "pem", "bearer",
            sleep=slept.append)[2], 1)
        self.assertEqual(slept, [])


class HarnessClockdPath(unittest.TestCase):
    """soak-clock runs relaybrain-timing-harness clock; on the Solo-Compose profile its live soak must drive clockd
    through ClockdEvidence's real signatures (the clean-machine drill found collect(conn)/sample(conn))."""

    def test_the_container_harness_takes_the_daemon_facts_from_the_installer_and_never_reads_systemctl(self):
        """In the relaybrain-api image there is no systemctl and no daemon configuration: with --daemon-unit and
        --daemon-max-poll-seconds the harness uses exactly those (the window still by its own rule), and it refuses a
        half pair, an unknown daemon or a non-positive interval."""
        from relaybrain import timing_harness as th
        seen = {}

        def soak(api_config_path, *, duration_seconds=None, daemon_detector=None):
            seen["facts"] = (daemon_detector or th.detect_daemon_max_poll)()
            raise th.HarnessRefused("stop after the daemon facts")

        out = os.path.join(tmpdir(self), "m.json")
        with mock.patch.object(th.cc, "bounded", side_effect=cc.ClockUnavailable("no systemctl in the image")), \
                mock.patch.object(th, "live_clock_soak", soak), mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as code:
                th.main(["clock", "--api-config", "/x/api.json", "--out", out, "--daemon-unit",
                         "systemd-timesyncd.service", "--daemon-max-poll-seconds", "2048"])
            self.assertEqual(code.exception.code, 3)
            self.assertEqual(seen["facts"], ("systemd-timesyncd.service", 2048, 4096))
        for bad, reason in ((["--daemon-unit", "systemd-timesyncd.service"], "go together"),
                            (["--daemon-max-poll-seconds", "64"], "go together"),
                            (["--daemon-unit", "ntpd.service", "--daemon-max-poll-seconds", "64"],
                             "unsupported discipline daemon"),
                            (["--daemon-unit", "chrony.service", "--daemon-max-poll-seconds", "0"],
                             "max poll interval must be a positive integer")):
            seen.clear()
            with self.subTest(bad=bad):
                err = io.StringIO()
                with mock.patch.object(th.cc, "bounded", side_effect=cc.ClockUnavailable("no systemctl")), \
                        mock.patch.object(th, "live_clock_soak", soak), mock.patch("sys.stderr", err):
                    with self.assertRaises(SystemExit) as code:
                        th.main(["clock", "--api-config", "/x/api.json", "--out", out, *bad])
                self.assertEqual(code.exception.code, 3)
                self.assertNotIn("facts", seen)
                self.assertIn(reason, err.getvalue())

    def test_the_live_clock_soak_pins_the_primary_and_samples_with_the_receipt_postmaster(self):
        from relaybrain import timing_harness as th
        from relaybrain.foundation.postgres import clockd_client
        base = tmpdir(self)
        Path(base, "ca.pem").write_bytes(b"ca")
        os.chmod(os.path.join(base, "ca.pem"), 0o644)
        Path(base, "boot").write_text("b" * 36)
        Path(base, "native.pw").write_bytes(b"pw\n")
        os.chmod(os.path.join(base, "native.pw"), 0o600)
        doc = {"database": {"host": "relaybrain-pg", "hostaddr": "172.28.0.10", "port": 5432, "dbname": "relaybrain",
                            "sslrootcert_file": os.path.join(base, "ca.pem"), "connect_timeout": 3},
               "logins": {"native": {"user": "relaybrain_native", "password_file": os.path.join(base, "native.pw")}},
               "clock": {"clockd": {"socket": "/run/relaybrain-clockd/clockd.sock", "uid": 1002}, "bounds": {}}}
        path = os.path.join(base, "api.json")
        Path(path).write_text(json.dumps(doc))
        os.chmod(path, 0o600)
        calls = []

        class Evidence:
            def __init__(self, *args, **kwargs):
                calls.append(("init", args))

            def collect(self):
                calls.append(("collect",))
                return ("c" * 64, "d" * 64, "172.28.0.10")

            def sample(self, container_id, network_id, address, postmaster, connection):
                calls.append(("sample", container_id, network_id, address, postmaster))
                obs = mock.Mock(synchronized=True, error_ns=5, drift_ppm=1)
                return obs, obs

        def soak(*, duration_seconds, daemon_detector, sample_fn, load_connect):
            return sample_fn()

        import psycopg
        receipt = mock.Mock(postmaster="2026-11-10 06:17:00+00")
        with mock.patch.object(psycopg, "connect", return_value=mock.Mock()), \
                mock.patch.object(clockd_client, "ClockdEvidence", Evidence), \
                mock.patch.object(th, "ClockdEvidence", Evidence), \
                mock.patch.object(th.cc, "primary_sql_receipt", return_value=receipt), \
                mock.patch.object(th, "run_clock_soak", soak):
            sample = th.live_clock_soak(path, boot_id_file=os.path.join(base, "boot"))
        self.assertEqual([c[0] for c in calls], ["init", "collect", "sample"])
        self.assertEqual(calls[2][1:], ("c" * 64, "d" * 64, "172.28.0.10", "2026-11-10 06:17:00+00"))
        self.assertIs(sample["synchronized"], True)

    def test_live_clock_soak_retries_bounded_transient_clockd_unavailable_and_fails_closed(self):
        from relaybrain import timing_harness as th
        from relaybrain.foundation.postgres import clockd_client
        import psycopg

        base = tmpdir(self)
        Path(base, "ca.pem").write_bytes(b"ca")
        os.chmod(os.path.join(base, "ca.pem"), 0o644)
        Path(base, "boot").write_text("b" * 36)
        Path(base, "native.pw").write_bytes(b"pw\n")
        os.chmod(os.path.join(base, "native.pw"), 0o600)
        doc = {"database": {"host": "relaybrain-pg", "hostaddr": "192.0.2.10", "port": 5432, "dbname": "relaybrain",
                            "sslrootcert_file": os.path.join(base, "ca.pem"), "connect_timeout": 3},
               "logins": {"native": {"user": "relaybrain_native", "password_file": os.path.join(base, "native.pw")}},
               "clock": {"clockd": {"socket": "/run/relaybrain-clockd/clockd.sock", "uid": 1002}, "bounds": {}}}
        path = os.path.join(base, "api.json")
        Path(path).write_text(json.dumps(doc))
        os.chmod(path, 0o600)
        receipt = mock.Mock(postmaster="2026-11-10 06:17:00+00")
        ok_obs = mock.Mock(synchronized=True, error_ns=50, drift_ppm=2)
        unsync_obs = mock.Mock(synchronized=False, error_ns=50, drift_ppm=2)
        real_run_clock_soak = th.run_clock_soak

        def run_with_outcomes(outcomes, runner_fn):
            sleeps = []
            seq = list(outcomes)

            class Evidence:
                def __init__(self, *_a, **_kw):
                    pass

                def collect(self):
                    return ("c" * 64, "d" * 64, "192.0.2.10")

                def sample(self, *_a):
                    item = seq.pop(0)
                    if isinstance(item, BaseException):
                        raise item
                    return item

            with mock.patch.object(psycopg, "connect", return_value=mock.Mock()), \
                    mock.patch.object(clockd_client, "ClockdEvidence", Evidence), \
                    mock.patch.object(th, "ClockdEvidence", Evidence), \
                    mock.patch.object(th.cc, "primary_sql_receipt", return_value=receipt), \
                    mock.patch.object(th, "_clockd_retry_sleep", side_effect=sleeps.append), \
                    mock.patch.object(th, "run_clock_soak", runner_fn):
                res = th.live_clock_soak(path, boot_id_file=os.path.join(base, "boot"))
            return res, sleeps, seq

        # (1) 1-tick transient ClockUnavailable recovers after one 0.06s sleep; 100 consecutive also recovers cleanly.
        res1, sleeps1, rem1 = run_with_outcomes(
            [cc.ClockUnavailable("clockd host part: host_unavailable"), (ok_obs, ok_obs)]
            + [cc.ClockUnavailable(f"t-{i}") for i in range(100)] + [(ok_obs, ok_obs)],
            lambda *, sample_fn, **_kw: (sample_fn(), sample_fn()),
        )
        self.assertEqual(res1[0]["synchronized"], True)
        self.assertEqual(res1[1]["synchronized"], True)
        self.assertEqual(sleeps1, [0.06] * 101)
        self.assertEqual(rem1, [])

        # (2) 101 consecutive ClockUnavailable raises immediately after 100 retries (never loops forever).
        seq_101 = [cc.ClockUnavailable(f"fail-{i}") for i in range(102)]
        sleeps_101 = []

        class Evidence101:
            def __init__(self, *_a, **_kw):
                pass

            def collect(self):
                return ("c" * 64, "d" * 64, "192.0.2.10")

            def sample(self, *_a):
                raise seq_101.pop(0)

        with mock.patch.object(psycopg, "connect", return_value=mock.Mock()), \
                mock.patch.object(clockd_client, "ClockdEvidence", Evidence101), \
                mock.patch.object(th, "ClockdEvidence", Evidence101), \
                mock.patch.object(th.cc, "primary_sql_receipt", return_value=receipt), \
                mock.patch.object(th, "_clockd_retry_sleep", side_effect=sleeps_101.append), \
                mock.patch.object(th, "run_clock_soak", lambda *, sample_fn, **_kw: sample_fn()):
            with self.assertRaisesRegex(cc.ClockUnavailable, "fail-100"):
                th.live_clock_soak(path, boot_id_file=os.path.join(base, "boot"))
        self.assertEqual(sleeps_101, [0.06] * 100)
        self.assertEqual(len(seq_101), 1)

        # (3) >400 cumulative transient failures across the soak raises on the 401st failure.
        outcomes_401 = []
        for i in range(401):
            outcomes_401.append(cc.ClockUnavailable(f"cum-{i + 1}"))
            outcomes_401.append((ok_obs, ok_obs))

        def run_401(*, sample_fn, **_kw):
            for _ in range(400):
                self.assertIs(sample_fn()["synchronized"], True)
            sample_fn()

        with self.assertRaisesRegex(cc.ClockUnavailable, "cum-401"):
            run_with_outcomes(outcomes_401, run_401)

        # (4) Cold unsolicited synchronized == False breaks immediately with 0 sleeps and raises HarnessRefused.
        cold_sleeps = []

        class ColdUnsyncEvidence:
            def __init__(self, *_a, **_kw):
                pass

            def collect(self):
                return ("c" * 64, "d" * 64, "192.0.2.10")

            def sample(self, *_a):
                return (unsync_obs, ok_obs)

        with mock.patch.object(psycopg, "connect", return_value=mock.Mock()), \
                mock.patch.object(clockd_client, "ClockdEvidence", ColdUnsyncEvidence), \
                mock.patch.object(th, "ClockdEvidence", ColdUnsyncEvidence), \
                mock.patch.object(th.cc, "primary_sql_receipt", return_value=receipt), \
                mock.patch.object(th, "_clockd_retry_sleep", side_effect=cold_sleeps.append), \
                mock.patch.object(th, "run_clock_soak", lambda *, sample_fn, **_kw: real_run_clock_soak(
                    duration_seconds=128,
                    daemon_detector=lambda: ("systemd-timesyncd.service", 64, 128),
                    sample_fn=sample_fn,
                    load_counts=(1, 1),
                )):
            with self.assertRaisesRegex(th.HarnessRefused, "clock sample not synchronized"):
                th.live_clock_soak(path, boot_id_file=os.path.join(base, "boot"))
        self.assertEqual(cold_sleeps, [])

        # (5) Post-reset warm-up [ClockUnavailable, (unsync_obs, ok_obs), (ok_obs, ok_obs)] & 100 mixed consecutive recover.
        res5, sleeps5, rem5 = run_with_outcomes(
            [cc.ClockUnavailable("host_unavailable"), (unsync_obs, ok_obs), (ok_obs, ok_obs)]
            + [cc.ClockUnavailable("h2")] + [(unsync_obs, ok_obs)] * 99 + [(ok_obs, ok_obs)],
            lambda *, sample_fn, **_kw: (sample_fn(), sample_fn()),
        )
        self.assertEqual([r["synchronized"] for r in res5], [True, True])
        self.assertEqual(sleeps5, [0.06] * 102)
        self.assertEqual(rem5, [])

        # (6) [ClockUnavailable, (unsync_obs, ok_obs) * 100] (consecutive = 101 > 100) breaks after 100 sleeps & raises HarnessRefused.
        seq6 = [cc.ClockUnavailable("host_unavailable")] + [(unsync_obs, ok_obs)] * 100 + [(ok_obs, ok_obs)]
        sleeps6 = []

        class Evidence6:
            def __init__(self, *_a, **_kw):
                pass

            def collect(self):
                return ("c" * 64, "d" * 64, "192.0.2.10")

            def sample(self, *_a):
                item = seq6.pop(0)
                if isinstance(item, BaseException):
                    raise item
                return item

        with mock.patch.object(psycopg, "connect", return_value=mock.Mock()), \
                mock.patch.object(clockd_client, "ClockdEvidence", Evidence6), \
                mock.patch.object(th, "ClockdEvidence", Evidence6), \
                mock.patch.object(th.cc, "primary_sql_receipt", return_value=receipt), \
                mock.patch.object(th, "_clockd_retry_sleep", side_effect=sleeps6.append), \
                mock.patch.object(th, "run_clock_soak", lambda *, sample_fn, **_kw: real_run_clock_soak(
                    duration_seconds=128,
                    daemon_detector=lambda: ("systemd-timesyncd.service", 64, 128),
                    sample_fn=sample_fn,
                    load_counts=(1, 1),
                )):
            with self.assertRaisesRegex(th.HarnessRefused, "clock sample not synchronized"):
                th.live_clock_soak(path, boot_id_file=os.path.join(base, "boot"))
        self.assertEqual(sleeps6, [0.06] * 100)
        self.assertEqual(len(seq6), 1)

        # (7) Cumulative total_transient > 400 across mixed ClockUnavailable + post-reset unsync_obs ticks fails closed on tick 401.
        mixed_401 = []
        for i in range(199):
            mixed_401.extend([cc.ClockUnavailable(f"m-{i}"), (unsync_obs, ok_obs), (ok_obs, ok_obs)])
        mixed_401.extend([cc.ClockUnavailable("m-199"), (ok_obs, ok_obs)])
        mixed_401.extend([cc.ClockUnavailable("m-200"), (unsync_obs, ok_obs), (ok_obs, ok_obs)])

        def run_mixed_401(*, sample_fn, **_kw):
            for _ in range(200):
                self.assertIs(sample_fn()["synchronized"], True)
            return real_run_clock_soak(
                duration_seconds=128,
                daemon_detector=lambda: ("systemd-timesyncd.service", 64, 128),
                sample_fn=sample_fn,
                load_counts=(1, 1),
            )

        with self.assertRaisesRegex(th.HarnessRefused, "clock sample not synchronized"):
            run_with_outcomes(mixed_401, run_mixed_401)

        # (8) Mid-soak (ever_synchronized == True) direct entry into clockd's 45ms post-reset previous=None window recovers in 1 sleep.
        res8, sleeps8, rem8 = run_with_outcomes(
            [(ok_obs, ok_obs), (unsync_obs, ok_obs), (ok_obs, ok_obs)],
            lambda *, sample_fn, **_kw: (sample_fn(), sample_fn()),
        )
        self.assertEqual([r["synchronized"] for r in res8], [True, True])
        self.assertEqual(sleeps8, [0.06])
        self.assertEqual(rem8, [])

class Rendering(unittest.TestCase):
    def test_the_gateway_serves_all_knowledge_notes_stats_write_and_doc_routes(self):
        conf = installer.render_gateway_conf().decode()
        expected_paths = {
            "/knowledge/search", "/knowledge/explain", "/knowledge/get", "/knowledge/stats",
            "/knowledge/notes/list", "/knowledge/notes/links", "/knowledge/notes/backlinks",
            "/knowledge/notes/neighbourhood", "/knowledge/notes/edges",
            "/knowledge/write/propose", "/knowledge/write/preview", "/knowledge/write/commit",
            "/knowledge/write/document/propose", "/knowledge/write/media/propose",
            "/knowledge/document/status", "/knowledge/documents/resolve", "/healthz",
        }
        self.assertEqual(set(re.findall(r"location = (\S+)", conf)), expected_paths)
        self.assertIn("client_max_body_size 17m;", conf)
        self.assertIn("client_max_body_size 257m;", conf)
        self.assertIn("client_max_body_size 1m;", conf)
        self.assertIn("proxy_request_buffering off;", conf)
        self.assertIn("location / { return 404; }", conf)

    def test_the_gateway_starts_before_the_api_exists_and_writes_only_puid_tmpfs(self):
        conf = installer.render_gateway_conf().decode()
        self.assertIn("resolver 127.0.0.11", conf)
        self.assertNotRegex(conf, r"proxy_pass http://relaybrain-api")  # a name in proxy_pass is resolved at load
        self.assertIn("set $relaybrain_api relaybrain-api;", conf)
        host = installer.render_gateway_conf("127.0.0.1").decode()
        self.assertNotIn("resolver", host)
        inst = Installed(self)
        inst.run()
        gateway = json.loads(inst.estate.read(installer.OVERLAY_FILE))["services"][installer.GATEWAY_SERVICE]
        for mount in gateway["tmpfs"]:
            self.assertIn("uid=%d,gid=%d" % (PUID, PGID), mount)

    def test_the_overlay_keeps_the_primary_on_one_internal_network_and_secrets_by_path(self):
        inst = Installed(self)
        inst.run()
        overlay = json.loads(inst.estate.read(installer.OVERLAY_FILE))
        pg = overlay["services"][installer.PG_SERVICE]
        self.assertEqual(list(pg["networks"]), [installer.INTERNAL_NETWORK])
        self.assertTrue(overlay["networks"][installer.INTERNAL_NETWORK]["internal"])
        for name, service in overlay["services"].items():
            self.assertEqual(service["user"], getattr(installer, "DIGEST_USER", "") if name == getattr(installer, "DIGEST_SERVICE", "") else "%d:%d" % (PUID, PGID), name)
            self.assertEqual(service["cap_drop"], ["ALL"], name)
            self.assertTrue(service["read_only"], name)
            if name in (installer.PG_SERVICE, installer.GATEWAY_SERVICE):
                self.assertRegex(service["image"], r"^sha256:[0-9a-f]{64}$")
        text = inst.estate.read(installer.OVERLAY_FILE).decode()
        for _role, filename in installer.LOGIN_PASSWORD_FILES:
            self.assertNotIn(inst.estate.read("secrets/" + filename).decode().strip(), text)
        self.assertNotIn("relayhall-lifecycle", text)

    def test_the_source_tree_must_hold_every_deployment_file(self):
        self.assertEqual(installer.source_tree(str(ROOT)), str(ROOT))
        base = tmpdir(self)
        for rel in installer.ASSET_SOURCES.values():
            os.makedirs(os.path.dirname(os.path.join(base, rel)), exist_ok=True)
            Path(base, rel).write_bytes((ROOT / rel).read_bytes())
        self.assertEqual(installer.source_tree(base), base)
        os.unlink(os.path.join(base, installer.ASSET_SOURCES["target-roles/provision.sql"]))
        with self.assertRaisesRegex(installer.InstallerRefused, "not a RelayBrain source tree"):
            installer.source_tree(base)

    def test_no_default_budget_number_is_written(self):
        inst = Installed(self)
        inst.run()
        self.assertEqual(inst.estate.read_json("config/api.json")["clock"]["bounds"], {})
        lifecycle = inst.estate.read_json("config/lifecycle.json")
        self.assertEqual((lifecycle["admission"], lifecycle["renewal_seconds"]), ({}, None))


class EmbedderAndUninstall(unittest.TestCase):
    def pin(self, base, data):
        doc = {"pin_schema": 1, "profile": "bge-m3", "model_id": "bge-m3", "tokenizer": "xlm-roberta",
               "tokenizer_version": "1", "runtime": {"name": "llama.cpp", "version": "b1"},
               "weights": {"source": "https://example.invalid/w.gguf", "sha256": __import__("hashlib").sha256(data).hexdigest(),
                           "format": "gguf", "dtype": "f32", "size_bytes": len(data)},
               "licence": {"terms": ["MIT"]}}
        path = os.path.join(base, "pin.json")
        Path(path).write_text(json.dumps(doc))
        return path

    def setUp(self):
        self.inst = Installed(self)
        self.inst.run()
        from relaybrain.foundation import embedding_models
        if "bge-m3" not in embedding_models.PROFILES:
            self.skipTest("profile name differs")

    def test_local_weights_are_checked_and_pinned(self):
        base = tmpdir(self)
        data = b"weights" * 10
        Path(base, "w.gguf").write_bytes(data)
        args = argparse.Namespace(keyword_only=False, pin=self.pin(base, data), weights=os.path.join(base, "w.gguf"),
                                  download=False)
        result = installer.run_embedder(args, estate=self.inst.estate, output=io.StringIO())
        self.assertEqual(result["mode"], "pinned")
        Path(base, "w.gguf").write_bytes(b"other" * 10)
        with self.assertRaises(Exception):
            installer.run_embedder(args, estate=self.inst.estate, output=io.StringIO())

    def test_a_download_needs_the_operator_yes(self):
        base = tmpdir(self)
        data = b"weights" * 10
        args = argparse.Namespace(keyword_only=False, pin=self.pin(base, data), weights=None, download=True)
        fetched = []
        def fetch(url, path, size):
            fetched.append(url)
            Path(path).write_bytes(data)
        out = io.StringIO()
        with self.assertRaisesRegex(installer.InstallerRefused, "did not accept"):
            installer.run_embedder(args, estate=self.inst.estate, output=out, input_fn=lambda p: "no", fetch=fetch)
        self.assertEqual(fetched, [])
        self.assertIn("MIT <https://opensource.org/license/mit>", out.getvalue())
        result = installer.run_embedder(args, estate=self.inst.estate, output=io.StringIO(),
                                        input_fn=lambda p: "yes", fetch=fetch)
        self.assertIn("accepted MIT", result["acceptance"])

    def test_purge_needs_the_confirmation_word(self):
        args = argparse.Namespace(purge=True)
        with self.assertRaisesRegex(installer.InstallerRefused, "nothing was deleted"):
            installer.run_uninstall(args, estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO(),
                                    input_fn=lambda p: "yes")
        self.assertTrue(os.path.isdir(self.inst.estate.path("pgdata")))
        deleted = installer.run_uninstall(args, estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO(),
                                          input_fn=lambda p: "purge")
        self.assertIn(str(self.inst.estate.path("pgdata")), deleted)
        self.assertTrue(os.path.isfile(self.inst.estate.path(installer.STATE_FILE)))

    def test_purge_removes_exactly_the_account_init_created(self):
        inst = Installed(self, probes=Probes(uid_known=False, gid_known=False))
        inst.run()
        out = io.StringIO()
        deleted = installer.run_uninstall(argparse.Namespace(purge=True), estate=inst.estate, runner=inst.runner,
                                          output=out, input_fn=lambda p: "purge", group_exists=lambda name: True)
        argvs = inst.runner.argvs()
        self.assertIn(["userdel", installer.SERVICE_ACCOUNT], argvs)
        self.assertIn(["groupdel", installer.SERVICE_ACCOUNT], argvs)
        self.assertLess(argvs.index(["userdel", installer.SERVICE_ACCOUNT]),
                        argvs.index(["groupdel", installer.SERVICE_ACCOUNT]))
        self.assertIn("user " + installer.SERVICE_ACCOUNT, deleted)
        self.assertIn("the system user %s the installer created" % installer.SERVICE_ACCOUNT, out.getvalue())
        # An account that already resolved was not created, so it is never removed; neither without --purge.
        installer.run_uninstall(argparse.Namespace(purge=True), estate=self.inst.estate, runner=self.inst.runner,
                                output=io.StringIO(), input_fn=lambda p: "purge", group_exists=lambda name: True)
        self.assertFalse([a for a in self.inst.runner.argvs() if a[0] in ("userdel", "groupdel")])
        inst2 = Installed(self, probes=Probes(uid_known=False, gid_known=False))
        inst2.run()
        installer.run_uninstall(argparse.Namespace(purge=False), estate=inst2.estate, runner=inst2.runner,
                                output=io.StringIO(), group_exists=lambda name: True)
        self.assertFalse([a for a in inst2.runner.argvs() if a[0] in ("userdel", "groupdel")])

    def test_the_weights_copy_never_follows_a_planted_link(self):
        base = tmpdir(self)
        data = b"weights" * 10
        Path(base, "w.gguf").write_bytes(data)
        pin_path = self.pin(base, data)
        victim = os.path.join(tmpdir(self), "victim")
        Path(victim).write_text("untouched")
        from relaybrain.foundation import embedding_models
        pin = embedding_models.parse_pin(json.loads(Path(pin_path).read_text()))
        self.inst.estate.ensure_dir("models", 0o750)
        part = self.inst.estate.root / "models" / ("%s.%s.part" % (pin.weights_sha256, pin.weights_format))
        os.symlink(victim, part)  # a stale or planted entry: removed, never written through
        args = argparse.Namespace(keyword_only=False, pin=pin_path, weights=os.path.join(base, "w.gguf"),
                                  download=False)
        installer.run_embedder(args, estate=self.inst.estate, output=io.StringIO())
        self.assertEqual(Path(victim).read_text(), "untouched")
        target = self.inst.estate.root / "models" / ("%s.%s" % (pin.weights_sha256, pin.weights_format))
        self.assertFalse(os.path.islink(target))
        self.assertEqual(Path(target).read_bytes(), data)
        # The copy itself refuses an entry that appears between the clean-up and the create.
        os.symlink(victim, part)
        with self.assertRaisesRegex(installer.InstallerRefused, "appeared"):
            installer.copy_exclusive(os.path.join(base, "w.gguf"), part)
        self.assertEqual(Path(victim).read_text(), "untouched")


# ---------------------------------------------------------------------------------------------------- round 2

class DockerGroupConsent(unittest.TestCase):
    """DS §9.1 step 2 / D1 §3.1: the docker group is root-equivalent; it is shown and accepted before any unit that
    joins it is installed, together with the system account the installer would create (C11 disclosure)."""

    def test_init_refuses_without_acceptance_and_changes_nothing(self):
        for input_fn, pattern in ((None, "--accept-docker-group"), (lambda p: "", "did not accept"),
                                  (lambda p: "n", "did not accept"), (lambda p: "yes please", "did not accept")):
            with self.subTest(answer=None if input_fn is None else input_fn("")):
                inst = Installed(self, accept_docker_group=False)
                with self.assertRaisesRegex(installer.InstallerRefused, pattern):
                    inst.run(input_fn=input_fn)
                self.assertEqual(inst.runner.calls, [])
                self.assertEqual(os.listdir(inst.estate_dir), [])
                self.assertEqual(os.listdir(inst.systemd_dir), [])
                self.assertIn("ROOT-EQUIVALENT", inst.output.getvalue())

    def test_a_y_at_the_prompt_or_the_flag_accepts_and_is_recorded(self):
        for flag, input_fn in ((False, lambda p: "y"), (False, lambda p: "YES"), (True, None)):
            with self.subTest(flag=flag):
                inst = Installed(self, accept_docker_group=flag)
                prompts = []
                state = inst.run(input_fn=None if input_fn is None else (lambda p: prompts.append(p) or input_fn(p)))
                self.assertIs(state["docker_group_accepted"], True)
                self.assertTrue(os.path.isfile(os.path.join(inst.systemd_dir, installer.CLOCKD_UNIT)))
                self.assertEqual(len(prompts), 0 if flag else 1)

    def test_the_disclosure_names_the_unit_the_uid_and_the_account_to_be_created(self):
        inst = Installed(self, probes=Probes(uid_known=False, gid_known=False))
        inst.run()
        text = inst.output.getvalue()
        self.assertIn("%s will run as uid %d, gid %d WITH the docker group" % (installer.CLOCKD_UNIT, PUID, PGID), text)
        self.assertIn("system group and user %s" % installer.SERVICE_ACCOUNT, text)
        self.assertIn("no login shell", text)
        self.assertIn("--purge removes it", text)
        self.assertIn("ROOT-EQUIVALENT", text)
        inst = Installed(self)
        inst.run()
        self.assertNotIn("will also create", inst.output.getvalue())

    def test_the_units_shown_are_the_templates_that_join_the_docker_group(self):
        self.assertEqual(installer.docker_group_units(str(ROOT), "solo-compose"), [installer.CLOCKD_UNIT])
        expected = [n for n in installer.HOST_UNITS
                    if re.search(r"(?m)^SupplementaryGroups=.*\bdocker\b", installer.asset_bytes(str(ROOT), n).decode())]
        self.assertEqual(installer.docker_group_units(str(ROOT), "host-units"), expected)
        self.assertIn("relaybrain-pg-source.service", expected)
        inst = Installed(self, profile="host-units", accept_docker_group=False)
        with self.assertRaisesRegex(installer.InstallerRefused, "--accept-docker-group"):
            inst.run()
        self.assertIn("relaybrain-pg-source.service will run as uid", inst.output.getvalue())

    def test_no_docker_group_unit_is_installed_without_the_recorded_acceptance(self):
        estate = installer.Estate(tmpdir(self))
        systemd = tmpdir(self)
        unit = installer.asset_bytes(str(ROOT), installer.CLOCKD_UNIT)
        for state in ({}, {"docker_group_accepted": False}, {"docker_group_accepted": "yes"}):
            with self.subTest(state=state):
                ops = installer.Operations(estate, dict(state, core_project="relayhall"), Recorder(), systemd_dir=systemd)
                with self.assertRaisesRegex(installer.InstallerRefused, "root-equivalent"):
                    ops.install_unit(installer.CLOCKD_UNIT, unit)
                self.assertEqual(os.listdir(systemd), [])
        ops = installer.Operations(estate, {"docker_group_accepted": True}, Recorder(), systemd_dir=systemd)
        ops.install_unit(installer.CLOCKD_UNIT, unit)
        self.assertEqual(os.listdir(systemd), [installer.CLOCKD_UNIT])
        lifecycle = installer.asset_bytes(str(ROOT), "relaybrain-pg-lifecycle.service")
        if not installer.grants_docker_group(lifecycle):  # a unit without the group needs no acceptance
            installer.Operations(estate, {}, Recorder(), systemd_dir=systemd).install_unit(
                "relaybrain-pg-lifecycle.service", lifecycle)

    def test_the_cli_has_the_accept_flag(self):
        args = installer.build_parser().parse_args(["init", "--estate", "/e", "--accept-docker-group"])
        self.assertIs(args.accept_docker_group, True)
        self.assertIs(installer.build_parser().parse_args(["init", "--estate", "/e"]).accept_docker_group, False)


class AllowedNetworks(unittest.TestCase):
    """The core dials a private endpoint only inside the Service's allowedNetworks (KnowledgeDialClient): register
    prints the subnet of the core network the gateway sits on, read from Docker, for the administrator to enter."""

    def registered(self, subnets):
        inst = Installed(self)
        inst.run()
        advance(self, inst, "clock-accepted")
        inst.runner.answers.insert(0, (lambda a: a[:3] == ["docker", "network", "inspect"],
                                       json.dumps([{"Subnet": s} for s in subnets]).encode()))
        out = io.StringIO()
        installer.run_register(argparse.Namespace(name="RelayBrain", slug="relaybrain", endpoint_host=None),
                               estate=inst.estate, runner=inst.runner, output=out)
        return inst, out.getvalue()

    def test_register_prints_the_core_network_subnet(self):
        inst, text = self.registered(["10.89.3.0/24", "fd00:1::/64"])
        inspect_ = [a for a in inst.runner.argvs() if a[:3] == ["docker", "network", "inspect"]]
        self.assertEqual(inspect_[0][-1], "relayhall_relayhall-network")  # the core's network, not the internal one
        self.assertIn('allowedNetworks: ["10.89.3.0/24"]', text)
        self.assertEqual(inst.estate.read_json(installer.STATE_FILE)["allowed_networks"], ["10.89.3.0/24"])

    def test_a_subnet_the_core_could_never_allow_refuses(self):
        for subnets in ([], ["127.0.0.0/8"], ["169.254.0.0/16"], ["8.8.8.0/24"], ["not-a-cidr"]):
            with self.subTest(subnets=subnets):
                with self.assertRaises(installer.InstallerRefused):
                    self.registered(subnets)

    def test_the_readme_shows_it(self):
        self.assertIn("allowedNetworks", (ROOT / "README.md").read_text("utf-8"))
        self.assertIn("allowedNetworks", (ROOT / "docs" / "installer.md").read_text("utf-8"))


class PinnedDialRefusesAnotherCertificate(unittest.TestCase):
    """verify and doctor send the channel bearer only to the registered gateway certificate. A real local TLS server
    presents a different certificate with the SAME host name: the dial refuses and the server receives no byte of
    the request (no bearer). The control proves the harness: with the registered certificate the bearer arrives."""

    def serve(self, cert):
        import socket
        import ssl
        import threading
        base = tmpdir(self)
        Path(base, "c.pem").write_bytes(cert["pem"])
        Path(base, "k.pem").write_bytes(cert["key"])
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(os.path.join(base, "c.pem"), os.path.join(base, "k.pem"))
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        received = {"bytes": b"", "handshake": None}

        def one():
            connection, _ = listener.accept()
            connection.settimeout(5)
            try:
                with context.wrap_socket(connection, server_side=True) as tls:
                    received["handshake"] = True
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    received["bytes"] = data
                    if data:
                        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"ready\": true}")
                        try:
                            tls.unwrap()  # close_notify, as a real gateway ends the response
                        except (ssl.SSLError, OSError):
                            pass
            except (ssl.SSLError, OSError):
                received["handshake"] = received["handshake"] or False
            finally:
                connection.close()

        thread = threading.Thread(target=one, daemon=True)
        thread.start()
        return listener.getsockname()[1], received, thread

    def test_another_certificate_with_the_same_name_is_refused_and_gets_no_bearer(self):
        import ssl
        registered = installer.make_gateway_certificate(["relaybrain-gateway"])
        impostor = installer.make_gateway_certificate(["relaybrain-gateway"])
        port, received, thread = self.serve(impostor)
        with self.assertRaises(ssl.SSLCertVerificationError):
            installer.pinned_get("127.0.0.1", port, "relaybrain-gateway", registered["pem"].decode(), "/healthz",
                                 "BEARER-SENTINEL", timeout=5)
        thread.join(10)
        self.assertNotIn(b"BEARER-SENTINEL", received["bytes"])
        self.assertEqual(received["bytes"], b"")
        self.assertNotEqual(received["handshake"], True)

    def test_the_registered_certificate_under_another_name_is_refused(self):
        import ssl
        registered = installer.make_gateway_certificate(["relaybrain-gateway"])
        port, received, thread = self.serve(registered)
        with self.assertRaises(ssl.SSLCertVerificationError):
            installer.pinned_get("127.0.0.1", port, "other-gateway", registered["pem"].decode(), "/healthz",
                                 "BEARER-SENTINEL", timeout=5)
        thread.join(10)
        self.assertEqual(received["bytes"], b"")

    def test_control_the_registered_certificate_receives_the_bearer(self):
        registered = installer.make_gateway_certificate(["relaybrain-gateway"])
        port, received, thread = self.serve(registered)
        status, body = installer.pinned_get("127.0.0.1", port, "relaybrain-gateway", registered["pem"].decode(),
                                            "/healthz", "BEARER-SENTINEL", timeout=5)
        thread.join(10)
        self.assertEqual((status, body), (200, {"ready": True}))
        self.assertIn(b"Authorization: Bearer BEARER-SENTINEL", received["bytes"])


class SecretFilesPerService(unittest.TestCase):
    """Each container mounts exactly the secret files its own configuration names (never the secrets directory);
    a one-off run that needs the migration owner's password mounts that file for the run only."""

    def test_each_service_mounts_exactly_the_secrets_its_configuration_names(self):
        inst = Installed(self)
        inst.run()
        overlay = json.loads(inst.estate.read(installer.OVERLAY_FILE))
        secrets_dir = os.path.join(inst.estate_dir, "secrets")
        api = inst.estate.read_json("config/api.json")
        lifecycle = inst.estate.read_json("config/lifecycle.json")
        ingest = inst.estate.read_json("config/ingest.json")
        api_secrets = {l["password_file"] for l in api["logins"].values()} | {api["channel_secret_file"]}
        if "governor" in api and isinstance(api["governor"].get("native"), dict):
            nat = api["governor"]["native"]
            api_secrets.update({nat["write_conninfo_file"], nat["read_conninfo_file"]})
        named = {installer.API_SERVICE: api_secrets,
                 installer.LIFECYCLE_SERVICE: {lifecycle["login"]["password_file"]},
                 installer.INGEST_SERVICE: {ingest["login"]["password_file"]}, installer.DIGEST_SERVICE: set(),
                 installer.GATEWAY_SERVICE: set(), installer.PG_SERVICE: set()}
        for name, service in overlay["services"].items():
            with self.subTest(service=name):
                mounted = {v["source"] for v in service.get("volumes", []) if v["type"] == "bind"
                           and (v["source"] + "/").startswith(secrets_dir + "/")}
                self.assertNotIn(secrets_dir, mounted)
                self.assertEqual(mounted, named[name])
                for path in mounted:
                    self.assertTrue(os.path.isfile(path), path)  # a single-file bind needs the file at start
        self.assertEqual(overlay["services"][installer.PG_SERVICE]["secrets"], ["pg_superuser_password"])

    def test_the_migration_password_is_mounted_only_into_its_own_runs(self):
        inst = Installed(self)
        inst.run()
        migration = os.path.join(inst.estate_dir, "secrets", "migration.pw")
        runs = [a for a in inst.runner.argvs() if "run" in a and "relaybrain-pg-migrate" in a]
        self.assertTrue(runs)
        for argv in runs:
            self.assertIn(migration + ":" + migration + ":ro", argv)
        self.assertNotIn(migration, inst.estate.read(installer.OVERLAY_FILE).decode())


class OwnershipThroughDescriptors(unittest.TestCase):
    """ensure_dir and the init re-run path set mode and owner through a descriptor opened with O_NOFOLLOW: a path
    swapped for a link is refused, never followed to its target."""

    def test_ensure_dir_and_own_refuse_a_link_and_leave_its_target_alone(self):
        base = os.path.join(tmpdir(self), "estate")
        os.mkdir(base)
        calls = []
        estate = installer.Estate(base, chown=lambda fd, uid, gid: calls.append(fd_path(fd)))
        victim_dir = tmpdir(self)
        os.chmod(victim_dir, 0o700)
        os.mkdir(os.path.join(base, "secrets"))
        victim = os.path.join(victim_dir, "f")
        Path(victim).write_text("x")
        os.chmod(victim, 0o644)
        os.symlink(victim, os.path.join(base, "secrets", "native.pw"))
        with self.assertRaisesRegex(installer.InstallerRefused, "symbolic link"):
            estate.own("secrets/native.pw", 0o600, (PUID, PGID))
        self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o644)
        with mock.patch.object(installer, "_walk", lambda root, parts, **kw: Path(root, *parts)):
            os.symlink(victim_dir, os.path.join(base, "cas"))  # the walk's own check bypassed: the open still refuses
            with self.assertRaisesRegex(installer.InstallerRefused, "symbolic link"):
                estate.ensure_dir("cas", 0o755, (PUID, PGID))
            with self.assertRaisesRegex(installer.InstallerRefused, "symbolic link"):
                estate.own("secrets/native.pw", 0o600, (PUID, PGID))
        self.assertEqual(stat.S_IMODE(os.stat(victim_dir).st_mode), 0o700)
        self.assertEqual(calls, [])
        estate.ensure_dir("config", 0o700, (PUID, PGID))
        Path(base, "config", "a.json").write_text("{}")
        estate.own("config/a.json", 0o600, (PUID, PGID))
        self.assertEqual(calls, [os.path.join(base, "config"), os.path.join(base, "config", "a.json")])

    def test_the_init_re_run_path_owns_existing_secrets_through_a_descriptor(self):
        # The only init that runs again over existing secrets is one after a failed init that saved no state and
        # started no PostgreSQL (E823 Q6 d refuses every other re-run: InitRefusesAnExistingInstall).
        failing = (lambda a: a[:2] == ["docker", "build"], installer.InstallerRefused("docker build exited 1"))
        inst = Installed(self, answers=[failing])
        with self.assertRaisesRegex(installer.InstallerRefused, "docker build"):
            inst.run()
        self.assertFalse(os.path.lexists(inst.estate.path(installer.STATE_FILE)))
        inst.runner.answers.remove(failing)
        os.chmod(inst.estate.path("secrets/native.pw"), 0o644)
        inst.chowned.clear()
        inst.run()
        self.assertEqual(stat.S_IMODE(os.stat(inst.estate.path("secrets/native.pw")).st_mode), 0o600)
        self.assertEqual(inst.chowned.get(os.path.realpath(inst.estate.path("secrets/native.pw"))), (PUID, PGID))


class ClockProbeBuiltInCi(unittest.TestCase):
    """D1 §3.7: clock_probe is a static per-architecture binary built in RelayBrain CI, its sha256 published in the
    log and as an artifact (signing stays out: no publisher-trust rule exists)."""

    def test_ci_builds_the_static_helper_and_publishes_its_digest(self):
        workflows = [p for p in (ROOT / ".github" / "workflows" / "ci.yml", ROOT / ".gitea" / "workflows" / "ci.yml") if p.is_file()]
        self.assertTrue(workflows, "no CI workflow file present")
        for wf in workflows:
            with self.subTest(workflow=str(wf.relative_to(ROOT))):
                text = wf.read_text("utf-8")
                job = text[text.index("\n  clock-probe:"):]
                job = job[:job.index("\n  package:")] if "\n  package:" in job else job
                self.assertRegex(job, r"-static\b[^\n]*-o [^\n]*clock_probe-linux-amd64[^\n]*scripts/clock_probe\.c")
                self.assertIn("sha256sum", job)
                self.assertIn("SHA256SUMS", job)
                self.assertRegex(job, r"uses: actions/upload-artifact@v\d")
                self.assertIn("arm64", job)
                self.assertNotIn("continue-on-error", job)
        readme = (ROOT / "README.md").read_text("utf-8")
        self.assertIn("clock-probe", readme)
        self.assertIn("SHA256SUMS", readme)


# ---------------------------------------------------------------------------------------------------- round 3

def return_files(test, certificate_sha256, *, lifetime=60, config_version="rev-7"):
    """A return bundle (rh.knowledge-source.return/1) and the core exporter's signed snapshot it verifies, written to
    files: (bundle path, snapshot directory, service id)."""
    def jwk(key, kid):
        raw = key.public_key().public_bytes_raw()
        return {"kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode(), "kid": kid,
                "alg": "EdDSA", "use": "sig"}
    lifecycle_key = Ed25519PrivateKey.generate()
    sid = "44444444-5555-4666-8777-888888888888"
    bundle = {"schema": installer.RETURN_SCHEMA, "serviceId": sid, "audience": sid, "issuer": "relayhall",
              "certificateSha256": certificate_sha256, "credentialReference": "knowledge-source/relaybrain",
              "assertionKeys": {"keys": [jwk(Ed25519PrivateKey.generate(), "a1")]},
              "lifecycleKey": {"kid": "l1", "jwk": jwk(lifecycle_key, "l1")}}
    base = tmpdir(test)
    Path(base, "return.json").write_text(json.dumps(bundle))
    now = int(time.time())
    claims = {"schema_version": 1, "iss": "relayhall", "aud": sid, "iat": now, "exp": now + lifetime, "generation": 1,
              "complete": True, "source_config_version": config_version, "actor_ref": "core", "accounts": [],
              "groups": [], "projects": [], "personal_consents": []}
    os.mkdir(os.path.join(base, "volume"))
    Path(base, "volume", installer.SNAPSHOT_NAME).write_bytes(jwt.encode(
        claims, lifecycle_key, algorithm="EdDSA", headers={"kid": "l1", "typ": "rb-lifecycle-snapshot+jwt"}).encode())
    return os.path.join(base, "return.json"), os.path.join(base, "volume"), sid


class InitRefusesAnExistingInstall(unittest.TestCase):
    """Owner ruling E823 Q6 d: the genesis custody record is accepted only because the installer refuses when a chain
    may already exist. init refuses an estate with an install state or a non-empty PostgreSQL data directory before
    it changes anything, and a store that already holds RelayBrain schemas before it provisions anything."""

    def snapshot(self, inst):
        files = {}
        for directory, _dirs, names in os.walk(inst.base):
            for name in names:
                path = os.path.join(directory, name)
                files[path] = None if os.path.islink(path) else Path(path).read_bytes()
        return files

    def test_a_second_init_over_an_install_is_refused_and_changes_nothing(self):
        inst = Installed(self)
        inst.run()
        before, calls = self.snapshot(inst), len(inst.runner.calls)
        for args in ({}, {"subnet": "172.29.0.0/24"}):  # fresh deployment and chain ids are drawn on every init
            with self.subTest(args=args):
                inst.args = init_args(**dict(vars(inst.args), **args))
                with self.assertRaisesRegex(installer.InstallerRefused, "an install already exists here"):
                    inst.run()
                self.assertEqual(len(inst.runner.calls), calls)  # no command at all: no PostgreSQL, no unit, no image
                self.assertEqual(self.snapshot(inst), before)

    def test_a_data_directory_that_holds_anything_is_refused_before_any_change(self):
        inst = Installed(self)
        os.mkdir(os.path.join(inst.estate_dir, "pgdata"))
        Path(inst.estate_dir, "pgdata", "PG_VERSION").write_text("16\n")
        with self.assertRaisesRegex(installer.InstallerRefused, "data directory .* is not empty"):
            inst.run()
        self.assertEqual(inst.runner.calls, [])
        self.assertEqual(sorted(os.listdir(inst.estate_dir)), ["pgdata"])

    def test_a_store_that_already_holds_relaybrain_schemas_is_never_provisioned(self):
        inst = Installed(self)
        inst.runner.query_answers.append((b"pg_catalog.pg_namespace", b"7\n"))
        with self.assertRaisesRegex(installer.InstallerRefused, "already holds RelayBrain schemas"):
            inst.run()
        argvs = inst.runner.argvs()
        self.assertTrue(any("up" in a and a[-1] == installer.PG_SERVICE for a in argvs))
        self.assertFalse([a for a in argvs if "relaybrain-pg-migrate" in a])
        self.assertFalse([s for s in sql_inputs(inst.runner) if b"CREATE ROLE" in s or b"ALTER ROLE" in s])

    def test_a_clean_first_install_runs(self):
        inst = Installed(self)
        self.assertEqual(inst.run()["step"], "initialized")
        self.assertTrue([a for a in inst.runner.argvs() if "relaybrain-pg-migrate" in a and "verify" in a])


class ApplyReturnSavesNothingBeforeEveryCheck(unittest.TestCase):
    """apply-return (E823 Q6 d): the read-only store check, then the owner bootstrap (genesis), then bind-logins.sql,
    and only after all three the keys, configurations, genesis manifest file and state. A refusal at any of them
    leaves the estate as it was."""

    def registered(self):
        inst = Installed(self)
        inst.run()
        cert = installer.make_gateway_certificate(["relaybrain-gateway"])
        advance(self, inst, "registered", certificate_sha256=cert["sha256"])
        bundle, volume, sid = return_files(self, cert["sha256"])
        inst.runner.answers.insert(0, (lambda a: a[:3] == ["docker", "volume", "inspect"], volume.encode() + b"\n"))
        args = argparse.Namespace(bundle=bundle, lifecycle_volume="relayhall-lifecycle")
        return inst, args, sid

    def estate_files(self, inst):
        return {rel: Path(inst.estate_dir, rel).read_bytes() if os.path.isfile(os.path.join(inst.estate_dir, rel))
                else None for rel in ("config/api.json", "config/lifecycle.json", installer.STATE_FILE,
                                      "genesis-manifest.json", "public/lifecycle-l1.pem", "public/assertion-a1.pem")}

    def test_the_order_is_check_genesis_bind_then_files(self):
        inst, args, sid = self.registered()
        start = len(inst.runner.calls)
        state = installer.run_apply_return(args, estate=inst.estate, runner=inst.runner, output=io.StringIO())
        calls = inst.runner.calls[start:]
        check = next(i for i, c in enumerate(calls) if c["input"] and b"rb_access.channel_logins" in c["input"]
                     and b"SELECT (SELECT count(*)" in c["input"])
        genesis = next(i for i, c in enumerate(calls) if "owner-bootstrap" in c["argv"])
        bind = next(i for i, c in enumerate(calls) if c["input"] and b"lifecycle_logins(login_name" in c["input"])
        self.assertLess(check, genesis)
        self.assertLess(genesis, bind)
        manifest = inst.estate.read("genesis-manifest.json")
        argv = calls[genesis]["argv"]
        self.assertEqual(argv[argv.index("--manifest-sha256") + 1], __import__("hashlib").sha256(manifest).hexdigest())
        self.assertIn(__import__("hashlib").sha256(manifest).hexdigest().encode(), calls[check]["input"])
        self.assertEqual((state["step"], state["service_id"]), ("returned", sid))

    def test_a_refusal_at_any_check_saves_nothing(self):
        def refuse_when(marker_argv=None, marker_sql=None, message="refused"):
            def arrange(inst):
                real = inst.runner

                def runner(argv, **kwargs):
                    sql = kwargs.get("input_bytes") or b""
                    if (marker_argv and marker_argv in argv) or (marker_sql and marker_sql in sql):
                        real.calls.append({"argv": list(argv), "input": sql, "user": kwargs.get("user"),
                                           "secret": kwargs.get("secret"), "interactive": False})
                        raise installer.InstallerRefused(message)
                    return real(argv, **kwargs)
                return runner
            return arrange

        def store_holds_another(inst):
            inst.runner.query_answers.append((b"rb_access.channel_logins", b"1|1|0|0|0\n"))
            return inst.runner

        refusals = {"store check": store_holds_another,
                    "owner bootstrap": refuse_when(marker_argv="owner-bootstrap", message="owner-bootstrap exited 3"),
                    "bind-logins": refuse_when(marker_sql=b"lifecycle_logins(login_name", message="psql exited 3")}
        for name, arrange in refusals.items():
            with self.subTest(refusal=name):
                inst, args, _sid = self.registered()
                runner = arrange(inst)
                before = self.estate_files(inst)
                with self.assertRaises(installer.InstallerRefused):
                    installer.run_apply_return(args, estate=inst.estate, runner=runner, output=io.StringIO())
                self.assertEqual(self.estate_files(inst), before)
                self.assertEqual(inst.estate.read_json(installer.STATE_FILE)["step"], "registered")
                if name == "store check":
                    self.assertFalse([a for a in inst.runner.argvs() if "owner-bootstrap" in a])
                    self.assertFalse([s for s in sql_inputs(inst.runner) if b"lifecycle_logins(login_name" in s])


class LifecycleSoakFitsTheLoginsConnectionLimit(unittest.TestCase):
    """The lifecycle login has CONNECTION LIMIT 1 (deployment/target-roles/provision.sql). The step-6a soak holds one
    session as that login (the consumer's) and runs its load as the API's native login, whose password file the
    one-off lifecycle-image run mounts for that run only (the live proof: test_installer_live)."""

    def test_the_soak_run_mounts_the_native_password_file_for_the_load(self):
        inst = Installed(self)
        inst.run()
        advance(self, inst, "returned", bound_minimum_lifetime=60, lifecycle_volume="relayhall-lifecycle")
        lifecycle = inst.estate.read_json("config/lifecycle.json")
        lifecycle["admission"] = {"minimum_lifetime": 60}
        inst.estate.write_json("config/lifecycle.json", lifecycle, 0o600)
        inst.runner.answers.insert(0, (lambda a: "psql" in " ".join(a) and "-A" in " ".join(a), b"t|f|t\n"))
        start = len(inst.runner.calls)
        installer.run_soak_lifecycle(argparse.Namespace(duration=None), estate=inst.estate, runner=inst.runner,
                                     output=io.StringIO(), sleep=lambda s: None)
        argv = inst.runner.calls[start]["argv"]
        native = os.path.join(inst.estate_dir, "secrets", "native.pw")
        self.assertIn(native + ":" + native + ":ro", argv)
        self.assertLess(argv.index(native + ":" + native + ":ro"), argv.index("--entrypoint"))
        self.assertEqual(inst.estate.read_json("config/api.json")["logins"]["native"]["password_file"], native)

    def test_the_load_connects_as_the_native_login_and_only_the_consumer_as_the_lifecycle_login(self):
        from relaybrain import timing_harness as th
        base = tmpdir(self)
        for name, data, mode in (("ca.pem", b"ca", 0o644), ("native.pw", b"native-pw\n", 0o600),
                                 ("lifecycle.pw", b"lifecycle-pw\n", 0o600)):
            Path(base, name).write_bytes(data)
            os.chmod(os.path.join(base, name), mode)
        key = Ed25519PrivateKey.generate().public_key().public_bytes(
            installer.serialization.Encoding.PEM, installer.serialization.PublicFormat.SubjectPublicKeyInfo)
        Path(base, "l1.pem").write_bytes(key)
        database = {"host": "relaybrain-pg", "hostaddr": "192.0.2.10", "port": 5432, "dbname": "relaybrain",
                    "sslrootcert_file": os.path.join(base, "ca.pem"), "connect_timeout": 3}
        api = {"database": database,
               "logins": {"native": {"user": "relaybrain_native", "password_file": os.path.join(base, "native.pw")}},
               "clock": {"bounds": {"primary_uncertainty_ns": 2_000_000, "verifier_uncertainty_ns": 2_000_000,
                                    "rate_ppm": 50, "margin_ns": 1_000_000, "guard_age_ns": 4_000_000}}}
        lifecycle = {"database": database, "deployment": {"id": "d", "issuer": "relayhall", "audience": "svc"},
                     "login": {"user": "relaybrain_lifecycle", "password_file": os.path.join(base, "lifecycle.pw")},
                     "public_key_files": {"l1": os.path.join(base, "l1.pem")}, "config_version": "rev-7",
                     "snapshot_file": os.path.join(base, "snapshot.jwt")}
        for name, doc in (("api.json", api), ("lifecycle.json", lifecycle)):
            Path(base, name).write_text(json.dumps(doc))
            os.chmod(os.path.join(base, name), 0o600)
        opened = []

        class Consumer:
            def __init__(self, connection, *args):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def soak(*, load_connect, **kwargs):
            load_connect()
            load_connect()
            return "measured"

        import psycopg
        from relaybrain.foundation.postgres import lifecycle_capabilities
        with mock.patch.object(psycopg, "connect", side_effect=lambda dsn: opened.append(dsn) or mock.Mock()), \
                mock.patch.object(lifecycle_capabilities, "CapabilityLifecycleConsumer", Consumer), \
                mock.patch.object(th, "run_lifecycle_soak", soak):
            self.assertEqual(th.live_lifecycle_soak(os.path.join(base, "api.json"), os.path.join(base, "lifecycle.json")),
                             "measured")
        users = [re.search(r"\buser='([^']*)'", dsn).group(1) for dsn in opened]
        self.assertEqual(users.count("relaybrain_lifecycle"), 1)
        self.assertEqual(users, ["relaybrain_lifecycle", "relaybrain_native", "relaybrain_native"])


class ReviewerRoundTwoMutants(unittest.TestCase):
    """The round-2 reviewer's mutants that no test caught: RV-N1b, RV-N2a, RV-N5 (RV-N3, the CI workflow, is out of
    this fix's scope)."""

    def test_the_container_harness_mounts_the_configuration_directory_writable(self):
        inst = Installed(self)
        inst.run()
        LaterSteps.accept_bounds(None, inst)
        conf = os.path.join(tmpdir(self), "timesyncd.conf")
        Path(conf).write_text("[Time]\nPollIntervalMaxSec=600\n")
        real = installer.host_daemon_facts
        with mock.patch.object(installer, "host_daemon_facts",
                               lambda state, runner: real(state, runner, timesyncd_configs=(conf,))):
            installer.run_soak_clock(argparse.Namespace(duration=None), estate=inst.estate, runner=inst.runner,
                                     output=io.StringIO())
        argv = next(c["argv"] for c in inst.runner.calls if "relaybrain-timing-harness" in c["argv"])
        config = os.path.join(inst.estate_dir, "config")
        self.assertIn(config + ":" + config, argv)  # read-write: the accept step writes config/api.json
        self.assertEqual(argv[argv.index(config + ":" + config) - 1], "--volume")

    def test_the_account_is_disclosed_when_only_the_user_or_only_the_group_is_created(self):
        for uid_known, gid_known, made in ((False, True, "system user "), (True, False, "system group ")):
            with self.subTest(made=made):
                inst = Installed(self, probes=Probes(uid_known=uid_known, gid_known=gid_known))
                inst.run()
                text = inst.output.getvalue()
                self.assertIn("will also create the " + made + installer.SERVICE_ACCOUNT, text)
                self.assertIn("--purge removes it", text)

    def test_the_pinned_dial_never_loads_the_system_trust_store(self):
        import ssl
        loaded = []
        real = {name: getattr(ssl.SSLContext, name) for name in
                ("load_default_certs", "set_default_verify_paths", "wrap_socket")}

        def recorded(name):
            def method(context, *args, **kwargs):
                if name == "wrap_socket":
                    if not kwargs.get("server_side"):  # the client's context only, not the test server's
                        loaded.append(("trusted", context.cert_store_stats()["x509"]))
                else:
                    loaded.append(name)
                return real[name](context, *args, **kwargs)
            return method

        registered = installer.make_gateway_certificate(["relaybrain-gateway"])
        port, _received, thread = PinnedDialRefusesAnotherCertificate.serve(self, registered)
        with mock.patch.object(ssl.SSLContext, "load_default_certs", recorded("load_default_certs")), \
                mock.patch.object(ssl.SSLContext, "set_default_verify_paths", recorded("set_default_verify_paths")), \
                mock.patch.object(ssl.SSLContext, "wrap_socket", recorded("wrap_socket")):
            status, _body = installer.pinned_get("127.0.0.1", port, "relaybrain-gateway", registered["pem"].decode(),
                                                 "/healthz", "BEARER-SENTINEL", timeout=5)
        thread.join(10)
        self.assertEqual(status, 200)
        self.assertEqual(loaded, [("trusted", 1)])  # exactly the registered certificate, nothing from the system


class DD8ImagesVolumesAndDigesterUid(unittest.TestCase):
    """Review round 1 of DD-8 (card e1740c69): B-DD8-1 every image init builds is a stage its Dockerfile defines;
    B-DD8-2 the two named volumes get their owner and mode before any service uses them; B-DD8-3 the ingest worker
    expects on the digest socket exactly the uid the digest container runs as (not root). The real-container proofs
    are tests/test_dd8_solo_compose_live.py."""

    def setUp(self):
        self.inst = Installed(self)
        self.inst.run()
        self.overlay = json.loads(self.inst.estate.read(installer.OVERLAY_FILE))

    @staticmethod
    def stages(dockerfile):
        return {m.group(1) for m in re.finditer(r"(?im)^FROM[ \t]+\S+[ \t]+AS[ \t]+(\S+)[ \t]*$",
                                                 dockerfile.read_text("utf-8"))}

    def test_every_image_init_builds_is_a_stage_its_dockerfile_defines(self):
        builds = [a for a in self.inst.runner.argvs() if a[:2] == ["docker", "build"]]
        built = set()
        for argv in builds:
            dockerfile = Path(argv[argv.index("--file") + 1])
            self.assertTrue(dockerfile.is_file(), argv)
            self.assertEqual(dockerfile.resolve().parts[:len(ROOT.parts)], ROOT.parts, argv)
            self.assertEqual(argv[-1], str(ROOT), argv)
            if "--target" in argv:
                self.assertIn(argv[argv.index("--target") + 1], self.stages(dockerfile), argv)
            else:
                self.assertEqual(self.stages(dockerfile), set(), "a multi-stage file needs --target: %s" % argv)
            built.add(argv[argv.index("--tag") + 1])
        # and every image the overlay names by tag (all but the two pulled by digest) is one init built
        named = {s["image"] for s in self.overlay["services"].values() if not s["image"].startswith("sha256:")}
        self.assertEqual(built, named)
        self.assertIn(installer.DIGEST_SERVICE + ":local", built)

    def test_the_ingest_worker_expects_the_uid_the_digest_container_runs_as(self):
        digest = self.overlay["services"][installer.DIGEST_SERVICE]
        uid, gid = (int(v) for v in digest["user"].split(":"))
        self.assertEqual("%d:%d" % (uid, gid), installer.DIGEST_USER)
        self.assertNotEqual(uid, PUID)  # ruling 9: not the core's PUID:PGID
        ingest = self.inst.estate.read_json("config/ingest.json")
        self.assertEqual(ingest["digester"], {"socket": installer.DIGEST_SOCKET_DIR + "/digest.sock", "uid": uid})
        socket_mounts = {v["target"] for v in self.overlay["services"][installer.INGEST_SERVICE]["volumes"]
                         if v.get("source") == installer.DIGEST_SOCK_VOLUME}
        self.assertEqual(socket_mounts, {installer.DIGEST_SOCKET_DIR})

    def test_the_digest_service_has_its_slot_tmpfs_and_refuses_the_puid_as_a_slot(self):
        from relaybrain import digester
        digest = self.overlay["services"][installer.DIGEST_SERVICE]
        work = {e.split(":", 1)[0]: e for e in digest["tmpfs"] if e.startswith("/work/")}
        self.assertEqual(sorted(work), ["/work/%d" % s for s in range(3)])
        for slot in range(3):
            opts = dict(o.split("=", 1) if "=" in o else (o, True) for o in work["/work/%d" % slot].split(":", 1)[1].split(","))
            self.assertEqual((opts["uid"], opts["gid"], opts["mode"]), (str(64100 + slot), str(64100 + slot), "0700"))
        env = digest["environment"]
        slots = tuple(int(env["DIGEST_UID_BASE"]) + i for i in range(int(env["RB_DIGEST_PROBE_SLOTS"])
                                                                      + int(env["RB_DIGEST_DIGEST_SLOTS"])))
        self.assertEqual(slots, (64100, 64101, 64102))
        self.assertEqual(env["RB_DIGEST_FORBIDDEN_UIDS"].split(","), [str(PUID), str(PUID)])  # PUID, CAS owner
        digester.validate_slot_uids(supervisor_uid=installer.DIGEST_UID, slot_uids=slots,
                                    forbidden_uids=frozenset(int(u) for u in env["RB_DIGEST_FORBIDDEN_UIDS"].split(",")))
        self.assertTrue(digest["init"])
        self.assertEqual(digest["ipc"], "none")

    def test_the_solo_compose_digest_service_is_the_dd3_overlay_service(self):
        """Design 7.3 gives the supervisor only CAP_SETUID and CAP_SETGID and leaves its uid open; the uid and the rest
        of the shape follow the reviewed and drilled DD-3 container (deployment/digest/compose.digest.overlay.yml), a
        steering decision of 12 Nov. The Solo-Compose service is that service: the same keys (nothing added, nothing
        left out; it names its image by tag where DD-3 builds it, and adds pull_policy and restart as every installer
        service does), the same values, the forbidden uids filled in (the PUID owns the CAS files here)."""
        import yaml
        dd3 = yaml.safe_load((ROOT / "deployment" / "digest" / "compose.digest.overlay.yml").read_text("utf-8"))
        dd3 = dd3["services"][installer.DIGEST_SERVICE]
        ours = self.overlay["services"][installer.DIGEST_SERVICE]
        self.assertEqual(set(ours) - {"pull_policy", "restart"}, set(dd3) - {"build"})
        for key in ("user", "init", "network_mode", "ipc", "read_only", "security_opt", "cap_drop", "cap_add",
                    "pids_limit", "mem_limit", "tmpfs"):
            self.assertEqual(ours[key], dd3[key], key)
        self.assertEqual(dd3["user"], installer.DIGEST_USER)
        self.assertEqual(set(ours["environment"]), set(dd3["environment"]))
        for key in ("DIGEST_UID_BASE", "RB_DIGEST_PROBE_SLOTS", "RB_DIGEST_DIGEST_SLOTS"):
            self.assertEqual(ours["environment"][key], dd3["environment"][key], key)
        self.assertEqual(len(dd3["environment"]["RB_DIGEST_FORBIDDEN_UIDS"].split(",")), 2)
        self.assertEqual(ours["environment"]["RB_DIGEST_FORBIDDEN_UIDS"], "%d,%d" % (PUID, PUID))
        self.assertEqual([(v["source"], v["target"]) for v in ours["volumes"] if v["type"] == "volume"],
                         [tuple(v.split(":", 1)) for v in dd3["volumes"]])

    def test_no_image_content_is_copied_into_the_named_volumes(self):
        """An empty named volume takes an image directory's content, owner and mode at every mount unless nocopy is
        set: an image directory would replace the owner and mode prepare_volumes gave (the live drill of round 1 found
        it on the socket volume); with nocopy, init's prepare step stays the one owner of both."""
        mounts = [(name, v) for name, svc in self.overlay["services"].items() for v in svc.get("volumes", [])
                  if v.get("source") in (installer.DATA_VOLUME, installer.DIGEST_SOCK_VOLUME)]
        self.assertGreaterEqual(len(mounts), 5)
        for name, v in mounts:
            self.assertEqual(v.get("volume"), {"nocopy": True}, (name, v))

    def test_init_prepares_both_volumes_as_root_with_chown_only_before_postgresql_starts(self):
        argvs = self.inst.runner.argvs()
        prep = [i for i, a in enumerate(argvs) if "prepare-volumes" in a]
        self.assertEqual(len(prep), 1, argvs)
        up = next(i for i, a in enumerate(argvs) if "up" in a and a[-1] == installer.PG_SERVICE)
        self.assertLess(prep[0], up)
        a = argvs[prep[0]]
        self.assertEqual(a[a.index("run"):a.index("run") + 3], ["run", "--rm", "--no-deps"])
        self.assertEqual(a[a.index("--user") + 1], "0:0")
        self.assertEqual([a[i + 1] for i, v in enumerate(a) if v == "--cap-add"], ["CHOWN"])
        self.assertEqual(a[a.index("--entrypoint") + 1:a.index("--entrypoint") + 7],
                         ["python", installer.API_SERVICE, "-I", "-m", "relaybrain.installer", "prepare-volumes"])
        self.assertEqual(a[a.index("--owner") + 1], "%d:%d" % (PUID, PGID))
        api = self.overlay["services"][installer.API_SERVICE]
        named = {(v["source"], v["target"]) for v in api["volumes"] if v["type"] == "volume"}
        self.assertLessEqual({(installer.DATA_VOLUME, installer.DATA_MOUNT),
                              (installer.DIGEST_SOCK_VOLUME, installer.DIGEST_SOCKET_DIR)}, named)

    def test_prepare_volumes_gives_cas_staging_and_root_to_the_puid_and_the_socket_dir_to_the_supervisor(self):
        data, sock = tmpdir(self), tmpdir(self)
        os.chmod(data, 0o755)
        os.chmod(sock, 0o755)
        chowned = {}

        def chown(fd, uid, gid):
            chowned[os.path.realpath(fd_path(fd))] = (uid, gid)
        self.assertTrue(installer.prepare_volumes((PUID, PGID), data_root=data, socket_root=sock, chown=chown))
        self.assertEqual(chowned, {os.path.join(data, "cas"): (PUID, PGID), os.path.join(data, "staging"): (PUID, PGID),
                                   data: (PUID, PGID), sock: (installer.DIGEST_UID, installer.DIGEST_GID)})
        for path, mode in ((data, 0o700), (os.path.join(data, "cas"), 0o700), (os.path.join(data, "staging"), 0o700),
                           (sock, 0o711)):
            self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), mode, path)
        other = tmpdir(self)
        os.symlink(tmpdir(self), os.path.join(other, "cas"))
        with self.assertRaisesRegex(installer.InstallerRefused, "symbolic link"):
            installer.prepare_volumes((PUID, PGID), data_root=other, socket_root=sock, chown=chown)
        self.assertEqual(installer.main(["prepare-volumes", "--owner", "0:0"]), 3)


class DD8SoloComposeDocuments(unittest.TestCase):
    """Document door sections 11 and 16 (DD-8; card e1740c69): relaybrain-data volume, relaybrain-digest (own uids,
    socket volume only, network_mode none, no data/secret/config mount) and relaybrain-ingest services, host-unit
    InaccessiblePaths, digester weight prompt (R-e), uninstall --purge volume removal, and README backup statement."""

    def setUp(self):
        self.inst = Installed(self)
        self.inst.run()

    def digester_pin(self, base, data, terms=("Apache-2.0",)):
        doc = {
            "pin_schema": 1,
            "model_id": "docling-layout-v2",
            "weights": {
                "source": "https://example.invalid/docling-layout.safetensors",
                "sha256": __import__("hashlib").sha256(data).hexdigest(),
                "format": "safetensors",
                "size_bytes": len(data),
            },
            "licence": {"terms": list(terms)},
        }
        path = os.path.join(base, "digester-pin.json")
        Path(path).write_text(json.dumps(doc), encoding="utf-8")
        return path

    def test_solo_compose_overlay_mounts_relaybrain_data_only_on_api_and_ingest_and_isolates_digester(self):
        overlay = json.loads(self.inst.estate.read(installer.OVERLAY_FILE))
        services = overlay["services"]
        self.assertIn("relaybrain-data", overlay["volumes"])
        self.assertIn("relaybrain-digest-sock", overlay["volumes"])

        def vol_targets(svc_name):
            return {
                (v["type"], v["source"], v["target"], v.get("read_only", False))
                for v in services[svc_name].get("volumes", [])
            }

        # API and Ingest mount both relaybrain-data (/var/lib/relaybrain RW) and relaybrain-digest-sock (/run/relaybrain-digest RW)
        for svc in (installer.API_SERVICE, installer.INGEST_SERVICE):
            vt = vol_targets(svc)
            self.assertIn(("volume", "relaybrain-data", "/var/lib/relaybrain", False), vt, svc)
            self.assertIn(("volume", "relaybrain-digest-sock", "/run/relaybrain-digest", False), vt, svc)

        # Lifecycle, PG, Gateway, and Digester NEVER mount relaybrain-data
        for svc in (installer.LIFECYCLE_SERVICE, installer.PG_SERVICE, installer.GATEWAY_SERVICE, installer.DIGEST_SERVICE):
            sources = {v["source"] for v in services[svc].get("volumes", [])}
            self.assertNotIn("relaybrain-data", sources, svc)

        # Digester isolation: own uid (not PUID:PGID), network_mode=none, socket volume only, no secrets/config/cas
        digest = services[installer.DIGEST_SERVICE]
        self.assertEqual(digest["user"], installer.DIGEST_USER)
        self.assertNotEqual(digest["user"], "%d:%d" % (PUID, PGID))
        self.assertEqual(digest["network_mode"], "none")
        self.assertNotIn("networks", digest)
        self.assertEqual(digest["cap_drop"], ["ALL"])
        self.assertEqual(digest["cap_add"], ["SETUID", "SETGID"])
        self.assertTrue(digest["read_only"])
        self.assertEqual(digest["mem_limit"], "2688m")
        digest_sources = [v["source"] for v in digest.get("volumes", [])]
        self.assertEqual(digest_sources, ["relaybrain-digest-sock"])
        for forbidden in ("/secrets", "/config", "/cas", "/staging", "/pgdata"):
            self.assertNotIn(forbidden, json.dumps(digest))

        # API config in solo-compose points cas at /var/lib/relaybrain/cas and staging at /var/lib/relaybrain/staging
        api = self.inst.estate.read_json("config/api.json")
        self.assertEqual(api["cas"], "/var/lib/relaybrain/cas")
        self.assertEqual(api["documents"]["staging_dir"], "/var/lib/relaybrain/staging")
        self.assertEqual(api["documents"]["digester_socket"], "/run/relaybrain-digest/digest.sock")

    def test_host_unit_digest_service_enforces_inaccessible_paths_and_own_user(self):
        unit = installer.render_digest_unit(self.inst.estate.root, self.inst.estate.read_json(installer.STATE_FILE)).decode("utf-8")
        self.assertIn("User=relaybrain-digest", unit)
        self.assertIn("PrivateNetwork=yes", unit)
        self.assertIn("ProtectProc=invisible", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("CapabilityBoundingSet=CAP_SETUID CAP_SETGID", unit)
        self.assertIn("InaccessiblePaths=/var/lib/relaybrain", unit)
        self.assertIn(str(self.inst.estate.root / "cas"), unit)
        self.assertIn(str(self.inst.estate.root / "secrets"), unit)

    def test_digester_weight_free_and_pinned_download_requires_operator_yes_and_verifies_sha256(self):
        # Weight-free default mode
        wf = installer.run_digester(
            argparse.Namespace(weight_free=True, pin=None, weights=None, download=False),
            estate=self.inst.estate,
            output=io.StringIO(),
        )
        self.assertEqual(wf, {"mode": "weight-free", "ocr": True})

        # Pinned download requires 'yes' after printing licence terms (R-e)
        base = tmpdir(self)
        data = b"docling-layout-weights-" * 8
        pin_path = self.digester_pin(base, data)
        fetched = []

        def fetch(url, path, size):
            fetched.append(url)
            Path(path).write_bytes(data)

        out = io.StringIO()
        with self.assertRaisesRegex(installer.InstallerRefused, "did not accept"):
            installer.run_digester(
                argparse.Namespace(weight_free=False, pin=pin_path, weights=None, download=True),
                estate=self.inst.estate,
                output=out,
                input_fn=lambda _p: "no",
                fetch=fetch,
            )
        self.assertEqual(fetched, [])
        self.assertIn("Apache-2.0 <https://www.apache.org/licenses/LICENSE-2.0>", out.getvalue())

        ok_res = installer.run_digester(
            argparse.Namespace(weight_free=False, pin=pin_path, weights=None, download=True),
            estate=self.inst.estate,
            output=io.StringIO(),
            input_fn=lambda _p: "yes",
            fetch=fetch,
        )
        self.assertEqual(ok_res["mode"], "pinned")
        self.assertIn("accepted Apache-2.0", ok_res["acceptance"])

        # Wrong bytes refused
        bad_file = os.path.join(base, "bad.safetensors")
        Path(bad_file).write_bytes(b"tampered" * 8)
        with self.assertRaisesRegex(installer.InstallerRefused, "not the pinned"):
            installer.run_digester(
                argparse.Namespace(weight_free=False, pin=pin_path, weights=bad_file, download=False),
                estate=self.inst.estate,
                output=io.StringIO(),
            )

    def test_digester_weights_get_their_owner_through_a_descriptor_that_never_follows_a_link(self):
        """run_digester's adaptation to the final N6: mode and owner of the downloaded weights are set through an
        O_NOFOLLOW descriptor (the owner the digest container reads them as), never by a path a link could redirect."""
        base = tmpdir(self)
        data = b"docling-layout-weights-" * 8
        pin_path = self.digester_pin(base, data)

        def fetch(url, path, size):
            Path(path).write_bytes(data)
        installer.run_digester(argparse.Namespace(weight_free=False, pin=pin_path, weights=None, download=True),
                               estate=self.inst.estate, output=io.StringIO(), input_fn=lambda _p: "yes", fetch=fetch)
        sha = __import__("hashlib").sha256(data).hexdigest()
        target = self.inst.estate.root / "digester-models" / (sha + ".safetensors")
        self.assertEqual(self.inst.chowned.get(str(target) + ".part"), (PUID, PGID), self.inst.chowned)
        self.assertEqual(stat.S_IMODE(os.lstat(target).st_mode), 0o640)

        # A link swapped in for the .part after its check (the race the descriptor closes) is refused, and what it
        # points at keeps its mode and gets no owner.
        outside = os.path.join(base, "outside.bin")
        Path(outside).write_bytes(data)
        os.chmod(outside, 0o600)
        os.unlink(target)

        def swap(url, path, size):
            os.symlink(outside, path)
        with mock.patch.object(installer, "_verify_digester_weights_file", lambda *a, **k: None):
            with self.assertRaisesRegex(installer.InstallerRefused, "symbolic link"):
                installer.run_digester(argparse.Namespace(weight_free=False, pin=pin_path, weights=None, download=True),
                                       estate=self.inst.estate, output=io.StringIO(), input_fn=lambda _p: "yes",
                                       fetch=swap)
        self.assertEqual(stat.S_IMODE(os.lstat(outside).st_mode), 0o600)
        self.assertNotIn(os.path.realpath(outside), self.inst.chowned)

    def test_uninstall_purge_states_and_deletes_relaybrain_data_volume_and_readme_states_backup_rule(self):
        out = io.StringIO()
        deleted = installer.run_uninstall(
            argparse.Namespace(purge=True),
            estate=self.inst.estate,
            runner=self.inst.runner,
            output=out,
            input_fn=lambda _p: "purge",
        )
        self.assertIn("relaybrain-data", out.getvalue())
        vol_rms = [c["argv"] for c in self.inst.runner.calls if c["argv"][:3] == ["docker", "volume", "rm"]]
        self.assertTrue(any("relayhall_relaybrain-data" in a for a in vol_rms), vol_rms)
        self.assertTrue(deleted)

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("relaybrain-data", readme)
        self.assertIn("not backed up", readme.lower())

    def test_pg_hba_admits_ingest_governor_erasure_and_store_reader_over_hostssl_scram_before_reject(self):
        for label, text in (
            ("shipped", (ROOT / "deployment" / "dev-pg" / "pg_hba.dev-pg.conf").read_text(encoding="utf-8")),
            ("estate", self.inst.estate.read("postgres/conf/pg_hba.conf").decode("utf-8")),
        ):
            lines = [
                ln.split()
                for ln in text.splitlines()
                if ln.strip() and not ln.lstrip().startswith("#")
            ]
            reject_idx = next(
                i for i, parts in enumerate(lines) if parts[0] in ("host", "hostnossl") and parts[-1] == "reject"
            )
            for role in (
                "relaybrain_ingest",
                "relaybrain_governor",
                "relaybrain_governor_reader",
                "relaybrain_erasure",
                "relaybrain_store_reader",
            ):
                matches = [
                    i
                    for i, parts in enumerate(lines)
                    if parts == ["hostssl", "relaybrain", role, "samenet", "scram-sha-256"]
                ]
                self.assertEqual(len(matches), 1, (label, role, lines))
                self.assertLess(matches[0], reject_idx, (label, role))

    def test_soak_lifecycle_starts_digest_and_ingest_and_verify_requires_document_service_health(self):
        installer.run_digester(
            argparse.Namespace(weight_free=True, pin=None, weights=None, download=False),
            estate=self.inst.estate,
            output=io.StringIO(),
            runner=self.inst.runner,
        )
        cert = installer.make_gateway_certificate(["relaybrain-gateway"])
        self.inst.estate.write("tls/gateway.pem", cert["pem"], 0o644)
        self.inst.estate.write("secrets/" + installer.CHANNEL_SECRET_FILE, b"bearer\n", 0o600)
        advance(self, self.inst, "returned", bound_minimum_lifetime=60, lifecycle_volume="relayhall-lifecycle",
                endpoint_host="relaybrain-gateway", certificate_sha256="a" * 64)
        lifecycle = self.inst.estate.read_json("config/lifecycle.json")
        lifecycle["admission"] = {"minimum_lifetime": 60}
        self.inst.estate.write_json("config/lifecycle.json", lifecycle, 0o600)
        self.inst.runner.answers.insert(0, (lambda a: "psql" in " ".join(a) and "-A" in " ".join(a), b"t|f|t\n"))
        installer.run_soak_lifecycle(
            argparse.Namespace(duration=None),
            estate=self.inst.estate,
            runner=self.inst.runner,
            output=io.StringIO(),
            sleep=lambda _s: None,
        )
        up_call = self.inst.runner.calls[-3]["argv"]
        self.assertIn(installer.DIGEST_SERVICE, up_call)
        self.assertIn(installer.INGEST_SERVICE, up_call)
        self.assertIn(installer.LIFECYCLE_SERVICE, up_call)

        # Missing, starting, or unhealthy Solo-Compose document services fail verify and keep step at lifecycle-accepted
        for bad_probes in (
            Probes(ingest=[]),
            Probes(digest=[]),
            Probes(digest_state={"Running": True, "Health": {"Status": "unhealthy"}}),
            Probes(digest_state={"Running": True, "Health": {"Status": "starting"}}),
            Probes(ingest_state={"Running": False, "Health": None}),
        ):
            res = installer.run_verify(
                argparse.Namespace(),
                estate=self.inst.estate,
                probes=bad_probes,
                output=io.StringIO(),
                get=lambda *a: (200, {"ready": True}),
                sleep=lambda _s: None,
            )
            self.assertFalse(res["ready"], res)
            self.assertEqual(self.inst.estate.read_json(installer.STATE_FILE)["step"], "lifecycle-accepted")

        # If a document service starts in "starting" and transitions to "healthy", verify waits and succeeds
        states = [{"Running": True, "Health": {"Status": "starting"}},
                  {"Running": True, "Health": {"Status": "starting"}},
                  {"Running": True, "Health": {"Status": "healthy"}}]

        class _WarmingProbes(Probes):
            def inspect(self_p, cid):
                if cid == "9" * 64 and states:
                    return {"Id": cid, "State": states.pop(0)}
                return super().inspect(cid)

        warm_res = installer.run_verify(
            argparse.Namespace(),
            estate=self.inst.estate,
            probes=_WarmingProbes(),
            output=io.StringIO(),
            get=lambda *a: (200, {"ready": True}),
            sleep=lambda _s: None,
        )
        self.assertTrue(warm_res["ready"], warm_res)
        advance(self, self.inst, "lifecycle-accepted", bound_minimum_lifetime=60, lifecycle_volume="relayhall-lifecycle")

        ok_res = installer.run_verify(
            argparse.Namespace(),
            estate=self.inst.estate,
            probes=Probes(),
            output=io.StringIO(),
            get=lambda *a: (200, {"ready": True}),
        )
        self.assertTrue(ok_res["ready"], ok_res)
        self.assertTrue(ok_res["document_services"][installer.DIGEST_SERVICE]["ok"])
        self.assertTrue(ok_res["document_services"][installer.INGEST_SERVICE]["ok"])
        self.assertEqual(self.inst.estate.read_json(installer.STATE_FILE)["step"], "ready")




class N9BackupAndRestore(unittest.TestCase):
    def setUp(self):
        self.inst = Installed(self)
        self.inst.run()
        self.sha1 = hashlib.sha256(b"governed document one").hexdigest()
        self.sha2 = hashlib.sha256(b"governed document two").hexdigest()
        from relaybrain.foundation.postgres import cas_files
        # solo-compose: the live CAS is cas/ inside the relaybrain-data volume, whose mountpoint the runner names
        self.volume = Path(tmpdir(self))
        for sub in ("cas", "staging"):
            (self.volume / sub).mkdir(mode=0o700)
        self.inst.runner.answers.append((lambda a: a[:3] == ["docker", "volume", "inspect"],
                                         (str(self.volume) + "\n").encode()))
        for digest, data in ((self.sha1, b"governed document one"), (self.sha2, b"governed document two")):
            p = cas_files.cas_path(self.volume / "cas", digest)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            os.chmod(p, 0o400)
        # Seed a staging file to prove backup never copies staging/ and restore empties staging/
        (self.volume / "staging" / "inflight.part").write_bytes(b"temporary staging upload")

    def _install_backup_answers(self, objects=None, dump_bytes=b"PGDMP\x01\x10real-custom-dump-bytes"):
        objs = objects if objects is not None else [
            (self.sha1, len(b"governed document one")),
            (self.sha2, len(b"governed document two")),
        ]
        obj_text = "".join("%s|%d\n" % (d, n) for d, n in sorted(objs)).encode("utf-8")

        def match_lsn(argv):
            return "psql" in " ".join(argv)

        # Recorder checks answers in order; inspect input on psql calls by installing stateful responder
        calls_seen = {"n": 0}

        def responder(argv):
            joined = " ".join(argv)
            if "pg_dump" in joined:
                return dump_bytes
            if "pg_restore" in joined:
                return b""
            if "psql" in joined and "-A" in joined:
                inp = self.inst.runner.calls[-1]["input"].decode("utf-8")
                if "pg_current_wal_lsn" in inp:
                    return b"0/1A2B3C4D\n"
                if "byte_length" in inp and "FROM rb_content.objects" in inp:
                    return obj_text
                if "committed_digests" in inp or "FROM rb_content.objects" in inp:
                    return "".join("%s\n" % d for d, _ in sorted(objs)).encode("utf-8")
            return b""

        self.inst.runner.answers.insert(0, (lambda a: any(k in " ".join(a) for k in ("pg_dump", "pg_restore", "psql")), responder))

    def test_backup_writes_matched_manifest_wal_lsn_and_sharded_cas_excluding_staging(self):
        self._install_backup_answers()
        bdir = os.path.join(self.inst.base, "backup-1")
        out = io.StringIO()
        bm = installer.run_backup(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                                  estate=self.inst.estate, runner=self.inst.runner, output=out)
        self.assertEqual(bm["wal_lsn"], "0/1A2B3C4D")
        self.assertEqual(bm["object_count"], 2)
        self.assertFalse(bm["staging_included"])
        self.assertFalse(os.path.exists(os.path.join(bdir, "staging")))
        self.assertTrue(os.path.isfile(os.path.join(bdir, "db.dump")))
        self.assertTrue(os.path.isfile(os.path.join(bdir, "cas", "sha256", self.sha1[:2], self.sha1[2:4], self.sha1)))

    def test_mismatched_backup_set_is_refused_before_touching_live_estate(self):
        self._install_backup_answers()
        bdir = os.path.join(self.inst.base, "backup-bad")
        installer.run_backup(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                             estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        # Corrupt one CAS file inside the backup set
        cas_f = Path(bdir) / "cas" / "sha256" / self.sha1[:2] / self.sha1[2:4] / self.sha1
        os.chmod(cas_f, 0o600)
        cas_f.write_bytes(b"corrupted bytes!!")
        before_calls = len(self.inst.runner.calls)
        with self.assertRaises(installer.BackupSetMismatchError):
            installer.run_restore(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                                  estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        # Refused BEFORE stopping services or invoking pg_restore!
        self.assertEqual(len(self.inst.runner.calls), before_calls)
        self.assertFalse(installer.is_restore_denied(str(self.inst.estate.root)))

    def test_restore_starts_denied_stops_services_reconciles_cas_and_clears_staging(self):
        self._install_backup_answers()
        bdir = os.path.join(self.inst.base, "backup-ok")
        installer.run_backup(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                             estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        # Wipe live CAS to prove restore repopulates it and clears staging/
        shutil.rmtree(self.volume / "cas")
        (self.volume / "cas").mkdir(mode=0o700)

        receipt = installer.run_restore(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                                        estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        self.assertEqual(receipt["admission"], "denied")
        self.assertTrue(receipt["restore_denied"])
        self.assertTrue(receipt["reconcile_clean"])
        self.assertTrue(installer.is_restore_denied(str(self.inst.estate.root)))
        self.assertEqual(list((self.volume / "staging").iterdir()), [])

        # Verify compose stop ran BEFORE pg_restore, and denied=true SQL ran!
        argvs = [" ".join(c["argv"]) for c in self.inst.runner.calls]
        stop_idx = next(i for i, a in enumerate(argvs) if "compose" in a and " stop " in a)
        restore_idx = next(i for i, a in enumerate(argvs) if "pg_restore" in a)
        self.assertLess(stop_idx, restore_idx)
        sqls = [c["input"].decode("utf-8") for c in self.inst.runner.calls if c["input"] and b"SET denied = true" in c["input"]]
        self.assertEqual(
            sqls,
            ["UPDATE rb_authority.deployments SET denied = true, acl_epoch = acl_epoch + CASE WHEN denied THEN 0 ELSE 1 END;\n"],
        )
        self.assertNotIn("lifecycle_checkpoints", sqls[0])
        for call in self.inst.runner.calls:
            if call["input"]:
                self.assertNotIn(b"UPDATE rb_authority.lifecycle_checkpoints", call["input"])

    def test_solo_compose_backup_and_restore_act_on_the_cas_the_api_reads_inside_the_data_volume(self):
        """Review round 1, B-N9-1: on solo-compose the live CAS is DATA_MOUNT/cas in the relaybrain-data volume, not
        <estate>/cas. The documented commands (no --cas-dir) back it up and restore into it."""
        self._install_backup_answers()
        bdir = os.path.join(self.inst.base, "backup-volume")
        bm = installer.run_backup(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                                  estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        self.assertEqual(bm["object_count"], 2)
        inspects = [a for a in self.inst.runner.argvs() if a[:3] == ["docker", "volume", "inspect"]]
        self.assertEqual(inspects, [["docker", "volume", "inspect", "--format", "{{.Mountpoint}}",
                                     "relayhall_" + installer.DATA_VOLUME]])
        api = self.inst.estate.read_json("config/api.json")
        self.assertEqual(api["cas"], installer.DATA_MOUNT + "/cas")
        self.assertEqual(list((self.inst.estate.root / "cas").iterdir()), [])  # the estate's cas/ is not the store
        shutil.rmtree(self.volume / "cas")
        installer.run_restore(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                              estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        from relaybrain.foundation.postgres import cas_files
        live = self.volume / os.path.relpath(api["cas"], installer.DATA_MOUNT)  # where the API reads, on the host
        for digest, data in ((self.sha1, b"governed document one"), (self.sha2, b"governed document two")):
            with cas_files.open_cas_file(live, digest) as fh:
                self.assertEqual(fh.read(), data)
        self.assertEqual(list((self.inst.estate.root / "cas").iterdir()), [])

    def test_host_units_backup_reads_the_estate_cas_without_docker(self):
        inst = Installed(self, profile="host-units")
        inst.run()
        state = inst.estate.read_json(installer.STATE_FILE)
        before = len(inst.runner.calls)
        self.assertEqual(installer._cas_root_for_estate(inst.estate, state, inst.runner), inst.estate.root / "cas")
        self.assertEqual(len(inst.runner.calls), before)
        self.assertEqual(inst.estate.read_json("config/api.json")["cas"], str(inst.estate.root / "cas"))

    def test_a_full_loss_restore_gives_every_cas_directory_and_file_the_service_owner(self):
        """Review round 1, B-N9-2: restore runs as root; every directory it makes (CAS root, sha256/, both shard levels,
        staging/) and every file it writes gets PUID:PGID through a descriptor, directories 0700, files 0400."""
        self._install_backup_answers()
        bdir = os.path.join(self.inst.base, "backup-owner")
        installer.run_backup(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                             estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        for sub in ("cas", "staging"):
            shutil.rmtree(self.volume / sub)
        self.inst.chowned.clear()
        installer.run_restore(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                              estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        made = [self.volume / "staging"]
        for root, dirs, files in os.walk(self.volume / "cas"):
            made.append(Path(root))
            made.extend(Path(root) / f for f in files)
        cas = self.volume / "cas"
        expected = {self.volume / "staging", cas, cas / "sha256"}
        for d in (self.sha1, self.sha2):
            expected |= {cas / "sha256" / d[:2], cas / "sha256" / d[:2] / d[2:4], cas / "sha256" / d[:2] / d[2:4] / d}
        self.assertEqual(set(made), expected)
        for path in made:
            self.assertEqual(self.inst.chowned.get(str(path)), (PUID, PGID), path)
            self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), 0o400 if path.is_file() else 0o700, path)

    def test_backup_and_restore_read_pgpassword_inside_container_hide_stderr_and_preserve_owners_and_grants(self):
        self._install_backup_answers()
        bdir = os.path.join(self.inst.base, "backup-scram")
        superuser_pw = self.inst.estate.read("secrets/" + installer.SUPERUSER_PASSWORD_FILE).decode("ascii").strip()
        start_idx = len(self.inst.runner.calls)
        installer.run_backup(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                             estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        installer.run_restore(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                              estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        new_calls = self.inst.runner.calls[start_idx:]
        for call in new_calls:
            for token in call["argv"]:
                self.assertNotIn(superuser_pw, token)
        dump_calls = [c for c in new_calls if "pg_dump" in " ".join(c["argv"])]
        restore_calls = [c for c in new_calls if "pg_restore" in " ".join(c["argv"])]
        self.assertEqual(len(dump_calls), 1)
        self.assertEqual(len(restore_calls), 1)
        for c in (dump_calls[0], restore_calls[0]):
            joined = " ".join(c["argv"])
            self.assertIn('PGPASSWORD="$(cat /run/secrets/pg_superuser_password)"', joined)
            self.assertIn("--no-password", joined)
            self.assertNotIn("--no-owner", joined)
            self.assertNotIn("--no-privileges", joined)
            self.assertTrue(c["secret"])
        sql_blobs = [c["input"].decode("utf-8", "replace") for c in new_calls if c["input"] and "psql" in " ".join(c["argv"])]
        combined_sql = "\n".join(sql_blobs)
        for role in installer.ALL_STORE_ROLES:
            self.assertIn(role, combined_sql)
        self.assertIn("rb_documents.ingest_candidates(uuid, text)", combined_sql)
        self.assertIn("ALTER FUNCTION rb_authority.lifecycle_apply(jsonb,text,text,integer) OWNER TO relaybrain_capability_owner",
                      combined_sql)
        self.assertNotIn("OWNER TO relaybrain_migration_owner", combined_sql)
        self.assertIn("ALTER ROLE relaybrain_native PASSWORD ", combined_sql)

    def test_restore_without_pg_conninfo_runs_reconcile_cas_reports_orphans_and_refuses_missing_objects(self):
        self._install_backup_answers()
        bdir = os.path.join(self.inst.base, "backup-reconcile")
        installer.run_backup(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                             estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())

        from relaybrain.foundation import blobstore as _blobstore
        orphan_digest = hashlib.sha256(b"unreferenced-orphan-after-restore").hexdigest()
        orig_scrub = _blobstore.scrub_cas_integrity

        def seed_orphan_before_reconcile(conn, cas_root):
            res = orig_scrub(conn, cas_root)
            from relaybrain.foundation.postgres import cas_files
            op = cas_files.cas_path(cas_root, orphan_digest)
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_bytes(b"unreferenced-orphan-after-restore")
            os.chmod(op, 0o400)
            return res

        with mock.patch.object(_blobstore, "scrub_cas_integrity", side_effect=seed_orphan_before_reconcile):
            receipt = installer.run_restore(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                                            estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        self.assertFalse(receipt["reconcile_clean"])
        self.assertEqual(receipt["cas_orphan_files_total"], 1)
        with self.assertRaisesRegex(installer.InstallerRefused, "reconciliation is not clean"):
            installer.run_resume(argparse.Namespace(), estate=self.inst.estate, runner=self.inst.runner,
                                 output=io.StringIO(), sleep=lambda _s: None)

        # Missing object during reconcile_cas raises BackupSetMismatchError
        missing_digest = hashlib.sha256(b"committed-after-verify-missing-on-disk").hexdigest()

        def responder_with_missing(argv):
            joined = " ".join(argv)
            if "pg_restore" in joined:
                return b""
            if "psql" in joined and "-A" in joined:
                inp = self.inst.runner.calls[-1]["input"].decode("utf-8")
                if "byte_length" in inp and "FROM rb_content.objects" in inp:
                    return ("%s|%d\n%s|%d\n" % (self.sha1, len(b"governed document one"),
                                                self.sha2, len(b"governed document two"))).encode("utf-8")
                if "committed_digests" in inp or "FROM rb_content.objects" in inp:
                    return ("%s\n%s\n%s\n" % (self.sha1, self.sha2, missing_digest)).encode("utf-8")
            return b""

        self.inst.runner.answers[0] = (
            lambda a: any(k in " ".join(a) for k in ("pg_dump", "pg_restore", "psql")),
            responder_with_missing,
        )
        with self.assertRaisesRegex(installer.BackupSetMismatchError, "missing objects"):
            installer.run_restore(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                                  estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())

    def test_resume_lifts_denied_posture_and_starts_document_lifecycle_gateway_and_api_services(self):
        installer.run_digester(
            argparse.Namespace(weight_free=True, pin=None, weights=None, download=False),
            estate=self.inst.estate,
            output=io.StringIO(),
            runner=self.inst.runner,
        )
        advance(self, self.inst, "ready", bound_minimum_lifetime=60, lifecycle_volume="relayhall-lifecycle")
        self._install_backup_answers()
        bdir = os.path.join(self.inst.base, "backup-resume")
        installer.run_backup(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                             estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        receipt = installer.run_restore(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                                        estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        self.assertTrue(receipt["reconcile_clean"])
        self.assertTrue(installer.is_restore_denied(str(self.inst.estate.root)))

        self.inst.runner.answers.insert(
            0,
            (lambda a: "psql" in " ".join(a) and "-A" in " ".join(a)
             and b"lifecycle_checkpoints" in (self.inst.runner.calls[-1]["input"] or b""), b"t|f|t\n"),
        )
        installer.run_resume(argparse.Namespace(), estate=self.inst.estate, runner=self.inst.runner,
                             output=io.StringIO(), sleep=lambda _s: None)
        self.assertFalse(installer.is_restore_denied(str(self.inst.estate.root)))
        resumed = self.inst.estate.read_json("restore-receipt.json")
        self.assertEqual(resumed["admission"], "resumed")
        self.assertFalse(resumed["restore_denied"])
        tail = [c["argv"] for c in self.inst.runner.calls[-3:]]
        self.assertIn(installer.DIGEST_SERVICE, tail[0])
        self.assertIn(installer.INGEST_SERVICE, tail[0])
        self.assertIn(installer.LIFECYCLE_SERVICE, tail[0])
        self.assertIn(installer.GATEWAY_SERVICE, tail[0])
        self.assertIn(installer.API_SERVICE, tail[2])

    def test_failed_subsequent_restore_invalidates_prior_receipt_and_blocks_resume_even_with_stale_receipt(self):
        advance(self, self.inst, "ready", bound_minimum_lifetime=60, lifecycle_volume="relayhall-lifecycle")
        self._install_backup_answers()
        bdir = os.path.join(self.inst.base, "backup-b2")
        installer.run_backup(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                             estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        r1_receipt = installer.run_restore(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                                           estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())
        self.assertTrue(r1_receipt["reconcile_clean"])
        self.assertTrue(os.path.isfile(self.inst.estate.path("restore-receipt.json")))

        # Run digester while restore-deny.lock is present (even if state.restore_denied were False): must NOT start digest
        st_tmp = self.inst.estate.read_json(installer.STATE_FILE)
        st_tmp["restore_denied"] = False
        self.inst.estate.write_json(installer.STATE_FILE, st_tmp, 0o600)
        before_calls = len(self.inst.runner.calls)
        installer.run_digester(argparse.Namespace(weight_free=True, pin=None, weights=None, download=False),
                               estate=self.inst.estate, output=io.StringIO(), runner=self.inst.runner)
        self.assertEqual(len(self.inst.runner.calls), before_calls)

        # Now a subsequent restore r2 fails inside pg_restore after step 2 wrote the new restore-deny.lock
        def fail_pg_restore(argv):
            if "pg_restore" in " ".join(argv):
                raise installer.InstallerRefused("simulated pg_restore failure")
            return b""

        self.inst.runner.answers.insert(0, (lambda a: "pg_restore" in " ".join(a), fail_pg_restore))
        with self.assertRaisesRegex(installer.InstallerRefused, "simulated pg_restore failure"):
            installer.run_restore(argparse.Namespace(backup_dir=bdir, pg_conninfo=None, cas_dir=None),
                                  estate=self.inst.estate, runner=self.inst.runner, output=io.StringIO())

        # 1. r1's restore-receipt.json was unlinked before step 2 touched services/DB/CAS
        self.assertFalse(os.path.exists(self.inst.estate.path("restore-receipt.json")))
        with self.assertRaisesRegex(installer.InstallerRefused, "restore-receipt.json missing"):
            installer.run_resume(argparse.Namespace(), estate=self.inst.estate, runner=self.inst.runner,
                                 output=io.StringIO(), sleep=lambda _s: None)

        # 2. Even if r1's stale restore-receipt.json is placed back on disk (even at identical locked_at_utc, or with
        #    forged restore_id at stale locked_at_utc), run_resume refuses on single-clause lock binding
        active_lock = self.inst.estate.read_json(installer.RESTORE_DENY_LOCK)
        for forged in (
            dict(r1_receipt, locked_at_utc=active_lock["locked_at_utc"]),
            dict(r1_receipt, restore_id=active_lock["restore_id"], locked_at_utc="1999-01-01T00:00:00+00:00"),
        ):
            self.inst.estate.write_json("restore-receipt.json", forged, 0o600)
            with self.assertRaisesRegex(installer.InstallerRefused, "does not match the active restore-deny.lock"):
                installer.run_resume(argparse.Namespace(), estate=self.inst.estate, runner=self.inst.runner,
                                     output=io.StringIO(), sleep=lambda _s: None)


if __name__ == "__main__":
    unittest.main()


class ParityInstallerAndGatewayTests(unittest.TestCase):
    """E1119, E1120, E1121, E1124: default governor wiring, --read-only, dynamic registration bundle,
    --accept-measured-bounds, and turnkey llama.cpp + bge-m3 (--pooling cls + parity gate)."""

    def test_init_enables_governor_by_default_and_supports_read_only(self):
        inst = Installed(self)
        inst.run()
        api_cfg = inst.estate.read_json("config/api.json")
        self.assertIn("governor", api_cfg["logins"])
        self.assertEqual(api_cfg["governor"]["target"], "native")
        self.assertFalse(api_cfg["documents"]["enabled"])
        self.assertTrue(os.path.isfile(inst.estate.path("secrets/governor.conninfo")))
        self.assertTrue(os.path.isfile(inst.estate.path("secrets/governor_reader.conninfo")))
        overlay = inst.estate.read(installer.OVERLAY_FILE).decode()
        self.assertIn("governor.conninfo", overlay)
        self.assertIn("governor_reader.conninfo", overlay)

        # Register without digester -> note writes door_revision 2 only
        advance(self, inst, "clock-accepted")
        reg_args = argparse.Namespace(name="RB", slug="rb", endpoint_host=None)
        bundle = installer.run_register(reg_args, estate=inst.estate, runner=inst.runner, output=io.StringIO())
        self.assertEqual(bundle["writeEndpoint"], "https://relaybrain-gateway:8443/knowledge/write")
        self.assertEqual(bundle["descriptor"]["knowledgeSource"]["write"], {
            "protocol_version": 1, "kinds": ["note"], "door_revision": 2,
        })
        self.assertEqual(bundle["descriptor"]["knowledgeSource"]["notes"], {
            "protocol_version": 1, "neighbourhood": True, "links": True, "list": True, "backlinks": True, "edges": True,
        })

        # Choosing --weight-free digester unlocks document writes & updates bundle dynamically
        installer.run_digester(argparse.Namespace(weight_free=True, pin=None, weights=None, download=False),
                               estate=inst.estate, output=io.StringIO())
        api_after_dig = inst.estate.read_json("config/api.json")
        self.assertTrue(api_after_dig["documents"]["enabled"])
        bundle_after = inst.estate.read_json("registration-bundle.json")
        self.assertEqual(bundle_after["descriptor"]["knowledgeSource"]["write"]["kinds"], ["note", "document"])
        self.assertEqual(bundle_after["descriptor"]["knowledgeSource"]["write"]["door_revision"], 2)

        # --read-only disables governor and clears writeEndpoint
        inst_ro = Installed(self, read_only=True)
        inst_ro.run()
        ro_api = inst_ro.estate.read_json("config/api.json")
        self.assertNotIn("governor", ro_api)
        self.assertNotIn("governor", ro_api["logins"])
        advance(self, inst_ro, "clock-accepted")
        ro_bundle = installer.run_register(reg_args, estate=inst_ro.estate, runner=inst_ro.runner, output=io.StringIO())
        self.assertIsNone(ro_bundle["writeEndpoint"])
        self.assertNotIn("write", ro_bundle["descriptor"]["knowledgeSource"])

    def test_accept_measured_bounds_skips_prompt_without_skipping_measurement(self):
        from relaybrain import timing_harness as th
        base = tmpdir(self)
        api_p = Path(base) / "api.json"
        api_p.write_text(json.dumps({"clock": {"bounds": {}}}))
        os.chmod(api_p, 0o600)
        m = th.ClockMeasurement(
            daemon=sorted(th.cc.DAEMONS)[0], max_poll_seconds=600, required_duration_seconds=1200,
            duration_seconds=1200.0, sample_count=10, max_error_ns=100_000, max_bracket_ns=100_000,
            max_drift_ppm=50, max_association_ns=1_000_000, load_transactions=100, load_cpu_rounds=100,
        )
        out = io.StringIO()
        bounds = th.accept_clock_bounds(m, str(api_p), input_fn=lambda _: (_ for _ in ()).throw(AssertionError("prompted")),
                                        output=out, auto_accept=True)
        self.assertGreater(bounds.primary_uncertainty_ns, 0)
        self.assertIn("--accept-measured-bounds", out.getvalue())

    def test_turnkey_bge_m3_defaults_cls_pooling_and_parity_gate(self):
        from relaybrain.foundation import embedding_models, embedder_parity
        inst = Installed(self)
        inst.run()
        pin_doc = embedding_models.DEFAULT_BGE_M3_PIN_DOCUMENT
        self.assertEqual(pin_doc["profile"], "bge-m3")
        self.assertEqual(pin_doc["licence"]["terms"], ["MIT"])

        base = tmpdir(self)
        # Verify parity gate refuses failed parity report before becoming default
        inst.estate.ensure_dir("models", 0o750)
        wfile = Path(base) / "w.gguf"
        data = b"gguf-bge-m3-test"
        wfile.write_bytes(data)
        test_pin = os.path.join(base, "pin.json")
        test_pin_doc = {
            "pin_schema": 1, "profile": "bge-m3", "model_id": "gpustack/bge-m3-GGUF",
            "tokenizer": "BAAI/bge-m3", "tokenizer_version": "rev1",
            "runtime": {"name": "llama.cpp", "version": "b12826"},
            "weights": {"source": "https://huggingface.co/gpustack/bge-m3-GGUF/resolve/2d48f1737679ad900d5c26c5aad5410e9c70fdca/bge-m3-Q8_0.gguf",
                        "sha256": __import__("hashlib").sha256(data).hexdigest(), "format": "gguf", "dtype": "q8_0", "size_bytes": len(data)},
            "licence": {"terms": ["MIT"]},
        }
        Path(test_pin).write_text(json.dumps(test_pin_doc))
        bad_report = Path(base) / "bad-parity.json"
        bad_report.write_text(json.dumps({"verdict": "fail"}))
        with self.assertRaisesRegex(installer.InstallerRefused, "parity check failed"):
            installer.run_embedder(
                argparse.Namespace(keyword_only=False, pin=test_pin, weights=str(wfile), download=False, parity_report=str(bad_report)),
                estate=inst.estate, output=io.StringIO(),
            )
        # With valid parity report: becomes active default & render_overlay forces --pooling cls
        def passing_parity(pin, cfg):
            fp = embedding_models.fingerprint(cfg)
            report = {
                "report_schema": embedder_parity.REPORT_SCHEMA,
                "harness": embedder_parity.HARNESS,
                "profile": pin.profile,
                "config_fingerprint": fp,
                "input_template_version": cfg["input_template_version"],
                "dimensions": cfg["dimensions"],
                "eval_set": {"sha256": "a" * 64, "queries": 100, "documents": 1000},
                "reference": {"dtype": "fp32", "sha256": "b" * 64},
                "thresholds": {"min_cosine": 0.99, "mean_cosine": 0.995, "topk_agreement": 0.9, "top_k": 10},
                "parity": {"min_cosine": 0.999, "mean_cosine": 0.9995, "topk_agreement": 1.0, "top_k": 10, "items": 1100},
                "latency": {"hardware": "cpu", "levels": [
                    {"concurrency": c, "errors": 0, "p50_ms": 5.0, "p95_ms": 10.0, "max_ms": 15.0}
                    for c in embedder_parity.LEVELS
                ]},
                "passed": True,
            }
            report["report_digest"] = __import__("hashlib").sha256(embedder_parity._canonical(report)).hexdigest()
            return report
        res = installer.run_embedder(
            argparse.Namespace(keyword_only=False, pin=test_pin, weights=str(wfile), download=False, parity_report=None),
            estate=inst.estate, output=io.StringIO(), parity_fn=passing_parity,
        )
        self.assertEqual(res["pooling"], "cls")
        self.assertEqual(res["parity"], "passed")
        api_emb = inst.estate.read_json("config/api.json")
        self.assertEqual(api_emb["embedder"]["pooling"], "cls")
        self.assertEqual(api_emb["drivers"][1]["type"], "vector")
        overlay = json.loads(inst.estate.read(installer.OVERLAY_FILE))
        emb_cmd = overlay["services"][installer.EMBEDDER_SERVICE]["command"]
        self.assertIn("--pooling", emb_cmd)
        self.assertEqual(emb_cmd[emb_cmd.index("--pooling") + 1], "cls")
        state_doc = json.loads(inst.estate.read(installer.STATE_FILE))
        self.assertEqual(overlay["services"][installer.EMBEDDER_SERVICE]["image"], state_doc["images"]["llamacpp"])
        self.assertTrue(any(installer.LLAMACPP_IMAGE in " ".join(c["argv"]) for c in inst.runner.calls))

        # --keyword-only restores lexical-only cleanly
        res_kw = installer.run_embedder(
            argparse.Namespace(keyword_only=True, pin=None, weights=None, download=False, parity_report=None),
            estate=inst.estate, output=io.StringIO(),
        )
        self.assertEqual(res_kw["mode"], "keyword-only")
        self.assertNotIn("embedder", inst.estate.read_json("config/api.json"))
        # E1126: keyword-only keeps the explicit semantic fallback leg (retrieval partial + fallback keyword)
        self.assertEqual(inst.estate.read_json("config/api.json")["drivers"],
                         [{"type": "lexical"}, {"type": "keyword-only"}])
        self.assertNotIn(installer.EMBEDDER_SERVICE, json.loads(inst.estate.read(installer.OVERLAY_FILE))["services"])

    def test_embedder_pending_parity_disables_prior_api_embedder(self):
        from relaybrain.foundation import embedding_models, embedder_parity
        inst = Installed(self)
        inst.run()
        base = tmpdir(self)
        inst.estate.ensure_dir("models", 0o750)
        wfile = Path(base) / "w.gguf"
        data = b"gguf-bge-m3-pending-test"
        wfile.write_bytes(data)
        test_pin = os.path.join(base, "pin.json")
        test_pin_doc = {
            "pin_schema": 1, "profile": "bge-m3", "model_id": "gpustack/bge-m3-GGUF",
            "tokenizer": "BAAI/bge-m3", "tokenizer_version": "rev1",
            "runtime": {"name": "llama.cpp", "version": "b12826"},
            "weights": {"source": "https://huggingface.co/gpustack/bge-m3-GGUF/resolve/2d48f1737679ad900d5c26c5aad5410e9c70fdca/bge-m3-Q8_0.gguf",
                        "sha256": __import__("hashlib").sha256(data).hexdigest(), "format": "gguf", "dtype": "q8_0", "size_bytes": len(data)},
            "licence": {"terms": ["MIT"]},
        }
        Path(test_pin).write_text(json.dumps(test_pin_doc))

        def passing_parity(pin, cfg):
            fp = embedding_models.fingerprint(cfg)
            report = {
                "report_schema": embedder_parity.REPORT_SCHEMA,
                "harness": embedder_parity.HARNESS,
                "profile": pin.profile,
                "config_fingerprint": fp,
                "input_template_version": cfg["input_template_version"],
                "dimensions": cfg["dimensions"],
                "eval_set": {"sha256": "a" * 64, "queries": 100, "documents": 1000},
                "reference": {"dtype": "fp32", "sha256": "b" * 64},
                "thresholds": {"min_cosine": 0.99, "mean_cosine": 0.995, "topk_agreement": 0.9, "top_k": 10},
                "parity": {"min_cosine": 0.999, "mean_cosine": 0.9995, "topk_agreement": 1.0, "top_k": 10, "items": 1100},
                "latency": {"hardware": "cpu", "levels": [
                    {"concurrency": c, "errors": 0, "p50_ms": 5.0, "p95_ms": 10.0, "max_ms": 15.0}
                    for c in embedder_parity.LEVELS
                ]},
                "passed": True,
            }
            report["report_digest"] = __import__("hashlib").sha256(embedder_parity._canonical(report)).hexdigest()
            return report

        res_ok = installer.run_embedder(
            argparse.Namespace(keyword_only=False, pin=test_pin, weights=str(wfile), download=False, parity_report=None),
            estate=inst.estate, output=io.StringIO(), parity_fn=passing_parity,
        )
        self.assertEqual(res_ok["parity"], "passed")
        self.assertIn("embedder", inst.estate.read_json("config/api.json"))

        # Re-running embedder without --parity-report leaves parity="pending" and disables config/api.json embedder
        res_pending = installer.run_embedder(
            argparse.Namespace(keyword_only=False, pin=test_pin, weights=str(wfile), download=False, parity_report=None),
            estate=inst.estate, output=io.StringIO(),
        )
        self.assertEqual(res_pending["parity"], "pending")
        api_cfg = inst.estate.read_json("config/api.json")
        self.assertNotIn("embedder", api_cfg)
        self.assertEqual(api_cfg["drivers"], [{"type": "lexical"}, {"type": "keyword-only"}])



class ApiRecreatedAfterEveryConfigWrite(unittest.TestCase):
    """Item 7 / E1126 Q2: config/api.json reaches relaybrain-api as a single-file bind mount and is replaced
    atomically (a new inode), so a running API never sees a later write. The installer writes the keyword-only entry
    at init, and every step that writes api.json while the API runs recreates the API afterwards (solo-compose:
    `up --force-recreate`, host-units: `systemctl try-restart`). No Core mode selector is involved."""

    RECREATE = ["up", "--detach", "--no-deps", "--force-recreate", installer.API_SERVICE]

    def recreates(self, inst):
        return [c["argv"] for c in inst.runner.calls if c["argv"][-len(self.RECREATE):] == self.RECREATE]

    def seen_at_recreate(self, inst):
        """The api.json the recreated container would mount: read at the moment of the recreate command."""
        seen = []

        def answer(argv):
            seen.append(inst.estate.read_json("config/api.json"))
            return b""
        inst.runner.answers.insert(0, (lambda argv: argv[-len(self.RECREATE):] == self.RECREATE, answer))
        return seen

    def test_init_writes_the_keyword_only_entry(self):
        for profile in ("solo-compose", "host-units"):
            inst = Installed(self, profile=profile)
            inst.run()
            self.assertEqual(inst.estate.read_json("config/api.json")["drivers"],
                             [{"type": "lexical"}, {"type": "keyword-only"}], profile)
            self.assertEqual(self.recreates(inst), [], "init never recreates an API that is not running yet")

    def test_keyword_only_embedder_recreates_the_running_api_after_the_write(self):
        inst = Installed(self)
        inst.run()
        api = inst.estate.read_json("config/api.json")
        api.pop("drivers")  # an estate initialized before this fix: the running API has no drivers entry
        inst.estate.write_json("config/api.json", api, 0o600)
        advance(self, inst, "lifecycle-accepted")
        seen = self.seen_at_recreate(inst)
        out = io.StringIO()
        installer.run_embedder(argparse.Namespace(keyword_only=True, pin=None, weights=None, download=False,
                                                  parity_report=None),
                               estate=inst.estate, output=out, runner=inst.runner)
        self.assertEqual(len(self.recreates(inst)), 1)
        self.assertEqual(seen[0]["drivers"], [{"type": "lexical"}, {"type": "keyword-only"}])
        self.assertIn("relaybrain-api recreated", out.getvalue())

    def test_nothing_is_recreated_before_soak_lifecycle_or_in_the_denied_posture(self):
        inst = Installed(self)
        inst.run()
        for step in ("initialized", "clock-accepted", "registered", "returned"):
            advance(self, inst, step)
            installer.run_embedder(argparse.Namespace(keyword_only=True, pin=None, weights=None, download=False,
                                                      parity_report=None),
                                   estate=inst.estate, output=io.StringIO(), runner=inst.runner)
            installer.run_digester(argparse.Namespace(weight_free=True, pin=None, weights=None, download=False),
                                   estate=inst.estate, output=io.StringIO(), runner=inst.runner)
        advance(self, inst, "ready", restore_denied=True)
        installer.run_embedder(argparse.Namespace(keyword_only=True, pin=None, weights=None, download=False,
                                                  parity_report=None),
                               estate=inst.estate, output=io.StringIO(), runner=inst.runner)
        self.assertEqual(self.recreates(inst), [])

    def test_digester_recreates_the_api_after_enabling_documents(self):
        inst = Installed(self)
        inst.run()
        advance(self, inst, "ready")
        seen = self.seen_at_recreate(inst)
        installer.run_digester(argparse.Namespace(weight_free=True, pin=None, weights=None, download=False),
                               estate=inst.estate, output=io.StringIO(), runner=inst.runner)
        argvs = inst.runner.argvs()
        digest_up = next(i for i, a in enumerate(argvs) if a[-1] == installer.DIGEST_SERVICE and "up" in a)
        api_up = next(i for i, a in enumerate(argvs) if a[-len(self.RECREATE):] == self.RECREATE)
        self.assertLess(digest_up, api_up)
        self.assertTrue(seen[0]["documents"]["enabled"])

    def test_pinned_embedder_starts_the_embedder_then_recreates_the_api_on_the_vector_driver(self):
        from relaybrain.foundation import embedding_models, embedder_parity
        inst = Installed(self)
        inst.run()
        advance(self, inst, "lifecycle-accepted")
        base = tmpdir(self)
        data = b"gguf-bge-m3-recreate-test"
        wfile = Path(base) / "w.gguf"
        wfile.write_bytes(data)
        pin_path = os.path.join(base, "pin.json")
        doc = json.loads(json.dumps(embedding_models.DEFAULT_BGE_M3_PIN_DOCUMENT))
        doc["weights"].update(sha256=__import__("hashlib").sha256(data).hexdigest(), size_bytes=len(data))
        Path(pin_path).write_text(json.dumps(doc))

        def passing_parity(pin, cfg):
            report = {"report_schema": embedder_parity.REPORT_SCHEMA, "harness": embedder_parity.HARNESS,
                      "profile": pin.profile, "config_fingerprint": embedding_models.fingerprint(cfg),
                      "input_template_version": cfg["input_template_version"], "dimensions": cfg["dimensions"],
                      "eval_set": {"sha256": "a" * 64, "queries": 100, "documents": 1000},
                      "reference": {"dtype": "fp32", "sha256": "b" * 64},
                      "thresholds": {"min_cosine": 0.99, "mean_cosine": 0.995, "topk_agreement": 0.9, "top_k": 10},
                      "parity": {"min_cosine": 0.999, "mean_cosine": 0.9995, "topk_agreement": 1.0, "top_k": 10,
                                 "items": 1100},
                      "latency": {"hardware": "cpu", "levels": [
                          {"concurrency": c, "errors": 0, "p50_ms": 5.0, "p95_ms": 10.0, "max_ms": 15.0}
                          for c in embedder_parity.LEVELS]},
                      "passed": True}
            report["report_digest"] = __import__("hashlib").sha256(embedder_parity._canonical(report)).hexdigest()
            return report
        seen = self.seen_at_recreate(inst)
        installer.run_embedder(argparse.Namespace(keyword_only=False, pin=pin_path, weights=str(wfile),
                                                  download=False, parity_report=None),
                               estate=inst.estate, output=io.StringIO(), parity_fn=passing_parity,
                               runner=inst.runner)
        argvs = inst.runner.argvs()
        emb_up = next(i for i, a in enumerate(argvs) if a[-1] == installer.EMBEDDER_SERVICE and "up" in a)
        api_up = next(i for i, a in enumerate(argvs) if a[-len(self.RECREATE):] == self.RECREATE)
        self.assertLess(emb_up, api_up)
        self.assertEqual([d["type"] for d in seen[0]["drivers"]], ["lexical", "vector"])

    def test_host_units_restarts_the_api_unit(self):
        inst = Installed(self, profile="host-units")
        inst.run()
        advance(self, inst, "lifecycle-accepted")
        installer.run_embedder(argparse.Namespace(keyword_only=True, pin=None, weights=None, download=False,
                                                  parity_report=None),
                               estate=inst.estate, output=io.StringIO(), runner=inst.runner)
        self.assertIn(["systemctl", "try-restart", installer.HOST_UNITS[0]], inst.runner.argvs())
        self.assertEqual(self.recreates(inst), [])

    def test_the_cli_embedder_command_reaches_the_runner(self):
        """main() passes its runner to run_embedder: before Item 7 it did not, so `relaybrain install embedder` could
        neither start the embedder service nor recreate the API."""
        inst = Installed(self)
        inst.run()
        advance(self, inst, "lifecycle-accepted")
        code = installer.main(["install", "embedder", "--estate", inst.estate_dir, "--keyword-only"],
                              runner=inst.runner, probes=inst.probes, output=io.StringIO(),
                              chown=lambda fd, uid, gid: None)
        self.assertEqual(code, 0)
        self.assertEqual(len(self.recreates(inst)), 1)

    def test_every_api_json_writer_is_accounted_for(self):
        """A census of the functions that write config/api.json: each one either recreates the API afterwards or
        runs only before soak-lifecycle starts it. A new writer fails here until it is placed in one of the two."""
        import ast
        tree = ast.parse(INSTALLER_SOURCE.read_text())
        writers, recreating = set(), set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                text = ast.get_source_segment(INSTALLER_SOURCE.read_text(), node)
                if 'write_json("config/api.json"' in text:
                    writers.add(node.name)
                if "recreate_api(" in text:
                    recreating.add(node.name)
        before_api_starts = {"write_estate", "run_init", "run_apply_return"}
        via_helper = {"_update_api_embedder": "run_embedder", "_enable_documents_and_bundle": "run_digester",
                      "write_codemap_config": "run_codemap_enable"}
        self.assertEqual(writers, before_api_starts | {"_update_api_embedder", "run_digester",
                                                       "_enable_documents_and_bundle", "write_codemap_config"})
        for writer in writers - before_api_starts:
            self.assertIn(via_helper.get(writer, writer), recreating, writer)


    def test_turnkey_default_embedder_activates_vector_index_and_wires_api_and_ingest(self):
        from relaybrain.foundation import embedding_models
        inst = Installed(self)
        inst.run()
        advance(self, inst, "lifecycle-accepted")
        fake_weights = b"gguf-bge-m3-turnkey-default"
        fake_sha = __import__("hashlib").sha256(fake_weights).hexdigest()
        fake_pin = json.loads(json.dumps(embedding_models.DEFAULT_BGE_M3_PIN_DOCUMENT))
        fake_pin["weights"]["sha256"] = fake_sha
        fake_pin["weights"]["size_bytes"] = len(fake_weights)

        def fake_fetch(url, path, size):
            Path(path).write_bytes(fake_weights)

        with mock.patch.dict(embedding_models.DEFAULT_BGE_M3_PIN_DOCUMENT["weights"],
                             {"sha256": fake_sha, "size_bytes": len(fake_weights)}):
            res = installer.run_embedder(
                argparse.Namespace(keyword_only=False, pin=None, weights=None, download=True,
                                   parity_report=None, accept_licence=True),
                estate=inst.estate, output=io.StringIO(), input_fn=None, fetch=fake_fetch, runner=inst.runner,
            )
        self.assertEqual(res["parity"], "passed")
        self.assertEqual(res["generation_id"], "11111111-1111-4111-8111-111111111111")
        self.assertEqual(res["index"], "rb_model.projection_hnsw_test")
        api_cfg = inst.estate.read_json("config/api.json")
        self.assertEqual([d["type"] for d in api_cfg["drivers"]], ["lexical", "vector"])
        self.assertTrue(api_cfg["embedder"]["endpoint"].startswith("https://"))
        self.assertTrue(os.path.isfile(api_cfg["embedder"]["ca_file"]))
        self.assertTrue(os.path.isfile(api_cfg["embedder"]["api_key_file"]))
        ingest_cfg = inst.estate.read_json("config/ingest.json")
        self.assertEqual(ingest_cfg["embedding"]["model"], "bge-m3")
        self.assertIn(installer.EMBEDDER_SECRET_REF, ingest_cfg["embedding"]["secret_files"])
        overlay = json.loads(inst.estate.read(installer.OVERLAY_FILE))
        emb_cmd = overlay["services"][installer.EMBEDDER_SERVICE]["command"]
        self.assertIn("--ssl-cert-file", emb_cmd)
        self.assertIn("--api-key-file", emb_cmd)
        self.assertEqual(emb_cmd[emb_cmd.index("--ubatch-size") + 1], "2048")
        self.assertEqual(overlay["services"][installer.EMBEDDER_SERVICE]["healthcheck"]["test"][-1],
                         "https://127.0.0.1:%d/health" % installer.EMBEDDER_PORT)
        argvs = inst.runner.argvs()
        emb_up = next(i for i, a in enumerate(argvs) if a[-1] == installer.EMBEDDER_SERVICE and "up" in a)
        act_idx = next(i for i, a in enumerate(argvs) if "activate-embedder" in a)
        self.assertIn("/run/relaybrain/config.json", argvs[act_idx])
        self.assertIn("models/pin.json", " ".join(argvs[act_idx]))
        api_rec = next(i for i, a in enumerate(argvs) if a[-len(self.RECREATE):] == self.RECREATE)
        ing_rec = next(i for i, a in enumerate(argvs) if a[-2:] == ["--force-recreate", installer.INGEST_SERVICE])
        self.assertLess(emb_up, act_idx)
        self.assertLess(act_idx, api_rec)
        self.assertLess(act_idx, ing_rec)


class SkyDeploymentRegressionFixes(unittest.TestCase):
    def test_embedder_tls_cert_carries_loopback_san_and_upgrades_stale_cert(self):
        from cryptography import x509 as cx509
        from relaybrain.foundation import embedding_models
        inst = Installed(self)
        inst.run()
        advance(self, inst, "lifecycle-accepted")
        owner = (PUID, PGID)
        stale = installer.make_pg_tls([installer.EMBEDDER_SERVICE])
        inst.estate.ensure_dir("tls", 0o755, owner)
        inst.estate.write(installer.EMBEDDER_CA_FILE, stale["ca"], 0o644, owner)
        inst.estate.write(installer.EMBEDDER_CERT_FILE, stale["server"], 0o644, owner)
        inst.estate.write(installer.EMBEDDER_KEY_FILE, stale["server_key"], 0o600, owner)

        fake_weights = b"gguf-bge-m3-san-check"
        fake_sha = __import__("hashlib").sha256(fake_weights).hexdigest()
        with mock.patch.dict(embedding_models.DEFAULT_BGE_M3_PIN_DOCUMENT["weights"],
                             {"sha256": fake_sha, "size_bytes": len(fake_weights)}):
            installer.run_embedder(
                argparse.Namespace(keyword_only=False, pin=None, weights=None, download=True,
                                   parity_report=None, accept_licence=True),
                estate=inst.estate, output=io.StringIO(), input_fn=None,
                fetch=lambda _u, p, _s: Path(p).write_bytes(fake_weights), runner=inst.runner,
            )

        cert = cx509.load_pem_x509_certificate(inst.estate.read(installer.EMBEDDER_CERT_FILE))
        san = cert.extensions.get_extension_for_class(cx509.SubjectAlternativeName).value
        self.assertIn(installer.EMBEDDER_SERVICE, san.get_values_for_type(cx509.DNSName))
        self.assertIn("localhost", san.get_values_for_type(cx509.DNSName))
        self.assertIn("127.0.0.1", {str(ip) for ip in san.get_values_for_type(cx509.IPAddress)})

    def test_run_embedder_pulls_missing_pruned_image_and_refuses_when_air_gapped(self):
        from relaybrain.foundation import embedding_models
        inst = Installed(self)
        inst.run()
        advance(self, inst, "lifecycle-accepted")
        fake_weights = b"gguf-bge-m3-pull-check"
        fake_sha = __import__("hashlib").sha256(fake_weights).hexdigest()

        orig_runner = inst.runner
        inspect_calls = {"n": 0}

        class _WrappedRunner:
            calls = orig_runner.calls

            def __call__(self, argv, **kwargs):
                if argv[:3] == ["docker", "image", "inspect"] and inspect_calls["n"] == 0:
                    inspect_calls["n"] += 1
                    raise installer.InstallerRefused("no such image")
                return orig_runner(argv, **kwargs)

            def argvs(self):
                return orig_runner.argvs()

        inst.runner = _WrappedRunner()
        with mock.patch.dict(embedding_models.DEFAULT_BGE_M3_PIN_DOCUMENT["weights"],
                             {"sha256": fake_sha, "size_bytes": len(fake_weights)}):
            installer.run_embedder(
                argparse.Namespace(keyword_only=False, pin=None, weights=None, download=True,
                                   parity_report=None, accept_licence=True),
                estate=inst.estate, output=io.StringIO(), input_fn=None,
                fetch=lambda _u, p, _s: Path(p).write_bytes(fake_weights), runner=inst.runner,
            )
        pull_calls = [a for a in inst.runner.argvs() if a[:2] == ["docker", "pull"]]
        self.assertTrue(any(installer.LLAMACPP_IMAGE in a for a in pull_calls), inst.runner.argvs())

        state = installer.load_state(inst.estate)
        state["air_gapped"] = True
        installer.save_state(inst.estate, state)
        inspect_calls["n"] = 0
        with mock.patch.dict(embedding_models.DEFAULT_BGE_M3_PIN_DOCUMENT["weights"],
                             {"sha256": fake_sha, "size_bytes": len(fake_weights)}):
            with self.assertRaisesRegex(installer.InstallerRefused, "air-gapped"):
                installer.run_embedder(
                    argparse.Namespace(keyword_only=False, pin=None, weights=None, download=True,
                                       parity_report=None, accept_licence=True),
                    estate=inst.estate, output=io.StringIO(), input_fn=None,
                    fetch=lambda _u, p, _s: Path(p).write_bytes(fake_weights), runner=inst.runner,
                )

    def test_write_estate_preserves_categories_and_derives_relayhall_source_categories(self):
        from relaybrain import runtime_pg_service
        inst = Installed(self)
        inst.run()
        api_cfg = inst.estate.read_json("config/api.json")
        api_cfg["categories"] = api_cfg["categories"] + ["kf:custom"]
        inst.estate.write_json("config/api.json", api_cfg, 0o600, (PUID, PGID))
        ingest_cfg = inst.estate.read_json("config/ingest.json")
        ingest_cfg["relayhall_source"] = {
            "base_url": "http://relayhall-backend:3001",
            "plain_http_hosts": ["relayhall-backend"],
            "credential_ref": "secret-ref:relayhall/board",
            "secret_files": {"secret-ref:relayhall/board": str(inst.estate.path("secrets/native.pw"))},
            "projects": [{"id": "11111111-1111-4111-8111-111111111111", "name": "Core",
                          "compartment": "11111111-1111-4111-8111-111111111111"}],
            "state_file": str(inst.estate.path("relayhall-state.json")),
        }
        inst.estate.write_json("config/ingest.json", ingest_cfg, 0o600, (PUID, PGID))

        state = installer.load_state(inst.estate)
        installer.write_estate(inst.estate, state, inst.probes.facts)

        updated_api = inst.estate.read_json("config/api.json")
        for expected in ("kf:custom", "relayhall:report", "relayhall:task"):
            self.assertIn(expected, updated_api["categories"])
        updated_ingest = inst.estate.read_json("config/ingest.json")
        self.assertIn("relayhall_source", updated_ingest)

        # Even if api.json omits relayhall categories, runtime startup derives them from sibling ingest.json
        updated_api["categories"] = ["relaybrain:note"]
        inst.estate.write_json("config/api.json", updated_api, 0o600, (PUID, PGID))
        import dataclasses
        @dataclasses.dataclass(frozen=True)
        class _Cfg:
            categories: tuple
            codemap: object = None
        derived_cfg = runtime_pg_service.apply_sibling_ingest_categories(
            _Cfg(categories=("relaybrain:note",)), inst.estate.path("config/api.json")
        )
        self.assertIn("relayhall:report", derived_cfg.categories)
        self.assertIn("relayhall:task", derived_cfg.categories)
