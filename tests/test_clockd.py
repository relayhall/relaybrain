"""relaybrain-clockd, the host side of the Solo-Compose clock evidence (D1 §3.1, §3.3, N11)."""
import json
import os
import socket
import stat
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

from relaybrain import clockd as d
from relaybrain.foundation.postgres import clock_collector as cc
from relaybrain.foundation.postgres import clockd_client as cl
from relaybrain.foundation.postgres import clockd_protocol as p
from relaybrain.foundation.postgres.clock_domain import ClockDomainRefused
from support import clockd_fixture as f

PROJECT = "rbtest"
SERVICE = "relaybrain-pg"
NETWORK_NAME = "relaybrain-internal"


def config(directory, **changes):
    value = d.Config(directory, "/usr/local/lib/relaybrain/clock_probe", "0" * 64, PROJECT, SERVICE, NETWORK_NAME,
                     (PROJECT, "relayhall"))
    for key, item in changes.items():
        setattr(value, key, item)
    return value


def container_doc(container=f.CONTAINER, pid=None, networks=None, labels=None, running=True):
    return {"Id": container, "State": {"Running": running, "Pid": os.getpid() if pid is None else pid,
                                       "StartedAt": "2026-10-26T10:00:00.000000001Z"},
            "Config": {"Labels": {"com.docker.compose.project": PROJECT, "com.docker.compose.service": SERVICE}
                       if labels is None else labels},
            "NetworkSettings": {"Networks": {NETWORK_NAME: {"NetworkID": f.NETWORK, "IPAddress": f.ADDRESS}}
                                if networks is None else networks}}


class FakeDocker:
    """docker_get by path; records every path asked for."""
    def __init__(self, containers=None, listed=None, networks=None):
        self.paths = []
        self.containers = {f.CONTAINER: container_doc()} if containers is None else containers
        self.listed = [{"Id": f.CONTAINER}] if listed is None else listed
        self.networks = [{"Id": f.NETWORK}] if networks is None else networks
        self.fail = False

    def __call__(self, path, deadline):
        self.paths.append(path)
        if self.fail:
            raise cc.ClockUnavailable("docker")
        if path.startswith("/networks?"):
            return json.dumps(self.networks).encode()
        if path.startswith("/containers/json?"):
            return json.dumps(self.listed).encode()
        container = path.split("/")[2]
        if container not in self.containers:
            raise cc.ClockUnavailable("404")
        return json.dumps(self.containers[container]).encode()


class Config_(unittest.TestCase):
    def write(self, value):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        self.addCleanup(os.unlink, handle.name)
        handle.write(value if type(value) is str else json.dumps(value))
        handle.close()
        return handle.name

    def good(self):
        return {"schema_version": 1, "socket_dir": "/run/relaybrain-clockd", "helper": "/usr/local/lib/relaybrain/x",
                "helper_sha256": "0" * 64, "compose": {"project": PROJECT, "service": SERVICE,
                                                       "network": NETWORK_NAME}}

    def test_a_good_configuration_loads(self):
        c = d.load_config(self.write(self.good()))
        self.assertEqual((c.project, c.service, c.network, c.projects), (PROJECT, SERVICE, NETWORK_NAME, (PROJECT,)))
        self.assertEqual(c.socket_path, "/run/relaybrain-clockd/clockd.sock")

    def test_defects_are_refused(self):
        g = self.good()
        for value in ({**g, "extra": 1}, {**g, "schema_version": True}, {**g, "socket_dir": "relative"},
                      {**g, "helper": "/a/../b"}, {**g, "helper_sha256": "A" * 64},
                      {**g, "compose": {**g["compose"], "project": "Upper"}},
                      {**g, "compose": {**g["compose"], "projects": ["other"]}},
                      {**g, "compose": {**g["compose"], "extra": "x"}},
                      json.dumps(g).replace('"helper"', '"helper": "/x", "helper"', 1)):
            with self.subTest(value=str(value)[:60]):
                with self.assertRaises(d.Refused):
                    d.load_config(self.write(value))


class Resolve(unittest.TestCase):
    def run_resolve(self, docker):
        with patch.object(cc, "docker_get", docker):
            return d.resolve(config("/x"), time.monotonic() + 1)

    def test_exactly_one_running_labelled_container_on_the_installer_network(self):
        docker = FakeDocker()
        self.assertEqual(self.run_resolve(docker), (f.CONTAINER, f.NETWORK, f.ADDRESS))
        networks = json.loads(urllib.parse.unquote(docker.paths[0].split("filters=", 1)[1]))
        listed = json.loads(urllib.parse.unquote(docker.paths[1].split("filters=", 1)[1]))
        self.assertEqual(networks, {"label": ["com.docker.compose.project=rbtest",
                                              "com.docker.compose.network=relaybrain-internal"]})
        self.assertEqual(listed, {"label": ["com.docker.compose.project=rbtest",
                                            "com.docker.compose.service=relaybrain-pg"], "status": ["running"]})

    def test_zero_matches(self):
        self.assertEqual(self.run_resolve(FakeDocker(listed=[])), "no_match")

    def test_two_matches_are_refused(self):
        self.assertEqual(self.run_resolve(FakeDocker(listed=[{"Id": f.CONTAINER}, {"Id": "a" * 64}])),
                         "several_matches")

    def test_a_match_outside_the_installer_network_is_refused(self):
        other = {"x": {"NetworkID": "a" * 64, "IPAddress": f.ADDRESS}}
        both = {**other, NETWORK_NAME: {"NetworkID": f.NETWORK, "IPAddress": f.ADDRESS}}
        for networks in (other, both, {}):
            with self.subTest(networks=list(networks)):
                docker = FakeDocker(containers={f.CONTAINER: container_doc(networks=networks)})
                self.assertEqual(self.run_resolve(docker), "outside_network")

    def test_the_network_must_resolve_to_exactly_one(self):
        self.assertEqual(self.run_resolve(FakeDocker(networks=[])), "network_unresolved")
        self.assertEqual(self.run_resolve(FakeDocker(networks=[{"Id": f.NETWORK}, {"Id": "a" * 64}])),
                         "network_unresolved")

    def test_labels_that_changed_between_the_list_and_the_inspection_are_refused(self):
        docker = FakeDocker(containers={f.CONTAINER: container_doc(labels={"com.docker.compose.project": "other"})})
        self.assertEqual(self.run_resolve(docker), "docker_unavailable")

    def test_a_docker_failure_is_unavailable(self):
        docker = FakeDocker()
        docker.fail = True
        self.assertEqual(self.run_resolve(docker), "docker_unavailable")


class Account(unittest.TestCase):
    """Fake /etc/passwd, /etc/shadow and /proc trees."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "proc").mkdir()
        self.passwd("rbclockd:x:2001:2001::/nonexistent:/usr/sbin/nologin")
        (self.root / "shadow").write_text("rbclockd:!:19000::::::\n")
        self.process(10, 2001, 1, "0::/system.slice/relaybrain-clockd.service\n")  # clockd itself

    def passwd(self, line):
        (self.root / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n" + line + "\n")

    def process(self, pid, uid, ppid, cgroup):
        folder = self.root / "proc" / str(pid)
        folder.mkdir()
        (folder / "status").write_text("Name:\tx\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\n" % (ppid, uid, uid, uid, uid))
        (folder / "cgroup").write_text(cgroup)

    def check(self, allowed=lambda container: container == "a" * 64):
        return d.account_refusal(2001, 10, allowed, passwd=self.root / "passwd", shadow=self.root / "shadow",
                                 proc=self.root / "proc")

    def test_a_non_login_account_with_only_clockd_and_its_children_passes(self):
        self.process(11, 2001, 10, "0::/system.slice/relaybrain-clockd.service\n")  # the helper
        self.process(12, 0, 1, "0::/init.scope\n")
        self.assertIsNone(self.check())

    def test_a_login_shell_is_refused(self):
        self.passwd("rbclockd:x:2001:2001::/home/rbclockd:/bin/bash")
        self.assertEqual(self.check(), "login shell")

    def test_a_password_is_refused(self):
        self.passwd("rbclockd:$6$abc$def:2001:2001::/nonexistent:/usr/sbin/nologin")
        self.assertEqual(self.check(), "password in passwd")
        self.passwd("rbclockd:x:2001:2001::/nonexistent:/usr/sbin/nologin")
        (self.root / "shadow").write_text("rbclockd:$6$abc$def:19000::::::\n")
        self.assertEqual(self.check(), "password set")

    def test_a_host_process_of_the_uid_is_refused(self):
        self.process(20, 2001, 1, "0::/user.slice/user-2001.slice/session-1.scope\n")
        self.assertIn("outside a container", self.check())

    def test_only_a_saved_or_filesystem_uid_match_still_counts(self):
        folder = self.root / "proc" / "21"
        folder.mkdir()
        (folder / "status").write_text("PPid:\t1\nUid:\t0\t0\t0\t2001\n")
        (folder / "cgroup").write_text("0::/user.slice\n")
        self.assertIn("outside a container", self.check())

    def test_container_processes_count_only_in_the_allowed_projects(self):
        self.process(30, 2001, 1, "0::/system.slice/docker-" + "a" * 64 + ".scope\n")
        self.process(31, 2001, 1, "0::/docker/" + "a" * 64 + "\n")
        self.assertIsNone(self.check())
        self.process(32, 2001, 1, "0::/system.slice/docker-" + "b" * 64 + ".scope\n")
        self.assertIn("outside the allowed compose projects", self.check())


class Server(unittest.TestCase):
    """The real Clockd on a real Unix socket, with a fake helper collector and fake Docker answers whose main process
    is this test process (so /proc/<pid>/stat and ns/time are real reads). The peer read reads this test
    process's real /proc entry; clockd's own /proc/self is a fake host-domain tree. The uid read answers TEST_UID
    (clockd_fixture: CI runs the suite as root)."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.join(self.tmp.name, "run")
        os.mkdir(self.dir)
        os.chmod(self.dir, 0o755)
        self.boot = os.path.join(self.tmp.name, "boot_id")
        Path(self.boot).write_text(f.BOOT + "\n")
        self.docker = FakeDocker()
        self.self_proc = f.make_proc(os.path.join(self.tmp.name, "self"))
        for patcher in (patch.object(cc, "docker_get", self.docker),
                        # the real census reads this host's /proc: covered by Account above
                        patch.object(d, "account_refusal", return_value=None),
                        patch.object(p, "peer_uid", return_value=f.TEST_UID)):
            patcher.start()
            self.addCleanup(patcher.stop)

        class Collector:
            last = None
            def collect(inner):
                part = f.host_part()
                inner.last = (part["daemon"], part["invocation"], part["previous"], part["sample"])
        self.collector = Collector()
        self.service = d.Clockd(config(self.dir), boot_id_file=self.boot, collector=self.collector,
                                proc_self=self.self_proc)
        self.service.bind()
        self.service.uid = f.TEST_UID
        self.thread = threading.Thread(target=self.service.serve, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        deadline = time.monotonic() + 2
        while self.service.host_part() == "host_unavailable" and time.monotonic() < deadline:
            time.sleep(.01)

    def stop(self):
        self.service.stop()
        self.thread.join(2)

    def client(self):
        client_proc = f.make_proc(os.path.join(self.tmp.name, "client"))
        return cl.ClockdEvidence(self.service.config.socket_path, f.TEST_UID, f.BOOT, f.ADDRESS,
                                 boot_id_file=self.boot, receipt=f.receipt_factory(), proc_self=client_proc)

    def exchange(self, *messages):
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.connect(self.service.config.socket_path)
        answers, buffer = [], bytearray()
        try:
            for message in messages:
                connection.sendall(message if type(message) is bytes else (json.dumps(message) + "\n").encode())
                try:
                    answers.append(p.receive(connection, time.monotonic() + 1.5, buffer))
                except cc.ClockUnavailable:
                    answers.append(None)
                    break
        finally:
            connection.close()
        return answers

    def test_the_socket_is_owner_only_in_a_0755_directory(self):
        info = os.lstat(self.service.config.socket_path)
        self.assertTrue(stat.S_ISSOCK(info.st_mode))
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)

    def test_a_client_resolves_and_samples_against_the_real_server(self):
        client = self.client()
        self.assertEqual(client.collect(), (f.CONTAINER, f.NETWORK, f.ADDRESS))
        host, primary = client.sample(f.CONTAINER, f.NETWORK, f.ADDRESS, f.STAMP, None)
        self.assertTrue(primary.synchronized)
        self.assertEqual(primary.identity, f.CONTAINER + ":" + f.STAMP)
        inspected = [path for path in self.docker.paths if path == "/containers/" + f.CONTAINER + "/json"]
        self.assertEqual(len(inspected), 3, "resolve once, then one fresh Docker read at begin and one at end")

    def test_every_inspection_reads_the_process_live(self):
        reads = []
        real = os.readlink
        def readlink(path):
            if path.startswith("/proc/" + str(os.getpid()) + "/"):
                reads.append(path)
            return real(path)
        # the peer read reads this same process's links: stub it here so only the inspections' reads are counted
        with patch.object(d.os, "readlink", side_effect=readlink), patch.object(d.Clockd, "peer_ok", return_value=None):
            answers = self.exchange({"v": 1, "op": "begin", "container": f.CONTAINER}, {"v": 1, "op": "end"})
        self.assertEqual(reads, ["/proc/%d/ns/time" % os.getpid()] * 2)
        self.assertEqual(answers[0]["inspection"]["pid"], os.getpid())
        self.assertEqual(answers[0]["inspection"]["starttime"], answers[1]["inspection"]["starttime"])

    def test_a_gone_container_is_an_inspection_failure_next_to_a_valid_host(self):
        answers = self.exchange({"v": 1, "op": "begin", "container": "a" * 64}, {"v": 1, "op": "end"})
        self.assertEqual(answers[0]["inspection"], "inspection_failed")
        self.assertEqual(type(answers[0]["host"]), dict)
        self.assertEqual(answers[1]["inspection"], "inspection_failed")
        self.docker.containers[f.CONTAINER] = container_doc(pid=2**22 + 1)
        answers = self.exchange({"v": 1, "op": "begin", "container": f.CONTAINER})
        self.assertEqual(answers[0]["inspection"], "inspection_failed")

    def test_a_container_without_the_installer_labels_is_never_inspected_for_a_client(self):
        other = "a" * 64
        for labels in ({}, {"com.docker.compose.project": PROJECT, "com.docker.compose.service": "other"},
                       {"com.docker.compose.project": "other", "com.docker.compose.service": SERVICE}):
            with self.subTest(labels=labels):
                self.docker.containers[other] = container_doc(container=other, labels=labels)
                answers = self.exchange({"v": 1, "op": "begin", "container": other}, {"v": 1, "op": "end"})
                self.assertEqual((answers[0]["inspection"], answers[1]["inspection"]),
                                 ("inspection_failed", "inspection_failed"))

    def test_a_stale_host_sample_is_not_served(self):
        part = f.host_part(now=time.monotonic_ns() - cc.TTL_NS)
        self.collector.collect = lambda: None
        self.collector.last = (part["daemon"], part["invocation"], part["previous"], part["sample"])
        time.sleep(3 * d.HOST_INTERVAL)
        self.assertEqual(self.service.host_part(), "host_unavailable")
        answers = self.exchange({"v": 1, "op": "begin", "container": f.CONTAINER})
        self.assertEqual(answers[0]["host"], "host_unavailable")
        self.assertEqual(type(answers[0]["inspection"]), dict)

    def test_a_peer_of_another_uid_is_refused(self):
        with patch.object(d.p, "peer_uid", return_value=f.TEST_UID + 1):
            answers = self.exchange({"v": 1, "op": "resolve"})
        self.assertEqual(answers, [{"v": 1, "ok": False, "reason": "peer_refused"}])

    def test_a_connecting_process_outside_the_host_s_domain_is_refused_by_name(self):
        # The peer read reads this test process's /proc entry; here a fake tree in its place is in an offset
        # namespace (or the trap shape): clockd refuses begin with peer_domain while the API-side check is bypassed.
        fake_root = os.path.join(self.tmp.name, "proc")
        me = os.path.join(fake_root, str(os.getpid()))
        real_start = d.starttime("/proc", os.getpid())
        for kw in ({"offsets": f.offsets_bytes(monotonic=3600)}, {"ns": "time:[1]", "children": "time:[2]"}):
            with self.subTest(**kw):
                f.make_proc(me, starttime=real_start, pid=os.getpid(), **kw)
                self.service.proc_root = fake_root
                answers = self.exchange({"v": 1, "op": "begin", "container": f.CONTAINER})
                self.assertEqual(answers, [{"v": 1, "ok": False, "reason": "peer_domain"}])
        f.make_proc(me, starttime=real_start, pid=os.getpid())
        self.assertTrue(self.exchange({"v": 1, "op": "begin", "container": f.CONTAINER})[0]["ok"])

    def test_bad_requests_are_refused_by_code(self):
        for message in ({"v": 1, "op": "begin"}, {"v": 1, "op": "begin", "container": "C" * 64},
                        {"v": 1, "op": "begin", "container": f.CONTAINER, "x": 1}, {"v": 1, "op": "other"},
                        {"v": 1, "op": "resolve", "x": 1}):
            with self.subTest(message=message):
                self.assertEqual(self.exchange(message), [{"v": 1, "ok": False, "reason": "bad_request"}])

    def test_anything_but_end_after_begin_closes_without_an_answer(self):
        answers = self.exchange({"v": 1, "op": "begin", "container": f.CONTAINER}, {"v": 1, "op": "begin",
                                                                                     "container": f.CONTAINER})
        self.assertEqual(answers[1], None)

    def test_an_account_refusal_refuses_resolve(self):
        with patch.object(d, "account_refusal", return_value="process 1 of uid 1 outside a container"):
            self.assertEqual(self.exchange({"v": 1, "op": "resolve"}),
                             [{"v": 1, "ok": False, "reason": "account_refused"}])
        with patch.object(d, "account_refusal", return_value=None):
            self.assertTrue(self.exchange({"v": 1, "op": "resolve"})[0]["ok"])

    def test_more_than_max_clients_at_once_are_answered_busy(self):
        held = [socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) for _ in range(d.MAX_CLIENTS)]
        try:
            for connection in held:
                connection.connect(self.service.config.socket_path)
            time.sleep(.3)
            extra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            held.append(extra)
            extra.connect(self.service.config.socket_path)
            # clockd answers busy at accept, before any request, and closes
            self.assertEqual(p.receive(extra, time.monotonic() + 1, bytearray()),
                             {"v": 1, "ok": False, "reason": "busy"})
        finally:
            for connection in held:
                connection.close()


class Bind(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.boot = os.path.join(self.tmp.name, "boot_id")
        Path(self.boot).write_text(f.BOOT + "\n")

    def service(self, directory):
        class Collector:
            last = None
            def collect(self):
                pass
        return d.Clockd(config(directory), boot_id_file=self.boot, collector=Collector(),
                        proc_self=f.make_proc(os.path.join(self.tmp.name, "self")))

    def test_the_directory_must_be_0755_owned_and_real(self):
        for mode in (0o700, 0o775, 0o777, 0o1755):
            with self.subTest(mode=oct(mode)):
                folder = tempfile.mkdtemp(dir=self.tmp.name)
                os.chmod(folder, mode)
                with self.assertRaises(d.Refused):
                    self.service(folder).bind()
        target = tempfile.mkdtemp(dir=self.tmp.name)
        os.chmod(target, 0o755)
        link = os.path.join(self.tmp.name, "link")
        os.symlink(target, link)
        with self.assertRaises(d.Refused):
            self.service(link).bind()

    def test_a_stale_socket_is_replaced_and_any_other_file_refuses(self):
        folder = tempfile.mkdtemp(dir=self.tmp.name)
        os.chmod(folder, 0o755)
        stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stale.bind(os.path.join(folder, p.SOCKET_NAME))
        stale.close()
        self.service(folder).bind().close()
        os.unlink(os.path.join(folder, p.SOCKET_NAME))
        Path(folder, p.SOCKET_NAME).write_text("x")
        with self.assertRaises(d.Refused):
            self.service(folder).bind()

    def test_main_refuses_root(self):
        with patch.object(d.os, "geteuid", return_value=0), \
                patch.object(d, "load_config", return_value=config("/x")), \
                patch.object(d, "Clockd", side_effect=AssertionError("refused before anything is built")):
            with self.assertRaises(SystemExit) as caught:
                d.main(["--config", "/fixture.json"])
        self.assertEqual(caught.exception.code, 3)


class OwnDomainServer(unittest.TestCase):
    """A1-C1 rule 2 on clockd's side: at start and on every begin and end."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.boot = os.path.join(self.tmp.name, "boot_id")
        Path(self.boot).write_text(f.BOOT + "\n")
        self.self_proc = f.make_proc(os.path.join(self.tmp.name, "self"))

    def build(self):
        class Collector:
            last = None
            def collect(self):
                pass
        return d.Clockd(config("/x"), boot_id_file=self.boot, collector=Collector(), proc_self=self.self_proc)

    def test_clockd_refuses_to_start_outside_the_host_s_domain(self):
        for kw in ({"offsets": f.offsets_bytes(monotonic=3600)}, {"children": "time:[4026532782]"},
                   {"offsets": f.offsets_bytes(boottime=1)}):
            with self.subTest(**{k: str(v)[:20] for k, v in kw.items()}):
                f.make_proc(self.self_proc, **kw)
                with self.assertRaises(d.Refused):
                    self.build()

    def test_clockd_re_reads_its_own_domain_for_every_answer(self):
        service = self.build()
        self.assertEqual(service.checks(None, 0), (None, "peer_domain"))  # its own check passed, the peer read ran
        f.make_proc(self.self_proc, offsets=f.offsets_bytes(monotonic=3600))
        self.assertEqual(service.checks(None, 0), (None, "own_domain"))


class PeerDomain(unittest.TestCase):
    """A1-C1 rule 3: the connecting process, bound to the connection, in the host's domain. A fake /proc tree."""
    PID = 31337
    HZ = 100
    ACCEPT_NS = 1_005_000_000  # 100.5 ticks at 100 Hz: truncated to 100

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "proc")
        self.peer = f.make_proc(os.path.join(self.root, str(self.PID)), starttime=100, pid=self.PID)
        self.fdinfo = os.path.join(self.tmp.name, "fdinfo")
        os.makedirs(self.fdinfo)

    def check(self, **kw):
        return d.peer_domain(self.PID, kw.pop("accept_ns", self.ACCEPT_NS), proc_root=self.root,
                             fdinfo=self.fdinfo, hz=self.HZ, **kw)

    def test_a_peer_started_before_the_accept_in_the_host_s_domain_is_accepted(self):
        self.assertIsNone(self.check())
        f.make_proc(self.peer, ns="time:[4026532725]")  # its own zero-offset namespace
        self.assertIsNone(self.check())

    def test_the_peer_trap_zero_offsets_for_children_but_another_own_namespace_refuses(self):
        f.make_proc(self.peer, ns="time:[4026532780]", children="time:[4026532782]")
        with self.assertRaises(ClockDomainRefused) as caught:
            self.check()
        self.assertEqual(caught.exception.reason, "links_differ")

    def test_a_peer_with_offsets_refuses(self):
        for offsets in (f.offsets_bytes(monotonic=3600), f.offsets_bytes(boottime=3600)):
            with self.subTest(offsets=offsets):
                f.make_proc(self.peer, offsets=offsets)
                with self.assertRaises(ClockDomainRefused) as caught:
                    self.check()
                self.assertEqual(caught.exception.reason, "offsets_nonzero")

    def test_the_accept_time_bound_truncates_like_the_kernel(self):
        # 100.5 ticks truncate to 100: a peer started in tick 100 passes, one started in tick 101 (after the accept)
        # does not. Rounding up would also admit tick 101.
        Path(self.peer, "stat").write_text(f.stat_line(self.PID, 100))
        self.assertIsNone(self.check())
        Path(self.peer, "stat").write_text(f.stat_line(self.PID, 101))
        with self.assertRaises(cc.ClockUnavailable):
            self.check()
        self.assertEqual(d.accept_ticks(1_009_999_999, 100), 100)
        self.assertEqual(d.accept_ticks(1_010_000_000, 100), 101)

    def test_a_peer_started_after_the_accept_is_a_reused_pid_and_refuses(self):
        Path(self.peer, "stat").write_text(f.stat_line(self.PID, 5000))
        with self.assertRaises(cc.ClockUnavailable):
            self.check()

    def test_a_pid_that_changes_during_the_reads_refuses(self):
        real = d.read_domain
        def read_domain(path):
            value = real(path)
            Path(self.peer, "stat").write_text(f.stat_line(self.PID, 99))  # another process now holds the pid
            return value
        with patch.object(d, "read_domain", side_effect=read_domain):
            with self.assertRaises(cc.ClockUnavailable):
                self.check()

    def test_a_pidfd_must_name_the_peer_and_still_be_alive(self):
        Path(self.fdinfo, "9").write_text("pos:\t0\nflags:\t02000002\nPid:\t%d\n" % self.PID)
        calls = []
        self.assertIsNone(self.check(pidfd=9, alive=lambda fd, sig: calls.append((fd, sig))))
        self.assertEqual(calls, [(9, 0)])
        def gone(fd, sig):
            raise ProcessLookupError()
        with self.assertRaises(ProcessLookupError):
            self.check(pidfd=9, alive=gone)
        Path(self.fdinfo, "9").write_text("Pid:\t%d\n" % (self.PID + 1))
        with self.assertRaises(cc.ClockUnavailable):
            self.check(pidfd=9, alive=lambda fd, sig: None)

    def test_a_missing_peer_refuses(self):
        with self.assertRaises(Exception):
            d.peer_domain(self.PID + 1, self.ACCEPT_NS, proc_root=self.root, hz=self.HZ)


if __name__ == "__main__":
    unittest.main()
