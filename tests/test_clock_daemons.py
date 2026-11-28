"""The discipline daemon (D1 C3): timesyncd or chrony with rtcsync, exactly one active, chosen per sample."""
import hashlib
import json
import os
import tempfile
import time
import unittest
from unittest.mock import patch

from relaybrain.foundation.postgres import clock_collector as c

BOOT = "a" * 8 + "-" + "b" * 4 + "-" + "c" * 4 + "-" + "d" * 4 + "-" + "e" * 12


def show(states):
    """`systemctl show` of the three units, in the form recorded on a systemd 255 host (Id, ActiveState,
    InvocationID per block, one empty line between blocks). states: unit -> (state, invocation, id)."""
    blocks = []
    for unit in c.DAEMONS:
        state, invocation, unit_id = states.get(unit, ("inactive", "", unit))
        blocks.append("Id=%s\nActiveState=%s\nInvocationID=%s" % (unit_id, state, invocation))
    return ("\n\n".join(blocks) + "\n").encode()


def sample(m):
    return dict(version=1, modes=0, state=0, status=8193, maxerror_us=87000, esterror_us=0, precision_us=1,
                tolerance_scaled_ppm=32768000, m0=m, m1=m + 10, boot_ns=m + 100, real_ns=m + 100000)


class Selection(unittest.TestCase):
    def pick(self, states):
        return c.active_daemon(c.daemon_blocks(show(states)))

    def test_timesyncd_alone(self):
        self.assertEqual(self.pick({c.TIMESYNCD: ("active", "1" * 32, c.TIMESYNCD)}), (c.TIMESYNCD, "1" * 32))

    def test_chrony_and_its_alias_count_once(self):
        alias = {"chrony.service": ("active", "2" * 32, "chrony.service"),
                 "chronyd.service": ("active", "2" * 32, "chrony.service")}
        self.assertEqual(self.pick(alias), ("chrony.service", "2" * 32))
        self.assertEqual(self.pick({"chronyd.service": ("active", "3" * 32, "chronyd.service")}),
                         ("chronyd.service", "3" * 32))

    def test_two_active_daemons_refuse(self):
        with self.assertRaises(c.ClockUnavailable):
            self.pick({c.TIMESYNCD: ("active", "1" * 32, c.TIMESYNCD),
                       "chrony.service": ("active", "2" * 32, "chrony.service")})

    def test_an_alias_with_another_invocation_refuses(self):
        with self.assertRaises(c.ClockUnavailable):
            self.pick({"chrony.service": ("active", "2" * 32, "chrony.service"),
                       "chronyd.service": ("active", "3" * 32, "chrony.service")})

    def test_none_active_or_a_bad_invocation_refuses(self):
        for states in ({}, {c.TIMESYNCD: ("activating", "1" * 32, c.TIMESYNCD)},
                       {c.TIMESYNCD: ("active", "", c.TIMESYNCD)}, {c.TIMESYNCD: ("active", "1" * 31, c.TIMESYNCD)}):
            with self.subTest(states=states):
                with self.assertRaises(c.ClockUnavailable):
                    self.pick(states)

    def test_malformed_output_refuses(self):
        good = show({c.TIMESYNCD: ("active", "1" * 32, c.TIMESYNCD)})
        for raw in (good.replace(b"\n\n", b"\n", 1), good + b"\nId=x\nActiveState=active\nInvocationID=\n",
                    good.replace(b"Id=chrony.service", b"Id=ntp.service"),
                    good.replace(b"Id=systemd-timesyncd.service", b"Id=chrony.service"),
                    good.replace(b"ActiveState=inactive", b"ActiveState=inactive\nExtra=1", 1), b"\xff"):
            with self.subTest(raw=raw[:30]):
                with self.assertRaises(c.ClockUnavailable):
                    c.active_daemon(c.daemon_blocks(raw))


class Chrony(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.conf = os.path.join(self.tmp.name, "chrony.conf")

    def write(self, path, text):
        with open(path, "w") as handle:
            handle.write(text)

    def test_rtcsync_directly_through_include_or_confdir(self):
        self.write(self.conf, "pool 2.pool.example iburst\nrtcsync\n")
        self.assertTrue(c.chrony_rtcsync((self.conf,)))
        conf_d = os.path.join(self.tmp.name, "conf.d")
        os.mkdir(conf_d)
        self.write(os.path.join(conf_d, "10-rtc.conf"), "rtcsync # keep the kernel synchronized\n")
        self.write(self.conf, "confdir " + conf_d + "\n")
        self.assertTrue(c.chrony_rtcsync((self.conf,)))
        self.write(self.conf, "include " + conf_d + "/*.conf\n")
        self.assertTrue(c.chrony_rtcsync((self.conf,)))

    def test_without_rtcsync_or_with_it_commented_out(self):
        for text in ("pool 2.pool.example iburst\n", "# rtcsync\n", "! rtcsync\n", "rtcsync now\n", "rtcsyncx\n"):
            with self.subTest(text=text):
                self.write(self.conf, text)
                self.assertFalse(c.chrony_rtcsync((self.conf,)))
        self.assertFalse(c.chrony_rtcsync((os.path.join(self.tmp.name, "absent.conf"),)))

    def test_an_include_cycle_or_a_symlinked_file_is_bounded(self):
        self.write(self.conf, "include " + self.conf + "\nrtcsync\n")
        self.assertTrue(c.chrony_rtcsync((self.conf,)))
        link = os.path.join(self.tmp.name, "link.conf")
        os.symlink(self.conf, link)
        with self.assertRaises(c.ClockUnavailable):
            c.chrony_rtcsync((link,))

    def test_the_first_present_configuration_decides(self):
        other = os.path.join(self.tmp.name, "other.conf")
        self.write(other, "rtcsync\n")
        self.write(self.conf, "pool x\n")
        self.assertFalse(c.chrony_rtcsync((self.conf, other)))


class CollectorDaemon(unittest.TestCase):
    """HostCollector picks the active daemon on every sample and brackets the helper with it."""
    def setUp(self):
        self.helper = tempfile.NamedTemporaryFile()
        self.helper.write(b"fixture")
        self.helper.flush()
        os.chmod(self.helper.name, 0o700)
        self.addCleanup(self.helper.close)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.conf = os.path.join(self.tmp.name, "chrony.conf")
        with open(self.conf, "w") as handle:
            handle.write("rtcsync\n")

    def collector(self, **kw):
        return c.HostCollector(self.helper.name, hashlib.sha256(b"fixture").hexdigest(), BOOT,
                               chrony_configs=(self.conf,), **kw)

    def run_one(self, collector, m, before, after):
        raw = json.dumps(sample(m)).encode()
        with patch.object(c.Path, "read_text", return_value=BOOT), \
                patch.object(c.time, "monotonic_ns", side_effect=[m - 100, m + 100]):
            with patch.object(c, "bounded", side_effect=[show(before), raw, show(after)]) as bounded:
                value = collector.collect()
        self.assertEqual(bounded.call_args_list[0].args[0],
                         ["/usr/bin/systemctl", "show", *c.DAEMONS, "--property=Id,ActiveState,InvocationID"])
        return value

    def test_chrony_with_rtcsync_serves_and_records_its_samples(self):
        chrony = {"chrony.service": ("active", "2" * 32, "chrony.service")}
        collector = self.collector()
        self.assertFalse(self.run_one(collector, 1000, chrony, chrony).synchronized)
        self.assertTrue(self.run_one(collector, 2000, chrony, chrony).synchronized)
        unit, invocation, previous, data = collector.last
        self.assertEqual((unit, invocation, previous["m0"], data["m0"]), ("chrony.service", "2" * 32, 1000, 2000))

    def test_chrony_without_rtcsync_refuses(self):
        with open(self.conf, "w") as handle:
            handle.write("pool x\n")
        chrony = {"chrony.service": ("active", "2" * 32, "chrony.service")}
        collector = self.collector()
        with self.assertRaises(c.ClockUnavailable):
            self.run_one(collector, 1000, chrony, chrony)
        self.assertIsNone(collector.last)

    def test_a_daemon_switch_during_a_sample_refuses_and_resets(self):
        timesyncd = {c.TIMESYNCD: ("active", "1" * 32, c.TIMESYNCD)}
        chrony = {"chrony.service": ("active", "1" * 32, "chrony.service")}
        collector = self.collector()
        self.run_one(collector, 1000, timesyncd, timesyncd)
        with self.assertRaises(c.ClockUnavailable):
            self.run_one(collector, 2000, timesyncd, chrony)
        self.assertIsNone(collector.previous)
        self.assertIsNone(collector.last)

    def test_a_configured_service_must_be_the_active_one(self):
        collector = self.collector(service=c.TIMESYNCD)
        chrony = {"chrony.service": ("active", "2" * 32, "chrony.service")}
        with self.assertRaises(c.ClockUnavailable):
            self.run_one(collector, 1000, chrony, chrony)
        with self.assertRaises(c.ClockUnavailable):
            c.HostCollector(self.helper.name, "0" * 64, BOOT, service="ntp.service")


class DockerGet(unittest.TestCase):
    def test_the_request_line_is_the_given_path_on_the_local_socket_only(self):
        sent = []

        class Sock:
            def settimeout(self, t):
                pass
            def connect(self, path):
                sent.append(path)
            def send(self, data):
                sent.append(data)
                return len(data)
            def recv(self, n):
                return b"" if len(sent) > 3 else (sent.append(0) or b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n[]")
            def close(self):
                pass
        with patch("socket.socket", return_value=Sock()):
            self.assertEqual(c.docker_get("/networks?filters=%7B%7D", time.monotonic() + 1), b"[]")
        self.assertEqual(sent[0], "/var/run/docker.sock")
        self.assertEqual(sent[1], b"GET /networks?filters=%7B%7D HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        for path in ("relative", "/a b", "/a\r\nX: y", "/" + "a" * 2048):
            with self.subTest(path=path[:20]):
                sent.clear()
                # the fake would answer 200: only the path rule can refuse, and nothing is sent
                with patch("socket.socket", side_effect=lambda *a: Sock()):
                    with self.assertRaises(c.ClockUnavailable):
                        c.docker_get(path, time.monotonic() + 1)
                self.assertEqual(sent, [])


if __name__ == "__main__":
    unittest.main()
