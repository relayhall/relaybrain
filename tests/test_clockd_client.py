"""The API's clockd evidence client (D1 §3.1 (a)-(e) with (b) as amended by A1, §3.3): each acceptance condition
refuses on its own."""
import json
import os
import socket
import tempfile
import time
import unittest
from unittest.mock import patch

from relaybrain.foundation.postgres import clockd_client as cl
from relaybrain.foundation.postgres import clockd_protocol as p
from relaybrain.foundation.postgres.clock_collector import TTL_NS, ClockUnavailable
from relaybrain.foundation.postgres.clock_domain import ClockDomainRefused
from support import clockd_fixture as f


class ClientCase(unittest.TestCase):
    def setUp(self):
        self.server = f.FakeClockd()
        self.addCleanup(self.server.close)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.boot_file = os.path.join(self.tmp.name, "boot_id")
        with open(self.boot_file, "w") as handle:
            handle.write(f.BOOT + "\n")
        # This process's /proc/self as the client reads it: the host's domain (links equal, kernel-padded zeros).
        self.proc = f.make_proc(os.path.join(self.tmp.name, "self"))
        # The kernel's SO_PEERCRED reads this process's uid, 0 under CI; the client refuses a pinned uid 0, so the
        # uid read answers TEST_UID here (the real read: RealPeerCredential below).
        self.peer = patch.object(p, "peer_uid", return_value=f.TEST_UID)
        self.peer.start()
        self.addCleanup(self.peer.stop)
        self.calls = []

    def client(self, uid=f.TEST_UID, address=f.ADDRESS, receipt=None):
        return cl.ClockdEvidence(self.server.path, uid, f.BOOT, address, boot_id_file=self.boot_file,
                                 receipt=receipt or f.receipt_factory(calls=self.calls), proc_self=self.proc)

    def resolved(self, **kw):
        client = self.client(**kw)
        client.collect()
        return client

    def sample(self, client):
        return client.sample(f.CONTAINER, f.NETWORK, f.ADDRESS, f.STAMP, "association-connection")

    def refused(self, client):
        with self.assertRaises(ClockUnavailable) as caught:
            self.sample(client)
        return caught.exception

    def domain_refused(self, reason, build):
        with self.assertRaises(ClockDomainRefused) as caught:
            build()
        self.assertEqual(caught.exception.reason, reason)


class AcceptedPair(ClientCase):
    def test_a_sample_yields_the_host_and_the_primary_of_one_exchange(self):
        client = self.resolved()
        self.assertEqual(client.primary, (f.CONTAINER, f.NETWORK, f.ADDRESS))
        before = time.monotonic_ns()
        host, primary = self.sample(client)
        self.assertEqual(host.identity, f.BOOT + "|" + f.HOST_NS)
        self.assertEqual(primary.identity, f.CONTAINER + ":" + f.STAMP)
        self.assertTrue(host.synchronized and primary.synchronized)
        self.assertEqual(host.error_ns, 87000 * 1000 + 1000 + 10_000)
        self.assertEqual(host.drift_ppm, 500)
        self.assertLessEqual(primary.valid_until_ns, host.valid_until_ns)
        self.assertLess(primary.captured_ns, before)
        self.assertEqual(self.calls, ["association-connection"])
        ops = [r["op"] for r in self.server.requests]
        self.assertEqual(ops, ["resolve", "begin", "end"])
        self.assertEqual(self.server.requests[1], {"v": 1, "op": "begin", "container": f.CONTAINER})

    def test_without_a_previous_sample_the_host_is_not_synchronized(self):
        self.server.begin = lambda r: {**self.server.default_begin(r), "host": f.host_part(previous=False)}
        host, primary = self.sample(self.resolved())
        self.assertFalse(host.synchronized)
        self.assertFalse(primary.synchronized)

    def test_the_primary_is_resolved_once_per_process(self):
        client = self.resolved()
        self.server.resolve = lambda r: {**self.server.default_resolve(r), "container": "a" * 64}
        self.assertEqual(client.collect()[0], f.CONTAINER)
        self.assertEqual([r["op"] for r in self.server.requests], ["resolve"])

    def test_a_sample_for_another_identity_than_the_pinned_one_is_refused_before_any_connection(self):
        client = self.resolved()
        with self.assertRaises(ClockUnavailable):
            client.sample("a" * 64, f.NETWORK, f.ADDRESS, f.STAMP, None)
        self.assertEqual(self.server.connections, 1)


class ConditionA(ClientCase):
    def test_a_server_of_another_uid_is_refused_before_any_message(self):
        client = self.client(uid=f.TEST_UID + 1)
        with self.assertRaises(ClockUnavailable):
            client.collect()
        time.sleep(.05)
        self.assertEqual(self.server.requests, [])

    def test_a_sample_from_a_server_of_another_uid_is_refused(self):
        client = self.resolved()
        client.uid = f.TEST_UID + 1
        self.refused(client)
        self.assertEqual([r["op"] for r in self.server.requests], ["resolve"])

    def test_root_is_never_a_pinned_clockd_uid(self):
        for uid in (0, -1, 2**31, True):
            with self.subTest(uid=uid):
                with self.assertRaises(ClockUnavailable):
                    self.client(uid=uid)


class RealPeerCredential(unittest.TestCase):
    def test_the_uid_read_is_the_kernel_s_so_peercred(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.assertEqual(p.peer_uid(left), os.getuid())
        finally:
            left.close()
            right.close()


class ConditionB(ClientCase):
    def test_another_boot_id_is_refused(self):
        self.server.begin = lambda r: {**self.server.default_begin(r), "boot_id": "1" * 8 + f.BOOT[8:]}
        self.refused(self.resolved())
        self.assertEqual(self.calls, [])

    def test_clockd_must_report_its_own_and_the_peer_s_domain_as_the_host_s(self):
        for part, key, value in (("begin", "domain", "offset"), ("begin", "peer_domain", "offset"),
                                 ("begin", "domain", True), ("end", "domain", "offset"),
                                 ("end", "peer_domain", "offset")):
            with self.subTest(part=part, key=key, value=value):
                if part == "begin":
                    self.server.begin = lambda r, k=key, v=value: {**self.server.default_begin(r), k: v}
                    self.server.end = self.server.default_end
                else:
                    self.server.begin = self.server.default_begin
                    self.server.end = lambda r, k=key, v=value: {**self.server.default_end(r), k: v}
                self.refused(self.resolved())

    def test_a_clockd_refusal_of_this_peer_s_domain_is_a_named_refusal(self):
        self.server.begin = lambda r: {"v": 1, "ok": False, "reason": "peer_domain"}
        error = self.refused(self.resolved())
        self.assertIsInstance(error, p.ClockdRefused)
        self.assertEqual(error.reason, "peer_domain")

    def test_this_process_must_still_be_on_the_same_boot_on_every_sample(self):
        client = self.resolved()
        with open(self.boot_file, "w") as handle:
            handle.write("1" * 8 + f.BOOT[8:] + "\n")
        self.refused(client)


class OwnDomain(ClientCase):
    """A1-C1 rule 2 on the API's side: its own links equal, its offsets exactly zero, at start, before begin and after
    end of every sample. The namespace inode itself is not compared with clockd's."""
    def test_a_private_namespace_with_zero_offsets_is_the_host_s_domain(self):
        f.make_proc(self.proc, ns="time:[4026532725]")
        host, primary = self.sample(self.resolved())
        self.assertTrue(primary.synchronized)
        self.assertEqual(host.identity, f.BOOT + "|time:[4026532725]")

    def test_the_kernel_s_padded_zero_lines_are_accepted(self):
        f.make_proc(self.proc, offsets=b"monotonic           0         0\nboottime            0         0\n")
        self.assertTrue(self.sample(self.resolved())[1].synchronized)
        f.make_proc(self.proc, offsets=b"monotonic 0 0\nboottime 0 0\n")  # split on whitespace, never byte-compared
        self.assertTrue(self.sample(self.resolved())[1].synchronized)

    def test_a_non_zero_offset_refuses_at_start(self):
        for offsets in (f.offsets_bytes(monotonic=3600), f.offsets_bytes(monotonic=-3600),
                        f.offsets_bytes(monotonic=0, mono_ns=1)):
            with self.subTest(offsets=offsets):
                f.make_proc(self.proc, offsets=offsets)
                self.domain_refused("offsets_nonzero", self.client)

    def test_a_boottime_only_offset_refuses(self):
        f.make_proc(self.proc, offsets=f.offsets_bytes(boottime=3600))
        self.domain_refused("offsets_nonzero", self.client)
        f.make_proc(self.proc, offsets=f.offsets_bytes(boot_ns=5))
        self.domain_refused("offsets_nonzero", self.client)

    def test_the_trap_zero_offsets_for_children_but_another_own_namespace_refuses(self):
        # After unshare(CLONE_NEWTIME) the offsets file shows the for-children namespace: it can read zero while the
        # process's own clock is offset. Only the link equality catches it.
        f.make_proc(self.proc, ns="time:[4026532780]", children="time:[4026532782]")
        self.domain_refused("links_differ", self.client)

    def test_malformed_offsets_refuse(self):
        zero = f.offsets_bytes()
        for raw in (zero + b"realtime 0 0\n", zero.replace(b"0\nboot", b"0 0\nboot", 1), b"boottime 0 0\nmonotonic 0 0\n",
                    zero[:-1], b"", b"monotonic 0 0\n", b"\xff" + zero, zero * 10):
            with self.subTest(raw=raw[:40]):
                f.make_proc(self.proc, offsets=raw)
                with self.assertRaises(ClockDomainRefused) as caught:
                    self.client()
                self.assertIn(caught.exception.reason, ("offsets_malformed", "offsets_nonzero"))

    def test_no_time_namespace_refuses(self):
        os.unlink(os.path.join(self.proc, "ns", "time"))
        self.domain_refused("no_time_namespace", self.client)
        f.make_proc(self.proc)
        os.unlink(os.path.join(self.proc, "timens_offsets"))
        self.domain_refused("offsets_unreadable", self.client)

    def test_the_domain_is_re_read_before_every_sample(self):
        client = self.resolved()
        self.sample(client)
        f.make_proc(self.proc, offsets=f.offsets_bytes(monotonic=3600))
        before = len(self.server.requests)
        with self.assertRaises(ClockDomainRefused):
            self.sample(client)
        self.assertEqual(len(self.server.requests), before, "refused before any message")

    def test_the_domain_is_re_read_after_end(self):
        def receipt(connection):
            # between begin and end the process lands in another domain
            f.make_proc(self.proc, offsets=f.offsets_bytes(monotonic=3600))
            return f.receipt_factory()(connection)
        error = self.refused(self.resolved(receipt=receipt))
        self.assertIsInstance(error, ClockDomainRefused)
        self.assertEqual([r["op"] for r in self.server.requests], ["resolve", "begin", "end"])

    def test_a_namespace_other_than_the_one_it_started_in_refuses(self):
        client = self.resolved()
        f.make_proc(self.proc, ns="time:[4026532999]")  # zero offsets, but a setns moved the process
        self.refused(client)


class ConditionC(ClientCase):
    def test_an_inspection_captured_before_the_sample_began_is_refused(self):
        stale = f.inspection(captured_ns=time.monotonic_ns() - 1_000_000)
        self.server.begin = lambda r: {**self.server.default_begin(r), "inspection": stale}
        self.refused(self.resolved())
        self.assertEqual(self.calls, [])

    def test_an_end_inspection_captured_before_the_receipt_ended_is_refused(self):
        early = {}
        def begin(request):
            early["value"] = f.inspection()
            return {**self.server.default_begin(request), "inspection": early["value"]}
        self.server.begin = begin
        self.server.end = lambda r: {**self.server.default_end(r), "inspection": early["value"]}
        self.refused(self.resolved())

    def test_any_difference_between_the_two_inspections_is_refused(self):
        for key, value in (("pid", 4243), ("starttime", "123457"), ("started_at", "2026-10-26T10:00:01Z"),
                           ("time_ns", "time:[4026531835]"), ("networks", [[f.NETWORK, "172.31.250.11"]])):
            with self.subTest(field=key):
                self.server.end = lambda r, k=key, v=value: {**self.server.default_end(r),
                                                             "inspection": f.inspection(**{k: v})}
                error = self.refused(self.resolved())
                self.assertIsInstance(error.clock_host.identity, str)

    def test_an_inspection_of_another_container_or_network_is_refused(self):
        for changes in ({"id": "a" * 64}, {"networks": [["a" * 64, f.ADDRESS]]},
                        {"networks": [[f.NETWORK, f.ADDRESS], [f.NETWORK, f.ADDRESS]]}):
            with self.subTest(changes=changes):
                # both inspections carry the change, so they are equal and only this condition can refuse
                self.server.begin = lambda r, c=changes: {**self.server.default_begin(r),
                                                          "inspection": f.inspection(**c)}
                self.server.end = lambda r, c=changes: {**self.server.default_end(r),
                                                        "inspection": f.inspection(**c)}
                self.refused(self.resolved())


class ConditionD(ClientCase):
    def test_the_receipt_must_match_address_postmaster_and_port(self):
        for changes in ({"address": "172.31.250.11"}, {"postmaster": "2026-10-26 11:00:00+00"}, {"port": 5433}):
            with self.subTest(changes=changes):
                error = self.refused(self.resolved(receipt=f.receipt_factory(**changes)))
                self.assertTrue(error.clock_host.synchronized)


class ConditionE(ClientCase):
    def test_a_receipt_that_outlives_its_window_is_refused(self):
        error = self.refused(self.resolved(receipt=f.receipt_factory(delay=TTL_NS / 1e9 + .02)))
        self.assertTrue(error.clock_host.synchronized)

    def test_a_host_sample_that_expires_during_the_exchange_is_refused(self):
        def begin(request):
            now = time.monotonic_ns()
            data = f.helper_sample(now - TTL_NS + 30_000_000)
            before = f.helper_sample(now - TTL_NS - 20_000_000)
            return {**self.server.default_begin(request), "host": {**f.host_part(), "sample": data,
                                                                    "previous": before}}
        self.server.begin = begin
        self.refused(self.resolved(receipt=f.receipt_factory(delay=.05)))

    def test_a_late_end_answer_consumes_the_same_window(self):
        def end(request):
            time.sleep(TTL_NS / 1e9)
            return self.server.default_end(request)
        self.server.end = end
        self.refused(self.resolved())


class HostPart(ClientCase):
    def test_host_unavailable_carries_no_host(self):
        self.server.begin = lambda r: {**self.server.default_begin(r), "host": "host_unavailable"}
        error = self.refused(self.resolved())
        self.assertFalse(hasattr(error, "clock_host"))
        self.assertEqual(self.calls, [])

    def test_an_inspection_failure_after_a_valid_host_carries_the_host(self):
        self.server.begin = lambda r: {**self.server.default_begin(r), "inspection": "inspection_failed"}
        error = self.refused(self.resolved())
        self.assertIsInstance(error, cl.PrimaryUnavailable)
        self.assertTrue(error.clock_host.synchronized)

    def test_an_unknown_daemon_or_a_malformed_sample_is_refused(self):
        bad = (("daemon", "ntp.service"), ("invocation", "E" * 32), ("sample", {**f.host_part()["sample"], "modes": 1}),
               ("sample", {**f.host_part()["sample"], "status": 0x40}), ("previous", {"version": 1}))
        for key, value in bad:
            with self.subTest(field=key):
                self.server.begin = lambda r, k=key, v=value: {**self.server.default_begin(r),
                                                               "host": {**f.host_part(), k: v}}
                self.refused(self.resolved())

    def test_a_sample_from_this_domain_s_future_is_refused(self):
        def begin(request):
            part = f.host_part()
            part["sample"] = f.helper_sample(time.monotonic_ns() + 50_000_000)
            return {**self.server.default_begin(request), "host": part}
        self.server.begin = begin
        self.refused(self.resolved())

    def test_an_inconsistent_previous_sample_is_refused(self):
        def begin(request):
            part = f.host_part()
            part["previous"]["real_ns"] += 10_000_000
            return {**self.server.default_begin(request), "host": part}
        self.server.begin = begin
        self.refused(self.resolved())


class Framing(ClientCase):
    def test_malformed_answers_are_refused(self):
        # Each answer is built when the request arrives (fresh captures), so only its malformation can refuse it;
        # the unmodified form is the control.
        def line(request, **changes):
            return (json.dumps({**self.server.default_begin(request), **changes}) + "\n").encode()
        variants = {
            "control": line,
            "empty": lambda r: b"", "empty object": lambda r: b"{}\n", "not json": lambda r: b"not json\n",
            "duplicate key": lambda r: line(r).replace(b'"v": 1', b'"v": 1, "v": 1', 1),
            "trailing message": lambda r: line(r) + b'{"v":1}\n', "oversized": lambda r: b"x" * (p.MAX_MESSAGE + 10),
            "extra key": lambda r: line(r, extra=1),
            "free-text refusal": lambda r: (json.dumps({"v": 1, "ok": False, "reason": "free text"}) + "\n").encode(),
            "wrong op": lambda r: line(r, op="end"), "version 2": lambda r: line(r, v=2)}
        for name, answer in variants.items():
            with self.subTest(variant=name):
                self.server.begin = answer
                if name == "control":
                    self.assertTrue(self.sample(self.resolved())[1].synchronized)
                else:
                    self.refused(self.resolved())

    def test_a_connection_closed_after_begin_is_refused(self):
        self.server.end = lambda r: None
        self.refused(self.resolved())

    def test_no_server_is_unavailable(self):
        client = self.client()
        self.server.close()
        with self.assertRaises(ClockUnavailable):
            client.collect()


class Resolve(ClientCase):
    def test_identity_verdicts_end_the_warm_up(self):
        for reason in ("several_matches", "outside_network", "account_refused"):
            with self.subTest(reason=reason):
                self.server.resolve = lambda r, x=reason: {"v": 1, "ok": False, "reason": x}
                with self.assertRaises(cl.PrimaryIdentityRefused) as caught:
                    self.client().collect()
                self.assertEqual(caught.exception.reason, reason)

    def test_not_yet_reasons_are_transient(self):
        for reason in ("no_match", "docker_unavailable", "network_unresolved", "busy"):
            with self.subTest(reason=reason):
                self.server.resolve = lambda r, x=reason: {"v": 1, "ok": False, "reason": x}
                with self.assertRaises(p.ClockdRefused) as caught:
                    self.client().collect()
                self.assertNotIsInstance(caught.exception, cl.PrimaryIdentityRefused)

    def test_an_unknown_refusal_reason_is_a_protocol_error_never_a_named_refusal(self):
        for message in ({"v": 1, "ok": False, "reason": "several matches"},
                        {"v": 1, "ok": False, "reason": "no_match", "detail": "x"}):
            with self.subTest(message=message):
                self.server.resolve = lambda r, m=message: m
                with self.assertRaises(ClockUnavailable) as caught:
                    self.client().collect()
                self.assertNotIsInstance(caught.exception, p.ClockdRefused)

    def test_a_resolved_address_other_than_the_configured_hostaddr_is_a_verdict(self):
        with self.assertRaises(cl.PrimaryIdentityRefused) as caught:
            self.client(address="172.31.250.11").collect()
        self.assertEqual(caught.exception.reason, "address")

    def test_a_malformed_resolve_is_refused(self):
        for changes in ({"container": "C" * 64}, {"network": "x"}, {"address": "a b"}, {"extra": 1}):
            with self.subTest(changes=changes):
                self.server.resolve = lambda r, c=changes: {**self.server.default_resolve(r), **c}
                with self.assertRaises(ClockUnavailable):
                    self.client().collect()


if __name__ == "__main__":
    unittest.main()
