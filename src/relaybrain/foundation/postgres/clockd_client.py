"""The API's clock evidence client for the Solo-Compose profile (D1 §3.1, §3.3): host and primary evidence from
relaybrain-clockd over its read-only Unix socket, instead of HostCollector plus local_primary in this process.

Identity is taken once per process (`collect`, the warm-up): clockd resolves the one running PostgreSQL container
that carries the installer's compose labels on the installer's network, and this process pins its container id,
network id and address (the receipt's postmaster start is pinned by the entrypoint as before). A re-created or
restarted container fails those pins; the process exits 4 and the restarted process takes the new identity.

Each primary sample (`sample`) is the begin/end exchange on one new connection, and the pair is accepted only if:
  (a) the server's SO_PEERCRED uid equals the pinned clockd uid;
  (b) clockd's boot id equals this process's own, and each end proves its own clock domain is the host's (its
      ns/time link equals its time_for_children link and its timens_offsets parse to exactly `monotonic 0 0` and
      `boottime 0 0`; clock_domain.py): this process at start, before begin and after end of every sample; clockd on
      every begin and end, for itself and for the connecting process (D1 amendment A1). Namespace inodes are not
      compared across the two ends: a private time namespace with zero offsets has the host's clocks;
  (c) this process's monotonic time before sending begin <= begin's inspection capture, the inspection captured at
      end is not earlier than the end of the SQL receipt, and both inspections are equal;
  (d) the receipt's address, postmaster and port match, as in local_primary;
  (e) everything completes before min(host valid_until, receipt captured + 250 ms) in this process's monotonic clock.
No grace is added: socket latency consumes the same window. A refused, closed, late or malformed answer raises, which
invalidates the monitor at once (the supervisor's primary loop). The host observation is recomputed here from the raw
helper samples clockd serves (the newest and the one before it), with the collector's own rules (observation()).
"""
import os
import re
import socket
import time
from pathlib import Path
from .clock_collector import (DAEMONS, TTL_NS, ClockUnavailable, check_sample, observation, primary_sql_receipt,
                              require)
from .clock_domain import read_domain
from .clock_monitor import Observation
from . import clockd_protocol as p

BOOT_ID_FILE = "/proc/sys/kernel/random/boot_id"
RESOLVE_SECONDS = 2.0
# Refusals that are a verdict about the primary's identity, not a "not yet": the warm-up ends at once (exit 3).
IDENTITY_VERDICTS = frozenset(("several_matches", "outside_network", "account_refused"))


class PrimaryIdentityRefused(RuntimeError):
    """clockd's resolve named a verdict (several labelled containers, one outside the network, an account refusal)
    or resolved an address other than the configured database.hostaddr. Never retried. `reason` is clockd's code,
    or "address"."""
    def __init__(self, reason):
        super().__init__("primary identity refused: " + reason)
        self.reason = reason


class PrimaryUnavailable(ClockUnavailable):
    """clockd could not inspect the pinned container (gone, re-created, stopped)."""


class ClockdEvidence:
    """One per API process. Pins this process's clock domain at construction, the primary at `collect`."""
    def __init__(self, socket_path, clockd_uid, boot_id, address, *, boot_id_file=BOOT_ID_FILE,
                 receipt=primary_sql_receipt, proc_self="/proc/self"):
        require(type(socket_path) is str and os.path.isabs(socket_path) and "\0" not in socket_path)
        require(type(clockd_uid) is int and 0 < clockd_uid < 2**31)
        require(type(boot_id) is str and p.BOOT.fullmatch(boot_id) is not None)
        require(type(address) is str and p.ADDRESS.fullmatch(address) is not None)
        self.socket_path = socket_path
        self.uid = clockd_uid
        self.boot = boot_id
        self.boot_id_file = boot_id_file
        self.address = address
        self.receipt = receipt
        self.proc_self = proc_self
        # The start check: this process's own domain is the host's (links equal, offsets zero), else it refuses.
        self.namespace, _ = read_domain(proc_self)
        self.identity = self.boot + "|" + self.namespace
        self.primary = None

    def reset(self):
        """Nothing to reset: every sample carries its own host baseline (clockd's previous sample)."""

    def _domain(self):
        """This process's own domain, re-read: still the host's, still the namespace it started in, same boot."""
        own, _ = read_domain(self.proc_self)
        require(own == self.namespace)
        require(Path(self.boot_id_file).read_text().strip() == self.boot)

    def _connect(self, deadline):
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(max(.001, deadline - time.monotonic()))
            connection.connect(self.socket_path)
            # (a) the server is clockd: its uid, read by the kernel, never claimed by the peer.
            require(p.peer_uid(connection) == self.uid)
        except OSError:
            connection.close()
            raise ClockUnavailable("clockd socket") from None
        except BaseException:
            connection.close()
            raise
        return connection

    def collect(self):
        """The warm-up: resolve the primary once per process and pin it. Later calls return the pin unchanged."""
        if self.primary is not None:
            return self.primary
        self._domain()
        deadline = time.monotonic() + RESOLVE_SECONDS
        connection = self._connect(deadline)
        try:
            buffer = bytearray()
            p.send(connection, {"v": p.VERSION, "op": "resolve"}, deadline)
            try:
                message = p.answer(p.receive(connection, deadline, buffer), "resolve")
            except p.ClockdRefused as refused:
                if refused.reason in IDENTITY_VERDICTS:
                    raise PrimaryIdentityRefused(refused.reason) from None
                raise
            require(not buffer)
        finally:
            connection.close()
        require(set(message) == {"v", "ok", "op", "container", "network", "address"})
        container, network, address = message["container"], message["network"], message["address"]
        require(type(container) is str and p.HEX64.fullmatch(container) is not None)
        require(type(network) is str and p.HEX64.fullmatch(network) is not None)
        require(type(address) is str and p.ADDRESS.fullmatch(address) is not None)
        if address != self.address:
            raise PrimaryIdentityRefused("address")
        self.primary = (container, network, address)
        return self.primary

    def _host(self, part, now):
        if type(part) is str:
            require(part in p.PART_REASONS)
            raise ClockUnavailable("clockd host part: " + part)
        require(type(part) is dict and set(part) == {"daemon", "invocation", "previous", "sample"})
        require(part["daemon"] in DAEMONS)
        require(type(part["invocation"]) is str and p.HEX32.fullmatch(part["invocation"]) is not None)
        data = check_sample(part["sample"])
        previous = None if part["previous"] is None else check_sample(part["previous"])
        # The sample was captured in this clock domain ((b) holds), so it is in this process's past.
        require(data["m1"] <= now)
        value = observation(data, self.identity, previous)
        require(now < value.valid_until_ns)
        return value

    def sample(self, container_id, network_id, address, postmaster, connection):
        """One begin/end exchange around primary_sql_receipt: (host observation, primary observation)."""
        require(self.primary == (container_id, network_id, address))
        self._domain()
        deadline = time.monotonic() + TTL_NS / 1e9
        channel = self._connect(deadline)
        try:
            buffer = bytearray()
            sent = time.monotonic_ns()
            p.send(channel, {"v": p.VERSION, "op": "begin", "container": container_id}, deadline)
            begin = p.answer(p.receive(channel, deadline, buffer), "begin")
            require(not buffer)
            require(set(begin) == {"v", "ok", "op", "boot_id", "domain", "peer_domain", "host", "inspection"})
            # (b) same kernel boot, and clockd proved its own domain and this connection's peer domain are the host's,
            # so its monotonic captures are values of this process's clock.
            require(begin["boot_id"] == self.boot)
            require(begin["domain"] == "host" and begin["peer_domain"] == "host")
            now = time.monotonic_ns()
            host = self._host(begin["host"], now)
        except BaseException:
            channel.close()
            raise
        try:
            if type(begin["inspection"]) is str:
                require(begin["inspection"] in p.PART_REASONS)
                raise PrimaryUnavailable("clockd inspection: " + begin["inspection"])
            first = p.check_inspection(begin["inspection"])
            # (c) a fresh inspection, captured after this sample began.
            require(sent <= first["captured_ns"] <= now)
            require(first["id"] == container_id)
            require([pair for pair in first["networks"] if pair == [network_id, address]] == [[network_id, address]])
            receipt = self.receipt(connection)
            # (d)
            require(receipt.address == address and receipt.postmaster == postmaster and receipt.port == 5432)
            after = time.monotonic_ns()
            p.send(channel, {"v": p.VERSION, "op": "end"}, deadline)
            end = p.answer(p.receive(channel, deadline, buffer), "end")
            require(not buffer)
            require(set(end) == {"v", "ok", "op", "domain", "peer_domain", "inspection"})
            require(end["domain"] == "host" and end["peer_domain"] == "host")
            if type(end["inspection"]) is str:
                require(end["inspection"] in p.PART_REASONS)
                raise PrimaryUnavailable("clockd inspection: " + end["inspection"])
            second = p.check_inspection(end["inspection"])
            # (c) the second inspection brackets the SQL receipt and equals the first.
            require(after <= second["captured_ns"] <= time.monotonic_ns())
            require(p.identity_of(second) == p.identity_of(first))
            # (b) after end: this process is still in the host's domain (a setns during the exchange refuses).
            self._domain()
            done = time.monotonic_ns()
            expiry = min(host.valid_until_ns, receipt.captured_ns + TTL_NS)
            # (e)
            require(done < expiry)
        except BaseException as error:
            # Host evidence was valid; only the primary failed. The supervisor's watchdog then counts the host as
            # present, so a primary that stays unavailable ends the process (exit 4) and the restart re-resolves it.
            try:
                error.clock_host = host
            except Exception:
                pass
            raise
        finally:
            channel.close()
        primary = Observation(container_id + ":" + postmaster, host.captured_ns, expiry, host.error_ns,
                              host.drift_ppm, host.synchronized)
        return host, primary
