"""One relaybrain-pg-source PROCESS for the association drill (tests/test_association_recovery_live.py).

    python tests/support/assoc_source_harness.py <drill.json> <command-dir>

It runs the real entrypoint, `runtime_pg_service.main`: the real Service (real psycopg pools, the real
AssociationLink over the real association connection, the real ClockSupervisor and its watchdog, the real
Readiness), the real uvicorn server and /healthz, and the real exit code. Three inputs are replaced, each because
the drill host cannot supply the production one, and none of them is under test:

* `load_api_config`: the drill passes an ApiConfig built from <drill.json> (a 0600 file in a 0700 directory the
  test owns). In "prod" mode the service logins' conninfo is the production builder's own
  (deployment_config.conninfo: TLS verify-full against the drill CA, gssencmode disable, connect_timeout 3); the
  server is reached through its published loopback port, so database.hostaddr is a loopback address while
  clock.primary.address is the server's own address, which load_api_config would require to be equal.
* the host clock collector: a synthetic collector with HostCollector's identity (boot id | time namespace) and
  its Observation type; its first sample is unsynchronized, like the real warm-up sample. The lane host runs no
  systemd-timesyncd, and host-clock evidence is not what F-PROD-5 is about. With "clock_failures": n in the drill
  file its first n samples FAIL the way a real one fails under load (K1 review of 461edf7a, B1): the real
  `clock_collector.bounded` caller runs a command that outlasts the sample's 250 ms TTL deadline, so the real
  ClockUnavailable comes from the real code path; each failure is one `clock_sample_failed` status line.
* `clock_collector.inspect_local` (the Docker socket read inside local_primary): it answers the REAL `docker
  inspect` document of the drill's PostgreSQL container when the test recorded one, else a document with the
  same key paths; in both, State.Pid is THIS process, because the lane's rootless container runs under a
  subordinate uid whose /proc entries the drill may not read (production runs PostgreSQL under the service uid,
  D9). Everything else in local_primary runs as is, including the SQL receipt on the association connection.

Fault commands arrive as files in <command-dir> (the test writes them; nothing is read from stdin):
`stall-statement` (the next sample runs a long statement inside its own transaction block, for
pg_cancel_backend), `abort-open` (the next sample runs a long statement OUTSIDE a transaction block, so a cancel
leaves the session in an aborted transaction: the state the cancelled COMMIT left on PROD), `hold` (the next
sample opens a transaction and stalls until `release`, so the server ends the session after
idle_in_transaction_session_timeout), `cancel-begin` and `cancel-commit` (the next sample's BEGIN, or its
COMMIT, is answered by a real server QueryCanceled: tests/support/psycopg_fake.replace_next_command sends
`SELECT pg_cancel_backend(pg_backend_pid())` in its place, so the server cancels the very command psycopg believes
is BEGIN or COMMIT; a cancel that lands on BEGIN leaves psycopg's nesting counter at 1, one that lands on COMMIT
leaves the session aborted, the PROD state). Status lines go to stdout as JSON, with the TCP options the kernel
holds on the association socket (`liveness`, read once per backend); the service's own lines go to stderr.
"""
import functools
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path


def emit(**fields):
    sys.stdout.write(json.dumps(fields, sort_keys=True) + "\n")
    sys.stdout.flush()


def main(argv):
    drill_file, command_dir = argv[1], Path(argv[2])
    drill = json.loads(Path(drill_file).read_text("utf-8"))
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from relaybrain import runtime_pg_service as svc
    from relaybrain.foundation.postgres import clock_collector
    from relaybrain.foundation.postgres.access_release import ClockBounds
    from relaybrain.foundation.postgres.clock_monitor import Observation
    from relaybrain.foundation.postgres.deployment_config import ApiConfig, Database, conninfo
    from relaybrain.foundation.postgres.protocols import Deployment
    from relaybrain.foundation.postgres.runtime_config import Resources

    d = drill["database"]
    database = Database(d["host"], d["hostaddr"], d["port"], d["dbname"], d["sslrootcert_file"] or "/nonexistent", 3)

    class DrillConfig(ApiConfig):
        @property
        def native_conninfo(self):
            if drill["mode"] == "prod":
                return conninfo(self.database, self.native_user, self.native_password, "relaybrain-pg-source")
            return drill["ci_native_conninfo"]

        @property
        def channel_conninfo(self):
            if drill["mode"] == "prod":
                return conninfo(self.database, self.channel_user, self.channel_password, "relaybrain-pg-channel")
            return drill["ci_channel_conninfo"]

    dep = drill["deployment"]
    config = DrillConfig(
        Deployment(dep["id"], dep["issuer"], dep["audience"]), dep["chain"], database,
        drill["native_user"], drill["native_password"], drill["channel_user"], drill["channel_password"],
        drill["channel_secret"], {"drill": Ed25519PrivateKey.generate().public_key()}, drill["cas"],
        ("relaybrain:note",), Resources().validate(), ClockBounds(2000000000, 2000000000, 500, 1000000, 500000000),
        "/nonexistent/clock-probe", "0" * 64, drill["container_id"], drill["network_id"], drill["address"], None,
        "127.0.0.1", drill["server_port"], 5, float(drill.get("ready_wait", 3)))

    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    namespace = os.readlink("/proc/self/ns/time")
    clock_failures = int(drill.get("clock_failures") or 0)
    slow_command = [sys.executable, "-I", "-c", "import time; time.sleep(5)"]

    class SyntheticHost:
        """HostCollector's identity and Observation; synchronized from the second sample, like the real one."""
        def __init__(self, helper, digest, boot_id):
            self.identity = boot_id + "|" + namespace
            self.samples = 0
            self.failed = 0

        def collect(self):
            if self.failed < clock_failures:
                self.failed += 1
                emit(clock_sample_failed=self.failed)
                # HostCollector.collect's own deadline and caller: a command still running at the 250 ms TTL
                clock_collector.bounded(slow_command, time.monotonic() + clock_collector.TTL_NS / 1e9)
                raise AssertionError("bounded() returned before its deadline")  # never: the command sleeps 5 s
            self.samples += 1
            now = time.monotonic_ns()
            return Observation(self.identity, now, now + clock_collector.TTL_NS, 87000000, 100, self.samples > 1)

        def reset(self):
            self.samples = 0

    document = drill["inspect"]
    document["State"]["Pid"] = os.getpid()
    body = json.dumps(document).encode("utf-8")

    def inspect_local(container_id, deadline):
        clock_collector.require(container_id == drill["container_id"] and time.monotonic() < deadline)
        return body
    clock_collector.inspect_local = inspect_local

    from psycopg_fake import replace_next_command

    pending = []
    released = threading.Event()

    def watch_commands():
        seen = set()
        while True:
            for path in sorted(command_dir.glob("*.cmd")):
                if path.name in seen:
                    continue
                seen.add(path.name)
                command = path.read_text("utf-8").strip()
                if command == "release":
                    released.set()
                else:
                    released.clear()
                    pending.append(command)
            time.sleep(.02)
    threading.Thread(target=watch_commands, name="drill-commands", daemon=True).start()

    def drill_associate(container, network, address, postmaster, connection, host):
        if pending:
            command = pending.pop(0)
            backend = connection.info.backend_pid
            emit(fault=command, backend=backend)
            if command == "stall-statement":
                with connection.transaction():
                    connection.execute("SELECT pg_sleep(30)")
            elif command == "abort-open":
                connection.execute("SELECT pg_sleep(30)")
            elif command in ("cancel-begin", "cancel-commit"):
                replace_next_command(connection, command.split("-")[1].upper())
            elif command == "hold":
                connection.execute("SELECT 1")
                emit(fault="hold-open", backend=backend, status=connection.info.transaction_status.name)
                released.wait(300)
                emit(fault="hold-released", backend=backend)
        return clock_collector.local_primary(container, network, address, postmaster, connection, host)

    services = []
    options = {"collector_factory": SyntheticHost, "associate": drill_associate, "boot_id_file": "/proc/sys/kernel/random/boot_id"}
    recovery = hasattr(svc, "EXIT_EVIDENCE_LOST")  # False on a base without the F-PROD-5 repair (the red run)
    if recovery and drill.get("timing"):
        options["supervision"] = {"evidence_deadline": drill["timing"]["evidence_deadline"]}
    if drill.get("checkpoint_window") is not None and hasattr(svc, "startup_window"):  # D1 amendment A2
        options["checkpoint_window"] = drill["checkpoint_window"]

    real_service = svc.Service

    def factory(cfg):
        service = real_service(cfg, **options)
        services.append(service)
        return service

    def liveness(connection):
        # The options the kernel holds on the association's socket (a dup of its descriptor; libpq set them).
        try:
            probe = socket.socket(fileno=os.dup(connection.pgconn.socket))
        except Exception:
            return None
        try:
            return {"keepalive": probe.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) != 0,
                    "idle": probe.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE),
                    "interval": probe.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL),
                    "count": probe.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT),
                    "user_timeout_ms": probe.getsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT)}
        except OSError:
            return None
        finally:
            probe.close()

    def status():
        seen = {}
        while True:
            time.sleep(.25)
            if not services:
                continue
            service = services[0]
            supervisor, link = service.supervisor, getattr(service, "link", None)
            if supervisor is None:
                continue
            snap = supervisor.snapshot()
            if link is not None:
                backend = link.backend
            else:  # the base without the repair: its one association connection
                try:
                    backend = service.association_connection.info.backend_pid
                except Exception:
                    backend = None
            connection = link.connection if link is not None else service.association_connection
            if backend is not None and backend not in seen and connection is not None:
                seen[backend] = liveness(connection)
            emit(t=round(time.time(), 3), publications=snap["publications"], monitor=bool(service.monitor and service.monitor()),
                 fatal=snap.get("fatal"), backend=backend, liveness=seen.get(backend),
                 counts=getattr(link, "counts", None), recovery=recovery)
    threading.Thread(target=status, name="drill-status", daemon=True).start()

    svc.load_api_config = lambda path: config
    svc.Service = factory
    emit(pid=os.getpid(), recovery=recovery)
    svc.main(["--config", "/nonexistent/drill-api.json"])


if __name__ == "__main__":
    main(sys.argv)
