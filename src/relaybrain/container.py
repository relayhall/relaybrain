"""relaybrain-container: the entrypoint wrapper of the Solo-Compose images (D1 §3.6, slice D1-b).

    relaybrain-container [--livez-port N] [--boot-wait-config <api config>] -- <program> [args...]

It runs as PID 1 of a RelayBrain container and does what systemd does for the host units, nothing more:

* Exit codes. The program's exit decides the container's (`decide`). Exit 4 (clock evidence lost), 5 (not ready
  within ready_wait), 2, any other non-zero code and a death by signal end the wrapper with that code (a signal as
  128 + its number), so compose's `restart: on-failure` restarts the container, as `Restart=on-failure` does.
  Exit 3 (a refused configuration or a verdict, e.g. an expired checkpoint after a long outage) does NOT end the
  wrapper: it stays PID 1, `/livez` answers `needs-operator` (the compose healthcheck turns unhealthy) and nothing
  restarts, as `RestartPreventExitStatus=3` does. The operator act is `docker compose restart <service>`.
  Exit 0 without a stop request ends the wrapper with 0 (not restarted, as `Restart=on-failure`).
* A stop. SIGTERM, SIGINT and SIGQUIT are forwarded to the program and mark the container as stopping; the program's
  exit then ends the wrapper with the program's code, or with 128 + the signal when the program exited 0. A stop is
  never parked. Exiting non-zero on a stop is what lets Docker restart an `on-failure` container after a host
  restart: the daemon stops its containers when the host shuts down without marking them manually stopped, and on
  its next start it applies the restart policy to the recorded exit code, so a container that exited 0 would stay
  down (the reboot drill, scripts/reboot_drill.py, checks this on a rootful host). `docker compose stop` marks the
  container manually stopped, so it is not restarted whatever the code. SIGHUP, SIGUSR1 and SIGUSR2 are forwarded
  only. A stop while parked or during the boot wait ends the wrapper at once with 128 + the signal.
* PID 1. Every child that ends is reaped, the program and any orphan re-parented to PID 1. The forwarded signals and
  SIGCHLD are blocked in the wrapper and taken synchronously (sigtimedwait); the program starts with an empty signal
  mask and default dispositions.
* `/livez`, on 127.0.0.1 only, inside the container (never on a network the gateway reaches). GET /livez answers 200
  `{"live":true,"state":<boot_wait|running|stopping>}` while the wrapper's loop is alive, and 503
  `{"live":false,"state":"needs-operator"}` when the program exited 3, or `{"live":false,"state":"stalled"}` when the
  loop has not run for LOOP_STALL seconds. It reveals nothing else: no exit reason, no configuration, no version.
  Every other path or method answers 404 with an empty body.
* The boot wait (`--boot-wait-config`, the API image only): before the program starts, the wrapper waits until
  relaybrain-clockd answers a synchronized host observation, so a host reboot does not start the API before the
  host clock is disciplined (`boot_wait`). It reads only `clock.clockd.socket`, `clock.clockd.uid` and
  `database.hostaddr` from the API's configuration; a configuration without a clockd block, or one it cannot read,
  skips the wait and starts the program, which then refuses the configuration itself (exit 3, parked). The wait is a
  scheduling gate, never evidence: the API takes its own evidence with every check of D1 §3.1.

Exit codes of the wrapper itself: 2 for a refused command line or a /livez port it cannot bind (restarted, visible
as a loop), otherwise as above.
"""
import argparse
import json
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EXIT_REFUSED = 3          # the program's verdict exit: parked, never restarted
EXIT_USAGE = 2
LIVEZ_HOST = "127.0.0.1"  # never configurable: /livez is a loopback listener inside the container
LIVEZ_PORT = 8766
TICK = 1.0                # seconds the loop waits for a signal before it runs again (the heartbeat)
LOOP_STALL = 10.0         # /livez answers stalled when the loop has not run for this long
BOOT_POLL = 1.0           # seconds between two boot-wait checks
BOOT_REMIND = 60.0        # one more boot-wait line every this many seconds
STOPPING = (signal.SIGTERM, signal.SIGINT, signal.SIGQUIT)
FORWARDED = STOPPING + (signal.SIGHUP, signal.SIGUSR1, signal.SIGUSR2)
WAITED = frozenset(FORWARDED + (signal.SIGCHLD,))
# Dispositions the program gets back as defaults: every signal a program can name (signal.valid_signals(), which leaves
# out the C library's own internal signals), not only those the wrapper handles. An ignored disposition survives
# fork and exec, so a SIG_IGN inherited from whatever started the container (or set by the wrapper's Python: SIGPIPE,
# SIGXFSZ) would otherwise reach the program. SIGKILL and SIGSTOP cannot be caught or ignored.
DEFAULTED = frozenset(signal.valid_signals()) - {signal.SIGKILL, signal.SIGSTOP}
STATES_LIVE = frozenset(("boot_wait", "running", "stopping"))
# Boot-wait answers that end the wait without synchronization: the program's own start meets the same verdict
# (an identity verdict of clockd's resolve, a clockd block the API client refuses, this process's clock domain).
VERDICTS = frozenset(("identity", "configuration", "own_domain"))


def log(line):
    """One complete stderr line (docker logs); type names and codes only, never a message, a value or a secret."""
    try:
        sys.stderr.write("relaybrain-container: " + line + "\n")
        sys.stderr.flush()
    except Exception:
        pass


def decide(status, stop_signal):
    """The wrapper's answer to the program's waitpid status: ("park", None) or ("exit", code).

    stop_signal is None, or the signal of the stop request that came first."""
    if os.WIFSIGNALED(status):
        code = 128 + os.WTERMSIG(status)
    elif os.WIFEXITED(status):
        code = os.WEXITSTATUS(status)
    else:
        raise ValueError("not a final status")
    if stop_signal is not None:
        return ("exit", code if code != 0 else 128 + stop_signal)
    if code == EXIT_REFUSED:
        return ("park", None)
    return ("exit", code)


class Liveness:
    """The wrapper's state as /livez reports it. The loop beats; the HTTP thread reads."""
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.lock = threading.Lock()
        self.state = "running"
        self.beat = clock()

    def set(self, state):
        with self.lock:
            self.state = state
            self.beat = self.clock()

    def heartbeat(self):
        with self.lock:
            self.beat = self.clock()

    def answer(self):
        """(HTTP status, body bytes)."""
        with self.lock:
            state, age = self.state, self.clock() - self.beat
        if state == "needs-operator":
            return 503, b'{"live":false,"state":"needs-operator"}'
        if age > LOOP_STALL or state not in STATES_LIVE:
            return 503, b'{"live":false,"state":"stalled"}'
        return 200, ('{"live":true,"state":"%s"}' % state).encode("ascii")


def livez_server(liveness, port):
    """A ThreadingHTTPServer on 127.0.0.1:port answering GET /livez only. Bound here, served by the caller's thread."""
    class Handler(BaseHTTPRequestHandler):
        server_version = "relaybrain"
        sys_version = ""

        def _reply(self, status, body):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            if self.path != "/livez":
                return self._reply(404, b"")
            status, body = liveness.answer()
            return self._reply(status, body)

        def _other(self):
            return self._reply(404, b"")

        do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _other

        def log_message(self, *args):
            pass  # no access log: nothing a probe sends is written anywhere

    server = ThreadingHTTPServer((LIVEZ_HOST, port), Handler)
    server.daemon_threads = True
    return server


# ---------------------------------------------------------------------------------------------------- boot wait
def boot_wait_target(path):
    """(socket, uid, hostaddr) from the API's configuration, or None to skip the wait (no clockd block, or a file the
    wrapper cannot read or parse: the program then refuses it itself)."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(1 << 20)
        config = json.loads(raw)
        clockd = config["clock"]["clockd"]
        socket_path, uid, hostaddr = clockd["socket"], clockd["uid"], config["database"]["hostaddr"]
    except Exception:
        return None
    if type(socket_path) is not str or type(uid) is not int or type(hostaddr) is not str:
        return None
    return socket_path, uid, hostaddr


def clockd_answer(socket_path, uid, hostaddr, *, boot_id_file="/proc/sys/kernel/random/boot_id", proc_self="/proc/self",
                  evidence_factory=None):
    """One boot-wait check: "synchronized" when relaybrain-clockd resolves the primary and answers a begin whose host
    observation is synchronized (recomputed with the API client's own rules, ClockdEvidence._host), "identity" when
    the resolve is an identity verdict (the program will refuse it, so the wait ends), else a short reason why not
    yet. The exchange stops after begin (the client closes; clockd needs no end)."""
    from .foundation.postgres import clockd_protocol as p
    from .foundation.postgres.clock_collector import TTL_NS, ClockUnavailable
    from .foundation.postgres.clockd_client import ClockdEvidence, PrimaryIdentityRefused
    from .foundation.postgres.clock_domain import ClockDomainRefused
    make = evidence_factory or ClockdEvidence
    try:
        with open(boot_id_file) as handle:
            boot = handle.read().strip()
        evidence = make(socket_path, uid, boot, hostaddr, boot_id_file=boot_id_file, proc_self=proc_self)
    except ClockDomainRefused:
        return "own_domain"
    except Exception:
        return "configuration"
    try:
        evidence.collect()
    except PrimaryIdentityRefused:
        return "identity"
    except p.ClockdRefused as refused:
        return refused.reason
    except ClockUnavailable:
        return "clockd_socket"
    except Exception:
        return "error"
    deadline = time.monotonic() + TTL_NS / 1e9
    try:
        channel = evidence._connect(deadline)
    except Exception:
        return "clockd_socket"
    try:
        buffer = bytearray()
        p.send(channel, {"v": p.VERSION, "op": "begin", "container": evidence.primary[0]}, deadline)
        begin = p.answer(p.receive(channel, deadline, buffer), "begin")
        if set(begin) != {"v", "ok", "op", "boot_id", "domain", "peer_domain", "host", "inspection"}:
            return "malformed"
        if begin["boot_id"] != boot or begin["domain"] != "host" or begin["peer_domain"] != "host":
            return "domain"
        if type(begin["inspection"]) is not dict:
            return "inspection"
        if type(begin["host"]) is str:
            return begin["host"] if begin["host"] in p.PART_REASONS else "malformed"
        host = evidence._host(begin["host"], time.monotonic_ns())
        return "synchronized" if host.synchronized is True else "not_synchronized"
    except p.ClockdRefused as refused:
        return refused.reason
    except ClockUnavailable:
        return "unavailable"
    except Exception:
        return "error"
    finally:
        channel.close()


# ---------------------------------------------------------------------------------------------------- the loop
PR_SET_CHILD_SUBREAPER = 36


def subreaper():
    """When the wrapper is not PID 1 (a container started with `init: true`, or a test), orphans of the program are
    re-parented to it anyway (Linux PR_SET_CHILD_SUBREAPER), so it reaps them as PID 1 would. Best effort: False when
    the call is not available."""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0
    except Exception:
        return False


class Wrapper:
    def __init__(self, argv, *, livez_port=LIVEZ_PORT, boot_wait=None, check=clockd_answer, liveness=None,
                 tick=TICK, boot_poll=BOOT_POLL, spawn=None, log=log):
        self.argv = list(argv)
        self.livez_port = livez_port
        self.boot_wait = boot_wait
        self.check = check
        self.liveness = liveness or Liveness()
        self.tick = tick
        self.boot_poll = boot_poll
        self.spawn = spawn or self._spawn
        self.log = log
        self.child = None
        self.stop_signal = None
        self.server = None

    def _spawn(self):
        return os.posix_spawnp(self.argv[0], self.argv, os.environ, setsigmask=(), setsigdef=tuple(DEFAULTED))

    def _signal(self, timeout):
        """The next waited signal number, or None after timeout (the heartbeat)."""
        info = signal.sigtimedwait(WAITED, timeout)
        self.liveness.heartbeat()
        return None if info is None else info.si_signo

    def _reap(self):
        """Reap every child that has ended; the program's final status, or None."""
        final = None
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return final
            if pid == 0:
                return final
            if pid == self.child:
                final = status

    def _wait_for_clock(self):
        """None when the program may start; else the stop signal that ended the wait."""
        target = boot_wait_target(self.boot_wait)
        if target is None:
            self.log("boot wait skipped: no readable clockd block in the configuration")
            return None
        self.liveness.set("boot_wait")
        started = time.monotonic()
        said = None
        reminded = started
        while True:
            answer = self.check(*target)
            if answer == "synchronized":
                self.log("boot wait passed: clockd answered synchronized after %.1f s" % (time.monotonic() - started))
                return None
            if answer in VERDICTS:
                # Not a "not yet": the program meets the same verdict at its start and refuses it (exit 3, parked).
                self.log("boot wait ended without synchronization (%s); the program decides" % answer)
                return None
            now = time.monotonic()
            if answer != said or now - reminded >= BOOT_REMIND:
                self.log("boot wait: clockd not synchronized yet (%s) after %.0f s; waiting" % (answer, now - started))
                said, reminded = answer, now
            deadline = time.monotonic() + self.boot_poll
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                signo = self._signal(left)
                if signo in STOPPING:
                    return signo
                if signo == signal.SIGCHLD:
                    self._reap()

    def run(self):
        signal.pthread_sigmask(signal.SIG_BLOCK, WAITED)
        if os.getpid() != 1:
            subreaper()
        try:
            self.server = livez_server(self.liveness, self.livez_port)
        except OSError as error:
            self.log("refused: /livez cannot listen on %s:%d (%s)" % (LIVEZ_HOST, self.livez_port, type(error).__name__))
            return EXIT_USAGE
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .5}, daemon=True,
                                  name="relaybrain-livez")
        thread.start()
        try:
            if self.boot_wait is not None:
                signo = self._wait_for_clock()
                if signo is not None:
                    self.log("stopped by signal %d during the boot wait" % signo)
                    return 128 + signo
            return self._supervise()
        finally:
            self.server.shutdown()
            self.server.server_close()

    def _park(self, why):
        self.child = None
        self.liveness.set("needs-operator")
        self.log("parked (%s): needs an operator; the program is not restarted. Act: docker compose restart <service>"
                 % why)

    def _supervise(self):
        try:
            self.child = self.spawn()
        except OSError as error:
            self._park("the program could not be started: " + type(error).__name__)
        else:
            self.liveness.set("running")
        while True:
            signo = self._signal(self.tick)
            if signo in FORWARDED:
                if self.child is None:
                    if signo in STOPPING:
                        self.log("stopped by signal %d while parked" % signo)
                        return 128 + signo
                    continue
                if signo in STOPPING and self.stop_signal is None:
                    self.stop_signal = signo
                    self.liveness.set("stopping")
                try:
                    os.kill(self.child, signo)
                except ProcessLookupError:
                    pass
            final = self._reap()
            if final is None or self.child is None:
                continue
            action, code = decide(final, self.stop_signal)
            if action == "park":
                self._park("the program exited %d" % EXIT_REFUSED)
                continue
            self.log("the program ended (status %d); exiting %d" % (final, code))
            return code


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    parser = argparse.ArgumentParser(prog="relaybrain-container", description="RelayBrain container entrypoint (PID 1)")
    parser.add_argument("--livez-port", type=int, default=int(os.environ.get("RELAYBRAIN_LIVEZ_PORT") or LIVEZ_PORT))
    parser.add_argument("--boot-wait-config", default=None)
    parser.add_argument("program", nargs=argparse.REMAINDER)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        sys.exit(EXIT_USAGE)
    program = args.program[1:] if args.program[:1] == ["--"] else args.program
    if not program or not 1 <= args.livez_port <= 65535:
        log("refused: a program to run and a /livez port 1..65535 are required")
        sys.exit(EXIT_USAGE)
    sys.exit(Wrapper(program, livez_port=args.livez_port, boot_wait=args.boot_wait_config).run())


if __name__ == "__main__":
    main()
