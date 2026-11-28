#!/usr/bin/env python3
"""Resilience soak for a running PG store: the REAL relaybrain-pg-source and relaybrain-pg-lifecycle units against a
DISPOSABLE PostgreSQL container (K1 DEV finding F-DEV46-1, owner ruling E473(2); docs/pg-deployment.md "Resilience
soak").

    python3 -I scripts/pg_resilience_soak.py run --container <pg container> --source-unit <unit> \
        --lifecycle-unit <unit> --gap-unit <unit> --api-config <api.json> --out <new directory> [--minutes 21] ...
    python3 -I scripts/pg_resilience_soak.py probe --api-config <api.json> [--interval 0.25]

It is only for a disposable or rehearsal store: every act below runs on the store's own container as its superuser
(over the container's local socket; the password is read from the file inside the container and never leaves it),
and on the two units of THIS store. It changes no role, no setting and no row of the store; it creates (and at the
end drops) one benchmark database for pgbench.

For --minutes (at least 20) the whole time:
  load      `pgbench` (the PostgreSQL benchmark tool shipped in the server image), --pgbench-clients clients on its own
            database, keeps the server busy, in back-to-back runs of LOAD_SEGMENT_S seconds until the last event has
            ended and --minutes have passed (so events that start late are still under load);
  probe     the `probe` subcommand (one authenticated GET /healthz every --interval s, one JSON line each; run under
            --probe-prefix where the bind address is in another network namespace) records every answer.
At fixed minutes (EVENTS) the driver acts on the source's own ASSOCIATION backend (application_name
relaybrain-pg-source, the native login, the one running the clock samples) with the standard admin functions:
  cancel            pg_cancel_backend while a statement runs;
  cancel-commit     pg_cancel_backend landing on a COMMIT (a server-side loop sends it the moment the backend runs one of
                    the sample's short statements: BEGIN, SET or COMMIT; repeated until the server log shows the cancel
                    on COMMIT: the PROD signature of F-PROD-5). A cancel that landed on another statement is a fault
                    too: it is recorded, and the source must be 200 ready again within --bound before the next attempt;
  terminate         pg_terminate_backend (twice, at two minutes);
  idle-in-transaction  the source process is stopped (SIGSTOP) at a moment its association session is idle in a
                    transaction, so the server ends that session after idle_in_transaction_session_timeout; SIGCONT
                    as soon as the server logged it;
  restart-overlap   a REAL lifecycle apply is held open across a source restart: the source unit is stopped, the
                    lifecycle process is stopped (SIGSTOP) inside an apply while that apply holds the deployment row
                    (proved: a superuser `FOR SHARE NOWAIT` on the row is refused), the source unit is started, and the
                    lifecycle resumes (SIGCONT) one second after the new source's readiness met the lock (its lock
                    timeout in the server log) or at --hold-cap, inside the apply's own idle-in-transaction bound;
  snapshot-gap      no new lifecycle snapshot for GAP_S (75 s, longer than a snapshot's 60 s lifetime): the --gap-unit
                    (the unit that delivers the signed snapshot to the lifecycle: the snapshot bridge in the K1 PROD
                    topology, the writer elsewhere) is stopped and started again (K1 DEV finding F-LC-1). The fault
                    lands when the deployment row goes stale on its own expiry inside the gap. From that expiry until
                    the gap unit is started again no probe may answer 200 (nothing is served as fresh), and afterwards
                    the lifecycle unit must be the SAME active process (it lapses and resumes; a lifecycle that
                    stopped, or was restarted, is NOT RECOVERED).
After each event /healthz must answer 200 ready again within --bound seconds of the fault's end (the seconds are
recorded) and the source must not have exited (restart-overlap: the new process must be the one that is ready).

Each event has one of three outcomes (K1 review of 461edf7a, B2: a gate that needs reruns invites retry-until-green):
  recovered        the fault landed (the server log or the server's own answer proves it) and the source recovered;
  NOT RECOVERED    the fault landed and the source did not recover within --bound, or after a try whose fault did not
                   land the source was not 200 ready again within --bound (the product's failure either way);
  inconclusive     no try landed its fault in ATTEMPTS tries (a cancel that arrived after the COMMIT, an idle
                   transaction that ended before the server's timeout, an overlap the new source did not meet), or
                   the driver itself failed (its traceback is recorded): never scored as NOT RECOVERED. Each try that
                   did not land is recorded and tried again within the run once /healthz is 200 ready.
The verdict is FAIL when any event is NOT RECOVERED, else INCONCLUSIVE when any is inconclusive, else PASS (and the
last probe must be 200 ready). Every SIGSTOP the driver sends is undone (SIGCONT) when its act ends, in a finally.
Every query answer is read as one JSON row per line (`row_to_json`), so a value that holds the field separator or a
newline (a backend's query text) cannot shift or split a row, and each row must have the expected number of columns.

Outputs in --out: events.json (every event, its timings and evidence, the probe's answer counts, pgbench's summary),
probe.jsonl, pgbench.log, planted.txt (the exact FATAL server-log lines this driver itself caused: the terminations
and the idle-in-transaction end, for a readback that takes them out by exact line), driver.log. Exit 0 on PASS, 1 on
FAIL (with --fail-fast the schedule stops at the first event that was NOT RECOVERED), 3 on INCONCLUSIVE, 2 on a usage
or setup error (a driver error outside the events is recorded with its traceback). Only stock tools are used: docker,
psql, pgbench, systemctl, journalctl and kill.
"""
import argparse
import contextlib
import json
import os
import queue
import random
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
import traceback

EVENTS = ((2, "cancel"), (4, "cancel-commit"), (6, "terminate"), (8, "restart-overlap"), (11, "idle-in-transaction"),
          (13, "snapshot-gap"), (15, "terminate"), (17, "restart-overlap"))
MIN_MINUTES = 20
APP = "relaybrain-pg-source"
SAMPLE = "SELECT NOT pg_is_in_recovery(),host(inet_server_addr())"  # the association's clock sample (clock_collector)
LOCK_TIMEOUT_LINE = "ERROR:  canceling statement due to lock timeout"
USER_CANCEL_LINE = "ERROR:  canceling statement due to user request"
TERMINATED = "FATAL:  terminating connection due to administrator command"
IDLE_ENDED = "FATAL:  terminating connection due to idle-in-transaction timeout"
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
ATTEMPTS = 3        # tries of one event whose fault did not land before it is inconclusive
IDLE_WINDOW = 0.5   # seconds the stopped source's association must stay idle in its transaction, unchanged
AFTER_S = 5.0       # seconds of probe answers recorded after an event's recovery
LOAD_SEGMENT_S = 60  # seconds of one pgbench run; runs follow each other until the schedule is done
COMMIT_ATTEMPTS = 40  # cancel attempts of one cancel-commit try
GAP_S = 75.0        # seconds without a new lifecycle snapshot (snapshot-gap): longer than the 60 s snapshot lifetime
GAP_POLL_S = 1.0    # how often the deployment row is read during the gap
SERVER_NOTICE = ("WARNING:", "NOTICE:", "DETAIL:", "HINT:", "CONTEXT:", "INFO:")  # server messages next to a row


class DriverError(RuntimeError):
    """The driver's own failure (an unreadable answer, an ended psql session): never a verdict on the product."""


class NotLanded(Exception):
    """This try's fault did not land: no fault happened, so there is nothing to recover from (inconclusive)."""


class NotRecovered(Exception):
    """The product failed inside the act itself (e.g. the lifecycle unit is not active)."""


def text_of(value):
    """A JSON value of row_to_json as psql -At prints the column: t/f, the number's digits, '' for NULL."""
    if value is True or value is False:
        return "t" if value else "f"
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value)


def json_rows(lines, width):
    """The rows of `SELECT row_to_json(q) FROM (<query>) AS q` as psql -At prints them: one JSON object per line
    (row_to_json escapes a newline or any separator inside a value), each with exactly `width` columns, as text.
    A server message line (a WARNING of pg_cancel_backend for a gone backend) is skipped; an ERROR or any other line
    is a DriverError that quotes it."""
    out = []
    for line in lines:
        if line == "" or line.startswith(SERVER_NOTICE):
            continue
        if "ERROR:" in line:
            raise DriverError("psql: " + line[:200])
        try:
            pairs = json.loads(line, object_pairs_hook=list)
        except ValueError:
            raise DriverError("psql: not a JSON row: %r" % line[:200]) from None
        if not isinstance(pairs, list) or len(pairs) != width:
            raise DriverError("psql: a row of %s column(s), expected %d: %r"
                              % (len(pairs) if isinstance(pairs, list) else "no", width, line[:200]))
        out.append([text_of(value) for _, value in pairs])
    return out


LOG_TIME = re.compile(r"^([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}) UTC ")


def log_time(line):
    """The epoch seconds of a server-log line (log_line_prefix '%m [%p] ...', UTC), or None."""
    import calendar
    match = LOG_TIME.match(line)
    if not match:
        return None
    stamp, fraction = match.group(1).split(".")
    return calendar.timegm(time.strptime(stamp, "%Y-%m-%d %H:%M:%S")) + int(fraction) / 1000


def utc(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if t is None else t))


# ---- probe ---------------------------------------------------------------------------------------------------------
def probe(args):
    """One authenticated GET /healthz every interval; prints {t, status, ready, reason}; never prints the bearer."""
    import urllib.error
    import urllib.request
    with open(args.api_config) as handle:
        config = json.load(handle)
    with open(config["channel_secret_file"]) as handle:
        bearer = handle.read().strip()
    url = "http://%s:%d/healthz" % (config["server"]["host"], config["server"]["port"])
    end = time.time() + args.seconds if args.seconds else None
    while end is None or time.time() < end:
        started = time.time()
        row = {"t": round(started, 3)}
        try:
            request = urllib.request.Request(url, headers={"Authorization": "Bearer " + bearer})
            with urllib.request.urlopen(request, timeout=args.timeout) as response:
                status, body = response.status, json.load(response)
        except urllib.error.HTTPError as error:
            status = error.code
            try:
                body = json.load(error)
            except Exception:
                body = {}
        except Exception as error:
            status, body = None, {"error": type(error).__name__}
        row.update(status=status, ready=body.get("ready"), reason=body.get("reason") or body.get("error"),
                   took=round(time.time() - started, 3))
        try:
            sys.stdout.write(json.dumps(row) + "\n")
            sys.stdout.flush()
        except BrokenPipeError:
            return 0
        time.sleep(max(0.0, args.interval - (time.time() - started)))
    return 0


# ---- the driver ----------------------------------------------------------------------------------------------------
class Psql:
    """One psql session inside the container as its superuser (local socket); queries answered line by line.

    psql's stderr (errors, notices) is joined to its stdout INSIDE the container (2>&1), so an error line always comes
    before the query's end mark: docker exec carries stdout and stderr as two streams whose order is not kept."""

    def __init__(self, container, user, password_file, dbname):
        script = 'PGPASSWORD="$(cat "$1")" exec psql -X -q -At -v ON_ERROR_STOP=0 -h /var/run/postgresql -U "$2" -d "$3" 2>&1'
        self.process = subprocess.Popen(["docker", "exec", "-i", container, "sh", "-c", script, "sh", password_file, user,
                                         dbname], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, bufsize=1)
        self.lines = queue.Queue()
        self.serial = 0
        self.lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line.rstrip("\n"))
        self.lines.put(None)

    def query(self, sql, timeout=30.0):
        with self.lock:
            self.serial += 1
            mark = "__soak_mark_%d__" % self.serial
            self.process.stdin.write(sql.strip().rstrip(";") + ";\n\\echo " + mark + "\n")
            self.process.stdin.flush()
            out, end = [], time.monotonic() + timeout
            while True:
                try:
                    line = self.lines.get(timeout=max(0.01, end - time.monotonic()))
                except queue.Empty:
                    raise DriverError("psql: no answer within %.0f s" % timeout) from None
                if line is None:
                    raise DriverError("psql session ended")
                if line == mark:
                    return out
                out.append(line)

    def rows(self, sql, width, timeout=30.0):
        """The rows of one SELECT, each a list of exactly `width` text columns (json_rows)."""
        return json_rows(self.query("SELECT row_to_json(q) FROM (%s) AS q" % sql.strip().rstrip(";"), timeout), width)

    def execute(self, sql, timeout=30.0):
        """One statement without rows (CREATE DATABASE); an ERROR is a DriverError."""
        errors = [line for line in self.query(sql, timeout) if "ERROR:" in line]
        if errors:
            raise DriverError("psql: " + errors[0][:200])

    def close(self):
        try:
            self.process.stdin.write("\\q\n")
            self.process.stdin.flush()
            self.process.wait(10)
        except Exception:
            self.process.kill()


class Soak:
    def __init__(self, args):
        self.args = args
        self.out = args.out
        self.t0 = None
        self.record = {"schema": "relaybrain-pg-resilience-soak/1", "minutes": args.minutes, "bound_s": args.bound,
                       "pgbench_clients": args.pgbench_clients, "pgbench_jobs": args.pgbench_jobs,
                       "pgbench_scale": args.pgbench_scale, "events": [], "notes": []}
        self.planted = []
        self.schedule = parse_schedule(args.schedule) if args.schedule else EVENTS
        self.record["schedule"] = [[m, n] for m, n in self.schedule]
        if args.schedule:
            self.record["notes"].append("a custom --schedule: a trial, not the documented soak")
        self.systemctl = shlex.split(args.systemctl) + (["--user"] if args.user_units else [])
        self.journalctl = shlex.split(args.journalctl) + (["--user"] if args.user_units else [])
        self.probe_rows = []
        self.probe_lock = threading.Lock()
        self.stopped = []  # pids this driver stopped; always continued in finally
        self.log_handle = open(os.path.join(self.out, "driver.log"), "a")

    # -- small helpers
    def say(self, message):
        line = "%s soak +%5.1f min: %s" % (utc(), (time.time() - self.t0) / 60 if self.t0 else 0.0, message)
        print(line, flush=True)
        self.log_handle.write(line + "\n")
        self.log_handle.flush()

    def run(self, argv, timeout=120):
        return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)

    def unit(self, verb, unit, *extra):
        return self.run(self.systemctl + [verb] + list(extra) + [unit], timeout=120)

    def main_pid(self, unit):
        done = self.run(self.systemctl + ["show", "-p", "MainPID", "--value", unit])
        value = done.stdout.strip()
        return int(value) if value.isdigit() and int(value) > 0 else None

    def state(self, unit):
        return self.run(self.systemctl + ["is-active", unit]).stdout.strip() or "unknown"

    def journal(self, unit, since):
        done = self.run(self.journalctl + ["-u", unit, "--since", "@%d" % int(since), "--no-pager", "-o", "cat"])
        return done.stdout

    def server_log(self, since):
        done = self.run(["docker", "logs", "--since", "%.3f" % since, self.args.container], timeout=60)
        return (done.stdout + done.stderr).splitlines()

    def signal(self, pid, sig):
        os.kill(pid, sig)
        if sig == signal.SIGSTOP:
            self.stopped.append(pid)
        elif sig == signal.SIGCONT and pid in self.stopped:
            self.stopped.remove(pid)

    def proc_state(self, pid):
        try:
            with open("/proc/%d/stat" % pid) as handle:
                return handle.read().rsplit(")", 1)[1].split()[0]
        except OSError:
            return None

    def stop_process(self, pid, bound=5.0):
        self.signal(pid, signal.SIGSTOP)
        end = time.monotonic() + bound
        while time.monotonic() < end:
            if self.proc_state(pid) in ("T", "t"):
                return True
            time.sleep(.002)
        return False

    @contextlib.contextmanager
    def frozen(self, pid):
        """pid stopped (SIGSTOP) for the block and ALWAYS continued (SIGCONT) when it ends, also on an error."""
        try:
            if not self.stop_process(pid):
                raise NotLanded("process %d did not stop" % pid)
            yield
        finally:
            self.signal(pid, signal.SIGCONT)

    # -- the probe stream
    def start_probe(self):
        argv = shlex.split(self.args.probe_prefix) + [self.args.probe_python, "-I", os.path.abspath(__file__), "probe",
                                                      "--api-config", self.args.api_config, "--interval",
                                                      str(self.args.interval)]
        self.probe_process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                              stderr=subprocess.DEVNULL, text=True, bufsize=1)
        threading.Thread(target=self._probe_reader, daemon=True).start()

    def _probe_reader(self):
        with open(os.path.join(self.out, "probe.jsonl"), "a") as sink:
            for line in self.probe_process.stdout:
                sink.write(line)
                sink.flush()
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                with self.probe_lock:
                    self.probe_rows.append(row)

    def ready_at(self, after):
        """The first probe sent at or after `after` that answered 200 ready, or None."""
        with self.probe_lock:
            for row in self.probe_rows:
                if row["t"] >= after and row["status"] == 200 and row["ready"] is True:
                    return row["t"]
        return None

    def answers(self, start, end):
        counts = {}
        with self.probe_lock:
            for row in self.probe_rows:
                if start <= row["t"] < end:
                    key = "%s %s" % (row["status"], row["reason"] or ("ready" if row["ready"] else ""))
                    counts[key] = counts.get(key, 0) + 1
        return counts

    def wait_ready(self, after, bound):
        end = time.time() + bound
        while time.time() < end:
            t = self.ready_at(after)
            if t is not None:
                return t
            time.sleep(.1)
        return self.ready_at(after)

    # -- the store
    def source_backends(self):
        return self.sql.rows("SELECT pid, usename, application_name, state, coalesce(query,'') FROM pg_stat_activity"
                             " WHERE usename IN ('%s','%s') AND backend_type='client backend'"
                             % (self.args.native_user, self.args.channel_user), 5)

    def idle_confirmed(self, pid, window=None):
        """True when the backend reads `idle in transaction` with the same state_change on every read over `window`
        seconds (IDLE_WINDOW): a COMMIT the source sent just before it was stopped changes it within the window, so
        one read is not enough (the reviewer's run 3: a single 50 ms read, and the transaction ended after it)."""
        window = IDLE_WINDOW if window is None else window
        first, end = None, time.monotonic() + window
        while True:
            row = self.sql.rows("SELECT state, state_change::text FROM pg_stat_activity WHERE pid=%d" % pid, 2)
            if not row or row[0][0] != "idle in transaction" or first not in (None, row[0][1]):
                return False
            first = row[0][1]
            if time.monotonic() >= end:
                return True
            time.sleep(.05)

    def association(self):
        """The association backend: the native-login session of the source that runs the clock samples. Voted over
        several reads (it samples every 5 ms; a pool session only answers a readiness check)."""
        votes = {}
        for _ in range(9):
            rows = self.sql.rows(
                "SELECT pid FROM pg_stat_activity WHERE usename='%s' AND application_name='%s' AND backend_type='client backend'"
                " AND (query LIKE '%s%%' OR query IN ('BEGIN','COMMIT','SET TRANSACTION READ ONLY'))"
                " AND state_change > clock_timestamp() - interval '1 second' ORDER BY state_change DESC LIMIT 1"
                % (self.args.native_user, APP, SAMPLE), 1)
            if rows:
                votes[rows[0][0]] = votes.get(rows[0][0], 0) + 1
            time.sleep(.02)
        if not votes:
            return None
        pid, count = max(votes.items(), key=lambda item: item[1])
        return int(pid) if count >= 5 else None

    def deployment_id(self):
        if self.args.deployment:
            return self.args.deployment
        rows = self.sql.rows("SELECT id FROM rb_authority.deployments WHERE NOT denied", 1)
        if len(rows) != 1:
            raise SystemExit("soak: --deployment is needed (%d undenied deployments)" % len(rows))
        return rows[0][0]

    def lifecycle_backend(self):
        rows = self.sql.rows("SELECT pid FROM pg_stat_activity WHERE usename='%s' AND backend_type='client backend'"
                             % self.args.lifecycle_user, 1)
        return int(rows[0][0]) if len(rows) == 1 else None

    def plant(self, since, pids, text):
        """Every server-log line this driver caused: FATAL `text` of one of `pids`, after `since`."""
        found = []
        for line in self.server_log(since):
            for pid in pids:
                if "[%d] " % pid in line and text in line:
                    found.append(line)
        for line in found:
            if line not in self.planted:
                self.planted.append(line)
        with open(os.path.join(self.out, "planted.txt"), "w") as handle:
            handle.write("".join(line + "\n" for line in self.planted))
        return found

    # -- events
    def ev_cancel(self, event):
        for attempt in range(1, 201):
            pid = self.association()
            if pid is None:
                time.sleep(.05)
                continue
            since = time.time()
            sent = self.sql.rows("SELECT pg_cancel_backend(%d)" % pid, 1)
            time.sleep(.3)
            landed = [line for line in self.server_log(since - .5) if "[%d] " % pid in line and USER_CANCEL_LINE in line]
            if landed:
                event.update(backend=pid, attempts=attempt, sent=sent[0][0] if sent else None)
                return log_time(landed[0]) or time.time()
            time.sleep(random.uniform(0, .05))
        raise NotLanded("no cancel landed on a running statement in 200 attempts")

    def cancel_landing(self, pid, since):
        """(server-log line, statement) of the user-request cancel this backend logged after `since`, or None."""
        log = self.server_log(since - .5)
        for i, line in enumerate(log[:-1]):
            if "[%d] " % pid in line and USER_CANCEL_LINE in line and "STATEMENT:  " in log[i + 1]:
                return line, log[i + 1].split("STATEMENT:  ", 1)[1].strip()
        return None

    def ev_cancel_commit(self, event):
        for attempt in range(1, COMMIT_ATTEMPTS + 1):
            pid = self.association()
            if pid is None:
                time.sleep(.2)
                continue
            since = time.time()
            # Server-side: each time pg_stat_activity shows this backend running one of the sample's short statements
            # (BEGIN, SET TRANSACTION, SET LOCAL, COMMIT; not the sample's SELECT), cancel it (stock functions;
            # pg_stat_clear_snapshot so each turn reads the backend's current state), until the backend is gone (the
            # source dropped it after a cancel landed) or 10 s passed. A statement lasts microseconds, so most cancels
            # arrive after it and the server ignores them (a backend waiting for its client discards a cancel); one
            # that lands ends the session, on COMMIT about one time in a few (gating on COMMIT alone landed about once
            # in 30 attempts of 10 s in the trial of this driver).
            lines = self.sql.query(
                "DO $soak$ DECLARE p int; n int := 0; t0 timestamptz := clock_timestamp(); BEGIN LOOP"
                " PERFORM pg_stat_clear_snapshot();"
                " SELECT pid INTO p FROM pg_stat_activity WHERE pid=%d;"
                " EXIT WHEN NOT FOUND OR clock_timestamp()-t0 > interval '10 seconds';"
                " SELECT pid INTO p FROM pg_stat_activity WHERE pid=%d AND state='active'"
                " AND (query IN ('COMMIT','BEGIN','SET TRANSACTION READ ONLY') OR query LIKE 'SET LOCAL %%');"
                " IF FOUND THEN PERFORM pg_cancel_backend(p); n := n + 1; END IF;"
                " END LOOP; RAISE NOTICE 'soak: %% cancels sent', n; END $soak$" % (pid, pid), timeout=30)
            sent = [l for l in lines if "cancels sent" in l]
            sent = sent[0].split("NOTICE:")[-1].strip() if sent else lines[-1:]
            time.sleep(.5)
            landing = self.cancel_landing(pid, since)
            if landing is not None and landing[1] == "COMMIT":
                event.update(backend=pid, attempts=attempt, sent=sent,
                             server_line=landing[0][landing[0].index("[%d]" % pid):][:120], statement="COMMIT")
                return log_time(landing[0]) or time.time()
            miss = {"backend": pid, "sent": sent}
            event.setdefault("misses", []).append(miss)
            if landing is not None:
                # a fault on another statement: the source must recover from it like from any cancel
                miss["landed_on"] = landing[1][:60]
                fault_end = log_time(landing[0]) or time.time()
                ready = self.wait_ready(fault_end, self.args.bound)
                if ready is None:
                    raise NotRecovered("not 200 ready within %.0f s after a cancel that landed on %s"
                                       % (self.args.bound, landing[1][:60]))
                miss["recovery_s"] = round(ready - fault_end, 2)
        raise NotLanded("no cancel landed on COMMIT in %d attempts" % COMMIT_ATTEMPTS)

    def ev_terminate(self, event):
        for attempt in range(1, 41):
            pid = self.association()
            if pid is None:
                time.sleep(.1)
                continue
            since = time.time()
            done = self.sql.rows("SELECT pg_terminate_backend(%d)" % pid, 1)
            if done and done[0][0] == "t":
                end = time.time()
                time.sleep(1)
                event.update(backend=pid, attempts=attempt, planted=self.plant(since - .5, [pid], TERMINATED))
                return end
        raise NotLanded("no association backend found to terminate in 40 attempts")

    def ev_idle(self, event):
        source = self.main_pid(self.args.source_unit)
        if source is None:
            raise NotRecovered("no source MainPID before the act")
        timeout = int(self.sql.rows("SELECT setting FROM pg_settings WHERE name='idle_in_transaction_session_timeout'", 1)[0][0])
        event["server_idle_in_transaction_ms"] = timeout
        for attempt in range(1, 401):
            pid = self.association()
            if pid is None:
                time.sleep(.05)
                continue
            with self.frozen(source):
                if not self.idle_confirmed(pid):
                    caught = False
                else:
                    caught, stopped = True, time.time()
                    frozen = [int(r[0]) for r in self.source_backends() if r[3] in ("idle in transaction", "active")]
                    event.update(backend=pid, attempts=attempt, stopped_utc=utc(stopped), idle_window_s=IDLE_WINDOW)
                    end = time.monotonic() + timeout / 1000 + 30
                    ended = False
                    while time.monotonic() < end:
                        if any("[%d] " % pid in line and IDLE_ENDED in line for line in self.server_log(stopped - .5)):
                            ended = True
                            break
                        time.sleep(1)
                    state = self.sql.rows("SELECT state FROM pg_stat_activity WHERE pid=%d" % pid, 1)
            if not caught:
                time.sleep(random.uniform(.01, .2))
                continue
            resumed = time.time()  # the source was continued when the block ended
            event.update(frozen_s=round(resumed - stopped, 1), server_ended=ended)
            time.sleep(1)
            event["planted"] = self.plant(stopped - .5, sorted(set(frozen + [pid])), IDLE_ENDED)
            if not ended:
                # no server end: the transaction ended by itself (a COMMIT already on its way) or the server kept it
                raise NotLanded("the server did not end the idle transaction within its timeout + 30 s (state then: %s)"
                                % (state[0][0] if state else "session gone"))
            return resumed
        raise NotLanded("no idle-in-transaction moment confirmed in 400 attempts")

    def ev_restart_overlap(self, event):
        dep = self.deployment_id()
        if self.state(self.args.lifecycle_unit) != "active":
            raise NotRecovered("the lifecycle unit is %s before the act" % self.state(self.args.lifecycle_unit))
        stop = self.unit("stop", self.args.source_unit)
        event["source_stop_rc"] = stop.returncode
        lifecycle = self.main_pid(self.args.lifecycle_unit)
        backend = self.lifecycle_backend()
        event.update(lifecycle_pid=lifecycle, lifecycle_backend=backend)
        if lifecycle is None or backend is None:
            self.unit("start", self.args.source_unit)
            raise NotLanded("no lifecycle process or session to hold (MainPID %r, session %r)" % (lifecycle, backend))
        # catch a REAL apply: the lifecycle session inside a transaction that holds the deployment row
        caught, end = None, time.monotonic() + 60
        while time.monotonic() < end and caught is None:
            row = self.sql.rows("SELECT state, xact_start IS NOT NULL FROM pg_stat_activity WHERE pid=%d" % backend, 2)
            if row and row[0][1] == "t" and row[0][0] in ("active", "idle in transaction"):
                if not self.stop_process(lifecycle):
                    self.signal(lifecycle, signal.SIGCONT)
                    continue
                try:
                    frozen_at = time.monotonic()
                    time.sleep(.03)
                    held = self.sql.query("SELECT 1 FROM rb_authority.deployments WHERE id='%s' FOR SHARE NOWAIT" % dep)
                    if any("could not obtain lock on row" in line for line in held):
                        caught = frozen_at
                finally:
                    if caught is None:
                        self.signal(lifecycle, signal.SIGCONT)
            time.sleep(.001)
        if caught is None:
            self.unit("start", self.args.source_unit)
            raise NotLanded("no lifecycle apply caught holding the row in 60 s")
        try:  # the lifecycle stays stopped inside its apply until this block ends, whatever happens in it
            event["row_held_by_the_apply"] = True
            since = time.time()
            start = self.unit("start", self.args.source_unit)
            event["source_start_rc"] = start.returncode
            started = time.time()
            met = None
            while time.monotonic() - caught < self.args.hold_cap:
                if any("%s@" % self.args.native_user in line and LOCK_TIMEOUT_LINE in line
                       for line in self.server_log(since)):
                    met = met or time.monotonic()
                    if time.monotonic() - met >= 1.0:
                        break
                time.sleep(.1)
        finally:
            self.signal(lifecycle, signal.SIGCONT)
        released = time.time()
        event.update(held_s=round(time.monotonic() - caught, 2), readiness_met_lock=met is not None,
                     source_start_to_release_s=round(released - started, 2))
        if met is None:
            raise NotLanded("the new source's readiness did not meet the lock inside the %.1f s hold" % self.args.hold_cap)
        event["source_pid"] = self.main_pid(self.args.source_unit)
        return released

    def ev_snapshot_gap(self, event):
        dep = self.deployment_id()
        unit, lifecycle_unit = self.args.gap_unit, self.args.lifecycle_unit
        if self.state(lifecycle_unit) != "active":
            raise NotRecovered("the lifecycle unit is %s before the act" % self.state(lifecycle_unit))
        lifecycle = self.main_pid(lifecycle_unit)
        stop = self.unit("stop", unit)
        stopped = time.time()
        event.update(gap_unit=unit, gap_stop_rc=stop.returncode, lifecycle_pid=lifecycle, stopped_utc=utc(stopped))
        expired = None
        try:
            while time.time() < stopped + GAP_S:
                if expired is None:
                    row = self.sql.rows("SELECT authority_expires_at <= clock_timestamp(),"
                                        " extract(epoch FROM authority_expires_at)::float8"
                                        " FROM rb_authority.deployments WHERE id='%s'" % dep, 2)
                    if row and row[0][0] == "t":
                        expired = float(row[0][1])
                time.sleep(GAP_POLL_S)
        finally:
            start = self.unit("start", unit)  # snapshot delivery always resumes, also on an error
        resumed = time.time()
        state, pid = self.state(lifecycle_unit), self.main_pid(lifecycle_unit)
        event.update(gap_s=round(resumed - stopped, 1), gap_start_rc=start.returncode, lifecycle_after=state,
                     lifecycle_pid_after=pid,
                     lifecycle_journal=[line[:200] for line in self.journal(lifecycle_unit, stopped - 1).splitlines()
                                        if "relaybrain-pg-lifecycle" in line][:8])
        if expired is None:
            raise NotLanded("the deployment did not go stale in the %.0f s gap (does stopping %s stop the snapshot?)"
                            % (GAP_S, unit))
        event["stale_after_s"] = round(expired - stopped, 1)
        event["stale_answers"] = self.answers(expired + .05, resumed)
        with self.probe_lock:
            served = [row["t"] for row in self.probe_rows if expired + .05 <= row["t"] < resumed and row["status"] == 200]
        if served:
            raise NotRecovered("%d probe(s) answered 200 after the deployment's authority expired (first %.1f s after)"
                               % (len(served), served[0] - expired))
        if state != "active" or pid != lifecycle:
            raise NotRecovered("the lifecycle unit is %s with MainPID %r (was %r) after the gap: it stopped instead of "
                               "lapsing and resuming" % (state, pid, lifecycle))
        return resumed

    def handlers(self):
        return {"cancel": self.ev_cancel, "cancel-commit": self.ev_cancel_commit, "terminate": self.ev_terminate,
                "idle-in-transaction": self.ev_idle, "restart-overlap": self.ev_restart_overlap,
                "snapshot-gap": self.ev_snapshot_gap}

    def event(self, at_min, name):
        """One scheduled event: up to ATTEMPTS tries until one lands its fault; its outcome (module docstring)."""
        handler = self.handlers()[name]
        while time.time() < self.t0 + at_min * 60:
            time.sleep(.5)
        began = time.time()
        event = {"event": name, "at_min": round((began - self.t0) / 60, 2), "began_utc": utc(began), "tries": [],
                 "recovery_s": None}
        if getattr(self, "load_thread", None) is not None:
            event["load"] = self.load_thread.is_alive()
        self.say("event %s" % name)
        outcome = None
        for attempt in range(1, ATTEMPTS + 1):
            pid_before = self.main_pid(self.args.source_unit)
            tried = {"try": attempt, "began_utc": utc(), "source_pid": pid_before}
            event["tries"].append(tried)
            fault_end = None
            try:
                fault_end = handler(tried)
            except NotLanded as miss:
                tried["not_landed"] = str(miss)[:300]
            except NotRecovered as failure:
                tried["error"] = str(failure)[:300]
                outcome = "NOT RECOVERED"
                break
            except Exception as error:  # the driver's own failure: recorded with its traceback, never a verdict
                tried["driver_error"] = "%s: %s" % (type(error).__name__, str(error)[:300])
                tried["traceback"] = traceback.format_exc()[-3000:]
            if fault_end is not None:
                ready = self.wait_ready(fault_end, self.args.bound)
                event["recovery_s"] = round(ready - fault_end, 2) if ready is not None else None
                pid_after = self.main_pid(self.args.source_unit)
                event["source_pid_changed"] = pid_before != pid_after
                event["source_unit"] = self.state(self.args.source_unit)
                in_process = name == "restart-overlap" or pid_before == pid_after
                outcome = "recovered" if ready is not None and in_process and event["source_unit"] == "active" \
                    else "NOT RECOVERED"
                if ready is not None:
                    time.sleep(AFTER_S)
                    event["after_5s"] = self.answers(ready, ready + AFTER_S)
                break
            self.say("event %s try %d: %s" % (name, attempt, tried.get("not_landed") or tried.get("driver_error")))
            # nothing landed (or the driver failed): the source must still be, or again be, 200 ready
            again = self.wait_ready(time.time(), self.args.bound)
            tried["ready_after_try"] = again is not None
            if again is None:
                tried["error"] = "not 200 ready within %.0f s after a try whose fault did not land" % self.args.bound
                outcome = "NOT RECOVERED"
                break
        if outcome is None:
            outcome = "inconclusive"
        event["outcome"] = outcome
        event["ok"] = outcome == "recovered"
        event["answers"] = self.answers(began, time.time())
        journal = self.journal(self.args.source_unit, began - 1)
        event["journal"] = [line[:200] for line in journal.splitlines()
                            if "relaybrain-pg-source" in line or "association" in line or "refused" in line][:12]
        self.record["events"].append(event)
        self.save()
        self.say("event %s: %s after %d try(s), healthz 200 ready %s s after the fault's end"
                 % (name, outcome, len(event["tries"]), event["recovery_s"]))
        return outcome

    def save(self):
        with open(os.path.join(self.out, "events.json"), "w") as handle:
            json.dump(self.record, handle, indent=1, sort_keys=True)

    def start_load(self, bench):
        """pgbench runs of LOAD_SEGMENT_S seconds, back to back, until load_stop; each run's summary is kept."""
        a = self.args
        self.load_stop = threading.Event()
        self.load_segments = []

        def loop():
            with open(os.path.join(self.out, "pgbench.log"), "w") as log:
                while not self.load_stop.is_set():
                    run = self.pgbench("-c %d -j %d -T %d -P 60 %s" % (a.pgbench_clients, a.pgbench_jobs, LOAD_SEGMENT_S, bench))
                    try:
                        done = subprocess.run(run, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                              timeout=LOAD_SEGMENT_S + 120)
                        out, rc = done.stdout + done.stderr, done.returncode
                    except subprocess.TimeoutExpired as error:
                        out, rc = str(error), "timeout"
                    log.write(out)
                    log.flush()
                    transactions, failed, tps = pgbench_summary(out)
                    self.load_segments.append({"rc": rc if isinstance(rc, int) else 999, "transactions": transactions,
                                               "failed": failed, "tps": tps})
        self.load_thread = threading.Thread(target=loop, name="soak-load", daemon=True)
        self.load_thread.start()

    def pgbench(self, args):
        cmd = ['PGPASSWORD="$(cat "$1")" exec pgbench -h /var/run/postgresql -U "$2" ' + args, "sh",
               self.args.password_file, self.args.superuser]
        return ["docker", "exec", self.args.container, "sh", "-c"] + cmd

    def main(self):
        a = self.args
        self.sql = Psql(a.container, a.superuser, a.password_file, a.dbname)
        self.record["server"] = self.sql.rows("SELECT version()", 1)[0][0][:60]
        self.record["deployment_prefix"] = self.deployment_id()[:8]
        bench = a.bench_db
        if self.sql.rows("SELECT count(*) FROM pg_database WHERE datname='%s'" % bench, 1)[0][0] != "0":
            raise SystemExit("soak: database %s exists; refusing" % bench)
        self.sql.execute("CREATE DATABASE %s" % bench)
        try:
            init = self.run(self.pgbench("-i -q -s %d %s" % (a.pgbench_scale, bench)), timeout=600)
            if init.returncode != 0:
                raise SystemExit("soak: pgbench -i failed")
            self.t0 = time.time()
            self.record["started_utc"] = utc(self.t0)
            self.start_probe()
            if self.wait_ready(self.t0, a.bound) is None:
                self.record["notes"].append("not 200 ready before the first event")
            self.start_load(bench)
            self.say("pgbench: %d clients, %d threads, scale %d, runs of %d s until the schedule is done; probe every %.2f s"
                     % (a.pgbench_clients, a.pgbench_jobs, a.pgbench_scale, LOAD_SEGMENT_S, a.interval))
            outcomes = []
            for at_min, name in self.schedule:
                outcomes.append(self.event(at_min, name))
                if outcomes[-1] == "NOT RECOVERED" and a.fail_fast:
                    self.record["notes"].append("stopped at the first event that was NOT RECOVERED (--fail-fast)")
                    break
            passed = "NOT RECOVERED" not in outcomes
            if passed:
                while time.time() < self.t0 + a.minutes * 60:
                    time.sleep(1)
                self.load_stop.set()  # the running segment ends by itself within LOAD_SEGMENT_S
                self.load_thread.join(LOAD_SEGMENT_S + 150)
                if self.load_thread.is_alive():
                    self.record["notes"].append("pgbench still running at the end")
            else:
                # pgbench runs inside the container: end its sessions (the driver's own act, planted) and its client
                self.load_stop.set()
                since = time.time()
                pids = [int(r[0]) for r in self.sql.rows("SELECT pid FROM pg_stat_activity WHERE datname='%s'"
                                                         " AND application_name='pgbench'" % bench, 1)]
                for pid in pids:
                    self.sql.rows("SELECT pg_terminate_backend(%d)" % pid, 1)
                time.sleep(1)
                self.plant(since - .5, pids, TERMINATED)
                self.load_thread.join(LOAD_SEGMENT_S + 150)
            segments = list(self.load_segments)
            self.record["pgbench"] = {
                "runs": len(segments), "rcs": sorted(set(s["rc"] for s in segments)),
                "transactions": sum(s["transactions"] or 0 for s in segments),
                "failed": sum(s["failed"] or 0 for s in segments),
                "tps": [s["tps"] for s in segments]}
            last = self.probe_rows[-1] if self.probe_rows else {}
            self.record["last_probe"] = last
            self.record["answers_total"] = self.answers(self.t0, time.time() + 1)
            self.record["ended_utc"] = utc()
            self.record["minutes_run"] = round((time.time() - self.t0) / 60, 2)
            self.record["verdict"] = verdict_of(outcomes, last)
            return {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 3}[self.record["verdict"]]
        finally:
            if getattr(self, "load_stop", None) is not None:
                self.load_stop.set()
            for pid in list(self.stopped):
                try:
                    self.signal(pid, signal.SIGCONT)
                except OSError:
                    pass
            if getattr(self, "probe_process", None) is not None:
                self.probe_process.terminate()
            if not a.keep_bench_db:
                for attempt in range(11):
                    force = " WITH (FORCE)" if attempt == 10 else ""  # only when pgbench outlived its client
                    if not self.sql.query("DROP DATABASE IF EXISTS %s%s" % (bench, force), timeout=60):
                        break
                    time.sleep(2)
            self.save()
            self.sql.close()


def verdict_of(outcomes, last_probe):
    """FAIL when an event was NOT RECOVERED or the last probe is not 200 ready; else INCONCLUSIVE when an event's
    fault never landed; else PASS."""
    if "NOT RECOVERED" in outcomes or last_probe.get("status") != 200 or last_probe.get("ready") is not True:
        return "FAIL"
    return "INCONCLUSIVE" if "inconclusive" in outcomes else "PASS"


def pgbench_summary(text):
    """(transactions, failed, tps) of one pgbench run's final summary, or Nones."""
    def last(pattern, kind):
        found = re.findall(pattern, text)
        return kind(found[-1]) if found else None
    return (last(r"number of transactions actually processed: ([0-9]+)", int),
            last(r"number of failed transactions: ([0-9]+)", int), last(r"tps = ([0-9.]+)", float))


def parse_schedule(text):
    """`<minute>:<event>,...` for a trial run of a few events (the documented soak is EVENTS)."""
    names = {name for _, name in EVENTS}
    out = []
    for item in text.split(","):
        minute, _, name = item.partition(":")
        if name not in names:
            raise ValueError("unknown event " + name)
        out.append((float(minute), name))
    return tuple(sorted(out))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("probe")
    p.add_argument("--api-config", required=True)
    p.add_argument("--interval", type=float, default=.25)
    p.add_argument("--timeout", type=float, default=5.0)
    p.add_argument("--seconds", type=float, default=0)
    r = sub.add_parser("run")
    r.add_argument("--container", required=True)
    r.add_argument("--source-unit", required=True)
    r.add_argument("--lifecycle-unit", required=True)
    r.add_argument("--gap-unit", help="the unit whose stop stops snapshot delivery to the lifecycle (snapshot-gap)")
    r.add_argument("--api-config", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--minutes", type=float, default=21)
    r.add_argument("--pgbench-clients", type=int, default=4)
    r.add_argument("--pgbench-jobs", type=int, default=2)
    r.add_argument("--pgbench-scale", type=int, default=5)
    r.add_argument("--bound", type=float, default=90.0, help="seconds from a fault's end to 200 ready (the evidence deadline)")
    r.add_argument("--hold-cap", type=float, default=3.8,
                   help="longest hold of the frozen apply: under its own 5 s idle-in-transaction bound with the loop's step")
    r.add_argument("--interval", type=float, default=.25)
    r.add_argument("--deployment")
    r.add_argument("--superuser", default="relaybrain_superuser")
    r.add_argument("--password-file", default="/run/secrets/pg_superuser_password", help="the superuser password file INSIDE the container")
    r.add_argument("--dbname", default="relaybrain")
    r.add_argument("--bench-db", default="rb_soak_pgbench")
    r.add_argument("--keep-bench-db", action="store_true")
    r.add_argument("--native-user", default="relaybrain_native")
    r.add_argument("--channel-user", default="relaybrain_channel")
    r.add_argument("--lifecycle-user", default="relaybrain_lifecycle")
    r.add_argument("--systemctl", default="systemctl")
    r.add_argument("--journalctl", default="journalctl")
    r.add_argument("--user-units", action="store_true")
    r.add_argument("--probe-prefix", default="", help="argv prefix for the probe (e.g. nsenter into the bind address's namespace)")
    r.add_argument("--probe-python", default=sys.executable)
    r.add_argument("--fail-fast", action="store_true")
    r.add_argument("--schedule", help="a trial: <minute>:<event>,... instead of the documented EVENTS (any --minutes)")
    args = parser.parse_args(argv)
    if args.command == "probe":
        return probe(args)
    if args.schedule:
        try:
            parse_schedule(args.schedule)
        except ValueError as error:
            parser.error(str(error))
    elif args.minutes < MIN_MINUTES:
        parser.error("--minutes must be at least %d" % MIN_MINUTES)
    if not args.gap_unit and any(name == "snapshot-gap" for _, name in
                                 (parse_schedule(args.schedule) if args.schedule else EVENTS)):
        parser.error("--gap-unit is needed for the snapshot-gap event")
    if not re.match(r"^[a-z_][a-z0-9_]{0,40}$", args.bench_db) or (args.deployment and not UUID.match(args.deployment)):
        parser.error("--bench-db must be a plain lower-case name and --deployment a uuid")
    os.makedirs(args.out, mode=0o700)
    soak = Soak(args)
    try:
        return soak.main()
    except SystemExit as stop:
        soak.say(str(stop))
        return 2
    except Exception as error:  # the driver's own failure outside an event: recorded with its traceback
        soak.record["driver_error"] = "%s: %s" % (type(error).__name__, str(error)[:300])
        soak.record["traceback"] = traceback.format_exc()[-3000:]
        soak.record["verdict"] = "DRIVER ERROR"
        soak.save()
        soak.say("driver error: " + soak.record["driver_error"])
        return 2


if __name__ == "__main__":
    sys.exit(main())
